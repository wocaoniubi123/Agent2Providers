//! 错误分类与流内拒答标记。
//!
//! 拒答标记必须带 JSON 结构前缀（"code":"..." / deny_reason="..."），
//! 不能只写错误码本身：网关在整段预读字节里做子串搜索，分不出
//! 「error 帧的 code」与「回答正文里引用的词」。实测反例（2026-11-18）：
//! 用户问这些报错什么意思，模型在 reasoning_content 里原样复述了三个
//! 错误码，裸码标记会把正常回答误判成拒绝、白扔账号。

use agent2api_wasm_sdk::{json, Value};

fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|raw| raw.trim().parse().ok()))
}

fn status_of(body: &Value) -> Option<u16> {
    ["status", "code"]
        .iter()
        .filter_map(|key| integer(&body[*key]))
        .chain(
            [&body["error"]]
                .into_iter()
                .flat_map(|value| ["status", "code"].into_iter().filter_map(move |key| integer(&value[key]))),
        )
        .filter_map(|value| u16::try_from(value).ok())
        .find(|status| (400..600).contains(status))
}

/// 上游给的恢复时刻（毫秒）。两种写法都认：
/// resetAt / resetTime 直接是时间戳；retryAfterSecs 是「还有多少秒」。
fn reset_at(body: &Value) -> Option<i64> {
    for key in ["resetAt", "resetTime", "reset_at"] {
        if let Some(value) = integer(&body[key]) {
            if value > 0 {
                return Some(value);
            }
        }
    }
    if let Some(seconds) = ["retryAfterSecs", "retry_after_secs", "retryAfter"]
        .iter()
        .find_map(|key| integer(&body[*key]))
    {
        if seconds > 0 {
            return Some(agent2api_wasm_sdk::now() + seconds * 1000);
        }
    }
    if let Some(value) = body.get("error").and_then(|error| error.get("retryAfterSecs")).and_then(|v| v.as_i64()) {
        if value > 0 {
            return Some(agent2api_wasm_sdk::now() + value * 1000);
        }
    }
    None
}

/// 这个 HTTP 状态码算不算错误响应。
///
/// 网关调用它时只传 `{status, headers}`，没有 body —— 读
/// `params["body"]["error"]` 恒为 `None`，等于少一条判据。
/// CoMate 那种 200 + 正文失败的形态走拒答标记，不归这里。
pub fn is_error_response(status: u16) -> Value {
    json!(status >= 400)
}

pub fn classify(status: u16, body: &Value) -> Value {
    let raw = body.to_string();
    let lower = raw.to_ascii_lowercase();
    let message = ["message", "msg", "error", "description"]
        .iter()
        .find_map(|key| body.get(*key).and_then(Value::as_str))
        .map(str::to_string)
        .unwrap_or_default();
    let code = status_of(body).unwrap_or(status);

    if lower.contains("auditerror.llmoutputnopass")
        || raw.contains("content_policy_violation")
    {
        return json!({ "kind": "content_blocked", "status": 403,
            "message": "CoMate 输出侧审计拒绝了本次答复，已按内容策略处理" });
    }
    if raw.contains("PERSONAL_CREDITS_EXCEEDED")
        || raw.contains("RateLimited.UserCreditsQuotaExceeded")
        || lower.contains("rate_limit_exceeded")
    {
        return json!({ "kind": "quota_limited", "status": 429,
            "message": "CoMate 智点额度已用尽，请等待额度重置或更换账号" });
    }
    if code == 401 || code == 403 || lower.contains("not_login") {
        return json!({ "kind": "token_expired", "status": 401,
            "message": if message.is_empty() { "CoMate 登录态失效，请重新粘贴 wps_sid".to_string() } else { message } });
    }
    if code == 429 {
        // 协议里没有 rate_limited：429 属于「限额/风控」这一档，
        // 网关据此标记冷却并换账号。自己编一个 kind 会让整条分类解析失败，
        // 界面报 unknown variant，请求直接算错误。
        return json!({ "kind": "quota_limited", "status": 429,
            "message": if message.is_empty() { "CoMate 触发上游限流，请稍后重试或更换账号".to_string() } else { message },
            "reset_at": reset_at(body) });
    }
    json!({ "kind": "fatal", "status": status, "message": message })
}

/// 流内拒答标记：finishes 为空（上游不发 finish_reason），全部走正文标记。
pub fn refusal_markers() -> Value {
    json!({
        "finishes": [],
        "markers": [
            "\"code\":\"AuditError.LlmOutputNoPass\"",
            "deny_reason=\\\"PERSONAL_CREDITS_EXCEEDED\\\"",
            "\"code\":\"RateLimited.UserCreditsQuotaExceeded\""
        ]
    })
}
