//! CoMate 出网：所有请求带 Cookie: wps_sid，UA 与浏览器一致。
//!
//! WASM 形态不持有连接池，出网一律经宿主 http.v1；账号级代理与超时由
//! 主程序统一管理，插件只描述方法与请求体。

use agent2api_wasm_sdk::{http, json, Error, Result, Value};

use crate::endpoints;

const UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";

/// 控制面请求超时（目录 / 余额 / 登录校验这类小请求）。
const CONTROL_TIMEOUT_MS: u64 = 20_000;

fn headers(sid: &str, accept: &str) -> Value {
    json!({
        "Accept": accept,
        "User-Agent": UA,
        "Cookie": format!("wps_sid={sid}")
    })
}

fn decode(status: u16, body: &[u8]) -> Result<Value> {
    let text = String::from_utf8_lossy(body);
    if status == 401 || status == 403 {
        return Err(Error::http(401, "CoMate 拒绝访问：wps_sid 已失效，请重新粘贴")
            .with_code("unauthenticated"));
    }
    let raw: Value = serde_json::from_str(&text)
        .map_err(|_| Error::new(format!("CoMate 返回非 JSON（HTTP {status}）")))?;
    let upper = raw
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("OK")
        .to_ascii_uppercase();
    if upper == "UNAUTHORIZED" || upper == "NOT_LOGIN" {
        return Err(Error::http(401, "CoMate 登录态已失效（not_login），请重新粘贴 wps_sid")
            .with_code("unauthenticated"));
    }
    match raw.get("data") {
        Some(data) => Ok(data.clone()),
        // 只报**顶层键名**，不拼响应体：那里面可能有 userId、邮箱、内部 traceId。
        // 键名足够定位「上游换了信封形状」，值不需要。
        None => Err(Error::new(format!(
            "CoMate 接口没有 data 字段（顶层键：{}）",
            raw.as_object()
                .map(|object| object.keys().cloned().collect::<Vec<_>>().join(","))
                .unwrap_or_default()
        ))),
    }
}

/// 控制面 GET，返回信封里的 data。
pub fn get(sid: &str, path: &str) -> Result<Value> {
    let mut response = http::open_timeout(
        "GET",
        &endpoints::url(path),
        headers(sid, "application/json"),
        None,
        CONTROL_TIMEOUT_MS,
    )?;
    let status = response.status;
    let body = response.bytes(4 * 1024 * 1024)?;
    decode(status, &body)
}

/// 对话流：返回未消费的响应，由调用方逐片转发。
pub fn chat_stream(sid: &str, body: &Value) -> Result<http::Response> {
    let mut response = http::open_timeout(
        "POST",
        &endpoints::url(endpoints::CHAT_PATH),
        headers(sid, "text/event-stream"),
        Some(body),
        600_000,
    )?;
    if response.status >= 400 {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        // 只透传上游明确给用户的 message 字段：错误页常回显请求头
        // （含 `Cookie: wps_sid`）、邮箱和内部 traceId，整段拼进错误
        // 会一路进客户端可见文案。
        let detail = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| {
                ["message", "msg", "error_description", "detail"]
                    .iter()
                    .find_map(|key| value.get(*key).and_then(Value::as_str).map(str::to_string))
            })
            .filter(|text| !text.trim().is_empty() && text.chars().count() <= 200)
            .unwrap_or_else(|| "上游未给出可读原因".to_string());
        return Err(Error::http(status, format!("CoMate 上游返回 {status}：{detail}")));
    }
    Ok(response)
}
