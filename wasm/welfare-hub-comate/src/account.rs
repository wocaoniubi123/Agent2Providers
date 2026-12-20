//! 账号三件套：normalize（登录落库）/ view（公开视图）/ identity（去重键）。
//!
//! ── normalize 的入参形状（容易踩）───────────────────────────
//! 网关传的是 NormalizeInput：
//!   { provider, source: { kind: "manual", payload: {…表单字段…} }, name?, proxy? }
//! 手填的凭据在 **source.payload** 里，不在顶层 payload。读错层级的后果是
//! 「不管填什么都回『请填写 wps_sid』」—— 值明明传进来了，插件却没看那一层。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::client;
use crate::endpoints;

/// 表单里可能出现的凭据键名。前端按 prompt 的 key 提交，
/// 但不同版本 / 不同入口（面板、/api/accounts、导入文件）用的键不一样，
/// 全都收下才不会出现「明明填了却说没填」。
const SID_KEYS: &[&str] = &["token", "wpsSid", "wps_sid", "sid", "secret", "key", "credential", "credentialJson"];

fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| {
            value
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
        })
        .unwrap_or("")
        .to_string()
}

/// 从一段自由文本里抠 wps_sid：支持整条 Cookie、wps_sid=xxx、或裸值。
pub(crate) fn extract_from_text(raw: &str) -> String {
    let text = raw.trim();
    if text.is_empty() {
        return String::new();
    }
    let lower = text.to_ascii_lowercase();
    if let Some(pos) = lower.find("wps_sid=") {
        let rest = &text[pos + "wps_sid=".len()..];
        let value: String = rest
            .chars()
            .take_while(|ch| *ch != ';' && !ch.is_whitespace() && *ch != '"')
            .collect();
        if !value.is_empty() {
            return value;
        }
    }
    // 单行裸值才直接收；带换行的多半是整份文件，别把它当 sid。
    if !text.contains('\n') && text.len() <= 512 {
        return text.to_string();
    }
    String::new()
}

/// 文本 → wps_sid：JSON（{"wpsSid":"..."} / 导出 JSON）和自由文本（Cookie / 裸值）都认。
fn sid_from_text(content: &str) -> String {
    let content = content.trim();
    if content.starts_with('{') {
        if let Ok(value) = serde_json::from_str::<Value>(content) {
            let from_json = text(&value, SID_KEYS);
            if !from_json.is_empty() {
                return extract_from_text(&from_json);
            }
        }
    }
    extract_from_text(content)
}

/// 从 JSON 文本里取昵称（导入的凭证文件带 nickname / name）。
fn nickname_of_json(content: &str) -> String {
    let content = content.trim();
    if !content.starts_with('{') {
        return String::new();
    }
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return String::new();
    };
    text(&value, &["nickname", "nickName", "name", "userName", "username"])
}

/// 按来源形态取 wps_sid。
fn sid_of(params: &Value) -> String {
    let source = params.get("source").cloned().unwrap_or(Value::Null);
    let kind = source.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        // 手填 / 导入凭据文件：值在 source.payload / payload.inputs。
        "manual" => {
            let payload = source.get("payload").cloned().unwrap_or(Value::Null);
            // 新版网关的 API 登录方式把表单字段放在 inputs 里；旧入口则平铺在
            // payload 上。两处都查，别只认一层。
            let inputs = payload.get("inputs").cloned().unwrap_or(Value::Null);
            let from_inputs = text(&inputs, SID_KEYS);
            if !from_inputs.is_empty() {
                return sid_from_text(&from_inputs);
            }
            let direct = text(&payload, SID_KEYS);
            if !direct.is_empty() {
                return sid_from_text(&direct);
            }
            // 有的入口把整条 Cookie 塞进单个字段。
            SID_KEYS
                .iter()
                .find_map(|key| payload.get(*key).and_then(Value::as_str))
                .map(sid_from_text)
                .unwrap_or_default()
        }
        // 文本文件：内容就是凭据（可能是 Cookie、JSON 或裸值）。
        "file_text" => {
            let content = source.get("content").and_then(Value::as_str).unwrap_or("");
            sid_from_text(content)
        }
        // base64 文件。
        "file_base64" => {
            use base64::Engine;
            let content = source.get("content").and_then(Value::as_str).unwrap_or("");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(content.trim())
                .unwrap_or_default();
            sid_from_text(&String::from_utf8_lossy(&bytes))
        }
        // 兼容：老调用方直接把字段放顶层。
        _ => {
            let direct = text(params, SID_KEYS);
            if !direct.is_empty() {
                return sid_from_text(&direct);
            }
            sid_from_text(&text(&params["payload"], SID_KEYS))
        }
    }
}

/// 用 token-usage 验证登录态并取 userId（这既是校验也是身份来源）。
pub fn fetch_user_id(sid: &str) -> Result<String> {
    let data = client::get(sid, endpoints::USAGE_PATH)?;
    Ok(text(&data, &["userId", "user_id"]))
}

/// 公开视图：账号卡显示用。
pub fn view(secret: &Value) -> Value {
    let user_id = text(secret, &["userId", "user_id"]);
    // 字符级截取：`&user_id[len-6..]` 在 userId 含多字节字符且切点落在字符
    // 中间时会 panic（wasm32 上 panic = 实例 trap，整条请求变「插件崩溃」）。
    let tail: String = {
        let chars: Vec<char> = user_id.chars().collect();
        let skip = chars.len().saturating_sub(6);
        chars[skip..].iter().collect()
    };
    let nickname = text(secret, &["nickname"]);
    let name = secret
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if nickname.is_empty() {
                format!("CoMate·{tail}")
            } else {
                format!("WPS CoMate {nickname}")
            }
        });
    json!({ "name": name, "userId": user_id })
}

/// 身份去重键：同一 wps_sid 对应同一个上游账号。
pub fn identity(secret: &Value) -> Result<String> {
    let user_id = text(secret, &["userId", "user_id"]);
    if user_id.is_empty() {
        return Err(Error::http(401, "账号缺少 userId，请重新粘贴 wps_sid"));
    }
    Ok(format!("comate-{user_id}"))
}

/// 落库的 secret：**只写一个规范键** `wpsSid`。
///
/// 早先为了兼容各种读取方，同一把 wps_sid 写了五份（wpsSid / wps_sid /
/// sid / token / secret）。问题在于网关的「敏感键」白名单只认
/// `token / password / cookie / secret / apikey` —— 另外三个别名**不算敏感键**，
/// 任何一处脱敏、导出、公开视图校验漏筛，就多带出几份明文凭据。
///
/// 读取方统一走 `credentials::from_record` 的别名表（它认所有历史键名），
/// 所以只写一个键不影响兼容。
fn secret_of(sid: &str, user_id: &str) -> Value {
    json!({
        "wpsSid": sid,
        "userId": user_id
    })
}

/// 登录提交 / 手工添加：验证 wps_sid 后产出账号。
pub fn normalize(params: &Value) -> Result<Value> {
    let sid = sid_of(params);
    if sid.is_empty() {
        return Err(Error::http(
            400,
            "请填写 WPS SID（wps_sid）：浏览器登录 comate.wps.cn 后，从请求 Cookie 里复制 wps_sid 的值",
        ));
    }
    let user_id = fetch_user_id(&sid)?;
    if user_id.is_empty() {
        return Err(Error::http(401, "WPS SID 验证失败：上游没有返回 userId"));
    }
    let mut secret = secret_of(&sid, &user_id);
    let payload = params
        .get("source")
        .and_then(|source| source.get("payload"))
        .cloned()
        .unwrap_or(Value::Null);
    let inputs = payload.get("inputs").cloned().unwrap_or(Value::Null);
    // 备注名（显式填的 name）= 自定义显示名。
    let mut remark = String::new();
    for value in [&inputs, &payload, params] {
        let n = text(value, &["name"]);
        if !n.is_empty() {
            remark = n;
            break;
        }
    }
    if !remark.is_empty() {
        secret["name"] = json!(remark);
    }
    // 昵称：先看凭据 JSON 里带的 nickname，没有再走 switch_users 查（显示名 WPS CoMate <用户名>）。
    let mut nickname = String::new();
    for value in [&inputs, &payload] {
        let raw = text(value, &["credentialJson", "credential"]);
        nickname = nickname_of_json(&raw);
        if !nickname.is_empty() {
            break;
        }
    }
    if nickname.is_empty() {
        if let Some(content) = params
            .get("source")
            .and_then(|source| source.get("content"))
            .and_then(Value::as_str)
        {
            nickname = nickname_of_json(content);
        }
    }
    if nickname.is_empty() {
        if let Some(found) = crate::users::nickname(&sid, &user_id) {
            nickname = found;
        }
    }
    if !nickname.is_empty() {
        secret["nickname"] = json!(nickname);
    }
    let identity = identity(&secret)?;
    Ok(json!({
        "identity": identity,
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

/// 供 handle 分发：账号视图。
pub fn view_params(params: &Value) -> Result<Value> {
    let secret = params.get("secret").cloned().unwrap_or(Value::Null);
    Ok(view(&secret))
}

/// 供 handle 分发：身份键。
pub fn identity_params(params: &Value) -> Result<Value> {
    let secret = params.get("secret").cloned().unwrap_or(Value::Null);
    identity(&secret).map(|id| json!(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_inputs_layer() {
        let params = json!({
            "source": {
                "kind": "manual",
                "payload": { "methodIndex": 0, "inputs": { "token": "V02SY-test" } }
            }
        });
        assert_eq!(sid_of(&params), "V02SY-test");
    }

    #[test]
    fn extracts_cookie_from_inputs() {
        let params = json!({
            "source": {
                "kind": "manual",
                "payload": { "inputs": { "token": "lang=zh-CN; wps_sid=V02SY-test; uid=1" } }
            }
        });
        assert_eq!(sid_of(&params), "V02SY-test");
    }

    #[test]
    fn reads_flat_payload() {
        let params = json!({
            "source": { "kind": "manual", "payload": { "token": "V02SY-test" } }
        });
        assert_eq!(sid_of(&params), "V02SY-test");
    }
}
