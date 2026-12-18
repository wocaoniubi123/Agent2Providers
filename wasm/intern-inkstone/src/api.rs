//! 书生·端砚（Intern InkStone）桌面客户端协议接口封装：
//! 网页端 `uaa-token` + `id: <ssoUid>` 直连客户端后端 `/api/orbit/v1/local-agent/*`
//! （支持 messages/tools 与 thinking），额度走 `/api/tokenplan/v1/*`。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};
use base64::Engine;

pub const WEB_BASE: &str = "https://discovery.intern-ai.org.cn";
pub const SSO_BASE: &str = "https://sso.openxlab.org.cn";
/// 书生·端砚在 OpenXLab SSO 的前端应用标识。
pub const SSO_CLIENT_ID: &str = "dagw07mkg1bazlxzoy31";
/// OpenXLab SSO 登录页内置的阿里云人机验证（SmartCaptcha V2）配置。
pub const CAPTCHA_PREFIX: &str = "lvtb1n";
pub const CAPTCHA_SCENE: &str = "8eq3rdkp";
pub const CAPTCHA_REGION: &str = "cn";

pub fn text_field(value: &Value, keys: &[&str]) -> String {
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

pub fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

pub fn int_value(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

pub fn num_value(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
        .filter(|number| number.is_finite())
}

pub fn message_of(payload: &Value) -> String {
    let mut message = text_field(payload, &["msg", "message", "error_description"]);
    if message.is_empty() {
        if let Some(error) = payload.get("error") {
            if let Some(text) = error.as_str() {
                message = text.trim().to_string();
            } else {
                message = text_field(error, &["message", "msg", "code"]);
            }
        }
    }
    if message.is_empty() {
        if let Some(code) = payload.get("code").and_then(int_value) {
            message = format!("code {code}");
        } else if let Some(code) = payload.get("msgCode").and_then(Value::as_str) {
            message = code.to_string();
        }
    }
    message.chars().take(1000).collect()
}

pub fn is_unauthorized(status: u16, payload: &Value) -> bool {
    status == 401
        || payload["msgCode"].as_str() == Some("A0211")
        || int_value(&payload["code"]) == Some(-10002)
}

fn expired_error() -> Error {
    Error::http(
        401,
        "端砚登录态（uaa-token）已过期或被拒绝，请重新登录或粘贴新的 uaa-token",
    )
    .with_code("intern_inkstone_uaa_expired")
}

/// 判断 TokenPlan Web 接口的 `{code, msg, data}` 信封并构造可读错误。
fn envelope_error(status: u16, payload: &Value) -> Option<Error> {
    if is_unauthorized(status, payload) {
        return Some(expired_error());
    }
    if !(200..300).contains(&status) {
        let message = message_of(payload);
        return Some(
            Error::http(
                502,
                format!(
                    "端砚接口返回 HTTP {status}{}",
                    if message.is_empty() {
                        String::new()
                    } else {
                        format!("：{message}")
                    }
                ),
            )
            .with_code("intern_inkstone_http_error"),
        );
    }
    if let Some(code) = payload.get("code").and_then(int_value) {
        if code != 0 {
            let message = message_of(payload);
            let mut error = Error::http(
                502,
                format!(
                    "端砚接口错误（{code}）：{}",
                    if message.is_empty() {
                        "未知错误"
                    } else {
                        message.as_str()
                    }
                ),
            )
            .with_code("intern_inkstone_api_error");
            error.upstream_code = Some(code);
            return Some(error);
        }
    } else if payload.get("success").and_then(Value::as_bool) == Some(false) {
        let message = message_of(payload);
        return Some(
            Error::http(
                502,
                format!(
                    "端砚接口返回失败：{}",
                    if message.is_empty() { "未知错误" } else { message.as_str() }
                ),
            )
            .with_code("intern_inkstone_api_error"),
        );
    }
    None
}

/// 控制台 Web 接口：uaa-token 放 Bearer 头（额度接口只认 Bearer）。
pub fn web_get(path: &str, uaa: &str) -> Result<Value> {
    let response = http::open_timeout(
        "GET",
        &format!("{WEB_BASE}{path}"),
        json!({ "Authorization": format!("Bearer {uaa}"), "Accept": "application/json" }),
        None,
        20_000,
    )?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024)?;
    let payload = json_of(&bytes);
    if let Some(error) = envelope_error(status, &payload) {
        return Err(error);
    }
    Ok(payload.get("data").cloned().unwrap_or(Value::Null))
}

pub fn validate_uaa(uaa: &str) -> Result<Value> {
    let data = web_get("/api/tokenplan/v1/users/validate", uaa)?;
    if !data.is_object() {
        return Err(Error::http(502, "端砚账号校验通过但返回格式无法识别"));
    }
    Ok(data)
}

pub fn balance(uaa: &str) -> Result<Value> {
    web_get("/api/tokenplan/v1/credits/balance", uaa)
}

pub fn packages(uaa: &str) -> Result<Value> {
    web_get("/api/tokenplan/v1/credits/packages?page=1&page_size=20", uaa)
}

/// 桌面客户端协议请求头：Bearer uaa-token + `id: <ssoUid>`。
pub fn desktop_headers(uaa: &str, sso_uid: &str, accept: &str) -> Value {
    json!({
        "Authorization": format!("Bearer {uaa}"),
        "id": sso_uid,
        "Accept-Language": "zh-CN",
        "Content-Type": "application/json",
        "Accept": accept,
        "Origin": WEB_BASE,
        "Referer": format!("{WEB_BASE}/"),
        "User-Agent": "Mozilla/5.0",
    })
}

fn desktop_error(status: u16, payload: &Value) -> Error {
    if status == 401 || is_unauthorized(status, payload) || int_value(&payload["code"]) == Some(401) {
        return expired_error();
    }
    let message = message_of(payload);
    let detail = if message.contains("image input exceeds the request budget") {
        "书生·端砚客户端通道单次请求最多支持 4 张图片且总大小受限，请减少图片（含历史消息中的图片）后重试".to_string()
    } else if message.is_empty() {
        format!("端砚客户端接口返回 HTTP {status}")
    } else {
        message
    };
    let mapped = if (400..600).contains(&status) { status } else { 502 };
    let mut error = Error::http(mapped, detail).with_code("intern_inkstone_desktop_error");
    error.upstream_code = payload.get("code").and_then(int_value);
    error
}

pub fn desktop_payload_error(payload: &Value) -> Error {
    desktop_error(502, payload)
}

fn desktop_json(method: &str, path: &str, uaa: &str, sso_uid: &str, body: Option<&Value>) -> Result<Value> {
    let response = http::open_timeout(
        method,
        &format!("{WEB_BASE}{path}"),
        desktop_headers(uaa, sso_uid, "application/json"),
        body,
        25_000,
    )?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024)?;
    let payload = json_of(&bytes);
    let code = payload.get("code").and_then(int_value);
    let ok = (200..300).contains(&status)
        && code.is_none_or(|code| code == 0 || code == 200)
        && payload.get("error").is_none_or(Value::is_null);
    if !ok {
        return Err(desktop_error(status, &payload));
    }
    Ok(payload.get("data").cloned().unwrap_or(Value::Null))
}

pub fn desktop_models(uaa: &str, sso_uid: &str) -> Result<Vec<Value>> {
    let data = desktop_json("GET", "/api/orbit/v1/local-agent/models", uaa, sso_uid, None)?;
    data["models"]
        .as_array()
        .cloned()
        .ok_or_else(|| Error::http(502, "端砚客户端模型目录格式无法识别"))
}

pub fn desktop_chat_new(uaa: &str, sso_uid: &str) -> Result<i64> {
    let data = desktop_json(
        "POST",
        "/api/orbit/v1/chat/new",
        uaa,
        sso_uid,
        Some(&json!({ "scenario": 2, "type": 0, "provider": 0, "agent": "local_agent" })),
    )?;
    int_value(&data["id"])
        .filter(|id| *id > 0)
        .ok_or_else(|| Error::http(502, "端砚客户端新建会话未返回有效会话 id"))
}

#[allow(clippy::too_many_arguments)]
pub fn desktop_turn_start(
    uaa: &str,
    sso_uid: &str,
    chat_id: i64,
    turn_id: &str,
    model: &str,
    thinking_enabled: bool,
    user_prompt: &str,
) -> Result<String> {
    let data = desktop_json(
        "POST",
        &format!("/api/orbit/v1/chat/{chat_id}/local-turns"),
        uaa,
        sso_uid,
        Some(&json!({
            "turn_id": turn_id,
            "protocol_version": "2.0",
            "execution_mode": "instant",
            "model": model,
            "thinking_enabled": thinking_enabled,
            "user_prompt": user_prompt,
        })),
    )?;
    let returned = data["turn_id"].as_str().unwrap_or("").trim();
    if returned.is_empty() {
        Ok(turn_id.to_string())
    } else {
        Ok(returned.to_string())
    }
}

pub fn desktop_messages(
    uaa: &str,
    sso_uid: &str,
    payload: &Value,
) -> Result<http::Response> {
    let response = http::open(
        "POST",
        &format!("{WEB_BASE}/api/orbit/v1/local-agent/messages"),
        desktop_headers(uaa, sso_uid, "text/event-stream"),
        Some(payload),
    )?;
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024)?;
        let payload = json_of(&bytes);
        return Err(desktop_error(status, &payload));
    }
    Ok(response)
}

/// 查询手机号是否已在 OpenXLab SSO 注册（`exist: true` 才能走短信登录）。
pub fn sso_phone_registered(phone: &str) -> Result<bool> {
    let response = http::open_timeout(
        "POST",
        &format!("{SSO_BASE}/gw/uaa-be/api/v1/register/check"),
        json!({
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": SSO_BASE,
            "Referer": format!("{SSO_BASE}/register"),
        }),
        Some(&json!({ "type": "phone", "item": phone })),
        15_000,
    )?;
    let status = response.status;
    let bytes = response.bytes(256 * 1024)?;
    let payload = json_of(&bytes);
    if !(200..300).contains(&status) {
        return Err(Error::http(
            502,
            format!("查询端砚注册状态失败（HTTP {status}）"),
        ));
    }
    if payload["msgCode"].as_str() != Some("10000") {
        let message = message_of(&payload);
        return Err(Error::http(
            400,
            format!(
                "查询端砚注册状态失败：{}",
                if message.is_empty() {
                    "未知错误"
                } else {
                    message.as_str()
                }
            ),
        ));
    }
    Ok(payload["data"]["exist"].as_bool().unwrap_or(false))
}

pub fn random_bytes(length: usize) -> Result<Vec<u8>> {
    let value = sdk::host("random.bytes", json!({ "length": length }))?;
    let raw = value
        .as_str()
        .ok_or_else(|| Error::new("主程序随机数返回格式异常"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| Error::new("主程序随机数编码异常"))?;
    if bytes.len() != length {
        return Err(Error::new("主程序随机数长度异常"));
    }
    Ok(bytes)
}

pub fn random_hex(byte_len: usize) -> Result<String> {
    let bytes = random_bytes(byte_len)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn uuid_v4() -> Result<String> {
    let mut bytes = random_bytes(16)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// 把端砚 Web 接口返回的北京时间（`YYYY-MM-DD HH:MM:SS`，无时区）转成 Unix 毫秒。
pub fn parse_beijing_ms(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.len() < 19 || !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b' ' && bytes[10] != b'T')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = text[0..4].parse().ok()?;
    let month: i64 = text[5..7].parse().ok()?;
    let day: i64 = text[8..10].parse().ok()?;
    let hour: i64 = text[11..13].parse().ok()?;
    let minute: i64 = text[14..16].parse().ok()?;
    let second: i64 = text[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let adjusted_year = if month <= 2 { year - 1 } else { year };
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second - 8 * 3600;
    let millis = seconds * 1000;
    (millis > 0).then_some(millis)
}
