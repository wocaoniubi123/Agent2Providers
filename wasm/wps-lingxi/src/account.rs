//! 账号归一化与展示。只做静态校验，不联网。

use agent2api_wasm_sdk::{json, Result, Value};

use crate::credentials::{self, Credentials};

pub fn identity(secret: &Value) -> Result<String> {
    Ok(Credentials::parse(secret)?.identity())
}

pub fn view(secret: &Value) -> Result<Value> {
    let mut credentials = Credentials::parse(secret)?;
    if credentials.nickname.is_empty() && !credentials.uid.is_empty() {
        if let Some(nickname) = crate::users::nickname(&credentials) {
            credentials.nickname = nickname;
        }
    }
    let name = credentials.display_name();
    let mut public = json!({
        "name": name,
        "uid": credentials.uid,
        "wpsSidTail": tail(&credentials.wps_sid),
        "hasToken": true,
        "available": true,
        "desktop": false,
        "source": "manual",
        "validation": "format_only",
    });
    // 旧凭据没有 issued_at：用当前时刻当签发时间估算（重新登录/导入后就是准确值）
    let issued_at = if credentials.issued_at > 0 { credentials.issued_at } else { agent2api_wasm_sdk::now() };
    public["expiresAt"] = json!(issued_at.saturating_add(credentials::SID_TTL_MS));
    Ok(public)
}

fn tail(value: &str) -> String {
    if value.chars().count() <= 4 { return String::new(); }
    value.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
}

/// account.normalize 的输入来源：file_text / file_base64 / manual。
pub fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let (raw, source_kind) = match source["kind"].as_str() {
        Some("file_text") => (source["content"].as_str().unwrap_or("").to_string(), "file"),
        Some("file_base64") => {
            let text = source["content"].as_str().unwrap_or("");
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text.trim())
                .map_err(|_| agent2api_wasm_sdk::Error::http(400, "凭据文件不是有效的 base64"))?;
            (String::from_utf8(bytes).map_err(|_| agent2api_wasm_sdk::Error::http(400, "凭据文件不是 UTF-8 文本"))?, "file")
        }
        Some("manual") => {
            let payload = &source["payload"];
            if let Some(inputs) = payload.get("inputs").and_then(Value::as_object) {
                let text = inputs.get("credentialJson")
                    .or_else(|| inputs.get("credential"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                (text.to_string(), "manual")
            } else if let Some(text) = payload.as_str() {
                (text.to_string(), "manual")
            } else if payload.is_object() {
                (payload.to_string(), "manual")
            } else {
                return Err(agent2api_wasm_sdk::Error::http(400, "请粘贴 wps_sid 或 cookie 串"));
            }
        }
        _ => return Err(agent2api_wasm_sdk::Error::http(400, "请提供凭据文本或文件")),
    };

    let value = if raw.trim_start().starts_with('{') {
        serde_json::from_str::<Value>(&raw)
            .map_err(|_| agent2api_wasm_sdk::Error::http(400, "凭据 JSON 解析失败"))?
    } else {
        Value::String(raw)
    };
    let mut credentials = Credentials::parse(&value)?;
    if credentials.nickname.is_empty() {
        if let Some(nickname) = crate::users::nickname(&credentials) {
            credentials.nickname = nickname;
        }
    }
    let identity = credentials.identity();
    let issued_at = if credentials.issued_at > 0 { credentials.issued_at } else { agent2api_wasm_sdk::now() };
    let secret = json!({
        "wps_sid": credentials.wps_sid,
        "uid": credentials.uid,
        "nickname": credentials.nickname,
        "copilot_server_branch": credentials.branch,
        "issued_at": issued_at,
        "expiresAt": issued_at.saturating_add(credentials::SID_TTL_MS),
    });
    let name = params["name"].as_str().map(str::trim).filter(|s| !s.is_empty())
        .map(str::to_string).unwrap_or_else(|| credentials.display_name());
    let mut public = view(&secret)?;
    public["name"] = json!(name);
    public["source"] = json!(source_kind);
    Ok(json!({
        "identity": identity,
        "public": public,
        "secret": secret,
        "desktop": false,
    }))
}

/// 登录回调成功后构造 NormalizedAccount（供 login.callback 的 Done 用）。
pub fn from_credentials(credentials: &Credentials) -> Value {
    let identity = credentials.identity();
    let issued_at = if credentials.issued_at > 0 { credentials.issued_at } else { agent2api_wasm_sdk::now() };
    let secret = json!({
        "wps_sid": credentials.wps_sid,
        "uid": credentials.uid,
        "nickname": credentials.nickname,
        "copilot_server_branch": credentials.branch,
        "issued_at": issued_at,
        "expiresAt": issued_at.saturating_add(credentials::SID_TTL_MS),
    });
    json!({
        "identity": identity,
        "public": view(&secret).unwrap_or(json!({})),
        "secret": secret,
        "desktop": false,
    })
}

/// 从 cookie 串 / JSON 构造账号。
pub fn parse_credential_text(raw: &str) -> Result<Credentials> {
    let value = if raw.trim_start().starts_with('{') {
        serde_json::from_str::<Value>(raw)
            .map_err(|_| agent2api_wasm_sdk::Error::http(400, "凭据 JSON 解析失败"))?
    } else {
        Value::String(raw.to_string())
    };
    Credentials::parse(&value)
}
