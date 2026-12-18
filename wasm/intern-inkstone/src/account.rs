//! 账号凭据：解析 uaa-token / 账号导出 JSON，校验并生成 Agent2API 账号快照。
//! 客户端通道使用网页登录态（uaa-token）+ ssoUid，不需要 TokenPlan API Key。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::{api, PROVIDER_ID};

#[derive(Default)]
pub struct Parsed {
    pub uaa: String,
    pub name: String,
}

pub fn valid_uaa(text: &str) -> bool {
    let text = text.trim();
    text.starts_with("eyJ")
        && text.len() <= 8192
        && text.matches('.').count() == 2
        && text.is_ascii()
        && !text
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
}

fn looks_like_api_key(text: &str) -> bool {
    let text = text.trim();
    text.starts_with("sk-") && text.len() >= 12 && text.len() <= 512 && text.is_ascii()
}

fn scan_text(text: &str, out: &mut Parsed) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if let Some(position) = text.find("uaa-token=") {
        let rest = &text[position + "uaa-token=".len()..];
        let value: String = rest
            .chars()
            .take_while(|ch| !matches!(ch, ';' | ',' | '"' | '\'' | ' ' | '\t' | '\r' | '\n'))
            .collect();
        if valid_uaa(&value) && out.uaa.is_empty() {
            out.uaa = value;
        }
    }
    if valid_uaa(text) && out.uaa.is_empty() {
        out.uaa = text.to_string();
    }
    for raw in text.split(|ch: char| matches!(ch, '|' | '\n' | '\r' | '\t' | ',' | ';')) {
        let mut part = raw
            .trim()
            .trim_matches(|ch| matches!(ch, '"' | '\'' | '`' | ' '));
        if part.is_empty() {
            continue;
        }
        for prefix in ["Bearer ", "bearer ", "uaa-token=", "UAA-TOKEN="] {
            if let Some(rest) = part.strip_prefix(prefix) {
                part = rest.trim();
            }
        }
        if valid_uaa(part) {
            if out.uaa.is_empty() {
                out.uaa = part.to_string();
            }
        } else if looks_like_api_key(part) {
            // API Key 通道不用于客户端通道：显式忽略，避免被误当成备注名。
        } else if out.name.is_empty()
            && part.chars().count() <= 128
            && !part.chars().any(char::is_control)
            && !part.contains('{')
        {
            out.name = part.to_string();
        }
    }
}

fn scan_value(value: &Value, depth: usize, out: &mut Parsed) {
    if depth > 6 {
        return;
    }
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.len() <= 256 * 1024 && (trimmed.starts_with('{') || trimmed.starts_with('[')) {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    scan_value(&parsed, depth + 1, out);
                    return;
                }
            }
            scan_text(trimmed, out);
        }
        Value::Object(map) => {
            for (key, item) in map {
                let lower = key.to_ascii_lowercase();
                if out.name.is_empty()
                    && matches!(
                        lower.as_str(),
                        "name" | "account" | "label" | "accountname" | "accountid" | "username"
                    )
                {
                    if let Some(text) = item.as_str() {
                        let text = text.trim();
                        if !text.is_empty()
                            && text.chars().count() <= 128
                            && !text.chars().any(char::is_control)
                            && !looks_like_api_key(text)
                            && !valid_uaa(text)
                        {
                            out.name = text.to_string();
                        }
                    }
                }
                scan_value(item, depth + 1, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_value(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

pub fn parse_credential(raw: &str) -> Result<Parsed> {
    let text = raw.trim().trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err(Error::http(
            400,
            "请粘贴书生·端砚的 uaa-token（eyJ 开头）或账号 JSON",
        ));
    }
    if text.len() > 256 * 1024 {
        return Err(Error::http(400, "粘贴的凭据内容超过大小限制"));
    }
    let mut out = Parsed::default();
    if text.starts_with('{') || text.starts_with('[') {
        let value: Value =
            serde_json::from_str(text).map_err(|_| Error::http(400, "凭据 JSON 格式无效"))?;
        scan_value(&value, 0, &mut out);
    } else {
        scan_text(text, &mut out);
    }
    if out.uaa.is_empty() {
        return Err(Error::http(
            400,
            "没有识别到 uaa-token（eyJ 开头）。请从浏览器 Cookie .openxlab.org.cn 复制 uaa-token，或导入账号 JSON",
        ));
    }
    Ok(out)
}

pub fn uaa_token(secret: &Value) -> String {
    let token = api::text_field(secret, &["uaaToken", "uaa_token", "uaa", "token"]);
    if valid_uaa(&token) {
        token
    } else {
        String::new()
    }
}

pub fn sso_uid(secret: &Value) -> String {
    api::text_field(secret, &["ssoUid", "sso_uid", "uid"])
}

pub fn tail_of(uaa: &str) -> String {
    let chars: Vec<char> = uaa.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

fn clean_name(candidate: &str, uaa: &str) -> String {
    let text = candidate
        .trim()
        .trim_matches(|ch| matches!(ch, '"' | '\'' | '`'))
        .trim();
    if text.is_empty()
        || text.chars().count() > 128
        || text.chars().any(char::is_control)
        || (!uaa.is_empty() && text.contains(uaa))
    {
        return String::new();
    }
    text.to_string()
}

fn choose_name(explicit: &str, parsed: &str, who: &Value, uaa: &str) -> String {
    for candidate in [explicit, parsed] {
        let cleaned = clean_name(candidate, uaa);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if who.is_object() {
        for key in ["wechatName", "username", "phone", "email", "ssoUid"] {
            if let Some(text) = who.get(key).and_then(Value::as_str) {
                let cleaned = clean_name(text, uaa);
                if !cleaned.is_empty() {
                    return cleaned;
                }
            }
        }
    }
    format!("书生·端砚 {}", tail_of(uaa))
}

pub fn secret_value(uaa: &str, who: &Value, name: &str) -> Value {
    let field = |key: &str| -> String {
        who.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string()
    };
    let name = clean_name(name, uaa);
    let name = if name.is_empty() {
        format!("书生·端砚 {}", tail_of(uaa))
    } else {
        name
    };
    json!({
        "uaaToken": uaa.trim(),
        "ssoUid": field("ssoUid"),
        "phone": field("phone"),
        "wechatName": field("wechatName"),
        "name": name,
    })
}

pub fn identity_of(secret: &Value) -> Result<String> {
    let uid = sso_uid(secret);
    if !uid.is_empty()
        && uid.len() <= 64
        && uid
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Ok(format!("{PROVIDER_ID}-{uid}"));
    }
    let token = uaa_token(secret);
    if token.is_empty() {
        return Err(Error::http(401, "书生·端砚账号缺少 uaa-token，请重新登录"));
    }
    let digest = Sha256::digest(token.as_bytes());
    let hex: String = digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(format!("{PROVIDER_ID}-{hex}"))
}

/// 从 uaa-token（JWT）里读出 `exp`（Unix 秒 → 毫秒）。解析失败返回 None。
pub fn token_expires_at(uaa: &str) -> Option<i64> {
    if !valid_uaa(uaa) {
        return None;
    }
    let payload_b64 = uaa.split('.').nth(1)?;
    let mut raw = String::with_capacity(payload_b64.len() + 4);
    raw.push_str(payload_b64);
    while raw.len() % 4 != 0 {
        raw.push('=');
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .ok()
        .or_else(|| {
            base64::engine::general_purpose::URL_SAFE
                .decode(raw.as_bytes())
                .ok()
        })?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    let exp = value.get("exp")?.as_i64()?;
    (exp > 0).then_some(exp.saturating_mul(1000))
}

/// 剩余天数（向上取整），无效 token 返回 None。
pub fn days_until(expires_at: i64) -> i64 {
    let now = sdk::now();
    if expires_at <= now {
        return 0;
    }
    ((expires_at - now) + 86_399_999) / 86_400_000
}

pub fn view(secret: &Value) -> Value {
    let uaa = uaa_token(secret);
    let raw_name = api::text_field(secret, &["name"]);
    let name = clean_name(&raw_name, &uaa);
    let name = if name.is_empty() {
        format!("书生·端砚 {}", tail_of(&uaa))
    } else {
        name
    };
    let uid = sso_uid(secret);
    let expires_at = token_expires_at(&uaa);
    let remaining = expires_at.map(days_until);
    let expired = matches!(remaining, Some(0));
    let needs_relogin_reason = match remaining {
        Some(0) => "uaa-token 已过期，请重新登录或粘贴新的 uaa-token".to_string(),
        Some(days) if days <= 3 => {
            format!("uaa-token 将在 {days} 天后过期，请及时重新登录（端砚不提供自动续期）")
        }
        _ => String::new(),
    };
    let mut view = json!({
        "name": name,
        "uid": uid,
        "tokenTail": tail_of(&uaa),
        "hasApiKey": false,
        "hasSession": !uaa.is_empty(),
        "hasToken": !uaa.is_empty(),
        "longLived": true,
        "canRefresh": false,
        "needsRelogin": expired,
        "needsReloginReason": needs_relogin_reason,
    });
    if let Some(at) = expires_at {
        view["expiresAt"] = json!(at);
        view["expiresInDays"] = json!(remaining.unwrap_or(0));
    }
    view
}

pub fn build_account(
    uaa: &str,
    who: &Value,
    explicit_name: &str,
    parsed_name: &str,
) -> Result<Value> {
    let uaa = uaa.trim();
    if !valid_uaa(uaa) {
        return Err(Error::http(400, "书生·端砚 uaa-token 格式无效"));
    }
    let name = choose_name(explicit_name, parsed_name, who, uaa);
    let secret = secret_value(uaa, who, &name);
    let identity = identity_of(&secret)?;
    Ok(json!({
        "identity": identity,
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

pub fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let mut explicit_name = api::text_field(params, &["name"]);
    let text: String;
    match source["kind"].as_str() {
        Some("manual") => {
            let payload = &source["payload"];
            if let Some(index) = payload.get("methodIndex").and_then(Value::as_u64) {
                if index != 1 {
                    return Err(Error::http(
                        400,
                        "书生·端砚请使用手机号验证码登录，或选择「粘贴凭据」导入",
                    ));
                }
            }
            let inputs = payload
                .get("inputs")
                .filter(|value| value.is_object())
                .unwrap_or(payload);
            if explicit_name.is_empty() {
                explicit_name = api::text_field(inputs, &["name"]);
            }
            let mut value = api::text_field(
                inputs,
                &["credentialText", "credentialJson", "credential", "credentials"],
            );
            if value.is_empty() {
                value = api::text_field(inputs, &["uaaToken", "uaa_token", "uaa", "token", "cookie"]);
            }
            text = value;
        }
        Some("file_text") => text = source["content"].as_str().unwrap_or("").to_string(),
        Some("file_base64") => {
            return Err(Error::http(
                400,
                "书生·端砚不支持二进制凭据导入，请粘贴文本或账号 JSON",
            ))
        }
        Some("desktop") => {
            return Err(Error::http(
                400,
                "书生·端砚不支持桌面端本地凭据导入，请粘贴 uaa-token 或账号 JSON",
            ))
        }
        _ => {
            return Err(Error::http(
                400,
                "请粘贴书生·端砚的 uaa-token（eyJ 开头）或账号 JSON",
            ))
        }
    }
    let parsed = parse_credential(&text)?;
    let who = api::validate_uaa(&parsed.uaa)?;
    build_account(&parsed.uaa, &who, &explicit_name, &parsed.name)
}

/// 凭证是否将到期（供宿主 `token.expiring` 使用）：默认提前 3 天。
pub fn expiring_soon(params: &Value) -> bool {
    let lead_days = params["minLeadMs"]
        .as_i64()
        .filter(|value| *value > 0)
        .map(|ms| (ms + 86_399_999) / 86_400_000)
        .unwrap_or(3)
        .max(1);
    let record = match sdk::account() {
        Ok(record) => record,
        Err(_) => return false,
    };
    let uaa = uaa_token(&record["secret"]);
    let Some(expires_at) = token_expires_at(&uaa) else {
        return false;
    };
    let remaining = days_until(expires_at);
    remaining <= lead_days
}

/// 让宿主把最新的公开视图写回账号（`account.update` 的 CAS）。
///
/// 端砚没有续期接口，但 `expiresAt` / `expiresInDays` 会随天数变化；
/// 只在值时取值变化后调用，避免每轮对话都写库。
pub fn sync_public_view(record: &Value) -> Result<()> {
    let secret = record["secret"].clone();
    let view = view(&secret);
    let current = &record["public"];
    if current["expiresAt"] == view["expiresAt"]
        && current["expiresInDays"] == view["expiresInDays"]
        && current["needsRelogin"] == view["needsRelogin"]
    {
        return Ok(());
    }
    let _ = sdk::host(
        "account.update",
        json!({
            "expect": secret.clone(),
            "secret": secret,
            "public": view,
        }),
    )?;
    Ok(())
}

pub fn ensure() -> Result<String> {
    let record = sdk::account()?;
    let token = uaa_token(&record["secret"]);
    if token.is_empty() {
        return Err(Error::http(
            401,
            "书生·端砚账号缺少 uaa-token，请重新登录",
        ));
    }
    Ok(token)
}

pub fn unchanged(record: &Value) -> Result<()> {
    let current = sdk::account()?;
    if ["id", "provider", "identity", "secret"]
        .iter()
        .any(|key| current[*key] != record[*key])
    {
        return Err(
            Error::http(409, "书生·端砚账号或凭据在操作期间已变化，请重新发起")
                .with_code("account_changed"),
        );
    }
    Ok(())
}
