//! 凭据：accessToken（JWT）+ 可选 refreshToken / userId / phone / name。
//! 支持粘贴 accessToken、JSON、`accessToken=...; ...` 键值串或客户端导出的账号 JSON。

use agent2api_wasm_sdk::{Error, Result, Value};

use crate::endpoints;

#[derive(Clone, Default)]
pub struct Credentials {
    pub access_token: String,
    pub refresh_token: String,
    pub user_id: String,
    pub phone: String,
    pub name: String,
}

fn clean(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
        .to_string()
}

fn valid_token(text: &str) -> bool {
    let t = text.trim();
    !t.is_empty()
        && t.len() <= 8192
        && t.is_ascii()
        && !t
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

fn pick(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            let text = clean(text);
            if !text.is_empty() {
                return text;
            }
        }
    }
    String::new()
}

/// 取字符串字段；数字 id 也接受（user.id = 52）。
fn pick_any(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        match value.get(*key) {
            Some(Value::String(text)) => {
                let text = clean(text);
                if !text.is_empty() {
                    return text;
                }
            }
            Some(Value::Number(number)) => return number.to_string(),
            _ => {}
        }
    }
    String::new()
}

fn scan_object(value: &Value, out: &mut Credentials) {
    let token = pick(value, &["accessToken", "access_token", "havos_token", "token"]);
    if out.access_token.is_empty() && valid_token(&token) {
        out.access_token = token;
    }
    let refresh = pick(value, &["refreshToken", "refresh_token", "havos_refresh_token"]);
    if out.refresh_token.is_empty() && valid_token(&refresh) {
        out.refresh_token = refresh;
    }
    if out.user_id.is_empty() {
        out.user_id = pick_any(value, &["userId", "user_id", "userid", "uid", "sub", "id"]);
    }
    if out.phone.is_empty() {
        out.phone = pick(value, &["phone", "phoneNumber", "mobile"]);
    }
    if out.name.is_empty() {
        out.name = pick(value, &["name", "nickname", "username"]);
    }
    // 嵌套 user 对象（havos_user / user）
    for key in ["user", "havos_user", "account"] {
        if let Some(nested) = value.get(key).filter(|v| v.is_object()) {
            scan_object(nested, out);
        }
    }
}

fn scan_text(text: &str, out: &mut Credentials) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if text.contains('=') && (text.contains(';') || text.contains('\n')) {
        for part in text.split([';', '\n', '\r', ',']) {
            let Some((key, val)) = part.split_once('=') else { continue };
            let key = key.trim();
            let val = clean(val);
            if val.is_empty() {
                continue;
            }
            match key {
                "accessToken" | "access_token" | "havos_token" | "token" => {
                    if out.access_token.is_empty() && valid_token(&val) {
                        out.access_token = val;
                    }
                }
                "refreshToken" | "refresh_token" | "havos_refresh_token" => {
                    if out.refresh_token.is_empty() && valid_token(&val) {
                        out.refresh_token = val;
                    }
                }
                "userId" | "user_id" | "uid" | "sub" => {
                    if out.user_id.is_empty() {
                        out.user_id = val;
                    }
                }
                "phone" => {
                    if out.phone.is_empty() {
                        out.phone = val;
                    }
                }
                "name" | "nickname" => {
                    if out.name.is_empty() {
                        out.name = val;
                    }
                }
                _ => {}
            }
        }
    }
    if out.access_token.is_empty() && valid_token(text) {
        out.access_token = text.to_string();
    }
}

impl Credentials {
    pub fn parse(value: &Value) -> Result<Self> {
        let mut out = Credentials::default();
        match value {
            Value::String(text) => {
                let text = text.trim();
                if text.starts_with('{') {
                    let inner: Value = serde_json::from_str(text)
                        .map_err(|_| Error::http(400, "凭据 JSON 解析失败"))?;
                    scan_object(&inner, &mut out);
                } else if text.starts_with('[') {
                    return Err(Error::http(400, "凭据 JSON 必须是对象，不是数组"));
                } else {
                    scan_text(text, &mut out);
                }
            }
            Value::Object(_) => scan_object(value, &mut out),
            _ => {}
        }
        if out.access_token.is_empty() {
            return Err(Error::http(
                400,
                "缺少 accessToken：请粘贴 Havos 登录令牌或账号 JSON（含 accessToken / havos_token）",
            ));
        }
        if out.access_token.len() > 8192 || out.access_token.chars().any(|ch| ch.is_control() || ch == ' ' || ch == ';') {
            return Err(Error::http(400, "accessToken 格式无效"));
        }
        if out.refresh_token.len() > 8192 {
            out.refresh_token.clear();
        }
        if out.user_id.len() > 64 {
            out.user_id.clear();
        }
        if out.phone.len() > 32 {
            out.phone.clear();
        }
        if out.name.chars().count() > 128 || out.name.chars().any(char::is_control) {
            out.name.clear();
        }
        Ok(out)
    }

    pub fn identity(&self) -> String {
        if !self.user_id.is_empty() {
            return format!("uid:{}", self.user_id);
        }
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(self.access_token.as_bytes());
        let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
        format!("token:{hex}")
    }

    pub fn display_name(&self) -> String {
        if !self.name.is_empty() {
            return format!("Havos · {}", self.name);
        }
        if !self.phone.is_empty() {
            return format!("Havos {}", mask_phone(&self.phone));
        }
        if !self.user_id.is_empty() {
            return format!("Havos 用户{}", self.user_id);
        }
        format!("Havos {}", tail(&self.access_token))
    }

    /// 解析 JWT 的 exp（毫秒）。非 JWT 或格式不对返回 None。
    pub fn expires_at(&self) -> Option<i64> {
        jwt_exp_ms(&self.access_token)
    }

    pub fn auth_header(&self) -> Value {
        agent2api_wasm_sdk::json!({ "authorization": format!("Bearer {}", self.access_token) })
    }

    pub fn tail_of_token(&self) -> String {
        tail(&self.access_token)
    }
}

fn tail(value: &str) -> String {
    if value.chars().count() <= 4 {
        return String::new();
    }
    value.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
}

fn mask_phone(phone: &str) -> String {
    if phone.len() >= 7 {
        format!("{}****{}", &phone[..3], &phone[phone.len() - 4..])
    } else {
        phone.to_string()
    }
}

pub fn jwt_exp_ms(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    use base64::Engine;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let value: Value = serde_json::from_slice(&decoded).ok()?;
    let exp = value.get("exp")?.as_i64()?;
    (exp > 0).then(|| exp.saturating_mul(1000))
}

/// 读取当前账号凭据（宿主已绑定账号）。
pub fn current() -> Result<Credentials> {
    let record = agent2api_wasm_sdk::account()
        .map_err(|error| Error::http(503, format!("无法读取当前账号：{}", error.message)))?;
    if record["provider"].as_str() != Some(endpoints::PROVIDER) {
        return Err(Error::http(403, "当前账号不属于 Havos").with_code("forbidden"));
    }
    Credentials::parse(&record["secret"])
}
