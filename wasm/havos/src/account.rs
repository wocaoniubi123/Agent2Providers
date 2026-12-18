//! 账号：归一化（账号密码登录 / 手机号注册 / 导入凭据）、公开视图与 identity。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::credentials::Credentials;
use crate::login;

pub fn identity(secret: &Value) -> Result<String> {
    Ok(Credentials::parse(secret)?.identity())
}

pub fn view(secret: &Value) -> Result<Value> {
    let creds = Credentials::parse(secret)?;
    let mut public = json!({
        "name": creds.display_name(),
        "uid": creds.user_id,
        "phone": creds.phone,
        "hasToken": true,
        "available": true,
    });
    if let Some(exp) = creds.expires_at() {
        public["expiresAt"] = json!(exp);
        if exp <= agent2api_wasm_sdk::now() {
            public["needsRelogin"] = json!(true);
        }
    }
    if !creds.refresh_token.is_empty() {
        public["canRefresh"] = json!(true);
    }
    Ok(public)
}

/// 取 inputs 里第一个非空文本字段。
pub fn text_field(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            let text = text.trim();
            if !text.is_empty() {
                return text.to_string();
            }
        }
    }
    String::new()
}

/// 从 credentials 构造 NormalizedAccount（secret / public / identity）。
pub fn build(credentials: Credentials, explicit_name: &str) -> Result<Value> {
    let identity = credentials.identity();
    let display = credentials.display_name();
    let name = if explicit_name.trim().is_empty() {
        display.clone()
    } else {
        explicit_name.trim().to_string()
    };
    let secret = json!({
        "accessToken": credentials.access_token,
        "refreshToken": credentials.refresh_token,
        "userId": credentials.user_id,
        "phone": credentials.phone,
        "name": credentials.name,
    });
    let mut public = view(&secret)?;
    public["name"] = json!(name);
    Ok(json!({
        "identity": identity,
        "public": public,
        "secret": secret,
        "desktop": false,
    }))
}

pub fn from_text(raw: &str, explicit_name: &str) -> Result<Value> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(Error::http(400, "凭据内容为空：请粘贴 accessToken 或账号 JSON"));
    }
    let value = if raw.starts_with('{') {
        serde_json::from_str::<Value>(raw).map_err(|_| Error::http(400, "凭据 JSON 解析失败"))?
    } else {
        Value::String(raw.to_string())
    };
    build(Credentials::parse(&value)?, explicit_name)
}

fn raw_credential_text(inputs: &Value) -> String {
    for key in [
        "credentialJson",
        "credential",
        "accessToken",
        "access_token",
        "havos_token",
        "token",
    ] {
        if let Some(text) = inputs.get(key).and_then(Value::as_str) {
            let text = text.trim();
            if !text.is_empty() {
                return text.to_string();
            }
        }
    }
    String::new()
}

/// account.normalize：根据来源（manual / file_text / file_base64）构造账号。
pub fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let explicit_name = params["name"].as_str().unwrap_or("").trim().to_string();
    match source["kind"].as_str() {
        Some("manual") => {
            let payload = &source["payload"];
            let index = payload.get("methodIndex").and_then(Value::as_u64).unwrap_or(0);
            let empty = json!({});
            let inputs = payload.get("inputs").filter(|v| v.is_object()).unwrap_or(&empty);
            match index {
                0 => Err(Error::http(400, "手机号注册请在「手机号注册」方式里按表单填写（图形验证码 + 短信验证码）")),
                1 => {
                    let phone = text_field(inputs, &["phone", "phoneNumber", "mobile"]);
                    let password = text_field(inputs, &["password", "passwd", "pwd"]);
                    login::password_login(&phone, &password, &explicit_name)
                }
                _ => from_text(&raw_credential_text(inputs), &explicit_name),
            }
        }
        Some("file_text") => {
            let raw = source["content"].as_str().unwrap_or("");
            from_text(raw, &explicit_name)
        }
        Some("file_base64") => {
            use base64::Engine;
            let text = source["content"].as_str().unwrap_or("");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text.trim())
                .map_err(|_| Error::http(400, "凭据文件不是有效的 base64"))?;
            let raw = String::from_utf8(bytes)
                .map_err(|_| Error::http(400, "凭据文件不是 UTF-8 文本"))?;
            from_text(&raw, &explicit_name)
        }
        Some("desktop") => Err(Error::http(
            400,
            "Havos 不支持桌面端本地凭据导入，请用账号密码登录或导入凭据",
        )),
        _ => Err(Error::http(400, "请提供凭据文本或文件")),
    }
}
