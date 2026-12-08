use agent2api_wasm_sdk::{json, Error, Result, Value};
use base64::Engine;

fn segment(token: &str, index: usize) -> Option<&str> {
    token.split('.').nth(index)
}

pub fn is_jwt(token: &str) -> bool {
    token.starts_with("eyJ")
}

pub fn claims(token: &str) -> Result<Value> {
    let payload = segment(token, 1).ok_or_else(|| Error::new("id_token 格式无效"))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|_| Error::new("id_token 格式无效"))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::new("id_token 格式无效"))
}

pub fn openid(token: &str) -> Option<String> {
    let value = claims(token).ok()?;
    value["openid"]
        .as_str()
        .or_else(|| value["sub"].as_str())
        .map(str::to_string)
}

pub fn display_name(token: &str) -> Option<String> {
    let value = claims(token).ok()?;
    value["display_name"]
        .as_str()
        .or_else(|| value["nickname"].as_str())
        .map(str::to_string)
}

pub fn expires_at(token: &str) -> Option<i64> {
    let value = claims(token).ok()?;
    let exp = value["exp"].as_i64()?;
    Some(exp.saturating_mul(1000))
}

/// 从 id_token 提取账号身份，缺 openid 视为不可识别。
pub fn identity(token: &str) -> Result<Value> {
    let claims = claims(token)?;
    let openid = claims["openid"]
        .as_str()
        .or_else(|| claims["sub"].as_str())
        .ok_or_else(|| Error::coded("id_token 缺少 openid，无法识别账号", "login_required"))?;
    let name = claims["display_name"]
        .as_str()
        .or_else(|| claims["nickname"].as_str())
        .unwrap_or("");
    Ok(json!({ "id": openid, "name": name }))
}
