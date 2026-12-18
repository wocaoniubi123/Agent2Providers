//! Havos HTTP JSON 封装。

use agent2api_wasm_sdk::{http, json, Error, Result, Value};

use crate::endpoints;

pub fn request(method: &str, path: &str, token: Option<&str>, body: Option<&Value>) -> Result<Value> {
    let url = format!("{}{}", endpoints::BASE, path);
    let mut headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "origin": endpoints::BASE,
        "referer": format!("{}/", endpoints::BASE),
    });
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        headers["authorization"] = json!(format!("Bearer {token}"));
    }
    if body.is_some() {
        headers["content-type"] = json!("application/json");
    }
    let response = http::open_timeout(method, &url, headers, body, 20_000u64)
        .map_err(|e| Error::http(502, format!("Havos 请求失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024).unwrap_or_default();
    let payload: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        let message = payload["message"].as_str()
            .or_else(|| payload["error"].as_str())
            .or_else(|| payload["msg"].as_str())
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Havos 接口返回 HTTP {status}"));
        let mapped = match status {
            401 => 401,
            403 => 403,
            429 => 429,
            _ => 502,
        };
        let mut error = Error::http(mapped, message).with_code("havos_http_error");
        if status == 429 || status == 402 {
            error = Error::http(mapped, "Havos 积分或请求额度不足").with_code("havos_quota_limited");
        }
        return Err(error);
    }
    Ok(payload)
}

pub fn post(path: &str, token: Option<&str>, body: &Value) -> Result<Value> {
    request("POST", path, token, Some(body))
}

pub fn get(path: &str, token: Option<&str>) -> Result<Value> {
    request("GET", path, token, None)
}

/// 取响应里的 accessToken/refreshToken（顶层或 data 里）；user 对象同理。
pub fn token_pair(payload: &Value) -> Result<(String, String, Value)> {
    let root = if payload.get("accessToken").is_some() || payload.get("access_token").is_some()
        || payload.get("data").is_some()
    {
        if payload.get("accessToken").is_none() && payload.get("access_token").is_none() {
            &payload["data"]
        } else {
            payload
        }
    } else {
        payload
    };
    let access = root["accessToken"].as_str()
        .or_else(|| root["access_token"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if access.is_empty() {
        let message = payload["message"].as_str()
            .or_else(|| root["message"].as_str())
            .unwrap_or("Havos 登录响应没有 accessToken");
        return Err(Error::http(502, message.to_string()).with_code("havos_login_failed"));
    }
    let refresh = root["refreshToken"].as_str()
        .or_else(|| root["refresh_token"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let user = root.get("user").cloned().unwrap_or(Value::Null);
    Ok((access, refresh, user))
}
