//! 账号目录昵称：GET https://account.wps.cn/passport/api/switch_users。
//! 只带 wps_sid + uid 两个 cookie 就能调（纯 HTTP 可用）。

use agent2api_wasm_sdk::{http, json, Value};

pub fn nickname(sid: &str, uid: &str) -> Option<String> {
    let url = "https://account.wps.cn/passport/api/switch_users";
    let mut cookie = format!("wps_sid={sid}");
    if !uid.is_empty() {
        cookie.push_str(&format!("; uid={uid}"));
    }
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36",
        "cookie": cookie,
    });
    let response = http::open_timeout("GET", url, headers, None, 15_000u64).ok()?;
    if response.status != 200 {
        return None;
    }
    let bytes = response.bytes(1024 * 1024).ok()?;
    let payload: Value = serde_json::from_slice(&bytes).ok()?;
    let users = payload["data"]["users"].as_array()?;
    let mut fallback: Option<String> = None;
    for user in users {
        let id = user["userid"]
            .as_str()
            .map(str::to_string)
            .or_else(|| user["userid"].as_i64().map(|value| value.to_string()))
            .unwrap_or_default();
        let name = user["nickname"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        if !uid.is_empty() && id == uid {
            return Some(name);
        }
        if user["is_current"].as_bool() == Some(true) {
            fallback = Some(name);
        }
    }
    fallback
}
