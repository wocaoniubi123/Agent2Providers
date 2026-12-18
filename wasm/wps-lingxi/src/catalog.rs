//! models.list / models.refresh：缓存优先，刷新走 plans 接口。

use agent2api_wasm_sdk::{self as sdk, http, json, Result, Value};

use crate::{credentials, endpoints, models};

fn fallback() -> Value {
    json!({ "models": [], "meta": { "remote": false, "refreshed_at": 0 } })
}

pub fn list(_params: &Value) -> Result<Value> {
    let cached = sdk::catalog::cached()?;
    if cached["models"].as_array().is_some_and(|rows| !rows.is_empty()) {
        return Ok(cached);
    }
    Ok(fallback())
}

pub fn refresh(_params: &Value) -> Result<Value> {
    let credentials = credentials::current()?;
    let url = format!("{}{}", endpoints::BASE, endpoints::PLANS_PATH);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let response = http::open_timeout("GET", &url, headers, None, 20_000u64)
        .map_err(|e| agent2api_wasm_sdk::Error::http(502, format!("WPS 灵犀模型目录请求失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024)
        .map_err(|e| agent2api_wasm_sdk::Error::http(502, format!("WPS 灵犀模型目录读取失败：{}", e.message)))?;
    if status != 200 {
        return Err(agent2api_wasm_sdk::Error::http(502, format!("WPS 灵犀模型目录返回 HTTP {status}")));
    }
    let payload: Value = serde_json::from_slice(&bytes)
        .map_err(|_| agent2api_wasm_sdk::Error::http(502, "WPS 灵犀模型目录不是有效 JSON"))?;
    let models = models::parse(&payload)?;
    Ok(sdk::catalog::refreshed(models))
}
