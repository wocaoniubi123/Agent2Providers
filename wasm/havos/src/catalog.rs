//! models.list / models.refresh：缓存优先，刷新走 /api/llm/models。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::{credentials, endpoints, models, net};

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
    let creds = credentials::current()?;
    let payload = net::get(endpoints::MODELS_PATH, Some(&creds.access_token))?;
    let models = models::parse(&payload)?;
    Ok(sdk::catalog::refreshed(models))
}
