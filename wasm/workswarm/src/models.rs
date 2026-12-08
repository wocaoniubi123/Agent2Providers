use agent2api_wasm_sdk::{catalog, http, json, Error, Result, Value};

use crate::{credentials, headers, metadata, session};

fn shape(entry: &Value) -> Value {
    let id = entry["id"]
        .as_str()
        .or_else(|| entry["model_name"].as_str())
        .unwrap_or("")
        .to_string();
    let name = entry["display_name"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| id.clone());
    json!({
        "id": id,
        "name": name,
        "context_length": 128000,
        "supportsToolCall": true,
        "supportsReasoning": true,
        "supportsImages": false
    })
}

/// 账号刚落地时顺带预热模型目录；只发请求不读正文，失败不影响主流程。
pub fn warm(credential: &crate::credentials::Credential) {
    if let Ok(response) = http::open_timeout(
        "GET",
        &credential.models_url(),
        headers::api(&credential.id_token),
        None,
        crate::endpoints::REQUEST_TIMEOUT_MS,
    ) {
        // 交给 Drop 关闭连接，与上游行为保持一致。
        drop(response);
    }
}

pub fn list(_params: &Value) -> Result<Value> {    let cached = catalog::cached().unwrap_or(json!({ "models": [] }));
    let models = match cached["models"].as_array() {
        Some(items) if !items.is_empty() => Value::Array(items.clone()),
        _ => metadata::default_models(),
    };
    let meta = match cached["meta"].as_object() {
        Some(_) => cached["meta"].clone(),
        None => json!({ "remote": false, "refreshed_at": 0 }),
    };
    Ok(json!({ "models": models, "meta": meta }))
}

pub fn refresh(_params: &Value) -> Result<Value> {
    let credential = session::ensure(false)?;
    let mut response = http::open_timeout(
        "GET",
        &credential.models_url(),
        headers::api(&credential.id_token),
        None,
        crate::endpoints::REQUEST_TIMEOUT_MS,
    )?;
    let status = response.status;
    let bytes = response.bytes(4 * 1024 * 1024)?;
    if !(200..300).contains(&status) {
        return Ok(catalog::failed(&format!("WorkSwarm 模型目录返回 HTTP {status}")));
    }
    let payload: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(_) => return Ok(catalog::failed("WorkSwarm 模型目录为空")),
    };
    let entries = payload["data"]
        .as_array()
        .or_else(|| payload["models"].as_array())
        .or_else(|| payload.as_array())
        .cloned()
        .unwrap_or_default();
    let models: Vec<Value> = entries
        .iter()
        .map(shape)
        .filter(|model| model["id"].as_str().map(|id| !id.is_empty()).unwrap_or(false))
        .collect();
    if models.is_empty() {
        return Ok(catalog::failed("WorkSwarm 模型目录为空"));
    }
    Ok(catalog::refreshed(models))
}
