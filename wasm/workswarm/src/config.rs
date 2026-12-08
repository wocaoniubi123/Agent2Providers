use agent2api_wasm_sdk::{http, Value};

use crate::{endpoints, headers};

/// 上游 `/v1/config` 下发的接入参数；拉不到就沿用写死的默认值。
#[derive(Clone, Debug, Default)]
pub struct RemoteConfig {
    pub base_url: Option<String>,
    pub models_path: Option<String>,
    pub quota_path: Option<String>,
    pub invoke_path: Option<String>,
    pub client_id: Option<String>,
    pub exchange_url: Option<String>,
    pub callback_url: Option<String>,
    pub claim_url: Option<String>,
    pub scope: Option<String>,
}

fn pick(root: &Value, key: &str) -> Option<String> {
    root[key]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

pub fn fetch(_token: &str) -> Option<RemoteConfig> {
    let url = format!("{}{}", endpoints::BASE_URL, endpoints::CONFIG_PATH);
    let mut response = http::open_timeout(
        "GET",
        &url,
        headers::config(),
        None,
        endpoints::CONFIG_TIMEOUT_MS,
    )
    .ok()?;
    if !(200..300).contains(&response.status) {
        return None;
    }
    let bytes = response.bytes(256 * 1024).ok()?;
    let payload: Value = serde_json::from_slice(&bytes).ok()?;
    // 上游把参数包在版本号下面（`v1.0`），也兼容平铺的老格式。
    let root = match payload.get("v1.0") {
        Some(value) if value.is_object() => value,
        _ => &payload,
    };
    let login = &root["huaweiaccount_login"];
    let gateway = &root["gateway"];
    let nested = |key: &str| pick(login, key).or_else(|| pick(root, key));
    let gate = |key: &str| pick(gateway, key).or_else(|| pick(root, key));
    Some(RemoteConfig {
        base_url: gate("base_url"),
        models_path: gate("models_path"),
        quota_path: gate("quota_path"),
        invoke_path: gate("invoke_path"),
        client_id: pick(login, "client_id"),
        exchange_url: nested("exchange_url"),
        callback_url: nested("callback_url"),
        claim_url: nested("claim_url"),
        scope: nested("scope"),
    })
}
