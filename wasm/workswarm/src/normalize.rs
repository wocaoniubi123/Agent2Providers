use agent2api_wasm_sdk::{json, now, Error, Result, Value};

use crate::{config, credentials::Credential, endpoints, session};

const MIN_LEN: usize = 16;
const MAX_LEN: usize = 8192;

fn bad(message: &str) -> Error {
    Error {
        status: Some(400),
        ..Error::new(message)
    }
}

/// 去掉粘贴时带进来的前缀、引号和空白。
fn clean_token(text: &str) -> String {
    let mut value = text.trim();
    for prefix in [
        "refresh_token=",
        "refresh_token:",
        "refresh_token：",
        "refreshToken=",
        "refreshToken:",
        "refreshToken：",
        "refresh-token=",
        "Bearer ",
        "bearer ",
    ] {
        if let Some(rest) = value.strip_prefix(prefix) {
            value = rest.trim();
        }
    }
    value
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches('`')
        .trim()
        .to_string()
}

/// 从凭据文件内容里取 refresh_token：整份 JSON 或直接一段令牌文本都认。
fn token_from_text(content: &str) -> Option<String> {
    let content = content.trim().trim_start_matches('\u{feff}').trim();
    if content.is_empty() {
        return None;
    }
    if content.starts_with('{') {
        if let Ok(value) = serde_json::from_str::<Value>(content) {
            let candidates = [
                &value["secret"]["refreshToken"],
                &value["secret"]["refresh_token"],
                &value["refreshToken"],
                &value["refresh_token"],
                &value["data"]["refreshToken"],
                &value["data"]["refresh_token"],
                &value["credentials"]["refresh_token"],
            ];
            for item in candidates {
                if let Some(text) = item.as_str().map(str::trim).filter(|text| !text.is_empty()) {
                    let cleaned = clean_token(text);
                    if !cleaned.is_empty() {
                        return Some(cleaned);
                    }
                }
            }
            return None;
        }
    }
    let cleaned = clean_token(content);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// 账号表单提交：`source.payload` 里取 refresh_token，换 id_token 后返回账号对象。
pub fn run(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let payload = &source["payload"];
    let token = match source["kind"].as_str() {
        Some("manual") => {
            // 「导入凭据文件」这条走 credentialJson，可能是 JSON 也可能是一段裸令牌。
            if let Some(json) = payload["credentialJson"].as_str().filter(|text| !text.trim().is_empty()) {
                token_from_text(json).ok_or_else(|| bad("凭据里没有 refresh_token"))?
            } else {
                payload["refreshToken"]
                    .as_str()
                    .or_else(|| payload["refresh_token"].as_str())
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| bad("请粘贴 WorkSwarm 的 refresh_token"))?
            }
        }
        Some("file_text") => {
            let content = source["content"].as_str().unwrap_or("");
            token_from_text(content).ok_or_else(|| bad("凭据文件里没有 refresh_token"))?
        }
        _ => return Err(bad("请粘贴 WorkSwarm 桌面端的 refresh_token")),
    };
    if token.len() < MIN_LEN || token.len() > MAX_LEN {
        return Err(bad("refresh_token 长度异常，请确认复制完整"));
    }
    let remote = config::fetch("").unwrap_or_default();
    let exchange_url = remote.exchange_url.unwrap_or_else(|| endpoints::EXCHANGE_URL.to_string());
    let client_id = remote.client_id.unwrap_or_else(|| endpoints::CLIENT_ID.to_string());
    let body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        crate::login::encode(&token),
        crate::login::encode(&client_id)
    );
    let (id_token, rotated) = session::grant(&exchange_url, &body)?;
    let mut credential = Credential::from_secret(&Value::Null);
    credential.id_token = id_token;
    credential.refresh_token = rotated.unwrap_or_else(|| token.to_string());
    credential.base_url = remote.base_url.unwrap_or_else(|| endpoints::BASE_URL.to_string());
    credential.models_path = remote.models_path.unwrap_or_else(|| endpoints::MODELS_PATH.to_string());
    credential.quota_path = remote.quota_path.unwrap_or_else(|| endpoints::QUOTA_PATH.to_string());
    credential.invoke_path = remote.invoke_path.unwrap_or_else(|| endpoints::INVOKE_PATH.to_string());
    credential.client_id = client_id;
    credential.exchange_url = exchange_url;
    credential.callback_url = remote.callback_url.unwrap_or_else(|| endpoints::CALLBACK_URL.to_string());
    credential.refreshed_at = now();
    let claims_token = credential.id_token.clone();
    credential.adopt_identity(&claims_token)?;
    crate::models::warm(&credential);
    let mut public = credential.public();
    if let Some(name) = params["name"].as_str() {
        if !name.is_empty() {
            public["name"] = json!(name);
        }
    }
    Ok(json!({
        "desktop": false,
        "identity": format!("workswarm-{}", credential.user_id),
        "secret": credential.to_secret(),
        "public": public
    }))
}
