use agent2api_wasm_sdk::{host, http, json, now, state, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::{config, endpoints, headers};

const SCHEMA: u32 = 1;
const TTL_MS: i64 = 600_000;
const POLL_MS: i64 = 2000;
const INSTRUCTIONS: &str = "在浏览器完成华为账号授权后自动添加账号；远程面板可粘贴授权后的回调地址。";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64(text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim_end_matches('=');
    let pad = (4 - trimmed.len() % 4) % 4;
    let padded = format!("{}{}", trimmed, "=".repeat(pad));
    base64::engine::general_purpose::URL_SAFE
        .decode(&padded)
        .ok()
        .or_else(|| base64::engine::general_purpose::STANDARD.decode(&padded).ok())
}

fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let value = host("random.bytes", json!({ "length": len }))?;
    let text = value
        .as_str()
        .map(str::to_string)
        .or_else(|| value["bytes"].as_str().map(str::to_string))
        .ok_or_else(|| Error {
            status: Some(503),
            ..Error::new("主程序随机数据无效")
        })?;
    let bytes = decode_b64(&text).ok_or_else(|| Error {
        status: Some(503),
        ..Error::new("主程序随机数据无效")
    })?;
    if bytes.len() != len {
        return Err(Error {
            status: Some(503),
            ..Error::new("主程序随机数据长度无效")
        });
    }
    Ok(bytes)
}

fn hex16(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes.iter().take(16) {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// 授权 state 的后半段：上游按 `jiuwen-account-kit-claim:<claim>` 做 SHA-256 取前 16 字节。
const CLAIM_PREFIX: &str = "jiuwen-account-kit-claim:";

fn sha256_hex16(text: &str) -> String {
    let digest = Sha256::digest(format!("{CLAIM_PREFIX}{text}").as_bytes());
    hex16(&digest)
}

/// 只转义会破坏查询串的字符，其余按原样拼接。
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn bad_input(message: &str, status: u16) -> Error {
    Error {
        status: Some(status),
        ..Error::new(message)
    }
}

/// 登录方式清单：网页授权（PKCE）与粘贴 refresh_token 两种。
pub fn methods(_locale: &str) -> Value {
    json!({
        "methods": [
            {
                "type": "oauth",
                "methodIndex": 1,
                "label": "华为账号网页登录",
                "instructions": "在浏览器完成华为账号授权后自动添加账号（插件轮询认领授权结果，与桌面端远程登录同一机制）；远程访问面板时，可粘贴授权后的回调地址。",
                "browserMode": "choice",
                "manualCallback": true,
                "callbackInput": "url",
                "validatesCallback": true,
                "prompts": [
                    { "key": "name", "label": "备注名", "type": "text", "optional": true }
                ]
            },
            {
                "type": "api",
                "methodIndex": 0,
                "label": "粘贴 refresh_token",
                "instructions": "先在 WorkSwarm 桌面端登录华为账号，再运行配套的 extract-workswarm-token.ps1 提取 refresh_token（自动复制到剪贴板），粘贴到这里。插件会自动换取并续期 id_token，无需重复导入。",
                "prompts": [
                    { "key": "refreshToken", "label": "refresh_token", "type": "text", "secret": true }
                ]
            },
            {
                "type": "api",
                "methodIndex": 2,
                "label": "导入凭据文件",
                "instructions": "选择或粘贴 WorkSwarm 凭据文件即可导入账号：整份 JSON 或一段 refresh_token 文本都认，插件会用它在本地换取并自动续期 id_token。",
                "prompts": [
                    { "key": "credentialJson", "label": "凭据 JSON", "type": "text", "secret": true },
                    { "key": "name", "label": "备注名", "type": "text", "optional": true }
                ]
            }
        ]
    })
}

fn gateway() -> Value {
    let remote = config::fetch("").unwrap_or_default();
    json!({
        "baseUrl": remote.base_url.unwrap_or_else(|| endpoints::BASE_URL.to_string()),
        "modelsPath": remote.models_path.unwrap_or_else(|| endpoints::MODELS_PATH.to_string()),
        "quotaPath": remote.quota_path.unwrap_or_else(|| endpoints::QUOTA_PATH.to_string()),
        "invokePath": remote.invoke_path.unwrap_or_else(|| endpoints::INVOKE_PATH.to_string()),
        "clientId": remote.client_id.unwrap_or_else(|| endpoints::CLIENT_ID.to_string()),
        "exchangeUrl": remote.exchange_url.unwrap_or_else(|| endpoints::EXCHANGE_URL.to_string()),
        "callbackUrl": remote.callback_url.unwrap_or_else(|| endpoints::CALLBACK_URL.to_string())
    })
}

pub fn start(params: &Value) -> Result<Value> {
    let flow = params["flow"].as_str().unwrap_or("").to_string();
    if flow.is_empty() {
        return Err(bad_input("主程序未提供有效登录流程", 503));
    }
    let locale = params["payload"]["locale"]
        .as_str()
        .or_else(|| params["locale"].as_str())
        .unwrap_or("zh-CN")
        .to_string();
    let name = params["payload"]["inputs"]["name"].as_str().unwrap_or("").to_string();
    let gateway = gateway();
    let snapshot = state::get(state::Scope::Login, endpoints::OAUTH_FLOW, SCHEMA)?;
    if snapshot.value.is_object() {
        return Err(bad_input("已有进行中的登录，请先完成或取消", 409));
    }
    let verifier = b64(&random_bytes(32)?);
    let claim_token = b64(&random_bytes(32)?);
    let nonce = b64(&random_bytes(24)?);
    let suffix = sha256_hex16(&claim_token);
    let oauth_state = format!("{nonce}.{suffix}");
    let challenge = b64(&Sha256::digest(verifier.as_bytes()));
    let scope = endpoints::SCOPE;
    let callback = gateway["callbackUrl"].as_str().unwrap_or(endpoints::CALLBACK_URL);
    let client_id = gateway["clientId"].as_str().unwrap_or(endpoints::CLIENT_ID);
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256&access_type=offline",
        endpoints::AUTHORIZE_URL,
        client_id,
        encode(callback),
        encode(scope),
        oauth_state,
        challenge
    );
    let stored = json!({
        "flow": flow,
        "phase": "pending",
        "created_at": now(),
        "state": oauth_state,
        "verifier": verifier,
        "claim_token": claim_token,
        "gateway": gateway,
        "name": name,
        "locale": locale
    });
    state::compare_exchange(
        state::Scope::Login,
        endpoints::OAUTH_FLOW,
        SCHEMA,
        snapshot.revision,
        stored,
        TTL_MS,
    )?;
    Ok(json!({
        "flow": flow,
        "url": url,
        "poll_interval_ms": POLL_MS,
        "instructions": INSTRUCTIONS,
        "external_browser": false,
        "allowed_hosts": [],
        "login_ui": {
            "browserMode": "choice",
            "manualCallback": true,
            "captureCallback": false,
            "cookieCapture": Value::Null,
            "callbackInput": "url",
            "loopbackTargets": []
        }
    }))
}

fn expired() -> Value {
    json!({ "state": "failed", "message": "登录已过期或取消，请重新发起" })
}

fn clear(revision: u64) -> Result<()> {
    state::compare_exchange(
        state::Scope::Login,
        endpoints::OAUTH_FLOW,
        SCHEMA,
        revision,
        Value::Null,
        1000,
    )?;
    Ok(())
}

/// 用 claim_token 认领授权结果；网关侧没有结果时维持 pending。
pub fn poll(params: &Value) -> Result<Value> {
    let flow = params["flow"].as_str().unwrap_or("");
    if flow.is_empty() {
        return Err(bad_input("主程序未提供有效登录流程", 503));
    }
    let snapshot = state::get(state::Scope::Login, endpoints::OAUTH_FLOW, SCHEMA)?;
    let value = snapshot.value.clone();
    if !value.is_object() || value["phase"].as_str() != Some("pending") {
        clear(snapshot.revision)?;
        return Ok(expired());
    }
    let created = value["created_at"].as_i64().unwrap_or(0);
    if created <= 0 || now() - created > TTL_MS {
        clear(snapshot.revision)?;
        return Ok(expired());
    }
    let oauth_state = value["state"].as_str().unwrap_or("");
    let claim_token = value["claim_token"].as_str().unwrap_or("");
    if oauth_state.is_empty() || claim_token.is_empty() {
        clear(snapshot.revision)?;
        return Ok(expired());
    }
    let claim_url = value["gateway"]["baseUrl"]
        .as_str()
        .map(|base| format!("{base}/account-kit/claim"))
        .unwrap_or_else(|| endpoints::CLAIM_URL.to_string());
    let body = format!(
        "state={}&claim_token={}",
        encode(oauth_state),
        encode(claim_token)
    );
    let mut response = http::open_raw_timeout(
        "POST",
        &claim_url,
        headers::form(),
        Some(body.as_bytes()),
        endpoints::TOKEN_TIMEOUT_MS,
    )?;
    if !(200..300).contains(&response.status) {
        return Ok(json!({ "state": "pending" }));
    }
    let payload = response.bytes(1024 * 1024)?;
    let text = String::from_utf8_lossy(&payload).to_string();
    if let Ok(claimed) = serde_json::from_str::<Value>(&text) {
        if let Some(code) = claimed["code"].as_str() {
            if !code.is_empty() {
                return redeem(code, &value, snapshot.revision);
            }
        }
    }
    Ok(json!({ "state": "pending" }))
}

/// 用授权码换 id_token 并组装账号；网页轮询与回调提交共用这一段。
fn redeem(code: &str, value: &Value, revision: u64) -> Result<Value> {
    let attempt = b64(&random_bytes(16)?);
    let exchanging = json!({
        "flow": value["flow"].clone(),
        "phase": "exchanging",
        "attempt": attempt,
        "created_at": value["created_at"].clone(),
        "name": value["name"].clone(),
        "locale": value["locale"].clone()
    });
    state::compare_exchange(
        state::Scope::Login,
        endpoints::OAUTH_FLOW,
        SCHEMA,
        revision,
        exchanging,
        TTL_MS,
    )?;
    let exchange_url = value["gateway"]["exchangeUrl"]
        .as_str()
        .unwrap_or(endpoints::EXCHANGE_URL);
    let callback_url = value["gateway"]["callbackUrl"]
        .as_str()
        .unwrap_or(endpoints::CALLBACK_URL);
    let client_id = value["gateway"]["clientId"]
        .as_str()
        .unwrap_or(endpoints::CLIENT_ID);
    let verifier = value["verifier"].as_str().unwrap_or("");
    let body = format!(
        "grant_type=authorization_code&code={}&code_verifier={}&redirect_uri={}&client_id={}",
        encode(code),
        encode(verifier),
        encode(callback_url),
        client_id
    );
    let mut response = http::open_raw_timeout(
        "POST",
        exchange_url,
        headers::form(),
        Some(body.as_bytes()),
        endpoints::TOKEN_TIMEOUT_MS,
    )?;
    let mut id_token = String::new();
    let mut refresh: Option<String> = None;
    if (200..300).contains(&response.status) {
        let payload = response.bytes(1024 * 1024)?;
        if let Ok(granted) = serde_json::from_slice::<Value>(&payload) {
            if let Some(token) = granted["id_token"].as_str() {
                id_token = token.to_string();
            }
            refresh = granted["refresh_token"].as_str().map(str::to_string);
        }
    }
    let latest = state::get(state::Scope::Login, endpoints::OAUTH_FLOW, SCHEMA)?;
    if latest.value["attempt"].as_str() != Some(attempt.as_str()) {
        return Err(bad_input("登录已取消或过期，未保存迟到的账号", 409));
    }
    if id_token.is_empty() {
        clear(latest.revision)?;
        return Ok(json!({ "state": "failed", "message": "授权失败，请重新发起" }));
    }
    let mut credential = crate::credentials::Credential::from_secret(&Value::Null);
    credential.id_token = id_token;
    // 上游没给 refresh_token 时不能静默存空，否则后面续期必然失败。
    credential.refresh_token = match refresh {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => {
            return Err(Error {
                status: Some(502),
                ..Error::new(format!(
                    "WorkSwarm 授权成功但上游没返回 refresh_token（id_token 长度 {}），请重新登录",
                    credential.id_token.chars().count()
                ))
            });
        }
    };
    credential.base_url = value["gateway"]["baseUrl"].as_str().unwrap_or(endpoints::BASE_URL).to_string();
    credential.models_path = value["gateway"]["modelsPath"].as_str().unwrap_or(endpoints::MODELS_PATH).to_string();
    credential.quota_path = value["gateway"]["quotaPath"].as_str().unwrap_or(endpoints::QUOTA_PATH).to_string();
    credential.invoke_path = value["gateway"]["invokePath"].as_str().unwrap_or(endpoints::INVOKE_PATH).to_string();
    credential.client_id = client_id.to_string();
    credential.exchange_url = exchange_url.to_string();
    credential.callback_url = callback_url.to_string();
    credential.refreshed_at = now();
    let token_for_claims = credential.id_token.clone();
    credential.adopt_identity(&token_for_claims)?;
    let account = json!({
        "desktop": false,
        "identity": format!("workswarm-{}", credential.user_id),
        "secret": credential.to_secret(),
        "public": credential.public()
    });
    clear(latest.revision)?;
    Ok(json!({ "state": "done", "account": account }))
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split('?').nth(1)?;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let name = parts.next()?;
        if name != key {
            continue;
        }
        let raw = parts.next().unwrap_or("");
        let decoded = url_decode(raw);
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    None
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn callback(params: &Value) -> Result<Value> {
    let flow = params["flow"].as_str().unwrap_or("");
    if flow.is_empty() {
        return Err(bad_input("主程序未提供有效登录流程", 503));
    }
    let submitted = params["url"]
        .as_str()
        .or_else(|| params["callback"].as_str())
        .unwrap_or("")
        .to_string();
    let snapshot = state::get(state::Scope::Login, endpoints::OAUTH_FLOW, SCHEMA)?;
    let value = snapshot.value.clone();
    if !value.is_object() {
        return Ok(json!({ "state": "failed", "message": "登录已过期或取消，请重新发起" }));
    }
    let expected = value["state"].as_str().unwrap_or("");
    let returned = query_param(&submitted, "state").unwrap_or_default();
    if !returned.is_empty() && returned != expected {
        return Ok(json!({
            "state": "pending",
            "hint": "回调与本次授权不匹配",
            "retryable": true
        }));
    }
    if let Some(error) = query_param(&submitted, "error") {
        let _ = error;
        clear(snapshot.revision)?;
        return Ok(json!({ "state": "failed", "message": "已取消华为账号授权" }));
    }
    let code = match query_param(&submitted, "code") {
        Some(code) if !code.is_empty() => code,
        _ => return Err(bad_input("登录请求无效或已过期，请重新发起", 400)),
    };
    redeem(&code, &value, snapshot.revision)
}

pub fn cancel(params: &Value) -> Result<Value> {
    let flow = params["flow"].as_str().unwrap_or("");
    if flow.is_empty() {
        return Err(bad_input("主程序未提供有效登录流程", 503));
    }
    let snapshot = state::get(state::Scope::Login, endpoints::OAUTH_FLOW, SCHEMA)?;
    clear(snapshot.revision)?;
    Ok(Value::Null)
}
