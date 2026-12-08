use agent2api_wasm_sdk::{http, json, now, AccountLock, Error, Result, Value};

use crate::{credentials::Credential, headers};

/// 默认提前量：id_token 到期前 5 分钟就续期，避免上游在对话中途判过期。
const DEFAULT_LEAD_MS: i64 = 5 * 60 * 1000;

fn login_required(message: &str) -> Error {
    Error {
        status: Some(401),
        ..Error::coded(message, "login_required")
    }
}

/// 表单换令牌的统一入口：refresh_token 续期与授权码登录共用同一套错误映射。
pub fn grant(url: &str, body: &str) -> Result<(String, Option<String>)> {
    let mut response = http::open_raw_timeout(
        "POST",
        url,
        headers::form(),
        Some(body.as_bytes()),
        crate::endpoints::TOKEN_TIMEOUT_MS,
    )?;
    if !(200..300).contains(&response.status) {
        let status = response.status;
        // 读掉正文标记连接结束，宿主据此不再补一次关闭。
        let payload = response.bytes(64 * 1024).unwrap_or_default();
        let body: Value = serde_json::from_slice(&payload).unwrap_or(Value::Null);
        // 上游明确说拒绝（带 error 字段）才判成要重新登录，否则当网关错误。
        let detail = body["error_description"]
            .as_str()
            .or_else(|| body["error"].as_str());
        let message = match detail {
            Some(detail) => format!("WorkSwarm 凭据交换失败（HTTP {status}）{detail}"),
            None => format!("WorkSwarm 凭据交换失败（HTTP {status}）"),
        };
        let out = if detail.is_some() { 401 } else { 502 };
        return Err(Error {
            status: Some(out),
            ..Error::coded(message, "login_required")
        });
    }
    let status = response.status;
    let bytes = response.bytes(1024 * 1024)?;
    let payload: Value = serde_json::from_slice(&bytes).map_err(|_| Error {
        status: Some(502),
        ..Error::coded("WorkSwarm 凭据交换返回了无效 JSON", "protocol_error")
    })?;
    if let Some(error) = payload["error"].as_str() {
        let description = payload["error_description"].as_str().unwrap_or(error);
        return Err(Error {
            status: Some(401),
            ..Error::coded(
                format!("WorkSwarm 凭据交换失败（HTTP {status}）{description}"),
                "login_required",
            )
        });
    }
    let id_token = match payload["id_token"].as_str() {
        Some(token) if !token.is_empty() => token.to_string(),
        _ => {
            let text = String::from_utf8_lossy(&bytes).to_string();
            return Err(Error {
                status: Some(502),
                ..Error::new(format!(
                    "WorkSwarm 交换接口未返回 id_token（HTTP {status}）{text}"
                ))
            });
        }
    };
    let refresh = payload["refresh_token"].as_str().map(str::to_string);
    Ok((id_token, refresh))
}

/// 用 refresh_token 换一组新的 id_token；上游同时可能轮换 refresh_token。
fn exchange(credential: &Credential) -> Result<(String, Option<String>)> {
    if credential.refresh_token.is_empty() {
        return Err(login_required("账号缺少 refresh_token，请重新导入"));
    }
    let body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        credential.refresh_token, credential.client_id
    );
    grant(&credential.exchange_url, &body)
}

/// 取一个可用凭证：未过期直接用，过期或强制刷新时交换并写回账号。
pub fn ensure(force: bool) -> Result<Credential> {
    let _lock = AccountLock::acquire()?;
    let (secret, mut credential) = crate::credentials::current()?;
    if credential.refresh_token.is_empty() {
        return Err(login_required("账号缺少 refresh_token，请重新导入"));
    }
    let fresh = credential.expires_at > 0
        && credential.expires_at - now() > DEFAULT_LEAD_MS
        && !credential.id_token.is_empty();
    if fresh && !force {
        return Ok(credential);
    }
    let (id_token, rotated) = exchange(&credential)?;
    credential.adopt_identity(&id_token)?;
    credential.id_token = id_token;
    if let Some(refresh) = rotated { credential.refresh_token = refresh; }
    credential.refreshed_at = now();
    agent2api_wasm_sdk::host(
        "account.update",
        json!({
            "expect": secret,
            "secret": credential.to_secret(),
            "public": credential.public()
        }),
    )?;
    Ok(credential)
}

/// 供宿主判断是否要提前维护：到期时间落在 lead 窗口内即返回 true。
pub fn expiring(min_lead_ms: i64) -> Result<bool> {
    let (_, credential) = crate::credentials::current()?;
    if credential.expires_at <= 0 || credential.refresh_token.is_empty() {
        return Ok(false);
    }
    let lead = DEFAULT_LEAD_MS.max(min_lead_ms.max(0));
    Ok(credential.expires_at - now() <= lead)
}
