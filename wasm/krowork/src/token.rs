//! ID 令牌的生命周期。
//!
//! KroWork 的 `id_token` 是 Keycloak 签的，只有 **30 分钟**。续期靠
//! `refresh_token`，而那个会**轮转** —— 用一次旧的就作废，所以每次刷新成功
//! 都必须立刻写回账号，否则下一次续期必然失败。
//!
//! 会话型 refresh_token（登录时没带 `offline_access`）在上游会回
//! `Session doesn't have required client`，那种账号只能重新登录；
//! 本插件的登录流程固定带 `offline_access`，新登录的账号都能续。

use crate::endpoints::{self, ORIGIN_AUTH};
use crate::network::{self, Body};
use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use sha2::{Digest, Sha256};

/// 提前多久续期。30 分钟的令牌留 3 分钟余量，够一次请求跑完。
const REFRESH_LEAD: i64 = 180_000;

pub struct Credential {
    pub id_token: String,
    pub user_id: String,
    pub device_id: String,
}

/// 从账号凭据里读三样东西，不碰网络。
pub fn peek(secret: &Value) -> Result<Credential> {
    let id_token = secret["idToken"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::http(401, "账号里没有 ID 令牌，请重新登录"))?
        .to_string();
    let user_id = secret["userId"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| crate::jwt::subject(&id_token));
    if user_id.is_empty() {
        return Err(Error::http(401, "账号里没有用户标识，请重新登录"));
    }
    // 设备号在上游不校验值，只要求稳定。老账号没存过就按用户标识派生一个固定值。
    let device_id = secret["deviceId"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{:x}", Sha256::digest(user_id.as_bytes())));
    Ok(Credential { id_token, user_id, device_id })
}

fn expiry_of(secret: &Value, id_token: &str) -> Option<i64> {
    secret["expiresAt"]
        .as_i64()
        .filter(|value| *value > 0)
        .or_else(|| crate::jwt::expires_at(id_token))
}

/// 是否该续期了。
pub fn expiring(secret: &Value, lead: i64) -> bool {
    let Ok(credential) = peek(secret) else {
        return false;
    };
    expiry_of(secret, &credential.id_token)
        .is_some_and(|at| at <= sdk::now().saturating_add(lead))
}

/// 拿一个现在就能用的 ID 令牌；快过期就先续。
///
/// 续期失败但手上的令牌还没过期时，照旧用它 —— 一次续期抖动不该把账号判定成坏的。
pub fn ensure(record: &Value) -> Result<String> {
    let secret = &record["secret"];
    let credential = peek(secret)?;
    let expires = expiry_of(secret, &credential.id_token);
    let now = sdk::now();
    if expires.is_none_or(|at| at - now > REFRESH_LEAD) {
        return Ok(credential.id_token);
    }
    match refresh(record) {
        Ok(next) => Ok(next),
        Err(error) if expires.is_some_and(|at| at > now) => {
            let _ = error;
            Ok(credential.id_token)
        }
        Err(error) => Err(error),
    }
}

/// 强制续期一次，写回账号，返回新的 ID 令牌。
pub fn refresh(record: &Value) -> Result<String> {
    if sdk::account_disabled(record) {
        return Err(Error::http(401, "账号已停用，无法续期"));
    }
    // 同一账号并发刷新会互相作废对方的 refresh_token，先加锁串行。
    let _lock = sdk::AccountLock::acquire()?;
    let latest = sdk::account()?;
    let base = latest["secret"].clone();
    let refresh_token = base["refreshToken"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            Error::http(401, "账号没有续期凭据，请重新用手机号登录")
                .with_code("refresh_unavailable")
        })?
        .to_string();

    let page = network::page(
        "POST",
        &format!("{ORIGIN_AUTH}{}", endpoints::token_path()),
        json!({ "Accept": "application/json" }),
        Some(Body::Form(vec![
            ("grant_type", "refresh_token".to_string()),
            ("client_id", endpoints::CLIENT_ID.to_string()),
            ("refresh_token", refresh_token.clone()),
        ])),
    )?;
    let value: Value = serde_json::from_str(&page.body).unwrap_or(Value::Null);
    if page.status != 200 {
        let reason = value["error_description"]
            .as_str()
            .or_else(|| value["error"].as_str())
            .unwrap_or("续期被拒");
        // invalid_grant 说明 refresh_token 已经被人用掉了（轮转过但没写回）或过期了。
        let code = if value["error"].as_str() == Some("invalid_grant") {
            "refresh_unavailable"
        } else {
            "refresh_failed"
        };
        return Err(Error::http(
            if page.status == 400 || page.status == 401 { 401 } else { 502 },
            format!("KroWork 续期失败：{reason}"),
        )
        .with_code(code));
    }
    let id_token = value["id_token"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::http(502, "续期成功但没返回 ID 令牌"))?
        .to_string();
    // refresh_token 会轮转：不写回下一次就续不动。上游偶尔不回新的，那就沿用旧的。
    let next_refresh = value["refresh_token"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .unwrap_or(refresh_token);
    let expires_at = crate::jwt::expires_at(&id_token).unwrap_or_else(|| {
        let lifetime = value["expires_in"].as_i64().unwrap_or(1800);
        sdk::now().saturating_add(lifetime.saturating_mul(1000))
    });

    let mut updated = base.clone();
    updated["idToken"] = json!(id_token);
    updated["refreshToken"] = json!(next_refresh);
    updated["expiresAt"] = json!(expires_at);
    let saved = sdk::host(
        "account.update",
        json!({
            "expect": base,
            "secret": updated,
            "public": crate::view_of(&updated),
        }),
    )?;
    if saved["updated"] != true {
        return Err(Error::http(409, "账号在续期途中被改动，新凭据未写回"));
    }
    Ok(id_token)
}
