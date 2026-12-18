//! Havos 插件：账号密码登录 / 手机号注册 / 凭据导入、模型目录、OpenAI 兼容流式对话、积分余额。

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod account;
mod catalog;
mod chat;
mod checkin;
mod credentials;
mod endpoints;
mod login;
mod models;
mod net;
mod usage;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

sdk::export_provider!(handle);

fn metadata() -> Value {
    use sdk::error_rules::{attach, class};
    let meta = json!({
        "id": endpoints::PROVIDER,
        "label": "Havos",
        "order": 28,
        "capabilities": {
            "chat": true, "stateful": false, "refresh": true, "model_refresh": true,
            "usage": true, "checkin": true, "claims": false,
            "web_login": false,
            "sse_model_rewrite": false, "sse_strip_newline_chunks": false,
            "anonymous_default_session": false, "env_credentials": false,
            "system_proxy_when_unset": false, "refresh_uses_account": false,
            "supports_default_model": false
        },
        "login_methods": [],
        "checkin": {
            "description": "Havos 签到盲盒：每日抽一张卡并自动回收换积分",
            "daily": true,
            "modes": ["checkin"],
            "onboarding": false,
            "growth": false
        },
        "account_features": {
            "usage": true,
            "identifier": ["uid"],
            "expiry": ["expiresAt"],
            "long_lived": false
        }
    });
    attach(
        meta,
        vec![
            class("auth", &[401, 403], &["havos_auth"]),
            class("bad_request", &[400], &["havos_invalid_request"]),
        ],
        vec![],
    )
}

fn handle(method: &str, mut params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "provider.info" => Ok(metadata()),
        "ping" | "shutdown" => Ok(Value::Null),
        "account.normalize" => account::normalize(&params),
        "account.view" => account::view(&params["secret"]),
        "account.identity" => Ok(json!(account::identity(&params["secret"])?)),
        "token.ensure" => {
            let creds = credentials::current()?;
            Ok(json!(creds.access_token))
        }
        "token.refresh" => token_refresh(),
        "token.expiring" => Ok(json!(token_expiring(&params))),
        "models.list" => catalog::list(&params),
        "models.refresh" => catalog::refresh(&params),
        "usage.query" => usage::query(),
        "checkin.claim" => checkin::claim(),
        "conversation" | "chat" => {
            chat::forward(&mut params)?;
            Ok(Value::Null)
        }
        "login.start" => login::start(&params),
        "login.poll" => login::poll(&params),
        "login.cancel" => login::cancel(),
        "login.submit" => login::submit(&params),
        "login.interaction" => login::interaction(&params),
        "admin.action" => admin(&params),
        "refusal_markers" => Ok(json!({ "finishes": [], "markers": [] })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "reasoning_patch" => Ok(json!({
            "action": "skip",
            "reason": "Havos 上游是 OpenAI 兼容协议，reasoning_effort 与思考字段已原样透传，不改写请求体"
        })),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "images.capabilities" => Ok(json!({
            "generation": false, "editing": false, "reason": "Havos 插件当前只支持文本对话"
        })),
        "classify" => Ok(classify(&params)),
        "error.policy" => Ok(json!({ "action": "default" })),
        "is_error_response" => Ok(json!(params["status"].as_u64().unwrap_or(502) >= 400)),
        _ => Err(Error::unsupported()),
    }
}

fn admin(params: &Value) -> Result<Value> {
    match params["action"].as_str() {
        Some("auth.methods") => Ok(login::methods(
            params["payload"]["locale"].as_str().unwrap_or("zh-CN"),
        )),
        Some("login.submit") => login::submit(params),
        Some("login.interaction") => login::interaction(params),
        _ => Err(Error::unsupported()),
    }
}

fn classify(params: &Value) -> Value {
    let status = params["status"].as_u64().unwrap_or(502) as u16;
    let body = &params["body"];
    let message = body["message"].as_str()
        .or_else(|| body["error"]["message"].as_str())
        .or_else(|| body["error"].as_str())
        .unwrap_or("")
        .to_string();
    let message = if message.is_empty() {
        format!("Havos 上游请求失败（HTTP {status}）")
    } else {
        message
    };
    if status == 401 {
        return json!({ "kind": "token_expired", "message": message });
    }
    if matches!(status, 402 | 429) {
        return json!({ "kind": "quota_limited", "status": status, "message": message, "reset_at": null });
    }
    json!({ "kind": "fatal", "status": status, "message": message })
}

fn token_expiring(params: &Value) -> bool {
    let Ok(creds) = credentials::current() else { return false; };
    let Some(exp) = creds.expires_at() else { return false; };
    let lead = sdk::expiring_lead(params, 0);
    exp.saturating_sub(sdk::now()) <= lead
}

/// 用 refreshToken 换新 accessToken，并尽力写回当前账号的 secret。
fn token_refresh() -> Result<Value> {
    let record = sdk::account()?;
    let creds = credentials::current()?;
    if creds.refresh_token.is_empty() {
        return Err(Error::http(401, "Havos accessToken 已过期且没有 refreshToken，请重新登录或重新导入凭据")
            .with_code("havos_token_expired"));
    }
    let payload = net::post(
        endpoints::REFRESH_PATH,
        None,
        &json!({ "refreshToken": creds.refresh_token }),
    )?;
    let (access, refresh, _user) = net::token_pair(&payload)?;
    if access.is_empty() {
        return Err(Error::http(401, "Havos 刷新令牌未返回新的 accessToken，请重新登录"));
    }
    let refresh = if refresh.is_empty() { creds.refresh_token.clone() } else { refresh };
    let new_secret = json!({
        "accessToken": access,
        "refreshToken": refresh,
        "userId": creds.user_id,
        "phone": creds.phone,
        "name": creds.name,
    });
    let public = account::view(&new_secret).unwrap_or_else(|_| json!({}));
    let _ = sdk::host(
        "account.update",
        json!({
            "expect": record["secret"].clone(),
            "secret": new_secret,
            "public": public,
        }),
    );
    Ok(json!(access))
}
