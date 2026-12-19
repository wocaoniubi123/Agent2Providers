//! WPS 灵犀（Lingxi）插件：网页登录（内嵌窗口抓 cookie）、凭据导入、模型目录与倍率、流式对话。

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod account;
mod catalog;
mod chat;
mod checkin;
mod credentials;
mod endpoints;
mod login;
mod models;
mod output;
mod rewards;
mod sign;
mod usage;
mod util;
mod users;

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

sdk::export_provider!(handle);

fn metadata() -> Value {
    use sdk::error_rules::{attach, class};
    let meta = json!({
        "id": endpoints::PROVIDER,
        "label": "WPS 灵犀",
        "order": 27,
        "capabilities": {
            "chat": true, "stateful": false, "refresh": true, "model_refresh": true,
            "usage": true, "checkin": true, "claims": true,
            "web_login": true,
            "sse_model_rewrite": false, "sse_strip_newline_chunks": false,
            "anonymous_default_session": false, "env_credentials": false,
            "system_proxy_when_unset": false, "refresh_uses_account": false,
            "supports_default_model": false
        },
        "login_methods": [
            { "kind": "browser", "button": "网页登录", "hint": "在弹出的窗口里登录 WPS 账号，登录成功后自动添加" },
            { "kind": "token", "label": "导入凭据文件", "placeholder": "粘贴 wps_sid 或 cookie 串 / JSON",
              "extra_fields": [
                { "key": "credentialJson", "label": "凭据内容", "placeholder": "wps_sid=...; uid=... 或 {\"wps_sid\":\"...\"}", "optional": false, "multiline": true }
              ] }
        ],
        "account_features": {
            "usage": true,
            "credit_detail": true,
            "credit_expiry": false,
            "identifier": ["uid"],
            "expiry": ["expiresAt"],
            "long_lived": false,
            "claim": false
        },
        "checkin": {
            "description": "WPS 灵犀成长计划：每日登录奖励 + 每日任务（专家模式对话）；成长任务在「福利与任务」里领取",
            "daily": true,
            "modes": ["checkin"],
            "onboarding": true,
            "growth": false
        }
    });
    attach(
        meta,
        vec![
            class("auth", &[401, 403], &["wps_lingxi_auth"]),
            class("bad_request", &[400], &["wps_lingxi_invalid_request"]),
        ],
        vec![],
    )
}

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "provider.info" => Ok(metadata()),
        "ping" | "shutdown" => Ok(Value::Null),
        "account.normalize" => account::normalize(&params),
        "account.view" => account::view(&params["secret"]),
        "account.identity" => Ok(json!(account::identity(&params["secret"])?)),
        "token.ensure" => {
            let credentials = credentials::current()?;
            Ok(json!(credentials.wps_sid))
        }
        "token.refresh" => token_refresh(),
        "token.expiring" => Ok(json!(token_expiring(&params))),
        "models.list" => catalog::list(&params),
        "models.refresh" => catalog::refresh(&params),
        "usage.query" => usage::query(),
        "checkin.claim" => checkin::claim(),
        "claim.status" => rewards::status(),
        "claim" => rewards::claim_all(),
        "conversation" | "chat" => chat::forward(&params),
        "login.start" => login::start(&params),
        "login.poll" => login::poll(&params),
        "login.callback" => login::callback(&params),
        "login.cancel" => login::cancel(&params),
        "admin.action" => admin(&params),
        "refusal_markers" => Ok(json!({ "finishes": [], "markers": [] })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false, "reason": "WPS 灵犀插件当前只支持文本对话" })),
        "classify" => Ok(classify(&params)),
        "error.policy" => Ok(json!({ "action": "default" })),
        "is_error_response" => Ok(json!(params["status"].as_u64().unwrap_or(502) >= 400)),
        _ => Err(Error::unsupported()),
    }
}

fn classify(params: &Value) -> Value {
    let status = params["status"].as_u64().unwrap_or(502) as u16;
    let body = &params["body"];
    let message = body["error"]["message"].as_str()
        .or_else(|| body["message"].as_str())
        .or_else(|| body["msg"].as_str())
        .filter(|text| !text.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("WPS 灵犀上游请求失败（HTTP {status}）"));
    let upstream_code = body["code"].as_i64();
    if status == 401 {
        return json!({ "kind": "token_expired", "message": message });
    }
    if matches!(status, 402 | 429) {
        return json!({ "kind": "quota_limited", "status": status, "message": message,
            "upstream_code": upstream_code, "reset_at": null });
    }
    json!({ "kind": "fatal", "status": status, "message": message, "upstream_code": upstream_code })
}

fn admin(params: &Value) -> Result<Value> {
    match params["action"].as_str() {
        Some("auth.methods") => Ok(login::methods(params["payload"]["locale"].as_str().unwrap_or("zh-CN"))),
        _ => Err(Error::unsupported()),
    }
}

/// token.expiring：凭据是否要在 `minLeadMs` 内过期（wps_sid 有效期见 `credentials::SID_TTL_MS`）。
/// 没有 issued_at 的旧凭据（签发时间未知）返回 false，不误报。
fn token_expiring(params: &Value) -> bool {
    let Ok(credentials) = credentials::current() else { return false; };
    if credentials.issued_at <= 0 { return false; }
    let lead = sdk::expiring_lead(params, 0);
    let expires_at = credentials.issued_at.saturating_add(credentials::SID_TTL_MS);
    expires_at.saturating_sub(sdk::now()) <= lead
}

/// token.refresh：WPS 没有可续期的接口（wps_sid 一年有效、无 refresh token、响应不带 Set-Cookie）。
/// 这里只验证 wps_sid 是否仍有效：有效就返回原 wps_sid 当刷新成功；401/403 报需要重新登录。
fn token_refresh() -> Result<Value> {
    let credentials = credentials::current()?;
    let url = format!("{}{}", endpoints::BASE, endpoints::BALANCE_PATH);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let response = http::open_timeout("GET", &url, headers, None, 15_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀凭证校验失败：{}", e.message)))?;
    if matches!(response.status, 401 | 403) {
        return Err(Error::http(401, "WPS 灵犀凭证已过期，请重新登录").with_code("wps_lingxi_token_expired"));
    }
    if response.status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀凭证校验返回 HTTP {}", response.status)));
    }
    Ok(json!(credentials.wps_sid))
}
