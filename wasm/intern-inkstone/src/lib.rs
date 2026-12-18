//! 书生·端砚（Intern InkStone）桌面客户端通道的独立 WASM 提供商插件。
//! 用网页登录态（uaa-token + ssoUid）直连客户端协议 `/api/orbit/v1/local-agent/*`，
//! 支持 messages/tools、thinking 与图片输入；额度走 `/api/tokenplan/v1/*`。

mod account;
mod api;
mod chat;
mod errors;
mod login;
mod models;
mod usage;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

pub const PROVIDER_ID: &str = "intern-inkstone-api";

sdk::export_provider!(handle);

fn metadata() -> Value {
    json!({
        "id": PROVIDER_ID,
        "label": "书生·端砚（客户端通道）",
        "order": 110,
        "capabilities": {
            "chat": true,
            "stateful": true,
            "refresh": false,
            "model_refresh": true,
            "usage": true,
            "checkin": false,
            "claims": false,
            "web_login": true,
            "sse_model_rewrite": false,
            "sse_strip_newline_chunks": false,
            "anonymous_default_session": false,
            "system_proxy_when_unset": false,
            "refresh_uses_account": true,
            "supports_default_model": false,
            "env_credentials": false
        },
        "login_methods": [
            { "kind": "sms", "hint": "手机号验证码登录" },
            {
                "kind": "token",
                "label": "粘贴 uaa-token / 账号 JSON",
                "placeholder": "eyJ... / 导出账号 JSON",
                "extra_fields": []
            }
        ],
        "account_features": {
            "usage": true,
            "identifier": ["uid"],
            "long_lived": true
        },
        "refusal_finishes": [],
        "refusal_markers": [],
        "default_models": models::fallback_models()
    })
}

fn handle(method: &str, mut params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" => match params["action"].as_str().unwrap_or("") {
            "auth.methods" => Ok(login::methods(
                params["payload"]["locale"].as_str().unwrap_or("zh-CN"),
            )),
            "quota.sources" => Ok(usage::sources_action(&params)),
            "login.sms.send" => login::sms_send(&params),
            "login.sms.verify" => login::sms_verify(&params),
            _ => Err(Error::unsupported()),
        },
        "account.normalize" => account::normalize(&params),
        "account.view" => Ok(account::view(&params["secret"])),
        "account.identity" => Ok(json!(account::identity_of(&params["secret"])?)),
        "token.ensure" | "token.refresh" => Ok(json!(account::ensure()?)),
        // 端砚没有续期接口：只剩「是否临近过期」这一个可回答的事实。
        "token.expiring" => Ok(json!(account::expiring_soon(&params))),
        "models.list" => models::list(&params),
        "models.refresh" => models::refresh(&params),
        "usage.query" => usage::query(),
        "conversation" => {
            chat::forward(&mut params)?;
            Ok(Value::Null)
        }
        "login.cancel" => login::cancel(),
        "classify" => Ok(errors::classify(
            params["status"]
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .unwrap_or(502),
            &params["body"],
        )),
        "is_error_response" => Ok(json!(
            params["status"].as_u64().unwrap_or(502) >= 400
                || params["body"]
                    .get("error")
                    .is_some_and(|value| !value.is_null())
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "refusal_markers" => Ok(json!({ "finishes": [], "markers": [] })),
        "reasoning_patch" => Ok(json!({
            "action": "skip",
            "reason": "客户端通道按请求的 reasoning_effort / thinking 映射 thinking 对象，不改写请求体"
        })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}
