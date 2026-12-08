//! WorkSwarm（openJiuwen）免费模型接入：华为账号网页登录 + refresh_token 换 id_token。
//! 上游配置由 `https://aigw.openjiuwen.com/v1/config` 下发，缺省值写死在 endpoints。

mod chat;
mod config;
mod credentials;
mod endpoints;
mod errors;
mod headers;
mod jwt;
mod login;
mod metadata;
mod models;
mod normalize;
mod session;
mod usage;

use agent2api_wasm_sdk::{json, Error, Result, Value};
agent2api_wasm_sdk::export_provider!(handle);

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata::build()])),
        "provider.info" => Ok(metadata::build()),
        "ping" => Ok(json!(true)),
        "admin.action" if params["action"] == "auth.methods" => {
            Ok(login::methods(params["payload"]["locale"].as_str().unwrap_or("zh-CN")))
        }
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        "account.normalize" => normalize::run(&params),
        "account.view" => Ok(credentials::view(&params["secret"])),
        "account.identity" => credentials::identity(&params["secret"]),
        "token.ensure" => Ok(json!(session::ensure(false)?.id_token)),
        "token.refresh" => Ok(json!(session::ensure(true)?.id_token)),
        "token.expiring" => Ok(json!(session::expiring(agent2api_wasm_sdk::expiring_lead(&params, 0))?)),
        "login.start" => login::start(&params),
        "login.poll" => login::poll(&params),
        "login.callback" => login::callback(&params),
        "login.cancel" => login::cancel(&params),
        "models.list" => models::list(&params),
        "models.refresh" => models::refresh(&params),
        "usage.query" => usage::query(),
        "conversation" => {
            chat::forward(&params)?;
            Ok(Value::Null)
        }
        "is_error_response" => Ok(json!(errors::is_error_response(&params))),
        "classify" => Ok(errors::classify(
            params["status"]
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .unwrap_or(502),
            &params["body"],
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "保留 WorkSwarm 上游的思考参数与历史思考块" })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}
