//! AI 福利社 · WPS CoMate（WASM 插件）。
//!
//! 上游只有一份 OpenAI 兼容接口，鉴权靠 Cookie: wps_sid：
//! - 对话 POST /llmproxy/v1/user/chat/completions
//! - 目录 GET  /llmproxy/v1/user/models
//! - 余额 GET  /llmproxy/v1/user/token-usage
//!
//! WASM 形态不用 reqwest，出网一律经宿主 http.v1：连接、代理与超时都由
//! 主程序持有，插件只描述请求。

mod account;
mod chat;
mod client;
mod credentials;
mod endpoints;
mod errors;
mod login;
mod metadata;
mod models;
mod rewards;
mod token;
mod usage;
mod users;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

sdk::export_provider!(handle);

fn status(params: &Value) -> u16 {
    params["status"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok())
        .unwrap_or(502)
}

fn handle(method: &str, params: Value) -> Result<Value> {
    if params
        .get("provider")
        .is_some_and(|value| !value.is_null() && value != "" && value != endpoints::PROVIDER)
    {
        return Err(Error::coded("当前插件只处理 WPS CoMate", "forbidden"));
    }
    match method {
        "init" => Ok(json!([metadata::info()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata::info()),

        "account.normalize" => account::normalize(&params),
        "account.view" => account::view_params(&params),
        "account.identity" => account::identity_params(&params),

        "token.ensure" => token::ensure(&params),
        "token.refresh" => token::refresh(&params),
        "token.expiring" => Ok(token::expiring()),

        "models.list" => models::list(&params),
        "models.refresh" => models::refresh(&params),
        "usage.query" => usage::query(),
        "checkin.claim" => rewards::checkin_claim(),
        "claim.status" => rewards::status(),
        "claim" => rewards::claim_all(),

        "conversation" => {
            chat::forward(params)?;
            Ok(Value::Null)
        }

        "login.start" => login::start(&params),
        "login.poll" => login::poll(&params),
        "login.cancel" => Ok(json!({ "canceled": true })),
        "login.callback" => login::callback(&params),

        // 「添加账号」弹窗先问这个；不回就 501，界面显示「无法读取登录方式」。
        "admin.action" => match params["action"].as_str().unwrap_or("") {
            "auth.methods" => Ok(login::methods()),
            _ => Err(Error::unsupported()),
        },

        "classify" => Ok(errors::classify(status(&params), &params["body"])),
        "is_error_response" => Ok(errors::is_error_response(status(&params))),
        "refusal_markers" => Ok(errors::refusal_markers()),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "skip": "CoMate 不声明思考档位，上游按模型默认值运行" })),

        _ => Err(Error::unsupported()),
    }
}
