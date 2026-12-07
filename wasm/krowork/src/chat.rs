//! 对话转发：把宿主的请求原样送到上游，上游回什么就交给宿主什么。
//!
//! 不做协议转换，也不在插件里重新拼装 SSE 增量 —— 上游换字段、换事件名
//! 都不用改插件。唯一的改动是把 `model` 字段还原成上游认的写法。

use crate::{endpoints, models, token};
use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

/// 账号里配的自定义网关地址；留空走国内站默认地址。
fn origin_of(secret: &Value) -> String {
    secret["endpoint"]
        .as_str()
        .map(str::trim)
        .map(|text| text.trim_end_matches('/'))
        .filter(|text| text.starts_with("https://"))
        .unwrap_or(endpoints::ORIGIN_LLM)
        .to_string()
}

pub fn forward(params: &Value) -> Result<()> {
    let record = sdk::account()?;
    let body = &params["body"];
    if body.is_null() {
        return Err(Error::http(400, "缺少请求体"));
    }
    let mut payload = body.clone();
    let model = endpoints::unbrand(payload["model"].as_str().unwrap_or(""));
    if model.is_empty() {
        return Err(Error::http(400, "请求里没写 model"));
    }
    // 上游对 `model` 接受 backend 名和槽位名两种写法；模型表发出去的也是这两种之一。
    payload["model"] = json!(model);

    let id_token = token::ensure(&record)?;
    let credential = token::peek(&record["secret"])?;
    // 每个模型自带端点前缀，走对路径才落到正确那套后端实例上。
    let prefix = models::route_of(&id_token, &credential.user_id, &credential.device_id, &model);
    let url = endpoints::chat_url(&origin_of(&record["secret"]), &prefix);
    let mut headers = models::headers(
        &id_token,
        &credential.user_id,
        &credential.device_id,
        &model,
    );
    let streaming = payload["stream"].as_bool().unwrap_or(false);
    headers["Accept"] = json!(if streaming { "text/event-stream" } else { "application/json" });

    let mut response = http::open("POST", &url, headers, Some(&payload))?;
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let detail = String::from_utf8_lossy(&bytes);
        let detail = detail.trim();
        let message = if detail.is_empty() {
            format!("KroWork 上游返回 {status}")
        } else {
            format!(
                "KroWork 上游返回 {status}：{}",
                detail.chars().take(400).collect::<String>()
            )
        };
        return Err(Error::http(status, message).with_code("upstream_error"));
    }

    if streaming {
        sdk::stream_head(200)?;
    }
    // 非流式也走同一段透传：上游回的是完整 JSON，宿主那边同样按字节收。
    while let Some(chunk) = response.read()? {
        sdk::stream_bytes(&chunk)?;
    }
    Ok(())
}

/// 上游的错误形状不统一：有 `{"error":{"message"}}`，也有 `{"error":"missing token"}`。
pub fn error_of(body: &Value) -> (String, String) {
    let error = &body["error"];
    if let Some(message) = error["message"].as_str() {
        return (
            message.to_string(),
            error["code"].as_str().unwrap_or("").to_string(),
        );
    }
    if let Some(message) = error.as_str() {
        return (message.to_string(), message.replace(' ', "_"));
    }
    (String::new(), String::new())
}
