//! 对话转发：上游是 OpenAI 兼容接口，插件只做模型名映射与原样透传。
//!
//! 不做 SSE 重写：CoMate 的流帧形状与 OpenAI 一致，改一个字节都可能
//! 破坏客户端的增量解析。工具调用、思考内容、usage 帧因此天然保留。

use agent2api_wasm_sdk::{json, account, stream_bytes, stream_head, take_body, Error, Result, Value};

use crate::{client, credentials, models};

pub fn forward(mut params: Value) -> Result<()> {
    let record = account()?;
    let sid = credentials::from_record(&record)?;
    let mut body = take_body(&mut params).unwrap_or(Value::Null);
    drop(params);
    if !body.is_object() {
        return Err(Error::http(400, "请求体必须是 JSON 对象"));
    }
    let requested = body["model"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Error::http(400, "请求缺少模型名称"))?
        .to_string();
    body["model"] = json!(models::upstream_id(&requested));
    // 统一走流式：网关按 SSE 消费插件的输出，非流式客户端由网关聚合。
    body["stream"] = json!(true);
    if body.get("stream_options").is_none_or(Value::is_null) {
        body["stream_options"] = json!({ "include_usage": true });
    }

    let mut response = client::chat_stream(&sid.wps_sid, &body)?;
    let status = response.status;
    stream_head(status)?;
    while let Some(bytes) = response.read()? {
        stream_bytes(&bytes)?;
    }
    Ok(())
}
