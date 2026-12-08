use std::io::Read;

use agent2api_wasm_sdk::{http, json, stream_bytes, stream_head, Error, Result, Value};
use flate2::read::{DeflateDecoder, GzDecoder};

use crate::{endpoints, errors, headers, session};

const MAX_EVENT: usize = 1024 * 1024;
const MAX_REPLY: usize = 64 * 1024 * 1024;

fn fail(code: Option<&str>, message: &str, head_sent: bool) -> Error {
    if head_sent {
        let event = json!({
            "error": {
                "code": code,
                "message": message,
                "resetAt": Value::Null,
                "status": 502,
                "type": code,
                "upstreamCode": Value::Null
            }
        });
        let frame = format!("data: {}\n\n", event);
        let _ = stream_bytes(frame.as_bytes());
    }
    match code {
        Some(value) => Error {
            status: Some(502),
            ..Error::coded(message, value)
        },
        None => Error {
            status: Some(502),
            ..Error::new(message)
        },
    }
}

fn upstream_error(status: u16, body: &str) -> Error {
    let classified = errors::classify(status, &Value::String(body.to_string()));
    let kind = classified["kind"].as_str().unwrap_or("fatal");
    let message = errors::upstream_message(body);
    match kind {
        "token_expired" => Error {
            status: Some(401),
            ..Error::coded(message, "login_required")
        },
        "quota_limited" => Error {
            status: Some(402),
            ..Error::coded(message, "workswarm_quota")
        },
        _ => Error {
            status: Some(502),
            ..Error::new(message)
        },
    }
}

/// 把分块响应包装成 Read，交给解压器逐块吞吐，不整包缓冲。
struct ChunkReader<'a> {
    response: &'a mut http::Response,
    buffer: Vec<u8>,
    offset: usize,
    finished: bool,
    failure: Option<Error>,
}

impl<'a> ChunkReader<'a> {
    fn new(response: &'a mut http::Response) -> Self {
        Self { response, buffer: Vec::new(), offset: 0, finished: false, failure: None }
    }
}

impl Read for ChunkReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.offset < self.buffer.len() {
                let take = (self.buffer.len() - self.offset).min(out.len());
                out[..take].copy_from_slice(&self.buffer[self.offset..self.offset + take]);
                self.offset += take;
                return Ok(take);
            }
            if self.finished {
                return Ok(0);
            }
            match self.response.read() {
                Ok(Some(chunk)) => {
                    self.buffer = chunk;
                    self.offset = 0;
                }
                Ok(None) => {
                    self.finished = true;
                    return Ok(0);
                }
                Err(error) => {
                    self.failure = Some(error);
                    return Err(std::io::Error::other("chunk_read"));
                }
            }
        }
    }
}

pub fn forward(params: &Value) -> Result<()> {
    let credential = session::ensure(false)?;
    let mut body = params["body"].clone();
    {
        let object = body
            .as_object_mut()
            .ok_or_else(|| fail(Some("protocol_error"), "请求正文序列化失败", false))?;
        object.insert("stream".to_string(), json!(true));
    }
    let bytes = serde_json::to_vec(&body)
        .map_err(|_| fail(Some("protocol_error"), "请求正文序列化失败", false))?;
    let mut response = http::open_raw_timeout(
        "POST",
        &credential.chat_url(),
        headers::chat(&credential.id_token),
        Some(&bytes),
        endpoints::REQUEST_TIMEOUT_MS,
    )?;
    let status = response.status;
    if status >= 400 {
        let payload = response.bytes(1024 * 1024).unwrap_or_default();
        let text = String::from_utf8_lossy(&payload).to_string();
        return Err(upstream_error(status, &text));
    }
    let content_type = response.header_values("content-type").join(",").to_lowercase();
    if content_type.contains("text/html") {
        return Err(fail(Some("protocol_error"), "WorkSwarm 返回了网页而不是模型回答", false));
    }
    let encoding = response.header_values("content-encoding").join(",").to_lowercase();
    if content_type.contains("text/event-stream") {
        relay_events(&mut response, &encoding)
    } else {
        let payload = read_decoded(&mut response, &encoding, MAX_REPLY)?;
        let value: Value = serde_json::from_slice(&payload)
            .map_err(|_| fail(None, "WorkSwarm 流事件不是有效 JSON", false))?;
        convert_completion(value)
    }
}

/// 非流式回应：先把整段读完（标记连接结束），再按 content-encoding 解压。
pub(crate) fn read_decoded(response: &mut http::Response, encoding: &str, limit: usize) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    while let Some(chunk) = response.read()? {
        if raw.len().saturating_add(chunk.len()) > limit {
            return Err(fail(
                Some("plugin_response_too_large"),
                "WorkSwarm 单次回答超过 64 MiB 限制",
                false,
            ));
        }
        raw.extend_from_slice(&chunk);
    }
    if encoding.contains("gzip") {
        let mut decoder = GzDecoder::new(&raw[..]);
        let mut output = Vec::new();
        decoder.read_to_end(&mut output).map_err(|_| {
            fail(Some("protocol_error"), "WorkSwarm 响应 gzip 解码失败", false)
        })?;
        return Ok(output);
    }
    if encoding.contains("deflate") {
        let mut decoder = DeflateDecoder::new(&raw[..]);
        let mut output = Vec::new();
        decoder.read_to_end(&mut output).map_err(|_| {
            fail(Some("protocol_error"), "WorkSwarm 响应 deflate 解码失败", false)
        })?;
        return Ok(output);
    }
    Ok(raw)
}

fn separator(buffer: &[u8]) -> Option<(usize, usize)> {
    for (index, window) in buffer.windows(2).enumerate() {
        if window == b"\n\n" {
            return Some((index, 2));
        }
    }
    for (index, window) in buffer.windows(4).enumerate() {
        if window == b"\r\n\r\n" {
            return Some((index, 4));
        }
    }
    None
}

fn event_payload(event: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(event).ok()?;
    let mut data = String::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(rest);
        }
    }
    if data.is_empty() {
        None
    } else {
        Some(data)
    }
}

fn relay_events(response: &mut http::Response, encoding: &str) -> Result<()> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut head_sent = false;
    let mut saw_finish = false;
    let mut saw_done = false;
    let mut empty_events = 0usize;

    let mut handle = |chunk: &[u8],
                      buffer: &mut Vec<u8>,
                      total: &mut usize,
                      head_sent: &mut bool,
                      saw_finish: &mut bool,
                      saw_done: &mut bool,
                      empty_events: &mut usize|
     -> Result<()> {
        *total = total.saturating_add(chunk.len());
        if *total > MAX_REPLY {
            return Err(fail(
                Some("plugin_response_too_large"),
                "WorkSwarm 单次回答超过 64 MiB 限制",
                *head_sent,
            ));
        }
        buffer.extend_from_slice(chunk);
        while let Some((index, width)) = separator(buffer) {
            let event: Vec<u8> = buffer[..index].to_vec();
            buffer.drain(..index + width);
            if event.len() > MAX_EVENT {
                return Err(fail(
                    Some("protocol_error"),
                    "上游单个流式事件超过 1 MiB",
                    *head_sent,
                ));
            }
            let Some(payload) = event_payload(&event) else { continue };
            let trimmed = payload.trim();
            if trimmed == "[DONE]" {
                *saw_done = true;
                break;
            }
            let value: Value = match serde_json::from_str(trimmed) {
                Ok(value) => value,
                Err(_) => {
                    return Err(fail(None, "WorkSwarm 流事件不是有效 JSON", *head_sent));
                }
            };
            if value["error"].is_object() {
                return Err(upstream_error(502, trimmed));
            }
            if value.get("choices").is_none() {
                return Err(fail(None, "WorkSwarm 流事件不是有效 JSON", *head_sent));
            }
            if value["choices"]
                .as_array()
                .map(|items| items.iter().any(|item| !item["finish_reason"].is_null()))
                .unwrap_or(false)
            {
                *saw_finish = true;
            }
            if value["choices"].as_array().map(|items| items.is_empty()).unwrap_or(true) {
                *empty_events += 1;
                if *empty_events > 64 {
                    return Err(fail(
                        Some("protocol_error"),
                        "WorkSwarm 持续返回空事件，没有有效回答",
                        *head_sent,
                    ));
                }
                continue;
            }
            if !*head_sent {
                stream_head(200)?;
                *head_sent = true;
            }
            let mut frame = String::from("data: ");
            frame.push_str(trimmed);
            frame.push_str("\n\n");
            stream_bytes(frame.as_bytes())?;
        }
        Ok(())
    };

    if encoding.contains("gzip") || encoding.contains("deflate") {
        let reader = ChunkReader::new(response);
        let mut decoder: Box<dyn Read> = if encoding.contains("gzip") {
            Box::new(GzDecoder::new(reader))
        } else {
            Box::new(DeflateDecoder::new(reader))
        };
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            match decoder.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    handle(
                        &chunk[..read],
                        &mut buffer,
                        &mut total,
                        &mut head_sent,
                        &mut saw_finish,
                        &mut saw_done,
                        &mut empty_events,
                    )?;
                    if saw_done {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    } else {
        while let Some(chunk) = response.read()? {
            handle(
                &chunk,
                &mut buffer,
                &mut total,
                &mut head_sent,
                &mut saw_finish,
                &mut saw_done,
                &mut empty_events,
            )?;
            if saw_done {
                break;
            }
        }
    }

    if !saw_done {
        return Err(fail(
            Some("workswarm_stream_incomplete"),
            "WorkSwarm 上游流提前中断，没有完整结束标记",
            head_sent,
        ));
    }
    if !saw_finish {
        return Err(fail(None, "WorkSwarm 流提前结束，缺少 finish_reason", head_sent));
    }
    stream_bytes(b"data: [DONE]\n\n")?;
    Ok(())
}

fn convert_completion(value: Value) -> Result<()> {
    stream_head(200)?;
    let id = value["id"].as_str().unwrap_or("").to_string();
    let model = value["model"].as_str().unwrap_or("").to_string();
    let created = value["created"].as_i64().unwrap_or(0);
    let mut finish = Value::Null;
    let mut delta = json!({});
    let mut index = 0;
    if let Some(choices) = value["choices"].as_array() {
        if let Some(choice) = choices.first() {
            index = choice["index"].as_i64().unwrap_or(0);
            finish = choice["finish_reason"].clone();
            let message = &choice["message"];
            let mut patch = serde_json::Map::new();
            patch.insert(
                "role".to_string(),
                message["role"].as_str().map(|role| json!(role)).unwrap_or(json!("assistant")),
            );
            if let Some(content) = message.get("content") {
                if !content.is_null() {
                    patch.insert("content".to_string(), content.clone());
                }
            }
            if message["tool_calls"].is_array() {
                patch.insert("tool_calls".to_string(), message["tool_calls"].clone());
            }
            if let Some(reasoning) = message.get("reasoning_content") {
                if !reasoning.is_null() {
                    patch.insert("reasoning_content".to_string(), reasoning.clone());
                }
            }
            delta = Value::Object(patch);
        }
    }
    let mut frame = String::from("data: ");
    frame.push_str(&json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{ "index": index, "delta": delta, "finish_reason": Value::Null }]
    })
    .to_string());
    frame.push_str("\n\n");
    stream_bytes(frame.as_bytes())?;
    let mut tail = String::from("data: ");
    tail.push_str(&json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{ "index": index, "delta": {}, "finish_reason": finish }]
    })
    .to_string());
    tail.push_str("\n\n");
    stream_bytes(tail.as_bytes())?;
    stream_bytes(b"data: [DONE]\n\n")?;
    Ok(())
}
