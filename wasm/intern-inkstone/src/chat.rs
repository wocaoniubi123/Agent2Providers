//! 书生·端砚桌面客户端协议转发：
//! `/chat/new`(scenario:2) → `/chat/{id}/local-turns`(创建 turn) → `/local-agent/messages`(SSE)，
//! 把 `message_start / thinking_delta / content_delta / tool_use_* / usage / message_end`
//! 转成 OpenAI Chat Completions 流式分片。

use std::collections::{HashMap, HashSet};

use agent2api_wasm_sdk::{self as sdk, json, sse::SseDecoder, Error, Result, Value};
use sha2::{Digest, Sha256};

use crate::{account, api, errors};

const STATE_KEY: &str = "desktop-chat";
const STATE_SCHEMA: u32 = 1;
const STATE_TTL_MS: i64 = 6 * 60 * 60 * 1000;

struct Output {
    id: String,
    model: String,
    created: i64,
    started: bool,
    finished: bool,
    /// 是否已经向客户端输出过有效内容（决定断流能否按正常收尾处理）。
    meaningful: bool,
    usage: Option<Value>,
}

impl Output {
    fn new(model: &str) -> Self {
        Self {
            id: "chatcmpl-desktop".to_string(),
            model: model.to_string(),
            created: sdk::now() / 1000,
            started: false,
            finished: false,
            meaningful: false,
            usage: None,
        }
    }

    fn chunk(&self, delta: Value, finish_reason: Option<&str>) -> Value {
        json!({
            "id": self.id,
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "choices": [{
                "index": 0,
                "delta": delta,
                "finish_reason": finish_reason,
            }]
        })
    }

    fn ensure_start(&mut self) -> Result<()> {
        if !self.started {
            sdk::stream_head(200)?;
            self.started = true;
            sdk::stream_event(&self.chunk(json!({ "role": "assistant" }), None))?;
        }
        Ok(())
    }

    fn delta(&mut self, field: &str, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.meaningful = true;
        self.ensure_start()?;
        let mut object = serde_json::Map::new();
        object.insert(field.to_string(), Value::String(text.to_string()));
        sdk::stream_event(&self.chunk(Value::Object(object), None))
    }

    fn tool_start(&mut self, index: usize, id: &str, name: &str) -> Result<()> {
        self.meaningful = true;
        self.ensure_start()?;
        sdk::stream_event(&self.chunk(
            json!({
                "tool_calls": [{
                    "index": index,
                    "id": id,
                    "type": "function",
                    "function": { "name": name, "arguments": "" }
                }]
            }),
            None,
        ))
    }

    fn tool_arguments(&mut self, index: usize, arguments: &str) -> Result<()> {
        if arguments.is_empty() {
            return Ok(());
        }
        self.ensure_start()?;
        sdk::stream_event(&self.chunk(
            json!({
                "tool_calls": [{
                    "index": index,
                    "function": { "arguments": arguments }
                }]
            }),
            None,
        ))
    }

    fn finish(&mut self, finish_reason: &str) -> Result<()> {
        self.ensure_start()?;
        sdk::stream_event(&self.chunk(json!({}), Some(finish_reason)))?;
        if let Some(usage) = self.usage.clone() {
            sdk::stream_event(&json!({
                "id": self.id,
                "object": "chat.completion.chunk",
                "created": self.created,
                "model": self.model,
                "choices": [],
                "usage": usage,
            }))?;
        }
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
        self.finished = true;
        Ok(())
    }
}

struct StreamState {
    output: Output,
    tool_index: HashMap<String, usize>,
    tool_args_seen: HashSet<String>,
    next_tool_index: usize,
    finished: bool,
}

impl StreamState {
    fn new(model: &str) -> Self {
        Self {
            output: Output::new(model),
            tool_index: HashMap::new(),
            tool_args_seen: HashSet::new(),
            next_tool_index: 0,
            finished: false,
        }
    }

    fn handle(&mut self, data: &str) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let event: Value = serde_json::from_str(trimmed)
            .map_err(|_| Error::http(502, "端砚客户端流式事件不是有效 JSON"))?;
        match event["type"].as_str().unwrap_or("") {
            "message_start" => {
                if let Some(response_id) = event["response_id"].as_str().filter(|text| !text.is_empty()) {
                    self.output.id = format!("chatcmpl-{response_id}");
                }
                if let Some(model) = event["model"].as_str().filter(|text| !text.is_empty()) {
                    self.output.model = model.to_string();
                }
            }
            "thinking_delta" => {
                if let Some(text) = event["text"].as_str().filter(|text| !text.is_empty()) {
                    self.output.delta("reasoning_content", text)?;
                }
            }
            "content_delta" => {
                if let Some(text) = event["text"].as_str().filter(|text| !text.is_empty()) {
                    self.output.delta("content", text)?;
                }
            }
            "tool_use_start" => {
                let id = event["id"]
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .ok_or_else(|| Error::http(502, "端砚客户端工具调用缺少 id"))?
                    .to_string();
                let name = event["name"]
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .ok_or_else(|| Error::http(502, "端砚客户端工具调用缺少 name"))?
                    .to_string();
                let index = match self.tool_index.get(&id) {
                    Some(&index) => index,
                    None => {
                        let index = self.next_tool_index;
                        self.next_tool_index += 1;
                        self.tool_index.insert(id.clone(), index);
                        index
                    }
                };
                self.output.tool_start(index, &id, &name)?;
            }
            "tool_input_delta" => {
                let id = event["id"].as_str().unwrap_or("");
                let partial = event["partial_json"].as_str().unwrap_or("");
                if let Some(&index) = self.tool_index.get(id) {
                    self.output.tool_arguments(index, partial)?;
                    if !partial.is_empty() {
                        self.tool_args_seen.insert(id.to_string());
                    }
                }
            }
            "tool_use_end" => {
                let id = event["id"].as_str().unwrap_or("");
                if let Some(&index) = self.tool_index.get(id) {
                    if !self.tool_args_seen.contains(id) {
                        if let Some(input) = event.get("input").filter(|value| !value.is_null()) {
                            let arguments =
                                serde_json::to_string(input).unwrap_or_else(|_| "{}".into());
                            self.output.tool_arguments(index, &arguments)?;
                        }
                    }
                }
            }
            "usage" => {
                let usage = &event["usage"];
                let input = usage["input_tokens"].as_u64().unwrap_or(0);
                let output = usage["output_tokens"].as_u64().unwrap_or(0);
                let mut value = json!({
                    "prompt_tokens": input,
                    "completion_tokens": output,
                    "total_tokens": input + output,
                });
                if let Some(cached) = usage["cache_read_tokens"].as_u64() {
                    value["prompt_tokens_details"] = json!({ "cached_tokens": cached });
                }
                self.output.usage = Some(value);
            }
            "message_end" => {
                let finish_reason = match event["stop_reason"].as_str().unwrap_or("end_turn") {
                    "tool_use" => "tool_calls",
                    "max_tokens" => "length",
                    _ => "stop",
                };
                self.output.finish(finish_reason)?;
                self.finished = true;
            }
            "error" => {
                let class = errors::classify(502, &event);
                return Err(errors::http_error(
                    class["status"].as_u64().unwrap_or(502) as u16,
                    &event,
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

fn sha256_hex(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn text_only(content: &Value) -> Result<String> {
    match content {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(String::new()),
        Value::String(text) => Ok(text.clone()),
        Value::Array(parts) => {
            let mut out = String::new();
            for part in parts {
                match part["type"].as_str().unwrap_or("") {
                    "text" | "input_text" | "output_text" => {
                        if let Some(text) = part["text"].as_str() {
                            out.push_str(text);
                        }
                    }
                    _ => {}
                }
            }
            Ok(out)
        }
        _ => Err(Error::http(400, "消息内容格式无效")),
    }
}

fn image_block(url: &str) -> Result<Value> {
    let url = url.trim();
    if url.starts_with("http://") || url.starts_with("https://") {
        return Err(Error::http(
            400,
            "书生·端砚客户端通道暂不支持远程图片 URL，请改用 base64 data URL",
        ));
    }
    let Some((header, data)) = url.split_once(',') else {
        return Err(Error::http(400, "图片必须为 base64 data URL"));
    };
    let Some(meta) = header.strip_prefix("data:") else {
        return Err(Error::http(400, "图片必须为 base64 data URL"));
    };
    let Some((mime, encoding)) = meta.split_once(';') else {
        return Err(Error::http(400, "图片 data URL 缺少 base64 编码声明"));
    };
    if encoding.trim().to_ascii_lowercase() != "base64" {
        return Err(Error::http(400, "图片 data URL 必须使用 base64 编码"));
    }
    let media = match mime.trim().to_ascii_lowercase().as_str() {
        "image/png" => "image/png",
        "image/jpeg" | "image/jpg" => "image/jpeg",
        _ => {
            return Err(Error::http(
                400,
                "书生·端砚客户端通道仅支持 PNG / JPEG 图片",
            ))
        }
    };
    let data = data.trim();
    if data.is_empty() || data.len() > 64 * 1024 * 1024 {
        return Err(Error::http(400, "图片 base64 数据为空或过大"));
    }
    Ok(json!({
        "type": "image",
        "source": { "type": "base64", "media_type": media, "data": data }
    }))
}

fn image_budget_drops(messages: &[Value]) -> HashSet<(usize, usize)> {
    let mut positions: Vec<(usize, usize)> = Vec::new();
    for (message_index, message) in messages.iter().enumerate() {
        if message["role"].as_str() != Some("user") {
            continue;
        }
        if let Some(parts) = message["content"].as_array() {
            for (part_index, part) in parts.iter().enumerate() {
                if matches!(part["type"].as_str(), Some("image_url" | "image")) {
                    positions.push((message_index, part_index));
                }
            }
        }
    }
    let drop_count = positions.len().saturating_sub(4);
    positions.into_iter().take(drop_count).collect()
}

fn omitted_image_block() -> Value {
    json!({
        "type": "text",
        "text": "[较早的图片已省略：客户端通道单次请求最多 4 张图片]"
    })
}

fn user_blocks(
    content: &Value,
    message_index: usize,
    dropped: &HashSet<(usize, usize)>,
) -> Result<Vec<Value>> {
    match content {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => Ok(vec![json!({ "type": "text", "text": text })]),
        Value::Array(parts) => {
            let mut blocks = Vec::new();
            for (part_index, part) in parts.iter().enumerate() {
                let omitted = dropped.contains(&(message_index, part_index));
                match part["type"].as_str().unwrap_or("") {
                    "text" | "input_text" | "output_text" => {
                        if let Some(text) = part["text"].as_str() {
                            if !text.is_empty() {
                                blocks.push(json!({ "type": "text", "text": text }));
                            }
                        }
                    }
                    "image_url" => {
                        if omitted {
                            blocks.push(omitted_image_block());
                            continue;
                        }
                        let url = part["image_url"]
                            .as_str()
                            .or_else(|| part["image_url"]["url"].as_str())
                            .ok_or_else(|| Error::http(400, "图片内容缺少 image_url"))?;
                        blocks.push(image_block(url)?);
                    }
                    "image" => {
                        if omitted {
                            blocks.push(omitted_image_block());
                            continue;
                        }
                        let source = &part["source"];
                        if source["type"].as_str() == Some("base64") {
                            let mime = source["media_type"]
                                .as_str()
                                .unwrap_or("image/png")
                                .to_ascii_lowercase();
                            let media = match mime.as_str() {
                                "image/png" => "image/png",
                                "image/jpeg" | "image/jpg" => "image/jpeg",
                                _ => {
                                    return Err(Error::http(
                                        400,
                                        "书生·端砚客户端通道仅支持 PNG / JPEG 图片",
                                    ))
                                }
                            };
                            let data = source["data"].as_str().unwrap_or("");
                            if data.is_empty() {
                                return Err(Error::http(400, "图片数据为空"));
                            }
                            blocks.push(json!({
                                "type": "image",
                                "source": { "type": "base64", "media_type": media, "data": data }
                            }));
                        } else {
                            return Err(Error::http(
                                400,
                                "书生·端砚客户端通道仅支持 base64 图片",
                            ));
                        }
                    }
                    other => {
                        return Err(Error::http(
                            400,
                            format!("书生·端砚客户端通道不支持该消息内容类型：{other}"),
                        ))
                    }
                }
            }
            Ok(blocks)
        }
        _ => Err(Error::http(400, "消息内容格式无效")),
    }
}

struct Conversation {
    system: Vec<String>,
    messages: Vec<Value>,
    latest_user_text: String,
    fingerprint: String,
    source_count: usize,
}

fn convert_messages(messages: &[Value]) -> Result<Conversation> {
    let mut system = Vec::new();
    let mut out = Vec::new();
    let mut pending_tool_results: Vec<Value> = Vec::new();
    let mut latest_user_text = String::new();
    let mut first_user_text = String::new();

    let dropped_images = image_budget_drops(messages);
    for (message_index, message) in messages.iter().enumerate() {
        let role = message["role"].as_str().unwrap_or("");
        if role == "tool" || role == "function" {
            let call_id = message["tool_call_id"]
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| Error::http(400, "工具结果消息缺少 tool_call_id"))?;
            let content = text_only(&message["content"])?;
            let is_error = message["is_error"].as_bool().unwrap_or(false);
            pending_tool_results.push(json!({
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": content,
                "is_error": is_error,
            }));
            continue;
        }
        if !pending_tool_results.is_empty() {
            out.push(json!({ "role": "user", "content": std::mem::take(&mut pending_tool_results) }));
        }
        match role {
            "system" | "developer" => {
                let text = text_only(&message["content"])?;
                if !text.trim().is_empty() {
                    system.push(text);
                }
            }
            "user" => {
                let blocks = user_blocks(&message["content"], message_index, &dropped_images)?;
                if !blocks.is_empty() {
                    let text = blocks
                        .iter()
                        .filter_map(|block| {
                            if block["type"].as_str() == Some("text") {
                                block["text"].as_str()
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("");
                    if first_user_text.is_empty() {
                        first_user_text = text.clone();
                    }
                    latest_user_text = text;
                    out.push(json!({ "role": "user", "content": blocks }));
                }
            }
            "assistant" => {
                let mut blocks = Vec::new();
                let text = text_only(&message["content"])?;
                if !text.is_empty() {
                    blocks.push(json!({ "type": "text", "text": text }));
                }
                if let Some(calls) = message["tool_calls"].as_array() {
                    for call in calls {
                        let id = call["id"]
                            .as_str()
                            .filter(|text| !text.is_empty())
                            .ok_or_else(|| Error::http(400, "历史工具调用缺少 id"))?;
                        let name = call["function"]["name"]
                            .as_str()
                            .filter(|text| !text.is_empty())
                            .ok_or_else(|| Error::http(400, "历史工具调用缺少函数名"))?;
                        let arguments = &call["function"]["arguments"];
                        let parsed = match arguments {
                            Value::String(text) => serde_json::from_str::<Value>(text.trim())
                                .unwrap_or_else(|_| json!({})),
                            Value::Null => json!({}),
                            other => other.clone(),
                        };
                        let input = if parsed.is_object() {
                            parsed
                        } else {
                            json!({ "value": parsed })
                        };
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": id,
                            "name": name,
                            "input": input,
                        }));
                    }
                }
                if !blocks.is_empty() {
                    out.push(json!({ "role": "assistant", "content": blocks }));
                }
            }
            other => {
                return Err(Error::http(
                    400,
                    format!("书生·端砚客户端通道不支持的消息角色：{other}"),
                ))
            }
        }
    }
    if !pending_tool_results.is_empty() {
        out.push(json!({ "role": "user", "content": std::mem::take(&mut pending_tool_results) }));
    }
    if out.is_empty() {
        return Err(Error::http(400, "书生·端砚客户端通道请求没有可用消息"));
    }
    let fingerprint_source = if !first_user_text.is_empty() {
        format!("{}\u{0}{}", system.join("\n"), first_user_text)
    } else {
        format!("{}\u{0}{}", system.join("\n"), out[0].to_string())
    };
    Ok(Conversation {
        system,
        messages: out,
        latest_user_text,
        fingerprint: sha256_hex(&fingerprint_source),
        source_count: messages.len(),
    })
}

fn convert_tools(body: &Value) -> Result<Vec<Value>> {
    let mut tools = Vec::new();
    if let Some(items) = body["tools"].as_array() {
        for item in items {
            let kind = item["type"].as_str().unwrap_or("function");
            if kind != "function" {
                return Err(Error::http(
                    400,
                    format!("书生·端砚客户端通道不支持该工具类型：{kind}"),
                ));
            }
            let function = &item["function"];
            push_tool(&mut tools, function)?;
        }
    }
    if let Some(items) = body["functions"].as_array() {
        for function in items {
            push_tool(&mut tools, function)?;
        }
    }
    if tools.len() > 64 {
        return Err(Error::http(400, "书生·端砚客户端通道最多支持 64 个工具"));
    }
    Ok(tools)
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn union_schema() -> Value {
    json!({ "type": ["string", "number", "integer", "boolean", "object", "array", "null"] })
}

fn is_dropped_schema_key(key: &str) -> bool {
    matches!(
        key,
        "nullable"
            | "example"
            | "unevaluatedProperties"
            | "unevaluatedItems"
            | "discriminator"
            | "xml"
            | "externalDocs"
            | "contentMediaType"
            | "contentEncoding"
    )
}

fn sanitize_child_schema(value: &Value) -> Value {
    match value {
        Value::Object(map) if map.is_empty() => union_schema(),
        Value::Object(_) => sanitize_tool_schema(value, false),
        other => other.clone(),
    }
}

/// 清洗工具 input_schema：桌面通道的 JSON Schema 适配器不接受空 schema `{}`、
/// `nullable` / `example` / `unevaluated*` 等关键字。
fn sanitize_tool_schema(schema: &Value, root: bool) -> Value {
    let Some(object) = schema.as_object() else {
        return if root {
            json!({ "type": "object", "properties": {} })
        } else {
            union_schema()
        };
    };
    if object.is_empty() {
        return if root {
            json!({ "type": "object", "properties": {} })
        } else {
            union_schema()
        };
    }
    let nullable = object.get("nullable").and_then(Value::as_bool) == Some(true);
    let mut out = serde_json::Map::new();
    for (key, value) in object {
        if is_dropped_schema_key(key) {
            continue;
        }
        let cleaned = match key.as_str() {
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                if let Some(map) = value.as_object() {
                    let mut next = serde_json::Map::new();
                    for (name, child) in map {
                        next.insert(name.clone(), sanitize_child_schema(child));
                    }
                    Value::Object(next)
                } else {
                    value.clone()
                }
            }
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                if let Some(items) = value.as_array() {
                    Value::Array(items.iter().map(sanitize_child_schema).collect())
                } else {
                    value.clone()
                }
            }
            "items" => {
                if let Some(items) = value.as_array() {
                    Value::Array(items.iter().map(sanitize_child_schema).collect())
                } else if let Some(items) = value.as_object() {
                    if items.is_empty() {
                        union_schema()
                    } else {
                        sanitize_tool_schema(value, false)
                    }
                } else {
                    value.clone()
                }
            }
            "additionalProperties" | "additionalItems" => match value {
                Value::Object(map) if map.is_empty() => Value::Bool(true),
                Value::Object(_) => sanitize_tool_schema(value, false),
                other => other.clone(),
            },
            "not" | "if" | "then" | "else" | "contains" | "propertyNames" => {
                sanitize_child_schema(value)
            }
            _ => value.clone(),
        };
        out.insert(key.clone(), cleaned);
    }
    if nullable {
        if let Some(Value::String(text)) = out.get("type").cloned() {
            out.insert("type".to_string(), json!([text, "null"]));
        }
    }
    if !out.contains_key("type")
        && ["properties", "required", "additionalProperties"]
            .iter()
            .any(|key| out.contains_key(*key))
    {
        out.insert("type".to_string(), json!("object"));
    }
    Value::Object(out)
}

fn push_tool(tools: &mut Vec<Value>, function: &Value) -> Result<()> {
    let name = function["name"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Error::http(400, "工具定义缺少名称"))?;
    if name.len() > 64 {
        return Err(Error::http(400, "工具名称超过 64 字节上限"));
    }
    let description = truncate_utf8(function["description"].as_str().unwrap_or(""), 4096);
    let raw_parameters = if function["parameters"].is_object() {
        function["parameters"].clone()
    } else {
        json!({ "type": "object", "properties": {} })
    };
    let parameters = sanitize_tool_schema(&raw_parameters, true);
    if parameters.to_string().len() > 262_144 {
        return Err(Error::http(400, "工具参数 schema 超过上限"));
    }
    tools.push(json!({
        "name": name,
        "description": description,
        "input_schema": parameters,
    }));
    Ok(())
}

fn thinking_request(body: &Value, model: &str) -> (Value, bool) {
    let effort = body["reasoning_effort"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(String::from)
        .or_else(|| {
            body["thinking"]["effort"]
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(String::from)
        });
    let thinking_type = body["thinking"]["type"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let disabled_by_flag = body["thinking"].as_bool() == Some(false)
        || matches!(thinking_type.as_str(), "disabled" | "none")
        || matches!(
            body["reasoning_effort"]
                .as_str()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "none" | "off" | "disabled"
        );
    let enabled = match body.get("thinking_mode").and_then(Value::as_bool) {
        Some(value) => value,
        None => {
            !disabled_by_flag
                && (effort.is_some()
                    || matches!(thinking_type.as_str(), "enabled" | "adaptive")
                    || body["thinking"].as_bool() == Some(true))
        }
    };
    if !enabled {
        return (json!({ "enabled": false }), false);
    }
    let mut thinking = json!({ "enabled": true });
    if let Some(level) = effort.as_deref() {
        if let Some(mapped) = effort_for_model(model, level) {
            thinking["effort"] = json!(mapped);
        }
    }
    (thinking, true)
}

fn effort_for_model(model: &str, level: &str) -> Option<&'static str> {
    let mapped = match level.trim().to_ascii_lowercase().as_str() {
        "minimal" | "low" => "low",
        "medium" => "medium",
        "high" | "xhigh" | "max" => "high",
        _ => return None,
    };
    let lower = model.to_ascii_lowercase();
    if lower.contains("atria") {
        return None;
    }
    if lower.contains("glm") || lower.contains("a1.5") {
        return Some(match mapped {
            "low" => "low",
            "medium" => "medium",
            _ => "high",
        });
    }
    if lower == "auto"
        || lower.contains("deepseek")
        || lower.contains("1017")
        || lower.contains("s2.1")
    {
        return Some(if mapped == "low" { "low" } else { "high" });
    }
    None
}

fn tool_choice(body: &Value) -> Value {
    match body.get("tool_choice") {
        Some(Value::String(value)) if value.trim().eq_ignore_ascii_case("none") => {
            json!({ "type": "none" })
        }
        Some(Value::Object(object))
            if object.get("type").and_then(Value::as_str) == Some("none") =>
        {
            json!({ "type": "none" })
        }
        _ => json!({ "type": "auto" }),
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn redact(mut error: Error, secret: &str) -> Error {
    error.message = error.message.replace(secret, "[凭据已隐藏]");
    error
}

pub fn forward(params: &mut Value) -> Result<()> {
    let record = sdk::account()?;
    let secret = &record["secret"];
    let uaa = account::uaa_token(secret);
    if uaa.is_empty() {
        return Err(Error::http(401, "书生·端砚账号缺少 uaa-token，请重新登录"));
    }
    let _ = account::sync_public_view(&record);
    let mut uid = account::sso_uid(secret);
    let mut refreshed_identity = false;
    if uid.is_empty() {
        let who = api::validate_uaa(&uaa)?;
        uid = api::text_field(&who, &["ssoUid"]);
        refreshed_identity = true;
    }
    if uid.is_empty() {
        return Err(Error::http(502, "端砚账号校验结果缺少 ssoUid，无法调用客户端接口"));
    }
    let _ = refreshed_identity;

    let body = sdk::take_body(params).unwrap_or(Value::Null);
    if !body.is_object() {
        return Err(Error::http(400, "请求体必须是 JSON 对象"));
    }
    let messages = body["messages"]
        .as_array()
        .filter(|messages| !messages.is_empty())
        .ok_or_else(|| Error::http(400, "书生·端砚客户端通道请求缺少 messages"))?;
    let conversation = convert_messages(messages)?;
    let tools = convert_tools(&body)?;

    let raw_model = params["wire_model"]
        .as_str()
        .map(str::trim)
        .filter(|model| !model.is_empty())
        .or_else(|| {
            body["model"]
                .as_str()
                .map(str::trim)
                .filter(|model| !model.is_empty())
        })
        .unwrap_or("Auto");
    let model = raw_model
        .strip_prefix("intern-inkstone-desktop/")
        .or_else(|| raw_model.strip_prefix("intern-inkstone-api/"))
        .or_else(|| raw_model.strip_prefix("intern-inkstone-web/"))
        .or_else(|| raw_model.strip_prefix("intern-inkstone/"))
        .unwrap_or(raw_model)
        .to_string();
    if model.is_empty() || model.len() > 120 || model.chars().any(char::is_control) {
        return Err(Error::http(400, "书生·端砚客户端模型名称格式无效"));
    }
    let (thinking, thinking_enabled) = thinking_request(&body, &model);
    let choice = tool_choice(&body);
    let max_output = body["max_completion_tokens"]
        .as_u64()
        .or_else(|| body["max_tokens"].as_u64())
        .filter(|value| *value > 0);

    let conversation_key = if let Some(session) = params["session"]
        .as_str()
        .map(str::trim)
        .filter(|session| !session.is_empty())
    {
        format!("s:{}", sha256_hex(session))
    } else {
        format!("f:{}", conversation.fingerprint)
    };
    let state = sdk::state::conversation_get(&conversation_key, STATE_KEY, STATE_SCHEMA)?;
    let stored_id = state.value["chat_id"].as_i64().filter(|id| *id > 0);
    let stored_count = state.value["sent_count"].as_u64().unwrap_or(0) as usize;
    let reuse =
        state.compatible && stored_id.is_some() && conversation.source_count > stored_count;

    account::unchanged(&record)?;
    let chat_id = if reuse {
        stored_id.unwrap_or(0)
    } else {
        api::desktop_chat_new(&uaa, &uid)?
    };
    account::unchanged(&record)?;

    let turn_id = api::uuid_v4()?;
    let request_id = api::uuid_v4()?;
    let prompt = truncate_chars(&conversation.latest_user_text, 8192);
    let turn_id = api::desktop_turn_start(
        &uaa,
        &uid,
        chat_id,
        &turn_id,
        &model,
        thinking_enabled,
        if prompt.trim().is_empty() { "..." } else { &prompt },
    )?;

    let mut payload = json!({
        "protocol_version": "2.0",
        "inference_kind": "turn",
        "chat_id": chat_id,
        "turn_id": turn_id,
        "request_id": request_id,
        "model": model,
        "messages": conversation.messages,
        "tools": tools,
        "thinking": thinking,
        "system": conversation.system,
        "tool_choice": choice,
        "metadata": { "locale": "zh", "client_version": "0.3.1" },
    });
    if let Some(limit) = max_output {
        payload["max_output_tokens"] = json!(limit);
    }

    account::unchanged(&record)?;
    let mut response = api::desktop_messages(&uaa, &uid, &payload)?;
    account::unchanged(&record)?;
    let content_type = response.headers["content-type"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if content_type.contains("application/json") {
        let bytes = response.bytes(2 * 1024 * 1024)?;
        let payload = api::json_of(&bytes);
        return Err(redact(api::desktop_payload_error(&payload), &uaa));
    }
    if content_type.contains("text/html") {
        return Err(Error::http(502, "端砚客户端通道返回了网页而不是模型回答"));
    }

    let mut decoder = SseDecoder::default();
    let mut stream = StreamState::new(&model);
    let mut failure: Option<Error> = None;
    'outer: loop {
        match response.read() {
            Ok(Some(bytes)) => match decoder.push(&bytes) {
                Ok(events) => {
                    for data in events {
                        if let Err(error) = stream.handle(&data) {
                            failure = Some(error);
                            break 'outer;
                        }
                        if stream.finished {
                            break 'outer;
                        }
                    }
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            },
            Ok(None) => break,
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    if failure.is_none() && !stream.finished {
        match decoder.push(b"\n\n") {
            Ok(events) => {
                for data in events {
                    if let Err(error) = stream.handle(&data) {
                        failure = Some(error);
                        break;
                    }
                    if stream.finished {
                        break;
                    }
                }
            }
            Err(error) => failure = Some(error),
        }
    }
    // 上游偶发在内容结束后直接断流、不给 message_end（实测 3 次，均出现在
    // 数十万 token 的长会话）。只要已经收到过有效输出，就按正常收尾，
    // 不把「用户已经看到完整回答」的请求记成失败。
    if failure.is_none() && !stream.finished && stream.output.meaningful {
        let _ = stream.output.finish("stop");
    }
    if failure.is_none() && !stream.finished {
        failure = Some(Error::http(
            502,
            "端砚客户端对话流提前中断，尚未收到任何有效内容",
        ));
    }
    match failure {
        Some(error) => {
            let error = redact(error, &uaa);
            if stream.output.started && !stream.output.finished {
                sdk::stream_event(&errors::event(&error))?;
            }
            Err(error)
        }
        None => {
            account::unchanged(&record)?;
            let _ = sdk::state::conversation_compare_exchange(
                &conversation_key,
                STATE_KEY,
                STATE_SCHEMA,
                state.revision,
                json!({ "chat_id": chat_id, "sent_count": conversation.source_count }),
                STATE_TTL_MS,
            );
            Ok(())
        }
    }
}
