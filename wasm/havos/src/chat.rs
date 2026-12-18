//! 对话：POST /api/llm/v1/chat/completions（OpenAI 兼容，SSE 直通）。

use agent2api_wasm_sdk::{self as sdk, http, json, sse::SseDecoder, Error, Result, Value};

use crate::{credentials, endpoints};

const REASONING_COALESCE_CHARS: usize = 20;

#[derive(Default)]
struct Output {
    started: bool,
    complete: bool,
    meaningful: bool,
    /// 累积中的 reasoning 碎片
    reasoning: String,
    /// 本批 reasoning 的首帧模板（保留 id/model/created/choices[0] 结构）
    reasoning_tpl: Option<Value>,
}

impl Output {
    fn start(&mut self) -> Result<()> {
        if !self.started {
            sdk::stream_head(200)?;
            self.started = true;
        }
        Ok(())
    }

    /// 把累积的 reasoning 碎片合成一帧发出去（与网关内置上游的 ReasoningCoalescer 同口径）。
    fn flush_reasoning(&mut self) -> Result<()> {
        if self.reasoning.is_empty() {
            return Ok(());
        }
        let Some(mut frame) = self.reasoning_tpl.take() else {
            self.reasoning.clear();
            return Ok(());
        };
        let text = std::mem::take(&mut self.reasoning);
        let mut delta = json!({ "reasoning_content": text });
        if let Some(role) = frame["choices"][0]["delta"].get("role").filter(|v| !v.is_null()) {
            delta["role"] = role.clone();
        }
        frame["choices"][0]["delta"] = delta;
        if let Some(object) = frame.as_object_mut() {
            object.remove("usage");
        }
        self.start()?;
        let bytes = format!("data: {}\n\n", frame).into_bytes();
        sdk::stream_bytes(&bytes)?;
        Ok(())
    }

    fn event(&mut self, data: &str) -> Result<()> {
        if self.complete {
            return Ok(());
        }
        if data.trim() == "[DONE]" {
            self.flush_reasoning()?;
            self.start()?;
            sdk::stream_bytes(b"data: [DONE]\n\n")?;
            self.complete = true;
            return Ok(());
        }
        if let Ok(value) = serde_json::from_str::<Value>(data) {
            if value.get("error").is_some_and(|e| !e.is_null()) && value.get("choices").is_none() {
                let message = value["error"]["message"]
                    .as_str()
                    .or_else(|| value["error"].as_str())
                    .filter(|text| !text.trim().is_empty())
                    .unwrap_or("Havos 上游返回错误")
                    .to_string();
                return Err(Error::http(502, message).with_code("havos_upstream_error"));
            }
            let pure_reasoning = match value["choices"].as_array() {
                Some(choices) if choices.len() == 1 => {
                    let choice = &choices[0];
                    let delta = &choice["delta"];
                    let has_reasoning = delta["reasoning_content"].as_str().is_some_and(|t| !t.is_empty());
                    let no_other = delta["content"].as_str().is_none_or(|t| t.is_empty())
                        && delta.get("tool_calls").is_none_or(|v| v.is_null() || v.as_array().is_some_and(|a| a.is_empty()))
                        && choice["finish_reason"].is_null();
                    has_reasoning && no_other
                }
                _ => false,
            };
            if pure_reasoning {
                let text = value["choices"][0]["delta"]["reasoning_content"].as_str().unwrap_or("");
                if text.is_empty() {
                    return Ok(());
                }
                self.meaningful = true;
                self.reasoning.push_str(text);
                if self.reasoning_tpl.is_none() {
                    self.reasoning_tpl = Some(value);
                }
                if self.reasoning.chars().count() >= REASONING_COALESCE_CHARS {
                    self.flush_reasoning()?;
                }
                return Ok(());
            }
            if let Some(choices) = value["choices"].as_array() {
                for choice in choices {
                    let delta = &choice["delta"];
                    let has_content = delta["content"].as_str().is_some_and(|t| !t.is_empty());
                    let has_reason = delta["reasoning_content"].as_str().is_some_and(|t| !t.is_empty());
                    let has_tools = delta["tool_calls"].as_array().is_some_and(|calls| !calls.is_empty());
                    if has_content || has_reason || has_tools {
                        self.meaningful = true;
                    }
                }
            }
            // 其它事件（正文/工具调用/收尾/usage）：先把攒着的 reasoning 发出去，再原样转发
            self.flush_reasoning()?;
        }
        self.start()?;
        let bytes = format!("data: {data}\n\n").into_bytes();
        sdk::stream_bytes(&bytes)?;
        Ok(())
    }

    fn consume(&mut self, mut response: http::Response) -> Result<()> {
        let content_type = response.headers["content-type"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        if content_type.contains("application/json") {
            let value = response.json()?;
            if value.get("error").is_some_and(|e| !e.is_null()) && value.get("choices").is_none() {
                let message = value["error"]["message"]
                    .as_str()
                    .or_else(|| value["error"].as_str())
                    .unwrap_or("Havos 上游返回错误")
                    .to_string();
                return Err(Error::http(502, message).with_code("havos_upstream_error"));
            }
            let choices = value["choices"]
                .as_array()
                .ok_or_else(|| Error::http(502, "Havos 响应缺少 choices"))?;
            let mut chunk = value.clone();
            chunk["object"] = json!("chat.completion.chunk");
            chunk["choices"] = Value::Array(
                choices
                    .iter()
                    .map(|choice| {
                        let mut choice = choice.clone();
                        choice["delta"] = choice["message"].clone();
                        if let Some(object) = choice.as_object_mut() {
                            object.remove("message");
                        }
                        choice
                    })
                    .collect(),
            );
            self.event(&chunk.to_string())?;
            return self.event("[DONE]");
        }
        let mut decoder = SseDecoder::default();
        while let Some(bytes) = response.read()? {
            for event in decoder.push(&bytes)? {
                self.event(&event)?;
            }
            if self.complete {
                return Ok(());
            }
        }
        if !self.meaningful && !self.complete {
            return Err(Error::http(502, "Havos 对话流提前中断，未收到完整回答"));
        }
        Err(Error::http(502, "Havos 对话流提前中断，未收到 [DONE]"))
    }
}

pub fn forward(params: &mut Value) -> Result<()> {
    let creds = credentials::current()?;
    let mut body = sdk::take_body(params).unwrap_or(Value::Null);
    if !body.is_object() {
        return Err(Error::http(400, "请求体必须是 JSON 对象"));
    }
    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return Err(Error::http(400, "请求缺少模型名称"));
    }
    body["stream"] = json!(true);
    if body.get("stream_options").is_none_or(Value::is_null) {
        body["stream_options"] = json!({ "include_usage": true });
    }
    let url = format!("{}{}", endpoints::BASE, endpoints::CHAT_PATH);
    let headers = json!({
        "content-type": "application/json",
        "accept": "text/event-stream",
        "authorization": format!("Bearer {}", creds.access_token),
        "user-agent": endpoints::USER_AGENT,
        "origin": endpoints::BASE,
        "referer": format!("{}/", endpoints::BASE),
    });
    let bytes = serde_json::to_vec(&body).map_err(|_| Error::http(400, "Havos 请求体无法编码"))?;
    drop(body);
    let response = http::open_raw("POST", &url, headers, Some(&bytes))
        .map_err(|e| Error::http(502, format!("Havos 对话请求失败：{}", e.message)))?;
    drop(bytes);
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let payload: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let message = payload["message"]
            .as_str()
            .or_else(|| payload["error"]["message"].as_str())
            .or_else(|| payload["error"].as_str())
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Havos 对话返回 HTTP {status}"));
        let mapped = match status {
            401 => 401,
            403 => 403,
            429 => 429,
            _ => 502,
        };
        return Err(Error::http(mapped, message).with_code("havos_chat_http_error"));
    }
    let mut output = Output::default();
    match output.consume(response) {
        Ok(()) => Ok(()),
        Err(error) if output.started => {
            sdk::stream_event(&json!({ "error": { "message": error.message, "type": "upstream_error" } }))?;
            Err(error)
        }
        Err(error) => Err(error),
    }
}
