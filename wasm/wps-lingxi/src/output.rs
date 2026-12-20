//! OpenAI 流式输出：角色帧 → 内容/思考增量 → 终帧 → [DONE]。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_TOTAL: usize = 16 * 1024 * 1024;

pub struct Output {
    id: String,
    model: String,
    created: i64,
    head: bool,
    ended: bool,
    bytes: usize,
}

impl Output {
    pub fn new(model: &str) -> Self {
        let tail = crate::util::trace_id().unwrap_or_else(|_| "local".to_string());
        let cut = tail.len().min(24);
        Self {
            id: format!("chatcmpl-{}", &tail[..cut]),
            model: model.to_string(),
            created: sdk::now() / 1000,
            head: false,
            ended: false,
            bytes: 0,
        }
    }

    pub fn begin(&mut self) -> Result<()> {
        if self.head {
            return Err(Error::http(502, "重复发送响应头"));
        }
        sdk::stream_head(200)?;
        self.head = true;
        self.frame(json!({ "role": "assistant" }), None, None)
    }

    fn ensure_started(&mut self) -> Result<()> {
        if self.head { return Ok(()); }
        self.begin()
    }

    pub fn started(&self) -> bool {
        self.head
    }

    pub fn text(&mut self, delta: &str) -> Result<()> {
        if delta.is_empty() { return Ok(()); }
        self.ensure_started()?;
        self.frame(json!({ "content": delta }), None, None)
    }

    pub fn reasoning(&mut self, delta: &str) -> Result<()> {
        if delta.is_empty() { return Ok(()); }
        self.ensure_started()?;
        self.frame(json!({ "reasoning_content": delta }), None, None)
    }

    /// OpenAI 流式 tool_calls 增量：delta 是单条 {index, id?, type?, function?}。
    pub fn tool_call(&mut self, delta: Value) -> Result<()> {
        self.ensure_started()?;
        self.frame(json!({ "tool_calls": [delta] }), None, None)
    }

    pub fn finish(&mut self, reason: &str, usage: Option<Value>) -> Result<()> {
        if !self.head || self.ended {
            return Err(Error::http(502, "响应未开始或已结束"));
        }
        self.frame(json!({}), Some(reason), None)?;
        if let Some(usage) = usage {
            self.frame(Value::Null, None, Some(usage))?;
        }
        self.send(b"data: [DONE]\n\n")?;
        self.ended = true;
        Ok(())
    }

    pub fn failure(&mut self, error: &Error) -> Result<()> {
        if !self.head || self.ended { return Ok(()); }
        self.ended = true;
        let value = json!({ "error": { "message": error.message, "type": "upstream_error",
            "code": error.code, "status": error.status } });
        let text = serde_json::to_string(&value)
            .map_err(|_| Error::http(502, "错误帧无法编码"))?;
        self.send(format!("data: {text}\n\n").as_bytes())
    }

    fn frame(&mut self, delta: Value, finish: Option<&str>, usage: Option<Value>) -> Result<()> {
        let choices = if usage.is_some() {
            json!([])
        } else {
            json!([{ "index": 0, "delta": delta, "finish_reason": finish }])
        };
        let mut value = json!({ "id": self.id, "object": "chat.completion.chunk",
            "created": self.created, "model": self.model, "choices": choices });
        if let Some(usage) = usage { value["usage"] = usage; }
        let text = serde_json::to_string(&value)
            .map_err(|_| Error::http(502, "响应帧无法编码"))?;
        if text.len() > MAX_FRAME {
            return Err(Error::http(502, "单帧响应超过 2 MiB"));
        }
        self.send(format!("data: {text}\n\n").as_bytes())
    }

    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.bytes = self.bytes
            .checked_add(bytes.len())
            .filter(|bytes| *bytes <= MAX_TOTAL)
            .ok_or_else(|| Error::http(502, "全部响应帧超过 16 MiB"))?;
        sdk::stream_bytes(bytes).map_err(|_| {
            Error::http(499, "下游响应已关闭，未重发上游请求")
                .with_code("wps_lingxi_output_unconfirmed")
        })
    }
}
