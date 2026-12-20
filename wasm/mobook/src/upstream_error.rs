//! 墨宝 `autoroute` 网关的 `router_error_v1` 会把具体原因藏在
//! `details`（例如 `gateway_error_message = "1003-额度不足请充值"`），而顶层
//! `error.message` 只给一句 `Gateway reported a user or credential error`。
//!
//! 这里把 SSE 流里的错误事件改写为具体文案，并供非 2xx 响应和错误分类复用。
//! 不会改动正常 token 文本帧，也不会重排推理正文。

use agent2api_wasm_sdk::{json, Value};

const GENERIC_MESSAGE: &str = "Gateway reported a user or credential error";

fn non_empty(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn details_of(error: &Value) -> Option<&Value> {
    error
        .get("details")
        .filter(|value| value.is_object())
        .or_else(|| error.get("data").and_then(|value| value.get("details")))
        .filter(|value| value.is_object())
}

/// 取出可展示的具体错误文案；只拿到笼统文案或没有细节时返回 None。
pub fn specific_message(value: &Value) -> Option<String> {
    let error = value.get("error").filter(|value| value.is_object());
    let target = error.unwrap_or(value);
    if let Some(details) = details_of(target) {
        if let Some(message) = non_empty(details.get("gateway_error_message")) {
            return Some(message);
        }
        if let Some(kind) = non_empty(details.get("gateway_error_type")) {
            let label = match kind.as_str() {
                "INSUFFICIENT_BALANCE" => "账户额度不足，请充值（INSUFFICIENT_BALANCE）",
                "UNAUTHORIZED" | "INVALID_CREDENTIAL" | "AUTHENTICATION_FAILED" => {
                    "身份凭据无效，请重新登录（INVALID_CREDENTIAL）"
                }
                "PERMISSION_DENIED" | "FORBIDDEN" => "账号权限不足（PERMISSION_DENIED）",
                "ACCOUNT_DISABLED" | "ACCOUNT_SUSPENDED" => "账号已被禁用（ACCOUNT_DISABLED）",
                "SUBSCRIPTION_EXPIRED" | "PLAN_EXPIRED" => "订阅或套餐已到期（SUBSCRIPTION_EXPIRED）",
                _ => return Some(format!("上游错误类型：{kind}")),
            };
            return Some(label.to_string());
        }
    }
    let direct = non_empty(target.get("message"));
    match direct {
        Some(message) if message != GENERIC_MESSAGE => Some(message),
        _ => None,
    }
}

/// 从完整响应体或 `data: {...}` SSE 文本里找出具体错误文案。
pub fn specific_message_from_bytes(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(value) = parse_payload(text) {
        if let Some(message) = specific_message(&value) {
            return Some(message);
        }
    }
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("data:") else {
            continue;
        };
        if let Some(value) = parse_payload(rest.trim()) {
            if let Some(message) = specific_message(&value) {
                return Some(message);
            }
        }
    }
    None
}

/// 解析 JSON 或 SSE 行中的 JSON；解析失败返回 None。
pub fn parse_payload(text: &str) -> Option<Value> {
    let text = text.trim();
    if text.is_empty() || text == "[DONE]" {
        return None;
    }
    serde_json::from_str::<Value>(text).ok().or_else(|| {
        let rest = text.strip_prefix("data:")?.trim();
        serde_json::from_str::<Value>(rest).ok()
    })
}

/// 把一行 SSE 的 `error.message` 换成具体文案；不需要改时返回 None。
pub fn rewrite_sse_line(line: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(line).ok()?;
    let (body, ending) = if let Some(body) = text.strip_suffix('\n') {
        if let Some(body) = body.strip_suffix('\r') {
            (body, "\r\n")
        } else {
            (body, "\n")
        }
    } else {
        (text, "")
    };
    let rest = body.strip_prefix("data:")?;
    let payload = rest.trim_start_matches([' ', '\t']);
    let value = parse_payload(payload)?;
    let specific = specific_message(&value)?;
    let mut value = value;
    let error = value.get_mut("error")?.as_object_mut()?;
    let current = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !current.is_empty() && current != GENERIC_MESSAGE && current == specific {
        return None;
    }
    error.insert("message".to_string(), json!(specific));
    let rendered = serde_json::to_string(&value).ok()?;
    let gap = &rest[..rest.len() - payload.len()];
    Some(format!("data:{gap}{rendered}{ending}").into_bytes())
}

/// 按行缓存的 SSE 改写器。未凑满一行的字节留在缓冲区，凑满后原样或改写后下发。
#[derive(Default)]
pub struct ErrorTextPatcher {
    pending: Vec<u8>,
}

impl ErrorTextPatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Option<Vec<u8>> {
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(self.pending.len());
        let mut consumed = 0usize;
        while let Some(relative) = self.pending[consumed..].iter().position(|byte| *byte == b'\n') {
            let end = consumed + relative + 1;
            let line = &self.pending[consumed..end];
            match rewrite_sse_line(line) {
                Some(patched) => out.extend_from_slice(&patched),
                None => out.extend_from_slice(line),
            }
            consumed = end;
        }
        if consumed > 0 {
            self.pending.drain(..consumed);
        }
        (!out.is_empty()).then_some(out)
    }

    pub fn finish(&mut self) -> Option<Vec<u8>> {
        if self.pending.is_empty() {
            return None;
        }
        let line = std::mem::take(&mut self.pending);
        Some(rewrite_sse_line(&line).unwrap_or(line))
    }
}

/// 上游流刚建立时先看一眼第一条事件：错误可能藏在 HTTP 200 的 SSE 里，
/// 这时必须在给客户端发 200 之前识别出来，才能走重试/报错。
pub enum InitialEvent {
    NeedMore,
    Data,
    Error(Value),
}

fn is_error_value(value: &Value) -> bool {
    value.get("error").is_some_and(|error| {
        !error.is_null()
            && *error != Value::Bool(false)
            && error.as_str().is_none_or(|text| !text.trim().is_empty())
    })
}

fn event_for_value(value: Value) -> InitialEvent {
    if is_error_value(&value) {
        InitialEvent::Error(value)
    } else {
        InitialEvent::Data
    }
}

pub fn initial_sse_event(buffer: &[u8]) -> InitialEvent {
    let trimmed = buffer.trim_ascii_start();
    if trimmed.starts_with(b"{") {
        if let Ok(text) = std::str::from_utf8(trimmed) {
            if let Ok(value) = serde_json::from_str::<Value>(text.trim_end()) {
                return event_for_value(value);
            }
        }
    }
    for line in buffer.split_inclusive(|byte| *byte == b'\n') {
        if !line.ends_with(b"\n") {
            continue;
        }
        let Ok(text) = std::str::from_utf8(line) else { continue; };
        let body = text.trim_end_matches('\n').trim_end_matches('\r');
        let Some(rest) = body.strip_prefix("data:") else { continue; };
        let payload = rest.trim();
        if payload.is_empty() {
            continue;
        }
        if payload == "[DONE]" {
            return InitialEvent::Data;
        }
        let Some(value) = parse_payload(payload) else {
            return InitialEvent::Data;
        };
        return event_for_value(value);
    }
    if buffer.len() > 256 * 1024 {
        InitialEvent::Data
    } else {
        InitialEvent::NeedMore
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_balance_detail_from_router_error() {
        let raw = r#"{"error":{"code":"AR_AUTH_REJECTED","message":"Gateway reported a user or credential error","details":{"gateway_error_code":"1003","gateway_error_message":"1003-额度不足请充值","gateway_error_type":"INSUFFICIENT_BALANCE","normalized_category":"USER_OR_CREDENTIAL"}}}"#;
        let value = parse_payload(raw).unwrap();
        assert_eq!(specific_message(&value).as_deref(), Some("1003-额度不足请充值"));
    }

    #[test]
    fn rewrites_generic_sse_message_and_keeps_details() {
        let line = "data: {\"error\":{\"code\":\"AR_AUTH_REJECTED\",\"message\":\"Gateway reported a user or credential error\",\"details\":{\"gateway_error_message\":\"1003-额度不足请充值\",\"gateway_error_type\":\"INSUFFICIENT_BALANCE\"}}}\n";
        let patched = String::from_utf8(rewrite_sse_line(line.as_bytes()).unwrap()).unwrap();
        assert!(patched.contains("\"message\":\"1003-额度不足请充值\""));
        assert!(patched.contains("INSUFFICIENT_BALANCE"));
        assert!(patched.starts_with("data: "));
        assert!(patched.ends_with('\n'));
    }

    #[test]
    fn patches_error_split_across_chunks() {
        let first = b"data: {\"error\":{\"message\":\"Gateway reported a user or credential error\",";
        let second = b"\"details\":{\"gateway_error_message\":\"1003-\xe9\xa2\x9d\xe5\xba\xa6\xe4\xb8\x8d\xe8\xb6\xb3\xe8\xaf\xb7\xe5\x85\x85\xe5\x80\xbc\"}}}\n";
        let mut patcher = ErrorTextPatcher::new();
        assert!(patcher.push(first).is_none());
        let out = String::from_utf8(patcher.push(second).unwrap()).unwrap();
        assert!(out.contains("1003-额度不足请充值"));
        assert!(patcher.finish().is_none());
    }

    #[test]
    fn leaves_normal_frames_untouched() {
        let line = "data: {\"choices\":[{\"delta\":{\"content\":\"正常文本\"}}]}\n";
        assert!(rewrite_sse_line(line.as_bytes()).is_none());
        let mut patcher = ErrorTextPatcher::new();
        assert_eq!(patcher.push(line.as_bytes()).as_deref(), Some(line.as_bytes()));
    }

    #[test]
    fn recognizes_sse_error_before_head() {
        assert!(matches!(
            initial_sse_event(b"data: {\"error\":{\"message\":\"missing reasoning_content\"}}\n\n"),
            InitialEvent::Error(_)
        ));
        assert!(matches!(
            initial_sse_event(b"{\"error\":{\"message\":\"missing reasoning_content\"}}"),
            InitialEvent::Error(_)
        ));
        assert!(matches!(
            initial_sse_event(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"),
            InitialEvent::Data
        ));
        assert!(matches!(
            initial_sse_event(b"data: {\"choices\":[{\"delta\":{\"content\":\""),
            InitialEvent::NeedMore
        ));
    }
}
