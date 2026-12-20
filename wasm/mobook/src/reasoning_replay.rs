//! 思考模式工具调用的 `reasoning_content` 回放缓存。
//!
//! 墨宝上游的 DeepSeek 思考模式要求：带 `tool_calls` 的 assistant 消息在下一轮
//! 连同 tool 结果发回时，必须原样回传该轮的 `reasoning_content`。聊天客户端
//! 常把这份字段丢掉，所以插件在透传上游 SSE 的同时旁路抓取 reasoning，按
//! `tool_call_id` 存进当前账号的插件状态，下一轮转发前自动回填。
//!
//! 约束：
//! - 发给客户端的字节保持不变，抓取只读副本；
//! - 状态失败一律吞掉，不影响正常转发；
//! - 账号级状态由宿主按账号隔离，这里只维护当前账号的一张有界表。

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use agent2api_wasm_sdk::{
    self as sdk, json,
    state::{self, Scope},
    Value,
};

const STATE_KEY: &str = "reasoning-replay";
const SCHEMA: u32 = 1;
/// 跨轮工具调用通常在一两分钟内完成；长任务/中断续跑仍可能跨越数小时。
const TTL_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_ENTRIES: usize = 256;
/// 宿主账号级单个 state 值上限 256 KiB，留出余量。
const MAX_STATE_BYTES: usize = 240 * 1024;
const MAX_REASONING_BYTES: usize = 192 * 1024;
/// 单行 SSE 迟迟不结束时的保护阈值，避免异常上游撑大插件内存。
const MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct ChoiceState {
    reasoning: String,
    content: String,
    tool_ids: Vec<String>,
    finished: bool,
}

/// 只读旁路：从发给客户端的 SSE 副本里提取 reasoning 与 tool_call id。
#[derive(Default)]
pub struct StreamCapture {
    pending: Vec<u8>,
    choices: BTreeMap<u64, ChoiceState>,
    done: bool,
    abandoned: bool,
    committed: bool,
}

impl StreamCapture {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入一个上游分片；不改写、不延迟调用方随后发送的原始字节。
    pub fn feed(&mut self, chunk: &[u8]) {
        if self.abandoned {
            return;
        }
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(chunk);
        let mut start = 0usize;
        while let Some(offset) = data[start..].iter().position(|byte| *byte == b'\n') {
            let end = start + offset;
            let mut line = &data[start..end];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            self.consume_line(line);
            start = end + 1;
        }
        if start < data.len() {
            let rest = &data[start..];
            if rest.len() > MAX_PENDING_BYTES {
                self.abandoned = true;
                self.pending.clear();
            } else {
                self.pending.extend_from_slice(rest);
            }
        }
    }

    fn consume_line(&mut self, line: &[u8]) {
        if self.abandoned {
            return;
        }
        let Ok(line) = std::str::from_utf8(line) else {
            return;
        };
        let Some(rest) = line.trim_end_matches('\r').strip_prefix("data:") else {
            return;
        };
        let payload = rest.strip_prefix(' ').unwrap_or(rest).trim();
        if payload.is_empty() {
            return;
        }
        if payload == "[DONE]" {
            self.done = true;
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(payload) else {
            return;
        };
        let Some(choices) = value.get("choices").and_then(Value::as_array) else {
            return;
        };
        for choice in choices {
            let index = choice.get("index").and_then(Value::as_u64).unwrap_or(0);
            let state = self.choices.entry(index).or_default();
            if let Some(delta) = choice.get("delta") {
                if let Some(content) = delta.get("content").and_then(Value::as_str) {
                    if !content.is_empty() {
                        state.content.push_str(content);
                    }
                }
                let reasoning = delta
                    .get("reasoning_content")
                    .and_then(Value::as_str)
                    .or_else(|| delta.get("reasoning").and_then(Value::as_str));
                if let Some(text) = reasoning {
                    if !text.is_empty() {
                        state.reasoning.push_str(text);
                    }
                }
                if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for call in tool_calls {
                        if let Some(id) = call.get("id").and_then(Value::as_str) {
                            if !id.is_empty() && !state.tool_ids.iter().any(|known| known == id) {
                                state.tool_ids.push(id.to_string());
                            }
                        }
                    }
                }
            }
            if choice
                .get("finish_reason")
                .and_then(Value::as_str)
                .is_some_and(|reason| !reason.is_empty())
            {
                state.finished = true;
            }
        }
    }

    /// 一轮完整响应到齐后，返回待缓存的 (消息键, reasoning)。
    /// tool call 用 id 建键；没有 tool call 的最终回答按正文哈希建键，
    /// 这样下一轮多轮历史里的所有 assistant 消息都能找回原始思考内容。
    fn completed_pairs(&self) -> Vec<(String, String)> {
        let complete = self.done || self.choices.values().any(|choice| choice.finished);
        if !complete || self.abandoned {
            return Vec::new();
        }
        let mut pairs = Vec::new();
        for choice in self.choices.values() {
            if choice.reasoning.is_empty() {
                continue;
            }
            for id in &choice.tool_ids {
                pairs.push((id.clone(), choice.reasoning.clone()));
            }
            if !choice.content.is_empty() {
                pairs.push((content_key(&choice.content), choice.reasoning.clone()));
            }
        }
        pairs
    }

    /// 在把终结分片（finish_reason / [DONE]）交给客户端**之前**落盘，
    /// 避免客户端收到终止信号后立刻发起下一次工具调用时读到旧缓存。
    pub fn commit(&mut self) {
        if self.committed || self.abandoned {
            return;
        }
        let complete = self.done || self.choices.values().any(|choice| choice.finished);
        if !complete {
            return;
        }
        self.committed = true;
        let pairs = self.completed_pairs();
        if !pairs.is_empty() {
            remember(pairs);
        }
    }

    /// 流结束后调用；不完整的流直接丢弃，不写入半截 reasoning。
    pub fn finish(mut self) {
        self.commit();
    }
}

fn ensure_document(mut document: Value) -> Value {
    if !document.is_object() {
        return json!({ "entries": {} });
    }
    if !document.get("entries").is_some_and(Value::is_object) {
        if let Some(object) = document.as_object_mut() {
            object.insert("entries".to_string(), json!({}));
        }
    }
    document
}

fn lookup_reasoning<'a>(document: &'a Value, id: &str, now: i64) -> Option<&'a str> {
    let entry = document.get("entries")?.as_object()?.get(id)?;
    let expires_at = entry.get("expiresAt").and_then(Value::as_i64)?;
    if expires_at <= now {
        return None;
    }
    entry.get("reasoning").and_then(Value::as_str).filter(|text| !text.is_empty())
}

fn content_key(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    format!("content:{}", &format!("{:x}", digest)[..32])
}

fn message_content_text(message: &Value) -> Option<String> {
    match message.get("content")? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Array(parts) => {
            let mut out = String::new();
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                }
            }
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}

fn is_missing_reasoning(message: &Value) -> bool {
    if message.get("role").and_then(Value::as_str) != Some("assistant") {
        return false;
    }
    !message
        .get("reasoning_content")
        .and_then(Value::as_str)
        .is_some_and(|text| !text.is_empty())
}

fn has_tool_context(messages: &[Value]) -> bool {
    messages.iter().any(|message| {
        message.get("role").and_then(Value::as_str) == Some("tool")
            || (message.get("role").and_then(Value::as_str) == Some("assistant")
                && message
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|calls| !calls.is_empty()))
    })
}

/// 思维链出现 tool call 后，历史里的每个 assistant 消息都必须回传
/// reasoning_content。按 tool_call id 补工具消息，按正文哈希补普通最终回答；
/// 扫描全部历史，不再只限于最后一个 user 之后。
pub fn restore_reasoning(payload: &mut Value) {
    let Some(messages) = payload.get("messages").and_then(Value::as_array) else {
        return;
    };
    if !has_tool_context(messages) || !messages.iter().any(is_missing_reasoning) {
        return;
    }
    let Ok(snapshot) = state::get(Scope::Account, STATE_KEY, SCHEMA) else {
        return;
    };
    if !snapshot.compatible {
        return;
    }
    let document = ensure_document(snapshot.value);
    apply_reasoning(payload, &document, sdk::now());
}

fn apply_reasoning(payload: &mut Value, document: &Value, now: i64) {
    let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    if !has_tool_context(messages) {
        return;
    }
    for message in messages.iter_mut() {
        if !is_missing_reasoning(message) {
            continue;
        }
        if let Some(reasoning) = message
            .get("reasoning")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
        {
            if let Some(object) = message.as_object_mut() {
                object.insert("reasoning_content".to_string(), Value::String(reasoning));
            }
            continue;
        }
        let ids: Vec<String> = message
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|call| call.get("id").and_then(Value::as_str))
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .collect();
        let mut matched: Option<String> = None;
        let mut conflict = false;
        for id in &ids {
            if let Some(reasoning) = lookup_reasoning(&document, id, now) {
                if let Some(previous) = &matched {
                    if previous != reasoning {
                        conflict = true;
                        break;
                    }
                } else {
                    matched = Some(reasoning.to_string());
                }
            }
        }
        if matched.is_none() && !conflict {
            if let Some(text) = message_content_text(message) {
                if let Some(reasoning) = lookup_reasoning(&document, &content_key(&text), now) {
                    matched = Some(reasoning.to_string());
                }
            }
        }
        if conflict {
            continue;
        }
        if let Some(reasoning) = matched {
            if let Some(object) = message.as_object_mut() {
                object.insert("reasoning_content".to_string(), Value::String(reasoning));
            }
        } else if let Some(object) = message.as_object_mut() {
            // 空字符串会被上游当成“没有回传思考内容”；缓存缺失时删掉，交给关闭思考的重试兜底。
            if object.get("reasoning_content").and_then(Value::as_str) == Some("") {
                object.remove("reasoning_content");
            }
        }
    }
}

fn document_length(document: &Value) -> usize {
    serde_json::to_vec(document)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX)
}

fn entries_len(document: &Value) -> usize {
    document
        .get("entries")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len)
}

fn evict_oldest(document: &mut Value) -> bool {
    let Some(entries) = document.get_mut("entries").and_then(Value::as_object_mut) else {
        return false;
    };
    let Some(key) = entries
        .iter()
        .min_by_key(|(_, entry)| {
            entry
                .get("expiresAt")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MIN)
        })
        .map(|(key, _)| key.clone())
    else {
        return false;
    };
    entries.remove(&key).is_some()
}

fn remember(pairs: Vec<(String, String)>) {
    let pairs: Vec<(String, String)> = pairs
        .into_iter()
        .filter(|(id, reasoning)| !id.is_empty() && reasoning.len() <= MAX_REASONING_BYTES)
        .collect();
    if pairs.is_empty() {
        return;
    }
    let now = sdk::now();
    let expires_at = now.saturating_add(TTL_MS);
    for _ in 0..3 {
        let Ok(snapshot) = state::get(Scope::Account, STATE_KEY, SCHEMA) else {
            return;
        };
        if !snapshot.compatible {
            return;
        }
        let mut document = ensure_document(snapshot.value);
        {
            let Some(entries) = document.get_mut("entries").and_then(Value::as_object_mut) else {
                return;
            };
            entries.retain(|_, entry| {
                entry
                    .get("expiresAt")
                    .and_then(Value::as_i64)
                    .is_some_and(|expires| expires > now)
            });
            for (id, reasoning) in &pairs {
                entries.insert(
                    id.clone(),
                    json!({ "reasoning": reasoning, "expiresAt": expires_at }),
                );
            }
        }
        while document_length(&document) > MAX_STATE_BYTES || entries_len(&document) > MAX_ENTRIES {
            if !evict_oldest(&mut document) {
                break;
            }
        }
        if document_length(&document) > MAX_STATE_BYTES || entries_len(&document) == 0 {
            return;
        }
        match state::compare_exchange(
            Scope::Account,
            STATE_KEY,
            SCHEMA,
            snapshot.revision,
            document,
            0,
        ) {
            Ok(true) => return,
            Ok(false) => continue,
            Err(_) => return,
        }
    }
}

/// 判断错误文案是否是上游明确报“思考模式缺少 reasoning_content”。
pub fn is_missing_reasoning_message(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("reasoning_content")
        && lower.contains("thinking mode")
        && lower.contains("passed back")
}

/// 只针对上游明确返回“缺思考内容”的 non-2xx 错误做一次非思考兜底。
pub fn is_missing_reasoning_error(status: u16, detail: &str) -> bool {
    if status < 400 {
        return false;
    }
    is_missing_reasoning_message(detail)
}

/// 仅用于缓存缺失后的重试：显式关闭思考，避免上游在字段缺失时默认回到思考模式。
pub fn strip_thinking(payload: &mut Value) -> bool {
    let Some(object) = payload.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for key in ["reasoning_effort", "reasoning", "reasoning_summary"] {
        if object.remove(key).is_some() {
            changed = true;
        }
    }
    let already_disabled = object
        .get("thinking")
        .and_then(|value| value.get("type"))
        .and_then(Value::as_str)
        == Some("disabled");
    if !already_disabled {
        object.insert("thinking".to_string(), json!({ "type": "disabled" }));
        changed = true;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_reasoning_and_tool_calls_across_chunks() {
        let mut capture = StreamCapture::new();
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"\\u5148\\u60f3\",\"tool_calls\":[{\"index\":0,\"id\":\"call_a\"}]}}]}\n\n",
        );
        capture.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"");
        capture.feed(b"\\u4e00\\u6b65\"}}]}\n\n");
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n",
        );
        assert_eq!(
            capture.completed_pairs(),
            vec![("call_a".to_string(), "先想一步".to_string())]
        );
    }

    #[test]
    fn ignores_incomplete_stream() {
        let mut capture = StreamCapture::new();
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"half\",\"tool_calls\":[{\"id\":\"call_x\"}]}}]}\n\n",
        );
        assert!(capture.completed_pairs().is_empty());
    }

    #[test]
    fn does_not_cache_empty_reasoning_for_finished_tool_call() {
        let mut capture = StreamCapture::new();
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_empty\"}]}}]}\n\n",
        );
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        );
        assert!(capture.completed_pairs().is_empty());
    }

    #[test]
    fn detects_exact_missing_reasoning_error() {
        assert!(is_missing_reasoning_error(
            502,
            "The `reasoning_content` in the thinking mode must be passed back to the API."
        ));
        assert!(!is_missing_reasoning_error(502, "upstream unavailable"));
        assert!(!is_missing_reasoning_error(
            200,
            "reasoning_content thinking mode passed back"
        ));
        assert!(is_missing_reasoning_message(
            "The `reasoning_content` in the thinking mode must be passed back to the API."
        ));
    }

    #[test]
    fn restores_reasoning_across_all_turns() {
        let document = json!({
            "entries": {
                "old": { "reasoning": "旧轮", "expiresAt": 2000 },
                "a": { "reasoning": "先想一步", "expiresAt": 2000 },
                "b": { "reasoning": "先想一步", "expiresAt": 2000 },
                "keep": { "reasoning": "缓存里", "expiresAt": 2000 }
            }
        });
        let mut payload = json!({
            "messages": [
                { "role": "user", "content": "old" },
                { "role": "assistant", "content": null, "tool_calls": [{ "id": "old" }] },
                { "role": "tool", "tool_call_id": "old", "content": "ok" },
                { "role": "user", "content": "now" },
                {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{ "id": "a" }, { "id": "b" }]
                },
                { "role": "tool", "tool_call_id": "a", "content": "ok" },
                { "role": "tool", "tool_call_id": "b", "content": "ok" },
                {
                    "role": "assistant",
                    "content": null,
                    "reasoning_content": "已有原文",
                    "tool_calls": [{ "id": "keep" }]
                }
            ]
        });
        apply_reasoning(&mut payload, &document, 1000);
        let messages = payload["messages"].as_array().unwrap();
        assert_eq!(messages[1]["reasoning_content"], "旧轮");
        assert_eq!(messages[4]["reasoning_content"], "先想一步");
        assert_eq!(messages[7]["reasoning_content"], "已有原文");
    }

    #[test]
    fn removes_empty_reasoning_when_cache_is_empty() {
        let document = json!({
            "entries": { "empty": { "reasoning": "", "expiresAt": 2000 } }
        });
        let mut payload = json!({
            "messages": [
                { "role": "user", "content": "go" },
                {
                    "role": "assistant",
                    "content": null,
                    "reasoning_content": "",
                    "tool_calls": [{ "id": "empty" }]
                },
                { "role": "tool", "tool_call_id": "empty", "content": "ok" }
            ]
        });
        apply_reasoning(&mut payload, &document, 1000);
        assert!(payload["messages"][1].get("reasoning_content").is_none());
    }

    #[test]
    fn fallback_explicitly_disables_thinking() {
        let mut payload = json!({
            "model": "deepseek-v4.1-flash-1214",
            "reasoning_effort": "high",
            "reasoning_summary": "auto",
            "thinking": { "type": "enabled" },
            "messages": []
        });
        assert!(strip_thinking(&mut payload));
        assert_eq!(payload["thinking"]["type"], "disabled");
        assert!(payload.get("reasoning_effort").is_none());
        assert!(payload.get("reasoning_summary").is_none());
        assert!(!strip_thinking(&mut payload));
    }

    #[test]
    fn captures_and_restores_final_answer_reasoning() {
        let mut capture = StreamCapture::new();
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"\\u601d\\u8003\"}}]}\n\n",
        );
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\\u7b54\\u6848\"}}]}\n\n",
        );
        capture.feed(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        );
        let pairs = capture.completed_pairs();
        assert_eq!(
            pairs,
            vec![(content_key("答案"), "思考".to_string())]
        );
        let entries: serde_json::Map<String, Value> = pairs
            .into_iter()
            .map(|(key, reasoning)| (key, json!({ "reasoning": reasoning, "expiresAt": 2000 })))
            .collect();
        let document = json!({ "entries": Value::Object(entries) });
        let mut payload = json!({
            "messages": [
                { "role": "user", "content": "go" },
                { "role": "assistant", "content": "", "tool_calls": [{ "id": "call_a" }] },
                { "role": "tool", "tool_call_id": "call_a", "content": "ok" },
                { "role": "assistant", "content": "答案" },
                { "role": "user", "content": "继续" }
            ]
        });
        apply_reasoning(&mut payload, &document, 1000);
        assert_eq!(payload["messages"][3]["reasoning_content"], "思考");
    }

    #[test]
    fn copies_existing_reasoning_field_for_tool_history() {
        let document = json!({ "entries": {} });
        let mut payload = json!({
            "messages": [
                { "role": "user", "content": "go" },
                {
                    "role": "assistant",
                    "content": "答案",
                    "reasoning": "已有思考",
                    "tool_calls": [{ "id": "call_a" }]
                },
                { "role": "tool", "tool_call_id": "call_a", "content": "ok" }
            ]
        });
        apply_reasoning(&mut payload, &document, 1000);
        assert_eq!(payload["messages"][1]["reasoning_content"], "已有思考");
    }
}
