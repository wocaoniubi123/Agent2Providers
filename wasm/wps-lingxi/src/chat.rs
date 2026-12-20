//! 对话：POST /api/public/v1/agent-runtime/chat/completions（SSE，WPS-2 签名）。

use agent2api_wasm_sdk::state::{self, Scope};
use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::{credentials, endpoints, output::Output, sign, util};

/// 把 OpenAI 的 messages 转成 WPS 的 messages；system/developer 内容拼到 context 前。
fn convert_messages(rows: &[Value]) -> (String, Vec<Value>) {
    let mut system = String::new();
    let mut out: Vec<Value> = Vec::new();
    for row in rows {
        let role = row["role"].as_str().unwrap_or("user");
        let text = content_text(&row["content"]);
        if text.trim().is_empty() { continue; }
        match role {
            "system" | "developer" => {
                if !system.is_empty() { system.push_str("\n\n"); }
                system.push_str(&text);
            }
            "user" => {
                if !text.trim().is_empty() {
                    out.push(json!({ "role": "user", "content": text }));
                }
            }
            "assistant" => {
                let tool_calls = &row["tool_calls"];
                let has_calls = tool_calls.as_array().is_some_and(|list| !list.is_empty());
                if text.trim().is_empty() && !has_calls { continue; }
                let mut message = json!({ "role": "assistant", "content": text });
                if has_calls { message["tool_calls"] = tool_calls.clone(); }
                out.push(message);
            }
            "tool" => {
                let call_id = row["tool_call_id"].as_str().unwrap_or("");
                out.push(json!({ "role": "tool", "tool_call_id": call_id, "content": text }));
            }
            _ => {}
        }
    }
    (system, out)
}

fn content_text(content: &Value) -> String {
    if let Some(text) = content.as_str() { return text.to_string(); }
    let Some(parts) = content.as_array() else { return String::new(); };
    let mut out = String::new();
    for part in parts {
        if let Some(text) = part.as_str() {
            out.push_str(text);
            continue;
        }
        if part["type"].as_str() == Some("text") {
            if let Some(text) = part["text"].as_str() {
                out.push_str(text);
            }
        }
    }
    out
}

fn last_user_text(rows: &[Value]) -> String {
    for row in rows.iter().rev() {
        if row["role"].as_str() == Some("user") {
            return content_text(&row["content"]);
        }
    }
    String::new()
}

/// WPS 灵犀的 tools 不接受 JSON Schema 的数组式 `type`（如 ["string","number"]、["number","null"]），
/// 会回 HTTP 400 InvalidArgument 参数错误；出站前把数组 type 归一成单个字符串（取第一个非 null）。
fn sanitize_schema(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(Value::Array(types)) = map.get("type") {
                let chosen = types
                    .iter()
                    .filter_map(Value::as_str)
                    .find(|kind| *kind != "null")
                    .unwrap_or("string")
                    .to_string();
                map.insert("type".to_string(), json!(chosen));
            }
            for (_, child) in map.iter_mut() {
                sanitize_schema(child);
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                sanitize_schema(item);
            }
        }
        _ => {}
    }
}

fn random_hex(len: usize) -> Result<String> {
    let value = sdk::host("random.bytes", json!({ "length": len }))?;
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|_| Error::http(503, "主程序随机数格式无效"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn uuid_from(hex: &str) -> String {
    if hex.len() >= 32 {
        format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
    } else {
        hex.to_string()
    }
}

fn post_json(credentials: &credentials::Credentials, path: &str, body: &Value) -> Result<Value> {
    let url = format!("{}{}", endpoints::BASE, path);
    let headers = json!({
        "content-type": "application/json",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
        "b3": "0",
    });
    let response = http::open_timeout("POST", &url, headers, Some(body), 30_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀前置请求失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024).unwrap_or_default();
    if status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀前置请求返回 HTTP {status}：{}",
            String::from_utf8_lossy(&bytes).chars().take(200).collect::<String>())));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::http(502, "WPS 灵犀前置请求不是有效 JSON"))
}

/// 建会话：POST /api/aioffice/v1/cowork/sessions
fn create_session(credentials: &credentials::Credentials) -> Result<String> {
    let value = post_json(credentials, endpoints::COWORK_SESSIONS_PATH,
        &json!({ "session_type": "cowork_client", "agent_version": 2 }))?;
    value["data"]["session_id"].as_str().map(str::to_string)
        .ok_or_else(|| Error::http(502, "WPS 灵犀建会话没有返回 session_id"))
}

const STICKY_KEY: &str = "wps-lingxi.session";
const STICKY_SCHEMA: u32 = 1;
const STICKY_TTL_MS: i64 = 7 * 24 * 3600 * 1000;

fn sticky_id(snapshot: &state::Snapshot) -> Option<String> {
    snapshot.value["session_id"].as_str().filter(|id| !id.is_empty()).map(str::to_string)
}

fn sticky_store(scope: Scope, snapshot: &state::Snapshot, session_id: &str) {
    let _ = state::compare_exchange(
        scope, STICKY_KEY, STICKY_SCHEMA, snapshot.revision,
        json!({ "session_id": session_id, "at": sdk::now() }), STICKY_TTL_MS,
    );
}

/// 会话粘性：先用本对话存着的 session；没有就复用账号上一次的；都没有才新建。
/// `force_new = true` 时跳过复用、直接新建并覆盖写回（session 失效重试用）。
fn resolve_session(credentials: &credentials::Credentials, force_new: bool) -> Result<String> {
    if !force_new {
        // 1) 本对话的 conversation scope（网关用当前请求的会话标识）
        let conversation_snapshot = state::get(Scope::Conversation, STICKY_KEY, STICKY_SCHEMA).ok();
        if let Some(snapshot) = &conversation_snapshot {
            if let Some(id) = sticky_id(snapshot) {
                return Ok(id);
            }
        }
        // 2) 账号 scope：复用旧 session
        let account_snapshot = state::get(Scope::Account, STICKY_KEY, STICKY_SCHEMA).ok();
        if let Some(snapshot) = &account_snapshot {
            if let Some(id) = sticky_id(snapshot) {
                if let Some(conversation) = &conversation_snapshot {
                    sticky_store(Scope::Conversation, conversation, &id);
                }
                return Ok(id);
            }
        }
    }
    // 3) 新建（或强制重建），写回两个 scope
    let id = create_session(credentials)?;
    if let Ok(snapshot) = state::get(Scope::Conversation, STICKY_KEY, STICKY_SCHEMA) {
        sticky_store(Scope::Conversation, &snapshot, &id);
    }
    if let Ok(snapshot) = state::get(Scope::Account, STICKY_KEY, STICKY_SCHEMA) {
        sticky_store(Scope::Account, &snapshot, &id);
    }
    Ok(id)
}

/// 上游报「数据不存在」——粘着的 session 已失效，可以清掉重建重试一次。
fn session_invalid(text: &str) -> bool {
    text.contains("SQLNoRows") || text.contains("数据不存在")
}

/// 建 run：POST /api/public/v1/credits/runs —— x-cc-run-id 的来源。
fn create_run(credentials: &credentials::Credentials, session_id: &str, model: &str, text: &str) -> Result<String> {
    let rand = random_hex(8)?;
    let suffix: u32 = rand.chars().take(5).fold(0u32, |acc, ch| acc.wrapping_mul(16).wrapping_add(ch.to_digit(16).unwrap_or(0)));
    let client_request_id = format!("{}{:05}", sdk::now(), suffix % 100000);
    let body = json!({
        "client_request_id": client_request_id,
        "session_id": session_id,
        "model_provider": "lingxi",
        "model_id": model,
        "agent_input": {
            "composer_prediction_enabled": true,
            "text": text,
            "files": [], "file_ids": [],
            "expect_model": "plan_pro",
            "client_ingress": "native",
            "refs": [],
            "permission_mode": "default",
            "current_mode": "agent",
            "browser_plugin_enabled": false,
        },
        "client_type": "lingxi_claw",
    });
    let value = post_json(credentials, endpoints::CREDITS_RUNS_PATH, &body)?;
    value["data"]["run_id"].as_str().map(str::to_string)
        .ok_or_else(|| Error::http(502, "WPS 灵犀建 run 没有返回 run_id"))
}

/// 登记执行状态：PUT /api/public/v1/sessions/{sid}/execution_status（照客户端调两次）。
fn execution_status(credentials: &credentials::Credentials, session_id: &str, run_id: &str, device_id: &str) -> Result<()> {
    let url = format!("{}{}/sessions/{}/execution_status", endpoints::BASE, "/api/public/v1", session_id);
    let headers = json!({
        "content-type": "application/json",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
        "b3": "0",
        "x-cc-session-id": session_id,
        "x-cc-run-id": run_id,
    });
    let first = json!({ "group_id": run_id, "status": "running", "run_token": run_id,
        "lease_seconds": 90, "session_type": "cowork_client", "project_id": "" });
    let response = http::open_timeout("PUT", &url, headers.clone(), Some(&first), 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀登记执行状态失败：{}", e.message)))?;
    if response.status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀登记执行状态返回 HTTP {}", response.status)));
    }
    let second = json!({ "group_id": run_id, "status": "running", "run_token": run_id,
        "device_id": device_id, "lease_seconds": 90 });
    let response = http::open_timeout("PUT", &url, headers, Some(&second), 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀登记执行状态失败：{}", e.message)))?;
    if response.status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀登记执行状态返回 HTTP {}", response.status)));
    }
    Ok(())
}

pub fn forward(params: &Value) -> Result<Value> {
    let body = params
        .get("body")
        .filter(|body| body.is_object())
        .ok_or_else(|| Error::http(400, "WPS 灵犀对话参数缺少 body"))?;
    let credentials = credentials::current()?;

    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return Err(Error::http(400, "WPS 灵犀对话缺少 model"));
    }

    let rows = body["messages"].as_array()
        .ok_or_else(|| Error::http(400, "WPS 灵犀对话缺少 messages 数组"))?;
    let (system, mut wps_messages) = convert_messages(rows);
    if wps_messages.is_empty() {
        return Err(Error::http(400, "WPS 灵犀对话没有可发送的消息"));
    }
    // 桌面客户端约定：最后一条 user 消息带 client_ingress 前缀
    if let Some(last_msg) = wps_messages.iter_mut().rev().find(|m| m["role"].as_str() == Some("user")) {
        let content = last_msg["content"].as_str().unwrap_or("").to_string();
        if !content.starts_with("<client_ingress>") {
            last_msg["content"] = json!(format!("<client_ingress>native</client_ingress>\n{content}"));
        }
    }

    let effort = body["reasoning_effort"].as_str()
        .or_else(|| body["reasoning"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("low");
    let max_tokens = body["max_tokens"].as_i64().filter(|v| *v > 0).unwrap_or(65536);

    // 不塞 WPS 灵犀官方系统提示词；只用调用方自己的 system 消息（可为空）
    let context = system.trim().to_string();

    let mut wps_body = json!({
        "stream": true,
        "model": model,
        "context": context,
        "messages": wps_messages,
        "base_llm_arguments": { "max_tokens": max_tokens },
        "llm_arguments": { "reasoning_effort": effort },
        "reasoning_effort": effort,
    });
    if let Some(tools) = body.get("tools").filter(|tools| tools.as_array().is_some_and(|list| !list.is_empty())) {
        let mut sanitized = tools.clone();
        sanitize_schema(&mut sanitized);
        wps_body["tools"] = sanitized;
    }
    if let Some(tool_choice) = body.get("tool_choice").filter(|value| !value.is_null()) {
        wps_body["tool_choice"] = tool_choice.clone();
    }
    let last = last_user_text(rows);
    if !last.trim().is_empty() {
        wps_body["sec_text"] = json!({
            "from": "AI_WPS_SMARTASSISTANT",
            "scene": "soul_claw",
            "extra_text": [last],
        });
    }

    let body_text = serde_json::to_string(&wps_body)
        .map_err(|_| Error::http(500, "请求体序列化失败"))?;
    let content_md5 = sign::md5_hex(body_text.as_bytes());
    let content_type = "application/json";
    let url = format!("{}{}", endpoints::BASE, endpoints::CHAT_PATH);

    // 桌面客户端链路：会话粘性（复用旧 session）→ credits/runs 拿 run_id → 登记 execution_status → chat。
    // 粘着的 session 失效（上游 SQLNoRows）时强制新建、覆盖 state，重试一次。
    let mut session_retried = false;
    let mut force_new_session = false;
    let mut ai_retried = false;
    loop {
        let session_id = resolve_session(&credentials, force_new_session)?;
        force_new_session = false;
        let run_id = create_run(&credentials, &session_id, &model, &last)?;
        let device_id = random_hex(32)?;
        execution_status(&credentials, &session_id, &run_id, &device_id)?;

        let date = sign::http_date(sdk::now());
        let signature = sign::signature(&content_md5, content_type, &date);
        let trace = util::trace_id()?;
        let span = &trace[..16.min(trace.len())];
        let request_id = uuid_from(&random_hex(16)?);
        let headers = json!({
            "content-type": content_type,
            "accept": "text/event-stream",
            "access-id": endpoints::ACCESS_ID,
            "authorization": format!("WPS-2:{}:{}", endpoints::ACCESS_ID, signature),
            "content-md5": content_md5,
            "date": date,
            "cookie": credentials.cookie_header(),
            "user-agent": endpoints::USER_AGENT,
            "x-client-type": "lingxi_claw",
            "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
            "x-client-lang": "zh",
            "x-request-id": request_id,
            "b3": format!("{trace}-{span}-1"),
            "traceparent": format!("00-{trace}-{span}-01"),
            "ai-gateway-intention-code": "365wps_lingxi_expert",
            "ai-gateway-product-name": "365wps-lingxi-client",
            "x-cc-session-id": session_id,
            "x-cc-run-id": run_id,
        });

        let response = http::open_timeout("POST", &url, headers, Some(&wps_body), 300_000u64)
            .map_err(|e| Error::http(502, format!("WPS 灵犀对话请求失败：{}", e.message)))?;

        if response.status != 200 {
            let status = response.status;
            let bytes = response.bytes(64 * 1024).unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes).to_string();
            let trimmed: String = text.chars().take(200).collect();
            if !session_retried && session_invalid(&text) {
                session_retried = true;
                force_new_session = true;
                continue;
            }
            return Err(Error::http(502, format!("WPS 灵犀对话返回 HTTP {status}：{trimmed}")));
        }

        let mut output = Output::new(&model);
        let result = stream_response(response, &mut output);
        match result {
            Ok((usage, tool_call)) => {
                output.finish(if tool_call { "tool_calls" } else { "stop" }, usage)?;
                return Ok(json!({ "completed": true }));
            }
            Err(error) => {
                if !ai_retried && !output.started() && is_ai_service_error(&error) {
                    ai_retried = true;
                    continue;
                }
                let error = compact_ai_error(error, ai_retried);
                let _ = output.failure(&error);
                return Err(error);
            }
        }
    }
}

fn code_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn short_detail(text: &str) -> String {
    text.trim().chars().take(300).collect()
}

fn is_ai_service_error(error: &Error) -> bool {
    error.message.contains("AIError")
}

fn compact_ai_error(error: Error, retried: bool) -> Error {
    if !is_ai_service_error(&error) {
        return error;
    }
    let detail = error
        .message
        .strip_prefix("WPS 灵犀 SSE 错误：")
        .unwrap_or(&error.message)
        .trim();
    let detail = match detail.strip_prefix("AIError ") {
        Some(rest) => format!("AIError：{rest}"),
        None => detail.to_string(),
    };
    let message = if retried {
        format!("{detail}（已重试1次）")
    } else {
        detail
    };
    Error { message, ..error }
}

fn frame_error_text(frame: &Value) -> Option<String> {
    if let Some(error) = frame.get("error").filter(|value| !value.is_null()) {
        if let Some(text) = error.as_str().filter(|text| !text.trim().is_empty()) {
            return Some(short_detail(text));
        }
        let message = error["message"]
            .as_str()
            .or_else(|| error["msg"].as_str())
            .unwrap_or("")
            .trim();
        let code = error
            .get("code")
            .and_then(code_text)
            .or_else(|| error["type"].as_str().map(str::to_string));
        if !message.is_empty() {
            return Some(short_detail(&match code {
                Some(code) => format!("{code} {message}"),
                None => message.to_string(),
            }));
        }
        return Some(short_detail(&error.to_string()));
    }
    if frame["success"].as_bool() == Some(false) {
        let message = frame["message"]
            .as_str()
            .or_else(|| frame["msg"].as_str())
            .unwrap_or("WPS 灵犀返回 success=false");
        let code = frame.get("code").and_then(code_text);
        return Some(short_detail(&match code {
            Some(code) => format!("{code} {message}"),
            None => message.to_string(),
        }));
    }
    if let Some(code) = frame.get("code").and_then(code_text) {
        let lower = code.to_ascii_lowercase();
        if !matches!(lower.as_str(), "0" | "200" | "ok" | "success") {
            let message = frame["message"]
                .as_str()
                .or_else(|| frame["msg"].as_str())
                .unwrap_or("WPS 灵犀返回非成功状态码");
            return Some(short_detail(&format!("{code} {message}")));
        }
    }
    None
}

fn raw_preview(bytes: &[u8]) -> String {
    short_detail(&String::from_utf8_lossy(bytes))
}

fn stream_response(mut response: http::Response, output: &mut Output) -> Result<(Option<Value>, bool)> {
    let mut decoder = sdk::sse::SseDecoder::default();
    let mut prev_text = String::new();
    let mut prev_reasoning = String::new();
    let mut usage: Option<Value> = None;
    let mut frames = 0usize;
    let mut saw_tool_call = false;
    let mut saw_output = false;
    let mut raw = Vec::with_capacity(4096);

    while let Some(chunk) = response.read().map_err(|e| Error::http(502, format!("WPS 灵犀流读取失败：{}", e.message)))? {
        if raw.len() < 4096 {
            let take = (4096 - raw.len()).min(chunk.len());
            raw.extend_from_slice(&chunk[..take]);
        }
        for data in decoder.push(&chunk)? {
            let data = data.trim();
            if data.is_empty() { continue; }
            if data == "[DONE]" {
                if !saw_output {
                    return Err(Error::http(502, format!(
                        "WPS 灵犀 SSE 在输出任何内容前结束（响应片段：{}）",
                        raw_preview(&raw)
                    )));
                }
                return Ok((usage, saw_tool_call));
            }
            let Ok(frame) = serde_json::from_str::<Value>(data) else { continue };
            frames += 1;
            if let Some(detail) = frame_error_text(&frame) {
                return Err(Error::http(502, format!("WPS 灵犀 SSE 错误：{detail}")));
            }
            if let Some(u) = usage_of(&frame) { usage = Some(u); }
            let Some(choices) = frame["choices"].as_array() else { continue };
            for choice in choices {
                let text = choice["text"].as_str().unwrap_or("");
                if !text.is_empty() {
                    if text.starts_with(&prev_text) && text.len() > prev_text.len() {
                        let delta = &text[prev_text.len()..];
                        output.text(delta)?;
                        saw_output = true;
                    } else if prev_text.is_empty() || !prev_text.starts_with(text) {
                        output.text(text)?;
                        saw_output = true;
                    }
                    prev_text = text.to_string();
                } else if let Some(delta_text) = choice["delta"]["content"]
                    .as_str()
                    .filter(|text| !text.is_empty())
                {
                    output.text(delta_text)?;
                    saw_output = true;
                }
                let reasoning = choice["reasoning_content"].as_str().unwrap_or("");
                if !reasoning.is_empty() {
                    if reasoning.starts_with(&prev_reasoning) && reasoning.len() > prev_reasoning.len() {
                        let delta = &reasoning[prev_reasoning.len()..];
                        output.reasoning(delta)?;
                        saw_output = true;
                    } else if prev_reasoning.is_empty() || !prev_reasoning.starts_with(reasoning) {
                        output.reasoning(reasoning)?;
                        saw_output = true;
                    }
                    prev_reasoning = reasoning.to_string();
                } else if let Some(delta_reasoning) = choice["delta"]["reasoning_content"]
                    .as_str()
                    .or_else(|| choice["delta"]["reasoning"].as_str())
                    .filter(|text| !text.is_empty())
                {
                    output.reasoning(delta_reasoning)?;
                    saw_output = true;
                }
                // WPS 的 tool_calls 也是增量：首帧带 id/type/name，后续帧只带 arguments 增量
                let tool_calls = choice["tool_calls"]
                    .as_array()
                    .filter(|calls| !calls.is_empty())
                    .or_else(|| choice["delta"]["tool_calls"].as_array());
                if let Some(tool_calls) = tool_calls {
                    for tc in tool_calls {
                        let index = tc["index"].as_i64().unwrap_or(0);
                        let id = tc["id"].as_str().unwrap_or("");
                        let name = tc["function"]["name"].as_str().unwrap_or("");
                        let args = tc["function"]["arguments"].as_str().unwrap_or("");
                        if id.is_empty() && name.is_empty() && args.is_empty() { continue; }
                        let mut delta = json!({ "index": index });
                        if !id.is_empty() {
                            delta["type"] = json!("function");
                            delta["id"] = json!(id);
                        }
                        if !name.is_empty() || !args.is_empty() {
                            delta["function"] = json!({ "name": name, "arguments": args });
                        }
                        saw_tool_call = true;
                        output.tool_call(delta)?;
                        saw_output = true;
                    }
                }
            }
        }
    }
    if frames == 0 || !saw_output {
        return Err(Error::http(502, format!(
            "WPS 灵犀 SSE 流结束但没有有效输出（响应片段：{}）",
            raw_preview(&raw)
        )));
    }
    Ok((usage, saw_tool_call))
}

fn usage_of(frame: &Value) -> Option<Value> {
    let u = frame.get("usage").filter(|v| v.is_object())?;
    let prompt = u["prompt_tokens"]
        .as_i64()
        .or_else(|| u["input_tokens"].as_i64())
        .unwrap_or(0);
    let completion = u["completion_tokens"]
        .as_i64()
        .or_else(|| u["output_tokens"].as_i64())
        .unwrap_or(0);
    let total = u["total_tokens"].as_i64().unwrap_or(prompt + completion);
    let cached = u["cached_tokens"]
        .as_i64()
        .or_else(|| u["prompt_cache_hit_tokens"].as_i64())
        .or_else(|| u["prompt_tokens_details"]["cached_tokens"].as_i64())
        .unwrap_or(0);
    if prompt == 0 && completion == 0 && total == 0 && cached == 0 {
        return None;
    }
    Some(json!({
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
        "prompt_tokens_details": { "cached_tokens": cached },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_and_top_level_sse_errors() {
        assert_eq!(
            frame_error_text(&json!({
                "error": { "code": "InvalidArgument", "message": "参数错误" }
            })),
            Some("InvalidArgument 参数错误".to_string())
        );
        assert_eq!(
            frame_error_text(&json!({ "code": "InvalidArgument", "message": "参数错误" })),
            Some("InvalidArgument 参数错误".to_string())
        );
        assert_eq!(
            frame_error_text(&json!({ "success": false, "message": "失败" })),
            Some("失败".to_string())
        );
        assert!(frame_error_text(&json!({ "choices": [{ "text": "ok" }] })).is_none());
    }

    #[test]
    fn usage_accepts_openai_and_input_output_names() {
        let usage = usage_of(&json!({
            "usage": {
                "input_tokens": 12,
                "output_tokens": 3,
                "prompt_tokens_details": { "cached_tokens": 4 }
            }
        }))
        .unwrap();
        assert_eq!(usage["prompt_tokens"], 12);
        assert_eq!(usage["completion_tokens"], 3);
        assert_eq!(usage["total_tokens"], 15);
        assert_eq!(usage["prompt_tokens_details"]["cached_tokens"], 4);
    }

    #[test]
    fn compacts_ai_service_error_after_retry() {
        let error = Error::http(502, "WPS 灵犀 SSE 错误：AIError AI服务异常");
        assert!(is_ai_service_error(&error));
        let compact = compact_ai_error(error, true);
        assert_eq!(compact.message, "AIError：AI服务异常（已重试1次）");
    }
}
