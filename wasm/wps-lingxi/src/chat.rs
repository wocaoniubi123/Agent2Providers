//! 对话：POST /api/public/v1/agent-runtime/chat/completions（SSE，WPS-2 签名）。

use agent2api_wasm_sdk::state::{self, Scope};
use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::{credentials, endpoints, output::Output, sign, util};

/// 把 OpenAI 的 messages 转成 WPS 的 messages；system/developer 内容拼到 context 前。
fn convert_messages(rows: &[Value]) -> Result<(String, Vec<Value>)> {
    let mut system = String::new();
    let mut out: Vec<Value> = Vec::new();
    for (row_index, row) in rows.iter().enumerate() {
        let role = row["role"].as_str().unwrap_or("user");
        let text = content_text(&row["content"]);
        match role {
            "system" | "developer" => {
                if text.trim().is_empty() { continue; }
                if !system.is_empty() { system.push_str("\n\n"); }
                system.push_str(&text);
            }
            "user" => {
                if !text.trim().is_empty() {
                    out.push(json!({ "role": "user", "content": text }));
                }
            }
            "assistant" => {
                let mut calls = Vec::new();
                if let Some(value) = row.get("tool_calls").filter(|value| !value.is_null()) {
                    let list = value.as_array().ok_or_else(|| Error::http(400, format!(
                        "WPS 灵犀 messages[{row_index}].tool_calls 必须是数组"
                    )))?;
                    for (call_index, raw_call) in list.iter().enumerate() {
                        let mut call = raw_call.clone();
                        let call_object = call.as_object_mut().ok_or_else(|| Error::http(400, format!(
                            "WPS 灵犀 messages[{row_index}].tool_calls[{call_index}] 必须是对象"
                        )))?;
                        let function = call_object.get_mut("function").and_then(Value::as_object_mut)
                            .ok_or_else(|| Error::http(400, format!(
                                "WPS 灵犀 messages[{row_index}].tool_calls[{call_index}] 缺少 function 对象"
                            )))?;
                        let name = function.get("name").and_then(Value::as_str)
                            .map(str::trim).unwrap_or("").to_string();
                        if name.is_empty() {
                            return Err(Error::http(400, format!(
                                "WPS 灵犀 messages[{row_index}].tool_calls[{call_index}].function.name 必须是非空字符串"
                            )));
                        }
                        match function.get("arguments").cloned() {
                            None | Some(Value::Null) => {
                                function.insert("arguments".to_string(), json!("{}"));
                            }
                            Some(Value::String(_)) => {}
                            Some(other) => {
                                let encoded = serde_json::to_string(&other).map_err(|_| Error::http(400, format!(
                                    "WPS 灵犀 messages[{row_index}].tool_calls[{call_index}].function.arguments 无法序列化为字符串"
                                )))?;
                                function.insert("arguments".to_string(), json!(encoded));
                            }
                        }
                        calls.push(call);
                    }
                }
                let has_calls = !calls.is_empty();
                let reasoning = row["reasoning_content"]
                    .as_str()
                    .or_else(|| row["reasoning"].as_str())
                    .filter(|value| !value.is_empty());
                if text.trim().is_empty() && !has_calls && reasoning.is_none() { continue; }
                let mut message = json!({ "role": "assistant", "content": text });
                if has_calls { message["tool_calls"] = json!(calls); }
                if let Some(reasoning) = reasoning {
                    message["reasoning_content"] = json!(reasoning);
                    if let Some(raw) = row["reasoning"].as_str().filter(|value| !value.is_empty()) {
                        message["reasoning"] = json!(raw);
                    }
                }
                out.push(message);
            }
            "tool" => {
                let call_id = row["tool_call_id"].as_str().unwrap_or("");
                out.push(json!({ "role": "tool", "tool_call_id": call_id, "content": text }));
            }
            _ => {}
        }
    }
    Ok((system, out))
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

fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "布尔值",
        Value::Number(_) => "数字",
        Value::String(_) => "字符串",
        Value::Array(_) => "数组",
        Value::Object(_) => "对象",
    }
}

fn schema_error(tool_index: usize, tool_name: &str, path: &str, reason: &str) -> Error {
    let name = if tool_name.is_empty() { String::new() } else { format!(" {tool_name}") };
    let location = if path.is_empty() { String::new() } else { format!(" -> {path}") };
    Error::http(400, format!("WPS 灵犀工具[{tool_index}]{name} 参数错误{location}：{reason}"))
}

fn is_null_schema(value: &Value) -> bool {
    let Value::Object(map) = value else { return false; };
    if map.get("const").is_some_and(Value::is_null) {
        return true;
    }
    if let Some(Value::Array(values)) = map.get("enum") {
        if !values.is_empty() && values.iter().all(Value::is_null) {
            return true;
        }
    }
    match map.get("type") {
        Some(Value::String(kind)) => kind == "null",
        Some(Value::Array(kinds)) => !kinds.is_empty() && kinds.iter().all(|kind| kind.as_str() == Some("null")),
        _ => false,
    }
}

fn resolve_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let pointer = reference.strip_prefix('#')?;
    if pointer.is_empty() {
        return Some(root);
    }
    let pointer = pointer.strip_prefix('/')?;
    let mut current = root;
    for raw_part in pointer.split('/') {
        let part = raw_part.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Object(map) => map.get(&part)?,
            Value::Array(items) => items.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

const MAX_SCHEMA_DEPTH: usize = 64;

/// WPS 灵犀的 tools schema 只接受有限的 JSON Schema 子集：
/// - 数组式 type 归一成单个非 null 类型
/// - 可空/单分支 anyOf、oneOf 解包；allOf 合并对象属性
/// - 本地 $ref 解引用
/// - parameters 缺 type 时按 properties/items 推断
/// 其余明确不支持的结构在本地报出具体工具、字段路径和原因，不再把 AIError 当服务异常重试。
fn normalize_schema(
    schema: &mut Value,
    root: &Value,
    path: &str,
    depth: usize,
    tool_index: usize,
    tool_name: &str,
) -> Result<()> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(schema_error(tool_index, tool_name, path, "schema 嵌套超过 64 层或存在循环引用"));
    }
    match schema {
        Value::Bool(_) => {
            return Err(schema_error(tool_index, tool_name, path, "不支持布尔 schema，请改用对象 schema"));
        }
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(Value::as_str).map(str::to_string) {
                let target = resolve_ref(root, &reference).cloned().ok_or_else(|| {
                    schema_error(tool_index, tool_name, path, &format!("无法解析本地 $ref \"{reference}\""))
                })?;
                let siblings: Vec<(String, Value)> = map.iter()
                    .filter(|(key, _)| key.as_str() != "$ref")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect();
                let mut resolved = target;
                let resolved_object = resolved.as_object_mut().ok_or_else(|| {
                    schema_error(tool_index, tool_name, path, "$ref 只能指向对象 schema")
                })?;
                for (key, value) in siblings {
                    resolved_object.entry(key).or_insert(value);
                }
                *schema = resolved;
                return normalize_schema(schema, root, path, depth + 1, tool_index, tool_name);
            }

            for key in ["anyOf", "oneOf"] {
                if let Some(value) = map.remove(key) {
                    let variants = value.as_array().ok_or_else(|| {
                        schema_error(tool_index, tool_name, &format!("{path}.{key}"), "必须是数组")
                    })?;
                    if variants.is_empty() {
                        return Err(schema_error(tool_index, tool_name, &format!("{path}.{key}"), "不能为空数组"));
                    }
                    let chosen = variants.iter().find(|variant| !is_null_schema(variant))
                        .unwrap_or(&variants[0]);
                    let mut branch = chosen.clone();
                    normalize_schema(&mut branch, root, &format!("{path}.{key}"), depth + 1, tool_index, tool_name)?;
                    let branch_object = branch.as_object().ok_or_else(|| {
                        schema_error(tool_index, tool_name, &format!("{path}.{key}"), "分支必须是对象 schema")
                    })?;
                    for (name, value) in branch_object {
                        map.entry(name.clone()).or_insert_with(|| value.clone());
                    }
                }
            }

            if let Some(value) = map.remove("allOf") {
                let branches = value.as_array().ok_or_else(|| {
                    schema_error(tool_index, tool_name, &format!("{path}.allOf"), "必须是数组")
                })?;
                if branches.is_empty() {
                    return Err(schema_error(tool_index, tool_name, &format!("{path}.allOf"), "不能为空数组"));
                }
                for (branch_index, raw_branch) in branches.iter().enumerate() {
                    let mut branch = raw_branch.clone();
                    normalize_schema(&mut branch, root, &format!("{path}.allOf[{branch_index}]"), depth + 1, tool_index, tool_name)?;
                    let branch_object = branch.as_object().ok_or_else(|| {
                        schema_error(tool_index, tool_name, &format!("{path}.allOf[{branch_index}]"), "分支必须是对象 schema")
                    })?;
                    if let Some(branch_properties) = branch_object.get("properties").and_then(Value::as_object) {
                        let target = map.entry("properties".to_string()).or_insert_with(|| json!({}));
                        let properties = target.as_object_mut().ok_or_else(|| {
                            schema_error(tool_index, tool_name, &format!("{path}.properties"), "必须是对象")
                        })?;
                        for (name, value) in branch_properties {
                            properties.entry(name.clone()).or_insert_with(|| value.clone());
                        }
                    }
                    if let Some(branch_required) = branch_object.get("required").and_then(Value::as_array) {
                        let target = map.entry("required".to_string()).or_insert_with(|| json!([]));
                        let required = target.as_array_mut().ok_or_else(|| {
                            schema_error(tool_index, tool_name, &format!("{path}.required"), "必须是数组")
                        })?;
                        for item in branch_required {
                            if let Some(name) = item.as_str() {
                                if !required.iter().any(|existing| existing.as_str() == Some(name)) {
                                    required.push(json!(name));
                                }
                            }
                        }
                    }
                    for (name, value) in branch_object {
                        if name != "properties" && name != "required" {
                            map.entry(name.clone()).or_insert_with(|| value.clone());
                        }
                    }
                }
            }

            if let Some(Value::Array(types)) = map.get("type").cloned() {
                let chosen = types.iter().filter_map(Value::as_str)
                    .find(|kind| *kind != "null").unwrap_or("string").to_string();
                map.insert("type".to_string(), json!(chosen));
            }

            if !map.contains_key("type") {
                let inferred = if map.contains_key("properties") || map.contains_key("required")
                    || map.contains_key("additionalProperties") {
                    Some("object")
                } else if map.contains_key("items") {
                    Some("array")
                } else {
                    None
                };
                if let Some(kind) = inferred {
                    map.insert("type".to_string(), json!(kind));
                }
            }

            if matches!(map.get("items"), Some(Value::Array(_))) {
                return Err(schema_error(
                    tool_index, tool_name, &format!("{path}.items"),
                    "不支持元组式 items 数组，请改成单个 items schema",
                ));
            }

            for key in ["properties", "patternProperties", "dependentSchemas"] {
                if let Some(Value::Object(children)) = map.get_mut(key) {
                    for (name, child) in children.iter_mut() {
                        normalize_schema(child, root, &format!("{path}.{key}.{name}"), depth + 1, tool_index, tool_name)?;
                    }
                }
            }

            for key in ["not", "if", "then", "else", "contains", "propertyNames", "additionalProperties"] {
                if let Some(child) = map.get_mut(key) {
                    if child.is_boolean() {
                        if key == "additionalProperties" {
                            continue;
                        }
                        return Err(schema_error(
                            tool_index, tool_name, &format!("{path}.{key}"),
                            "不支持布尔 schema，请改用对象 schema",
                        ));
                    }
                    normalize_schema(child, root, &format!("{path}.{key}"), depth + 1, tool_index, tool_name)?;
                }
            }

            if let Some(child) = map.get_mut("items") {
                normalize_schema(child, root, &format!("{path}.items"), depth + 1, tool_index, tool_name)?;
            }
        }
        Value::Array(_) => {
            return Err(schema_error(tool_index, tool_name, path, "schema 必须是对象，不能是数组"));
        }
        _ => {
            return Err(schema_error(tool_index, tool_name, path, &format!("schema 必须是对象（当前是{}）", value_kind(schema))));
        }
    }
    Ok(())
}

fn prepare_tools(tools: &Value) -> Result<Value> {
    let list = tools.as_array().ok_or_else(|| Error::http(400, "WPS 灵犀 tools 必须是数组"))?;
    let mut out = Vec::with_capacity(list.len());
    for (index, raw_tool) in list.iter().enumerate() {
        let raw_object = raw_tool.as_object().ok_or_else(|| {
            schema_error(index, "", "tools", "工具必须是对象")
        })?;
        let mut tool = raw_tool.clone();
        let name = raw_object.get("function").and_then(|function| function["name"].as_str())
            .unwrap_or("").trim().to_string();
        if let Some(kind) = raw_object.get("type").and_then(Value::as_str) {
            if kind != "function" {
                return Err(schema_error(index, &name, "type", &format!(
                    "只支持 function，当前是 {kind}"
                )));
            }
        } else {
            tool["type"] = json!("function");
        }
        let function = tool.get_mut("function").and_then(Value::as_object_mut).ok_or_else(|| {
            schema_error(index, &name, "function", "缺少 function 对象")
        })?;
        let function_name = function.get("name").and_then(Value::as_str)
            .map(str::trim).unwrap_or("").to_string();
        if function_name.is_empty() {
            return Err(schema_error(index, &name, "function.name", "必须是非空字符串"));
        }
        match function.get_mut("parameters") {
            None | Some(Value::Null) => {
                function.insert("parameters".to_string(), json!({ "type": "object", "properties": {} }));
            }
            Some(Value::Object(map)) if map.is_empty() => {
                function.insert("parameters".to_string(), json!({ "type": "object", "properties": {} }));
            }
            Some(Value::Object(_)) => {}
            Some(other) => {
                return Err(schema_error(index, &function_name, "parameters",
                    &format!("必须是对象（当前是{}）", value_kind(other))));
            }
        }
        let mut parameters = function.get("parameters").cloned().unwrap_or_else(|| json!({}));
        let root = parameters.clone();
        normalize_schema(&mut parameters, &root, "parameters", 0, index, &function_name)?;
        if parameters.get("type").and_then(Value::as_str) != Some("object") {
            let actual = parameters.get("type").and_then(Value::as_str).unwrap_or("缺失");
            return Err(schema_error(index, &function_name, "parameters.type",
                &format!("必须是 object（当前是 {actual}）")));
        }
        if let Some(map) = parameters.as_object_mut() {
            map.remove("$defs");
            map.remove("definitions");
        }
        function.insert("parameters".to_string(), parameters);
        out.push(tool);
    }
    Ok(json!(out))
}

fn validate_tool_choice(body: &Value) -> Result<Option<Value>> {
    let Some(value) = body.get("tool_choice").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    match value {
        Value::String(choice) if matches!(choice.as_str(), "auto" | "none" | "required") => {
            Ok(Some(value.clone()))
        }
        Value::String(choice) => Err(Error::http(400, format!(
            "WPS 灵犀 tool_choice 不支持 \"{choice}\"（仅支持 auto/none/required）"
        ))),
        Value::Object(_) => Err(Error::http(400,
            "WPS 灵犀 tool_choice 不支持对象式指定函数（仅支持 auto/none/required）")),
        _ => Err(Error::http(400,
            "WPS 灵犀 tool_choice 必须是 auto/none/required 字符串")),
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

fn wps_error_parts(text: &str) -> (Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_str::<Value>(text.trim()) else {
        let snippet = short_detail(text);
        return (None, if snippet.is_empty() { None } else { Some(snippet) });
    };
    let code = value.get("code").and_then(Value::as_str)
        .or_else(|| value.get("result").and_then(Value::as_str))
        .or_else(|| value.get("error").and_then(|error| error.get("code")).and_then(Value::as_str))
        .map(str::trim).filter(|value| !value.is_empty()).map(str::to_string);
    let message = value.get("hint").and_then(Value::as_str)
        .or_else(|| value.get("message").and_then(Value::as_str))
        .or_else(|| value.get("msg").and_then(Value::as_str))
        .or_else(|| value.get("error").and_then(|error| error.get("message")).and_then(Value::as_str))
        .map(str::trim).filter(|value| !value.is_empty()).map(str::to_string);
    (code, message)
}

fn wps_http_error(stage: &str, status: u16, text: &str) -> Error {
    let (code, message) = wps_error_parts(text);
    let detail = match (&code, &message) {
        (Some(code), Some(message)) if code == message => code.clone(),
        (Some(code), Some(message)) => format!("{code}：{message}"),
        (Some(code), None) => code.clone(),
        (None, Some(message)) => message.clone(),
        (None, None) => format!("HTTP {status}"),
    };
    let lower = code.as_deref().unwrap_or("").to_ascii_lowercase();
    let (mapped_status, category) = if status == 401 || lower.contains("unauthorized") {
        (401u16, "登录已失效")
    } else if status == 403 {
        (403u16, "无权限")
    } else if status == 429 {
        (429u16, "请求过于频繁")
    } else if status == 400 || lower.contains("invalidargument") {
        (400u16, "请求参数错误")
    } else if status >= 500 {
        (status, "上游服务异常")
    } else {
        (502u16, "请求失败")
    };
    Error::http(mapped_status, format!("WPS 灵犀{stage}：{category}（{detail}）"))
}

fn post_json(credentials: &credentials::Credentials, path: &str, body: &Value, stage: &str) -> Result<Value> {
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
        .map_err(|e| Error::http(502, format!("WPS 灵犀{stage}请求失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024).unwrap_or_default();
    if status != 200 {
        return Err(wps_http_error(stage, status, &String::from_utf8_lossy(&bytes)));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::http(502, format!(
        "WPS 灵犀{stage}返回非 JSON：{}", short_detail(&String::from_utf8_lossy(&bytes))
    )))
}

/// 建会话：POST /api/aioffice/v1/cowork/sessions
fn create_session(credentials: &credentials::Credentials) -> Result<String> {
    let value = post_json(credentials, endpoints::COWORK_SESSIONS_PATH,
        &json!({ "session_type": "cowork_client", "agent_version": 2 }), "创建会话")?;
    value["data"]["session_id"].as_str().map(str::to_string)
        .ok_or_else(|| Error::http(502, "WPS 灵犀创建会话响应缺少 data.session_id"))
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
    let value = post_json(credentials, endpoints::CREDITS_RUNS_PATH, &body, "创建 run")?;
    value["data"]["run_id"].as_str().map(str::to_string)
        .ok_or_else(|| Error::http(502, "WPS 灵犀创建 run 响应缺少 data.run_id"))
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
        let status = response.status;
        let bytes = response.bytes(64 * 1024).unwrap_or_default();
        return Err(wps_http_error("登记执行状态", status, &String::from_utf8_lossy(&bytes)));
    }
    let second = json!({ "group_id": run_id, "status": "running", "run_token": run_id,
        "device_id": device_id, "lease_seconds": 90 });
    let response = http::open_timeout("PUT", &url, headers, Some(&second), 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀登记执行状态失败：{}", e.message)))?;
    if response.status != 200 {
        let status = response.status;
        let bytes = response.bytes(64 * 1024).unwrap_or_default();
        return Err(wps_http_error("登记执行状态", status, &String::from_utf8_lossy(&bytes)));
    }
    Ok(())
}

fn split_model_suffix(raw: &str) -> (String, Option<String>) {
    let model = raw.trim();
    for suffix in ["(low)", "(high)", "(max)"] {
        if let Some(base) = model.strip_suffix(suffix) {
            let base = base.trim();
            if !base.is_empty() {
                return (base.to_string(), Some(suffix[1..suffix.len() - 1].to_string()));
            }
        }
    }
    (model.to_string(), None)
}

fn requested_effort(body: &Value) -> Result<Option<String>> {
    let value = body.get("reasoning_effort").filter(|value| !value.is_null())
        .or_else(|| body.get("reasoning").filter(|value| !value.is_null()));
    let Some(value) = value else { return Ok(None); };
    let raw = value.as_str().ok_or_else(|| {
        Error::http(400, format!("WPS 灵犀 reasoning_effort 必须是字符串（当前是{}）", value_kind(value)))
    })?.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let normalized = match raw.to_ascii_lowercase().as_str() {
        "low" | "medium" => "low",
        "high" => "high",
        "max" => "max",
        _ => return Err(Error::http(400, format!(
            "WPS 灵犀 reasoning_effort 不支持 \"{raw}\"（仅支持 low/medium/high/max）"
        ))),
    };
    Ok(Some(normalized.to_string()))
}

fn requested_max_tokens(body: &Value) -> Result<i64> {
    for key in ["max_tokens", "max_completion_tokens"] {
        let Some(value) = body.get(key).filter(|value| !value.is_null()) else { continue; };
        let number = value.as_i64().ok_or_else(|| Error::http(400, format!(
            "WPS 灵犀 {key} 必须是正整数（当前是{}）", value_kind(value)
        )))?;
        if number <= 0 {
            return Err(Error::http(400, format!("WPS 灵犀 {key} 必须大于 0")));
        }
        return Ok(number);
    }
    Ok(65536)
}

pub fn forward(params: &Value) -> Result<Value> {
    let body = params
        .get("body")
        .filter(|body| body.is_object())
        .ok_or_else(|| Error::http(400, "WPS 灵犀对话参数缺少 body"))?;
    let credentials = credentials::current()?;

    let raw_model = body["model"].as_str().unwrap_or("").trim();
    if raw_model.is_empty() {
        return Err(Error::http(400, "WPS 灵犀对话缺少 model"));
    }
    let (model, suffix_effort) = split_model_suffix(raw_model);
    let effort = match requested_effort(body)? {
        Some(effort) => effort,
        None => suffix_effort.unwrap_or_else(|| "low".to_string()),
    };
    let max_tokens = requested_max_tokens(body)?;

    let rows = body["messages"].as_array()
        .ok_or_else(|| Error::http(400, "WPS 灵犀对话缺少 messages 数组"))?;
    let (system, mut wps_messages) = convert_messages(rows)?;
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
    match body.get("tools") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) if list.is_empty() => {}
        Some(Value::Array(_)) => {
            wps_body["tools"] = prepare_tools(&body["tools"])?;
        }
        Some(_) => return Err(Error::http(400, "WPS 灵犀 tools 必须是数组")),
    }
    if let Some(tool_choice) = validate_tool_choice(body)? {
        wps_body["tool_choice"] = tool_choice;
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
            if !session_retried && session_invalid(&text) {
                session_retried = true;
                force_new_session = true;
                continue;
            }
            return Err(wps_http_error("对话", status, &text));
        }

        let mut output = Output::new(&model);
        let result = stream_response(response, &mut output);
        match result {
            Ok((usage, tool_call, finish_reason)) => {
                let reason = if finish_reason.trim().is_empty() {
                    if tool_call { "tool_calls" } else { "stop" }
                } else {
                    finish_reason.trim()
                };
                output.finish(reason, usage)?;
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

fn stream_response(mut response: http::Response, output: &mut Output) -> Result<(Option<Value>, bool, String)> {
    let mut decoder = sdk::sse::SseDecoder::default();
    let mut prev_text = String::new();
    let mut prev_reasoning = String::new();
    let mut usage: Option<Value> = None;
    let mut frames = 0usize;
    let mut saw_tool_call = false;
    let mut saw_output = false;
    let mut finish_reason = String::new();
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
                        "WPS 灵犀提前结束且没有任何输出（finish_reason={}）",
                        if finish_reason.is_empty() { "未知" } else { finish_reason.as_str() }
                    )));
                }
                return Ok((usage, saw_tool_call, finish_reason));
            }
            let Ok(frame) = serde_json::from_str::<Value>(data) else { continue };
            frames += 1;
            if let Some(detail) = frame_error_text(&frame) {
                return Err(Error::http(502, format!("WPS 灵犀 SSE 错误：{detail}")));
            }
            if let Some(u) = usage_of(&frame) { usage = Some(u); }
            let Some(choices) = frame["choices"].as_array() else { continue };
            for choice in choices {
                if let Some(reason) = choice["finish_reason"].as_str().map(str::trim).filter(|reason| !reason.is_empty()) {
                    finish_reason = reason.to_string();
                }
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
    if frames == 0 {
        return Err(Error::http(502, format!(
            "WPS 灵犀返回空响应（不是有效 SSE）：{}",
            raw_preview(&raw)
        )));
    }
    if !saw_output {
        return Err(Error::http(502, format!(
            "WPS 灵犀返回空内容（finish_reason={}）",
            if finish_reason.is_empty() { "未知" } else { finish_reason.as_str() }
        )));
    }
    Ok((usage, saw_tool_call, finish_reason))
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

    #[test]
    fn keeps_assistant_reasoning_in_history() {
        let (_system, messages) = convert_messages(&[
            json!({ "role": "user", "content": "go" }),
            json!({
                "role": "assistant",
                "content": "",
                "reasoning_content": "先想一下",
                "reasoning": "先想一下",
                "tool_calls": [{ "id": "call_a", "type": "function",
                    "function": { "name": "read", "arguments": "{}" } }]
            }),
            json!({ "role": "assistant", "content": "答案",
                "reasoning_content": "再核对", "reasoning": "再核对" })
        ]).unwrap();
        assert_eq!(messages[1]["reasoning_content"], "先想一下");
        assert_eq!(messages[1]["reasoning"], "先想一下");
        assert_eq!(messages[2]["reasoning_content"], "再核对");
        assert_eq!(messages[2]["reasoning"], "再核对");
    }

    fn tool_schema(parameters: Value) -> Value {
        json!([{
            "type": "function",
            "function": { "name": "probe", "description": "测试", "parameters": parameters }
        }])
    }

    #[test]
    fn normalizes_supported_tool_schema_variants() {
        let tools = tool_schema(json!({
            "properties": {
                "city": { "type": ["string", "null"], "description": "城市" },
                "mode": { "anyOf": [{ "type": "null" }, { "type": "string", "enum": ["a", "b"] }] },
                "kind": { "oneOf": [{ "type": "string" }] },
                "item": { "$ref": "#/$defs/Item" },
                "both": { "allOf": [
                    { "type": "object", "properties": { "a": { "type": "string" } }, "required": ["a"] },
                    { "type": "object", "properties": { "b": { "type": "number" } }, "required": ["b"] }
                ] }
            },
            "$defs": { "Item": { "type": "object", "properties": { "id": { "type": "integer" } } } }
        }));
        let prepared = prepare_tools(&tools).unwrap();
        let parameters = &prepared[0]["function"]["parameters"];
        assert_eq!(parameters["type"], "object");
        assert_eq!(parameters["properties"]["city"]["type"], "string");
        assert_eq!(parameters["properties"]["mode"]["type"], "string");
        assert!(parameters["properties"]["mode"].get("anyOf").is_none());
        assert_eq!(parameters["properties"]["kind"]["type"], "string");
        assert_eq!(parameters["properties"]["item"]["type"], "object");
        assert_eq!(parameters["properties"]["item"]["properties"]["id"]["type"], "integer");
        assert_eq!(parameters["properties"]["both"]["type"], "object");
        assert_eq!(parameters["properties"]["both"]["properties"]["b"]["type"], "number");
        assert!(parameters.get("$defs").is_none());
    }

    #[test]
    fn fills_missing_tool_parameters_and_type() {
        let tools = json!([
            { "type": "function", "function": { "name": "noop" } },
            { "function": { "name": "opts", "parameters": { "properties": { "x": { "type": "string" } } } } }
        ]);
        let prepared = prepare_tools(&tools).unwrap();
        assert_eq!(prepared[0]["type"], "function");
        assert_eq!(prepared[0]["function"]["parameters"]["type"], "object");
        assert!(prepared[0]["function"]["parameters"]["properties"].as_object().unwrap().is_empty());
        assert_eq!(prepared[1]["type"], "function");
        assert_eq!(prepared[1]["function"]["parameters"]["type"], "object");
        assert_eq!(prepared[1]["function"]["parameters"]["properties"]["x"]["type"], "string");
    }

    #[test]
    fn rejects_unsupported_tool_shapes_with_paths() {
        let tuple = tool_schema(json!({
            "type": "object",
            "properties": { "pair": { "type": "array", "items": [{ "type": "string" }] } }
        }));
        let err = prepare_tools(&tuple).unwrap_err();
        assert_eq!(err.status, Some(400));
        assert!(err.message.contains("工具[0] probe"));
        assert!(err.message.contains("parameters.properties.pair.items"));
        assert!(err.message.contains("元组"));

        let boolean = tool_schema(json!({
            "type": "object",
            "properties": { "flag": true }
        }));
        let err = prepare_tools(&boolean).unwrap_err();
        assert!(err.message.contains("parameters.properties.flag"));
        assert!(err.message.contains("布尔 schema"));

        let bad_type = json!([{
            "type": "web_search",
            "function": { "name": "probe", "parameters": { "type": "object", "properties": {} } }
        }]);
        let err = prepare_tools(&bad_type).unwrap_err();
        assert!(err.message.contains("只支持 function"));
    }

    #[test]
    fn validates_tool_choice_values() {
        assert!(validate_tool_choice(&json!({ "tool_choice": "auto" })).unwrap().is_some());
        assert!(validate_tool_choice(&json!({ "tool_choice": "none" })).unwrap().is_some());
        assert!(validate_tool_choice(&json!({ "tool_choice": "required" })).unwrap().is_some());
        let err = validate_tool_choice(&json!({ "tool_choice": { "type": "function" } })).unwrap_err();
        assert_eq!(err.status, Some(400));
        assert!(err.message.contains("对象式"));
        let err = validate_tool_choice(&json!({ "tool_choice": "get_weather" })).unwrap_err();
        assert!(err.message.contains("get_weather"));
        assert!(err.message.contains("auto/none/required"));
    }

    #[test]
    fn stringifies_assistant_tool_call_arguments() {
        let (_system, messages) = convert_messages(&[
            json!({ "role": "user", "content": "go" }),
            json!({
                "role": "assistant", "content": "",
                "tool_calls": [{
                    "id": "call_a", "type": "function",
                    "function": { "name": "read", "arguments": { "path": "a.txt" } }
                }]
            })
        ]).unwrap();
        assert_eq!(messages[1]["tool_calls"][0]["function"]["arguments"], "{\"path\":\"a.txt\"}");
    }

    #[test]
    fn classifies_upstream_http_errors() {
        let unauthorized = wps_http_error("对话", 401,
            "{\"code\":\"UserUnauthorized\",\"message\":\"用户无权限\"}");
        assert_eq!(unauthorized.status, Some(401));
        assert!(unauthorized.message.contains("登录已失效"));
        assert!(unauthorized.message.contains("UserUnauthorized：用户无权限"));

        let invalid = wps_http_error("创建 run", 400,
            "{\"hint\":\"参数错误\",\"msg\":\"服务异常，请稍后重试或联系客服（40001）\",\"result\":\"InvalidArgument\",\"v7code\":400000007}");
        assert_eq!(invalid.status, Some(400));
        assert_eq!(invalid.message, "WPS 灵犀创建 run：请求参数错误（InvalidArgument：参数错误）");

        let missing = wps_http_error("对话", 500, "{\"code\":\"SQLNoRows\",\"message\":\"数据不存在\"}");
        assert_eq!(missing.status, Some(500));
        assert!(missing.message.contains("上游服务异常"));
        assert!(missing.message.contains("SQLNoRows：数据不存在"));
    }

    #[test]
    fn parses_model_suffix_effort_and_token_limits() {
        assert_eq!(
            split_model_suffix("deepseek-v4.1-flash-1214(max)"),
            ("deepseek-v4.1-flash-1214".to_string(), Some("max".to_string()))
        );
        assert_eq!(
            split_model_suffix("deepseek-v4.1-flash-1214"),
            ("deepseek-v4.1-flash-1214".to_string(), None)
        );
        assert_eq!(requested_effort(&json!({ "reasoning_effort": "medium" })).unwrap(), Some("low".to_string()));
        assert_eq!(requested_effort(&json!({ "reasoning_effort": "HIGH" })).unwrap(), Some("high".to_string()));
        assert!(requested_effort(&json!({ "reasoning_effort": "none" })).is_err());
        assert_eq!(requested_max_tokens(&json!({})).unwrap(), 65536);
        assert_eq!(requested_max_tokens(&json!({ "max_completion_tokens": 123 })).unwrap(), 123);
        assert!(requested_max_tokens(&json!({ "max_tokens": 0 })).is_err());
    }
}
