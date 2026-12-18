//! 模型目录：运行时从云端 `GET /gateway/apis/v1/models` 拉取，只保留具名对话模型。
//! 过滤规则是黑名单式：剔除自动档（`dm-auto-model/*`）与内部路由/工具/向量/OCR/生图模型；
//! 本地只保留可读名称映射与最小兜底（`model-text`），清单内容随远端变化，不再静态内置。

use std::collections::BTreeSet;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::{account, endpoints, network, token};

const TTL_MS: i64 = 600_000;

/// 可读名称映射：除 `model-text` 来自上游响应头实测值外，其余按 id 可读化命名。
const DISPLAY_NAMES: &[(&str, &str)] = &[
    ("model-text", "DeepSeek-V4.1 Flash"),
    ("glm-5", "GLM-5"),
    ("kimi-k3", "Kimi K3"),
    ("kimi-k31", "Kimi K3.1"),
    ("qwen4-max", "Qwen4 Max"),
    ("qwen3.8-max", "Qwen3.8 Max"),
    ("qwen38-flash", "Qwen3.8 Flash"),
    ("qwen3.5-397b-a17b", "Qwen3.5 397B A17B"),
    ("qwen3.5-35b-a3b", "Qwen3.5 35B A3B"),
    ("qwen3.5-27b", "Qwen3.5 27B"),
    ("qwen2.5-vl-32b-instruct", "Qwen2.5-VL 32B Instruct"),
    ("doubao-seed-2-0-pro", "Doubao Seed 2.0 Pro"),
    ("doubao-seed-2-1-lite", "Doubao Seed 2.1 Lite"),
    ("ernie-v55-flash-preview", "ERNIE V5.5 Flash Preview"),
    ("ernie-4.5-turbo-vl-32k", "ERNIE 4.5 Turbo VL 32K"),
];

fn display_name(id: &str) -> String {
    DISPLAY_NAMES
        .iter()
        .find(|(model, _)| *model == id)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| id.to_string())
}

/// 是否为可对话的具名模型：剔除自动档、内部路由/工具模型、向量/重排/OCR/生图等非对话条目。
pub fn is_chat_model(id: &str) -> bool {
    let id = id.trim();
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        return false;
    }
    if id.starts_with("dm-auto-model/") {
        return false;
    }
    if id.starts_with("model-") && id != "model-text" {
        return false;
    }
    if id.starts_with("tmp") || id == "llm-mock" {
        return false;
    }
    if id.starts_with("dumate-image") || id == "qianfan-ocr" {
        return false;
    }
    if id.contains("embedding") || id.contains("reranker") {
        return false;
    }
    true
}

fn fallback_rows() -> Vec<Value> {
    vec![json!({
        "id": "model-text",
        "name": display_name("model-text"),
        "supportsToolCall": true,
        "supportsReasoning": true,
        "reasoningLevels": ["low", "medium", "high"],
        "supportsImages": true,
        "supportsJsonMode": false,
        "maxInputTokens": 1_000_000,
        "maxOutputTokens": 384_000,
        "source": "builtin-fallback",
        "verified": true
    })]
}

fn fallback() -> Value {
    json!({ "models": fallback_rows(), "meta": { "remote": false, "refreshed_at": 0 } })
}

/// `metadata().default_models`：不再内置完整模型表，只留最小兜底。
pub fn rows() -> Vec<Value> {
    fallback_rows()
}

pub fn cached() -> Result<Value> {
    let value = sdk::catalog::cached()?;
    if value["models"].is_array() && value["meta"].is_object() {
        Ok(value)
    } else {
        Ok(fallback())
    }
}

pub fn list(params: &Value) -> Result<Value> {
    if params
        .get("account")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        return Ok(fallback());
    }
    cached()
}

fn map_row(row: &Value) -> Option<Value> {
    let id = row["id"].as_str()?.trim();
    if !is_chat_model(id) {
        return None;
    }
    let image = row["modalities"]["input"]
        .as_array()
        .is_some_and(|inputs| inputs.iter().any(|value| value.as_str() == Some("image")));
    let thinking = &row["thinking"];
    // 上游的 thinking.mode 只表示档位可不可切，不代表模型没有思考输出：
    // 实测 model-text（mode=never）的流里也有 reasoning_content。故一律声明支持思考。
    let levels = thinking["levels"]
        .as_array()
        .filter(|levels| !levels.is_empty())
        .cloned()
        .unwrap_or_else(|| vec![json!("low"), json!("medium"), json!("high")]);
    let mut item = json!({
        "id": id,
        "name": display_name(id),
        "supportsToolCall": true,
        "supportsReasoning": true,
        "reasoningLevels": levels,
        "supportsImages": image,
        "supportsJsonMode": false,
        "source": "remote",
        "verified": true
    });
    if let Some(default) = thinking["default_effort"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        item["reasoningDefaultLevel"] = json!(default);
    }
    if let Some(input) = row["limit"]["input"].as_u64() {
        item["maxInputTokens"] = json!(input);
    }
    if let Some(output) = row["limit"]["output"].as_u64() {
        item["maxOutputTokens"] = json!(output);
    }
    Some(item)
}

/// 解析 `/gateway/apis/v1/models` 的 `{object:"list", data:[…]}`（或已解包的数组）。
pub fn parse_catalog(payload: &Value) -> Result<Vec<Value>> {
    let rows = payload
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| payload.as_array())
        .ok_or_else(|| Error::http(502, "百度搭子模型目录格式无效（保留现有清单）"))?;
    let mut seen = BTreeSet::new();
    let mut models = Vec::new();
    for row in rows {
        let Some(id) = row.get("id").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        if !is_chat_model(id) || !seen.insert(id.to_string()) {
            continue;
        }
        if let Some(item) = map_row(row) {
            models.push(item);
        }
    }
    if models.is_empty() {
        return Err(Error::http(
            502,
            "百度搭子模型目录没有可用对话模型（保留现有清单）",
        ));
    }
    Ok(models)
}

fn fetch(secret: &Value, token_value: &str) -> Result<Vec<Value>> {
    let headers = network::gateway_headers(token_value, secret, false)?;
    let response = sdk::http::open_timeout(
        "GET",
        &format!("{}{}", endpoints::GATEWAY, endpoints::MODELS),
        headers,
        None,
        30_000,
    )?;
    let payload = network::read(response, &[])?;
    parse_catalog(&payload)
}

pub fn refresh(params: &Value) -> Result<Value> {
    if params
        .get("account")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        return Ok(sdk::catalog::failed("没有可用账号，已保留现有模型清单"));
    }
    let record = account::current()?;
    let previous = cached()?;
    let count = previous["models"].as_array().map(Vec::len).unwrap_or(0);
    let age = sdk::now().saturating_sub(previous["meta"]["refreshed_at"].as_i64().unwrap_or(0));
    if params["force"] != true
        && previous["meta"]["remote"] == true
        && (0..TTL_MS).contains(&age)
    {
        record.unchanged()?;
        return Ok(sdk::catalog::unchanged(count));
    }
    let result = token::ensure(false).and_then(|token_value| fetch(&record.secret, &token_value));
    record.unchanged()?;
    match result {
        Ok(models) => Ok(sdk::catalog::refreshed(models)),
        Err(error) => Ok(sdk::catalog::failed(&error.message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_named_chat_models_survive_the_filter() {
        for keep in [
            "model-text",
            "glm-5",
            "kimi-k3",
            "kimi-k31",
            "qwen4-max",
            "qwen3.8-max",
            "qwen38-flash",
            "qwen3.5-397b-a17b",
            "qwen3.5-35b-a3b",
            "qwen3.5-27b",
            "qwen2.5-vl-32b-instruct",
            "doubao-seed-2-0-pro",
            "doubao-seed-2-1-lite",
            "ernie-v55-flash-preview",
            "ernie-4.5-turbo-vl-32k",
        ] {
            assert!(is_chat_model(keep), "应保留具名对话模型 {keep}");
        }
        for drop in [
            "dm-auto-model/text.L0",
            "dm-auto-model/mm.L2",
            "model-routing",
            "model-compression",
            "model-mm",
            "model-gui-use",
            "tmp1-model-text",
            "llm-mock",
            "qianfan-ocr",
            "qwen3-embedding-4b",
            "qwen3-reranker-4b",
            "dumate-image0.1",
            "",
        ] {
            assert!(!is_chat_model(drop), "应剔除 {drop:?}");
        }
    }

    #[test]
    fn maps_gateway_rows_to_model_records() {
        let payload = json!({ "object": "list", "data": [
            { "id": "kimi-k31", "limit": { "input": 1048576, "output": 128000 },
              "modalities": { "input": ["text", "image", "video"] },
              "thinking": { "mode": "switchable", "levels": ["low", "medium", "high"], "default_effort": "low" } },
            { "id": "glm-5", "limit": { "input": 1000000, "output": 128000 },
              "modalities": { "input": ["text"] }, "thinking": { "mode": "never" } },
            { "id": "model-routing", "limit": { "input": 200000, "output": 32000 },
              "modalities": { "input": ["text"] }, "thinking": { "mode": "never" } }
        ] });
        let models = parse_catalog(&payload).unwrap_or_default();
        assert_eq!(models.len(), 2);
        assert_eq!(models[0]["id"], json!("kimi-k31"));
        assert_eq!(models[0]["name"], json!("Kimi K3.1"));
        assert_eq!(models[0]["supportsImages"], json!(true));
        assert_eq!(models[0]["supportsReasoning"], json!(true));
        assert_eq!(models[0]["maxInputTokens"], json!(1048576));
        assert_eq!(models[0]["maxOutputTokens"], json!(128000));
        assert_eq!(models[0]["reasoningLevels"], json!(["low", "medium", "high"]));
        assert_eq!(models[0]["reasoningDefaultLevel"], json!("low"));
        assert_eq!(models[1]["id"], json!("glm-5"));
        assert_eq!(models[1]["supportsImages"], json!(false));
        assert_eq!(models[1]["supportsReasoning"], json!(true));
        assert_eq!(models[1]["reasoningLevels"], json!(["low", "medium", "high"]));
        assert!(models[1].get("reasoningDefaultLevel").is_none());
        assert_eq!(models[1]["maxInputTokens"], json!(1000000));
    }

    #[test]
    fn fallback_has_only_model_text() {
        let fallback = fallback();
        assert_eq!(fallback["meta"]["remote"], json!(false));
        assert_eq!(fallback["models"].as_array().map(Vec::len), Some(1));
        assert_eq!(fallback["models"][0]["id"], json!("model-text"));
    }
}
