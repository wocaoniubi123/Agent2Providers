//! 解析 /api/aioffice/v1/sessions/plans：模型、倍率、上下文与思考档位。

use agent2api_wasm_sdk::{json, Result, Value};

fn format_multiplier(raw: &str) -> Option<String> {
    let cleaned = raw
        .replace('～', "")
        .replace('~', "")
        .trim()
        .trim_end_matches('x')
        .trim()
        .to_string();
    let value: f64 = cleaned.parse().ok()?;
    if value < 0.0 || !value.is_finite() {
        return None;
    }
    // 规范化成 "x0.12"（界面按 x<数字> 解析排序）
    let text = if value.fract() == 0.0 {
        format!("{}", value as i64)
    } else {
        format!("{}", value)
    };
    Some(format!("x{text}"))
}

/// 把 plans 的 models 数组转成宿主目录结构。
pub fn parse(payload: &Value) -> Result<Vec<Value>> {
    let rows = payload["data"]["models"]
        .as_array()
        .ok_or_else(|| agent2api_wasm_sdk::Error::http(502, "WPS 灵犀模型目录缺少 models 数组"))?;
    let mut out: Vec<Value> = Vec::new();
    for row in rows {
        let Some(id) = row["key"].as_str().map(str::trim).filter(|s| !s.is_empty()) else { continue };
        let name = row["name"].as_str().unwrap_or(id).trim().to_string();
        let mut item = json!({
            "id": id,
            "name": name,
            "label": name,
            "kind": "chat",
        });
        if let Some(ctx) = row["max_input_tokens"].as_i64().filter(|v| *v > 0) {
            item["maxInputTokens"] = json!(ctx);
            item["defaultContextWindow"] = json!(ctx.to_string());
        }
        if let Some(out_tokens) = row["max_new_tokens"].as_i64().filter(|v| *v > 0) {
            item["maxOutputTokens"] = json!(out_tokens);
        }
        if row["support_multimodal"].as_bool() == Some(true) {
            item["supportsImages"] = json!(true);
        }
        if let Some(efforts) = row["reasoning_efforts"].as_array().filter(|a| !a.is_empty()) {
            item["supportsReasoning"] = json!(true);
            item["reasoningEfforts"] = json!(efforts);
            item["reasoningLevels"] = json!(efforts);
        }
        item["supportsToolCall"] = json!(true);
        if let Some(mult) = row["multiplier"].as_str().and_then(format_multiplier) {
            item["credits"] = json!(mult);
        }
        if let Some(intro) = row["intro"].as_str().filter(|s| !s.trim().is_empty()) {
            item["description"] = json!(intro);
        }
        out.push(item);
    }
    if out.is_empty() {
        return Err(agent2api_wasm_sdk::Error::http(502, "WPS 灵犀模型目录为空"));
    }
    Ok(out)
}
