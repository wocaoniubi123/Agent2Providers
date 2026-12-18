//! 解析 /api/llm/models：按分组返回的模型目录 → 宿主目录模型结构。

use agent2api_wasm_sdk::{json, Error, Result, Value};

fn format_multiplier(value: f64) -> Option<String> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let text = if value.fract() == 0.0 {
        format!("{}", value as i64)
    } else {
        format!("{}", value)
    };
    Some(format!("x{text}"))
}

pub fn parse(payload: &Value) -> Result<Vec<Value>> {
    let groups = payload["groups"]
        .as_array()
        .ok_or_else(|| Error::http(502, "Havos 模型目录缺少 groups 数组"))?;
    let mut out: Vec<Value> = Vec::new();
    for group in groups {
        let group_id = group["id"].as_str().unwrap_or("");
        let models = group["models"].as_array().cloned().unwrap_or_default();
        for row in &models {
            let Some(id) = row["id"].as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let name = row["name"].as_str().unwrap_or(id).trim().to_string();
            let mut item = json!({
                "id": id,
                "name": name,
                "label": name,
                "kind": "chat",
            });
            let provider = row["provider"].as_str().filter(|s| !s.is_empty()).unwrap_or(group_id);
            if !provider.is_empty() {
                item["provider"] = json!(provider);
            }
            if let Some(ctx) = row["contextLength"].as_i64().filter(|v| *v > 0) {
                item["maxInputTokens"] = json!(ctx);
                item["defaultContextWindow"] = json!(ctx.to_string());
            }
            if let Some(max) = row["maxOutputTokens"].as_i64().filter(|v| *v > 0) {
                item["maxOutputTokens"] = json!(max);
            }
            if row["supportsTools"].as_bool() == Some(true) {
                item["supportsToolCall"] = json!(true);
            }
            if row["supportsVision"].as_bool() == Some(true) {
                item["supportsImages"] = json!(true);
            }
            // Havos 的模型目录不提供推理字段；上游流里实测带 reasoning_content。
            item["supportsReasoning"] = json!(true);
            if let Some(multiplier) = row["multiplier"].as_f64().and_then(format_multiplier) {
                item["credits"] = json!(multiplier);
            }
            out.push(item);
        }
    }
    if out.is_empty() {
        return Err(Error::http(502, "Havos 模型目录为空"));
    }
    Ok(out)
}
