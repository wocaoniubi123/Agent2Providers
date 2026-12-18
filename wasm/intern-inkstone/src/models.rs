//! 客户端模型目录：刷新时读取 `/api/orbit/v1/local-agent/models`（桌面客户端协议，
//! Bearer uaa-token + id: ssoUid），静态兜底是 2026-12-18 的快照。

use std::collections::BTreeSet;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::{account, api};

const TTL_MS: i64 = 10 * 60 * 1000;

fn model_entry(
    id: &str,
    name: &str,
    context: u64,
    max_output: u64,
    tools: bool,
    reasoning: bool,
    images: bool,
) -> Value {
    let mut model = json!({
        "id": id,
        "name": name,
        "supportsToolCall": tools,
        "supportsReasoning": reasoning,
        "supportsImages": images,
    });
    if context > 0 {
        model["context_length"] = json!(context);
        model["maxInputTokens"] = json!(context);
    }
    if max_output > 0 {
        model["maxOutputTokens"] = json!(max_output);
    }
    model
}

/// 2026-12-18 `/api/orbit/v1/local-agent/models` 快照。
const FALLBACK: [(&str, &str, u64, u64, bool, bool, bool); 6] = [
    ("Auto", "Default", 1_000_000, 65_536, true, true, true),
    ("书生-S2.1-Flash", "书生-S2.1-Flash", 524_288, 131_072, true, true, true),
    ("书生-Atria-Dawn", "书生-Atria-Dawn", 512_000, 32_768, true, true, false),
    ("书生-A1.5", "书生-A1.5", 256_000, 16_384, true, true, true),
    ("Deepseek-v4.1-Flash-1017", "Deepseek-v4.1-Flash-1017", 1_000_000, 65_536, true, true, true),
    ("GLM-5.3", "GLM-5.3", 1_000_000, 131_072, true, true, false),
];

pub fn fallback_models() -> Vec<Value> {
    FALLBACK
        .iter()
        .map(|(id, name, context, max_output, tools, reasoning, images)| {
            model_entry(id, name, *context, *max_output, *tools, *reasoning, *images)
        })
        .collect()
}

fn fallback_list() -> Value {
    json!({
        "models": fallback_models(),
        "meta": { "remote": false, "refreshed_at": 0 }
    })
}

fn cached_or_fallback() -> Value {
    match sdk::catalog::cached() {
        Ok(cached) if cached["models"].is_array() && cached["meta"].is_object() => {
            json!({ "models": cached["models"], "meta": cached["meta"] })
        }
        _ => fallback_list(),
    }
}

pub fn list(_params: &Value) -> Result<Value> {
    Ok(cached_or_fallback())
}

fn outcome(mut list: Value, refreshed: bool, message: Option<String>) -> Value {
    list["refreshed"] = json!(refreshed);
    list["count"] = json!(list["models"].as_array().map(Vec::len).unwrap_or(0));
    if let Some(message) = message {
        list["message"] = json!(message);
    }
    list
}

pub fn refresh(params: &Value) -> Result<Value> {
    let previous = cached_or_fallback();
    if params["force"].as_bool() != Some(true) {
        let age = sdk::now().saturating_sub(previous["meta"]["refreshed_at"].as_i64().unwrap_or(0));
        if previous["meta"]["remote"] == true && (0..TTL_MS).contains(&age) {
            return Ok(outcome(previous, false, None));
        }
    }
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(outcome(previous, false, None));
    }
    let record = sdk::account()?;
    let uaa = account::uaa_token(&record["secret"]);
    let uid = account::sso_uid(&record["secret"]);
    if uaa.is_empty() || uid.is_empty() {
        return Err(Error::http(401, "书生·端砚账号缺少 uaa-token 或 ssoUid，请重新登录"));
    }
    let live = api::desktop_models(&uaa, &uid);
    account::unchanged(&record)?;
    let rows = match live {
        Ok(rows) => rows,
        Err(error)
            if matches!(
                error.code.as_deref(),
                Some("account_changed" | "intern_inkstone_uaa_expired")
            ) =>
        {
            return Err(error)
        }
        Err(error) => {
            return Ok(outcome(
                previous,
                false,
                Some(format!("模型目录刷新失败，保留现有清单：{}", error.message)),
            ))
        }
    };
    let mut seen = BTreeSet::new();
    let mut models = Vec::new();
    for row in rows {
        let id = row["id"]
            .as_str()
            .map(str::trim)
            .filter(|id| {
                !id.is_empty() && id.len() <= 120 && !id.chars().any(char::is_control)
            });
        let Some(id) = id else { continue; };
        if !seen.insert(id.to_string()) {
            continue;
        }
        let name = row["display_name"]
            .as_str()
            .map(str::trim)
            .filter(|name| !name.is_empty() && name.chars().count() <= 200)
            .unwrap_or(id);
        let context = row["context_window"].as_u64().unwrap_or(0);
        let max_output = row["max_output_tokens"].as_u64().unwrap_or(0);
        let tools = row["supports_tools"].as_bool().unwrap_or(false);
        let reasoning = row["supports_thinking"].as_bool().unwrap_or(false);
        let images = row["supports_png_input"].as_bool().unwrap_or(false);
        models.push(model_entry(id, name, context, max_output, tools, reasoning, images));
    }
    if models.is_empty() {
        return Ok(outcome(
            previous,
            false,
            Some("端砚客户端模型目录为空，保留现有清单".into()),
        ));
    }
    let list = json!({
        "models": models,
        "meta": { "remote": true, "refreshed_at": sdk::now() }
    });
    if list.to_string().len() > 256 * 1024 {
        return Ok(outcome(
            previous,
            false,
            Some("端砚模型目录超过宿主限额，保留现有清单".into()),
        ));
    }
    Ok(outcome(list, true, None))
}
