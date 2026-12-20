//! 模型目录：静态兜底 + 上游 user/models 动态刷新。
//!
//! 对外 id 用上游 display_name 原样不加前缀：同名模型在网关全局目录里
//! 是多源聚合（glm-5.3-flash 同时由 autoclaw/comate 供给），加前缀会拆散聚合。
//!
//! ── 返回形状必须带 meta ───────────────────────────────────────
//! 网关按 ModelList { models, meta: { remote, refreshed_at } } 解包。
//! 只回 { models, remote } 会被当成畸形记录整份丢弃（界面表现为
//! 「模型获取不了」）—— meta 不是可选的装饰，是协议的一部分。
//! 刷新走 RefreshOutcome { refreshed, count, message }，同样不能省字段。

use agent2api_wasm_sdk::{account, catalog, json, Result, Value};

use crate::{client, credentials, endpoints};

/// 服务端目录拉不到时的兜底（2026-11-14 实测的 8 个在售模型）。
const FALLBACK: &[(&str, &str)] = &[
    ("deepseek-v4-pro", "647029552/deepseek/deepseek-v4-pro//public"),
    ("deepseek-v4.1-flash", "647029552/deepseek/deepseek-v4.1-flash//public"),
    ("MiniMax-M3", "647029552/minimax/MiniMax-M3//public"),
    ("mimo-v2.6-flash", "647029552/xiaomi/mimo-v2.6-flash//public"),
    ("mimo-v2.6-pro", "647029552/xiaomi/mimo-v2.6-pro//public"),
    ("glm-5.2", "647029552/zhipu/glm-5.2//public"),
    ("glm-5.3", "647029552/zhipu/glm-5.3//public"),
    ("glm-5.3-flash", "647029552/zhipu/glm-5.3-flash//public"),
];

fn entry(id: &str, upstream: &str, context: i64, max_output: i64, images: bool, thinking: bool) -> Value {
    json!({
        "id": id,
        "name": id,
        "displayName": id,
        "contextWindow": context,
        "maxInputTokens": context,
        "maxOutputTokens": max_output,
        "input": if images { vec!["text", "image"] } else { vec!["text"] },
        "supportsImages": images,
        "supportsReasoning": thinking,
        "supportsToolCall": true,
        "upstreamModel": upstream
    })
}

pub fn fallback() -> Vec<Value> {
    FALLBACK
        .iter()
        .map(|(id, upstream)| entry(id, upstream, 1_000_000, 32_768, false, true))
        .collect()
}

/// 展示名 → 上游全 id；查不到就当已经是全 id 直传。
///
/// ── 为什么先查动态目录 ──────────────────────────────────────
/// 静态 FALLBACK 只有 8 条，上游新上的模型不在里面。只查它的话，新模型会
/// 拿展示名（`glm-5.3`）当 wire model 发出去，而上游要的是完整 id
/// （`647029552/zhipu/glm-5.3//public`），结果是 400/404。
/// 动态目录（models.refresh 拉到的那份）带着 id → upstreamModel 的映射。
pub fn upstream_id(requested: &str) -> String {
    let wanted = requested.trim();
    if let Ok(snapshot) = agent2api_wasm_sdk::catalog::cached() {
        let models = snapshot
            .get("models")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for model in models {
            let id = model.get("id").and_then(Value::as_str).unwrap_or("").trim();
            let upstream = model
                .get("upstreamModel")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if upstream.is_empty() {
                continue;
            }
            if id == wanted || upstream == wanted {
                return upstream.to_string();
            }
        }
    }
    FALLBACK
        .iter()
        .find(|(id, _)| *id == wanted)
        .map(|(_, upstream)| (*upstream).to_string())
        .unwrap_or_else(|| requested.to_string())
}
/// 上游倍率 → 界面倍率列要的文本。
///
/// 两种上游形态都认：
///   - 纯数字（0.12 / "0.12"）→ "0.12x"
///   - 已经带 x 的展示串（"0.7x"）→ 原样保留
///
/// 容错：0 或负数视为「上游没给」，不写这个键（否则界面显示 0，
/// 容易被当成免费）；大于 100 的多半不是倍率，也不写。
fn ratio_text(value: &Value) -> String {
    let raw = match value {
        Value::String(text) => text.trim().to_string(),
        Value::Number(number) => number.to_string(),
        _ => return String::new(),
    };
    if raw.is_empty() {
        return String::new();
    }
    // 已经是 "0.7x" 这种展示串：只规范化小写 x，其余原样。
    let body = raw.trim_end_matches('x').trim_end_matches('X').trim();
    let already_x = body.len() != raw.len();
    let Ok(number) = body.parse::<f64>() else {
        return String::new();
    };
    if !(number > 0.0) || number > 100.0 {
        return String::new();
    }
    let text = format!("{number:.4}");
    let text = text.trim_end_matches('0').trim_end_matches('.').to_string();
    if already_x {
        text + "x"
    } else {
        text + "x"
    }
}

/// 在模型条目里找倍率：先看几个常见键名，再看一层嵌套对象。
///
/// 上游字段名在版本间会漂（consume_ratio / consumeRatio / ratio …），
/// 写死一个键名的话，换一版就静默变回「没给」，界面上只是少一列，
/// 很难发现。这里按候选表挨个试，命中即用。
fn find_ratio(item: &Value) -> String {
    const KEYS: &[&str] = &[
        "consume_ratio",
        "consumeRatio",
        "billing_ratio",
        "billingRatio",
        "ratio_display",
        "rateMultiplier",
        "price_ratio",
        "priceRate",
        "ratio",
    ];
    for key in KEYS {
        if let Some(value) = item.get(*key) {
            let text = ratio_text(value);
            if !text.is_empty() {
                return text;
            }
        }
    }
    // 一层嵌套：billing / price / credit 这类子对象里也可能放着。
    for wrapper in ["billing", "price", "pricing", "credit", "credits"] {
        if let Some(inner) = item.get(wrapper) {
            for key in KEYS {
                if let Some(value) = inner.get(*key) {
                    let text = ratio_text(value);
                    if !text.is_empty() {
                        return text;
                    }
                }
            }
        }
    }
    String::new()
}

fn parse(data: &Value) -> Vec<Value> {
    let items = data
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for item in items {
        let display = item
            .get("display_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let upstream = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if display.is_empty() || upstream.is_empty() {
            continue;
        }
        let context = item
            .get("context_window")
            .and_then(Value::as_f64)
            .unwrap_or(1_000_000.0) as i64;
        let max_output = item
            .get("max_tokens")
            .and_then(|value| value.get("max"))
            .and_then(Value::as_f64)
            .unwrap_or(32_768.0) as i64;
        let images = item
            .get("llm_types")
            .and_then(Value::as_array)
            .map(|types| {
                types.iter().any(|value| {
                    value
                        .as_str()
                        .unwrap_or("")
                        .eq_ignore_ascii_case("llm-multimodal")
                })
            })
            .unwrap_or(false);
        let thinking = item
            .get("support_thinking")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut model = entry(&display, &upstream, context, max_output, images, thinking);
        // 倍率：上游条目里的比率字段 → 界面的倍率列（credits）。
        let ratio = find_ratio(&item);
        if !ratio.is_empty() {
            model["credits"] = json!(ratio);
        }
        out.push(model);
    }
    out
}

/// 目录查询。
///
/// 上游拿得到就用上游的（meta.remote = true，网关会记刷新时刻）；
/// 拿不到就交静态兜底，但仍然要给 meta，否则网关连兜底都读不进去。
pub fn list(_params: &Value) -> Result<Value> {
    let record = account()?;
    let sid = credentials::from_record(&record)?;
    let remote = client::get(&sid.wps_sid, endpoints::MODELS_PATH)
        .ok()
        .map(|data| parse(&data))
        .filter(|models| !models.is_empty());
    Ok(match remote {
        Some(models) => catalog::refreshed(models),
        None => json!({
            "models": fallback(),
            "meta": { "remote": false, "refreshed_at": 0 }
        }),
    })
}

/// 主动刷新：失败必须回 message，网关据此保留旧清单并告知用户。
pub fn refresh(_params: &Value) -> Result<Value> {
    let record = account()?;
    let sid = credentials::from_record(&record)?;
    let data = match client::get(&sid.wps_sid, endpoints::MODELS_PATH) {
        Ok(data) => data,
        Err(error) => return Ok(catalog::failed(&error.message)),
    };
    let models = parse(&data);
    if models.is_empty() {
        return Ok(catalog::failed("CoMate 模型目录为空，已保留原有清单"));
    }
    Ok(catalog::refreshed(models))
}
