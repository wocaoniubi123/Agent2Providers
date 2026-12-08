use agent2api_wasm_sdk::{json, Value};

const TOKEN_EXPIRED_CODES: [&str; 4] = ["apig.0305", "apig.0307", "apig.0316", "apig.0319"];
const RATE_CODES: [&str; 1] = ["apig.0308"];
const QUOTA_MARKERS: [&str; 4] = ["budget has been exceeded", "insufficient quota", "balance is exhausted", "arrears"];
const RATE_MARKERS: [&str; 4] = ["too many requests", "rate limit", "rate_limit", "throttl"];
const FALLBACK_MESSAGE: &str = "WorkSwarm 上游错误";

fn has_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

/// 宿主只在 >= 400 时判定为错误；2xx/3xx/1xx 一律放行。
pub fn is_error_response(params: &Value) -> bool {
    params["status"].as_u64().unwrap_or(502) >= 400
}

/// 上游错误的归类：只看正文里的码与文案，状态码按类别归一。
pub fn classify(status: u16, body: &Value) -> Value {
    let raw = body.to_string();
    let lower = raw.to_lowercase();
    let message = match body {
        Value::String(text) if !text.trim().is_empty() => text.clone(),
        _ => FALLBACK_MESSAGE.to_string(),
    };
    let (kind, out_status) = if status == 401 || has_any(&lower, &TOKEN_EXPIRED_CODES) {
        ("token_expired", 401)
    } else if has_any(&lower, &RATE_CODES) {
        ("quota_limited", 429)
    } else if has_any(&lower, &QUOTA_MARKERS) {
        ("quota_limited", 402)
    } else if has_any(&lower, &RATE_MARKERS) {
        ("quota_limited", 429)
    } else if status == 429 {
        ("quota_limited", 429)
    } else if status == 500 {
        ("fatal", 502)
    } else {
        ("fatal", status)
    };
    json!({
        "kind": kind,
        "message": message,
        "status": out_status,
        "upstream_code": Value::Null,
        "reset_at": Value::Null
    })
}

/// 上游正文里人读的部分：JSON 取 error.message，否则原文。
pub fn upstream_message(body: &str) -> String {
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        if let Some(message) = value["error"]["message"].as_str() {
            return message.to_string();
        }
        if let Some(message) = value["message"].as_str() {
            return message.to_string();
        }
    }
    body.to_string()
}
