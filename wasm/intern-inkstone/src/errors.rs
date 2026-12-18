//! 端砚上游错误分类与 SSE 错误帧。

use agent2api_wasm_sdk::{self as sdk, json, Error, Value};

use crate::api;

fn code_of(body: &Value) -> String {
    body["error"]["code"]
        .as_str()
        .or_else(|| body["error"]["type"].as_str())
        .or_else(|| body["code"].as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn upstream_code(body: &Value) -> Option<i64> {
    [
        body.get("code"),
        body["error"].get("code"),
        body.get("upstream_code"),
        body.get("upstreamCode"),
    ]
    .into_iter()
    .flatten()
    .find_map(api::int_value)
}

fn reset_at(body: &Value) -> Option<i64> {
    for value in [
        body.get("reset_at"),
        body.get("resetAt"),
        body["error"].get("reset_at"),
        body["error"].get("resetAt"),
    ] {
        if let Some(number) = value.and_then(api::num_value) {
            if number > 0.0 && number <= 8.64e15 {
                return Some(if number < 1e12 {
                    (number * 1000.0) as i64
                } else {
                    number as i64
                });
            }
        }
    }
    let seconds = [
        body.get("retry_after"),
        body.get("retryAfter"),
        body["error"].get("retry_after"),
    ]
    .into_iter()
    .flatten()
    .find_map(api::num_value)
    .filter(|seconds| *seconds > 0.0 && *seconds <= 86_400.0)?;
    Some(sdk::now().saturating_add((seconds * 1000.0) as i64))
}

pub fn classify(status: u16, body: &Value) -> Value {
    let raw = api::message_of(body);
    let lower = raw.to_ascii_lowercase();
    let code = code_of(body);
    let content_blocked = [
        "content_filter",
        "content_policy",
        "content blocked",
        "safety",
        "内容安全",
        "内容审核",
        "违规",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern) || code.contains(pattern));
    let quota_limited = status == 402
        || status == 429
        || matches!(code.as_str(), "quota_exceeded" | "rate_limit_error" | "rate_limited")
        || [
            "quota_exceeded",
            "quota exceeded",
            "insufficient_quota",
            "insufficient credits",
            "insufficient_balance",
            "rate limit",
            "rate_limit",
            "too many requests",
            "额度",
            "限流",
        ]
        .iter()
        .any(|pattern| lower.contains(pattern) || code.contains(pattern));
    let token_expired = status == 401
        || matches!(
            code.as_str(),
            "invalid_api_key" | "authentication_error" | "unauthorized" | "invalid_token"
        )
        || lower.contains("invalid api key")
        || lower.contains("invalid_api_key")
        || lower.contains("user token expired");
    let (kind, mapped) = if content_blocked {
        ("content_blocked", 400u16)
    } else if token_expired {
        ("token_expired", 401u16)
    } else if quota_limited {
        ("quota_limited", 429u16)
    } else {
        (
            "fatal",
            match status {
                400 | 403 | 404 | 413 | 422 | 503 => status,
                _ => 502,
            },
        )
    };
    json!({
        "kind": kind,
        "status": mapped,
        "message": raw,
        "upstream_code": upstream_code(body),
        "reset_at": reset_at(body),
    })
}

pub fn http_error(status: u16, body: &Value) -> Error {
    let status = if (400..600).contains(&status) {
        status
    } else {
        502
    };
    let class = classify(status, body);
    let message = class["message"]
        .as_str()
        .filter(|text| !text.is_empty())
        .unwrap_or("端砚上游错误")
        .chars()
        .take(4096)
        .collect::<String>();
    let mut error = Error::http(status, message)
        .with_code("intern_inkstone_upstream")
        .with_reset(class["reset_at"].as_i64());
    error.upstream_code = class["upstream_code"].as_i64();
    error
}

pub fn event(error: &Error) -> Value {
    json!({
        "error": {
            "message": error.message,
            "status": error.status.unwrap_or(502),
            "type": "upstream_error",
            "code": error.code,
            "upstream_code": error.upstream_code,
            "reset_at": error.reset_at,
            "credential_scope": error.credential_scope,
        }
    })
}

pub fn retry_after_ms(headers: &Value) -> Option<i64> {
    let seconds: f64 = headers["retry-after"]
        .as_str()?
        .trim()
        .parse()
        .ok()
        .filter(|seconds: &f64| *seconds > 0.0 && *seconds <= 86_400.0)?;
    Some(sdk::now().saturating_add((seconds * 1000.0) as i64))
}
