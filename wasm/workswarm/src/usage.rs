use agent2api_wasm_sdk::{http, json, Error, Result, Value};

use crate::{headers, session};

fn number(value: &Value) -> f64 {
    value
        .as_f64()
        .or_else(|| value.as_i64().map(|n| n as f64))
        .unwrap_or(0.0)
}

pub fn query() -> Result<Value> {
    let credential = session::ensure(false)?;
    let mut response = http::open_timeout(
        "GET",
        &credential.quota_url(),
        headers::api(&credential.id_token),
        None,
        crate::endpoints::REQUEST_TIMEOUT_MS,
    )?;
    // 请求头声明了 gzip/deflate，额度正文又比账号接口大，会被上游压过；
    // SDK 的 bytes() 只拼分片不解压，这里按 content-encoding 先解开。
    let encoding = response.header_values("content-encoding").join(",").to_lowercase();
    let bytes = crate::chat::read_decoded(&mut response, &encoding, 1024 * 1024)?;
    let payload: Value = serde_json::from_slice(&bytes).map_err(|_| {
        let preview = String::from_utf8_lossy(&bytes);
        let preview: String = preview.chars().take(200).collect();
        Error {
            status: Some(502),
            ..Error::new(format!(
                "WorkSwarm 额度接口未返回有效 JSON（encoding={}，{} 字节）{preview}",
                if encoding.is_empty() { "none" } else { &encoding },
                bytes.len()
            ))
        }
    })?;
    let info = &payload["info"];
    if !info.is_object() {
        return Err(Error {
            status: Some(502),
            ..Error::new("WorkSwarm 额度接口缺少 info 字段，未当成零余额")
        });
    }
    let spend = number(&info["spend"]);
    let budget = number(&info["max_budget"]);
    let remaining = (budget - spend).max(0.0);
    let percent = if budget > 0.0 {
        json!(remaining / budget * 100.0)
    } else {
        Value::Null
    };
    let resets_at = info["budget_reset_at"].as_i64().unwrap_or(0);
    let resets = if resets_at != 0 { json!(resets_at) } else { Value::Null };
    Ok(json!({
        "provider": "workswarm",
        "plan": "免费开发者",
        "unit": "USD",
        "windows": [{
            "key": "daily",
            "window": "daily",
            "label": "免费额度",
            "unit": "USD",
            "amount": spend,
            "limit": budget,
            "remaining": remaining,
            "remainingPercent": percent,
            "resetsAt": resets
        }]
    }))
}
