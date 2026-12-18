//! usage.query：智点余额（GET /api/public/v1/credits/balance）。

use agent2api_wasm_sdk::{http, json, Error, Result, Value};

use std::collections::HashMap;

use crate::{credentials, endpoints};

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// ISO 时间（如 2027-01-18T00:32:37+08:00）转毫秒时间戳。
fn iso_to_ms(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.len() < 19 { return None; }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: i64 = text.get(5..7)?.parse().ok()?;
    let day: i64 = text.get(8..10)?.parse().ok()?;
    let hour: i64 = text.get(11..13)?.parse().ok()?;
    let minute: i64 = text.get(14..16)?.parse().ok()?;
    let second: i64 = text.get(17..19)?.parse().ok()?;
    let offset: i64 = if let Some(rest) = text.get(19..) {
        let rest = rest.trim();
        if rest.starts_with('+') || rest.starts_with('-') {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let parts: Vec<&str> = rest[1..].split(':').collect();
            let oh: i64 = parts.first().and_then(|v| v.parse().ok()).unwrap_or(0);
            let om: i64 = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            sign * (oh * 3600 + om * 60)
        } else { 0 }
    } else { 0 };
    let days = days_from_civil(year, month, day);
    Some((days * 86400 + hour * 3600 + minute * 60 + second - offset) * 1000)
}

/// 积分包名字：从「收入明细」接口的 task_name 取（key = effect_time|expire_time）。
/// 拿不到就返回空表（名字回退为「积分包 · 到期 日期」）。
fn task_names(credentials: &credentials::Credentials) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let url = format!("{}{}", endpoints::BASE, endpoints::CREDITS_TRANSACTION_PATH);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let Ok(response) = http::open_timeout("GET", &url, headers, None, 20_000u64) else { return names; };
    if response.status != 200 { return names; }
    let Ok(bytes) = response.bytes(4 * 1024 * 1024) else { return names; };
    let Ok(payload) = serde_json::from_slice::<Value>(&bytes) else { return names; };
    let Some(list) = payload["data"]["list"].as_array() else { return names; };
    for item in list {
        let name = item["task_name"].as_str().unwrap_or("").trim();
        if name.is_empty() { continue; }
        let effect = item["effect_time"].as_str().unwrap_or("");
        let expire = item["expire_time"].as_str().unwrap_or("");
        names.entry(format!("{effect}|{expire}")).or_insert_with(|| name.to_string());
    }
    names
}

pub fn query() -> Result<Value> {
    let credentials = credentials::current()?;
    let url = format!("{}{}", endpoints::BASE, endpoints::BALANCE_PATH);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let response = http::open_timeout("GET", &url, headers, None, 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀余额查询失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response
        .bytes(4 * 1024 * 1024)
        .map_err(|e| Error::http(502, format!("WPS 灵犀余额读取失败：{}", e.message)))?;
    if status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀余额查询返回 HTTP {status}")));
    }
    let payload: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::http(502, "WPS 灵犀余额响应不是有效 JSON"))?;
    let data = &payload["data"];
    let total = data["total_balance"].as_f64();
    let total_value = data["bonus_summary"]["total_value"].as_f64();
    let total_used = data["bonus_summary"]["total_consumed"].as_f64();

    let mut report = json!({
        "available": total,
        "unit": "credits",
        "wallets": [],
        "subscription": Value::Null,
        "quotaSources": [],
        "credits": [],
    });

    // 积分包明细：名字取收入明细的 task_name；按到期时间从近到远
    let names = task_names(&credentials);
    let mut packs: Vec<(i64, Value)> = Vec::new();
    if let Some(items) = data["bonus_credits"].as_array() {
        for item in items {
            let expire = item["expire_time"].as_str().unwrap_or("").to_string();
            let effect = item["effect_time"].as_str().unwrap_or("").to_string();
            let expire_at = iso_to_ms(&expire).unwrap_or(0);
            let balance = item["balance"].as_i64().unwrap_or(0);
            let total_value_pack = item["value"].as_i64().unwrap_or(0);
            let consumed = item["consumed"].as_i64().unwrap_or(0);
            let effect_at = iso_to_ms(&effect).unwrap_or(0);
            let sku = item["sku_key"].as_str().unwrap_or("");
            let date = expire.chars().take(10).collect::<String>();
            let fallback_name = if date.is_empty() { "积分包".to_string() } else { format!("积分包 · 到期 {date}") };
            let name = names.get(&format!("{effect}|{expire}")).cloned()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or(fallback_name);
            packs.push((expire_at, json!({
                "key": format!("credit-{expire}"),
                "name": name,
                "balance": balance,
                "remain": balance,
                "total": total_value_pack,
                "used": consumed,
                "unit": "credits",
                "startAt": effect_at,
                "expireAt": expire_at,
                "grantReason": sku,
            })));
        }
    }
    packs.sort_by_key(|(expire, _)| *expire);
    report["credits"] = json!(packs.into_iter().map(|(_, item)| item).collect::<Vec<_>>());
    if let Some(balance) = total {
        report["wallets"] = json!([{ "type": "available", "displayName": "可用智点", "balance": balance }]);
        report["quotaSources"] = json!([{
            "id": "account",
            "provider": endpoints::PROVIDER,
            "label": "可用智点",
            "unit": "credits",
            "remaining": balance,
            "total": total_value,
            "used": total_used,
        }]);
    } else {
        report["message"] = json!("上游没有返回有效的 total_balance，保留为空；未记为 0");
    }
    if data["enabled"].as_bool() == Some(false) {
        report["message"] = json!("上游标记 credits 未启用");
    }
    Ok(report)
}
