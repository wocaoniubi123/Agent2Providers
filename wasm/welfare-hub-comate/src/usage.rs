//! 智点余额：daily_limit 是当日额度，periods 是周期额度（月/不限量）。
//!
//! 上游 fields 都是数字或字符串混发，取值一律走 as_f64 或 parse 双兜底。

use agent2api_wasm_sdk::{json, account, Value};

use crate::{client, credentials, endpoints};

fn number(value: Option<&Value>) -> f64 {
    value
        .and_then(|value| {
            value
                .as_str()
                .and_then(|text| text.trim().parse::<f64>().ok())
                .or_else(|| value.as_f64())
        })
        .unwrap_or(0.0)
}

fn cn(value: f64) -> String {
    let trim = |v: f64| {
        let text = format!("{v:.2}");
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    };
    if value.abs() >= 1e8 {
        format!("{}亿", trim(value / 1e8))
    } else if value.abs() >= 1e4 {
        format!("{}万", trim(value / 1e4))
    } else {
        format!("{}", value as i64)
    }
}

/// 额度数值：优先 precision 字符串（已换算好的「点」），否则原值 / 1000（上游是千分位整数）。
fn amount(item: &Value, key: &str) -> f64 {
    if let Some(precision) = item.get("precision").and_then(|p| p.get(key)) {
        let text = precision.as_str().map(str::trim).unwrap_or("");
        if !text.is_empty() {
            if let Ok(value) = text.parse::<f64>() {
                return value.max(0.0);
            }
        }
        let value = number(Some(precision));
        if value > 0.0 {
            return value;
        }
    }
    number(item.get(key)).max(0.0) / 1000.0
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// 额度显示：699.28 → "699.28"，700 → "700"（cn() 走整数会把小数抹掉，这里不能用它）。
fn fmt_points(value: f64) -> String {
    let text = format!("{value:.2}");
    let text = text.trim_end_matches('0').trim_end_matches('.').to_string();
    if text.is_empty() || text == "-0" {
        "0".to_string()
    } else {
        text
    }
}

/// entity/quota → usage.query 报告（个人额度：order=付费，trial=免费）。
fn personal_quota_report(data: &Value) -> Option<Value> {
    let list = data.get("list")?.as_array()?;
    let mut paid = 0.0_f64;
    let mut paid_total = 0.0_f64;
    let mut paid_used = 0.0_f64;
    let mut free = 0.0_f64;
    let mut free_total = 0.0_f64;
    let mut free_used = 0.0_f64;
    let mut any = false;
    for item in list {
        if item["entity_type"].as_str().unwrap_or("") != "user" {
            continue;
        }
        let remain = amount(item, "remain");
        let total = amount(item, "value");
        let used = amount(item, "consumed");
        match item["source"].as_str().unwrap_or("") {
            "order" => {
                any = true;
                paid += remain;
                paid_total += total;
                paid_used += used;
            }
            "trial" => {
                any = true;
                free += remain;
                free_total += total;
                free_used += used;
            }
            _ => {}
        }
    }
    if !any {
        return None;
    }
    let available = round2((paid + free).max(0.0));
    let mut wallets: Vec<Value> = vec![json!({
        "type": "token_plan",
        "displayName": "个人额度",
        "balance": available,
        "balanceView": format!("{} 点", fmt_points(available)),
        "unit": "智点",
        "planName": "WPS CoMate 个人额度"
    })];
    let mut credits: Vec<Value> = Vec::new();
    if free_total > 0.0 || free > 0.0 || free_used > 0.0 {
        credits.push(json!({
            "name": "免费额度",
            "unit": "智点",
            "total": round2(free_total),
            "used": round2(free_used),
            "remain": round2(free),
            "grantReason": format!("已用 {} / 总额 {}", fmt_points(free_used), fmt_points(free_total))
        }));
        wallets.push(json!({
            "type": "token_plan",
            "displayName": "免费额度",
            "balance": round2(free),
            "balanceView": format!("{} 点", fmt_points(free)),
            "unit": "智点",
            "planName": "免费额度"
        }));
    }
    if paid_total > 0.0 || paid > 0.0 || paid_used > 0.0 {
        credits.push(json!({
            "name": "付费额度",
            "unit": "智点",
            "total": round2(paid_total),
            "used": round2(paid_used),
            "remain": round2(paid),
            "grantReason": format!("已用 {} / 总额 {}", fmt_points(paid_used), fmt_points(paid_total))
        }));
        wallets.push(json!({
            "type": "token_plan",
            "displayName": "付费额度",
            "balance": round2(paid),
            "balanceView": format!("{} 点", fmt_points(paid)),
            "unit": "智点",
            "planName": "付费额度"
        }));
    }
    let today = data.get("today_usage").cloned().unwrap_or(Value::Null);
    let today_used = number(today.get("free_credits")) + number(today.get("paid_credits"));
    Some(json!({
        "available": available,
        "availableView": format!("可用 {} 智点", fmt_points(available)),
        "unit": "智点",
        "wallets": wallets,
        "credits": credits,
        "subscription": { "planName": "WPS CoMate", "status": Value::Null },
        "todayUsed": round2(today_used),
        "source": "entity_quota"
    }))
}

pub fn query() -> agent2api_wasm_sdk::Result<Value> {
    let record = account()?;
    let sid = credentials::from_record(&record)?;
    if let Ok(quota) = client::get(&sid.wps_sid, endpoints::PERSONAL_QUOTA_PATH) {
        if let Some(report) = personal_quota_report(&quota) {
            return Ok(report);
        }
    }
    let data = client::get(&sid.wps_sid, endpoints::USAGE_PATH)?;

    let mut wallets: Vec<Value> = Vec::new();
    let mut credits: Vec<Value> = Vec::new();
    let mut available = 0.0_f64;

    let daily = data
        .get("credits")
        .and_then(|credits| credits.get("daily_limit"))
        .cloned()
        .unwrap_or(Value::Null);
    let limit = number(daily.get("limit"));
    let used = number(daily.get("used"));
    let remain = number(daily.get("remain"));
    if limit > 0.0 {
        available += remain;
        credits.push(json!({
            "name": "每日智点",
            "unit": "智点",
            "total": limit,
            "used": used,
            "remain": remain,
            "daily": true,
            "grantReason": format!("已用 {} / 总量 {}", cn(used), cn(limit))
        }));
        wallets.push(json!({
            "type": "token_plan",
            "displayName": "智点 · 今日",
            "balance": remain,
            "balanceView": format!("{} / {}", cn(remain), cn(limit)),
            "unit": "智点",
            "planName": "每日智点"
        }));
    }

    let periods = data
        .get("credits_usage")
        .and_then(|usage| usage.get("periods"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for period in periods {
        let label = period
            .get("period_label")
            .and_then(Value::as_str)
            .unwrap_or("周期智点")
            .to_string();
        // 日粒度与 daily_limit 是同一份数据，跳过以免出现两条一样的桶
        if label.contains('日') {
            continue;
        }
        let period_limit = number(period.get("credits_limit"));
        let period_used = number(period.get("credits_used"));
        let period_rest = number(period.get("credits_rest"));
        if period_limit > 0.0 {
            available += period_rest;
            credits.push(json!({
                "name": format!("{label}智点"),
                "unit": "智点",
                "total": period_limit,
                "used": period_used,
                "remain": period_rest,
                "grantReason": format!("已用 {} / 总量 {}", cn(period_used), cn(period_limit))
            }));
            wallets.push(json!({
                "type": "token_plan",
                "displayName": format!("智点 · {label}"),
                "balance": period_rest,
                "balanceView": format!("{} / {}", cn(period_rest), cn(period_limit)),
                "unit": "智点",
                "planName": label
            }));
        } else if period_used > 0.0 {
            credits.push(json!({
                "name": format!("{label}智点"),
                "unit": "智点",
                "used": period_used,
                "grantReason": "不限量"
            }));
            wallets.push(json!({
                "type": "token_plan",
                "displayName": format!("智点 · {label}"),
                "balance": Value::Null,
                "balanceView": format!("不限量 · 已用 {}", cn(period_used)),
                "unit": "智点",
                "planName": format!("{label}（不限量）")
            }));
        }
    }

    let user_id = data
        .get("userId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    // 耗尽时如实返回 0：宿主用 available 当余额读数，限制器的 remaining 也读它。
    // 这里不要兜底成非零值，否则「剩余 < 阈值」会永远差一点判不到。
    let available = available.max(0.0);
    Ok(json!({
        "available": available,
        "availableView": format!("可用 {} 智点", fmt_points(available)),
        "unit": "智点",
        "wallets": wallets,
        "credits": credits,
        "subscription": { "planName": "WPS CoMate", "status": Value::Null },
        "account": user_id,
        "user": user_id
    }))
}
