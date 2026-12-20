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

pub fn query() -> agent2api_wasm_sdk::Result<Value> {
    let record = account()?;
    let sid = credentials::from_record(&record)?;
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
        "availableView": format!("可用 {} 智点", cn(available)),
        "unit": "智点",
        "wallets": wallets,
        "credits": credits,
        "subscription": { "planName": "WPS CoMate", "status": Value::Null },
        "account": user_id,
        "user": user_id
    }))
}
