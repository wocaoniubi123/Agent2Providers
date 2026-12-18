//! 墨点额度：5 小时 / 7 天限速窗口与月度免费包（真实额度）。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::{account, api, PROVIDER_ID};

fn fmt_number(value: f64) -> String {
    let rounded = (value * 1000.0).round() / 1000.0;
    if rounded.fract() == 0.0 {
        format!("{}", rounded as i64)
    } else {
        let text = format!("{rounded:.3}");
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn window_row(
    key: &str,
    label: &str,
    used: f64,
    limit: f64,
    remaining: f64,
    resets_at: Option<i64>,
) -> Value {
    let used_percent = if limit > 0.0 {
        (used / limit * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let remaining_percent = if limit > 0.0 {
        (100.0 - used_percent).clamp(0.0, 100.0)
    } else {
        100.0
    };
    let mut row = json!({
        "name": label,
        "label": label,
        "window": key,
        "key": key,
        "unit": "墨点",
        "amount": used,
        "used": used_percent,
        "limit": limit,
        "remaining": remaining,
        "remainingPercent": remaining_percent,
        "display": format!("{} / {} 墨点", fmt_number(used), fmt_number(limit)),
    });
    if let Some(at) = resets_at {
        row["resetsAt"] = json!(at);
    }
    row
}

pub fn sources(report: &Value) -> Value {
    let mut rows = Vec::new();
    for window in report["windows"].as_array().into_iter().flatten() {
        let Some(remaining) = window["remaining"].as_f64() else {
            continue;
        };
        rows.push(json!({
            "id": window["key"].as_str().unwrap_or(""),
            "provider": PROVIDER_ID,
            "label": window["label"].as_str().unwrap_or(""),
            "unit": "墨点",
            "remaining": remaining,
            "total": window["limit"].as_f64(),
            "used": window["amount"].as_f64(),
            "unlimited": false,
        }));
    }
    Value::Array(rows)
}

pub fn sources_action(params: &Value) -> Value {
    let payload = &params["payload"];
    let report = payload.get("report").unwrap_or(payload);
    sources(report)
}

pub fn query() -> Result<Value> {
    let record = sdk::account()?;
    let secret = &record["secret"];
    let uaa = account::uaa_token(secret);
    let name = api::text_field(secret, &["name"]);
    if uaa.is_empty() {
        return Err(Error::http(
            401,
            "书生·端砚账号缺少 uaa-token，请重新登录或粘贴新的 uaa-token",
        ));
    }
    let who = api::validate_uaa(&uaa)?;
    // 额度查询是周期性动作，顺手把到期天数同步进账号公开视图。
    let _ = account::sync_public_view(&record);
    let balance = api::balance(&uaa)?;
    let packages = api::packages(&uaa).ok();
    account::unchanged(&record)?;

    let mut windows = Vec::new();
    for (key, label) in [("5h", "5 小时窗口"), ("7d", "7 天窗口")] {
        let item = &balance["usage_windows"][key];
        if item["enabled"].as_bool() == Some(false) {
            continue;
        }
        let limit = api::num_value(&item["limit_credits"]).unwrap_or(0.0);
        let used = api::num_value(&item["used_credits"]).unwrap_or(0.0);
        let remaining =
            api::num_value(&item["remaining_credits"]).unwrap_or((limit - used).max(0.0));
        if limit <= 0.0 && used <= 0.0 {
            continue;
        }
        let resets = item["next_recover_at"]
            .as_str()
            .and_then(api::parse_beijing_ms);
        windows.push(window_row(key, label, used, limit, remaining, resets));
    }

    let mut plan = String::from("TokenPlan");
    let mut warnings: Vec<String> = Vec::new();
    if let Some(payload) = &packages {
        let list = payload["packages"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let pkg = list
            .iter()
            .find(|pkg| pkg["status"].as_str() == Some("available"))
            .or_else(|| list.first());
        if let Some(pkg) = pkg {
            let total = api::num_value(&pkg["total_credits"]).unwrap_or(0.0);
            let remaining = api::num_value(&pkg["remaining_credits"]).unwrap_or(0.0);
            let used = (total - remaining).max(0.0);
            let resets = pkg["current_cycle"]["end_at"]
                .as_str()
                .and_then(api::parse_beijing_ms);
            let label = pkg["remark"]
                .as_str()
                .map(str::trim)
                .filter(|label| !label.is_empty() && label.chars().count() <= 64)
                .unwrap_or("月度免费包");
            windows.push(window_row(
                "monthly", label, used, total, remaining, resets,
            ));
            if total > 0.0 {
                plan = format!("TokenPlan · {} 墨点/月", fmt_number(total));
            }
        }
    } else {
        warnings.push("墨点包读取失败，仅显示限速窗口".to_string());
    }
    if windows.is_empty() {
        return Err(
            Error::http(502, "端砚额度接口没有返回可用读数，未按零额度处理")
                .with_code("intern_inkstone_usage_empty"),
        );
    }
    let user = ["wechatName", "phone", "username", "email"]
        .iter()
        .find_map(|key| {
            who.get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
        })
        .unwrap_or(name.as_str())
        .to_string();
    let mut report = json!({
        "provider": PROVIDER_ID,
        "unit": "墨点",
        "plan": plan,
        "user": user,
        "windows": windows,
        "warnings": warnings,
    });
    if let Some(available) = api::num_value(&balance["available_credits"]) {
        report["available"] = json!(available);
    }
    report["quotaSources"] = sources(&report);
    Ok(report)
}
