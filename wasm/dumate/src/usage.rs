use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::{account, endpoints, util};

pub fn overview(current: &account::Snapshot) -> Result<Value> {
    let value = current.web("GET", endpoints::QUOTA, None)?;
    if !value.is_object() {
        return Err(Error::http(502, "百度搭子积分查询没有返回有效对象"));
    }
    Ok(value)
}

fn amounts(value: &Value) -> (Option<f64>, Option<f64>, Option<f64>) {
    let total = util::number(&value["totalPoints"]).filter(|number| *number >= 0.0);
    let used = util::number(&value["usedPoints"]).filter(|number| *number >= 0.0);
    let remaining = total.zip(used).map(|(total, used)| (total - used).max(0.0));
    (total, used, remaining)
}

pub fn packages(value: &Value, protected: &[String]) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    for (key, label) in [
        ("subscription", "订阅积分"),
        ("incremental", "赠送 / 增量积分"),
    ] {
        let Some(list) = value.get(key).filter(|list| !list.is_null()) else {
            continue;
        };
        let list = list
            .as_array()
            .filter(|list| list.len() <= 2048)
            .ok_or_else(|| Error::http(502, "百度搭子积分包格式异常"))?;
        for (index, package) in list.iter().enumerate() {
            if !package.is_object() {
                return Err(Error::http(502, "百度搭子积分包不是有效对象"));
            }
            if package
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|status| status != "active")
            {
                continue;
            }
            let (total, used, remaining) = amounts(package);
            let source = util::safe_text(&util::text(package, &["source"]), protected, 100);
            rows.push(json!({ "id": format!("{key}:{index}"), "kind": key, "label": label,
                "packageType": util::safe_text(&util::text(package, &["packageType"]), protected, 100),
                "source": source, "total": total, "used": used, "remaining": remaining,
                "grantedAt": util::timestamp(&package["startDate"]),
                "expiresAt": util::timestamp(&package["expireDate"]), "unit": "积分" }));
        }
    }
    Ok(rows)
}

/// 积分明细行。前端 accounts-usage.ts:117 读 credits[]，不认 packages[]；
/// 字段名也不同：这份要 remain / expireAt，packages 里叫 remaining / expiresAt。
///
/// 刻意不给 startAt（发放时间）：前端 groupCreditRowsByDate 会按发放日把同一批
/// 积分并成一段，用户就看不到逐包明细。只给 expireAt 才能平铺。
/// 顺序按到期从近到远排：前端组内保留后端顺序（accounts-credit-detail-data.ts:406）。
fn credit_rows(packages: &[Value]) -> Vec<Value> {
    let mut ordered: Vec<&Value> = packages.iter().collect();
    ordered.sort_by_key(|package| package["expiresAt"].as_i64().unwrap_or(i64::MAX));
    ordered
        .into_iter()
        .map(|package| {
            let label = package["label"].as_str().unwrap_or("");
            let package_type = package["packageType"].as_str().unwrap_or("");
            let source = package["source"].as_str().unwrap_or("");
            let raw = if source.trim().is_empty() {
                label.trim()
            } else {
                source.trim()
            };
            // 上游给的 source 是内部代号（login_bonus 之类），翻成人话再上界面。
            let name = match raw {
                "login_bonus" => "登录奖励".to_string(),
                "daily_login_grant" => "每日登录赠送".to_string(),
                "growth_plan_2026_bonus" => "成长计划奖励".to_string(),
                "invite_bonus" => "邀请奖励".to_string(),
                "" => "积分包".to_string(),
                other => {
                    if !package_type.is_empty() && !package_type.eq_ignore_ascii_case(other) {
                        format!("{other} · {package_type}")
                    } else {
                        other.to_string()
                    }
                }
            };
            let mut row = json!({
                "id": package["id"],
                "name": name,
                "remain": package["remaining"],
                "total": package["total"],
                "used": package["used"],
                "expireAt": package["expiresAt"],
                "unit": "积分"
            });
            if !source.is_empty() {
                row["grantReason"] = json!(source);
            }
            row
        })
        .collect()
}

pub fn sources(report: &Value) -> Value {
    let wallet = report["wallets"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|wallet| wallet["type"] == "points" || wallet["displayName"] == "搭子积分");
    let legacy_window = report["windows"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|window| window["name"] == "搭子积分" || window["label"] == "搭子积分");
    let remaining = util::number(&report["available"])
        .or_else(|| wallet.and_then(|wallet| util::number(&wallet["remaining"]).or_else(|| util::number(&wallet["balance"]))))
        .or_else(|| legacy_window.and_then(|window| util::number(&window["remaining"]).or_else(|| util::number(&window["balance"]))));
    let total = util::number(&report["total"])
        .or_else(|| wallet.and_then(|wallet| util::number(&wallet["limit"]).or_else(|| util::number(&wallet["total"]))))
        .or_else(|| legacy_window.and_then(|window| util::number(&window["total"])));
    let used = util::number(&report["used"])
        .or_else(|| wallet.and_then(|wallet| util::number(&wallet["used"])))
        .or_else(|| legacy_window.and_then(|window| util::number(&window["used"])));
    match remaining {
        Some(remaining) => json!([{
            "id": "points",
            "provider": endpoints::PROVIDER,
            "label": "搭子积分",
            "remaining": remaining,
            "total": total,
            "used": used,
            // 本 fork 加的：宿主积分格显示「7 天到期 X」靠这两个字段。
            "expiresAt": report["expiresAt"],
            "expiresAmount": report["expiresAmount"],
            "unit": "积分",
            "unlimited": false
        }]),
        None => json!([]),
    }
}

fn build_report(data: &Value, protected: &[String], now: i64) -> Result<Value> {
    let rows = packages(data, protected)?;
    let packages = rows
        .into_iter()
        .filter(|package| {
            package["expiresAt"]
                .as_i64()
                .is_none_or(|expires| expires > now)
        })
        .collect::<Vec<_>>();
    let (total, used, remaining) = amounts(data);
    // 这里刻意不出 windows[]：宿主一旦看到非空的 windows，就按「分窗口额度」
    // 多行样式渲染（accounts-panels.tsx:1192 + usageSummary:640）；只给
    // available + credits 才会落进「可用 X 积分 · 7天 Y」那种紧凑格。
    let first_expiry = packages
        .iter()
        .filter(|package| {
            package["remaining"]
                .as_f64()
                .is_some_and(|remaining| remaining > 0.0)
        })
        .filter_map(|package| package["expiresAt"].as_i64())
        .filter(|expires| *expires > now)
        .min();
    let (expires_at, expires_amount) = match first_expiry {
        Some(expires) => {
            let expiring = packages
                .iter()
                .filter(|package| package["expiresAt"].as_i64() == Some(expires))
                .filter_map(|package| package["remaining"].as_f64())
                .sum::<f64>();
            (json!(expires), json!(expiring))
        }
        None => (Value::Null, Value::Null),
    };
    let mut wallets = Vec::new();
    if remaining.is_some() || total.is_some() || used.is_some() {
        wallets.push(json!({
            "type": "points",
            "displayName": "搭子积分",
            "balance": remaining,
            "remaining": remaining,
            "limit": total,
            "used": used,
            "unit": "积分"
        }));
    }
    let credits = credit_rows(&packages);
    let mut report = json!({
        "provider": endpoints::PROVIDER,
        "plan": match data["isSubscribed"].as_bool() {
            Some(true) => "搭子订阅账号",
            Some(false) => "搭子体验账号",
            None => "百度搭子"
        },
        "available": remaining,
        "total": total,
        "used": used,
        "expiresAt": expires_at,
        "expiresAmount": expires_amount,
        "unit": "积分",
        "wallets": wallets,
        "credits": credits,
        "packages": packages,
        "throttled": data["modelThrottleInfo"]["throttled"].as_bool(),
        "message": "积分包和到期时间来自官方接口；缺少读数时留空，不估算余额。"
    });
    if remaining.is_none() {
        report["error"] = json!("百度搭子接口未返回完整的总积分与已用积分，剩余积分未知");
    }
    report["quotaSources"] = sources(&report);
    Ok(report)
}

pub fn query() -> Result<Value> {
    let current = account::current()?;
    let data = overview(&current)?;
    let protected = current.protected();
    let now = util::now()?;
    build_report(&data, &protected, now)
}

pub fn records(payload: &Value, charge: bool) -> Result<Value> {
    let current = account::current()?;
    let now = util::now()?;
    let start = util::timestamp(&payload["startAt"]).unwrap_or(now - 30 * 86_400_000);
    let end = util::timestamp(&payload["endAt"]).unwrap_or(now);
    if start >= end || end - start > 366 * 86_400_000 {
        return Err(Error::http(400, "积分明细时间范围必须在一年以内"));
    }
    let page = payload["page"].as_u64().unwrap_or(1).clamp(1, 1000);
    let limit = payload["limit"].as_u64().unwrap_or(20).clamp(1, 100);
    let path = format!(
        "/api/dumate/points/records/{}?startAt={}&endAt={}&page={page}&limit={limit}",
        if charge { "charge" } else { "usage" },
        start / 1000,
        end / 1000
    );
    current.web("GET", &path, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_report_exposes_available_credits_and_points_source() -> Result<()> {
        let now = 1_795_000_000_000_i64;
        let payload = json!({
            "isSubscribed": true,
            "totalPoints": 5310.0,
            "usedPoints": 0.0,
            "subscription": [{
                "status": "active",
                "packageType": "月度订阅",
                "source": "会员发放",
                "totalPoints": 3000.0,
                "usedPoints": 0.0,
                "startDate": 1_794_000_000_000_i64,
                "expireDate": 1_795_968_000_000_i64
            }],
            "incremental": [{
                "status": "active",
                "packageType": "每日签到",
                "source": "登录奖励",
                "totalPoints": 2310.0,
                "usedPoints": 0.0,
                "startDate": 1_794_500_000_000_i64,
                "expireDate": 1_795_500_000_000_i64
            }]
        });
        let report = build_report(&payload, &[], now)?;
        assert_eq!(report["available"], json!(5310.0));
        assert_eq!(report["unit"], json!("积分"));
        assert!(report.get("windows").is_none());
        assert_eq!(report["quotaSources"][0]["id"], json!("points"));
        assert_eq!(report["quotaSources"][0]["remaining"], json!(5310.0));
        // credit_rows 现在按到期从近到远排序（本 fork 的平铺需求），断言改成按值查找，
        // 不依赖下标的先后。
        let credits = report["credits"].as_array().cloned().unwrap_or_default();
        assert!(credits.iter().any(|row| row["remain"] == json!(3000.0)));
        assert!(credits
            .iter()
            .any(|row| row["expireAt"] == json!(1_795_968_000_000_i64)));
        assert_eq!(credits[0]["expireAt"], json!(1_795_500_000_000_i64));
        assert!(credits.iter().all(|row| row.get("startAt").is_none()));
        assert_eq!(report["packages"][0]["remaining"], json!(3000.0));
        // 兼容旧缓存形状传给 quota.sources
        let legacy = json!({
            "windows": [{ "name": "搭子积分", "remaining": 5310.0, "total": 5310.0, "used": 0.0 }]
        });
        assert_eq!(sources(&legacy)[0]["remaining"], json!(5310.0));
        Ok(())
    }
}
