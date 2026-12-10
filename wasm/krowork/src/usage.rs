//! 额度查询。
//!
//! 商务接口的包装壳是 `{"status":200,"message":"成功","data":{…}}` —— **HTTP 永远 200**，
//! 业务码在正文里。所以判断成败看 `status` 字段，不看 HTTP 状态码。
//!
//! 余额形状：
//! ```json
//! {"totalCredits": 1234, "items": [
//!   {"planId":"…","creditType":"订阅积分","creditTypeEn":"plan",
//!    "credits": 1000, "originCredits": 2000, "expireTime":"2026-01-01T00:00:00"}]}
//! ```
//! `credits` 是这一项还剩多少，`originCredits` 是原本给了多少。

use crate::endpoints;
use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

/// 七天内到期的额度单独标出来，宿主用它在列表里提醒。
const SOON_MS: i64 = 7 * 86_400_000;

fn origin_of(secret: &Value) -> String {
    secret["endpoint"]
        .as_str()
        .map(str::trim)
        .map(|text| text.trim_end_matches('/'))
        .filter(|text| text.starts_with("https://"))
        .unwrap_or(endpoints::ORIGIN_API)
        .to_string()
}

/// 调一次商务接口并拆掉包装壳。
///
/// 签到的两个入口要额外带 `X-User-Timezone`，缺了上游回 `status=500`。
pub fn commerce(
    secret: &Value,
    id_token: &str,
    method: &str,
    path: &str,
    timezone: bool,
) -> Result<Value> {
    let url = format!("{}{}", origin_of(secret), path);
    let mut headers = json!({
        "Authorization": format!("Bearer {id_token}"),
        "Accept": "application/json",
        "Origin": "https://krowork.com",
        "Referer": "https://krowork.com/dashboard/",
    });
    if timezone {
        headers["X-User-Timezone"] = json!("Asia/Shanghai");
    }
    let reply = crate::network::json(method, &url, headers, None, 1024 * 1024)?;
    if reply.value["status"].as_i64() != Some(200) {
        let reason = reply.message();
        return Err(Error::http(
            502,
            if reason.is_empty() {
                format!("KroWork {path} 没有返回 data")
            } else {
                reason
            },
        )
        .with_code("business_failed"));
    }
    Ok(reply.value)
}

/// 取整：上游的额度是浮点数，界面上显示 `1234` 比 `1233.9999` 好读。
fn whole(value: &Value) -> i64 {
    value
        .as_f64()
        .map(|value| value.round() as i64)
        .or_else(|| value.as_i64())
        .filter(|value| *value > 0)
        .unwrap_or(0)
}

/// 公历日期 → 1970-01-01 起的天数。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let shifted = (month + 9) % 12;
    let doy = (153 * shifted + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// 解析上游的时间串成毫秒。认 `2026-01-01T00:00:00` / `2026-01-01 00:00:00` / `2026-01-01`。
///
/// 上游给的是北京时间，这里按 UTC+8 换算；解析不出来就当没有到期时间。
fn parse_time(text: &str) -> i64 {
    let text = text.trim();
    if text.len() < 10 {
        return 0;
    }
    let bytes = text.as_bytes();
    let digit = |from: usize, len: usize| -> i64 {
        std::str::from_utf8(&bytes[from..from + len])
            .ok()
            .and_then(|part| part.parse::<i64>().ok())
            .unwrap_or(0)
    };
    let (year, month, day) = (digit(0, 4), digit(5, 2), digit(8, 2));
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return 0;
    }
    let (hour, minute, second) = if text.len() >= 19 {
        (digit(11, 2), digit(14, 2), digit(17, 2))
    } else {
        (0, 0, 0)
    };
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    seconds.saturating_sub(8 * 3_600).saturating_mul(1000)
}

/// 读余额。读不到就当上游抖动，把原因带出去，不阻断账号使用。
pub fn query() -> Result<Value> {
    let record = sdk::account()?;
    let id_token = crate::token::ensure(&record)?;
    let reply = commerce(
        &record["secret"],
        &id_token,
        "GET",
        endpoints::PATH_CREDIT_BALANCE,
        false,
    )?;
    let data = &reply["data"];
    let now = sdk::now();
    let items = data["items"].as_array().cloned().unwrap_or_default();

    let mut credits = Vec::new();
    let mut granted = 0i64;
    let mut remaining = 0i64;
    let mut soon_at = 0i64;
    let mut soon_amount = 0i64;
    for item in &items {
        let remain = whole(&item["credits"]);
        if remain <= 0 {
            continue;
        }
        let origin = whole(&item["originCredits"]).max(remain);
        let expire_at = parse_time(item["expireTime"].as_str().unwrap_or(""));
        let name = item["creditType"]
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or("积分")
            .to_string();
        let mut row = json!({
            "name": name,
            "remain": remain,
            "total": origin,
            "used": origin.saturating_sub(remain),
            "unit": "积分",
        });
        if expire_at > 0 {
            row["expireAt"] = json!(expire_at);
            if expire_at <= now.saturating_add(SOON_MS) {
                soon_amount = soon_amount.saturating_add(remain);
                if soon_at == 0 || expire_at < soon_at {
                    soon_at = expire_at;
                }
            }
        }
        credits.push(row);
        granted = granted.saturating_add(origin);
        remaining = remaining.saturating_add(remain);
    }
    // 上游自己给的合计优先，拿不到再用逐项累加。
    let total_remain = whole(&data["totalCredits"]);
    if total_remain > 0 {
        remaining = total_remain;
    }
    if granted < remaining {
        granted = remaining;
    }
    credits.sort_by_key(|row| row["expireAt"].as_i64().unwrap_or(i64::MAX));

    let mut out = json!({
        "available": remaining,
        "total": granted,
        "used": granted.saturating_sub(remaining),
        // 宿主靠顶层 unit 判断「这些读数能不能合并成一个金额」；缺了它，7 天内到期
        // 徽章只能退化成「N 份」而不是积分数（同仓其他插件的 usage 顶层都写了这一条）。
        "unit": "积分",
        "credits": credits,
        "updated_at": now,
    });
    if soon_at > 0 {
        out["expiresAt"] = json!(soon_at);
        out["expiresAmount"] = json!(soon_amount);
    }
    Ok(out)
}
