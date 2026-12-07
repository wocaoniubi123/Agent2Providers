//! 每日签到。
//!
//! 两条接口都要带 `X-User-Timezone: Asia/Shanghai`，缺了上游回 `status=500`。
//!
//! 实测返回（2026-12-07）：
//!
//! ```text
//! GET  /krow/commerce/checkin/status
//!   data: { canClaim, claimedToday, todayDate, credits, validDays,
//!           consecutiveDays, lastClaimTime? }
//! POST /krow/commerce/checkin/claim
//!   data: { credits, validDays, totalCredits, expireTime,
//!           consecutiveDays, transactionId }
//! ```
//!
//! 领取成功后余额里会多一条 `creditType = "每日签到"`、`validDays` 天后到期的额度。

use crate::endpoints;
use crate::usage::commerce;
use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

/// 组装宿主认的签到回执。
///
/// `outcome` 只认这几个值（宿主按它记账）：`claimed` / `done` / `ineligible` /
/// `inactive` / `captcha` / `failed`。`credit` 是**文本**，不是数字。
fn report(outcome: &str, message: String, credit: Value, streak: Value) -> Value {
    json!({
        "outcome": outcome,
        "message": message,
        "credit": credit,
        "streak": streak,
    })
}

fn streak_of(data: &Value) -> Value {
    match data["consecutiveDays"].as_i64() {
        Some(days) if days >= 0 => json!(days),
        _ => Value::Null,
    }
}

pub fn claim() -> Result<Value> {
    let record = sdk::account()?;
    let id_token = crate::token::ensure(&record)?;
    let secret = &record["secret"];

    // 先看今天领没领：上游领取是幂等的，但先查一次能把「今天已领」说得清楚。
    let status = commerce(secret, &id_token, "GET", endpoints::PATH_CHECKIN_STATUS, true)?;
    let today = &status["data"];
    if today["claimedToday"] == true {
        let days = today["consecutiveDays"].as_i64().unwrap_or(0);
        return Ok(report(
            "done",
            format!("今天已经签到过了，已连续 {days} 天"),
            Value::Null,
            streak_of(today),
        ));
    }
    if today["canClaim"] == false {
        return Ok(report(
            "ineligible",
            today["message"]
                .as_str()
                .filter(|text| !text.is_empty())
                .unwrap_or("这个账号今天不能签到")
                .to_string(),
            Value::Null,
            streak_of(today),
        ));
    }

    let claimed = commerce(secret, &id_token, "POST", endpoints::PATH_CHECKIN_CLAIM, true)?;
    let data = &claimed["data"];
    let amount = data["credits"].as_i64().unwrap_or(0);
    if amount <= 0 {
        return Ok(report(
            "failed",
            claimed["message"]
                .as_str()
                .filter(|text| !text.is_empty())
                .unwrap_or("签到没返回积分")
                .to_string(),
            Value::Null,
            streak_of(data),
        ));
    }
    let days = data["validDays"].as_i64().unwrap_or(0);
    Ok(report(
        "claimed",
        format!("签到成功，领到 {amount} 积分，{days} 天后到期"),
        json!(amount.to_string()),
        streak_of(data),
    ))
}
