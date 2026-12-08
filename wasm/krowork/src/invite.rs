//! 邀请码。
//!
//! KroWork 只有一个接口，返回**这个号自己的**邀请码与邀请战绩：
//!
//! ```text
//! GET /krow/commerce/referral/myInfo
//!   data: { inviteCode, monthSuccessCount, monthLimit, totalSuccessCount,
//!           inviterCredits, inviteeCredits, sharingText: { zh, en } }
//! ```
//!
//! 实测（2026-12-07）：`inviteCode = "HHBQMSLZK"`，`monthLimit = 20`，
//! 邀请人得 `inviterCredits = 1000`，被邀请人得 `inviteeCredits = 500`。
//!
//! 上游邀请码注册链路有问题：通过邀请链接注册时邀请码不生效，注册完也查不到
//! 自己填过谁的码。所以 `activated` / `appliedInvitationCode` 只能给空值，
//! `bind` 直接说明这条路走不通，别让界面以为能补填。

use crate::endpoints;
use crate::usage::commerce;
use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

/// 读数：自己的码 + 邀请统计。
pub fn status() -> Result<Value> {
    let record = sdk::account()?;
    let id_token = crate::token::ensure(&record)?;
    let reply = commerce(&record["secret"], &id_token, "GET", endpoints::PATH_REFERRAL, false)?;
    let data = &reply["data"];
    let code = data["inviteCode"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or("");
    let mut own = Vec::new();
    if !code.is_empty() {
        own.push(json!({
            "inviteCode": code,
            "usedCount": data["monthSuccessCount"].as_i64().unwrap_or(0),
            "maxUses": data["monthLimit"].as_i64().unwrap_or(0),
            "status": "active",
            "totalSuccessCount": data["totalSuccessCount"].as_i64().unwrap_or(0),
            "inviterCredits": data["inviterCredits"].as_i64().unwrap_or(0),
            "inviteeCredits": data["inviteeCredits"].as_i64().unwrap_or(0),
        }));
    }
    Ok(json!({
        "actions": ["status"],
        "activated": false,
        "appliedInvitationCode": "",
        "invitationCodes": own,
        "monthSuccessCount": data["monthSuccessCount"].as_i64().unwrap_or(0),
        "monthLimit": data["monthLimit"].as_i64().unwrap_or(0),
        "totalSuccessCount": data["totalSuccessCount"].as_i64().unwrap_or(0),
        "inviterCredits": data["inviterCredits"].as_i64().unwrap_or(0),
        "inviteeCredits": data["inviteeCredits"].as_i64().unwrap_or(0),
        "sharingText": data["sharingText"].clone(),
    }))
}

/// 补填邀请码。KroWork 的邀请码只在注册时生效，登录后没有这条路径。
pub fn bind(code: &str) -> Result<Value> {
    let _ = code.trim();
    Err(Error::http(
        400,
        "KroWork 的邀请码注册链路有问题：通过邀请链接注册时邀请码不生效，注册完也查不到填过谁的码，没有补填接口；这里放的是你自己的邀请码，给别人注册时用",
    )
    .with_code("unsupported"))
}

/// 兑换码。KroWork 的商务接口里没有这条路径 —— 余额、签到、邀请码、套餐四条
/// 都实测过，没有 `redemption-codes` 这一类端点。
pub fn redeem(code: &str) -> Result<Value> {
    let _ = code.trim();
    Err(Error::http(400, "KroWork 没有兑换码这条入口").with_code("unsupported"))
}
