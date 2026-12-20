//! 令牌三件套：ensure / refresh / expiring。
//!
//! CoMate 只有一把钥匙 —— wps_sid。它不是可刷新的 bearer：
//! 有效期由 WPS 服务端按浏览会话管，插件拿不到 refresh token，
//! 也没法在不打扰用户的前提下续它。所以这里三件事都是"如实回答"：
//!
//!   token.ensure   → 回当前 wps_sid（网关发请求前取凭证）
//!   token.refresh  → 同样回 wps_sid（重取一遍，值不变）
//!   token.expiring → false（不临期，后台维护不必白跑）
//!
//! 不实现这三个的话，网关取凭证时收到 unsupported，
//! 界面表现为「获取可用凭证失败：插件不支持此操作」（HTTP 501）。
//! 返回空串或者报错都不对：空串会被当成"刷新无变化"再报 502。

use agent2api_wasm_sdk::{account, json, Result, Value};

use crate::credentials;

/// 当前可用的 wps_sid。
fn sid_of(params: &Value) -> Result<String> {
    // 网关有时把账号直接塞进 params，有时靠宿主 account() 取当前上下文。
    let record = match params.get("account") {
        Some(record) if record.is_object() => record.clone(),
        _ => account()?,
    };
    Ok(credentials::from_record(&record)?.wps_sid)
}

pub fn ensure(params: &Value) -> Result<Value> {
    sid_of(params).map(|sid| json!(sid))
}

pub fn refresh(params: &Value) -> Result<Value> {
    // wps_sid 没有刷新链路：重取一次原值，语义上"这次刷新没有推进"，
    // 与网关的"刷新未产生变化"判据一致 —— 该报错的是调用方，
    // 不是插件伪造一个新 token。
    sid_of(params).map(|sid| json!(sid))
}

pub fn expiring() -> Value {
    json!(false)
}
