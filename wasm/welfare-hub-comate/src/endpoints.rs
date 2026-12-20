//! 上游地址与静态标识。

pub const PROVIDER: &str = "comate";
pub const LABEL: &str = "WPS CoMate";
pub const ORDER: i64 = 41;

pub const ORIGIN: &str = "https://comate.wps.cn";
pub const CHAT_PATH: &str = "/llmproxy/v1/user/chat/completions";
pub const MODELS_PATH: &str = "/llmproxy/v1/user/models";
pub const USAGE_PATH: &str = "/llmproxy/v1/user/token-usage";
/// 个人额度（entity quota）：`data.list[{entity_type:"user", source:"order"|"trial",
/// value, consumed, remain, precision{value,consumed,remain}}]` + `today_usage`。
/// 界面的「个人额度（剩余）699.28 点」就是这个接口的 precision.remain。
pub const PERSONAL_QUOTA_PATH: &str = "/api/coserve/v1/billing/v3/compose/credits/entity/quota";

/// 网页登录落地页：用户在浏览器里正常登录 WPS，然后把 wps_sid 交回来。
///
/// 不走 account.wps.cn 的密码接口 —— 那套端点被 x-kso-auth 中间件挡住，

pub fn url(path: &str) -> String {
    format!("{ORIGIN}{path}")
}
