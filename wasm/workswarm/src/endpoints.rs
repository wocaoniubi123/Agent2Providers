pub const BASE_URL: &str = "https://aigw.openjiuwen.com";
pub const CONFIG_PATH: &str = "/v1/config";
pub const MODELS_PATH: &str = "/v1/models";
pub const QUOTA_PATH: &str = "/v1/usage";
pub const INVOKE_PATH: &str = "/v1";
pub const CHAT_PATH: &str = "/chat/completions";
pub const EXCHANGE_URL: &str = "https://aigw.openjiuwen.com/account-kit/token";
pub const CALLBACK_URL: &str = "https://aigw.openjiuwen.com/account-kit/callback";
pub const CLAIM_URL: &str = "https://aigw.openjiuwen.com/account-kit/claim";
pub const AUTHORIZE_URL: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/authorize";
pub const CLIENT_ID: &str = "118998093";
pub const SCOPE: &str = "openid profile";
pub const OAUTH_FLOW: &str = "workswarm.oauth";
pub const REQUEST_TIMEOUT_MS: u64 = 600_000;
/// 换令牌、拉配置这类短请求走客户端同一档超时。
pub const TOKEN_TIMEOUT_MS: u64 = 15_000;
pub const CONFIG_TIMEOUT_MS: u64 = 15_000;
