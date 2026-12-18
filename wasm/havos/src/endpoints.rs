//! Havos 固定接口地址；不接受用户覆盖 host/path。

pub const PROVIDER: &str = "havos";
pub const BASE: &str = "https://myhavos.com";

/// 账号密码登录：{phone, password} → {accessToken, refreshToken, user}
pub const LOGIN_PATH: &str = "/api/auth/login";
/// 手机号注册：{phone, password, code, name?} → 同上
pub const REGISTER_PATH: &str = "/api/auth/register";
/// 发送短信验证码：{phone, scene, captchaId, captchaCode}
pub const SEND_CODE_PATH: &str = "/api/auth/send-code";
/// 图形验证码：{id, image(data:image/png;base64,...)}
pub const CAPTCHA_PATH: &str = "/api/auth/captcha";
/// 刷新访问令牌：{refreshToken} → 新令牌
pub const REFRESH_PATH: &str = "/api/auth/refresh";
/// 模型目录（分组）
pub const MODELS_PATH: &str = "/api/llm/models";
/// OpenAI 兼容对话（SSE）
pub const CHAT_PATH: &str = "/api/llm/v1/chat/completions";
/// 积分余额
pub const BALANCE_PATH: &str = "/api/points/balance";

pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
