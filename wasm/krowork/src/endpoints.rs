//! KroWork 国内站的固定地址、请求头与模型命名规则。
//!
//! 全部取值来自实测：客户端连国内站时打的是 `*.krowork.com`，
//! 国际站是 `*.kro.work`，两套站点的路径与协议一致，只有域名不同。
//! 本插件只做国内站。

/// 登录与短信（Keycloak）。
pub const ORIGIN_AUTH: &str = "https://auth.krowork.com";
/// 模型对话与模型表。
pub const ORIGIN_LLM: &str = "https://llm.krowork.com";
/// 商务接口（余额、签到、套餐）。
pub const ORIGIN_API: &str = "https://api.krowork.com";

/// Keycloak 的 realm 名。
/// 标准 OIDC 端点前缀。
pub const OIDC: &str = "/realms/krow/protocol/openid-connect";
/// 短信接口挂在 **realm 根**下，不在 `/protocol/` 里面 —— 这是自定义 SPI，不是标准 OIDC 端点。
pub const SMS_BASE: &str = "/realms/krow";

/// 公开客户端编号，没有 client_secret。
pub const CLIENT_ID: &str = "krow-app";
/// 上游对回调地址有一份写死的白名单，只有这一个取值能过。
///
/// 17321 这个端口被客户端自己（`krow-app`）占着，插件永远拿不到它，
/// 所以**从不真的监听**这个地址：只从第 4 步那个 302 的 `Location` 里取授权码。
/// 宿主构造 HTTP 客户端时钉死了 `redirect::Policy::none()`，3xx 会原样交回插件。
pub const REDIRECT_URI: &str = "http://127.0.0.1:17321/callback";
/// 要 `offline_access` 才拿得到可续期的 refresh_token（会话型的续不动）。
pub const SCOPE: &str = "openid offline_access";

/// 授权页（拿登录表单）。
pub fn authorize_path() -> String {
    format!("{OIDC}/auth")
}
/// 换票。
pub fn token_path() -> String {
    format!("{OIDC}/token")
}
/// 发短信验证码。
pub fn sms_send_path() -> String {
    format!("{SMS_BASE}/sms/send-code")
}
/// 校验短信验证码（只校验，不建立会话）。
pub fn sms_verify_path() -> String {
    format!("{SMS_BASE}/sms/verify")
}

/// 模型表。
pub const PATH_MODEL_MAP: &str = "/config/model-map";
/// 通用聚合网关前缀。模型自己的 `proxy_path` 拿不到时用它兜底。
pub const DEFAULT_CHAT_PREFIX: &str = "/ks/v1";

/// 商务接口。
pub const PATH_CREDIT_BALANCE: &str = "/krow/commerce/credit/balance";
pub const PATH_CHECKIN_STATUS: &str = "/krow/commerce/checkin/status";
pub const PATH_CHECKIN_CLAIM: &str = "/krow/commerce/checkin/claim";
pub const PATH_REFERRAL: &str = "/krow/commerce/referral/myInfo";

/// 网关自报身份。
///
/// 上游按 `x-app` / `x-source` 归因，缺一个就打不通或行为异常。
/// 这套取值是经过实测能通过的组合；上游不校验白名单，只看有没有。
pub const CLIENT_APP: &str = "miraihub";
pub const CLIENT_SOURCE: &str = "krow-openai";
pub const CLIENT_VERSION: &str = "0.3.2";
pub const CLIENT_LANG: &str = "python";

/// 模型 id 的品牌后缀。
///
/// 对外 model id 直接用上游的 backend 名（`ds4-pro`、`qwen3.8-max`），上游一定认；
/// 但客户端有时会自己再套一层平台后缀，解析时统一剥掉，保证两种写法都能调。
pub const BRAND_SUFFIX: &str = "-krowork";

/// 上游 backend id 的噪声后缀（链路标记，不属于模型名）。
const NOISE_SUFFIXES: &[&str] = &[
    "-global-klink-check",
    "-klink-check",
    "-global-klink",
    "-klink",
    "-check",
];

/// 猜不出来的 backend 缩写（`ds4` 是 DeepSeek V4 的内部简称）。
fn backend_alias(id: &str) -> Option<&'static str> {
    Some(match id.to_ascii_lowercase().as_str() {
        "ds4-pro" => "deepseek-v4-pro",
        "ds4-flash" => "deepseek-v4-flash",
        "ds4-pro-global" => "deepseek-v4-pro",
        "ds4-flash-global" => "deepseek-v4-flash",
        "ds4-flash-klink" => "deepseek-v4-flash",
        "ds4-flash-global-klink" => "deepseek-v4-flash",
        _ => return None,
    })
}

/// backend id → 可读模型名。
pub fn readable_name(id: &str) -> String {
    let raw = id.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some(alias) = backend_alias(raw) {
        return alias.to_string();
    }
    let low = raw.to_ascii_lowercase();
    for suffix in NOISE_SUFFIXES {
        if low.ends_with(suffix) {
            return raw[..raw.len() - suffix.len()].to_string();
        }
    }
    raw.to_string()
}

/// 把客户端给的名字还原成上游认的写法（剥掉平台后缀）。
pub fn unbrand(name: &str) -> String {
    let low = name.trim().to_ascii_lowercase();
    for suffix in [BRAND_SUFFIX, "-kro"] {
        if low.ends_with(suffix) {
            return name.trim()[..name.trim().len() - suffix.len()].to_string();
        }
    }
    name.trim().to_string()
}

/// 拼对话地址。`prefix` 是模型自带的 `proxy_path`，拿不到就用聚合前缀。
pub fn chat_url(origin: &str, prefix: &str) -> String {
    let base = prefix.trim().trim_end_matches('/');
    let base = if base.is_empty() { DEFAULT_CHAT_PREFIX } else { base };
    format!("{origin}{base}/chat/completions")
}
