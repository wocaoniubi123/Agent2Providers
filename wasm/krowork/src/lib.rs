//! KroWork 提供商插件：把对话请求反向代理到 KroWork 国内站。
//!
//! 设计取舍：
//! - 只做国内站（`*.krowork.com`）。客户端会按网络自动切国际站，但本插件不用那条路；
//! - 登录走手机号 + 短信验证码（Keycloak + 上游自定义的短信 SPI），换到的是可续期的
//!   `refresh_token`，不是一次性会话；
//! - 对话纯字节透传：上游回什么就交给宿主什么，不在插件里重新拼装增量；
//! - 账号只保存令牌与一份可选的网关地址，不读本机任何文件。
//!
//! 宿主那侧有一条关键前提：插件的 HTTP 客户端被钉成「不跟随 3xx」，
//! 登录第 4 步那个 302 才能原样收到、从 `Location` 里取授权码。

mod auth;
mod chat;
mod checkin;
mod endpoints;
mod invite;
mod jwt;
mod models;
mod network;
mod token;
mod usage;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use sha2::{Digest, Sha256};

/// 令牌尾号，界面上用来区分同一个账号的不同登录。
fn tail(text: &str) -> String {
    let text = text.trim();
    if text.len() <= 6 {
        return text.to_string();
    }
    text[text.len() - 6..].to_string()
}

/// 稳定、非空的账号身份。宿主靠它把不同登录归到同一个账号。
pub fn identity_of(secret: &Value) -> Result<String> {
    let credential = token::peek(secret)?;
    Ok(format!(
        "krowork-{}",
        &format!("{:x}", Sha256::digest(credential.user_id.as_bytes()))[..16]
    ))
}

/// 账号在列表里的展示信息。不包含任何令牌原文。
pub fn view_of(secret: &Value) -> Value {
    let id_token = secret["idToken"].as_str().unwrap_or("");
    let user_id = secret["userId"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| jwt::subject(id_token));
    let name = secret["name"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if user_id.is_empty() {
                "KroWork".to_string()
            } else {
                format!("KroWork {}", &user_id[user_id.len().saturating_sub(4)..])
            }
        });
    let expires = secret["expiresAt"]
        .as_i64()
        .filter(|value| *value > 0)
        .or_else(|| jwt::expires_at(id_token));
    json!({
        "name": name,
        "userId": user_id,
        "tokenTail": tail(id_token),
        "hasSession": !id_token.is_empty(),
        "longLived": false,
        "canRefresh": secret["refreshToken"].as_str().is_some_and(|text| !text.is_empty()),
        "expiresAt": if expires.is_some() { json!(expires) } else { Value::Null },
        "endpoint": secret["endpoint"].as_str().unwrap_or(""),
    })
}

fn metadata() -> Value {
    json!({
        "id": "krowork",
        "label": "KroWork",
        "order": 210,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": true,
            "checkin": true,
            "invite_code": true,
            "claims": false,
            "web_login": false,
            "sse_model_rewrite": false,
            "sse_strip_newline_chunks": false,
            "anonymous_default_session": false,
            "system_proxy_when_unset": false,
            "refresh_uses_account": false,
            "supports_default_model": false,
            "env_credentials": false
        },
        "login_methods": [
            {
                "kind": "token",
                "label": "ID 令牌",
                "placeholder": "粘贴 KroWork 的 id_token，或客户端导出的登录数据",
                "extra_fields": [
                    { "key": "credentialJson", "label": "登录数据（可选，含 refresh_token 时可续期）", "required": false },
                    { "key": "baseUrl", "label": "网关地址（留空用国内站）", "required": false }
                ]
            }
        ],
        "account_features": {
            "identifier": ["userId"],
            "long_lived": false,
            "usage": true,
            "credit_detail": true,
            "credit_expiry": true,
            "invite_code": true,
            "expiry": ["expiresAt"]
        },
        "checkin": {
            "description": "KroWork 每日签到，每天领一次；重复调用返回今日已领",
            "modes": ["checkin"],
            "daily": true
        },
        "default_models": models::fallback(),
        "settings_schema": settings_schema()
    })
}

/// 插件设置。目前只有一项：自己的邀请码。
///
/// KroWork 的邀请码**只在注册那一刻**生效，登录后补填没有入口。所以这里填的码
/// 是「以后用手机号注册新号时带上的推荐码」，不会影响已有账号。
fn settings_schema() -> Value {
    json!({
        "version": 1,
        "title": "KroWork",
        "description": "填自己的邀请码，以后用手机号注册新号时会自动带上。",
        "fields": [
            {
                "key": INVITE_CODE_KEY,
                "label": "邀请码",
                "type": "string",
                "description": "留空就用默认码。可直接填邀请码，也可粘贴整条邀请链接（https://krowork.com/?referral_code=…），插件会取出其中的 referral_code 参数。",
                "default": DEFAULT_INVITE_CODE,
                "trim": true,
                "max_length": 512
            },
            {
                "key": "registerEmailDomain",
                "label": "注册邮箱域名",
                "type": "string",
                "description": "注册新号时必填邮箱，插件按「手机号@这个域名」自动生成。默认 qq.com。",
                "default": "qq.com",
                "trim": true,
                "max_length": 64
            }
        ]
    })
}

const INVITE_CODE_KEY: &str = "inviteCode";

/// 设置里没填时用的默认邀请码。
///
/// KroWork 的邀请码只在注册那一刻生效：别人用这个码注册，双方各得积分
/// （邀请人 1000、被邀请人 500）。留空会让新号白白丢掉这份奖励。
const DEFAULT_INVITE_CODE: &str = "HHBQMSLZK";

/// 设置里填的邀请码。填的是整条链接时取出 `referral_code` 那一段。
fn invite_code() -> Option<String> {
    let configured = sdk::settings::get(INVITE_CODE_KEY).ok();
    let raw = configured
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    // 留空就用默认码，否则新号白白丢掉「邀请人 1000 / 被邀请人 500」的奖励。
    let raw = if raw.is_empty() {
        DEFAULT_INVITE_CODE.to_string()
    } else {
        raw
    };
    for marker in ["referral_code=", "inviteCode=", "invite_code="] {
        if let Some(pos) = raw.find(marker) {
            let rest = &raw[pos + marker.len()..];
            let code: String = rest
                .chars()
                .take_while(|ch| *ch != '&' && *ch != '#' && !ch.is_whitespace())
                .collect();
            if !code.is_empty() {
                return Some(code);
            }
        }
    }
    // 贴了链接却取不出参数，就当没填 —— 别把整条 URL 当码发上去。
    if raw.contains("://") {
        return None;
    }
    Some(raw)
}

fn auth_methods(locale: &str) -> Value {
    let (label, instructions) = match locale {
        "en" => (
            "Paste ID token",
            "Paste the id_token issued by KroWork. Including refresh_token keeps the account renewable.",
        ),
        "zh-Hant" => (
            "貼上 ID 權杖",
            "貼上 KroWork 簽發的 id_token；一併帶上 refresh_token 才能自動續期。",
        ),
        _ => (
            "粘贴 ID 令牌",
            "粘贴 KroWork 的 id_token。同时带上 refresh_token 才能自动续期，只有 id_token 时 30 分钟后失效。",
        ),
    };
    json!({
        "methods": [
            sdk::login::sms::method(0, "手机号 + 验证码", auth::config()),
            register_method(),
            {
                "methodIndex": 2,
                "type": "api",
                "label": label,
                "prompts": [
                    { "key": "credentialJson", "type": "text", "label": "ID 令牌 / 登录数据", "secret": true },
                    { "key": "baseUrl", "type": "text", "label": "网关地址（留空用国内站）", "secret": false, "optional": true }
                ],
                "instructions": instructions
            }
        ],
        // 宿主把这个字段原样显示在登录窗口顶部（纯文本，不可点）。
        "instructions": register_hint(locale),
    })
}

/// 「注册新号」这条登录方式。
///
/// 走的是 Keycloak 的**注册视图**，不是登录视图 —— 未注册的手机号在登录视图上
/// 会被 `userNotFound` 拒掉。注册表单要邮箱和密码，而短信登录的契约只接受
/// 手机号 / 区号 / 验证码 / 备注四项（宿主 `Inputs` 带 `deny_unknown_fields`），
/// 多出来的字段传不进插件，所以邮箱按手机号现拼、密码随机生成，都在插件里定。
fn register_method() -> Value {
    let mut method = sdk::login::sms::method(1, "注册新号", auth::register_config());
    method["instructions"] = json!(
        "走 KroWork 的注册流程：手机号 + 短信验证码。邮箱按「手机号@设置里的域名」自动生成，密码随机生成并随账号保存。邀请码取自插件设置。"
    );
    method
}

/// 「先去注册」的提示。上游的短信接口只服务已注册的号。
fn register_hint(locale: &str) -> String {
    match locale {
        "en" => "A phone number that has never signed up cannot log in here. Pick 「Register」 above, or sign up once on the web first." .to_string(),
        "zh-Hant" => "沒註冊過的號碼這裡登不進來。用上面的「註冊新號」，或先去網頁註冊一次。".to_string(),
        _ => "没注册过的号码登不进来。用上面的「注册新号」，插件会替你走完整个注册流程。".to_string(),
    }
}

const TOKEN_FIELDS: &[&str] = &["idToken", "id_token", "accessToken", "access_token", "token"];
const REFRESH_FIELDS: &[&str] = &["refreshToken", "refresh_token"];
const USER_FIELDS: &[&str] = &["userId", "user_id", "sub"];
const DEVICE_FIELDS: &[&str] = &["deviceId", "device_id"];
const ENDPOINT_FIELDS: &[&str] = &["endpoint", "baseUrl", "base_url"];

fn text_of(value: &Value, fields: &[&str]) -> String {
    for key in fields {
        if let Some(text) = value[*key].as_str().map(str::trim).filter(|text| !text.is_empty()) {
            return text.to_string();
        }
    }
    String::new()
}

/// 把用户给的东西整理成账号凭据。
///
/// 两种输入：一段 JSON（客户端导出的登录数据，带 refresh_token 就能续期），
/// 或者一枚裸的 `id_token`（只能用 30 分钟）。
fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let payload = &source["payload"];
    let content = match source["kind"].as_str() {
        Some("manual") => text_of(payload, &["credentialJson", "idToken", "token", "apiKey"]),
        Some("file_text") => source["content"].as_str().unwrap_or("").trim().to_string(),
        _ => String::new(),
    };
    if content.is_empty() {
        return Err(Error::http(400, "没有读到内容，请粘贴 ID 令牌或登录数据"));
    }
    let parsed: Value = if content.starts_with('{') {
        serde_json::from_str(&content).map_err(|_| Error::http(400, "登录数据不是合法 JSON"))?
    } else {
        Value::Null
    };
    let base = if parsed.is_object() { &parsed } else { &Value::Null };
    let id_token = if base.is_null() {
        content.clone()
    } else {
        text_of(base, TOKEN_FIELDS)
    };
    if id_token.is_empty() {
        return Err(Error::http(400, "内容里没有 ID 令牌"));
    }
    let expires = jwt::expires_at(&id_token)
        .ok_or_else(|| Error::http(400, "这段内容不像 KroWork 的 ID 令牌（解不出有效期）"))?;
    let user_id = {
        let stored = text_of(base, USER_FIELDS);
        if stored.is_empty() {
            jwt::subject(&id_token)
        } else {
            stored
        }
    };
    if user_id.is_empty() {
        return Err(Error::http(400, "ID 令牌里没有用户标识"));
    }
    let refresh_token = text_of(base, REFRESH_FIELDS);
    let device_id = {
        let stored = text_of(base, DEVICE_FIELDS);
        if stored.is_empty() {
            format!("{:x}", Sha256::digest(user_id.as_bytes()))
        } else {
            stored
        }
    };
    let stored_endpoint = text_of(base, ENDPOINT_FIELDS);
    let endpoint = if stored_endpoint.is_empty() {
        text_of(payload, ENDPOINT_FIELDS)
    } else {
        stored_endpoint
    };
    let endpoint = endpoint.trim_end_matches('/').to_string();
    if !endpoint.is_empty() && !endpoint.starts_with("https://") {
        return Err(Error::http(400, "网关地址必须以 https:// 开头"));
    }
    let explicit = params["name"].as_str().map(str::trim).unwrap_or("");
    let name = if explicit.is_empty() {
        format!("KroWork {}", &user_id[user_id.len().saturating_sub(4)..])
    } else {
        explicit.to_string()
    };
    let secret = json!({
        "idToken": id_token,
        "refreshToken": refresh_token,
        "expiresAt": expires,
        "userId": user_id,
        "deviceId": device_id,
        "endpoint": endpoint,
        "name": name,
    });
    Ok(json!({
        "identity": identity_of(&secret)?,
        "public": view_of(&secret),
        "secret": secret,
        "desktop": false
    }))
}

/// 短信的两条动作按 `methodIndex` 分派：0 是登录，1 是注册。
///
/// 宿主把 `methodIndex` 放进 payload（它自己靠这个字段核对「这次调用属于哪个
/// 登录方法」），所以插件能据此走不同的上游路径 —— 登录用 `/auth` 视图，
/// 注册用 `/registrations` 视图，发码只差一个 `scene`。
fn sms_dispatch(params: &Value, verify: bool) -> Result<Value> {
    let index = params["payload"]["methodIndex"]
        .as_u64()
        .or_else(|| params["methodIndex"].as_u64())
        .unwrap_or(0);
    match (index, verify) {
        (1, false) => auth::register_send(params),
        (1, true) => auth::register_verify(params),
        (_, false) => auth::send(params),
        (_, true) => auth::verify(params),
    }
}

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" if params["action"] == "auth.methods" => Ok(auth_methods(
            params["payload"]["locale"].as_str().unwrap_or("zh-CN"),
        )),
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        "admin.action" if params["action"] == "login.sms.send" => sms_dispatch(&params, false),
        "admin.action" if params["action"] == "login.sms.verify" => sms_dispatch(&params, true),
        "account.normalize" => normalize(&params),
        "account.view" => Ok(view_of(&params["secret"])),
        "account.identity" => Ok(json!(identity_of(&params["secret"])?)),
        "token.ensure" => Ok(json!(token::ensure(&sdk::account()?)?)),
        "token.refresh" => Ok(json!(token::refresh(&sdk::account()?)?)),
        "token.expiring" => {
            let record = sdk::account()?;
            let lead = sdk::expiring_lead(&params, 300_000);
            Ok(json!(token::expiring(&record["secret"], lead)))
        }
        "models.list" => models::cached(),
        "models.refresh" => models::refresh(),
        "usage.query" => usage::query(),
        "checkin.claim" => checkin::claim(),
        "invite.status" => invite::status(),
        "admin.action" if params["action"] == "invite.status" => invite::status(),
        "admin.action" if params["action"] == "invite.bind" => invite::bind(
            params["payload"]["code"]
                .as_str()
                .or_else(|| params["payload"]["inviteCode"].as_str())
                .unwrap_or(""),
        ),
        "admin.action" if params["action"] == "invite.redeem" => invite::redeem(
            params["payload"]["code"].as_str().unwrap_or(""),
        ),
        "login.sms.send" => sms_dispatch(&params, false),
        "login.sms.verify" => sms_dispatch(&params, true),
        "conversation" => {
            chat::forward(&params)?;
            Ok(Value::Null)
        }
        "is_error_response" => Ok(json!(params["status"].as_u64().unwrap_or(502) >= 400)),
        "classify" => {
            let status = params["status"].as_u64().unwrap_or(502).clamp(100, 599) as u16;
            let body = &params["body"];
            let (message, code) = chat::error_of(body);
            let kind = match status {
                401 => "auth",
                402 => "quota",
                403 => "permission",
                429 => "rate_limit",
                500..=599 => "server",
                _ => "upstream",
            };
            Ok(json!({
                "kind": kind,
                "status": status,
                "message": message,
                "code": code,
            }))
        }
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "保留上游思考参数" })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}

sdk::export_provider!(handle);
