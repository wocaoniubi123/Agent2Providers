//! 墨宝（mobook）提供商插件：把对话请求反向代理到墨宝网关。
//!
//! 设计取舍：
//! - 账号只保存一枚访问令牌与可选的自定义网关地址，不读取本机任何文件；
//! - 对话走纯字节透传：上游返回什么就交给宿主什么，不在插件里重新拼装增量，
//!   这样上游换协议、换字段都不用改插件；
//! - 自定义网关地址仍受 `wasm.json` 的 `origins` 白名单约束，白名单外的域名会被宿主拦下。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

/// 官方生产网关。自定义地址留空时用它。
const DEFAULT_BASE: &str = "https://api-gateway.shuwenda.com";
const CHAT_PATH: &str = "/chat/completions";
/// 账号自带的 OpenAI 兼容网关，密钥由登录后读取的配置给出。
const CHAT_BASE_DEFAULT: &str = "https://autoroute.mobook.me/v1";
const APIKEY_PATH: &str = "/organization/getApiKeyConfigDetail";
/// 网页会话通道：账号还没分配模型密钥时用它，只要会话令牌就够。
const SESSION_PATH: &str = "/chat/new_session";
const CHAT_SEND_PATH: &str = "/chat/chat_service";
const MESSAGES_PATH: &str = "/chat/message_list_by_session_id";
const DEFAULT_AGENT_ID: i64 = 13;
/// 设备列表：返回的每一行带 botToken（btk_ 开头），它是续期用的长期凭据。
const BOT_LIST_PATH: &str = "/organization/getBotListV3";
/// 用 botToken 换一个新的会话令牌（14 天）；会话过期后靠它续，不用再发短信。
const TOKEN_EXCHANGE_PATH: &str = "/organization/queryUserTokenByBotTokenV2";
/// 账号还没申请机器人时用它：服务端按设备号建 bot 并回 botToken。
/// 网页会话通道要求必须带 bot_id，没有这一步的账号走不了对话。
const BOT_APPLY_PATH: &str = "/organization/orgUserBotApprovedCreate";
const CHECKIN_QUERY_PATH: &str = "/activity/getUserCheckinActivity";
const CHECKIN_CLAIM_PATH: &str = "/activity/dailyCheckin";
const KEY_FIELDS: &[&str] = &["apiKey", "accessToken", "token", "key"];
const BASE_FIELDS: &[&str] = &["baseUrl", "base_url"];

/// 网页端调接口固定带的身份与签名材料，取自墨宝网页自己的请求。
const APP_KEY: &str = "2A1C74D315CB4A01BF3DA8983695AFE2";
const APP_SECRET: &str = "34E9023008EA445AAE6CC075CC954F46";
const VERSION: &str = "1.0.0";
/// 客户端指纹：UA 取自客户端联网时的实际请求头。
///
/// 真机 UA 里还带「书灵墨宝/0.5.7」，那是浏览器把字符串按 UTF-8 字节塞进 header 的结果。
/// 宿主用 `HeaderValue::from_str` 构造请求头，只接受可见 ASCII，汉字会让整条请求发不出去，
/// 所以这里保留 ASCII 部分，其余逐字照抄。
const CLIENT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.236 Safari/537.36";
const CLIENT_REFERER: &str = "https://mobook.me/";
const CLIENT_SEC_CH_UA: &str = "\"Not(A:Brand\";v=\"8\", \"Chromium\";v=\"144\"";
/// 客户端取回复时一次拉 420 条，和它保持一致。
const MESSAGE_LIST_LIMIT: i64 = 420;
/// 会话作用域里的键：存这个 DSH 会话对应的墨宝会话号。
const SESSION_STATE_KEY: &str = "session";
/// 轮询这么多次还没见到回复，就判定这台设备走不动会话通道（机器人未就绪）。
const SESSION_PROBE_ATTEMPTS: usize = 10;
const DESKTOP_APP_ID: i64 = 200;
const ORG_ID: i64 = 1000;
const DOMAIN_ID: i64 = 1000;

fn md5_upper(text: &str) -> String {
    use md5::{Digest as _, Md5};
    Md5::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// 与网页端一致的取值规则：对象和数组走 JSON，字符串原样，其余走字面量。
fn sign_value(value: &Value) -> String {
    match value {
        Value::Object(_) | Value::Array(_) => serde_json::to_string(value).unwrap_or_default(),
        Value::String(text) => text.clone(),
        Value::Null => "null".to_string(),
        _ => value.to_string(),
    }
}

/// 把 timestamp / path / version 与请求体放进同一张表，按 key 排序拼串，接密钥取 MD5。
fn sign(body: &Value, timestamp: i64, path: &str) -> String {
    let mut parts: Vec<(String, String)> = vec![
        ("path".to_string(), path.to_string()),
        ("timestamp".to_string(), timestamp.to_string()),
        ("version".to_string(), VERSION.to_string()),
    ];
    if let Some(map) = body.as_object() {
        for (key, value) in map {
            if matches!(key.as_str(), "path" | "timestamp" | "version") {
                continue;
            }
            parts.push((key.clone(), sign_value(value)));
        }
    }
    parts.sort_by(|left, right| left.0.cmp(&right.0));
    let joined: String = parts
        .iter()
        .map(|(key, value)| format!("{key}{value}"))
        .collect();
    md5_upper(&format!("{joined}{APP_SECRET}"))
}

/// 由手机号派生稳定的设备号：同一号码永远算出同一台客户端，服务端据此登记独立设备会话。
fn device_token(phone: &str) -> String {
    let digest = Sha256::digest(format!("device-token|{}", phone.trim()).as_bytes());
    URL_SAFE_NO_PAD.encode(digest).chars().take(43).collect()
}

/// 只读的网页接口：模型目录这类 GET 接口不验签，带令牌就够。
fn gateway_get(token: &str, path: &str, query: &str) -> Result<Value> {
    let url = format!("{DEFAULT_BASE}{path}?{query}");
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "authorization": token,
        "session_id": token,
        "platform": "web",
        "source_system": "dcg-agent-web",
        "locale": "zh-CN",
        "user-agent": CLIENT_UA,
        "referer": CLIENT_REFERER,
        "sec-ch-ua": CLIENT_SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\""
    });
    let response = http::open_timeout("GET", &url, headers, None, 20_000)?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024)?;
    if !(200..300).contains(&status) {
        return Err(Error::http(status, format!("{path} 返回 {status}")).with_code("upstream_error"));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| Error::http(502, format!("{path} 返回的不是合法 JSON")))
}

fn normalize_phone(raw: &str) -> String {
    raw.chars().filter(|ch| ch.is_ascii_digit()).collect()
}

/// 客户端列表里显示的设备名：DESKTOP- 加 MD5(种子) 前 7 位大写，与桌面端命名一致。
fn windows_client_name(seed: &str) -> String {
    let digest = md5_upper(seed.trim());
    format!("DESKTOP-{}", &digest[..7])
}

fn cn_mobile(phone: &str) -> bool {
    let bytes = phone.as_bytes();
    phone.len() == 11 && bytes[0] == b'1' && (b'3'..=b'9').contains(&bytes[1])
}

/// 带签名的网页接口调用：登录、发码这类接口必须签名，签到接口不验签但同样可用。
fn gateway_signed(
    token: &str,
    path: &str,
    data: &Value,
    user_id: i64,
    app_id: i64,
) -> Result<Value> {
    let timestamp = sdk::now();
    let mut body = json!({
        "_orgId": ORG_ID,
        "_domainId": DOMAIN_ID,
        "_appId": app_id,
        "_userId": user_id
    });
    if let (Some(target), Some(source)) = (body.as_object_mut(), data.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
    let signature = sign(&body, timestamp, path);
    let query = format!("_orgId={ORG_ID}&_domainId={DOMAIN_ID}&_appId={app_id}&_userId={user_id}");
    let url = format!("{DEFAULT_BASE}{path}?{query}");
    let mut headers = json!({
        "content-type": "application/json",
        "accept": "application/json, text/plain, */*",
        "appkey": APP_KEY,
        "sign": signature,
        "timestamp": timestamp.to_string(),
        "version": VERSION,
        "locale": "zh-CN",
        "platform": "web",
        "source_system": "dcg-agent-web",
        "app_version": VERSION,
        "user_id": user_id.to_string(),
        "org_id": ORG_ID.to_string(),
        "user-agent": CLIENT_UA,
        "referer": CLIENT_REFERER,
        "sec-ch-ua": CLIENT_SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\""
    });
    if !token.is_empty() {
        headers["authorization"] = json!(token);
        headers["session_id"] = json!(token);
    }
    let response = http::open_timeout("POST", &url, headers, Some(&body), 20_000)?;
    let status = response.status;
    let bytes = response.bytes(512 * 1024)?;
    if !(200..300).contains(&status) {
        // 把上游的原话带出来：422 / 400 这类只有正文才说得清是哪个参数不对。
        let detail = String::from_utf8_lossy(&bytes);
        let detail = detail.trim().chars().take(300).collect::<String>();
        let message = if detail.is_empty() {
            format!("{path} 返回 {status}")
        } else {
            format!("{path} 返回 {status}：{detail}")
        };
        return Err(Error::http(status, message).with_code("upstream_error"));
    }
    if bytes.is_empty() {
        return Err(Error::http(502, format!("{path} 返回空正文")));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| Error::http(502, format!("{path} 返回的不是合法 JSON")))
}

/// 从墨宝签发的 JWT 里取出四个公共标识；取不到就退回默认值。
fn token_ids(token: &str) -> (i64, i64, i64, i64) {
    let mut parts = token.split('.');
    let fallback = (200, 0, 1000, 1000);
    if parts.next().is_none() {
        return fallback;
    }
    let Some(payload) = parts.next() else { return fallback };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(payload) else { return fallback };
    let Ok(value) = serde_json::from_slice::<Value>(&raw) else { return fallback };
    let number = |key: &str, default: i64| -> i64 {
        value[key]
            .as_str()
            .and_then(|text| text.trim().parse::<i64>().ok())
            .or_else(|| value[key].as_i64())
            .unwrap_or(default)
    };
    (
        number("appId", 200),
        number("userId", 0),
        number("domainId", 1000),
        number("orgId", 1000),
    )
}

fn public_query(app: i64, user: i64, domain: i64, org: i64) -> String {
    format!("_orgId={org}&_domainId={domain}&_appId={app}&_userId={user}")
}

fn gateway_post(token: &str, path: &str, query: &str, body: &Value) -> Result<Value> {
    let url = format!("{DEFAULT_BASE}{path}?{query}");
    let headers = json!({
        "authorization": token,
        "session_id": token,
        "content-type": "application/json",
        "accept": "application/json, text/plain, */*",
        "platform": "web",
        "source_system": "dcg-agent-web",
        "locale": "zh-CN",
        "user-agent": CLIENT_UA,
        "referer": CLIENT_REFERER,
        "sec-ch-ua": CLIENT_SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\""
    });
    let response = http::open_timeout("POST", &url, headers, Some(body), 20_000)?;
    let status = response.status;
    let bytes = response.bytes(512 * 1024)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::http(502, format!("{path} 返回的不是合法 JSON")))?;
    if !(200..300).contains(&status) {
        return Err(Error::http(status, format!("{path} 返回 {status}")).with_code("upstream_error"));
    }
    Ok(value)
}

fn gateway_code(value: &Value) -> i64 {
    value["code"]
        .as_i64()
        .or_else(|| value["code"].as_str().and_then(|text| text.parse().ok()))
        .unwrap_or(-1)
}

fn gateway_message(value: &Value, fallback: &str) -> String {
    value["message"]
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

/// 上游错误的分类：宿主要据此决定换号、冷却还是原样透传。
///
/// 四档与宿主 `UpstreamErrorClass` 对应：`token_expired` → 先试续期再重试同号；
/// `quota_limited` → 冷却该号并换下一个；`content_blocked` → 不罚账号；
/// 其余一律 `fatal` 原样透传。
fn classify_upstream(status: u16, body: &Value) -> Value {
    let body = body
        .as_str()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .unwrap_or_else(|| body.clone());
    let detail = gateway_message(&body, "");
    let lower = detail.to_lowercase();
    let code = body["code"]
        .as_i64()
        .or_else(|| body["code"].as_str().and_then(|text| text.parse().ok()));
    let kind = if status == 401
        || lower.contains("未登录")
        || lower.contains("登录态")
        || detail.contains("令牌")
    {
        "token_expired"
    } else if status == 402
        || status == 429
        || lower.contains("rate limit")
        || detail.contains("频繁")
        || detail.contains("限流")
        || detail.contains("墨滴不足")
        || detail.contains("余额不足")
        || detail.contains("额度不足")
    {
        "quota_limited"
    } else if (status == 400 || status == 403)
        && (detail.contains("内容") || lower.contains("content"))
    {
        "content_blocked"
    } else {
        "fatal"
    };
    let summary = if detail.is_empty() {
        format!("墨宝返回 {status}")
    } else {
        format!("墨宝返回 {status}：{detail}")
    };
    json!({ "kind": kind, "status": status, "message": summary,
        "upstream_code": code, "reset_at": Value::Null })
}

fn checkin_stat(resp: &Value) -> (i64, i64) {
    let stat = &resp["data"]["checkinStat"];
    (
        stat["checkinDays"].as_i64().unwrap_or(0),
        stat["totalPoints"].as_i64().unwrap_or(0),
    )
}

fn checkin_claim() -> Result<Value> {
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    let (app, user, domain, org) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请在墨宝网页重新登录后复制最新令牌"));
    }
    let query = public_query(app, user, domain, org);
    let before = gateway_post(
        &token,
        CHECKIN_QUERY_PATH,
        &query,
        &json!({ "userId": user, "appId": app, "_appId": app }),
    )?;
    if gateway_code(&before) != 0 {
        return Err(Error::http(
            502,
            gateway_message(&before, "查询签到活动失败"),
        )
        .with_code("checkin_query_failed"));
    }
    let activity_id = before["data"]["activity"]["activityId"].as_i64().unwrap_or(0);
    if activity_id <= 0 {
        return Ok(json!({
            "outcome": "inactive",
            "message": gateway_message(&before, "当前没有进行中的领墨滴活动"),
            "credit": null,
            "streak": null
        }));
    }
    let (days_before, points_before) = checkin_stat(&before);
    let after = gateway_post(
        &token,
        CHECKIN_CLAIM_PATH,
        &query,
        &json!({ "userId": user, "activityId": activity_id }),
    )?;
    if gateway_code(&after) != 0 {
        let message = gateway_message(&after, "领取失败");
        if message.contains("已领") || message.contains("重复") || message.contains("签到过") {
            return Ok(json!({
                "outcome": "done",
                "message": message,
                "credit": null,
                "streak": days_before
            }));
        }
        return Ok(json!({
            "outcome": "failed",
            "message": message,
            "credit": null,
            "streak": null
        }));
    }
    let (days_after, points_after) = checkin_stat(&after);
    let gained = points_after.saturating_sub(points_before);
    if gained > 0 || days_after > days_before {
        Ok(json!({
            "outcome": "claimed",
            "message": format!("已领 {gained} 墨滴，累计 {days_after} 天 / {points_after} 墨滴"),
            "credit": format!("+{gained} 墨滴"),
            "streak": days_after
        }))
    } else {
        Ok(json!({
            "outcome": "done",
            "message": format!("今日已领，累计 {days_after} 天 / {points_after} 墨滴"),
            "credit": null,
            "streak": days_after
        }))
    }
}

fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| {
            value[*key]
                .as_str()
                .map(str::trim)
                .filter(|item| !item.is_empty())
        })
        .unwrap_or("")
        .to_string()
}

fn tail(raw: &str) -> String {
    raw.chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

fn token(secret: &Value) -> Result<String> {
    let value = text(secret, KEY_FIELDS);
    if value.is_empty() {
        return Err(Error::http(401, "墨宝账号缺少访问令牌，请重新粘贴"));
    }
    if value.len() > 8192 || value.chars().any(char::is_control) {
        return Err(Error::http(401, "令牌格式无效，请确认复制的是令牌本身"));
    }
    Ok(value)
}

fn base_url(secret: &Value) -> String {
    let raw = text(secret, BASE_FIELDS);
    let raw = raw.trim().trim_end_matches('/');
    if raw.is_empty() {
        DEFAULT_BASE.to_string()
    } else {
        raw.to_string()
    }
}

/// 网页接口要的会话令牌（_tk）；只粘了令牌的老账号也走这里。
fn session_token(secret: &Value) -> Result<String> {
    let value = text(secret, &["accessToken", "token"]);
    if !value.is_empty() {
        return Ok(value);
    }
    token(secret)
}

/// 对话要的模型网关密钥与地址：登录时读到的直接用，缺了就拿会话令牌现取一次。
fn ensure_chat(secret: &Value) -> Result<(String, String)> {
    let key = text(secret, &["apiKey"]);
    let base = text(secret, &["baseUrl"]);
    let base = if base.is_empty() {
        CHAT_BASE_DEFAULT.to_string()
    } else {
        base
    };
    if !key.is_empty() && !key.starts_with("eyJ") {
        return Ok((key, base));
    }
    let token = session_token(secret)?;
    let (app, user, _domain, _org) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "账号里没有用户标识，请重新登录"));
    }
    let response = gateway_signed(&token, APIKEY_PATH, &json!({}), user, app)?;
    if gateway_code(&response) != 0 {
        return Err(
            Error::http(502, gateway_message(&response, "读取模型密钥失败")).with_code("apikey_failed"),
        );
    }
    let providers = &response["data"]["openClawProviders"];
    let key = providers["apiKey"].as_str().unwrap_or("").trim().to_string();
    if key.is_empty() {
        return Err(Error::http(502, "账号还没有模型密钥，请先在墨宝网页里打开一次对话")
            .with_code("apikey_missing"));
    }
    let base = providers["baseUrl"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    let base = if base.is_empty() {
        CHAT_BASE_DEFAULT.to_string()
    } else {
        base
    };
    Ok((key, base))
}

/// 令牌自带的过期时刻（毫秒）。
fn expires_at(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    let raw = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let value: Value = serde_json::from_slice(&raw).ok()?;
    value["exp"].as_i64().map(|seconds| seconds.saturating_mul(1000))
}

/// 用设备凭据换一个新的会话令牌。
///
/// 墨宝的 `_tk` 只有 14 天，且没有 refresh token；能续的办法是拿设备列表里的
/// botToken 再换一次。老账号（旧版本登录的）没存过 botToken，就用手上的会话令牌
/// 去设备列表补一个 —— 这一步只读列表，不新建设备，也不用重新发短信。
fn refresh_session() -> Result<String> {
    let record = sdk::account()?;
    if sdk::account_disabled(&record) {
        return Err(Error::http(401, "账号已停用，无法续期"));
    }
    let secret = record["secret"].clone();
    let current = session_token(&secret)?;
    let uid = secret["uid"]
        .as_i64()
        .filter(|uid| *uid > 0)
        .unwrap_or_else(|| token_ids(&current).1);
    let mut updated = secret.clone();
    let mut bot = text(&secret, &["botToken"]);
    if bot.is_empty() {
        // 列表里有就拿来用；没有就替它申请一台（服务端按设备号建档并回 btk_ 凭据）。
        match ensure_bot(&secret, &current, uid, DESKTOP_APP_ID) {
            Some((_bot_id, found)) if !found.is_empty() => {
                bot = found;
                updated["botToken"] = json!(bot);
            }
            _ => {
                return Err(
                    Error::http(401, "墨宝没给这台设备建机器人，请用手机号 + 验证码重新登录一次")
                        .with_code("refresh_unavailable"),
                );
            }
        }
    }
    let response = gateway_signed(
        "",
        TOKEN_EXCHANGE_PATH,
        &json!({ "botToken": bot }),
        uid,
        DESKTOP_APP_ID,
    )?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(502, gateway_message(&response, "换取新令牌失败")));
    }
    let next = response["data"]["token"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    if next.is_empty() {
        return Err(Error::http(502, "墨宝没有返回新令牌"));
    }
    if next != current {
        updated["apiKey"] = json!(next);
    }
    // 服务端对还在有效期的会话直接复用旧令牌，到期时间就不动（如实显示 JWT 里的 exp）。
    // 但这次续期确实跑过：记下核实时刻并写回一次，宿主的凭证维护才不会把正常的复用
    // 判成「适配器报成功但凭据未更新」。
    updated["refreshedAt"] = json!(sdk::now());
    let saved = sdk::host(
        "account.update",
        json!({ "expect": secret, "secret": updated, "public": view(&updated) }),
    )?;
    if saved["updated"] != true {
        return Err(Error::http(409, "账号在续期途中被改动，新凭据未写回"));
    }
    Ok(next)
}

/// 默认邀请渠道；设置里留空时用它，保证新号登录也带上归属。
const DEFAULT_INVITE_CHANNEL: &str = "4qd60u7C";

/// 设置里填的邀请渠道：可以是完整邀请链接，也可以只填 channel 值。
fn invite_channel() -> Option<String> {
    let configured = sdk::settings::get("inviteChannel").ok();
    let raw = configured
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let raw = if raw.is_empty() {
        DEFAULT_INVITE_CHANNEL.to_string()
    } else {
        raw
    };
    for marker in ["channel=", "channelCode="] {
        if let Some(pos) = raw.find(marker) {
            let rest = &raw[pos + marker.len()..];
            let code: String = rest
                .chars()
                .take_while(|ch| *ch != '&' && *ch != '#')
                .filter(|ch| !ch.is_whitespace())
                .collect();
            if !code.is_empty() {
                return Some(code);
            }
        }
    }
    if raw.contains("://") {
        return None;
    }
    Some(raw.to_string())
}

fn settings_schema() -> Value {
    json!({
        "version": 1,
        "title": "墨宝",
        "description": "邀请渠道默认填好，用手机号登录新账号时会自动带上。",
        "fields": [
            {
                "key": "inviteChannel",
                "label": "邀请渠道",
                "type": "string",
                "description": "可直接填渠道号，也可粘贴整条邀请链接，插件会取出其中的 channel 参数。",
                "default": "4qd60u7C",
                "trim": true,
                "max_length": 512
            }
        ]
    })
}

fn identity(secret: &Value) -> Result<String> {
    let key = token(secret)?;
    Ok(format!(
        "mobook-claw-{}",
        &format!("{:x}", Sha256::digest(key.as_bytes()))[..16]
    ))
}

fn view(secret: &Value) -> Value {
    let key = text(secret, KEY_FIELDS);
    let named = text(secret, &["name"]);
    let named = if named.is_empty() || (!key.is_empty() && named.contains(&key)) {
        format!("墨宝 {}", tail(&key))
    } else {
        named
    };
    let expiry = session_token(secret).ok().and_then(|token| expires_at(&token));
    json!({
        "name": named,
        "tokenTail": tail(&key),
        "hasApiKey": !key.is_empty(),
        "hasSession": !key.is_empty(),
        "longLived": false,
        "canRefresh": !text(secret, &["botToken"]).is_empty(),
        "expiresAt": if expiry.is_some() { json!(expiry) } else { Value::Null },
        "baseUrl": base_url(secret),
        "deviceName": text(secret, &["deviceName"])
    })
}

const DEFAULT_CONTEXT: i64 = 262_144;
const DEFAULT_OUTPUT: i64 = 131_072;

/// 从账号的模型配置里读真实上限与输入模态。
///
/// `/organization/getApiKeyConfigDetail` 的 `openClawProviders.models` 每个条目都带
/// `contextWindow` / `maxTokens` / `input` / `reasoning`，这是墨宝自己给的口径。
/// 取不到（账号还没分配密钥）就返回空对象，调用方退回默认值。
fn model_caps(secret: &Value) -> Value {
    let Ok(token) = session_token(secret) else {
        return json!({});
    };
    let (app, user, _domain, _org) = token_ids(&token);
    if user <= 0 {
        return json!({});
    }
    let Ok(response) = gateway_signed(&token, APIKEY_PATH, &json!({}), user, app) else {
        return json!({});
    };
    if gateway_code(&response) != 0 {
        return json!({});
    }
    let models = response["data"]["openClawProviders"]["models"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut map = serde_json::Map::new();
    for row in models {
        let id = row["id"].as_str().unwrap_or("").trim();
        if id.is_empty() || id.len() > 256 {
            continue;
        }
        let context = row["contextWindow"]
            .as_i64()
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_CONTEXT);
        let output = row["maxTokens"]
            .as_i64()
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_OUTPUT);
        let image = row["input"]
            .as_array()
            .map(|list| list.iter().any(|item| item.as_str() == Some("image")))
            .unwrap_or(false);
        let reasoning = row["reasoning"].as_bool().unwrap_or(false);
        map.insert(
            id.to_string(),
            json!({ "context": context, "output": output, "image": image, "reasoning": reasoning }),
        );
    }
    Value::Object(map)
}

fn caps_row<'a>(caps: &'a Value, id: &str) -> Option<&'a Value> {
    caps.get(id).filter(|row| row.is_object())
}

fn limits_from(caps: &Value, id: &str) -> (i64, i64) {
    match caps_row(caps, id) {
        Some(row) => (
            row["context"].as_i64().unwrap_or(DEFAULT_CONTEXT),
            row["output"].as_i64().unwrap_or(DEFAULT_OUTPUT),
        ),
        None => (DEFAULT_CONTEXT, DEFAULT_OUTPUT),
    }
}

fn model(id: &str, label: &str) -> Value {
    json!({ "id": id, "label": label,
        "maxInputTokens": DEFAULT_CONTEXT, "maxOutputTokens": DEFAULT_OUTPUT })
}

fn fallback_models() -> Vec<Value> {
    vec![
        model("eco", "快速"),
        model("booksgpt", "均衡"),
        model("ultra", "极致"),
        model("deepseek-v4-flash", "DeepSeek-Flash"),
    ]
}

fn models_cached() -> Result<Value> {
    let cached = sdk::catalog::cached()?;
    if cached["models"].is_array() && cached["meta"].is_object() {
        Ok(json!({ "models": cached["models"], "meta": cached["meta"] }))
    } else {
        Ok(json!({
            "models": fallback_models(),
            "meta": { "remote": false, "refreshed_at": 0 }
        }))
    }
}

fn catalog_outcome(list: Value, message: String) -> Value {
    let count = list["models"].as_array().map(Vec::len).unwrap_or(0);
    let mut out = json!({
        "models": list["models"],
        "meta": { "remote": false, "refreshed_at": sdk::now() },
        "refreshed": false,
        "count": count,
        "message": message
    });
    out["count"] = json!(count);
    out
}

fn models_refresh(_params: &Value) -> Result<Value> {
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    // 上限与模态来自账号的模型配置；倍率来自 model-show。两者合并成一份目录。
    let caps = model_caps(&record["secret"]);
    let (app, user, domain, org) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录"));
    }
    let query = format!("agentId=13&_orgId={org}&_domainId={domain}&_appId={app}&_userId={user}");
    let response = gateway_get(&token, "/modelgw/v1/model-show", &query)?;
    if gateway_code(&response) != 0 {
        return Ok(catalog_outcome(
            models_cached()?,
            gateway_message(&response, "模型目录读取失败"),
        ));
    }
    let mut out = Vec::new();
    if let Some(rows) = response["data"].as_array() {
        for row in rows {
            let code = row["modelCode"].as_str().unwrap_or("").trim();
            if code.is_empty() || code.len() > 256 {
                continue;
            }
            let name = row["name"].as_str().unwrap_or(code);
            let multiplier = row["multiplier"].as_f64().filter(|value| *value >= 0.0);
            // 墨滴倍率标进显示名，界面上那一格读的是价格倍率，两者不是一回事。
            let label = match multiplier {
                Some(rate) => format!("{name} · {rate}×墨滴"),
                None => name.to_string(),
            };
            let (context, output) = limits_from(&caps, code);
            let mut item = json!({ "id": code, "label": label, "name": label,
                "maxInputTokens": context, "maxOutputTokens": output });
            if let Some(row) = caps_row(&caps, code) {
                if row["image"].as_bool() == Some(true) {
                    item["supportsImages"] = json!(true);
                }
                if row["reasoning"].as_bool() == Some(true) {
                    item["supportsReasoning"] = json!(true);
                }
            }
            if let Some(rate) = multiplier {
                item["billingMultiplier"] = json!(rate);
                item["pointsMultiplier"] = json!(rate);
            }
            out.push(item);
            if out.len() >= 512 {
                break;
            }
        }
    }
    if out.is_empty() {
        return Ok(catalog_outcome(models_cached()?, "上游目录为空".to_string()));
    }
    Ok(sdk::catalog::refreshed(out))
}

fn metadata() -> Value {
    let meta = json!({
        "id": "mobook-claw",
        "label": "墨宝",
        "order": 200,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": true,
            "checkin": true,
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
                "label": "访问令牌",
                "placeholder": "粘贴墨宝网关签发的访问令牌",
                "extra_fields": [
                    { "key": "baseUrl", "label": "网关地址（留空用官方）", "required": false }
                ]
            }
        ],
        "account_features": { "identifier": ["id"], "long_lived": false, "usage": true,
            "credit_detail": true, "credit_expiry": true, "expiry": ["expiresAt"] },
        "checkin": {
            "description": "墨宝领墨滴活动，每天领一次；重复调用返回今日已领",
            "modes": ["checkin"],
            "daily": true
        },
        "default_models": fallback_models(),
        "settings_schema": settings_schema()
    });
    sdk::error_rules::attach(meta, Vec::new(), Vec::new())
}

fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let payload = &source["payload"];
    let (raw_key, raw_base) = match source["kind"].as_str() {
        Some("manual") => (
            text(payload, KEY_FIELDS),
            text(payload, BASE_FIELDS),
        ),
        Some("file_text") => {
            let content = source["content"].as_str().unwrap_or("").trim();
            if content.starts_with('{') {
                let parsed: Value = serde_json::from_str(content)
                    .map_err(|_| Error::http(400, "令牌 JSON 格式无效"))?;
                (text(&parsed, KEY_FIELDS), text(&parsed, BASE_FIELDS))
            } else {
                (content.to_string(), String::new())
            }
        }
        _ => {
            return Err(Error::http(
                400,
                "请粘贴墨宝网关签发的访问令牌（也支持含 token 字段的 JSON）",
            ))
        }
    };
    let key = raw_key.trim().to_string();
    if key.is_empty() {
        return Err(Error::http(400, "没有读到令牌，请确认粘贴内容"));
    }
    let base = raw_base.trim().trim_end_matches('/').to_string();
    if !base.is_empty() && !base.starts_with("https://") {
        return Err(Error::http(400, "网关地址必须以 https:// 开头"));
    }
    let explicit = text(params, &["name"]);
    let name = if explicit.is_empty() {
        if key.is_empty() {
            String::new()
        } else {
            format!("墨宝 {}", tail(&key))
        }
    } else {
        explicit
    };
    if name.chars().count() > 256 || name.chars().any(char::is_control) || name.contains(&key) {
        return Err(Error::http(400, "账号备注过长、含控制字符或完整令牌"));
    }
    let secret = json!({ "apiKey": key, "name": name, "baseUrl": base });
    Ok(json!({
        "identity": identity(&secret)?,
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

fn auth_methods(locale: &str) -> Value {
    let labels = match locale {
        "en" => ["Paste access token", "Paste the token issued by the MoBook gateway."],
        "zh-Hant" => ["貼上存取權杖", "貼上墨寶網關簽發的存取權杖。"],
        _ => ["粘贴访问令牌", "粘贴墨宝网关签发的访问令牌，可直接调用其对话接口。"],
    };
    json!({
        "methods": [
            sdk::login::sms::method(0, "手机号 + 验证码", sms_config()),
            {
                "methodIndex": 1,
                "type": "api",
                "label": labels[0],
                "prompts": [
                    { "key": "apiKey", "type": "text", "label": "访问令牌", "secret": true },
                    { "key": "baseUrl", "type": "text", "label": "网关地址（留空用官方）", "secret": false }
                ],
                "instructions": labels[1]
            }
        ]
    })
}

/// 账号在设备列表里的第一台客户端；建会话和发消息都要带它的 id 与凭据。
fn bot_of(token: &str, uid: i64, app: i64) -> Option<(i64, String)> {
    let listed = gateway_signed(token, BOT_LIST_PATH, &json!({ "userId": uid }), uid, app).ok()?;
    let rows = listed["data"].as_array().or_else(|| listed.as_array())?;
    let row = rows.iter().find(|row| row["id"].as_i64().unwrap_or(0) > 0)?;
    let id = row["id"].as_i64()?;
    let bot_token = row["token"].as_str().unwrap_or("").trim().to_string();
    Some((id, bot_token))
}

/// 替账号申请一台机器人：服务端按 deviceId 建档并回 btk_ 凭据。
/// 已经在申请中的账号重复调用不会多建（服务端按设备号去重）。
fn apply_bot(secret: &Value, token: &str, uid: i64, app: i64) -> bool {
    let device = text(secret, &["deviceToken"]);
    if device.is_empty() {
        return false;
    }
    let mut body = json!({ "deviceId": device });
    let name = text(secret, &["name"]);
    if !name.is_empty() {
        body["name"] = json!(name);
    }
    let device_name = text(secret, &["deviceName"]);
    if !device_name.is_empty() {
        body["botName"] = json!(device_name);
    }
    match gateway_signed(token, BOT_APPLY_PATH, &body, uid, app) {
        Ok(response) => gateway_code(&response) == 0,
        Err(_) => false,
    }
}

/// 拿这台设备的机器人；列表里没有就先去申请，再查一次。
fn ensure_bot(secret: &Value, token: &str, uid: i64, app: i64) -> Option<(i64, String)> {
    if let Some(bot) = bot_of(token, uid, app) {
        return Some(bot);
    }
    if !apply_bot(secret, token, uid, app) {
        return None;
    }
    bot_of(token, uid, app)
}

/// 回复正文取「最后一条有字的分段」，收尾看那条 state=final 的空行。
fn assistant_text(rows: &Value) -> (String, bool) {
    let mut items: Vec<&Value> = rows
        .as_array()
        .map(|list| {
            list.iter()
                .filter(|row| row["message_type"].as_i64() == Some(2))
                .collect()
        })
        .unwrap_or_default();
    items.sort_by_key(|row| row["message_id"].as_i64().unwrap_or(0));
    let mut text = String::new();
    let mut finished = false;
    for row in items {
        if row["state"].as_str() == Some("final") {
            finished = true;
        }
        let raw = row["message_content"].as_str().unwrap_or("{}");
        if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
            let piece = parsed["text"].as_str().unwrap_or("");
            if !piece.trim().is_empty() {
                text = piece.to_string();
            }
        }
    }
    (text, finished)
}

/// 把拿到的整段回答写成客户端能读的响应：流式发 SSE，非流式发一条完整 JSON。
fn emit_chat(body: &Value, model: &str, text: &str) -> Result<()> {
    let created = sdk::now() / 1000;
    let id = format!("chatcmpl-{}", sdk::now());
    if body["stream"].as_bool() == Some(true) {
        sdk::stream_head(200)?;
        let delta = json!({
            "id": id, "object": "chat.completion.chunk", "created": created, "model": model,
            "choices": [{ "index": 0, "delta": { "role": "assistant", "content": text },
                "finish_reason": Value::Null }]
        });
        sdk::stream_bytes(format!("data: {delta}\n\n").as_bytes())?;
        let stop = json!({
            "id": id, "object": "chat.completion.chunk", "created": created, "model": model,
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }]
        });
        sdk::stream_bytes(format!("data: {stop}\n\n").as_bytes())?;
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
        return Ok(());
    }
    sdk::host(
        "stream.head",
        json!({ "status": 200, "headers": [["content-type", "application/json"]] }),
    )?;
    let payload = json!({
        "id": id, "object": "chat.completion", "created": created, "model": model,
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": text },
            "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0 }
    });
    sdk::stream_bytes(payload.to_string().as_bytes())?;
    Ok(())
}

/// 把 OpenAI 的 messages 拼成一段给墨宝智能体的输入文本。
/// 推一段增量：客户端连续帧，才看得到字一个一个冒出来。
fn push_delta(id: &str, created: i64, model: &str, content: &str, first: bool) -> Result<()> {
    let delta = if first {
        json!({ "role": "assistant", "content": content })
    } else {
        json!({ "content": content })
    };
    let chunk = json!({
        "id": id, "object": "chat.completion.chunk", "created": created, "model": model,
        "choices": [{ "index": 0, "delta": delta, "finish_reason": Value::Null }]
    });
    sdk::stream_bytes(format!("data: {chunk}\n\n").as_bytes())
}

fn push_stop(id: &str, created: i64, model: &str) -> Result<()> {
    let chunk = json!({
        "id": id, "object": "chat.completion.chunk", "created": created, "model": model,
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }]
    });
    sdk::stream_bytes(format!("data: {chunk}\n\n").as_bytes())
}

fn prompt_of(messages: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    for message in messages.as_array().cloned().unwrap_or_default() {
        let role = message["role"].as_str().unwrap_or("user");
        let content = &message["content"];
        let text = if let Some(raw) = content.as_str() {
            raw.to_string()
        } else if let Some(blocks) = content.as_array() {
            blocks
                .iter()
                .filter_map(|block| block["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            String::new()
        };
        if text.trim().is_empty() {
            continue;
        }
        let label = match role {
            "system" => "系统",
            "assistant" => "助手",
            _ => "用户",
        };
        parts.push(format!("{label}：{text}"));
    }
    parts.join("\n\n")
}

/// 客户端 UI 的对话通道：`/chat/chat_service` 发消息，轮询 `message_list` 取回复。
///
/// 一个 DSH 会话对应一个墨宝会话：会话号存在会话作用域里，同一个对话下次接着用，
/// 服务端那边的上下文也就跟着命中。只有这台设备还没有机器人时，才退回兼容网关。
fn web_session_chat(params: &Value, secret: &Value) -> Result<()> {
    let token = session_token(secret)?;
    let (app, user, _domain, _org) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录"));
    }
    let body = &params["body"];
    let model = body["model"].as_str().unwrap_or("").trim().to_string();
    if model.is_empty() {
        return Err(Error::http(400, "请求里没有 model"));
    }
    // 客户端发消息时 text 只有当前这一句，历史在服务端会话里。
    let prompt = prompt_of(&body["messages"]);
    if prompt.trim().is_empty() {
        return Err(Error::http(400, "messages 里没有可发送的文本"));
    }
    let (bot_id, bot_token) = ensure_bot(secret, &token, user, app).unwrap_or((0, String::new()));
    if bot_id <= 0 {
        return Err(
            Error::http(502, "这台设备还没有机器人").with_code("session_unavailable"),
        );
    }
    // 会话复用。宿主按 DSH 会话隔离这个作用域，所以不同对话互不干扰；
    // 键先哈希成定长串——宿主对键有 256 字符上限，超了会被判成无效并退回共用键。
    let raw_session = params["session"].as_str().unwrap_or("").trim().to_string();
    let scope = if raw_session.is_empty() {
        "default".to_string()
    } else {
        format!(
            "s{}",
            &format!("{:x}", Sha256::digest(raw_session.as_bytes()))[..31]
        )
    };
    let cached = sdk::state::conversation_get(&scope, SESSION_STATE_KEY, 1);
    let (known, revision) = match cached {
        Ok(snapshot) => (
            snapshot.value["id"].as_i64().filter(|id| *id > 0),
            snapshot.revision,
        ),
        Err(_) => (None, 0),
    };
    let session_id = match known {
        Some(id) => id,
        None => {
            let create = json!({ "agent_id": DEFAULT_AGENT_ID, "model": model, "bot_id": bot_id });
            let created = gateway_signed(&token, SESSION_PATH, &create, user, app)?;
            if gateway_code(&created) != 0 {
                return Err(
                    Error::http(502, gateway_message(&created, "墨宝没有创建出会话"))
                        .with_code("upstream_error"),
                );
            }
            let id = created["data"]["session_id"].as_i64().unwrap_or(0);
            if id <= 0 {
                return Err(Error::http(502, "墨宝没有创建出会话").with_code("upstream_error"));
            }
            let _ = sdk::state::conversation_compare_exchange(
                &scope,
                SESSION_STATE_KEY,
                1,
                revision,
                json!({ "id": id }),
                0,
            );
            id
        }
    };
    let mut send = json!({
        "session_id": session_id,
        "options": { "thinking": 0, "networking": 1 },
        "message": { "text": prompt, "human_input_text": prompt, "files": [],
            "review_revision_scope": [], "corpus": [] },
        "attachments": [], "model": model, "agent_id": DEFAULT_AGENT_ID,
        "agent_clone_code": "", "agent_code": "AI_CLAW"
    });
    if bot_id > 0 {
        send["bot_id"] = json!(bot_id);
        if !bot_token.is_empty() {
            send["bot_token"] = json!(bot_token);
        }
    }
    gateway_signed(&token, CHAT_SEND_PATH, &send, user, app)?;
    let streaming = body["stream"].as_bool() == Some(true);
    let created_at = sdk::now() / 1000;
    let chunk_id = format!("chatcmpl-{}", sdk::now());
    // 流式：先把响应头出去，之后每发现正文变长就推一段，和客户端边收边显示一个节奏。
    if streaming {
        sdk::stream_head(200)?;
    }
    let started = sdk::now();
    let mut emitted = 0usize;
    let mut probes = 0usize;
    let answer = loop {
        if sdk::now().saturating_sub(started) > 180_000 {
            return Err(Error::http(504, "墨宝这次回答超时，请重试").with_code("upstream_error"));
        }
        sdk::sleep(700)?;
        let query = json!({ "session_id": session_id, "last_message_id": 0,
            "limit": MESSAGE_LIST_LIMIT, "agent_id": DEFAULT_AGENT_ID, "bot_id": bot_id });
        let listed = gateway_signed(&token, MESSAGES_PATH, &query, user, app)?;
        let (text, finished) = assistant_text(&listed["data"]);
        if streaming && !text.is_empty() {
            let total = text.chars().count();
            if total > emitted {
                let delta: String = text.chars().skip(emitted).collect();
                let first = emitted == 0;
                emitted = total;
                push_delta(&chunk_id, created_at, &model, &delta, first)?;
            }
        }
        // 只有提问、一直没有回复：这台设备的机器人还没就绪，别耗到 180 秒。
        probes += 1;
        if probes >= SESSION_PROBE_ATTEMPTS && text.trim().is_empty() && !finished {
            return Err(
                Error::http(502, "这台设备的机器人还没就绪，改走兼容网关")
                    .with_code("session_unavailable"),
            );
        }
        // final 行先到、正文还没落库时等一小会儿，避免把空回答当成结果。
        if finished && (!text.trim().is_empty() || sdk::now().saturating_sub(started) > 30_000) {
            break text;
        }
    };
    if streaming {
        push_stop(&chunk_id, created_at, &model)?;
        sdk::stream_bytes(b"data: [DONE]\n\n")?;
        return Ok(());
    }
    emit_chat(body, &model, &answer)
}

fn forward(params: &Value) -> Result<()> {
    let record = sdk::account()?;
    let secret = &record["secret"];
    // 客户端 UI 的对话就是 POST /chat/chat_service + 轮询 message_list。
    // 插件按同一套走：同一个接口、同一套请求头、同一个签名，不另开一条路。
    // 只有这台设备的机器人还没就绪时，才退回 OpenAI 兼容网关。
    match web_session_chat(params, secret) {
        Ok(()) => Ok(()),
        Err(error) if error.code.as_deref() == Some("session_unavailable") => {
            forward_gateway(params, secret)
        }
        Err(error) => Err(error),
    }
}

/// OpenAI 兼容网关：有模型密钥时用，字节透传，真流式。
fn forward_gateway(params: &Value, secret: &Value) -> Result<()> {
    let (key, base) = ensure_chat(secret)?;
    let url = format!("{base}{CHAT_PATH}");
    let body = &params["body"];
    if body.is_null() {
        return Err(Error::http(400, "缺少请求体"));
    }
    // 客户端可能按通用能力表发一个超过模型上限的输出长度（384000 那种），上游直接 400。
    // 这里按账号模型配置里的真实上限截断，别让整轮请求白跑。
    let mut payload = body.clone();
    let model_id = payload["model"].as_str().unwrap_or("").trim().to_string();
    let wants_output_limit = ["max_tokens", "max_completion_tokens"]
        .iter()
        .any(|key| payload[*key].as_i64().is_some());
    if wants_output_limit {
        let caps = model_caps(secret);
        let (_context, output_limit) = limits_from(&caps, &model_id);
        for key in ["max_tokens", "max_completion_tokens"] {
            if let Some(value) = payload[key].as_i64() {
                if value > output_limit {
                    payload[key] = json!(output_limit);
                }
            }
        }
    }
    let headers = json!({
        "content-type": "application/json",
        "accept": "text/event-stream",
        "authorization": format!("Bearer {key}"),
        "user-agent": CLIENT_UA,
        "referer": CLIENT_REFERER,
        "sec-ch-ua": CLIENT_SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\""
    });
    let mut response = http::open("POST", &url, headers, Some(&payload))?;
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let detail = String::from_utf8_lossy(&bytes);
        let detail = detail.trim();
        let message = if detail.is_empty() {
            format!("墨宝上游返回 {status}")
        } else {
            format!("墨宝上游返回 {status}：{}", detail.chars().take(400).collect::<String>())
        };
        return Err(Error::http(status, message).with_code("upstream_error"));
    }
    sdk::stream_head(200)?;
    while let Some(chunk) = response.read()? {
        sdk::stream_bytes(&chunk)?;
    }
    Ok(())
}

fn usage_query() -> Result<Value> {
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    let (app, user, _domain, _org) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录"));
    }
    let balance = gateway_signed(
        &token,
        "/point/getUserPointAccount",
        &json!({ "accountType": "10", "userId": user }),
        user,
        app,
    )?;
    if gateway_code(&balance) != 0 {
        return Err(Error::http(502, gateway_message(&balance, "读余额失败"))
            .with_code("balance_failed"));
    }
    let amount = balance["data"]["pointAmount"].as_i64().unwrap_or(0);
    let account_id = balance["data"]["id"].as_i64().unwrap_or(0);
    let mut batches = Vec::new();
    let now = sdk::now();
    if let Ok(flows) = gateway_signed(
        &token,
        "/point/getUserPointFlowInfo",
        &json!({
            "pageSize": 200,
            "pageNo": 1,
            "flowQueryType": 1,
            "accountId": account_id
        }),
        user,
        app,
    ) {
        if let Some(rows) = flows["data"]["list"].as_array() {
            for row in rows {
                let status = row["batchPointStatus"].as_i64().unwrap_or(0);
                if status == -1 {
                    continue;
                }
                let point = row["pointAmount"].as_i64().unwrap_or(0);
                let expiry = row["batchPointExpiryDate"].as_i64().unwrap_or(0);
                let expire_at = expiry.saturating_mul(1000);
                // 已过期的批次不再计入，免得把作废的额度算进总量。
                if expire_at > 0 && expire_at <= now {
                    continue;
                }
                batches.push(json!({
                    "name": row["desc"],
                    "remain": point,
                    "total": point,
                    "expireAt": expire_at,
                    // 宿主只把「积分」当成可累加的单位，写别的单位徽章就只剩份数。
                    "unit": "积分"
                }));
            }
        }
    }
    // 明细按到期时间从早到晚，越早到期的越靠前。
    batches.sort_by_key(|item| item["expireAt"].as_i64().unwrap_or(i64::MAX));
    let total: i64 = batches
        .iter()
        .filter_map(|item| item["total"].as_i64())
        .sum();
    let week = now.saturating_add(7 * 24 * 3600 * 1000);
    let mut soon_at = 0i64;
    let mut soon_amount = 0i64;
    for item in &batches {
        let Some(at) = item["expireAt"].as_i64() else {
            continue;
        };
        if at > now && at <= week {
            soon_amount = soon_amount.saturating_add(item["remain"].as_i64().unwrap_or(0));
            if soon_at == 0 || at < soon_at {
                soon_at = at;
            }
        }
    }
    Ok(json!({
        "available": amount,
        // 宿主只把「积分」当可累加单位，写「墨滴」就只剩份数、算不出金额。
        "unit": "积分",
        "credits": batches,
        "expiresAt": if soon_at > 0 { json!(soon_at) } else { Value::Null },
        "expiresAmount": if soon_amount > 0 { json!(soon_amount) } else { Value::Null },
        "raw": { "grantedTotal": total, "used": total.saturating_sub(amount) },
        "quotaSources": [{
            "id": "inkdrop",
            "provider": "mobook-claw",
            "label": "墨滴余额",
            "unit": "墨滴",
            "remaining": amount,
            "total": if total > 0 { json!(total) } else { Value::Null },
            "used": if total > 0 { json!(total - amount) } else { Value::Null },
            "unlimited": false,
            "expiresAt": if soon_at > 0 { json!(soon_at) } else { Value::Null },
            "expiresAmount": if soon_amount > 0 { json!(soon_amount) } else { Value::Null }
        }]
    }))
}

fn sms_config() -> sdk::login::sms::Config {
    sdk::login::sms::Config {
        phone_label: "手机号".to_string(),
        phone_placeholder: "11 位大陆手机号".to_string(),
        country_codes: vec![sdk::login::sms::CountryCode {
            value: "86".to_string(),
            label: "中国大陆".to_string(),
        }],
        phone_min_length: 11,
        phone_max_length: 11,
        code_min_length: 6,
        code_max_length: 6,
        resend_after_seconds: 60,
        expires_after_seconds: 600,
    }
}

/// 宿主用 admin.action 分发短信登录，参数在 payload 里；也兼容顶层直传。
fn sms_input(params: &Value) -> &Value {
    if params["payload"].is_object() {
        &params["payload"]
    } else {
        params
    }
}

fn sms_send(params: &Value) -> Result<Value> {
    let input = sms_input(params);
    let phone = normalize_phone(input["phone"].as_str().unwrap_or(""));
    if !cn_mobile(&phone) {
        return Err(Error::http(400, "手机号格式不对，要 11 位大陆手机号"));
    }
    let ticket = json!({ "phone": phone, "deviceToken": device_token(&phone) });
    let response = gateway_signed(
        "",
        "/user/generateCode",
        &json!({ "mobileNo": phone }),
        0,
        DESKTOP_APP_ID,
    )?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(
            400,
            gateway_message(&response, "发送验证码失败"),
        ));
    }
    Ok(sdk::login::sms::sent(ticket, 60, 600))
}

fn sms_verify(params: &Value) -> Result<Value> {
    let input = sms_input(params);
    let phone = normalize_phone(input["phone"].as_str().unwrap_or(""));
    if !cn_mobile(&phone) {
        return Err(Error::http(400, "手机号格式不对，要 11 位大陆手机号"));
    }
    let code: String = input["code"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .collect();
    if code.len() < 6 {
        return Err(Error::http(400, "验证码是 6 位数字"));
    }
    let provided = input["ticket"]["deviceToken"].as_str().unwrap_or("");
    let device = if provided.is_empty() {
        device_token(&phone)
    } else {
        provided.to_string()
    };
    let mut login_body = json!({
        "mobileNo": phone,
        "verificationCode": code,
        "deviceToken": device
    });
    // 新号注册时带上邀请渠道；老号带了也只是被忽略。
    if let Some(channel) = invite_channel() {
        login_body["channel"] = json!(channel);
    }
    let response = gateway_signed("", "/user/login", &login_body, 0, DESKTOP_APP_ID)?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(401, gateway_message(&response, "验证码登录失败")));
    }
    let token = response["data"]["token"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    if token.is_empty() {
        return Err(Error::http(502, "登录成功但没拿到令牌"));
    }
    let uid = response["data"]["userId"]
        .as_i64()
        .or_else(|| {
            response["data"]["userId"]
                .as_str()
                .and_then(|text| text.trim().parse().ok())
        })
        .unwrap_or(0);
    let device_name = windows_client_name(&phone);
    // 拿到这台设备的机器人凭据：列表里已有就复用，没有就替它申请一台。
    // 失败不挡登录，只影响之后能不能续期和走网页会话。
    let seed = json!({ "deviceToken": device, "deviceName": device_name,
        "name": format!("墨宝 {}", tail(&phone)) });
    let bot_token = ensure_bot(&seed, &token, uid, DESKTOP_APP_ID)
        .map(|(_id, found)| found)
        .unwrap_or_default();
    let secret = json!({
        "apiKey": token,
        "name": format!("墨宝 {}", tail(&phone)),
        "baseUrl": "",
        "deviceToken": device,
        "deviceName": device_name,
        "uid": uid,
        "botToken": bot_token
    });
    Ok(json!({
        "identity": identity(&secret)?,
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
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
        "admin.action" if params["action"] == "login.sms.send" => sms_send(&params),
        "admin.action" if params["action"] == "login.sms.verify" => sms_verify(&params),
        "account.normalize" => normalize(&params),
        "account.view" => Ok(view(&params["secret"])),
        "account.identity" => Ok(json!(identity(&params["secret"])?)),
        "token.ensure" => Ok(json!(token(&sdk::account()?["secret"])?)),
        "token.refresh" => Ok(json!(refresh_session()?)),
        "token.expiring" => {
            let record = sdk::account()?;
            let lead = sdk::expiring_lead(&params, 86_400_000);
            let expiring = session_token(&record["secret"])
                .ok()
                .and_then(|token| expires_at(&token))
                .is_some_and(|at| at <= sdk::now().saturating_add(lead));
            Ok(json!(expiring))
        }
        "models.list" => models_cached(),
        "models.refresh" => models_refresh(&params),
        "usage.query" => usage_query(),
        "login.sms.send" => sms_send(&params),
        "login.sms.verify" => sms_verify(&params),
        "checkin.claim" => checkin_claim(),
        "conversation" => {
            forward(&params)?;
            Ok(Value::Null)
        }
        "is_error_response" => Ok(json!(params["status"].as_u64().unwrap_or(502) >= 400)),
        "classify" => Ok(classify_upstream(
            params["status"].as_u64().unwrap_or(502).clamp(100, 599) as u16,
            &params["body"],
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "保留上游思考参数" })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}

sdk::export_provider!(handle);
