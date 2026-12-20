//! 墨宝（mobook）提供商插件：把对话请求反向代理到墨宝网关。
//!
//! 设计取舍：
//! - 账号只保存一枚访问令牌与可选的自定义网关地址，不读取本机任何文件；
//! - 对话走纯字节透传：上游返回什么就交给宿主什么，不在插件里重新拼装增量，
//!   这样上游换协议、换字段都不用改插件；
//! - 思考模式的工具续轮在旁路缓存 `reasoning_content` 并按需回填，不改动正文与 SSE 字节；
//! - 自定义网关地址仍受 `wasm.json` 的 `origins` 白名单约束，白名单外的域名会被宿主拦下。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

mod reasoning_replay;
mod upstream_error;
mod growth_actions;

/// 官方生产网关。自定义地址留空时用它。
const DEFAULT_BASE: &str = "https://api-gateway.shuwenda.com";
const CHAT_PATH: &str = "/chat/completions";
/// 账号自带的 OpenAI 兼容网关，密钥由登录后读取的配置给出。
const CHAT_BASE_DEFAULT: &str = "https://autoroute.mobook.me/v1";
const APIKEY_PATH: &str = "/organization/getApiKeyConfigDetail";
/// 设备列表：返回的每一行带 botToken（btk_ 开头），它是续期用的长期凭据。
const BOT_LIST_PATH: &str = "/organization/getBotListV3";
/// 用 botToken 换一个新的会话令牌（14 天）；会话过期后靠它续，不用再发短信。
const TOKEN_EXCHANGE_PATH: &str = "/organization/queryUserTokenByBotTokenV2";
/// 账号还没申请机器人时用它：服务端按设备号建 bot 并回 botToken。
const BOT_APPLY_PATH: &str = "/organization/orgUserBotApprovedCreate";
const CHECKIN_QUERY_PATH: &str = "/activity/getUserCheckinActivity";
const CHECKIN_CLAIM_PATH: &str = "/activity/dailyCheckin";
const ACTIVE_LIST_PATH: &str = "/activity/queryUserActiveList";
const TASK_LIST_PATH: &str = "/activity/queryUserTaskList";
const TASK_EARN_PATH: &str = "/activity/earnUserTaskPoint";
const CHAT_SERVICE_PATH: &str = "/chat/chat_service";
const DEFAULT_AGENT_ID: i64 = 13;
/// 可用 API 完成、但由用户在客户端手动完成后再领奖的 12 项成长任务。
/// 只把这份白名单里的活动 ID 挂进「福利与任务」，避免展示需要人工批注、
/// 微信关注或知识库试用等不适合本轮自动化的任务。
const GROWTH_TASK_IDS: &[(i64, &str)] = &[
    (19, "设置定时任务"),
    (15, "完成一次小红书图文笔记创作"),
    (29, "新建录音笔记"),
    (22, "使用审校专家3次"),
    (28, "新建图片笔记体验AI总结"),
    (14, "完成一次书稿审校"),
    (16, "完成一次参考文献核查"),
    (17, "完成一次体验文档对校技能"),
    (18, "完成一次AI选题报告生成"),
    (20, "桌面端墨宝对话1次"),
    (23, "使用3个专家"),
    (24, "使用3个技能"),
];
const KEY_FIELDS: &[&str] = &["credentialJson", "apiKey", "accessToken", "token", "key"];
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
        .and_then(upstream_error::parse_payload)
        .unwrap_or_else(|| body.clone());
    let nested_message = upstream_error::specific_message(&body).unwrap_or_default();
    let details = body
        .get("error")
        .and_then(|error| error.get("details"))
        .or_else(|| body.get("details"));
    let gateway_code = details
        .and_then(|value| value.get("gateway_error_code"))
        .and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
        });
    let gateway_type = details
        .and_then(|value| value.get("gateway_error_type"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let detail = gateway_message(&body, "");
    let combined = format!("{detail} {nested_message} {gateway_type}").to_lowercase();
    let code = body["code"]
        .as_i64()
        .or_else(|| body["code"].as_str().and_then(|text| text.parse().ok()));
    let kind = if gateway_code == Some(1003)
        || combined.contains("insufficient_balance")
        || combined.contains("额度不足")
        || combined.contains("余额不足")
        || combined.contains("墨滴不足")
        || combined.contains("quota_exhausted")
    {
        "quota_limited"
    } else if status == 401
        || combined.contains("未登录")
        || combined.contains("登录态")
        || combined.contains("令牌")
    {
        "token_expired"
    } else if status == 402
        || status == 429
        || combined.contains("rate limit")
        || combined.contains("频繁")
        || combined.contains("限流")
    {
        "quota_limited"
    } else if (status == 400 || status == 403)
        && (combined.contains("内容") || combined.contains("content"))
    {
        "content_blocked"
    } else {
        "fatal"
    };
    let display = if nested_message.is_empty() {
        detail.clone()
    } else {
        nested_message
    };
    let summary = if display.is_empty() {
        format!("墨宝返回 {status}")
    } else {
        format!("墨宝返回 {status}：{display}")
    };
    json!({ "kind": kind, "status": status, "message": summary,
        "upstream_code": code.or(gateway_code), "reset_at": Value::Null })
}

fn checkin_stat(resp: &Value) -> (i64, i64) {
    let stat = &resp["data"]["checkinStat"];
    (
        stat["checkinDays"].as_i64().unwrap_or(0),
        stat["totalPoints"].as_i64().unwrap_or(0),
    )
}

fn account_points(token: &str, app: i64, user: i64) -> Option<i64> {
    let response = gateway_signed(
        token,
        "/point/getUserPointAccount",
        &json!({ "accountType": "10", "userId": user }),
        user,
        app,
    )
    .ok()?;
    if gateway_code(&response) != 0 {
        return None;
    }
    response["data"]["pointAmount"].as_i64()
}

fn beijing_day_key(now_ms: i64) -> String {
    // 北京时间固定 UTC+8；把时间换算成公历日期，避免依赖运行机器时区。
    let days = (now_ms + 8 * 3_600_000).div_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}")
}

fn active_on_day(token: &str, app: i64, user: i64, day: &str) -> Result<bool> {
    let response = gateway_signed(
        token,
        ACTIVE_LIST_PATH,
        &json!({ "userId": user, "currentMonth": true }),
        user,
        app,
    )?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(
            502,
            gateway_message(&response, "查询每日活跃失败"),
        ));
    }
    let found = response["data"]
        .as_array()
        .is_some_and(|rows| {
            rows.iter().any(|row| {
                row["activeTime"]
                    .as_str()
                    .is_some_and(|value| value.trim().starts_with(day))
            })
        });
    Ok(found)
}

fn default_session_id(token: &str, app: i64, user: i64, bot_id: i64) -> i64 {
    let Ok(response) = gateway_signed(
        token,
        "/chat/session_list_page",
        &json!({ "offset": 0, "size": 20, "bot_id": bot_id }),
        user,
        app,
    ) else {
        return 0;
    };
    if gateway_code(&response) != 0 {
        return 0;
    }
    response["data"]
        .as_array()
        .and_then(|rows| {
            rows.iter().find_map(|row| {
                (row["agent_id"].as_i64() == Some(DEFAULT_AGENT_ID))
                    .then(|| row["session_id"].as_i64().filter(|id| *id > 0))
                    .flatten()
            })
        })
        .unwrap_or(0)
}

/// 每日活跃靠一次真实墨宝对话入账。先查当月活跃日期，未入账时发一条最小对话，
/// 并短暂回读；不会在已活跃时重复发消息，避免多余墨滴消耗。
fn ensure_daily_active(
    token: &str,
    app: i64,
    user: i64,
) -> (bool, String) {
    let now = sdk::now();
    let today = beijing_day_key(now);
    match active_on_day(token, app, user, &today) {
        Ok(true) => return (true, "每日活跃：今日已点亮".to_string()),
        Ok(false) => {}
        Err(error) => {
            return (
                false,
                format!("每日活跃查询失败：{}", error.message),
            );
        }
    }
    let Some((bot_id, bot_token, _)) = bot_of(token, user, app) else {
        return (false, "每日活跃未触发：没有可用机器人凭据".to_string());
    };
    let session_id = default_session_id(token, app, user, bot_id);
    let text = "你好，每日活跃打卡";
    let body = json!({
        "session_id": session_id,
        "options": { "thinking": 0, "networking": 1 },
        "message": {
            "text": text,
            "human_input_text": text,
            "files": [],
            "review_revision_scope": [],
            "corpus": []
        },
        "attachments": [],
        "agent_id": DEFAULT_AGENT_ID,
        "agent_clone_code": "",
        "agent_code": "AI_CLAW",
        "bot_id": bot_id,
        "bot_token": bot_token
    });
    let response = match gateway_signed(token, CHAT_SERVICE_PATH, &body, user, app) {
        Ok(value) => value,
        Err(error) => {
            return (
                false,
                format!("每日活跃对话发送失败：{}", error.message),
            );
        }
    };
    if gateway_code(&response) != 0 {
        return (
            false,
            format!(
                "每日活跃对话发送失败：{}",
                gateway_message(&response, "发起对话失败")
            ),
        );
    }
    // 活跃记录在对话请求受理后由上游异步入账；最多等待约 12 秒。
    for attempt in 0..8 {
        let wait = if attempt == 0 { 1_500 } else { 1_500 };
        let _ = sdk::sleep(wait);
        if matches!(active_on_day(token, app, user, &today), Ok(true)) {
            return (true, "每日活跃：对话已点亮".to_string());
        }
    }
    (
        false,
        "每日活跃：对话已发送，平台暂未回读到活跃记录".to_string(),
    )
}

/// 兑换连续活跃 7 / 14 / 28 天奖励；只在平台已把奖励置为可兑换（status=1）时调用。
fn redeem_active_rewards(token: &str, app: i64, user: i64) -> (i64, String) {
    let stat = match gateway_signed(
        token,
        "/activity/queryUserActiveStat",
        &json!({ "userId": user }),
        user,
        app,
    ) {
        Ok(value) if gateway_code(&value) == 0 => value,
        Ok(value) => {
            return (
                0,
                format!(
                    "活跃奖励查询失败：{}",
                    gateway_message(&value, "queryUserActiveStat 失败")
                ),
            );
        }
        Err(error) => return (0, format!("活跃奖励查询失败：{}", error.message)),
    };
    let data = &stat["data"];
    let active_days = data["userActiveStat"]["activeDays"].as_i64().unwrap_or(0);
    let stat_id = data["userActiveStat"]["id"]
        .as_i64()
        .or_else(|| data["userActiveReward"]["userActiveStatId"].as_i64())
        .unwrap_or(0);
    if stat_id <= 0 {
        return (0, "活跃奖励：没有当月活跃统计".to_string());
    }
    let rewards = match gateway_signed(
        token,
        "/activity/queryUserActiveRewardList",
        &json!({ "userActiveStatId": stat_id }),
        user,
        app,
    ) {
        Ok(value) if gateway_code(&value) == 0 => value,
        Ok(value) => {
            return (
                0,
                format!(
                    "活跃奖励查询失败：{}",
                    gateway_message(&value, "queryUserActiveRewardList 失败")
                ),
            );
        }
        Err(error) => return (0, format!("活跃奖励查询失败：{}", error.message)),
    };
    let mut redeemed = 0i64;
    let mut points = 0i64;
    if let Some(rows) = rewards["data"].as_array() {
        for reward in rows {
            if reward["status"].as_i64() != Some(1) {
                continue;
            }
            let Some(reward_id) = reward["id"].as_i64().filter(|id| *id > 0) else {
                continue;
            };
            match gateway_signed(
                token,
                "/activity/redeemUserActiveReward",
                &json!({ "userActiveStatId": stat_id, "userActiveRewardId": reward_id }),
                user,
                app,
            ) {
                Ok(value) if gateway_code(&value) == 0 => {
                    redeemed += 1;
                    points += value["data"]["ext"]["point"]
                        .as_i64()
                        .or_else(|| reward["ext"]["point"].as_i64())
                        .unwrap_or(0);
                }
                _ => {}
            }
        }
    }
    if redeemed > 0 {
        (
            redeemed,
            format!("活跃奖励：已兑换 {redeemed} 档，共 +{points} 墨滴"),
        )
    } else {
        (
            0,
            format!("活跃奖励：连续活跃 {active_days} 天，暂无可兑换档位"),
        )
    }
}

fn growth_status() -> Result<Value> {
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    let (app, user, _, _) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录墨宝"));
    }
    let response = gateway_signed(
        &token,
        TASK_LIST_PATH,
        &json!({ "userId": user, "appVersion": "0.5.13" }),
        user,
        app,
    )?;
    if gateway_code(&response) != 0 {
        return Ok(json!({
            "energy": Value::Null,
            "streak": Value::Null,
            "tasks": {
                "tasks": [],
                "error": gateway_message(&response, "查询墨宝成长任务失败")
            }
        }));
    }
    let source = response["data"].as_array();
    let mut rows = Vec::new();
    for (activity_id, fallback_title) in GROWTH_TASK_IDS {
        let matched = source.and_then(|tasks| {
            tasks.iter().find(|item| {
                let activity = &item["activity"];
                activity["activityId"].as_i64() == Some(*activity_id)
                    || activity["activityId"]
                        .as_str()
                        .and_then(|value| value.trim().parse::<i64>().ok())
                        == Some(*activity_id)
            })
        });
        let Some(item) = matched else {
            rows.push(json!({
                "code": format!("mobook-{activity_id}"),
                "title": fallback_title,
                "description": "任务列表暂未返回该任务",
                "status": "in_progress",
                "current": 0,
                "target": 1,
                "locked": false,
                "supported": true,
                "unforgeable": true
            }));
            continue;
        };
        let activity = &item["activity"];
        let task = &item["userTaskRecord"];
        let status_no = task["status"].as_i64().unwrap_or(0);
        let status = match status_no {
            2 => "completed",
            3 => "claimed",
            _ => "in_progress",
        };
        let ext = &task["ext"];
        let condition = &item["activityRule"]["condition"];
        let target = ext["totalCounts"]
            .as_i64()
            .or_else(|| condition["totalCounts"].as_i64())
            .filter(|value| *value > 0)
            .unwrap_or(1);
        let mut current = ext["finishCounts"].as_i64().unwrap_or(0);
        if status_no == 2 && current < target {
            current = target;
        }
        let title = activity["activityName"]
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(fallback_title);
        let description = activity["description"].as_str().unwrap_or("");
        rows.push(json!({
            "code": format!("mobook-{activity_id}"),
            "title": title,
            "description": description,
            "status": status,
            "current": current,
            "target": target,
            "locked": false,
            "supported": true,
            // 这些任务由用户在书灵墨宝里手动完成；插件只负责展示进度与领奖。
            "unforgeable": true
        }));
    }
    Ok(json!({
        "energy": Value::Null,
        "streak": Value::Null,
        "tasks": { "tasks": rows, "error": Value::Null }
    }))
}

fn growth_task(payload: &Value) -> Result<Value> {
    let requested = payload["code"].as_str().unwrap_or("").trim();
    let activity_id = requested
        .strip_prefix("mobook-")
        .unwrap_or(requested)
        .parse::<i64>()
        .ok();
    let Some(activity_id) = activity_id.filter(|id| {
        GROWTH_TASK_IDS.iter().any(|(known, _)| known == id)
    }) else {
        return Ok(json!({
            "code": requested,
            "outcome": "skipped",
            "message": "未知的墨宝成长任务"
        }));
    };
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    let (app, user, _, _) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录墨宝"));
    }
    let list = gateway_signed(
        &token,
        TASK_LIST_PATH,
        &json!({ "userId": user, "appVersion": "0.5.13" }),
        user,
        app,
    )?;
    if gateway_code(&list) != 0 {
        return Ok(json!({
            "code": requested,
            "outcome": "failed",
            "message": gateway_message(&list, "查询墨宝成长任务失败")
        }));
    }
    let task = list["data"].as_array().and_then(|rows| {
        rows.iter().find(|item| {
            item["activity"]["activityId"].as_i64() == Some(activity_id)
                || item["activity"]["activityId"]
                    .as_str()
                    .and_then(|value| value.trim().parse::<i64>().ok())
                    == Some(activity_id)
        })
    });
    let Some(item) = task else {
        return Ok(json!({
            "code": requested,
            "outcome": "skipped",
            "message": "任务已下线或不存在"
        }));
    };
    let task_record = &item["userTaskRecord"];
    let status = task_record["status"].as_i64().unwrap_or(0);
    let points = task_record["ext"]["point"].as_i64().unwrap_or(0);
    if status == 3 {
        return Ok(json!({
            "code": requested,
            "outcome": "already",
            "message": "奖励已领取",
            "credit": 0
        }));
    }
    if status != 2 {
        return Ok(json!({
            "code": requested,
            "outcome": "skipped",
            "message": "请先在书灵墨宝手动完成该任务，再点领取",
            "credit": 0
        }));
    }
    let task_id = task_record["id"].as_i64().unwrap_or(0);
    if task_id <= 0 {
        return Ok(json!({
            "code": requested,
            "outcome": "failed",
            "message": "任务记录缺少 userTaskId"
        }));
    }
    let earned = gateway_signed(
        &token,
        TASK_EARN_PATH,
        &json!({
            "userId": user,
            "userTaskId": task_id,
            "activityId": activity_id
        }),
        user,
        app,
    )?;
    if gateway_code(&earned) != 0 {
        return Ok(json!({
            "code": requested,
            "outcome": "failed",
            "message": gateway_message(&earned, "领取墨滴失败")
        }));
    }
    Ok(json!({
        "code": requested,
        "outcome": "done",
        "message": format!("已领取 {points} 墨滴"),
        "credit": points
    }))
}

fn fetch_task_list(token: &str, app: i64, user: i64) -> Result<Vec<Value>> {
    let response = gateway_signed(
        token,
        TASK_LIST_PATH,
        &json!({ "userId": user, "appVersion": "0.5.13" }),
        user,
        app,
    )?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(
            502,
            gateway_message(&response, "查询墨宝成长任务失败"),
        )
        .with_code("growth_query_failed"));
    }
    Ok(response["data"].as_array().cloned().unwrap_or_default())
}

fn task_item<'a>(items: &'a [Value], activity_id: i64) -> Option<&'a Value> {
    items.iter().find(|item| {
        let activity = &item["activity"];
        activity["activityId"].as_i64() == Some(activity_id)
            || activity["activityId"]
                .as_str()
                .and_then(|value| value.trim().parse::<i64>().ok())
                == Some(activity_id)
    })
}

fn onboarding_status() -> Result<Value> {
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    let (app, user, _, _) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录墨宝"));
    }
    let items = fetch_task_list(&token, app, user)?;
    let bot_ready = bot_of(&token, user, app)
        .is_some_and(|(_, _, status)| status == "ready");
    let mut tasks = Vec::new();
    let mut total = 0i64;
    let mut earned = 0i64;
    let mut unclaimed = 0i64;
    for (activity_id, fallback_title) in GROWTH_TASK_IDS {
        let item = task_item(&items, *activity_id);
        let activity = item.map(|value| &value["activity"]);
        let record = item.map(|value| &value["userTaskRecord"]);
        let status = record
            .and_then(|value| value["status"].as_i64())
            .unwrap_or(0);
        let ext = record.map(|value| &value["ext"]);
        let points = ext
            .and_then(|value| value["point"].as_i64())
            .or_else(|| item.and_then(|value| value["activityRule"]["benefit"]["point"].as_i64()))
            .unwrap_or(0);
        let title = activity
            .and_then(|value| value["activityName"].as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(*fallback_title);
        let done = status == 3;
        let claimable = status == 2;
        // 定时任务必须由 ready 机器人实际执行；账号只有 pending 机器人时标成
        // 暂不可领取，避免一键领取反复发无效请求。
        let blocked = growth_task_blocked(*activity_id, status, bot_ready);
        tasks.push(json!({
            "key": format!("mobook-{activity_id}"),
            "title": title,
            "group": "福利与任务",
            "points": points,
            "done": done,
            "claimable": claimable,
            "blocked": blocked,
            "message": activity
                .and_then(|value| value["description"].as_str())
                .unwrap_or("需在书灵墨宝手动完成后领取")
        }));
        total += points;
        if done {
            earned += points;
        }
        if claimable {
            unclaimed += 1;
        }
    }
    let settled = !tasks.is_empty()
        && tasks
            .iter()
            .all(|task| task["done"].as_bool() == Some(true));
    sync_onboarding_ledger(settled, &tasks, earned, total);
    Ok(json!({
        "tasks": tasks,
        "earned": earned,
        "total": total,
        "unclaimed": unclaimed,
        "settled": settled
    }))
}

fn sync_onboarding_ledger(settled: bool, tasks: &[Value], earned: i64, total: i64) {
    if !settled {
        let _ = sdk::host(
            "ledger.put",
            json!({ "kind": "onboarding", "value": Value::Null }),
        );
        return;
    }
    let previous = sdk::host("ledger.get", json!({ "kind": "onboarding" }))
        .unwrap_or(Value::Null);
    let at = previous["at"].as_i64().unwrap_or_else(sdk::now);
    let _ = sdk::host(
        "ledger.put",
        json!({
            "kind": "onboarding",
            "value": {
                "at": at,
                "tasks": tasks,
                "earned": earned,
                "total": total
            }
        }),
    );
}

fn growth_task_blocked(activity_id: i64, status: i64, bot_ready: bool) -> bool {
    activity_id == 19 && status < 2 && !bot_ready
}

fn onboarding_claim() -> Result<Value> {
    let record = sdk::account()?;
    let token = session_token(&record["secret"])?;
    let (app, user, _, _) = token_ids(&token);
    if user <= 0 {
        return Err(Error::http(401, "令牌里没有用户标识，请重新登录墨宝"));
    }
    let initial = fetch_task_list(&token, app, user)?;
    let bot_ready = bot_of(&token, user, app)
        .is_some_and(|(_, _, status)| status == "ready");
    let has_incomplete = GROWTH_TASK_IDS
        .iter()
        .any(|(id, _)| {
            let status = growth_actions::task_status(&initial, *id);
            status < 2 && !growth_task_blocked(*id, status, bot_ready)
        });
    if has_incomplete && account_points(&token, app, user) == Some(0) {
        let current = onboarding_status()?;
        return Ok(json!({
            "results": [],
            "claimed": 0,
            "failed": 0,
            "claimedPoints": 0,
            "message": "账户余额 0，无法完成任务",
            "tasks": current["tasks"],
            "earned": current["earned"],
            "total": current["total"],
            "unclaimed": current["unclaimed"],
            "settled": current["settled"]
        }));
    }
    let mut warnings = growth_actions::complete_pending(&token, app, user, &initial);
    let items = growth_actions::wait_until_completed(&token, app, user);
    if bot_ready && growth_actions::task_status(&items, 19) < 2 {
        if let Some((id, _, status)) = bot_of(&token, user, app) {
            warnings.push(format!("定时任务使用机器人 {id}（{status}）"));
        }
    }
    let mut results = Vec::new();
    let mut claimed = 0i64;
    let mut failed = 0i64;
    let mut claimed_points = 0i64;
    for (activity_id, _) in GROWTH_TASK_IDS {
        let Some(item) = task_item(&items, *activity_id) else {
            continue;
        };
        let task = &item["userTaskRecord"];
        if task["status"].as_i64() != Some(2) {
            continue;
        }
        let task_id = task["id"].as_i64().unwrap_or(0);
        let points = task["ext"]["point"].as_i64().unwrap_or(0);
        let key = format!("mobook-{activity_id}");
        if task_id <= 0 {
            failed += 1;
            results.push(json!({ "key": key, "ok": false, "error": "缺少 userTaskId" }));
            continue;
        }
        match gateway_signed(
            &token,
            TASK_EARN_PATH,
            &json!({
                "userId": user,
                "userTaskId": task_id,
                "activityId": activity_id
            }),
            user,
            app,
        ) {
            Ok(value) if gateway_code(&value) == 0 => {
                claimed += 1;
                claimed_points += points;
                results.push(json!({ "key": key, "ok": true, "points": points }));
            }
            Ok(value) => {
                failed += 1;
                results.push(json!({
                    "key": key,
                    "ok": false,
                    "error": gateway_message(&value, "领取墨滴失败")
                }));
            }
            Err(error) => {
                failed += 1;
                results.push(json!({ "key": key, "ok": false, "error": error.message }));
            }
        }
    }
    let refreshed = onboarding_status()?;
    let mut message = if claimed > 0 {
        format!("已领取 {claimed} 项，共 {claimed_points} 墨滴")
    } else if failed > 0 {
        format!("领取失败 {failed} 项")
    } else {
        "暂无可领取的成长任务；请先手动完成并刷新进度".to_string()
    };
    let unfinished: Vec<String> = GROWTH_TASK_IDS
        .iter()
        .filter_map(|(id, title)| {
            let state = growth_actions::task_status(&items, *id);
            (state < 2 && !growth_task_blocked(*id, state, bot_ready))
                .then(|| format!("{title}(状态{state})"))
        })
        .collect();
    if !unfinished.is_empty() {
        message = format!("{message}；仍未完成：{}", unfinished.join("、"));
    }
    let mut final_message = message;
    if !warnings.is_empty() {
        final_message = format!("{final_message}；{}", warnings.join("；"));
    }
    Ok(json!({
        "results": results,
        "claimed": claimed,
        "failed": failed,
        "claimedPoints": claimed_points,
        "message": final_message,
        "tasks": refreshed["tasks"],
        "earned": refreshed["earned"],
        "total": refreshed["total"],
        "unclaimed": refreshed["unclaimed"],
        "settled": refreshed["settled"]
    }))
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
            "streak": null,
            "dailyActive": false,
            "activeMessage": ""
        }));
    }
    let (days_before, points_before) = checkin_stat(&before);
    let after = gateway_post(
        &token,
        CHECKIN_CLAIM_PATH,
        &query,
        &json!({ "userId": user, "activityId": activity_id }),
    )?;
    let (outcome, base_message, credit, streak) = if gateway_code(&after) != 0 {
        let message = gateway_message(&after, "领取失败");
        if message.contains("已领") || message.contains("重复") || message.contains("签到过") {
            ("done", message, None, Some(days_before))
        } else {
            ("failed", message, None, None)
        }
    } else {
        let (days_after, points_after) = checkin_stat(&after);
        let gained = points_after.saturating_sub(points_before);
        if gained > 0 || days_after > days_before {
            (
                "claimed",
                format!("已领 {gained} 墨滴，累计 {days_after} 天 / {points_after} 墨滴"),
                Some(format!("+{gained} 墨滴")),
                Some(days_after),
            )
        } else {
            (
                "done",
                format!("今日已领，累计 {days_after} 天 / {points_after} 墨滴"),
                None,
                Some(days_after),
            )
        }
    };
    // 先把签到墨滴领到手，再发每日活跃对话；0 墨滴账号否则连对话入账都跑不动。
    let (active_done, active_message) = if outcome == "failed" {
        (false, String::new())
    } else {
        ensure_daily_active(&token, app, user)
    };
    let (active_rewards, active_rewards_message) = if outcome == "failed" {
        (0, String::new())
    } else {
        redeem_active_rewards(&token, app, user)
    };
    let mut message = base_message;
    if !active_message.is_empty() {
        message = format!("{message}；{active_message}");
    }
    if !active_rewards_message.is_empty() {
        message = format!("{message}；{active_rewards_message}");
    }
    Ok(json!({
        "outcome": outcome,
        "message": message,
        "credit": credit,
        "streak": streak,
        "dailyActive": active_done,
        "activeMessage": active_message,
        "activeRewards": active_rewards,
        "activeRewardMessage": active_rewards_message
    }))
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
            Some((_bot_id, found, _status)) if !found.is_empty() => {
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
    let uid = secret["uid"]
        .as_i64()
        .or_else(|| {
            secret["uid"]
                .as_str()
                .and_then(|value| value.trim().parse::<i64>().ok())
        })
        .or_else(|| {
            let id = user_id_of(secret);
            (id > 0).then_some(id)
        })
        .or_else(|| {
            let id = token_ids(&key).1;
            (id > 0).then_some(id)
        });
    if let Some(uid) = uid.filter(|uid| *uid > 0) {
        let digest = Sha256::digest(format!("mobook-uid:{uid}").as_bytes());
        return Ok(format!("mobook-claw-{}", &format!("{:x}", digest)[..16]));
    }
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
            "claims": true,
            "web_login": false,
            "sse_model_rewrite": false,
            "sse_strip_newline_chunks": false,
            "anonymous_default_session": false,
            "system_proxy_when_unset": false,
            "refresh_uses_account": true,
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
            "description": "墨宝每日签到；未活跃时自动发一条墨宝对话点亮每日活跃，再领取签到墨滴",
            "modes": ["checkin"],
            "daily": true,
            "onboarding": true
        },
        "default_models": fallback_models(),
        "settings_schema": settings_schema()
    });
    sdk::error_rules::attach(meta, Vec::new(), Vec::new())
}

/// 从导入内容里挖出设备凭据：客户端自己的 `mobook.json` 把它放在 `account.botToken`。
fn bot_token_of(value: &Value) -> String {
    for path in [&value["botToken"], &value["bot_token"], &value["account"]["botToken"], &value["account"]["bot_token"]] {
        if let Some(raw) = path.as_str() {
            let raw = raw.trim();
            if raw.starts_with("btk_") {
                return raw.to_string();
            }
        }
    }
    String::new()
}

/// 从导入内容里挖出 userId：客户端的 `mobook.json` 放在 `account.userId`。
fn user_id_of(value: &Value) -> i64 {
    for path in [&value["userId"], &value["uid"], &value["account"]["userId"], &value["account"]["uid"]] {
        if let Some(id) = path.as_i64().filter(|id| *id > 0) {
            return id;
        }
        if let Some(id) = path.as_str().and_then(|text| text.trim().parse::<i64>().ok()).filter(|id| *id > 0) {
            return id;
        }
    }
    0
}

/// 用设备凭据换一枚会话令牌，返回 `(令牌, 到期时刻毫秒)`。
fn exchange_bot_token(bot: &str, uid: i64) -> Result<(String, Option<i64>)> {
    let response = gateway_signed(
        "",
        TOKEN_EXCHANGE_PATH,
        &json!({ "botToken": bot }),
        uid,
        DESKTOP_APP_ID,
    )?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(502, gateway_message(&response, "换取令牌失败")).with_code("upstream_error"));
    }
    let token = response["data"]["token"].as_str().unwrap_or("").trim().to_string();
    if token.is_empty() {
        return Err(Error::http(502, "墨宝没有返回令牌").with_code("upstream_error"));
    }
    Ok((token.clone(), expires_at(&token)))
}

fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let payload = &source["payload"];
    let (raw_key, raw_base, bot, uid) = match source["kind"].as_str() {
        Some("manual") => (
            text(payload, KEY_FIELDS),
            text(payload, BASE_FIELDS),
            bot_token_of(payload),
            user_id_of(payload),
        ),
        Some("file_text") => {
            let content = source["content"].as_str().unwrap_or("").trim();
            if content.starts_with('{') {
                let parsed: Value = serde_json::from_str(content)
                    .map_err(|_| Error::http(400, "令牌 JSON 格式无效"))?;
                (
                    text(&parsed, KEY_FIELDS),
                    text(&parsed, BASE_FIELDS),
                    bot_token_of(&parsed),
                    user_id_of(&parsed),
                )
            } else {
                (content.to_string(), String::new(), String::new(), 0)
            }
        }
        _ => {
            return Err(Error::http(
                400,
                "请粘贴墨宝访问令牌，或导入客户端数据文件（mobook.json）",
            ))
        }
    };
    // 只给了设备凭据（客户端导出的 mobook.json）：拿 botToken 现场换一枚会话令牌。
    let (raw_key, from_file_bot) = if raw_key.trim().is_empty() && !bot.is_empty() {
        let (token, _expiry) = exchange_bot_token(&bot, uid)?;
        (token, true)
    } else {
        (raw_key, false)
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
        format!("墨宝 {}", tail(&key))
    } else {
        explicit
    };
    if name.chars().count() > 256 || name.chars().any(char::is_control) || name.contains(&key) {
        return Err(Error::http(400, "账号备注过长、含控制字符或完整令牌"));
    }
    let mut secret = json!({ "apiKey": key, "name": name, "baseUrl": base, "uid": uid });
    if !bot.is_empty() {
        secret["botToken"] = json!(bot);
    }
    if from_file_bot {
        secret["source"] = json!("mobook.json");
    }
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
                    { "key": "credentialJson", "type": "text", "label": "访问令牌 / 凭证文件内容", "secret": true },
                    { "key": "baseUrl", "type": "text", "label": "网关地址（留空用官方）", "secret": false, "optional": true }
                ],
                "instructions": labels[1]
            }
        ]
    })
}

/// 账号在设备列表里的第一台客户端：`(id, 凭据, 状态)`。
/// 只有 `ready` 才走得动会话通道；`pending` 的号发得出消息但服务端不产回复。
fn bot_of(token: &str, uid: i64, app: i64) -> Option<(i64, String, String)> {
    let listed = gateway_signed(token, BOT_LIST_PATH, &json!({ "userId": uid }), uid, app).ok()?;
    let rows = listed["data"].as_array().or_else(|| listed.as_array())?;
    // 多设备账号里可能先返回 pending 机器人；chat_service 用 pending 机器人
    // 能返回 code=0，但不会生成回复，也不会触发定时任务等工具动作。优先选择
    // 已就绪的机器人，只有完全没有 ready 记录时才回落到第一条有效记录。
    let row = rows
        .iter()
        .find(|row| {
            row["id"].as_i64().unwrap_or(0) > 0
                && (row["botStatus"].as_str() == Some("ready") || row["status"].as_i64() == Some(1))
        })
        .or_else(|| rows.iter().find(|row| row["id"].as_i64().unwrap_or(0) > 0))?;
    let id = row["id"].as_i64()?;
    let bot_token = row["token"].as_str().unwrap_or("").trim().to_string();
    let status = row["botStatus"].as_str().unwrap_or("").trim().to_string();
    Some((id, bot_token, status))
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
fn ensure_bot(secret: &Value, token: &str, uid: i64, app: i64) -> Option<(i64, String, String)> {
    if let Some(bot) = bot_of(token, uid, app) {
        return Some(bot);
    }
    if !apply_bot(secret, token, uid, app) {
        return None;
    }
    bot_of(token, uid, app)
}

fn forward(params: &Value) -> Result<()> {
    let record = sdk::account()?;
    let secret = &record["secret"];
    forward_gateway(params, secret)
}

/// OpenAI 兼容网关：账号的 dcg- 密钥 + `autoroute.mobook.me/v1/chat/completions`，
/// 这是墨宝给外部程序用的正规接口，字节透传、真流式。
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
    reasoning_replay::restore_reasoning(&mut payload);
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
    use upstream_error::InitialEvent;
    let mut thinking_fallback = false;
    let (mut response, prefetched) = 'request: loop {
        let mut attempt = http::open("POST", &url, headers.clone(), Some(&payload))?;
        if !(200..300).contains(&attempt.status) {
            let status = attempt.status;
            let bytes = attempt.bytes(1024 * 1024).unwrap_or_default();
            let raw_detail = String::from_utf8_lossy(&bytes).trim().to_string();
            let detail = upstream_error::specific_message_from_bytes(&bytes)
                .unwrap_or(raw_detail);
            if !thinking_fallback
                && reasoning_replay::is_missing_reasoning_error(status, &detail)
                && reasoning_replay::strip_thinking(&mut payload)
            {
                thinking_fallback = true;
                continue 'request;
            }
            let message = if detail.is_empty() {
                format!("墨宝上游返回 {status}")
            } else {
                format!("墨宝上游返回 {status}：{}", detail.chars().take(400).collect::<String>())
            };
            return Err(Error::http(status, message).with_code("upstream_error"));
        }
        // 上游可能用 HTTP 200 的 SSE 首帧返回错误；先看到第一条正常数据再向客户端发 200。
        let mut initial = Vec::new();
        loop {
            let Some(chunk) = attempt.read()? else {
                return Err(Error::http(502, "墨宝上游返回空流").with_code("upstream_error"));
            };
            initial.extend_from_slice(&chunk);
            match upstream_error::initial_sse_event(&initial) {
                InitialEvent::NeedMore => continue,
                InitialEvent::Data => break,
                InitialEvent::Error(value) => {
                    let detail = upstream_error::specific_message(&value)
                        .unwrap_or_else(|| value.get("error").map(|error| error.to_string()).unwrap_or_else(|| value.to_string()));
                    if !thinking_fallback
                        && reasoning_replay::is_missing_reasoning_message(&detail)
                        && reasoning_replay::strip_thinking(&mut payload)
                    {
                        thinking_fallback = true;
                        continue 'request;
                    }
                    return Err(Error::http(
                        502,
                        format!("墨宝上游错误：{}", detail.chars().take(400).collect::<String>()),
                    ).with_code("upstream_error"));
                }
            }
        }
        break (attempt, initial);
    };
    sdk::stream_head(200)?;
    let mut capture = reasoning_replay::StreamCapture::new();
    let mut patcher = upstream_error::ErrorTextPatcher::new();
    capture.feed(&prefetched);
    capture.commit();
    if let Some(forward) = patcher.push(&prefetched) {
        sdk::stream_bytes(&forward)?;
    }
    while let Some(chunk) = response.read()? {
        capture.feed(&chunk);
        capture.commit();
        if let Some(forward) = patcher.push(&chunk) {
            sdk::stream_bytes(&forward)?;
        }
    }
    if let Some(forward) = patcher.finish() {
        sdk::stream_bytes(&forward)?;
    }
    capture.finish();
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
                // 上游用 -1 表示这批已经失效（用完或已到期），不再计入。
                if status == -1 {
                    continue;
                }
                let point = row["pointAmount"].as_i64().unwrap_or(0);
                if point <= 0 {
                    continue;
                }
                let expiry = row["batchPointExpiryDate"].as_i64().unwrap_or(0);
                let expire_at = expiry.saturating_mul(1000);
                // 已过期的批次不再计入，免得把作废的额度算进总量。
                if expire_at > 0 && expire_at <= now {
                    continue;
                }
                batches.push(json!({
                    "name": row["desc"],
                    "grant": point,
                    "expireAt": expire_at
                }));
            }
        }
    }
    // 上游只给每批「发了多少」，不给「还剩多少」，所以拿余额反推：
    // 按到期时间从早到晚一层层扣，扣光的那批直接不列。实测墨宝先扣快到期的
    // （失效批次全是到期日更早的那几批）。
    batches.sort_by_key(|item| item["expireAt"].as_i64().unwrap_or(i64::MAX));
    let granted: i64 = batches
        .iter()
        .filter_map(|item| item["grant"].as_i64())
        .sum();
    let mut unspent = granted.saturating_sub(amount).max(0);
    let mut credits = Vec::new();
    for item in &batches {
        let grant = item["grant"].as_i64().unwrap_or(0);
        let remain = grant.saturating_sub(unspent).max(0);
        // 扣完这一批后已消耗量不能为负：否则下一批的 remain 会算成 grant + 多出来的量
        // （实测会显示「剩 10281 / 10000」）。
        unspent = unspent.saturating_sub(grant).max(0);
        if remain <= 0 {
            continue;
        }
        credits.push(json!({
            "name": item["name"],
            "remain": remain,
            "total": grant,
            "expireAt": item["expireAt"],
            // 宿主只把「积分」当成可累加的单位，写别的单位徽章就只剩份数。
            "unit": "积分"
        }));
    }
    let week = now.saturating_add(7 * 24 * 3600 * 1000);
    let mut soon_at = 0i64;
    let mut soon_amount = 0i64;
    for item in &credits {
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
        "credits": credits,
        "expiresAt": if soon_at > 0 { json!(soon_at) } else { Value::Null },
        "expiresAmount": if soon_amount > 0 { json!(soon_amount) } else { Value::Null },
        "raw": { "grantedTotal": granted, "used": granted.saturating_sub(amount),
            "order": "earliest-first" },
        "quotaSources": [{
            "id": "inkdrop",
            "provider": "mobook-claw",
            "label": "墨滴余额",
            "unit": "墨滴",
            "remaining": amount,
            "total": if granted > 0 { json!(granted) } else { Value::Null },
            "used": if granted > 0 { json!(granted.saturating_sub(amount)) } else { Value::Null },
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
        .map(|(_id, found, _status)| found)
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
        "admin.action" if params["action"] == "growth.status" => growth_status(),
        "admin.action" if params["action"] == "growth.task" => growth_task(&params["payload"]),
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
        "claim.status" => onboarding_status(),
        "claim" => onboarding_claim(),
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

#[cfg(test)]
mod growth_tests {
    use super::*;

    #[test]
    fn beijing_day_key_uses_utc_plus_eight() {
        assert_eq!(beijing_day_key(0), "1970-01-01");
        // 2024-01-01 00:00:00 UTC 在北京时间仍是 1 月 1 日。
        assert_eq!(beijing_day_key(1_704_067_200_000), "2024-01-01");
        // 北京时间 2024-01-01 00:00 前后跨日。
        assert_eq!(beijing_day_key(1_704_038_400_000), "2024-01-01");
        assert_eq!(beijing_day_key(1_704_038_399_000), "2023-12-31");
    }

    #[test]
    fn growth_task_whitelist_has_twelve_unique_ids() {
        assert_eq!(GROWTH_TASK_IDS.len(), 12);
        let mut ids: Vec<i64> = GROWTH_TASK_IDS.iter().map(|item| item.0).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 12);
        assert!(!ids.contains(&25));
        assert!(!ids.contains(&27));
    }

    #[test]
    fn classifier_reads_nested_balance_error() {
        let body = json!({
            "error": {
                "code": "AR_AUTH_REJECTED",
                "message": "Gateway reported a user or credential error",
                "details": {
                    "gateway_error_code": "1003",
                    "gateway_error_message": "1003-额度不足请充值",
                    "gateway_error_type": "INSUFFICIENT_BALANCE"
                }
            }
        });
        let classified = classify_upstream(502, &body);
        assert_eq!(classified["kind"], "quota_limited");
        assert_eq!(classified["upstream_code"], 1003);
        assert!(classified["message"].as_str().unwrap().contains("额度不足请充值"));
    }

    #[test]
    fn identity_stays_stable_when_token_changes() {
        let first = json!({ "apiKey": "token-a", "uid": 96737 });
        let second = json!({ "apiKey": "token-b", "uid": 96737 });
        let other = json!({ "apiKey": "token-c", "uid": 98251 });
        assert_eq!(identity(&first).unwrap(), identity(&second).unwrap());
        assert_ne!(identity(&first).unwrap(), identity(&other).unwrap());
    }
}
