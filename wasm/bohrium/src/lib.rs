//! 玻尔·科学空间（Bohrium / SciX）提供商插件。
//!
//! 已实测接口（Bearer sso-brmToken）：
//! - 对话 `POST https://www.bohrium.com/bohrapi/v1/sigma-search/api/v1/scix/llm/chat/completions?tag=shrimp-brain-v2`
//! - 模型 `GET  https://www.bohrium.com/bohrapi/v1/sigma-search/api/v1/scix/llm/models?tag=shrimp-brain-v2`
//! - 额度 `GET  https://www.bohrium.com/platform-gateway/v1/benefits/quota/info`
//! - 临时码换票 `POST https://www.bohrium.com/platform-gateway/v1/account/exchange_temp_code`
//! - 每日任务 `GET https://club.bohrium.com/api/plaza/tasks`（Cookie `brmToken`）
//! - 领取任务 `POST https://club.bohrium.com/api/plaza/tasks/claim`
//!
//! 登录：网页登录（网关内嵌窗口打开公网壳页 → iframe 里的平台登录页 postMessage 给壳页
//! token → 壳页跳 `/done?token=…&state=<flow>` → 网关回调 `login.callback` → 完成账号添加）
//! 或导入凭证文件。

use agent2api_wasm_sdk::{
    self as sdk, json, Error, Result, Value,
};
use base64::Engine as _;
use sha2::{Digest, Sha256};

pub const PROVIDER_ID: &str = "bohrium";

const BASE: &str = "https://www.bohrium.com";
const CLUB: &str = "https://club.bohrium.com";
const CHAT_PATH: &str =
    "/bohrapi/v1/sigma-search/api/v1/scix/llm/chat/completions?tag=shrimp-brain-v2";
const MODELS_PATH: &str = "/bohrapi/v1/sigma-search/api/v1/scix/llm/models?tag=shrimp-brain-v2";
const IMAGES_PATH: &str = "/bohrapi/v1/sigma-search/api/v1/scix/llm/images/generations";
const QUOTA_PATH: &str = "/platform-gateway/v1/benefits/quota/info";
const MEMBERSHIP_PATH: &str = "/platform-gateway/v1/membership/info";
const REFRESH_PATH: &str = "/platform-gateway/v1/account/refresh_token";
const BILLING_PREFLIGHT_PATH: &str = "/bohrapi/v1/sigma-search/api/v1/scix/llm/billing/preflight";
const BILLING_FINISH_PATH: &str = "/bohrapi/v1/sigma-search/api/v1/scix/llm/rounds/finish";
/// 玻尔 App 后端（任务事件上报走这里：`POST /api/v1/query-events`）。
const SB_CLOUD: &str = "https://sb-cloud.dp.tech";
const QUERY_EVENTS_PATH: &str = "/api/v1/query-events";
/// 每日任务 key（与 `/api/plaza/tasks` 返回的 taskKey 一致）。
const DAILY_TASK_KEYS: [&str; 5] = [
    "bohrium_science_space_web",
    "bohrium_science_space_client",
    "bohrium_literature_reading",
    "bohrium_academic_writing",
    "bohrium_science_space_app",
];
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0";
const INTEGRAL_PAGE_PATH: &str = "/bohrapi/v1/account/user/integral_page";
const TASKS_PATH: &str = "/api/plaza/tasks";
const CLAIM_PATH: &str = "/api/plaza/tasks/claim";

// ───────────────────────── 小工具 ─────────────────────────

fn decode_jwt(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let third = parts.next()?;
    if third.is_empty() || parts.next().is_some() {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn token_of(secret: &Value) -> Result<String> {
    let token = secret["token"].as_str().unwrap_or("").trim().to_string();
    if token.is_empty() {
        return Err(Error::http(401, "账号缺少玻尔令牌，请重新登录"));
    }
    Ok(token)
}

fn jwt_exp_ms(token: &str) -> i64 {
    decode_jwt(token)
        .and_then(|payload| payload["exp"].as_i64())
        .map(|exp| exp.saturating_mul(1000))
        .unwrap_or(0)
}

/// 凭证刷新：`POST /platform-gateway/v1/account/refresh_token`，把新令牌和新有效期写回账号 secret。
fn refresh_token() -> Result<String> {
    let record = sdk::account()?;
    let secret = record["secret"].clone();
    let token = token_of(&secret)?;
    let resp = sdk::http::open(
        "POST",
        &format!("{BASE}{REFRESH_PATH}"),
        api_headers(&token),
        Some(&json!({ "businessLine": "bohrium", "token": token })),
    )?;
    let status = resp.status;
    let value = resp.json().unwrap_or(Value::Null);
    if status != 200 || value["code"].as_i64() != Some(0) {
        return Err(Error::http(502, format!("刷新玻尔凭证失败（{status}）")).with_code("refresh_failed"));
    }
    let fresh = value["data"]["token"].as_str().unwrap_or("").trim().to_string();
    if fresh.is_empty() {
        return Err(Error::http(502, "玻尔没有返回新凭证"));
    }
    // 写回账号：新 token + 新 expiresAt（不写回的话网关显示的还是旧有效期）
    let exp = jwt_exp_ms(&fresh);
    let mut updated = secret.clone();
    updated["token"] = json!(fresh);
    if exp > 0 {
        updated["expiresAt"] = json!(exp);
    }
    let saved = sdk::host(
        "account.update",
        json!({ "expect": secret, "secret": updated, "public": view(&updated) }),
    )?;
    if saved["updated"] != true {
        return Err(Error::http(409, "账号在续期途中被改动，新凭据未写回"));
    }
    Ok(fresh)
}

/// 取当前可用令牌；快过期（<60s）时自动刷新一次。
fn ensure_token() -> Result<String> {
    let record = sdk::account()?;
    let token = token_of(&record["secret"])?;
    let exp = jwt_exp_ms(&token);
    if exp > 0 && exp <= sdk::now().saturating_add(60_000) {
        return refresh_token();
    }
    Ok(token)
}

/// 解析 "YYYY-MM-DD"（或带时间的 ISO）为毫秒时间戳；解析不了返回 0。
fn parse_date_ms(text: &str) -> i64 {
    let t = text.trim();
    if t.len() < 10 {
        return 0;
    }
    let num = |a: usize, b: usize| -> i64 {
        t.get(a..b).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)
    };
    let y = num(0, 4);
    let m = num(5, 7);
    let d = num(8, 10);
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return 0;
    }
    let (y2, m2) = if m <= 2 { (y - 1, m + 12) } else { (y, m) };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let doy = (153 * (m2 - 3) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days.saturating_mul(86_400_000)
}

fn date_ms(value: &Value) -> i64 {
    if let Some(n) = value.as_i64() {
        return if n > 100_000_000_000 { n } else { n.saturating_mul(1000) };
    }
    if let Some(s) = value.as_str() {
        return parse_date_ms(s);
    }
    0
}

fn api_headers(token: &str) -> Value {
    json!({
        "accept": "application/json",
        "content-type": "application/json",
        "authorization": format!("Bearer {token}"),
        "user-agent": UA,
        "origin": BASE,
        "referer": format!("{BASE}/")
    })
}

fn club_headers(token: &str) -> Value {
    json!({
        "accept": "application/json",
        "user-agent": UA,
        "origin": CLUB,
        "referer": format!("{CLUB}/"),
        "x-plaza-daily-task-gateway": "production",
        "cookie": format!("brmToken={token}")
    })
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == key && !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

// ───────────────────────── JWT / 凭证 ─────────────────────────

fn looks_like_jwt(text: &str) -> bool {
    let text = text.trim();
    text.len() > 40
        && text.matches('.').count() == 2
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn find_jwt_deep(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            let t = text.trim();
            if looks_like_jwt(t) {
                Some(t.to_string())
            } else {
                None
            }
        }
        Value::Array(items) => items.iter().find_map(find_jwt_deep),
        Value::Object(map) => {
            for key in ["token", "sso-brmToken", "brmToken", "accessToken", "credentialJson", "value"] {
                if let Some(text) = map.get(key).and_then(|v| v.as_str()) {
                    let t = text.trim();
                    if looks_like_jwt(t) {
                        return Some(t.to_string());
                    }
                }
            }
            map.values().find_map(find_jwt_deep)
        }
        _ => None,
    }
}

fn extract_token(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if looks_like_jwt(text) {
        return Some(text.to_string());
    }
    if text.starts_with('{') || text.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            if let Some(token) = find_jwt_deep(&parsed) {
                return Some(token);
            }
        }
    }
    // Cookie 串 / "sso-brmToken=eyJ...; ..." / 一行一个值
    for part in text.split(|c| c == ';' || c == '\n' || c == '\r') {
        let kv = part.trim();
        let candidate = match kv.split_once('=') {
            Some((_k, v)) => v.trim(),
            None => kv,
        };
        if looks_like_jwt(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

/// 默认备注：`玻尔 <手机号>`（account/info 拿不到手机号时退回 `玻尔 <userId>`）。
fn default_display_name(token: &str, user_id: i64) -> String {
    if let Ok(resp) = sdk::http::open(
        "GET",
        &format!("{BASE}/bohrapi/v1/account/info"),
        api_headers(token),
        None,
    ) {
        if resp.status == 200 {
            let value = resp.json().unwrap_or(Value::Null);
            let data = if value["data"].is_object() { &value["data"] } else { &value };
            let phone = data["phone"].as_str().unwrap_or("").trim();
            if !phone.is_empty() {
                return format!("玻尔 {phone}");
            }
            let email = data["email"].as_str().unwrap_or("").trim();
            if !email.is_empty() {
                return format!("玻尔 {email}");
            }
        }
    }
    format!("玻尔 {user_id}")
}

/// 由令牌构造账号记录：secret 里只存令牌 + 身份 + 每账号独立的桌面态设备号。
fn account_from_token(token: &str, name: Option<&str>) -> Result<Value> {
    let payload = decode_jwt(token).ok_or_else(|| Error::http(400, "玻尔令牌不是有效的 JWT"))?;
    let identity = &payload["identity"];
    let user_id = identity["userId"]
        .as_i64()
        .or_else(|| identity["bizUserId"].as_i64())
        .unwrap_or(0);
    if user_id <= 0 {
        return Err(Error::http(400, "玻尔令牌里没有用户标识"));
    }
    let org_id = identity["orgId"].as_i64().unwrap_or(0);
    let exp = payload["exp"].as_i64().unwrap_or(0);
    let expires_at = if exp > 0 { exp.saturating_mul(1000) } else { 0 };
    // 设备号：一号一个、互不相同；与桌面端 device-id 同格式（32 字节 → 64 位小写 hex）。
    let device_id = format!(
        "{:x}",
        Sha256::digest(format!("bohrium.scix.device.v1:{user_id}").as_bytes())
    );
    let display = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(100).collect::<String>())
        .unwrap_or_else(|| default_display_name(token, user_id));
    let secret = json!({
        "token": token,
        "userId": user_id,
        "orgId": org_id,
        "name": display,
        "deviceId": device_id,
        "expiresAt": expires_at
    });
    Ok(json!({
        "identity": user_id.to_string(),
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    }))
}

fn limit_text(text: String, max: usize) -> String {
    text.chars().take(max).collect()
}

fn view(secret: &Value) -> Value {
    let token = secret["token"].as_str().unwrap_or("");
    let tail: String = token
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let expires_at = secret["expiresAt"].as_i64().unwrap_or(0);
    let name = secret["name"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("玻尔 {}", secret["userId"].as_i64().unwrap_or(0)));
    json!({
        "name": name,
        "userId": secret["userId"].as_i64().unwrap_or(0),
        "orgId": secret["orgId"].as_i64().unwrap_or(0),
        "deviceId": secret["deviceId"],
        "tokenTail": tail,
        "hasToken": !token.is_empty(),
        "expiresAt": if expires_at > 0 { json!(expires_at) } else { Value::Null },
        "longLived": false
    })
}

fn identity_of(secret: &Value) -> Result<String> {
    let user_id = secret["userId"].as_i64().unwrap_or(0);
    if user_id <= 0 {
        return Err(Error::http(400, "玻尔账号缺少 userId"));
    }
    Ok(user_id.to_string())
}

fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let raw = match source["kind"].as_str() {
        Some("manual") => {
            let payload = &source["payload"];
            let inputs = payload.get("inputs").unwrap_or(payload);
            let mut found = String::new();
            for container in [inputs, payload] {
                for key in ["credentialJson", "token", "sso-brmToken", "brmToken"] {
                    if let Some(text) = container[key].as_str() {
                        if !text.trim().is_empty() {
                            found = text.to_string();
                            break;
                        }
                    }
                }
                if !found.is_empty() {
                    break;
                }
            }
            found
        }
        Some("file_text") => source["content"].as_str().unwrap_or("").to_string(),
        _ => return Err(Error::http(400, "请粘贴玻尔令牌，或选择凭证文件")),
    };
    let token = extract_token(&raw)
        .ok_or_else(|| Error::http(400, "内容里没有找到玻尔令牌（sso-brmToken）"))?;
    let name = params["name"].as_str();
    let account = account_from_token(&token, name)?;
    // claim_writing_reward: 上游已停止赠送，暂不调用。
    Ok(account)
}

// ───────────────────────── 登录（内嵌窗口 + 公网壳页回调） ─────────────────────────

fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn login_start(params: &Value) -> Result<Value> {
    let flow = params["flow"]
        .as_str()
        .map(str::trim)
        .filter(|flow| !flow.is_empty() && flow.len() <= 256)
        .ok_or_else(|| Error::http(400, "主程序未提供登录流程标识"))?;
    // 官方登录页 + 网关本机回调：redirect 指向 http://localhost:<port>/api/session/login/wasm-callback/<flow>?state=<flow>，
    // 并在 login_ui.loopbackTargets 里申报它（网关据此允许回跳并收下回调 URL）。
    let callback = params["callback_url_with_flow"]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::http(502, "主程序未提供本机回调地址"))?;
    let base = callback.replacen("://127.0.0.1", "://localhost", 1);
    let redirect = format!("{base}?state={}", url_encode(flow));
    // 0 = 国内（中文页：手机号/微信）；1 = 国际（英文页：Google/邮箱）
    let method_index = params["payload"]["methodIndex"].as_u64().unwrap_or(0);
    let lang = if method_index == 1 { "en-us" } else { "zh-cn" };
    let url = format!(
        "https://platform.bohrium.com/login?business=Bohrium&channel=scix-desktop&lang={lang}&hls=1&client_capabilities=edu_org_login%2Ccarsi_login&redirect={}",
        url_encode(&redirect)
    );
    Ok(json!({
        "flow": flow,
        "url": url,
        "poll_interval_ms": 0,
        "external_browser": false,
        "allowed_hosts": ["platform.bohrium.com"],
        "instructions": "在玻尔官网完成登录（支持手机号、邮箱、微信、机构 OA 与 CARSI）；成功后会自动添加账号。",
        "login_ui": {
            "browserMode": "choice",
            "manualCallback": true,
            "callbackInput": "url",
            "cookieCapture": null,
            "captureCallback": true,
            "loopbackTargets": [redirect]
        }
    }))
}

fn login_poll(_params: &Value) -> Result<Value> {
    Ok(sdk::login::pending(None))
}

fn settings_schema() -> Value {
    json!({
        "version": 1,
        "title": "玻尔·科学空间",
        "description": "上游已关闭旧兼容链路，文本对话统一按桌面客户端链路结算光子。",
        "fields": [
            {
                "key": "billingMode",
                "label": "计费模式",
                "type": "select",
                "default": "client",
                "description": "文本对话执行 preflight 与 rounds/finish，并实际扣除光子。",
                "options": [
                    { "value": "client", "label": "客户端计费（实际扣光子）" }
                ]
            }
        ]
    })
}

fn login_callback(params: &Value) -> Result<Value> {
    let flow = params["flow"].as_str().unwrap_or("").trim();
    let raw_url = params["url"].as_str().unwrap_or("");
    let state = query_param(raw_url, "state").unwrap_or_default();
    // 只有带了 state 才校验是不是当前流程（www.bohrium.com/done?token=… 不带 state）。
    if !state.is_empty() && !flow.is_empty() && state != flow {
        return Err(Error::http(400, "玻尔登录回调不属于当前流程"));
    }
    let raw_token = query_param(raw_url, "token")
        .or_else(|| query_param(raw_url, "brmToken"))
        .or_else(|| query_param(raw_url, "access_token"))
        .ok_or_else(|| {
            let seen: String = raw_url.chars().take(220).collect();
            Error::http(400, format!("玻尔登录回调里没有 token：{seen}"))
        })?;
    let token = extract_token(&raw_token).ok_or_else(|| {
        let seen: String = raw_token.chars().take(60).collect();
        let url_seen: String = raw_url.chars().take(400).collect();
        Error::http(400, format!("玻尔登录回调里的 token 无效：{seen} | URL：{url_seen}"))
    })?;
    let account = account_from_token(&token, None)?;
    // claim_writing_reward: 上游已停止赠送，暂不调用。
    Ok(sdk::login::done(account))
}

fn login_cancel(_params: &Value) -> Result<Value> {
    Ok(Value::Null)
}

// ───────────────────────── 模型 ─────────────────────────

/// 提取并格式化光子倍率（界面按 `x<数字>` 解析排序，走 `credits` 字段）。
fn usage_multiplier(row: &Value) -> Option<String> {
    let nested = &row["presentation"]["usageMultiplier"];
    let value = if nested.is_null() { &row["usageMultiplier"] } else { nested };
    if value.is_null() {
        return None;
    }
    let text = match value {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if text.is_empty() || text.len() > 32 {
        return None;
    }
    Some(format!("x{text} 光子"))
}

/// 向玻尔 `/llm/models` 实时拉取可见模型（剔除 hidden / presentation.visible=false）。
fn fetch_models(token: &str) -> Result<Vec<Value>> {
    let url = format!("{BASE}{MODELS_PATH}");
    let resp = sdk::http::open("GET", &url, api_headers(token), None)?;
    let status = resp.status;
    let body = resp.json().unwrap_or(Value::Null);
    if status != 200 {
        return Err(Error::http(502, format!("玻尔模型目录读取失败（{status}）")));
    }
    let mut out = Vec::new();
    if let Some(rows) = body["data"].as_array() {
        for row in rows {
            let id = row["id"].as_str().unwrap_or("").trim();
            if id.is_empty() || id.len() > 128 {
                continue;
            }
            if row["hidden"].as_bool() == Some(true) {
                continue;
            }
            if row["presentation"]["visible"].as_bool() == Some(false) {
                continue;
            }
            let name = row["name"].as_str().unwrap_or(id);
            let context = row["context_window"].as_i64().unwrap_or(0);
            let output = row["max_output_tokens"].as_i64().unwrap_or(0);
            let has_image = row["input"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v.as_str() == Some("image")));
            let has_reasoning = row["reasoning_efforts"]
                .as_array()
                .is_some_and(|list| !list.is_empty());
            let mut item = json!({ "id": id, "label": name, "name": name });
            if context > 0 {
                item["maxInputTokens"] = json!(context);
            }
            if output > 0 {
                item["maxOutputTokens"] = json!(output);
            }
            // dsflash-high 的目录仍写 input=text，但本通道实际支持图片输入。
            if has_image || id == "dsflash-high" {
                item["supportsImages"] = json!(true);
            }
            if has_reasoning {
                item["supportsReasoning"] = json!(true);
                item["reasoningLevels"] = row["reasoning_efforts"].clone();
            }
            // 内部 ID 无法稳定命中 models.dev；工具能力按本通道实测与确认结果补齐。
            if matches!(id, "dsflash-high" | "dspro-high" | "glm-5.3f") {
                item["supportsToolCall"] = json!(true);
            }
            if let Some(credits) = usage_multiplier(row) {
                item["credits"] = json!(credits);
            }
            out.push(item);
        }
    }
    out.extend(image_models());
    Ok(out)
}

/// 玻尔的图片生成模型（独立接口 /llm/images/generations，不在 /llm/models 列表里）。
fn image_models() -> Vec<Value> {
    vec![
        json!({
            "id": "gpt-image-2.5-flare", "name": "OpenAI: GPT Image 2.5 Flare", "label": "OpenAI: GPT Image 2.5 Flare",
            "kind": "image", "type": "image", "output_modalities": ["image"],
            "supportsImages": true, "catalogSource": "image_gen_reference"
        }),
        json!({
            "id": "gpt-image-2.5-sunburst", "name": "OpenAI: GPT Image 2.5 Sunburst", "label": "OpenAI: GPT Image 2.5 Sunburst",
            "kind": "image", "type": "image", "output_modalities": ["image"],
            "supportsImages": true, "catalogSource": "image_gen_reference"
        }),
    ]
}

fn with_image_models(mut models: Vec<Value>) -> Vec<Value> {
    for item in image_models() {
        if !models.iter().any(|m| m["id"] == item["id"]) {
            models.push(item);
        }
    }
    models
}

fn image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP".as_slice()) {
        Some("image/webp")
    } else {
        None
    }
}

/// 图片生成：转发到玻尔 `…/scix/llm/images/generations`，把 `b64_json` 封成宿主图片资源返回。
fn images_generate(params: &Value) -> Result<Value> {
    let record = sdk::account()?;
    let token = token_of(&record["secret"])?;
    let mut params_owned = params.clone();
    let body = sdk::take_body(&mut params_owned)
        .or_else(|| params_owned.get("body").cloned())
        .unwrap_or(Value::Null);
    let object = body
        .as_object()
        .ok_or_else(|| Error::http(400, "玻尔图片请求体必须是 JSON 对象"))?;
    let model = object
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if model.is_empty() {
        return Err(Error::http(400, "玻尔图片请求缺少模型名称"));
    }
    if !matches!(model, "gpt-image-2.5-flare" | "gpt-image-2.5-sunburst") {
        return Err(Error::http(400, "不支持的玻尔图片模型"));
    }
    let allowed = [
        "model", "prompt", "n", "size", "quality", "background",
        "output_format", "response_format", "output_compression", "style", "user",
    ];
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::http(400, format!("玻尔图片请求包含不支持的参数：{key}")));
    }
    // 玻尔不接受 response_format（带 b64_json 会 400），它本来就只回 b64_json → 去掉再转发
    let mut forward = body.clone();
    if let Some(map) = forward.as_object_mut() {
        map.remove("response_format");
    }
    // 图片接口也已切换为桌面态鉴权；缺少执行头会返回 400 execution context is required。
    let headers = DesktopBilling::new(&token, &forward)?.headers;
    let resp = sdk::http::open(
        "POST",
        &format!("{BASE}{IMAGES_PATH}"),
        headers,
        Some(&forward),
    )?;
    let status = resp.status;
    let payload = resp.json().unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        let detail = payload["error"]["msg"]
            .as_str()
            .or_else(|| payload["error"]["message"].as_str())
            .unwrap_or("")
            .to_string();
        let message = if detail.is_empty() {
            format!("玻尔图片生成失败（{status}）")
        } else {
            detail
        };
        return Err(Error::http(status, message));
    }
    let rows = payload["data"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return Err(Error::http(502, "玻尔没有返回图片"));
    }
    let mut data = Vec::new();
    for row in &rows {
        if let Some(encoded) = row["b64_json"].as_str().filter(|value| !value.is_empty()) {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| Error::http(502, "玻尔返回的图片不是有效 base64"))?;
            let mime = image_mime(&bytes).ok_or_else(|| Error::http(502, "玻尔返回的图片格式不支持"))?;
            let resource = sdk::images::Resource::create(mime)?;
            resource.append(&bytes)?;
            data.push(resource.image_result()?);
        } else if let Some(url) = row["url"].as_str().filter(|value| !value.is_empty()) {
            let resource = sdk::images::Resource::fetch_public(url)?;
            data.push(resource.image_result()?);
        }
    }
    if data.is_empty() {
        return Err(Error::http(502, "玻尔返回的图片条目没有可用内容"));
    }
    let mut out = json!({
        "created": payload["created"].as_i64().unwrap_or(sdk::now() / 1000),
        "data": data
    });
    if !payload["usage"].is_null() {
        out["usage"] = payload["usage"].clone();
    }
    Ok(out)
}

fn models_list() -> Result<Value> {
    let cached = sdk::catalog::cached()?;
    let cached_models = cached["models"].as_array().cloned().unwrap_or_default();
    // 缓存有且带倍率就直接用；否则现场向玻尔获取（不再用内置表兜底）。
    if !cached_models.is_empty() && cached_models.iter().any(|m| !m["credits"].is_null()) {
        return Ok(json!({ "models": with_image_models(cached_models), "meta": cached["meta"] }));
    }
    let fetched = sdk::account()
        .ok()
        .and_then(|record| token_of(&record["secret"]).ok())
        .map(|token| fetch_models(&token));
    match fetched {
        Some(Ok(out)) if !out.is_empty() => Ok(json!({
            "models": out,
            "meta": { "remote": true, "refreshed_at": sdk::now() }
        })),
        _ if !cached_models.is_empty() => Ok(json!({ "models": with_image_models(cached_models), "meta": cached["meta"] })),
        _ => Ok(json!({ "models": [], "meta": { "remote": false, "refreshed_at": 0 } })),
    }
}

fn models_refresh() -> Result<Value> {
    let record = sdk::account()?;
    let token = token_of(&record["secret"])?;
    match fetch_models(&token) {
        Ok(out) if !out.is_empty() => Ok(sdk::catalog::refreshed(out)),
        Ok(_) => Ok(json!({ "refreshed": false, "count": 0, "message": "玻尔模型目录为空" })),
        Err(error) => Ok(json!({ "refreshed": false, "count": 0, "message": error.message })),
    }
}

// ───────────────────────── 对话（SSE 字节透传） ─────────────────────────

fn request_question(body: &Value) -> String {
    if let Some(prompt) = body["prompt"].as_str() {
        return prompt.chars().take(512).collect();
    }
    let Some(message) = body["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .find(|message| message["role"].as_str() == Some("user"))
    else {
        return String::new();
    };
    let content = &message["content"];
    let text = if let Some(text) = content.as_str() {
        text.to_string()
    } else {
        content
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|part| part["text"].as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    text.chars().take(512).collect()
}

fn iso_timestamp(milliseconds: i64) -> String {
    let seconds = milliseconds.div_euclid(1000);
    let millis = milliseconds.rem_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let daytime = seconds.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = if shifted >= 0 { shifted } else { shifted - 146_096 }.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 { year += 1; }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        daytime / 3600,
        daytime % 3600 / 60,
        daytime % 60,
    )
}

struct DesktopBilling {
    root_run_id: String,
    session_id: String,
    call_id: String,
    headers: Value,
}

impl DesktopBilling {
    fn new(token: &str, body: &Value) -> Result<Self> {
        let root_run_id = random_uuid().ok_or_else(|| Error::new("无法生成计费运行标识"))?;
        let session_id = random_uuid().ok_or_else(|| Error::new("无法生成计费会话标识"))?;
        let call_id = random_uuid().ok_or_else(|| Error::new("无法生成计费调用标识"))?;
        let store_id = random_uuid().ok_or_else(|| Error::new("无法生成客户端存储标识"))?;
        let execution = json!({
            "version": 1,
            "storeId": store_id,
            "rootSessionId": session_id,
            "sessionId": session_id,
            "callId": call_id,
            "purpose": "agent",
            "scenario": "local_agent",
            "recoveryAttempt": 0,
            "rootRunId": root_run_id,
            "runId": root_run_id,
            "sessionCreatedAt": iso_timestamp(sdk::now()),
            "question": request_question(body),
        });
        let span_id = call_id.replace('-', "");
        let traceparent = format!("00-{}-{}-01", root_run_id.replace('-', ""), &span_id[..16]);
        let mut headers = api_headers(token);
        headers["x-scix-runtime"] = json!("client");
        headers["x-scix-execution"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(execution.to_string()));
        headers["traceparent"] = json!(traceparent);
        Ok(Self { root_run_id, session_id, call_id, headers })
    }

    fn preflight(&self, model: &str) -> Result<()> {
        let response = sdk::http::open(
            "POST",
            &format!("{BASE}{BILLING_PREFLIGHT_PATH}"),
            self.headers.clone(),
            Some(&json!({ "model": model })),
        )?;
        let status = response.status;
        // Response::json() 在非 2xx 时直接返回错误、不解析正文；这里先读原始字节自行解析，
        // 才能拿到上游错误体里的 message（例如 account is not active）。
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status != 200 || value["allowed"].as_bool() != Some(true) {
            let detail = value["error"]["message"].as_str()
                .or_else(|| value["error"]["msg"].as_str())
                .or_else(|| value["message"].as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let message = if detail.is_empty() {
                format!("玻尔桌面客户端计费预检未通过（{status}）")
            } else {
                format!("玻尔桌面客户端计费预检未通过（{status}）：{}", limit_text(detail, 300))
            };
            let error_status = if (400..600).contains(&status) { status } else { 403 };
            let mut error = Error::http(error_status, message).with_code("billing_preflight_rejected");
            error.upstream_code = value["error"]["code"].as_i64().or_else(|| value["code"].as_i64());
            return Err(error);
        }
        Ok(())
    }

    fn finish(&self, status: &str) -> Result<()> {
        let response = sdk::http::open(
            "POST",
            &format!("{BASE}{BILLING_FINISH_PATH}"),
            self.headers.clone(),
            Some(&json!({
                "failedCallId": if status == "completed" { Value::Null } else { json!(self.call_id) },
                "rootRunId": self.root_run_id,
                "sessionId": self.session_id,
                "status": status,
            })),
        )?;
        let http_status = response.status;
        let value = response.json().unwrap_or(Value::Null);
        if http_status != 200 || value["accepted"].as_bool() != Some(true) {
            return Err(Error::http(502, "玻尔桌面客户端计费结束未被接受").with_code("billing_finish_failed"));
        }
        Ok(())
    }
}

fn forward(params: &Value) -> Result<()> {
    let record = sdk::account()?;
    let token = token_of(&record["secret"])?;
    let body = &params["body"];
    if body.is_null() {
        return Err(Error::http(400, "缺少请求体"));
    }
    let model = body["model"].as_str().filter(|model| !model.is_empty())
        .ok_or_else(|| Error::http(400, "客户端计费模式缺少模型标识"))?;
    let billing = DesktopBilling::new(&token, body)?;
    billing.preflight(model)?;
    let url = format!("{BASE}{CHAT_PATH}");
    let mut headers = billing.headers.clone();
    headers["accept"] = json!("text/event-stream");
    let mut response = match sdk::http::open("POST", &url, headers, Some(body)) {
        Ok(response) => response,
        Err(error) => {
            let _ = billing.finish("failed");
            return Err(error);
        }
    };
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let detail = String::from_utf8_lossy(&bytes);
        let detail = detail.trim();
        let message = if detail.is_empty() {
            format!("玻尔上游返回 {status}")
        } else {
            format!("玻尔上游返回 {status}：{}", limit_text(detail.to_string(), 400))
        };
        let _ = billing.finish("failed");
        return Err(Error::http(status, message).with_code("upstream_error"));
    }
    let stream_result = (|| -> Result<()> {
        sdk::stream_head(200)?;
        while let Some(chunk) = response.read()? {
            sdk::stream_bytes(&chunk)?;
        }
        Ok(())
    })();
    let status = if stream_result.is_ok() { "completed" } else { "failed" };
    let finish_result = billing.finish(status);
    if stream_result.is_ok() {
        finish_result?;
    }
    stream_result
}

/// 上游错误分类：宿主 `ErrorClass` 是封闭枚举，只接受
/// `quota_limited` / `token_expired` / `content_blocked` / `fatal`。
fn classify_upstream(params: &Value) -> Value {
    let status = params["status"]
        .as_u64()
        .filter(|status| (400..600).contains(status))
        .unwrap_or(502) as u16;
    let body = match &params["body"] {
        Value::String(text) => serde_json::from_str::<Value>(text).unwrap_or(Value::Null),
        other => other.clone(),
    };
    let nested = body.get("error").filter(|value| value.is_object());
    let detail = nested
        .and_then(|error| error["message"].as_str().or_else(|| error["msg"].as_str()))
        .or_else(|| body["message"].as_str())
        .or_else(|| body["msg"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let upstream_code = nested
        .and_then(|error| error["code"].as_i64())
        .or_else(|| body["code"].as_i64())
        .or_else(|| body["upstreamCode"].as_i64());
    let lower = detail.to_lowercase();
    let message = if detail.is_empty() {
        format!("玻尔上游返回 {status}")
    } else {
        format!("玻尔上游返回 {status}：{}", limit_text(detail, 400))
    };
    if status == 401
        || lower.contains("unauthorized")
        || lower.contains("token expired")
        || lower.contains("invalid token")
        || lower.contains("login required")
    {
        return json!({ "kind": "token_expired", "message": message });
    }
    if status == 402
        || status == 429
        || lower.contains("rate limit")
        || lower.contains("too many requests")
        || lower.contains("quota")
        || lower.contains("account is not active")
        || lower.contains("account is disabled")
        || lower.contains("account is banned")
    {
        return json!({
            "kind": "quota_limited",
            "status": status,
            "message": message,
            "upstream_code": upstream_code,
            "reset_at": Value::Null
        });
    }
    if (status == 400 || status == 403)
        && (lower.contains("content") || lower.contains("safety") || lower.contains("policy"))
    {
        return json!({
            "kind": "content_blocked",
            "status": status,
            "message": message,
            "upstream_code": upstream_code
        });
    }
    json!({ "kind": "fatal", "status": status, "message": message, "upstream_code": upstream_code })
}

// ───────────────────────── 额度 ─────────────────────────

fn usage_query() -> Result<Value> {
    let record = sdk::account()?;
    let token = token_of(&record["secret"])?;

    // 余额 / 额度
    let resp =
        sdk::http::open("GET", &format!("{BASE}{QUOTA_PATH}"), api_headers(&token), None)?;
    let status = resp.status;
    let quota = resp.json().unwrap_or(Value::Null);
    if status != 200 || quota["code"].as_i64() != Some(0) {
        return Err(Error::http(502, "读取玻尔光子额度失败").with_code("usage_failed"));
    }
    let data = quota["data"].clone();
    let available = data["total"].as_i64().unwrap_or(0);
    let quota_total = data["quotaTotal"].as_i64().unwrap_or(0);
    let quota_available = data["quotaAvailable"].as_i64().unwrap_or(0);
    let extra_total = data["extraTotal"].as_i64().unwrap_or(0);

    // 积分包：领取明细里的发放条目（正数），按到期时间从最早到最迟排
    let mut packs: Vec<Value> = Vec::new();
    let page_body = json!({ "page": 1, "pageSize": 100, "productLine": "Bohrium" });
    if let Ok(r) = sdk::http::open(
        "POST",
        &format!("{BASE}{INTEGRAL_PAGE_PATH}"),
        api_headers(&token),
        Some(&page_body),
    ) {
        if r.status == 200 {
            let page = r.json().unwrap_or(Value::Null);
            if page["code"].as_i64() == Some(0) {
                if let Some(items) = page["data"]["items"].as_array() {
                    for item in items {
                        let amount = item["changeNum"].as_i64().unwrap_or(0);
                        if amount <= 0 {
                            continue;
                        }
                        let expire = date_ms(&item["expireAt"]);
                        let name = item["remark"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("光子");
                        packs.push(json!({
                            "name": name,
                            "grant": amount,
                            "expireAt": expire
                        }));
                    }
                }
            }
        }
    }
    packs.sort_by_key(|pack| pack["expireAt"].as_i64().unwrap_or(i64::MAX));
    let granted: i64 = packs.iter().filter_map(|pack| pack["grant"].as_i64()).sum();
    // 已消耗的先从最早到期的包里扣
    let mut consumed = granted.saturating_sub(available).max(0);
    let mut credits = Vec::new();
    for pack in &packs {
        let grant = pack["grant"].as_i64().unwrap_or(0);
        let used = consumed.min(grant);
        consumed -= used;
        let remain = grant - used;
        if remain <= 0 {
            continue;
        }
        credits.push(json!({
            "name": pack["name"],
            "remain": remain,
            "total": grant,
            "expireAt": if pack["expireAt"].as_i64().unwrap_or(0) > 0 { pack["expireAt"].clone() } else { Value::Null },
            "unit": "积分"
        }));
    }
    let now = sdk::now();
    let week = now.saturating_add(7 * 24 * 3600 * 1000);
    let mut soon_at = 0i64;
    let mut soon_amount = 0i64;
    for credit in &credits {
        if let Some(at) = credit["expireAt"].as_i64() {
            if at > now && at <= week {
                soon_amount = soon_amount.saturating_add(credit["remain"].as_i64().unwrap_or(0));
                if soon_at == 0 || at < soon_at {
                    soon_at = at;
                }
            }
        }
    }
    let mut membership = Value::Null;
    if let Ok(m) =
        sdk::http::open("GET", &format!("{BASE}{MEMBERSHIP_PATH}"), api_headers(&token), None)
    {
        if m.status == 200 {
            let parsed = m.json().unwrap_or(Value::Null);
            if parsed["code"].as_i64() == Some(0) {
                membership = json!({
                    "level": parsed["data"]["level"],
                    "expireDate": parsed["data"]["expireDate"],
                    "isFree": parsed["data"]["isFree"]
                });
            }
        }
    }
    Ok(json!({
        "available": available,
        "unit": "积分",
        "credits": credits,
        "expiresAt": if soon_at > 0 { json!(soon_at) } else { Value::Null },
        "expiresAmount": if soon_amount > 0 { json!(soon_amount) } else { Value::Null },
        "quotaSources": [{
            "id": "photon",
            "provider": PROVIDER_ID,
            "label": "光子余额",
            "unit": "积分",
            "remaining": available,
            "total": quota_total.saturating_add(extra_total),
            "used": granted.saturating_sub(available),
            "unlimited": false
        }],
        "membership": membership,
        "raw": {
            "quota": data,
            "quotaTotal": quota_total,
            "quotaAvailable": quota_available,
            "extraTotal": extra_total
        }
    }))
}

// ───────────────────────── 每日任务（签到） ─────────────────────────

fn plaza_tasks(token: &str) -> Result<Value> {
    let url = format!("{CLUB}{TASKS_PATH}");
    let resp = sdk::http::open("GET", &url, club_headers(token), None)?;
    let status = resp.status;
    let value = resp.json().unwrap_or(Value::Null);
    if status != 200 || value["code"].as_i64() != Some(0) {
        return Err(Error::http(502, "读取玻尔每日任务失败").with_code("checkin_query_failed"));
    }
    Ok(value["data"].clone())
}

fn random_uuid() -> Option<String> {
    let value = sdk::host("random.bytes", json!({ "length": 16 })).ok()?;
    let text = value.as_str()?;
    let mut bytes = base64::engine::general_purpose::STANDARD.decode(text).ok()?;
    if bytes.len() != 16 {
        return None;
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        hex[0..4].join(""),
        hex[4..6].join(""),
        hex[6..8].join(""),
        hex[8..10].join(""),
        hex[10..16].join("")
    ))
}

/// 用玻尔 App 同款 `POST /api/v1/query-events` 上报任务事件（`task_key` = 任务 key），把当天任务标为已完成。
fn post_task_event(token: &str, user_id: i64, org_id: i64, task_key: &str) -> bool {
    let Some(query_id) = random_uuid() else { return false; };
    let now = sdk::now() / 1000;
    let body = json!({
        "userId": user_id,
        "orgId": org_id,
        "queryId": query_id,
        "queryTime": now,
        "eventKey": format!("{user_id}:{org_id}:{query_id}"),
        "task_key": task_key
    });
    let headers = json!({
        "accept": "application/json",
        "content-type": "application/json",
        "authorization": format!("Bearer {token}"),
        "user-agent": "Dart/3.11 (dart:io)",
        "x-user-id": user_id.to_string(),
        "x-org-id": org_id.to_string(),
        "cookie": format!("userId={user_id}"),
        "app-meta-channel": "ios",
        "app-meta-os": "ios",
        "app-meta-version": "2.9.1",
        "app-meta-buildnumber": "101",
        "app-meta-commit": "7cc9404",
        "app-meta-mode": "prod",
        "app-meta-device": "iPhone14,2/15.4.1",
        "app-meta-device-id": "060B5B10-604A-4AE8-A5C2-34D406315ED5"
    });
    match sdk::http::open(
        "POST",
        &format!("{SB_CLOUD}{QUERY_EVENTS_PATH}"),
        headers,
        Some(&body),
    ) {
        Ok(resp) => resp.status == 200,
        Err(_) => false,
    }
}

/* 2026-12-16：学术写作升级奖励已停止赠送，暂时保留实现供后续恢复。
fn claim_writing_reward(token: &str) -> bool {
    let path = format!("{BASE}/api/academic-writing/upgrade-reward");
    let headers = api_headers(token);
    if let Ok(resp) = sdk::http::open("GET", &path, headers.clone(), None) {
        if resp.status == 200 {
            let value = resp.json().unwrap_or(Value::Null);
            if value["received"].as_bool() == Some(true) {
                return false;
            }
        }
    }
    if let Ok(resp) = sdk::http::open("POST", &path, headers, None) {
        if resp.status == 200 {
            let value = resp.json().unwrap_or(Value::Null);
            return value["received"].as_bool() == Some(true);
        }
    }
    false
}
*/

/// 当前光子余额（`benefits/quota/info` 的 `total`，与 `/account/user/integral` 的 balance 一致）。
fn photon_balance(token: &str) -> Option<i64> {
    let resp = sdk::http::open("GET", &format!("{BASE}{QUOTA_PATH}"), api_headers(token), None).ok()?;
    if resp.status != 200 {
        return None;
    }
    let value = resp.json().ok()?;
    if value["code"].as_i64() != Some(0) {
        return None;
    }
    value["data"]["total"].as_i64()
}

/* 2026-12-16：多个有效账号的 /api/plaza/tasks 均返回空 list，每日任务已临时下线。
   保留完整实现，后续上游恢复时移除此块注释，并恢复下方 checkin 元数据与入口。
fn checkin_claim() -> Result<Value> {
    let record = sdk::account()?;
    let token = token_of(&record["secret"])?;
    let balance_before = photon_balance(&token);
    // claim_writing_reward: 上游已停止赠送，暂不调用。

    let before = plaza_tasks(&token)?;
    let list = before["list"].as_array().cloned().unwrap_or_default();
    let unclaimed: Vec<Value> = list
        .iter()
        .filter(|task| task["status"].as_i64() == Some(-1))
        .cloned()
        .collect();
    if !unclaimed.is_empty() {
        let mut headers = club_headers(&token);
        headers["content-type"] = json!("application/json");
        let resp = sdk::http::open(
            "POST",
            &format!("{CLUB}{CLAIM_PATH}"),
            headers,
            Some(&json!({ "publisher": "bohrium-user-community" })),
        )?;
        let status = resp.status;
        let value = resp.json().unwrap_or(Value::Null);
        if status != 200 || value["code"].as_i64() != Some(0) {
            let detail = value["error"]["msg"].as_str().unwrap_or("").to_string();
            let message = if detail.is_empty() {
                format!("领取玻尔每日任务失败（{status}）")
            } else {
                detail
            };
            return Ok(json!({ "outcome": "failed", "message": message, "credit": null, "streak": null }));
        }
    }

    // 用 App 同款上报接口把任务标成「已完成」
    let user_id = record["secret"]["userId"].as_i64().unwrap_or(0);
    let org_id = record["secret"]["orgId"].as_i64().unwrap_or(0);
    let mut keys: Vec<String> = list
        .iter()
        .filter_map(|task| task["taskKey"].as_str())
        .map(str::to_string)
        .collect();
    if keys.is_empty() {
        keys = DAILY_TASK_KEYS.iter().map(|s| s.to_string()).collect();
    }
    let mut reported = 0usize;
    for (i, key) in keys.iter().enumerate() {
        // 一条一条慢点报，避免连续打太快
        if i > 0 {
            let _ = sdk::sleep(300);
        }
        if post_task_event(&token, user_id, org_id, key) {
            reported += 1;
        }
    }

    // 服务端记账有延迟：没变 1 的任务继续补报 + 轮询，最多约 8 秒（10 轮 × 800ms）
    let mut after = plaza_tasks(&token).unwrap_or(Value::Null);
    for _ in 0..10 {
        let pending: Vec<String> = after["list"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter(|task| task["status"].as_i64() != Some(1))
                    .filter_map(|task| task["taskKey"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if pending.is_empty() {
            break;
        }
        for key in &pending {
            if post_task_event(&token, user_id, org_id, key) {
                reported += 1;
            }
        }
        let _ = sdk::sleep(800);
        after = plaza_tasks(&token).unwrap_or(Value::Null);
    }

    let mut reward = 0i64;
    let mut completed = 0i64;
    let mut left: Vec<String> = Vec::new();
    if let Some(rows) = after["list"].as_array() {
        for task in rows {
            match task["status"].as_i64() {
                Some(1) => {
                    completed += 1;
                    reward += task["rewardAmount"].as_i64().unwrap_or(0);
                }
                Some(_) => {
                    left.push(
                        task["titleZh"]
                            .as_str()
                            .or_else(|| task["taskKey"].as_str())
                            .unwrap_or("")
                            .to_string(),
                    );
                }
                None => {}
            }
        }
    }
    let total = after["list"]
        .as_array()
        .map(|rows| rows.len() as i64)
        .filter(|n| *n > 0)
        .unwrap_or(5);
    // 本次真实获得积分：签到前后余额差（含每日任务、学术写作等一次性奖励）
    let balance_after = photon_balance(&token);
    let gained = match (balance_before, balance_after) {
        (Some(b), Some(a)) if a >= b => a - b,
        _ => reward,
    };
    let message = if reported == 0 && completed == 0 {
        "玻尔每日任务上报失败，请稍后再试".to_string()
    } else if left.is_empty() {
        format!("已完成 {completed}/{total} 个玻尔每日任务，本次获得 {gained} 光子")
    } else {
        format!("已完成 {completed}/{total} 个任务（本次获得 {gained} 光子），未完成：{}", left.join("、"))
    };
    Ok(json!({
        "outcome": if completed > 0 { "claimed" } else { "done" },
        "message": message.clone(),
        "credit": if gained > 0 { json!(format!("+{gained} 光子")) } else { Value::Null },
        "streak": null,
        "details": {
            "dailyCheckin": {
                "at": sdk::now(),
                "completed": total > 0 && completed >= total,
                "completedCount": completed,
                "totalCount": total,
                "sourcesComplete": true,
                "message": message
            }
        }
    }))
}
*/

// ───────────────────────── 元数据与入口 ─────────────────────────

fn auth_methods() -> Value {
    json!({ "methods": [
        {
            "methodIndex": 0,
            "type": "oauth",
            "label": "网页登录（国内）",
            "instructions": "打开玻尔官网（中文）完成登录（支持手机号、微信等），成功后自动添加账号。",
            "browserMode": "choice",
            "embeddedOnly": false,
            "manualCallback": true,
            "callbackInput": "url",
            "prompts": []
        },
        {
            "methodIndex": 1,
            "type": "oauth",
            "label": "网页登录（国际）",
            "instructions": "打开玻尔官网英文页完成登录（支持 Google、邮箱等），成功后自动添加账号。",
            "browserMode": "choice",
            "embeddedOnly": false,
            "manualCallback": true,
            "callbackInput": "url",
            "prompts": []
        },
        {
            "methodIndex": 2,
            "type": "api",
            "label": "导入凭证",
            "instructions": "选择或粘贴玻尔的凭证文件（sso-brmToken / brmToken 的 JSON、.cookies 或纯文本令牌）。",
            "file": { "field": "credentialJson", "accept": ".json,.txt,.cookies", "maxBytes": 262144, "binary": false },
            "prompts": [
                { "key": "credentialJson", "type": "text", "label": "凭证文件内容 / sso-brmToken", "secret": true }
            ]
        }
    ] })
}

fn metadata() -> Value {
    json!({
        "id": PROVIDER_ID,
        "label": "玻尔·科学空间",
        "order": 220,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": true,
            "checkin": false,
            "claims": false,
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
            { "kind": "browser", "button": "网页登录（国内）", "hint": "打开玻尔官网中文页完成登录（支持手机号、微信等），成功后自动添加账号。" },
            { "kind": "browser", "button": "网页登录（国际）", "hint": "打开玻尔官网英文页完成登录（支持 Google、邮箱等），成功后自动添加账号。" },
            { "kind": "token", "label": "导入凭证", "placeholder": "粘贴 sso-brmToken 或凭证 JSON", "extra_fields": [] }
        ],
        "account_features": { "usage": true, "credit_detail": true, "credit_expiry": true, "identifier": ["userId"], "expiry": ["expiresAt"], "long_lived": false },
        "settings_schema": settings_schema(),
        "default_models": []
    })
}

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" if params["action"] == "auth.methods" => Ok(auth_methods()),
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        "account.normalize" => normalize(&params),
        "account.view" => Ok(view(&params["secret"])),
        "account.identity" => Ok(json!(identity_of(&params["secret"])?)),
        "token.ensure" => Ok(json!(ensure_token()?)),
        "token.refresh" => Ok(json!(refresh_token()?)),
        "token.expiring" => {
            let record = sdk::account()?;
            let token = token_of(&record["secret"])?;
            let exp = jwt_exp_ms(&token);
            let lead = sdk::expiring_lead(&params, 86_400_000);
            Ok(json!(exp > 0 && exp <= sdk::now().saturating_add(lead)))
        }
        "models.list" => models_list(),
        "models.refresh" => models_refresh(),
        "usage.query" => usage_query(),
        "checkin.claim" | "claim" => Err(Error::http(503, "玻尔每日任务已临时下线，签到功能已暂停").with_code("checkin_unavailable")),
        "claim.status" => Ok(json!({ "campaigns": [] })),
        "login.start" => login_start(&params),
        "login.poll" => login_poll(&params),
        "login.callback" => login_callback(&params),
        "login.cancel" => login_cancel(&params),
        "conversation" => {
            forward(&params)?;
            Ok(Value::Null)
        }
        "is_error_response" => Ok(json!(params["status"].as_u64().unwrap_or(502) >= 400)),
        "classify" => Ok(classify_upstream(&params)),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "保留上游思考参数" })),
        "images.capabilities" => Ok(json!({ "generation": true, "editing": false })),
        "images.generate" => images_generate(&params),
        _ => Err(Error::unsupported()),
    }
}

sdk::export_provider!(handle);
