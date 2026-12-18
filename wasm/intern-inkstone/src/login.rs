//! 登录：手机号验证码（OpenXLab SSO + 阿里云人机验证）与声明式凭据粘贴入口。
//! 手机号验证码登录成功后自动用 uaa-token 开通一把本插件的 API Key，一并保存。

use agent2api_wasm_sdk::{
    self as sdk, http, json,
    login::sms::{self, Config, CountryCode},
    state::{Scope, Snapshot},
    Error, Result, Value,
};

use crate::{account, api};

const STATE_KEY: &str = "intern-inkstone-sms";
const STATE_SCHEMA: u32 = 1;
const TTL_MS: i64 = 600_000;
const RESEND_SECONDS: u64 = 60;
const CODE_TTL_SECONDS: u64 = 300;
const CAPTCHA_TTL_MS: i64 = 180_000;
const MAX_ATTEMPTS: u64 = 5;
const SMS_METHOD_INDEX: u64 = 0;
const CREDENTIAL_METHOD_INDEX: u64 = 1;

pub fn methods(locale: &str) -> Value {
    let (
        sms_label,
        phone_label,
        phone_placeholder,
        api_label,
        api_instructions,
        field_label,
        placeholder,
    ) = match locale {
        "en" => (
            "Sign in with SMS code",
            "Phone number",
            "11-digit mainland China mobile number",
            "Paste uaa-token / account JSON",
            "Paste the InkStone web login token (browser cookie uaa-token on .openxlab.org.cn, starts with eyJ...) or an exported account JSON. A new phone number must first register at https://discovery.intern-ai.org.cn.",
            "uaa-token",
            "eyJ...",
        ),
        "zh-Hant" => (
            "手機簡訊驗證碼登入",
            "手機號碼",
            "11 位中國大陸手機號碼",
            "貼上 uaa-token / 帳號 JSON",
            "貼上書生·端硯的網頁登入令牌（瀏覽器 Cookie .openxlab.org.cn 裡的 uaa-token，eyJ 開頭）或匯出的帳號 JSON。",
            "uaa-token",
            "eyJ...",
        ),
        _ => (
            "手机号验证码登录",
            "手机号",
            "11 位中国大陆手机号",
            "粘贴 uaa-token / 账号 JSON",
            "粘贴书生·端砚的网页登录令牌（浏览器 Cookie .openxlab.org.cn 里的 uaa-token，eyJ 开头）或导出的账号 JSON。新手机号需先到 https://discovery.intern-ai.org.cn 注册。",
            "uaa-token",
            "eyJ...",
        ),
    };
    let sms_method = sms::method(
        SMS_METHOD_INDEX,
        sms_label,
        Config {
            phone_label: phone_label.into(),
            phone_placeholder: phone_placeholder.into(),
            country_codes: vec![CountryCode {
                value: "86".into(),
                label: "+86".into(),
            }],
            phone_min_length: 11,
            phone_max_length: 11,
            code_min_length: 6,
            code_max_length: 6,
            resend_after_seconds: RESEND_SECONDS,
            expires_after_seconds: CODE_TTL_SECONDS,
        },
    );
    json!({ "methods": [
        sms_method,
        {
            "methodIndex": CREDENTIAL_METHOD_INDEX,
            "type": "api",
            "label": api_label,
            "instructions": api_instructions,
            "prompts": [
                {
                    "key": "credentialText",
                    "type": "text",
                    "label": field_label,
                    "secret": true,
                    "placeholder": placeholder
                }
            ]
        }
    ] })
}

fn flow(params: &Value) -> Result<String> {
    params["flow"]
        .as_str()
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 256
                && !value.chars().any(char::is_control)
        })
        .map(String::from)
        .ok_or_else(|| {
            Error::http(400, "主程序未提供可信的书生·端砚登录流程")
                .with_code("login_flow_required")
        })
}

fn load() -> Result<Snapshot> {
    let state = sdk::state::get(Scope::Login, STATE_KEY, STATE_SCHEMA)?;
    if !state.compatible {
        return Err(Error::http(
            409,
            "书生·端砚登录状态版本已变化，请重新发起",
        ));
    }
    Ok(state)
}

fn write(previous: &Snapshot, value: Value) -> Result<()> {
    if !sdk::state::compare_exchange(
        Scope::Login,
        STATE_KEY,
        STATE_SCHEMA,
        previous.revision,
        value,
        TTL_MS,
    )? {
        return Err(Error::http(
            409,
            "书生·端砚登录状态已变化，未覆盖新的步骤",
        ));
    }
    Ok(())
}

fn save(previous: &Snapshot, value: Value) -> Result<()> {
    if previous.value["deadline"]
        .as_i64()
        .is_some_and(|at| at <= sdk::now())
    {
        let _ = sdk::state::compare_exchange(
            Scope::Login,
            STATE_KEY,
            STATE_SCHEMA,
            previous.revision,
            json!({ "phase": "cancelled" }),
            TTL_MS,
        );
        return Err(Error::http(
            409,
            "书生·端砚登录已过期，未保存迟到结果",
        ));
    }
    write(previous, value)
}

fn nonce() -> Result<String> {
    api::random_hex(16)
}

fn valid_phone(phone: &str) -> bool {
    phone.len() == 11
        && phone.starts_with('1')
        && phone.bytes().all(|byte| byte.is_ascii_digit())
}

fn ticket_matches(stored: &Value, provided: &Value) -> bool {
    let Some(stored) = stored.as_str().filter(|value| !value.is_empty()) else {
        return false;
    };
    provided.as_object().is_some_and(|object| object.len() == 1)
        && provided["id"].as_str() == Some(stored)
}

fn live(state: &Snapshot) -> Result<()> {
    if matches!(state.value["phase"].as_str(), Some("cancelled" | "done"))
        || state.value["deadline"]
            .as_i64()
            .is_none_or(|at| at <= sdk::now())
    {
        return Err(Error::http(
            409,
            "书生·端砚登录已结束或过期，请重新发起",
        ));
    }
    Ok(())
}

fn reserve(previous: &Snapshot, mut value: Value, phase: &str) -> Result<Snapshot> {
    let marker = nonce()?;
    value["phase"] = json!(phase);
    value["marker"] = json!(marker);
    save(previous, value)?;
    let reserved = load()?;
    if reserved.value["marker"].as_str() != Some(marker.as_str())
        || reserved.value["phase"].as_str() != Some(phase)
    {
        return Err(Error::http(
            409,
            "书生·端砚登录已取消或正在处理其他步骤",
        ));
    }
    Ok(reserved)
}

fn sso_headers() -> Value {
    json!({
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Origin": api::SSO_BASE,
        "Referer": format!("{}/login?clientId={}", api::SSO_BASE, api::SSO_CLIENT_ID),
    })
}

fn sso_send_sms(phone: &str, captcha_param: &str) -> Result<()> {
    let mut headers = sso_headers();
    headers["captchaVerifyParam"] = json!(captcha_param);
    headers["sceneId"] = json!(api::CAPTCHA_SCENE);
    headers["prefix"] = json!(api::CAPTCHA_PREFIX);
    let response = http::open_timeout(
        "POST",
        &format!("{}/gw/uaa-be/api/v1/login/getSmsCode", api::SSO_BASE),
        headers,
        Some(&json!({ "phone": phone })),
        20_000,
    )?;
    let status = response.status;
    let bytes = response.bytes(512 * 1024)?;
    let payload = api::json_of(&bytes);
    let ok = (200..300).contains(&status)
        && (payload["msgCode"].as_str() == Some("10000")
            || payload["success"].as_bool() == Some(true));
    if !ok {
        let message = api::message_of(&payload);
        let message = if message.is_empty() {
            format!("HTTP {status}")
        } else {
            message
        };
        return Err(Error::http(400, format!("发送短信验证码失败：{message}")));
    }
    Ok(())
}

fn extract_uaa_cookie(response: &http::Response) -> String {
    for value in response.header_values("set-cookie") {
        for part in value.split(';') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix("uaa-token=") {
                let token = rest.trim();
                if account::valid_uaa(token) {
                    return token.to_string();
                }
            }
        }
    }
    String::new()
}

fn token_from_payload(payload: &Value) -> String {
    for container in [payload, &payload["data"]] {
        for key in ["uaaToken", "uaa_token", "token"] {
            if let Some(text) = container.get(key).and_then(Value::as_str) {
                let token = text.trim();
                if account::valid_uaa(token) {
                    return token.to_string();
                }
            }
        }
    }
    String::new()
}

fn sso_login_by_phone(phone: &str, code: &str) -> Result<String> {
    let response = http::open_timeout(
        "POST",
        &format!("{}/gw/uaa-be/api/v1/login/byPhone", api::SSO_BASE),
        sso_headers(),
        Some(&json!({
            "phone": phone,
            "code": code,
            "autoLogin": true,
            "clientId": api::SSO_CLIENT_ID,
            "source": "",
        })),
        20_000,
    )?;
    let status = response.status;
    let from_cookie = extract_uaa_cookie(&response);
    let bytes = response.bytes(512 * 1024)?;
    let payload = api::json_of(&bytes);
    let ok = (200..300).contains(&status)
        && (payload["msgCode"].as_str() == Some("10000")
            || payload["success"].as_bool() == Some(true));
    if !ok {
        let message = api::message_of(&payload);
        let message = if message.is_empty() {
            format!("HTTP {status}")
        } else {
            message
        };
        return Err(Error::http(400, format!("验证码登录失败：{message}")));
    }
    let token = if !from_cookie.is_empty() {
        from_cookie
    } else {
        token_from_payload(&payload)
    };
    if token.is_empty() {
        return Err(Error::http(
            502,
            "端砚登录成功但未返回 uaa-token，请改用「粘贴凭据」导入",
        ));
    }
    Ok(token)
}

fn finalize_login(uaa: &str) -> Result<Value> {
    let who = api::validate_uaa(uaa)?;
    account::build_account(uaa, &who, "", "")
}

pub fn sms_send(params: &Value) -> Result<Value> {
    let _flow = flow(params)?;
    let request: sms::Request = serde_json::from_value(params["payload"].clone())
        .map_err(|_| Error::http(400, "书生·端砚短信登录输入格式异常"))?;
    if request.method_index != SMS_METHOD_INDEX || request.country_code != "86" {
        return Err(Error::http(
            400,
            "书生·端砚短信登录方式或区号不正确",
        ));
    }
    let phone = request.phone.trim();
    if !valid_phone(phone) {
        return Err(Error::http(400, "请输入 11 位中国大陆手机号"));
    }
    if !request.code.trim().is_empty() {
        return Err(Error::http(
            400,
            "发送短信时不能同时提交验证码",
        ));
    }
    // 未注册的手机号在 SSO 端根本收不到登录验证码，先查一次给出明确指引。
    match api::sso_phone_registered(phone) {
        Ok(false) => {
            return Err(Error::http(
                400,
                format!(
                    "手机号 {phone} 尚未注册书生·端砚账号。请先到 https://discovery.intern-ai.org.cn 用该手机号完成注册（注册后直接返回这里用短信验证码登录）"
                ),
            )
            .with_code("intern_inkstone_not_registered"))
        }
        Ok(true) => {}
        // 查询失败不阻断登录：交给后续真实发码结果判断。
        Err(_) => {}
    }
    let previous = load()?;
    let now = sdk::now();
    let previous_live = previous.value.is_object()
        && !matches!(
            previous.value["phase"].as_str(),
            Some("cancelled" | "done")
        )
        && previous.value["deadline"]
            .as_i64()
            .is_some_and(|at| at > now);
    let mut same_phone = false;
    if previous_live && previous.value["phone"].as_str() == Some(phone) {
        if matches!(
            previous.value["phase"].as_str(),
            Some("sending" | "verifying")
        ) {
            return Err(Error::http(
                409,
                "书生·端砚当前登录步骤正在处理",
            ));
        }
        if previous.value["retryAt"]
            .as_i64()
            .is_some_and(|at| at > now)
        {
            return Err(
                Error::http(429, "请等待短信重发倒计时结束").with_code("sms_resend_wait")
            );
        }
        same_phone = true;
    }
    let ready = same_phone
        && previous.value["phase"].as_str() == Some("captcha")
        && previous.value["captchaUntil"]
            .as_i64()
            .is_some_and(|at| at > now);
    if !ready {
        let ticket = nonce()?;
        let deadline = now.saturating_add(TTL_MS);
        let value = json!({
            "phase": "captcha",
            "phone": phone,
            "ticket": ticket,
            "deadline": deadline,
            "captchaUntil": now.saturating_add(CAPTCHA_TTL_MS),
        });
        write(&previous, value)?;
        return Ok(json!({
            "status": "captcha",
            "ticket": { "id": ticket },
            "challenge": {
                "type": "aliyun",
                "protocol": "v2",
                "prefix": api::CAPTCHA_PREFIX,
                "sceneId": api::CAPTCHA_SCENE,
                "region": api::CAPTCHA_REGION,
            },
        }));
    }
    if !ticket_matches(&previous.value["ticket"], &request.ticket) {
        return Err(Error::http(
            400,
            "书生·端砚短信挑战不属于当前登录流程",
        ));
    }
    let captcha = &request.captcha;
    let param = captcha["param"].as_str().unwrap_or("");
    if captcha["engine"].as_str() != Some("aliyun")
        || param.is_empty()
        || param.len() > 32 * 1024
        || param.chars().any(char::is_control)
    {
        return Err(Error::http(400, "请完成当前步骤的阿里云人机验证"));
    }
    let mut sending = previous.value.clone();
    sending["retryAt"] = json!(now.saturating_add(RESEND_SECONDS as i64 * 1000));
    let reserved = reserve(&previous, sending, "sending")?;
    if let Err(error) = sso_send_sms(phone, param) {
        // 一次性人机验证不重用；失败后回到未开始状态，用户可重新获取验证码。
        let _ = save(&reserved, json!({ "phase": "cancelled" }));
        return Err(error);
    }
    let ticket = nonce()?;
    let value = json!({
        "phase": "sent",
        "phone": phone,
        "ticket": ticket,
        "deadline": reserved.value["deadline"],
        "retryAt": now.saturating_add(RESEND_SECONDS as i64 * 1000),
        "expiresAt": sdk::now().saturating_add(CODE_TTL_SECONDS as i64 * 1000),
        "attempts": 0,
    });
    save(&reserved, value)?;
    Ok(json!({
        "status": "sent",
        "ticket": { "id": ticket },
        "retryAfterSeconds": RESEND_SECONDS,
        "expiresAfterSeconds": CODE_TTL_SECONDS,
    }))
}

pub fn sms_verify(params: &Value) -> Result<Value> {
    let _flow = flow(params)?;
    let request: sms::Request = serde_json::from_value(params["payload"].clone())
        .map_err(|_| Error::http(400, "书生·端砚短信登录输入格式异常"))?;
    if request.method_index != SMS_METHOD_INDEX || request.country_code != "86" {
        return Err(Error::http(
            400,
            "书生·端砚短信登录方式或区号不正确",
        ));
    }
    let phone = request.phone.trim();
    if !valid_phone(phone) {
        return Err(Error::http(400, "请输入 11 位中国大陆手机号"));
    }
    let code = request.code.trim();
    if code.len() != 6
        || !code.bytes().all(|byte| byte.is_ascii_digit())
        || !request.captcha.is_null()
    {
        return Err(Error::http(400, "请输入本次收到的 6 位数字验证码"));
    }
    let previous = load()?;
    live(&previous)?;
    if previous.value["phase"].as_str() != Some("sent")
        || previous.value["phone"].as_str() != Some(phone)
        || !ticket_matches(&previous.value["ticket"], &request.ticket)
        || previous.value["expiresAt"]
            .as_i64()
            .is_none_or(|at| at <= sdk::now())
    {
        return Err(Error::http(
            400,
            "短信未发送、已过期或与本次流程不符",
        ));
    }
    let attempts = previous.value["attempts"].as_u64().unwrap_or(0);
    if attempts >= MAX_ATTEMPTS {
        return Err(Error::http(429, "验证码尝试次数过多，请重新获取"));
    }
    let mut running = previous.value.clone();
    running["attempts"] = json!(attempts + 1);
    let reserved = reserve(&previous, running, "verifying")?;
    let token = match sso_login_by_phone(phone, code) {
        Ok(token) => token,
        Err(error) => {
            let mut retry = previous.value.clone();
            retry["attempts"] = json!(attempts + 1);
            let _ = save(&reserved, retry);
            return Err(error);
        }
    };
    match finalize_login(&token) {
        Ok(account) => {
            let _ = save(&reserved, json!({ "phase": "done" }));
            Ok(account)
        }
        Err(error) => {
            let _ = save(&reserved, json!({ "phase": "cancelled" }));
            Err(error)
        }
    }
}

pub fn cancel() -> Result<Value> {
    for _ in 0..3 {
        let previous = load()?;
        if sdk::state::compare_exchange(
            Scope::Login,
            STATE_KEY,
            STATE_SCHEMA,
            previous.revision,
            json!({ "phase": "cancelled" }),
            TTL_MS,
        )? {
            return Ok(Value::Null);
        }
    }
    Err(Error::http(
        409,
        "书生·端砚登录状态仍在变化，请稍后取消",
    ))
}
