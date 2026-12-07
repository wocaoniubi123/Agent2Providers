//! 手机号 + 短信验证码登录。
//!
//! 五步，全部对着上游实测过：
//!
//! 1. `GET {auth}/realms/krow/protocol/openid-connect/auth?...`
//!    拿登录页，同时种下 `AUTH_SESSION_ID` 那组 Cookie，并从 HTML 里抠出
//!    `<form id="kc-form-login" action="…/login-actions/authenticate?session_code=…">`。
//! 2. `POST {auth}/realms/krow/sms/send-code` —— 发码。
//! 3. `POST {auth}/realms/krow/sms/verify` —— **只校验验证码，不建立会话**。
//! 4. `POST <第 1 步抠出来的 form action>` —— 这一步才真的登录，回 302，
//!    授权码在 `Location` 里。必须带上第 1 步的 Cookie。
//! 5. `POST {auth}/realms/krow/protocol/openid-connect/token` —— PKCE 换票。
//!
//! 2→3→4 之间的 Cookie、PKCE verifier、表单地址全靠 `ticket` 带过去：
//! `ticket` 是插件与宿主之间的私有字段，界面上看不见，也不会被当成用户输入合并。

use crate::endpoints::{self, ORIGIN_AUTH};
use crate::network::{self, Body};
use agent2api_wasm_sdk::{self as sdk, json, login::sms, Error, Result, Value};
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

/// 登录页是给浏览器看的，带一个浏览器 UA 才回完整表单。
const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// 宿主 `random.bytes` 回的是标准 base64。
fn random(length: usize) -> Result<Vec<u8>> {
    let value = sdk::host("random.bytes", json!({ "length": length }))?;
    let bytes = STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|_| Error::new("宿主随机数据编码无效"))?;
    if bytes.len() != length {
        return Err(Error::new("宿主随机数据长度无效"));
    }
    Ok(bytes)
}

fn random_urlsafe(length: usize) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random(length)?))
}

fn random_hex(length: usize) -> Result<String> {
    Ok(random(length)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// 宿主用 `admin.action` 分发短信登录，参数在 `payload` 里；也兼容顶层直传。
fn input_of(params: &Value) -> &Value {
    if params["payload"].is_object() {
        &params["payload"]
    } else {
        params
    }
}

/// 只留数字。用户可能贴进 `+86 138 0013 8000` 这种带空格的写法。
pub fn digits(text: &str) -> String {
    text.chars()
        .filter(|ch| ch.is_ascii_digit())
        .collect::<String>()
}

/// 大陆手机号：11 位、以 1 开头、第二位 3~9。
pub fn cn_mobile(phone: &str) -> bool {
    phone.len() == 11
        && phone.starts_with('1')
        && phone.as_bytes()[1].is_ascii_digit()
        && (b'3'..=b'9').contains(&phone.as_bytes()[1])
}

/// 国家码，只留数字。界面默认 `86`。
fn country_of(input: &Value) -> String {
    let raw = input["countryCode"]
        .as_str()
        .or_else(|| input["country"].as_str())
        .unwrap_or("86");
    let digits = digits(raw);
    if digits.is_empty() {
        "86".to_string()
    } else {
        digits
    }
}

/// 从 Keycloak 页面里抠表单提交地址。
///
/// 登录页是 `id="kc-form-login"`，注册页是 `id="kc-register-form"`，
/// 两者的 action 都带一次性 `session_code`，只能现取，不能拼。
/// 模板在不同版本里属性顺序会变，所以先精确找 id，找不到再按路径关键字兜底。
fn form_action(html: &str, form_id: &str) -> String {
    for needle in [format!("id=\"{form_id}\""), format!("id='{form_id}'")] {
        if let Some(pos) = html.find(&needle) {
            let head = &html[html[..pos].rfind("<form").unwrap_or(0)..];
            let end = head.find('>').unwrap_or(head.len());
            if let Some(action) = attr_of(&head[..end], "action") {
                return action;
            }
        }
    }
    // 兜底：注册走 `login-actions/registration`，登录走 `login-actions/authenticate`。
    let marker = if form_id.contains("register") { "registration" } else { "authenticate" };
    let mut index = 0;
    while let Some(pos) = html[index..].find("<form") {
        let start = index + pos;
        let end = html[start..].find('>').map(|offset| start + offset).unwrap_or(html.len());
        let tag = &html[start..end];
        if let Some(action) = attr_of(tag, "action") {
            if action.contains(marker) {
                return action;
            }
        }
        index = end;
    }
    String::new()
}

/// 从一段标签里读属性值，单双引号都认。
fn attr_of(tag: &str, name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{name}={quote}");
        if let Some(pos) = tag.find(&needle) {
            let rest = &tag[pos + needle.len()..];
            if let Some(end) = rest.find(quote) {
                let value = rest[..end].trim();
                if !value.is_empty() {
                    return Some(value.replace("&amp;", "&"));
                }
            }
        }
    }
    None
}

/// 第 1+2 步：起授权会话、发短信。
pub fn send(params: &Value) -> Result<Value> {
    let input = input_of(params);
    let phone = digits(input["phone"].as_str().unwrap_or(""));
    if !cn_mobile(&phone) {
        return Err(Error::http(400, "手机号格式不对，要 11 位大陆手机号"));
    }
    let country = country_of(input);

    // PKCE：verifier 43~128 字符，客户端里那条 Rust 断言就是卡这个。
    let verifier = random_urlsafe(64)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_urlsafe(16)?;

    let mut authorize = format!(
        "{ORIGIN_AUTH}{}?response_type=code&client_id={}&state={}&code_challenge={}&code_challenge_method=S256&redirect_uri={}&scope={}",
        endpoints::authorize_path(),
        endpoints::CLIENT_ID,
        state,
        challenge,
        network::url_encode(endpoints::REDIRECT_URI),
        network::url_encode(endpoints::SCOPE),
    );
    // 设置里填了自己邀请码的，随授权请求一起带上：KroWork 的邀请码只在注册那一刻生效，
    // 手机号没注册过时上游会走注册流程，把码放在这里才有机会被认。
    // 上游不认这个参数也无害，不影响已有账号的正常登录。
    if let Some(code) = crate::invite_code() {
        authorize.push_str("&referral_code=");
        authorize.push_str(&network::url_encode(&code));
    }
    let page = network::page(
        "GET",
        &authorize,
        json!({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "User-Agent": BROWSER_UA,
        }),
        None,
    )?;
    if !(200..400).contains(&page.status) {
        return Err(Error::http(
            502,
            format!("KroWork 登录页打不开（HTTP {}）", page.status),
        ));
    }
    let action = form_action(&page.body, "kc-form-login");
    if action.is_empty() {
        return Err(Error::http(
            502,
            "KroWork 登录页里没找到登录表单，可能上游改版了",
        ));
    }
    let cookie = network::cookie_header(&page.cookies);

    let mut headers = json!({
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "User-Agent": BROWSER_UA,
        "Origin": ORIGIN_AUTH,
        "Referer": authorize,
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }
    let body = json!({
        "phoneNumber": phone,
        "countryCode": format!("+{country}"),
        "scene": "LOGIN",
    });
    let sent = network::page(
        "POST",
        &format!("{ORIGIN_AUTH}{}", endpoints::sms_send_path()),
        headers.clone(),
        Some(Body::Json(&body)),
    )?;
    let parsed: Value = serde_json::from_str(&sent.body).unwrap_or(Value::Null);
    if sent.status != 200 || parsed["success"] != true {
        let code = parsed["errorCode"].as_str().unwrap_or("");
        let message = parsed["message"].as_str().unwrap_or("");
        return Err(Error::http(400, sms_hint(code, message)));
    }

    // 发码这一步可能又种了新 Cookie（比如风控会话），并进 ticket 一起往下带。
    let mut cookies = page.cookies;
    for (name, value) in sent.cookies {
        match cookies.iter_mut().find(|(key, _)| *key == name) {
            Some(slot) => slot.1 = value,
            None => cookies.push((name, value)),
        }
    }
    let ticket = json!({
        "phone": phone,
        "country": country,
        "verifier": verifier,
        "state": state,
        "cookie": network::cookie_header(&cookies),
        "action": action,
    });
    Ok(sms::sent(ticket, 60, 600))
}

/// 上游的短信错误码翻译成人话。
///
/// 上游回的是 `{"success":false,"errorCode":"userNotFound","message":"User not found
/// with this phone number"}` —— 只读 `message` 会把英文原样丢给用户，看不懂。
/// `errorCode` 才是稳定的判据，`message` 只用来兜底。
fn sms_hint(code: &str, message: &str) -> String {
    match code {
        "userNotFound" => {
            "这个手机号还没注册。先去 https://krowork.com 注册一次（注册时填上邀请码），\
             回来再用这里登录"
                .to_string()
        }
        "smsTooFast" => "发送太频繁，等一分钟再试".to_string(),
        "invalidPhoneNumber" => "手机号格式不对，要 11 位大陆手机号".to_string(),
        "missingPhoneNumber" => "没填手机号".to_string(),
        _ => {
            let low = message.to_ascii_lowercase();
            if low.contains("not found") && (low.contains("phone") || low.contains("user")) {
                return "这个手机号还没注册。先去 https://krowork.com 注册一次再回来登录"
                    .to_string();
            }
            if (low.contains("too") && low.contains("fast")) || message.contains("频繁") {
                return "发送太频繁，等一分钟再试".to_string();
            }
            if message.trim().is_empty() {
                "发送验证码失败".to_string()
            } else {
                format!("发送验证码失败：{message}")
            }
        }
    }
}

/// 第 3+4+5 步：校验验证码、提交表单拿授权码、换票。
pub fn verify(params: &Value) -> Result<Value> {
    let input = input_of(params);
    let ticket = &input["ticket"];
    let verifier = ticket["verifier"].as_str().unwrap_or("").to_string();
    let action = ticket["action"].as_str().unwrap_or("").to_string();
    let cookie = ticket["cookie"].as_str().unwrap_or("").to_string();
    let state = ticket["state"].as_str().unwrap_or("").to_string();
    let country = ticket["country"].as_str().unwrap_or("86").to_string();
    let phone = digits(ticket["phone"].as_str().unwrap_or(""));
    // ticket 丢了就退回用户自己填的号码。
    let phone = if phone.is_empty() {
        digits(input["phone"].as_str().unwrap_or(""))
    } else {
        phone
    };
    if !cn_mobile(&phone) {
        return Err(Error::http(400, "手机号格式不对，要 11 位大陆手机号"));
    }
    if verifier.is_empty() || action.is_empty() {
        return Err(Error::http(400, "登录会话已过期，请重新获取验证码"));
    }
    let code = digits(input["code"].as_str().unwrap_or(""));
    if code.len() != 6 {
        return Err(Error::http(400, "验证码是 6 位数字"));
    }

    let mut headers = json!({
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "User-Agent": BROWSER_UA,
        "Origin": ORIGIN_AUTH,
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }

    // 3) 只校验验证码。这一步失败能给出明确原因，比直接提交表单好排查。
    let checked = network::page(
        "POST",
        &format!("{ORIGIN_AUTH}{}", endpoints::sms_verify_path()),
        headers.clone(),
        Some(Body::Json(&json!({
            "phoneNumber": phone,
            "countryCode": format!("+{country}"),
            "code": code,
            "scene": "LOGIN",
        }))),
    )?;
    let parsed: Value = serde_json::from_str(&checked.body).unwrap_or(Value::Null);
    if checked.status != 200 || parsed["success"] != true {
        let code = parsed["errorCode"].as_str().unwrap_or("");
        let message = parsed["message"].as_str().unwrap_or("");
        if code == "userNotFound" {
            return Err(Error::http(401, sms_hint(code, message)));
        }
        let reason = if message.trim().is_empty() {
            "验证码错误或已过期"
        } else {
            message
        };
        return Err(Error::http(401, format!("验证码没通过：{reason}")));
    }

    // 4) 真正建立会话。字段名与登录页自己的 JS 逐字一致。
    let submitted = network::page(
        "POST",
        &action,
        headers.clone(),
        Some(Body::Form(vec![
            ("phoneNumber", format!("+{country}{phone}")),
            ("smsCode", code.clone()),
            ("action", "smsLogin".to_string()),
        ])),
    )?;
    let mut location = submitted.location.clone();
    let mut auth_code = network::query_of(&location, "code");
    if auth_code.is_empty() && location.contains("required-action") {
        location = finish_required_action(ORIGIN_AUTH, &location, &cookie)?;
        auth_code = network::query_of(&location, "code");
    }
    if auth_code.is_empty() {
        // 有的部署验证失败也回 200 登录页，这里要靠「没拿到 code」判失败。
        return Err(Error::http(
            401,
            format!(
                "登录没拿到授权码，上游跳到了 {}",
                location.chars().take(200).collect::<String>()
            ),
        ));
    }
    let got_state = network::query_of(&location, "state");
    if !state.is_empty() && !got_state.is_empty() && got_state != state {
        return Err(Error::http(502, "登录回调的 state 与发起时不符，已中止"));
    }

    // 5) PKCE 换票。`offline_access` 保证 refresh_token 可续期。
    let (id_token, refresh_token, expires_at, user_id) = exchange_code(&auth_code, &verifier)?;
    let device_id = random_hex(32)?;
    let name = account_name(&phone, input["name"].as_str());
    let secret = json!({
        "idToken": id_token,
        "refreshToken": refresh_token,
        "expiresAt": expires_at,
        "userId": user_id,
        "deviceId": device_id,
        "endpoint": "",
        "name": name,
    });
    Ok(json!({
        "identity": crate::identity_of(&secret)?,
        "public": crate::view_of(&secret),
        "secret": secret,
        "desktop": false
    }))
}

/// 用授权码 + PKCE verifier 换票。
///
/// 返回 `(id_token, refresh_token, expires_at, user_id)`。登录和注册共用这一段 ——
/// 两条路最后都是同一个 `authorization_code` 流程，只有前面拿 code 的方式不同。
fn exchange_code(auth_code: &str, verifier: &str) -> Result<(String, String, i64, String)> {
    let exchanged = network::page(
        "POST",
        &format!("{ORIGIN_AUTH}{}", endpoints::token_path()),
        json!({
            "Accept": "application/json",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "User-Agent": BROWSER_UA,
        }),
        Some(Body::Form(vec![
            ("grant_type", "authorization_code".to_string()),
            ("client_id", endpoints::CLIENT_ID.to_string()),
            ("code", auth_code.to_string()),
            ("code_verifier", verifier.to_string()),
            ("redirect_uri", endpoints::REDIRECT_URI.to_string()),
        ])),
    )?;
    let token: Value = serde_json::from_str(&exchanged.body).unwrap_or(Value::Null);
    if exchanged.status != 200 {
        let reason = token["error_description"]
            .as_str()
            .or_else(|| token["error"].as_str())
            .unwrap_or("换票失败");
        return Err(Error::http(
            502,
            format!("换票失败（HTTP {}）：{reason}", exchanged.status),
        ));
    }
    let id_token = token["id_token"]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::http(502, "换票成功但没返回 ID 令牌"))?
        .to_string();
    let refresh_token = token["refresh_token"]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            Error::http(
                502,
                "换票成功但没有 refresh_token，账号无法续期；请确认账号已授权 offline_access",
            )
        })?
        .to_string();
    let expires_at = crate::jwt::expires_at(&id_token).unwrap_or_else(|| {
        let lifetime = token["expires_in"].as_i64().unwrap_or(1800);
        sdk::now().saturating_add(lifetime.saturating_mul(1000))
    });
    let user_id = crate::jwt::subject(&id_token);
    if user_id.is_empty() {
        return Err(Error::http(502, "ID 令牌里没有用户标识"));
    }
    Ok((id_token, refresh_token, expires_at, user_id))
}

/// 账号备注：默认「KroWork + 手机尾号」，用户给了就用用户的。
fn account_name(phone: &str, explicit: Option<&str>) -> String {
    if let Some(name) = explicit.map(str::trim).filter(|name| !name.is_empty()) {
        if name.chars().count() <= 256 && !name.chars().any(char::is_control) {
            return name.to_string();
        }
    }
    let tail = &phone[phone.len().saturating_sub(4)..];
    format!("KroWork {tail}")
}

/// 界面上的登录方式说明。
pub fn config() -> sms::Config {
    sms_config(600)
}

/// 注册用的声明。给的时间比登录长一点：注册在换票前面多一步表单提交。
pub fn register_config() -> sms::Config {
    sms_config(900)
}

fn sms_config(expires_after_seconds: u64) -> sms::Config {
    sms::Config {
        phone_label: "手机号".to_string(),
        phone_placeholder: "11 位大陆手机号".to_string(),
        country_codes: vec![sms::CountryCode {
            value: "86".to_string(),
            label: "中国大陆".to_string(),
        }],
        phone_min_length: 11,
        phone_max_length: 11,
        code_min_length: 6,
        code_max_length: 6,
        resend_after_seconds: 60,
        expires_after_seconds,
    }
}

// ---------------------------------------------------------------------------
// 注册
//
// 注册页和登录页是同一个 Keycloak 的两个视图，路径只差一截：
//   `/realms/krow/protocol/openid-connect/registrations`
// 表单字段（实测 2026-12-07，从页面 HTML 里抠出来的）：
//   email / countryCode / phoneNumber / smsCode / password / password-confirm
//   / invitationCode / referrer / marketingConsent
// 发码是同一个 `/realms/krow/sms/send-code`，只把 `scene` 从 LOGIN 换成 REGISTER。
// ---------------------------------------------------------------------------

/// 注册页地址。
fn registrations_path() -> String {
    format!("{}/registrations", endpoints::OIDC)
}

/// 注册邮箱的域名。表单要 `email` 必填，插件按手机号现拼一个出来。
const EMAIL_DOMAIN_KEY: &str = "registerEmailDomain";
const DEFAULT_EMAIL_DOMAIN: &str = "qq.com";

fn email_domain() -> String {
    let configured = sdk::settings::get(EMAIL_DOMAIN_KEY).ok();
    let raw = configured
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_start_matches('@')
        .to_string();
    if raw.is_empty() || raw.contains('/') || raw.contains('@') || raw.len() > 64 {
        DEFAULT_EMAIL_DOMAIN.to_string()
    } else {
        raw
    }
}

/// 20 位随机密码，**保证**大小写、数字、符号各至少一个。
///
/// 上游的密码规则是「大小写 + 符号 + 长度」，光靠随机字符池去撞很容易缺某一类，
/// 所以先按类别各放一个，剩下位置从全池随机取，最后整体洗一遍，位置不固定。
/// 字符池去掉 `l` `I` `1` `O` `0` 这些容易看错的，符号里不放 `&` 和引号。
fn random_password() -> Result<String> {
    const LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYMBOL: &[u8] = b"!@#$%^*_-";
    const ALL: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^*_-";
    const LEN: usize = 20;

    let picks = random(4)?;
    let mut out: Vec<u8> = Vec::with_capacity(LEN);
    out.push(LOWER[(picks[0] as usize) % LOWER.len()]);
    out.push(UPPER[(picks[1] as usize) % UPPER.len()]);
    out.push(DIGIT[(picks[2] as usize) % DIGIT.len()]);
    out.push(SYMBOL[(picks[3] as usize) % SYMBOL.len()]);
    let body = random(LEN - 4)?;
    for byte in body {
        out.push(ALL[(byte as usize) % ALL.len()]);
    }
    // Fisher-Yates 洗牌，避免「第 1 位必是小写」这种固定形状。
    let shuffle = random(LEN)?;
    for i in (1..out.len()).rev() {
        let j = (shuffle[i] as usize) % (i + 1);
        out.swap(i, j);
    }
    String::from_utf8(out).map_err(|_| Error::new("密码生成失败"))
}

/// 起一个注册会话并发送注册验证码。
pub fn register_send(params: &Value) -> Result<Value> {
    let input = input_of(params);
    let phone = digits(input["phone"].as_str().unwrap_or(""));
    if !cn_mobile(&phone) {
        return Err(Error::http(400, "手机号格式不对，要 11 位大陆手机号"));
    }
    let country = country_of(input);

    let verifier = random_urlsafe(64)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_urlsafe(16)?;
    let mut url = format!(
        "{ORIGIN_AUTH}{}?client_id={}&response_type=code&scope={}&redirect_uri={}&state={}&code_challenge={}&code_challenge_method=S256",
        registrations_path(),
        endpoints::CLIENT_ID,
        network::url_encode(endpoints::SCOPE),
        network::url_encode(endpoints::REDIRECT_URI),
        state,
        challenge,
    );
    // 邀请码走 `invite_code`：
    // 上游落地页的 JS 把 `?invite_code=` 这组参数种成 `.krowork.com` 域的 cookie
    // （白名单：invite_code / channel_id / utm_* / kol_id），注册页在子域
    // `auth.krowork.com` 上能读到。账号里那段分享文案写的是 `referral_code`，
    // 那个名字**不在白名单里**，会被直接跳过 —— 跟着它走就一定拿不到奖励。
    if let Some(code) = crate::invite_code() {
        url.push_str("&invite_code=");
        url.push_str(&network::url_encode(&code));
    }
    let page = network::page(
        "GET",
        &url,
        json!({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "User-Agent": BROWSER_UA,
        }),
        None,
    )?;
    if !(200..400).contains(&page.status) {
        return Err(Error::http(
            502,
            format!("KroWork 注册页打不开（HTTP {}）", page.status),
        ));
    }
    let action = form_action(&page.body, "kc-register-form");
    if action.is_empty() {
        return Err(Error::http(
            502,
            "注册页里没找到注册表单，可能上游关掉了注册入口",
        ));
    }
    let cookie = network::cookie_header(&page.cookies);
    let mut headers = json!({
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "User-Agent": BROWSER_UA,
        "Origin": ORIGIN_AUTH,
        "Referer": url,
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }
    let sent = network::page(
        "POST",
        &format!("{ORIGIN_AUTH}{}", endpoints::sms_send_path()),
        headers,
        Some(Body::Json(&json!({
            "phoneNumber": phone,
            "countryCode": format!("+{country}"),
            "scene": "REGISTER",
        }))),
    )?;
    let parsed: Value = serde_json::from_str(&sent.body).unwrap_or(Value::Null);
    if sent.status != 200 || parsed["success"] != true {
        let code = parsed["errorCode"].as_str().unwrap_or("");
        let message = parsed["message"].as_str().unwrap_or("");
        let hint = if code == "phoneNumberExists" {
            "这个手机号已经注册过了，直接用「手机号 + 验证码」登录".to_string()
        } else {
            sms_hint(code, message)
        };
        return Err(Error::http(400, hint));
    }
    let mut cookies = page.cookies;
    for (name, value) in sent.cookies {
        match cookies.iter_mut().find(|(key, _)| *key == name) {
            Some(slot) => slot.1 = value,
            None => cookies.push((name, value)),
        }
    }
    // 注册页本身不往表单里回填邀请码（`referrer` 恒空、`invitationCode` 一填就 500），
    // 所以只能靠这个 cookie 让服务端读到。
    if let Some(code) = crate::invite_code() {
        match cookies.iter_mut().find(|(key, _)| *key == "invite_code") {
            Some(slot) => slot.1 = code,
            None => cookies.push(("invite_code".to_string(), code)),
        }
    }
    let ticket = json!({
        "phone": phone.clone(),
        "country": country,
        "verifier": verifier,
        "state": state,
        "cookie": network::cookie_header(&cookies),
        "action": action,
        "email": format!("{phone}@{}", email_domain()),
        "password": random_password()?,
    });
    Ok(sms::sent(ticket, 60, 900))
}

/// 提交注册表单、拿授权码、换票。
pub fn register_verify(params: &Value) -> Result<Value> {
    let input = input_of(params);
    let ticket = &input["ticket"];
    let phone = digits(ticket["phone"].as_str().unwrap_or(""));
    let country = ticket["country"].as_str().unwrap_or("86").to_string();
    let verifier = ticket["verifier"].as_str().unwrap_or("").to_string();
    let action = ticket["action"].as_str().unwrap_or("").to_string();
    let cookie = ticket["cookie"].as_str().unwrap_or("").to_string();
    let state = ticket["state"].as_str().unwrap_or("").to_string();
    let email = ticket["email"].as_str().unwrap_or("").to_string();
    let password = ticket["password"].as_str().unwrap_or("").to_string();
    if phone.is_empty() || verifier.is_empty() || action.is_empty() || email.is_empty() || password.is_empty() {
        return Err(Error::http(400, "注册会话已过期，请重新获取验证码"));
    }
    let code = digits(input["code"].as_str().unwrap_or(""));
    if code.len() != 6 {
        return Err(Error::http(400, "验证码是 6 位数字"));
    }

    let mut headers = json!({
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "User-Agent": BROWSER_UA,
        "Origin": ORIGIN_AUTH,
    });
    if !cookie.is_empty() {
        headers["Cookie"] = json!(cookie);
    }
    // 邀请码**不能**填进 `invitationCode` 字段。
    //
    // 实测（2026-12-07）：这个字段只要是**非空**，上游就回 500
    // `{"error":"unknown_error","error_description":"For more on this error consult
    // the server log."}` —— 用自己的码和随便编一个 `ZZZZZZZZ` 结果完全一样，只有
    // 留空才正常返回 200。所以这是上游注册逻辑自己的 bug，不是字段名或编码问题。
    // 邀请码只能走第一步授权 URL 上的 `referral_code` 参数带过去。
    let submitted = network::page(
        "POST",
        &action,
        headers,
        Some(Body::Form(vec![
            ("email", email.clone()),
            ("countryCode", format!("+{country}")),
            ("phoneNumber", phone.clone()),
            ("smsCode", code),
            ("password", password.clone()),
            ("password-confirm", password.clone()),
            ("invitationCode", String::new()),
            ("referrer", String::new()),
            ("marketingConsent", "false".to_string()),
        ])),
    )?;
    let mut location = submitted.location.clone();
    let mut auth_code = network::query_of(&location, "code");
    if auth_code.is_empty() && location.contains("required-action") {
        location = finish_required_action(ORIGIN_AUTH, &location, &cookie)?;
        auth_code = network::query_of(&location, "code");
    }
    if auth_code.is_empty() {
        return Err(Error::http(400, failure_reason(&submitted)));
    }
    let got_state = network::query_of(&location, "state");
    if !state.is_empty() && !got_state.is_empty() && got_state != state {
        return Err(Error::http(502, "注册回调的 state 与发起时不符，已中止"));
    }

    let (id_token, refresh_token, expires_at, user_id) = exchange_code(&auth_code, &verifier)?;
    let device_id = random_hex(32)?;
    let name = account_name(&phone, input["name"].as_str());
    let secret = json!({
        "idToken": id_token,
        "refreshToken": refresh_token,
        "expiresAt": expires_at,
        "userId": user_id,
        "deviceId": device_id,
        "endpoint": "",
        "name": name,
        // 注册时自动生成的密码。KroWork 的账号密码只在网页端登录用得上，存下来备查。
        "loginEmail": email,
        "loginPassword": password,
    });
    Ok(json!({
        "identity": crate::identity_of(&secret)?,
        "public": crate::view_of(&secret),
        "secret": secret,
        "desktop": false
    }))
}

/// 走完上游在注册后要求的 required-action（当前是 `register-tracking`）。
///
/// 注册表单提交成功后，上游**不直接**回 `?code=`，而是 302 到
/// `/login-actions/required-action?execution=register-tracking`，要求再确认一次
/// 「注册来源追踪」。这一步没走完，**账号其实已经建好了，但拿不到授权码** ——
/// 之后用同一个号登录，还会被要求做同一件事，表现就是「验证码被拒」。
///
/// 页面上通常只有一个「继续」按钮，POST 空表单体即可。
fn finish_required_action(origin: &str, location: &str, cookie: &str) -> Result<String> {
    let mut current = if location.starts_with("http") {
        location.to_string()
    } else {
        format!("{origin}{location}")
    };
    for _ in 0..3 {
        let mut headers = json!({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "User-Agent": BROWSER_UA,
            "Referer": current,
        });
        if !cookie.is_empty() {
            headers["Cookie"] = json!(cookie);
        }
        let page = network::page("GET", &current, headers.clone(), None)?;
        // 大多数 required action 是**自动完成**的：GET 一下就 302 回 `?code=`，
        // 不渲染任何页面（浏览器里表现为一闪而过，用户看不到东西）。先看这条。
        let direct = network::query_of(&page.location, "code");
        if !direct.is_empty() {
            return Ok(page.location);
        }
        if page.status != 200 {
            return Err(Error::http(
                502,
                format!("注册收尾页打不开（HTTP {}）", page.status),
            ));
        }
        let action = any_form_action(&page.body);
        if action.is_empty() {
            // 没有表单也没跳转码：可能是 meta refresh 或 JS 跳转，把页面里的第一个
            // 绝对地址抓出来再试一次，别直接判失败。
            let next = first_link(&page.body, origin);
            if next.is_empty() || next == current {
                return Err(Error::http(502, "注册收尾页里既没有表单也没有跳转"));
            }
            current = next;
            continue;
        }
        let posted = network::page(
            "POST",
            &action,
            headers,
            Some(Body::Form(Vec::<(&str, String)>::new())),
        )?;
        if !posted.location.is_empty() && !posted.location.contains("required-action") {
            return Ok(posted.location);
        }
        current = if posted.location.starts_with("http") {
            posted.location
        } else {
            format!("{origin}{}", posted.location)
        };
    }
    Err(Error::http(502, "注册收尾来回跳了好几次，没能拿到授权码"))
}

/// 从页面里找第一个跳转地址（`meta refresh` 或 `location.href = "…"`）。
///
/// required action 页有时不给表单，而是用前端跳转把人送回回调地址。
fn first_link(html: &str, origin: &str) -> String {
    for marker in [
        "http-equiv=\"refresh\"",
        "location.href=\"",
        "location.replace(\"",
        "window.location=\"",
    ] {
        let Some(pos) = html.find(marker) else { continue };
        let rest = &html[pos + marker.len()..];
        // meta refresh 的地址在 `content="0;url=…"` 里
        let rest = if marker.starts_with("http-equiv") {
            let Some(url_pos) = rest.find("url=") else { continue };
            &rest[url_pos + 4..]
        } else {
            rest
        };
        let end = rest.find(['"', '\'', '>', ';']).unwrap_or(rest.len());
        let link = rest[..end].trim();
        if link.is_empty() {
            continue;
        }
        return if link.starts_with("http") {
            link.to_string()
        } else {
            format!("{origin}{link}")
        };
    }
    String::new()
}

/// 页面里第一个带 action 的 form。
fn any_form_action(html: &str) -> String {
    let mut index = 0;
    while let Some(pos) = html[index..].find("<form") {
        let start = index + pos;
        let end = html[start..]
            .find('>')
            .map(|offset| start + offset)
            .unwrap_or(html.len());
        if let Some(action) = attr_of(&html[start..end], "action") {
            return action;
        }
        index = end;
    }
    String::new()
}

/// 注册失败时把能拿到的原因全说出来，不给笼统兜底。
///
/// Keycloak 失败有两条回法：200 回注册页（错误文本在字段下面），或者 302 带着
/// `error=` / `error_description=` 跳走。两条都读；读不到就把页面里的可见文本
/// 摘一段出来 —— 总比「可能密码不合规」有用。
fn failure_reason(page: &network::Page) -> String {
    let mut detail = first_error(&page.body);
    if detail.is_empty() {
        let error = network::query_of(&page.location, "error");
        let description = network::query_of(&page.location, "error_description");
        detail = match (error.is_empty(), description.is_empty()) {
            (false, false) => format!("{error}：{description}"),
            (false, true) => error,
            (true, false) => description,
            (true, true) => String::new(),
        };
    }
    if let Some(hint) = keycloak_hint(&detail) {
        return format!("注册没通过：{hint}");
    }
    if !detail.is_empty() {
        return format!("注册没通过：{detail}");
    }
    let visible = visible_text(&page.body);
    let location = if page.location.is_empty() {
        "无回跳".to_string()
    } else {
        page.location.chars().take(240).collect::<String>()
    };
    let body = if visible.is_empty() {
        "上游没返回任何可读提示".to_string()
    } else {
        visible
    };
    format!(
        "注册没通过（HTTP {}，回跳 {}）：{}",
        page.status, location, body
    )
}

/// Keycloak 的标准错误 key 翻成中文。命中就优先用它，比原文好懂。
fn keycloak_hint(key: &str) -> Option<&'static str> {
    let key = key.trim().to_ascii_lowercase();
    let key = key.split([':', '；', ' ']).next().unwrap_or("");
    Some(match key {
        "emailExists" | "emailexists" => "这个邮箱已经被别的账号占用了，去设置页换一个邮箱域名再试",
        "usernameExists" | "usernameexists" => "这个用户名已经存在",
        "phoneNumberExists" | "phonenumberexists" => "这个手机号已经注册过了，用「手机号 + 验证码」直接登录",
        "invalidpasswordminlength" => "密码长度不够",
        "invalidpasswordnotenoughdigits" => "密码里要有数字",
        "invalidpasswordnotenoughuppercase" => "密码里要有大写字母",
        "invalidpasswordnotenoughlowercase" => "密码里要有小写字母",
        "invalidpasswordnotenoughspecial" => "密码里要有特殊字符",
        "invalidpasswordsameasusername" => "密码不能和账号名相同",
        "invalidpasswordsameasemail" => "密码不能和邮箱相同",
        "invalidpassword" => "密码不符合上游的规则",
        "invalideemailaddress" | "invalidemailaddress" => "邮箱格式不对",
        "missingemail" => "没填邮箱",
        "invalidphonenumber" => "手机号格式不对",
        "invalidcode" | "invalidsmscode" => "验证码不对，或者已经过期",
        "expiredcode" => "验证码过期了，重新获取一次",
        "registrationnotallowed" => "上游关掉了自助注册",
        "passwordconfirmmismatch" | "invalidpasswordconfirm" => "两次输入的密码不一致",
        "missingterms" | "termsnotaccepted" => "没勾同意条款",
        "invalidrequest" => "请求参数不被上游接受",
        _ => return None,
    })
}

/// 把 HTML 里的可见文本摘一段（去标签、压空白、截 300 字）。
fn visible_text(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(300).collect()
}
///
/// Keycloak 各套模板的错误容器都不一样，主登录模板用 `input-error-*`（挂在字段
/// 下面），注册模板还可能用 `kc-feedback-text`、`pf-c-form__helper-text pf-m-error`
/// 或者顶部的 `alert-error`。按出现概率挨个试，取到第一个非空的就当答案。
fn first_error(html: &str) -> String {
    const MARKERS: &[&str] = &[
        "id=\"input-error-",
        "id=\"kc-feedback-text\"",
        "class=\"pf-c-form__helper-text pf-m-error\"",
        "class=\"alert alert-error\"",
        "class=\"alert-error\"",
        "id=\"client-error-message\"",
    ];
    for marker in MARKERS {
        if let Some(text) = text_after(html, marker) {
            return text;
        }
    }
    String::new()
}

/// 取出某个标记所在标签的文本内容（到下一个 `<` 为止）。
fn text_after(html: &str, marker: &str) -> Option<String> {
    let pos = html.find(marker)?;
    let rest = &html[pos..];
    let close = rest.find('>')?;
    let tail = &rest[close + 1..];
    let end = tail.find('<').unwrap_or(tail.len());
    let text: String = tail[..end].trim().chars().take(200).collect();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}
