//! 登录：手机号注册（网关 `login.interaction.v1` 交互表单：字段 + `qr.imageDataUrl` 显示图形验证码）、
//! 账号密码登录、凭据导入。
//!
//! 注册流程：
//! 1. `login.start`（methodIndex 0）→ 取一张图形验证码，返回 interaction：
//!    fields = phone / password / captchaCode，qr.imageDataUrl = 验证码图（前端用 <img> 显示）。
//! 2. 用户提交（`login.submit`，带 `interaction` id + `inputs`）→ 插件调 send-code（带 captchaId + captchaCode）
//!    → 成功：下一歩 interaction 只要短信验证码 code。
//! 3. 再提交 → 插件调 register → Done（NormalizedAccount）。

use agent2api_wasm_sdk::state::{self, Scope, Snapshot};
use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::{account, credentials, endpoints, net};

const STATE_KEY: &str = "havos-register";
const STATE_SCHEMA: u32 = 2;
const STATE_TTL_MS: i64 = 600_000;

// ── auth.methods ──────────────────────────────────────────────────────────

pub fn methods(_locale: &str) -> Value {
    json!({ "methods": [
        {
            "methodIndex": 0,
            "type": "oauth",
            "label": "手机号注册",
            "instructions": "填手机号、密码、图形验证码（图在表单下方），提交后短信验证码发到手机，再把短信验证码填上完成注册",
            "prompts": [],
            "browserMode": "none",
            "manualCallback": false,
            "callbackInput": "url",
            "validatesCallback": false,
            "embeddedOnly": false
        },
        {
            "methodIndex": 1,
            "type": "api",
            "label": "账号密码登录",
            "instructions": "输入 Havos 注册的手机号和密码登录",
            "prompts": [
                { "key": "phone", "type": "text", "label": "手机号", "placeholder": "11 位手机号", "optional": false, "secret": false },
                { "key": "password", "type": "text", "label": "密码", "placeholder": "登录密码", "optional": false, "secret": true },
                { "key": "name", "type": "text", "label": "备注名", "placeholder": "可选，便于在列表里区分账号", "optional": true, "secret": false }
            ]
        },
        {
            "methodIndex": 2,
            "type": "api",
            "label": "导入凭据文件",
            "instructions": "粘贴 accessToken（JWT）或客户端导出的账号 JSON（含 havos_token / havos_user）",
            "prompts": [
                { "key": "credentialJson", "type": "text", "label": "凭据内容", "placeholder": "accessToken 或账号 JSON", "optional": false, "secret": true },
                { "key": "name", "type": "text", "label": "备注名", "placeholder": "可选", "optional": true, "secret": false }
            ],
            "file": { "field": "credentialJson", "accept": ".json,.txt", "maxBytes": 262144 }
        }
    ] })
}

// ── 基础工具 ───────────────────────────────────────────────────────────────

fn text_of(inputs: &Value, key: &str) -> String {
    inputs.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string()
}

fn is_phone(text: &str) -> bool {
    text.len() == 11 && text.chars().all(|ch| ch.is_ascii_digit()) && text.starts_with('1')
}

fn mask_phone(phone: &str) -> String {
    if phone.len() >= 7 {
        format!("{}****{}", &phone[..3], &phone[phone.len() - 4..])
    } else {
        phone.to_string()
    }
}

fn random_hex(len: usize) -> Result<String> {
    let value = agent2api_wasm_sdk::host("random.bytes", json!({ "length": len }))?;
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|_| Error::http(503, "主程序随机数格式无效"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn new_step() -> String {
    format!("step_{}", random_hex(8).unwrap_or_default())
}

fn fetch_captcha() -> Result<(String, String)> {
    let payload = net::get(endpoints::CAPTCHA_PATH, None)?;
    let id = payload["id"].as_str().unwrap_or("").trim().to_string();
    let image = payload["image"].as_str().unwrap_or("").trim().to_string();
    if id.is_empty() || image.is_empty() {
        return Err(Error::http(502, "Havos 图形验证码接口没有返回 id/image"));
    }
    Ok((id, image))
}

fn load_state() -> Option<Snapshot> {
    state::get(Scope::Login, STATE_KEY, STATE_SCHEMA).ok()
}

fn save_state(previous: Option<&Snapshot>, value: Value) {
    let revision = previous.map(|snapshot| snapshot.revision).unwrap_or(0);
    let _ = state::compare_exchange(
        Scope::Login,
        STATE_KEY,
        STATE_SCHEMA,
        revision,
        value,
        STATE_TTL_MS,
    );
}

// ── interaction 构建 ──────────────────────────────────────────────────────

fn form_interaction(state: &Value) -> Value {
    let image = state["captchaImage"].as_str().unwrap_or("");
    let hint = state["hint"].as_str().unwrap_or("");
    let message = if hint.is_empty() {
        "填手机号、密码和图中的图形验证码，点下面的「继续」后短信验证码会发到手机".to_string()
    } else {
        hint.to_string()
    };
    let deadline = state["deadline"].as_i64().unwrap_or(0);
    let expires_at = if deadline > 0 { deadline } else { agent2api_wasm_sdk::now() + STATE_TTL_MS };
    json!({
        "id": state["step"].as_str().unwrap_or(""),
        "title": "手机号注册",
        "message": message,
        "fields": [
            { "key": "phone", "label": "手机号", "type": "text", "secret": false, "optional": false, "options": [] },
            { "key": "password", "label": "密码", "type": "text", "secret": true, "optional": false, "options": [] },
            { "key": "captchaCode", "label": "图形验证码（看下面那张图）", "type": "text", "secret": false, "optional": false, "options": [] }
        ],
        "captcha": null,
        "qr": { "imageDataUrl": image, "expiresAt": expires_at }
    })
}

fn sms_interaction(state: &Value) -> Value {
    let hint = state["hint"].as_str().unwrap_or("");
    let message = if hint.is_empty() { "短信验证码已发送，请填入".to_string() } else { hint.to_string() };
    json!({
        "id": state["step"].as_str().unwrap_or(""),
        "title": "手机号注册 · 短信验证码",
        "message": message,
        "fields": [
            { "key": "code", "label": "短信验证码", "type": "text", "secret": false, "optional": false, "options": [] }
        ],
        "captcha": null,
        "qr": null
    })
}

// ── 登录流程 ───────────────────────────────────────────────────────────────

pub fn start(params: &Value) -> Result<Value> {
    let index = params["payload"]["methodIndex"].as_u64();
    if index.is_some_and(|value| value != 0) {
        return Err(Error::http(400, "该登录方式不需要走交互表单"));
    }
    let (captcha_id, captcha_image) = fetch_captcha()?;
    let previous = load_state();
    let state = json!({
        "phase": "form",
        "step": new_step(),
        "captchaId": captcha_id,
        "captchaImage": captcha_image,
        "phone": "",
        "password": "",
        "hint": "",
        "deadline": agent2api_wasm_sdk::now() + STATE_TTL_MS,
    });
    save_state(previous.as_ref(), state.clone());
    let flow = params["flow"].as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("login_{}", random_hex(16).unwrap_or_default()));
    Ok(json!({
        "flow": flow,
        "url": "",
        "poll_interval_ms": 1200,
        "instructions": "手机号注册：填手机号、密码、图中验证码并提交 → 短信验证码发到手机 → 填短信验证码完成注册",
        "external_browser": false,
        "allowed_hosts": [],
        "login_ui": {
            "browserMode": "none",
            "manualCallback": false,
            "callbackInput": "url",
            "cookieCapture": null,
            "captureCallback": false
        },
        "interaction": form_interaction(&state)
    }))
}

pub fn submit(params: &Value) -> Result<Value> {
    let previous = load_state().ok_or_else(|| Error::http(409, "登录流程已过期，请重新发起"))?;
    let state = previous.value.clone();
    if state["step"] != params["interaction"] {
        return Err(Error::http(409, "登录步骤已变化，请刷新"));
    }
    let inputs = &params["inputs"];
    match state["phase"].as_str().unwrap_or("") {
        "form" => {
            let phone = text_of(inputs, "phone");
            let password = text_of(inputs, "password");
            let captcha_code = text_of(inputs, "captchaCode");
            if !is_phone(&phone) {
                return Err(Error::http(400, "请填写 11 位手机号"));
            }
            if password.is_empty() {
                return Err(Error::http(400, "请填写密码"));
            }
            if captcha_code.is_empty() {
                return Err(Error::http(400, "请填写图形验证码"));
            }
            let captcha_id = state["captchaId"].as_str().unwrap_or("").to_string();
            let sent = net::post(
                endpoints::SEND_CODE_PATH,
                None,
                &json!({
                    "phone": phone,
                    "scene": "register",
                    "captchaId": captcha_id,
                    "captchaCode": captcha_code,
                }),
            );
            match sent {
                Ok(_) => {
                    let next = json!({
                        "phase": "sms",
                        "step": new_step(),
                        "captchaId": "",
                        "captchaImage": "",
                        "phone": phone,
                        "password": password,
                        "hint": format!("短信验证码已发送到 {}", mask_phone(&phone)),
                        "deadline": agent2api_wasm_sdk::now() + STATE_TTL_MS,
                    });
                    save_state(Some(&previous), next.clone());
                    Ok(json!({ "state": "pending", "interaction": sms_interaction(&next) }))
                }
                Err(error) => {
                    let (captcha_id, captcha_image) = fetch_captcha().unwrap_or_default();
                    let next = json!({
                        "phase": "form",
                        "step": new_step(),
                        "captchaId": captcha_id,
                        "captchaImage": captcha_image,
                        "phone": phone,
                        "password": "",
                        "hint": format!("{}（已换一张图形验证码，请重新填写）", error.message),
                        "deadline": agent2api_wasm_sdk::now() + STATE_TTL_MS,
                    });
                    save_state(Some(&previous), next.clone());
                    Ok(json!({ "state": "pending", "interaction": form_interaction(&next) }))
                }
            }
        }
        "sms" => {
            let code = text_of(inputs, "code");
            if code.is_empty() {
                return Err(Error::http(400, "请填写短信验证码"));
            }
            let phone = state["phone"].as_str().unwrap_or("").to_string();
            let password = state["password"].as_str().unwrap_or("").to_string();
            match register(&phone, &password, &code, "", "") {
                Ok(normalized) => {
                    let next = json!({
                        "phase": "done",
                        "step": state["step"].clone(),
                        "account": normalized.clone(),
                    });
                    save_state(Some(&previous), next);
                    Ok(json!({ "state": "done", "account": normalized }))
                }
                Err(error) => {
                    let next = json!({
                        "phase": "sms",
                        "step": state["step"].clone(),
                        "captchaId": "",
                        "captchaImage": "",
                        "phone": phone,
                        "password": password,
                        "hint": format!("{}（请重新填短信验证码）", error.message),
                        "deadline": agent2api_wasm_sdk::now() + STATE_TTL_MS,
                    });
                    save_state(Some(&previous), next.clone());
                    Ok(json!({ "state": "pending", "interaction": sms_interaction(&next) }))
                }
            }
        }
        _ => Err(Error::http(409, "当前登录步骤不接受提交")),
    }
}

pub fn poll(_params: &Value) -> Result<Value> {
    let Some(snapshot) = load_state() else {
        return Ok(json!({ "state": "failed", "message": "登录流程不存在或已过期，请重新发起" }));
    };
    let state = snapshot.value;
    match state["phase"].as_str().unwrap_or("") {
        "done" => Ok(json!({ "state": "done", "account": state["account"].clone() })),
        "form" => Ok(json!({ "state": "pending", "interaction": form_interaction(&state) })),
        "sms" => Ok(json!({ "state": "pending", "interaction": sms_interaction(&state) })),
        _ => Ok(json!({ "state": "failed", "message": "登录流程已结束，请重新发起" })),
    }
}

/// admin.action `login.interaction`：前端 GET /api/session/login/interaction 时取当前交互。
pub fn interaction(_params: &Value) -> Result<Value> {
    let Some(snapshot) = load_state() else { return Ok(Value::Null) };
    let state = snapshot.value;
    match state["phase"].as_str().unwrap_or("") {
        "form" => Ok(form_interaction(&state)),
        "sms" => Ok(sms_interaction(&state)),
        _ => Ok(Value::Null),
    }
}

pub fn cancel() -> Result<Value> {
    if let Some(previous) = load_state() {
        save_state(Some(&previous), json!({ "phase": "failed" }));
    }
    Ok(Value::Null)
}

// ── 账号密码 / 短信注册调用 ────────────────────────────────────────────────

fn credentials_from(payload: &Value) -> Result<credentials::Credentials> {
    let (access, refresh, user) = net::token_pair(payload)?;
    let user_id = match user.get("id") {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    };
    let phone = user.get("phone").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let name = user.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
    Ok(credentials::Credentials {
        access_token: access,
        refresh_token: refresh,
        user_id,
        phone,
        name,
    })
}

pub fn password_login(phone: &str, password: &str, explicit_name: &str) -> Result<Value> {
    if phone.is_empty() || password.is_empty() {
        return Err(Error::http(400, "请输入手机号和密码"));
    }
    let payload = net::post(
        endpoints::LOGIN_PATH,
        None,
        &json!({ "phone": phone, "password": password }),
    )?;
    let creds = credentials_from(&payload)?;
    account::build(creds, explicit_name)
}

pub fn register(
    phone: &str,
    password: &str,
    code: &str,
    name: &str,
    explicit_name: &str,
) -> Result<Value> {
    if phone.is_empty() || password.is_empty() || code.is_empty() {
        return Err(Error::http(400, "请填写手机号、密码和短信验证码"));
    }
    let mut body = json!({ "phone": phone, "password": password, "code": code });
    if !name.trim().is_empty() {
        body["name"] = json!(name.trim());
    }
    let payload = net::post(endpoints::REGISTER_PATH, None, &body)?;
    let creds = credentials_from(&payload)?;
    account::build(creds, explicit_name)
}
