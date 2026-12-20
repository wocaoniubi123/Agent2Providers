//! 登录：内置窗口登录（宿主内嵌窗口 → 抓 wps_sid cookie）与凭据文件导入。
//!
//! ── 为什么必须有 admin.action / auth.methods ────────────────
//! 网关的「添加账号」弹窗先问插件有哪些登录方式；插件不回就 501，
//! 界面只显示「无法读取登录方式：插件不支持此操作」，连输入框都不出现。
//! provider.info 的 login_methods 是老式静态声明，这条是带表单的新式
//! 声明，两条通道都要有。
//!
//! ── 方式 ────────────────────────────────────────────────────
//! 0：内置窗口登录。宿主打开 comate.wps.cn 的内嵌窗口，窗口落到
//!    comate.wps.cn / comate.kdocs.cn 时由宿主抓 wps_sid → login.callback。
//! 1：导入凭据文件（api 表单）→ account.normalize。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::account;
use crate::endpoints;

/// 生成登录 flow 标识：宿主随机字节 → 十六进制（只含 [0-9a-f]，可安全放进 URL）。
fn flow_token() -> std::result::Result<String, String> {
    let text = agent2api_wasm_sdk::host("random.bytes", json!({ "length": 12 }))
        .map_err(|_| "宿主随机数不可用，无法生成登录标识".to_string())?;
    let raw = text.as_str().unwrap_or("");
    if raw.is_empty() {
        return Err("宿主随机数格式无效".to_string());
    }
    let mut hex = String::with_capacity(raw.len() * 2);
    for byte in raw.bytes() {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(format!("comate_{hex}"))
}

/// 「添加账号」弹窗要的登录方式（admin.action + auth.methods）。
///
/// 字段名一律 camelCase —— 网关按 rename_all = "camelCase" 反序列化，
/// 写错一个字段这条方式会被整条丢弃，界面又回到「无法读取登录方式」。
pub fn methods() -> Value {
    json!({
        "methods": [
            {
                "methodIndex": 0,
                "type": "oauth",
                "label": "内置窗口登录",
                "instructions": "在弹出的窗口里登录 WPS 账号，登录成功后自动添加",
                "prompts": [],
                "browserMode": "choice",
                "manualCallback": false,
                "callbackInput": "url",
                "validatesCallback": true,
                "embeddedOnly": true
            },
            {
                "methodIndex": 1,
                "type": "api",
                "label": "导入凭据文件",
                "instructions": "粘贴 wps_sid 或 cookie 串，或选择凭据文件导入",
                "prompts": [
                    { "key": "credentialJson", "type": "text", "label": "凭据内容", "secret": true },
                    { "key": "name", "type": "text", "label": "备注名", "optional": true }
                ],
                "file": { "field": "credentialJson", "accept": ".json,.txt", "maxBytes": 262144 }
            }
        ]
    })
}

/// 用 wps_sid 验一次上游，通了就回账号 secret。
fn account_from_sid(sid: &str) -> Result<Value> {
    let user_id = account::fetch_user_id(sid)?;
    if user_id.is_empty() {
        return Err(Error::http(401, "WPS SID 验证失败：上游没有返回 userId"));
    }
    Ok(json!({ "wpsSid": sid, "userId": user_id }))
}

fn account_record(secret: &Value) -> Result<Value> {
    Ok(json!({
        "identity": account::identity(secret)?,
        "public": account::view(secret),
        "secret": secret.clone(),
        "desktop": false
    }))
}

/// login.start（methodIndex 0）：内嵌窗口打 comate.wps.cn，宿主抓 wps_sid 后走 login.callback。
pub fn start(params: &Value) -> Result<Value> {
    let index = params["payload"]["methodIndex"].as_u64().unwrap_or(0);
    if index != 0 {
        return Err(Error::http(400, "导入凭据文件请直接在表单提交"));
    }
    let flow = flow_token().map_err(|error| Error::http(502, error))?;
    Ok(json!({
        "flow": flow,
        "url": "https://comate.wps.cn/web?source_from=official_website",
        "instructions": "在弹出的窗口里登录 WPS 账号，登录成功后自动添加",
        "poll_interval_ms": 2000,
        "external_browser": false,
        "allowed_hosts": ["wps.cn", "kdocs.cn"],
        "login_ui": {
            "browserMode": "choice",
            "manualCallback": false,
            "callbackInput": "url",
            "cookieCapture": endpoints::PROVIDER,
            "captureCallback": false,
            "loopbackTargets": []
        }
    }))
}

pub fn poll(_params: &Value) -> Result<Value> {
    Ok(json!({ "state": "pending" }))
}

/// login.callback：宿主抓到窗口 cookie（url = "wps_sid=...; uid=..."）后回调。
pub fn callback(params: &Value) -> Result<Value> {
    let raw = params["url"]
        .as_str()
        .or_else(|| params["code"].as_str())
        .unwrap_or("")
        .trim();
    if raw.is_empty() {
        return Err(Error::http(400, "登录回调缺少凭据"));
    }
    let sid = account::extract_from_text(raw);
    if sid.is_empty() {
        return Err(Error::http(400, "登录回调里没有 wps_sid"));
    }
    let secret = account_from_sid(&sid)?;
    Ok(json!({ "state": "done", "account": account_record(&secret)? }))
}

pub fn cancel(_params: &Value) -> Result<Value> {
    Ok(Value::Null)
}
