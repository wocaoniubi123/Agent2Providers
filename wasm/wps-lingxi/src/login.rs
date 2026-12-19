//! 登录：网页登录（宿主内嵌窗口 → 抓 wps_sid cookie）与凭据导入。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::account;
use crate::credentials::Credentials;
use crate::endpoints;

fn random_hex(len: usize) -> Result<String> {
    let value = sdk::host("random.bytes", json!({ "length": len }))?;
    let text = value.as_str().unwrap_or("");
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| Error::http(503, "主程序随机数格式无效"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// login.start：返回带 login_ui（cookieCapture: wps-lingxi）的启动信息。
/// 宿主据此打开内嵌窗口，轮询窗口 cookie，登录成功后 POST 回调给网关。
pub fn start(params: &Value) -> Result<Value> {
    let index = params["payload"]["methodIndex"].as_u64();
    if index == Some(1) {
        return Err(Error::http(400, "凭据导入请在添加账号入口提交"));
    }
    let flow = format!("login_{}", random_hex(16)?);
    Ok(json!({
        "flow": flow,
        "url": endpoints::LOGIN_URL,
        "instructions": "在弹出的窗口里登录 WPS 账号，登录成功后会自动添加",
        "poll_interval_ms": 2000,
        "external_browser": false,
        "allowed_hosts": [],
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

/// login.callback：宿主抓到 cookie 后回调（url = "wps_sid=...; uid=...; copilot_server_branch=..."）。
pub fn callback(params: &Value) -> Result<Value> {
    let raw = params["url"].as_str()
        .or_else(|| params["code"].as_str())
        .unwrap_or("")
        .trim();
    if raw.is_empty() {
        return Err(Error::http(400, "登录回调缺少凭据"));
    }
    let mut credentials = account::parse_credential_text(raw)?;
    if credentials.nickname.is_empty() {
        if let Some(nickname) = crate::users::nickname(&credentials) {
            credentials.nickname = nickname;
        }
    }
    let normalized = account::from_credentials(&credentials);
    Ok(json!({ "state": "done", "account": normalized }))
}

pub fn cancel(_params: &Value) -> Result<Value> {
    Ok(Value::Null)
}

/// admin.action auth.methods：给「添加账号」页的登录方式列表。
pub fn methods(_locale: &str) -> Value {
    json!({ "methods": [
        { "methodIndex": 0, "type": "oauth",
          "label": "网页登录",
          "instructions": "在弹出的窗口里登录 WPS 账号，登录成功后自动添加",
          "prompts": [],
          "browserMode": "choice",
          "manualCallback": false,
          "callbackInput": "url",
          "validatesCallback": true,
          "embeddedOnly": true },
        { "methodIndex": 1, "type": "api",
          "label": "导入凭据文件",
          "instructions": "粘贴 wps_sid 或 cookie 串，或选择凭据文件导入",
          "prompts": [
            { "key": "credentialJson", "type": "text", "label": "凭据内容", "secret": true },
            { "key": "name", "type": "text", "label": "备注名", "optional": true }
          ],
          "file": { "field": "credentialJson", "accept": ".json,.txt", "maxBytes": 262144 }
        }
    ] })
}
