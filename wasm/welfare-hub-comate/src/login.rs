//! 登录：填 WPS SID（即浏览器里的 wps_sid）就能加账号。
//!
//! ── 为什么必须有 admin.action / auth.methods ────────────────
//! 网关的「添加账号」弹窗先问插件有哪些登录方式；插件不回就 501，
//! 界面只显示「无法读取登录方式：插件不支持此操作」，连输入框都不出现。
//! provider.info 的 login_methods 是老式静态声明，这条是带表单的新式
//! 声明，两条通道都要有。
//!
//! ── 只有一条路 ──────────────────────────────────────────────
//! 填 WPS SID。插件拿它去上游验一次（/llmproxy/v1/user/models），
//! 通了就把 wpsSid + userId 存成账号的 secret。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::account;

/// 登录两阶段的暂存：start 阶段验过 wps_sid 就把账号 secret 放这里，
/// poll 阶段凭一次性 token 取回。
///
/// ── 为什么不能把 wps_sid 塞进 flow ──────────────────────────
/// 网关把 start 返回的 `flow` 原样写进 /api/session/login/start 的响应体
/// （server/api/session.rs），wps_sid 会一路进前端内存、桌面壳 devtools 和
/// 请求日志。放进程内存既不落盘也不出插件地址空间。
///
/// 条目 15 分钟过期，与宿主登录流程同寿命。
fn pending() -> &'static Mutex<HashMap<String, (Value, i64)>> {
    static PENDING: OnceLock<Mutex<HashMap<String, (Value, i64)>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

fn sweep(entries: &mut HashMap<String, (Value, i64)>) {
    let now = agent2api_wasm_sdk::now();
    entries.retain(|_, (_, until)| *until > now);
}

/// 一次性 token：宿主 random.bytes 回的 base64 串本身就是随机且唯一的，
/// 直接拿来当 flow 标识（不解码，省掉 base64 依赖）。
///
/// 取不到随机数就报错，**不用时间戳兜底**：flow 是登录流程的唯一凭证，
/// 而暂存里放着含 wps_sid 的账号记录 —— 可预测的 flow 等于把凭据交出去。
fn flow_token() -> std::result::Result<String, String> {
    let text = agent2api_wasm_sdk::host("random.bytes", json!({ "length": 8 }))
        .map_err(|_| "宿主随机数不可用，无法生成登录标识".to_string())?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "宿主随机数格式无效".to_string())?;
    if text.is_empty() || text.len() > 64 {
        return Err("宿主随机数长度异常，已中止登录".to_string());
    }
    Ok(text)
}

fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| {
            value
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
        })
        .unwrap_or("")
        .to_string()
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
                "type": "api",
                "label": "WPS SID",
                "instructions": "填写 WPS SID（浏览器里的 wps_sid）。",
                "prompts": [
                    {
                        "key": "token",
                        "type": "text",
                        "label": "WPS SID",
                        "placeholder": "wps_sid 的值",
                        "optional": false,
                        "secret": true
                    }
                ],
                "localOnly": false,
                "manualCallback": false,
                "callbackInput": "url",
                "dynamicPrompts": false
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
                "file": { "field": "credentialJson", "accept": ".json,.txt", "maxBytes": 262144 },
                "localOnly": false,
                "manualCallback": false,
                "callbackInput": "url",
                "dynamicPrompts": false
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

pub fn start(params: &Value) -> Result<Value> {
    let payload = &params["payload"];
    let inputs = payload.get("inputs").cloned().unwrap_or(Value::Null);
    // 表单一一个字段，但网关在不同版本里可能放在 inputs 或 payload 顶层。
    // 与 account::normalize 保持同一份别名表：不同入口提交的键名不一样，
    // 只认 token 会让「明明填了」变成「请填写」。
    let from_inputs = text(&inputs, &["token", "wpsSid", "wps_sid", "sid", "secret", "key", "credential"]);
    let raw = if from_inputs.is_empty() {
        text(payload, &["token", "wpsSid", "wps_sid", "sid", "secret", "key", "credential"])
    } else {
        from_inputs
    };
    let sid = account::extract_from_text(&raw);
    if sid.is_empty() {
        return Err(Error::http(400, "请填写 WPS SID"));
    }
    let secret = account_from_sid(&sid)?;
    let flow_token = flow_token().map_err(|error| Error::http(502, error))?;
    if let Ok(mut entries) = pending().lock() {
        sweep(&mut entries);
        entries.insert(flow_token.clone(), (secret, agent2api_wasm_sdk::now() + 900_000));
    }
    Ok(json!({
        "flow": "wpsid|".to_string() + &flow_token,
        "url": "",
        "instructions": "WPS SID 已验证，正在添加账号",
        "poll_interval_ms": 0,
        "external_browser": false,
        "allowed_hosts": []
    }))
}

pub fn poll(params: &Value) -> Result<Value> {
    let flow = params
        .get("flow")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let Some(token) = flow.strip_prefix("wpsid|") else {
        return Ok(json!({ "state": "failed", "message": "登录流程已失效，请重新填写 WPS SID" }));
    };
    let restored = pending().lock().ok().and_then(|mut entries| {
        sweep(&mut entries);
        entries.remove(token.trim()).map(|(secret, _)| secret)
    });
    match restored {
        Some(secret) => Ok(json!({ "state": "done", "account": account_record(&secret)? })),
        None => Ok(json!({ "state": "failed", "message": "登录流程已超时，请重新填写 WPS SID" })),
    }
}

/// 不需要浏览器回调，这里直接拒绝，避免界面出现用不上的入口。
pub fn callback(_params: &Value) -> Result<Value> {
    Err(Error::http(400, "WPS CoMate 不需要回调，直接填 WPS SID 即可"))
}
