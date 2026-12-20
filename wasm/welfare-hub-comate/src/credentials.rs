//! 账号凭据：只有 wps_sid 这一把钥匙。
//!
//! CoMate 的 apiKey 不参与鉴权（2026-10-30 与 2026-11-14 两次实测：
//! 不传 Authorization、或传假 key，只要 wps_sid 有效就能通全部模型；
//! 反过来 wps_sid 一假就 401 not_login）。

use agent2api_wasm_sdk::{Error, Result, Value};

/// 一份可用的登录态。
pub struct Sid {
    /// 明文 wps_sid。
    pub wps_sid: String,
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

/// 从账号记录取登录态。缺 wps_sid 直接报可读错误。
pub fn from_record(record: &Value) -> Result<Sid> {
    let secret = record.get("secret").cloned().unwrap_or(Value::Null);
    let wps_sid = text(&secret, &["wpsSid", "wps_sid", "sid", "token"]);
    if wps_sid.is_empty() {
        return Err(Error::http(
            401,
            "该账号没有 wps_sid：请在账号设置里重新粘贴（浏览器登录 comate.wps.cn 后从 Cookie 复制）",
        )
        .with_code("missing_credential"));
    }
    Ok(Sid {
        wps_sid,
    })
}
