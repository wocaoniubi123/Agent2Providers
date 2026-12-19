//! 凭据：wps_sid（+ 可选 uid / copilot_server_branch）。
//! 支持三种导入形态：cookie 串、单账号 JSON、纯 wps_sid 值。

use agent2api_wasm_sdk::{Error, Result, Value};

use crate::{endpoints, sign};

/// wps_sid cookie 有效期：签发时刻 + 365 天（CDP 查到 cookie expires 与登录日相差 365 天）。
pub const SID_TTL_MS: i64 = 365 * 24 * 3600 * 1000;

#[derive(Clone)]
pub struct Credentials {
    pub wps_sid: String,
    pub uid: String,
    pub branch: String,
    /// WPS 账号目录里的昵称（用户名）；用于账号显示名「WPS <用户名>」。
    pub nickname: String,
    /// 凭据签发时间（毫秒）；0 = 未知（旧凭据）。
    pub issued_at: i64,
}

fn clean(raw: &str) -> String {
    raw.trim().trim_matches('"').trim_matches('\'').trim().to_string()
}

impl Credentials {
    pub fn parse(value: &Value) -> Result<Self> {
        let mut wps_sid = String::new();
        let mut uid = String::new();
        let mut branch = String::new();
        let mut nickname = String::new();
        let mut issued_at = 0i64;

        match value {
            Value::String(text) => {
                let text = text.trim();
                if text.starts_with('{') {
                    let inner: Value = serde_json::from_str(text)
                        .map_err(|_| Error::http(400, "凭据 JSON 解析失败"))?;
                    return Self::parse(&inner);
                }
                if text.contains('=') && (text.contains(';') || text.contains(' ')) {
                    // cookie 串：wps_sid=...; uid=...; copilot_server_branch=...
                    for part in text.split(';') {
                        let part = part.trim();
                        if let Some((key, val)) = part.split_once('=') {
                            match key.trim() {
                                "wps_sid" => wps_sid = clean(val),
                                "uid" => uid = clean(val),
                                "copilot_server_branch" => branch = clean(val),
                                _ => {}
                            }
                        }
                    }
                } else {
                    wps_sid = clean(text);
                }
            }
            Value::Object(map) => {
                for (key, val) in map {
                    if let Some(num) = val.as_i64() {
                        if matches!(key.as_str(), "issued_at" | "issuedAt") { issued_at = num; }
                        continue;
                    }
                    let Some(text) = val.as_str() else { continue };
                    match key.as_str() {
                        "wps_sid" | "wpsSid" | "sid" | "cookie" => {
                            if wps_sid.is_empty() { wps_sid = clean(text); }
                        }
                        "uid" | "userId" => uid = clean(text),
                        "copilot_server_branch" | "branch" => branch = clean(text),
                        "nickname" | "nickName" | "userName" | "username" => nickname = text.trim().to_string(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }

        if wps_sid.is_empty() {
            return Err(Error::http(400, "缺少 wps_sid：请粘贴 wps_sid 或完整的 cookie 串 / JSON"));
        }
        if wps_sid.len() > endpoints::MAX_SID_CHARS
            || wps_sid.chars().any(|ch| ch.is_control() || ch == ';' || ch == ' ')
        {
            return Err(Error::http(400, "wps_sid 格式无效"));
        }
        if uid.len() > endpoints::MAX_UID_CHARS || uid.chars().any(|ch| ch.is_control() || ch == ';') {
            return Err(Error::http(400, "uid 格式无效"));
        }

        Ok(Self { wps_sid, uid, branch, nickname, issued_at })
    }

    pub fn cookie_header(&self) -> String {
        let mut parts = vec![format!("wps_sid={}", self.wps_sid)];
        if !self.uid.is_empty() {
            parts.push(format!("uid={}", self.uid));
        }
        if !self.branch.is_empty() {
            parts.push(format!("copilot_server_branch={}", self.branch));
        }
        parts.join("; ")
    }

    /// 账号稳定身份：优先 uid；没有 uid 时用 wps_sid 的哈希前缀。
    pub fn identity(&self) -> String {
        if !self.uid.is_empty() {
            return format!("uid:{}", self.uid);
        }
        let digest = sign::md5_hex(self.wps_sid.as_bytes());
        format!("sid:{}", &digest[..12])
    }

    pub fn display_name(&self) -> String {
        if !self.nickname.is_empty() {
            return format!("WPS {}", self.nickname);
        }
        if !self.uid.is_empty() {
            return format!("WPS 灵犀 {}", self.uid);
        }
        let digest = sign::md5_hex(self.wps_sid.as_bytes());
        format!("WPS 灵犀 {}", &digest[..8])
    }

    pub fn secrets(&self) -> Vec<&str> {
        vec![self.wps_sid.as_str()]
    }
}

/// 读取当前账号凭据（宿主已绑定账号）。
pub fn current() -> Result<Credentials> {
    let record = agent2api_wasm_sdk::account()
        .map_err(|error| Error::http(503, format!("无法读取当前账号：{}", error.message)))?;
    if record["provider"].as_str() != Some(endpoints::PROVIDER) {
        return Err(Error::http(403, "当前账号不属于 WPS 灵犀").with_code("forbidden"));
    }
    let secret = &record["secret"];
    Credentials::parse(secret)
}
