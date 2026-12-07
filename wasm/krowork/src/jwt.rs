//! JWT 只读解析：端到端只用来取 `exp` 与 `sub`，从不校验签名。
//!
//! 令牌是上游签的，插件没有密钥也没必要验；解出这两项只是为了让宿主
//! 能显示到期时间、让请求头带上正确的用户标识。

use agent2api_wasm_sdk::Value;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

/// 取出载荷（第二段）并解成 JSON。解不开返回 `None`。
pub fn payload(token: &str) -> Option<Value> {
    let segment = token.split('.').nth(1)?;
    // 有些实现会给 base64 补上 `=`，统一去掉再解。
    let trimmed = segment.trim_end_matches('=');
    let raw = URL_SAFE_NO_PAD.decode(trimmed).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// 到期时刻（毫秒）。JWT 里的 `exp` 是秒。
pub fn expires_at(token: &str) -> Option<i64> {
    payload(token)?["exp"]
        .as_i64()
        .map(|seconds| seconds.saturating_mul(1000))
}

/// 用户标识（`sub`）。
pub fn subject(token: &str) -> String {
    payload(token)
        .and_then(|body| {
            body["sub"]
                .as_str()
                .map(str::to_string)
                .or_else(|| body["sub"].as_i64().map(|id| id.to_string()))
        })
        .unwrap_or_default()
}
