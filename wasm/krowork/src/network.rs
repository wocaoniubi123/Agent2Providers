//! 受控 HTTP。错误一律不外泄令牌、Cookie 或完整响应正文。
//!
//! 宿主把插件的 HTTP 客户端钉成了「不跟随 3xx」（`redirect::Policy::none()`），
//! 登录第 4 步那个 302 因此能原样收到，`Location` 就在响应头里。

use agent2api_wasm_sdk::{http, Error, Result, Value};

/// 发出去的正文形态。
pub enum Body<'a> {
    /// `application/json`
    Json(&'a Value),
    /// `application/x-www-form-urlencoded`，按顺序拼字段
    Form(Vec<(&'a str, String)>),
}

impl Body<'_> {
    fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Body::Json(value) => serde_json::to_vec(value)
                .map_err(|_| Error::http(400, "请求正文序列化失败")),
            Body::Form(fields) => {
                let mut out = String::new();
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push('&');
                    }
                    out.push_str(&url_encode(key));
                    out.push('=');
                    out.push_str(&url_encode(value));
                }
                Ok(out.into_bytes())
            }
        }
    }
}

/// 按 `application/x-www-form-urlencoded` 的规则转义。
///
/// 空格编成 `%20`（不是 `+`）：Keycloak 两边都认，但 `%20` 在 query 里更安全，
/// 而手机号里的 `+86` 必须编成 `%2B`，否则会被当成空格吃掉。
pub fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 一次「读页面」的结果：登录流程要的东西全在这里。
pub struct Page {
    pub status: u16,
    pub body: String,
    pub location: String,
    /// `(名字, 值)`，已去掉 `Path` / `Expires` 等属性
    pub cookies: Vec<(String, String)>,
}

/// 发一个请求并读完全部响应头与正文。
///
/// 上限 2 MiB：登录页与错误页都远小于这个数，真超了说明打到了别的东西。
pub fn page(method: &str, url: &str, headers: Value, body: Option<Body<'_>>) -> Result<Page> {
    let mut headers = headers;
    let encoded = body.as_ref().map(Body::encode).transpose()?;
    if let Some(fields) = headers.as_object_mut() {
        fields.retain(|name, _| !name.eq_ignore_ascii_case("content-type"));
        let content_type = match &body {
            Some(Body::Json(_)) => Some("application/json"),
            Some(Body::Form(_)) => Some("application/x-www-form-urlencoded"),
            None => None,
        };
        if let Some(value) = content_type {
            fields.insert("Content-Type".into(), Value::String(value.into()));
        }
    }
    let response = match encoded {
        Some(bytes) => http::open_raw(method, url, headers, Some(&bytes)),
        None => http::open(method, url, headers, None),
    }
    .map_err(|mut error| {
        error.message = "KroWork 网络请求未完成".into();
        error
    })?;
    let status = response.status;
    let location = response
        .header_values("location")
        .first()
        .map(|value| value.to_string())
        .unwrap_or_default();
    let mut cookies = Vec::new();
    for header in response.header_values("set-cookie") {
        if let Some(pair) = cookie_pair(header) {
            cookies.push(pair);
        }
    }
    let bytes = response.bytes(2 * 1024 * 1024).map_err(|mut error| {
        error.message = "KroWork 响应读取失败或过大".into();
        error
    })?;
    Ok(Page {
        status,
        body: String::from_utf8_lossy(&bytes).to_string(),
        location,
        cookies,
    })
}

/// 从一个 `Set-Cookie` 头里抠出 `名字=值`，丢掉 `Path` / `Domain` / `Expires` 这些属性。
fn cookie_pair(header: &str) -> Option<(String, String)> {
    let first = header.split(';').next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
        return None;
    }
    Some((name.to_string(), value.trim().to_string()))
}

/// 把 Cookie 列表拼成请求头要的形状。
pub fn cookie_header(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// 从 `Location` 里取查询参数（`code` / `state` 这类）。
pub fn query_of(location: &str, key: &str) -> String {
    let Some(query) = location.split_once('?').map(|(_, rest)| rest) else {
        return String::new();
    };
    let query = query.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == key {
            return percent_decode(value);
        }
    }
    String::new()
}

/// 解 `%XX`。只处理 ASCII 与常见的多字节序列，够读授权码和 state 用。
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// JSON 接口的一次回应。
pub struct Reply {
    pub value: Value,
}

impl Reply {
    pub fn message(&self) -> String {
        for key in ["message", "msg", "detail"] {
            if let Some(text) = self.value[key].as_str().filter(|text| !text.is_empty()) {
                return text.to_string();
            }
        }
        if let Some(text) = self.value["error"]["message"].as_str() {
            return text.to_string();
        }
        String::new()
    }
}

/// 发一个 JSON 请求并解析回应。非 2xx 直接当错误抛出。
pub fn json(
    method: &str,
    url: &str,
    headers: Value,
    body: Option<&Value>,
    limit: usize,
) -> Result<Reply> {
    let response = http::open(method, url, headers, body).map_err(|mut error| {
        error.message = "KroWork 网络请求未完成".into();
        error
    })?;
    let status = response.status;
    let bytes = response.bytes(limit).map_err(|mut error| {
        error.message = "KroWork 响应读取失败或过大".into();
        error
    })?;
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let replied = Reply { value };
    if !(200..300).contains(&status) {
        let detail = replied.message();
        let message = if detail.is_empty() {
            format!("KroWork 上游返回 {status}")
        } else {
            format!("KroWork 上游返回 {status}：{detail}")
        };
        return Err(Error::http(status, message.chars().take(400).collect::<String>())
            .with_code("upstream_error"));
    }
    Ok(replied)
}
