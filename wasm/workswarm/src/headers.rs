use agent2api_wasm_sdk::{json, Value};

const REQUESTS_UA: &str = "python-requests/2.34.2";
const OPENAI_UA: &str = "AsyncOpenAI/Python 2.54.0";

/// 普通接口：GET/POST JSON，冒充 python-requests。
pub fn api(token: &str) -> Value {
    json!({
        "accept": "*/*",
        "accept-encoding": "gzip, deflate",
        "connection": "keep-alive",
        "content-type": "application/json;charset=utf8",
        "user-agent": REQUESTS_UA,
        "authorization": format!("Bearer {token}")
    })
}

/// 拉取上游配置：不带授权，只声明接受 JSON。
pub fn config() -> Value {
    json!({
        "accept": "application/json",
        "accept-encoding": "gzip, deflate",
        "connection": "keep-alive",
        "user-agent": REQUESTS_UA
    })
}

/// 表单提交：不带 Authorization。
pub fn form() -> Value {
    json!({
        "accept": "*/*",
        "accept-encoding": "gzip, deflate",
        "connection": "keep-alive",
        "content-type": "application/x-www-form-urlencoded",
        "user-agent": REQUESTS_UA
    })
}

/// 对话接口：冒充 AsyncOpenAI 客户端，上游按这套头放行流式。
pub fn chat(token: &str) -> Value {
    json!({
        "accept": "text/event-stream",
        "accept-encoding": "gzip, deflate",
        "connection": "keep-alive",
        "content-type": "application/json",
        "user-agent": OPENAI_UA,
        "authorization": format!("Bearer {token}"),
        "x-stainless-arch": "other:amd64",
        "x-stainless-async": "asyncio",
        "x-stainless-lang": "python",
        "x-stainless-os": "Windows",
        "x-stainless-package-version": "2.54.0",
        "x-stainless-read-timeout": "600.0",
        "x-stainless-retry-count": "0",
        "x-stainless-runtime": "CPython",
        "x-stainless-runtime-version": "3.11.15"
    })
}
