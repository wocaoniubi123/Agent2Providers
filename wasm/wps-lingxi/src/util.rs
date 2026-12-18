//! 小工具：随机 trace id。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result};

pub fn trace_id() -> Result<String> {
    let value = sdk::host("random.bytes", json!({ "length": 16 }))?;
    let text = value.as_str().unwrap_or("");
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| Error::http(503, "主程序随机数格式无效"))?;
    if bytes.len() != 16 {
        return Err(Error::http(503, "主程序随机数长度无效"));
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}
