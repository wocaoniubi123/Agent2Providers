//! WPS-2 签名：Authorization = "WPS-2:<access-id>:" + sha1(APPKEY + content-md5 + content-type + date)
//! 日期用纯 Rust 换算（不引 chrono，避免 wasm-bindgen 的未授权 import）。

use md5::{Digest as Md5Digest, Md5};
use sha1::{Digest as Sha1Digest, Sha1};

use crate::endpoints;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn md5_hex(bytes: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

/// 签名值（40 位 hex）。
pub fn signature(content_md5: &str, content_type: &str, date: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(endpoints::APPKEY.as_bytes());
    hasher.update(content_md5.as_bytes());
    hasher.update(content_type.as_bytes());
    hasher.update(date.as_bytes());
    hex(&hasher.finalize())
}

/// 从 1970-01-01 起的天数 → (年, 月, 日)（Howard Hinnant 算法）。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC1123 GMT 日期，例如 "Fri, 18 Dec 2026 03:21:08 GMT"
pub fn http_date(now_ms: i64) -> String {
    let secs = now_ms.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 是周四（索引 4）
    let weekday = (days + 4).rem_euclid(7) as usize;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[(month as usize).saturating_sub(1).min(11)],
        year,
        hour,
        minute,
        second
    )
}

/// 请求签名头集合（除 cookie 外）。
pub fn signed_headers(content_md5: &str, content_type: &str, date: &str) -> serde_json::Value {
    let sig = signature(content_md5, content_type, date);
    serde_json::json!({
        "access-id": endpoints::ACCESS_ID,
        "authorization": format!("WPS-2:{}:{}", endpoints::ACCESS_ID, sig),
        "content-md5": content_md5,
        "date": date,
    })
}
