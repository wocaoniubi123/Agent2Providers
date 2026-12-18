//! checkin.claim：WPS 灵犀成长计划里的每日登录奖励 + 每日任务。

use agent2api_wasm_sdk::{http, json, Error, Result, Value};

use crate::{credentials, endpoints};

fn api_get(credentials: &credentials::Credentials, path: &str) -> Result<Value> {
    let url = format!("{}{}", endpoints::BASE, path);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let response = http::open_timeout("GET", &url, headers, None, 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀成长计划查询失败：{}", e.message)))?;
    if response.status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀成长计划返回 HTTP {}", response.status)));
    }
    let bytes = response.bytes(2 * 1024 * 1024)
        .map_err(|e| Error::http(502, format!("WPS 灵犀成长计划读取失败：{}", e.message)))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::http(502, "WPS 灵犀成长计划不是有效 JSON"))
}

fn api_claim(credentials: &credentials::Credentials, task_key: &str) -> Result<Value> {
    let url = format!("{}{}/tasks/{}/claim", endpoints::BASE, endpoints::GROWTH_PLAN_PATH, task_key);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let response = http::open_timeout("POST", &url, headers, Some(&json!({})), 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀领取 {task_key} 失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024).unwrap_or_default();
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀领取 {task_key} 返回 HTTP {status}")));
    }
    Ok(value)
}

/// checkin.claim：领每日登录奖励 + 每日任务。
pub fn claim() -> Result<Value> {
    let credentials = credentials::current()?;
    let plan = api_get(&credentials, endpoints::GROWTH_PLAN_PATH)?;
    let data = &plan["data"];

    // 每日登录奖励：login_reward[0]
    let login = &data["login_reward"][0];
    let login_key = login["task_key"].as_str().unwrap_or("daily_check_in");
    let login_status = login["status"].as_str().unwrap_or("");

    // 每日任务：tasks 里 frequency == "daily" 的
    let mut daily_tasks: Vec<String> = Vec::new();
    if let Some(tasks) = data["tasks"].as_array() {
        for task in tasks {
            if task["frequency"].as_str() == Some("daily") && task["status"].as_str() == Some("claimable") {
                if let Some(key) = task["task_key"].as_str() {
                    daily_tasks.push(key.to_string());
                }
            }
        }
    }

    let mut claimed_points = 0i64;
    let mut messages: Vec<String> = Vec::new();
    let mut did_claim = false;

    if login_status == "claimable" {
        match api_claim(&credentials, login_key) {
            Ok(value) if value["result"].as_str() == Some("ok") || value["v7code"].as_i64() == Some(0) => {
                claimed_points += login["reward_amount"].as_i64().unwrap_or(0);
                messages.push("每日登录奖励已领".to_string());
                did_claim = true;
            }
            Ok(value) => {
                messages.push(format!("每日登录领取返回异常：{}", value));
            }
            Err(error) => {
                messages.push(format!("每日登录领取失败：{}", error.message));
            }
        }
    }

    for key in &daily_tasks {
        match api_claim(&credentials, key) {
            Ok(value) if value["result"].as_str() == Some("ok") || value["v7code"].as_i64() == Some(0) => {
                did_claim = true;
                messages.push(format!("每日任务 {key} 已领"));
            }
            Ok(value) => {
                messages.push(format!("每日任务 {key} 返回异常：{}", value));
            }
            Err(error) => {
                messages.push(format!("每日任务 {key} 领取失败：{}", error.message));
            }
        }
    }

    let outcome = if did_claim {
        "claimed"
    } else if login_status == "claimed" || login_status == "claimable" {
        "done"
    } else {
        "ineligible"
    };

    Ok(json!({
        "outcome": outcome,
        "credit": if claimed_points > 0 { Some(format!("{claimed_points} 智点")) } else { None },
        "message": if messages.is_empty() { "今日签到奖励已领完或暂无可领".to_string() } else { messages.join("；") },
    }))
}
