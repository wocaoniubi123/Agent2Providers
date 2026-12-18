//! claim.status / claim：成长任务（one_time）——用于「福利与任务」的新手福利区块。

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
        .map_err(|e| Error::http(502, format!("WPS 灵犀成长任务查询失败：{}", e.message)))?;
    if response.status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀成长任务返回 HTTP {}", response.status)));
    }
    let bytes = response.bytes(2 * 1024 * 1024)
        .map_err(|e| Error::http(502, format!("WPS 灵犀成长任务读取失败：{}", e.message)))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::http(502, "WPS 灵犀成长任务不是有效 JSON"))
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

fn api_post(credentials: &credentials::Credentials, path: &str, body: &Value) -> Result<Value> {
    let url = format!("{}{}", endpoints::BASE, path);
    let headers = json!({
        "accept": "application/json, text/plain, */*",
        "content-type": "application/json",
        "user-agent": endpoints::USER_AGENT,
        "x-client-type": "lingxi_claw",
        "x-lingxi-appserver-version": endpoints::CLIENT_VERSION,
        "cookie": credentials.cookie_header(),
    });
    let response = http::open_timeout("POST", &url, headers, Some(body), 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS 灵犀请求失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024).unwrap_or_default();
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if status != 200 {
        return Err(Error::http(502, format!("WPS 灵犀请求返回 HTTP {status}：{}", value)));
    }
    Ok(value)
}

/// 体验版免费订阅（月度 800 智点）的月度权益状态。
fn monthly_task(credentials: &credentials::Credentials) -> Option<Value> {
    let value = api_post(credentials, endpoints::MONTHLY_STATUS_PATH, &json!({})).ok()?;
    let data = &value["data"];
    let status = data["status"].as_str().unwrap_or("");
    let reward = data["reward_amount"].as_i64().unwrap_or(800);
    let claimable = false; // 需要 geetest 人机验证，插件不代领
    let done = status == "claimed" || status == "auto_claim";
    let blocked = status == "manual_claim";
    let next = data["next_claim_at"].as_str().unwrap_or("");
    let message = if blocked {
        "需要人机验证（geetest），请在网页上点「立即领取」"
    } else if done {
        "体验版已发放"
    } else {
        "状态未知"
    };
    Some(json!({
        "key": "monthly_privilege",
        "title": "体验版免费订阅（月度智点）",
        "group": "福利与任务",
        "points": reward,
        "done": done,
        "claimable": claimable,
        "blocked": blocked,
        "message": message,
        "nextClaimAt": next,
    }))
}

/// 新人体验（新人智点，captcha_required: none，可自动领）。
fn new_user_trial_task(credentials: &credentials::Credentials) -> Option<Value> {
    let value = api_post(credentials, endpoints::NEW_USER_TRIAL_CHECK_PATH, &json!({})).ok()?;
    let data = &value["data"];
    let status = data["status"].as_str().unwrap_or("");
    let reward = data["reward_amount"].as_i64().unwrap_or(100);
    let claimable = status == "claimable";
    let done = status == "claimed";
    let blocked = !claimable && !done;
    let message = if claimable { "新人体验：可直接领取" } else if done { "已领取" } else if status == "ineligible" { "不符合新人体验领取条件" } else { "状态未知" };
    Some(json!({
        "key": "new_user_trial",
        "title": "新人体验（新人智点）",
        "group": "福利与任务",
        "points": reward,
        "done": done,
        "claimable": claimable,
        "blocked": blocked,
        "message": message,
    }))
}

fn growth_tasks(plan: &Value) -> Vec<Value> {
    let mut rows = Vec::new();
    let Some(tasks) = plan["data"]["tasks"].as_array() else { return rows; };
    for task in tasks {
        if task["frequency"].as_str() != Some("one_time") { continue; }
        let status = task["status"].as_str().unwrap_or("incomplete");
        let points = task["reward_amount"].as_i64().unwrap_or(0);
        rows.push(json!({
            "key": task["task_key"],
            "title": task["title"],
            "group": "成长任务",
            "points": points,
            "done": status == "claimed",
            "claimable": status == "claimable",
            "blocked": status == "incomplete" || status == "locked",
            "message": task["description"],
        }));
    }
    rows
}

fn summary(tasks: &[Value]) -> (i64, i64, i64) {
    let mut earned = 0i64;
    let mut total = 0i64;
    let mut unclaimed = 0i64;
    for row in tasks {
        let points = row["points"].as_i64().unwrap_or(0);
        total += points;
        if row["done"] == true { earned += points; }
        if row["claimable"] == true { unclaimed += 1; }
    }
    (earned, total, unclaimed)
}

/// claim.status：成长任务盘点。
pub fn status() -> Result<Value> {
    let credentials = credentials::current()?;
    let plan = api_get(&credentials, endpoints::GROWTH_PLAN_PATH)?;
    let mut tasks = growth_tasks(&plan);
    if let Some(monthly) = monthly_task(&credentials) {
        tasks.push(monthly);
    }
    if let Some(trial) = new_user_trial_task(&credentials) {
        tasks.push(trial);
    }
    let (earned, total, unclaimed) = summary(&tasks);
    // settled = 所有任务都已领取；incomplete（还没做）不算结清
    let settled = tasks.iter().all(|row| row["done"] == true);
    Ok(json!({
        "tasks": tasks,
        "earned": earned,
        "total": total,
        "unclaimed": unclaimed,
        "settled": settled,
    }))
}

/// claim：领取所有可领的成长任务。
pub fn claim_all() -> Result<Value> {
    let credentials = credentials::current()?;
    let plan = api_get(&credentials, endpoints::GROWTH_PLAN_PATH)?;
    let tasks = growth_tasks(&plan);

    let mut results: Vec<Value> = Vec::new();
    let mut claimed = 0i64;
    let mut failed = 0i64;
    let mut claimed_points = 0i64;

    for row in &tasks {
        if row["claimable"] != true { continue; }
        let key = row["key"].as_str().unwrap_or("");
        let points = row["points"].as_i64().unwrap_or(0);
        match api_claim(&credentials, key) {
            Ok(value) if value["result"].as_str() == Some("ok") || value["v7code"].as_i64() == Some(0) => {
                claimed += 1;
                claimed_points += points;
                results.push(json!({ "key": key, "ok": true, "points": points }));
            }
            Ok(value) => {
                failed += 1;
                results.push(json!({ "key": key, "ok": false, "error": format!("上游返回：{}", value) }));
            }
            Err(error) => {
                failed += 1;
                results.push(json!({ "key": key, "ok": false, "error": error.message }));
            }
        }
    }

    // 体验版免费订阅（月度权益）要 geetest 滑块，插件不代领（见 monthly_task），这里不碰它。
    let monthly = monthly_task(&credentials);
    let trial = new_user_trial_task(&credentials);
    let mut message: Option<String> = None;
    let mut monthly_note: Option<String> = None;
    // 月度权益（manual_claim）：试着领一次；没有 geetest 凭证会被 400 拒，如实记失败 + 提示
    if monthly.as_ref().is_some_and(|task| task["claimable"] == true) {
        match api_post(&credentials, endpoints::MONTHLY_CLAIM_PATH, &json!({})) {
            Ok(_) => {
                claimed += 1;
                let points = monthly.as_ref().and_then(|task| task["points"].as_i64()).unwrap_or(0);
                claimed_points += points;
                results.push(json!({ "key": "monthly_privilege", "ok": true, "points": points }));
            }
            Err(error) => {
                failed += 1;
                results.push(json!({ "key": "monthly_privilege", "ok": false,
                    "error": format!("需要人机验证（geetest），请到网页上点「立即领取」：{}", error.message) }));
                monthly_note = Some("体验版免费订阅（月度智点）需要人机验证（geetest），请到网页上点「立即领取」".to_string());
            }
        }
    } else if monthly.as_ref().is_some_and(|task| task["blocked"] == true) {
        monthly_note = Some("体验版免费订阅（月度智点）需要人机验证（geetest），请到网页上点「立即领取」".to_string());
    }
    // 新人体验（无需验证码）：claimable 时直接领
    if trial.as_ref().is_some_and(|task| task["claimable"] == true) {
        match api_post(&credentials, endpoints::NEW_USER_TRIAL_CLAIM_PATH, &json!({ "captcha_type": "none" })) {
            Ok(_) => {
                claimed += 1;
                let points = trial.as_ref().and_then(|task| task["points"].as_i64()).unwrap_or(0);
                claimed_points += points;
                results.push(json!({ "key": "new_user_trial", "ok": true, "points": points }));
            }
            Err(error) => {
                failed += 1;
                results.push(json!({ "key": "new_user_trial", "ok": false, "error": error.message }));
            }
        }
    }
    // 未完成（incomplete）的成长任务：要点到客户端里做，如实告诉用户
    let pending: Vec<String> = tasks.iter()
        .filter(|row| row["done"] != true && row["blocked"] != true && row["claimable"] != true)
        .filter_map(|row| row["title"].as_str().map(str::to_string))
        .collect();
    if !pending.is_empty() {
        message = Some(format!("还需到客户端完成 {} 项：{}", pending.len(), pending.join("、")));
    }
    if let Some(note) = monthly_note {
        message = Some(match message {
            Some(existing) => format!("{existing}；{note}"),
            None => note,
        });
    }

    let mut refreshed = api_get(&credentials, endpoints::GROWTH_PLAN_PATH)
        .map(|p| growth_tasks(&p))
        .unwrap_or_else(|_| tasks.clone());
    if let Some(task) = monthly { refreshed.push(task); }
    if let Some(task) = trial { refreshed.push(task); }
    let (earned, total, unclaimed) = summary(&refreshed);
    let settled = refreshed.iter().all(|row| row["done"] == true);

    let mut report = json!({
        "results": results,
        "claimed": claimed,
        "failed": failed,
        "claimedPoints": claimed_points,
        "tasks": refreshed,
        "earned": earned,
        "total": total,
        "unclaimed": unclaimed,
        "settled": settled,
    });
    if let Some(text) = message { report["message"] = json!(text); }
    Ok(report)
}
