//! 福利与任务：WPS CoMate 每日签到 + 新手任务（plus.wps.cn ops API）。
//!
//! 接口来自 comate 网页 promotion-api（实测 200/201/204）：
//!   POST https://plus.wps.cn/ops/opsd/api/v2/policy
//!        body {"entity_param":[{"window_key":"...","utm_source":"Comate_web"}]}
//!        → windows[].data[{key,value}]
//!   GET  https://plus.wps.cn/ops/activity/api/v1/activities/{a}/missions/{m}
//!        → status: finished(可领) / received(已领) / ongoing(未完成)
//!   POST .../activities/{a}/missions/{m}/conditions  上报任务完成（201）
//!   POST .../activities/{a}/missions/{m}/awards      领奖（204）
//!
//! 窗口：
//!   comate_avatar_menu_sign               签到（activity 606 / mission 1009，+100 额度）
//!   saas_comate_onboarding_checklist      新手任务（activity 649，4 个任务 1065–1068，各 +100）
//!   saas_comate_launch_popup / right_banner  其他运营位（有 activity_id+mission_id 就一起收）

use std::collections::BTreeMap;

use agent2api_wasm_sdk::{account, http, json, Error, Result, Value};

use crate::credentials;

const POLICY_URL: &str = "https://plus.wps.cn/ops/opsd/api/v2/policy";
const ACTIVITY_BASE: &str = "https://plus.wps.cn/ops/activity/api/v1";
const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
const UTM: &str = "Comate_web";
const SIGN_WINDOW: &str = "comate_avatar_menu_sign";
const ONBOARDING_WINDOW: &str = "saas_comate_onboarding_checklist";
const OTHER_WINDOWS: &[&str] = &["saas_comate_launch_popup", "saas_comate_right_banner"];

#[derive(Clone)]
struct TaskRef {
    activity: String,
    mission: String,
    key: String,
    title: String,
}

fn request(method: &str, sid: &str, url: &str, body: Option<&Value>) -> Result<(u16, Value)> {
    let mut headers = json!({
        "accept": "application/json, text/plain, */*",
        "source": "comate",
        "user-agent": UA,
        "cookie": format!("wps_sid={sid}"),
    });
    if body.is_some() {
        headers["content-type"] = json!("application/json");
    }
    let response = http::open_timeout(method, url, headers, body, 20_000u64)
        .map_err(|e| Error::http(502, format!("WPS CoMate 福利任务请求失败：{}", e.message)))?;
    let status = response.status;
    let bytes = response.bytes(2 * 1024 * 1024).unwrap_or_default();
    let value: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    Ok((status, value))
}

fn number_str(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_string)
        .or_else(|| value.as_i64().map(|n| n.to_string()))
        .unwrap_or_default()
}

fn scan_pairs(value: &Value, out: &mut Vec<(String, String)>) {
    match value {
        Value::Object(map) => {
            let activity = map.get("activity_id").map(number_str).unwrap_or_default();
            let mission = map.get("mission_id").map(number_str).unwrap_or_default();
            if !activity.is_empty() && !mission.is_empty() {
                out.push((activity, mission));
            }
            for (_, child) in map {
                scan_pairs(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_pairs(item, out);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    scan_pairs(&parsed, out);
                }
            }
        }
        _ => {}
    }
}

/// 拉运营位策略：window_key → data 键值表。
fn policy(sid: &str) -> Result<Vec<(String, BTreeMap<String, String>)>> {
    let mut keys: Vec<&str> = vec![SIGN_WINDOW, ONBOARDING_WINDOW];
    keys.extend_from_slice(OTHER_WINDOWS);
    let entity: Vec<Value> = keys
        .iter()
        .map(|key| json!({ "window_key": key, "utm_source": UTM }))
        .collect();
    let (status, value) = request("POST", sid, POLICY_URL, Some(&json!({ "entity_param": entity })))?;
    if status != 200 {
        return Err(Error::http(502, format!("WPS CoMate 福利策略返回 HTTP {status}")));
    }
    let mut windows = Vec::new();
    if let Some(list) = value["windows"].as_array() {
        for w in list {
            let name = w["window_key"].as_str().unwrap_or("").to_string();
            let mut data = BTreeMap::new();
            if let Some(rows) = w["data"].as_array() {
                for row in rows {
                    if let (Some(k), Some(v)) = (row["key"].as_str(), row["value"].as_str()) {
                        data.insert(k.to_string(), v.to_string());
                    }
                }
            }
            windows.push((name, data));
        }
    }
    Ok(windows)
}

fn add_task(
    out: &mut Vec<TaskRef>,
    seen: &mut Vec<(String, String)>,
    activity: &str,
    mission: &str,
    key: &str,
    title: &str,
) {
    if activity.is_empty() || mission.is_empty() {
        return;
    }
    let pair = (activity.to_string(), mission.to_string());
    if seen.contains(&pair) {
        return;
    }
    seen.push(pair);
    out.push(TaskRef {
        activity: activity.to_string(),
        mission: mission.to_string(),
        key: if key.is_empty() {
            format!("comate_{activity}_{mission}")
        } else {
            key.to_string()
        },
        title: title.to_string(),
    });
}

/// 从 policy 找出所有可做的任务：签到 + 新手任务（+ 其他运营位里带 activity/mission 的）。
fn tasks_from_policy(sid: &str) -> Result<Vec<TaskRef>> {
    let windows = policy(sid)?;
    let mut out: Vec<TaskRef> = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    for (name, data) in &windows {
        let activity = data.get("activity_id").cloned().unwrap_or_default();
        if name == ONBOARDING_WINDOW {
            if let Some(content) = data.get("panel_task_content") {
                if let Ok(list) = serde_json::from_str::<Value>(content) {
                    if let Some(items) = list.as_array() {
                        for item in items {
                            add_task(
                                &mut out,
                                &mut seen,
                                &activity,
                                &number_str(&item["mission_id"]),
                                item["task_key"].as_str().unwrap_or(""),
                                item["task_title"].as_str().unwrap_or(""),
                            );
                        }
                    }
                }
            }
            continue;
        }
        if name == SIGN_WINDOW {
            add_task(
                &mut out,
                &mut seen,
                &activity,
                data.get("mission_id").map(String::as_str).unwrap_or(""),
                "daily_sign_in",
                "每日签到",
            );
            continue;
        }
        if let Some(mission) = data.get("mission_id") {
            add_task(&mut out, &mut seen, &activity, mission, "", "");
        }
        for (_, value) in data {
            let mut pairs = Vec::new();
            scan_pairs(&Value::String(value.clone()), &mut pairs);
            for (a, m) in pairs {
                add_task(&mut out, &mut seen, &a, &m, "", "");
            }
        }
    }
    Ok(out)
}

fn fetch_mission(sid: &str, activity: &str, mission: &str) -> Result<Value> {
    let url = format!("{ACTIVITY_BASE}/activities/{activity}/missions/{mission}");
    let (status, value) = request("GET", sid, &url, None)?;
    if status != 200 {
        return Err(Error::http(502, format!("WPS CoMate 任务状态返回 HTTP {status}")));
    }
    Ok(value)
}

/// 奖励额度：awards_detail[].member_number / 1000（100000 → 100）。
fn points_of(mission: &Value) -> i64 {
    if let Some(awards) = mission["awards_detail"].as_array() {
        if let Some(first) = awards.first() {
            let member = first["member_number"].as_i64().unwrap_or(0);
            if member > 0 {
                return member / 1000;
            }
        }
    }
    0
}

fn row_of(sid: &str, task: &TaskRef) -> Option<Value> {
    let mission = fetch_mission(sid, &task.activity, &task.mission).ok()?;
    let status = mission["status"].as_str().unwrap_or("");
    let title = if task.title.is_empty() {
        mission["mission_name"].as_str().unwrap_or("").to_string()
    } else {
        task.title.clone()
    };
    let points = points_of(&mission);
    let done = status == "received";
    let claimable = status == "finished";
    let message = match status {
        "received" => "已领取",
        "finished" => "可领取",
        "ongoing" => "未完成（可一键完成）",
        _ => "状态未知",
    };
    Some(json!({
        "key": task.key,
        "title": title,
        "group": "福利与任务",
        "points": points,
        "done": done,
        "claimable": claimable,
        "blocked": !done && !claimable,
        "message": message,
    }))
}

fn summary(tasks: &[Value]) -> (i64, i64, i64) {
    let mut earned = 0i64;
    let mut total = 0i64;
    let mut unclaimed = 0i64;
    for row in tasks {
        let points = row["points"].as_i64().unwrap_or(0);
        total += points;
        if row["done"] == true {
            earned += points;
        }
        if row["claimable"] == true {
            unclaimed += 1;
        }
    }
    (earned, total, unclaimed)
}

fn current_sid() -> Result<String> {
    let record = account()?;
    Ok(credentials::from_record(&record)?.wps_sid)
}

/// 领一个任务：已领 → already；finished → awards；ongoing → conditions → 再看状态 → awards。
fn claim_one(sid: &str, task: &TaskRef) -> Result<Value> {
    let mission = fetch_mission(sid, &task.activity, &task.mission)?;
    let status = mission["status"].as_str().unwrap_or("");
    let points = points_of(&mission);
    if status == "received" {
        return Ok(json!({ "key": task.key, "ok": true, "already": true, "points": points }));
    }
    if status != "finished" {
        let url = format!(
            "{ACTIVITY_BASE}/activities/{}/missions/{}/conditions",
            task.activity, task.mission
        );
        let (st, value) = request("POST", sid, &url, Some(&json!({})))?;
        if !matches!(st, 200 | 201 | 204) {
            return Err(Error::http(502, format!("WPS CoMate 任务上报返回 HTTP {st}：{value}")));
        }
        let refreshed = fetch_mission(sid, &task.activity, &task.mission)?;
        let now = refreshed["status"].as_str().unwrap_or("");
        if now == "received" {
            return Ok(json!({ "key": task.key, "ok": true, "already": true, "points": points_of(&refreshed) }));
        }
        if now != "finished" {
            return Err(Error::http(409, format!("任务「{}」尚未达到领取条件（status={now}）", task.title)));
        }
    }
    let url = format!(
        "{ACTIVITY_BASE}/activities/{}/missions/{}/awards",
        task.activity, task.mission
    );
    let (st, value) = request("POST", sid, &url, Some(&json!({})))?;
    if !matches!(st, 200 | 201 | 204) {
        return Err(Error::http(502, format!("WPS CoMate 领奖返回 HTTP {st}：{value}")));
    }
    Ok(json!({ "key": task.key, "ok": true, "points": points }))
}

/// checkin.claim：每日签到（签到窗口 activity/mission）。
pub fn checkin_claim() -> Result<Value> {
    let sid = current_sid()?;
    let windows = policy(&sid)?;
    let Some((_, data)) = windows.iter().find(|(name, _)| name == SIGN_WINDOW) else {
        return Ok(json!({ "outcome": "ineligible", "message": "没有找到签到活动" }));
    };
    let activity = data.get("activity_id").cloned().unwrap_or_default();
    let mission = data.get("mission_id").cloned().unwrap_or_default();
    if activity.is_empty() || mission.is_empty() {
        return Ok(json!({ "outcome": "ineligible", "message": "签到活动缺少 activity_id / mission_id" }));
    }
    let task = TaskRef {
        activity,
        mission,
        key: "daily_sign_in".to_string(),
        title: "每日签到".to_string(),
    };
    let current = fetch_mission(&sid, &task.activity, &task.mission)?;
    let status = current["status"].as_str().unwrap_or("");
    let points = points_of(&current);
    if status == "received" {
        return Ok(json!({ "outcome": "done", "message": "今日签到奖励已领" }));
    }
    match claim_one(&sid, &task) {
        Ok(_) => Ok(json!({
            "outcome": "claimed",
            "credit": if points > 0 { Some(format!("{points} 额度")) } else { None },
            "message": if points > 0 { format!("签到成功，+{points} 额度") } else { "签到成功".to_string() },
        })),
        Err(error) => Ok(json!({ "outcome": "failed", "message": format!("签到领取失败：{}", error.message) })),
    }
}

/// claim.status：福利与任务盘点（签到 + 新手任务 + 其他运营位任务）。
pub fn status() -> Result<Value> {
    let sid = current_sid()?;
    let refs = tasks_from_policy(&sid)?;
    let mut tasks: Vec<Value> = Vec::new();
    for task in &refs {
        if let Some(row) = row_of(&sid, task) {
            tasks.push(row);
        }
    }
    let (earned, total, unclaimed) = summary(&tasks);
    let settled = !tasks.is_empty() && tasks.iter().all(|row| row["done"] == true);
    Ok(json!({
        "tasks": tasks,
        "earned": earned,
        "total": total,
        "unclaimed": unclaimed,
        "settled": settled,
    }))
}

/// claim：一键完成并领取福利与任务里所有可做的任务。
pub fn claim_all() -> Result<Value> {
    let sid = current_sid()?;
    let refs = tasks_from_policy(&sid)?;
    let mut results: Vec<Value> = Vec::new();
    let mut claimed = 0i64;
    let mut failed = 0i64;
    let mut claimed_points = 0i64;
    for task in &refs {
        match fetch_mission(&sid, &task.activity, &task.mission) {
            Ok(mission) if mission["status"].as_str() == Some("received") => {
                results.push(json!({ "key": task.key, "ok": true, "already": true }));
                continue;
            }
            Ok(_) => {}
            Err(error) => {
                failed += 1;
                results.push(json!({ "key": task.key, "ok": false, "error": error.message }));
                continue;
            }
        }
        match claim_one(&sid, task) {
            Ok(value) => {
                if value["already"] != true {
                    claimed += 1;
                    claimed_points += value["points"].as_i64().unwrap_or(0);
                    results.push(json!({ "key": task.key, "ok": true, "points": value["points"] }));
                } else {
                    results.push(json!({ "key": task.key, "ok": true, "already": true }));
                }
            }
            Err(error) => {
                failed += 1;
                results.push(json!({ "key": task.key, "ok": false, "error": error.message }));
            }
        }
    }
    let mut tasks: Vec<Value> = Vec::new();
    for task in &refs {
        if let Some(row) = row_of(&sid, task) {
            tasks.push(row);
        }
    }
    let (earned, total, unclaimed) = summary(&tasks);
    let settled = !tasks.is_empty() && tasks.iter().all(|row| row["done"] == true);
    let mut report = json!({
        "results": results,
        "claimed": claimed,
        "failed": failed,
        "claimedPoints": claimed_points,
        "tasks": tasks,
        "earned": earned,
        "total": total,
        "unclaimed": unclaimed,
        "settled": settled,
    });
    if failed > 0 {
        report["message"] = json!(format!("{failed} 个任务未成功，详情见 results"));
    }
    Ok(report)
}
