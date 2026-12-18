//! checkin.claim：Havos「签到盲盒」每日签到。
//!
//! 1) 先把背包 inventory 里还没回收的卡全部回收（`POST /api/cards/recycle {cardId,count}`）。
//! 2) 今日未签到 → `POST /api/cards/checkin` 抽一张，再把抽到的卡回收。
//! 3) 已签到且没有剩余卡 → outcome "done"。

use agent2api_wasm_sdk::{json, Result, Value};

use crate::{credentials, endpoints, net};

pub fn claim() -> Result<Value> {
    let creds = credentials::current()?;
    let token = Some(creds.access_token.as_str());

    let status = net::get(endpoints::CARDS_STATUS_PATH, token)?;
    let checked = status["today"]["checked"].as_bool() == Some(true);
    let inventory = status["collection"]["inventory"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    let mut messages: Vec<String> = Vec::new();
    let mut total_points = 0i64;
    let mut balance: Option<i64> = None;
    let mut recycled_any = false;

    // 1) 先把没回收的卡回收掉
    for item in &inventory {
        let card_id = item["cardId"].as_str().unwrap_or("").trim().to_string();
        let count = item["count"].as_i64().unwrap_or(0);
        if card_id.is_empty() || count <= 0 {
            continue;
        }
        match net::post(
            endpoints::CARDS_RECYCLE_PATH,
            token,
            &json!({ "cardId": card_id, "count": count }),
        ) {
            Ok(value) => {
                recycled_any = true;
                let points = value["points"].as_i64().unwrap_or(0);
                total_points += points;
                if let Some(next) = value["balance"].as_i64() {
                    balance = Some(next);
                }
                messages.push(format!("回收 {card_id}×{count} +{points} 积分"));
            }
            Err(error) => {
                messages.push(format!("回收 {card_id}×{count} 失败：{}", error.message));
            }
        }
    }

    // 2) 今日未签到 → 抽卡，再把抽到的卡回收
    let mut drew = false;
    if !checked {
        let drawn = net::post(endpoints::CARDS_CHECKIN_PATH, token, &json!({}))?;
        drew = true;
        if let Some(next) = drawn["balance"].as_i64() {
            balance = Some(next);
        }
        let mut card_id = drawn["cardId"].as_str()
            .or_else(|| drawn["card"]["cardId"].as_str())
            .or_else(|| drawn["card"]["id"].as_str())
            .unwrap_or("")
            .to_string();
        let mut card_name = drawn["card"]["name"].as_str()
            .or_else(|| drawn["name"].as_str())
            .unwrap_or("")
            .to_string();
        let after = net::get(endpoints::CARDS_STATUS_PATH, token).unwrap_or(Value::Null);
        if card_id.is_empty() {
            card_id = after["today"]["cardId"].as_str().unwrap_or("").to_string();
        }
        if card_name.is_empty() && !card_id.is_empty() {
            if let Ok(pool) = net::get(endpoints::CARDS_POOL_PATH, token) {
                if let Some(cards) = pool["cards"].as_array() {
                    if let Some(card) = cards.iter().find(|c| {
                        c["id"].as_str() == Some(card_id.as_str())
                            || c["cardId"].as_str() == Some(card_id.as_str())
                    }) {
                        card_name = card["name"].as_str().unwrap_or("").to_string();
                    }
                }
            }
        }
        let label = if card_name.is_empty() { card_id.clone() } else { card_name.clone() };
        if !card_id.is_empty() {
            match net::post(
                endpoints::CARDS_RECYCLE_PATH,
                token,
                &json!({ "cardId": card_id, "count": 1 }),
            ) {
                Ok(value) => {
                    recycled_any = true;
                    let points = value["points"].as_i64().unwrap_or(0);
                    total_points += points;
                    if let Some(next) = value["balance"].as_i64() {
                        balance = Some(next);
                    }
                    messages.push(format!("签到抽到 {label}，已回收 +{points} 积分"));
                }
                Err(error) => {
                    messages.push(format!("签到抽到 {label}，但回收失败：{}", error.message));
                }
            }
        } else {
            messages.push("签到成功".to_string());
        }
    }

    let outcome = if drew || recycled_any {
        "claimed"
    } else if checked {
        "done"
    } else {
        "ineligible"
    };
    let message = if messages.is_empty() {
        "今日已签到（盲盒已抽过），背包里没有未回收的卡".to_string()
    } else {
        messages.join("；")
    };
    let mut result = json!({
        "outcome": outcome,
        "message": message,
        "credit": if total_points > 0 { json!(format!("+{total_points} 积分")) } else { Value::Null },
    });
    if let Some(balance) = balance {
        result["balance"] = json!(balance);
    }
    Ok(result)
}
