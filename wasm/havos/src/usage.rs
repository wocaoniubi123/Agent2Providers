//! usage.query：Havos 积分余额（GET /api/points/balance）。

use agent2api_wasm_sdk::{json, Result, Value};

use crate::{credentials, endpoints, net};

pub fn query() -> Result<Value> {
    let creds = credentials::current()?;
    let payload = net::get(endpoints::BALANCE_PATH, Some(&creds.access_token))?;
    let balance = payload["balance"].as_f64();
    let total_used = payload["totalUsed"].as_f64();
    let plan = payload["plan"].as_str().unwrap_or("");
    let expires_at = payload["expiresAt"].as_str().unwrap_or("");

    let mut report = json!({
        "available": balance,
        "unit": "points",
        "wallets": [],
        "quotaSources": [],
        "credits": [],
    });
    if let Some(value) = balance {
        report["wallets"] = json!([
            { "type": "available", "displayName": "Havos 积分", "balance": value }
        ]);
        report["quotaSources"] = json!([{
            "id": "havos",
            "provider": endpoints::PROVIDER,
            "label": "Havos 积分",
            "unit": "points",
            "remaining": value,
            "total": Value::Null,
            "used": total_used,
        }]);
    } else {
        report["message"] = json!("Havos 余额接口没有返回有效的 balance，保留为空；未记为 0");
    }
    if !plan.is_empty() || !expires_at.is_empty() {
        report["subscription"] = json!({ "plan": plan, "expiresAt": expires_at });
    }
    Ok(report)
}
