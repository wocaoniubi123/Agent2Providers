use agent2api_wasm_sdk::{
    self as sdk, json,
    state::{self, Scope, Snapshot},
    Error, Result, Value,
};

use crate::{account, endpoints, util};

const KEY: &str = "dumateDailyBonus";

pub struct Status {
    pub issued: bool,
    pub day: String,
    pub days: Vec<String>,
    pub total_points: Option<f64>,
    pub total_times: Option<f64>,
    pub month_points: Option<f64>,
}

impl Status {
    pub fn query(current: &account::Snapshot) -> Result<Self> {
        let day = util::date(util::now()?)?;
        let value = current.web("GET", endpoints::BONUS_INFO, None)?;
        if util::date(util::now()?)? != day {
            return Err(Error::http(
                409,
                "百度搭子签到查询跨过了零点，未提交签到，请刷新后重试",
            ));
        }
        let issued = value
            .get("hasIssued")
            .or_else(|| value.get("has_issued"))
            .and_then(Value::as_bool)
            .ok_or_else(|| Error::http(502, "百度搭子未返回明确的今日签到状态，未提交签到"))?;
        let days = value
            .get("signInDays")
            .or_else(|| value.get("sign_in_days"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(366)
            .filter_map(Value::as_str)
            .filter(|date| chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok())
            .map(str::to_string)
            .collect();
        Ok(Self {
            issued,
            day,
            days,
            total_points: util::number(value.get("totalPoints").unwrap_or(&value["total_points"])),
            total_times: util::number(value.get("totalTimes").unwrap_or(&value["total_times"])),
            month_points: util::number(value.get("monthPoints").unwrap_or(&value["month_points"])),
        })
    }
}

fn get() -> Result<Snapshot> {
    let value = state::get(Scope::Account, KEY, 1)?;
    if !value.compatible {
        return Err(Error::http(409, "百度搭子签到记录版本不兼容，未提交签到"));
    }
    Ok(value)
}

fn save(current: &account::Snapshot, value: &Snapshot, state_name: &str, day: &str) -> Result<()> {
    current.unchanged()?;
    if !value.compatible
        || !state::compare_exchange(
            Scope::Account,
            KEY,
            1,
            value.revision,
            json!({ "day": day, "identity": current.identity, "state": state_name, "at": util::now()? }),
            0,
        )?
    {
        return Err(Error::http(409, "百度搭子签到记录已变化，未重复提交签到"));
    }
    Ok(())
}

pub fn saved(current: &account::Snapshot, status: &Status) -> Result<String> {
    let saved = get()?;
    Ok(
        if saved.value["day"] == status.day && saved.value["identity"] == current.identity {
            saved.value["state"].as_str().unwrap_or("").to_string()
        } else {
            String::new()
        },
    )
}

fn report(outcome: &str, message: &str, status: Option<&Status>) -> Value {
    json!({ "outcome": outcome, "message": message, "credit": null, "streak": null,
        "totalPoints": status.and_then(|status| status.total_points),
        "totalTimes": status.and_then(|status| status.total_times),
        "monthPoints": status.and_then(|status| status.month_points),
        "signInDays": status.map(|status| &status.days) })
}

fn run(expected_day: Option<&str>) -> Result<Value> {
    let _lock = sdk::AccountLock::acquire()?;
    let current = account::current()?;
    current.verify()?;
    let before = Status::query(&current)?;
    if expected_day.is_some_and(|day| day != before.day) {
        return Ok(report(
            "inactive",
            "百度搭子签到日期已变化，请刷新后重新选择",
            Some(&before),
        ));
    }
    let previous = get()?;
    let saved =
        if previous.value["day"] == before.day && previous.value["identity"] == current.identity {
            previous.value["state"].as_str().unwrap_or("")
        } else {
            ""
        };
    if before.issued {
        save(&current, &previous, "claimed", &before.day)?;
        return Ok(report(
            "done",
            "官方确认今日登录积分已发放，本次没有重复领取",
            Some(&before),
        ));
    }
    if matches!(saved, "confirming" | "claimed") {
        return Ok(report(
            "inactive",
            "百度搭子上次签到结果待确认，只查询状态，不重复提交",
            Some(&before),
        ));
    }
    save(&current, &previous, "confirming", &before.day)?;
    if util::date(util::now()?)? != before.day {
        return Ok(report(
            "inactive",
            "签到日期刚刚变化，未提交签到，请刷新后重试",
            Some(&before),
        ));
    }
    let submitted = current.web("POST", endpoints::BONUS, None);
    if matches!(submitted, Ok(Value::Bool(true))) {
        save(&current, &get()?, "claimed", &before.day)?;
        return Ok(report(
            "claimed",
            "官方已确认今日登录积分发放，本次不会因后续查询失败再次领取",
            Some(&before),
        ));
    }
    let after = Status::query(&current);
    if let Ok(after) = &after {
        if after.day == before.day && after.issued {
            save(&current, &get()?, "claimed", &before.day)?;
            return Ok(report(
                "claimed",
                "官方已确认今日登录积分发放；奖励金额不按余额差估算",
                Some(after),
            ));
        }
    }
    if let Err(error) = submitted {
        if matches!(
            error.code.as_deref(),
            Some(
                "dumate_upstream"
                    | "dumate_rate_limited"
                    | "dumate_quota_exhausted"
                    | "dumate_content_blocked"
            )
        ) && error
            .status
            .is_some_and(|status| (400..500).contains(&status))
        {
            save(&current, &get()?, "rejected", &before.day)?;
            return Ok(report("failed", &error.message, after.as_ref().ok()));
        }
    }
    Ok(report(
        "inactive",
        "签到已提交但结果尚未确认，稍后可再次查询；不会自动重复领取",
        after.as_ref().ok(),
    ))
}

pub fn claim_for(expected_day: Option<&str>) -> Result<Value> {
    match run(expected_day) {
        Ok(result) => Ok(result),
        Err(error) => Ok(report("failed", &error.message, None)),
    }
}

const KEY_DESKTOP: &str = "dumateDailyBonusDesktop";

fn get_desktop() -> Result<Snapshot> {
    let value = state::get(Scope::Account, KEY_DESKTOP, 1)?;
    if !value.compatible {
        return Err(Error::http(409, "百度搭子桌面端签到记录版本不兼容，未提交签到"));
    }
    Ok(value)
}

fn save_desktop(
    current: &account::Snapshot,
    value: &Snapshot,
    state_name: &str,
    day: &str,
) -> Result<()> {
    current.unchanged()?;
    if !value.compatible
        || !state::compare_exchange(
            Scope::Account,
            KEY_DESKTOP,
            1,
            value.revision,
            json!({ "day": day, "identity": current.identity, "state": state_name, "at": util::now()? }),
            0,
        )?
    {
        return Err(Error::http(409, "百度搭子桌面端签到记录已变化，未重复提交签到"));
    }
    Ok(())
}

fn saved_desktop(current: &account::Snapshot, day: &str) -> Result<String> {
    let saved = get_desktop()?;
    Ok(
        if saved.value["day"] == day && saved.value["identity"] == current.identity {
            saved.value["state"].as_str().unwrap_or("").to_string()
        } else {
            String::new()
        },
    )
}

fn desktop_report(outcome: &str, message: &str, status: Option<&Status>) -> Value {
    let mut value = report(outcome, message, status);
    value["client"] = json!("desktop");
    value
}

/// 桌面端档位签到。官方规则是每个账号每天最多 500：
/// web 端先签只能拿 200，此时 loginBonusInfo 的 hasIssued 已是 true，桌面端仍可再补 300（已实测）；
/// 桌面端先签则一次拿满 500。总额 500 封顶，不分两本账。
/// 这条链路不拿 hasIssued 当「已领」的拦截条件，只依赖本地每日一次锁，避免把桌面端误判成已领；
/// 本次到账金额取 totalPoints 的签前/签后差值，不靠 hasIssued 推断。
fn run_desktop() -> Result<Value> {
    let _lock = sdk::AccountLock::acquire()?;
    let current = account::current()?;
    current.verify()?;
    let day = util::date(util::now()?)?;
    let previous = get_desktop()?;
    let saved =
        if previous.value["day"] == day && previous.value["identity"] == current.identity {
            previous.value["state"].as_str().unwrap_or("")
        } else {
            ""
        };
    if matches!(saved, "claimed" | "confirming" | "done") {
        let status = Status::query(&current).ok();
        return Ok(desktop_report(
            "done",
            "百度搭子桌面端今日已提交过，本次没有重复领取",
            status.as_ref(),
        ));
    }
    save_desktop(&current, &previous, "confirming", &day)?;
    if util::date(util::now()?)? != day {
        let status = Status::query(&current).ok();
        return Ok(desktop_report(
            "inactive",
            "签到日期刚刚变化，未提交签到，请刷新后重试",
            status.as_ref(),
        ));
    }
    // 签之前取一次累计积分（totalPoints），签成功后在同一次回查里再取一次，两次做差就是本次实际到账。
    // 这两次 Status::query 本来就在跑（签前判状态、签后回查），这里只是多读响应里已有的一个字段，没有新增请求。
    // totalPoints 只统计签到发放、不掺活动奖励，所以差值可以直接当本次签到所得；取不到就退化成不给数字。
    let before_points = Status::query(&current)
        .ok()
        .and_then(|status| status.total_points);
    let submitted = current.web_desktop("POST", endpoints::BONUS, None);
    match submitted {
        Ok(Value::Bool(true)) => {
            save_desktop(&current, &get_desktop()?, "claimed", &day)?;
            let after = Status::query(&current).ok();
            let after_points = after.as_ref().and_then(|status| status.total_points);
            let delta = match (before_points, after_points) {
                (Some(start), Some(end)) if end >= start => Some((end - start).round() as i64),
                _ => None,
            };
            let message = match delta {
                Some(500) => "百度搭子桌面端档位领取成功，今日 +500".to_string(),
                Some(300) => "百度搭子桌面端档位补领成功，今日 +300".to_string(),
                Some(0) => "百度搭子桌面端官方未发放，今日额度已领满（本次 +0）".to_string(),
                Some(value) => format!("百度搭子桌面端领取成功，今日 +{value}"),
                None => "百度搭子桌面端档位已提交，积分以官方明细为准".to_string(),
            };
            Ok(desktop_report("claimed", &message, after.as_ref()))
        }
        Ok(other) => {
            save_desktop(&current, &get_desktop()?, "done", &day)?;
            let status = Status::query(&current).ok();
            let mut value = desktop_report(
                "done",
                "百度搭子桌面端官方未发放，今日额度可能已领满（返回非 true）",
                status.as_ref(),
            );
            value["reply"] = other;
            Ok(value)
        }
        Err(error) => {
            save_desktop(&current, &get_desktop()?, "rejected", &day)?;
            let status = Status::query(&current).ok();
            Ok(desktop_report("failed", &error.message, status.as_ref()))
        }
    }
}

/// 桌面端签到入口。桌面端抛错时自动退一次 web 端拿 200 保底：
/// 兜底成功就按兜底自己的 outcome 上报，message 写清「桌面端失败，已退到 web 端领取 200」；
/// 兜底也失败才报 failed，message 里两条错误都带上。桌面端原始错误另存在 desktopError 字段，不吞。
pub fn claim_desktop() -> Result<Value> {
    match run_desktop() {
        Ok(result) => Ok(result),
        Err(error) => {
            let desktop_error = error.message;
            let fallback = claim_for(None)?;
            let outcome = fallback["outcome"].as_str().unwrap_or("failed");
            let web_message = fallback["message"].as_str().unwrap_or("").to_string();
            let message = if outcome == "failed" {
                format!("桌面端失败（{desktop_error}），web 端兜底也失败（{web_message}）")
            } else {
                format!("桌面端失败（{desktop_error}），已退到 web 端领取 200：{web_message}")
            };
            let mut value = fallback.clone();
            value["client"] = json!("desktop");
            value["outcome"] = json!(outcome);
            value["message"] = json!(message);
            value["desktopError"] = json!(desktop_error);
            value["fallbackClient"] = json!("web");
            Ok(value)
        }
    }
}

/// 双端合并签到入口：先签 web 端（200）再补桌面端（300）。
/// 官方规则是每个账号每天最多 500：桌面端先签一次直接拿满 500，web 端那份已包含在内；
/// 反过来 web 端先签只能拿 200，再由桌面端补 300。总额 500 封顶，不分两本账。
/// 返回结构沿用原 report 字段，额外挂一个 desktop 子对象，便于网关逐端展示。
/// 日常签到不走这里（桌面端一次拿满更省一次请求）；claim_desktop 自带 web 端兜底，
/// 本函数只作为排查与手动回退用的合并入口保留。
#[allow(dead_code)]
pub fn claim_both() -> Result<Value> {
    let mut web = claim_for(None)?;
    let desktop = claim_desktop()?;
    let web_outcome = web["outcome"].as_str().unwrap_or("").to_string();
    let desktop_outcome = desktop["outcome"].as_str().unwrap_or("").to_string();
    let web_message = web["message"].as_str().unwrap_or("").to_string();
    let desktop_message = desktop["message"].as_str().unwrap_or("").to_string();
    // 结果语义按「有成功就报成功」优先，其次报失败，再次报已领过。
    // 只压成 claimed / inactive 两种会丢掉 done 与 failed：done 被说成待确认，failed 被吞掉。
    let outcome = if web_outcome == "claimed" || desktop_outcome == "claimed" {
        "claimed"
    } else if web_outcome == "failed" || desktop_outcome == "failed" {
        "failed"
    } else if web_outcome == "done" || desktop_outcome == "done" {
        "done"
    } else {
        "inactive"
    };
    web["client"] = json!("both");
    web["outcome"] = json!(outcome);
    web["message"] = json!(format!("web 端：{}；桌面端：{}", web_message, desktop_message));
    web["desktop"] = desktop;
    Ok(web)
}

pub fn info() -> Result<Value> {
    let current = account::current()?;
    let status = Status::query(&current)?;
    Ok(
        json!({ "day": status.day, "hasIssued": status.issued, "signInDays": status.days,
        "totalPoints": status.total_points, "totalTimes": status.total_times,
        "monthPoints": status.month_points, "savedState": saved(&current, &status)?,
        "desktopSavedState": saved_desktop(&current, &status.day)? }),
    )
}
