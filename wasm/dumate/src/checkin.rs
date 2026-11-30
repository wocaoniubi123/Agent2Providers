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

/// 桌面端档位签到。web 端与 desktop 端在官方是两份独立的账：
/// web 端领完后 loginBonusInfo 的 hasIssued 已经为 true，桌面端仍可再领一次（已实测）。
/// 因此这条链路不看 hasIssued，只依赖本地每日一次锁，避免把桌面端误判成已领。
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
    let submitted = current.web_desktop("POST", endpoints::BONUS, None);
    match submitted {
        Ok(Value::Bool(true)) => {
            save_desktop(&current, &get_desktop()?, "claimed", &day)?;
            let status = Status::query(&current).ok();
            Ok(desktop_report(
                "claimed",
                "百度搭子桌面端档位签到已提交，官方确认成功",
                status.as_ref(),
            ))
        }
        Ok(other) => {
            save_desktop(&current, &get_desktop()?, "done", &day)?;
            let status = Status::query(&current).ok();
            let mut value = desktop_report(
                "done",
                "百度搭子桌面端今日未再发放：官方返回非 true，多数是这份今天已经领过",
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

pub fn claim_desktop() -> Result<Value> {
    match run_desktop() {
        Ok(result) => Ok(result),
        Err(error) => Ok(desktop_report("failed", &error.message, None)),
    }
}

/// 默认签到入口：一次把 web 端与桌面端两份都签掉。
/// 两端在官方是独立的账，任何一端失败都不影响另一端。
/// 返回结构沿用原 report 字段，额外挂一个 desktop 子对象，便于网关逐端展示。
/// 保留双端合并入口，日常签到不走这里（桌面端一次拿满更省一次请求）。
/// 留着的用途：万一桌面端档位不可用，把 lib.rs 的入口改回本函数即可退到 web 端拿 200。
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
