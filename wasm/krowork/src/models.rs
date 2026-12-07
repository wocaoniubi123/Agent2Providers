//! 上游请求头与模型目录。
//!
//! 模型表是两层结构：`slots[地区][槽位] → model_id` 指到 backend，
//! `models[backend]` 才有能力、窗口和 `proxy_path`。用户真正能调的是槽位，
//! 但上游对 `model` 字段同时接受槽位名和 backend 名。
//!
//! 对外 model id 直接用 **backend 名**：上游一定认，不需要任何反查表，
//! 也就不存在「查错表落到另一个型号」的风险。可读名放 `label` 给界面显示。

use crate::{endpoints, network};
use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

/// 拼上游请求头。少一个上游就打不通或行为异常。
pub fn headers(id_token: &str, user_id: &str, device_id: &str, model: &str) -> Value {
    let extra = json!({
        "source": endpoints::CLIENT_SOURCE,
        "app_name": endpoints::CLIENT_APP,
        "client_version": endpoints::CLIENT_VERSION,
        "lang": endpoints::CLIENT_LANG,
    });
    let mut head = json!({
        "Authorization": format!("Bearer {id_token}"),
        "Content-Type": "application/json",
        "Accept": "application/json",
        "x-source": endpoints::CLIENT_SOURCE,
        "x-app": endpoints::CLIENT_APP,
        "x-user-id": user_id,
        "x-device-id": device_id,
        "x-extra": serde_json::to_string(&extra).unwrap_or_default(),
    });
    if !model.is_empty() {
        head["x-model"] = json!(model);
    }
    head
}

/// 拉一次模型表原文。
pub fn fetch(id_token: &str, user_id: &str, device_id: &str) -> Result<Value> {
    let url = format!("{}{}", endpoints::ORIGIN_LLM, endpoints::PATH_MODEL_MAP);
    let reply = network::json(
        "GET",
        &url,
        headers(id_token, user_id, device_id, ""),
        None,
        4 * 1024 * 1024,
    )?;
    Ok(reply.value)
}

/// 从 `window` 里挑第一个有值的窗口大小。
fn window_of(spec: &Value) -> i64 {
    for key in ["nominal", "max_input", "context", "context_window", "contextWindow"] {
        if let Some(value) = spec[key].as_i64().filter(|value| *value > 0) {
            return value;
        }
    }
    0
}

fn display_of(spec: Option<&Value>) -> Option<String> {
    spec.and_then(|spec| spec["display_name"].as_str())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// 把一条模型整理成宿主认的形状。
fn item(backend: &str, slot: &str, slot_spec: Option<&Value>, base: Option<&Value>) -> Value {
    let readable = endpoints::readable_name(backend);
    let label = display_of(slot_spec)
        .or_else(|| display_of(base))
        .unwrap_or_else(|| readable.clone());
    let context = base.map(|base| window_of(&base["window"])).unwrap_or(0);
    let output = base
        .and_then(|base| base["max_output_tokens"].as_i64())
        .filter(|value| *value > 0)
        .unwrap_or(0);
    let caps = base.map(|base| base["capabilities"].clone()).unwrap_or(json!({}));
    let mut row = json!({ "id": backend, "label": label, "name": label });
    if context > 0 {
        row["maxInputTokens"] = json!(context);
        row["contextWindow"] = json!(context);
    }
    if output > 0 {
        row["maxOutputTokens"] = json!(output);
        row["max_tokens"] = json!(output);
    }
    if !slot.is_empty() {
        row["slot"] = json!(slot);
    }
    if caps["supports_image_input"] == true {
        row["supportsImages"] = json!(true);
    }
    if caps["supports_thinking"] == true || caps["supports_reasoning"] == true {
        row["supportsReasoning"] = json!(true);
    }
    if caps["supports_tool_calling"] == true {
        row["supportsToolCall"] = json!(true);
    }
    row
}

/// 把模型表原文整理成 `/v1/models` 要的列表。
///
/// **只列当前地区（cn）的槽位**，不碰 `models` 里剩下的条目。
/// `models` 是两个地区共用的一张全量表（63 条），里面有 `ds4-flash-global`、
/// `glm-5.3-global-klink-check` 这些国际站型号；把它们一并列出来，用户会看到
/// 一堆在本站调不通的模型。真正「这个地区能调什么」只由 `slots[region]` 决定。
///
/// 槽位指向的 backend 不在 `models` 里时仍然登记，避免整表丢弃。
pub fn build(map: &Value) -> Vec<Value> {
    let models = map["models"].as_object();
    let Some(slots) = map["slots"]["cn"].as_object() else {
        return Vec::new();
    };
    let mut out: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for (slot, spec) in slots {
        let backend = spec["model_id"].as_str().map(str::trim).unwrap_or("");
        let backend = if backend.is_empty() { slot.as_str() } else { backend };
        // 同一个 backend 被多个槽位引用时只留第一条 —— 调用结果完全一样。
        if seen.iter().any(|id| id == backend) {
            continue;
        }
        let base = models.and_then(|models| models.get(backend));
        out.push(item(backend, slot, Some(spec), base));
        seen.push(backend.to_string());
        if out.len() >= 512 {
            break;
        }
    }
    out
}

/// 上游一条都没有时给一个兜底，免得列表整个空掉、界面上看着像插件坏了。
///
/// 用槽位名而不是 backend 名：槽位是上游对外的稳定接口，`defaults` 里
/// `default_slot_per_region.cn` 也指的就是它。
pub fn fallback() -> Vec<Value> {
    vec![json!({ "id": "krow-model-n", "label": "DeepSeek V4.1 Flash", "name": "DeepSeek V4.1 Flash" })]
}

/// 模型 → 上游端点前缀的缓存键。
///
/// 每个模型自带 `proxy_path`（`/deepseek/v2`、`/ks/v1`、`/glm/v1` 这类），
/// 转发必须走它。实测同一个模型名打到 `/deepseek/v2` 和 `/ks/v1` 会落到
/// **两个不同的后端实例**（返回的 `model` 字段一个是 `deepseek-v4-pro`、
/// 一个是 `deepseek-v4-pro-ga-260813`），走错路径虽然也能出结果，
/// 但计费口径与能力集就跟着跑偏了。
const ROUTES_KEY: &str = "krowork.routes";
const ROUTES_SCHEMA: u32 = 1;
const ROUTES_TTL_MS: i64 = 10 * 60 * 1000;

fn routes_of(map: &Value) -> Value {
    let mut table = serde_json::Map::new();
    if let Some(models) = map["models"].as_object() {
        for (backend, spec) in models {
            let prefix = spec["proxy_path"].as_str().map(str::trim).unwrap_or("");
            if !prefix.is_empty() && prefix.len() <= 256 {
                table.insert(backend.clone(), json!(prefix));
            }
        }
    }
    Value::Object(table)
}

fn cached_routes() -> Option<Value> {
    let snapshot = sdk::state::get(sdk::state::Scope::Account, ROUTES_KEY, ROUTES_SCHEMA).ok()?;
    let saved = &snapshot.value;
    if saved["routes"].is_object()
        && saved["expiresAt"]
            .as_i64()
            .is_some_and(|at| at > sdk::now())
    {
        return Some(saved["routes"].clone());
    }
    None
}

fn store_routes(routes: &Value) {
    let Ok(snapshot) = sdk::state::get(sdk::state::Scope::Account, ROUTES_KEY, ROUTES_SCHEMA) else {
        return;
    };
    let value = json!({
        "routes": routes,
        "expiresAt": sdk::now().saturating_add(ROUTES_TTL_MS),
    });
    let _ = sdk::state::compare_exchange(
        sdk::state::Scope::Account,
        ROUTES_KEY,
        ROUTES_SCHEMA,
        snapshot.revision,
        value,
        ROUTES_TTL_MS,
    );
}

/// 某个模型该走哪个端点前缀。
///
/// 缓存里没有（首次请求、或过了 10 分钟）就拉一次模型表 —— 那份表 44 KB，
/// 不能每个请求拉一次。全都失败时回落到聚合前缀 `/ks/v1`，聚合网关也认
/// backend 名，只是可能落到另一套后端实例上。
pub fn route_of(id_token: &str, user_id: &str, device_id: &str, model: &str) -> String {
    let table = cached_routes().or_else(|| {
        let map = fetch(id_token, user_id, device_id).ok()?;
        let routes = routes_of(&map);
        store_routes(&routes);
        Some(routes)
    });
    table
        .as_ref()
        .and_then(|table| table[model].as_str())
        .map(str::to_string)
        .unwrap_or_else(|| crate::endpoints::DEFAULT_CHAT_PREFIX.to_string())
}

pub fn cached() -> Result<Value> {
    let cached = sdk::catalog::cached()?;
    if cached["models"].is_array() && cached["meta"].is_object() {
        Ok(json!({ "models": cached["models"], "meta": cached["meta"] }))
    } else {
        Ok(json!({
            "models": fallback(),
            "meta": { "remote": false, "refreshed_at": 0 }
        }))
    }
}

fn outcome(list: Value, message: String) -> Value {
    let count = list["models"].as_array().map(Vec::len).unwrap_or(0);
    json!({
        "models": list["models"],
        "meta": { "remote": false, "refreshed_at": sdk::now() },
        "refreshed": false,
        "count": count,
        "message": message,
    })
}

/// 重新拉一次模型表。拉失败保留旧目录，只把失败原因带出去。
pub fn refresh() -> Result<Value> {
    let record = sdk::account()?;
    let credential = crate::token::peek(&record["secret"])?;
    let map = match fetch(&credential.id_token, &credential.user_id, &credential.device_id) {
        Ok(map) => map,
        Err(error) => return Ok(outcome(cached()?, error.message)),
    };
    let list = build(&map);
    if list.is_empty() {
        return Ok(outcome(cached()?, "上游模型表是空的".to_string()));
    }
    Ok(sdk::catalog::refreshed(list))
}
