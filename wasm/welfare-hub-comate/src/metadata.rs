//! provider 元数据：能力位、登录方式、账号特性、默认模型。

use agent2api_wasm_sdk::{error_rules, json, Value};

use crate::endpoints;
use crate::models;

pub fn info() -> Value {
    let meta = json!({
        "id": endpoints::PROVIDER,
        "label": endpoints::LABEL,
        "order": endpoints::ORDER,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": false,
            "model_refresh": true,
            "usage": true,
            "checkin": true,
            "claims": true,
            "web_login": false,
            "sse_model_rewrite": false,
            "sse_strip_newline_chunks": false,
            "anonymous_default_session": false,
            "system_proxy_when_unset": false,
            "refresh_uses_account": false,
            "supports_default_model": false,
            "env_credentials": false
        },
        "login_methods": [
            {
                "kind": "token",
                "label": "WPS SID",
                "placeholder": "浏览器登录 comate.wps.cn 后，从请求 Cookie 里复制 wps_sid 的值",
                "extra_fields": []
            },
            {
                "kind": "token",
                "label": "导入凭据文件",
                "placeholder": "粘贴 wps_sid 或 cookie 串 / JSON",
                "extra_fields": [{
                    "key": "credentialJson",
                    "label": "凭据内容",
                    "placeholder": "wps_sid=...; uid=... 或 {\"wpsSid\":\"...\"}",
                    "optional": false,
                    "multiline": true
                }]
            }
        ],
        "account_features": {
            "usage": true,
            "credit_detail": true,
            "identifier": ["userId"],
            "expiry": []
        },
        "checkin": {
            "description": "WPS CoMate 福利与任务：每日签到 + 新手任务（可一键完成并领取）",
            "daily": true,
            "modes": ["checkin"],
            "onboarding": true,
            "growth": false
        },
        "default_models": models::fallback(),
        // ── 拒答标记（握手字段）───────────────────────────────────────
        // 网关只在握手的 provider.info 里取这两个数组（plugin_host/rpc.rs），
        // 挂在 RPC 方法上（handle 里的 "refusal_markers" 分支）**永远不会被调**
        // —— 那三个标记因此一直进不了网关，输出侧审计拦截被当成正常答复。
        //
        // finishes：`finish_reason` 取值 → 内容策略拒绝（不罚账号、换家）。
        "refusal_finishes": ["content_filter", "content_policy_violation"],
        // markers：正文里的**配额耗尽**标记（命中要罚账号 + 冷却到窗口重置）。
        // 必须带 JSON 结构前缀，不能只写错误码：网关在整段预读字节里做子串
        // 搜索，裸码会把「回答正文里引用这个码」误判成拒绝。
        "refusal_markers": [
            "\"code\":\"AuditError.LlmOutputNoPass\"",
            "deny_reason=\"PERSONAL_CREDITS_EXCEEDED\"",
            "\"code\":\"RateLimited.UserCreditsQuotaExceeded\""
        ]
    });

    // 声明错误分类与处理规则：网关的「提供商处理规则」列表就取这里的
    // error_classifications / error_rules。不声明的话那一栏只有「通用规则」，
    // 429 这类错误只能靠状态码兜底，文案与冷却口径都不贴上游。
    let classes = vec![
        // 智点额度用尽：上游 400 带 code，语义是限额而不是参数错。
        error_rules::class("quota", &[400, 429], &["PERSONAL_CREDITS_EXCEEDED", "RateLimited.UserCreditsQuotaExceeded"]),
        // 输出侧审计拦截：属于内容策略，不罚账号。
        error_rules::class("content", &[400, 403], &["AuditError.LlmOutputNoPass"]),
        // 登录态失效。
        error_rules::class("auth", &[401, 403], &["not_login", "UNAUTHORIZED", "NOT_LOGIN"]),
    ];

    let rules = vec![
        error_rules::rule(
            "comate_credits",
            "CoMate 智点用尽",
            "上游报 PERSONAL_CREDITS_EXCEEDED / RateLimited.UserCreditsQuotaExceeded 时，按额度耗尽处理：冷却当前账号并换号。",
            "quota",
            &[400, 429],
            "PERSONAL_CREDITS_EXCEEDED",
            "switch_account",
            "upstream",
            600,
            true,
            3600,
            "account",
        ),
        error_rules::rule(
            "comate_audit",
            "CoMate 输出审计拦截",
            "命中 AuditError.LlmOutputNoPass 时为内容策略拒绝，不罚账号，换中性提示词重试一次后按内容策略收尾。",
            "content",
            &[400, 403],
            "AuditError.LlmOutputNoPass",
            "switch_provider",
            "deprioritize",
            1800,
            false,
            1800,
            "provider",
        ),
        error_rules::rule(
            "comate_auth",
            "CoMate 登录态失效",
            "上游返回 not_login / 401 时说明 wps_sid 已失效；CoMate 不支持自动续期，直接冷却账号并换号。",
            "auth",
            &[401, 403],
            "not_login",
            "switch_account",
            "fixed",
            600,
            true,
            3600,
            "account",
        ),
    ];

    error_rules::attach(meta, classes, rules)
}
