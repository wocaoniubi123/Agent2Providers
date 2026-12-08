use agent2api_wasm_sdk::{json, Value};

pub fn build() -> Value {
    json!({
        "id": "workswarm",
        "label": "WorkSwarm 免费模型",
        "order": 1,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": true,
            "checkin": false,
            "claims": false,
            "web_login": true
        },
        "login_methods": [
            {
                "kind": "browser",
                "button": "华为账号网页登录",
                "hint": "浏览器完成华为账号授权后自动添加账号；远程面板可粘贴授权后的回调地址。"
            },
            {
                "kind": "token",
                "label": "粘贴 refresh_token",
                "placeholder": "WorkSwarm 桌面端登录凭据（refresh_token）",
                "extra_fields": []
            }
        ],
        "account_features": {
            "usage": true,
            "identifier": ["id"],
            "long_lived": false,
            "expiry": ["expiresAt"]
        },
        "default_models": default_models()
    })
}

pub fn default_models() -> Value {
    let entries = [
        ("DeepSeek-V4.1-Flash-1017", "DeepSeek V4.1 Flash"),
        ("GLM-5.3", "GLM 5.3"),
        ("GLM-5.2", "GLM 5.2"),
        ("openPangu-2.0-Pro", "openPangu 2.0 Pro"),
    ];
    Value::Array(
        entries
            .iter()
            .map(|(id, name)| model(id, name))
            .collect(),
    )
}

pub fn model(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "context_length": 128000,
        "supportsToolCall": true,
        "supportsReasoning": true,
        "supportsImages": false
    })
}
