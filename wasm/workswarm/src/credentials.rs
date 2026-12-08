use agent2api_wasm_sdk::{host, json, Error, Result, Value};

use crate::{endpoints, jwt};

#[derive(Clone, Debug)]
pub struct Credential {
    pub id_token: String,
    pub refresh_token: String,
    pub user_id: String,
    pub user_name: String,
    pub expires_at: i64,
    pub refreshed_at: i64,
    pub base_url: String,
    pub models_path: String,
    pub quota_path: String,
    pub invoke_path: String,
    pub client_id: String,
    pub exchange_url: String,
    pub callback_url: String,
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or("").to_string()
}

fn or_default(value: &Value, key: &str, fallback: &str) -> String {
    let current = text(value, key);
    if current.is_empty() {
        fallback.to_string()
    } else {
        current
    }
}

impl Credential {
    pub fn from_secret(secret: &Value) -> Self {
        Self {
            id_token: text(secret, "idToken"),
            refresh_token: text(secret, "refreshToken"),
            user_id: text(secret, "userId"),
            user_name: text(secret, "userName"),
            expires_at: secret["expiresAt"].as_i64().unwrap_or(0),
            refreshed_at: secret["refreshedAt"].as_i64().unwrap_or(0),
            base_url: or_default(secret, "baseUrl", endpoints::BASE_URL),
            models_path: or_default(secret, "modelsPath", endpoints::MODELS_PATH),
            quota_path: or_default(secret, "quotaPath", endpoints::QUOTA_PATH),
            invoke_path: or_default(secret, "invokePath", endpoints::INVOKE_PATH),
            client_id: or_default(secret, "clientId", endpoints::CLIENT_ID),
            exchange_url: or_default(secret, "exchangeUrl", endpoints::EXCHANGE_URL),
            callback_url: or_default(secret, "callbackUrl", endpoints::CALLBACK_URL),
        }
    }

    pub fn to_secret(&self) -> Value {
        json!({
            "idToken": self.id_token,
            "refreshToken": self.refresh_token,
            "userId": self.user_id,
            "userName": self.user_name,
            "expiresAt": self.expires_at,
            "refreshedAt": self.refreshed_at,
            "baseUrl": self.base_url,
            "modelsPath": self.models_path,
            "quotaPath": self.quota_path,
            "invokePath": self.invoke_path,
            "clientId": self.client_id,
            "exchangeUrl": self.exchange_url,
            "callbackUrl": self.callback_url
        })
    }

    pub fn public(&self) -> Value {
        let name = if self.user_name.is_empty() {
            fallback_name(&self.user_id)
        } else {
            self.user_name.clone()
        };
        // 有 refresh_token 才算长期可用；带到期时间的账号由面板显示剩余寿命。
        let renewable = !self.refresh_token.is_empty();
        let mut value = json!({
            "canRefresh": renewable,
            "hasSession": !self.id_token.is_empty(),
            "longLived": renewable,
            "name": name,
            "tokenTail": tail(&self.refresh_token)
        });
        if self.expires_at > 0 {
            value["expiresAt"] = json!(self.expires_at);
        }
        value
    }

    pub fn models_url(&self) -> String {
        format!("{}{}", self.base_url, self.models_path)
    }

    pub fn quota_url(&self) -> String {
        format!("{}{}", self.base_url, self.quota_path)
    }

    pub fn chat_url(&self) -> String {
        let base = self.invoke_path.trim_end_matches('/');
        format!("{}{}{}", self.base_url, base, endpoints::CHAT_PATH)
    }

    /// 用 id_token 的声明补齐身份字段；缺 openid 视为不可识别。
    pub fn adopt_identity(&mut self, id_token: &str) -> Result<()> {
        let claims = jwt::claims(id_token)?;
        let openid = claims["openid"]
            .as_str()
            .or_else(|| claims["sub"].as_str())
            .ok_or_else(|| Error {
                status: Some(502),
                ..Error::new("id_token 缺少 openid，无法识别账号")
            })?;
        self.user_id = openid.to_string();
        if let Some(name) = claims["display_name"]
            .as_str()
            .or_else(|| claims["nickname"].as_str())
        {
            self.user_name = name.to_string();
        }
        if let Some(exp) = claims["exp"].as_i64() {
            self.expires_at = exp.saturating_mul(1000);
        } else {
            // id_token 没带 exp 时按一小时算，和客户端一致。
            self.expires_at = agent2api_wasm_sdk::now() + 3_600_000;
        }
        Ok(())
    }
}

fn tail(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let start = chars.len().saturating_sub(4);
    chars[start..].iter().collect()
}

/// 读取宿主账号记录，返回原始 secret 与解析结果。
pub fn current() -> Result<(Value, Credential)> {
    let record = host("account.get", json!({}))?;
    let secret = record["secret"].clone();
    Ok((secret.clone(), Credential::from_secret(&secret)))
}

/// 名字缺省时的兜底：`WorkSwarm` 加上用户标识的后四位。
fn fallback_name(user_id: &str) -> String {
    format!("WorkSwarm {}", tail(user_id))
}

pub fn view(secret: &Value) -> Value {
    let credential = Credential::from_secret(secret);
    let name = if credential.user_name.is_empty() {
        fallback_name(&credential.user_id)
    } else {
        credential.user_name.clone()
    };
    let renewable = !credential.refresh_token.is_empty();
    let mut view = json!({
        "canRefresh": renewable,
        "hasSession": !credential.id_token.is_empty(),
        "longLived": renewable,
        "name": name,
        "tokenTail": tail(&credential.refresh_token)
    });
    if credential.expires_at > 0 {
        view["expiresAt"] = json!(credential.expires_at);
    }
    view
}

pub fn identity(secret: &Value) -> Result<Value> {
    let credential = Credential::from_secret(secret);
    if credential.user_id.is_empty() {
        return Err(Error {
            status: Some(401),
            ..Error::coded("WorkSwarm 账号缺少用户标识，请重新导入", "login_required")
        });
    }
    Ok(json!({ "id": format!("workswarm-{}", credential.user_id) }))
}
