//! 账号凭据：access_token / refresh_token 的形态、身份、公开视图与手工凭据导入。
//!
//! secret 形态：`{ schema, accessToken, refreshToken?, uid, nickname?, email?, expiresAt?,
//! obtainedAt, source, name? }`。`expiresAt`（毫秒）来自 access_token 的 JWT `exp`；
//! 解不出时缺省——绝不编造一个「看起来真实」的过期时间。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

use crate::{endpoints, errors, jwt, network, util};

#[derive(Debug)]
pub struct Credentials {
    pub access: String,
    pub refresh: String,
}

#[derive(Debug)]
pub struct Snapshot {
    pub record: Value,
    pub secret: Value,
    pub credentials: Credentials,
    pub identity: String,
}

/// 令牌文本归一：去首尾空白与 `Bearer ` 前缀；必须是可见 ASCII 且不含空白。
pub fn clean_token(raw: &str) -> Result<String> {
    let mut raw = raw.trim();
    while raw
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Bearer "))
    {
        raw = raw[7..].trim();
    }
    if raw.is_empty()
        || raw.len() > endpoints::MAX_TOKEN
        || raw.bytes().any(|byte| byte <= 32 || byte >= 127)
    {
        return Err(Error::http(400, "Codely 令牌格式无效：过长、含空白或不可见字符"));
    }
    Ok(raw.to_string())
}

pub fn parse(secret: &Value) -> Result<Credentials> {
    let access = util::text(secret, &["accessToken", "access_token"]);
    let refresh = util::text(secret, &["refreshToken", "refresh_token"]);
    let access = clean_token(&access)
        .map_err(|_| errors::relogin("Codely 账号缺少有效的访问令牌，请重新登录"))?;
    let refresh = if refresh.is_empty() {
        String::new()
    } else {
        clean_token(&refresh)
            .map_err(|_| errors::relogin("Codely 账号的刷新令牌格式无效，请重新登录"))?
    };
    Ok(Credentials { access, refresh })
}

/// 稳定身份：`codely-<sha256(uid)>`。
pub fn identity(secret: &Value) -> Result<String> {
    let uid = util::text(secret, &["uid"]);
    if uid.is_empty() || uid.len() > 256 || uid.chars().any(char::is_control) {
        return Err(errors::identity());
    }
    Ok(format!("codely-{}", util::hash(&uid)))
}

/// 主程序当前选定的 Codely 账号。
pub fn current() -> Result<Snapshot> {
    let record = sdk::account()?;
    if record["provider"] != endpoints::PROVIDER || sdk::account_disabled(&record) {
        return Err(errors::changed());
    }
    let secret = record["secret"].clone();
    let credentials = parse(&secret)?;
    let identity = identity(&secret)?;
    if record["identity"].as_str() != Some(identity.as_str()) {
        return Err(errors::identity());
    }
    Ok(Snapshot { record, secret, credentials, identity })
}

impl Snapshot {
    /// 一次操作途中账号没有被替换、停用或改成别的身份。
    /// 不比对 secret 本身：续期会合法地改写它。
    pub fn unchanged(&self) -> Result<()> {
        let current = sdk::account()?;
        if current["provider"] != endpoints::PROVIDER
            || current["id"] != self.record["id"]
            || current["identity"] != self.record["identity"]
            || current["identity"].as_str() != Some(self.identity.as_str())
            || sdk::account_disabled(&current)
        {
            return Err(errors::changed());
        }
        Ok(())
    }

    /// 不能出现在任何展示文本里的凭据原文。
    pub fn protected(&self) -> Vec<String> {
        [&self.credentials.access, &self.credentials.refresh]
            .into_iter()
            .filter(|token| token.len() >= 8)
            .map(|token| token.to_string())
            .collect()
    }
}

/// 账号卡片的公开视图（不含凭据原文）。
pub fn view(secret: &Value) -> Result<Value> {
    identity(secret)?;
    let credentials = parse(secret)?;
    let protected: Vec<String> = [&credentials.access, &credentials.refresh]
        .into_iter()
        .filter(|token| token.len() >= 8)
        .map(|token| token.to_string())
        .collect();
    let name = util::text(secret, &["name"]);
    let name = if name.is_empty() { "Codely 账号".to_string() } else { name };
    let tail: String = credentials
        .access
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let mut view = json!({
        "name": util::safe_text(&name, &protected, 100),
        "nickname": util::safe_text(&util::text(secret, &["nickname"]), &protected, 100),
        "uid": util::safe_text(&util::text(secret, &["uid"]), &protected, 100),
        "tokenTail": tail,
        "hasAccessToken": true,
        "hasRefreshToken": !credentials.refresh.is_empty(),
        "canRefresh": !credentials.refresh.is_empty(),
        "desktop": false,
        "available": true,
        "source": if secret["source"] == "device" { "device_login" } else { "token_pasted" }
    });
    if let Some(expires) = secret["expiresAt"].as_i64() {
        view["expiresAt"] = json!(expires);
    }
    Ok(view)
}

/// 主程序保存的账号记录。
pub fn normalized(secret: Value) -> Result<Value> {
    Ok(json!({
        "identity": identity(&secret)?,
        "public": view(&secret)?,
        "secret": secret,
        "desktop": false
    }))
}

/// 设备码登录完成：由一组新令牌建立账号。
pub fn from_tokens(access: &str, refresh: &str) -> Result<Value> {
    let mut secret = json!({ "schema": 1 });
    secret["accessToken"] = json!(clean_token(access)?);
    if !refresh.trim().is_empty() {
        secret["refreshToken"] = json!(clean_token(refresh)?);
    }
    finalize(secret, "device", None, false)
}

/// 补齐身份、昵称、到期时间并生成账号记录。
///
/// 昵称来自 `GET /auth/external/me`，**尽力而为**：`strict`（手工导入）时网络错误如实报出，
/// 设备码登录时拿不到不阻塞。但 401 一律失败——令牌本身无效不该被存成账号。
fn finalize(mut secret: Value, source: &str, name: Option<&str>, strict: bool) -> Result<Value> {
    let access = secret["accessToken"].as_str().unwrap_or_default().to_string();
    let now = util::now()?;
    let profile = match network::send_account(&network::me(&access)) {
        Ok(raw) if raw.ok() => network::json(&raw, "用户信息").unwrap_or(Value::Null),
        Ok(raw) if matches!(raw.status, 401 | 403) => {
            return Err(errors::relogin(format!(
                "Codely 访问令牌无效（HTTP {}），请重新登录",
                raw.status
            )))
        }
        Ok(_) => Value::Null,
        Err(error) if strict => return Err(error),
        Err(_) => Value::Null,
    };
    // 身份优先取 access_token 自带的 `sub`：它只取决于令牌本身，不会因 /auth/external/me
    // 偶发失败而漂移（否则同一账号两次登录会得到不同身份）。手工粘贴里自带的 uid 放最后，不采信。
    let uid = jwt::claim(&access, &["sub"])
        .or_else(|| util::text_opt(&profile, &["id", "user_id", "userId"]))
        .or_else(|| util::text_opt(&profile, &["username"]))
        .or_else(|| jwt::claim(&access, &["username", "preferred_username"]))
        .or_else(|| util::text_opt(&profile, &["email"]))
        .or_else(|| util::text_opt(&secret, &["uid"]));
    let Some(uid) = uid
        .filter(|uid| !uid.is_empty() && uid.len() <= 256 && !uid.chars().any(char::is_control))
    else {
        return Err(Error::http(502, "Codely 未返回可识别的账号身份，未保存账号"));
    };
    secret["uid"] = json!(uid);
    for (field, keys) in [
        ("nickname", &["username", "name", "displayName"][..]),
        ("email", &["email"][..]),
    ] {
        let value = util::text(&profile, keys);
        if !value.is_empty() {
            secret[field] = json!(value);
        }
    }
    match jwt::exp_ms(&access) {
        Some(at) => secret["expiresAt"] = json!(at),
        None => {
            if let Some(object) = secret.as_object_mut() {
                object.remove("expiresAt");
            }
        }
    }
    secret["obtainedAt"] = json!(now);
    secret["source"] = json!(source);
    if let Some(name) = name.map(str::trim).filter(|name| !name.is_empty()) {
        secret["name"] = json!(util::safe_text(name, &[], 100));
    }
    normalized(secret)
}

/// 手工凭据导入（Token 粘贴兜底）：整段 access_token，或含 access_token / refresh_token 的 JSON。
pub fn normalize(params: &Value) -> Result<Value> {
    if params
        .get("provider")
        .is_some_and(|provider| provider != endpoints::PROVIDER)
    {
        return Err(errors::identity());
    }
    let previous = if params["account"].as_str().is_some_and(|id| !id.is_empty()) {
        Some(current()?)
    } else {
        None
    };
    let (input, form_name) = credential_input(params)?;
    let secret = secret_from_input(&input)?;
    let supplied = util::text(params, &["name"]);
    let name = if !supplied.is_empty() {
        Some(supplied)
    } else {
        form_name.or_else(|| util::text_opt(&input, &["name", "nickname"]))
    };
    let account = finalize(secret, "pasted", name.as_deref(), true)?;
    if let Some(previous) = &previous {
        if account["identity"] != previous.identity {
            return Err(errors::identity());
        }
        previous.unchanged()?;
    }
    Ok(account)
}

fn invalid_input() -> Error {
    Error::http(400, "请粘贴 Codely 的 access_token，或包含 access_token / refresh_token 的凭据 JSON")
}

fn credential_input(params: &Value) -> Result<(Value, Option<String>)> {
    let source = &params["source"];
    match source["kind"].as_str() {
        Some("file_text") => Ok((parse_payload(&source["content"])?, None)),
        Some("manual") => {
            let payload = &source["payload"];
            if let Some(index) = payload.get("methodIndex") {
                let fields = payload["inputs"].as_object().ok_or_else(invalid_input)?;
                let key = match index.as_u64() {
                    Some(1) => "accessToken",
                    Some(2) => "credentialJson",
                    _ => return Err(invalid_input()),
                };
                let raw = fields
                    .get(key)
                    .and_then(Value::as_str)
                    .ok_or_else(invalid_input)?;
                let input = parse_text(raw)?;
                let name = fields
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_string);
                return Ok((input, name));
            }
            Ok((parse_payload(payload)?, None))
        }
        Some("file_base64") => Err(Error::http(
            400,
            "Codely 只接受文本令牌或凭据 JSON，不导入二进制文件",
        )),
        _ => Err(invalid_input()),
    }
}

fn parse_payload(value: &Value) -> Result<Value> {
    match value {
        Value::String(text) => parse_text(text),
        Value::Object(_) => Ok(value.clone()),
        _ => Err(invalid_input()),
    }
}

/// 一段粘贴文本：`{` 开头当 JSON，否则整段当作 access_token。
pub fn parse_text(raw: &str) -> Result<Value> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(invalid_input());
    }
    if raw.starts_with('{') {
        return serde_json::from_str::<Value>(raw)
            .map_err(|_| Error::http(400, "Codely 凭据 JSON 解析失败，请检查内容"));
    }
    Ok(json!({ "accessToken": raw }))
}

fn secret_from_input(input: &Value) -> Result<Value> {
    let access = util::text(input, &["accessToken", "access_token"]);
    let refresh = util::text(input, &["refreshToken", "refresh_token"]);
    let mut secret = json!({ "schema": 1 });
    secret["accessToken"] = json!(clean_token(&access)?);
    if !refresh.is_empty() {
        secret["refreshToken"] = json!(clean_token(&refresh)?);
    }
    for key in ["uid", "nickname", "email"] {
        let value = util::text(input, &[key]);
        if !value.is_empty() {
            secret[key] = json!(util::safe_text(&value, &[], 100));
        }
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期望失败：成功即当作断言失败（测试里不用 unwrap / unwrap_err）。
    fn failed<T>(result: Result<T>) -> Result<Error> {
        result.err().ok_or_else(|| Error::new("期望失败，却成功了"))
    }
    use base64::Engine;

    fn token(exp: Option<u64>) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
        let payload = match exp {
            Some(exp) => format!("{{\"sub\":\"user-1\",\"exp\":{exp}}}"),
            None => "{\"sub\":\"user-1\"}".to_string(),
        };
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn clean_token_strips_bearer_prefix_and_rejects_whitespace() -> Result<()> {
        assert_eq!(clean_token("  Bearer abc.def.ghi ")?, "abc.def.ghi");
        assert_eq!(clean_token("bearer abc")?, "abc");
        assert!(clean_token("").is_err());
        assert!(clean_token("abc def").is_err());
        // 首尾空白会被剪掉，但中间的换行不行。
        assert_eq!(clean_token("abc\n")?, "abc");
        assert!(clean_token("abc\ndef").is_err());
        assert!(clean_token("令牌").is_err());
        assert!(clean_token(&"a".repeat(endpoints::MAX_TOKEN + 1)).is_err());
        Ok(())
    }

    #[test]
    fn parse_accepts_both_key_spellings_and_optional_refresh_token() -> Result<()> {
        let snake = parse(&json!({ "access_token": "a-token", "refresh_token": "r-token" }))?;
        assert_eq!((snake.access.as_str(), snake.refresh.as_str()), ("a-token", "r-token"));
        let camel = parse(&json!({ "accessToken": "a-token" }))?;
        assert_eq!(camel.refresh, "");
        let missing = parse(&json!({ "refreshToken": "r-token" }));
        assert_eq!(failed(missing)?.code.as_deref(), Some(errors::CODE_RELOGIN));
        Ok(())
    }

    #[test]
    fn pasted_text_is_json_or_a_bare_access_token() -> Result<()> {
        let bare = parse_text("  abc.def.ghi \n")?;
        assert_eq!(bare["accessToken"], "abc.def.ghi");
        let json_input = parse_text("{\"access_token\":\"a\",\"refresh_token\":\"r\"}")?;
        let secret = secret_from_input(&json_input)?;
        assert_eq!(secret["accessToken"], "a");
        assert_eq!(secret["refreshToken"], "r");
        assert!(parse_text("").is_err());
        assert!(parse_text("{not json").is_err());
        assert!(secret_from_input(&json!({ "refresh_token": "r" })).is_err());
        Ok(())
    }

    #[test]
    fn identity_and_view_derive_from_the_secret() -> Result<()> {
        let secret = json!({ "schema": 1, "accessToken": token(Some(1_700_000_000)), "refreshToken": "r",
            "uid": "user-1", "nickname": "Ada", "source": "device", "expiresAt": 1_700_000_000_000_i64 });
        assert_eq!(identity(&secret)?, format!("codely-{}", util::hash("user-1")));
        assert!(identity(&json!({ "accessToken": "a" })).is_err());
        let shown = view(&secret)?;
        assert_eq!(shown["expiresAt"], 1_700_000_000_000_i64);
        assert_eq!(shown["canRefresh"], true);
        assert_eq!(shown["source"], "device_login");
        assert_eq!(shown["name"], "Codely 账号");
        let unknown = view(&json!({ "accessToken": token(None), "uid": "user-1" }))?;
        assert!(unknown.get("expiresAt").is_none(), "no fabricated expiry");
        assert_eq!(unknown["canRefresh"], false);
        Ok(())
    }
}
