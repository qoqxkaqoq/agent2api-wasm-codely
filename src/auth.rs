//! Codely 自有设备码登录：发起 → 轮询 → 换令牌。
//!
//! 宿主按 `poll_interval_ms` 反复调用 `login.poll`，**每次调用只轮询一次**；间隔、slow_down、
//! 到期时间与连续网络失败计数都存在登录流程隔离状态里（CAS），实例被销毁也不丢。
//!
//! ```text
//! ① POST /auth/device/initiate {provider:"unity", client_name:"codely-vscode", auth_from:"vscode-codely"}
//!    → auth_request_token / user_code / verification_uri(_complete) / interval / expires_in
//! ② GET  /auth/device/poll?auth_request_token=…   按 body.status 分流：
//!    pending / slow_down 继续；authorized 取 authorization_code；
//!    completed / denied / expired 终止
//! ③ POST /auth/device/exchange {authorization_code} → access_token / refresh_token
//! ```

use agent2api_wasm_sdk::{
    self as sdk,
    json,
    state::{self, Scope},
    Error, Result, Value,
};

use crate::{account, login_methods, network, util};

const KEY: &str = "device-login";
const SCHEMA: u32 = 1;
/// 设备码默认有效期（实测 `expires_in: 900`）。
const DEFAULT_EXPIRES_MS: i64 = 900_000;
const DEFAULT_INTERVAL_MS: i64 = 2_000;
/// 轮询间隔下限（毫秒）：服务端可能下发 0，无节制轮询会被限流。
pub const MIN_INTERVAL_MS: i64 = 500;
/// 连续网络失败多少次后放弃轮询。
pub const MAX_FAILURES: u32 = 5;
/// 普通登录单次宿主预算为 120 秒；迟到步骤不重兑，只结束本次等待。
const STEP_TTL_MS: i64 = 125_000;
/// 登录流程状态的最长保留时间（覆盖 15 分钟设备码 + 余量）。
const STATE_TTL_MS: i64 = 1_200_000;
/// 设备码有效期的可信上限。
const MAX_EXPIRES_MS: i64 = 3_600_000;

fn changed() -> Error {
    Error::http(409, "Codely 登录已取消、过期或被替换，请重新发起")
}

fn read() -> Result<state::Snapshot> {
    state::get(Scope::Login, KEY, SCHEMA)
}

fn put(before: &state::Snapshot, value: Value, ttl_ms: i64) -> Result<()> {
    if !state::compare_exchange(Scope::Login, KEY, SCHEMA, before.revision, value, ttl_ms)? {
        return Err(changed());
    }
    Ok(())
}

fn failed(message: impl Into<String>) -> Value {
    json!({ "state": "failed", "message": message.into(), "interaction": null })
}

fn flow_id(params: &Value) -> Result<&str> {
    params["flow"]
        .as_str()
        .filter(|flow| !flow.is_empty() && flow.len() <= 256 && !flow.chars().any(char::is_control))
        .ok_or_else(|| Error::http(400, "主程序未分配 Codely 登录流程"))
}

fn expires_at(state: &Value) -> i64 {
    state["expiresAt"].as_i64().unwrap_or(0)
}

fn ttl(state: &Value, now: i64) -> i64 {
    (expires_at(state) - now).clamp(1_000, STATE_TTL_MS)
}

fn printable(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(char::is_control)
}

/// 报文里最有信息量的一句（`error_description` → `message` → `error`）。
fn detail_of(body: &Value) -> String {
    util::text(body, &["error_description", "message", "error"])
}

// ────────────────────────── 第 ① 步：发起 ──────────────────────────

pub struct Authorization {
    pub token: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_ms: i64,
    pub interval_ms: i64,
}

/// 秒 → 毫秒；非法值（缺失 / 非有限数 / ≤ 0）回退默认。
fn seconds_to_ms(value: &Value, fallback_ms: i64) -> i64 {
    match value.as_f64() {
        Some(number) if number.is_finite() && number > 0.0 => (number.floor() * 1000.0) as i64,
        _ => fallback_ms,
    }
}

/// 解析发起响应。缺 `auth_request_token` / `verification_uri` 任一即视为无效响应。
pub fn parse_authorization(body: &Value) -> Result<Authorization> {
    let token = util::text(body, &["auth_request_token"]);
    let verification_uri = util::text(body, &["verification_uri"]);
    if token.is_empty() || verification_uri.is_empty() {
        return Err(Error::http(502, "Codely 设备码授权响应缺少必要字段"));
    }
    let user_code = util::text(body, &["user_code"]);
    if !printable(&token, 8192) || !printable(&user_code, 128) {
        return Err(Error::http(502, "Codely 设备码授权返回的字段格式不正确"));
    }
    Ok(Authorization {
        token,
        user_code,
        verification_uri,
        verification_uri_complete: Some(util::text(body, &["verification_uri_complete"]))
            .filter(|uri| !uri.is_empty()),
        expires_ms: seconds_to_ms(&body["expires_in"], DEFAULT_EXPIRES_MS).min(MAX_EXPIRES_MS),
        interval_ms: seconds_to_ms(&body["interval"], DEFAULT_INTERVAL_MS).max(MIN_INTERVAL_MS),
    })
}

/// 授权页地址的校验：只接受 https、无内嵌凭据、默认端口、普通域名。
/// 上游响应来自已声明来源的 TLS 连接，这里不把主机钉死到某一个（授权页主机未在参考实现中固定）。
pub fn verification(url: &str) -> Result<String> {
    let invalid = || Error::http(502, "Codely 设备授权地址格式无效");
    if url.len() > 2048 || url.chars().any(|character| character.is_control() || character.is_whitespace()) {
        return Err(invalid());
    }
    if !url
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return Err(invalid());
    }
    let rest = &url[8..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if port.is_some_and(|port| port != "443") {
        return Err(invalid());
    }
    if host.is_empty()
        || !host.contains('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    {
        return Err(invalid());
    }
    Ok(url.to_string())
}

/// 从已校验的地址里取主机名（小写）。
pub fn host_of(url: &str) -> String {
    let rest = &url[8..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    authority
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(authority)
        .to_ascii_lowercase()
}

pub fn start(params: &Value) -> Result<Value> {
    let payload = &params["payload"];
    if !matches!(params["method"].as_str().unwrap_or(""), "" | "browser" | "web")
        || payload
            .get("methodIndex")
            .is_some_and(|index| index.as_u64() != Some(0))
    {
        return Err(Error::http(
            400,
            "Codely 手工凭据请使用账号表单，设备授权请使用网页登录",
        ));
    }
    if payload.get("mode").is_some_and(|mode| {
        !matches!(mode.as_str(), Some("external" | "embedded" | "auto" | ""))
    }) {
        return Err(Error::http(400, "Codely 设备授权请在浏览器中完成"));
    }
    let locale = login_methods::locale(payload["locale"].as_str());
    let flow = flow_id(params)?;
    let before = read()?;
    if !before.compatible || !before.value.is_null() {
        return Err(changed());
    }
    let raw = network::send_account(&network::device_initiate())?;
    let body = network::json_or_null(&raw);
    if !raw.ok() {
        let detail = detail_of(&body);
        let detail = if detail.is_empty() { String::new() } else { format!("：{detail}") };
        return Err(Error::http(
            502,
            format!("Codely 设备码授权失败（HTTP {}）{detail}", raw.status),
        ));
    }
    let authorization = parse_authorization(&body)?;
    let url = verification(
        authorization
            .verification_uri_complete
            .as_deref()
            .unwrap_or(&authorization.verification_uri),
    )?;
    let host = host_of(&url);
    let now = util::now()?;
    let expires_at = now.saturating_add(authorization.expires_ms);
    put(
        &before,
        json!({
            "flow": flow,
            "locale": locale,
            "token": authorization.token,
            "expiresAt": expires_at,
            "nextAt": now,
            "intervalMs": authorization.interval_ms,
            "failures": 0,
            "phase": "waiting"
        }),
        STATE_TTL_MS,
    )?;
    let allowed_hosts: Vec<String> = if host == "codely.tuanjie.cn" {
        vec![host]
    } else {
        vec![host, "codely.tuanjie.cn".to_string()]
    };
    Ok(json!({
        "flow": flow,
        "url": url,
        "poll_interval_ms": authorization.interval_ms,
        "instructions": login_methods::instructions(
            locale,
            &authorization.user_code,
            authorization.expires_ms / 1000
        ),
        "external_browser": false,
        "allowed_hosts": allowed_hosts,
        "login_ui": {
            "browserMode": "choice",
            "manualCallback": false,
            "callbackInput": "url",
            "cookieCapture": null,
            "captureCallback": false
        }
    }))
}

// ────────────────────────── 第 ② 步：轮询状态机（纯函数） ──────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub interval_ms: i64,
    pub next_at: i64,
    pub failures: u32,
}

pub enum PollOutcome {
    /// 2xx 的响应体（读不出 JSON 时是 Null）。
    Reply(Value),
    /// 非 2xx。
    Rejected(u16),
    /// 传输层失败（连接 / 超时）。
    Network,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// 授权码已被取走，必须重开登录。
    Completed,
    Denied,
    Expired,
    Unknown,
    Rejected(u16),
    /// 连续网络失败达到上限。
    Transport,
    /// authorized 却没有 authorization_code。
    Invalid,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Transition {
    Pending,
    /// 网络失败但未达上限：等待后继续。
    Retry,
    Exchange(String),
    Failed(Failure),
}

impl Flow {
    pub fn from_state(state: &Value) -> Result<Self> {
        Ok(Self {
            interval_ms: state["intervalMs"].as_i64().unwrap_or(DEFAULT_INTERVAL_MS).max(MIN_INTERVAL_MS),
            next_at: state["nextAt"].as_i64().unwrap_or(0),
            failures: u32::try_from(state["failures"].as_i64().unwrap_or(0)).unwrap_or(0),
        })
    }

    pub fn write(&self, state: &mut Value) {
        state["intervalMs"] = json!(self.interval_ms);
        state["nextAt"] = json!(self.next_at);
        state["failures"] = json!(self.failures);
    }

    pub fn step(&mut self, outcome: PollOutcome, now_ms: i64) -> Transition {
        match outcome {
            PollOutcome::Network => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= MAX_FAILURES {
                    return Transition::Failed(Failure::Transport);
                }
                self.next_at = now_ms.saturating_add(self.interval_ms);
                Transition::Retry
            }
            PollOutcome::Rejected(status) => Transition::Failed(Failure::Rejected(status)),
            PollOutcome::Reply(body) => {
                self.failures = 0;
                // 响应可能下发新的 interval，有则采纳（下限 500ms）。
                self.interval_ms =
                    seconds_to_ms(&body["interval"], self.interval_ms).max(MIN_INTERVAL_MS);
                match body["status"].as_str() {
                    Some("pending") => {
                        self.next_at = now_ms.saturating_add(self.interval_ms);
                        Transition::Pending
                    }
                    Some("slow_down") => {
                        self.interval_ms = self.interval_ms.saturating_add(1_000);
                        self.next_at = now_ms.saturating_add(self.interval_ms);
                        Transition::Pending
                    }
                    Some("authorized") => match body["authorization_code"].as_str() {
                        Some(code) if !code.is_empty() => Transition::Exchange(code.to_string()),
                        _ => Transition::Failed(Failure::Invalid),
                    },
                    Some("completed") => Transition::Failed(Failure::Completed),
                    Some("denied") => Transition::Failed(Failure::Denied),
                    Some("expired") => Transition::Failed(Failure::Expired),
                    _ => Transition::Failed(Failure::Unknown),
                }
            }
        }
    }
}

fn failure_kind(failure: &Failure) -> &'static str {
    match failure {
        Failure::Completed => "completed",
        Failure::Denied => "denied",
        Failure::Expired => "expired",
        Failure::Unknown | Failure::Invalid => "unknown",
        Failure::Rejected(_) => "rejected",
        Failure::Transport => "transport",
    }
}

fn poll_once(token: &str) -> PollOutcome {
    match network::send_account(&network::device_poll(token)) {
        Ok(raw) if raw.ok() => PollOutcome::Reply(network::json_or_null(&raw)),
        Ok(raw) => PollOutcome::Rejected(raw.status),
        Err(_) => PollOutcome::Network,
    }
}

// ────────────────────────── 第 ② 步：login.poll ──────────────────────────

pub fn poll(params: &Value) -> Result<Value> {
    let flow = flow_id(params)?;
    let before = read()?;
    let now = util::now()?;
    let locale = login_methods::locale(before.value["locale"].as_str());
    if !before.value.is_null() && before.value["flow"] != flow {
        return Err(changed());
    }
    if !before.compatible || before.value.is_null() || expires_at(&before.value) <= now {
        put(&before, Value::Null, 1_000)?;
        return Ok(failed(login_methods::progress(locale, "expired")));
    }
    match before.value["phase"].as_str() {
        Some("waiting") => {}
        Some("polling" | "exchanging") => {
            // 另一次调用正在轮询 / 换令牌：只展示等待。迟到步骤不重兑。
            if before.value["busyUntil"].as_i64().is_none_or(|until| until <= now) {
                put(&before, Value::Null, 1_000)?;
                return Ok(failed(login_methods::progress(locale, "unknown")));
            }
            return Ok(sdk::login::pending(None));
        }
        _ => {
            put(&before, Value::Null, 1_000)?;
            return Ok(failed(login_methods::progress(locale, "expired")));
        }
    }
    if before.value["nextAt"].as_i64().is_some_and(|at| at > now) {
        return Ok(sdk::login::pending(None));
    }

    // 预约本步：标记 polling，防止并发重入。
    let mut working = before.value.clone();
    let marker = util::uuid()?;
    working["phase"] = json!("polling");
    working["marker"] = json!(marker);
    working["busyUntil"] = json!(now.saturating_add(STEP_TTL_MS));
    put(&before, working.clone(), ttl(&working, now))?;
    let reserved = read()?;
    if reserved.value["marker"] != marker || reserved.value["flow"] != flow {
        return Err(changed());
    }

    let token = util::text(&working, &["token"]);
    let outcome = poll_once(&token);
    let current = read()?;
    if current.revision != reserved.revision
        || current.value["marker"] != marker
        || current.value["flow"] != flow
    {
        return Err(changed());
    }
    let now = util::now()?;
    if expires_at(&current.value) <= now {
        put(&current, Value::Null, 1_000)?;
        return Ok(failed(login_methods::progress(locale, "expired")));
    }
    let mut machine = Flow::from_state(&working)?;
    let detail = match &outcome {
        PollOutcome::Reply(body) => detail_of(body),
        PollOutcome::Rejected(status) => format!("HTTP {status}"),
        PollOutcome::Network => String::new(),
    };
    match machine.step(outcome, now) {
        transition @ (Transition::Pending | Transition::Retry) => {
            machine.write(&mut working);
            working["phase"] = json!("waiting");
            working["busyUntil"] = json!(0);
            put(&current, working, ttl(&current.value, now))?;
            if transition == Transition::Retry {
                return Ok(json!({
                    "state": "pending",
                    "hint": login_methods::progress(locale, "retry")
                }));
            }
            Ok(sdk::login::pending(None))
        }
        Transition::Failed(failure) => {
            put(&current, Value::Null, 1_000)?;
            Ok(failed(login_methods::failure(locale, failure_kind(&failure), &detail)))
        }
        Transition::Exchange(code) => exchange(&current, working, locale, code),
    }
}

// ────────────────────────── 第 ③ 步：授权码换令牌 ──────────────────────────

fn exchange(
    current: &state::Snapshot,
    mut working: Value,
    locale: &str,
    code: String,
) -> Result<Value> {
    let now = util::now()?;
    working["phase"] = json!("exchanging");
    working["busyUntil"] = json!(now.saturating_add(STEP_TTL_MS));
    put(current, working.clone(), ttl(&working, now))?;
    // 授权码一次性：结果未知（传输失败）时不能重试，只能重新发起。
    let raw = match network::send_account(&network::device_exchange(&code)) {
        Ok(raw) => raw,
        Err(_) => {
            let latest = read()?;
            put(&latest, Value::Null, 1_000)?;
            return Ok(failed(login_methods::progress(locale, "unknown")));
        }
    };
    let latest = read()?;
    put(&latest, Value::Null, 1_000)?;
    if !raw.ok() {
        let detail = detail_of(&network::json_or_null(&raw));
        let detail = if detail.is_empty() { String::new() } else { format!("：{detail}") };
        return Ok(failed(login_methods::failure(
            locale,
            "exchange",
            &format!("HTTP {}{detail}", raw.status),
        )));
    }
    let body = network::json(&raw, "令牌交换").unwrap_or(Value::Null);
    let access = util::text(&body, &["access_token", "accessToken"]);
    let refresh = util::text(&body, &["refresh_token", "refreshToken"]);
    if access.is_empty() || refresh.is_empty() {
        return Ok(failed(login_methods::failure(locale, "exchange", "响应缺少 access_token / refresh_token")));
    }
    match account::from_tokens(&access, &refresh) {
        Ok(account) => Ok(sdk::login::done(account)),
        Err(error) => Ok(failed(login_methods::failure(locale, "account", &error.message))),
    }
}

pub fn cancel(params: &Value) -> Result<Value> {
    let flow = flow_id(params)?;
    let before = read()?;
    if !before.compatible || !before.value.is_null() && before.value["flow"] != flow {
        return Err(Error::http(400, "Codely 登录流程不匹配，未取消"));
    }
    put(&before, Value::Null, 1_000)?;
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000_000;

    #[test]
    fn initiate_response_is_parsed_with_safe_defaults() -> Result<()> {
        let full = parse_authorization(&json!({ "auth_request_token": "tok", "user_code": "ABCD",
            "verification_uri": "https://codely.tuanjie.cn/device", "verification_uri_complete": "https://codely.tuanjie.cn/device?user_code=ABCD",
            "interval": 2, "expires_in": 900 }))?;
        assert_eq!(full.token, "tok");
        assert_eq!(full.user_code, "ABCD");
        assert_eq!(full.interval_ms, 2_000);
        assert_eq!(full.expires_ms, 900_000);
        assert_eq!(full.verification_uri_complete.as_deref(), Some("https://codely.tuanjie.cn/device?user_code=ABCD"));

        let bare = parse_authorization(&json!({ "auth_request_token": "tok", "verification_uri": "https://codely.tuanjie.cn/" }))?;
        assert!(bare.verification_uri_complete.is_none());
        assert_eq!(bare.user_code, "");
        assert_eq!(bare.interval_ms, DEFAULT_INTERVAL_MS);
        assert_eq!(bare.expires_ms, DEFAULT_EXPIRES_MS);
        // 服务端下发 0 / 负数 / 非数的间隔：按缺省值兜底（参考实现同口径），任何值不低于 500ms。
        assert_eq!(parse_authorization(&json!({ "auth_request_token": "t", "verification_uri": "https://a.cn/", "interval": 0 }))?.interval_ms, DEFAULT_INTERVAL_MS);
        assert_eq!(parse_authorization(&json!({ "auth_request_token": "t", "verification_uri": "https://a.cn/", "interval": 0.2 }))?.interval_ms, MIN_INTERVAL_MS);
        assert_eq!(parse_authorization(&json!({ "auth_request_token": "t", "verification_uri": "https://a.cn/", "interval": -3 }))?.interval_ms, DEFAULT_INTERVAL_MS);
        assert_eq!(parse_authorization(&json!({ "auth_request_token": "t", "verification_uri": "https://a.cn/", "interval": "2" }))?.interval_ms, DEFAULT_INTERVAL_MS);
        assert_eq!(parse_authorization(&json!({ "auth_request_token": "t", "verification_uri": "https://a.cn/", "expires_in": 99_999_999 }))?.expires_ms, MAX_EXPIRES_MS);
        assert!(parse_authorization(&json!({ "verification_uri": "https://a.cn/" })).is_err());
        assert!(parse_authorization(&json!({ "auth_request_token": "t" })).is_err());
        assert!(parse_authorization(&json!({ "auth_request_token": "a\nb", "verification_uri": "https://a.cn/" })).is_err());
        Ok(())
    }

    #[test]
    fn verification_url_must_be_plain_https() -> Result<()> {
        assert_eq!(verification("https://codely.tuanjie.cn/device?user_code=ABCD")?, "https://codely.tuanjie.cn/device?user_code=ABCD");
        assert_eq!(verification("https://codely.tuanjie.cn:443/device")?, "https://codely.tuanjie.cn:443/device");
        assert_eq!(host_of("https://Codely.Tuanjie.cn:443/x?y"), "codely.tuanjie.cn");
        for bad in [
            "http://codely.tuanjie.cn/device",
            "https://user:pw@codely.tuanjie.cn/device",
            "https://codely.tuanjie.cn:8443/device",
            "https://codely.tuanjie.cn:443@evil.example/",
            "https:///device",
            "https://localhost/device",
            "https://codely..cn/device",
            "https://codely.tuanjie.cn/de vice",
            "https://codely.tuanjie.cn/dev\nice",
            "codely.tuanjie.cn/device",
        ] {
            assert!(verification(bad).is_err(), "{bad} must be rejected");
        }
        Ok(())
    }

    fn machine() -> Flow {
        Flow { interval_ms: 2_000, next_at: 0, failures: 0 }
    }

    #[test]
    fn pending_and_slow_down_keep_polling() {
        let mut flow = machine();
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "pending" })), NOW), Transition::Pending);
        assert_eq!(flow.next_at, NOW + 2_000);
        // 响应里的 interval 有则采纳：0 / 负数按缺省值兜底（参考实现同口径），不足 500ms 的钳到下限。
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "pending", "interval": 3 })), NOW), Transition::Pending);
        assert_eq!(flow.interval_ms, 3_000);
        assert_eq!(flow.next_at, NOW + 3_000);
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "pending", "interval": 0.2 })), NOW), Transition::Pending);
        assert_eq!(flow.interval_ms, MIN_INTERVAL_MS);
        assert_eq!(flow.next_at, NOW + MIN_INTERVAL_MS);
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "pending", "interval": 0 })), NOW), Transition::Pending);
        assert_eq!(flow.interval_ms, MIN_INTERVAL_MS, "interval 0 falls back to the current interval");
        // slow_down：先采纳 interval，再累积 +1s。
        let mut flow = machine();
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "slow_down", "interval": 5 })), NOW), Transition::Pending);
        assert_eq!(flow.interval_ms, 6_000);
        assert_eq!(flow.next_at, NOW + 6_000);
        assert_eq!(flow.failures, 0);
    }

    #[test]
    fn authorized_hands_over_the_code_and_terminal_statuses_fail() {
        let mut flow = machine();
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "authorized", "authorization_code": "code-1" })), NOW), Transition::Exchange("code-1".into()));
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "authorized" })), NOW), Transition::Failed(Failure::Invalid));
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "authorized", "authorization_code": "" })), NOW), Transition::Failed(Failure::Invalid));
        for (status, expected) in [
            ("completed", Failure::Completed),
            ("denied", Failure::Denied),
            ("expired", Failure::Expired),
            ("something-new", Failure::Unknown),
        ] {
            assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": status })), NOW), Transition::Failed(expected));
        }
        // 响应体不是 JSON（读不出 status）同样是终态失败，而不是无限等待。
        assert_eq!(flow.step(PollOutcome::Reply(Value::Null), NOW), Transition::Failed(Failure::Unknown));
        assert_eq!(flow.step(PollOutcome::Rejected(500), NOW), Transition::Failed(Failure::Rejected(500)));
        assert_eq!(flow.step(PollOutcome::Rejected(429), NOW), Transition::Failed(Failure::Rejected(429)));
    }

    #[test]
    fn network_failures_are_tolerated_up_to_five_consecutive_times() -> Result<()> {
        let mut flow = machine();
        for _ in 0..4 {
            assert_eq!(flow.step(PollOutcome::Network, NOW), Transition::Retry);
        }
        assert_eq!(flow.failures, 4);
        assert_eq!(flow.next_at, NOW + 2_000);
        assert_eq!(flow.step(PollOutcome::Network, NOW), Transition::Failed(Failure::Transport));
        // 一次成功响应清零计数。
        let mut flow = machine();
        assert_eq!(flow.step(PollOutcome::Network, NOW), Transition::Retry);
        assert_eq!(flow.step(PollOutcome::Reply(json!({ "status": "pending" })), NOW), Transition::Pending);
        assert_eq!(flow.failures, 0);
        let mut state = json!({});
        flow.write(&mut state);
        assert_eq!(Flow::from_state(&state)?, flow);
        assert_eq!(MAX_FAILURES, 5);
        Ok(())
    }

    #[test]
    fn failure_kinds_map_to_captions() {
        for failure in [Failure::Completed, Failure::Denied, Failure::Expired, Failure::Unknown, Failure::Rejected(500), Failure::Transport, Failure::Invalid] {
            let kind = failure_kind(&failure);
            assert!(!login_methods::failure("zh-CN", kind, "x").is_empty(), "{kind}");
            assert!(!login_methods::failure("en", kind, "").is_empty(), "{kind}");
        }
    }
}
