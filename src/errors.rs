//! 错误分档：哪些与账号无关、哪些该换号、冷却到何时。
//!
//! 换号与冷却由主程序按 `provider.info` 里的 `error_rules` 执行；这里只负责把上游
//! 状态码与报文翻译成带 `code` / `status` / `reset_at`（毫秒）的错误。
//!
//! | 情形 | 表达方式 |
//! |---|---|
//! | 402 / `budget_exceeded` | `status=402` + `codely_quota_exhausted`，`reset_at` = 北京时间次日 0 点 |
//! | 团队预算（两号同报文） | 同上，码为 `codely_team_budget_exhausted`，`retry.decision` 要求停止换号 |
//! | 429 | `status=429` + `codely_rate_limited`，`reset_at` = Retry-After，缺省 1 小时 |
//! | 团队无该模型权限 | `status=403` + `codely_model_access_denied`（模型级，不冷却账号） |
//! | 凭据确实不可用 | `status=401` + `codely_relogin_required`（提示重新登录，不引导删号） |
//! | 网络 / 5xx / 换发 429 | `codely_transient`（不记账号冷却） |
//! | 推理 401 重试后仍失败 | 透传上游报文 + `codely_upstream_unauthorized`，**不**判账号失效 |

use agent2api_wasm_sdk::{self as sdk, json, state::{self, Scope}, Error, Value};

use crate::util;

pub const CODE_QUOTA: &str = "codely_quota_exhausted";
pub const CODE_TEAM_BUDGET: &str = "codely_team_budget_exhausted";
pub const CODE_RATE_LIMITED: &str = "codely_rate_limited";
pub const CODE_MODEL_DENIED: &str = "codely_model_access_denied";
pub const CODE_CONTENT_BLOCKED: &str = "codely_content_blocked";
pub const CODE_RELOGIN: &str = "codely_relogin_required";
pub const CODE_TRANSIENT: &str = "codely_transient";
pub const CODE_PROTOCOL: &str = "codely_protocol_changed";
pub const CODE_UPSTREAM: &str = "codely_upstream";
pub const CODE_UNAUTHORIZED: &str = "codely_upstream_unauthorized";
pub const CODE_STREAM_INCOMPLETE: &str = "codely_stream_incomplete";
pub const CODE_ACCOUNT_CHANGED: &str = "codely_account_changed";
pub const CODE_IDENTITY_MISMATCH: &str = "codely_identity_mismatch";

/// 429 的兜底冷却：1 小时（上游给了 Retry-After 就用它）。
pub const RATE_LIMIT_COOLDOWN_MS: i64 = 3_600_000;

pub fn changed() -> Error {
    Error::http(409, "Codely 账号已变更或停用，本次操作已停止").with_code(CODE_ACCOUNT_CHANGED)
}

pub fn identity() -> Error {
    Error::http(409, "Codely 令牌对应的账号与原记录不一致，请单独添加新账号")
        .with_code(CODE_IDENTITY_MISMATCH)
}

/// 凭据确实不可用：出路是重新登录。文案里不出现任何引导移除账号的说法。
pub fn relogin(message: impl Into<String>) -> Error {
    Error::http(401, message).with_code(CODE_RELOGIN)
}

pub fn protocol(message: impl Into<String>) -> Error {
    Error::http(502, message).with_code(CODE_PROTOCOL)
}

pub fn content_blocked() -> Error {
    Error::http(403, "Codely 本次内容被上游内容审核拒绝").with_code(CODE_CONTENT_BLOCKED)
}

pub fn stream_incomplete() -> Error {
    Error::http(502, "Codely 上游流提前中断，未收到完整结束标记").with_code(CODE_STREAM_INCOMPLETE)
}

/// 上游「预算 / 积分耗尽」报文特征（LiteLLM：`type:"budget_exceeded", code:"402"`）。
pub fn budget_exceeded(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("budget_exceeded") || lower.contains("budget has been exceeded")
}

/// 团队策略拒绝该模型（401 的一种，绝大多数 Codely 401 是它，而不是凭据失效）。
pub fn model_denied(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    ["team_model_access_denied", "model_access_denied", "not allowed to access model"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn rate_limited(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    ["rate_limit", "rate limit", "too many requests", "ratelimit"]
        .iter()
        .any(|marker| lower.contains(marker))
}

/// 流内 error 帧随 HTTP 200 下发、没有状态码，按报文特征折算成等价状态码。
pub fn frame_status(body: &str) -> u16 {
    if budget_exceeded(body) {
        return 402;
    }
    if rate_limited(body) {
        return 429;
    }
    if model_denied(body) {
        return 403;
    }
    let lower = body.to_ascii_lowercase();
    if ["unauthorized", "invalid token", "access token is invalid", "liteellm virtual key", "\"status\":401", "\"code\":401"]
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return 401;
    }
    502
}

fn excerpt(detail: &str) -> String {
    let detail = detail.trim();
    if detail.is_empty() {
        String::new()
    } else {
        format!("（{}）", detail.chars().take(240).collect::<String>())
    }
}

fn rate_limit_reset(retry_after: Option<u64>, now_ms: i64) -> i64 {
    retry_after
        .and_then(|seconds| i64::try_from(seconds).ok())
        .and_then(|seconds| seconds.checked_mul(1000))
        .and_then(|milliseconds| now_ms.checked_add(milliseconds))
        .unwrap_or(now_ms.saturating_add(RATE_LIMIT_COOLDOWN_MS))
}

/// 推理失败 → 错误。`team_budget` 表示已确认是团队级预算（换号无用）。
pub fn chat(
    status: u16,
    detail: &str,
    retry_after: Option<u64>,
    team_budget: bool,
    now_ms: i64,
) -> Error {
    let body = excerpt(detail);
    let reset = util::next_utc8_midnight(now_ms);
    if status == 402 || budget_exceeded(detail) {
        // 绝不归可重试的临时错误：在同一账号上退避重试只会得到同样的 402。
        return if team_budget {
            Error::http(
                402,
                format!(
                    "Codely 团队预算已耗尽：连续两个账号返回同一份预算报文，换号无用（上游 {status}{body}）。需由团队充值，或等北京时间次日 0 点恢复"
                ),
            )
            .with_code(CODE_TEAM_BUDGET)
            .with_reset(Some(reset))
        } else {
            Error::http(
                402,
                format!(
                    "Codely 当前账号积分或团队预算已用尽（上游 {status}{body}）。可先在面板签到领取积分，或等北京时间次日 0 点自动恢复"
                ),
            )
            .with_code(CODE_QUOTA)
            .with_reset(Some(reset))
        };
    }
    if status == 429 || rate_limited(detail) {
        return Error::http(
            429,
            format!("Codely 上游限流（429）{body}。冷却 1 小时或按上游指定的恢复时间后自动恢复"),
        )
        .with_code(CODE_RATE_LIMITED)
        .with_reset(Some(rate_limit_reset(retry_after, now_ms)));
    }
    if model_denied(detail) {
        // 归模型级受限而不是登录态失效：换账号也撞同一个团队策略，冷却账号毫无意义。
        return Error::http(
            403,
            format!(
                "Codely 该模型不在你所在团队的可访问范围{body}。请改用 codely-basic / codely-core 等 codely-* 模型"
            ),
        )
        .with_code(CODE_MODEL_DENIED);
    }
    let code = match status {
        401 | 403 => CODE_UNAUTHORIZED,
        408 | 429 | 500..=599 => CODE_TRANSIENT,
        _ => CODE_UPSTREAM,
    };
    Error::http(status, format!("Codely 上游 {status}{body}")).with_code(code)
}

/// 主程序自己没能完成请求（连接失败、超时等）：一律 transient，与账号好坏无关。
pub fn transport(error: Error) -> Error {
    if let Some(status) = error.status.filter(|status| (400..600).contains(status)) {
        let now = sdk::now();
        return chat(status, &error.message, None, false, now);
    }
    let passthrough = matches!(
        error.code.as_deref(),
        Some("forbidden" | "aborted" | "canceled" | "cancelled" | "identity_changed")
    );
    if passthrough {
        return error;
    }
    Error::http(503, format!("Codely 网络请求失败：{}", error.message)).with_code(CODE_TRANSIENT)
}

/// 账号侧接口（续期 / 目录 / 积分 / 签到）的非 2xx：先如实报 HTTP 状态，再按状态分档。
/// 429 归 transient 并以 503 报出：换发 / 查询端点的限流是网关级的，不该让账号进冷却。
pub fn http_failure(status: u16, action: &str) -> Error {
    let code = match status {
        408 | 429 | 500..=599 => CODE_TRANSIENT,
        401 | 403 => CODE_UNAUTHORIZED,
        _ => CODE_UPSTREAM,
    };
    let shown = if status == 429 { 503 } else { status };
    Error::http(shown, format!("Codely {action}失败：HTTP {status}")).with_code(code)
}

/// 流内 error 帧（HTTP 200 里夹带的 `{"error": …}`）。`protected` 是不得出现在文案里的凭据原文。
pub fn frame_error(value: &Value, protected: &[String]) -> Option<Error> {
    let error = value
        .get("error")
        .filter(|error| !error.is_null() && error.as_bool() != Some(false))?;
    let text = match error {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let text = util::safe_text(&text, protected, 4096);
    Some(chat(frame_status(&text), &text, None, false, sdk::now()))
}

// ────────────────────────── 团队级预算判定 ──────────────────────────

const REQUEST_ID_KEY: &str = "\"request_id\"";
const INSTANCE_KEY: &str = "\"instance\"";
/// 跨账号记忆的有效窗口：同一次请求的换号发生在几秒内，窗口只需覆盖它。
const TEAM_WINDOW_MS: i64 = 10 * 60_000;

/// 预算报文的归一化形态，供「两个账号是否撞了同一份报文」的比对用。
///
/// 逐字比对会永远不等：`request_id` / `instance` 每次请求都变，浮点数的序列化尾差
/// （`54.708759999999994` vs `54.70876`）也不同。归一化只抹确定易变的部分，骨架必须一致。
pub fn normalize_budget(detail: &str) -> String {
    normalized_json(detail).unwrap_or_else(|| normalized_text(detail))
}

fn significant(value: f64, digits: i32) -> f64 {
    if value == 0.0 || !value.is_finite() {
        return value;
    }
    let exponent = value.abs().log10().floor() as i32;
    let factor = 10f64.powi(digits - 1 - exponent);
    (value * factor).round() / factor
}

/// 把文本里所有带小数点的数字按 6 位有效数字重写（LiteLLM 的 cost 嵌在字符串里，
/// 只改 JSON 数字摸不到它）。
fn normalize_floats(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < chars.len() {
        if !chars[index].is_ascii_digit() {
            out.push(chars[index]);
            index += 1;
            continue;
        }
        let start = index;
        while index < chars.len() && chars[index].is_ascii_digit() {
            index += 1;
        }
        if index + 1 < chars.len() && chars[index] == '.' && chars[index + 1].is_ascii_digit() {
            index += 1;
            while index < chars.len() && chars[index].is_ascii_digit() {
                index += 1;
            }
            let raw: String = chars[start..index].iter().collect();
            if let Ok(number) = raw.parse::<f64>() {
                let normalized = significant(number, 6);
                if normalized.fract() == 0.0 && normalized.abs() < 1.0e21 {
                    out.push_str(&(normalized as i64).to_string());
                } else {
                    out.push_str(&normalized.to_string());
                }
                continue;
            }
        }
        out.extend(&chars[start..index]);
    }
    out
}

fn scrub_nested(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(scrub_nested).collect()),
        Value::Object(fields) => {
            Value::Object(fields.into_iter().map(|(key, value)| (key, scrub_nested(value))).collect())
        }
        Value::Number(number) if number.as_i64().is_none() && number.as_u64().is_none() => number
            .as_f64()
            .and_then(|float| serde_json::Number::from_f64(significant(float, 6)))
            .map_or(Value::Number(number), Value::Number),
        other => other,
    }
}

fn normalized_json(detail: &str) -> Option<String> {
    let mut value: Value = serde_json::from_str(detail).ok()?;
    if !value.is_object() {
        return None;
    }
    let object = value.as_object_mut()?;
    object.remove("request_id");
    object.remove("instance");
    Some(normalize_floats(&serde_json::to_string(&scrub_nested(value)).ok()?))
}

fn next_volatile_key(text: &str) -> Option<(usize, &'static str)> {
    [REQUEST_ID_KEY, INSTANCE_KEY]
        .iter()
        .filter_map(|key| text.find(key).map(|at| (at, *key)))
        .min_by_key(|&(at, _)| at)
}

/// 去掉 `key` 及其后的 `"…"` 值（`"request_id":"abc"`）；形状不符返回 `None`。
fn strip_pair<'a>(tail: &'a str, key: &str) -> Option<&'a str> {
    let rest = tail.strip_prefix(key)?;
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(':')?;
    let quoted = rest.trim_start().strip_prefix('"')?;
    let mut escaped = false;
    for (index, character) in quoted.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            return Some(&quoted[index + character.len_utf8()..]);
        }
    }
    None
}

/// 非 JSON 报文（HTML 网关页等）的回退：剥易变键值对并压空白。
fn normalized_text(detail: &str) -> String {
    let mut out = String::with_capacity(detail.len());
    let mut rest = detail;
    while let Some((at, key)) = next_volatile_key(rest) {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        match strip_pair(tail, key) {
            Some(after) => rest = after,
            None => {
                out.push_str(key);
                rest = &tail[key.len()..];
            }
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// 纯判定：上一个账号留下的记忆与本次（不同账号、同一份归一化报文、窗口内）相同 ⇒ 团队级。
pub fn team_level(previous: Option<&Value>, identity: &str, normalized: &str, now_ms: i64) -> bool {
    let Some(previous) = previous else { return false };
    previous["identity"].as_str().is_some_and(|saved| saved != identity)
        && previous["normalized"].as_str() == Some(normalized)
        && previous["at"].as_i64().is_some_and(|at| now_ms.saturating_sub(at).abs() <= TEAM_WINDOW_MS)
}

/// 记住本次预算报文并判断是否团队级。记忆写失败不影响判定结果。
pub fn remember_budget(identity: &str, normalized: &str, now_ms: i64) -> bool {
    let Ok(snapshot) = state::get(Scope::Login, "codely-team-budget", 1) else {
        return false;
    };
    if !snapshot.compatible {
        return false;
    }
    let team = team_level(Some(&snapshot.value), identity, normalized, now_ms);
    if snapshot.value["identity"] != identity || snapshot.value["normalized"] != normalized {
        let _ = state::compare_exchange(
            Scope::Login,
            "codely-team-budget",
            1,
            snapshot.revision,
            json!({ "identity": identity, "normalized": normalized, "at": now_ms }),
            TEAM_WINDOW_MS,
        );
    }
    team
}

// ────────────────────────── 主程序询问的错误意见 ──────────────────────────

fn code_of(body: &Value, paths: &[&str]) -> Option<String> {
    [Some(body), body.get("error")]
        .into_iter()
        .flatten()
        .find_map(|value| {
            ["code", "providerCode"]
                .iter()
                .find_map(|key| match value.get(*key)? {
                    Value::String(code) if !code.is_empty() => Some(code.clone()),
                    Value::Number(number) => Some(number.to_string()),
                    _ => None,
                })
        })
        .or_else(|| {
            paths
                .iter()
                .find_map(|path| body.pointer(path).and_then(Value::as_str).filter(|code| !code.is_empty()))
                .map(str::to_string)
        })
}

/// 主程序传来的 `body` 可能是 JSON 文本：能解析就解析，否则原样返回。
pub fn parsed(body: &Value) -> Value {
    match body {
        Value::String(text) => serde_json::from_str(text).unwrap_or_else(|_| body.clone()),
        other => other.clone(),
    }
}

/// 主程序问「这个错误还要不要继续换号 / 重试」：团队预算、流已开始后中断、账号中途变更都停止。
pub fn stopped(body: &Value) -> bool {
    matches!(
        code_of(&parsed(body), &["/error/code", "/error/providerCode"]).as_deref(),
        Some(CODE_TEAM_BUDGET | CODE_STREAM_INCOMPLETE | CODE_ACCOUNT_CHANGED)
    )
}

fn content_blocked_text(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    [
        "content_filter",
        "content filter",
        "content_filter_error",
        "content policy",
        "sensitive content",
        "datainspection",
        "内容审核",
        "敏感内容",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn kind(status: u16, detail: &str) -> &'static str {
    if status == 402 || budget_exceeded(detail) || status == 429 || rate_limited(detail) {
        "quota_limited"
    } else if content_blocked_text(detail) {
        "content_blocked"
    } else {
        // 推理 401 多半是团队策略而不是登录态失效，不报 token_expired。
        "fatal"
    }
}

/// 报文里最有信息量的那句话（`error.message` → `message` / `detail` / `error_description`）。
fn detail_of(body: &Value) -> String {
    let parsed = match body {
        Value::String(text) => serde_json::from_str::<Value>(text).ok(),
        _ => None,
    };
    let value = parsed.as_ref().unwrap_or(body);
    util::text_opt(&value["error"], &["message", "detail", "error_description"])
        .or_else(|| util::text_opt(value, &["message", "detail", "error_description"]))
        .unwrap_or_default()
}

/// `classify`：主程序拿到的响应 → 分类意见。分类看**整份报文**（标记常在 `type` 里），不只看 message。
/// 没有状态码（或不在 4xx / 5xx）时按报文特征折算。
pub fn classify(status: Option<u16>, body: &Value) -> Value {
    let full = match body {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let status = status
        .filter(|status| (400..600).contains(status))
        .unwrap_or_else(|| frame_status(&full));
    let error = chat(status, &full, None, false, sdk::now());
    // 对外报折算后的状态（如「团队无该模型权限」的 401 → 模型级 403），与推理路径返回的错误一致。
    let effective = error.status.unwrap_or(status);
    let detail = detail_of(body);
    json!({
        "kind": kind(status, &full),
        "status": effective,
        "message": if detail.is_empty() {
            error.message.chars().take(1000).collect::<String>()
        } else {
            format!("Codely 上游 {status}：{}", detail.chars().take(1000).collect::<String>())
        },
        "upstream_code": code_of(body, &[]).and_then(|code| code.parse::<i64>().ok()),
        "reset_at": error.reset_at,
    })
}

/// 流已开始后才失败：以错误事件收尾（此时不能改 HTTP 状态码）。
pub fn event(error: &Error) -> Value {
    json!({ "error": { "message": error.message, "status": error.status.unwrap_or(502),
        "code": error.code, "type": "upstream_error", "resetAt": error.reset_at } })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_296_000_000; // 2026-12-26T14:40:00Z = 北京时间 22:40

    #[test]
    fn quota_exhaustion_resets_at_next_beijing_midnight() {
        let error = chat(402, r#"{"type":"budget_exceeded","message":"Max budget reached"}"#, None, false, NOW);
        assert_eq!(error.status, Some(402));
        assert_eq!(error.code.as_deref(), Some(CODE_QUOTA));
        assert_eq!(error.reset_at, Some(1_798_300_800_000));
        // 200 + budget_exceeded 报文同样按额度耗尽处理。
        let implied = chat(200, "Budget_Exceeded: current cost 1.0", None, false, NOW);
        assert_eq!((implied.status, implied.code.as_deref()), (Some(402), Some(CODE_QUOTA)));
        let team = chat(402, "budget_exceeded", None, true, NOW);
        assert_eq!(team.code.as_deref(), Some(CODE_TEAM_BUDGET));
        assert_eq!(team.reset_at, Some(1_798_300_800_000));
        assert!(stopped(&json!({ "error": { "code": CODE_TEAM_BUDGET } })));
        assert!(!stopped(&json!({ "code": CODE_QUOTA })));
    }

    #[test]
    fn rate_limit_uses_retry_after_or_one_hour() {
        let with_header = chat(429, "too many requests", Some(120), false, NOW);
        assert_eq!(with_header.status, Some(429));
        assert_eq!(with_header.code.as_deref(), Some(CODE_RATE_LIMITED));
        assert_eq!(with_header.reset_at, Some(NOW + 120_000));
        let fallback = chat(429, "", None, false, NOW);
        assert_eq!(fallback.reset_at, Some(NOW + 3_600_000));
        assert!(!stopped(&json!({ "code": CODE_RATE_LIMITED })));
    }

    #[test]
    fn model_denied_is_model_scoped_not_an_auth_failure() {
        let error = chat(401, r#"{"error":{"type":"team_model_access_denied","message":"team not allowed to access model. This team can only access models=['alias-only-proxy-models']"}}"#, None, false, NOW);
        assert_eq!(error.status, Some(403));
        assert_eq!(error.code.as_deref(), Some(CODE_MODEL_DENIED));
        assert_eq!(error.reset_at, None);
        assert!(error.message.contains("team not allowed to access model"));
        // 401 不判账号失效：码不是 relogin，也没有 quota / rate 的 reset_at。
        let passthrough = chat(401, "LiteLLM Virtual Key expected", None, false, NOW);
        assert_eq!(passthrough.status, Some(401));
        assert_eq!(passthrough.code.as_deref(), Some(CODE_UNAUTHORIZED));
        assert_eq!(passthrough.reset_at, None);
    }

    #[test]
    fn transient_and_other_upstream_statuses_are_classified() {
        assert_eq!(chat(503, "bad gateway", None, false, NOW).code.as_deref(), Some(CODE_TRANSIENT));
        assert_eq!(chat(500, "", None, false, NOW).code.as_deref(), Some(CODE_TRANSIENT));
        assert_eq!(chat(400, "invalid_parameter_error", None, false, NOW).code.as_deref(), Some(CODE_UPSTREAM));
        let gateway_rate = http_failure(429, "换发 cli_api_key");
        assert_eq!((gateway_rate.status, gateway_rate.code.as_deref()), (Some(503), Some(CODE_TRANSIENT)));
        assert_eq!(http_failure(500, "积分查询").status, Some(500));
        assert_eq!(http_failure(500, "积分查询").code.as_deref(), Some(CODE_TRANSIENT));
        assert!(!http_failure(500, "积分查询").message.contains("改版"));
        let relogin = relogin("请重新登录");
        assert_eq!((relogin.status, relogin.code.as_deref()), (Some(401), Some(CODE_RELOGIN)));
    }

    #[test]
    fn in_stream_error_frames_are_folded_to_equivalent_statuses() -> std::result::Result<(), Error> {
        assert_eq!(frame_status(r#"{"error":{"type":"budget_exceeded","message":"x"}}"#), 402);
        assert_eq!(frame_status(r#"{"error":{"type":"rate_limit_error"}}"#), 429);
        assert_eq!(frame_status(r#"{"error":{"message":"access token is invalid"}}"#), 401);
        assert_eq!(frame_status(r#"{"error":{"message":"boom"}}"#), 502);
        let frame = frame_error(&json!({ "error": { "message": "budget_exceeded", "code": "402" } }), &[]).ok_or_else(|| Error::new("expected an error frame"))?;
        assert_eq!((frame.status, frame.code.as_deref()), (Some(402), Some(CODE_QUOTA)));
        assert!(frame_error(&json!({ "choices": [] }), &[]).is_none());
        // 上游回显的凭据不得出现在错误文案里。
        let echo = frame_error(&json!({ "error": { "message": "bad key sk-secret-value-123" } }), &["sk-secret-value-123".to_string()]).ok_or_else(|| Error::new("expected an error frame"))?;
        assert!(!echo.message.contains("sk-secret-value-123"));
        assert!(echo.message.contains("[已隐藏]"));
        let event = event(&stream_incomplete());
        assert_eq!(event["error"]["code"], CODE_STREAM_INCOMPLETE);
        assert_eq!(event["error"]["type"], "upstream_error");
        Ok(())
    }

    #[test]
    fn budget_normalization_ignores_volatile_fields_and_float_tails() {
        let first = r#"{"type":"budget_exceeded","code":"402","request_id":"aaaa","instance":"i-1","error":{"message":"Current cost: 54.708759999999994 exceeds 100"},"max_budget":-1.0}"#;
        let second = r#"{"type":"budget_exceeded","code":"402","request_id":"bbbb","instance":"i-2","error":{"message":"Current cost: 54.70876 exceeds 100"},"max_budget":-1.0}"#;
        assert_eq!(normalize_budget(first), normalize_budget(second));
        assert!(!normalize_budget(first).contains("aaaa"));
        let higher = r#"{"type":"budget_exceeded","code":"402","request_id":"bbbb","instance":"i-2","error":{"message":"Current cost: 54.709 exceeds 100"},"max_budget":-1.0}"#;
        assert_ne!(normalize_budget(first), normalize_budget(higher));
        // JSON 数字里的浮点尾差同样被抹平。
        assert_eq!(
            normalize_budget(r#"{"detail":{"cost":1.23456789}}"#),
            normalize_budget(r#"{"detail":{"cost":1.234568}}"#)
        );
        // 非 JSON 回退：只剥两个易变键值对，其余骨架（含逗号）原样保留。
        let html = "<html> 429 </html> {\"request_id\": \"abc\", \"instance\":\"x\", \"detail\":\"nope\"}";
        let normalized = normalize_budget(html);
        assert_eq!(normalized, "<html> 429 </html> {, , \"detail\":\"nope\"}");
    }

    #[test]
    fn team_level_requires_a_different_account_with_the_same_normalized_message() {
        let previous = json!({ "identity": "a", "normalized": "N", "at": NOW - 1000 });
        assert!(team_level(Some(&previous), "b", "N", NOW));
        assert!(!team_level(Some(&previous), "a", "N", NOW), "same account is not team-level");
        assert!(!team_level(Some(&previous), "b", "M", NOW));
        assert!(!team_level(Some(&previous), "b", "N", NOW + TEAM_WINDOW_MS + 1000));
        assert!(!team_level(None, "b", "N", NOW));
    }

    #[test]
    fn classify_reports_kind_status_and_reset_time() {
        let quota = classify(Some(402), &json!("budget_exceeded"));
        assert_eq!(quota["kind"], "quota_limited");
        assert_eq!(quota["status"], 402);
        let denied = classify(Some(401), &json!({ "error": { "type": "team_model_access_denied", "message": "no" } }));
        assert_eq!(denied["kind"], "fatal");
        assert_eq!(denied["status"], 403);
        let upstream_code = classify(Some(429), &json!({ "error": { "code": "429" } }));
        assert_eq!(upstream_code["upstream_code"], 429);
        assert_eq!(upstream_code["status"], 429);
        // 流内 error 帧没有状态码：按报文折算。
        let frame = classify(None, &json!({ "error": { "type": "budget_exceeded", "message": "x" } }));
        assert_eq!((frame["status"].as_u64(), frame["kind"].as_str()), (Some(402), Some("quota_limited")));
        assert_eq!(classify(None, &json!({ "error": { "message": "boom" } }))["status"], 502);
        assert_eq!(classify(Some(200), &json!({ "error": { "message": "rate_limit_error" } }))["status"], 429);
    }

    #[test]
    fn retry_opinions_stop_only_when_switching_accounts_cannot_help() {
        assert!(stopped(&json!({ "code": CODE_TEAM_BUDGET })));
        assert!(stopped(&json!({ "providerCode": CODE_STREAM_INCOMPLETE })));
        assert!(stopped(&json!({ "error": { "code": CODE_ACCOUNT_CHANGED } })));
        assert!(!stopped(&json!({ "code": CODE_QUOTA })));
        assert!(!stopped(&Value::Null));
    }
}
