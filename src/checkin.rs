//! 每日签到（写操作）：两步 POST，正文均为 `{}`。
//!
//! ```text
//! ① POST /api/points/check-in/init   只查状态，不发积分
//! ② POST /api/points/check-in        仅在 can_check_in === true 时执行
//! ```
//!
//! 绝不跳过 init 直接执行：幂等判据就在 init 的 `can_check_in`。
//! `streakDays` 恒 0：`check_in_count` 是**本月累计次数**，不是连续天数——塞进「连续 N 天」
//! 的展示槽位就是编造读数。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::{account, endpoints, errors, network, token, util};

/// 本月累计次数 / 上限（上游给数字才是数字）。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub done: Option<i64>,
    pub max: Option<i64>,
}

fn counts_of(state: &Value) -> Counts {
    Counts {
        done: state["check_in_count"].as_i64(),
        max: state["max_count"].as_i64(),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// 活动未开放 / 未开始 / 已结束 / 状态异常。
    Inactive(String),
    /// 上游明确说签到暂不可用，带 `error` 原文。
    Unavailable(String),
    /// 今天已处理（已签到，或受理中未到账）：绝不发第 2 步。
    AlreadyClaimed(String),
    /// 可以签到；`reward` 是 init 报文里 CURRENT 级的可领数额（解析不出为 `None`，不凑数）。
    Claim { reward: Option<i64> },
}

impl Decision {
    /// 是否需要发第 2 步 POST（供测试钉住「未开放 / 已处理 绝不发第 2 步」）。
    #[cfg(test)]
    pub fn submits(&self) -> bool {
        matches!(self, Self::Claim { .. })
    }
}

fn activity_label(status: &str) -> String {
    match status {
        "NOT_CONFIGURED" => "本月活动暂未开放".to_string(),
        "PENDING" => "本月活动尚未开始".to_string(),
        "EXPIRED" => "本月活动已结束".to_string(),
        other => format!("签到活动状态异常（{other}）"),
    }
}

fn already_message(counts: &Counts, prefix: &str) -> String {
    match counts.done {
        Some(done) => format!(
            "{prefix}（本月已累计 {done}/{} 次）",
            counts.max.map(|max| max.to_string()).unwrap_or_else(|| "?".to_string())
        ),
        None => prefix.to_string(),
    }
}

/// `reward_summary`（如 `"+300"`）→ 整数。解析不出返回 `None`：
/// 绝不拿 `max_count` 或上一级的数字凑数。
pub fn parse_reward(value: &Value) -> Option<i64> {
    let text = value.as_str()?.trim();
    let digits: String = text
        .chars()
        .take_while(|character| character.is_ascii_digit() || matches!(character, '+' | '-'))
        .collect();
    if !digits.chars().any(|character| character.is_ascii_digit()) {
        return None;
    }
    let number = digits.parse::<i64>().ok()?;
    (number > 0).then_some(number)
}

/// init 报文里 `status == "CURRENT"` 那一级的可领数额。
pub fn current_reward(levels: &Value) -> Option<i64> {
    levels
        .as_array()?
        .iter()
        .find(|level| level.is_object() && level["status"] == "CURRENT")
        .and_then(|level| parse_reward(&level["reward_summary"]))
}

/// init 报文 → 下一步（纯函数）。
pub fn decide(state: &Value) -> Decision {
    let activity = state["activity_status"]
        .as_str()
        .map(str::trim)
        .filter(|status| !status.is_empty());
    if let Some(label) = activity
        .filter(|activity| *activity != "ACTIVE")
        .map(activity_label)
    {
        return Decision::Inactive(label);
    }
    if state["check_in_status"].as_str() == Some("UNAVAILABLE") {
        let reason = util::text(state, &["error"]);
        return Decision::Unavailable(if reason.is_empty() {
            "签到暂不可用".to_string()
        } else {
            reason
        });
    }
    // 含 PROCESSING / CREDIT_PENDING（已受理、积分未到账）：再发执行请求只会白打。
    if state["can_check_in"] != true {
        return Decision::AlreadyClaimed(already_message(&counts_of(state), "今天已签到"));
    }
    Decision::Claim { reward: current_reward(&state["levels"]) }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// 只有 `check_in_status == "COMPLETED"` 才算领到。
    Claimed { credit: Option<i64> },
    /// 已受理、积分未到账的过渡态：不报成功也不报失败，提醒勿重复操作。
    Accepted(String),
}

/// 执行报文 → 结果（纯函数）。
pub fn finish(done: &Value, reward: Option<i64>) -> Verdict {
    let status = util::text(done, &["check_in_status"]);
    if status == "COMPLETED" {
        return Verdict::Claimed { credit: reward };
    }
    let counts = counts_of(done);
    Verdict::Accepted(match counts.done {
        Some(done) => format!("签到已受理（本月已累计 {done} 次），奖励到账前请勿重复操作"),
        None => format!("签到已受理（状态 {}），奖励到账前请勿重复操作", if status.is_empty() { "未知" } else { &status }),
    })
}

/// 主程序认的签到结果：`claimed` 领到 / `done` 今天已处理 / `inactive` 未开放 / `failed` 失败。
fn report(outcome: &str, message: String, credit: Option<i64>, counts: &Counts) -> Value {
    json!({
        "outcome": outcome,
        "message": message,
        "credit": credit,
        "streak": 0,
        "streakDays": 0,
        "checkInCount": counts.done,
        "maxCount": counts.max
    })
}

fn failed(message: impl Into<String>) -> Value {
    report("failed", message.into(), None, &Counts::default())
}

/// 一次签到 POST。外层 `Err` 是主程序层面的失败（已转成给用户看的说明）；
/// 内层 `Ok` 是 2xx 且为 JSON 的报文。
fn post(path: &str, access: &str, step: &str) -> std::result::Result<Value, String> {
    let raw = network::send_account(&network::check_in(path, access))
        .map_err(|error| format!("Codely 签到网络请求失败：{}", error.message))?;
    let unreadable = || format!("Codely 签到{step}失败（HTTP {}）：响应不是 JSON 或端点改版", raw.status);
    if !raw.ok() {
        return Err(unreadable());
    }
    network::json(&raw, "签到").map_err(|_| unreadable())
}

pub fn claim() -> Result<Value> {
    let _lock = sdk::AccountLock::acquire()?;
    let current = account::current()?;
    let access = token::ensure(false)?;
    current.unchanged()?;

    // ── 第 1 步：init 查状态（不发积分）──
    let state = match post(endpoints::CHECKIN_INIT, &access, "状态查询") {
        Ok(state) => state,
        Err(message) => return Ok(failed(message)),
    };
    current.unchanged()?;
    let counts = counts_of(&state);
    match decide(&state) {
        Decision::Inactive(message) => Ok(report("inactive", message, None, &counts)),
        Decision::Unavailable(reason) => Ok(failed(format!("Codely 签到暂不可用：{reason}"))),
        Decision::AlreadyClaimed(message) => Ok(report("done", message, None, &counts)),
        Decision::Claim { reward } => {
            // ── 第 2 步：执行签到 ──
            let done = match post(endpoints::CHECKIN, &access, "执行") {
                Ok(done) => done,
                Err(message) => return Ok(failed(message)),
            };
            current.unchanged()?;
            let counts = counts_of(&done);
            match finish(&done, reward) {
                Verdict::Claimed { credit } => Ok(report(
                    "claimed",
                    match credit {
                        Some(credit) => format!("Codely 签到成功，预计获得 {credit} 积分（以实际到账为准）"),
                        None => "Codely 签到成功（上游未返回本次积分数额，请查看刷新后的余额）".to_string(),
                    },
                    credit,
                    &counts,
                )),
                Verdict::Accepted(message) => Ok(report("done", message, None, &counts)),
            }
        }
    }
}

/// `admin.action checkin.info`：只查询状态（第 1 步），不提交。
pub fn info() -> Result<Value> {
    let current = account::current()?;
    let access = token::ensure(false)?;
    let raw = network::send_account(&network::check_in(endpoints::CHECKIN_INIT, &access))?;
    current.unchanged()?;
    if !raw.ok() {
        return Err(errors::http_failure(raw.status, "签到状态查询"));
    }
    let state = network::json(&raw, "签到状态")?;
    let counts = counts_of(&state);
    let reward = current_reward(&state["levels"]);
    Ok(json!({
        "month": util::text(&state, &["month"]),
        "activityStatus": util::text(&state, &["activity_status"]),
        "checkInStatus": util::text(&state, &["check_in_status"]),
        "canCheckIn": state["can_check_in"] == true,
        "checkInCount": counts.done,
        "maxCount": counts.max,
        "currentReward": reward
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const READY: &str = r#"{"month":"2026-10","activity_status":"ACTIVE","check_in_status":"READY",
        "check_in_count":19,"max_count":31,"can_check_in":true,
        "levels":[{"level":1,"status":"COMPLETED","reward_summary":"+100"},
                  {"level":20,"status":"CURRENT","reward_summary":"+300"}]}"#;

    #[test]
    fn inactive_activity_statuses_stop_before_claiming() {
        for (status, label) in [
            ("NOT_CONFIGURED", "本月活动暂未开放"),
            ("PENDING", "本月活动尚未开始"),
            ("EXPIRED", "本月活动已结束"),
            ("PAUSED", "签到活动状态异常（PAUSED）"),
        ] {
            let decision = decide(&json!({ "activity_status": status, "can_check_in": true }));
            assert_eq!(decision, Decision::Inactive(label.to_string()));
            assert!(!decision.submits(), "{status} must not submit the second POST");
        }
        // 缺 activity_status 不拦截。
        assert!(decide(&json!({ "can_check_in": true })).submits());
    }

    #[test]
    fn unavailable_fails_with_the_upstream_error_text() {
        let decision = decide(&json!({ "activity_status": "ACTIVE", "check_in_status": "UNAVAILABLE", "error": "服务维护中", "can_check_in": true }));
        assert_eq!(decision, Decision::Unavailable("服务维护中".to_string()));
        assert!(!decision.submits());
        assert_eq!(
            decide(&json!({ "check_in_status": "UNAVAILABLE" })),
            Decision::Unavailable("签到暂不可用".to_string())
        );
    }

    #[test]
    fn anything_but_can_check_in_true_is_already_claimed_without_a_second_post() {
        let processing = decide(&json!({ "activity_status": "ACTIVE", "check_in_status": "PROCESSING", "check_in_count": 20, "max_count": 31, "can_check_in": false }));
        assert_eq!(processing, Decision::AlreadyClaimed("今天已签到（本月已累计 20/31 次）".to_string()));
        assert!(!processing.submits());
        assert!(!decide(&json!({ "check_in_status": "CREDIT_PENDING", "can_check_in": false })).submits());
        assert!(!decide(&json!({})).submits(), "missing can_check_in");
        assert!(!decide(&json!({ "can_check_in": "true" })).submits(), "string true is not true");
        assert_eq!(
            decide(&json!({ "can_check_in": false, "check_in_count": 3 })),
            Decision::AlreadyClaimed("今天已签到（本月已累计 3/? 次）".to_string())
        );
        assert_eq!(decide(&json!({ "can_check_in": false })), Decision::AlreadyClaimed("今天已签到".to_string()));
    }

    #[test]
    fn claimable_state_takes_the_reward_from_the_current_level() -> Result<()> {
        let state: Value = serde_json::from_str(READY).map_err(|_| sdk::Error::new("测试数据不是 JSON"))?;
        assert_eq!(decide(&state), Decision::Claim { reward: Some(300) });
        assert!(decide(&state).submits());
        // 没有 CURRENT 级：数额未知，不拿别的级凑数。
        assert_eq!(decide(&json!({ "can_check_in": true, "levels": [{ "status": "COMPLETED", "reward_summary": "+100" }] })), Decision::Claim { reward: None });
        assert_eq!(decide(&json!({ "can_check_in": true })), Decision::Claim { reward: None });
        assert_eq!(decide(&json!({ "can_check_in": true, "levels": "x" })), Decision::Claim { reward: None });
        Ok(())
    }

    #[test]
    fn reward_parsing_uses_the_leading_integer_only() {
        assert_eq!(parse_reward(&json!("+300")), Some(300));
        assert_eq!(parse_reward(&json!(" 300 积分 ")), Some(300));
        assert_eq!(parse_reward(&json!(300)), None, "numbers are not parsed like strings");
        assert_eq!(parse_reward(&json!("+0")), None);
        assert_eq!(parse_reward(&json!("-5")), None);
        assert_eq!(parse_reward(&json!("+")), None);
        assert_eq!(parse_reward(&json!("abc")), None);
        assert_eq!(parse_reward(&json!("")), None);
        assert_eq!(parse_reward(&Value::Null), None);
    }

    #[test]
    fn only_completed_counts_as_claimed_and_processing_is_accepted_not_failed() {
        assert_eq!(finish(&json!({ "check_in_status": "COMPLETED", "check_in_count": 20 }), Some(300)), Verdict::Claimed { credit: Some(300) });
        assert_eq!(finish(&json!({ "check_in_status": "COMPLETED" }), None), Verdict::Claimed { credit: None });
        for status in ["PROCESSING", "CREDIT_PENDING"] {
            let verdict = finish(&json!({ "check_in_status": status, "check_in_count": 20 }), Some(300));
            assert_eq!(verdict, Verdict::Accepted("签到已受理（本月已累计 20 次），奖励到账前请勿重复操作".to_string()), "{status}");
        }
        assert_eq!(
            finish(&json!({ "check_in_status": "PENDING" }), None),
            Verdict::Accepted("签到已受理（状态 PENDING），奖励到账前请勿重复操作".to_string())
        );
        assert_eq!(
            finish(&json!({}), None),
            Verdict::Accepted("签到已受理（状态 未知），奖励到账前请勿重复操作".to_string())
        );
    }

    #[test]
    fn streak_days_are_always_zero() {
        let claimed = report("claimed", "ok".into(), Some(300), &Counts { done: Some(20), max: Some(31) });
        assert_eq!(claimed["streakDays"], 0);
        assert_eq!(claimed["streak"], 0);
        assert_eq!(claimed["credit"], 300);
        assert_eq!(claimed["checkInCount"], 20);
        assert_eq!(claimed["maxCount"], 31);
        let done = report("done", "done".into(), None, &Counts { done: Some(19), max: Some(31) });
        assert_eq!(done["outcome"], "done");
        assert_eq!(done["streakDays"], 0);
        assert!(done["credit"].is_null());
        let failed = failed("boom");
        assert_eq!(failed["outcome"], "failed");
        assert_eq!(failed["streakDays"], 0);
        assert!(failed["credit"].is_null());
        assert_eq!(failed["checkInCount"], Value::Null);
    }

    #[test]
    fn check_in_endpoints_are_the_two_recorded_paths() {
        assert_eq!(endpoints::CHECKIN_INIT, "/api/points/check-in/init");
        assert_eq!(endpoints::CHECKIN, "/api/points/check-in");
    }
}
