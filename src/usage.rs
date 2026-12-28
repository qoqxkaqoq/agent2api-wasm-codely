//! 积分余额：`GET /api/user/usage/summary`。
//!
//! `remaining_points` 是**字符串**（`"2400"`），顶层与 `details[]` 里都是——按 string | number
//! 双形态解析；解析不出**绝不**回落成 0（0 的语义是「已用光」），而是报错。
//! `details[]` 逐桶映射，各桶带自己的 `exhausted`；上游不下发任何时间信息，不编到期时间。
//! 先判 HTTP 状态再解析 JSON：带 JSON 的 500 也是 HTTP 500，不能被说成「协议变更」。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::{account, errors, network, token, util};

/// `details[].type` 的展示名：只登记实测见过的桶类型；未知类型不猜，原样用 type。
fn type_label(kind: &str) -> String {
    match kind {
        "gift_credit" => "赠送积分".to_string(),
        "" => "Codely 积分".to_string(),
        other => other.to_string(),
    }
}

fn head(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

fn unreadable() -> Error {
    Error::http(502, "Codely 响应里没有可读的积分数字（上游可能改版），无法显示余额")
        .with_code(errors::CODE_PROTOCOL)
}

fn bucket(id: String, kind: &str, remaining: i64, exhausted: bool) -> Value {
    let label = type_label(kind);
    json!({
        "id": id,
        "kind": "detail",
        "type": if kind.is_empty() { Value::Null } else { json!(kind) },
        "label": label,
        "packageType": kind,
        "total": remaining,
        "used": 0,
        "remaining": remaining,
        "grantedAt": null,
        "expiresAt": null,
        "unit": "积分",
        "exhausted": exhausted
    })
}

/// 由 2xx 的 JSON 报文生成报告（纯函数）。
pub fn report(body: &Value) -> Result<Value> {
    let top = util::points(&body["remaining_points"]);
    let details = body["details"].as_array().cloned().unwrap_or_default();
    let mut packages: Vec<Value> = Vec::new();
    let mut sum: i64 = 0;
    let mut saw_unreadable = false;
    for (index, detail) in details.iter().enumerate() {
        if !detail.is_object() {
            continue;
        }
        // 单桶读不到不静默丢弃：丢桶 = 数字对不上。
        let Some(remaining) = util::points(&detail["remaining_points"]) else {
            saw_unreadable = true;
            continue;
        };
        sum = sum.saturating_add(remaining);
        packages.push(bucket(
            format!("detail:{index}"),
            &util::text(detail, &["type"]),
            remaining,
            detail["exhausted"] == true,
        ));
    }
    if packages.is_empty() {
        match top {
            // 没有 details（或空数组）：顶层汇总单桶兜底——数字来自实测字段，不是编造。
            Some(remaining) if !saw_unreadable => {
                packages.push(bucket("summary".to_string(), "", remaining, body["is_exhausted"] == true));
                sum = remaining;
            }
            // details 有桶但全都读不到，或连顶层都没有：读数格式变了，绝不显示 0。
            _ => return Err(unreadable()),
        }
    }
    // 汇总优先用顶层下发值（权威的全桶汇总）；缺席时退逐桶之和。
    let available = top.unwrap_or(sum);
    let credits: Vec<Value> = packages
        .iter()
        .map(|package| {
            json!({
                "id": package["id"],
                "name": package["label"],
                "type": package["type"],
                "remain": package["remaining"],
                "total": package["remaining"],
                "used": 0,
                "startAt": null,
                "expireAt": null,
                "unit": "积分",
                "exhausted": package["exhausted"]
            })
        })
        .collect();
    let point_source = json!({
        "id": "points",
        "provider": crate::endpoints::PROVIDER,
        "label": "Codely 积分",
        "remaining": available,
        "total": null,
        "used": null,
        "unit": "积分",
        "unlimited": false
    });
    Ok(json!({
        "provider": crate::endpoints::PROVIDER,
        "plan": "Codely",
        "available": available,
        "unit": "积分",
        "wallets": [{
            "type": "points",
            "displayName": "Codely 积分",
            "balance": available,
            "remaining": available,
            "limit": null,
            "used": null,
            "unit": "积分"
        }],
        "credits": credits,
        "packages": packages,
        "throttled": null,
        "message": "积分数字与分桶来自官方接口；上游未提供到期时间，故留空。",
        "quotaSources": [point_source]
    }))
}

/// 先判 HTTP 状态，再解析 JSON。
pub fn parse(status: u16, text: &str) -> Result<Value> {
    if status == 401 {
        return Err(errors::relogin(
            "Codely 访问令牌无效或已过期（HTTP 401），请刷新令牌或重新登录",
        ));
    }
    if !(200..300).contains(&status) {
        return Err(errors::http_failure(status, "积分查询"));
    }
    let body: Value = serde_json::from_str(text).map_err(|_| {
        Error::http(
            502,
            format!("Codely 积分响应不是 JSON（HTTP {status}）：{}", head(text, 120)),
        )
        .with_code(errors::CODE_UPSTREAM)
    })?;
    report(&body)
}

pub fn query() -> Result<Value> {
    let current = account::current()?;
    let access = token::ensure(false)?;
    current.unchanged()?;
    let raw = network::send_account(&network::usage_summary(&access))?;
    current.unchanged()?;
    parse(raw.status, &util::safe_text(&raw.text, &current.protected(), 1_048_576))
}

/// `admin.action quota.sources`：从已生成的报告里取余额来源。
pub fn sources(report: &Value) -> Value {
    match util::points(&report["available"]) {
        Some(remaining) => json!([{
            "id": "points",
            "provider": crate::endpoints::PROVIDER,
            "label": "Codely 积分",
            "remaining": remaining,
            "total": null,
            "used": null,
            "unit": "积分",
            "unlimited": false
        }]),
        None => json!([]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期望失败：成功即当作断言失败（测试里不用 unwrap / unwrap_err）。
    fn failed<T>(result: Result<T>) -> Result<Error> {
        result.err().ok_or_else(|| Error::new("期望失败，却成功了"))
    }

    #[test]
    fn string_points_are_parsed_like_numbers() -> Result<()> {
        let report = parse(200, r#"{"remaining_points":"2400","is_exhausted":false,"details":[{"type":"gift_credit","remaining_points":"2400","exhausted":false}]}"#)?;
        assert_eq!(report["available"], 2400);
        assert_eq!(report["unit"], "积分");
        assert_eq!(report["credits"].as_array().map(Vec::len), Some(1));
        assert_eq!(report["credits"][0]["name"], "赠送积分");
        assert_eq!(report["credits"][0]["type"], "gift_credit");
        assert_eq!(report["credits"][0]["exhausted"], false);
        assert!(report["credits"][0]["expiresAt"].is_null(), "no fabricated expiry");
        assert_eq!(report["quotaSources"][0]["remaining"], 2400);
        let numeric = parse(200, r#"{"remaining_points":1500}"#)?;
        assert_eq!(numeric["available"], 1500);
        Ok(())
    }

    #[test]
    fn every_detail_bucket_is_mapped_with_its_own_exhausted_flag() -> Result<()> {
        let report = parse(200, r#"{"remaining_points":"1300","details":[
            {"type":"gift_credit","remaining_points":"300","exhausted":true},
            {"type":"top_up_credit","remaining_points":1000,"exhausted":false}
        ]}"#)?;
        assert_eq!(report["available"], 1300);
        let credits = report["credits"].as_array().ok_or_else(|| Error::new("credits"))?;
        assert_eq!(credits.len(), 2);
        assert_eq!(credits[0]["exhausted"], true);
        assert_eq!(credits[0]["remain"], 300);
        assert_eq!(report["packages"][0]["remaining"], 300);
        // 未知桶类型不编中文名：原样用 type。
        assert_eq!(credits[1]["name"], "top_up_credit");
        assert_eq!(credits[1]["exhausted"], false);
        // 顶层缺席时用桶之和。
        let summed = parse(200, r#"{"details":[{"type":"a","remaining_points":"300"},{"type":"b","remaining_points":2}]}"#)?;
        assert_eq!(summed["available"], 302);
        Ok(())
    }

    #[test]
    fn unreadable_numbers_fail_instead_of_showing_zero() -> Result<()> {
        for body in [
            "{}",
            r#"{"details":[{"type":"gift_credit","remaining_points":"abc"}]}"#,
            r#"{"remaining_points":"n/a"}"#,
            r#"{"remaining_points":" "}"#,
            r#"{"remaining_points":"1300","details":[{"type":"gift_credit","remaining_points":null}]}"#,
            r#"{"remaining_points":"-1"}"#,
        ] {
            let error = failed(parse(200, body))?;
            assert_eq!(error.code.as_deref(), Some(errors::CODE_PROTOCOL), "{body}");
            assert!(error.message.contains("没有可读的积分数字"), "{body}");
        }
        // 上游如实给出 0 才是 0。
        assert_eq!(parse(200, r#"{"remaining_points":"0"}"#)?["available"], 0);
        Ok(())
    }

    #[test]
    fn http_status_is_checked_before_json() -> Result<()> {
        // 带 JSON 的 500：如实报 HTTP 500，不说成协议变更。
        let error = failed(parse(500, r#"{"detail":"internal error"}"#))?;
        assert_eq!(error.status, Some(500));
        assert!(!error.message.contains("改版"));
        assert!(!error.message.contains("协议"));
        assert_eq!(error.code.as_deref(), Some(errors::CODE_TRANSIENT));
        assert_eq!(failed(parse(404, "Not Found"))?.status, Some(404));
        assert_eq!(failed(parse(429, ""))?.code.as_deref(), Some(errors::CODE_TRANSIENT));
        // 2xx 但不是 JSON。
        let error = failed(parse(200, "<html>login</html>"))?;
        assert_eq!(error.status, Some(502));
        assert!(error.message.contains("不是 JSON"));
        Ok(())
    }

    #[test]
    fn unauthorized_asks_for_relogin_and_never_suggests_removing_the_account() -> Result<()> {
        let error = failed(parse(401, r#"{"detail":"access token is invalid"}"#))?;
        assert_eq!(error.status, Some(401));
        assert_eq!(error.code.as_deref(), Some(errors::CODE_RELOGIN));
        assert!(error.message.contains("重新登录"));
        assert!(!error.message.contains('删'), "never guide the user to delete the account");
        assert!(errors::relogin("请重新登录").message.contains("重新登录"));
        Ok(())
    }

    #[test]
    fn quota_sources_follow_the_report() -> Result<()> {
        let report = parse(200, r#"{"remaining_points":"2400"}"#)?;
        assert_eq!(sources(&report)[0]["remaining"], 2400);
        assert_eq!(sources(&json!({})), json!([]));
        Ok(())
    }
}
