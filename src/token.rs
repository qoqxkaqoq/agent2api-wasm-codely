//! access_token 续期：`POST /auth/refresh {refresh_token}`。
//!
//! - `refresh_token` **不轮换**（同一枚可反复使用）：响应里缺这个字段时必须保留旧值。
//! - 提前续期（默认提前一天），加上账号锁 + `account.update` 的 CAS 写入，防止并发续期互相覆盖。
//! - 401 提示重新登录；不引导移除账号。
//! - 不使用 `refresh_guard`：它防的是「同一枚刷新凭据被重复消耗后结果未知」，而 Codely 的
//!   refresh_token 不轮换，重复使用没有消耗风险，账号锁 + CAS 已足够。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::{account, errors, jwt, network, util};

/// 距到期还有这么久就提前续期（access_token 约一年有效）。
pub const REFRESH_LEAD_MS: i64 = 86_400_000;
/// 解不出 `exp` 时没有可靠的到期时间：以最近一次续期时间节流，不编造过期时刻。
const UNKNOWN_EXPIRY_RECHECK_MS: i64 = 3_600_000;

/// 纯判定：此刻是否需要续期。
pub fn expiring_at(secret: &Value, min_lead_ms: i64, now_ms: i64) -> bool {
    let lead = REFRESH_LEAD_MS.max(min_lead_ms.max(0));
    match secret["expiresAt"].as_i64() {
        Some(expires) => expires.saturating_sub(lead) <= now_ms,
        None => secret["obtainedAt"]
            .as_i64()
            .is_none_or(|obtained| obtained.saturating_add(UNKNOWN_EXPIRY_RECHECK_MS) <= now_ms),
    }
}

pub fn expiring_within(secret: &Value, min_lead_ms: i64) -> bool {
    expiring_at(secret, min_lead_ms, sdk::now())
}

pub fn expiring(secret: &Value) -> bool {
    expiring_within(secret, 0)
}

/// 把续期响应并回旧 secret（纯函数）。
///
/// - `access_token` 必须有效；
/// - 响应带非空 `refresh_token` 才替换，否则**保留旧值**（上游不轮换，缺省是常态）；
/// - `expiresAt` 以新 access_token 的 JWT `exp` 重算，解不出就移除旧值（不留一个过期的读数）。
pub fn merge_refresh(previous: &Value, reply: &Value, obtained_at: i64) -> Result<Value> {
    if !previous.is_object() {
        return Err(errors::relogin("Codely 账号凭据格式无效，请重新登录"));
    }
    let access = account::clean_token(&util::text(reply, &["access_token", "accessToken"])).map_err(|_| {
        errors::protocol("Codely 续期响应缺少有效的 access_token（上游协议可能已变更）")
    })?;
    let refresh = util::text(reply, &["refresh_token", "refreshToken"]);
    let mut next = previous.clone();
    next["accessToken"] = json!(access);
    if !refresh.is_empty() {
        next["refreshToken"] = json!(account::clean_token(&refresh).map_err(|_| {
            errors::protocol("Codely 续期响应的 refresh_token 格式无效")
        })?);
    }
    match jwt::exp_ms(&access) {
        Some(expires) => next["expiresAt"] = json!(expires),
        None => {
            if let Some(object) = next.as_object_mut() {
                object.remove("expiresAt");
            }
        }
    }
    next["obtainedAt"] = json!(obtained_at);
    Ok(next)
}

/// 取可用的 access_token；临期（或 `force`）时先续期。
pub fn ensure(force: bool) -> Result<String> {
    let before = account::current()?;
    if !force && !expiring(&before.secret) {
        return Ok(before.credentials.access);
    }
    let _lock = sdk::AccountLock::acquire()?;
    // 锁内重读：别的调用可能刚刚续期完。
    let current = account::current()?;
    if current.record["id"] != before.record["id"] || current.identity != before.identity {
        return Err(errors::changed());
    }
    if !force && !expiring(&current.secret) {
        return Ok(current.credentials.access);
    }
    if current.credentials.refresh.is_empty() {
        return Err(errors::relogin(
            "Codely 账号没有刷新令牌，无法续期，请重新登录",
        ));
    }
    let raw = network::send_account(&network::refresh(&current.credentials.refresh))?;
    if !raw.ok() {
        if matches!(raw.status, 401 | 403) {
            return Err(errors::relogin(
                "Codely 登录已失效（HTTP 401），请重新登录",
            ));
        }
        return Err(errors::http_failure(raw.status, "续期"));
    }
    let reply = network::json(&raw, "续期")?;
    let next = merge_refresh(&current.secret, &reply, util::now()?)?;
    current.unchanged()?;
    let result = sdk::host(
        "account.update",
        json!({ "expect": current.secret, "secret": next, "public": account::view(&next)? }),
    )?;
    if result["updated"] != true {
        // CAS 没比上：另一次续期抢先写入，沿用已保存的结果。
        let latest = account::current()?;
        if latest.record["id"] != current.record["id"] || latest.identity != current.identity {
            return Err(errors::changed());
        }
        return Ok(latest.credentials.access);
    }
    let after = account::current()?;
    if after.record["id"] != current.record["id"] || after.identity != current.identity {
        return Err(errors::changed());
    }
    Ok(after.credentials.access)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期望失败：成功即当作断言失败（测试里不用 unwrap / unwrap_err）。
    fn failed<T>(result: Result<T>) -> Result<agent2api_wasm_sdk::Error> {
        result.err().ok_or_else(|| agent2api_wasm_sdk::Error::new("期望失败，却成功了"))
    }
    use base64::Engine;

    fn token(exp: u64) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{{\"sub\":\"u\",\"exp\":{exp}}}"));
        format!("{header}.{payload}.sig")
    }

    fn previous() -> Value {
        json!({ "schema": 1, "accessToken": token(1_700_000_000), "refreshToken": "refresh-old",
            "uid": "u", "expiresAt": 1_700_000_000_000_i64, "obtainedAt": 1_600_000_000_000_i64, "source": "device" })
    }

    #[test]
    fn refresh_keeps_the_old_refresh_token_when_the_reply_omits_it() -> Result<()> {
        let reply = json!({ "access_token": token(1_900_000_000) });
        let next = merge_refresh(&previous(), &reply, 1_700_000_100_000)?;
        assert_eq!(next["refreshToken"], "refresh-old");
        assert_eq!(next["expiresAt"], 1_900_000_000_000_i64);
        assert_eq!(next["obtainedAt"], 1_700_000_100_000_i64);
        // 上游给了新的才替换。
        let rotated = merge_refresh(&previous(), &json!({ "access_token": token(1_900_000_000), "refresh_token": "refresh-new" }), 0)?;
        assert_eq!(rotated["refreshToken"], "refresh-new");
        // 空串等同缺省。
        let empty = merge_refresh(&previous(), &json!({ "access_token": token(1_900_000_000), "refresh_token": "" }), 0)?;
        assert_eq!(empty["refreshToken"], "refresh-old");
        // 其它字段原样保留。
        assert_eq!(next["uid"], "u");
        assert_eq!(next["schema"], 1);
        Ok(())
    }

    #[test]
    fn refresh_fails_loudly_without_a_valid_access_token() -> Result<()> {
        for reply in [json!({}), json!({ "refresh_token": "r" }), json!({ "access_token": "" }), json!({ "access_token": "has space" })] {
            let error = failed(merge_refresh(&previous(), &reply, 0))?;
            assert_eq!(error.code.as_deref(), Some(errors::CODE_PROTOCOL), "{reply}");
        }
        assert!(merge_refresh(&Value::Null, &json!({ "access_token": "a" }), 0).is_err());
        Ok(())
    }

    #[test]
    fn expiry_comes_from_the_new_token_and_is_dropped_when_undecodable() -> Result<()> {
        let opaque = merge_refresh(&previous(), &json!({ "access_token": "opaque-token", "refresh_token": "r" }), 5)?;
        assert!(opaque.get("expiresAt").is_none());
        assert_eq!(opaque["obtainedAt"], 5);
        Ok(())
    }

    #[test]
    fn renewal_is_early_and_unknown_expiry_is_throttled() -> Result<()> {
        let secret = previous();
        let expires = 1_700_000_000_000_i64;
        // 临期一天之内才算需要续期。
        assert!(!expiring_at(&secret, 0, expires - REFRESH_LEAD_MS - 1));
        assert!(expiring_at(&secret, 0, expires - REFRESH_LEAD_MS));
        assert!(expiring_at(&secret, 0, expires + 1));
        // 维护链路要求更长的提前量时取较大者。
        assert!(expiring_at(&secret, 7 * 86_400_000, expires - 6 * 86_400_000));
        // 解不出 exp：以最近一次续期时间节流。
        let mut unknown = secret.clone();
        remove(&mut unknown, "expiresAt")?;
        unknown["obtainedAt"] = json!(1_000_000);
        assert!(!expiring_at(&unknown, 0, 1_000_000 + UNKNOWN_EXPIRY_RECHECK_MS - 1));
        assert!(expiring_at(&unknown, 0, 1_000_000 + UNKNOWN_EXPIRY_RECHECK_MS));
        let mut bare = json!({ "accessToken": "a" });
        remove(&mut bare, "obtainedAt")?;
        assert!(expiring_at(&bare, 0, 0));
        Ok(())
    }

    fn remove(value: &mut Value, key: &str) -> Result<()> {
        value.as_object_mut().ok_or_else(|| agent2api_wasm_sdk::Error::new("not an object"))?.remove(key);
        Ok(())
    }
}
