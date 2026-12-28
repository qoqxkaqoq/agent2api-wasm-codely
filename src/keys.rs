//! 换发推理用的 `cli_api_key`（`sk-…`）。
//!
//! `GET /api/api-token/cli-api-key`，Bearer = access_token。access_token **不能**直接用来推理：
//! 每次推理前换发一把 key，`Authorization: Bearer` 与 `X-Codely-Signature` 必须用**同一份** key
//! （签名由它派生，用 A 签配 B 的 Bearer 会 401）。
//!
//! ## 失败必须分档
//!
//! | 档 | 触发 | 处置 |
//! |---|---|---|
//! | `Credential` | 401 / 403 | 该账号的 access_token 确实不可用：先刷新一次再换发，仍失败则换号 |
//! | `Transient` | 网络异常 / 5xx / 429 / 其它非 2xx | **与账号无关**，不换号、不记冷却 |
//! | `Malformed` | 2xx 但缺 `cli_api_key` | 协议变更，报内部错误 |
//!
//! 把 transient 混进 credential 的后果实测过：一次几秒的 DNS 抖动会让池里每个账号都被锁到次日 0 点。

use agent2api_wasm_sdk::{Error, Value};

use crate::{errors, network, util};

#[derive(Debug, PartialEq, Eq)]
pub enum KeyFailure {
    Credential(u16),
    Transient(Option<u16>, String),
    Malformed(String),
}

/// 纯分档：状态码 + 响应体（或传输层错误原因）→ 换发结果。
pub fn classify(
    status: Option<u16>,
    body: Option<&Value>,
    transport: Option<&str>,
) -> std::result::Result<String, KeyFailure> {
    if let Some(reason) = transport {
        return Err(KeyFailure::Transient(None, reason.to_string()));
    }
    let status = status.ok_or_else(|| KeyFailure::Transient(None, "主程序未返回状态码".into()))?;
    if matches!(status, 401 | 403) {
        return Err(KeyFailure::Credential(status));
    }
    if !(200..300).contains(&status) {
        return Err(KeyFailure::Transient(Some(status), format!("HTTP {status}")));
    }
    let key = body.map(|body| util::text(body, &["cli_api_key", "cliApiKey"])).unwrap_or_default();
    if key.is_empty() {
        return Err(KeyFailure::Malformed("响应缺少 cli_api_key".into()));
    }
    Ok(key)
}

impl KeyFailure {
    /// 常规失败 → 错误。凭据档只提示重新登录，不引导移除账号。
    pub fn into_error(self) -> Error {
        match self {
            Self::Credential(status) => Error::http(
                status,
                format!("Codely 换发 cli_api_key 被拒（HTTP {status}）：该账号的访问令牌未被接受，可尝试重新登录"),
            )
            .with_code(errors::CODE_UNAUTHORIZED),
            Self::Transient(status, reason) => {
                let status = status.unwrap_or(503);
                errors::http_failure(status, &format!("换发 cli_api_key（{reason}）"))
            }
            Self::Malformed(reason) => errors::protocol(format!(
                "Codely 换发 cli_api_key 失败：{reason}（上游协议可能已变更）"
            )),
        }
    }

    /// 已刷新过 access_token 仍失败：凭据档不再重试，如实报出。
    pub fn into_error_after_refresh(self, first: u16) -> Error {
        match self {
            Self::Credential(status) => Error::http(
                status,
                format!(
                    "Codely 刷新访问令牌后换发 cli_api_key 仍被拒（HTTP {status}，首次 {first}）：该账号当前无法使用推理接口，可尝试重新登录"
                ),
            )
            .with_code(errors::CODE_UNAUTHORIZED),
            other => other.into_error(),
        }
    }
}

/// 换发一次。默认每次推理都换发，不缓存。
pub fn exchange(access: &str) -> std::result::Result<String, KeyFailure> {
    let planned = network::cli_api_key(access);
    match network::send_account(&planned) {
        Err(error) => classify(None, None, Some(&error.message)),
        Ok(raw) => match network::json(&raw, "换发") {
            Ok(body) => classify(Some(raw.status), Some(&body), None),
            Err(_) if !raw.ok() => classify(Some(raw.status), None, None),
            Err(_) => Err(KeyFailure::Malformed("响应不是有效 JSON".into())),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoints;

    #[test]
    fn authorization_failures_are_credential_errors() {
        assert_eq!(classify(Some(401), None, None), Err(KeyFailure::Credential(401)));
        assert_eq!(classify(Some(403), Some(&Value::Null), None), Err(KeyFailure::Credential(403)));
        let error = KeyFailure::Credential(401).into_error();
        assert_eq!((error.status, error.code.as_deref()), (Some(401), Some(errors::CODE_UNAUTHORIZED)));
        assert_ne!(error.code.as_deref(), Some(errors::CODE_RELOGIN));
        assert!(!error.message.contains('删'));
    }

    #[test]
    fn rate_limit_server_errors_and_transport_failures_are_transient() {
        // 换发端点的 429 是网关级限流：与账号额度无关，不换号、不记账。
        assert_eq!(classify(Some(429), None, None), Err(KeyFailure::Transient(Some(429), "HTTP 429".into())));
        assert_eq!(classify(Some(500), None, None), Err(KeyFailure::Transient(Some(500), "HTTP 500".into())));
        assert_eq!(classify(Some(405), None, None), Err(KeyFailure::Transient(Some(405), "HTTP 405".into())));
        assert_eq!(
            classify(None, None, Some("fetch failed")),
            Err(KeyFailure::Transient(None, "fetch failed".into()))
        );
        let error = KeyFailure::Transient(Some(429), "HTTP 429".into()).into_error();
        assert_eq!((error.status, error.code.as_deref()), (Some(503), Some(errors::CODE_TRANSIENT)));
        let network = KeyFailure::Transient(None, "timeout".into()).into_error();
        assert_eq!((network.status, network.code.as_deref()), (Some(503), Some(errors::CODE_TRANSIENT)));
    }

    #[test]
    fn success_requires_a_non_empty_key() {
        assert_eq!(classify(Some(200), Some(&agent2api_wasm_sdk::json!({ "cli_api_key": "sk-1", "user_id": 7 })), None), Ok("sk-1".to_string()));
        assert_eq!(
            classify(Some(200), Some(&agent2api_wasm_sdk::json!({ "user_id": 7 })), None),
            Err(KeyFailure::Malformed("响应缺少 cli_api_key".into()))
        );
        assert_eq!(classify(Some(204), None, None), Err(KeyFailure::Malformed("响应缺少 cli_api_key".into())));
        let error = KeyFailure::Malformed("响应缺少 cli_api_key".into()).into_error();
        assert_eq!((error.status, error.code.as_deref()), (Some(502), Some(errors::CODE_PROTOCOL)));
    }

    #[test]
    fn retry_after_refresh_reports_the_first_status() {
        let error = KeyFailure::Credential(401).into_error_after_refresh(401);
        assert!(error.message.contains("首次 401"));
        assert_eq!(error.code.as_deref(), Some(errors::CODE_UNAUTHORIZED));
        assert_eq!(endpoints::CLI_API_KEY, "/api/api-token/cli-api-key");
    }
}
