//! 推理主链路：换发 cli_api_key → HMAC 自签 → `POST /v1/chat/completions`（SSE）。
//!
//! 纪律：
//! - 只在**产出内容之前**换 key 重试：不存在「吐了一半再重放」的重复计费风险；
//! - 推理 401 先重换一次 key（换发被拒时先刷新 access_token），仍失败则透传上游报文，
//!   **不**判账号失效（Codely 的 401 多半是团队无该模型权限，换账号撞的是同一个团队策略）；
//! - 换发失败按 `keys::KeyFailure` 分档，transient 不换号、不记冷却；
//! - 402 / 预算耗尽：`reset_at` = 北京时间次日 0 点；连续两个账号撞同一份归一化报文 ⇒
//!   团队级，错误码要求主程序停止换号。

use agent2api_wasm_sdk::{self as sdk, http, Error, Result, Value};

use crate::{account, endpoints, errors, keys, network, request, session, sign, stream, token, util};

/// 推理 401 的重试次数（不含首次）。
pub const MAX_UNAUTHORIZED_RETRIES: usize = 1;

/// 读宿主运行时平台 / 架构事实；宿主未提供时回退到已实测通过的 `win`/`x86_64` 形态（与源仓固定 UA 相同）。
fn host_runtime(method: &str, fallback: &str) -> String {
    sdk::host(method, sdk::json!({}))
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

/// 换发 cli_api_key；凭据档先刷新一次 access_token 再换发。
fn obtain_key(access: &mut String) -> Result<String> {
    match keys::exchange(access) {
        Ok(key) => Ok(key),
        Err(keys::KeyFailure::Credential(first)) => {
            *access = token::ensure(true)?;
            keys::exchange(access).map_err(|failure| failure.into_error_after_refresh(first))
        }
        Err(failure) => Err(failure.into_error()),
    }
}

/// 非成功响应 → 错误（含团队级预算判定）。
fn failure(current: &account::Snapshot, raw: &network::Raw) -> Error {
    let now = sdk::now();
    // 上游回显里不得带出凭据原文。
    let detail = util::safe_text(&raw.text, &current.protected(), 8192);
    let budget = raw.status == 402 || errors::budget_exceeded(&detail);
    // 空报文没有可比对的特征，不参与团队级判定（否则只回裸 402 的上游都会被误判）。
    let team = budget
        && !detail.is_empty()
        && errors::remember_budget(&current.identity, &errors::normalize_budget(&detail), now);
    errors::chat(raw.status, &detail, raw.retry_after, team, now)
}

pub fn forward(params: Value) -> Result<()> {
    let session_hint = session::conversation_hint(&params);
    let mut request = request::build(params)?;
    // 官方行为：`x-litellm-session-id` 在同一会话内稳定（不随每次请求变）；
    // body 的 `litellm_session_id` 与请求头同值，`metadata.prompt_id` 每次用户提问唯一。
    let session_id = session::session_id(&session_hint)?;
    let prompt_id = util::uuid()?;
    request::apply_litellm_fields(&mut request.body, &session_id, &prompt_id)?;
    // 官方平台/架构取 Node 的 `process.platform` / `process.arch`；沙箱内通过宿主运行时能力取得真实平台。
    let platform = host_runtime("runtime.platform", "win");
    let arch = host_runtime("runtime.architecture", "x86_64");
    let original = account::current()?;
    let mut access = token::ensure(false)?;
    for attempt in 0..=MAX_UNAUTHORIZED_RETRIES {
        let current = account::current()?;
        if current.record["id"] != original.record["id"] || current.identity != original.identity {
            return Err(errors::changed());
        }
        // 每个请求换发一次 cli_api_key：它与后面的 Bearer、签名必须成对。
        let key = obtain_key(&mut access)?;
        let url = endpoints::chat_url();
        let headers = sign::signed_headers(&key, &url, &session_id, &platform, &arch, util::now()?)?;
        let response = http::open_timeout(
            "POST",
            &url,
            headers,
            Some(&request.body),
            endpoints::INFERENCE_TIMEOUT_MS,
        )
        .map_err(errors::transport)?;
        if (200..300).contains(&response.status) {
            let protected = current.protected();
            let mut output = stream::Output::default();
            match output.consume(response, &protected, &current) {
                Ok(()) => {
                    current.unchanged()?;
                    return Ok(());
                }
                // 流还没开始就遇到 401：还有一次换 key 重试的机会。
                Err(error)
                    if attempt < MAX_UNAUTHORIZED_RETRIES
                        && !output.started
                        && error.code.as_deref() == Some(errors::CODE_UNAUTHORIZED) =>
                {
                    // 重试。
                }
                Err(error) => {
                    output.fail(&error)?;
                    return Err(error);
                }
            }
            continue;
        }
        let status = response.status;
        let raw = network::finish(response)?;
        if status == 401 && attempt < MAX_UNAUTHORIZED_RETRIES {
            continue;
        }
        return Err(failure(&current, &raw));
    }
    Err(errors::chat(401, "", None, false, sdk::now()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> account::Snapshot {
        account::Snapshot {
            record: sdk::json!({ "provider": "codely", "id": "acc-1", "identity": "codely-x" }),
            secret: sdk::json!({ "uid": "u" }),
            credentials: account::Credentials { access: "access-token-value".into(), refresh: String::new() },
            identity: "codely-x".to_string(),
        }
    }

    #[test]
    fn inference_failures_are_classified_for_the_account_pool() {
        let current = snapshot();
        let quota = failure(&current, &network::Raw {
            status: 402,
            retry_after: None,
            text: r#"{"error":{"type":"budget_exceeded","message":"Current cost: 54.708759999999994"}}"#.into(),
        });
        assert_eq!(quota.status, Some(402));
        assert_eq!(quota.code.as_deref(), Some(errors::CODE_QUOTA));
        // 第一个账号：尚不能判定团队级。
        assert_ne!(quota.code.as_deref(), Some(errors::CODE_TEAM_BUDGET));
        let rate = failure(&current, &network::Raw { status: 429, retry_after: Some(30), text: "".into() });
        assert_eq!((rate.status, rate.code.as_deref()), (Some(429), Some(errors::CODE_RATE_LIMITED)));
        let denied = failure(&current, &network::Raw {
            status: 401,
            retry_after: None,
            text: r#"{"error":{"message":"team not allowed to access model"}}"#.into(),
        });
        assert_eq!(denied.code.as_deref(), Some(errors::CODE_MODEL_DENIED));
        // 透传的 401 不判账号失效。
        let unauthorized = failure(&current, &network::Raw { status: 401, retry_after: None, text: "".into() });
        assert_eq!(unauthorized.code.as_deref(), Some(errors::CODE_UNAUTHORIZED));
        assert_eq!(MAX_UNAUTHORIZED_RETRIES, 1);
        assert_eq!(endpoints::INFERENCE_TIMEOUT_MS, 600_000);
        assert_eq!(endpoints::chat_url(), "https://codely-litellm.tuanjie.cn/v1/chat/completions");
    }

    #[test]
    fn echoed_credentials_never_reach_error_messages() {
        let current = snapshot();
        let error = failure(&current, &network::Raw {
            status: 400,
            retry_after: None,
            text: r#"{"error":{"message":"bad key access-token-value"}}"#.to_string(),
        });
        assert!(!error.message.contains("access-token-value"));
        assert!(error.message.contains("[已隐藏]"));
    }
}
