//! 请求构造与发送。每个端点一个纯构造函数（请求形态可被单测钉死），统一经宿主 HTTP 发出。
//!
//! 账号侧一律 `Authorization: Bearer <access_token>` + `X-User-Agent: codely-vscode/4.3.0`；
//! 推理请求的头由 `sign::signed_headers` 另行构造（Bearer 是 cli_api_key，UA 是 `codely-cli/…`）。

use agent2api_wasm_sdk::{http, json, Result, Value};

use crate::{endpoints, errors, util};

/// 单个账号侧响应体的读取上限。
const BODY_LIMIT: usize = 4 * 1024 * 1024;
/// Retry-After 的可信上限（防上游给出离谱时间）。
const RETRY_AFTER_MAX_SECONDS: u64 = 7 * 86_400;

pub struct Planned {
    pub method: &'static str,
    pub url: String,
    pub headers: Value,
    pub body: Option<Value>,
}

/// 一次账号侧请求的原始结果：状态码、Retry-After、正文文本。
pub struct Raw {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub text: String,
}

impl Raw {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

fn account_url(path: &str) -> String {
    format!("{}{path}", endpoints::ACCOUNT)
}

fn account_headers(bearer: Option<&str>) -> Value {
    let mut headers = json!({
        "Accept": "application/json",
        // 两个 UA 头一致：不设 User-Agent 时宿主会填自己的默认 UA（如 reqwest/…），露出非官方形态。
        "User-Agent": endpoints::ACCOUNT_USER_AGENT,
        "X-User-Agent": endpoints::ACCOUNT_USER_AGENT,
    });
    if let Some(token) = bearer {
        headers["Authorization"] = json!(format!("Bearer {token}"));
    }
    headers
}

fn with_json_body(mut headers: Value, body: Value) -> (Value, Option<Value>) {
    headers["Content-Type"] = json!("application/json");
    (headers, Some(body))
}

/// 设备码三步之 ①：发起。
pub fn device_initiate() -> Planned {
    let (headers, body) = with_json_body(
        account_headers(None),
        json!({ "provider": "unity", "client_name": "codely-vscode", "auth_from": "vscode-codely" }),
    );
    Planned { method: "POST", url: account_url(endpoints::DEVICE_INITIATE), headers, body }
}

/// 设备码三步之 ②：轮询（query 携带 `auth_request_token`）。
pub fn device_poll(token: &str) -> Planned {
    Planned {
        method: "GET",
        url: format!("{}{}?auth_request_token={}", endpoints::ACCOUNT, endpoints::DEVICE_POLL, util::encode_query(token)),
        headers: account_headers(None),
        body: None,
    }
}

/// 设备码三步之 ③：授权码换令牌。
pub fn device_exchange(code: &str) -> Planned {
    let (headers, body) = with_json_body(account_headers(None), json!({ "authorization_code": code }));
    Planned { method: "POST", url: account_url(endpoints::DEVICE_EXCHANGE), headers, body }
}

/// 用户信息（昵称，尽力而为）。
pub fn me(access: &str) -> Planned {
    Planned { method: "GET", url: account_url(endpoints::ME), headers: account_headers(Some(access)), body: None }
}

/// 续期 access_token：不需要 Bearer。
pub fn refresh(refresh_token: &str) -> Planned {
    let (headers, body) = with_json_body(account_headers(None), json!({ "refresh_token": refresh_token }));
    Planned { method: "POST", url: account_url(endpoints::REFRESH), headers, body }
}

/// 换发推理用的 cli_api_key。**必须是 GET**（POST 返回 405）。
pub fn cli_api_key(access: &str) -> Planned {
    Planned { method: "GET", url: account_url(endpoints::CLI_API_KEY), headers: account_headers(Some(access)), body: None }
}

/// 模型状态目录。
pub fn model_status(access: &str) -> Planned {
    Planned { method: "GET", url: account_url(endpoints::MODEL_STATUS), headers: account_headers(Some(access)), body: None }
}

/// 积分汇总。
pub fn usage_summary(access: &str) -> Planned {
    Planned { method: "GET", url: account_url(endpoints::USAGE_SUMMARY), headers: account_headers(Some(access)), body: None }
}

/// 签到两步（查询 / 执行）共用：POST，正文 `{}`。
pub fn check_in(path: &str, access: &str) -> Planned {
    let (headers, body) = with_json_body(account_headers(Some(access)), json!({}));
    Planned { method: "POST", url: account_url(path), headers, body }
}

pub fn send_account(planned: &Planned) -> Result<Raw> {
    send(planned, endpoints::HTTP_TIMEOUT_MS)
}

/// 发送并读完整正文。主程序层面的失败（连接、超时）归 transient。
pub fn send(planned: &Planned, timeout_ms: u64) -> Result<Raw> {
    let response = http::open_timeout(
        planned.method,
        &planned.url,
        planned.headers.clone(),
        planned.body.as_ref(),
        timeout_ms,
    )
    .map_err(errors::transport)?;
    finish(response)
}

/// 把一个已打开的响应读成 `Raw`（推理路径在拿到状态码后也走这里）。
pub fn finish(response: http::Response) -> Result<Raw> {
    let status = response.status;
    let retry_after = response
        .header_values("retry-after")
        .first()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds <= RETRY_AFTER_MAX_SECONDS);
    let bytes = response.bytes(BODY_LIMIT).map_err(errors::transport)?;
    Ok(Raw { status, retry_after, text: String::from_utf8_lossy(&bytes).into_owned() })
}

/// 正文必须是 JSON，否则按协议变更报错（不是账号问题）。
pub fn json(raw: &Raw, action: &str) -> Result<Value> {
    serde_json::from_str(&raw.text)
        .map_err(|_| errors::protocol(format!("Codely {action}响应不是有效 JSON（HTTP {}）", raw.status)))
}

/// 正文尽量按 JSON 读，读不出当空对象（由调用方按状态码处理）。
pub fn json_or_null(raw: &Raw) -> Value {
    serde_json::from_str(&raw.text).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(headers: &Value, name: &str) -> String {
        headers[name].as_str().unwrap_or("").to_string()
    }

    #[test]
    fn device_code_requests_match_the_three_step_protocol() {
        let initiate = device_initiate();
        assert_eq!(initiate.method, "POST");
        assert_eq!(initiate.url, "https://codely.tuanjie.cn/auth/device/initiate");
        assert_eq!(initiate.body, Some(json!({ "provider": "unity", "client_name": "codely-vscode", "auth_from": "vscode-codely" })));

        let poll = device_poll("tok en&x=1");
        assert_eq!(poll.method, "GET");
        assert_eq!(poll.url, "https://codely.tuanjie.cn/auth/device/poll?auth_request_token=tok%20en%26x%3D1");
        assert!(poll.body.is_none());

        let exchange = device_exchange("code-1");
        assert_eq!(exchange.method, "POST");
        assert_eq!(exchange.url, "https://codely.tuanjie.cn/auth/device/exchange");
        assert_eq!(exchange.body, Some(json!({ "authorization_code": "code-1" })));
        for planned in [&initiate, &poll, &exchange] {
            assert_eq!(text_of(&planned.headers, "X-User-Agent"), endpoints::ACCOUNT_USER_AGENT);
            assert_eq!(text_of(&planned.headers, "User-Agent"), endpoints::ACCOUNT_USER_AGENT);
            assert!(planned.headers.get("Authorization").is_none(), "device flow is unauthenticated");
        }
        assert_eq!(text_of(&initiate.headers, "Content-Type"), "application/json");
        assert!(poll.headers.get("Content-Type").is_none());
    }

    #[test]
    fn cli_api_key_is_a_get_with_account_user_agent() {
        let planned = cli_api_key("access-1");
        assert_eq!(planned.method, "GET");
        assert_eq!(planned.url, "https://codely.tuanjie.cn/api/api-token/cli-api-key");
        assert!(planned.body.is_none(), "POST on this endpoint returns 405");
        assert_eq!(text_of(&planned.headers, "Authorization"), "Bearer access-1");
        assert_eq!(text_of(&planned.headers, "X-User-Agent"), "codely-vscode/4.3.0");
        assert_eq!(text_of(&planned.headers, "User-Agent"), "codely-vscode/4.3.0");
        assert_ne!(text_of(&planned.headers, "User-Agent"), crate::sign::cli_user_agent("win", "x86_64"));
    }

    #[test]
    fn account_side_requests_use_bearer_and_x_user_agent() {
        let refresh = refresh("refresh-1");
        assert_eq!((refresh.method, refresh.url.as_str()), ("POST", "https://codely.tuanjie.cn/auth/refresh"));
        assert_eq!(refresh.body, Some(json!({ "refresh_token": "refresh-1" })));
        assert!(refresh.headers.get("Authorization").is_none(), "refresh needs no bearer");

        for planned in [me("a"), model_status("a"), usage_summary("a")] {
            assert_eq!(planned.method, "GET");
            assert_eq!(text_of(&planned.headers, "Authorization"), "Bearer a");
            assert_eq!(text_of(&planned.headers, "X-User-Agent"), endpoints::ACCOUNT_USER_AGENT);
            assert_eq!(text_of(&planned.headers, "User-Agent"), endpoints::ACCOUNT_USER_AGENT);
            assert!(planned.body.is_none());
        }
        assert_eq!(me("a").url, "https://codely.tuanjie.cn/auth/external/me");
        assert_eq!(model_status("a").url, "https://codely.tuanjie.cn/api/model-status");
        assert_eq!(usage_summary("a").url, "https://codely.tuanjie.cn/api/user/usage/summary");

        let claim = check_in(endpoints::CHECKIN, "a");
        assert_eq!(claim.method, "POST");
        assert_eq!(claim.url, "https://codely.tuanjie.cn/api/points/check-in");
        assert_eq!(claim.body, Some(json!({})));
        assert_eq!(claim.body.as_ref().map(|body| body.to_string()), Some("{}".to_string()));
        assert_eq!(check_in(endpoints::CHECKIN_INIT, "a").url, "https://codely.tuanjie.cn/api/points/check-in/init");
    }
}
