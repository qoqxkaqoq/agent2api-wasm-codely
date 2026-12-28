//! Codely（Unity 团结引擎）：自有设备码登录、access_token 续期、换发 cli_api_key 后 HMAC 自签直连
//! OpenAI 兼容推理网关；模型目录、积分查询与每日签到。无 WASI、无子进程、无界面目录。
//!
//! access_token 不能直接推理：每次请求先 `GET /api/api-token/cli-api-key` 换一把 key，
//! `Authorization: Bearer` 与 `X-Codely-Signature` 必须用同一份 key（见 `sign.rs`）。
//!
//! Copyright (c) 2026 Jet (dsh-providers-hub contributors). MIT notice: licenses/dsh-providers-hub-MIT.txt.
//! 本包及 SDK 依本仓 AGPL-3.0-only；协议改写保留 MIT 来源许可。

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod account;
mod auth;
mod chat;
mod checkin;
mod endpoints;
mod errors;
mod jwt;
mod keys;
mod login_methods;
mod models;
mod network;
mod request;
mod session;
mod sign;
mod stream;
mod token;
mod usage;
mod util;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

sdk::export_provider!(handle);

fn metadata() -> Value {
    use sdk::error_rules::{
        attach, attach_semantics, class, rule, semantic, SEMANTIC_QUOTA_EXHAUSTED,
        SEMANTIC_RELOGIN_REQUIRED,
    };
    let meta = json!({
        "id": endpoints::PROVIDER,
        "label": endpoints::LABEL,
        "order": 36,
        "capabilities": {
            "chat": true, "stateful": false, "refresh": true, "model_refresh": true,
            "usage": true, "checkin": true, "claims": false, "web_login": true,
            "refresh_uses_account": true, "supports_default_model": false, "env_credentials": false,
            "anonymous_default_session": false, "system_proxy_when_unset": false,
            "sse_model_rewrite": false, "sse_strip_newline_chunks": false
        },
        "login_methods": [
            { "kind": "browser", "button": "网页设备授权", "hint": "Codely 设备码登录：在官方页面确认授权后自动添加账号，无本机回调" },
            { "kind": "token", "label": "访问令牌", "placeholder": "粘贴 access_token，或含 access_token / refresh_token 的 JSON",
                "extra_fields": [{ "key": "refreshToken", "label": "刷新令牌", "optional": true, "secret": true }] }
        ],
        "account_features": {
            "usage": true, "credit_detail": true, "claim": true,
            "identifier": ["uid"], "expiry": ["expiresAt"], "long_lived": true
        },
        "checkin": {
            "description": "每日签到先查询官方状态，仅在可签到时提交一次；已签到或受理中不重复领取，不代做其它任务。",
            "daily": true, "modes": ["checkin"]
        },
        "refusal_finishes": ["content_filter"],
        "refusal_markers": [],
        "default_models": models::fallback_rows()
    });
    // 分类的 statuses 只写确定无歧义的组合；推理 401 不归 auth（多半是团队无该模型权限）。
    let meta = attach(
        meta,
        vec![
            class("balance", &[402], &[errors::CODE_QUOTA, errors::CODE_TEAM_BUDGET]),
            class("rate_limit", &[429], &[errors::CODE_RATE_LIMITED]),
            class("auth", &[], &[errors::CODE_RELOGIN]),
            class("unsupported", &[403], &[errors::CODE_MODEL_DENIED]),
            class("content", &[], &[errors::CODE_CONTENT_BLOCKED]),
            class("transient", &[], &[errors::CODE_TRANSIENT]),
        ],
        vec![
            // 429：按上游 Retry-After 冷却，缺省 1 小时。
            rule("rate_limit", "请求限流（429）",
                "账号级 RPM / TPM 超发：按上游 Retry-After 冷却，未提供时冷却 1 小时，并切换可用账号。",
                "rate_limit", &[429], "", "switch_account", "upstream", 3600, false, 3600, "auto"),
            // 402：积分按日恢复，重置时间是北京时间次日 0 点（由插件随错误给出 reset_at）。
            rule("balance", "积分或团队预算耗尽（402）",
                "积分按日恢复：按北京时间次日 0 点冷却该账号并切换其他可用账号。",
                "balance", &[402], "", "switch_account", "upstream", 3600, false, 21600, "account"),
        ],
    );
    attach_semantics(
        meta,
        vec![
            semantic(SEMANTIC_RELOGIN_REQUIRED, &[errors::CODE_RELOGIN]),
            semantic(SEMANTIC_QUOTA_EXHAUSTED, &[errors::CODE_QUOTA, errors::CODE_TEAM_BUDGET]),
        ],
    )
}

fn admin(params: &Value) -> Result<Value> {
    match params["action"].as_str() {
        Some("auth.methods") => Ok(login_methods::methods(
            login_methods::locale(params["payload"]["locale"].as_str()),
        )),
        Some("network.user-agent") => Ok(json!({ "accountWide": true })),
        Some("quota.sources") => Ok(usage::sources(
            params["payload"]
                .get("report")
                .unwrap_or(&params["payload"]),
        )),
        Some("checkin.info") => checkin::info(),
        _ => Err(Error::unsupported()),
    }
}

/// 主程序传来的上游状态码（没有或越界时为 `None`）。
fn status(params: &Value) -> Option<u16> {
    params["status"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok())
}

fn handle(method: &str, params: Value) -> Result<Value> {
    if params
        .get("provider")
        .is_some_and(|provider| provider != endpoints::PROVIDER)
    {
        return Err(errors::identity());
    }
    match method {
        "init" => Ok(json!([metadata()])),
        "provider.info" => Ok(metadata()),
        "ping" => Ok(json!(true)),
        "shutdown" => Ok(Value::Null),
        "account.normalize" => account::normalize(&params),
        "account.view" => account::view(&params["secret"]),
        "account.identity" => account::identity(&params["secret"]).map(|id| json!(id)),
        "token.ensure" => token::ensure(false).map(|access| json!(access)),
        "token.refresh" => token::ensure(true).map(|access| json!(access)),
        "token.expiring" => {
            let secret = params
                .get("secret")
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| account::current().map(|account| account.secret))?;
            Ok(json!(token::expiring_within(&secret, sdk::expiring_lead(&params, 0))))
        }
        "models.list" => models::list(&params),
        "models.refresh" => models::refresh(&params),
        "usage.query" => usage::query(),
        "checkin.claim" => checkin::claim(),
        "conversation" => {
            chat::forward(params)?;
            Ok(Value::Null)
        }
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        "admin.action" => admin(&params),
        "classify" => Ok(errors::classify(status(&params), &params["body"])),
        "is_error_response" => Ok(json!(
            status(&params).is_some_and(|status| status >= 400)
                || errors::frame_error(&errors::parsed(&params["body"]), &[]).is_some()
        )),
        "error.policy" => Ok(json!({ "stop": errors::stopped(&params["body"]) })),
        "retry.decision" => Ok(if errors::stopped(&params["body"]) {
            json!({ "action": "stop", "reason": "Codely 换号无法解决本次失败（团队预算耗尽、响应已部分送达或账号已变更），不重复提交" })
        } else {
            json!({ "action": "default" })
        }),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "refusal_markers" => Ok(json!({ "finishes": ["content_filter"], "markers": [] })),
        "reasoning_patch" => Ok(json!({
            "action": "skip",
            "reason": "保留调用方的思考参数，不猜测 Codely 模型的思考档位"
        })),
        "login.start" => auth::start(&params),
        "login.poll" => auth::poll(&params),
        "login.cancel" => auth::cancel(&params),
        "login.callback" => Err(Error::http(
            400,
            "Codely 设备码登录不需要回调，请在官方页面完成授权",
        )),
        _ => Err(Error::unsupported()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期望失败：成功即当作断言失败（测试里不用 unwrap / unwrap_err）。
    fn failed<T>(result: Result<T>) -> Result<Error> {
        result.err().ok_or_else(|| Error::new("期望失败，却成功了"))
    }

    /// 测试里不用 unwrap：缺了就当作断言失败。
    fn some<T>(value: Option<T>, what: &str) -> Result<T> {
        value.ok_or_else(|| Error::new(format!("测试数据缺少 {what}")))
    }

    /// 测试里没有宿主：`handle` 的纯计算分支直接取值，需要宿主的分支只断言错误码。
    fn ok(method: &str, params: Value) -> Result<Value> {
        handle(method, params)
    }

    #[test]
    fn provider_info_declares_identity_capabilities_and_error_rules() -> Result<()> {
        let meta = metadata();
        assert_eq!(meta["id"], "codely");
        assert_eq!(meta["label"], "Codely");
        assert_eq!(meta["capabilities"]["chat"], true);
        assert_eq!(meta["capabilities"]["refresh"], true);
        assert_eq!(meta["capabilities"]["checkin"], true);
        assert_eq!(meta["capabilities"]["claims"], false);
        assert_eq!(meta["default_models"].as_array().map(Vec::len), Some(8));
        assert_eq!(meta["login_methods"].as_array().map(Vec::len), Some(2));
        assert!(meta.get("ui").is_none());

        let rules = some(meta["error_rules"].as_array(), "error_rules")?;
        for id in ["rate_limit", "quota", "balance", "auth", "transient", "unsupported", "bad_request", "content"] {
            assert!(rules.iter().any(|rule| rule["id"] == id), "{id} rule missing");
        }
        let balance = some(rules.iter().find(|rule| rule["id"] == "balance"), "balance rule")?;
        assert_eq!(balance["action"], "switch_account");
        assert_eq!(balance["statuses"], json!([402]));
        let rate = some(rules.iter().find(|rule| rule["id"] == "rate_limit"), "rate_limit rule")?;
        assert_eq!(rate["fallbackSeconds"], 3600);
        assert_eq!(rate["exponential"], false);
        // 推理 401 只走默认的「先续期再换号」，不进 relogin 语义。
        let auth = some(rules.iter().find(|rule| rule["id"] == "auth"), "auth rule")?;
        assert_eq!(auth["action"], "refresh_then_switch");
        let semantics = some(meta["error_semantics"].as_array(), "error_semantics")?;
        let relogin = some(semantics.iter().find(|item| item["semantic"] == "relogin_required"), "relogin semantic")?;
        assert_eq!(relogin["codes"], json!([errors::CODE_RELOGIN]));
        let classes = some(meta["error_classifications"].as_array(), "error_classifications")?;
        let auth_class = some(classes.iter().find(|item| item["kind"] == "auth"), "auth class")?;
        assert_eq!(auth_class["statuses"], json!([]), "a bare 401 is never classified as an auth failure");
        Ok(())
    }

    #[test]
    fn unknown_operations_and_foreign_providers_are_rejected() -> Result<()> {
        assert_eq!(failed(handle("no-such-op", json!({})))?.code.as_deref(), Some("unsupported"));
        assert_eq!(
            failed(handle("provider.info", json!({ "provider": "someone-else" })))?.code.as_deref(),
            Some(errors::CODE_IDENTITY_MISMATCH)
        );
        assert_eq!(ok("provider.info", json!({}))?["id"], "codely");
        assert_eq!(ok("init", json!({}))?.as_array().map(Vec::len), Some(1));
        assert_eq!(ok("ping", json!({}))?, true);
        assert_eq!(ok("images.capabilities", json!({}))?["generation"], false);
        assert_eq!(ok("retry.decision", json!({ "body": { "code": errors::CODE_TEAM_BUDGET } }))?["action"], "stop");
        assert_eq!(ok("retry.decision", json!({ "body": { "code": errors::CODE_QUOTA } }))?["action"], "default");
        assert_eq!(ok("error.policy", json!({ "body": { "code": errors::CODE_STREAM_INCOMPLETE } }))?["stop"], true);
        assert_eq!(ok("error.policy", json!({ "body": { "code": errors::CODE_QUOTA } }))?["stop"], false);
        assert_eq!(ok("is_error_response", json!({ "status": 500, "body": "" }))?, true);
        assert_eq!(ok("is_error_response", json!({ "status": 200, "body": "{\"error\":{\"message\":\"x\"}}" }))?, true);
        assert_eq!(ok("is_error_response", json!({ "status": 200, "body": { "choices": [] } }))?, false);
        // 没有状态码不等于出错。
        assert_eq!(ok("is_error_response", json!({ "body": { "choices": [] } }))?, false);
        assert_eq!(ok("cooldown_models", json!({}))?, json!({ "models": [] }));
        assert_eq!(ok("refusal_markers", json!({}))?["finishes"], json!(["content_filter"]));
        assert_eq!(ok("reasoning_patch", json!({}))?["action"], "skip");
        assert_eq!(failed(handle("login.callback", json!({})))?.status, Some(400));
        assert_eq!(ok("admin.action", json!({ "action": "network.user-agent" }))?, json!({ "accountWide": true }));
        assert_eq!(
            ok("admin.action", json!({ "action": "quota.sources", "payload": { "report": { "available": 5 } } }))?,
            json!([{ "id": "points", "provider": "codely", "label": "Codely 积分", "remaining": 5, "total": null, "used": null, "unit": "积分", "unlimited": false }])
        );
        let methods = ok("admin.action", json!({ "action": "auth.methods", "payload": { "locale": "en" } }))?;
        assert_eq!(methods["methods"][0]["type"], "oauth");
        assert_eq!(failed(handle("quota.sources", json!({})))?.code.as_deref(), Some("unsupported"));
        assert_eq!(failed(handle("admin.action", json!({ "action": "unknown" })))?.code.as_deref(), Some("unsupported"));
        Ok(())
    }
}
