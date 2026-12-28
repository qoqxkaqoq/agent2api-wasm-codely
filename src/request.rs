//! 推理请求体：入参校验 + 清洗孤儿工具消息。
//!
//! OpenAI 兼容协议要求 assistant 的**每一个** `tool_calls` 都有对应的 `role:"tool"` 结果，
//! 反之每条 tool 结果也必须有前置的 tool_call；缺任一侧，上游都会 400 拒绝整个请求。
//! 工具执行失败时宿主可能只持久化了 assistant 的 tool_calls。这里在发出前剔除，
//! 宁可丢失一轮工具上下文，也好过整条会话不可用（口径同参考实现 `resolveToolPairing`：
//! 一批 tool_calls 里**名称可用**的那些必须**全部**有结果才保留）。
//!
//! 不注入任何提示词、不改写调用方的 `tool_choice`：那是宿主自己的策略。

use agent2api_wasm_sdk::{json, Error, Result, Value};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sanitized {
    pub dropped_calls: usize,
    pub dropped_results: usize,
    pub dropped_messages: usize,
}

pub struct Request {
    pub body: Value,
}

fn usable_call(call: &Value) -> bool {
    call.is_object()
        && call["type"].as_str().is_none_or(|kind| kind == "function")
        && util_name(call).is_some()
        && call["id"].as_str().is_some_and(|id| !id.is_empty())
}

fn util_name(call: &Value) -> Option<()> {
    match &call["function"]["name"] {
        Value::String(name) if !name.trim().is_empty() => Some(()),
        _ => None,
    }
}

fn has_content(content: &Value) -> bool {
    match content {
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(parts) => !parts.is_empty(),
        Value::Object(_) => true,
        _ => false,
    }
}

/// 清洗消息数组（原地）。返回清洗统计，便于测试与排查。
pub fn sanitize(messages: &mut Vec<Value>) -> Sanitized {
    let mut report = Sanitized::default();
    // 历史上出现过的所有工具结果 id。
    let result_ids: Vec<String> = messages
        .iter()
        .filter(|message| message["role"] == "tool")
        .filter_map(|message| message["tool_call_id"].as_str())
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .collect();
    // 先判定每条 assistant：整批「可用」调用都有结果，才保留这一批。
    let mut keep_calls: Vec<String> = Vec::new();
    for message in messages.iter() {
        if message["role"] != "assistant" {
            continue;
        }
        let Some(calls) = message["tool_calls"].as_array() else {
            continue;
        };
        let usable: Vec<&str> = calls
            .iter()
            .filter(|call| usable_call(call))
            .filter_map(|call| call["id"].as_str())
            .collect();
        if usable.is_empty() {
            continue;
        }
        if usable.iter().all(|id| result_ids.iter().any(|result| result.as_str() == *id)) {
            keep_calls.extend(usable.into_iter().map(str::to_string));
        }
    }

    let mut kept: Vec<Value> = Vec::with_capacity(messages.len());
    for mut message in messages.drain(..) {
        match message["role"].as_str() {
            Some("tool") => {
                let orphan = message["tool_call_id"]
                    .as_str()
                    .is_none_or(|id| !keep_calls.iter().any(|kept| kept.as_str() == id));
                if orphan {
                    report.dropped_results += 1;
                } else {
                    kept.push(message);
                }
            }
            Some("assistant") => {
                if let Some(calls) = message["tool_calls"].as_array_mut() {
                    let before = calls.len();
                    calls.retain(|call| {
                        usable_call(call)
                            && call["id"]
                                .as_str()
                                .is_some_and(|id| keep_calls.iter().any(|kept| kept.as_str() == id))
                    });
                    report.dropped_calls += before - calls.len();
                    if calls.is_empty() {
                        if let Some(object) = message.as_object_mut() {
                            object.remove("tool_calls");
                        }
                    }
                }
                // 空的 assistant 消息会被上游 400。
                if has_content(&message["content"]) || message.get("tool_calls").is_some() {
                    kept.push(message);
                } else {
                    report.dropped_messages += 1;
                }
            }
            _ => kept.push(message),
        }
    }
    *messages = kept;
    report
}

/// 允许透传给推理网关的字段，逐一对齐官方 CLI `rc.82` 的 `buildSamplingParameters` / 工具参数拼装。
///
/// 官方采样键只有：`temperature`、`max_completion_tokens`（优先）/`max_tokens`、`reasoning_effort`、
/// `top_p`、`top_k`、`repetition_penalty`、`presence_penalty`、`frequency_penalty`；
/// 工具与模板键：`tools`（有则配 `parallel_tool_calls: true`）、`tool_choice`、`chat_template_kwargs`。
/// 其余调用方私有字段一律剔除（不发官方 CLI 不会发的参数）。
pub const ALLOWED_FIELDS: [&str; 16] = [
    "model",
    "messages",
    "stream",
    "tools",
    "tool_choice",
    "temperature",
    "top_p",
    "top_k",
    "repetition_penalty",
    "presence_penalty",
    "frequency_penalty",
    "max_tokens",
    "max_completion_tokens",
    "reasoning_effort",
    "chat_template_kwargs",
    "prompt_cache_key",
];

pub fn build(mut params: Value) -> Result<Request> {
    let body = agent2api_wasm_sdk::take_body(&mut params).unwrap_or(Value::Null);
    drop(params);
    let fields = body
        .as_object()
        .ok_or_else(|| Error::http(400, "对话内容必须是 JSON 对象"))?;
    let model = fields
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|model| !model.is_empty() && model.len() <= 256 && !model.chars().any(char::is_control))
        .ok_or_else(|| Error::http(400, "请指定 Codely 的模型名称"))?
        .to_string();
    for key in ["max_tokens", "max_completion_tokens"] {
        if let Some(value) = fields.get(key).filter(|value| !value.is_null()) {
            if !value.as_u64().is_some_and(|number| number > 0) {
                return Err(Error::http(400, "最大输出长度必须是正整数"));
            }
        }
    }
    let mut kept = serde_json::Map::new();
    for key in ALLOWED_FIELDS {
        if let Some(value) = fields.get(key) {
            kept.insert(key.to_string(), value.clone());
        }
    }
    let messages = kept
        .get_mut("messages")
        .and_then(Value::as_array_mut)
        .filter(|messages| !messages.is_empty())
        .ok_or_else(|| Error::http(400, "Codely 对话至少需要一条消息"))?;
    sanitize(messages);
    if messages.is_empty() {
        return Err(Error::http(400, "Codely 对话清洗后没有可发送的消息"));
    }
    // 官方 D()：`max_completion_tokens` 有数值时只发它，否则才发 `max_tokens`（不同时发两个）。
    if kept.get("max_completion_tokens").is_some_and(|value| !value.is_null()) {
        kept.remove("max_tokens");
    } else {
        kept.remove("max_completion_tokens");
    }
    // 官方 `chat_template_kwargs`：非空对象才发（如 `{ "enable_thinking": true }`）。
    if kept.get("chat_template_kwargs").is_some_and(|value| {
        value.as_object().is_none_or(serde_json::Map::is_empty)
    }) {
        kept.remove("chat_template_kwargs");
    }
    // 官方 `buildToolParams`：有 tools 时固定发 `parallel_tool_calls: true`。
    if kept
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| !tools.is_empty())
    {
        kept.insert("parallel_tool_calls".into(), json!(true));
    } else {
        kept.remove("tools");
    }
    kept.insert("model".into(), json!(model));
    // 官方流式固定下发 `stream: true` + `stream_options: { include_usage: true }`。
    kept.insert("stream".into(), json!(true));
    kept.insert("stream_options".into(), json!({ "include_usage": true }));
    Ok(Request { body: Value::Object(kept) })
}

/// 官方 LiteLLM provider 模式下附加的会话字段（`buildMetadata` / `buildLiteLLMSessionParams` / `buildPromptCacheKeyParams`）：
/// - `litellm_session_id`：与请求头 `x-litellm-session-id` 同一稳定会话 id；
/// - `metadata: { prompt_id, session_id }`：`prompt_id` 每次用户提问唯一，`session_id` 为稳定会话 id
///   （官方还会带 `cwd` 等本机目录，沙箱内不编造工作目录）；
/// - `prompt_cache_key`：调用方显式给了非空字符串就保留，否则回退到稳定会话 id（与官方默认一致）。
pub fn apply_litellm_fields(body: &mut Value, session_id: &str, prompt_id: &str) -> Result<()> {
    let fields = body
        .as_object_mut()
        .ok_or_else(|| Error::http(400, "对话内容必须是 JSON 对象"))?;
    fields.insert("litellm_session_id".into(), json!(session_id));
    fields.insert("metadata".into(), json!({ "prompt_id": prompt_id, "session_id": session_id }));
    let has_cache_key = fields
        .get("prompt_cache_key")
        .and_then(Value::as_str)
        .is_some_and(|key| !key.trim().is_empty());
    if !has_cache_key {
        fields.insert("prompt_cache_key".into(), json!(session_id));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(id: &str, name: &str) -> Value {
        json!({ "id": id, "type": "function", "function": { "name": name, "arguments": "{}" } })
    }

    fn result(id: &str) -> Value {
        json!({ "role": "tool", "tool_call_id": id, "content": "ok" })
    }

    #[test]
    fn paired_tool_calls_are_kept_intact() {
        let mut messages = vec![
            json!({ "role": "user", "content": "hi" }),
            json!({ "role": "assistant", "content": null, "tool_calls": [call("a", "read"), call("b", "ls")] }),
            result("a"),
            result("b"),
        ];
        assert_eq!(sanitize(&mut messages), Sanitized::default());
        assert_eq!(messages.len(), 4);
        assert_eq!(messages[1]["tool_calls"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn orphan_tool_results_are_removed() {
        let mut messages = vec![
            json!({ "role": "user", "content": "hi" }),
            result("missing"),
            json!({ "role": "assistant", "content": "done" }),
        ];
        let report = sanitize(&mut messages);
        assert_eq!(report.dropped_results, 1);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["role"], "user");
    }

    #[test]
    fn assistant_tool_calls_without_results_are_removed_with_their_message() {
        // 工具执行失败：只有 assistant 的 tool_calls，没有结果。
        let mut messages = vec![
            json!({ "role": "user", "content": "hi" }),
            json!({ "role": "assistant", "content": null, "tool_calls": [call("a", "read")] }),
            json!({ "role": "user", "content": "continue" }),
        ];
        let report = sanitize(&mut messages);
        assert_eq!((report.dropped_calls, report.dropped_messages), (1, 1));
        assert_eq!(messages.len(), 2);
        // 有正文的 assistant 只摘掉 tool_calls，消息保留。
        let mut messages = vec![
            json!({ "role": "assistant", "content": "working", "tool_calls": [call("a", "read")] }),
        ];
        let report = sanitize(&mut messages);
        assert_eq!(report.dropped_calls, 1);
        assert_eq!(messages.len(), 1);
        assert!(messages[0].get("tool_calls").is_none());
        assert_eq!(messages[0]["content"], "working");
    }

    #[test]
    fn a_batch_is_kept_only_when_every_usable_call_has_a_result() {
        // a 有结果、b 没有：部分保留会留下无结果的 tool_call，整批剔除。
        let mut messages = vec![
            json!({ "role": "assistant", "content": null, "tool_calls": [call("a", "read"), call("b", "ls")] }),
            result("a"),
        ];
        let report = sanitize(&mut messages);
        assert_eq!((report.dropped_calls, report.dropped_results, report.dropped_messages), (2, 1, 1));
        assert!(messages.is_empty());
    }

    #[test]
    fn unnamed_calls_are_dropped_even_when_paired() {
        // 名称为空的调用即使配对完整也会被上游 400；同批其余调用不受影响。
        let mut messages = vec![
            json!({ "role": "assistant", "content": null, "tool_calls": [call("a", "read"), call("bad", "")] }),
            result("a"),
            result("bad"),
        ];
        let report = sanitize(&mut messages);
        assert_eq!((report.dropped_calls, report.dropped_results), (1, 1));
        assert_eq!(messages[0]["tool_calls"].as_array().map(Vec::len), Some(1));
        assert_eq!(messages.len(), 2);
        // 缺 id 的调用同样不可用。
        let mut messages = vec![
            json!({ "role": "assistant", "content": null, "tool_calls": [json!({ "type": "function", "function": { "name": "read" } })] }),
        ];
        assert_eq!(sanitize(&mut messages).dropped_messages, 1);
    }

    #[test]
    fn build_validates_input_and_forces_streaming() -> Result<()> {
        // 宿主把对话正文放在入参的 `body` 字段里。
        let ok = build(json!({ "body": { "model": " codely-basic ", "messages": [
            { "role": "user", "content": "hello" }
        ], "tools": [{ "type": "function", "function": { "name": "read" } }], "tool_choice": "required", "stream": false } }));
        let body = ok?.body;
        assert_eq!(body["model"], "codely-basic");
        assert_eq!(body["stream"], true);
        assert_eq!(body["stream_options"], json!({ "include_usage": true }), "官方流式固定下发 include_usage");
        assert_eq!(body["parallel_tool_calls"], true, "官方有 tools 时固定 parallel_tool_calls: true");
        assert_eq!(body["tool_choice"], "required", "caller's tool_choice is preserved");
        assert_eq!(body["tools"].as_array().map(Vec::len), Some(1));

        assert_eq!(build(json!({ "body": { "messages": [] } })).err().map(|error| error.status), Some(Some(400)));
        assert!(build(json!({ "body": { "model": "m", "messages": "x" } })).is_err());
        assert!(build(json!({ "body": { "model": "m", "messages": [{ "role": "user", "content": "x" }], "max_tokens": 0 } })).is_err());
        assert!(build(json!("not an object")).is_err());
        assert!(build(json!({ "body": { "model": "m", "messages": [
            { "role": "assistant", "content": null, "tool_calls": [call("a", "read")] }
        ] } })).is_err(), "nothing left to send after sanitizing");
        Ok(())
    }

    #[test]
    fn body_matches_official_cli_sampling_and_tool_fields() -> Result<()> {
        let built = build(json!({ "body": {
            "model": "codely-basic",
            "messages": [{ "role": "user", "content": "hi" }],
            "temperature": 0.2,
            "top_k": 40,
            "repetition_penalty": 1.1,
            "reasoning_effort": "high",
            "max_tokens": 100,
            "max_completion_tokens": 512,
            "chat_template_kwargs": { "enable_thinking": true },
            "stream": false,
            "stop": ["END"],
            "metadata": { "user": "host-private" },
            "user": "u-1",
            "parallel_tool_calls": false
        } }))?.body;
        assert_eq!(built["temperature"], 0.2);
        assert_eq!(built["top_k"], 40);
        assert_eq!(built["repetition_penalty"], 1.1);
        assert_eq!(built["reasoning_effort"], "high", "官方本身下发 reasoning_effort");
        assert_eq!(built["max_completion_tokens"], 512, "官方优先 max_completion_tokens");
        assert!(built.get("max_tokens").is_none(), "两者同时存在时不发 max_tokens");
        assert_eq!(built["chat_template_kwargs"], json!({ "enable_thinking": true }));
        assert!(built.get("stop").is_none(), "官方 sampling builder 不发 stop");
        assert!(built.get("user").is_none());
        // metadata 在 apply_litellm_fields 统一重写，构建阶段不采信宿主私有 metadata。
        assert!(built.get("metadata").is_none());
        assert_eq!(built["stream_options"], json!({ "include_usage": true }));

        // 只有 max_tokens 时保留 max_tokens；无 tools 不发 parallel_tool_calls；空 chat_template_kwargs 不发。
        let minimal = build(json!({ "body": { "model": "m", "messages": [{ "role": "user", "content": "x" }],
            "max_tokens": 100, "chat_template_kwargs": {}, "tools": [], "parallel_tool_calls": false } }))?.body;
        assert_eq!(minimal["max_tokens"], 100);
        assert!(minimal.get("max_completion_tokens").is_none());
        assert!(minimal.get("parallel_tool_calls").is_none());
        assert!(minimal.get("chat_template_kwargs").is_none());
        assert!(minimal.get("tools").is_none());
        Ok(())
    }

    #[test]
    fn litellm_session_fields_match_official_keys() -> Result<()> {
        let mut body = build(json!({ "body": { "model": "m", "messages": [{ "role": "user", "content": "x" }] } }))?.body;
        apply_litellm_fields(&mut body, "sess-stable", "prompt-1")?;
        assert_eq!(body["litellm_session_id"], "sess-stable");
        assert_eq!(body["prompt_cache_key"], "sess-stable", "官方默认 prompt_cache_key = sessionId");
        assert_eq!(body["metadata"], json!({ "prompt_id": "prompt-1", "session_id": "sess-stable" }));
        // 调用方显式给了 prompt_cache_key 则保留。
        let mut body2 = build(json!({ "body": { "model": "m", "messages": [{ "role": "user", "content": "x" }],
            "prompt_cache_key": "explicit-cache" } }))?.body;
        apply_litellm_fields(&mut body2, "sess-stable", "prompt-2")?;
        assert_eq!(body2["prompt_cache_key"], "explicit-cache");
        assert_eq!(body2["litellm_session_id"], "sess-stable");
        Ok(())
    }
}
