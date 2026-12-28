//! 流式转发：`stream_head(200)` + `stream_bytes`。
//!
//! 前导的**无内容帧**（只有 role、空 delta）先缓冲，遇到第一帧有效内容再一次性冲刷——
//! 这样上游在开头就报错时还来得及改用错误返回，而不是已经发出 200。缓冲上限 64 KiB。
//! 正常以 `data: [DONE]\n\n` 收尾；流内 error 帧与 `content_filter` 如实报错。

use agent2api_wasm_sdk::{self as sdk, http, json, sse::SseDecoder, Error, Result, Value};

use crate::{account, errors};

/// 前导缓冲上限：超过它还没有任何有效内容，说明上游只是在空转。
const PENDING_LIMIT: usize = 64 * 1024;
/// 整份 JSON 响应（非流式回包 / 错误对象）的读取上限。
const JSON_LIMIT: usize = 4 * 1024 * 1024;

/// 一帧是否带有有效内容（正文 / 思考 / 工具调用 / 结束原因）。
/// 只有 role 或空 delta 的前导帧返回 `false`；形状不对报错；`content_filter` 按内容拦截报错。
pub fn meaningful(value: &Value) -> Result<bool> {
    let choices = value["choices"].as_array();
    if choices.is_none() && !value["usage"].is_object() {
        return Err(Error::http(502, "Codely 流式事件缺少 choices 或 usage"));
    }
    let mut meaningful = false;
    for choice in choices.into_iter().flatten() {
        if !choice.is_object() {
            return Err(Error::http(502, "Codely 流式回答格式异常"));
        }
        if choice["finish_reason"] == "content_filter" {
            return Err(errors::content_blocked());
        }
        let delta = &choice["delta"];
        meaningful |= ["content", "reasoning_content", "reasoning"]
            .iter()
            .any(|key| delta[*key].as_str().is_some_and(|text| !text.is_empty()))
            || delta["tool_calls"]
                .as_array()
                .is_some_and(|calls| !calls.is_empty())
            || delta["function_call"].is_object()
            || choice["finish_reason"].as_str().is_some();
    }
    Ok(meaningful)
}

#[derive(Default)]
pub struct Output {
    pending: Vec<String>,
    pending_bytes: usize,
    pub started: bool,
    meaningful: bool,
    done: bool,
}

impl Output {
    /// 首次输出：先发响应头，再把缓冲的前导帧按原顺序补发。
    fn start(&mut self) -> Result<()> {
        if !self.started {
            sdk::stream_head(200)?;
            self.started = true;
        }
        for data in self.pending.drain(..) {
            sdk::stream_bytes(format!("data: {data}\n\n").as_bytes())?;
        }
        self.pending_bytes = 0;
        Ok(())
    }

    fn event(&mut self, raw: &str, protected: &[String]) -> Result<()> {
        if self.done {
            return Ok(());
        }
        if raw.trim() == "[DONE]" {
            if !self.meaningful {
                return Err(Error::http(502, "Codely 未返回内容或结束原因"));
            }
            self.start()?;
            sdk::stream_bytes(b"data: [DONE]\n\n")?;
            self.done = true;
            return Ok(());
        }
        let value: Value = serde_json::from_str(raw)
            .map_err(|_| Error::http(502, "Codely 流式事件不是有效 JSON"))?;
        // HTTP 200 里夹带的 error 帧（如流内 budget_exceeded）不能当成正常事件转发。
        if let Some(error) = errors::frame_error(&value, protected) {
            return Err(error);
        }
        self.meaningful |= meaningful(&value)?;
        if self.started {
            sdk::stream_bytes(format!("data: {raw}\n\n").as_bytes())?;
        } else {
            self.pending_bytes = self.pending_bytes.saturating_add(raw.len());
            if self.pending_bytes > PENDING_LIMIT && !self.meaningful {
                return Err(Error::http(
                    502,
                    "Codely 前置事件超过限制，尚未得到有效回答",
                ));
            }
            self.pending.push(raw.to_string());
            if self.meaningful {
                self.start()?;
            }
        }
        Ok(())
    }

    /// 上游回的是整份 `chat.completion`（非流式）：折成一个 chunk 再补 `[DONE]`，形态与流式一致。
    fn json_response(&mut self, bytes: &[u8], protected: &[String]) -> Result<()> {
        let mut value: Value = serde_json::from_slice(bytes)
            .map_err(|_| Error::http(502, "Codely 模型响应不是有效 JSON"))?;
        if let Some(error) = errors::frame_error(&value, protected) {
            return Err(error);
        }
        let choices = value["choices"]
            .as_array()
            .filter(|choices| !choices.is_empty())
            .ok_or_else(|| Error::http(502, "Codely 模型响应缺少 choices"))?;
        let mut deltas = Vec::with_capacity(choices.len());
        for (index, item) in choices.iter().enumerate() {
            if !item["message"].is_object() {
                return Err(Error::http(502, "Codely 模型响应缺少 message"));
            }
            let mut choice = item.clone();
            let mut delta = choice["message"].clone();
            if let Some(calls) = delta["tool_calls"].as_array_mut() {
                for (index, call) in calls.iter_mut().enumerate() {
                    if !call.is_object() {
                        return Err(Error::http(502, "Codely 工具调用格式异常"));
                    }
                    call["index"] = json!(index);
                }
            }
            choice["delta"] = delta;
            if choice["index"].is_null() {
                choice["index"] = json!(index);
            }
            if let Some(choice) = choice.as_object_mut() {
                choice.remove("message");
            }
            deltas.push(choice);
        }
        value["object"] = json!("chat.completion.chunk");
        value["choices"] = Value::Array(deltas);
        self.event(&value.to_string(), protected)?;
        self.event("[DONE]", protected)
    }

    pub fn consume(
        &mut self,
        mut response: http::Response,
        protected: &[String],
        current: &account::Snapshot,
    ) -> Result<()> {
        current.unchanged()?;
        let content_type = response.headers["content-type"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase();
        if content_type.contains("application/json") {
            let bytes = response.bytes(JSON_LIMIT)?;
            current.unchanged()?;
            return self.json_response(&bytes, protected);
        }
        if content_type.contains("text/html") {
            return Err(Error::http(502, "Codely 返回了网页而不是对话内容"));
        }
        let mut decoder = SseDecoder::default();
        let mut decided = false;
        let mut prefix = Vec::new();
        while let Some(bytes) = response.read()? {
            current.unchanged()?;
            let bytes = if !decided {
                // 先看首个非空白字节：`{` 开头说明整个响应是一份 JSON 而不是 SSE。
                if prefix.len().saturating_add(bytes.len()) > 1024 * 1024 {
                    return Err(Error::http(502, "Codely 响应前缀超过大小限制"));
                }
                prefix.extend_from_slice(&bytes);
                let Some(first) = prefix.iter().find(|byte| !byte.is_ascii_whitespace()) else {
                    continue;
                };
                if *first == b'{' {
                    let mut body = prefix;
                    while let Some(bytes) = response.read()? {
                        current.unchanged()?;
                        if body.len().saturating_add(bytes.len()) > JSON_LIMIT {
                            return Err(Error::http(502, "Codely 错误响应超过大小限制"));
                        }
                        body.extend_from_slice(&bytes);
                    }
                    current.unchanged()?;
                    return self.json_response(&body, protected);
                }
                decided = true;
                std::mem::take(&mut prefix)
            } else {
                bytes
            };
            for data in decoder.push(&bytes)? {
                self.event(&data, protected)?;
            }
            if self.done {
                return Ok(());
            }
        }
        current.unchanged()?;
        for data in decoder.push(b"\n\n")? {
            self.event(&data, protected)?;
        }
        if self.done {
            Ok(())
        } else {
            Err(errors::stream_incomplete())
        }
    }

    /// 流已开始后才失败：以错误事件收尾（此时 HTTP 状态码已不可改）。
    pub fn fail(&self, error: &Error) -> Result<()> {
        if self.started {
            sdk::stream_event(&errors::event(error))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期望失败：成功即当作断言失败（测试里不用 unwrap / unwrap_err）。
    fn failed<T>(result: Result<T>) -> Result<Error> {
        result.err().ok_or_else(|| Error::new("期望失败，却成功了"))
    }

    const ROLE_ONLY: &str = r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}"#;

    #[test]
    fn meaningful_detects_content_reasoning_tools_and_finish_reasons() -> Result<()> {
        for raw in [
            ROLE_ONLY,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":null}]}"#,
            r#"{"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[]}"#,
            r#"{"choices":[],"usage":{"total_tokens":3}}"#,
        ] {
            assert!(!meaningful(&serde_json::from_str(raw).map_err(|_| Error::new("测试帧不是 JSON"))?)?, "{raw}");
        }
        for raw in [
            r#"{"choices":[{"index":0,"delta":{"content":"你"},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":0,"delta":{"reasoning_content":"想"},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c"}]},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":0,"delta":{"function_call":{"name":"read"}},"finish_reason":null}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
        ] {
            assert!(meaningful(&serde_json::from_str(raw).map_err(|_| Error::new("测试帧不是 JSON"))?)?, "{raw}");
        }
        assert!(meaningful(&json!({ "id": "x" })).is_err(), "neither choices nor usage");
        assert!(meaningful(&json!({ "choices": ["x"] })).is_err());
        let blocked = meaningful(&json!({ "choices": [{ "delta": {}, "finish_reason": "content_filter" }] }));
        assert_eq!(failed(blocked)?.code.as_deref(), Some(errors::CODE_CONTENT_BLOCKED));
        Ok(())
    }

    #[test]
    fn leading_frames_are_buffered_without_touching_the_host() -> Result<()> {
        let mut output = Output::default();
        output.event(ROLE_ONLY, &[])?;
        output.event(ROLE_ONLY, &[])?;
        assert_eq!(output.pending.len(), 2, "leading frames are kept, not dropped");
        assert_eq!(output.pending_bytes, ROLE_ONLY.len() * 2);
        assert!(!output.started && !output.meaningful);
        // 前导帧累计超过 64 KiB 仍无有效内容：报错而不是无限缓冲。
        let mut bloated = Output::default();
        let padding = "x".repeat(PENDING_LIMIT);
        let frame = json!({ "choices": [{ "delta": { "content": "" }, "padding": padding }] }).to_string();
        let error = failed(bloated.event(&frame, &[]))?;
        assert_eq!((error.status, bloated.started), (Some(502), false));
        assert_eq!(PENDING_LIMIT, 64 * 1024);
        Ok(())
    }

    #[test]
    fn premature_done_malformed_frames_and_error_frames_fail_honestly() -> Result<()> {
        // 没有任何有效内容就 [DONE]：不是正常结束。
        let mut empty = Output::default();
        assert_eq!(failed(empty.event("[DONE]", &[]))?.status, Some(502));
        let mut broken = Output::default();
        assert_eq!(failed(broken.event("not json", &[]))?.status, Some(502));
        // 流内 error 帧（HTTP 200 夹带）按等价状态码分档。
        let mut framed = Output::default();
        let error = failed(framed.event(r#"{"error":{"type":"budget_exceeded","message":"budget_exceeded"}}"#, &[]))?;
        assert_eq!((error.status, error.code.as_deref()), (Some(402), Some(errors::CODE_QUOTA)));
        let filtered = meaningful(&json!({ "choices": [{ "delta": { "content": "" }, "finish_reason": "content_filter" }] }));
        assert_eq!(failed(filtered)?.code.as_deref(), Some(errors::CODE_CONTENT_BLOCKED));
        assert_eq!(errors::stream_incomplete().code.as_deref(), Some(errors::CODE_STREAM_INCOMPLETE));
        Ok(())
    }
}
