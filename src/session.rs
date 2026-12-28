//! 推理会话 id（`x-litellm-session-id`）的稳定复用。
//!
//! 对齐官方 CLI 的 `getLitellmSessionId()`：优先用会话的 `sessionId`；没有时生成一次
//! UUID v4 并缓存（`litellmSessionIdFallback`），**同一个会话内所有请求共用同一个 id**，
//! 而不是每次请求换新。host 与会话隔离的状态存 `state`（`Scope::Conversation` + CAS），
//! 实例被宿主销毁重建后仍能复用同一个 id。

use agent2api_wasm_sdk::{json, state::{self, Scope}, Result, Value};

use crate::util;

/// 会话隔离的存储键（Conversation scope 自带命名空间隔离）。
const KEY_PREFIX: &str = "codely-litellm-session";

/// 纯函数：取存储里已有的有效 session id。
pub fn stored_session(value: &Value) -> Option<String> {
    value["session_id"]
        .as_str()
        .map(str::trim)
        .filter(|id| util::is_valid_session_id(id))
        .map(str::to_string)
}

/// 纯函数：给定会话标识，算出稳定的存储键（哈希避免外部字符串直接进 key）。
pub fn storage_key(conversation_hint: &str) -> String {
    format!("{KEY_PREFIX}:{}", util::hash(conversation_hint))
}

/// 从 `conversation` 调用的入参里找会话标识（宿主不同版本字段名不统一，按已知候选取第一个非空字符串）。
pub fn conversation_hint(params: &Value) -> String {
    for key in ["conversation", "conversation_id", "conversationId", "session_id", "sessionId"] {
        if let Some(text) = params.get(key).and_then(Value::as_str).map(str::trim).filter(|text| {
            !text.is_empty() && text.len() <= 256 && !text.chars().any(char::is_control)
        }) {
            return text.to_string();
        }
    }
    // 没有会话标识：回退为「本插件全局一个缓存 id」（与官方 litellmSessionIdFallback 语义一致）。
    "default".to_string()
}

/// 取得本会话稳定的 `x-litellm-session-id`（首次生成后 CAS 写入，之后复用）。
pub fn session_id(conversation_hint: &str) -> Result<String> {
    let key = storage_key(conversation_hint);
    let mut snapshot = state::get(Scope::Conversation, &key, 1)?;
    for _ in 0..3 {
        if snapshot.compatible {
            if let Some(id) = stored_session(&snapshot.value) {
                return Ok(id);
            }
        }
        let candidate = util::uuid()?;
        let updated = state::compare_exchange(
            Scope::Conversation,
            &key,
            1,
            snapshot.revision,
            json!({ "session_id": candidate }),
            0,
        )?;
        let next = state::get(Scope::Conversation, &key, 1)?;
        snapshot = next;
        if updated && stored_session(&snapshot.value).as_deref() == Some(candidate.as_str()) {
            return Ok(candidate);
        }
        // CAS 没比上（并发写入）：下一轮直接读已存的那个。
    }
    if let Some(existing) = stored_session(&snapshot.value) {
        return Ok(existing);
    }
    // 极端情况下 state 存储不可用：退回一次新 UUID（不影响签名，只影响会话追踪连续性）。
    util::uuid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_session_only_accepts_non_empty_session_strings() {
        let id = util::uuid_from([7; 16]);
        assert_eq!(stored_session(&json!({ "session_id": id })), Some(id.clone()));
        assert_eq!(stored_session(&json!({ "session_id": "  sess-1  " })), Some("sess-1".to_string()));
        assert_eq!(stored_session(&json!({ "session_id": "" })), None);
        assert_eq!(stored_session(&json!({})), None);
        assert_eq!(stored_session(&Value::Null), None);
    }

    #[test]
    fn conversation_hint_prefers_known_keys_and_falls_back_to_default() {
        assert_eq!(conversation_hint(&json!({ "conversation": "conv-1" })), "conv-1");
        assert_eq!(conversation_hint(&json!({ "conversationId": "c2", "sessionId": "s" })), "c2");
        assert_eq!(conversation_hint(&json!({ "conversation": "  ", "sessionId": "s3" })), "s3");
        assert_eq!(conversation_hint(&json!({})), "default");
        assert_eq!(storage_key("a"), storage_key("a"));
        assert_ne!(storage_key("a"), storage_key("b"));
    }
}
