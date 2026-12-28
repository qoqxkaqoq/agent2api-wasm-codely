//! 纯格式处理与宿主受控的时钟、随机；无文件、环境、进程或原生辅助访问。

use agent2api_wasm_sdk::{self as sdk, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

/// 北京时间（UTC+8）偏移；积分按日解冻的冷却时刻以它计算。
pub const UTC8_OFFSET_MS: i64 = 8 * 3_600_000;
pub const DAY_MS: i64 = 86_400_000;

/// 宿主时钟（毫秒）。拿不到有效时间时不执行任何带时限的操作。
pub fn now() -> Result<i64> {
    let now = sdk::now();
    if now <= 0 {
        return Err(Error::http(503, "主程序时钟不可用，未执行 Codely 操作"));
    }
    Ok(now)
}

/// 第一个非空的字符串字段（数字也按文本返回）。
pub fn text_opt(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| match value.get(*key) {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    })
}

pub fn text(value: &Value, keys: &[&str]) -> String {
    text_opt(value, keys).unwrap_or_default()
}

/// 积分数：上游是字符串优先（`"2400"`），也接受数字。
/// 空串 / 纯空白 / 负数 / 非有限数一律读不到（`None`），绝不翻成 0（0 的语义是「已用光」）。
pub fn points(value: &Value) -> Option<i64> {
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => {
            let text = text.trim();
            if text.is_empty() {
                return None;
            }
            text.parse::<f64>().ok()?
        }
        _ => return None,
    };
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    Some((number.floor() as i64).max(0))
}

/// 宿主随机字节；不引入 getrandom（那会带来 WASI 依赖）。
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let value = sdk::host("random.bytes", sdk::json!({ "length": N }))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap_or(""))
        .map_err(|_| Error::new("主程序随机数据无效"))?;
    bytes
        .try_into()
        .map_err(|_| Error::new("主程序随机数据长度不符"))
}

/// 由 16 个随机字节排成带横线的 UUID v4（`x-litellm-session-id` 用；它不参与签名）。
pub fn uuid_from(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let raw: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &raw[..8],
        &raw[8..12],
        &raw[12..16],
        &raw[16..20],
        &raw[20..]
    )
}

pub fn uuid() -> Result<String> {
    Ok(uuid_from(random::<16>()?))
}

/// 会话标识合法性：非空、长度受限、不含空白与控制字符。
pub fn is_valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(|character| character.is_control() || character.is_whitespace())
}

pub fn hash(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

/// 下一个北京时间零点（纯时间戳计算，不依赖时区库）。
pub fn next_utc8_midnight(now_ms: i64) -> i64 {
    let into_day = (now_ms + UTC8_OFFSET_MS).rem_euclid(DAY_MS);
    now_ms + (DAY_MS - into_day)
}

/// 展示用文本：抹掉凭据原文、控制字符，并截断。
pub fn safe_text(text: &str, protected: &[String], limit: usize) -> String {
    let mut text = text.to_string();
    for secret in protected.iter().filter(|secret| secret.len() >= 8) {
        text = text.replace(secret, "[已隐藏]");
    }
    text.chars()
        .filter(|character| !character.is_control())
        .take(limit)
        .collect()
}

/// 查询串百分号编码（未保留字符一律编码）。
pub fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte))
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_utc8_midnight_lands_on_beijing_midnight() {
        // 1970-01-01T00:00Z 是北京时间 08:00：下一个零点在 16 小时后。
        assert_eq!(next_utc8_midnight(0), 57_600_000);
        // 恰好零点（1970-01-01T16:00Z = 北京时间次日 00:00）：顺延一天。
        assert_eq!(next_utc8_midnight(57_600_000), 144_000_000);
        // 2026-12-26T14:40:00Z（北京时间 22:40）→ 2026-12-26T16:00:00Z。
        assert_eq!(next_utc8_midnight(1_798_296_000_000), 1_798_300_800_000);
        // 北京时间 23:59:59.999 的最后一毫秒。
        assert_eq!(next_utc8_midnight(1_798_300_799_999), 1_798_300_800_000);
        for now in [0_i64, 1, 86_399_999, -1, 1_798_296_000_000] {
            let reset = next_utc8_midnight(now);
            assert!(reset > now && reset - now <= DAY_MS);
            assert_eq!((reset + UTC8_OFFSET_MS).rem_euclid(DAY_MS), 0);
        }
    }

    #[test]
    fn points_accepts_string_and_number_but_never_falls_back_to_zero() -> Result<()> {
        assert_eq!(points(&sdk::json!("2400")), Some(2400));
        assert_eq!(points(&sdk::json!(2400)), Some(2400));
        assert_eq!(points(&sdk::json!(2400.9)), Some(2400));
        assert_eq!(points(&sdk::json!(" 2400 ")), Some(2400));
        assert_eq!(points(&sdk::json!(0)), Some(0));
        for unreadable in ["\"\"", "\"  \"", "\"abc\"", "null", "-1", "\"-5\"", "[]", "{}"] {
            let value: Value = serde_json::from_str(unreadable).map_err(|_| Error::new("测试数据不是 JSON"))?;
            assert_eq!(points(&value), None, "{unreadable} must be unreadable");
        }
        Ok(())
    }

    #[test]
    fn uuid_from_sets_version_and_variant_bits() {
        let id = uuid_from([0xff; 16]);
        assert_eq!(id, "ffffffff-ffff-4fff-bfff-ffffffffffff");
        let zero = uuid_from([0; 16]);
        assert_eq!(zero, "00000000-0000-4000-8000-000000000000");
        for id in [id, zero] {
            // 带横线的 8-4-4-4-12 十六进制形态。
            assert_eq!(id.len(), 36);
            assert!(id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            }));
        }
    }

    #[test]
    fn encode_query_keeps_unreserved_characters() {
        assert_eq!(encode_query("abc-_.~123"), "abc-_.~123");
        assert_eq!(encode_query("a b&c=d/e+f"), "a%20b%26c%3Dd%2Fe%2Bf");
    }

    #[test]
    fn safe_text_hides_credentials() {
        let protected = vec!["secret-token-value".to_string()];
        assert_eq!(safe_text("x secret-token-value y\n", &protected, 100), "x [已隐藏] y");
        assert_eq!(safe_text("abcdef", &protected, 3), "abc");
    }
}
