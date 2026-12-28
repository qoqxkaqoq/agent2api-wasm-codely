//! JWT payload 读取：只取 `exp` 算过期时刻，不校验签名（这里只读 claim，不鉴权）。

use agent2api_wasm_sdk::Value;
use base64::Engine;

const MAX_SEGMENT: usize = 96 * 1024;

/// base64url 解码；兼容标准字母表与填充（等价于参考实现里「先归一字符再补 `=`」的做法）。
pub fn decode_base64url(part: &str) -> Option<Vec<u8>> {
    if part.is_empty() || part.len() > MAX_SEGMENT {
        return None;
    }
    [
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part),
        base64::engine::general_purpose::URL_SAFE.decode(part),
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(part),
        base64::engine::general_purpose::STANDARD.decode(part),
    ]
    .into_iter()
    .find_map(Result::ok)
}

fn claims(token: &str) -> Option<Value> {
    let mut segments = token.split('.');
    let header = segments.next()?;
    let payload = segments.next()?;
    // 必须是标准三段式。
    if header.is_empty() || segments.next().is_none() || segments.next().is_some() {
        return None;
    }
    serde_json::from_slice(&decode_base64url(payload)?).ok()
}

/// `exp`（秒）→ 绝对过期时刻（毫秒）。
/// 缺失 / 非数值 / 非有限数 / ≤ 0 / 解不出 ⇒ `None`：绝不编造一个「看起来真实」的过期时间
/// （0 的语义是「已过期」，比「未知」更糟）。
pub fn exp_ms(token: &str) -> Option<i64> {
    let exp = match claims(token)?.get("exp")? {
        Value::Number(number) => number.as_f64()?,
        _ => return None,
    };
    if !exp.is_finite() || exp <= 0.0 || exp >= 1.0e14 {
        return None;
    }
    Some((exp * 1000.0).floor() as i64)
}

/// 读一个字符串 claim（数字也按文本返回），供识别账号身份。
pub fn claim(token: &str, keys: &[&str]) -> Option<String> {
    let claims = claims(token)?;
    keys.iter().find_map(|key| match claims.get(*key)? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(payload: &str) -> String {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\"}");
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"signature-bytes");
        format!("{header}.{body}.{signature}")
    }

    #[test]
    fn exp_is_decoded_from_payload_in_milliseconds() {
        assert_eq!(exp_ms(&token("{\"sub\":\"u-1\",\"exp\":1700000000}")), Some(1_700_000_000_000));
        assert_eq!(exp_ms(&token("{\"exp\":1700000000.5}")), Some(1_700_000_000_500));
        // 荒谬的超远时间视为读不到，不写成一个「永不过期」的数字。
        assert_eq!(exp_ms(&token("{\"exp\":1e15}")), None);
        assert_eq!(claim(&token("{\"sub\":\"u-1\",\"name\":\"Ada\"}"), &["sub"]), Some("u-1".into()));
        assert_eq!(claim(&token("{\"user_id\":42}"), &["sub", "user_id"]), Some("42".into()));
    }

    #[test]
    fn missing_or_invalid_exp_is_unknown_not_zero() {
        for payload in ["{}", "{\"exp\":0}", "{\"exp\":-5}", "{\"exp\":\"1700000000\"}", "{\"exp\":null}", "not-json"] {
            assert_eq!(exp_ms(&token(payload)), None, "{payload}");
        }
        assert_eq!(exp_ms("a.b"), None);
        assert_eq!(exp_ms("a.b.c.d"), None);
        assert_eq!(exp_ms(""), None);
        assert_eq!(claim("a.b", &["sub"]), None);
    }

    #[test]
    fn decoder_accepts_url_safe_and_standard_alphabets() {
        assert_eq!(decode_base64url("eyJhIjoxfQ"), Some(b"{\"a\":1}".to_vec()));
        assert_eq!(decode_base64url("eyJhIjoxfQ=="), Some(b"{\"a\":1}".to_vec()));
        assert_eq!(decode_base64url("+/8="), Some(vec![0xfb, 0xff]));
        assert_eq!(decode_base64url("-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(decode_base64url(""), None);
    }
}
