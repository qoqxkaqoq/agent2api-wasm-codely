//! Codely 推理网关的请求签名（`X-Codely-Signature`）。纯函数：不触网、不读时钟。
//!
//! ```text
//! signingKey = HMAC_SHA256( HMAC_SHA256(SECRET, "codely-signing-v1"), cli_api_key )
//! sig        = base64url( HMAC_SHA256( signingKey, "v1\n<v1/chat/completions>\n<ts>" ) )   // 无填充
//! header     = v1.<ts>.<sig>          // ts = 秒级时间戳（宿主时钟），服务端容忍 ±300 秒
//! ```
//!
//! ## 分隔符必须是 LF（`\n`）
//!
//! 这是一字节级的差异，历史上踩过三次：官方 CLI 二进制里留有一段未生效的
//! `join("|")`，npm 包源码的转义展示曾被误读成 `\r\n` —— 两者签名都会 401。
//! 任何「看起来等价」的改写（`join('|')`、`os.EOL`、不带参数的 `join()`）都会让
//! 整条推理通道静默失效。下方固定向量把 LF 钉死，并显式断言 `|` 与 `\r\n` 的结果不同。
//!
//! ## 只签 pathname
//!
//! body 与 query 都不参与签名；签名的 key 必须与 `Authorization: Bearer` 同源，
//! 错配会 401。`x-litellm-session-id` 必填但不参与签名。
//!
//! SECRET 是官方客户端编译产物里的常量，对所有账号相同；真正的按账号隔离靠
//! 每次换发的 `cli_api_key`，两段派生缺一不可。

use agent2api_wasm_sdk::{json, Error, Result, Value};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::endpoints;

pub const SIGNING_SALT: &str = "codely-signing-v1";
pub const SIGNATURE_HEADER: &str = "X-Codely-Signature";

/// 官方客户端的签名根密钥（32 字节，全客户端共用）的 hex 文本。
const SIGNING_SECRET_HEX: &str = "406f00f74768ba0cb0cd30f097ec6c2bdacb89c61a38b7dd140838bbd0e98018";

type HmacSha256 = Hmac<Sha256>;

fn invalid() -> Error {
    Error::new("Codely 签名密钥无效")
}

pub fn secret() -> Result<[u8; 32]> {
    let bytes = hex::decode(SIGNING_SECRET_HEX).map_err(|_| invalid())?;
    bytes.try_into().map_err(|_| invalid())
}

fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| invalid())?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().as_slice().to_vec())
}

/// 派生 per-account 签名密钥：`HMAC(HMAC(SECRET, salt), cli_api_key)`。
/// 入参是换发得到的 `sk-…`（**不是** access_token）。
pub fn signing_key(cli_api_key: &str) -> Result<[u8; 32]> {
    let stage1 = hmac(&secret()?, SIGNING_SALT.as_bytes())?;
    hmac(&stage1, cli_api_key.as_bytes())?
        .try_into()
        .map_err(|_| invalid())
}

/// 归一化 pathname：签名只覆盖 path，不含 query / fragment。
pub fn pathname(target: &str) -> &str {
    let rest = match target.find("://") {
        Some(index) => {
            let after = &target[index + 3..];
            match after.find(['/', '?', '#']) {
                Some(start) if after[start..].starts_with('/') => &after[start..],
                _ => "/",
            }
        }
        None => target,
    };
    &rest[..rest.find(['?', '#']).unwrap_or(rest.len())]
}

/// 秒级时间戳的十进制文本。
pub fn timestamp(timestamp_ms: i64) -> String {
    timestamp_ms.div_euclid(1000).to_string()
}

/// 用指定分隔符拼消息并签名。正式路径只允许 LF；分隔符参数仅供固定向量对照。
pub fn signature_with(
    cli_api_key: &str,
    path: &str,
    timestamp_ms: i64,
    separator: &str,
) -> Result<String> {
    let ts = timestamp(timestamp_ms);
    let message = ["v1", path, &ts].join(separator);
    let digest = hmac(&signing_key(cli_api_key)?, message.as_bytes())?;
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    Ok(format!("v1.{ts}.{signature}"))
}

/// `X-Codely-Signature` 头的值：`v1.<ts>.<base64url>`，分隔符是 LF。
pub fn signature_header(cli_api_key: &str, target: &str, timestamp_ms: i64) -> Result<String> {
    signature_with(cli_api_key, pathname(target), timestamp_ms, "\n")
}

/// 一次已签名推理请求的全部请求头。
///
/// `x-litellm-session-id` 是**必填**（缺它上游 400「非法 session」），但不参与签名。
/// 官方 CLI 的 `User-Agent`：`codely-cli/<version> (<process.platform>; <process.arch>)`。
/// platform / arch 接收宿主 `runtime.platform` / `runtime.architecture` 返回值（`win`/`mac`/`linux`、
/// `x86_64`/`aarch64` 等），按 Node 命名归一。
pub fn cli_user_agent(platform: &str, arch: &str) -> String {
    format!(
        "codely-cli/{} ({}; {})",
        endpoints::CLI_VERSION,
        node_platform(platform),
        node_arch(arch)
    )
}

fn node_platform(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "win" | "win32" | "windows" => "win32",
        "mac" | "darwin" | "macos" => "darwin",
        _ => "linux",
    }
}

fn node_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "x86_64" => "x64".to_string(),
        "arm64" | "aarch64" => "arm64".to_string(),
        "ia32" | "x86" => "ia32".to_string(),
        other => other.to_string(),
    }
}

/// OpenAI SDK 的 OS 头映射（逐字对齐官方 bundle 里的 `NFt` 函数）。
fn stainless_os(platform: &str) -> String {
    let lower = platform.trim().to_ascii_lowercase();
    if lower.contains("ios") {
        return "iOS".to_string();
    }
    match lower.as_str() {
        "android" => "Android".to_string(),
        "darwin" => "MacOS".to_string(),
        "win32" => "Windows".to_string(),
        "freebsd" => "FreeBSD".to_string(),
        "openbsd" => "OpenBSD".to_string(),
        "linux" => "Linux".to_string(),
        "" => "Unknown".to_string(),
        _ => format!("Other:{lower}"),
    }
}

/// OpenAI SDK 的 Arch 头映射（逐字对齐官方 bundle 里的 `vFt` 函数）。
fn stainless_arch(arch: &str) -> String {
    match arch.trim() {
        "x32" => "x32".to_string(),
        "x86_64" | "x64" => "x64".to_string(),
        "arm" => "arm".to_string(),
        "aarch64" | "arm64" => "arm64".to_string(),
        "" => "unknown".to_string(),
        other => format!("other:{other}"),
    }
}

/// 一次已签名推理请求的全部请求头，逐层对齐官方 CLI（`rc.82`）：
///
/// 1. OpenAI SDK 5.11.0 `buildHeaders`：`Accept`、`X-Stainless-Retry-Count: 0`、
///    `X-Stainless-Timeout: 360`（官方默认 timeout 360000ms）、`X-Stainless-{Lang,Package-Version,OS,Arch,Runtime}`、
///    `Authorization: Bearer <cli_api_key>`、`Content-Type: application/json`。
/// 2. CLI `defaultHeaders`（覆盖同名键）：`User-Agent: codely-cli/<ver> (platform; arch)`、
///    `x-litellm-session-id: <稳定会话 id>`。
/// 3. 签名 fetch 拦截器 `Rko`：最后 `set("X-Codely-Signature", …)`（不动 `Authorization`）。
///
/// 刻意不发 `X-Stainless-Runtime-Version`：官方取值取决于具体 JS 运行时版本（Bun 对 Node 的版本伪装值），
/// 伪造一个具体小版本号比缺省更失真；服务端不校验 `X-Stainless-*` 头，也不参与签名。
pub fn signed_headers(
    cli_api_key: &str,
    target: &str,
    session_id: &str,
    platform: &str,
    arch: &str,
    timestamp_ms: i64,
) -> Result<Value> {
    let node_p = node_platform(platform);
    let node_a = node_arch(arch);
    let mut headers = json!({
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": format!("Bearer {cli_api_key}"),
        "User-Agent": cli_user_agent(node_p, &node_a),
        "x-litellm-session-id": session_id,
        "X-Stainless-Retry-Count": "0",
        "X-Stainless-Timeout": (endpoints::OFFICIAL_SDK_TIMEOUT_MS / 1000).to_string(),
        "X-Stainless-Lang": "js",
        "X-Stainless-Package-Version": endpoints::OPENAI_SDK_VERSION,
        "X-Stainless-OS": stainless_os(node_p),
        "X-Stainless-Arch": stainless_arch(&node_a),
        "X-Stainless-Runtime": "node",
    });
    headers[SIGNATURE_HEADER] = json!(signature_header(cli_api_key, target, timestamp_ms)?);
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 固定向量（取自参考实现 tests/unit/codely-sign.spec.ts）。
    /// key 与派生密钥两项由脚本从参考文件原样填入，不手抄。
    const VECTOR_KEY: &str = "sk-vector-test-key";
    const VECTOR_SIGNING_KEY_HEX: &str = "0ad33fb257995d8181eed266bd43f206457dd25007798666a00e459069d8a5d2";
    const VECTOR_HEADER: &str = "v1.1700000000.AdWvnekCYLcvPTjG7VFMvQJklJu41L7Bwbvgb7l4kZo";
    /// 同样输入、错误分隔符的结果（必须**不**等于 `VECTOR_HEADER`）。
    const PIPE_HEADER: &str = "v1.1700000000.Ok-Fv7wT84pUaSfkpBGyd25wygsWNoPdCsOp1E1ea_E";
    const CRLF_HEADER: &str = "v1.1700000000.AwiAYkKmLKzuSSD9f33DQp0tLI2sHcr1flw3EAMa7Cg";
    const VECTOR_TS_MS: i64 = 1_700_000_000_000;
    const TARGET: &str = "https://codely-litellm.tuanjie.cn/v1/chat/completions";

    #[test]
    fn signing_key_matches_fixed_vector() -> Result<()> {
        assert_eq!(hex::encode(signing_key(VECTOR_KEY)?), VECTOR_SIGNING_KEY_HEX);
        Ok(())
    }

    #[test]
    fn header_uses_lf_separator() -> Result<()> {
        assert_eq!(signature_header(VECTOR_KEY, TARGET, VECTOR_TS_MS)?, VECTOR_HEADER);
        Ok(())
    }

    #[test]
    fn pipe_and_crlf_separators_produce_different_headers() -> Result<()> {
        let pipe = signature_with(VECTOR_KEY, "/v1/chat/completions", VECTOR_TS_MS, "|")?;
        let crlf = signature_with(VECTOR_KEY, "/v1/chat/completions", VECTOR_TS_MS, "\r\n")?;
        assert_ne!(pipe, VECTOR_HEADER);
        assert_ne!(crlf, VECTOR_HEADER);
        assert_ne!(pipe, crlf);
        // 与参考实现记录的「错误分隔符」读数一致：证明只有分隔符不同。
        assert_eq!(pipe, PIPE_HEADER);
        assert_eq!(crlf, CRLF_HEADER);
        Ok(())
    }

    #[test]
    fn only_pathname_is_signed() -> Result<()> {
        let base = signature_header(VECTOR_KEY, "https://h/v1/chat/completions", VECTOR_TS_MS)?;
        assert_eq!(signature_header(VECTOR_KEY, "https://h/v1/chat/completions?x=1", VECTOR_TS_MS)?, base);
        assert_eq!(signature_header(VECTOR_KEY, "https://h/v1/chat/completions#frag", VECTOR_TS_MS)?, base);
        assert_eq!(signature_header(VECTOR_KEY, "/v1/chat/completions", VECTOR_TS_MS)?, base);
        assert_eq!(pathname("https://codely-litellm.tuanjie.cn"), "/");
        assert_eq!(pathname("https://h:8443/v1/chat/completions?x=1"), "/v1/chat/completions");
        Ok(())
    }

    #[test]
    fn signature_is_stable_within_a_second_and_changes_across_seconds() -> Result<()> {
        let first = signature_header(VECTOR_KEY, TARGET, VECTOR_TS_MS)?;
        let same_second = signature_header(VECTOR_KEY, TARGET, VECTOR_TS_MS + 999)?;
        let next_second = signature_header(VECTOR_KEY, TARGET, VECTOR_TS_MS + 1000)?;
        assert_eq!(same_second, first);
        assert_ne!(next_second, first);
        assert!(next_second.starts_with("v1.1700000001."));
        let signature = first.strip_prefix("v1.1700000000.").unwrap_or("");
        assert_eq!(signature.len(), 43);
        assert!(signature.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        assert_eq!(timestamp(-1), "-1");
        Ok(())
    }

    #[test]
    fn signed_headers_carry_cli_user_agent_session_and_signature() -> Result<()> {
        let headers = signed_headers(VECTOR_KEY, TARGET, "session-abc", "win", "x86_64", VECTOR_TS_MS)?;
        assert_eq!(headers["User-Agent"], "codely-cli/1.0.0-rc.82 (win32; x64)");
        assert_eq!(headers["Authorization"], format!("Bearer {VECTOR_KEY}"));
        assert_eq!(headers["x-litellm-session-id"], "session-abc");
        assert_eq!(headers["X-Codely-Signature"], VECTOR_HEADER);
        assert_eq!(headers["Content-Type"], "application/json");
        assert_eq!(headers["Accept"], "application/json");
        // 账号侧的 X-User-Agent 不能混进推理请求。
        assert!(headers.get("X-User-Agent").is_none());
        // OpenAI SDK 头与官方 bundle 中的常量一致。
        assert_eq!(headers["X-Stainless-Lang"], "js");
        assert_eq!(headers["X-Stainless-Package-Version"], "5.11.0");
        assert_eq!(headers["X-Stainless-OS"], "Windows");
        assert_eq!(headers["X-Stainless-Arch"], "x64");
        assert_eq!(headers["X-Stainless-Runtime"], "node");
        assert_eq!(headers["X-Stainless-Retry-Count"], "0");
        assert_eq!(headers["X-Stainless-Timeout"], "360");
        assert!(headers.get("X-Stainless-Runtime-Version").is_none());

        // 跨平台 UA 与 Stainless 平台映射。
        let mac = signed_headers(VECTOR_KEY, TARGET, "s", "mac", "aarch64", VECTOR_TS_MS)?;
        assert_eq!(mac["User-Agent"], "codely-cli/1.0.0-rc.82 (darwin; arm64)");
        assert_eq!(mac["X-Stainless-OS"], "MacOS");
        assert_eq!(mac["X-Stainless-Arch"], "arm64");
        let linux = signed_headers(VECTOR_KEY, TARGET, "s", "linux", "arm64", VECTOR_TS_MS)?;
        assert_eq!(linux["User-Agent"], "codely-cli/1.0.0-rc.82 (linux; arm64)");
        assert_eq!(linux["X-Stainless-OS"], "Linux");
        // vFt 对非内置架构写 other:<arch>。
        assert_eq!(stainless_arch("riscv64"), "other:riscv64");

        // session 不参与签名：换 session 签名不变。
        let other = signed_headers(VECTOR_KEY, TARGET, "another-session", "win", "x86_64", VECTOR_TS_MS)?;
        assert_eq!(other["X-Codely-Signature"], VECTOR_HEADER);
        Ok(())
    }
}
