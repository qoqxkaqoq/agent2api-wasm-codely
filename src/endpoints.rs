//! Codely（Unity 团结引擎）的端点与身份头常量。
//!
//! 账号侧（登录 / 续期 / 换发 / 目录 / 积分 / 签到）同域，身份头是 `X-User-Agent`；
//! 推理网关是另一个子域，身份头是 `User-Agent`（`codely-cli/…`）。两份 UA 不能混用。

pub const PROVIDER: &str = "codely";
pub const LABEL: &str = "Codely";

/// 账号侧 API 基址（dashboard 与 API 同域）。
pub const ACCOUNT: &str = "https://codely.tuanjie.cn";
/// 推理网关（OpenAI 兼容）。
pub const GATEWAY: &str = "https://codely-litellm.tuanjie.cn";

/// 账号侧身份头 `X-User-Agent` / `User-Agent` 的值（官方 VS Code 插件自报形态）。
pub const ACCOUNT_USER_AGENT: &str = "codely-vscode/4.3.0";
/// 官方 CLI 版本（取自 npm `@unity-china/codely-cli` 的 `dist-tags.latest`，逆向核实 `getVersion()` 返回此值）。
pub const CLI_VERSION: &str = "1.0.0-rc.82";
/// 官方 CLI 使用的 OpenAI Node SDK 版本（bundle 里 `oO="5.11.0"`），决定 `X-Stainless-Package-Version`。
pub const OPENAI_SDK_VERSION: &str = "5.11.0";

pub const DEVICE_INITIATE: &str = "/auth/device/initiate";
pub const DEVICE_POLL: &str = "/auth/device/poll";
pub const DEVICE_EXCHANGE: &str = "/auth/device/exchange";
pub const ME: &str = "/auth/external/me";
pub const REFRESH: &str = "/auth/refresh";
/// 必须是 GET（POST 返回 405）。
pub const CLI_API_KEY: &str = "/api/api-token/cli-api-key";
pub const MODEL_STATUS: &str = "/api/model-status";
pub const USAGE_SUMMARY: &str = "/api/user/usage/summary";
pub const CHECKIN_INIT: &str = "/api/points/check-in/init";
pub const CHECKIN: &str = "/api/points/check-in";
pub const CHAT: &str = "/v1/chat/completions";

/// 账号侧短请求（登录三步 / 用户信息 / 目录 / 积分 / 签到 / 换发 / 续期）的超时。
pub const HTTP_TIMEOUT_MS: u64 = 30_000;
/// 推理单独一档：长回答可达数分钟，不能复用 30 秒那档。
pub const INFERENCE_TIMEOUT_MS: u64 = 600_000;
/// 官方 CLI OpenAI SDK 的默认超时（`e.timeout ?? 36e4`），决定它发出的 `X-Stainless-Timeout: 360`。
pub const OFFICIAL_SDK_TIMEOUT_MS: u64 = 360_000;

/// 单个令牌字段的长度上限。
pub const MAX_TOKEN: usize = 16 * 1024;

pub fn chat_url() -> String {
    format!("{GATEWAY}{CHAT}")
}
