# Codely（Unity 团结引擎）— Agent2API 独立 WASM 插件

把 **Codely / Unity 团结引擎**（`codely.tuanjie.cn`）接入 Agent2API 的独立 Rust WASM 提供商插件，编译目标 `wasm32-unknown-unknown`，**无 WASI、无 CLI 子进程、无界面目录（`ui`）**，全部走 HTTP 自签直连。

- **包 ID**：`agent2api-wasm-codely`
- **Provider ID / 名称**：`codely` / `Codely`
- **发表 / 维护**：norepay（GitHub：[@qoqxkaqoq](https://github.com/qoqxkaqoq)）
- **开源协议**：`AGPL-3.0-only`（协议实现改写自 MIT 许可的 [dsh-providers-hub](https://github.com/iJetLi/dsh-providers-hub)，保留声明见 `licenses/` 与 `SOURCES.json`）

## 安装方式

### 1. GitHub 仓库直装（推荐）

在 Agent2API 的「插件」安装入口输入：

```text
qoqxkaqoq/agent2api-wasm-codely
```

或直接粘贴仓库链接 `https://github.com/qoqxkaqoq/agent2api-wasm-codely`。主程序会读取最新正式 Release 中的 `*-wasm32-unknown-unknown.zip` 并展示权限清单，确认后安装。

### 2. 社区目录

本仓库已添加 GitHub Topic `agent2api-plugin`、根目录含 `pack.json`（`protocol: 1`）与 `wasm.json`（`abi: 1`）并发布正式 Release，符合 Agent2API（3.6.2-beta.2 起）社区标签自动收录规范；收录完成后可在「插件 → 社区」搜索 **Codely** 安装。

### 3. 本地离线导入

从 [Releases](https://github.com/qoqxkaqoq/agent2api-wasm-codely/releases) 下载 `agent2api-wasm-codely-<version>-wasm32-unknown-unknown.zip`（可对照同名 `.sha256` 校验），在 Agent2API 中选择「插件 → 更多操作 → 从文件安装」导入。

> 第三方未签名包在安装时，主程序会列出 `origins` 与宿主能力声明供人工确认。

## 功能与协议实现

| 能力 | 实现说明 |
| --- | --- |
| 登录 | ① 网页设备码授权三步（`initiate` → `poll` 按 body `status` 状态机 → `exchange`）；② 粘贴 `access_token`（或含 `access_token` / `refresh_token` 的 JSON）兜底；昵称取自 `/auth/external/me` |
| 续期 | 从 JWT `exp` 判断过期，提前续期（默认提前 1 天），`AccountLock` + 锁内重读 + `account.update` CAS；`/auth/refresh` 未返回新 `refresh_token` 时保留原值；刷新 401/403 提示重新登录（绝不引导删号） |
| 两步推理 | 每次请求先 `GET /api/api-token/cli-api-key` 换 `cli_api_key`，再用它同时做 `Authorization: Bearer` 与 `X-Codely-Signature` HMAC 签名（`POST https://codely-litellm.tuanjie.cn/v1/chat/completions`） |
| 签名算法 | `stage1 = HMAC(secret, "codely-signing-v1")`，`signingKey = HMAC(stage1, cli_api_key)`；消息 `"v1\n/v1/chat/completions\n" + ts`（秒，裸 LF），HMAC-SHA256 后 base64url 无填充，头格式 `v1.<ts>.<sig>` |
| 客户端形态 | 账号侧对齐 VS Code 插件 `codely-vscode/4.3.0`（`X-User-Agent` / `User-Agent` 一致，`auth_from: "vscode-codely"`）；推理侧对齐官方 CLI `1.0.0-rc.82`（UA 平台/架构取宿主真实运行时、`X-Stainless-*` 头、`stream_options.include_usage`、官方采样白名单、`max_completion_tokens` 优先、`parallel_tool_calls`、`litellm_session_id` 同会话稳定复用 + `metadata.prompt_id`） |
| 模型目录 | `GET /api/model-status`，`id` 与展示名均用 `modelGroup`，保留 `outage` / `degraded` 状态，不编造 `contextWindow` / `maxOutputTokens`；失败回退 8 个实测模型 |
| 流式与工具 | SSE 流式转发；移植源仓 `resolveToolPairing` 清洗孤儿 `tool` 结果与残缺 `tool_calls` 批次；前导无内容帧缓冲（64 KiB 上限）后冲刷，`data: [DONE]` 收尾；流内错误与 `content_filter` 如实上报 |
| 错误与冷却 | 换 key 401/403 先刷新 token 重试一次，429/5xx/网络归 transient 不记账号冷却；推理 401 换 key 重试一次后透传上游报文，不误判死账号；402 / `budget_exceeded` 冷却至北京时间次日 0 点；429 冷却 1h 或按 `Retry-After`；连续两个不同账号撞同一份归一化预算报文判团队预算（停止换号、不连坐） |
| 积分查询 | `GET /api/user/usage/summary`，`remaining_points` 字符串/数字双解析（解析失败绝不返回 0），逐桶标注 `exhausted`，总额优先顶层，不编过期时间，先判 HTTP 状态（401 提示重新登录，文案不含「删」字） |
| 每日签到 | `POST /api/points/check-in/init` → 仅在 `can_check_in === true` 时 `POST /api/points/check-in`（body `'{}'`）；`PROCESSING` / `CREDIT_PENDING` 等已受理状态归 `done` 并提示勿重复领取，`streakDays` 恒 0 |

## 模型使用说明（重要）

Codely 的 `GET /api/model-status` 下发的是**全平台全局目录**，**不等于你所在团队可访问的模型**。团队模型白名单在推理网关（LiteLLM）侧单独判定：

- **`codely-*` 别名**（`codely-core`、`codely-basic`、`codely-flash`、`codely-air`、`codely-vl`）：普通团队默认可用。
- **公共模型真名**（如 `KIMI-K3`、`DeepSeek-V4.1-Flash`、`GLM-5.3-FLASH`）：团队未单独授权时会返回上游 `team_model_access_denied`（原文常带 `This team can only access models=['alias-only-proxy-models']`）。插件会把它包装为 **HTTP 403 / `codely_model_access_denied`** 并归类为模型权限问题（`unsupported`），**不会**当成登录失效让你重登，也不会给账号记冷却。
  - 遇到该报错时，请改用 `codely-core`、`codely-flash` 等 `codely-*` 模型；换账号（同团队）无法绕过该限制。
- **底层模型指纹**：经维护者指纹测试，当前 `codely-*` 这组别名路由到的底层模型均为 `deepseek-v4.1-flash-1214`。平台后续可能调整别名背后的路由；**调用时仍必须传 `codely-*` 别名**，不要改成直接请求 `deepseek-v4.1-flash-1214` 这个底层名字（直呼非别名模型同样可能触发上面的团队白名单拒绝）。

## 网络域名与权限

`wasm.json` 仅声明两个精确 HTTPS 来源（无通配符）：

- `https://codely.tuanjie.cn` — 登录/续期、换 `cli_api_key`、模型目录、积分、签到
- `https://codely-litellm.tuanjie.cn` — OpenAI 兼容推理网关

- `abi: 1` / `protocol: 1`，`memory_mib: 128`，`concurrency: 4`
- 宿主能力：`http.v1`、`http.timeout.v1`、`accounts.cas.v1`、`accounts.identity.v1`、`clock.v1`、`random.v1`、`locks.v1`、`state.v1`、`catalog.v1`、`chat.stream.v1`、`login.forms.v1`、`login.interaction.v1`、`runtime.platform.v1`、`runtime.architecture.v1`、`errors.v1`
- 不引入 `getrandom` / WASI；随机 UUID v4 通过宿主 `random.bytes` 生成。

## 构建与打包

需要 Rust（含 `wasm32-unknown-unknown` target）与 Node.js 18+：

```bash
rustup target add wasm32-unknown-unknown

# 运行单元测试（80 项，纯函数协议/签名向量/状态机）
cargo test --locked

# 静态检查（本 crate 0 warning，源码 deny unwrap/expect/panic）
cargo clippy --locked --target wasm32-unknown-unknown --all-targets --no-deps -- -D warnings

# 编译 release wasm + 校验导入导出/无 WASI/体积 < 16 MiB + 生成确定性 zip
node scripts/pack.mjs
```

产物输出到 `dist/`：

- `agent2api-wasm-codely-0.1.0-wasm32-unknown-unknown.zip`
- `agent2api-wasm-codely-0.1.0-wasm32-unknown-unknown.zip.sha256`

SDK 通过 git 依赖锁定在 `ProvidersPlugin/Agent2Providers` 的 `5f4daaf81afe335fd138f764ecd3381ee8e5e04b`（`wasm/sdk`）。

## 验收状态（如实说明）

`wasm.json` 中 **`verified` 保持 `false`**：

- 已完成：80 项 Rust 单元测试、`clippy`（`wasm32-unknown-unknown --all-targets`）、release 构建（仅导入 `agent2api.call` 与 `agent2api.read`，零 WASI，体积约 0.4 MiB）与确定性打包。
- 部分线上验证：插件曾被安装进运行中的 Agent2API 网关执行，**换 `cli_api_key` 与 HMAC 签名在真实网关已通过**（上游返回的是团队模型权限业务拒绝 `team_model_access_denied`，而非签名校验失败或凭据 401）。
- 未完成：尚未在网关里用新包完成一次真实账号 `200` 完整对话 + 积分 + 签到全链路验收。首次实测请选用 `codely-core` 或 `codely-flash` 等 `codely-*` 模型。

## 许可证与来源

- 本仓库代码以 **AGPL-3.0-only** 发布，完整文本见 [`LICENSE`](LICENSE)。
- 协议参考项目 [dsh-providers-hub](https://github.com/iJetLi/dsh-providers-hub)（commit `e49799fb4c66cf2ee128899a45c535d5dbc7671b`）采用 **MIT** 许可，原文保留在 [`licenses/dsh-providers-hub-MIT.txt`](licenses/dsh-providers-hub-MIT.txt)，来源映射见 [`licenses/SOURCES.json`](licenses/SOURCES.json) 与 [`NOTICE`](NOTICE)。
- `assets/logo.svg` 为自绘占位图标，非 Codely 或 Unity 官方商标；本仓库不包含任何官方闭源客户端二进制、可执行文件或 CLI 子进程代码。
