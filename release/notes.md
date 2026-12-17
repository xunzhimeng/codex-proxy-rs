# v3.66.1

## Fork 新增功能与修复

- 同步上游 `zyycn/codex-proxy-rs` 至 `v3.66.0`（含上游直传视频与 MCP 接口 `/v1/openai/backend-api/*`、图像 SSE 预览、同账号重试上限与多项稳定性修复）
- **OpenAI OAuth 防 401 加固**：
  - 区分瞬态 401/5xx 与永久失效（如 `refresh_token_reused` / `invalid_grant`），避免短暂异常直接标废账号
  - 增强刷新并发 CAS 抢救（冲突时重新读取已被其他并发路径刷新成功的凭据，防止旧 `refresh_token` 覆盖新 token）
  - 重导入账号保护与 `refresh_token` 保留，降低换号/重复导入触发 401 失效的风险
- **原生 OpenAI Responses `video_read` 与 `/v1/files` 支持**（与上游 `v3.66.0` 的 `/v1/openai/backend-api/*` 共存无冲突）：
  - 新增标准 `/v1/files` 与 `/v1/files/{file_id}` 接口，兼容 OAuth 暂存与 API Key 原生透传
  - 支持 `server` 透明桥接模式（服务端自动上传视频并通过 MCP 抽帧/音轨回注 Responses）与 `client` 原生透传模式（放行成对 `video_read_call` / `video_read_call_output` 与 `video_metadata_call` / `video_metadata_call_output`）
- **Fork 发行与自更新目标切换**：将 GitHub Actions Release 镜像、Web/Host 默认更新仓库、`deploy/compose.yaml` 与 `deploy/install.sh` 统一指向 `xunzhimeng/codex-proxy-rs`

## 升级须知（继承自上游 v3.66.0）

- **移除 OpenAI SIWC 支持。** 升级前请备份数据库。原 SIWC 账号、分组关系和排班将归档至 `retired_openai_siwc_accounts`，归档和备份均含凭据，请按生产库权限保护
- 原分组和密钥绑定保留。要继续使用原 SIWC 账号，请通过 Codex OAuth 重新授权，加入对应分组并按需重设排班
- 调用 `/api/admin/accounts/oauth/start` 时请移除 `authenticationKind` 和 `agentName`
- 读取账号限流信息时，请移除对 `quota.modelRateLimits[].recoveryProbeRequired` 的依赖
- 更新运行设置时，管理 API 须传入 `maxSameAccountRetries`，插件 SDK 须提供 `max_same_account_retries`
