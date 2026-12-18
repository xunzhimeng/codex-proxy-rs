# v3.66.4

## 安全与风控隔离加固

- **按 `(Client Key, 账号安装身份)` 隔离全部出站会话与缓存标识**：
  - 将 `session-id`、`thread-id`、`x-codex-window-id`、`x-client-request-id`、`prompt_cache_key`、`conversation_id`、`context_window_id`、各级 `parent_thread_id`/`turn_metadata`、`git.{sessionId,threadId}`、Search `id` 及视频文件/MCP 线程标识统一改为按 `(Client Key, installation_id)` 派生：同账号跨 HTTP/WS/多轮保持 100% 稳定缓存命中，换号立即彻底隔离。
  - 对 RFC 4122 UUIDv7 施加作用域级确定性毫秒回退偏移（`1..=3_600_000 ms`，永不进入未来），同账号内各 UUIDv7 保持精确时间差与顺序，跨账号及跨 Client Key 不再暴露相同毫秒时间戳。
- **零信任 `x-codex-turn-state` 账号归属校验与跨账号状态清洗**：
  - 进程内新增有界归属缓存（跨所有 Client Key 共享，仅存 SHA-256 摘要，不存明文），记录上游 HTTP 2xx、HTTP 4xx/5xx 响应头与 WebSocket `response.metadata` 签发的 `x-codex-turn-state` 归属账号。
  - 检测到其他账号签发的 `x-codex-turn-state`（包含换号后客户端 `OnceLock` 残留及跨 Client Key 场景）时，自动升级为跨账号模式，全量清除 `turn_state` 与 `traceparent`/`tracestate`/`sentry-trace`/`baggage`/`x-openai-fedramp` 等原账号上下文；未观测到归属的 `turn_state` 按零信任清除，绝不透传上游。
- **401 鉴权失败即刻报错 + 401 会话禁止切新号（正常会话切号不限）**：
  - 上游返回 401（`CredentialExpired` / `token_revoked` 等）时，标记账号失效后直接禁止本次请求自动换号重试；同时对该显式会话记录 401 保护标记，阻止后续同会话请求自动切换到其他新账号（返回 HTTP 400 `session_account_auth_failed`），避免 401 会话继续扩散。
  - 若原账号经 OAuth 刷新恢复正常，旧会话可回到原账号继续并自动清除标记；新会话及正常额度耗尽/限流引起的跨账号切换完全不拦截（仅在日志与 trace 记录 `session_distinct_accounts` / `account.session_hop_observed` 供观察）。

## 升级须知

- 本版本无数据库迁移，支持平滑升级。
