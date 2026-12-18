# v3.66.8

## 401 会话防切号锁分级与 1 小时短锁优化

- **将 401 会话锁 TTL 从 24 小时独立缩短至最长 1 小时**：
  - 引入 `SESSION_AUTH_FAILURE_TTL`（60 分钟，与 `cyber_policy` 冷却窗口对齐，并受 `session_affinity_ttl` 上限约束），避开风控实时关联窗口的同时避免把长会话锁死一整天。
- **区分高危 401 与非高危 401，兼顾风控隔离与可用性**：
  - 高危信号（`token_revoked`、`token_invalidated`、`refresh_token_invalidated`、`refresh_token_reused`、`account_banned` / `account_deactivated` / `deactivated_workspace` 或 `session has ended` 等）继续严格阻断自动切号最长 1 小时，返回 `400 session_account_auth_failed` 并用清晰中文提示用户新建会话。
  - 非高危 401（如普通 `token_expired` 或 API Key 失效）：单次请求内仍不切号重试（返回 `502 upstream_account_auth_failed`）；原 OAuth 账号正在刷新期间仍返回 `503 session_account_auth_refreshing` 等待原号恢复；若后台刷新升级为会话强制终止/封禁则自动升级为 1 小时阻断；否则（无 RT 普通过期、手动停用、非吊销失效）自动解除会话锁，允许在 `(Client Key, 账号 installation_id)` 隔离 ID 且不复用旧 `previous_response_id` / `turn_state` 的前提下切到健康账号继续使用。
- **跨号状态契约保持不变**：
  - `previous_response_id`、`x-codex-turn-state`、追踪头及会话/线程/缓存标识维持严格跨账号隔离；`input` 历史中的 `reasoning.encrypted_content` / `compaction.encrypted_content` 遵循 `cross_account_full_replay_should_preserve_the_complete_transcript` 契约原样保留，未盲目剥离。

## 升级须知

- 本版本无数据库迁移，支持从 `v3.66.7` 平滑升级；`sub2api` `v2.30.3` 无需改动。
