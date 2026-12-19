# v3.67.5

修复在途成功响应覆盖 OpenAI 凭据终态导致已吊销账号复活并触发二次定时刷新的问题。

## 问题修复

- 收紧 `restore_recoverable_account_state`（`provider-openai`）：同一 `credential_revision` 下收到成功响应时，仅允许将未验证账号（`Unknown`）确认为 `Ready`，不再把 `Expired`/`Banned`/`Invalid` 终态覆盖回 `Ready`（保留 `last_error_reason`/`last_error_message` 与 `credential_observed_at`），彻底消除复用 WebSocket 等在途请求在 `unauthorized_recovery` 落库终态后完成时引发的账号复活与二次 `/oauth/token` 刷新；保留 Redis 429 冷却恢复、非 OAuth 额度恢复及递增版本后的重新授权/轮换写回

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。
