# v3.67.4

围绕 OpenAI OAuth 终态防重复刷新与新会话突发分流保护的小版本修复。

## 优化改进

- OpenAI 新/未绑定会话选号新增突发分流保护（`guard_new_session_burst`）：当目标候选处于高并发或高短窗负载（`in_flight >= 2` 或 60 秒窗口 `recent_requests >= 10`）时，软性分流至同权重且在 `Smart` 分差容忍范围（`2.0 * score_tolerance()`）内的平稳替代账号；严格保留固定账号、绑定会话亲和（`Strict`/`Preferred`）、`PreferredAccountSelection::Hit`、`Sticky` 与插件显式选号，无合适替代时平滑回退原账号，不降低正常并发上限

## 问题修复

- 修复 `unauthorized_recovery` 将账号置为终态（`Expired`/`Banned`/`Invalid`，`apply_provider_account_state` 不递增 `credential_revision`）后，已拉取旧批次快照的定时刷新仍再次调用 `/oauth/token` 的问题：定时刷新前置跳过 `immediate_refresh_in_flight` 账号并在取得刷新租约后通过 `load_credential` 重载校验 `credential_state`、`next_refresh_at`、`access_token_expires_at` 及有效 `refresh_token`，终态或改期账号直接返回 `Stale`；保留 `enabled=false` 且状态仍为 `Unknown`/`Ready` 账号的既有轮换契约
- OAuth 刷新失败诊断 `record_refresh_failure` 按 `RefreshReason` 区分操作名（`unauthorized_recovery` / `scheduled_refresh` / `forced_refresh`），避免即时 401 唤醒失败被误标为 `scheduled_refresh`

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。
