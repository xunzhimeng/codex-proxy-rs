# v3.66.9

## OAuth 刷新契约对齐与跨号残留票据解耦

- **对齐官方 Codex OAuth 刷新诊断与 `400 invalid_grant` 判定**：
  - `/oauth/token` 刷新请求体按触发源携带 `refresh_reason`（`proactive_expiry` / `scheduled` / `unauthorized_recovery` / `forced`），与官方 `openai/codex` 行为对齐。
  - 新增 `400 invalid_grant`（大小写不敏感）永久失效判定，避免对已明确失效的授权继续做无效退避重试；无明确错误码的瞬态 401 仍保留既有防误杀退避保护。
- **剥离残留跨号 `turn_state` 时不再误拒同号已确权续传**：
  - 仅当续接绑定经正向确权归属当前账号（`native_owner` 或 `account_state_owner`，非 `External` 未确权 `previous_response_id` 且非 `account_switch`）时，若客户端 `OnceLock` 仍回传旧账号 `x-codex-turn-state`，改为仅剥离跨号票据与追踪/合规头（含 `passthrough_headers["x-codex-turn-metadata"]` 内嵌副本）并放行同号续传，消除换号后每轮误报 `400 scope_unavailable` 的循环。
  - 跨号、`account_switch`、无显式归属及 `External` 未确权 `previous_response_id` 仍维持 `400 scope_unavailable` 硬拒，`guardian_parent` 跨号隔离保持不变。

## 升级须知

- 本版本无数据库迁移，支持从 `v3.66.8` 平滑升级；`sub2api` `v2.30.3` 无需改动。
