# v3.66.7

## 401 即时 OAuth 刷新去锁竞争与中文提示优化

- **修复 401 响应 Cookie 写回与即时 OAuth 刷新争抢同一 Redis 租约的问题**：
  - 上游返回 HTTP 401 时不再紧接着持久化失败响应中的 `Set-Cookie`，避免推进凭据版本并与刚唤醒的后台单账号 OAuth 刷新争抢同一 `OAuthRefresh` 租约导致 `LeaseUnavailable` 回退到 30 秒定时巡检。
  - `capture_response_cookies` 与 `apply_cookie_recovery` 改为显式 `guard.release().await` 同步释放租约，消除异步 `Drop` 释放窗口。
  - `trigger_oauth_refresh` 遇到瞬态 `LeaseUnavailable` 时增加有界短退避重试（`100ms / 300ms / 800ms`），确保 401 后秒级完成 OAuth 刷新或终态失效判定。
- **优化 401 会话隔离客户端提示为清晰中文**：
  - `session_account_auth_failed`（400）：明确提示绑定账号鉴权已失效（401）、系统已阻止跨账号串上下文防降智，并引导用户**新建一个会话继续使用**。
  - `session_account_auth_refreshing`（503）：明确提示正在自动刷新鉴权凭证、暂不切号，请稍等几秒后重试，如仍失败请新建会话。

## 升级须知

- 本版本无数据库迁移，支持从 `v3.66.6` 平滑升级；`sub2api` `v2.30.3` 无需改动。
