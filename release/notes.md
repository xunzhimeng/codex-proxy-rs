# v3.67.3

围绕 OpenAI OAuth 401 及时恢复与共享出口代理流量分散的小版本修复。

## 优化改进

- OpenAI 新账号选择（非固定账号、非严格/已绑定会话、非 Sticky、非插件显式指定）在目标共享出站代理存在在途或近期请求时，软性偏好分差容忍范围（`2.0 * score_tolerance()`）内的空闲出口同权重账号；直连账号不与代理出口碰撞，无更优空闲出口时回退原选择，避免突发流量集中打在同一共享 IP 且不劣化正常调度

## 问题修复

- 新增窄 `report_auth_rejection` 端口（`gateway-admin` → `gateway-plugin-runtime` → `provider-openai`）：插件受管 `host.http.account` 命中权威 OpenAI 上游端点（严格校验 scheme/host/port、禁止 userinfo 及路径前缀边界）HTTP `401` 且凭据版本匹配时，立即钳位访问令牌过期并触发即时 OAuth 刷新唤醒（失败仅记录脱敏警告，不中断原 HTTP 401 透传）
- OpenAI 额度接口 `GET /backend-api/wham/usage`（`synchronize` 与单账号 `refresh_account_snapshot`）收到 HTTP `401 token_revoked` 并完成 `expire_access_token` 后，立即复用共享的 `spawn_immediate_refresh` 唤醒路径（共享在途去重集合、65s 超时、租约退避与 `RefreshReason::UnauthorizedRecovery`，严格遵守 `next_refresh_at` 退避守卫），不再等待定时巡检周期

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。
