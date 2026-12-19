# v3.67.9

在 `v3.67.8` 全局跨分组共享代理避让与不可用迁移分散基础上，移除新测试中两处冗余 `policy.clone()` 并通过全量 CI 发布。

# v3.67.8

将共享出站代理（同 IP）的软性避让升级为跨分组进程内全局统计，并覆盖 429/禁用/失效触发的 `UnavailableMigration` 迁入新账号场景。

## 问题修复与改进

- 新增进程内跨分组 `active_egress` 活动表与 RAII `ActiveEgressLeaseGuard`（`provider-openai`）：按 `(host, port)` 记录所有分组的在途账号与释放后 60s 近期活跃账号；自身租约不自阻；碰撞重试/CAS 失败经 `cancel()` 跳过近期标记，防止误冷却
- `spread_selected_egress` 现同时覆盖新未绑定会话与 `SelectionReason::UnavailableMigration`（如 429 额度耗尽/禁用/失效迁入新号）：当同权重且满足 Smart 分差容忍范围内有空闲出口时优先避开繁忙共享代理；仅共享代理可用或分差超限时仍平滑回退不阻断
- 未改动任何账号代理绑定或健康绑定亲和语义

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。

# v3.67.7

在 `v3.67.6` 全部功能基础上同步 6 个既有合约测试对冷启动首阶段上限与 `Strict` 同权临时溢出的预期，并通过全量 CI 门禁发布。

# v3.67.6

修复同 `session-id` 并发子代理塌缩到单账号问题，引入独立子线程续接绑定、统一容量碰撞分流、冷启动软限阶梯并发与内部请求头全出口剥离。

## 问题修复与改进

- 新增逻辑线程 ID 驱动的独立 `child_thread_key` 子绑定（`provider-openai`）：非续传子代理临时溢出至同权账号后保留根会话绑定与独立子续接归属，子账号永久失效时安全迁移自身子绑定而不影响根会话，401 防切号锁按租约归属键隔离
- 统一 `Hit` 碰撞、冷启动受限、正常并发上限饱和与租约 `Busy` 重选走先按权重过滤的 `select_equal_weight_alternate`；消除跨轮提前 `escape()` 造成的越权与根绑定误迁；临时溢出保持跨号上下文清理（`RequestAccountScope::Different`）并排除根模型/账号历史写入
- 新增冷启动阶梯并发软上限（空闲 ≥30m 或从未活跃：`0–30s: 2`、`30–120s: 3`、`≥120s: max`）：有队列优先排队，仅无可用替代且 `max_waiting == 0` 时回退配置上限并记录 `tracing::warn!`
- 在 HTTP/WS/Files/Live/Messages 全出站链路（含后置中间件）统一剥离内部协作头 `x-jx-client-tier`；字节级拆分逗号多值并取最严格层级（`auto > orca > interactive`）
- 包含已合入的 `ebcd0c859`：catalog HTTP 401 时立即唤醒 OAuth 刷新

## 升级须知

- 本版本无新增数据库迁移，兼容未下发 `X-JX-Client-Tier` 的旧版网关；`active_sessions`、`session_last_model` 与冷启动状态为进程内内存态。

# v3.67.5

修复在途成功响应覆盖 OpenAI 凭据终态导致已吊销账号复活并触发二次定时刷新的问题。

## 问题修复

- 收紧 `restore_recoverable_account_state`（`provider-openai`）：同一 `credential_revision` 下收到成功响应时，仅允许将未验证账号（`Unknown`）确认为 `Ready`，不再把 `Expired`/`Banned`/`Invalid` 终态覆盖回 `Ready`（保留 `last_error_reason`/`last_error_message` 与 `credential_observed_at`），彻底消除复用 WebSocket 等在途请求在 `unauthorized_recovery` 落库终态后完成时引发的账号复活与二次 `/oauth/token` 刷新；保留 Redis 429 冷却恢复、非 OAuth 额度恢复及递增版本后的重新授权/轮换写回

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。
