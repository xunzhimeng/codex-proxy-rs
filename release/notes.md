# v3.67.39

## 优化改进

- 新增 OpenAI 提前全局重置周额度时的跨账号自动跟进拉取机制：一旦任意 OAuth 账号（通过真实请求响应头或后台复核）观测到未自然到期的 7 天周窗口提前归零/回落或重锚定 `reset_at`，下一轮额度巡检将自动按出站代理错峰（`1s` 间隔）为池内其余已启用/周休眠且周用量非零的账号跟进拉取最新额度（自动跳过已为 `0%` 的空闲号与手动禁用账号，且单波次严格去重不级联）
- 为正常启用且周额度非零的纯静默账号补充每 4 小时一次的超低频后台探针（有流量被动更新或周用量为 `0%` 时零额外请求），确保即使全池夜间无请求且无暂停/耗尽账号，首个到点探针也能捕获上游提前重置并立即唤醒全池同步

# v3.67.38

## 优化改进

- 将 24h / 1h 连续休眠上限触发的 45 分钟呼吸窗与管理员手动唤醒宽限期彻底解耦（新增独立列 `breathing_grace_until` / `breathing_grace_kind`）：24h 呼吸窗仍照常检查 1h 突发帽，1h 呼吸窗仍照常检查 24h 帽与 110% 紧急突发水位，杜绝呼吸窗期间突发失控
- `AccountRestOverride` 新增单账号 1h 突发覆盖字段（`requests1h` / `usd1h`，同步插件 SDK 与前端类型），支持对同 Team Workspace 共生号单独收紧 1h 突发帽
- 巡检对距到期不足 90 秒的封顶休眠号提前执行回滞续期/升级判定，彻底堵死休眠到期后最多 60 秒的新会话放行空窗；巡检连续失败达到 3 次升级为 `error` 告警日志
- 高峰软休眠兜底改为分层选号与分级降并发：`cap_1h_*` 过热号始终保持 50% 并发上限且排在最后借用，`cap_24h` / 轮休号仍保持 75%（`8 -> 6`）并在兜底时优先借用；紧急借用软休眠账号时写入 15 分钟短 TTL 软绑定（续写上限同样收敛至 15 分钟），避免高峰逐轮跨号漂移失缓存且不焊死 3 小时

# v3.67.37

## 优化改进

- 调整软休眠期间有效并发上限为原配置并发的 75%（向下取整、保底 1，如正常 `8` 并发在软休眠期间降为 `6` 并发、`4` 并发降为 `3` 并发），平衡存量老会话续写吞吐与削峰保护，全池休眠/活跃号全部满载兜底及诊断模式仍保持原配置并发

# v3.67.36

## 优化改进

- 加固账号智能软休眠机制，堵死 24h 封顶穿透路径：拆分管理员手动唤醒宽限期（`manual_resume_grace_until`，60 分钟）与普通轮休/封顶到期时间，不再为轮休结束或自动到期赠送 120 分钟封顶豁免；24h 封顶采用 92% 回滞水位线 + 最长 5h 连续休眠封顶（到期给 45m 呼吸窗），1h 突发封顶采用 85% 回滞 + 最长 2h 连续休眠封顶；60s 巡检将纯统计更新与休眠控制列更新拆分，彻底避免覆盖并发管理员手动唤醒
- 新增按套餐维度的 1 小时突发软封顶（`planCaps1h`，ProLite 默认 `850 req / $360`、休眠 `30–60m`），账号处于软休眠期间自动将有效并发上限折半（保底 1，如 `8 -> 4`），并在全池休眠或非休眠活跃账号全部并发满载时按池级客观口径统一解除折半（防止新会话饿死原生续接与单活跃号容量悬崖）
- 修复软休眠账号溢出后的 `turn_state` 归属保护与边界问题：`prefer_retained_shift_owner` 不再以软休眠根账号覆写健康在班的已验签 `turn_state` 归属（彻底避免跨号横跳与缓存剥离）；紧急兜底仅对纯新会话（`binding.is_none()`）跳过落长 TTL 根绑定并豁免 401 锁（确保 `UnavailableMigration` 正常更新绑定不触发 `ContinuationOwnerChanged`）；`reload_for_lease` 补齐 `!allows_soft_rest` 检查与投影缓存失效，同步插件 SDK 设置合同

# v3.67.35

## 优化改进

- 加固账号智能软休眠机制，堵死 24h 封顶穿透路径：拆分管理员手动唤醒宽限期（`manual_resume_grace_until`，60 分钟）与普通轮休/封顶到期时间，不再为轮休结束或自动到期赠送 120 分钟 24h 封顶豁免；24h / 1h 封顶到期改为 85% 回滞水位线解锁（仍高于 85% 自动续期并保留原休眠起始时间）；组内轮休名额仅统计轮休号，避免已被封顶休眠的账号剥夺其余健康号轮休机会
- 新增按套餐维度的 1 小时突发软封顶（`planCaps1h`，如 ProLite 默认 `450 req / $180`，触发 45–90m 软休眠），账号处于软休眠期间自动将有效并发上限折半（保底 1，全组紧急兜底与诊断模式不折半），保留存量续写老会话留在原号排队削峰而不破坏换号隔离
- 软休眠满 15 分钟后，纯缓存软粘性无状态轮次（无 `previous_response_id` / 已验签 `turn_state` / 文件直传依赖）优先通过 `TemporaryOverflow` 安全排空至活跃健康号（不覆写根绑定且自动触发跨号 ID 剥离，不续期原休眠号 TTL）；全组休眠紧急兜底借用软休眠账号时只借不绑（不落长 TTL 根绑定）；补齐 `reload_for_lease` 重读凭据时的 `!allows_soft_rest` 校验

# v3.67.34

## 优化改进

- 优化出站代理 WebSocket 连接容量回收策略：代理连接数达到 `max_websocket_connections` 且无可回收的无绑定空闲连接时，优先保留 60 秒内活跃的下游绑定连接，允许按最久空闲顺序回收已空闲满 60 秒的下游绑定连接（并保留标准 `proxy_capacity_evicted` 续接丢失回放契约），避免新请求在空闲 WS 占满代理槽位时长期阻塞等待

# v3.67.33

## 问题修复

- 修复 OpenAI 7 天周额度保护暂停（如 `codex:604800s` `limitPercent = 98%` 触发 `quota_paused`）账号在遇到上游提前全局重置周额度时死等原 `reset_at` 不自动恢复的问题：观测满 2 小时后按每 2 小时低频复核一次上游额度，一旦检测到提前重置立即自动解除暂停恢复调度（5 小时短周期暂停保持原宽限期策略不额外轮询）

# v3.67.32

## 新增功能

- 账号管理页状态弹窗与行操作菜单新增「结束软休眠」一键手动唤醒按钮（`POST /api/admin/accounts/rest/resume`），点击后立即清除软休眠并刷新运行时快照恢复接新会话

## 优化改进

- 为手动唤醒及自然结束的软休眠增加 120 分钟的 24h 封顶恢复冷却期，避免账号刚恢复后 60 秒内又被巡检立即按回软休眠

# v3.67.31

## 新增功能

- 新增账号智能软休眠策略（`accountRestPolicy`）：支持按套餐类型（Plus / Team / ProLite / Pro / Pro500）与单号覆盖设置 24h 有效会话数、请求数、费用多维软保护上限，并在组内健康账号数 ≥3（默认最少保留 2 个在线）时自动轮流让近 4h 负载最高账号软休眠 1–2 小时
- 软休眠期间所有已有绑定会话（含显式会话绑定、续接归属与已验签 `turn_state`）均继续由原号接客，仅拦截新会话；若同组可用健康号不足则自动提前唤醒，选号阶段全员软休眠时按当次请求动态兜底放行，避免会话串号或 503
- 设置页新增「账号智能软休眠与组内轮休」配置卡片，账号列表状态徽章新增「软轮休 / 24h软保护」提示与近 24h 有效会话/请求/费用展示

# v3.67.30

## 优化改进

- 合并账号列表与详情中多账号错位额度窗口的本地用量聚合查询，将逐窗口串行往返改为按 `unnest` 批量执行，显著降低完整 `/api/admin/accounts` 响应耗时

# v3.67.29

## 优化改进

- `GET /api/admin/accounts` 新增可选参数 `includeUsage=false`，供仅需账号与分组目录的插件或管理调用方跳过额度与本地用量窗口聚合（不兼容按用量或最近使用时间排序）

## 问题修复

- 修复待投影队列在保留期批量删除积压期间，账号额度窗口跨界查询将无关及已删请求 ID 全量并入造成 `/api/admin/accounts` 耗时飙升的问题，并在单次只读快照内复用待投影状态检查
- 修复分析投影 Worker 在大量已删除待投影队列积压时按最老时间扫描存活请求导致每批退化为全队列扫描的问题，改为在有界最新窗口内优先挑选存活请求

# v3.67.28

## 问题修复

- 修复 SIWC `PreferNonSiwc` / `PreferNonSiwcUnlessOwner` 在启用账号排班时漏检班次约束，以及跨会话缓存提示误判 SIWC 为密文归属账号的问题
- 放宽分析统计「请求记录」表格延迟等临界列宽（避免内容向左溢出遮挡费用列），并为存储受限环境补齐 `localStorage` 异常保护
- 修复账号设备管理弹窗登出失败/未确认时误显示「暂无设备」、后台标签页刷新旋转长时间锁定以及刷新闪空图表等问题

# v3.67.27

## 新增功能

- OpenAI OAuth 账号支持按需查看已登录设备、单独下线设备与确认后下线全部设备，且无 Workspace ID 时仍可正常管理并区分查询失败与空列表
- 账号管理页支持持久化分组筛选状态，并在工具栏新增原地刷新操作

## 优化改进

- 并发 HTTP 历史请求支持复用有界 WebSocket 连接，并限制 HTTP Responses 流建立超时以降低长连接排队与卡顿
- 分析统计「请求记录」表格将时间列前置为首列、优化列宽与截断悬浮提示，并支持刷新同步更新顶部汇总与大小写不敏感筛选
- 请求错误提示补充 API Key 准入并发限制说明，模型目录在 ETag 变更时自动刷新，Desktop 客户端重复头部时准确识别版本，OAuth Responses 请求头顺序与 Codex Core 对齐

## 问题修复

- 修复 SIWC 多轮推理切号时误排除目标账号的问题，并在混合账号池收到不兼容参数时自动避开 SIWC 账号
- 修复周额度自动休眠账号缺少后台额度复核导致无法及时触发提前恢复的问题
- 修复 paused 账号保留 429 与额度重置提示、并发 usage 刷新覆盖配额上限、套餐变更后额度访问恢复以及空闲账号长周期窗口提前重置探测问题
- 修复自动续接被上游拒绝时未以完整输入重试、请求取消或异常断开时的准入名额/Redis 租约/会话结算与插件调用泄漏、重试退避约束丢失，以及闲置插件 WebSocket 断连检测和大请求支持问题
- 修复分析统计延迟汇总分位数计算、汇总桶与原始时间区间重叠、客户端与上游状态筛选混用，以及用量导入缺失 token 汇总与窗口键合并精度问题
- 修复调度缓存偏好与会话迁移检查耦合、分组权限丢失时首选会话未重新绑定、备份清理将不存在的 S3 键视为失败，以及部署初始化密码校验与配置发布安全性问题

# v3.67.26

修复复用 WebSocket 连接（`ws_reused`）场景下被动 `turnStateCheck` 持续误报 `rotated` 导致单会话连续换票计数暴涨与告警误触发的问题。

- **被动换票观测修正**（`provider-openai`）：
  - 在 `execution.rs` 的 `finalize_turn_state_observation` 中识别连接池复用（`websocket_pool_decision.is_reuse()`）：当请求复用既有 WebSocket 连接时，本轮不会执行新的 101 握手、也不会把下游请求头 `x-codex-turn-state` 发送给上游；被动观测直接返回 `status: "skipped", reason: "reused_websocket_connection"`，避免 `http_sse -> websocket` 下游持续携带历史旧票据与流尾 `response.metadata` 票据比对时每轮重复累加 `sessionStreak` 与 `rotated` 占比。
  - 完整保留 `x-codex-turn-state` 归属记录、透传转发、账号切换隔离、HTTP SSE 被动轮换观测，以及新建 WebSocket 握手（`ws_new` / `ws_connected_fast`）的真实换票检测能力。
  - 在 `tests/provider/contract/turn_state.rs` 补充 `passive_rotation_skips_reused_websocket_connections_while_keeping_fresh_handshake_detection` 契约回归测试，覆盖新建 WS 握手检出 `rotated` 与后续池复用轮次（含 `response.metadata` 回传）稳定返回 `skipped (reused_websocket_connection)`。

# v3.67.25

完善非官方 Codex 客户端在 Codex OAuth 上的请求兼容性与会话/缓存卫生，并系统性根治 OpenAI SIWC（Sign in with ChatGPT）账号在多模态、非白名单输入项/托管工具、跨账号密文历史及能力拒绝场景下的 400 错误与无故障转移问题。

- **非 Codex 客户端 OAuth 兼容与会话卫生**（`provider-openai`）：
  - Codex OAuth 出站强制 `store: false`（覆盖客户端显式 `store: true`/`null`，保持 Responses API Key 持久化语义不变），同步将 Codex OAuth 纳入 `WebSocketRequirement::WithoutStorage`。
  - 支持省略 `type` 的简写输入项归一化（`{"role":"system"}` 转 `"developer"`，清理未引用 `item_*` ID）；扁平化 Chat 风格嵌套 `tools` / `tool_choice`，迁移顶层扁平 `reasoning_effort`；出站清理 Codex OAuth 不支持的 `truncation`、`stop_sequences`、`stop`、`prompt_cache_options`、`max_tool_calls`、`top_logprobs`、`logprobs`、`conversation`、`background` 及 `service_tier: auto/scale`（完整保留 `default`/`priority`/`flex`/`ultrafast` 与 `FastMode::Disabled` 路由提示）。
  - OAuth `/v1/responses` 请求开启 `reasoning` 时自动补齐 `include: ["reasoning.encrypted_content"]`，并清理多轮回放中未引用的无密文 `reasoning` 项；仅为旧版 `gpt-5*-codex*` / `codex-mini*`（非 Responses Lite）补齐最小非空 `instructions` 兜底，保持 GPT-6.x 与 Responses Lite 原样透传。
  - 从 `x-session-id` / `x-conversation-id` 与无状态前导 `system`/`developer` 指令派生稳定的本地会话锚点以提升 WebSocket 连接池复用与提示词缓存稳定性，同时在 Codex OAuth 出站请求头中剥离 `x-session-id` 与 `x-conversation-id` 避免泄露至上游（保留 API Key / Messages / Live 透传）。
- **SIWC 能力门控、出站清洗与故障转移**（`provider-openai`）：
  - 在选号前执行 OpenAI SIWC 精确白名单门控（覆盖 `input_audio` 与非文本/图片/文件模态、非白名单输入项如 `agent_message`/`local_shell_call`/`ghost_snapshot`/`image_generation_call` 等，以及 `image_generation`/`local_shell`/`shell`/`apply_patch`/`mcp`/`code_interpreter`/`file_search`/`computer*` 等 SIWC 不支持的托管工具），混合账号池自动路由至 OAuth 账号，纯 SIWC 池发送前拒绝。
  - 针对携带密文 `reasoning` 或 `compaction`（`cmp_*`）的历史引入 `SiwcEligibility::PreferNonSiwcUnlessOwner`，仅允许已确权归属的原 SIWC 账号继续承接，阻断 OAuth 密文误入 SIWC 并保留纯 SIWC 池兜底能力；同时在 SIWC HTTP SSE 与 WebSocket 路径补齐下游正文清洗、`prompt_cache_breakpoint` 与跨账号切换密文清理。
  - 新增 `CodexFailureCategory::SubscriptionSharingUnsupported`（匹配 `subscription_sharing_unsupported_capability` 错误码与官方文案）并标记为 `replay_is_safe` 且不触发账号/模型冷却，使 `gateway-core` 通过 `ExcludeAccount` 无缝切至 OAuth；同步允许 SIWC 全量重放的 `invalid_encrypted_content` 切号容错、补齐 `subscription_sharing_usage_limit_exceeded` 文案兜底，并在 `Smart` 调度下将无额度观测的 SIWC 估值设为 `0` 避免压过健康 OAuth 账号。

# v3.67.24

完整恢复 OpenAI SIWC（Sign in with ChatGPT）端到端支持，并完善账号列表的认证类型筛选与 SIWC 徽章展示；同时完整保留全部本地定制特性（`0061`–`0063` 迁移、账号级绑定客户端画像、周额度自动休眠与提前恢复、H2/TLS 隔离、被动 `turn_state` 轮换观测与已验签 `turn_state` 锁号、`video_read` 等）。

- **完整恢复 OpenAI SIWC 支持**（`backend/migrations/0064_restore_openai_siwc.sql`、`provider-openai`、`gateway-core`、`gateway-store`、`gateway-admin`、`gateway-api`、`frontend`）：
  - 新增 `0064_restore_openai_siwc.sql` 恢复 `provider_accounts_credentials_ck` 对 `'siwc'` 凭据载荷的支持（保持冻结迁移 `0001`–`0063` 及 `0059_retire_openai_siwc.sql` 原样不动，校验和 `.frozen-sha256` 64/64 通过）。
  - 恢复 SIWC 动态客户端注册（DCR + `agentName`）、JWKS 预拉与 RS256 ID Token 验签、`chatgpt.tokens.use.direct` 作用域门控、定时刷新及目录/推理 401 即时刷新唤醒、CPR 导出/导入与同实例重导入 `installation_id`/`transport` 保留。
  - 恢复 SIWC HTTP/SSE 与 WebSocket（`WithoutStorage`）双传输及 `max_output_tokens` 输出截断续接，严格仅携带最小 `Bearer` + `Accept` 请求头，与 Codex OAuth 画像头、Cookie 池、`client_profile_json`、FedRAMP 路由及被动 `turn_state` 观测完全隔离。
  - 恢复 `subscription_sharing_usage_limit_exceeded` 单模型配额冷却与 `ModelQuotaProbe` 后台/手动连接测试恢复探针（含 Redis Lua 原子探针代际管理）。
- **账号管理与 UI 体验优化**（`gateway-api`、`gateway-admin`、`gateway-store`、`frontend`）：
  - `GET /api/admin/accounts` 与账号列表工具栏新增可选 `authenticationKind` 筛选参数（支持 `oauth` / `siwc` / `api_key`，缺省返回全部账号，100% 向后兼容）。
  - SIWC 套餐徽章统一显示为 `SIWC`（独立绿色样式，不再显示 `Agent`），并在账号配额面板补全 SIWC 徽章展示与多语言文案（`en` / `zh-Hans` / `zh-Hant`）。
- **升级须知**：
  - 此前经由迁移 `0059` 归档至 `retired_openai_siwc_accounts` 的旧 SIWC 账号不会自动迁回，升级后需重新走 SIWC 授权（或按需手动处理归档数据）。
  - 会话状态中的 `reasoning_effort_override` 已恢复为兼容非字符串值的 JSON `Value`；若回退至不含 SIWC 的旧版本，短时活跃会话状态可能无法反序列化，新建会话不受影响。

# v3.67.23

同步上游 `zyycn/codex-proxy-rs` 26 项零迁移 P0/P1 核心修复与性能优化（覆盖反封控/OAuth 协议对齐、跨账号会话隔离与 WebSocket 续接、流式入站安全与隐私改写、调度/额度统计及诊断减负），完整保留本地数据库迁移（`0061`–`0063`）、账号级绑定客户端画像、被动 `turn_state` 轮换观测与已验签 `turn_state` 锁号等全部定制能力。

- **反封控、OAuth 与账号请求对齐**（`provider-openai`）：
  - PKCE `authorization_code` 换取剥离 Codex 画像头，统一 3 态 `RefreshReason`（`forced`/`proactive_expiry`/`unauthorized_recovery` 并比对 JWT `exp`），保留本地 `400/401 invalid_grant` 分类、401 门控与账号级绑定画像刷新（`be3360b20`）。
  - 账号级接口（`usage`/`reset_credits`/`profile_statistics`/`subscription`）对齐 Codex Desktop/CLI 请求头并全部接入本地 `client_profile_json`（`resolve_account_request_profile`），保留本地 `infra_cookies` 合并/捕获；支持 PAT/API Key FedRAMP 路由并修复 ChatGPT Auth0 CDN 头像请求头泄露，同步适配本地 `video_read/bridge.rs`（`c75506c99`、`0d24ccdb6`）。
- **会话隔离、跨号续接与调度修复**（`provider-openai`、`gateway-api`、`gateway-admin`）：
  - 跨号切换时按 `(client_key, provider_account_id, installation_id)` 隔离 Responses/Search/Images/`/v1/files`/Video MCP 与 `memory_consolidation:<uuid>` 缓存键，并将 `session-id`/`thread-id`/`x-codex-window-id` 干净重映射替代剥离，同时剥离跨号未引用加密 `reasoning`（`OutboundInputEdits`）保障换号后 WebSocket 续接；完整保留本地 `AccountAffinity::Relaxed`、UUIDv7 偏移、`ws_request_header_oai_client_session` 隔离及 `turn_state_verified_owner` 锁号（`15b22b28d` 选择性移植、`9a7821237`）。
  - 严格会话子请求支持等待 `quota_paused` 父账号恢复或迁移，保留本地 401 切号防线；本地限额错误回报 `resets_at`/`resets_in_seconds` 并保留 WS `upstream_account_auth_failed` 401 脱敏；自动消耗重置卡后重试额度刷新，无需引入上游 `0064` 迁移（`0e4f766da`、`56110ea51`、`81ff5a540`）。
  - 修复周额度自动休眠（`weekly_quota_exhausted`）在 OpenAI 全局提前重置周额度后仍死等原 `auto_resume_at` 的问题：巡检周期会检查休眠账号缓存的 `provider_quota_json`，一旦周窗口已恢复（`used_percent < 100%` 且未触及限额），即刻提前解禁并记录 `ProviderAccountWeeklyQuotaAutoResume` 审计事件。
- **安全、隐私、传输与性能优化**（`gateway-protocol`、`gateway-core`、`gateway-api`、`gateway-store`、`provider-openai`、`provider-xai`、`frontend`）：
  - `/v1/responses` 入站流式并行哈希并在读取上传前拒绝不支持/重复/堆叠 `Content-Encoding`；实时隐私规则免全量克隆适配大多模态请求；跳过大请求体 SHA-256 诊断指纹采集（保留本地被动 `turn_state` 轮换观测）并优化大字符串序列化扩容（`93dea1f87`、`6279ee832`、`cb89e2e7d`、`43fbb5a70`、`057cb74bd`、`e3fa37a7d`）。
  - 修复 sqlx 0.9.1 PostgreSQL rustls TLS 会话复用、WebSocket 分片上传让出调度与握手进行中延迟 HTTP 回退、复用 WS 校验结果及按需克隆事件、保留视频工具 MCP `tool.meta`、取消的 4xx 不计入调用方错误、额度窗口按 `completed_at` 归集、请求记录展示上游 `cyber_policy` 警告及 `icanhazip` 双栈出口 IP 检测（`1b5280d1d`、`e574f4a00`、`9bc0b21d9`、`38af80c04`、`5042abacc`、`d46a42970`、`9cb444735`、`48e2e4583`、`ca6d568ea`、`27463ef54`、`63955e6d0`、`b8f8fac51`）。

# v3.67.22

修复 `Smart` 策略下临时溢出（`TemporaryOverflow`）续轮忽略已验签 `turn_state_verified_owner` 导致多账号反复横跳与缓存清零的问题。

- `provider-openai`：`scheduling.rs` 新增 `SelectionReason::TurnStateOwner` 与 `turn_state_preferred` 优先锁定逻辑，当溢出续轮携带已验签的 `x-codex-turn-state` 且归属账号健康可用（未排除、在班次与作用域内、非子绑定）时直接锁回该归属账号，阻断二次溢出并保留出站 `x-codex-turn-state`/`session-id`/`thread-id` 与被动轮换监控，同时保持原根绑定不被覆盖且不污染 401 会话锁与根遥测；同步跳过 200ms `scheduling_projection` 缓存避免隐藏刚恢复归属号。
- `tests`：在 `session_binding.rs` 补充溢出 `turn_state` 锁号、401 根锁隔离、`Strict`/`Preferred` 并发满载回退、子绑定隔离、下班保留一致性及投影缓存绕过等 7 组回归测试。

# v3.67.21

修复 `v3.67.20` CI 阻断并正式发布按 `(Client Key, 账号 installation_id)` 隔离 `ws_request_header_oai_client_session` 及 `ws_request_header_*` 会话标识的完整改动。

- `provider-openai`：修正 `transport/correlation.rs` 与 `tests/provider/contract/correlation.rs` 的 `rustfmt` 格式检查。
- `frontend`：将 `packageManager` 与 `pnpm-lock.yaml` 中的 `pnpm` 从 `12.6.0` 升级至 `12.30.1`，修复 `pnpm audit` 阻断的严重漏洞 `GHSA-jg5c-8mvg-5wph`（`>=12.0.0 <12.10.0`）。
- 若从 `v3.67.19` 升级，同步包含 `v3.67.20` 的 `ws_request_header_oai_client_session` 及 `ws_request_header_*` 跨账号/跨 Key 隔离修复。

# v3.67.20

按 `(Client Key, 账号 installation_id)` 隔离出站 `ws_request_header_oai_client_session` 及 `ws_request_header_*` 会话标识，杜绝多账号并发新会话共享客户端会话指纹。

- `provider-openai`：`transport/correlation.rs` 新增 `scoped_client_session` 与 `map_correlation_fields`，覆盖顶层正文、`client_metadata` 以及 `turnMetadata`/`turn_metadata`/`x-codex-turn-metadata`（含请求头副本）；对 JSON 对象形式的 `ws_request_header_oai_client_session` 确定性重写 `client_session_id` 并按同作用域偏移回退 `client_session_start_ts`（保持同号因果时序、阻断跨号与跨 Key 关联），对不透明字符串按 `scoped_id` 确定性映射；同时补齐 `ws_request_header_session-id`/`thread-id`/`x-codex-window-id`/`x-codex-parent-thread-id`/`x-client-request-id` 的作用域隔离。
- 跨号切换时既有剥离策略及 `input` 内业务工具结果元数据保持不变；补充并更新 `account_isolation`、`correlation` 与 `affinity` 合同测试。

# v3.67.19

`turnStateCheck` 新增独立单会话连续 `rotated` 计数 `sessionStreak` 并经 `observer.observe` `call.payload` 双向兼容透传，用于在保持账号级防误报语义的前提下捕获单会话持续换票异常。

- `provider-openai`：在 `AccountRotationWindow` 内按传输隔离维护有界 `streaks`（10 分钟窗口、上限 16 个会话、淘汰最旧项）；`unchanged` 保持账号级 `events.clear()` 不动且仅清除当前 `session_hash` 的 streak；`rotated` 保持 `incoming_hash` 去重与 `suspected` 原判定不变。
- `provider-openai` / `gateway-plugin/runtime`：`turnStateCheck` JSON 新增整数 `sessionStreak`；`observer.observe` 在 `rotated` 载荷中透传 `sessionStreak`（缺失默认 `0`），兼容旧宿主与旧插件。
- 搭配 `model-quality-test v0.18.9` 使用（WebSocket `sessionStreak >= 5` 提前触发复核及 `zstd`/`gzip` 压缩指纹对齐）。

# v3.67.18

隔离插件 `host.http.account` 出站连接池与 TLS 1.3 会话票据缓存，彻底阻断不同账号在共享代理或直连下复用同一 HTTP/2 连接与 TLS Session Ticket。

- `gateway-plugin/runtime`：`HttpCallbacks::account` 构造账号级 `scope`（`account:{id}` 或超长/含控制字符时的确定性 `account-sha256:<hex>`，不含敏感信息），改调 `HttpClient::open_scoped`；`proxy` 与 `dispatch` 保持无 scope。
- `gateway-host`：`HttpClient` 持有共享 `roots`，对带 `scope` 的 `ClientKey` 单独构造独立 `rustls::ClientConfig` 与 `Resumption::in_memory_sessions(32)`，并同时用于 HTTPS 代理隧道与源站 TLS，杜绝 `ClientConfig::clone` 跨账号共享 `resumption` 缓存；无 scope 路径维持原有默认行为不变。
- 配合 `model-quality-test v0.18.8` 补全 Round 2 `__cf_bm`/`_cfuvid` 并清理探活请求体特征。

# v3.67.17

`observer.observe` `RequestCompleted` 在 `turnStateCheck.status == "rotated"` 时通过既有 `call.payload` 附带极小安全白名单摘要（`status`/`transport`/`distinctSessions`/`distinctTokens`/`suspected`），不改 `RequestCompleted` 元数据结构（兼容旧插件与旧宿主 `deny_unknown_fields`）。

- `gateway-core`：`RequestObservation` 透传 `provider_metadata_json`（Core 保持不解析 Provider 私有字段）。
- `gateway-plugin/runtime`：仅对 `http_sse`/`websocket` 的 `rotated` 终态写入 `call.payload`，不转发 `rateLimitHeaders`/`requestSummary` 等敏感或大字段；其余请求保持空载荷。
- 搭配 `model-quality-test v0.18.7` 使用：`http_sse` 1 次完整基线 `rotated`（冷却 15m）或 `websocket` `distinctSessions >= 10`（冷却 30m）自动提前触发 1 次主动探针复核。

# v3.67.16

修复 `v3.67.15` 架构检查失败：移除生产 `src/` 中的两处内联 `#[cfg(test)]` 模块（`gateway-plugin/runtime/src/callback/accounts.rs` 与 `provider-openai/src/provider/turn_state.rs`），并将被动轮换去重、`omitted` 保留窗口及 400 失败不擦除基线用例迁入外部合同测试。

# v3.67.15

合并插件独占空闲账号租约与 OpenAI `x-codex-turn-state` 被动轮换观测（默认开启、纯观测、零额外请求、零明文存储）。

## 新功能与改进

- **插件独占空闲租约**（`gateway-core`、`gateway-store`、`gateway-admin`、`gateway-plugin/runtime`、`gateway`）：
  - 新增 `try_acquire_exclusive` 原子抢占空闲账号独占租约，为插件 `host.http.account` 请求隔离并发调度（`b7a19b34f`）。
- **被动 `x-codex-turn-state` 轮换观测**（`provider-openai`）：
  - 默认开启只读观测，仅写入请求自身的 `provider_metadata.turnStateCheck`（不刷 `ops_events`、不自动停用、不影响选号、仅存 SHA-256 摘要，不落原始票据/`session-id`/`Cookie` 明文）。
  - 请求侧在 `scope_request_to_account()` 清空 `client_session_id` 前快照会话哈希，并在 `prepare_http_request` 后校验实际出站的唯一票据与 `__oailb`/`__cflb` 路由 Cookie；排除非 OAuth、诊断、预热、`compact`、`guardian`、`subagent`、`responses_lite`、`memgen_request`、切号、`account_scope == Different`、多票冲突、模型/`service_tier`/出口/传输切换与超时基线（票龄上限 15 分钟）。
  - 仅在 `cold_response_stream` 两个完整终态出口（HTTP 200 且非 `response.incomplete`、无终态失败）记录基线并更新有界滑动窗口（4096 账号 / 30 分钟 / 并发按旧票去重 / `HttpSse` 需跨 ≥ 2 个不同会话标 `suspected: true`；`WebSocket` 独立计数不置 `suspected`）。

# v3.67.14

修复 `v3.67.13` CI `clippy::large_enum_variant` 阻断，并补齐 `gateway-plugin/runtime` 账号保存路径的 `client_profile` 字段。

## 修复

- 将 `PreparedPluginAccountSave::Create` 与 `Replace::facts` 均改为 `Box<...>`，消除 `clippy::large_enum_variant`（`gateway-admin`、`gateway-plugin/runtime`）。
- 补齐 `gateway-plugin/runtime` 回调与测试夹具中的 `client_profile: None`。

## 升级须知

- 若从 `v3.67.11` 直接升级，仍包含 `0063_account_client_profile.sql` 可空列迁移与新建 OpenAI OAuth 账号自动快照锁定当前全局客户端画像行为。

# v3.67.13

新建 OpenAI OAuth 账号时自动快照锁定当前全局客户端画像，避免后续切换全局设置或跨 Key 混打导致老号指纹漂移；存量账号、重导与重授权已有账号均保持不变。

## 新功能与改进

- **新建账号自动绑定画像**（`provider-openai`、`gateway-admin`、`gateway-store`）：
  - `prepare_import` 与 OAuth 首次授权 `complete_authorization`（仅新建且为 OpenAI OAuth 账号）自动读取当前全局请求画像（缺省时为 `ClientProfileSelection::default()`）并固化写入 `provider_accounts.client_profile_json`。
  - 全局画像为 `passthrough`、不兼容或暂不可用时，记录日志并保持 `NULL`，不阻断正常建号。
  - `INSERT ... ON CONFLICT DO UPDATE` 不更新 `client_profile_json`，并发重导/重授权已有账号不会覆盖已有绑定画像（包括存量 `NULL` 或已自定义画像）。
- **测试覆盖**：补充 `gateway-store` 真实 PG 18 首次导入写入与重导拒绝覆盖断言，以及 `provider-openai` `reimport_stale_token_guard` 新号自动快照与已有账号跳过覆盖断言。

## 升级须知

- 若从 `v3.67.11` 直接升级，将包含 `0063_account_client_profile.sql` 可空列迁移；存量账号保持 `NULL`（行为不变），仅升级后新建的 OpenAI OAuth 账号自动快照当前全局画像。

# v3.67.12

新增账号级绑定客户端画像（`provider_accounts.client_profile_json`，默认 `NULL`），支持固定单个 OpenAI OAuth 账号的客户端指纹（UA、平台、版本），避免跨 Key 或全局画像变更导致同号指纹翻跳。

## 新功能与修复

- **数据库迁移 `0063_account_client_profile.sql`**：为 `provider_accounts` 新增可空 `client_profile_json jsonb` 列（约束仅允许 `NULL` 或 ≤ 64 KiB 的 JSON object）；同身份重导与刷新保留已有绑定画像。
- **管理端与校验契约**（`gateway-admin`、`gateway-api`、`gateway-store`、`provider-openai`）：
  - `POST /api/admin/accounts/batch-update` 支持可选 `clientProfile`（省略保持不变、`null` 清空、object 设置）；账号视图仅在非空时返回 `clientProfile`。
  - 新增 `ProviderAdmin::validate_account_client_profile(authentication_kind, profile)` 门禁（默认 `Unsupported`），仅 OpenAI OAuth 账号允许绑定；拒绝 `passthrough`、`inherit`、`installationSeed`、非 OAuth `api_key` 账号、未支持 Provider（`xai` / `antigravity`）及超过 64 KiB 的配置。
- **运行时全链路生效与故障隔离**（`provider-openai`）：
  - 数据面 `client_for_request`：绑定画像覆盖 Key/全局 UA、平台与版本，同时保留 Key 的 `installationSeed` 与运行时 `residency` / `account_routing_override`；单账号画像异常返回 `NoEligibleAccount`（允许换号、不记为 Provider 级故障）。
  - 后台链路全覆盖：额度同步、预热、重置卡、模型目录、账号资料、OAuth 刷新及重授权（`start_pending` / `exchange_pending`）；新增 `CodexCredentialCatalogError::AccountProfile` 纳入单账号退避，避免单号畸形画像拖垮整轮目录刷新。
- **测试覆盖**：补齐真实 PostgreSQL 18 集成测试（`CHECK` 约束、64 KiB 上限、重导保留、清空）、`gateway-admin` 混批与能力门禁测试、`gateway-api` wire 测试以及 `provider-openai` 画像解析/覆盖/目录隔离回归测试。

## 升级须知

- 本版本包含新增可空列迁移 `0063_account_client_profile.sql`；未配置 `clientProfile` 的存量账号行为完全不变。

# v3.67.11

汇总 `405a919ed`（降低空闲轮询、单号版本冲突不拖垮整轮、代理 Cookie 隔离键细化与 401 清 Cookie）与 OAuth 刷新链路加固（`unauthorized_recovery` 触发源日志、即时刷新防截断丢 RT、畸形 `id_token` 不丢新 RT、`401 + invalid_grant` 停止 2h 空转、定时刷新同代理出口错峰及非数据面 401 退避门控与幂等性）。

## 问题修复与改进

- **OAuth 即时刷新防丢 RT 与错误分类加固**（`provider-openai`）：
  - `IMMEDIATE_OAUTH_REFRESH_TIMEOUT` 由 `65s` 放宽至 `180s`，避免 `/oauth/token`（上限 `60s`）已返回新 RT 后被外层超时截断丢失写库
  - 移除 `parse_token_pair` 中畸形 `id_token` 的硬拒单，改记 `warn` 并置 `id_token = None` 回退旧值，确保新 AT/RT 必先进入 `record_oauth_recovery` 再落盘
  - `classify_refresh_failure` 将 `(400 | 401) + invalid_grant` 判为 `InvalidGrant` 立即停刷；保留 PR #915（`bccae7155`）对其他未知 code `401` 的 2h 有界恢复及 `error_description` 脱敏契约
- **定时刷新同代理出口错峰与 `unauthorized_recovery` 区分**：
  - `refresh_due_until` 按代理出口分桶串行并间隔 `1s`（跨出口并发，取消仅停新项与 sleep，已发交换继续写回）
  - 已过期账号重试发送 `RefreshReason::UnauthorizedRecovery` 并独立记录 `CodexOAuthRecoveryOperation::UnauthorizedRecovery`；在途去重守卫改为 `trigger_source.is_none()`
- **`unauthorized_recovery` 全链路触发源可观测性**：
  - 5 条即时唤醒路径统一传递 `trigger_source`（`model_request`、`quota_poll`、`quota_read`、`catalog_refresh`、`plugin_report`，直接调用为 `unknown`），并在 `ops_events.message` 末尾追加 `[trigger_source=...]`；失败/退避日志补充 `upstream_code`，`/codex/models` 401 补充有界 ASCII `upstream_code` 日志
- **非数据面 401 退避门控与 `expire_access_token` 幂等性**（`provider-openai`、`gateway-store`）：
  - `quota/service.rs` 三处 401（`report_auth_rejection`、后台 `wham/usage` 轮询、按需读取）在调用 `expire_access_token` 前前置 `next_refresh_at` 退避判定，消除退避期误写库、虚增 `summary.revoked` 与矛盾日志
  - `expire_access_token` SQL 增加 `(access_token_expires_at is null or access_token_expires_at > $3)`；`quota` 与 `catalog` 在 `Ok(false)` 分支重读校验同版本/已过期/无退避以保留合法唤醒通道
  - `catalog` `handle_unauthorized` 退避/状态跳过补充 `tracing::info!`
- **包含已提交的 `405a919ed`**：
  - `CATALOG_REFRESH_AFTER` 由 `1h` 调整为 `6h`，跨出口起始间隔 `REFRESH_SPACING` 由 `10ms` 调整为 `500ms`；`quota_paused` 账号已知触限窗口 `reset_at` 时等待 `reset_at + QUOTA_RESET_GRACE` 后再复核
  - 目录刷新遇到单账号 `RevisionConflict` 时跳过并登记退避，整轮完成后自动补扫
  - 新增 `proxy_cookie_egress_key`（按完整代理 URL SHA-256 隔离 Cookie 桶），`CredentialExpired` 写入成功后清理内存 `infra_cookies`

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。

# v3.67.10

补齐共享代理同 IP 全局避让与后台出口错峰、消除目录同轮 401 `ConcurrentUpdate` 误报、升级 `CLI_RELEASE` 至 `0.179.0`（保留 `client_metadata["originator"]` 既有按存在同步契约）、新增按 `(account_id, egress_key)` 隔离的内存基础设施 Cookie 池与持久化 Cookie 防抖，同时包含本地已合入的 HTTP/SSE 流空闲超时修复（`e6bfb5899`）。

## 问题修复与改进

- **同 IP 全局避让补齐**（`provider-openai`）：将 `guard_new_session_burst` 置于 `spread_selected_egress` 之前避免反踩回繁忙共享代理；将 `TemporaryOverflow` 纳入 `spread_selected_egress` 并排除原溢出主账号防反跳；当同权候选均在 60s 活跃/近期窗口内且原出口存在并发在途碰撞时，优先退让至仅近期活跃（无并发碰撞）的同权出口，仍无替代则保持软回退不拒单
- **后台目录与额度出口错峰及会话一致性**：`catalog` 刷新按出站代理出口分桶串行并间隔 `1s`（跨出口保持 32 并发与 10ms 起始节流）；`wham/usage` 按出口轮转交错排列并维持跨周期 `1s` 间隔（取消安全）；两处均最小透传账号已存白名单 Cookie 与 `installation_id` 上下文（不改变 `wham/usage` 禁发 `x-codex-installation-id` 契约）
- **消除同轮 401 `ConcurrentUpdate` 误报**：`refresh_catalogs()` 自身 401 唤醒的终态/刷新失效仍立即驱逐目标账号，仅在未夹杂外部失效时允许未受影响账号继续合并与退避，外部并发失效保护不变
- **`CLI_RELEASE` 升至 `0.179.0`**：仅更新 `CLI_RELEASE`（`2026-12-17T23:07:06.769Z`），Desktop 基线保持不变；`client_metadata["originator"]` 保持既有 `apply_response_identity` 契约（非 passthrough 且仅在客户端已带字符串时覆盖同步，不改变缺省/非字符串/`passthrough` 边界）
- **按 `(account_id, egress_key)` 隔离的有界内存基础设施 Cookie 池**：纯内存 LRU（4096 桶 × 16 条，默认 30m / 上限 24h），不落 PostgreSQL、不递增 `credential_revision`；白名单限定 `__oailb`/`__cflb`/`__cfruid`/`__cfseq`/`__cfwaitingroom`/`cf_ob_info`/`cf_use_ob`/`cf_chl_*`（仅限官方 `https`/`wss` `chatgpt.com`/`openai.com` 域）；覆盖 HTTP/JSON/SSE/WS（含非 401/非 CF 错误与被拒 WS 升级）及后台 `codex/models`/`wham/usage`，`GuardianRouting` 保持最高优先级；Cloudflare 挑战/路径封锁、换代理、禁用/删除时立即清理
- **持久化 Cookie 写放大防抖**：`capture_response_cookies` 与 `apply_cookie_recovery` 落库前按无序元组比对完整字段，无实质变更跳过持久化（保留合法 `expires_at` TTL 续期）
- **包含已合入的 `e6bfb5899`**：persistent 模式下 HTTP/SSE 流遵循配置的空闲超时时间

## 升级须知

- 本版本无新增数据库迁移，无需额外配置变更。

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
