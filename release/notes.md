# v3.66.5

## 上游鉴权错误投影与 401 会话保护加固

- **上游账号 401 统一投影为 `502 upstream_account_auth_failed`**：
  - Responses、Chat、Messages、Video、Live 与 Files 链路遇到上游账号级 HTTP 401 时不再透传原始上游 401 响应，统一返回 `502 upstream_account_auth_failed`，避免与网关 Client API Key 401 混淆；客户端 API Key 401 与管理端连接探测原始诊断保持不变。
- **401 会话防切号保护与即时 OAuth 刷新唤醒**：
  - 引入单调代次与凭据 `revision` 校验，彻底修复并发旧请求迟到成功误清较新 401 标记以及旧令牌迟到 401 误锁会话的竞态；严格亲和 Images 借号与子线程跟随均受 401 保护约束，且借号 401 不污染根会话；补齐 Live / Messages / `video_read` bridge / 插件适配器的成功清理。
  - 可刷新 OAuth 账号首次触发 401（含无过期时间的 RT 账号）时，显式释放刷新租约后立即非阻塞唤醒单账号 OAuth 刷新；刷新窗口内同会话重试返回 `503 session_account_auth_refreshing`（附退避对齐的 `Retry-After`），不可恢复或停用后返回终态 `400 session_account_auth_failed`。
  - 收敛 HTTP 403 自由文本误判（不再因权限描述中出现 `"unauthorized"` 误标凭据过期），并将非 401 凭据分类与真实 HTTP 401 隔离策略解耦。
- **关联标识、票据归属与凭据持久化加固**：
  - 过滤出站 `conversation_id`/`conversation-id` 原始头，补齐 Responses 正文 `context.session_id`/`context.thread_id` 按 `(Client Key, 账号安装身份)` 隔离映射，并补齐 `video_read` 桥接对 `x-codex-turn-state` 归属的记录。
  - 管理端恢复可刷新 OAuth 账号时保留即时可刷新过期时间；宽容解析数字/字符串 `expires_in`；同身份重复导入在 `ON CONFLICT DO UPDATE` 增加 `expected_credential_revision` CAS，防止覆盖后台并发轮换的新凭据。

## 升级须知

- 本版本无数据库迁移，支持平滑升级；建议同步升级 `sub2api` 至 `v2.30.3` 以完整对齐上游会话/鉴权隔离错误码。
