# v3.66.2

## 上游同步与问题修复

- 同步上游 `zyycn/codex-proxy-rs` 至最新主线（`f84d0944f`，含 `v3.66.1-rc.1` 全部修复）：
  - 视频 MCP 握手与协议版本协商对齐 Codex rmcp SDK，工具发现按租约读取上游 `serverInfo` 与工具定义并保留扩展字段与原始响应
  - OpenAI 明确返回刷新令牌已过期、已使用或已撤销（含 HTTP 401）时停止后台反复续期，其余 401 保留有界恢复退避
  - 修复指定客户端身份后，Responses 请求中的 `client_metadata.originator` 仍沿用原值的问题
  - 在账号亲和的优先和严格模式下，Responses 和 Chat Completions 缺少 Codex 会话标识时，依次参考 `X-Session-ID` 和 `X-Conversation-ID` 选择账号

## Fork 保留功能与加固

- **OpenAI OAuth 防 401 加固**：
  - 保留刷新并发 CAS 抢救、未轮换时保留原 `refresh_token`，以及基于上游身份的重导入陈旧令牌保护
  - 采纳上游 `status != 401` 停用判定保护与管理 API `40001` 失效凭据错误契约
- **原生 OpenAI Responses `video_read` 与 `/v1/files` 支持**（与上游 `/v1/openai/backend-api/*` 共存无冲突）：
  - 提供标准 `/v1/files` 与 `/v1/files/{file_id}` 接口，兼容 OAuth 暂存与 API Key 原生透传
  - 支持 `server` 透明桥接模式与 `client` 原生透传模式
- **Fork 发行与自更新目标**：GitHub Actions Release 镜像、Host 默认更新仓库、`deploy/compose.yaml` 与 `deploy/install.sh` 保持指向 `xunzhimeng/codex-proxy-rs`

## 升级须知

- 通过管理 API 手动刷新或仅用刷新令牌导入 OpenAI 账号时，若上游以 `401` 明确告知刷新令牌失效，错误码从 `50201` 改为 `40001`，请重新授权该账号
