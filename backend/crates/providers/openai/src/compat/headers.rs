//! 已识别的非 Codex 环境信息过滤；官方身份和会话规则由 transport 自身维护

use gateway_protocol::http::is_downstream_environment_request_header;

/// 调用方须传入 HeaderName 规范化后的小写名称
///
/// 此处的“官方”仅指 Codex Core/Desktop 发往 Codex 上游的请求协议，
/// 不包括整个 OpenAI SDK 生态
/// 名单中的字段可能是合法 HTTP 字段，
/// 过滤表示网关不继承下游环境，不代表官方服务端必然拒绝该字段
/// 按已知来源命名空间覆盖扩展；其他未知业务头不因源码中未出现而被过滤
pub(crate) fn is_non_codex_request_header(name: &str) -> bool {
    is_downstream_environment_request_header(name)
        // Codex 会话别名已提取到 canonical 上下文，不能原样透传出站或跨账号泄漏
        || matches!(name, "session_id" | "conversation_id" | "conversation-id")
}

/// 仅用于本机选号亲和与连接池锚点的非官方会话头：必须在 `credential/affinity.rs`
/// 读取后再于 Codex OAuth 出站请求头阶段剥离，避免泄漏到 `chatgpt.com`
pub(crate) fn is_codex_oauth_outbound_stripped_header(name: &str) -> bool {
    matches!(name, "x-session-id" | "x-conversation-id")
}
