//! Codex 上游客户端的模块门面

mod backend;
mod catalog;
mod encoding;
mod files;
mod json;
mod live;
mod messages;
mod projection;
mod stream;
mod video;

pub use backend::{
    CodexAccountSelectionTelemetry, CodexBackendClient, CodexBackendSseStream,
    CodexBackendStreamingResponse, CodexBackendTransport, CodexClientError, CodexClientResult,
    CodexClientVisibleUpstreamResponse, CodexRateLimitUpdates, CodexRequestContext,
    CodexResponseMetadataUpdates, CodexTransportDecision, CodexTransportMetrics,
    build_account_http_client, build_reqwest_client,
};
pub(crate) use backend::{
    EndpointBody, EndpointResponse, read_capped_response_body, retry_after_seconds,
};
pub(super) use backend::{
    OpenAiUpstreamProtocol, openai_subagent_from_metadata, truncate_for_error,
};
pub(crate) use files::CodexFilesApiResponse;
pub(crate) use json::{JsonEndpoint, VideoMcp};
pub use live::CodexLiveCallResponse;
pub(crate) use video::{
    MCP_ACCEPT_HEADER, MCP_PRODUCT_SKU, MCP_PRODUCT_SKU_HEADER, MCP_PROTOCOL_VERSION_HEADER,
    MCP_SESSION_HEADER, mcp_user_agent_for_version,
};
