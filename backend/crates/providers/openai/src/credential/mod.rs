//! Codex credential 领域导出

mod account_request;
mod admin;
mod affinity;
mod api_key;
mod catalog;
mod codec;
mod cookie;
mod devices;
mod eligibility;
mod infra_cookies;
mod oauth;
pub(crate) use devices::CodexCredentialDevicesService;
mod profile_statistics;
mod quota;
mod recovery_feedback;
mod recovery_log;
mod refresh;
mod repository;
mod scheduling_projection;
mod selector;
mod siwc;
pub mod token_client;
mod transport;
mod types;

pub(crate) use affinity::{
    CodexSessionAffinity, SESSION_AFFINITY_TIMEOUT, derive_cache_preference,
    derive_chat_session_affinity, derive_codex_cyber_policy_session_key,
    derive_codex_endpoint_session_affinity, derive_codex_session_affinity,
    derive_codex_transport_key, derive_endpoint_affinity_with_headers,
    derive_live_session_affinity, derive_messages_session_affinity, derive_turn_alias,
    opaque_affinity_key, root_session_affinity, session_affinity_with_headers,
};
pub(crate) use eligibility::{CodexSelectionModel, SiwcEligibility};
pub(crate) use oauth::oauth_owner_ref;
pub(crate) use siwc::SIWC;
pub(crate) use types::{parse_access_token_expiration, parse_access_token_issued_at};

pub(crate) use crate::CODEX_AUTHENTICATION_KIND_API_KEY;

pub use api_key::{
    ApiKeyAuthentication, ApiKeyConfiguration, ApiKeyCredentialData, ApiKeyProtocol,
};

pub use admin::{
    CodexCprExportDocument, CodexCredentialAdmin, CodexCredentialAdminError,
    CodexCredentialAdminService, ImportCodexOAuthCredential, PreparedCodexAccountImport,
    PreparedCodexCredentialRotation, PreparedCodexCredentialRotationGuard,
};
pub use catalog::{
    CodexAccountCatalog, CodexCatalogScope, CodexCredentialCatalogError,
    CodexCredentialCatalogService, CodexCredentialCatalogSnapshot,
};
pub use codec::{
    CodexCredentialCodec, CodexCredentialDataError, CodexRuntimeAuthentication,
    CodexRuntimeCredential,
};
pub(crate) use cookie::build_cookie_header as build_cookie_header_checked;
pub use cookie::{CodexCookiePolicy, CookiePolicyError};
#[doc(hidden)]
pub use cookie::{MAX_COOKIE_HEADER_BYTES_FOR_TEST, replay_cookie_header};
#[doc(hidden)]
pub use infra_cookies::InfraCookiePool;
pub use oauth::{
    CodexOAuthAdmin, CodexOAuthAdminError, CodexOAuthAdminService, CodexOAuthAuthorizationStarted,
    CodexOAuthPendingClaimOutcome, CodexOAuthPendingStore, CodexOAuthPendingStoreError,
    CodexPendingAuthorization, CompleteCodexOAuthAuthorization, CompletedCodexOAuthAuthorization,
    CompletedCodexOAuthCredential, StartCodexOAuthAuthorization, StoredCodexPendingAuthorization,
};
pub use profile_statistics::{
    CodexCredentialProfileService, CodexProfileAvatarError, CodexProfileStatisticsError,
};
pub use quota::{
    CodexAccountQuotaSnapshot, CodexCredentialQuotaError, CodexCredentialQuotaService,
    CodexInitialSyncDelays, CodexQuotaFact, CodexQuotaRefreshPolicy, CodexQuotaSyncSummary,
    CodexQuotaWindow, CodexQuotaWindowKind, CodexQuotaWindowRole, CodexResetCreditsError,
    parse_codex_quota_usage,
};
pub(crate) use quota::{
    DEFAULT_RATE_LIMIT_COOLDOWN, observed_quota_window, response_used_quota_credits,
};
pub use refresh::{
    CodexCredentialRefreshError, CodexCredentialRefreshOutcome, CodexCredentialRefreshService,
    DueCodexCredential,
};
pub use repository::{CodexCredentialRepository, CredentialRepositoryError};
pub use selector::{
    ClientTier, CodexAccountFailure, CodexCredentialLease, CodexCredentialSelector,
    CredentialSelectionError, SelectCodexCredential, cold_start_concurrency_cap, parse_client_tier,
};
pub(crate) use selector::{
    CodexCyberPolicyScope, GenerationConstraints, SelectCodexProviderEndpointCredential,
};
pub use siwc::SiwcCredential;
pub use transport::ResponsesTransport;
pub use types::{
    CODEX_AUTHENTICATION_KIND_OAUTH, CodexAccountProfile, CodexCookie, CodexCookieCaptureOutcome,
    CodexCredentialData, CodexCredentialPrincipal, CodexOAuthCredentialData, CodexOAuthSecret,
    RuntimeCodexCookie, UpsertCodexCookie,
};

mod diagnostics;

/// 直连资格由 Provider 拥有，执行快照与只读导出使用同一判断
pub(crate) fn is_direct_account_kind(authentication_kind: &str) -> bool {
    matches!(authentication_kind, CODEX_AUTHENTICATION_KIND_OAUTH | SIWC)
}

/// 将出站代理 URL 归一化为 `(host, port)` 碰撞/错峰键；直连账号返回 `None`
pub(in crate::credential) fn proxy_egress_key(
    proxy: &gateway_core::account::OutboundProxy,
) -> Option<(String, u16)> {
    let url = url::Url::parse(&proxy.endpoint()).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some((host, port))
}

/// 生成包含代理认证信息的 Cookie 隔离键；直连账号返回 `None`
/// 避免同一 `host:port` 依赖用户名区分出口的粘性代理串桶
pub(in crate::credential) fn proxy_cookie_egress_key(
    proxy: &gateway_core::account::OutboundProxy,
) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(proxy.expose_url().as_bytes());
    Some(hex::encode(hash.finalize()))
}
