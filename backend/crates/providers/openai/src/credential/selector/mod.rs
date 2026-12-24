//! OpenAI 账号选择与反馈共用的服务、会话范围和错误合同

mod feedback;
mod scheduling;

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use gateway_core::account::{AccountFeedbackStats, CredentialRevision, ProviderAccountId};
use gateway_core::concurrency::{ConcurrencyWaitQueue, QueueRejection};
use gateway_core::error::ErrorSource;
use gateway_core::provider_ports::{
    ProviderCooldownPort, ProviderLeasePort, ProviderSessionAffinityKey,
    ProviderSessionAffinityPort, ProviderSessionExclusionPort, ProviderSessionExclusions,
    ProviderStoreError,
};
use gateway_core::routing::ProviderKind;
use thiserror::Error;

use super::api_key::ApiKeyProtocol;
use super::catalog::CodexCredentialCatalogService;
use super::cookie::CodexCookiePolicy;
use super::quota::CodexCredentialQuotaService;
use super::recovery_feedback::RecoveryFeedback;
use super::refresh::CodexCredentialRefreshService;
use super::repository::{CodexCredentialRepository, CredentialRepositoryError};
use super::scheduling_projection::SchedulingProjectionCache;

pub use feedback::CodexAccountFailure;
pub use scheduling::{
    ClientTier, CodexCredentialLease, SelectCodexCredential, cold_start_concurrency_cap,
    parse_client_tier,
};
pub(crate) use scheduling::{GenerationConstraints, SelectCodexProviderEndpointCredential};

const CYBER_POLICY_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_ACCOUNT_SNAPSHOT_RETRIES: u32 = 3;
const SESSION_ACCOUNT_HISTORY_CAPACITY: usize = 32_768;
const COLD_START_TRACKER_CAPACITY: usize = 8_192;
const EGRESS_ACTIVITY_CAPACITY: usize = 1_024;
const MAX_ACCOUNTS_PER_EGRESS: usize = 64;
/// 跨分组共享出站代理的近期活跃避让窗口（仅用于软性分散，不阻断唯一可用候选）
pub(super) const EGRESS_ACTIVITY_RECENT_WINDOW: Duration = Duration::from_secs(60);
/// 单会话观测集合的账号 ID 上限（仅用于日志与 trace 观测，不影响正常选号与切号）
const MAX_SESSION_ACCOUNT_HISTORY_ACCOUNTS: usize = 64;
/// 401 后账号正在等待 OAuth 刷新恢复时建议客户端的短暂重试间隔
pub(super) const SESSION_AUTH_REFRESH_RETRY_AFTER: Duration = Duration::from_secs(2);
/// 高危 401 会话防切号锁的最大时长（与 `cyber_policy` 冷却对齐，避免将长会话锁死一整天）
pub(super) const SESSION_AUTH_FAILURE_TTL: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone, Copy)]
pub(super) struct AccountWarmupState {
    pub(super) wake_started_at: Instant,
    pub(super) last_active_at: Instant,
}

#[derive(Debug, Default)]
pub(super) struct EgressActivityState {
    pub(super) active: HashMap<ProviderAccountId, usize>,
    pub(super) recent: HashMap<ProviderAccountId, Instant>,
}

impl EgressActivityState {
    pub(super) fn prune_recent(&mut self, now: Instant) {
        self.recent
            .retain(|_, ts| now.saturating_duration_since(*ts) < EGRESS_ACTIVITY_RECENT_WINDOW);
    }

    pub(super) fn record_recent(&mut self, account_id: ProviderAccountId, now: Instant) {
        self.prune_recent(now);
        self.recent.insert(account_id, now);
        while self.recent.len() > MAX_ACCOUNTS_PER_EGRESS {
            let Some(oldest) = self
                .recent
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            self.recent.remove(&oldest);
        }
    }

    pub(super) fn has_other_active(&self, excluded: &ProviderAccountId) -> bool {
        self.active
            .iter()
            .any(|(id, count)| *count > 0 && id != excluded)
    }

    pub(super) fn has_other_active_or_recent(
        &self,
        excluded: &ProviderAccountId,
        now: Instant,
    ) -> bool {
        self.has_other_active(excluded)
            || self.recent.iter().any(|(id, ts)| {
                id != excluded && now.saturating_duration_since(*ts) < EGRESS_ACTIVITY_RECENT_WINDOW
            })
    }
}

#[derive(Clone)]
pub(super) struct SessionAccountHistory {
    pub(super) accounts: BTreeSet<ProviderAccountId>,
    pub(super) expires_at: Instant,
}

#[derive(Clone)]
pub(super) struct SessionAuthFailure {
    pub(super) account_id: ProviderAccountId,
    pub(super) generation: u64,
    pub(super) high_risk: bool,
    pub(super) expires_at: Instant,
}

#[derive(Clone)]
pub(crate) struct CodexCyberPolicyScope {
    key: ProviderSessionAffinityKey,
    state: Option<ProviderSessionExclusions>,
}

pub struct CodexCredentialSelector {
    waiting: ConcurrencyWaitQueue<ProviderAccountId>,
    reserved_waiting: ConcurrencyWaitQueue<ProviderAccountId>,
    provider_kind: ProviderKind,
    repository: CodexCredentialRepository,
    leases: Arc<dyn ProviderLeasePort>,
    session_affinity: Arc<dyn ProviderSessionAffinityPort>,
    session_exclusions: Arc<dyn ProviderSessionExclusionPort>,
    quota: Arc<CodexCredentialQuotaService>,
    catalog: Arc<CodexCredentialCatalogService>,
    cooldowns: Arc<dyn ProviderCooldownPort>,
    upstream_info: Arc<dyn gateway_core::account::UpstreamInfoSource>,
    cookie_policy: CodexCookiePolicy,
    recovery_feedback: Mutex<RecoveryFeedback>,
    account_feedback: Arc<AccountFeedbackStats>,
    scheduling_projection: SchedulingProjectionCache,
    endpoint_protocols:
        Mutex<lru::LruCache<ProviderAccountId, (CredentialRevision, ApiKeyProtocol)>>,
    session_account_history:
        Mutex<lru::LruCache<ProviderSessionAffinityKey, SessionAccountHistory>>,
    session_last_model: Mutex<lru::LruCache<ProviderSessionAffinityKey, String>>,
    cold_start: Mutex<lru::LruCache<ProviderAccountId, AccountWarmupState>>,
    active_sessions: Arc<Mutex<HashMap<(ProviderSessionAffinityKey, ProviderAccountId), usize>>>,
    // 跨分组共享出站代理的进程内活跃/近期活动表（按 (host, port) 记录，避免不同分组互相盲选同一 IP）
    active_egress: Arc<Mutex<lru::LruCache<(String, u16), EgressActivityState>>>,
    session_auth_failures: Mutex<lru::LruCache<ProviderSessionAffinityKey, SessionAuthFailure>>,
    next_session_auth_failure_generation: AtomicU64,
    infra_cookies: Arc<super::InfraCookiePool>,
    oauth_refresh: Option<Arc<CodexCredentialRefreshService>>,
}

impl CodexCredentialSelector {
    pub(crate) fn affinity_store(&self) -> (ProviderKind, Arc<dyn ProviderSessionAffinityPort>) {
        (self.provider_kind.clone(), self.session_affinity.clone())
    }

    #[must_use]
    // 选择器显式持有各能力边界，避免把 Provider 私有服务重新包装成通用容器
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        provider_kind: ProviderKind,
        repository: CodexCredentialRepository,
        leases: Arc<dyn ProviderLeasePort>,
        session_affinity: Arc<dyn ProviderSessionAffinityPort>,
        session_exclusions: Arc<dyn ProviderSessionExclusionPort>,
        quota: Arc<CodexCredentialQuotaService>,
        catalog: Arc<CodexCredentialCatalogService>,
        cooldowns: Arc<dyn ProviderCooldownPort>,
        account_feedback: Arc<AccountFeedbackStats>,
        cookie_policy: CodexCookiePolicy,
        upstream_info: Arc<dyn gateway_core::account::UpstreamInfoSource>,
    ) -> Self {
        Self {
            provider_kind,
            repository,
            leases,
            session_affinity,
            session_exclusions,
            quota,
            catalog,
            cooldowns,
            upstream_info,
            cookie_policy,
            recovery_feedback: Mutex::default(),
            waiting: ConcurrencyWaitQueue::default(),
            reserved_waiting: ConcurrencyWaitQueue::default(),
            account_feedback,
            scheduling_projection: SchedulingProjectionCache::default(),
            endpoint_protocols: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(8192).expect("positive capacity"),
            )),
            session_account_history: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(SESSION_ACCOUNT_HISTORY_CAPACITY)
                    .expect("positive capacity"),
            )),
            session_last_model: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(SESSION_ACCOUNT_HISTORY_CAPACITY)
                    .expect("positive capacity"),
            )),
            cold_start: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(COLD_START_TRACKER_CAPACITY)
                    .expect("positive capacity"),
            )),
            active_sessions: Arc::new(Mutex::new(HashMap::new())),
            active_egress: Arc::new(Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(EGRESS_ACTIVITY_CAPACITY).expect("positive capacity"),
            ))),
            session_auth_failures: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(SESSION_ACCOUNT_HISTORY_CAPACITY)
                    .expect("positive capacity"),
            )),
            next_session_auth_failure_generation: AtomicU64::new(1),
            infra_cookies: Arc::new(super::InfraCookiePool::default()),
            oauth_refresh: None,
        }
    }

    #[must_use]
    pub(crate) fn with_infra_cookies(mut self, infra_cookies: Arc<super::InfraCookiePool>) -> Self {
        self.infra_cookies = infra_cookies;
        self
    }

    pub(crate) fn capture_infra_cookies(
        &self,
        account: &gateway_core::account::ProviderAccount,
        response_origin: &url::Url,
        headers: &[String],
    ) {
        self.infra_cookies
            .capture(account, response_origin, headers);
    }

    pub(crate) fn merge_outbound_cookie_header(
        &self,
        account: &gateway_core::account::ProviderAccount,
        target_url: &url::Url,
        persistent: Option<secrecy::SecretString>,
    ) -> Result<Option<secrecy::SecretString>, super::cookie::CookieHeaderError> {
        self.infra_cookies
            .merge_cookie_header(persistent, account, target_url)
    }

    /// 挂载 401 后即时非阻塞 OAuth 刷新唤醒服务（受刷新租约与单账号在途去重保护）
    #[must_use]
    pub fn with_oauth_refresh(mut self, refresh: Arc<CodexCredentialRefreshService>) -> Self {
        self.oauth_refresh = Some(refresh);
        self
    }
}

impl fmt::Debug for CodexCredentialSelector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodexCredentialSelector")
            .field("repository", &"ProviderAccountStore")
            .field("leases", &"ProviderLeasePort")
            .field("quota", &"CodexCredentialQuotaService")
            .field("cookie_policy", &self.cookie_policy)
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum CredentialSelectionError {
    #[error("request was cancelled")]
    Cancelled,
    #[error("session account changed during native continuation")]
    ContinuationOwnerChanged,
    #[error("session account binding cannot be bypassed: {0}")]
    SessionBound(#[source] Box<CredentialSelectionError>),
    #[error(transparent)]
    QueueRejected(#[from] QueueRejection),
    #[error("{0} Timed out waiting for the session to switch accounts.")]
    IneligibleSessionAccountTimeout(&'static str),
    #[error("no eligible Codex account")]
    NoEligibleCredential,
    #[error(
        "no available WebSocket account; compatible account quota exhausted: {quota_exhausted}"
    )]
    WebSocketUnavailable { quota_exhausted: bool },
    #[error("upstream safety policy temporarily excludes accounts for this session")]
    SessionPolicyRestricted,
    #[error("session bound account failed with 401 authentication error")]
    SessionAuthSwitchBlocked,
    #[error("session bound account is refreshing authentication credentials")]
    SessionAuthRefreshing { retry_after: Duration },
    #[error("all eligible Codex accounts have exhausted their quota")]
    QuotaExhausted { reset_at: Option<SystemTime> },
    #[error("Codex account capacity is unavailable")]
    CapacityUnavailable { retry_after: Option<Duration> },
    #[error("Codex account data is invalid")]
    InvalidCredential(#[source] Option<ErrorSource>),
    #[error("Codex account changed repeatedly during selection")]
    AccountSnapshotChanged,
    #[error("Codex credential revision conflict")]
    RevisionConflict(#[source] ErrorSource),
    #[error("Codex account store is unavailable")]
    Store(#[source] ErrorSource),
    #[error("Codex account lease runtime is unavailable")]
    Coordinator(#[source] ProviderStoreError),
    #[error("Codex Cookie policy rejected the value")]
    CookiePolicy(#[source] super::cookie::CookiePolicyError),
    #[error("account scheduling policy left no selectable account")]
    PolicyFiltered,
    #[error("account scheduling policy rejected the request")]
    PolicyRejected,
    #[error("account scheduling policy is unavailable")]
    PolicyUnavailable,
}

impl From<CredentialRepositoryError> for CredentialSelectionError {
    fn from(error: CredentialRepositoryError) -> Self {
        match &error {
            CredentialRepositoryError::InvalidCredentialData(_) => {
                Self::InvalidCredential(Some(ErrorSource::new(error)))
            }
            CredentialRepositoryError::RevisionConflict(_) => {
                Self::RevisionConflict(ErrorSource::new(error))
            }
            CredentialRepositoryError::Store(_) => Self::Store(ErrorSource::new(error)),
        }
    }
}

impl From<ProviderStoreError> for CredentialSelectionError {
    fn from(error: ProviderStoreError) -> Self {
        Self::Coordinator(error)
    }
}

impl From<super::cookie::CookiePolicyError> for CredentialSelectionError {
    fn from(error: super::cookie::CookiePolicyError) -> Self {
        Self::CookiePolicy(error)
    }
}
