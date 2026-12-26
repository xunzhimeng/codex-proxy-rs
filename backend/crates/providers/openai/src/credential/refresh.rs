//! Codex AT/RT 刷新状态机；Redis lease + ProviderAccountStore CAS，无 SQL

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use futures::{StreamExt as _, stream};
use gateway_core::error::ErrorSource;

use gateway_core::account::{
    AccountErrorReason, CredentialState, ProviderAccount, ProviderAccountId, ProviderRefreshQuery,
};
use gateway_core::lifecycle::CancellationToken;
use gateway_core::provider_ports::{
    ProviderCredentialStatePort, ProviderLeaseAcquisition, ProviderLeasePort, ProviderLeaseRequest,
    ProviderRefreshCapacityRequest, ProviderRefreshLeaseRequest, ProviderRefreshPolicy,
    ProviderRuntimePolicyPort, ProviderStoreError, provider_refresh_backoff_at,
    provider_refresh_retry_at,
};
use gateway_core::routing::ProviderKind;
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq as _;
use thiserror::Error;

use super::codec::{CodexCredentialCodec, CodexRuntimeAuthentication, CodexRuntimeCredential};
use super::recovery_log::{CodexOAuthRecoveryOperation, record_oauth_recovery};
use super::repository::{CodexCredentialRepository, CredentialRepositoryError};
use super::token_client::{
    RefreshFailure, RefreshReason, RefreshUpstreamFailure, TokenPair, TokenRefresher,
};
use super::types::{CodexOAuthSecret, parse_access_token_expiration};

const PROVIDER_NAME: &str = "openai";
const MAX_REFRESH_BATCH: u32 = 1_000;
/// 连续失败计数窗口；每次瞬态失败刷新该 TTL，静默满窗后计数过期归零
const REFRESH_BACKOFF_WINDOW: Duration = Duration::from_secs(30 * 60);
/// 窗口内先执行五次指数退避，再进入固定恢复周期
const REFRESH_BACKOFF_MAX_ATTEMPTS: u32 = 5;
/// 耗尽指数退避后的 OAuth 恢复周期
const REFRESH_RECOVERY_DELAY: Duration = Duration::from_secs(10 * 60);
/// 过期 AT 仍允许 RT 恢复的最长窗口
const REFRESH_RECOVERY_WINDOW: Duration = Duration::from_secs(2 * 60 * 60);
/// 刷新成功后遇到并发版本冲突（如 Set-Cookie / 传输更新）时的最大补写重试次数
const MAX_ROTATION_CAS_RETRIES: usize = 2;
/// 单出口刷新串行错峰间隔，避免同代理多号同时到期或 401 时并发齐刷 auth.openai.com
const REFRESH_EGRESS_SPACING: Duration = Duration::from_secs(1);
/// 即时刷新外层安全网超时：需覆盖 lease 退避重试（1.2s）+ HTTP 交换（TOKEN_REQUEST_TIMEOUT=60s）
/// + 本地恢复日志与数据库 CAS 补写重试，避免 `/oauth/token` 已轮换 RT 后被 65s 超时截断丢 token
const IMMEDIATE_OAUTH_REFRESH_TIMEOUT: Duration = Duration::from_secs(180);
const IMMEDIATE_OAUTH_REFRESH_LEASE_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(300),
    Duration::from_millis(800),
];

fn constant_time_str_eq(left: &str, right: &str) -> bool {
    left.len() == right.len() && bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

fn build_rotated_secret(current: CodexOAuthSecret, tokens: &TokenPair) -> CodexOAuthSecret {
    let CodexOAuthSecret {
        access_token: current_access_token,
        refresh_token: current_refresh_token,
        id_token: current_id_token,
        ..
    } = current;
    CodexOAuthSecret {
        pat_fedramp: false,
        access_token: tokens
            .access_token
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(SecretString::from)
            .unwrap_or(current_access_token),
        refresh_token: tokens
            .refresh_token
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(SecretString::from)
            .or(current_refresh_token),
        id_token: tokens
            .id_token
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(SecretString::from)
            .or(current_id_token),
    }
}

pub(crate) fn refresh_recovery_deadline(
    access_token_expires_at: Option<SystemTime>,
) -> Option<SystemTime> {
    access_token_expires_at.and_then(|expires_at| expires_at.checked_add(REFRESH_RECOVERY_WINDOW))
}

fn refresh_recovery_window_exhausted(
    access_token_expires_at: Option<SystemTime>,
    now: SystemTime,
) -> bool {
    refresh_recovery_deadline(access_token_expires_at).is_some_and(|deadline| deadline <= now)
}

fn bounded_refresh_retry_at(
    retry_at: SystemTime,
    access_token_expires_at: Option<SystemTime>,
    observed_at: SystemTime,
) -> SystemTime {
    let mut bounded = retry_at;
    if let Some(expires_at) = access_token_expires_at
        && expires_at > observed_at
        && bounded > expires_at
    {
        bounded = expires_at;
    }
    if let Some(deadline) = refresh_recovery_deadline(access_token_expires_at)
        && bounded > deadline
    {
        bounded = deadline;
    }
    bounded
}

fn oauth_refresh_retry_at(
    account_id: &ProviderAccountId,
    access_token_expires_at: Option<SystemTime>,
    observed_at: SystemTime,
    attempt: u32,
    reason: &'static str,
) -> Result<SystemTime, ProviderStoreError> {
    let retry_at = if attempt <= REFRESH_BACKOFF_MAX_ATTEMPTS {
        provider_refresh_backoff_at(account_id, observed_at, attempt, reason)?
    } else {
        provider_refresh_retry_at(account_id, observed_at, REFRESH_RECOVERY_DELAY, reason)?
    };
    Ok(bounded_refresh_retry_at(
        retry_at,
        access_token_expires_at,
        observed_at,
    ))
}

fn log_refresh_deferred(
    account_id: &ProviderAccountId,
    access_token_expires_at: Option<SystemTime>,
    attempt: u32,
    reason: &'static str,
    trigger_source: Option<ImmediateRefreshSource>,
    upstream: Option<&RefreshUpstreamFailure>,
    retry_at: SystemTime,
) {
    tracing::warn!(
        account_id = %account_id,
        attempt,
        reason,
        trigger_source = ?trigger_source.map(ImmediateRefreshSource::as_str),
        upstream_status = ?upstream.map(RefreshUpstreamFailure::status),
        upstream_code = ?upstream.and_then(RefreshUpstreamFailure::code),
        retry_at = %DateTime::<Utc>::from(retry_at),
        access_token_expires_at = ?access_token_expires_at.map(DateTime::<Utc>::from),
        recovery_deadline = ?refresh_recovery_deadline(access_token_expires_at)
            .map(DateTime::<Utc>::from),
        "OpenAI OAuth refresh deferred"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImmediateRefreshSource {
    ModelRequest,
    QuotaPoll,
    QuotaRead,
    CatalogRefresh,
    PluginReport,
    Unknown,
}

impl ImmediateRefreshSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ModelRequest => "model_request",
            Self::QuotaPoll => "quota_poll",
            Self::QuotaRead => "quota_read",
            Self::CatalogRefresh => "catalog_refresh",
            Self::PluginReport => "plugin_report",
            Self::Unknown => "unknown",
        }
    }
}

struct RefreshFailureContext<'a> {
    observed_at: SystemTime,
    reason: &'static str,
    trigger_source: Option<ImmediateRefreshSource>,
    message: Option<String>,
    upstream: Option<&'a RefreshUpstreamFailure>,
}

impl<'a> RefreshFailureContext<'a> {
    const fn new(
        observed_at: SystemTime,
        reason: &'static str,
        trigger_source: Option<ImmediateRefreshSource>,
        message: Option<String>,
        upstream: Option<&'a RefreshUpstreamFailure>,
    ) -> Self {
        Self {
            observed_at,
            reason,
            trigger_source,
            message,
            upstream,
        }
    }
}

pub struct DueCodexCredential {
    pub account: ProviderAccount,
    pub secret: CodexOAuthSecret,
}

impl DueCodexCredential {
    fn refresh_reason(&self, now: SystemTime) -> RefreshReason {
        // 模型 401 或额度 token_revoked 会将本地到期时刻提前至拒绝时刻
        // 只有能与 JWT 原始 exp 对照时才报告提前失效，不把自然过期或普通重试算作 401
        if let Some(expires_at) = self.account.access_token_expires_at()
            && expires_at <= now
            && let Some(jwt_expiry) =
                parse_access_token_expiration(self.secret.access_token.expose_secret())
            && SystemTime::from(jwt_expiry) > expires_at
        {
            return RefreshReason::UnauthorizedRecovery;
        }
        RefreshReason::ProactiveExpiry
    }
}

enum DueRefreshCredential {
    OAuth(DueCodexCredential),
    Siwc(ProviderAccount),
}

impl DueRefreshCredential {
    fn account(&self) -> &ProviderAccount {
        match self {
            Self::OAuth(due) => &due.account,
            Self::Siwc(account) => account,
        }
    }

    fn refresh_reason(&self, now: SystemTime) -> RefreshReason {
        match self {
            Self::OAuth(due) => due.refresh_reason(now),
            Self::Siwc(_) => RefreshReason::ProactiveExpiry,
        }
    }
}

impl std::fmt::Debug for DueCodexCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DueCodexCredential")
            .field("account", &self.account)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexCredentialRefreshOutcome {
    Refreshed {
        account_id: String,
        credential_revision: u64,
    },
    Invalidated {
        account_id: String,
    },
    Banned {
        account_id: String,
    },
    Transient {
        account_id: String,
    },
    LeaseUnavailable {
        account_id: String,
    },
    Stale {
        account_id: String,
    },
    Failed {
        account_id: String,
    },
}

#[derive(Debug, Error)]
pub enum CodexCredentialRefreshError {
    #[error(transparent)]
    Repository(#[from] CredentialRepositoryError),
    #[error(transparent)]
    Lease(#[from] ProviderStoreError),
    #[error("Codex refresh response is invalid")]
    InvalidRefreshResponse,
}

pub struct CodexCredentialRefreshService {
    repository: CodexCredentialRepository,
    refresher: Arc<dyn TokenRefresher>,
    leases: Arc<dyn ProviderLeasePort>,
    credential_state: Arc<dyn ProviderCredentialStatePort>,
    runtime_policy: Arc<dyn ProviderRuntimePolicyPort>,
    diagnostics: Arc<dyn gateway_core::diagnostics::OperationalDiagnostics>,
    immediate_refresh_in_flight: Arc<Mutex<BTreeSet<ProviderAccountId>>>,
    egress_spacing: Duration,
}

impl CodexCredentialRefreshService {
    pub fn new(
        repository: CodexCredentialRepository,
        refresher: Arc<dyn TokenRefresher>,
        leases: Arc<dyn ProviderLeasePort>,
        credential_state: Arc<dyn ProviderCredentialStatePort>,
        runtime_policy: Arc<dyn ProviderRuntimePolicyPort>,
        diagnostics: Arc<dyn gateway_core::diagnostics::OperationalDiagnostics>,
    ) -> Self {
        Self {
            repository,
            refresher,
            leases,
            credential_state,
            runtime_policy,
            diagnostics,
            immediate_refresh_in_flight: Arc::new(Mutex::new(BTreeSet::new())),
            egress_spacing: REFRESH_EGRESS_SPACING,
        }
    }

    #[doc(hidden)]
    pub fn with_egress_spacing(mut self, spacing: Duration) -> Self {
        self.egress_spacing = spacing;
        self
    }

    fn is_immediate_refresh_in_flight(&self, account_id: &ProviderAccountId) -> bool {
        self.immediate_refresh_in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(account_id)
    }

    /// 非阻塞唤醒单账号即时 OAuth 刷新；跨数据面 401 与额度 401 共享在途去重集合，
    /// 并复用刷新租约、退避窗口与模型目录失效逻辑
    pub(crate) fn spawn_immediate_refresh(
        self: &Arc<Self>,
        account_id: ProviderAccountId,
        catalog: Option<Arc<super::catalog::CodexCredentialCatalogService>>,
        source: ImmediateRefreshSource,
    ) {
        self.spawn_immediate_refresh_inner(account_id, catalog, None, source);
    }

    pub(crate) fn spawn_immediate_refresh_for_catalog_scan(
        self: &Arc<Self>,
        account_id: ProviderAccountId,
        catalog: Arc<super::catalog::CodexCredentialCatalogService>,
        scan_revision: u64,
        source: ImmediateRefreshSource,
    ) {
        self.spawn_immediate_refresh_inner(account_id, Some(catalog), Some(scan_revision), source);
    }

    fn spawn_immediate_refresh_inner(
        self: &Arc<Self>,
        account_id: ProviderAccountId,
        catalog: Option<Arc<super::catalog::CodexCredentialCatalogService>>,
        scan_revision: Option<u64>,
        source: ImmediateRefreshSource,
    ) {
        struct InFlightGuard {
            in_flight: Arc<Mutex<BTreeSet<ProviderAccountId>>>,
            account_id: ProviderAccountId,
        }
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                self.in_flight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&self.account_id);
            }
        }

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        {
            let mut in_flight = self
                .immediate_refresh_in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !in_flight.insert(account_id.clone()) {
                tracing::info!(
                    account_id = %account_id,
                    trigger_source = source.as_str(),
                    scan_revision = ?scan_revision,
                    "OpenAI immediate OAuth refresh wake-up coalesced with in-flight refresh"
                );
                return;
            }
        }
        tracing::info!(
            account_id = %account_id,
            trigger_source = source.as_str(),
            scan_revision = ?scan_revision,
            "OpenAI immediate OAuth refresh scheduled"
        );
        // 在 spawn 前构造 guard 并移入任务，即使任务在首次 poll 前被取消也能释放去重标记
        let in_flight_guard = InFlightGuard {
            in_flight: Arc::clone(&self.immediate_refresh_in_flight),
            account_id: account_id.clone(),
        };
        let refresh = Arc::clone(self);
        drop(handle.spawn(async move {
            let _guard = in_flight_guard;
            let outcome = tokio::time::timeout(IMMEDIATE_OAUTH_REFRESH_TIMEOUT, async {
                let mut retry_delays = IMMEDIATE_OAUTH_REFRESH_LEASE_RETRY_DELAYS.into_iter();
                loop {
                    let result = refresh
                        .refresh_account_now_with_source(&account_id, source)
                        .await;
                    if matches!(
                        result,
                        Ok(Some(CodexCredentialRefreshOutcome::LeaseUnavailable { .. }))
                    ) && let Some(delay) = retry_delays.next()
                    {
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return result;
                }
            })
            .await;
            match outcome {
                Ok(Ok(Some(outcome))) => {
                    let changed = matches!(
                        outcome,
                        CodexCredentialRefreshOutcome::Refreshed { .. }
                            | CodexCredentialRefreshOutcome::Invalidated { .. }
                            | CodexCredentialRefreshOutcome::Banned { .. }
                    );
                    if changed
                        && let Some(catalog) = catalog.as_ref()
                        && let Err(error) = match scan_revision {
                            Some(rev) => {
                                catalog
                                    .invalidate_accounts_for_scan(
                                        std::slice::from_ref(&account_id),
                                        rev,
                                    )
                                    .await
                            }
                            None => {
                                catalog
                                    .invalidate_accounts(std::slice::from_ref(&account_id))
                                    .await
                            }
                        }
                    {
                        tracing::warn!(
                            account_id = %account_id,
                            trigger_source = source.as_str(),
                            error = %error,
                            "OpenAI immediate OAuth refresh catalog invalidation failed"
                        );
                    }
                    tracing::info!(
                        account_id = %account_id,
                        trigger_source = source.as_str(),
                        ?outcome,
                        "OpenAI immediate OAuth refresh wake-up completed"
                    );
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    tracing::warn!(
                        account_id = %account_id,
                        trigger_source = source.as_str(),
                        error = %error,
                        "OpenAI immediate OAuth refresh wake-up failed"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        account_id = %account_id,
                        trigger_source = source.as_str(),
                        timeout_ms = IMMEDIATE_OAUTH_REFRESH_TIMEOUT.as_millis(),
                        "OpenAI immediate OAuth refresh wake-up timed out"
                    );
                }
            }
        }));
    }

    pub async fn refresh_due(
        &self,
    ) -> Result<Vec<CodexCredentialRefreshOutcome>, CodexCredentialRefreshError> {
        self.refresh_due_until(&CancellationToken::new()).await
    }

    /// 401 触发即时单账号 OAuth 刷新；复用品质策略、刷新租约和退避窗口，避免与定时巡检重复交换 RT
    pub async fn refresh_account_now(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<Option<CodexCredentialRefreshOutcome>, CodexCredentialRefreshError> {
        self.refresh_account_now_with_source(account_id, ImmediateRefreshSource::Unknown)
            .await
    }

    pub(crate) async fn refresh_account_now_with_source(
        &self,
        account_id: &ProviderAccountId,
        source: ImmediateRefreshSource,
    ) -> Result<Option<CodexCredentialRefreshOutcome>, CodexCredentialRefreshError> {
        let policy = self.runtime_policy.load_refresh_policy().await?;
        let loaded = match self
            .repository
            .store()
            .load_current_credential(account_id)
            .await
        {
            Ok(loaded) => loaded,
            Err(error)
                if matches!(
                    error.kind(),
                    gateway_core::error::StoreErrorKind::InvalidData
                        | gateway_core::error::StoreErrorKind::InvalidState
                ) =>
            {
                tracing::info!(
                    account_id = %account_id,
                    trigger_source = source.as_str(),
                    skip_reason = "invalid_credential_state",
                    "OpenAI immediate OAuth refresh skipped"
                );
                return Ok(None);
            }
            Err(error) => return Err(CredentialRepositoryError::from(error).into()),
        };
        if loaded.account.provider().as_str() != PROVIDER_NAME
            || !loaded.account.has_refresh_token()
            || !matches!(
                loaded.account.credential_state(),
                CredentialState::Unknown | CredentialState::Ready
            )
        {
            tracing::info!(
                account_id = %account_id,
                trigger_source = source.as_str(),
                skip_reason = "ineligible_account_state",
                credential_state = ?loaded.account.credential_state(),
                "OpenAI immediate OAuth refresh skipped"
            );
            return Ok(None);
        }
        let now = SystemTime::now();
        if !loaded
            .account
            .access_token_expires_at()
            .is_some_and(|expires_at| expires_at <= now)
        {
            tracing::info!(
                account_id = %account_id,
                trigger_source = source.as_str(),
                skip_reason = "access_token_not_expired",
                "OpenAI immediate OAuth refresh skipped"
            );
            return Ok(None);
        }
        if loaded
            .account
            .next_refresh_at()
            .is_some_and(|retry_at| retry_at > now)
        {
            tracing::info!(
                account_id = %account_id,
                trigger_source = source.as_str(),
                skip_reason = "backoff_active",
                next_refresh_at = ?loaded.account.next_refresh_at().map(DateTime::<Utc>::from),
                "OpenAI immediate OAuth refresh skipped"
            );
            return Ok(None);
        }
        let due = match self.repository.decode_runtime_credential(&loaded)? {
            CodexRuntimeCredential {
                authentication: CodexRuntimeAuthentication::OAuth(secret),
                ..
            } if secret.refresh_token.is_some() => {
                DueRefreshCredential::OAuth(DueCodexCredential {
                    account: loaded.account,
                    secret,
                })
            }
            CodexRuntimeCredential {
                authentication: CodexRuntimeAuthentication::Siwc(_),
                ..
            } => DueRefreshCredential::Siwc(loaded.account),
            CodexRuntimeCredential {
                authentication: CodexRuntimeAuthentication::OAuth(_),
                ..
            } => {
                tracing::info!(
                    account_id = %account_id,
                    trigger_source = source.as_str(),
                    skip_reason = "missing_refresh_token",
                    "OpenAI immediate OAuth refresh skipped"
                );
                return Ok(None);
            }
            _ => {
                tracing::info!(
                    account_id = %account_id,
                    trigger_source = source.as_str(),
                    skip_reason = "non_oauth_credential",
                    "OpenAI immediate OAuth refresh skipped"
                );
                return Ok(None);
            }
        };
        let outcome = self
            .refresh_one_with_policy(
                due,
                policy,
                RefreshReason::UnauthorizedRecovery,
                Some(source),
            )
            .await?;
        Ok(Some(outcome))
    }

    pub async fn refresh_due_until(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Vec<CodexCredentialRefreshOutcome>, CodexCredentialRefreshError> {
        let load_candidates = async {
            let policy = self.runtime_policy.load_refresh_policy().await?;
            let (due, outcomes) = self.list_due_refresh(policy).await?;
            Ok::<_, CodexCredentialRefreshError>((policy, due, outcomes))
        };
        let Some(batch) = cancellation.run_until_cancelled(load_candidates).await else {
            return Ok(Vec::new());
        };
        let (policy, due, mut outcomes) = batch?;
        outcomes.reserve(due.len());
        // 停止领取新账号，已发出的令牌交换继续写回；
        // 按出站代理出口分桶：同一出口严格串行并保持 egress_spacing 间隔，
        // 不同出口并发受 policy.concurrency() 限制
        let now = SystemTime::now();
        let mut lanes: BTreeMap<Option<(String, u16)>, Vec<DueRefreshCredential>> = BTreeMap::new();
        for credential in due {
            if cancellation.is_cancelled() {
                break;
            }
            let egress = credential
                .account()
                .outbound_proxy()
                .and_then(crate::credential::proxy_egress_key);
            lanes.entry(egress).or_default().push(credential);
        }
        let egress_spacing = self.egress_spacing;
        let concurrency = policy.concurrency().get() as usize;
        let refreshed = stream::iter(lanes.into_values())
            .map(|lane| {
                stream::unfold(
                    (lane.into_iter(), false),
                    move |(mut items, wait)| async move {
                        if cancellation.is_cancelled() {
                            return None;
                        }
                        let credential = items.next()?;
                        if wait && !egress_spacing.is_zero() {
                            cancellation
                                .run_until_cancelled(tokio::time::sleep(egress_spacing))
                                .await?;
                        }
                        if cancellation.is_cancelled() {
                            return None;
                        }
                        let account_id = credential.account().id().to_string();
                        let reason = credential.refresh_reason(now);
                        let snapshot = gateway_core::account::AccountHistorySnapshot::from_account(
                            credential.account(),
                        );
                        let result = self
                            .refresh_one_with_policy(credential, policy, reason, None)
                            .await;
                        Some(((account_id, result, snapshot), (items, true)))
                    },
                )
                .boxed()
            })
            .flatten_unordered(Some(concurrency))
            .collect::<Vec<_>>()
            .await;
        for (account_id, result, snapshot) in refreshed {
            match result {
                Ok(outcome) => outcomes.push(outcome),
                Err(error) => {
                    let mut failure = gateway_core::diagnostics::OperationalFailure::new(
                        "oauth",
                        "scheduled_refresh",
                        "refresh_storage",
                        "OpenAI OAuth refresh attempt failed",
                    );
                    failure.account_id = ProviderAccountId::new(account_id.clone()).ok();
                    failure.account_snapshot = Some(snapshot);
                    failure.details = gateway_core::error::ErrorDetails::capture(
                        Some(&ErrorSource::new(error)),
                        None,
                        false,
                    );
                    if self.diagnostics.record_failure(failure).await.is_err() {
                        tracing::warn!(account_id = %account_id, "OAuth diagnostic could not be recorded");
                    }
                    outcomes.push(CodexCredentialRefreshOutcome::Failed { account_id });
                }
            }
        }
        Ok(outcomes)
    }

    async fn refresh_one_with_policy(
        &self,
        due: DueRefreshCredential,
        policy: ProviderRefreshPolicy,
        reason: RefreshReason,
        trigger_source: Option<ImmediateRefreshSource>,
    ) -> Result<CodexCredentialRefreshOutcome, CodexCredentialRefreshError> {
        let due_account = due.account();
        let account_id = due_account.id().to_string();
        if trigger_source.is_none() && self.is_immediate_refresh_in_flight(due_account.id()) {
            return Ok(CodexCredentialRefreshOutcome::LeaseUnavailable { account_id });
        }
        let capacity = self
            .leases
            .try_acquire(ProviderLeaseRequest::RefreshCapacity(
                ProviderRefreshCapacityRequest::new(policy.concurrency()),
            ))
            .await?;
        let _capacity_guard = match capacity {
            ProviderLeaseAcquisition::Acquired(guard) => guard,
            ProviderLeaseAcquisition::Busy { .. } => {
                return Ok(CodexCredentialRefreshOutcome::LeaseUnavailable { account_id });
            }
        };
        let acquisition = self
            .leases
            .try_acquire(ProviderLeaseRequest::Refresh(
                ProviderRefreshLeaseRequest::new(due_account.id().clone(), due_account.revision()),
            ))
            .await?;
        let _guard = match acquisition {
            ProviderLeaseAcquisition::Acquired(guard) => guard,
            ProviderLeaseAcquisition::Busy { .. } => {
                return Ok(CodexCredentialRefreshOutcome::LeaseUnavailable { account_id });
            }
        };
        // 候选快照在取锁前读取；其他刷新（如 401 即时唤醒）或管理端写入可能推进版本、
        // 变更 next_refresh_at，或在不递增 credential_revision 的情况下将账号置为终态
        let loaded = match self
            .repository
            .store()
            .load_credential(due_account.id(), due_account.revision())
            .await
        {
            Ok(loaded) => loaded,
            Err(error)
                if matches!(
                    error.kind(),
                    gateway_core::error::StoreErrorKind::Conflict
                        | gateway_core::error::StoreErrorKind::InvalidData
                        | gateway_core::error::StoreErrorKind::InvalidState
                ) =>
            {
                return Ok(CodexCredentialRefreshOutcome::Stale { account_id });
            }
            Err(error) => return Err(CredentialRepositoryError::from(error).into()),
        };
        if loaded.account.provider().as_str() != PROVIDER_NAME
            || !loaded.account.has_refresh_token()
            || !matches!(
                loaded.account.credential_state(),
                CredentialState::Unknown | CredentialState::Ready
            )
            || loaded.account.next_refresh_at() != due_account.next_refresh_at()
            || loaded.account.access_token_expires_at() != due_account.access_token_expires_at()
        {
            return Ok(CodexCredentialRefreshOutcome::Stale { account_id });
        }
        let data = CodexCredentialCodec::decode_complete(&loaded.credential).map_err(|source| {
            CredentialRepositoryError::InvalidCredentialData(Some(ErrorSource::new(source)))
        })?;
        if data.authentication_kind() != loaded.account.authentication_kind()
            || !data.has_refresh_token()
        {
            return Ok(CodexCredentialRefreshOutcome::Stale { account_id });
        }
        let account = loaded.account;
        let observed_at = SystemTime::now();
        let recovery_window_exhausted =
            refresh_recovery_window_exhausted(account.access_token_expires_at(), observed_at);
        let failure = match data {
            super::CodexCredentialData::Siwc(data) => {
                match super::siwc::refresh(data, account.outbound_proxy()).await {
                    Ok(grant) => {
                        let expires_at = grant.expires_at;
                        let next_refresh_at = grant.next_refresh_at;
                        let update = grant
                            .rotation(&account)
                            .map_err(|_| CodexCredentialRefreshError::InvalidRefreshResponse)?
                            .credential
                            .with_account_state(
                                CredentialState::Ready,
                                SystemTime::now(),
                                None,
                                None,
                            );
                        let result = super::repository::cas_revision(
                            self.repository
                                .store()
                                .compare_and_swap_credential(update)
                                .await
                                .map_err(CredentialRepositoryError::from)?,
                        );
                        return self
                            .rotation_outcome(
                                &account,
                                result,
                                Some(expires_at),
                                next_refresh_at,
                                trigger_source,
                            )
                            .await;
                    }
                    Err(failure) => failure,
                }
            }
            other => {
                let CodexRuntimeAuthentication::OAuth(secret) = other.into_runtime().authentication
                else {
                    return Ok(CodexCredentialRefreshOutcome::Stale { account_id });
                };
                let Some(refresh_token) = secret.refresh_token.as_ref() else {
                    return Ok(CodexCredentialRefreshOutcome::Stale { account_id });
                };
                match self
                    .refresher
                    .refresh_with_proxy_reason_and_profile(
                        refresh_token.expose_secret(),
                        account.outbound_proxy(),
                        reason,
                        account.client_profile(),
                    )
                    .await
                {
                    Ok(tokens) => {
                        return self
                            .persist_success(
                                DueCodexCredential { account, secret },
                                tokens,
                                observed_at,
                                reason,
                                trigger_source,
                            )
                            .await;
                    }
                    Err(failure) => failure,
                }
            }
        };
        let operation = if trigger_source.is_some() {
            "unauthorized_recovery"
        } else {
            match reason {
                RefreshReason::UnauthorizedRecovery | RefreshReason::ProactiveExpiry => {
                    "scheduled_refresh"
                }
                RefreshReason::Forced => "forced_refresh",
            }
        };
        super::diagnostics::record_refresh_failure(
            self.diagnostics.as_ref(),
            &account,
            operation,
            trigger_source.map(ImmediateRefreshSource::as_str),
            &failure,
        )
        .await;
        if recovery_window_exhausted {
            let message = failure.message().map(str::to_owned);
            let upstream = failure.upstream();
            return match &failure {
                RefreshFailure::Banned { .. } => {
                    self.persist_terminal(
                        &account,
                        CredentialState::Banned,
                        AccountErrorReason::AccountBanned,
                        RefreshFailureContext::new(
                            observed_at,
                            "refresh_recovery_window_exhausted",
                            trigger_source,
                            message,
                            upstream,
                        ),
                        CodexCredentialRefreshOutcome::Banned { account_id },
                    )
                    .await
                }
                RefreshFailure::InvalidGrant { .. }
                | RefreshFailure::RetryableTransport { .. }
                | RefreshFailure::Transport { .. } => {
                    self.persist_terminal(
                        &account,
                        CredentialState::Expired,
                        AccountErrorReason::CredentialExpired,
                        RefreshFailureContext::new(
                            observed_at,
                            "refresh_recovery_window_exhausted",
                            trigger_source,
                            message,
                            upstream,
                        ),
                        CodexCredentialRefreshOutcome::Invalidated { account_id },
                    )
                    .await
                }
            };
        }
        match failure {
            RefreshFailure::InvalidGrant { message, upstream } => {
                self.persist_terminal(
                    &account,
                    CredentialState::Expired,
                    AccountErrorReason::CredentialExpired,
                    RefreshFailureContext::new(
                        observed_at,
                        "refresh_invalid_grant",
                        trigger_source,
                        message,
                        upstream.as_deref(),
                    ),
                    CodexCredentialRefreshOutcome::Invalidated { account_id },
                )
                .await
            }
            RefreshFailure::Banned { message, upstream } => {
                self.persist_terminal(
                    &account,
                    CredentialState::Banned,
                    AccountErrorReason::AccountBanned,
                    RefreshFailureContext::new(
                        observed_at,
                        "account_banned",
                        trigger_source,
                        message,
                        upstream.as_deref(),
                    ),
                    CodexCredentialRefreshOutcome::Banned { account_id },
                )
                .await
            }
            RefreshFailure::RetryableTransport { message, .. } => {
                if self
                    .defer_refresh(
                        &account,
                        "transport-not-sent",
                        trigger_source,
                        Some(&message),
                        None,
                    )
                    .await?
                {
                    Ok(CodexCredentialRefreshOutcome::Transient { account_id })
                } else {
                    Ok(CodexCredentialRefreshOutcome::Stale { account_id })
                }
            }
            RefreshFailure::Transport {
                message, upstream, ..
            } => {
                // 上游瞬态（401/429/5xx/超时/畸形响应等）保留现有凭据、
                // 记录最近一次失败并推进有界退避
                if self
                    .defer_refresh(
                        &account,
                        "transport-ambiguous",
                        trigger_source,
                        message.as_deref(),
                        upstream.as_deref(),
                    )
                    .await?
                {
                    Ok(CodexCredentialRefreshOutcome::Transient { account_id })
                } else {
                    Ok(CodexCredentialRefreshOutcome::Stale { account_id })
                }
            }
        }
    }

    async fn list_due_refresh(
        &self,
        policy: ProviderRefreshPolicy,
    ) -> Result<
        (
            Vec<DueRefreshCredential>,
            Vec<CodexCredentialRefreshOutcome>,
        ),
        CodexCredentialRefreshError,
    > {
        let now = SystemTime::now();
        let provider = ProviderKind::new(PROVIDER_NAME).map_err(|source| {
            CredentialRepositoryError::InvalidCredentialData(Some(ErrorSource::new(source)))
        })?;
        let limit = NonZeroU32::new(MAX_REFRESH_BATCH)
            .ok_or(CredentialRepositoryError::InvalidCredentialData(None))?;
        // 查询窗口按错峰上界（2×margin）放宽，先取回候选超集，
        // 再在内存中按账号稳定偏移收窄；存储层谓词保持通用窗口语义。
        let query = ProviderRefreshQuery::new(
            provider,
            now.checked_add(policy.staggered_refresh_bound())
                .unwrap_or(now),
            now.checked_sub(REFRESH_RECOVERY_WINDOW)
                .unwrap_or(SystemTime::UNIX_EPOCH),
            now,
            limit,
        );
        let candidates = self.repository.list_refresh_candidates(query).await?;
        let mut due = Vec::with_capacity(candidates.len());
        let mut failures = Vec::new();
        for loaded in candidates {
            // 按账号稳定错峰偏移收窄到本轮真正到期的账号，避免同批到期账号
            // 同一轮齐刷；已过期账号 remaining 为负、偏移判定恒真，恢复窗口
            // 的强制刷新不受错峰影响。无到期时间的账号不会成为候选。
            if !loaded
                .account
                .access_token_expires_at()
                .is_some_and(|expires_at| {
                    policy.is_refresh_due_staggered(loaded.account.id(), expires_at, now)
                        && (loaded.account.authentication_kind() != super::SIWC
                            || super::siwc::refresh_due(expires_at, now))
                })
            {
                continue;
            }
            let account_id = loaded.account.id().to_string();
            match self.repository.decode_runtime_credential(&loaded) {
                Ok(CodexRuntimeCredential {
                    authentication: CodexRuntimeAuthentication::OAuth(secret),
                    ..
                }) if secret.refresh_token.is_some() => {
                    due.push(DueRefreshCredential::OAuth(DueCodexCredential {
                        account: loaded.account,
                        secret,
                    }));
                }
                Ok(CodexRuntimeCredential {
                    authentication: CodexRuntimeAuthentication::Siwc(_),
                    ..
                }) if loaded.account.has_refresh_token() => {
                    due.push(DueRefreshCredential::Siwc(loaded.account));
                }
                Ok(_) | Err(_) => {
                    failures.push(CodexCredentialRefreshOutcome::Failed { account_id });
                }
            }
        }
        Ok((due, failures))
    }

    async fn rotation_outcome(
        &self,
        account: &ProviderAccount,
        result: Result<gateway_core::account::CredentialRevision, CredentialRepositoryError>,
        access_token_expires_at: Option<SystemTime>,
        next_refresh_at: Option<SystemTime>,
        trigger_source: Option<ImmediateRefreshSource>,
    ) -> Result<CodexCredentialRefreshOutcome, CodexCredentialRefreshError> {
        match result {
            Ok(revision) => {
                let _ = self
                    .credential_state
                    .clear_refresh_backoff(account.id())
                    .await;
                tracing::info!(
                    account_id = %account.id(),
                    credential_revision = revision.get(),
                    trigger_source = ?trigger_source.map(ImmediateRefreshSource::as_str),
                    access_token_expires_at = ?access_token_expires_at.map(DateTime::<Utc>::from),
                    refresh_retry_not_before = ?next_refresh_at.map(DateTime::<Utc>::from),
                    "OpenAI OAuth refresh succeeded"
                );
                Ok(CodexCredentialRefreshOutcome::Refreshed {
                    account_id: account.id().to_string(),
                    credential_revision: revision.get(),
                })
            }
            Err(CredentialRepositoryError::RevisionConflict(_)) => {
                Ok(CodexCredentialRefreshOutcome::Stale {
                    account_id: account.id().to_string(),
                })
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn persist_success(
        &self,
        due: DueCodexCredential,
        tokens: TokenPair,
        observed_at: SystemTime,
        reason: RefreshReason,
        trigger_source: Option<ImmediateRefreshSource>,
    ) -> Result<CodexCredentialRefreshOutcome, CodexCredentialRefreshError> {
        let consumed_refresh_token = due.secret.refresh_token.clone();
        let rotated_access_expires_at = tokens
            .access_token
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|_| tokens.access_token_expiration(observed_at));
        let initial_secret = build_rotated_secret(due.secret, &tokens);
        let recovery_operation = if reason == RefreshReason::UnauthorizedRecovery {
            CodexOAuthRecoveryOperation::UnauthorizedRecovery
        } else {
            CodexOAuthRecoveryOperation::ScheduledRefresh
        };
        record_oauth_recovery(
            recovery_operation,
            Some(due.account.id().as_str()),
            initial_secret.access_token.expose_secret(),
            initial_secret
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
        );
        // 成功轮换清掉仅用于失败退避的 retry-not-before；正常预刷新窗口由
        // worker 结合当前 runtime policy 动态判断，不写入账号时间字段
        let next_refresh_at = None;
        let mut target_account = due.account;
        let mut secret = initial_secret;

        for attempt in 0..=MAX_ROTATION_CAS_RETRIES {
            let access_token_expires_at = match rotated_access_expires_at {
                Some(expires_at) => expires_at,
                None => target_account.access_token_expires_at(),
            };
            match self
                .repository
                .rotate_refreshed_oauth_secret(
                    &target_account,
                    secret,
                    access_token_expires_at,
                    next_refresh_at,
                )
                .await
            {
                Ok(revision) => {
                    // 凭据完整成功轮换后清零连续失败计数，退避窗口重新从 base 起步
                    let _ = self
                        .credential_state
                        .clear_refresh_backoff(target_account.id())
                        .await;
                    tracing::info!(
                        account_id = %target_account.id(),
                        credential_revision = revision.get(),
                        trigger_source = ?trigger_source.map(ImmediateRefreshSource::as_str),
                        access_token_expires_at = ?access_token_expires_at.map(DateTime::<Utc>::from),
                        refresh_retry_not_before = ?next_refresh_at.map(DateTime::<Utc>::from),
                        "OpenAI OAuth refresh succeeded"
                    );
                    return Ok(CodexCredentialRefreshOutcome::Refreshed {
                        account_id: target_account.id().to_string(),
                        credential_revision: revision.get(),
                    });
                }
                Err(CredentialRepositoryError::RevisionConflict(_)) => {
                    if attempt == MAX_ROTATION_CAS_RETRIES {
                        tracing::error!(
                            account_id = %target_account.id(),
                            attempts = attempt + 1,
                            "OpenAI OAuth rotated tokens could not be persisted after CAS rescue retries"
                        );
                        return Ok(CodexCredentialRefreshOutcome::Stale {
                            account_id: target_account.id().to_string(),
                        });
                    }
                    // 并发写入（如 Set-Cookie、传输切换、同 RT 重导）可能推进 revision，
                    // 若库内仍持有刚被上游消耗的旧 RT，须在最新行上补写轮换后的新令牌，
                    // 避免丢弃新 RT 后下一轮重放旧 RT 触发 refresh_token_reused
                    let Some(consumed_rt) = consumed_refresh_token.as_ref() else {
                        return Ok(CodexCredentialRefreshOutcome::Stale {
                            account_id: target_account.id().to_string(),
                        });
                    };
                    let reloaded = match self
                        .repository
                        .store()
                        .load_current_credential(target_account.id())
                        .await
                    {
                        Ok(loaded) => loaded,
                        Err(error)
                            if matches!(
                                error.kind(),
                                gateway_core::error::StoreErrorKind::InvalidData
                                    | gateway_core::error::StoreErrorKind::InvalidState
                            ) =>
                        {
                            return Ok(CodexCredentialRefreshOutcome::Stale {
                                account_id: target_account.id().to_string(),
                            });
                        }
                        Err(error) => {
                            return Err(CredentialRepositoryError::from(error).into());
                        }
                    };
                    if reloaded.account.provider() != target_account.provider()
                        || reloaded.account.authentication_kind()
                            != target_account.authentication_kind()
                        || reloaded.account.upstream_user_id() != target_account.upstream_user_id()
                        || reloaded.account.upstream_account_id().unwrap_or_default()
                            != target_account.upstream_account_id().unwrap_or_default()
                        || reloaded.account.credential_state() == CredentialState::Banned
                    {
                        return Ok(CodexCredentialRefreshOutcome::Stale {
                            account_id: target_account.id().to_string(),
                        });
                    }
                    let Ok(runtime) = self.repository.decode_runtime_credential(&reloaded) else {
                        return Ok(CodexCredentialRefreshOutcome::Stale {
                            account_id: target_account.id().to_string(),
                        });
                    };
                    let Some(reloaded_oauth) = runtime.authentication.oauth() else {
                        return Ok(CodexCredentialRefreshOutcome::Stale {
                            account_id: target_account.id().to_string(),
                        });
                    };
                    let same_consumed_rt =
                        reloaded_oauth
                            .refresh_token
                            .as_ref()
                            .is_some_and(|stored_rt| {
                                constant_time_str_eq(
                                    stored_rt.expose_secret(),
                                    consumed_rt.expose_secret(),
                                )
                            });
                    if !same_consumed_rt {
                        return Ok(CodexCredentialRefreshOutcome::Stale {
                            account_id: target_account.id().to_string(),
                        });
                    }
                    tracing::warn!(
                        account_id = %reloaded.account.id(),
                        previous_revision = target_account.revision().get(),
                        reloaded_revision = reloaded.account.revision().get(),
                        retry = attempt + 1,
                        "OpenAI OAuth refresh hit revision conflict with unchanged refresh token; rebasing rotated tokens onto latest revision"
                    );
                    secret = build_rotated_secret(reloaded_oauth.clone(), &tokens);
                    target_account = reloaded.account;
                }
                Err(error) => return Err(error.into()),
            }
        }
        unreachable!("CAS retry loop always returns")
    }

    async fn persist_terminal(
        &self,
        account: &ProviderAccount,
        credential_state: CredentialState,
        error_reason: AccountErrorReason,
        failure: RefreshFailureContext<'_>,
        outcome: CodexCredentialRefreshOutcome,
    ) -> Result<CodexCredentialRefreshOutcome, CodexCredentialRefreshError> {
        let RefreshFailureContext {
            observed_at,
            reason,
            trigger_source,
            message,
            upstream,
        } = failure;
        // 用 RT 请求开始时间和凭据版本原子写入，避免额度观测使同一 RT 的永久拒绝丢失
        let persisted_message = message
            .as_ref()
            .filter(|message| !message.trim().is_empty())
            .map(String::as_str)
            .or_else(|| account.last_error_message())
            .map(str::to_owned);
        match self
            .repository
            .apply_state_with_reason(
                account,
                credential_state,
                observed_at,
                Some(error_reason),
                persisted_message,
            )
            .await
        {
            Ok(()) => {
                tracing::warn!(
                    account_id = %account.id(),
                    ?credential_state,
                    reason,
                    trigger_source = ?trigger_source.map(ImmediateRefreshSource::as_str),
                    upstream_status = ?upstream.map(RefreshUpstreamFailure::status),
                    upstream_code = ?upstream.and_then(RefreshUpstreamFailure::code),
                    access_token_expires_at = ?account.access_token_expires_at()
                        .map(DateTime::<Utc>::from),
                    recovery_deadline = ?refresh_recovery_deadline(account.access_token_expires_at())
                        .map(DateTime::<Utc>::from),
                    "OpenAI OAuth refresh marked account terminal"
                );
                Ok(outcome)
            }
            Err(CredentialRepositoryError::RevisionConflict(_)) => {
                Ok(CodexCredentialRefreshOutcome::Stale {
                    account_id: account.id().to_string(),
                })
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn defer_refresh(
        &self,
        account: &ProviderAccount,
        reason: &'static str,
        trigger_source: Option<ImmediateRefreshSource>,
        upstream_message: Option<&str>,
        upstream: Option<&RefreshUpstreamFailure>,
    ) -> Result<bool, CodexCredentialRefreshError> {
        let attempt = self
            .credential_state
            .record_refresh_backoff(account.id(), REFRESH_BACKOFF_WINDOW)
            .await
            .unwrap_or(1);
        let retry_at = oauth_refresh_retry_at(
            account.id(),
            account.access_token_expires_at(),
            SystemTime::now(),
            attempt,
            reason,
        )?;
        let message = upstream_message
            .filter(|message| !message.trim().is_empty())
            .map(str::to_owned);
        let error_reason = upstream.map(|_| {
            account
                .credential_state()
                .error_reason()
                .unwrap_or(AccountErrorReason::AccessTokenExpired)
        });
        match self
            .repository
            .defer_refresh(account, retry_at, error_reason, message)
            .await
        {
            Ok(_) => {
                log_refresh_deferred(
                    account.id(),
                    account.access_token_expires_at(),
                    attempt,
                    reason,
                    trigger_source,
                    upstream,
                    retry_at,
                );
                Ok(true)
            }
            Err(CredentialRepositoryError::RevisionConflict(_)) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}
