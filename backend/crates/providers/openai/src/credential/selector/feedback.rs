//! OpenAI 请求结束后的账号状态、会话排除与 Cookie 回写

use std::time::{Duration, SystemTime};

use gateway_core::account::{
    AccountErrorReason, CredentialRevision, CredentialState, ProviderAccount, ProviderAccountId,
    QuotaEvidence, QuotaState,
};
use gateway_core::error::ErrorSource;
use gateway_core::provider_ports::{
    ProviderLeaseAcquisition, ProviderLeaseGuard, ProviderLeaseRequest,
    ProviderRefreshLeaseRequest, ProviderScopedCooldown, ProviderStoreError,
};
use secrecy::ExposeSecret;
use url::Url;

use super::{
    CYBER_POLICY_TIMEOUT, CodexCredentialLease, CodexCredentialSelector, CodexCyberPolicyScope,
    CredentialSelectionError, MAX_ACCOUNT_SNAPSHOT_RETRIES,
};
use crate::credential::codec::CodexRuntimeAuthentication;
use crate::credential::recovery_feedback::RecoveryFeedback;
use crate::credential::refresh::{CodexCredentialRefreshOutcome, refresh_recovery_deadline};
use crate::credential::repository::{CookieDataUpdate, CredentialRepositoryError};
use crate::credential::types::{
    CODEX_AUTHENTICATION_KIND_OAUTH, CodexCookie, CodexCookieCaptureOutcome,
};

const CYBER_POLICY_SESSION_TTL: Duration = Duration::from_secs(60 * 60);
const IMMEDIATE_OAUTH_REFRESH_TIMEOUT: Duration = Duration::from_secs(65);
const IMMEDIATE_OAUTH_REFRESH_LEASE_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(300),
    Duration::from_millis(800),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialExpiryAction {
    Ignored,
    Applied,
    TriggerRefresh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexAccountFailure {
    /// Access token 已被上游明确判定为过期或失效
    CredentialExpired,
    /// 账号需要完成身份验证后才能继续使用
    IdentityVerificationRequired,
    /// 账号、workspace 或 organization 已被封禁或停用
    Banned,
    /// 账号信用额度已耗尽
    QuotaExhausted,
    /// 当前凭据被上游支出上限拒绝，其他凭据的归属未知
    SpendLimitExceeded,
    /// 当前用量窗口已耗尽；到重置时间后可自动恢复
    UsageLimitExhausted {
        /// 上游返回的窗口绝对重置时刻
        reset_at: Option<SystemTime>,
        /// 上游明确指出的通用窗口时长
        window_minutes: Option<u16>,
    },
    /// 账号触发临时用量限制
    RateLimited {
        /// 上游明确返回的最短冷却时长
        retry_after: Option<Duration>,
    },
    /// Cloudflare challenge 要求账号进入递增冷却
    CloudflareChallenge {
        /// 上游明确返回的最短冷却时长
        retry_after: Option<Duration>,
    },
    /// Cloudflare 对当前上游路径返回空 404
    CloudflarePathBlocked,
}

#[derive(Debug, Clone, Copy)]
enum CookieRecovery {
    ExpireAt(SystemTime),
    Clear,
}

impl CodexCredentialSelector {
    pub(crate) async fn record_model_cooldown(
        &self,
        cooldown: ProviderScopedCooldown,
    ) -> Result<(), ProviderStoreError> {
        self.cooldowns.put_scoped_if_later(cooldown).await?;
        Ok(())
    }

    pub(crate) async fn record_cyber_policy_failure(
        &self,
        scope: Option<&CodexCyberPolicyScope>,
        account: &ProviderAccount,
    ) {
        let Some(scope) = scope else {
            return;
        };
        match tokio::time::timeout(
            CYBER_POLICY_TIMEOUT,
            self.session_exclusions.record_failure(
                &self.provider_kind,
                &scope.key,
                account.id(),
                CYBER_POLICY_SESSION_TTL,
            ),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::warn!(
                    account_id = %account.id(),
                    error = %error,
                    "OpenAI cyber policy exclusion write failed open"
                );
            }
            Err(_) => {
                tracing::warn!(
                    account_id = %account.id(),
                    timeout_ms = CYBER_POLICY_TIMEOUT.as_millis(),
                    "OpenAI cyber policy exclusion write timed out"
                );
            }
        }
    }

    pub(crate) async fn observe_cyber_policy_success(&self, scope: Option<&CodexCyberPolicyScope>) {
        let Some(scope) = scope.filter(|scope| scope.state.is_some()) else {
            return;
        };
        let Some(state) = scope.state.as_ref() else {
            return;
        };
        match tokio::time::timeout(
            CYBER_POLICY_TIMEOUT,
            self.session_exclusions
                .clear(&self.provider_kind, &scope.key, state.revision()),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                tracing::warn!(error = %error, "OpenAI cyber policy exclusion clear failed open");
            }
            Err(_) => {
                tracing::warn!(
                    timeout_ms = CYBER_POLICY_TIMEOUT.as_millis(),
                    "OpenAI cyber policy exclusion clear timed out"
                );
            }
        }
    }

    pub async fn record_failure(
        &self,
        account: &ProviderAccount,
        authentication: &CodexRuntimeAuthentication,
        failure: CodexAccountFailure,
        message: Option<String>,
    ) -> Result<(), CredentialSelectionError> {
        let _ = self
            .record_failure_outcome(account, authentication, failure, message)
            .await?;
        Ok(())
    }

    /// 返回 `Ok(true)` 表示失败已作用于当前有效凭据；`Ok(false)` 表示迟到的过期凭据失败已被忽略
    pub(crate) async fn record_failure_outcome(
        &self,
        account: &ProviderAccount,
        authentication: &CodexRuntimeAuthentication,
        failure: CodexAccountFailure,
        message: Option<String>,
    ) -> Result<bool, CredentialSelectionError> {
        let now = SystemTime::now();
        let message = message.filter(|value| !value.trim().is_empty());
        match failure {
            CodexAccountFailure::CredentialExpired => {
                self.record_credential_expiry(account, authentication, now, message)
                    .await
            }
            CodexAccountFailure::IdentityVerificationRequired => {
                self.apply_credential_state(
                    account,
                    CredentialState::Invalid,
                    AccountErrorReason::AccountUnverified,
                    now,
                    message,
                )
                .await?;
                Ok(true)
            }
            CodexAccountFailure::Banned => {
                self.apply_credential_state(
                    account,
                    CredentialState::Banned,
                    AccountErrorReason::AccountBanned,
                    now,
                    message,
                )
                .await?;
                Ok(true)
            }
            CodexAccountFailure::QuotaExhausted => {
                self.quota
                    .record_confirmed_exhaustion(
                        account,
                        QuotaState::exhausted(QuotaEvidence::PaymentRequired, now, None),
                    )
                    .await
                    .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?;
                Ok(true)
            }
            CodexAccountFailure::SpendLimitExceeded => {
                self.quota
                    .record_confirmed_exhaustion(
                        account,
                        QuotaState::exhausted(QuotaEvidence::ProviderDenied, now, None),
                    )
                    .await
                    .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?;
                Ok(true)
            }
            CodexAccountFailure::UsageLimitExhausted {
                reset_at,
                window_minutes,
            } => {
                self.quota
                    .record_confirmed_exhaustion(
                        account,
                        QuotaState::exhausted(QuotaEvidence::UsageLimitReached, now, reset_at)
                            .with_limit_window_minutes(window_minutes),
                    )
                    .await
                    .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?;
                Ok(true)
            }
            // 429：临时限流只写运行时冷却，不改变凭据或额度事实
            CodexAccountFailure::RateLimited { retry_after } => {
                self.quota
                    .apply_rate_limit_429(account, retry_after, now)
                    .await
                    .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?;
                Ok(true)
            }
            // Cloudflare 挑战：内存退避表（记录风险计数），不写账号事实
            CodexAccountFailure::CloudflareChallenge { retry_after } => {
                let delay = self
                    .feedback()
                    .challenge_delay(account.id(), now, retry_after);
                let recovery = now
                    .checked_add(delay)
                    .map_or(CookieRecovery::Clear, CookieRecovery::ExpireAt);
                self.apply_cookie_recovery(account, recovery).await?;
                Ok(true)
            }
            // Cloudflare 路径被封：连续超阈值才置 Invalid；否则内存退避
            CodexAccountFailure::CloudflarePathBlocked => {
                if self.feedback().path_block_reached_limit(account.id(), now) {
                    self.apply_credential_state(
                        account,
                        CredentialState::Invalid,
                        AccountErrorReason::CredentialInvalid,
                        now,
                        message,
                    )
                    .await?;
                }
                self.apply_cookie_recovery(account, CookieRecovery::Clear)
                    .await?;
                Ok(true)
            }
        }
    }

    async fn record_credential_expiry(
        &self,
        sent: &ProviderAccount,
        authentication: &CodexRuntimeAuthentication,
        now: SystemTime,
        message: Option<String>,
    ) -> Result<bool, CredentialSelectionError> {
        // 空闲时保持到期写入与恢复标记先于 RT exchange；租约忙也不能丢弃 401
        let guard = if sent.has_refresh_token() && authentication.oauth().is_some() {
            self.credential_mutation_guard(sent).await?
        } else {
            None
        };
        let result = async {
            let mut account = std::borrow::Cow::Borrowed(sent);
            let mut outcome = None;
            for _ in 0..=MAX_ACCOUNT_SNAPSHOT_RETRIES {
                match self
                    .apply_credential_expiry(&account, now, message.clone())
                    .await
                {
                    Ok(
                        action @ (CredentialExpiryAction::Applied
                        | CredentialExpiryAction::TriggerRefresh),
                    ) => {
                        outcome = Some(action);
                        break;
                    }
                    Ok(CredentialExpiryAction::Ignored)
                    | Err(CredentialSelectionError::RevisionConflict(_)) => (),
                    Err(error) => return Err(error),
                }
                // Cookie CAS 保留到期时间；若它先推进版本，只对仍是出站 AT 的新快照重试
                let Some(latest) = self
                    .current_account_for_token(sent.id(), authentication)
                    .await?
                else {
                    return Ok(None);
                };
                if latest.revision() == account.revision() {
                    return Ok(None);
                }
                account = std::borrow::Cow::Owned(latest);
            }
            outcome.map(Some).ok_or_else(|| {
                CredentialSelectionError::from(CredentialRepositoryError::RevisionConflict(None))
            })
        }
        .await;
        // Redis 租约的 Drop 仅异步 spawn 清理，必须显式等待 release 完成再唤醒即时 OAuth 刷新，避免自竞争租约
        if let Some(guard) = guard {
            release_credential_mutation_guard(sent.id(), guard, "credential_expiry").await;
        }
        let Some(action) = result? else {
            return Ok(false);
        };
        if action == CredentialExpiryAction::TriggerRefresh {
            self.trigger_oauth_refresh(sent.id().clone());
        }
        Ok(true)
    }

    async fn apply_credential_expiry(
        &self,
        account: &ProviderAccount,
        now: SystemTime,
        message: Option<String>,
    ) -> Result<CredentialExpiryAction, CredentialSelectionError> {
        let oauth_refreshable = account.authentication_kind() == CODEX_AUTHENTICATION_KIND_OAUTH
            && account.has_refresh_token();
        let expires_at = account
            .access_token_expires_at()
            .filter(|_| oauth_refreshable);
        let pending_refresh = oauth_refreshable
            .then(|| self.feedback().pending_refresh(account.id(), now))
            .flatten();
        if oauth_refreshable
            && expires_at.is_none_or(|expiry| expiry > now)
            && pending_refresh.is_none_or(|rejected| rejected >= account.revision())
        {
            // 资源服务拒绝未到期或无到期时间的 OAuth 访问令牌不能证明 refresh token 失效
            // 让访问令牌到期并交给 OAuth 续期，条件写入不影响已轮换的凭据
            let expired = self
                .repository
                .store()
                .expire_access_token(account, now)
                .await
                .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?;
            if !expired {
                return Ok(CredentialExpiryAction::Ignored);
            }
            self.feedback()
                .record_rejection(account.id(), account.revision(), now);
            tracing::info!(
                account_id = %account.id(),
                "OpenAI access token rejected before expiry; deferring to OAuth refresh"
            );
            return Ok(CredentialExpiryAction::TriggerRefresh);
        }
        let retain_for_refresh = expires_at.is_some_and(|expiry| expiry <= now)
            && refresh_recovery_deadline(expires_at).is_some_and(|deadline| deadline > now);
        let state = if retain_for_refresh {
            tracing::info!(
                account_id = %account.id(),
                access_token_expires_at = ?expires_at
                    .map(chrono::DateTime::<chrono::Utc>::from),
                recovery_deadline = ?refresh_recovery_deadline(expires_at)
                    .map(chrono::DateTime::<chrono::Utc>::from),
                "OpenAI access token expired; retaining account for bounded OAuth refresh recovery"
            );
            CredentialState::Ready
        } else {
            CredentialState::Expired
        };
        self.apply_credential_state(
            account,
            state,
            AccountErrorReason::AccessTokenExpired,
            now,
            message,
        )
        .await?;
        if let Some(rejected) = pending_refresh {
            self.feedback()
                .record_rejection(account.id(), rejected, now);
        }
        Ok(if retain_for_refresh {
            CredentialExpiryAction::TriggerRefresh
        } else {
            CredentialExpiryAction::Applied
        })
    }

    fn trigger_oauth_refresh(&self, account_id: ProviderAccountId) {
        struct InFlightGuard {
            in_flight:
                std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<ProviderAccountId>>>,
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

        let Some(refresh) = self.oauth_refresh.clone() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        {
            let mut in_flight = self
                .oauth_refresh_in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !in_flight.insert(account_id.clone()) {
                return;
            }
        }
        // 在 spawn 前构造 guard 并移入任务，即使任务在首次 poll 前被取消也能释放去重标记
        let in_flight_guard = InFlightGuard {
            in_flight: std::sync::Arc::clone(&self.oauth_refresh_in_flight),
            account_id: account_id.clone(),
        };
        let catalog = std::sync::Arc::clone(&self.catalog);
        drop(handle.spawn(async move {
            let _guard = in_flight_guard;
            let outcome = tokio::time::timeout(IMMEDIATE_OAUTH_REFRESH_TIMEOUT, async {
                let mut retry_delays = IMMEDIATE_OAUTH_REFRESH_LEASE_RETRY_DELAYS.into_iter();
                loop {
                    let result = refresh.refresh_account_now(&account_id).await;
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
                        && let Err(error) = catalog
                            .invalidate_accounts(std::slice::from_ref(&account_id))
                            .await
                    {
                        tracing::warn!(
                            account_id = %account_id,
                            error = %error,
                            "OpenAI immediate OAuth refresh catalog invalidation failed"
                        );
                    }
                    tracing::info!(
                        account_id = %account_id,
                        ?outcome,
                        "OpenAI immediate OAuth refresh wake-up completed"
                    );
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    tracing::warn!(
                        account_id = %account_id,
                        error = %error,
                        "OpenAI immediate OAuth refresh wake-up failed"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        account_id = %account_id,
                        timeout_ms = IMMEDIATE_OAUTH_REFRESH_TIMEOUT.as_millis(),
                        "OpenAI immediate OAuth refresh wake-up timed out"
                    );
                }
            }
        }));
    }

    async fn apply_credential_state(
        &self,
        account: &ProviderAccount,
        credential_state: CredentialState,
        error_reason: AccountErrorReason,
        observed_at: SystemTime,
        message: Option<String>,
    ) -> Result<(), CredentialSelectionError> {
        self.repository
            .apply_state_with_reason(
                account,
                credential_state,
                observed_at,
                Some(error_reason),
                message,
            )
            .await?;
        Ok(())
    }

    pub async fn record_success(
        &self,
        account: &ProviderAccount,
        sent_revision: CredentialRevision,
        authentication: &CodexRuntimeAuthentication,
    ) {
        let _ = self
            .record_success_confirmed(account, sent_revision, authentication)
            .await;
    }

    /// 统一账号成功反馈与显式会话 401 保护恢复，确保仅当前有效凭据且匹配代次的恢复成功才清除标记
    pub(crate) async fn record_lease_success(
        &self,
        lease: &CodexCredentialLease,
        active_account: &ProviderAccount,
    ) {
        let confirmed = self
            .record_success_confirmed(
                active_account,
                lease.account().revision(),
                lease.authentication(),
            )
            .await;
        if confirmed
            && let Some(session_key) = lease.auth_guard_session()
            && let Some(generation) = lease.admitted_auth_failure_generation()
        {
            self.clear_session_auth_failure(session_key, active_account.id(), generation);
        }
    }

    async fn record_success_confirmed(
        &self,
        account: &ProviderAccount,
        sent_revision: CredentialRevision,
        authentication: &CodexRuntimeAuthentication,
    ) -> bool {
        let boundary = self
            .feedback()
            .success_boundary(account.id(), SystemTime::now());
        let Ok(current) = self.current_account(account.id()).await else {
            return false;
        };
        if current.provider() != &self.provider_kind || !current.enabled() {
            return false;
        }
        let same_revision = current.revision() == account.revision();
        if same_revision {
            self.restore_recoverable_account_state(&current).await;
        }
        // Cookie 也会推进版本；版本不同时，只有出站 AT 仍在使用才承认这次成功
        let credential_current = same_revision
            || matches!(
                self.current_account_for_token(account.id(), authentication)
                    .await,
                Ok(Some(_))
            );
        if let Some(through) = boundary
            && credential_current
        {
            self.feedback()
                .confirm_success(account.id(), through, sent_revision);
        }
        credential_current
    }

    async fn current_account_for_token(
        &self,
        account_id: &ProviderAccountId,
        authentication: &CodexRuntimeAuthentication,
    ) -> Result<Option<ProviderAccount>, CredentialSelectionError> {
        let Some(sent) = authentication.oauth() else {
            return Ok(None);
        };
        let loaded = self
            .repository
            .store()
            .load_current_credential(account_id)
            .await
            .map_err(|error| CredentialSelectionError::Store(ErrorSource::new(error)))?;
        let runtime = self.repository.decode_runtime_credential(&loaded)?;
        Ok((loaded.account.enabled()
            && runtime.authentication.oauth().is_some_and(|oauth| {
                oauth.access_token.expose_secret() == sent.access_token.expose_secret()
            }))
        .then_some(loaded.account))
    }

    async fn restore_recoverable_account_state(&self, current: &ProviderAccount) {
        let observed_at = SystemTime::now();
        if current.credential_state() != CredentialState::Ready
            && let Err(error) = self
                .repository
                .apply_state(current, CredentialState::Ready, observed_at)
                .await
        {
            tracing::warn!(
                account_id = %current.id(),
                error = %error,
                "OpenAI credential recovery after successful upstream response failed"
            );
        }
        if let Err(error) = self
            .quota
            .record_successful_inference(current, observed_at)
            .await
        {
            tracing::warn!(
                account_id = %current.id(),
                error = %error,
                "OpenAI quota recovery after successful upstream response failed"
            );
        }
    }

    pub async fn current_account(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<ProviderAccount, CredentialSelectionError> {
        self.repository
            .store()
            .get_account(account_id)
            .await
            .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?
            .ok_or(CredentialSelectionError::InvalidCredential(None))
    }

    pub async fn capture_response_cookies(
        &self,
        account: &ProviderAccount,
        response_origin: &Url,
        headers: &[String],
    ) -> Result<CodexCookieCaptureOutcome, CredentialSelectionError> {
        if account.authentication_kind() != CODEX_AUTHENTICATION_KIND_OAUTH {
            return Ok(CodexCookieCaptureOutcome {
                credential_revision: None,
                rejected: headers.len(),
            });
        }
        let parsed = self.cookie_policy.parse_response_headers(
            account.id().as_str(),
            account.revision().get(),
            response_origin,
            headers,
            chrono::Utc::now(),
        );
        if parsed.inputs.is_empty() {
            return Ok(CodexCookieCaptureOutcome {
                credential_revision: None,
                rejected: parsed.rejected,
            });
        }
        let Some(guard) = self.credential_mutation_guard(account).await? else {
            // 刷新正在交换或提交 token，跳过可由后续响应再次捕获的 Cookie
            return Ok(CodexCookieCaptureOutcome {
                credential_revision: None,
                rejected: parsed.rejected,
            });
        };
        let result = async {
            let mut data = self.repository.cookie_data(account).await?;
            let Some(cookies) = data.cookies_mut() else {
                return Ok(CodexCookieCaptureOutcome {
                    credential_revision: None,
                    rejected: headers.len(),
                });
            };
            for input in parsed.inputs {
                let scope = self.cookie_policy.validate_capture(
                    &input.response_origin,
                    input.domain_attribute.as_deref(),
                    &input.name,
                    &input.path,
                )?;
                cookies.retain(|cookie| {
                    !(cookie.name == input.name
                        && cookie.domain == scope.domain
                        && cookie.path == input.path)
                });
                if !input.delete {
                    cookies.push(CodexCookie {
                        name: input.name,
                        value: input.value.expose_secret().to_owned(),
                        domain: scope.domain,
                        path: input.path,
                        host_only: scope.host_only,
                        secure: input.secure,
                        expires_at: input.expires_at,
                    });
                }
            }
            let revision = self.persist_cookie_data(data).await?;
            Ok(CodexCookieCaptureOutcome {
                credential_revision: Some(revision.get()),
                rejected: parsed.rejected,
            })
        }
        .await;
        release_credential_mutation_guard(account.id(), guard, "capture_response_cookies").await;
        result
    }

    async fn persist_cookie_data(
        &self,
        data: CookieDataUpdate<'_>,
    ) -> Result<CredentialRevision, CredentialSelectionError> {
        let publication = self
            .catalog
            .begin_cookie_update(data.account())
            .map_err(|e| CredentialSelectionError::Store(ErrorSource::new(e)))?;
        let outcome = self.repository.compare_and_swap_cookie_data(data).await?;
        publication.committed(outcome);
        Ok(outcome.revision)
    }

    fn feedback(&self) -> std::sync::MutexGuard<'_, RecoveryFeedback> {
        self.recovery_feedback
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Cookie 写回不能推进正在交换 RT 的凭据版本
    async fn credential_mutation_guard(
        &self,
        account: &ProviderAccount,
    ) -> Result<Option<Box<dyn ProviderLeaseGuard>>, CredentialSelectionError> {
        match self
            .leases
            .try_acquire(ProviderLeaseRequest::Refresh(
                ProviderRefreshLeaseRequest::new(account.id().clone(), account.revision()),
            ))
            .await
            .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?
        {
            ProviderLeaseAcquisition::Acquired(guard) => Ok(Some(guard)),
            ProviderLeaseAcquisition::Busy { .. } => Ok(None),
        }
    }

    async fn apply_cookie_recovery(
        &self,
        account: &ProviderAccount,
        recovery: CookieRecovery,
    ) -> Result<(), CredentialSelectionError> {
        let Some(guard) = self.credential_mutation_guard(account).await? else {
            return Ok(());
        };
        let result = async {
            let mut data = self.repository.cookie_data(account).await?;
            let Some(cookies) = data.cookies_mut() else {
                return Ok(());
            };
            if cookies.is_empty() {
                return Ok(());
            }
            match recovery {
                CookieRecovery::ExpireAt(expires_at) => {
                    let expires_at = chrono::DateTime::<chrono::Utc>::from(expires_at);
                    for cookie in cookies {
                        cookie.expires_at = Some(
                            cookie
                                .expires_at
                                .map_or(expires_at, |current| current.min(expires_at)),
                        );
                    }
                }
                CookieRecovery::Clear => cookies.clear(),
            }
            self.persist_cookie_data(data).await?;
            Ok(())
        }
        .await;
        release_credential_mutation_guard(account.id(), guard, "apply_cookie_recovery").await;
        result
    }
}

async fn release_credential_mutation_guard(
    account_id: &ProviderAccountId,
    guard: Box<dyn ProviderLeaseGuard>,
    operation: &'static str,
) {
    if let Err(error) = guard.release().await {
        tracing::warn!(
            account_id = %account_id,
            operation,
            error = %error,
            "OpenAI credential mutation refresh lease release failed"
        );
    }
}
