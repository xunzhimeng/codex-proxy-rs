//! 额度权威读取、刷新、错误反馈与服务组装

use super::*;
use gateway_core::lifecycle::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuotaRefreshAuthority {
    ObserveAccess,
    PreserveAccess,
}

struct FetchedCodexQuota {
    account: ProviderAccount,
    value: Value,
}

enum CodexQuotaFetchError {
    InvalidCredential,
    Upstream {
        account: Box<ProviderAccount>,
        error: Box<CodexClientError>,
    },
}

/// 客户端错误携带的 HTTP 状态码；传输失败等为 `None`
fn upstream_error_status(error: &CodexClientError) -> Option<u16> {
    match error {
        CodexClientError::Upstream { status, .. } => Some(status.as_u16()),
        _ => None,
    }
}

fn is_authoritative_openai_url(base_url: &str, target_url: &str) -> bool {
    let (Ok(base), Ok(target)) = (
        reqwest::Url::parse(base_url),
        reqwest::Url::parse(target_url),
    ) else {
        return false;
    };
    if !target.username().is_empty() || target.password().is_some() {
        return false;
    }
    let (Some(base_host), Some(target_host)) = (base.host_str(), target.host_str()) else {
        return false;
    };
    if target.scheme() != base.scheme()
        || !target_host.eq_ignore_ascii_case(base_host)
        || target.port_or_known_default() != base.port_or_known_default()
    {
        return false;
    }
    let base_path = base.path().trim_end_matches('/');
    let target_path = target.path();
    target_path == base_path
        || target_path
            .strip_prefix(base_path)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_in_refresh_backoff(account: &ProviderAccount, observed_at: SystemTime) -> bool {
    account
        .next_refresh_at()
        .is_some_and(|retry_at| retry_at > observed_at)
}

fn eligible_for_immediate_refresh(account: &ProviderAccount) -> bool {
    account.provider().as_str() == "openai"
        && account.authentication_kind() == crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH
        && account.has_refresh_token()
        && matches!(
            account.credential_state(),
            CredentialState::Ready | CredentialState::Unknown
        )
}

fn log_suppressed_refresh_wakeup(
    account: &ProviderAccount,
    source: crate::credential::refresh::ImmediateRefreshSource,
) {
    tracing::info!(
        account_id = %account.id(),
        credential_revision = account.revision().get(),
        trigger_source = source.as_str(),
        credential_state = ?account.credential_state(),
        next_refresh_at = ?account.next_refresh_at().map(chrono::DateTime::<chrono::Utc>::from),
        "OpenAI 401 refresh wake-up suppressed by credential state or backoff"
    );
}

impl CodexCredentialQuotaService {
    pub(super) async fn global_profile_client(
        &self,
    ) -> Result<CodexBackendClient, CodexCredentialQuotaError> {
        self.account_profile_client(None).await
    }

    pub(super) async fn account_profile_client(
        &self,
        account_profile: Option<&gateway_core::account::OpaqueProviderData>,
    ) -> Result<CodexBackendClient, CodexCredentialQuotaError> {
        let profile = self
            .profile
            .resolve_account_request_profile(self.runtime_policy.as_ref(), account_profile)
            .await
            .map_err(CodexCredentialQuotaError::Profile)?;
        Ok(CodexBackendClient::new(
            self.http.clone(),
            self.base_url.clone(),
            self.profile.clone(),
        )
        .with_request_profile(profile))
    }

    pub fn new(
        repository: CodexCredentialRepository,
        profile: CodexWireProfileState,
        http: Client,
        base_url: String,
        cooldowns: Arc<dyn ProviderCooldownPort>,
        runtime_policy: Arc<dyn ProviderRuntimePolicyPort>,
        timezone: gateway_core::time::DeploymentTimeZone,
    ) -> Self {
        Self {
            store: Arc::clone(repository.store()),
            repository,
            profile,
            http,
            base_url,
            cooldowns,
            runtime_policy,
            timezone,
            scheduling: CodexQuotaSchedulingProjection::default(),
            reset_consume_locks: ResetCreditLocks::default(),
            initial_sync_delays: Arc::new(|| {
                crate::jitter::uniform_delay(
                    crate::jitter::random_u64(),
                    INITIAL_QUOTA_SYNC_MAX_START_DELAY,
                )
            }),
            egress_spacing: QUOTA_EGRESS_SPACING,
            last_egress_at: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            infra_cookies: Arc::new(super::super::InfraCookiePool::default()),
            oauth_refresh: OnceLock::new(),
        }
    }

    /// 绑定 `wham/usage` 命中 HTTP 401 `token_revoked` 后的即时非阻塞 OAuth 刷新唤醒服务
    pub fn bind_oauth_refresh(
        &self,
        refresh: Arc<crate::credential::refresh::CodexCredentialRefreshService>,
        catalog: Option<Arc<crate::credential::catalog::CodexCredentialCatalogService>>,
    ) {
        let _ = self.oauth_refresh.set((refresh, catalog));
    }

    fn trigger_oauth_refresh(
        &self,
        account: &ProviderAccount,
        observed_at: SystemTime,
        source: crate::credential::refresh::ImmediateRefreshSource,
    ) {
        if !eligible_for_immediate_refresh(account) || is_in_refresh_backoff(account, observed_at) {
            log_suppressed_refresh_wakeup(account, source);
            return;
        }
        if let Some((refresh, catalog)) = self.oauth_refresh.get() {
            refresh.spawn_immediate_refresh(account.id().clone(), catalog.clone(), source);
        }
    }

    async fn confirm_already_expired_for_wakeup(
        &self,
        account: &ProviderAccount,
        observed_at: SystemTime,
    ) -> Result<Option<(ProviderAccount, SystemTime)>, gateway_core::error::StoreError> {
        let Some(latest) = self.store.get_account(account.id()).await? else {
            return Ok(None);
        };
        let check_at = SystemTime::now().max(observed_at);
        if latest.revision() == account.revision()
            && eligible_for_immediate_refresh(&latest)
            && latest
                .access_token_expires_at()
                .is_some_and(|expires_at| expires_at <= check_at)
            && !is_in_refresh_backoff(&latest, check_at)
        {
            Ok(Some((latest, check_at)))
        } else {
            Ok(None)
        }
    }

    /// 插件受管账号 HTTP 观测到权威端点 401 时，按凭据版本钳位 AT 过期并唤醒即时刷新
    pub(crate) async fn report_auth_rejection(
        &self,
        account_id: &ProviderAccountId,
        expected_revision: CredentialRevision,
        target_url: &str,
        status: u16,
    ) -> Result<bool, CodexCredentialQuotaError> {
        if status != 401 || !is_authoritative_openai_url(&self.base_url, target_url) {
            return Ok(false);
        }
        let Some(account) = self.store.get_account(account_id).await? else {
            return Ok(false);
        };
        if !eligible_for_immediate_refresh(&account) || account.revision() != expected_revision {
            return Ok(false);
        }
        let observed_at = SystemTime::now();
        let source = crate::credential::refresh::ImmediateRefreshSource::PluginReport;
        if is_in_refresh_backoff(&account, observed_at) {
            log_suppressed_refresh_wakeup(&account, source);
            return Ok(false);
        }
        let expired = self
            .store
            .expire_access_token(&account, observed_at)
            .await?;
        if expired {
            let target_path = reqwest::Url::parse(target_url)
                .ok()
                .map(|url| url.path().to_owned());
            tracing::info!(
                account_id = %account.id(),
                credential_revision = account.revision().get(),
                trigger_source = source.as_str(),
                target_path = ?target_path,
                "OpenAI plugin reported authoritative 401; expired access token for refresh wake-up"
            );
            self.trigger_oauth_refresh(&account, observed_at, source);
            return Ok(true);
        }
        if let Some((latest, check_at)) = self
            .confirm_already_expired_for_wakeup(&account, observed_at)
            .await?
        {
            let target_path = reqwest::Url::parse(target_url)
                .ok()
                .map(|url| url.path().to_owned());
            tracing::info!(
                account_id = %latest.id(),
                credential_revision = latest.revision().get(),
                trigger_source = source.as_str(),
                target_path = ?target_path,
                "OpenAI plugin reported authoritative 401; access token already expired, waking immediate refresh"
            );
            self.trigger_oauth_refresh(&latest, check_at, source);
            return Ok(true);
        }
        Ok(false)
    }

    /// 注入首查随机延迟采样器（测试用确定性节奏）；生产默认均匀
    /// `[0, INITIAL_QUOTA_SYNC_MAX_START_DELAY)`，零延迟等价旧行为
    #[doc(hidden)]
    pub fn with_initial_sync_delays(mut self, delays: CodexInitialSyncDelays) -> Self {
        self.initial_sync_delays = delays;
        self
    }

    /// 覆盖同出站代理出口的后台额度刷新错峰间隔（供测试注入确定性节奏）
    #[doc(hidden)]
    pub fn with_egress_spacing(mut self, spacing: Duration) -> Self {
        self.egress_spacing = spacing;
        self
    }

    pub(crate) fn with_infra_cookies(
        mut self,
        infra_cookies: Arc<super::super::InfraCookiePool>,
    ) -> Self {
        self.infra_cookies = infra_cookies;
        self
    }

    /// 真实推理错误只更新额度访问事实，不伪造 Provider JSON 或展示百分比
    pub(crate) async fn record_confirmed_exhaustion(
        &self,
        account: &ProviderAccount,
        state: QuotaState,
    ) -> Result<(), CodexCredentialQuotaError> {
        let outcome = self
            .store
            .apply_quota_access(QuotaAccessChange {
                account_id: account.id().clone(),
                expected_revision: account.revision(),
                state,
            })
            .await?;
        if outcome == QuotaWriteOutcome::Conflict {
            return Err(CodexCredentialQuotaError::RevisionConflict);
        }
        Ok(())
    }

    /// 成功推理解除账号级 429 冷却；OAuth 额度由额度观测维护
    pub async fn record_successful_inference(
        &self,
        account: &ProviderAccount,
        observed_at: SystemTime,
    ) -> Result<(), CodexCredentialQuotaError> {
        if account.authentication_kind() != crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH
            && account.quota().is_exhausted()
        {
            let outcome = self
                .store
                .apply_quota_access(QuotaAccessChange {
                    account_id: account.id().clone(),
                    expected_revision: account.revision(),
                    state: QuotaState::allowed(observed_at),
                })
                .await?;
            if outcome == QuotaWriteOutcome::Conflict {
                return Err(CodexCredentialQuotaError::RevisionConflict);
            }
        }
        self.cooldowns
            .clear_after_success(account.id(), account.revision())
            .await
            .map_err(|error| CodexCredentialQuotaError::Store {
                detail: error.to_string(),
            })?;
        Ok(())
    }

    pub async fn synchronize(&self) -> Result<CodexQuotaSyncSummary, CodexCredentialQuotaError> {
        self.synchronize_at(SystemTime::now()).await
    }

    /// 按本轮调度时刻选择到期账号；实际 HTTP 观察与落库仍使用发生时刻
    pub async fn synchronize_at(
        &self,
        now: SystemTime,
    ) -> Result<CodexQuotaSyncSummary, CodexCredentialQuotaError> {
        self.synchronize_until(now, &CancellationToken::new()).await
    }

    pub async fn synchronize_until(
        &self,
        now: SystemTime,
        cancellation: &CancellationToken,
    ) -> Result<CodexQuotaSyncSummary, CodexCredentialQuotaError> {
        let mut summary = CodexQuotaSyncSummary::default();
        let Some(accounts) = cancellation
            .run_until_cancelled(self.repository.list_for_provider(true))
            .await
        else {
            return Ok(summary);
        };
        let mut accounts = accounts?;
        accounts.retain(|account| {
            account.authentication_kind() == crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH
        });
        let account_ids = accounts
            .iter()
            .map(|account| account.id().clone())
            .collect::<Vec<_>>();
        let Some(observed) = cancellation
            .run_until_cancelled(self.store.get_quotas(&account_ids))
            .await
        else {
            return Ok(summary);
        };
        let observed = observed?;
        let observed_snapshots = observed
            .iter()
            .filter_map(|obs| {
                quota_snapshot_from_observation(obs)
                    .map(|snapshot| (obs.account_id.clone(), snapshot))
            })
            .collect::<BTreeMap<_, _>>();
        let observed_ids = observed
            .into_iter()
            .map(|observation| observation.account_id)
            .collect::<BTreeSet<_>>();
        let initial = self.scheduling.reserve_initial_refreshes(
            &accounts,
            &observed_ids,
            now,
            self.initial_sync_delays.as_ref(),
        );
        // 本轮首查后仍无快照的账号需要重排随机延迟。
        let mut pending_initial: BTreeSet<ProviderAccountId> =
            initial.iter().map(|account| account.id().clone()).collect();
        let periodic =
            self.scheduling
                .reserve_periodic_refreshes(accounts, &observed_snapshots, now);
        let accounts = initial
            .into_iter()
            .chain(periodic)
            .fold(BTreeMap::new(), |mut unique, account| {
                unique.insert(account.id().clone(), account);
                unique
            })
            .into_values()
            .collect::<Vec<_>>();
        if accounts.is_empty() {
            return Ok(summary);
        }
        let client = match cancellation
            .run_until_cancelled(self.global_profile_client())
            .await
        {
            Some(Ok(client)) => client,
            other => {
                // 身份配置失败尚未发出请求，也需要释放已预留的首查任务
                self.scheduling.defer_failed_initial_refreshes(
                    &pending_initial,
                    self.initial_sync_delays.as_ref(),
                );
                return other.transpose().map(|_| summary);
            }
        };
        // 按出站代理出口轮转交错排列，避免连续请求打在同一共享代理 IP 上
        let accounts = interleave_accounts_by_egress(accounts);
        for account in accounts {
            let egress_key = account
                .outbound_proxy()
                .and_then(crate::credential::proxy_egress_key);
            if !self.egress_spacing.is_zero() {
                let wait = {
                    let last = self
                        .last_egress_at
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    last.get(&egress_key).and_then(|prev| {
                        let next_at = *prev + self.egress_spacing;
                        next_at.checked_duration_since(tokio::time::Instant::now())
                    })
                };
                if let Some(delay) = wait
                    && !delay.is_zero()
                    && cancellation
                        .run_until_cancelled(tokio::time::sleep(delay))
                        .await
                        .is_none()
                {
                    break;
                }
            }
            let observed_at = SystemTime::now();
            let account_client = if let Some(account_profile) = account.client_profile() {
                match cancellation
                    .run_until_cancelled(self.account_profile_client(Some(account_profile)))
                    .await
                {
                    Some(Ok(account_client)) => Some(account_client),
                    Some(Err(error)) => {
                        summary.transient += 1;
                        tracing::warn!(
                            account_id = %account.id(),
                            %error,
                            "OpenAI quota refresh skipped due to invalid account client profile"
                        );
                        continue;
                    }
                    None => break,
                }
            } else {
                None
            };
            let usage_client = account_client.as_ref().unwrap_or(&client);
            // 查询及其重试可以取消，已取得的额度事实继续完成本账号写入
            let Some(usage) = cancellation
                .run_until_cancelled(self.fetch_usage(usage_client, &account))
                .await
            else {
                break;
            };
            self.last_egress_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(egress_key, tokio::time::Instant::now());
            match usage {
                Ok(FetchedCodexQuota { account, value }) => {
                    // 单账号解析或落库失败只影响该账号；其余账号继续同步
                    match self
                        .persist_fetched_quota(
                            &account,
                            &value,
                            observed_at,
                            QuotaRefreshAuthority::ObserveAccess,
                        )
                        .await
                    {
                        Ok(snapshot) => {
                            if snapshot.quota().is_exhausted() {
                                summary.exhausted += 1;
                            } else {
                                summary.updated += 1;
                            }
                            pending_initial.remove(account.id());
                        }
                        Err(CodexCredentialQuotaError::RevisionConflict) => {
                            summary.stale += 1;
                            pending_initial.remove(account.id());
                        }
                        Err(error) => {
                            summary.transient += 1;
                            tracing::warn!(
                                account_id = %account.id(),
                                error = %error,
                                "OpenAI quota synchronization skipped one account"
                            );
                        }
                    }
                }
                Err(CodexQuotaFetchError::InvalidCredential) => {
                    summary.stale += 1;
                }
                Err(CodexQuotaFetchError::Upstream { account, error }) => {
                    match classify_quota_endpoint_failure(&error) {
                        Some(QuotaEndpointFailure::Exhausted(evidence)) => {
                            summary.exhausted += 1;
                            if let Err(write_error) = self
                                .record_confirmed_exhaustion(
                                    &account,
                                    QuotaState::exhausted(evidence, observed_at, None),
                                )
                                .await
                            {
                                summary.transient += 1;
                                tracing::warn!(
                                    account_id = %account.id(),
                                    error = %write_error,
                                    "OpenAI quota exhaustion fact write failed"
                                );
                            }
                        }
                        Some(QuotaEndpointFailure::AccessTokenRevoked) => {
                            let source =
                                crate::credential::refresh::ImmediateRefreshSource::QuotaPoll;
                            if is_in_refresh_backoff(&account, observed_at) {
                                summary.stale += 1;
                                log_suppressed_refresh_wakeup(&account, source);
                            } else {
                                match self.store.expire_access_token(&account, observed_at).await {
                                    Ok(true) => {
                                        summary.revoked += 1;
                                        tracing::info!(
                                            account_id = %account.id(),
                                            credential_revision = account.revision().get(),
                                            trigger_source = source.as_str(),
                                            "OpenAI quota poll returned 401 token_revoked; expired access token for refresh wake-up"
                                        );
                                        self.trigger_oauth_refresh(&account, observed_at, source);
                                    }
                                    Ok(false) => {
                                        match self
                                            .confirm_already_expired_for_wakeup(
                                                &account,
                                                observed_at,
                                            )
                                            .await
                                        {
                                            Ok(Some((latest, check_at))) => {
                                                summary.stale += 1;
                                                tracing::info!(
                                                    account_id = %latest.id(),
                                                    credential_revision = latest.revision().get(),
                                                    trigger_source = source.as_str(),
                                                    "OpenAI quota poll returned 401 token_revoked; access token already expired, waking immediate refresh"
                                                );
                                                self.trigger_oauth_refresh(
                                                    &latest, check_at, source,
                                                );
                                            }
                                            Ok(None) => summary.stale += 1,
                                            Err(error) => {
                                                summary.transient += 1;
                                                tracing::warn!(
                                                    account_id = %account.id(),
                                                    %error,
                                                    "OpenAI quota poll failed to reload account after idempotent access token expiry"
                                                );
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        summary.transient += 1;
                                        tracing::warn!(account_id = %account.id(), %error, "OpenAI access token expiry write failed");
                                    }
                                }
                            }
                        }
                        Some(QuotaEndpointFailure::Credential { state, reason }) => {
                            summary.banned += 1;
                            self.persist_credential_failure(&account, state, reason, observed_at)
                                .await;
                        }
                        None => {
                            summary.transient += 1;
                            tracing::warn!(
                                account_id = %account.id(),
                                error = %error,
                                upstream_status = upstream_error_status(&error),
                                upstream_code = ?upstream_error_code(&error),
                                "OpenAI quota upstream rejection; refresh cycle will retry later"
                            );
                        }
                    }
                }
            }
        }
        // 首查失败或未能落库的账号重排随机延迟；已成功落库的账号由快照事实自然退出首查路径。
        self.scheduling
            .defer_failed_initial_refreshes(&pending_initial, self.initial_sync_delays.as_ref());
        Ok(summary)
    }

    #[must_use]
    pub fn runtime_policy(&self) -> &Arc<dyn ProviderRuntimePolicyPort> {
        &self.runtime_policy
    }

    /// 真实 429 的单一事实入口：写入 Redis 临时限流冷却（`until = now + retry_after`）
    /// 凭据与额度主窗口（额度重置时间）都不改变——临时限流是独立维度，
    /// 到期由 Redis key 过期自动解除，不污染配额耗尽状态
    /// 已有更晚的冷却不会被缩短（put_if_later）
    pub async fn apply_rate_limit_429(
        &self,
        account: &ProviderAccount,
        retry_after: Option<Duration>,
        observed_at: SystemTime,
    ) -> Result<(), CodexCredentialQuotaError> {
        let until = observed_at
            .checked_add(retry_after.unwrap_or(DEFAULT_RATE_LIMIT_COOLDOWN))
            .unwrap_or(observed_at);
        self.cooldowns
            .put_if_later(ProviderCooldown::new(
                account.id().clone(),
                account.revision(),
                until,
            ))
            .await
            .map_err(|error| CodexCredentialQuotaError::Store {
                detail: error.to_string(),
            })?;
        Ok(())
    }

    /// 读取单账号最后一次落库的 Provider quota，并由 Codex 域解析展示窗口
    pub async fn read_account(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<Option<CodexAccountQuotaSnapshot>, CodexCredentialQuotaError> {
        let account = self
            .store
            .get_account(account_id)
            .await?
            .filter(|account| account.provider().as_str() == "openai")
            .ok_or(CodexCredentialQuotaError::NotFound)?;
        self.read_snapshot_for(&account).await
    }

    pub(crate) async fn read_snapshot_for(
        &self,
        account: &ProviderAccount,
    ) -> Result<Option<CodexAccountQuotaSnapshot>, CodexCredentialQuotaError> {
        Ok(self.read_snapshot_with_base(account).await?.1)
    }

    async fn read_snapshot_with_base(
        &self,
        account: &ProviderAccount,
    ) -> Result<
        (Option<QuotaObservation>, Option<CodexAccountQuotaSnapshot>),
        CodexCredentialQuotaError,
    > {
        if account.provider().as_str() != "openai" {
            return Err(CodexCredentialQuotaError::NotFound);
        }
        let account_id = account.id();
        let observation = self
            .store
            .get_quotas(std::slice::from_ref(account_id))
            .await?
            .into_iter()
            .next();
        let snapshot = match &observation {
            Some(obs) => self.project_observation(account_id, account.revision(), obs)?,
            None => None,
        };
        Ok((observation, snapshot))
    }

    /// 单账号与目录批量读取共用 revision 校验、窗口解释及调度信号更新
    pub(crate) fn project_observation(
        &self,
        account_id: &ProviderAccountId,
        revision: CredentialRevision,
        observation: &QuotaObservation,
    ) -> Result<Option<CodexAccountQuotaSnapshot>, CodexCredentialQuotaError> {
        if observation.account_id != *account_id || observation.expected_revision != revision {
            return Err(CodexCredentialQuotaError::RevisionConflict);
        }
        if observation.quota.expose_to_provider().is_empty() {
            return Ok(None);
        }
        let snapshot = quota_snapshot_from_observation(observation)
            .ok_or(CodexCredentialQuotaError::InvalidCredentialData)?;
        self.scheduling.observe(&snapshot);
        Ok(Some(snapshot))
    }

    /// 只刷新指定账号，revision-fenced 写入动态 Provider JSON 后返回解析快照
    pub async fn refresh_account(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<CodexAccountQuotaSnapshot, CodexCredentialQuotaError> {
        self.refresh_account_snapshot(account_id, QuotaRefreshAuthority::ObserveAccess)
            .await
    }

    /// 真实限额失败后的异步回读仅允许明确可用的点数恢复访问，套餐状态仍保留失败保护
    pub(crate) async fn refresh_account_after_failure(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<CodexAccountQuotaSnapshot, CodexCredentialQuotaError> {
        self.refresh_account_snapshot(account_id, QuotaRefreshAuthority::PreserveAccess)
            .await
    }

    async fn refresh_account_snapshot(
        &self,
        account_id: &ProviderAccountId,
        authority: QuotaRefreshAuthority,
    ) -> Result<CodexAccountQuotaSnapshot, CodexCredentialQuotaError> {
        let account = self
            .store
            .get_account(account_id)
            .await?
            .filter(|account| account.provider().as_str() == "openai")
            .ok_or(CodexCredentialQuotaError::NotFound)?;
        if account.authentication_kind() != crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH {
            return Err(CodexCredentialQuotaError::NotFound);
        }
        let observed_at = SystemTime::now();
        if !access_token_is_current(&account, observed_at) {
            return Err(CodexCredentialQuotaError::CredentialRefreshRequired);
        }
        let client = self
            .account_profile_client(account.client_profile())
            .await?;
        let FetchedCodexQuota { account, value } = match self.fetch_usage(&client, &account).await {
            Ok(fetched) => fetched,
            Err(CodexQuotaFetchError::InvalidCredential) => {
                return Err(CodexCredentialQuotaError::InvalidCredentialData);
            }
            Err(CodexQuotaFetchError::Upstream { account, error }) => {
                match classify_quota_endpoint_failure(&error) {
                    Some(QuotaEndpointFailure::Exhausted(evidence)) => {
                        self.record_confirmed_exhaustion(
                            &account,
                            QuotaState::exhausted(evidence, observed_at, None),
                        )
                        .await?;
                    }
                    Some(QuotaEndpointFailure::AccessTokenRevoked) => {
                        let source = crate::credential::refresh::ImmediateRefreshSource::QuotaRead;
                        if is_in_refresh_backoff(&account, observed_at) {
                            log_suppressed_refresh_wakeup(&account, source);
                        } else if self
                            .store
                            .expire_access_token(&account, observed_at)
                            .await?
                        {
                            tracing::info!(
                                account_id = %account.id(),
                                credential_revision = account.revision().get(),
                                trigger_source = source.as_str(),
                                "OpenAI quota read returned 401 token_revoked; expired access token for refresh wake-up"
                            );
                            self.trigger_oauth_refresh(&account, observed_at, source);
                        } else if let Some((latest, check_at)) = self
                            .confirm_already_expired_for_wakeup(&account, observed_at)
                            .await?
                        {
                            tracing::info!(
                                account_id = %latest.id(),
                                credential_revision = latest.revision().get(),
                                trigger_source = source.as_str(),
                                "OpenAI quota read returned 401 token_revoked; access token already expired, waking immediate refresh"
                            );
                            self.trigger_oauth_refresh(&latest, check_at, source);
                        }
                    }
                    Some(QuotaEndpointFailure::Credential { state, reason }) => {
                        self.persist_credential_failure(&account, state, reason, observed_at)
                            .await;
                    }
                    None => {}
                }
                return Err(CodexCredentialQuotaError::Upstream {
                    detail: error.to_string(),
                    status: upstream_error_status(&error),
                    code: upstream_error_code(&error),
                });
            }
        };
        self.persist_fetched_quota(&account, &value, observed_at, authority)
            .await
    }

    // 策略可在请求期间变更，冲突时只重读本地账号，不能将旧凭据的响应套用到新凭据
    pub(super) async fn quota_merge_account<'a>(
        &self,
        original: &'a ProviderAccount,
        attempt: usize,
    ) -> Result<std::borrow::Cow<'a, ProviderAccount>, CodexCredentialQuotaError> {
        if attempt == 0 {
            return Ok(std::borrow::Cow::Borrowed(original));
        }
        self.store
            .get_account(original.id())
            .await?
            .filter(|current| {
                current.provider() == original.provider()
                    && current.revision() == original.revision()
            })
            .map(std::borrow::Cow::Owned)
            .ok_or(CodexCredentialQuotaError::RevisionConflict)
    }

    async fn persist_fetched_quota(
        &self,
        account: &ProviderAccount,
        value: &Value,
        observed_at: SystemTime,
        authority: QuotaRefreshAuthority,
    ) -> Result<CodexAccountQuotaSnapshot, CodexCredentialQuotaError> {
        for attempt in 0..QUOTA_MERGE_ATTEMPTS {
            let account = self.quota_merge_account(account, attempt).await?;
            let mut object = normalize_quota_window_placeholders(
                value
                    .as_object()
                    .cloned()
                    .ok_or(CodexCredentialQuotaError::InvalidCredentialData)?,
            );
            object.remove(RECOVERY_FIELD);
            object.remove(BUCKET_USAGE_FIELD);
            object.remove(LIMIT_EVIDENCE_FIELD);
            object.remove(WEEKLY_PROGRESS_FIELD);
            let (existing, previous) = self.read_snapshot_with_base(&account).await?;
            let base = QuotaMergeBase {
                observed_at: existing.as_ref().map(|obs| obs.observed_at),
            };
            let mut snapshot_at = observed_at;
            if let Some(current) = existing.filter(|obs| obs.observed_at >= observed_at) {
                if authority != QuotaRefreshAuthority::ObserveAccess
                    || !document::can_merge_delayed_general(&current, observed_at)
                {
                    return Err(CodexCredentialQuotaError::RevisionConflict);
                }
                snapshot_at = current.observed_at;
                object = document::merge_delayed_usage(current, object)
                    .ok_or(CodexCredentialQuotaError::RevisionConflict)?;
            }
            document::record_general_time(&mut object, snapshot_at, Some(observed_at));
            let mut snapshot = parse_account_quota_snapshot(
                account.id().clone(),
                account.revision(),
                observed_at,
                &Value::Object(object.clone()),
            )?;
            // 请求使用证据与上游比例分开保留，0% 取整不能让主动刷新抹掉已发生的请求
            if let Some(previous) = &previous {
                snapshot.last_used_at.clone_from(&previous.last_used_at);
                if !snapshot.last_used_at.is_empty() {
                    object.insert(
                        BUCKET_USAGE_FIELD.into(),
                        serde_json::json!(snapshot.last_used_at),
                    );
                }
            }
            // 失败后回读只允许明确可用的点数恢复访问，套餐 allowed 仍可能滞后
            let observe_access = matches!(authority, QuotaRefreshAuthority::ObserveAccess)
                || (account.auto_use_quota_credits() && snapshot.credits_usable());
            if account.quota().is_exhausted() && !observe_access {
                if self
                    .store
                    .touch_quota_observation(QuotaObservationTouch {
                        account_id: account.id().clone(),
                        expected_revision: account.revision(),
                        observed_at,
                    })
                    .await?
                    == QuotaWriteOutcome::Conflict
                {
                    return Err(CodexCredentialQuotaError::RevisionConflict);
                }
                return Ok(match previous {
                    Some(previous) => {
                        let previous = previous.with_observed_at(observed_at);
                        self.scheduling.observe(&previous);
                        previous
                    }
                    None => snapshot
                        .with_quota_state(account.quota())
                        .with_observed_at(observed_at),
                });
            }
            snapshot.record_weekly_usage(previous.as_ref(), self.timezone, &mut object);
            snapshot.retain_limit_evidence(
                account.quota_settings(),
                previous.as_ref(),
                &mut object,
            );
            let state = if matches!(authority, QuotaRefreshAuthority::PreserveAccess) {
                snapshot.access_with_credits(account.quota(), account.auto_use_quota_credits())
            } else {
                reconcile_refresh(&account, &mut snapshot, previous.as_ref(), &mut object)?
            };
            let snapshot = snapshot
                .with_quota_state(state)
                .with_observed_at(snapshot_at);
            let plan_type = if snapshot_at == observed_at {
                observed_account_plan(account.plan_type(), snapshot.plan_type())
            } else {
                None
            };
            if self
                .store
                .compare_and_swap_quota(QuotaObservation {
                    merge_base: Some(base),
                    quota_pause: Some(
                        snapshot.pause_decision(account.quota_settings(), account.quota()),
                    ),
                    expected_connection: None,
                    plan_type,
                    account_id: account.id().clone(),
                    expected_revision: account.revision(),
                    quota: OpaqueProviderData::new(object),
                    observed_at: snapshot_at,
                    state,
                })
                .await?
                == QuotaWriteOutcome::Conflict
            {
                continue;
            }
            self.scheduling.observe(&snapshot);
            if let Some(previous) = previous.as_ref() {
                self.scheduling
                    .observe_early_weekly_reset(previous, &snapshot);
            }
            return Ok(snapshot);
        }
        Err(CodexCredentialQuotaError::RevisionConflict)
    }

    async fn persist_credential_failure(
        &self,
        account: &ProviderAccount,
        credential_state: CredentialState,
        reason: AccountErrorReason,
        observed_at: SystemTime,
    ) {
        if let Err(error) = self
            .repository
            .apply_state_with_reason(account, credential_state, observed_at, Some(reason), None)
            .await
        {
            tracing::warn!(
                account_id = %account.id(),
                ?credential_state,
                reason = reason.as_str(),
                error = %error,
                "OpenAI quota credential fact write failed"
            );
        }
    }

    async fn fetch_usage(
        &self,
        client: &CodexBackendClient,
        account: &ProviderAccount,
    ) -> Result<FetchedCodexQuota, CodexQuotaFetchError> {
        let identity = self
            .repository
            .load_account_request_identity(account.clone())
            .await
            .map_err(|_| CodexQuotaFetchError::InvalidCredential)?;
        let result =
            fetch_usage_with_5xx_retry(client, &identity, &self.base_url, &self.infra_cookies)
                .await;
        match result {
            Ok(value) => Ok(FetchedCodexQuota {
                account: identity.account,
                value,
            }),
            Err(error) => Err(CodexQuotaFetchError::Upstream {
                account: Box::new(identity.account),
                error: Box::new(error),
            }),
        }
    }
}

fn interleave_accounts_by_egress(accounts: Vec<ProviderAccount>) -> Vec<ProviderAccount> {
    let mut buckets: BTreeMap<Option<(String, u16)>, std::collections::VecDeque<ProviderAccount>> =
        BTreeMap::new();
    for account in accounts {
        let key = account
            .outbound_proxy()
            .and_then(crate::credential::proxy_egress_key);
        buckets.entry(key).or_default().push_back(account);
    }
    let mut ordered =
        Vec::with_capacity(buckets.values().map(std::collections::VecDeque::len).sum());
    loop {
        let mut progressed = false;
        for queue in buckets.values_mut() {
            if let Some(account) = queue.pop_front() {
                ordered.push(account);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    ordered
}

async fn fetch_usage_once(
    client: &CodexBackendClient,
    identity: &AccountRequestIdentity,
    base_url: &str,
    infra_cookies: &super::super::InfraCookiePool,
) -> Result<Value, CodexClientError> {
    let request_id = format!("quota_{}", Uuid::now_v7().simple());
    let target_url = crate::transport::usage_endpoint_url(base_url);
    let parsed_target = url::Url::parse(&target_url).ok();
    let persistent_cookie =
        crate::credential::replay_cookie_header(identity.cookies(), &target_url);
    let cookie_header = match parsed_target.as_ref() {
        Some(url) => match infra_cookies.merge_cookie_header(
            persistent_cookie.clone(),
            &identity.account,
            url,
        ) {
            Ok(merged) => merged,
            Err(error) => {
                tracing::warn!(
                    account_id = %identity.account.id(),
                    ?error,
                    "OpenAI quota infra cookie merge rejected"
                );
                persistent_cookie
            }
        },
        None => persistent_cookie,
    };
    let mut context = identity.context(&request_id);
    context.cookie_header = cookie_header.as_ref().map(ExposeSecret::expose_secret);
    let fetched = client.fetch_usage_with_cookies(context).await;
    match fetched {
        Ok((value, response_origin, set_cookie_headers)) => {
            if !set_cookie_headers.is_empty()
                && let Some(origin) = response_origin.as_ref().or(parsed_target.as_ref())
            {
                infra_cookies.capture(&identity.account, origin, &set_cookie_headers);
            }
            Ok(value)
        }
        Err(error) => {
            if let CodexClientError::Upstream {
                status,
                set_cookie_headers,
                diagnostics,
                ..
            } = &error
                && !matches!(status.as_u16(), 401 | 403 | 404)
                && !set_cookie_headers.is_empty()
                && let Some(origin) = diagnostics
                    .response_origin
                    .as_ref()
                    .or(parsed_target.as_ref())
            {
                infra_cookies.capture(&identity.account, origin, set_cookie_headers);
            }
            Err(error)
        }
    }
}

/// 对 5xx 上游拒绝做有限次指数退避重试（1s/2s），吞掉瞬时抖动
///
/// 4xx（含 402/429）不重试：它们已经走额度状态转换，重试只会放大上游负载
async fn fetch_usage_with_5xx_retry(
    client: &CodexBackendClient,
    identity: &AccountRequestIdentity,
    base_url: &str,
    infra_cookies: &super::super::InfraCookiePool,
) -> Result<Value, CodexClientError> {
    let client = identity.client(client)?;
    let mut attempt = 0_u32;
    loop {
        let result = fetch_usage_once(&client, identity, base_url, infra_cookies).await;
        let retryable = matches!(
            &result,
            Err(CodexClientError::Upstream { status, .. }) if status.is_server_error()
        );
        if !retryable || attempt >= QUOTA_FETCH_5XX_MAX_RETRIES {
            return result;
        }
        attempt += 1;
        let delay = QUOTA_FETCH_5XX_BASE_DELAY.saturating_mul(attempt);
        tracing::warn!(
            account_id = %identity.account.id(),
            retry_attempt = attempt,
            retry_delay_ms = delay.as_millis(),
            "OpenAI quota usage 5xx upstream rejection; retrying with backoff"
        );
        tokio::time::sleep(delay).await;
    }
}
