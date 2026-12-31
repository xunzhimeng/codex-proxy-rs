//! OpenAI 账号候选读取、亲和排队与调度租约准入

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use gateway_core::account::{
    AccountAffinity, AccountCandidate, AccountCapacitySnapshot, AccountCooldown,
    AccountCooldownKind, AccountQuotaSignals, AccountRuntimeSignals, AccountSchedulingBlocker,
    AccountSelection, AccountSelectionContext, AccountSelectionPolicy, AccountSelector,
    AccountStatus, CredentialState, PreferredAccountSelection, ProviderAccount, ProviderAccountId,
    RotationStrategy,
};
use gateway_core::concurrency::{
    CapacityWait, ConcurrencyQueuePolicy, QueueRejection, WaitPriority,
};
use gateway_core::engine::{
    AttemptContext, ClientReplayTrigger, ContinuationAttempt,
    policy::{AccountPolicyError, AccountScheduleOwnership},
};
use gateway_core::error::ErrorSource;
use gateway_core::provider_ports::{
    ProviderAccountAdmission, ProviderConcurrencyPool, ProviderCooldownScope,
    ProviderLeaseAcquisition, ProviderLeaseGuard, ProviderLeaseRequest,
    ProviderSchedulingLeaseRequest, ProviderSessionAffinityKey, ProviderSessionBinding,
    ProviderSessionClaim, ProviderSessionExclusions, ProviderStoreError,
};
use gateway_core::routing::{FrozenAccountScope, ProviderKind, UpstreamModelId};
use gateway_protocol::request::Daybreak;
use url::Url;

use crate::transport::protocol::responses::WebSocketRequirement;

use super::{
    CYBER_POLICY_TIMEOUT, CodexCredentialSelector, CodexCyberPolicyScope, CredentialSelectionError,
    MAX_ACCOUNT_SNAPSHOT_RETRIES, MAX_SESSION_ACCOUNT_HISTORY_ACCOUNTS, SessionAccountHistory,
    SessionAuthFailure,
};
use crate::credential::affinity::CodexSessionAffinity;
use crate::credential::api_key::ApiKeyProtocol;
use crate::credential::catalog::CatalogContent;
use crate::credential::codec::{CodexRuntimeAuthentication, CodexRuntimeCredential};
use crate::credential::eligibility::{
    CandidateRequirements, CandidateRoute, CodexSelectionModel, NativeProtocol, SiwcEligibility,
    uses_model_allowlist,
};
use crate::credential::repository::CredentialRepositoryError;
use crate::credential::scheduling_projection::SchedulingProjectionKey;
use crate::credential::types::{CODEX_AUTHENTICATION_KIND_OAUTH, RuntimeCodexCookie};
use crate::credential::{
    CODEX_AUTHENTICATION_KIND_API_KEY, ResponsesTransport, SESSION_AFFINITY_TIMEOUT,
};

use super::AccountWarmupState;

const PLANNED_RESET_LOOKUP_TIMEOUT: Duration = Duration::from_millis(50);
const CLIENT_TIER_HEADER: &str = "x-jx-client-tier";
const COLD_START_IDLE_THRESHOLD: Duration = Duration::from_secs(30 * 60);
const COLD_START_STAGE_1_DURATION: Duration = Duration::from_secs(30);
const COLD_START_STAGE_2_DURATION: Duration = Duration::from_secs(120);
const COLD_START_STAGE_1_CAP: u32 = 2;
const COLD_START_STAGE_2_CAP: u32 = 3;

/// `jx-guard` / `sub2api` 协作透传的客户端流量分层（仅作调度提示，绝不透传至上游 OpenAI）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientTier {
    Interactive,
    Orca,
    Auto,
}

impl ClientTier {
    const fn rank(self) -> u8 {
        match self {
            Self::Interactive => 1,
            Self::Orca => 2,
            Self::Auto => 3,
        }
    }
}

/// 从 `X-JX-Client-Tier` 读取所有合法小写值（按字节拆分逗号多值，容忍非 UTF-8 未知段）
/// 并取最严格层级（`Auto > Orca > Interactive`），与 `sub2api` 保持一致
#[must_use]
pub fn parse_client_tier(headers: &reqwest::header::HeaderMap) -> Option<ClientTier> {
    let mut strictest: Option<ClientTier> = None;
    for value in headers.get_all(CLIENT_TIER_HEADER) {
        for part in value.as_bytes().split(|&byte| byte == b',') {
            let tier = match part.trim_ascii() {
                b"interactive" => ClientTier::Interactive,
                b"orca" => ClientTier::Orca,
                b"auto" => ClientTier::Auto,
                _ => continue,
            };
            if strictest.is_none_or(|current| tier.rank() > current.rank()) {
                strictest = Some(tier);
            }
        }
    }
    strictest
}

/// 冷启动并发阶梯：空闲满 30 分钟（或启动后尚未活跃）时，
/// 0–30s 上限 2，30–120s 上限 3，>=120s 恢复完整配置并发；始终与配置上限取较小值
#[must_use]
pub fn cold_start_concurrency_cap(
    wake_started_at: Option<Instant>,
    last_active_at: Option<Instant>,
    configured_limit: Option<u32>,
    now: Instant,
) -> (Option<u32>, bool) {
    let cap_with = |ramp: u32| configured_limit.map_or(Some(ramp), |max| Some(max.min(ramp)));
    let (Some(wake_started_at), Some(last_active_at)) = (wake_started_at, last_active_at) else {
        return (cap_with(COLD_START_STAGE_1_CAP), true);
    };
    if now.saturating_duration_since(last_active_at) >= COLD_START_IDLE_THRESHOLD {
        return (cap_with(COLD_START_STAGE_1_CAP), true);
    }
    let elapsed = now.saturating_duration_since(wake_started_at);
    if elapsed < COLD_START_STAGE_1_DURATION {
        (cap_with(COLD_START_STAGE_1_CAP), true)
    } else if elapsed < COLD_START_STAGE_2_DURATION {
        (cap_with(COLD_START_STAGE_2_CAP), true)
    } else {
        (configured_limit, false)
    }
}

pub struct SelectCodexCredential<'a> {
    pub protocol: &'a str,
    pub upstream_model: &'a str,
    pub request_url: &'a Url,
    pub attempt: &'a AttemptContext,
    pub session_affinity_key: Option<&'a ProviderSessionAffinityKey>,
}

pub(crate) struct SelectCodexProviderEndpointCredential<'a> {
    pub request_url: &'a Url,
    pub attempt: &'a AttemptContext,
    pub session_affinity: Option<&'a CodexSessionAffinity>,
    pub model: CodexSelectionModel<'a>,
}

pub(crate) struct GenerationConstraints<'a> {
    pub cyber_policy_session_key: Option<&'a ProviderSessionAffinityKey>,
    pub session_affinity: Option<&'a CodexSessionAffinity>,
    pub websocket_requirement: WebSocketRequirement,
    pub guardian: bool,
    pub siwc_eligibility: SiwcEligibility<'a>,
    pub daybreak: Option<Daybreak>,
    pub pinned_account_override: Option<&'a ProviderAccountId>,
    pub require_oauth_only: bool,
    pub continuation_requested: bool,
    pub turn_state_field_present: bool,
    pub turn_state_verified_owner: Option<&'a ProviderAccountId>,
    pub client_tier: Option<ClientTier>,
}

struct CredentialSelectionInput<'a> {
    daybreak: Option<Daybreak>,
    native_protocol: NativeProtocol,
    managed_upstream: bool,
    websocket_requirement: WebSocketRequirement,
    request_url: &'a Url,
    attempt: &'a AttemptContext,
    session_affinity_key: Option<&'a ProviderSessionAffinityKey>,
    session_affinity_observation: Option<&'a CodexSessionAffinity>,
    /// Codex Guardian 自动审批请求；仅在配置独立额度时使用审批容量池
    guardian: bool,
    /// 请求对 SIWC 账号的资格约束（不支持的输入项/模态完全排除，密文历史仅允许原 SIWC 归属）
    siwc_eligibility: SiwcEligibility<'a>,
    /// 文件归属钉住的账号覆盖；与请求自带 required/continuation 冲突时必须拒绝
    pinned_account_override: Option<&'a ProviderAccountId>,
    /// 仅允许选择 Codex OAuth 账号（例如服务端暂存视频桥接）
    require_oauth_only: bool,
    /// 真实续写（含 previous_response_id / 原生续接）；为 false 时并发同 aff_hash 允许溢出
    continuation_requested: bool,
    /// 请求携带了任一 turn_state 字段（仅作观测，是否阻断溢出由 `turn_state_verified_owner` 决定）
    turn_state_field_present: bool,
    /// `turn_state` 在本地归属缓存中已验签对应的账号 ID
    turn_state_verified_owner: Option<&'a ProviderAccountId>,
    client_tier: Option<ClientTier>,
}

/// 显式记录选号结果语义，避免依赖 `preferred()` + `cold_capped` 反推是否允许写回绑定或会话锁
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectionReason {
    Unbound,
    PrimaryHit,
    TurnStateOwner,
    TemporaryOverflow,
    UnavailableMigration,
    PolicyChoice,
}

/// 进程内跨分组共享出站代理的活跃/近期活动计数守卫；
/// 正常释放时记录近期活跃窗口，未实际派发（如碰撞重试/CAS 失败）时经 `cancel()` 跳过近期标记
struct ActiveEgressLeaseGuard {
    egress: Arc<std::sync::Mutex<lru::LruCache<(String, u16), super::EgressActivityState>>>,
    egress_key: (String, u16),
    account_id: ProviderAccountId,
    record_recent: bool,
}

impl ActiveEgressLeaseGuard {
    fn cancel(mut self) {
        self.record_recent = false;
    }
}

impl Drop for ActiveEgressLeaseGuard {
    fn drop(&mut self) {
        let mut cache = self
            .egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = cache.get_mut(&self.egress_key) else {
            return;
        };
        if let Some(count) = state.active.get_mut(&self.account_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.active.remove(&self.account_id);
            }
        }
        let now = Instant::now();
        if self.record_recent {
            state.record_recent(self.account_id.clone(), now);
        } else {
            state.prune_recent(now);
        }
        if state.active.is_empty() && state.recent.is_empty() {
            cache.pop(&self.egress_key);
        }
    }
}

/// 进程内活跃 `(aff_hash, account_id)` 计数守卫（随租约释放自动归零，防止泄漏）
struct ActiveSessionLeaseGuard {
    sessions:
        Arc<std::sync::Mutex<HashMap<(ProviderSessionAffinityKey, ProviderAccountId), usize>>>,
    key: (ProviderSessionAffinityKey, ProviderAccountId),
}

impl Drop for ActiveSessionLeaseGuard {
    fn drop(&mut self) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = sessions.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                sessions.remove(&self.key);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AffinityEscapeReason {
    HardUnavailable,
    QuotaExhausted,
    Cooldown,
    LeaseSaturated,
    HigherPriority,
    PinnedAccount,
    SchedulingPolicy,
    SelectionInvariant,
}

impl AffinityEscapeReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::HardUnavailable => "hard_unavailable",
            Self::QuotaExhausted => "quota_exhausted",
            Self::Cooldown => "cooldown",
            Self::LeaseSaturated => "lease_saturated",
            Self::HigherPriority => "higher_priority",
            Self::PinnedAccount => "pinned_account",
            Self::SchedulingPolicy => "scheduling_policy",
            Self::SelectionInvariant => "selection_invariant",
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
enum AffinitySelection<'a> {
    #[default]
    Unbound,
    Preferred(&'a ProviderAccountId),
    Escaped(&'a ProviderAccountId, AffinityEscapeReason),
}

impl<'a> AffinitySelection<'a> {
    fn for_binding(
        account: &'a ProviderAccountId,
        candidates: &[AccountCandidate],
        now: SystemTime,
        pinned_account: Option<&ProviderAccountId>,
    ) -> Self {
        let status = candidates
            .iter()
            .find(|candidate| candidate.account.id() == account)
            .map(|candidate| {
                candidate
                    .account
                    .status_projection(now, candidate.signals.cooldown)
                    .status
            });
        match status {
            Some(AccountStatus::Normal) if pinned_account.is_some_and(|id| id != account) => {
                Self::Escaped(account, AffinityEscapeReason::PinnedAccount)
            }
            Some(AccountStatus::Normal) => Self::Preferred(account),
            Some(AccountStatus::QuotaExhausted) => {
                Self::Escaped(account, AffinityEscapeReason::QuotaExhausted)
            }
            Some(AccountStatus::RateLimited | AccountStatus::QuotaPaused) => {
                Self::Escaped(account, AffinityEscapeReason::Cooldown)
            }
            Some(AccountStatus::Disabled | AccountStatus::Error) | None => {
                Self::Escaped(account, AffinityEscapeReason::HardUnavailable)
            }
        }
    }

    fn bound_account(&self) -> Option<&'a ProviderAccountId> {
        match self {
            Self::Preferred(account) | Self::Escaped(account, _) => Some(account),
            Self::Unbound => None,
        }
    }

    fn preferred_account(&self) -> Option<&'a ProviderAccountId> {
        match self {
            Self::Preferred(account) => Some(account),
            _ => None,
        }
    }

    // 插件显式选号保留原裁决，委托内置调度时才应用跟随或优先规则
    fn apply_preference<'c>(
        &self,
        selection: Option<AccountSelection<'c>>,
        candidates: &'c [AccountCandidate],
        context: &AccountSelectionContext,
        excluded: &BTreeSet<ProviderAccountId>,
        follow_account: Option<&ProviderAccountId>,
        fallback_to_preferred_bound: bool,
    ) -> Result<Option<AccountSelection<'c>>, CredentialSelectionError> {
        if selection.is_some_and(AccountSelection::is_policy_choice) {
            return Ok(selection);
        }
        let target = if let Some(account) = follow_account {
            if context.excluded_accounts.contains(account) && !excluded.contains(account) {
                return Err(CredentialSelectionError::PolicyFiltered);
            }
            account
        } else if (context.policy.account_affinity() == AccountAffinity::Preferred
            || fallback_to_preferred_bound)
            && let Some(account) = self.preferred_account()
        {
            account
        } else {
            return Ok(selection);
        };
        let mut follow_context = context.clone();
        follow_context.now = SystemTime::now();
        follow_context.preferred_account = Some(target.clone());
        follow_context.excluded_accounts.extend(
            candidates
                .iter()
                .filter(|candidate| candidate.account.id() != target)
                .map(|candidate| candidate.account.id().clone()),
        );
        let preferred_selection = AccountSelector.select(candidates, &follow_context);
        Ok(if follow_account.is_some() {
            preferred_selection
        } else {
            preferred_selection.or(selection)
        })
    }

    fn escape(&mut self, reason: AffinityEscapeReason) {
        if let Self::Preferred(account) = self {
            *self = Self::Escaped(account, reason);
        }
    }

    fn observe_preferred_selection(&mut self, selection: PreferredAccountSelection) {
        match selection {
            PreferredAccountSelection::Hit => {}
            PreferredAccountSelection::OverriddenByPolicy => {
                self.escape(AffinityEscapeReason::SchedulingPolicy);
            }
            PreferredAccountSelection::Blocked(AccountSchedulingBlocker::ConcurrencyLimit) => {
                self.escape(AffinityEscapeReason::LeaseSaturated);
            }
            PreferredAccountSelection::Blocked(AccountSchedulingBlocker::LowerWeight) => {
                self.escape(AffinityEscapeReason::HigherPriority);
            }
            PreferredAccountSelection::Blocked(
                AccountSchedulingBlocker::LocalAvailability
                | AccountSchedulingBlocker::Excluded
                | AccountSchedulingBlocker::OutsideClientScope,
            )
            | PreferredAccountSelection::Missing => {
                self.escape(AffinityEscapeReason::HardUnavailable);
            }
            PreferredAccountSelection::NotRequested => {
                self.escape(AffinityEscapeReason::SelectionInvariant);
            }
        }
    }

    fn telemetry(
        &self,
        selected_account: &ProviderAccountId,
        selection_hint: bool,
        turn_state_hit: bool,
    ) -> AffinityTelemetry {
        AffinityTelemetry {
            affinity_hit: self.preferred_account() == Some(selected_account),
            escape_reason: match self {
                Self::Escaped(_, reason) => Some(*reason),
                _ => None,
            },
            // 临时溢出未迁移原会话绑定，但仍属跨账号发送，须保留 account_switch=true 以触发跨号上下文剥离；
            // 命中已验签 turn_state 归属账号时，请求沿续该账号既有轮次上下文，不视作本次跨号切换；
            // 仅凭选号提示分流时，客户端的轮次状态仍没有已知归属
            account_switch: !selection_hint
                && !turn_state_hit
                && self
                    .bound_account()
                    .is_some_and(|bound| bound != selected_account),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AffinityTelemetry {
    affinity_hit: bool,
    escape_reason: Option<AffinityEscapeReason>,
    account_switch: bool,
}

/// 一次尝试的固定归属跨排队周期不变，会话绑定和候选资格每轮重新判断
struct AccountConstraints<'a> {
    attempt: &'a AttemptContext,
    continuation_account: Option<&'a ProviderAccountId>,
    file_account: Option<&'a ProviderAccountId>,
}

impl<'a> AccountConstraints<'a> {
    fn resolve(
        attempt: &'a AttemptContext,
        provider: &ProviderKind,
        model: CodexSelectionModel<'a>,
        pinned_account_override: Option<&'a ProviderAccountId>,
    ) -> Result<Self, CredentialSelectionError> {
        let continuation_account = match attempt.continuation_attempt() {
            ContinuationAttempt::Native => attempt
                .continuation()
                .and_then(gateway_core::engine::continuation::ContinuationBinding::pinned)
                .map(|continuation| continuation.account()),
            ContinuationAttempt::ReplayOwner => attempt
                .account_state_owner()
                .filter(|owner| owner.provider() == provider)
                .map(|owner| owner.account()),
            ContinuationAttempt::None
            | ContinuationAttempt::ReplayAny
            | ContinuationAttempt::RotateForClientReplay(_) => None,
        };
        // 已直传的文件只能由创建账号访问，账号满载和重试均沿用固定归属
        let file_account = match model {
            CodexSelectionModel::Video(_, owner) => owner,
            _ => None,
        };
        let existing_pin = attempt
            .required_account()
            .or(continuation_account)
            .or(file_account);
        if attempt
            .required_account()
            .zip(continuation_account.or(file_account))
            .is_some_and(|(required, owner)| required != owner)
            || existing_pin
                .zip(pinned_account_override)
                .is_some_and(|(existing, override_id)| existing != override_id)
        {
            return Err(CredentialSelectionError::NoEligibleCredential);
        }
        Ok(Self {
            attempt,
            continuation_account,
            file_account: file_account.or(pinned_account_override),
        })
    }

    fn pinned_account(&self) -> Option<&'a ProviderAccountId> {
        self.attempt
            .required_account()
            .or(self.continuation_account)
            .or(self.file_account)
    }

    fn validate_binding(
        &self,
        binding: Option<&ProviderSessionBinding>,
    ) -> Result<(), CredentialSelectionError> {
        // 非严格模式的续写可以归属分流账号，严格绑定迁移后旧归属只能完整重放
        if self.attempt.account_selection_policy().account_affinity() == AccountAffinity::Strict
            && binding
                .zip(self.continuation_account)
                .is_some_and(|(binding, owner)| binding.account_id() != owner)
        {
            return Err(CredentialSelectionError::ContinuationOwnerChanged);
        }
        Ok(())
    }

    fn pool_excluded_accounts(
        &self,
        candidates: &[AccountCandidate],
        session_exclusions: Option<&ProviderSessionExclusions>,
    ) -> BTreeSet<ProviderAccountId> {
        let mut excluded = self.attempt.excluded_accounts().clone();
        if !self
            .attempt
            .account_eligibility()
            .bypasses_local_eligibility()
        {
            // 额度暂停由账号状态统一拦截，提前排除会掩盖同时发生的上游耗尽
            for candidate in candidates {
                if self
                    .attempt
                    .excludes_proxy(candidate.account.outbound_proxy())
                {
                    excluded.insert(candidate.account.id().clone());
                }
            }
        }
        if let Some(state) = session_exclusions {
            excluded.extend(state.excluded_accounts().iter().cloned());
        }
        excluded
    }

    fn excluded_accounts(
        &self,
        candidates: &[AccountCandidate],
        session_exclusions: Option<&ProviderSessionExclusions>,
    ) -> BTreeSet<ProviderAccountId> {
        let mut excluded = self.pool_excluded_accounts(candidates, session_exclusions);
        // 原生续写归属和显式固定账号优先于会话偏好，不能把增量状态发送给其他账号
        if let Some(required) = self.pinned_account() {
            excluded.extend(
                candidates
                    .iter()
                    .filter(|candidate| candidate.account.id() != required)
                    .map(|candidate| candidate.account.id().clone()),
            );
        }
        excluded
    }
}

impl CodexCredentialSelector {
    pub async fn select(
        &self,
        request: &SelectCodexCredential<'_>,
    ) -> Result<CodexCredentialLease, CredentialSelectionError> {
        let input = CredentialSelectionInput {
            daybreak: None,
            managed_upstream: false,
            native_protocol: NativeProtocol::for_source(request.protocol),
            websocket_requirement: WebSocketRequirement::Optional,
            request_url: request.request_url,
            attempt: request.attempt,
            session_affinity_key: request.session_affinity_key,
            session_affinity_observation: None,
            guardian: false,
            siwc_eligibility: SiwcEligibility::Allowed,
            pinned_account_override: None,
            require_oauth_only: false,
            continuation_requested: true,
            turn_state_field_present: false,
            turn_state_verified_owner: None,
            client_tier: None,
        };
        self.select_inner(
            &input,
            None,
            CodexSelectionModel::Requested(request.upstream_model),
        )
        .await
    }

    pub(crate) fn is_peer(&self, account: &ProviderAccount) -> bool {
        self.upstream_info.is_peer(account)
    }

    fn scheduling_signals(
        &self,
        account: &ProviderAccount,
        model: CodexSelectionModel<'_>,
        strategy: RotationStrategy,
    ) -> (
        Option<AccountQuotaSignals>,
        Option<gateway_core::account::AccountConcurrencyLimit>,
    ) {
        if account.authentication_kind() == CODEX_AUTHENTICATION_KIND_OAUTH {
            return (self.quota.scheduling_signals(account), None);
        }
        // SIWC 无法观测剩余额度且受订阅共享限额约束；Smart 调度下不给默认 50% 估值以免压过健康 OAuth
        if account.authentication_kind() == crate::credential::SIWC {
            let quota = (strategy == RotationStrategy::Smart)
                .then(|| AccountQuotaSignals::new(None, Some(0)));
            return (quota, None);
        }
        let Some(signal) = self
            .upstream_info
            .signal(account, model.model(), SystemTime::now())
        else {
            return (None, None);
        };
        let quota = (strategy == RotationStrategy::Smart).then(|| {
            let rank = if signal.exhausted {
                Some(0)
            } else {
                signal
                    .remaining_percent
                    .map(|percent| (percent.clamp(0.0, 100.0) * 100.0).round() as u64)
            };
            AccountQuotaSignals::new(None, rank)
        });
        (quota, signal.concurrency_limit)
    }

    fn cold_start_limit(
        &self,
        account_id: &ProviderAccountId,
        configured: gateway_core::account::AccountConcurrency,
        now: Instant,
    ) -> (gateway_core::account::AccountConcurrency, bool) {
        let state = self
            .cold_start
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peek(account_id)
            .copied();
        let (effective, is_ramping) = cold_start_concurrency_cap(
            state.map(|s| s.wake_started_at),
            state.map(|s| s.last_active_at),
            configured.limit().map(std::num::NonZeroU32::get),
            now,
        );
        let effective_limit =
            effective.map_or(configured, gateway_core::account::AccountConcurrency::new);
        (effective_limit, is_ramping)
    }

    fn record_account_dispatch(&self, account_id: &ProviderAccountId, now: Instant) {
        let mut cache = self
            .cold_start
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = cache.get_mut(account_id) {
            if now.saturating_duration_since(state.last_active_at) >= COLD_START_IDLE_THRESHOLD {
                state.wake_started_at = now;
            }
            state.last_active_at = now;
        } else {
            cache.put(
                account_id.clone(),
                AccountWarmupState {
                    wake_started_at: now,
                    last_active_at: now,
                },
            );
        }
    }

    fn session_previous_model(
        &self,
        binding_key: Option<&ProviderSessionAffinityKey>,
        model: Option<&str>,
    ) -> Option<String> {
        let (Some(key), Some(model)) = (binding_key, model) else {
            return None;
        };
        self.session_last_model
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peek(key)
            .filter(|last| last.as_str() != model)
            .cloned()
    }

    fn active_session_count(
        &self,
        key: Option<&ProviderSessionAffinityKey>,
        account_id: Option<&ProviderAccountId>,
    ) -> usize {
        let (Some(key), Some(account_id)) = (key, account_id) else {
            return 0;
        };
        self.active_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(key.clone(), account_id.clone()))
            .copied()
            .unwrap_or(0)
    }

    fn acquire_active_egress(
        &self,
        egress_key: (String, u16),
        account_id: &ProviderAccountId,
    ) -> ActiveEgressLeaseGuard {
        let now = Instant::now();
        let mut cache = self
            .active_egress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state =
            cache.get_or_insert_mut(egress_key.clone(), super::EgressActivityState::default);
        state.prune_recent(now);
        *state.active.entry(account_id.clone()).or_insert(0) += 1;
        ActiveEgressLeaseGuard {
            egress: Arc::clone(&self.active_egress),
            egress_key,
            account_id: account_id.clone(),
            record_recent: true,
        }
    }

    fn try_claim_active_session(
        &self,
        key: &ProviderSessionAffinityKey,
        account_id: &ProviderAccountId,
        allow_collision: bool,
    ) -> Option<ActiveSessionLeaseGuard> {
        let map_key = (key.clone(), account_id.clone());
        let mut sessions = self
            .active_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = sessions.get(&map_key).copied().unwrap_or(0);
        if !allow_collision && current >= 1 {
            return None;
        }
        sessions.insert(map_key.clone(), current.saturating_add(1));
        Some(ActiveSessionLeaseGuard {
            sessions: Arc::clone(&self.active_sessions),
            key: map_key,
        })
    }

    fn record_session_model(&self, key: &ProviderSessionAffinityKey, model: &str) {
        self.session_last_model
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(key.clone(), model.to_owned());
    }

    /// 一次尝试的固定归属跨排队周期不变，会话绑定和候选资格每轮重新判断
    pub(crate) async fn select_generation(
        &self,
        request: &SelectCodexCredential<'_>,
        constraints: GenerationConstraints<'_>,
    ) -> Result<CodexCredentialLease, CredentialSelectionError> {
        let input = CredentialSelectionInput {
            daybreak: constraints.daybreak,
            managed_upstream: true,
            native_protocol: NativeProtocol::for_source(request.protocol),
            websocket_requirement: constraints.websocket_requirement,
            request_url: request.request_url,
            attempt: request.attempt,
            session_affinity_key: request.session_affinity_key,
            session_affinity_observation: constraints.session_affinity,
            guardian: constraints.guardian,
            siwc_eligibility: constraints.siwc_eligibility,
            pinned_account_override: constraints.pinned_account_override,
            require_oauth_only: constraints.require_oauth_only,
            continuation_requested: constraints.continuation_requested,
            turn_state_field_present: constraints.turn_state_field_present,
            turn_state_verified_owner: constraints.turn_state_verified_owner,
            client_tier: constraints.client_tier,
        };
        self.select_inner(
            &input,
            constraints.cyber_policy_session_key,
            CodexSelectionModel::Requested(request.upstream_model),
        )
        .await
    }

    /// 中间件完成请求改写后，用真实 OpenAI 会话事实复验已持有的租约
    ///
    /// 此处只复用既有亲和与 cyber-policy 端口，不再次选号；冲突必须在发送前失败，
    /// 避免同一 attempt 持有旧租约时重入账号选择
    pub(crate) async fn validate_selected_affinity(
        &self,
        lease: &mut CodexCredentialLease,
        session_affinity: Option<&CodexSessionAffinity>,
        cyber_policy_session_key: Option<&ProviderSessionAffinityKey>,
        policy: AccountSelectionPolicy,
    ) -> Result<(), CredentialSelectionError> {
        let selected_account = lease.account.id().clone();
        if let Some(affinity) = session_affinity {
            let effective_session_key = affinity
                .child_key()
                .filter(|child| lease.admitted_session.as_ref() == Some(child))
                .unwrap_or_else(|| affinity.key());
            let auth_failure = self
                .resolve_session_auth_failure(effective_session_key, &[], SystemTime::now())
                .await;
            if let Some((failed_account, _)) = auth_failure.as_ref()
                && failed_account != &selected_account
            {
                return Err(self
                    .session_auth_blocked_error(failed_account, &[], SystemTime::now())
                    .await);
            }
            let matches_admitted = lease.admitted_session.as_ref() == Some(affinity.key())
                || affinity
                    .child_key()
                    .is_some_and(|child| lease.admitted_session.as_ref() == Some(child));
            if !matches_admitted {
                lease.admitted_auth_failure_generation =
                    auth_failure.map(|(_, generation)| generation);
                let current = self.lookup_session_affinity(affinity.key()).await?;
                if current
                    .as_ref()
                    .is_some_and(|binding| binding.account_id() != &selected_account)
                    || !self
                        .admit_account(ProviderAccountAdmission::Session(ProviderSessionClaim {
                            key: affinity.key(),
                            expected: current.as_ref(),
                            account: &selected_account,
                            ttl: policy.session_affinity_ttl(),
                        }))
                        .await?
                {
                    return Err(CredentialSelectionError::SessionBound(Box::new(
                        CredentialSelectionError::NoEligibleCredential,
                    )));
                }
                lease.admitted_session = Some(affinity.key().clone());
                lease.borrowed_image_account = false;
                lease.temporary_overflow_borrow = false;
                if policy.account_affinity() != AccountAffinity::Relaxed {
                    let _ = self.record_session_account(
                        affinity.key(),
                        current.as_ref().map(ProviderSessionBinding::account_id),
                        &selected_account,
                        policy.session_affinity_ttl(),
                    );
                }
            }
        }

        let cyber_policy_scope = self
            .prepare_cyber_policy_scope(cyber_policy_session_key)
            .await;
        if cyber_policy_scope
            .as_ref()
            .and_then(|scope| scope.state.as_ref())
            .is_some_and(|state| state.excluded_accounts().contains(&selected_account))
        {
            return Err(CredentialSelectionError::SessionPolicyRestricted);
        }
        lease.cyber_policy_scope = cyber_policy_scope;
        Ok(())
    }

    /// 为不属于 Responses 文本模型目录的 Provider 原生端点选择账号
    ///
    /// 账号范围、健康度、配额、并发租约、cookie 与认证准备仍走同一套选择链路；
    /// Images 与 live 语音按实际请求模型执行账号权限，不依赖文本模型目录
    pub(crate) async fn select_for_provider_endpoint(
        &self,
        request: &SelectCodexProviderEndpointCredential<'_>,
    ) -> Result<CodexCredentialLease, CredentialSelectionError> {
        let input = CredentialSelectionInput {
            daybreak: None,
            native_protocol: NativeProtocol::Fixed(ApiKeyProtocol::Responses),
            managed_upstream: false,
            websocket_requirement: WebSocketRequirement::Optional,
            request_url: request.request_url,
            attempt: request.attempt,
            session_affinity_key: request.session_affinity.map(CodexSessionAffinity::key),
            session_affinity_observation: request.session_affinity,
            guardian: false,
            siwc_eligibility: SiwcEligibility::Allowed,
            pinned_account_override: None,
            require_oauth_only: false,
            continuation_requested: true,
            turn_state_field_present: false,
            turn_state_verified_owner: None,
            client_tier: None,
        };
        self.select_inner(&input, None, request.model).await
    }

    async fn select_inner(
        &self,
        request: &CredentialSelectionInput<'_>,
        cyber_policy_session_key: Option<&ProviderSessionAffinityKey>,
        model: CodexSelectionModel<'_>,
    ) -> Result<CodexCredentialLease, CredentialSelectionError> {
        let policy = request.attempt.account_selection_policy();
        let mut follow_only = !request.attempt.is_diagnostic_required_account()
            && policy.account_affinity() == AccountAffinity::Strict
            && request
                .session_affinity_observation
                .is_some_and(CodexSessionAffinity::follow_only);
        // 若子线程已拥有独立子绑定，在构造等待队列与外层重选前即解除父会话 follow_only，
        // 使其按配置 max_waiting（含 0 与冷启动软回退）及独立迁移语义运行
        if follow_only
            && !request
                .attempt
                .account_eligibility()
                .bypasses_local_eligibility()
            && !request
                .session_affinity_observation
                .is_some_and(CodexSessionAffinity::is_selection_hint)
            && let Some(child_key) = request
                .session_affinity_observation
                .and_then(CodexSessionAffinity::child_key)
            && self.lookup_session_affinity(child_key).await?.is_some()
        {
            follow_only = false;
        }
        let select = |queue_policy, queue_rejection| {
            self.select_inner_loop(
                request,
                cyber_policy_session_key,
                model,
                follow_only,
                queue_policy,
                queue_rejection,
            )
        };
        let selection = async {
            if request.attempt.continuation_attempt()
                == ContinuationAttempt::RotateForClientReplay(
                    ClientReplayTrigger::AccountQueueTimeout,
                )
            {
                let queue = ConcurrencyQueuePolicy {
                    max_waiting: 0,
                    ..policy.queue_policy()
                };
                return select(queue, Some(QueueRejection::Timeout)).await;
            }
            let rejection = match select(policy.queue_policy(), None).await {
                Err(CredentialSelectionError::QueueRejected(reason))
                    if !follow_only
                        && request.attempt.required_account().is_none()
                        && request.pinned_account_override.is_none()
                        && matches!(
                            request.attempt.continuation_attempt(),
                            ContinuationAttempt::None
                                | ContinuationAttempt::ReplayAny
                                | ContinuationAttempt::RotateForClientReplay(_)
                        ) =>
                {
                    reason
                }
                result => return result,
            };
            policy
                .reselect_after_queue_rejection(
                    rejection,
                    request.attempt.deadline().remaining(),
                    |queue| {
                        request.attempt.trace().record(
                            "account.queue.reselect",
                            serde_json::json!({"reason": rejection.to_string()}),
                        );
                        select(queue, Some(rejection))
                    },
                    |err| {
                        matches!(
                            err,
                            CredentialSelectionError::CapacityUnavailable { .. }
                                | CredentialSelectionError::NoEligibleCredential
                                | CredentialSelectionError::WebSocketUnavailable { .. }
                                | CredentialSelectionError::QuotaExhausted { .. }
                        )
                    },
                )
                .await
        };
        let result = tokio::select! {
            biased;
            () = request.attempt.cancellation().cancelled() => Err(CredentialSelectionError::Cancelled),
            result = selection => result,
        };
        result.map_err(|error| {
            if follow_only
                && !matches!(
                    error,
                    CredentialSelectionError::SessionBound(_)
                        | CredentialSelectionError::ContinuationOwnerChanged
                        | CredentialSelectionError::PolicyFiltered
                        | CredentialSelectionError::PolicyRejected
                        | CredentialSelectionError::PolicyUnavailable
                )
            {
                CredentialSelectionError::SessionBound(Box::new(error))
            } else {
                error
            }
        })
    }

    async fn load_candidate_accounts(
        &self,
        attempt: &AttemptContext,
        model: CodexSelectionModel<'_>,
        adapter_model: Option<&UpstreamModelId>,
        only_account: Option<&ProviderAccountId>,
    ) -> Result<Vec<ProviderAccount>, CredentialSelectionError> {
        let diagnostic = attempt.account_eligibility().bypasses_local_eligibility();
        // 固定归属或已有完整投影时只重查目标账号，诊断允许读取停用账号
        if let Some(id) = only_account {
            let account = self
                .repository
                .store()
                .get_account(id)
                .await
                .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?;
            return Ok(account
                .filter(|account| diagnostic || account.enabled())
                .into_iter()
                .collect());
        }
        if diagnostic {
            return Ok(self.repository.list_for_provider(false).await?);
        }
        let account_ids: Vec<_> = attempt
            .account_scope()
            .into_iter()
            .flat_map(|scope| scope.allowed_account_ids().cloned())
            .collect();
        let omissions = match (model, attempt.account_scope()) {
            (CodexSelectionModel::Requested(model), Some(scope)) => {
                self.catalog.omissions(model, &account_ids, |id| {
                    uses_model_allowlist(scope, id)
                        || adapter_model.is_some_and(|model| {
                            !matches!(
                                attempt.upstream_adapter_for_account(
                                    &self.provider_kind,
                                    model,
                                    id
                                ),
                                Ok(None)
                            )
                        })
                })
            }
            _ => None,
        };
        let Some(filter) = omissions else {
            return Ok(self.repository.list_for_accounts(&account_ids).await?);
        };
        let candidates = self
            .repository
            .store()
            .list_catalog_candidates(&self.provider_kind, &account_ids, &filter)
            .await
            .map_err(CredentialRepositoryError::from)?;
        if attempt.trace().is_enabled() {
            attempt.trace().record(
                "account.catalog_candidates",
                serde_json::json!({
                    "scopedCount": account_ids.len(),
                    "candidateCount": candidates.len(),
                }),
            );
        }
        Ok(candidates)
    }

    async fn load_candidate_cooldowns(
        &self,
        accounts: &[ProviderAccount],
        account_ids: &[ProviderAccountId],
        native_accounts: &BTreeSet<ProviderAccountId>,
        model: CodexSelectionModel<'_>,
    ) -> (
        HashMap<ProviderAccountId, AccountCooldown>,
        BTreeSet<ProviderAccountId>,
    ) {
        let native = accounts
            .iter()
            .filter(|account| native_accounts.contains(account.id()));
        let model_cooldowns = async {
            let CodexSelectionModel::Requested(model) = model else {
                return Vec::new();
            };
            let Ok(model) = UpstreamModelId::new(model) else {
                return Vec::new();
            };
            let ids: Vec<_> = native.clone().map(|account| account.id().clone()).collect();
            self.cooldowns
                .read_scoped_many(&ids, &ProviderCooldownScope::upstream_model(model))
                .await
        };
        let (account_cooldowns, model_cooldowns) =
            futures::join!(self.cooldowns.read_many(account_ids), model_cooldowns);
        let mut active: HashMap<_, _> = account_ids
            .iter()
            .zip(account_cooldowns)
            .filter_map(|(id, cooldown)| {
                let state = cooldown.ok().flatten()?.scheduling_state();
                state
                    .is_active(SystemTime::now())
                    .then(|| (id.clone(), state))
            })
            .collect();
        let mut model_rate_limited_accounts = BTreeSet::new();
        for (account, cooldown) in native.zip(model_cooldowns) {
            if let Some(cooldown) = cooldown.ok().flatten().filter(|cooldown| {
                cooldown.credential_revision() == account.revision()
                    && (cooldown.quota_probe().is_some() || cooldown.until() > SystemTime::now())
            }) {
                if let Some(probe) = cooldown.quota_probe() {
                    active.insert(
                        account.id().clone(),
                        AccountCooldown {
                            kind: AccountCooldownKind::ModelQuotaProbe,
                            until: probe.at,
                        },
                    );
                    continue;
                }
                if cooldown.rate_limited_until() == Some(cooldown.until()) {
                    model_rate_limited_accounts.insert(account.id().clone());
                }
                // 两种冷却取较晚期限，保留账号级冷却的恢复探测语义
                active
                    .entry(account.id().clone())
                    .and_modify(|state| state.until = state.until.max(cooldown.until()))
                    .or_insert(AccountCooldown {
                        until: cooldown.until(),
                        kind: AccountCooldownKind::RateLimit,
                    });
            }
        }
        (active, model_rate_limited_accounts)
    }

    // 资格变化时先回到完整候选评估，避免占用即将放弃的租约
    async fn reload_for_lease(
        &self,
        attempt: &AttemptContext,
        selected: &AccountCandidate,
        context: &mut AccountSelectionContext,
        projection_key: Option<&SchedulingProjectionKey>,
        snapshot_retries: &mut u32,
    ) -> Result<Option<(ProviderAccount, CodexRuntimeCredential)>, CredentialSelectionError> {
        let (account, runtime) = match self
            .repository
            .reload_selected_credential(&selected.account)
            .await
        {
            Ok(reloaded) => reloaded,
            Err(CredentialRepositoryError::RevisionConflict(_)) => {
                if let Some(key) = projection_key {
                    self.scheduling_projection.invalidate(key);
                }
                retry_account_snapshot(attempt, &selected.account, snapshot_retries)?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        // 快照一致仍可能在插件选号或异步重读时跨过凭据到期或排班边界
        context.now = SystemTime::now();
        if !context.eligibility.bypasses_local_eligibility()
            && (account
                .status_projection(context.now, selected.signals.cooldown)
                .status
                != AccountStatus::Normal
                || !context.allows_shift(selected)
                || !context.allows_soft_rest(selected))
        {
            if let Some(key) = projection_key {
                self.scheduling_projection.invalidate(key);
            }
            return Ok(None);
        }
        Ok(Some((account, runtime)))
    }

    async fn select_inner_loop(
        &self,
        request: &CredentialSelectionInput<'_>,
        cyber_policy_session_key: Option<&ProviderSessionAffinityKey>,
        model: CodexSelectionModel<'_>,
        follow_only: bool,
        mut queue_policy: ConcurrencyQueuePolicy,
        queue_rejection: Option<QueueRejection>,
    ) -> Result<CodexCredentialLease, CredentialSelectionError> {
        let adapter_model = match model {
            CodexSelectionModel::Requested(model) if request.managed_upstream => Some(
                UpstreamModelId::new(model)
                    .map_err(|_| CredentialSelectionError::NoEligibleCredential)?,
            ),
            _ => None,
        };
        let eligibility = request.attempt.account_eligibility();
        let diagnostic = eligibility.bypasses_local_eligibility();
        let selection_hint = request
            .session_affinity_observation
            .is_some_and(CodexSessionAffinity::is_selection_hint);
        let cache_preference = request
            .session_affinity_observation
            .is_some_and(CodexSessionAffinity::is_cache_preference);
        // 固定账号时无需用缓存选号，也不应改写普通请求的缓存偏好
        let mut root_binding_key = request.session_affinity_key.filter(|_| {
            !diagnostic && (!cache_preference || request.attempt.required_account().is_none())
        });
        let affinity_mode = request
            .attempt
            .account_selection_policy()
            .account_affinity();
        let optional_cache_binding = selection_hint && affinity_mode == AccountAffinity::Preferred;
        let child_binding_key = request
            .session_affinity_observation
            .and_then(CodexSessionAffinity::child_key)
            .filter(|_| !diagnostic && !selection_hint && affinity_mode == AccountAffinity::Strict);
        let is_distinct_child = request
            .session_affinity_observation
            .is_some_and(|obs| obs.child_key().is_some());
        if follow_only {
            // 关闭普通账号排队不能放开后代线程换号，沿用队列时间设置并保留有界人数
            queue_policy.max_waiting = if queue_policy.max_waiting == 0 {
                1_000
            } else {
                queue_policy.max_waiting
            };
            if queue_policy.timeout.is_zero() {
                queue_policy.timeout = Duration::from_secs(30);
            }
        }
        // 审批使用独立容量与等待队列，任一池饱和都不能阻塞另一池取得空闲名额
        let reserve = request
            .attempt
            .account_selection_policy()
            .openai_guardian_reserved_concurrency();
        let prioritized = request.guardian && reserve > 0;
        let reserved_concurrency = if prioritized { reserve } else { 0 };
        let concurrency_pool = if prioritized {
            ProviderConcurrencyPool::Reserved
        } else {
            ProviderConcurrencyPool::Shared
        };
        let constraints = AccountConstraints::resolve(
            request.attempt,
            &self.provider_kind,
            model,
            request.pinned_account_override,
        )?;
        let pinned_account = constraints.pinned_account();
        let requirements = CandidateRequirements {
            scope: request.attempt.account_scope().map(Arc::as_ref),
            model,
            diagnostic,
            daybreak: request.daybreak,
            native_protocol: request.native_protocol,
            websocket_requirement: request.websocket_requirement,
            guardian: request.guardian,
            siwc_eligibility: request.siwc_eligibility,
        };
        let mut waiting = CapacityWait::new(
            if prioritized {
                &self.reserved_waiting
            } else {
                &self.waiting
            },
            queue_policy,
            request.attempt.deadline().at(),
            request.attempt.concurrency_wait_budget(),
        )
        .with_periodic_recheck(root_binding_key.is_some() || pinned_account.is_none())
        .with_priority(if prioritized {
            WaitPriority::High
        } else {
            WaitPriority::Normal
        });
        let projection_key = match (model, request.attempt.account_scope()) {
            (CodexSelectionModel::Requested(model), Some(scope))
                if !diagnostic
                    && pinned_account.is_none()
                    && !request.require_oauth_only
                    && matches!(request.siwc_eligibility, SiwcEligibility::Allowed)
                    && root_binding_key.is_some()
                    && affinity_mode != AccountAffinity::Relaxed
                    && request.attempt.request_policy_context().is_none()
                    && adapter_model.as_ref().is_none_or(|model| {
                        matches!(
                            request.attempt.upstream_adapter(&self.provider_kind, model),
                            Ok(gateway_core::engine::upstream_adapter::UpstreamAdapterSelection::Native)
                        )
                    }) => Some(SchedulingProjectionKey {
                        client_key: request.attempt.client_api_key_ref().clone(),
                        scope: Arc::clone(scope),
                        model: model.to_owned(),
                        daybreak: request.daybreak,
                        native_protocol: request.native_protocol,
                        policy: request.attempt.account_selection_policy(),
                        websocket_requirement: request.websocket_requirement,
                        concurrency_pool,
                    }),
            _ => None,
        };
        let mut refresh_candidates = false;
        let mut queued_binding = None;
        let mut snapshot_retries = 0;
        let mut collision_fallback_allowed = false;
        'capacity: loop {
            let root_binding = if let Some(key) = root_binding_key {
                match self.lookup_session_affinity(key).await {
                    Ok(binding) => binding,
                    Err(error) if optional_cache_binding => {
                        // 只有优先模式允许丢失缓存偏好；严格模式不能绕过绑定发送
                        tracing::warn!(%error, "OpenAI cache preference lookup unavailable");
                        root_binding_key = None;
                        None
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None
            };
            // 已溢出的严格子线程持有独立绑定，续接与后续轮次不与根会话绑定冲突
            let child_binding = if let Some(ck) = child_binding_key {
                self.lookup_session_affinity(ck).await?
            } else {
                None
            };
            let using_child_binding = child_binding.is_some();
            let (binding_key, binding) = if using_child_binding {
                (child_binding_key, child_binding)
            } else {
                (root_binding_key, root_binding)
            };
            constraints.validate_binding(binding.as_ref())?;
            let force_full = std::mem::take(&mut refresh_candidates);
            // 只有固定归属的等待者可缩小重查范围，可分流请求还需发现其他账号释放的容量
            let queued_account = waiting
                .queued_key()
                .filter(|&queued| {
                    !force_full
                        && queued_binding == binding
                        && request.attempt.request_policy_context().is_none()
                        && (pinned_account == Some(queued)
                            || ((follow_only && !using_child_binding)
                                || affinity_mode == AccountAffinity::Strict)
                                && binding
                                    .as_ref()
                                    .is_some_and(|binding| binding.account_id() == queued))
                })
                .cloned();
            queued_binding = binding.clone();
            let (projection, projection_fill) = match (projection_key.as_ref(), binding.as_ref()) {
                (Some(key), Some(binding))
                    if !force_full
                        && queued_account.is_none()
                        && !using_child_binding
                        && !request
                            .turn_state_verified_owner
                            .is_some_and(|owner| binding.account_id() != owner) =>
                {
                    self.scheduling_projection.read(key).await
                }
                _ => (None, None),
            };
            let projection = projection.filter(|candidates| {
                binding.as_ref().is_some_and(|binding| {
                    candidates
                        .iter()
                        .any(|candidate| candidate.account.id() == binding.account_id())
                })
            });
            let projected_account = projection
                .as_ref()
                .and_then(|_| binding.as_ref().map(ProviderSessionBinding::account_id));
            let projection_started = std::time::Instant::now();
            // 固定归属或排队目标处于软休眠且同范围内存在其他非休眠账号时，加载完整候选池以便客观评估池级兜底口径；
            // 若同范围内已全员软休眠或目标未休眠，仍保持单号轻量查询
            let needs_full_pool_for_soft_rest_fallback = !diagnostic
                && pinned_account
                    .or(queued_account.as_ref())
                    .is_some_and(|id| {
                        let now = SystemTime::now();
                        request.attempt.account_scope().is_some_and(|scope| {
                            scope.directory().is_soft_resting(id, now)
                                && scope.allowed_account_ids().any(|peer| {
                                    peer != id
                                        && scope.account_provider(peer) == Some(&self.provider_kind)
                                        && !scope.directory().is_soft_resting(peer, now)
                                })
                        })
                    });
            let only_account = if needs_full_pool_for_soft_rest_fallback {
                None
            } else {
                pinned_account
                    .or(queued_account.as_ref())
                    .or(projected_account)
            };
            let accounts = self
                .load_candidate_accounts(
                    request.attempt,
                    model,
                    adapter_model.as_ref(),
                    only_account,
                )
                .await?;
            let image_primary = binding
                .as_ref()
                .filter(|_| {
                    matches!(model, CodexSelectionModel::Image(_))
                        && affinity_mode == AccountAffinity::Strict
                        && pinned_account.is_none()
                })
                .map(ProviderSessionBinding::account_id)
                .filter(|id| accounts.iter().any(|account| account.id() == *id));
            let (accounts, model_access_rejected) =
                requirements.authorized_accounts(&self.provider_kind, accounts);
            let accounts: Vec<_> = if request.require_oauth_only {
                accounts
                    .into_iter()
                    .filter(|account| {
                        account.authentication_kind() == CODEX_AUTHENTICATION_KIND_OAUTH
                    })
                    .collect()
            } else {
                accounts
            };
            let mut eligible = Vec::with_capacity(accounts.len());
            let catalog_snapshot = self
                .catalog
                .snapshot_after_cookies(&accounts)
                .await
                .ok()
                .flatten();
            let catalog_time = SystemTime::now();
            let mut catalog_rejected = 0_usize;
            let mut websocket_rejected = false;
            let mut native_accounts = BTreeSet::new();
            for account in accounts {
                let adapter = if let Some(model) = adapter_model.as_ref() {
                    match request.attempt.upstream_adapter_for_account(
                        &self.provider_kind,
                        model,
                        account.id(),
                    ) {
                        Ok(adapter) => adapter,
                        // 已匹配但不可用的适配器不能回退到该账号的原生目标
                        Err(_) => continue,
                    }
                } else {
                    None
                };
                let (required_protocol, check_ws) = match requirements.route(
                    &account,
                    adapter.as_deref(),
                    catalog_snapshot.as_deref(),
                    catalog_time,
                    pinned_account,
                ) {
                    CandidateRoute::Rejected => continue,
                    CandidateRoute::CatalogRejected => {
                        catalog_rejected += 1;
                        continue;
                    }
                    CandidateRoute::Adapter => {
                        eligible.push(account);
                        continue;
                    }
                    CandidateRoute::Native {
                        protocol,
                        check_websocket,
                    } => (protocol, check_websocket),
                };
                native_accounts.insert(account.id().clone());
                // OAuth 的原生协议固定，只有 API Key 需要读取与 revision 绑定的协议配置
                let check_protocol = required_protocol.is_some()
                    && account.authentication_kind() == CODEX_AUTHENTICATION_KIND_API_KEY;
                if check_protocol || check_ws {
                    // 只复用同 revision 的协议类型；选中后仍以完整账号快照重读凭据
                    if check_protocol && !check_ws {
                        let cached = self
                            .endpoint_protocols
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(account.id())
                            .copied()
                            .filter(|(rev, _)| *rev == account.revision());
                        if let Some((_, protocol)) = cached {
                            if Some(protocol) == required_protocol {
                                eligible.push(account);
                            }
                            continue;
                        }
                    }
                    let runtime = match self.repository.reload_selected_credential(&account).await {
                        Ok((_, runtime)) => runtime,
                        Err(CredentialRepositoryError::RevisionConflict(_)) => {
                            if let Some(key) = projection_key.as_ref() {
                                self.scheduling_projection.invalidate(key);
                            }
                            refresh_candidates = true;
                            retry_account_snapshot(
                                request.attempt,
                                &account,
                                &mut snapshot_retries,
                            )?;
                            continue 'capacity;
                        }
                        // 非固定账号的损坏凭据不能阻断其余账号的传输资格检查
                        Err(CredentialRepositoryError::InvalidCredentialData(_))
                            if pinned_account != Some(account.id()) =>
                        {
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    };
                    if check_protocol {
                        self.endpoint_protocols
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .put(
                                account.id().clone(),
                                (account.revision(), runtime.authentication.api_protocol()),
                            );
                    }
                    if required_protocol
                        .is_some_and(|protocol| runtime.authentication.api_protocol() != protocol)
                    {
                        continue;
                    }
                    if check_ws && runtime.transport == ResponsesTransport::Http {
                        // 仅记录基础状态正常的 HTTP 账号，失效或已耗尽账号不能掩盖真实额度失败
                        websocket_rejected |= (diagnostic
                            || account.status_projection(SystemTime::now(), None).status
                                == AccountStatus::Normal)
                            && !request.attempt.excluded_accounts().contains(account.id())
                            && !request.attempt.excludes_proxy(account.outbound_proxy());
                        continue;
                    }
                }
                eligible.push(account);
            }
            let accounts = eligible;
            if catalog_rejected > 0 && request.attempt.trace().is_enabled() {
                request.attempt.trace().record(
                    "account.model_catalog",
                    serde_json::json!({"rejectedCount": catalog_rejected}),
                );
            }
            if model_access_rejected > 0 && request.attempt.trace().is_enabled() {
                request.attempt.trace().record(
                    "account.model_access",
                    serde_json::json!({"rejectedCount": model_access_rejected}),
                );
            }
            if !diagnostic {
                self.quota.prepare_scheduling(&accounts).await;
            }
            let account_ids = accounts
                .iter()
                .map(|account| account.id().clone())
                .collect::<Vec<_>>();
            // 主账号在授权池内，但未通过 Images 的模型、套餐或协议筛选时，只为本次图片借号
            let image_primary_to_keep = image_primary.filter(|id| !account_ids.contains(id));
            if image_primary_to_keep.is_some() && queued_account.is_some() {
                // 排队期间主账号的资格可能变化，先恢复完整候选再找可用的生图账号
                refresh_candidates = true;
                continue 'capacity;
            }
            // 已拥有独立子绑定的线程不再受限于父会话 follow_only，主账号失效时可迁移自身子绑定
            let follow_only =
                follow_only && !using_child_binding && image_primary_to_keep.is_none();
            let (rate_limits, model_rate_limited_accounts) = if diagnostic {
                Default::default()
            } else {
                self.load_candidate_cooldowns(&accounts, &account_ids, &native_accounts, model)
                    .await
            };
            let policy = request.attempt.account_selection_policy();
            let client_key = request.attempt.client_api_key_ref();
            let use_assignment_cursor = policy.strategy() == RotationStrategy::RoundRobin
                && pinned_account.is_none()
                && !(binding.is_some()
                    && (follow_only || affinity_mode == AccountAffinity::Preferred))
                && queued_account.is_none();
            let (scheduling, assignment_cursor, planned_resets) = futures::try_join!(
                self.leases.load_state(
                    client_key,
                    &self.provider_kind,
                    &account_ids,
                    concurrency_pool
                ),
                async {
                    if use_assignment_cursor {
                        self.session_affinity
                            .round_robin_cursor(&self.provider_kind, client_key)
                            .await
                            .map(Some)
                    } else {
                        Ok(None)
                    }
                },
                async {
                    if policy.strategy() != RotationStrategy::QuotaResetPriority
                        || !policy.quota_reset_window_weights().includes_weekly()
                        || projection.is_some()
                        || accounts.len() < 2
                    {
                        return Ok(Default::default());
                    }
                    let oauth_ids = accounts
                        .iter()
                        .filter(|account| {
                            account.authentication_kind() == CODEX_AUTHENTICATION_KIND_OAUTH
                        })
                        .map(|account| account.id().clone())
                        .collect::<Vec<_>>();
                    if oauth_ids.is_empty() {
                        return Ok(Default::default());
                    }
                    let deadlines = tokio::time::timeout(
                        PLANNED_RESET_LOOKUP_TIMEOUT,
                        self.repository.store().planned_weekly_resets(&oauth_ids),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
                    Ok(deadlines)
                },
            )?;
            let round_robin_cursor =
                if affinity_mode == AccountAffinity::Preferred && binding.is_some() {
                    use sha2::{Digest, Sha256};
                    binding_key.map_or_else(
                        || scheduling.round_robin_cursor(),
                        |key| {
                            let digest = Sha256::digest(key.expose_to_store().as_bytes());
                            let mut bytes = [0; 8];
                            bytes.copy_from_slice(&digest[..8]);
                            u64::from_be_bytes(bytes)
                        },
                    )
                } else {
                    assignment_cursor.unwrap_or_else(|| scheduling.round_robin_cursor())
                };
            let mut candidates = accounts
                .into_iter()
                .map(|account| {
                    let health = self
                        .account_feedback
                        .scheduling_signals(&self.provider_kind, account.id());
                    let (quota, inherited_concurrency) =
                        self.scheduling_signals(&account, model, policy.strategy());
                    let mut signals = scheduling
                        .signals()
                        .get(account.id())
                        .cloned()
                        .unwrap_or(AccountRuntimeSignals {
                            in_flight: 0,
                            recent_requests: 0,
                            last_started_at: None,
                            quota_reset_at: None,
                            shift_usage: None,
                            quota_reset_windows: None,
                            quota_remaining_rank: None,
                            cooldown: None,
                            failure_rate_basis_points: None,
                            first_output_latency_ms: None,
                        })
                        .with_provider_quota(quota)
                        .with_rate_limit(rate_limits.get(account.id()).copied())
                        .with_runtime_health(health.0, health.1);
                    signals.recent_requests = self.account_feedback.recent_requests(
                        &self.provider_kind,
                        account.id(),
                        model.model(),
                    );
                    AccountCandidate {
                        account,
                        signals,
                        inherited_concurrency,
                        planned_weekly_reset: None,
                    }
                })
                .collect::<Vec<_>>();
            if let Some(projection) = projection.as_ref() {
                let Some(current) = candidates.pop() else {
                    if let Some(key) = projection_key.as_ref() {
                        self.scheduling_projection.invalidate(key);
                    }
                    refresh_candidates = true;
                    continue 'capacity;
                };
                // 完整候选投影只复用其余账号的短时观测，主账号始终使用本轮实时结果
                candidates = projection
                    .iter()
                    .map(|candidate| {
                        if candidate.account.id() == current.account.id() {
                            current.clone()
                        } else {
                            candidate.clone()
                        }
                    })
                    .collect();
            } else if queued_account.is_none()
                && let Some(key) = projection_key.as_ref()
            {
                self.scheduling_projection
                    .publish(key.clone(), projection_started, &candidates);
            }
            drop(projection_fill);
            if !planned_resets.is_empty() {
                for candidate in &mut candidates {
                    candidate.planned_weekly_reset =
                        planned_resets.get(candidate.account.id()).copied();
                }
            }
            let affinity = binding
                .as_ref()
                .filter(|_| affinity_mode != AccountAffinity::Relaxed)
                .map_or_else(AffinitySelection::default, |binding| {
                    AffinitySelection::for_binding(
                        binding.account_id(),
                        &candidates,
                        SystemTime::now(),
                        pinned_account,
                    )
                });
            let cyber_policy_scope = self
                .prepare_cyber_policy_scope(cyber_policy_session_key)
                .await;
            let bound_account = binding.as_ref().map(ProviderSessionBinding::account_id);
            let follow_account = bound_account.filter(|_| follow_only);
            let ownership = AccountScheduleOwnership {
                bound_account: bound_account.filter(|_| !selection_hint),
                follow_only,
                pinned_account,
            };
            let session_exclusions = cyber_policy_scope
                .as_ref()
                .and_then(|scope| scope.state.as_ref());
            let mut pool_excluded =
                constraints.pool_excluded_accounts(&candidates, session_exclusions);
            let mut excluded = constraints.excluded_accounts(&candidates, session_exclusions);
            if !diagnostic
                && pinned_account.is_none()
                && matches!(
                    request.siwc_eligibility,
                    SiwcEligibility::PreferNonSiwc | SiwcEligibility::PreferNonSiwcUnlessOwner(_)
                )
            {
                let now = SystemTime::now();
                let shift_context = AccountSelectionContext {
                    policy,
                    now,
                    excluded_accounts: BTreeSet::new(),
                    busy_accounts: BTreeSet::new(),
                    preferred_account: None,
                    bound_session_account: constraints
                        .continuation_account
                        .or(ownership.bound_account)
                        .cloned(),
                    verified_turn_state_owner: request.turn_state_verified_owner.cloned(),
                    allow_soft_rest_fallback: false,
                    preferred_account_overrides_weight: true,
                    round_robin_cursor,
                    eligibility,
                    account_scope: request.attempt.account_scope().cloned(),
                    reserved_concurrency,
                };
                let is_available = |candidate: &AccountCandidate| {
                    !excluded.contains(candidate.account.id())
                        && shift_context
                            .account_scope
                            .as_ref()
                            .is_none_or(|scope| scope.allows(candidate.account.id()))
                        && candidate
                            .account
                            .status_projection(now, candidate.signals.cooldown)
                            .status
                            == AccountStatus::Normal
                        && shift_context.allows_shift(candidate)
                        && shift_context.allows_soft_rest(candidate)
                };
                match request.siwc_eligibility {
                    SiwcEligibility::PreferNonSiwc => {
                        let has_available_non_siwc = candidates.iter().any(|candidate| {
                            candidate.account.authentication_kind() != crate::credential::SIWC
                                && is_available(candidate)
                        });
                        if has_available_non_siwc {
                            for candidate in &candidates {
                                if candidate.account.authentication_kind()
                                    == crate::credential::SIWC
                                {
                                    excluded.insert(candidate.account.id().clone());
                                    pool_excluded.insert(candidate.account.id().clone());
                                }
                            }
                        }
                    }
                    SiwcEligibility::PreferNonSiwcUnlessOwner(explicit_owner) => {
                        let verified_owner =
                            explicit_owner.or_else(|| bound_account.filter(|_| !selection_hint));
                        let verified_owner_available = verified_owner.is_some_and(|owner| {
                            candidates.iter().any(|candidate| {
                                candidate.account.id() == owner && is_available(candidate)
                            })
                        });
                        let has_available_non_siwc = candidates.iter().any(|candidate| {
                            candidate.account.authentication_kind() != crate::credential::SIWC
                                && is_available(candidate)
                        });
                        for candidate in &candidates {
                            if candidate.account.authentication_kind() != crate::credential::SIWC {
                                continue;
                            }
                            let owned_by_this_siwc = verified_owner == Some(candidate.account.id());
                            if !owned_by_this_siwc
                                && (verified_owner_available || has_available_non_siwc)
                            {
                                excluded.insert(candidate.account.id().clone());
                                pool_excluded.insert(candidate.account.id().clone());
                            }
                        }
                    }
                    SiwcEligibility::Allowed | SiwcEligibility::Disallowed => {}
                }
            }
            let auth_failed = if !diagnostic
                && !selection_hint
                && pinned_account.is_none()
                && let Some(session_key) = binding_key
            {
                self.resolve_session_auth_failure(session_key, &candidates, SystemTime::now())
                    .await
            } else {
                None
            };
            if let Some((failed_account, _)) = auth_failed.as_ref() {
                // 该会话原绑定账号曾触发 401 鉴权失败：仅允许原账号恢复后继续，
                // 禁止把该会话切换到其他新账号（含严格亲和借号生图），避免 401 会话继续扩散
                for candidate in &candidates {
                    if candidate.account.id() != failed_account {
                        excluded.insert(candidate.account.id().clone());
                    }
                }
                if request.attempt.trace().is_enabled() {
                    request.attempt.trace().record(
                        "account.session_auth_switch_guard",
                        serde_json::json!({
                            "failedAccountId": failed_account.as_str(),
                        }),
                    );
                }
            }
            let mut shortest_retry = None;
            let mut busy_accounts = BTreeSet::new();
            let binding_wait_error = |rejection| {
                if rejection == QueueRejection::Timeout
                    && pinned_account.is_none()
                    && let Some(account) = follow_account
                {
                    // 只报告本轮授权范围内已确认的限制，普通并发等待沿用队列错误
                    let parent = candidates.iter().find(|c| c.account.id() == account);
                    let reason = match (parent, model.model(), request.attempt.account_scope()) {
                        (Some(parent), _, _) if parent.account.quota_paused() => {
                            "The parent session's account is paused by its quota limit."
                        }
                        (Some(_), _, _) => {
                            return CredentialSelectionError::QueueRejected(rejection);
                        }
                        (None, Some(model), Some(scope))
                            if scope.allows(account) && !scope.allows_model(account, model) =>
                        {
                            "The parent session's account does not allow the requested model."
                        }
                        _ => "The parent session's account cannot serve this request.",
                    };
                    CredentialSelectionError::IneligibleSessionAccountTimeout(reason)
                } else {
                    CredentialSelectionError::QueueRejected(rejection)
                }
            };
            loop {
                let now = SystemTime::now();
                let mut turn_state_preferred = (!diagnostic
                    && !selection_hint
                    && !using_child_binding
                    && pinned_account.is_none()
                    && auth_failed.is_none()
                    && follow_account.is_none()
                    && affinity_mode != AccountAffinity::Relaxed)
                    .then_some(request.turn_state_verified_owner)
                    .flatten()
                    .filter(|owner| {
                        bound_account != Some(*owner)
                            && candidates.iter().any(|c| {
                                c.account.id() == *owner
                                    && !excluded.contains(*owner)
                                    && request
                                        .attempt
                                        .account_scope()
                                        .is_none_or(|scope| scope.allows(owner))
                                    && c.account.status_projection(now, c.signals.cooldown).status
                                        == AccountStatus::Normal
                            })
                    });
                let mut preferred = pinned_account
                    .or(turn_state_preferred)
                    .or_else(|| affinity.preferred_account());
                let mut context = AccountSelectionContext {
                    policy,
                    now,
                    excluded_accounts: excluded.clone(),
                    busy_accounts: busy_accounts.clone(),
                    preferred_account: preferred.cloned(),
                    bound_session_account: constraints
                        .continuation_account
                        .or(ownership.bound_account)
                        .cloned(),
                    verified_turn_state_owner: request.turn_state_verified_owner.cloned(),
                    allow_soft_rest_fallback: false,
                    preferred_account_overrides_weight: true,
                    round_robin_cursor,
                    eligibility,
                    account_scope: request.attempt.account_scope().cloned(),
                    reserved_concurrency,
                };
                context.prefer_retained_shift_owner(&candidates);
                let off_shift = |id: &ProviderAccountId| {
                    !diagnostic
                        && candidates
                            .iter()
                            .find(|c| c.account.id() == id)
                            .is_some_and(|c| !context.allows_shift(c))
                };
                if constraints.continuation_account.is_some_and(off_shift) {
                    return Err(CredentialSelectionError::ContinuationOwnerChanged);
                }
                let binding_off_shift = bound_account.is_some_and(off_shift);
                if turn_state_preferred.is_some_and(|owner| {
                    off_shift(owner) || context.preferred_account.as_ref() != Some(owner)
                }) {
                    turn_state_preferred = None;
                    preferred = pinned_account.or_else(|| affinity.preferred_account());
                    context.preferred_account = preferred.cloned();
                    context.prefer_retained_shift_owner(&candidates);
                }
                for candidate in &candidates {
                    if !waiting.can_try(candidate.account.id()) {
                        context.busy_accounts.insert(candidate.account.id().clone());
                    }
                }
                // 动态两阶段软轮休紧急兜底：对全部非诊断请求统一按客观池状态判定，放在 effective_limits 之前确保
                // 新会话、老绑定与原生续接在全池休眠或活跃号全部满载时同口径解除软休眠降并发，不饿死老续接也不触发容量悬崖
                if !diagnostic {
                    let has_non_resting_with_capacity = candidates.iter().any(|candidate| {
                        !pool_excluded.contains(candidate.account.id())
                            && context
                                .account_scope
                                .as_ref()
                                .is_none_or(|scope| scope.allows(candidate.account.id()))
                            && candidate
                                .account
                                .status_projection(context.now, candidate.signals.cooldown)
                                .status
                                == AccountStatus::Normal
                            && context.allows_shift(candidate)
                            && !context.is_soft_resting(candidate)
                            && !context.busy_accounts.contains(candidate.account.id())
                            && context
                                .concurrency_limit(candidate)
                                .limit()
                                .is_none_or(|limit| candidate.signals.in_flight < limit.get())
                    });
                    let has_any_soft_resting_eligible = candidates.iter().any(|candidate| {
                        !pool_excluded.contains(candidate.account.id())
                            && context
                                .account_scope
                                .as_ref()
                                .is_none_or(|scope| scope.allows(candidate.account.id()))
                            && candidate
                                .account
                                .status_projection(context.now, candidate.signals.cooldown)
                                .status
                                == AccountStatus::Normal
                            && context.allows_shift(candidate)
                            && context.is_soft_resting(candidate)
                    });
                    if !has_non_resting_with_capacity && has_any_soft_resting_eligible {
                        context.allow_soft_rest_fallback = true;
                    }
                }
                let now_mono = Instant::now();
                let mut effective_limits = HashMap::with_capacity(candidates.len());
                let mut cold_ramping = HashSet::new();
                let mut cold_capped = HashSet::new();
                for candidate in &candidates {
                    let configured = context.concurrency_limit(candidate);
                    let (effective, is_ramping) =
                        self.cold_start_limit(candidate.account.id(), configured, now_mono);
                    if is_ramping {
                        cold_ramping.insert(candidate.account.id().clone());
                        // 仅当阶梯上限真正低于配置上限时才标记为冷启动受限，避免 configured=3 在 30–120s 被误标
                        if effective.limit() != configured.limit()
                            && effective
                                .limit()
                                .is_some_and(|cap| candidate.signals.in_flight >= cap.get())
                        {
                            cold_capped.insert(candidate.account.id().clone());
                        }
                    }
                    effective_limits.insert(candidate.account.id().clone(), effective);
                }
                let continuation_blocks_overflow = request.continuation_requested
                    || request.turn_state_verified_owner.is_some_and(|owner| {
                        bound_account == Some(owner) || turn_state_preferred == Some(owner)
                    });
                let has_bound_session =
                    binding.is_some() && affinity_mode != AccountAffinity::Relaxed;
                // 已持有独立子绑定的线程禁止再做临时溢出（保持健康子线程留在 B 上等待，避免续接状态散落至 C）；
                // 若 B 永久失效，effective_follow_only=false 仍会将子绑定迁移至 C 且不触碰根绑定 A
                let can_overflow_bound = !diagnostic
                    && pinned_account.is_none()
                    && !continuation_blocks_overflow
                    && auth_failed.is_none()
                    && has_bound_session
                    && !using_child_binding
                    && policy.strategy() != RotationStrategy::Sticky;
                // 未绑定会话（如 select(...) 默认 continuation_requested=true）同样应避开冷启动受限账号
                let can_skip_cold_capped = !diagnostic
                    && pinned_account.is_none()
                    && auth_failed.is_none()
                    && !using_child_binding
                    && (binding.is_none() || !continuation_blocks_overflow);
                let bound_candidate =
                    bound_account.and_then(|id| candidates.iter().find(|c| c.account.id() == id));
                let bound_eligible_except_capacity = bound_candidate.is_some_and(|c| {
                    !context.excluded_accounts.contains(c.account.id())
                        && context
                            .account_scope
                            .as_ref()
                            .is_none_or(|scope| scope.allows(c.account.id()))
                        && c.account
                            .status_projection(context.now, c.signals.cooldown)
                            .status
                            == AccountStatus::Normal
                        && context.allows_shift(c)
                });
                let mut allow_cold_cap_fallback = false;
                if !diagnostic && !cold_capped.is_empty() {
                    if projection.is_some()
                        && can_skip_cold_capped
                        && bound_account.is_some_and(|id| cold_capped.contains(id))
                    {
                        if let Some(key) = projection_key.as_ref() {
                            self.scheduling_projection.invalidate(key);
                        }
                        refresh_candidates = true;
                        continue 'capacity;
                    }
                    let bound_is_cold = bound_account.is_some_and(|id| cold_capped.contains(id));
                    let has_non_cold_capped = if can_skip_cold_capped {
                        if can_overflow_bound && bound_is_cold && bound_eligible_except_capacity {
                            bound_candidate.is_some_and(|primary| {
                                let primary_normal_saturated_or_busy =
                                    busy_accounts.contains(primary.account.id())
                                        || context.concurrency_limit(primary).limit().is_some_and(
                                            |cap| primary.signals.in_flight >= cap.get(),
                                        );
                                let observed_primary = observed_primary_for_overflow(
                                    primary,
                                    &context,
                                    primary_normal_saturated_or_busy,
                                    0,
                                );
                                select_equal_weight_alternate(
                                    &candidates,
                                    &context,
                                    &observed_primary,
                                    |candidate| cold_capped.contains(candidate.account.id()),
                                )
                                .is_some()
                            })
                        } else {
                            let mut probe_ctx = context.clone();
                            probe_ctx.preferred_account = None;
                            probe_ctx.busy_accounts.extend(cold_capped.iter().cloned());
                            AccountSelector.select(&candidates, &probe_ctx).is_some()
                        }
                    } else {
                        false
                    };
                    if has_non_cold_capped || queue_policy.max_waiting > 0 {
                        context.busy_accounts.extend(cold_capped.iter().cloned());
                    } else {
                        // 软冷启动限制：无可用非冷启动替代且未启用排队时回退至配置并发上限，并输出结构化告警
                        allow_cold_cap_fallback = true;
                        let reason = if bound_is_cold {
                            "bound_cold_no_queue"
                        } else {
                            "all_pool_cold_no_queue"
                        };
                        tracing::warn!(
                            request_id = %request.attempt.request_id(),
                            reason,
                            bound_account_id = bound_account.map_or("", ProviderAccountId::as_str),
                            cold_capped_count = cold_capped.len(),
                            "OpenAI cold-start cap fell back to configured concurrency limit"
                        );
                    }
                }
                let selection = match request
                    .attempt
                    .select_account(
                        &self.provider_kind,
                        model.model(),
                        &candidates,
                        &mut context,
                        ownership,
                    )
                    .await
                {
                    Ok(selection) => selection,
                    Err(AccountPolicyError::StaleCandidate) => continue 'capacity,
                    Err(AccountPolicyError::Filtered) => {
                        return Err(CredentialSelectionError::PolicyFiltered);
                    }
                    Err(AccountPolicyError::Rejected) => {
                        return Err(CredentialSelectionError::PolicyRejected);
                    }
                    Err(AccountPolicyError::Fault) => {
                        return Err(CredentialSelectionError::PolicyUnavailable);
                    }
                };
                let mut wait_candidates = AccountSelector.wait_candidates(&candidates, &context);
                if let Some(queued) = queued_account.as_ref() {
                    if waiting.can_try(queued)
                        && selection.is_some_and(|sel| sel.candidate().account.id() == queued)
                    {
                        // 目标已有空位，恢复完整容量观测后再尝试准入
                        refresh_candidates = true;
                    } else if (follow_only && auth_failed.is_none())
                        || wait_candidates.contains(queued)
                    {
                        waiting
                            .wait(std::slice::from_ref(queued))
                            .await
                            .map_err(binding_wait_error)?;
                    } else {
                        refresh_candidates = true;
                    }
                    continue 'capacity;
                }
                let preferred_wait = preferred.filter(|account| {
                    !diagnostic
                        && (affinity_mode == AccountAffinity::Strict || pinned_account.is_some())
                        && queue_policy.max_waiting > 0
                        && wait_candidates.contains(account)
                });
                if let Some(preferred) = preferred_wait {
                    wait_candidates.retain(|account| account == preferred);
                }
                let capacity = AccountSelector.capacity_snapshot(&candidates, &context);
                let turn_state_selected = turn_state_preferred.is_some_and(|owner| {
                    selection
                        .as_ref()
                        .is_some_and(|sel| sel.candidate().account.id() == owner)
                });
                let selection = if turn_state_selected {
                    selection
                } else {
                    affinity.apply_preference(
                        selection,
                        &candidates,
                        &context,
                        &excluded,
                        follow_account,
                        turn_state_preferred.is_some() && preferred_wait.is_none(),
                    )?
                };
                let previous_model = self.session_previous_model(binding_key, model.model());
                let model_mismatch = previous_model.is_some();
                let model_switch_recent = match (previous_model.as_deref(), bound_account) {
                    (Some(prev), Some(bound_id)) => self.account_feedback.recent_requests(
                        &self.provider_kind,
                        bound_id,
                        Some(prev),
                    ),
                    _ => 0,
                };
                let local_same_aff_active = self.active_session_count(binding_key, bound_account);
                let bound_normal_saturated_or_busy = bound_candidate.is_some_and(|candidate| {
                    busy_accounts.contains(candidate.account.id())
                        || context
                            .concurrency_limit(candidate)
                            .limit()
                            .is_some_and(|cap| candidate.signals.in_flight >= cap.get())
                });
                let bound_capacity_blocked = bound_candidate.is_some_and(|candidate| {
                    cold_capped.contains(candidate.account.id())
                        || context.busy_accounts.contains(candidate.account.id())
                        || context
                            .concurrency_limit(candidate)
                            .limit()
                            .is_some_and(|cap| candidate.signals.in_flight >= cap.get())
                });
                let (selection, selection_reason) = match resolve_bound_overflow(
                    selection,
                    &candidates,
                    &context,
                    can_overflow_bound,
                    using_child_binding,
                    bound_candidate,
                    bound_eligible_except_capacity,
                    bound_capacity_blocked,
                    bound_normal_saturated_or_busy,
                    has_bound_session,
                    is_distinct_child,
                    local_same_aff_active,
                    request.client_tier,
                    model_mismatch,
                    model_switch_recent,
                    &cold_ramping,
                    &cold_capped,
                    projection.is_some(),
                    preferred_wait.is_some(),
                    follow_account.is_some(),
                ) {
                    CollisionOverflow::Resolved(sel, reason) => (sel, reason),
                    CollisionOverflow::NeedFullPool => {
                        if let Some(key) = projection_key.as_ref() {
                            self.scheduling_projection.invalidate(key);
                        }
                        refresh_candidates = true;
                        continue 'capacity;
                    }
                };
                let selection_reason = if selection_reason != SelectionReason::PolicyChoice
                    && turn_state_preferred.is_some_and(|owner| {
                        selection
                            .as_ref()
                            .is_some_and(|sel| sel.candidate().account.id() == owner)
                    }) {
                    SelectionReason::TurnStateOwner
                } else {
                    selection_reason
                };
                // 临时溢出已选中等权替代账号，不再被严格亲和的等待过滤丢弃
                let selection = selection.filter(|selection| {
                    preferred_wait.is_none()
                        || selection_reason == SelectionReason::TemporaryOverflow
                        || selection.is_policy_choice()
                        || !matches!(
                            selection.preferred(),
                            PreferredAccountSelection::Blocked(
                                AccountSchedulingBlocker::ConcurrencyLimit
                            )
                        )
                });
                let selection = guard_new_session_burst(
                    selection,
                    &candidates,
                    &context,
                    diagnostic,
                    pinned_account.is_some(),
                    has_bound_session,
                    &cold_ramping,
                );
                let selection = {
                    let egress_now = Instant::now();
                    let egress_guard = self
                        .active_egress
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    spread_selected_egress(
                        selection,
                        selection_reason,
                        bound_account
                            .filter(|_| selection_reason == SelectionReason::TemporaryOverflow),
                        &candidates,
                        &context,
                        diagnostic,
                        pinned_account.is_some(),
                        has_bound_session,
                        &cold_ramping,
                        &egress_guard,
                        egress_now,
                    )
                };
                let temporary_overflow = selection_reason == SelectionReason::TemporaryOverflow;
                request.attempt.trace().account_selection(
                    &candidates,
                    &context,
                    selection.as_ref(),
                );
                // 缓存候选只用于健康绑定命中；需要分流或等待时先刷新完整池
                if projection.is_some()
                    && selection.is_none_or(|selection| {
                        Some(selection.candidate().account.id()) != projected_account
                    })
                {
                    if let Some(key) = projection_key.as_ref() {
                        self.scheduling_projection.invalidate(key);
                    }
                    refresh_candidates = true;
                    continue 'capacity;
                }
                let Some(selection) = selection else {
                    if let Some(account) = follow_account {
                        // 如果整个候选池共用本请求已排除的入口，等待根线程迁移也没有可用出口
                        if !candidates.is_empty()
                            && candidates.iter().all(|candidate| {
                                request
                                    .attempt
                                    .excludes_proxy(candidate.account.outbound_proxy())
                            })
                        {
                            return Err(CredentialSelectionError::NoEligibleCredential);
                        }
                        if let Some((failed_account, _)) = auth_failed.as_ref()
                            && !wait_candidates.contains(account)
                        {
                            let error = no_candidate_error(
                                &candidates,
                                &context,
                                &model_rate_limited_accounts,
                                shortest_retry,
                                !wait_candidates.is_empty(),
                                &self.quota,
                                websocket_rejected,
                                session_exclusions,
                                true,
                            );
                            if matches!(error, CredentialSelectionError::SessionAuthSwitchBlocked) {
                                return Err(self
                                    .session_auth_blocked_error(
                                        failed_account,
                                        &candidates,
                                        context.now,
                                    )
                                    .await);
                            }
                            return Err(error);
                        }
                        // 冷却、排除、停用或当前账号不在本次范围时也只等待根线程恢复或迁移
                        waiting
                            .wait(std::slice::from_ref(account))
                            .await
                            .map_err(binding_wait_error)?;
                        continue 'capacity;
                    }
                    if !diagnostic && queue_policy.max_waiting > 0 && !wait_candidates.is_empty() {
                        AccountSelector
                            .wait_for_capacity(
                                &mut waiting,
                                &wait_candidates,
                                &candidates,
                                &context,
                            )
                            .await
                            .map_err(|error| {
                                tracing::info!(
                                    request_id = request.attempt.request_id().as_str(),
                                    queue_layer = "account",
                                    queue_wait_ms = waiting.elapsed().as_millis() as u64,
                                    reason = %error,
                                    "OpenAI 账号排队请求被拒绝"
                                );
                                CredentialSelectionError::QueueRejected(error)
                            })?;
                        continue 'capacity;
                    }
                    let error = no_candidate_error(
                        &candidates,
                        &context,
                        &model_rate_limited_accounts,
                        shortest_retry,
                        !wait_candidates.is_empty(),
                        &self.quota,
                        websocket_rejected,
                        session_exclusions,
                        auth_failed.is_some(),
                    );
                    if matches!(error, CredentialSelectionError::SessionAuthSwitchBlocked)
                        && let Some((failed_account, _)) = auth_failed.as_ref()
                    {
                        return Err(self
                            .session_auth_blocked_error(failed_account, &candidates, context.now)
                            .await);
                    }
                    return Err(error);
                };
                let selected = selection.candidate();
                let Some((account, runtime)) = self
                    .reload_for_lease(
                        request.attempt,
                        selected,
                        &mut context,
                        projection_key.as_ref(),
                        &mut snapshot_retries,
                    )
                    .await?
                else {
                    refresh_candidates = true;
                    continue 'capacity;
                };
                // 凭据重读和插件选号都可能挂起，取得租约前再次让位于新队首
                if !waiting.can_try(account.id()) {
                    busy_accounts.insert(account.id().clone());
                    continue;
                }
                let allows_account_state_mutation =
                    eligibility.allows_account_state_mutation(account.enabled());
                let lease_concurrency_limit =
                    if allow_cold_cap_fallback && cold_capped.contains(account.id()) {
                        context.concurrency_limit(selected)
                    } else {
                        effective_limits
                            .get(account.id())
                            .copied()
                            .unwrap_or_else(|| context.concurrency_limit(selected))
                    };
                let guard = match self
                    .leases
                    .try_acquire(ProviderLeaseRequest::Scheduling(
                        ProviderSchedulingLeaseRequest::new(
                            self.provider_kind.clone(),
                            account.id().clone(),
                            account.revision(),
                            lease_concurrency_limit,
                            request.attempt.deadline(),
                        )
                        .with_metadata(request.attempt.lease_metadata())
                        .with_concurrency_pool(concurrency_pool)
                        .with_cancellation(request.attempt.cancellation().clone()),
                    ))
                    .await?
                {
                    ProviderLeaseAcquisition::Busy { retry_after } => {
                        if projection.is_some() {
                            if let Some(key) = projection_key.as_ref() {
                                self.scheduling_projection.invalidate(key);
                            }
                            refresh_candidates = true;
                            continue 'capacity;
                        }
                        shortest_retry = minimum_duration(shortest_retry, retry_after);
                        busy_accounts.insert(account.id().clone());
                        continue;
                    }
                    ProviderLeaseAcquisition::Acquired(guard) => guard,
                };
                // 快照到取租约窗口的同 aff_hash 并发撞号复检：命中则先归还租约再重选等权替代
                let claim_independent_child_binding = temporary_overflow
                    && !using_child_binding
                    && affinity_mode == AccountAffinity::Strict
                    && child_binding_key.is_some();
                let active_session_key = if !diagnostic && !selection_hint {
                    if claim_independent_child_binding {
                        child_binding_key
                    } else {
                        binding_key
                    }
                } else {
                    None
                };
                let strict_or_non_interactive_or_child = affinity_mode == AccountAffinity::Strict
                    || matches!(
                        request.client_tier,
                        Some(ClientTier::Auto | ClientTier::Orca)
                    )
                    || is_distinct_child;
                // 已绑定独立子线程（using_child_binding）故意禁用临时溢出以固定续接归属在 B；
                // 仅 B 永久失效时经由 effective_follow_only=false 迁移自身子绑定
                let allow_active_collision = !can_overflow_bound
                    || !strict_or_non_interactive_or_child
                    || collision_fallback_allowed
                    || using_child_binding
                    || bound_account != Some(account.id());
                let active_egress_guard = if !diagnostic {
                    account
                        .outbound_proxy()
                        .and_then(proxy_egress_key)
                        .map(|egress_key| self.acquire_active_egress(egress_key, account.id()))
                } else {
                    None
                };
                let active_session_guard = if let Some(key) = active_session_key {
                    match self.try_claim_active_session(key, account.id(), allow_active_collision) {
                        Some(active_guard) => Some(active_guard),
                        None => {
                            if let Some(egress_guard) = active_egress_guard {
                                egress_guard.cancel();
                            }
                            guard.release().await?;
                            collision_fallback_allowed = true;
                            if projection.is_some()
                                && let Some(key) = projection_key.as_ref()
                            {
                                self.scheduling_projection.invalidate(key);
                            }
                            refresh_candidates = true;
                            continue 'capacity;
                        }
                    }
                } else {
                    None
                };
                let turn_state_hit = turn_state_preferred == Some(account.id());
                let (claim_key, claim_expected, claim_account, admitted_session) =
                    if claim_independent_child_binding {
                        (child_binding_key, None, account.id(), child_binding_key)
                    } else {
                        let mut binding_account = image_primary_to_keep.unwrap_or(account.id());
                        if let Some(primary) = binding.as_ref()
                            && (temporary_overflow
                                || turn_state_hit
                                || (turn_state_preferred.is_some()
                                    && bound_eligible_except_capacity))
                        {
                            binding_account = primary.account_id();
                        } else if affinity_mode == AccountAffinity::Preferred
                            && !binding_off_shift
                            && let Some(primary) = binding.as_ref()
                            && (primary.account_id() == account.id()
                                || pinned_account.is_some()
                                || !self
                                    .preferred_primary_needs_migration(
                                        primary,
                                        requirements.scope,
                                        queue_policy.timeout,
                                    )
                                    .await?)
                        {
                            binding_account = primary.account_id();
                        }
                        (binding_key, binding.as_ref(), binding_account, binding_key)
                    };
                let borrowed_for_turn_state = !claim_independent_child_binding
                    && turn_state_preferred.is_some()
                    && binding.as_ref().is_some_and(|primary| {
                        claim_account == primary.account_id()
                            && primary.account_id() != account.id()
                    });
                // 全池休眠或活跃号满载紧急兜底借用软休眠账号时，写入 15m 短 TTL 软绑定（避免高峰期逐轮漂移失缓存，也不焊死 3h）；
                // 软休眠账号上继续续写的会话同样将本次续期 TTL 上限收敛到 15m（活跃对话不断联，闲置 15m 后自然释放）；
                // 软休眠主账号临时溢出分流或 turn_state 续轮借用他号时仍不顺带续期原休眠号的会话绑定 TTL
                const SOFT_REST_SHORT_BINDING_TTL: Duration = Duration::from_secs(15 * 60);
                let fallback_borrowed_resting = context.allow_soft_rest_fallback
                    && context.is_soft_resting(selected)
                    && binding.is_none();
                let short_soft_rest_claim =
                    context.is_soft_resting(selected) && claim_account == selected.account.id();
                let skip_soft_rest_ttl_renewal = (temporary_overflow || borrowed_for_turn_state)
                    && !claim_independent_child_binding
                    && bound_candidate.is_some_and(|primary| context.is_soft_resting(primary));
                let claim_ttl = if short_soft_rest_claim {
                    policy
                        .session_affinity_ttl()
                        .min(SOFT_REST_SHORT_BINDING_TTL)
                } else {
                    policy.session_affinity_ttl()
                };
                let claim = (!skip_soft_rest_ttl_renewal)
                    .then_some(claim_key)
                    .flatten()
                    .map(|key| ProviderSessionClaim {
                        key,
                        expected: claim_expected,
                        account: claim_account,
                        ttl: claim_ttl,
                    });
                // 插件委托与普通内置选号共享轮询，显式选择、亲和命中及等待不消耗位置
                let admission = match assignment_cursor {
                    Some(cursor)
                        if !selection.is_policy_choice()
                            && !claim_independent_child_binding
                            && selection.preferred() != PreferredAccountSelection::Hit =>
                    {
                        Some(ProviderAccountAdmission::RoundRobin {
                            client_key,
                            cursor,
                            session: claim,
                        })
                    }
                    _ => claim.map(ProviderAccountAdmission::Session),
                };
                if let Some(admission) = admission
                    && !self
                        .admit_selected_account(
                            admission,
                            optional_cache_binding,
                            request.attempt,
                            queue_rejection,
                        )
                        .await?
                {
                    drop(active_session_guard);
                    if let Some(egress_guard) = active_egress_guard {
                        egress_guard.cancel();
                    }
                    guard.release().await?;
                    if request.attempt.deadline().is_elapsed() {
                        return Err(CredentialSelectionError::AccountSnapshotChanged);
                    }
                    continue 'capacity;
                }
                let session_distinct_accounts = if !diagnostic
                    && !selection_hint
                    && !temporary_overflow
                    && !borrowed_for_turn_state
                    && image_primary_to_keep.is_none()
                    && affinity_mode != AccountAffinity::Relaxed
                    && let Some(session_key) = binding_key
                {
                    let count = self.record_session_account(
                        session_key,
                        bound_account,
                        account.id(),
                        policy.session_affinity_ttl(),
                    );
                    if count > 1 && request.attempt.trace().is_enabled() {
                        request.attempt.trace().record(
                            "account.session_hop_observed",
                            serde_json::json!({
                                "distinctAccountCount": count,
                                "accountSwitch": bound_account.is_some_and(|bound| bound != account.id()),
                            }),
                        );
                    }
                    count
                } else {
                    0
                };
                let mut final_affinity = affinity;
                if temporary_overflow {
                    final_affinity.escape(AffinityEscapeReason::LeaseSaturated);
                } else if !turn_state_hit
                    && final_affinity.preferred_account() != Some(account.id())
                {
                    final_affinity.observe_preferred_selection(selection.preferred());
                }
                let affinity_telemetry =
                    final_affinity.telemetry(account.id(), selection_hint, turn_state_hit);
                let affinity_observation = request.session_affinity_observation;
                tracing::info!(
                    request_id = %request.attempt.request_id(),
                    attempt_index = request.attempt.attempt_index().get(),
                    rotation_strategy = policy.strategy().as_str(),
                    account_id = %account.id(),
                    selection_reason = ?selection_reason,
                    affinity_hit = affinity_telemetry.affinity_hit,
                    escape_reason = affinity_telemetry
                        .escape_reason
                        .map_or("", AffinityEscapeReason::as_str),
                    account_switch = affinity_telemetry.account_switch,
                    session_distinct_accounts,
                    turn_state_field_present = request.turn_state_field_present,
                    turn_state_verified = request.turn_state_verified_owner.is_some(),
                    affinity_key_hash = affinity_observation
                        .map_or("", CodexSessionAffinity::key_hash),
                    affinity_anchor_source = affinity_observation
                        .map_or("", CodexSessionAffinity::anchor_source),
                    affinity_anchor = affinity_observation
                        .map_or("", CodexSessionAffinity::anchor),
                    session_id = affinity_observation
                        .and_then(CodexSessionAffinity::session_id)
                        .unwrap_or(""),
                    session_id_present = affinity_observation
                        .is_some_and(CodexSessionAffinity::session_id_present),
                    "OpenAI account selected"
                );
                let cookies = runtime
                    .cookies
                    .into_iter()
                    .filter(|cookie| {
                        cookie
                            .expires_at
                            .is_none_or(|expires| expires > chrono::Utc::now())
                            && self.cookie_policy.may_replay(
                                request.request_url,
                                &cookie.domain,
                                &cookie.path,
                                cookie.host_only,
                                cookie.secure,
                            )
                    })
                    .collect();
                if !waiting.elapsed().is_zero() {
                    request.attempt.trace().record(
                        "account.queue.acquired",
                        serde_json::json!({"waitMs": waiting.elapsed().as_millis() as u64}),
                    );
                }
                self.record_account_dispatch(account.id(), Instant::now());
                if !temporary_overflow
                    && !borrowed_for_turn_state
                    && !selection_hint
                    && let (Some(key), Some(model_name)) = (binding_key, model.model())
                {
                    self.record_session_model(key, model_name);
                }
                let admitted_auth_failure_generation = auth_failed
                    .as_ref()
                    .filter(|(failed_account, _)| failed_account == account.id())
                    .map(|(_, generation)| *generation);
                return Ok(CodexCredentialLease {
                    // 在途请求持有所选账号的已确认正文，不因后续 Cookie 写回丢掉本轮档位
                    catalog: catalog_snapshot
                        .as_ref()
                        .and_then(|s| s.account_content(&account)),
                    installation_id: runtime.installation_id,
                    transport: runtime.transport,
                    account,
                    authentication: runtime.authentication,
                    cookies,
                    cyber_policy_scope,
                    allows_account_state_mutation,
                    affinity_telemetry,
                    admitted_session: admitted_session.filter(|_| !selection_hint).cloned(),
                    borrowed_image_account: image_primary_to_keep.is_some(),
                    // 仅纯临时借用（未建立独立子绑定）及全池兜底借用抑制根会话 401 锁；
                    // 首次建立独立 child_binding_key -> B 时，B 的 401 仍应保护 child_binding_key 而不触及根 A
                    temporary_overflow_borrow: ((temporary_overflow || borrowed_for_turn_state)
                        && !claim_independent_child_binding)
                        || fallback_borrowed_resting,
                    admitted_auth_failure_generation,
                    capacity: capacity.map(AccountCapacitySnapshot::with_acquired_request),
                    _active_session_guard: active_session_guard,
                    _active_egress_guard: active_egress_guard,
                    guard,
                });
            }
        }
    }

    pub(crate) async fn remember_turn(
        &self,
        turn: &ProviderSessionAffinityKey,
        session: &CodexSessionAffinity,
        session_ttl: Duration,
    ) -> Result<(), CredentialSelectionError> {
        let mut alias = session.alias_record();
        if session.turn_alias().is_none()
            && let Some(existing) = self.session_for_turn(turn).await?
        {
            // 同一轮次可能保存在线程键下；复验会话与权限后续期原记录，不能因格式不同改写归属
            if existing.key() != session.key() || existing.follow_only() != session.follow_only() {
                return Err(CredentialSelectionError::SessionBound(Box::new(
                    CredentialSelectionError::NoEligibleCredential,
                )));
            }
            alias = existing.alias_record();
        }
        let applied = tokio::time::timeout(
            SESSION_AFFINITY_TIMEOUT,
            self.session_affinity
                .bind_alias(&self.provider_kind, turn, &alias, session_ttl),
        )
        .await
        .map_err(binding_store_error)?
        .map_err(binding_store_error)?;
        if !applied {
            return Err(CredentialSelectionError::SessionBound(Box::new(
                CredentialSelectionError::NoEligibleCredential,
            )));
        }
        Ok(())
    }

    pub(crate) async fn session_for_turn(
        &self,
        turn: &ProviderSessionAffinityKey,
    ) -> Result<Option<CodexSessionAffinity>, CredentialSelectionError> {
        tokio::time::timeout(
            SESSION_AFFINITY_TIMEOUT,
            self.session_affinity.load_alias(&self.provider_kind, turn),
        )
        .await
        .map_err(binding_store_error)?
        .map_err(binding_store_error)
        .map(|alias| alias.map(|alias| CodexSessionAffinity::from_turn_alias(turn.clone(), alias)))
    }

    pub(crate) async fn lookup_session_affinity(
        &self,
        key: &ProviderSessionAffinityKey,
    ) -> Result<Option<ProviderSessionBinding>, CredentialSelectionError> {
        tokio::time::timeout(
            SESSION_AFFINITY_TIMEOUT,
            self.session_affinity.load(&self.provider_kind, key),
        )
        .await
        .map_err(binding_store_error)?
        .map_err(binding_store_error)
    }

    pub(crate) fn record_session_auth_failure(
        &self,
        key: &ProviderSessionAffinityKey,
        account_id: &ProviderAccountId,
        ttl: Duration,
        high_risk: bool,
    ) {
        let ttl = ttl.min(super::SESSION_AUTH_FAILURE_TTL);
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };
        let generation = self
            .next_session_auth_failure_generation
            .fetch_add(1, Ordering::Relaxed);
        self.session_auth_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(
                key.clone(),
                SessionAuthFailure {
                    account_id: account_id.clone(),
                    generation,
                    high_risk,
                    expires_at,
                },
            );
    }

    pub(crate) fn clear_session_auth_failure(
        &self,
        key: &ProviderSessionAffinityKey,
        account_id: &ProviderAccountId,
        expected_generation: u64,
    ) {
        let mut guard = self
            .session_auth_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.peek(key).is_some_and(|entry| {
            &entry.account_id == account_id && entry.generation == expected_generation
        }) {
            guard.pop(key);
        }
    }

    fn session_auth_failure(
        &self,
        key: &ProviderSessionAffinityKey,
    ) -> Option<(ProviderAccountId, u64, bool)> {
        let now = Instant::now();
        let mut guard = self
            .session_auth_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.get(key) {
            Some(entry) if now < entry.expires_at => {
                Some((entry.account_id.clone(), entry.generation, entry.high_risk))
            }
            Some(_) => {
                guard.pop(key);
                None
            }
            None => None,
        }
    }

    async fn resolve_session_auth_failure(
        &self,
        key: &ProviderSessionAffinityKey,
        candidates: &[AccountCandidate],
        now: SystemTime,
    ) -> Option<(ProviderAccountId, u64)> {
        let (failed_account, generation, high_risk) = self.session_auth_failure(key)?;
        if high_risk {
            return Some((failed_account, generation));
        }
        // 非高危 401 仅在刷新恢复期间、原账号仍可用，或后台刷新已升级为吊销/封禁时维持锁；
        // 其余情况（如普通过期且无 RT、手动停用、API Key 失效）解除锁，允许隔离 ID 后切到健康号
        let account = if let Some(candidate) = candidates
            .iter()
            .find(|candidate| candidate.account.id() == &failed_account)
        {
            Some(candidate.account.clone())
        } else {
            match self.repository.store().get_account(&failed_account).await {
                Ok(account) => account,
                Err(_) => return Some((failed_account, generation)),
            }
        };
        if let Some(account) = account {
            let keep_locked = is_account_auth_refreshing(&account, now)
                || account.credential_state() == CredentialState::Banned
                || crate::transport::diagnostics::is_high_risk_auth_failure(
                    None,
                    account.last_error_message(),
                )
                || (account.enabled()
                    && matches!(
                        account.credential_state(),
                        CredentialState::Ready | CredentialState::Unknown
                    )
                    && account
                        .access_token_expires_at()
                        .is_none_or(|exp| exp > now));
            if keep_locked {
                return Some((failed_account, generation));
            }
        }
        self.clear_session_auth_failure(key, &failed_account, generation);
        None
    }

    async fn session_auth_blocked_error(
        &self,
        failed_account: &ProviderAccountId,
        candidates: &[AccountCandidate],
        now: SystemTime,
    ) -> CredentialSelectionError {
        let account = if let Some(candidate) = candidates
            .iter()
            .find(|candidate| candidate.account.id() == failed_account)
        {
            Some(candidate.account.clone())
        } else {
            self.repository
                .store()
                .get_account(failed_account)
                .await
                .ok()
                .flatten()
        };
        if let Some(account) = account
            && is_account_auth_refreshing(&account, now)
        {
            CredentialSelectionError::SessionAuthRefreshing {
                retry_after: session_auth_refresh_retry_after(&account, now),
            }
        } else {
            CredentialSelectionError::SessionAuthSwitchBlocked
        }
    }

    fn record_session_account(
        &self,
        key: &ProviderSessionAffinityKey,
        previous_bound: Option<&ProviderAccountId>,
        selected: &ProviderAccountId,
        ttl: Duration,
    ) -> usize {
        if ttl.is_zero() {
            return 0;
        }
        let now = Instant::now();
        let Some(expires_at) = now.checked_add(ttl) else {
            return 0;
        };
        let mut history = self
            .session_account_history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = history.get_mut(key)
            && now < entry.expires_at
        {
            if let Some(previous) = previous_bound
                && entry.accounts.len() < MAX_SESSION_ACCOUNT_HISTORY_ACCOUNTS
            {
                entry.accounts.insert(previous.clone());
            }
            if entry.accounts.len() < MAX_SESSION_ACCOUNT_HISTORY_ACCOUNTS {
                entry.accounts.insert(selected.clone());
            }
            entry.expires_at = expires_at;
            return entry.accounts.len();
        }
        let mut accounts = BTreeSet::new();
        if let Some(previous) = previous_bound {
            accounts.insert(previous.clone());
        }
        accounts.insert(selected.clone());
        let count = accounts.len();
        history.put(
            key.clone(),
            SessionAccountHistory {
                accounts,
                expires_at,
            },
        );
        count
    }

    async fn admit_selected_account(
        &self,
        admission: ProviderAccountAdmission<'_>,
        optional_cache_binding: bool,
        attempt: &AttemptContext,
        queue_rejection: Option<QueueRejection>,
    ) -> Result<bool, CredentialSelectionError> {
        let claim = admission.session();
        match self.admit_account(admission).await {
            Ok(false) => return Ok(false),
            Err(error) if optional_cache_binding && claim.is_some() => {
                tracing::warn!(%error, "OpenAI cache preference update unavailable");
                // 缓存偏好允许丢失，实际的轮询分配仍须占用该位置
                return match admission {
                    ProviderAccountAdmission::RoundRobin {
                        client_key, cursor, ..
                    } => {
                        self.admit_account(ProviderAccountAdmission::RoundRobin {
                            client_key,
                            cursor,
                            session: None,
                        })
                        .await
                    }
                    ProviderAccountAdmission::Session(_) => Ok(true),
                };
            }
            Err(error) => return Err(error),
            Ok(true) => {}
        }
        if let (Some(reason), Some(claim)) = (queue_rejection, claim)
            && let Some(previous) = claim.expected
            && previous.account_id() != claim.account
        {
            tracing::info!(
                request_id = %attempt.request_id(),
                attempt_index = attempt.attempt_index().get(),
                reason = %reason,
                from_account_id = %previous.account_id(),
                to_account_id = %claim.account,
                "OpenAI 账号排队失败后已迁移绑定"
            );
            attempt.trace().record_evidence(
                "account.binding.migrated",
                serde_json::json!({
                    "reason": reason.to_string(),
                    "fromAccountId": previous.account_id().as_str(),
                    "toAccountId": claim.account.as_str(),
                }),
            );
        }
        Ok(true)
    }

    async fn admit_account(
        &self,
        admission: ProviderAccountAdmission<'_>,
    ) -> Result<bool, CredentialSelectionError> {
        let result = tokio::time::timeout(
            SESSION_AFFINITY_TIMEOUT,
            self.session_affinity
                .admit_account(&self.provider_kind, admission),
        )
        .await
        .unwrap_or_else(|source| {
            Err(ProviderStoreError::caused_by(
                gateway_core::provider_ports::ProviderStoreErrorKind::Unavailable,
                "admit provider account",
                source,
            ))
        });
        if admission.session().is_some() {
            result.map_err(binding_store_error)
        } else {
            result.map_err(Into::into)
        }
    }

    /// 只按 Key 分组授权和账号整体状态迁移，临时分流仍允许恢复热缓存
    async fn preferred_primary_needs_migration(
        &self,
        binding: &ProviderSessionBinding,
        scope: Option<&FrozenAccountScope>,
        recovery_window: Duration,
    ) -> Result<bool, CredentialSelectionError> {
        if scope.is_some_and(|scope| scope.excluded_by_client_groups(binding.account_id())) {
            return Ok(true);
        }
        let Some(account) = self
            .repository
            .store()
            .get_account(binding.account_id())
            .await
            .map_err(|source| CredentialSelectionError::Store(ErrorSource::new(source)))?
        else {
            return Ok(true);
        };
        if !account.enabled()
            || account.provider() != &self.provider_kind
            || matches!(
                account.credential_state(),
                CredentialState::Expired | CredentialState::Banned | CredentialState::Invalid
            )
        {
            return Ok(true);
        }
        let now = SystemTime::now();
        // 接近 reset 时保留主账号，并给已到 reset 的额度复核同长度的恢复宽限
        Ok(account.quota().is_exhausted()
            && account.quota().reset_at().is_none_or(|reset| {
                reset
                    .duration_since(now)
                    .unwrap_or_else(|error| error.duration())
                    > recovery_window
            }))
    }

    async fn prepare_cyber_policy_scope(
        &self,
        key: Option<&ProviderSessionAffinityKey>,
    ) -> Option<CodexCyberPolicyScope> {
        let key = key?.clone();
        let state = match tokio::time::timeout(
            CYBER_POLICY_TIMEOUT,
            self.session_exclusions.load(&self.provider_kind, &key),
        )
        .await
        {
            Ok(Ok(state)) => state,
            Ok(Err(error)) => {
                tracing::warn!(error = %error, "OpenAI cyber policy state read failed open");
                None
            }
            Err(_) => {
                tracing::warn!(
                    timeout_ms = CYBER_POLICY_TIMEOUT.as_millis(),
                    "OpenAI cyber policy state read timed out"
                );
                None
            }
        };
        Some(CodexCyberPolicyScope { key, state })
    }
}

fn is_account_auth_refreshing(account: &ProviderAccount, now: SystemTime) -> bool {
    account.enabled()
        && account.authentication_kind() == CODEX_AUTHENTICATION_KIND_OAUTH
        && account.has_refresh_token()
        && matches!(
            account.credential_state(),
            CredentialState::Ready | CredentialState::Unknown
        )
        && account.access_token_expires_at().is_some_and(|expires_at| {
            expires_at <= now
                && crate::credential::refresh::refresh_recovery_deadline(Some(expires_at))
                    .is_some_and(|deadline| deadline > now)
        })
}

fn session_auth_refresh_retry_after(account: &ProviderAccount, now: SystemTime) -> Duration {
    const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
    let Some(next_refresh_at) = account.next_refresh_at() else {
        return super::SESSION_AUTH_REFRESH_RETRY_AFTER;
    };
    let Ok(remaining) = next_refresh_at.duration_since(now) else {
        return super::SESSION_AUTH_REFRESH_RETRY_AFTER;
    };
    let secs = remaining
        .as_secs()
        .saturating_add(u64::from(remaining.subsec_nanos() > 0));
    Duration::from_secs(secs).clamp(super::SESSION_AUTH_REFRESH_RETRY_AFTER, MAX_RETRY_AFTER)
}

fn binding_store_error(
    source: impl std::error::Error + Send + Sync + 'static,
) -> CredentialSelectionError {
    CredentialSelectionError::SessionBound(Box::new(CredentialSelectionError::Store(
        ErrorSource::new(source),
    )))
}

pub struct CodexCredentialLease {
    catalog: Option<Arc<CatalogContent>>,
    transport: ResponsesTransport,
    account: ProviderAccount,
    authentication: CodexRuntimeAuthentication,
    cookies: Vec<RuntimeCodexCookie>,
    installation_id: String,
    cyber_policy_scope: Option<CodexCyberPolicyScope>,
    allows_account_state_mutation: bool,
    affinity_telemetry: AffinityTelemetry,
    // 已准入请求允许完成；只有中间件改变会话身份时才需要再次认领
    admitted_session: Option<ProviderSessionAffinityKey>,
    // 借号生图与纯临时借用期间不把目标账号的 401 写到根会话保护，也不由其成功清除根会话保护
    borrowed_image_account: bool,
    temporary_overflow_borrow: bool,
    // 准入时观测到的会话 401 保护代次；仅代次匹配的恢复成功才能清除保护
    admitted_auth_failure_generation: Option<u64>,
    capacity: Option<AccountCapacitySnapshot>,
    _active_session_guard: Option<ActiveSessionLeaseGuard>,
    _active_egress_guard: Option<ActiveEgressLeaseGuard>,
    guard: Box<dyn ProviderLeaseGuard>,
}

impl CodexCredentialLease {
    pub(crate) fn advertises_standard_cyber(&self, model: &UpstreamModelId) -> bool {
        self.catalog
            .as_ref()
            .and_then(|catalog| catalog.model(model))
            .is_some_and(crate::transport::CodexCatalogModel::supports_standard_cyber)
    }

    pub(crate) fn advertises_tier(&self, model: &UpstreamModelId, tier: &str) -> bool {
        self.catalog
            .as_ref()
            .and_then(|c| c.model(model))
            .is_some_and(|entry| {
                entry
                    .metadata()
                    .service_tiers()
                    .iter()
                    .any(|item| item.id() == tier)
            })
    }

    pub(crate) fn lowest_reasoning_effort(&self, model: &UpstreamModelId) -> Option<&'static str> {
        let entry = self
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.model(model));
        // SIWC 的标准模型列表可能只有 ID。主动探测显式请求关闭推理，不能依赖模型默认档
        let Some(entry) = entry.filter(|entry| {
            entry.capabilities().reasoning()
                != crate::transport::CodexCatalogCapabilityEvidence::Unknown
        }) else {
            return Some("none");
        };
        // 目录顺序不代表推理成本，明确不支持推理的模型不发送该参数
        let levels = entry.capabilities().reasoning_efforts();
        [
            "none",
            "minimal",
            "low",
            "medium",
            "high",
            "xhigh",
            "max",
            "ultra",
            "persistent",
        ]
        .into_iter()
        .find(|effort| levels.iter().any(|level| level == effort))
    }

    pub(crate) fn should_replace_none_with_low(&self, model: &UpstreamModelId) -> bool {
        self.catalog
            .as_ref()
            .and_then(|c| c.model(model))
            .is_some_and(|entry| {
                let levels = entry.capabilities().reasoning_efforts();
                levels.iter().any(|level| level == "low")
                    && !levels.iter().any(|level| level == "none")
            })
    }

    pub(crate) fn messages_model_capabilities(
        &self,
        model: &UpstreamModelId,
    ) -> Option<gateway_protocol::anthropic::MessagesModelCapabilities> {
        self.catalog
            .as_ref()?
            .model(model)?
            .messages_capabilities()
            .cloned()
    }

    pub(crate) async fn release(self) -> Result<(), CredentialSelectionError> {
        Ok(self.guard.release().await?)
    }

    pub(crate) const fn transport(&self) -> ResponsesTransport {
        self.transport
    }

    #[must_use]
    pub const fn account(&self) -> &ProviderAccount {
        &self.account
    }

    #[must_use]
    pub const fn account_id(&self) -> &ProviderAccountId {
        self.account.id()
    }

    #[must_use]
    pub const fn authentication(&self) -> &CodexRuntimeAuthentication {
        &self.authentication
    }

    #[must_use]
    pub fn cookies(&self) -> &[RuntimeCodexCookie] {
        &self.cookies
    }

    #[must_use]
    pub fn installation_id(&self) -> &str {
        &self.installation_id
    }

    #[must_use]
    pub(crate) const fn cyber_policy_scope(&self) -> Option<&CodexCyberPolicyScope> {
        self.cyber_policy_scope.as_ref()
    }

    /// 返回参与会话 401 保护写入与恢复清理的显式会话键（排除一次性借号生图与纯临时借用）
    #[must_use]
    pub(crate) fn auth_guard_session(&self) -> Option<&ProviderSessionAffinityKey> {
        (!self.borrowed_image_account && !self.temporary_overflow_borrow)
            .then_some(self.admitted_session.as_ref())
            .flatten()
    }

    #[must_use]
    pub(crate) const fn admitted_auth_failure_generation(&self) -> Option<u64> {
        self.admitted_auth_failure_generation
    }

    /// 租约保留本次选号的回写权限，覆盖成功、失败与流式反馈
    #[must_use]
    pub(crate) const fn allows_account_state_mutation(&self) -> bool {
        self.allows_account_state_mutation
    }

    #[must_use]
    pub const fn affinity_hit(&self) -> bool {
        self.affinity_telemetry.affinity_hit
    }

    #[must_use]
    pub const fn escape_reason(&self) -> Option<&'static str> {
        match self.affinity_telemetry.escape_reason {
            Some(reason) => Some(reason.as_str()),
            None => None,
        }
    }

    #[must_use]
    pub const fn account_switch(&self) -> bool {
        self.affinity_telemetry.account_switch
    }

    #[must_use]
    pub const fn capacity_snapshot(&self) -> Option<AccountCapacitySnapshot> {
        self.capacity
    }
}

impl fmt::Debug for CodexCredentialLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodexCredentialLease")
            .field("account", &self.account)
            .field("authentication", &"<redacted>")
            .field("cookies", &self.cookies)
            .field("installation_id", &"<pseudonymous>")
            .finish()
    }
}

#[expect(clippy::too_many_arguments)]
fn no_candidate_error(
    candidates: &[AccountCandidate],
    context: &AccountSelectionContext,
    model_rate_limited_accounts: &BTreeSet<ProviderAccountId>,
    shortest_retry: Option<Duration>,
    has_wait_candidates: bool,
    quota: &super::CodexCredentialQuotaService,
    websocket_rejected: bool,
    session_exclusions: Option<&ProviderSessionExclusions>,
    auth_switch_blocked: bool,
) -> CredentialSelectionError {
    // 仅本轮仍在范围内的原生模型限流提供等待提示
    let remaining = candidates
        .iter()
        .filter(|candidate| !context.excluded_accounts.contains(candidate.account.id()));
    let cooldown_retry = remaining
        .clone()
        .filter(|candidate| model_rate_limited_accounts.contains(candidate.account.id()))
        .filter(|candidate| {
            context
                .account_scope
                .as_ref()
                .is_none_or(|scope| scope.allows(candidate.account.id()))
        })
        .filter(|candidate| {
            candidate
                .account
                .status_projection(context.now, candidate.signals.cooldown)
                .status
                == AccountStatus::RateLimited
        })
        .filter_map(|candidate| candidate.signals.cooldown)
        .filter(|cooldown| cooldown.kind == AccountCooldownKind::RateLimit)
        .filter_map(|cooldown| cooldown.until.duration_since(context.now).ok())
        .min();
    let shortest_retry = minimum_duration(shortest_retry, cooldown_retry);
    if shortest_retry.is_some() || has_wait_candidates {
        return CredentialSelectionError::CapacityUnavailable {
            retry_after: shortest_retry,
        };
    }
    if auth_switch_blocked {
        return CredentialSelectionError::SessionAuthSwitchBlocked;
    }
    // 空池和策略排除不能判成额度耗尽
    let mut statuses = remaining.clone().map(|candidate| {
        let cooldown = candidate.signals.cooldown;
        let status = candidate
            .account
            .status_projection(context.now, cooldown)
            .status;
        if status == AccountStatus::RateLimited
            && cooldown.is_some_and(|state| state.kind == AccountCooldownKind::ModelQuotaProbe)
        {
            AccountStatus::QuotaExhausted
        } else {
            status
        }
    });
    let quota_exhausted = !context.eligibility.bypasses_local_eligibility()
        && statuses.next() == Some(AccountStatus::QuotaExhausted)
        && statuses.all(|status| status == AccountStatus::QuotaExhausted);
    if quota_exhausted && !websocket_rejected {
        let reset_at = remaining
            .filter(|candidate| context.allows_shift(candidate))
            .filter(|candidate| {
                context
                    .account_scope
                    .as_ref()
                    .is_none_or(|scope| scope.allows(candidate.account.id()))
            })
            .filter_map(|candidate| quota.exhausted_reset_at(&candidate.account))
            .filter(|at| *at > context.now)
            .min();
        CredentialSelectionError::QuotaExhausted { reset_at }
    } else if session_exclusions.is_some_and(|state| {
        !candidates.is_empty()
            && candidates
                .iter()
                .all(|candidate| state.excluded_accounts().contains(candidate.account.id()))
    }) {
        // 仅明确的会话策略排除使用此分类，空池、传输和容量失败保持原分类
        CredentialSelectionError::SessionPolicyRestricted
    } else if websocket_rejected {
        CredentialSelectionError::WebSocketUnavailable { quota_exhausted }
    } else {
        CredentialSelectionError::NoEligibleCredential
    }
}

fn retry_account_snapshot(
    attempt: &AttemptContext,
    account: &ProviderAccount,
    retries: &mut u32,
) -> Result<(), CredentialSelectionError> {
    let retry = *retries < MAX_ACCOUNT_SNAPSHOT_RETRIES;
    if retry {
        *retries += 1;
    }
    attempt.trace().record(
        "account.snapshot_conflict",
        serde_json::json!({
            "accountId": account.id().as_str(),
            "credentialRevision": account.revision().get(),
            "retry": retry,
            "retryCount": *retries,
            "maxRetries": MAX_ACCOUNT_SNAPSHOT_RETRIES,
        }),
    );
    if retry {
        Ok(())
    } else {
        Err(CredentialSelectionError::AccountSnapshotChanged)
    }
}

use crate::credential::proxy_egress_key;

const NEW_SESSION_BURST_IN_FLIGHT: u32 = 2;
const NEW_SESSION_BURST_RECENT_REQUESTS: u64 = 10;

fn new_session_spreading_allowed(
    context: &AccountSelectionContext,
    diagnostic: bool,
    has_pinned: bool,
    has_bound_session: bool,
) -> bool {
    !diagnostic
        && !has_pinned
        && !has_bound_session
        && context.policy.strategy() != RotationStrategy::Sticky
}

fn within_smart_score_gap(
    selected: &AccountCandidate,
    alt: &AccountCandidate,
    context: &AccountSelectionContext,
) -> bool {
    if context.policy.strategy() != RotationStrategy::Smart {
        return true;
    }
    let selected_score = gateway_core::account::smart_score(selected, context);
    let alt_score = gateway_core::account::smart_score(alt, context);
    // 仅在分差容忍范围内分流，避免为避开短期繁忙而改选低额度或高失败率账号
    let max_gap = 2.0 * context.policy.smart_scheduling().score_tolerance();
    selected_score - alt_score <= max_gap
}

fn is_bursting_candidate(candidate: &AccountCandidate) -> bool {
    candidate.signals.in_flight >= NEW_SESSION_BURST_IN_FLIGHT
        || candidate.signals.recent_requests >= NEW_SESSION_BURST_RECENT_REQUESTS
}

/// 先按主账号权重过滤候选再调用 `AccountSelector::select`，最后校验 Smart 分差上限；
/// 避免高权重账号或全局最优掩盖合法的同权重热备替代账号
fn select_equal_weight_alternate<'a>(
    candidates: &'a [AccountCandidate],
    context: &AccountSelectionContext,
    primary: &AccountCandidate,
    exclude_predicate: impl Fn(&AccountCandidate) -> bool,
) -> Option<AccountSelection<'a>> {
    let primary_id = primary.account.id();
    let primary_weight = primary.account.weight();
    let mut alt_context = context.clone();
    alt_context.preferred_account = None;
    alt_context.excluded_accounts.insert(primary_id.clone());
    for candidate in candidates {
        if candidate.account.weight() != primary_weight || exclude_predicate(candidate) {
            alt_context
                .excluded_accounts
                .insert(candidate.account.id().clone());
        }
    }
    let alt = AccountSelector.select(candidates, &alt_context)?;
    within_smart_score_gap(primary, alt.candidate(), context).then_some(alt)
}

/// 新选号、不可用迁移（如 429/禁用/失效）及临时溢出时对共享出站代理做跨分组软性分散：
/// 不突破权重、健康绑定亲和、固定账号、插件选号或容量约束；
/// 置于 `guard_new_session_burst` 之后执行，优先选择空闲出口且非突发、已过冷启动的同权替代；
/// 若所有同权候选在 60s 窗口内均繁忙/近期活跃，且当前选中出口正被其他账号并发占用，
/// 则优先退让到仅近期活跃（无并发撞 IP）的同权替代；仍无替代时保留原选择以维持可用性
#[expect(clippy::too_many_arguments)]
fn spread_selected_egress<'a>(
    selection: Option<AccountSelection<'a>>,
    selection_reason: SelectionReason,
    excluded_primary: Option<&ProviderAccountId>,
    candidates: &'a [AccountCandidate],
    context: &AccountSelectionContext,
    diagnostic: bool,
    has_pinned: bool,
    has_bound_session: bool,
    cold_ramping: &HashSet<ProviderAccountId>,
    global_egress: &lru::LruCache<(String, u16), super::EgressActivityState>,
    now: Instant,
) -> Option<AccountSelection<'a>> {
    let allow_spread = !diagnostic
        && !has_pinned
        && context.policy.strategy() != RotationStrategy::Sticky
        && (!has_bound_session
            || matches!(
                selection_reason,
                SelectionReason::UnavailableMigration | SelectionReason::TemporaryOverflow
            ));
    if !allow_spread {
        return selection;
    }
    let selected = selection?;
    if selected.is_policy_choice() || selected.preferred() == PreferredAccountSelection::Hit {
        return Some(selected);
    }
    // 直连账号（None）不与代理出口混为同一碰撞桶
    let Some(selected_egress) = selected
        .candidate()
        .account
        .outbound_proxy()
        .and_then(proxy_egress_key)
    else {
        return Some(selected);
    };
    let egress_busy_for_other = |egress: &(String, u16), account_id: &ProviderAccountId| -> bool {
        let local_other_busy = candidates.iter().any(|candidate| {
            candidate.account.id() != account_id
                && (candidate.signals.in_flight > 0 || candidate.signals.recent_requests > 0)
                && candidate
                    .account
                    .outbound_proxy()
                    .and_then(proxy_egress_key)
                    .as_ref()
                    == Some(egress)
        });
        local_other_busy
            || global_egress
                .peek(egress)
                .is_some_and(|state| state.has_other_active_or_recent(account_id, now))
    };
    let egress_active_for_other =
        |egress: &(String, u16), account_id: &ProviderAccountId| -> bool {
            let local_other_active = candidates.iter().any(|candidate| {
                candidate.account.id() != account_id
                    && candidate.signals.in_flight > 0
                    && candidate
                        .account
                        .outbound_proxy()
                        .and_then(proxy_egress_key)
                        .as_ref()
                        == Some(egress)
            });
            local_other_active
                || global_egress
                    .peek(egress)
                    .is_some_and(|state| state.has_other_active(account_id))
        };
    let selected_id = selected.candidate().account.id();
    if !egress_busy_for_other(&selected_egress, selected_id) {
        return Some(selected);
    }
    let is_excluded_primary = |candidate: &AccountCandidate| {
        excluded_primary.is_some_and(|primary_id| candidate.account.id() == primary_id)
    };
    let is_busy_egress = |candidate: &AccountCandidate| {
        candidate
            .account
            .outbound_proxy()
            .and_then(proxy_egress_key)
            .is_some_and(|key| egress_busy_for_other(&key, candidate.account.id()))
    };
    let is_active_egress = |candidate: &AccountCandidate| {
        candidate
            .account
            .outbound_proxy()
            .and_then(proxy_egress_key)
            .is_some_and(|key| egress_active_for_other(&key, candidate.account.id()))
    };
    // 第一至第三优先级：完全避开繁忙/近期活跃出口（优先兼顾非突发与已过冷启动）
    for (avoid_burst, avoid_ramping) in [(true, true), (true, false), (false, false)] {
        if let Some(alt) =
            select_equal_weight_alternate(candidates, context, selected.candidate(), |candidate| {
                is_excluded_primary(candidate)
                    || is_busy_egress(candidate)
                    || (avoid_burst && is_bursting_candidate(candidate))
                    || (avoid_ramping && cold_ramping.contains(candidate.account.id()))
            })
        {
            return Some(alt);
        }
    }
    // 第四优先级：仅当原出口存在并发在途碰撞时，退让至无并发碰撞（仅近期活跃）的同权出口
    if egress_active_for_other(&selected_egress, selected_id) {
        for (avoid_burst, avoid_ramping) in [(true, true), (false, false)] {
            if let Some(alt) = select_equal_weight_alternate(
                candidates,
                context,
                selected.candidate(),
                |candidate| {
                    is_excluded_primary(candidate)
                        || is_active_egress(candidate)
                        || (avoid_burst && is_bursting_candidate(candidate))
                        || (avoid_ramping && cold_ramping.contains(candidate.account.id()))
                },
            ) {
                return Some(alt);
            }
        }
    }
    // 无合法同权替代时软回退保留原选择：避免突破权重、Smart 分差或容量约束，也不因共享代理繁忙而无故拒单
    Some(selected)
}

enum CollisionOverflow<'a> {
    Resolved(Option<AccountSelection<'a>>, SelectionReason),
    NeedFullPool,
}

/// 仅在主账号真实达到配置并发上限、租约 Busy 或本地确认同 aff_hash 撞号时抬升评分压力；
/// 冷启动软上限（例如 2/10）保留真实 in_flight，避免高估受阻压力而误放行劣质替代
fn observed_primary_for_overflow(
    primary: &AccountCandidate,
    context: &AccountSelectionContext,
    normal_saturated_or_busy: bool,
    local_same_aff_active: usize,
) -> AccountCandidate {
    let mut observed = primary.clone();
    if normal_saturated_or_busy {
        if let Some(cap) = context.concurrency_limit(primary).limit() {
            observed.signals.in_flight = observed.signals.in_flight.max(cap.get());
        } else {
            observed.signals.in_flight = observed.signals.in_flight.max(1);
        }
    } else if local_same_aff_active >= 1 {
        observed.signals.in_flight = observed
            .signals
            .in_flight
            .max(u32::try_from(local_same_aff_active).unwrap_or(u32::MAX));
    }
    observed
}

/// 统一处理非续写绑定请求的临时溢出（覆盖 Hit 撞号、冷启动受限、正常 ConcurrencyLimit 与租约 Busy 重选）；
/// 所有溢出路径共用同权优先 + Smart 分差校验的 `select_equal_weight_alternate`，
/// 无合法替代时回退原选择或进入严格排队
#[expect(clippy::too_many_arguments)]
fn resolve_bound_overflow<'a>(
    selection: Option<AccountSelection<'a>>,
    candidates: &'a [AccountCandidate],
    context: &AccountSelectionContext,
    can_overflow_bound: bool,
    using_child_binding: bool,
    bound_candidate: Option<&'a AccountCandidate>,
    bound_eligible_except_capacity: bool,
    bound_capacity_blocked: bool,
    bound_normal_saturated_or_busy: bool,
    has_bound_session: bool,
    is_distinct_child: bool,
    local_same_aff_active: usize,
    client_tier: Option<ClientTier>,
    model_mismatch: bool,
    model_switch_recent: u64,
    cold_ramping: &HashSet<ProviderAccountId>,
    cold_capped: &HashSet<ProviderAccountId>,
    using_projection: bool,
    has_preferred_wait: bool,
    follow_only: bool,
) -> CollisionOverflow<'a> {
    if let Some(selected) = selection
        && selected.is_policy_choice()
    {
        return CollisionOverflow::Resolved(Some(selected), SelectionReason::PolicyChoice);
    }
    let default_reason = |sel: Option<&AccountSelection<'a>>| match (has_bound_session, sel) {
        (false, _) => SelectionReason::Unbound,
        (true, Some(s))
            if bound_candidate
                .is_some_and(|primary| s.candidate().account.id() == primary.account.id()) =>
        {
            SelectionReason::PrimaryHit
        }
        (true, Some(_)) => SelectionReason::UnavailableMigration,
        (true, None) => SelectionReason::PrimaryHit,
    };
    // 已拥有独立子绑定的健康账号仅因容量/繁忙/冷启动受阻时，禁止散落到第三账号 C（排队或按配置 max_waiting=0 返回容量不可用）；
    // 永久失效（!bound_eligible_except_capacity）才走迁移分支
    if using_child_binding
        && bound_eligible_except_capacity
        && bound_capacity_blocked
        && selection.is_none_or(|sel| {
            sel.preferred()
                == PreferredAccountSelection::Blocked(AccountSchedulingBlocker::ConcurrencyLimit)
        })
    {
        return CollisionOverflow::Resolved(None, SelectionReason::PrimaryHit);
    }
    if !can_overflow_bound || !bound_eligible_except_capacity {
        let reason = default_reason(selection.as_ref());
        return CollisionOverflow::Resolved(selection, reason);
    }
    let Some(primary) = bound_candidate else {
        let reason = default_reason(selection.as_ref());
        return CollisionOverflow::Resolved(selection, reason);
    };
    let primary_id = primary.account.id();
    let hit_selection = selection.filter(|sel| sel.preferred() == PreferredAccountSelection::Hit);
    let non_interactive_tier = matches!(client_tier, Some(ClientTier::Auto | ClientTier::Orca));
    let strict_or_non_interactive_or_child = context.policy.account_affinity()
        == AccountAffinity::Strict
        || non_interactive_tier
        || is_distinct_child;
    let concurrent_collision = (local_same_aff_active >= 1 && strict_or_non_interactive_or_child)
        || (primary.signals.in_flight >= 1
            && (non_interactive_tier
                || (is_distinct_child && client_tier != Some(ClientTier::Interactive))));
    let auto_burst = client_tier == Some(ClientTier::Auto)
        && primary.signals.recent_requests >= NEW_SESSION_BURST_RECENT_REQUESTS;
    let primary_recent = primary.signals.recent_requests.max(model_switch_recent);
    let model_switch_burst = model_mismatch && primary_recent >= NEW_SESSION_BURST_RECENT_REQUESTS;
    let hit_collides = hit_selection.is_some()
        && (concurrent_collision
            || cold_capped.contains(primary_id)
            || auto_burst
            || model_switch_burst);
    let capacity_overflow = bound_capacity_blocked
        && selection.is_none_or(|sel| {
            sel.preferred()
                == PreferredAccountSelection::Blocked(AccountSchedulingBlocker::ConcurrencyLimit)
        });
    if !hit_collides && !capacity_overflow {
        let reason = default_reason(selection.as_ref());
        return CollisionOverflow::Resolved(selection, reason);
    }
    if using_projection {
        return CollisionOverflow::NeedFullPool;
    }
    // Preferred 模式在主账号容量/租约 Busy 受阻时沿用内置权重优先级（不强制同权重覆盖高权重后备），
    // 同时保持 TemporaryOverflow 语义不覆盖主绑定
    if capacity_overflow
        && context.policy.account_affinity() == AccountAffinity::Preferred
        && let Some(alt) = selection.filter(|sel| sel.candidate().account.id() != primary_id)
    {
        return CollisionOverflow::Resolved(Some(alt), SelectionReason::TemporaryOverflow);
    }
    let observed_primary = observed_primary_for_overflow(
        primary,
        context,
        bound_normal_saturated_or_busy,
        local_same_aff_active,
    );
    // 第一优先级：健康、非突发、已过冷启动的同权热备账号
    if let Some(alt) =
        select_equal_weight_alternate(candidates, context, &observed_primary, |candidate| {
            cold_capped.contains(candidate.account.id())
                || cold_ramping.contains(candidate.account.id())
                || is_bursting_candidate(candidate)
        })
    {
        return CollisionOverflow::Resolved(Some(alt), SelectionReason::TemporaryOverflow);
    }
    // 第二优先级：未达冷启动上限且负载更低的同权替代账号；
    // 若主账号因容量/租约 Busy 受阻，快照 in_flight 可能落后，允许任意未满同权账号接管；
    // 若因本地同 aff_hash 在途撞号触发且快照 in_flight 仍为 0，则按有效在途并发比较
    let effective_primary_in_flight = observed_primary.signals.in_flight;
    if let Some(alt) =
        select_equal_weight_alternate(candidates, context, &observed_primary, |candidate| {
            if cold_capped.contains(candidate.account.id()) {
                return true;
            }
            if capacity_overflow {
                false
            } else if effective_primary_in_flight >= 1 {
                candidate.signals.in_flight >= effective_primary_in_flight
            } else {
                candidate.signals.in_flight > 0
                    || candidate.signals.recent_requests >= primary_recent
            }
        })
    {
        return CollisionOverflow::Resolved(Some(alt), SelectionReason::TemporaryOverflow);
    }
    if capacity_overflow && (has_preferred_wait || follow_only) {
        return CollisionOverflow::Resolved(None, SelectionReason::PrimaryHit);
    }
    let reason = default_reason(selection.as_ref());
    CollisionOverflow::Resolved(selection, reason)
}

/// 新选号时避免将突发并发或高 60s RPM 的新会话继续堆叠到同一账号；
/// 优先选择已过冷启动的热备低负载账号，不降低正常并发上限，
/// 不突破权重、亲和、固定账号、插件选号或 Smart 分差约束，
/// 无合适替代候选时回退保留原选择
fn guard_new_session_burst<'a>(
    selection: Option<AccountSelection<'a>>,
    candidates: &'a [AccountCandidate],
    context: &AccountSelectionContext,
    diagnostic: bool,
    has_pinned: bool,
    has_bound_session: bool,
    cold_ramping: &HashSet<ProviderAccountId>,
) -> Option<AccountSelection<'a>> {
    if !new_session_spreading_allowed(context, diagnostic, has_pinned, has_bound_session) {
        return selection;
    }
    let selected = selection?;
    if selected.is_policy_choice() || selected.preferred() == PreferredAccountSelection::Hit {
        return Some(selected);
    }
    let sel_bursting = is_bursting_candidate(selected.candidate());
    let sel_ramping = cold_ramping.contains(selected.candidate().account.id());
    if !sel_bursting && !sel_ramping {
        return Some(selected);
    }
    if let Some(alt) =
        select_equal_weight_alternate(candidates, context, selected.candidate(), |candidate| {
            is_bursting_candidate(candidate) || cold_ramping.contains(candidate.account.id())
        })
    {
        return Some(alt);
    }
    if sel_bursting
        && let Some(alt) =
            select_equal_weight_alternate(candidates, context, selected.candidate(), |candidate| {
                is_bursting_candidate(candidate)
            })
    {
        return Some(alt);
    }
    Some(selected)
}

fn minimum_duration(current: Option<Duration>, candidate: Option<Duration>) -> Option<Duration> {
    match (current, candidate) {
        (Some(current), Some(candidate)) => Some(current.min(candidate)),
        (Some(current), None) => Some(current),
        (None, candidate) => candidate,
    }
}
