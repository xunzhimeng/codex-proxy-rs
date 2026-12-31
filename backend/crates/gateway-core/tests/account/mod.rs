//! 账号领域测试入口，以及候选账号与调度输入构造辅助

mod duty;
mod location;
mod model_access;
mod proxy;
mod quota_reset_priority;
mod quota_settings;
mod recent_requests;
mod scope;
mod selection;
mod selection_diagnostics;
mod smart_scheduling;

mod error_protection;

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};

use gateway_core::account::{
    AccountAttemptFeedback, AccountCandidate, AccountConcurrencyLimit, AccountEligibilityPolicy,
    AccountFeedbackStats, AccountQuotaSignals, AccountRuntimeSignals, AccountSchedulingBlocker,
    AccountSelectionContext, AccountSelectionPolicy, AccountSelector, AccountStatus, AccountWeight,
    CredentialCasUpdate, CredentialRevision, CredentialState, OpaqueProviderData,
    PlaintextCredential, PreferredAccountSelection, ProviderAccount, ProviderAccountId,
    ProviderAccountIdentity, ProviderAccountUpdate, QuotaEvidence, QuotaState, RotationStrategy,
};
use gateway_core::routing::{
    ClientRoutingScope, FrozenAccountScope, ProviderKind, RuntimeAccount, RuntimeAccountDirectory,
};

fn account(id: &str) -> ProviderAccount {
    ProviderAccount::new(
        ProviderAccountId::new(id).expect("valid account"),
        ProviderKind::new("openai").expect("valid provider"),
        id.to_owned(),
        Some(format!("user-{id}")),
        "oauth".to_owned(),
        CredentialRevision::new(1).expect("valid revision"),
        Some(SystemTime::now() + Duration::from_secs(3600)),
    )
    .with_account_facts(
        true,
        CredentialState::Ready,
        QuotaState::unknown(),
        None,
        None,
    )
}

fn candidate(id: &str, in_flight: u32, remaining: Option<u64>) -> AccountCandidate {
    AccountCandidate {
        inherited_concurrency: None,
        planned_weekly_reset: None,
        account: account(id),
        signals: AccountRuntimeSignals {
            in_flight,
            recent_requests: 0,
            last_started_at: None,
            quota_reset_at: None,
            shift_usage: None,
            quota_reset_windows: None,
            quota_remaining_rank: remaining,
            cooldown: None,
            failure_rate_basis_points: None,
            first_output_latency_ms: None,
        },
    }
}

fn candidate_with_concurrency(id: &str, in_flight: u32, concurrency: u32) -> AccountCandidate {
    let mut candidate = candidate(id, in_flight, Some(100));
    candidate.account = candidate.account.with_scheduling(
        Some(AccountConcurrencyLimit::new(concurrency).expect("concurrency override")),
        AccountWeight::DEFAULT,
    );
    candidate
}

fn weighted_candidate(id: &str, weight: u16, in_flight: u32) -> AccountCandidate {
    let mut candidate = candidate(id, in_flight, None);
    candidate.account = candidate.account.with_scheduling(
        None,
        AccountWeight::new(weight).expect("valid account weight"),
    );
    candidate
}

#[test]
fn account_scheduling_should_default_and_resolve_concurrency_override() {
    let default = gateway_core::account::AccountConcurrency::new(12);
    let account = account("acct_scheduling_default");
    assert_eq!(account.concurrency_limit(), None);
    assert_eq!(account.weight(), AccountWeight::DEFAULT);
    assert_eq!(account.effective_concurrency(default), default);

    let limit = AccountConcurrencyLimit::new(7).expect("concurrency override");
    let weight = AccountWeight::new(80).expect("weight");
    let account = account.with_scheduling(Some(limit), weight);
    assert_eq!(account.concurrency_limit(), Some(limit));
    assert_eq!(account.weight(), weight);
    assert_eq!(account.effective_concurrency(default).get(), 7);
    assert!(AccountConcurrencyLimit::new(0).is_none());
    assert!(AccountWeight::new(0).is_none());
    assert!(AccountWeight::new(101).is_none());
}

fn context(strategy: RotationStrategy) -> AccountSelectionContext {
    AccountSelectionContext {
        policy: AccountSelectionPolicy::new(strategy, NonZeroU32::new(3).expect("positive")),
        now: SystemTime::now(),
        excluded_accounts: BTreeSet::new(),
        busy_accounts: Default::default(),
        preferred_account: None,
        bound_session_account: None,
        verified_turn_state_owner: None,
        allow_soft_rest_fallback: false,
        preferred_account_overrides_weight: false,
        round_robin_cursor: 0,
        eligibility: AccountEligibilityPolicy::Enforce,
        account_scope: None,
        reserved_concurrency: 0,
    }
}

#[test]
fn rotation_strategy_parse_should_round_trip_stable_wire_values() {
    for strategy in [
        RotationStrategy::Smart,
        RotationStrategy::QuotaResetPriority,
        RotationStrategy::RoundRobin,
        RotationStrategy::Sticky,
    ] {
        assert_eq!(RotationStrategy::parse(strategy.as_str()), Some(strategy));
    }
    assert_eq!(RotationStrategy::parse("unknown"), None);
}

#[test]
fn plaintext_credential_debug_should_redact_values() {
    let mut object = Map::new();
    object.insert("access_token".to_owned(), Value::from("secret-at"));
    let credential = PlaintextCredential::new(object);

    assert!(!format!("{credential:?}").contains("secret-at"));
}

#[test]
fn opaque_provider_data_should_not_expose_quota_values_in_debug() {
    let mut object = Map::new();
    object.insert("five_hour".to_owned(), Value::from("private-window"));
    let quota = OpaqueProviderData::new(object);

    assert!(!format!("{quota:?}").contains("private-window"));
}

#[test]
fn provider_account_identity_debug_should_redact_upstream_ids() {
    let identity = ProviderAccountIdentity::new(
        "private-user-id".to_owned(),
        Some("private-account-id".to_owned()),
    );
    let debug = format!("{identity:?}");

    assert!(!debug.contains("private-user-id"));
    assert!(!debug.contains("private-account-id"));
}

#[test]
fn account_fact_values_should_round_trip() {
    assert_eq!(
        CredentialState::parse(CredentialState::Banned.as_str()),
        Some(CredentialState::Banned)
    );
    assert_eq!(
        QuotaEvidence::parse("provider_denied"),
        Some(QuotaEvidence::ProviderDenied)
    );
}

#[test]
fn exhausted_quota_refresh_is_due_at_reset_or_provider_fallback() {
    let now = SystemTime::now();
    let observed_at = now - Duration::from_secs(60);
    let before_reset = QuotaState::exhausted(
        QuotaEvidence::ProviderDenied,
        observed_at,
        Some(now + Duration::from_secs(1)),
    );
    let after_reset = QuotaState::exhausted(
        QuotaEvidence::ProviderDenied,
        observed_at,
        Some(now - Duration::from_secs(1)),
    );
    let without_reset = QuotaState::exhausted(QuotaEvidence::ProviderDenied, observed_at, None);

    assert!(!before_reset.exhaustion_refresh_due(now, Duration::from_secs(30)));
    assert!(after_reset.exhaustion_refresh_due(now, Duration::from_secs(30)));
    assert!(without_reset.exhaustion_refresh_due(now, Duration::from_secs(30)));
    assert!(!without_reset.exhaustion_refresh_due(now, Duration::from_secs(120)));
}

#[test]
fn inconclusive_quota_observation_cannot_erase_confirmed_access() {
    let now = SystemTime::now();
    let exhausted = QuotaState::exhausted(QuotaEvidence::ProviderDenied, now, None);

    assert_eq!(
        exhausted
            .merge_observation(QuotaState::observed_unknown(now + Duration::from_secs(1)))
            .access(),
        gateway_core::account::QuotaAccessState::Exhausted
    );
    assert_eq!(
        exhausted
            .merge_observation(QuotaState::allowed(now + Duration::from_secs(1)))
            .access(),
        gateway_core::account::QuotaAccessState::Allowed
    );
}

#[test]
fn diagnostic_selection_bypasses_all_local_account_eligibility() {
    let observed_at = SystemTime::now();
    let exhausted = AccountCandidate {
        inherited_concurrency: None,
        planned_weekly_reset: None,
        account: account("acct_exhausted").with_account_facts(
            true,
            CredentialState::Ready,
            QuotaState::exhausted(QuotaEvidence::ProviderDenied, observed_at, None),
            None,
            None,
        ),
        signals: AccountRuntimeSignals {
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
        },
    };
    let disabled = AccountCandidate {
        inherited_concurrency: None,
        planned_weekly_reset: None,
        account: account("acct_disabled").with_account_facts(
            false,
            CredentialState::Ready,
            QuotaState::exhausted(QuotaEvidence::ProviderDenied, observed_at, None),
            None,
            None,
        ),
        signals: AccountRuntimeSignals {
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
        },
    };
    let mut context = context(RotationStrategy::Sticky);
    context.eligibility = AccountEligibilityPolicy::BypassForDiagnostic;

    assert_eq!(
        AccountSelector
            .select(std::slice::from_ref(&exhausted), &context)
            .map(|selection| selection.candidate().account.id()),
        Some(exhausted.account.id())
    );
    assert_eq!(
        AccountSelector
            .select(std::slice::from_ref(&disabled), &context)
            .map(|selection| selection.candidate().account.id()),
        Some(disabled.account.id())
    );
}

#[test]
fn selector_should_reject_a_preferred_account_outside_the_frozen_client_scope() {
    let allowed = candidate("acct_allowed", 0, None);
    let outside = candidate("acct_outside", 0, None);
    let directory = Arc::new(RuntimeAccountDirectory::new(BTreeMap::from([(
        allowed.account.id().clone(),
        RuntimeAccount::new(
            ProviderKind::new("openai").expect("provider"),
            BTreeSet::new(),
        ),
    )])));
    let mut context = context(RotationStrategy::Sticky);
    context.preferred_account = Some(outside.account.id().clone());
    context.account_scope = Some(Arc::new(FrozenAccountScope::new(
        directory,
        ClientRoutingScope::all_accounts(),
    )));

    let candidates = [outside, allowed];
    let selection = AccountSelector
        .select(&candidates, &context)
        .expect("allowed account should remain eligible");
    assert_eq!(selection.candidate().account.id().as_str(), "acct_allowed");
    assert_eq!(
        selection.preferred(),
        PreferredAccountSelection::Blocked(AccountSchedulingBlocker::OutsideClientScope)
    );
}

#[test]
fn disabled_account_should_not_be_schedulable() {
    let account = account("acct_disabled").with_account_facts(
        false,
        CredentialState::Ready,
        QuotaState::unknown(),
        None,
        None,
    );

    assert_eq!(
        account.status_projection(SystemTime::now(), None).status,
        AccountStatus::Disabled
    );
}

#[test]
fn rate_limited_projection_carries_only_the_active_cooldown_deadline() {
    let now = SystemTime::now();
    let active_until = now + Duration::from_secs(60);
    let account = account("acct_rate_limited");

    let active = account.status_projection(now, Some(active_until.into()));
    assert_eq!(active.status, AccountStatus::RateLimited);
    assert_eq!(active.cooldown, Some(active_until.into()));

    let elapsed = account.status_projection(now, Some((now - Duration::from_secs(1)).into()));
    assert_eq!(elapsed.status, AccountStatus::Normal);
    assert_eq!(elapsed.cooldown, None);
}

#[test]
fn account_without_upstream_identity_preserves_provider_credential_state() {
    let account = ProviderAccount::new(
        ProviderAccountId::new("acct_pending_identity").expect("valid account"),
        ProviderKind::new("openai").expect("valid provider"),
        "pending identity".to_owned(),
        None,
        "api_key".to_owned(),
        CredentialRevision::new(1).expect("valid revision"),
        Some(SystemTime::now() + Duration::from_secs(3600)),
    )
    .with_account_facts(
        true,
        CredentialState::Ready,
        QuotaState::unknown(),
        None,
        None,
    );

    assert_eq!(
        (
            account.credential_state(),
            account.status_projection(SystemTime::now(), None).status
        ),
        (CredentialState::Ready, AccountStatus::Normal)
    );
    let pending = account.with_account_facts(
        true,
        CredentialState::Unknown,
        QuotaState::unknown(),
        None,
        None,
    );
    assert_eq!(
        pending.status_projection(SystemTime::now(), None).status,
        AccountStatus::Error
    );
}

#[test]
fn smart_selector_should_prefer_lower_inflight_count() {
    let candidates = vec![
        candidate("acct_busy", 2, Some(100)),
        candidate("acct_idle", 0, Some(1)),
    ];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_idle");
}

#[test]
fn smart_selector_should_prefer_lower_capacity_utilization_over_lower_inflight_count() {
    let candidates = [
        candidate_with_concurrency("acct_smaller", 1, 2),
        candidate_with_concurrency("acct_larger", 2, 10),
    ];

    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_larger");
}

#[test]
fn selector_should_prioritize_the_highest_weight_for_every_rotation_strategy() {
    let candidates = vec![
        weighted_candidate("acct_low_weight", 1, 0),
        weighted_candidate("acct_high_weight", 100, 2),
    ];

    for strategy in [
        RotationStrategy::Smart,
        RotationStrategy::QuotaResetPriority,
        RotationStrategy::RoundRobin,
        RotationStrategy::Sticky,
    ] {
        let selected = AccountSelector
            .select(&candidates, &context(strategy))
            .expect("highest weight account should be eligible");
        assert_eq!(
            selected.candidate().account.id().as_str(),
            "acct_high_weight",
            "strategy {strategy:?} must select inside the highest weight tier"
        );
    }
}

#[test]
fn selector_should_not_let_soft_affinity_bypass_a_higher_weight_account() {
    let preferred = weighted_candidate("acct_preferred", 1, 0);
    let preferred_id = preferred.account.id().clone();
    let higher = weighted_candidate("acct_higher", 10, 0);
    let mut selection = context(RotationStrategy::Smart);
    selection.preferred_account = Some(preferred_id);
    let candidates = [preferred, higher];

    let selected = AccountSelector
        .select(&candidates, &selection)
        .expect("higher weight account should be eligible");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_higher");
    assert_eq!(
        selected.preferred(),
        PreferredAccountSelection::Blocked(AccountSchedulingBlocker::LowerWeight)
    );
}

#[test]
fn selector_should_prioritize_affinity_over_weight_when_requested() {
    let candidates = [
        weighted_candidate("acct_preferred", 1, 0),
        weighted_candidate("acct_higher", 100, 0),
    ];
    for strategy in [
        RotationStrategy::Smart,
        RotationStrategy::QuotaResetPriority,
        RotationStrategy::RoundRobin,
        RotationStrategy::Sticky,
    ] {
        let mut selection = context(strategy);
        selection.preferred_account = Some(candidates[0].account.id().clone());
        selection.preferred_account_overrides_weight = true;
        let selected = AccountSelector
            .select(&candidates, &selection)
            .expect("preferred account");
        assert_eq!(
            (
                selected.candidate().account.id().as_str(),
                selected.preferred()
            ),
            ("acct_preferred", PreferredAccountSelection::Hit),
            "{strategy:?}"
        );
    }
}

#[test]
fn highest_priority_affinity_should_still_obey_existing_scheduling_constraints() {
    for blocker in [
        AccountSchedulingBlocker::Excluded,
        AccountSchedulingBlocker::ConcurrencyLimit,
        AccountSchedulingBlocker::LocalAvailability,
    ] {
        let mut candidates = [
            weighted_candidate("acct_preferred", 1, 0),
            weighted_candidate("acct_higher", 100, 0),
        ];
        let mut selection = context(RotationStrategy::Smart);
        selection.preferred_account = Some(candidates[0].account.id().clone());
        selection.preferred_account_overrides_weight = true;
        match blocker {
            AccountSchedulingBlocker::Excluded => {
                selection
                    .excluded_accounts
                    .insert(candidates[0].account.id().clone());
            }
            AccountSchedulingBlocker::ConcurrencyLimit => candidates[0].signals.in_flight = 3,
            AccountSchedulingBlocker::LocalAvailability => {
                candidates[0].signals.cooldown =
                    Some((selection.now + Duration::from_secs(60)).into())
            }
            _ => unreachable!("test cases"),
        }
        let selected = AccountSelector
            .select(&candidates, &selection)
            .expect("fallback account");
        assert_eq!(
            (
                selected.candidate().account.id().as_str(),
                selected.preferred()
            ),
            ("acct_higher", PreferredAccountSelection::Blocked(blocker))
        );
    }
}

#[test]
fn selector_should_fall_back_when_a_higher_weight_account_reaches_its_override() {
    let mut saturated = weighted_candidate("acct_high_weight", 100, 1);
    saturated.account = saturated.account.with_scheduling(
        Some(AccountConcurrencyLimit::new(1).expect("concurrency override")),
        AccountWeight::new(100).expect("weight"),
    );
    let fallback = weighted_candidate("acct_low_weight", 1, 0);
    let candidates = [saturated, fallback];

    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("lower weight account should be used after saturation");

    assert_eq!(
        selected.candidate().account.id().as_str(),
        "acct_low_weight"
    );
}

#[test]
fn smart_selector_should_balance_signals_instead_of_using_lexicographic_load() {
    let mut healthy = candidate("acct_healthy", 1, Some(100));
    healthy.signals.failure_rate_basis_points = Some(0);
    healthy.signals.first_output_latency_ms = Some(100);
    let mut unhealthy = candidate("acct_unhealthy", 0, Some(0));
    unhealthy.signals.failure_rate_basis_points = Some(10_000);
    unhealthy.signals.first_output_latency_ms = Some(10_000);
    let candidates = vec![healthy, unhealthy];

    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_healthy");
}

#[test]
fn smart_selector_should_report_a_schedulable_preferred_account_hit() {
    let fallback = candidate("acct_fallback", 0, Some(100));
    let preferred = candidate("acct_preferred", 0, Some(1));
    let preferred_id = preferred.account.id().clone();
    let mut selection = context(RotationStrategy::Smart);
    selection.preferred_account = Some(preferred_id);
    let candidates = vec![fallback, preferred];

    let selected = AccountSelector
        .select(&candidates, &selection)
        .expect("candidate available");

    assert_eq!(
        (
            selected.candidate().account.id().as_str(),
            selected.preferred(),
        ),
        ("acct_preferred", PreferredAccountSelection::Hit)
    );
}

#[test]
fn smart_selector_keeps_a_schedulable_preferred_account_despite_health_signals() {
    for (failure_rate, latency_ms) in [(10_000, 100), (0, 120_000)] {
        let mut fallback = candidate("acct_fallback", 0, Some(100));
        fallback.signals.failure_rate_basis_points = Some(0);
        fallback.signals.first_output_latency_ms = Some(100);
        let mut preferred = candidate("acct_preferred", 0, Some(100));
        preferred.signals.failure_rate_basis_points = Some(failure_rate);
        preferred.signals.first_output_latency_ms = Some(latency_ms);
        let mut selection = context(RotationStrategy::Smart);
        selection.preferred_account = Some(preferred.account.id().clone());
        let candidates = [fallback, preferred];

        let selected = AccountSelector
            .select(&candidates, &selection)
            .expect("preferred candidate available");

        assert_eq!(
            selected.candidate().account.id().as_str(),
            "acct_preferred",
            "failure rate {failure_rate}, latency {latency_ms}ms"
        );
        assert_eq!(selected.preferred(), PreferredAccountSelection::Hit);
    }
}

#[test]
fn smart_selector_should_escape_preferred_account_at_concurrency_limit() {
    let preferred = candidate("acct_preferred", 3, Some(100));
    let fallback = candidate("acct_fallback", 0, Some(1));
    let preferred_id = preferred.account.id().clone();
    let mut selection = context(RotationStrategy::Smart);
    selection.preferred_account = Some(preferred_id);
    let candidates = vec![preferred, fallback];

    let selected = AccountSelector
        .select(&candidates, &selection)
        .expect("fallback candidate available");

    assert_eq!(
        (
            selected.candidate().account.id().as_str(),
            selected.preferred(),
        ),
        (
            "acct_fallback",
            PreferredAccountSelection::Blocked(AccountSchedulingBlocker::ConcurrencyLimit),
        )
    );
}

#[test]
fn provider_quota_overlay_should_preserve_store_concurrency_facts() {
    let reset_at = SystemTime::now() + Duration::from_secs(60);
    let last_started_at = SystemTime::now();
    let signals = AccountRuntimeSignals {
        in_flight: 2,
        recent_requests: 0,
        last_started_at: Some(last_started_at),
        quota_reset_at: None,
        shift_usage: None,
        quota_reset_windows: None,
        quota_remaining_rank: None,
        cooldown: None,
        failure_rate_basis_points: None,
        first_output_latency_ms: None,
    }
    .with_provider_quota(Some(AccountQuotaSignals::new(Some(reset_at), Some(75))));

    assert_eq!(
        (
            signals.in_flight,
            signals.last_started_at,
            signals.quota_reset_at,
            signals.quota_remaining_rank,
        ),
        (2, Some(last_started_at), Some(reset_at), Some(75))
    );
}

#[test]
fn account_feedback_should_be_shared_by_strategy_but_isolated_by_provider() {
    let feedback = AccountFeedbackStats::default();
    let openai = ProviderKind::new("openai").expect("provider");
    let xai = ProviderKind::new("xai").expect("provider");
    let account = ProviderAccountId::new("acct_shared_id").expect("account");

    feedback.report(
        &openai,
        &account,
        AccountAttemptFeedback::Failed {
            first_output_ms: Some(1_200),
        },
    );

    assert_eq!(
        feedback.scheduling_signals(&openai, &account),
        (Some(2_000), Some(1_200))
    );
    assert_eq!(feedback.scheduling_signals(&xai, &account), (None, None));
}

#[test]
fn account_feedback_should_decay_failure_rate_after_success() {
    let feedback = AccountFeedbackStats::default();
    let provider = ProviderKind::new("openai").expect("provider");
    let account = ProviderAccountId::new("acct_feedback").expect("account");
    feedback.report(
        &provider,
        &account,
        AccountAttemptFeedback::Failed {
            first_output_ms: None,
        },
    );
    feedback.report(
        &provider,
        &account,
        AccountAttemptFeedback::Succeeded {
            first_output_ms: Some(800),
        },
    );

    assert_eq!(
        feedback.scheduling_signals(&provider, &account),
        (Some(1_600), Some(800))
    );
}

#[test]
fn smart_selector_should_use_provider_quota_rank_after_load_is_equal() {
    let candidates = vec![
        candidate("acct_low_quota", 0, Some(2_000)),
        candidate("acct_high_quota", 0, Some(8_000)),
    ];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("candidate available");

    assert_eq!(
        selected.candidate().account.id().as_str(),
        "acct_high_quota"
    );
}

#[test]
fn quota_reset_selector_should_prefer_known_earliest_window() {
    let now = SystemTime::now();
    let unknown = candidate("acct_unknown", 0, None);
    let mut later = candidate("acct_later", 0, None);
    later.signals.quota_reset_at = Some(now + Duration::from_secs(120));
    let mut earlier = candidate("acct_earlier", 0, None);
    earlier.signals.quota_reset_at = Some(now + Duration::from_secs(60));
    let candidates = vec![unknown, later, earlier];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::QuotaResetPriority))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_earlier");
}

#[test]
fn quota_reset_selector_should_use_capacity_utilization_as_load_tiebreaker() {
    let reset_at = SystemTime::now() + Duration::from_secs(60);
    let mut smaller = candidate_with_concurrency("acct_smaller", 1, 2);
    smaller.signals.quota_reset_at = Some(reset_at);
    let mut larger = candidate_with_concurrency("acct_larger", 2, 10);
    larger.signals.quota_reset_at = Some(reset_at);
    let candidates = [smaller, larger];

    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::QuotaResetPriority))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_larger");
}

#[test]
fn smart_selector_should_prefer_sufficient_known_quota_over_unknown_after_load_is_equal() {
    let candidates = vec![
        candidate("acct_unknown", 0, None),
        candidate("acct_known", 0, Some(8_000)),
    ];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_known");
}

#[test]
fn selector_should_reject_account_at_concurrency_limit() {
    let candidates = vec![
        candidate("acct_full", 3, Some(100)),
        candidate("acct_available", 2, Some(1)),
    ];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_available");
}

#[test]
fn selector_should_allow_immediate_reuse_regardless_of_last_started_time() {
    let now = SystemTime::now();
    for last_started in [
        now - Duration::from_millis(1),
        now,
        now + Duration::from_secs(30),
    ] {
        let mut candidate = candidate("acct_recent", 1, None);
        candidate.signals.last_started_at = Some(last_started);
        let candidates = [candidate];
        let mut context = context(RotationStrategy::Sticky);
        context.now = now;
        context.preferred_account = Some(candidates[0].account.id().clone());
        let selected = AccountSelector
            .select(&candidates, &context)
            .expect("available slot");
        assert_eq!(selected.candidate().account.id().as_str(), "acct_recent");
        assert_eq!(selected.preferred(), PreferredAccountSelection::Hit);
    }
}

#[test]
fn sticky_selector_should_fall_back_when_requested_account_is_excluded() {
    let candidates = vec![
        candidate("acct_sticky", 0, None),
        candidate("acct_fallback", 0, None),
    ];
    let mut context = context(RotationStrategy::Sticky);
    let sticky = ProviderAccountId::new("acct_sticky").expect("valid account");
    context.preferred_account = Some(sticky.clone());
    context.excluded_accounts.insert(sticky);
    let selected = AccountSelector
        .select(&candidates, &context)
        .expect("fallback candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_fallback");
}

#[test]
fn round_robin_selector_applies_the_frozen_cursor_in_stable_account_order() {
    let mut candidates = [
        candidate("acct_first", 0, None),
        candidate("acct_second", 0, None),
    ];
    let mut selection = context(RotationStrategy::RoundRobin);
    for _ in 0..2 {
        for (cursor, expected) in [(0, "acct_first"), (1, "acct_second")] {
            selection.round_robin_cursor = cursor;
            let selected = AccountSelector
                .select(&candidates, &selection)
                .expect("candidate available");
            assert_eq!(selected.candidate().account.id().as_str(), expected);
        }
        candidates.reverse();
    }
}

#[test]
fn round_robin_selector_should_honor_a_schedulable_preferred_account_before_the_cursor() {
    let candidates = vec![
        candidate("acct_first", 0, None),
        candidate("acct_second", 0, None),
    ];
    let mut context = context(RotationStrategy::RoundRobin);
    context.round_robin_cursor = 0;
    context.preferred_account =
        Some(ProviderAccountId::new("acct_second").expect("preferred account"));

    let selected = AccountSelector
        .select(&candidates, &context)
        .expect("preferred account available");

    assert_eq!(
        (
            selected.candidate().account.id().as_str(),
            selected.preferred(),
        ),
        ("acct_second", PreferredAccountSelection::Hit)
    );
}

#[test]
fn selector_should_honor_request_local_exclusion() {
    let candidates = vec![
        candidate("acct_first", 0, None),
        candidate("acct_second", 0, None),
    ];
    let mut context = context(RotationStrategy::Smart);
    context
        .excluded_accounts
        .insert(ProviderAccountId::new("acct_first").expect("valid account"));
    let selected = AccountSelector
        .select(&candidates, &context)
        .expect("second account available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_second");
}

#[test]
fn sticky_selector_should_prefer_requested_account() {
    let candidates = vec![
        candidate("acct_first", 0, None),
        candidate("acct_second", 0, None),
    ];
    let mut context = context(RotationStrategy::Sticky);
    context.preferred_account =
        Some(ProviderAccountId::new("acct_second").expect("valid sticky account"));
    let selected = AccountSelector
        .select(&candidates, &context)
        .expect("sticky account available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_second");
}

#[test]
fn sticky_selector_without_request_binding_should_reuse_latest_account() {
    let now = SystemTime::now();
    let mut older = candidate("acct_older", 0, Some(100));
    older.signals.last_started_at = Some(now - Duration::from_secs(20));
    let mut latest = candidate("acct_latest", 1, Some(1));
    latest.signals.last_started_at = Some(now - Duration::from_secs(10));
    let candidates = vec![older, latest];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Sticky))
        .expect("sticky candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_latest");
}

#[test]
fn credential_cas_should_reject_profile_for_another_account() {
    let account_id = ProviderAccountId::new("acct_primary").expect("account id");
    let profile = ProviderAccountUpdate {
        account_id: ProviderAccountId::new("acct_other").expect("profile account id"),
        name: "other".to_owned(),
        email: None,
        plan_type: None,
    };
    assert!(
        CredentialCasUpdate::new(
            account_id,
            CredentialRevision::new(1).expect("revision"),
            profile,
            PlaintextCredential::new(Map::new()),
            false,
            Some(SystemTime::now() + Duration::from_secs(60)),
            None,
        )
        .is_err()
    );
}

#[test]
fn credential_cas_should_reject_refresh_schedule_without_refresh_token() {
    let account_id = ProviderAccountId::new("acct_primary").expect("account id");
    let profile = ProviderAccountUpdate {
        account_id: account_id.clone(),
        name: "primary".to_owned(),
        email: None,
        plan_type: None,
    };
    assert!(
        CredentialCasUpdate::new(
            account_id,
            CredentialRevision::new(1).expect("revision"),
            profile,
            PlaintextCredential::new(Map::new()),
            false,
            Some(SystemTime::now() + Duration::from_secs(60)),
            Some(SystemTime::now() + Duration::from_secs(30)),
        )
        .is_err()
    );
}

#[test]
fn enforced_eligibility_excludes_credential_errors_despite_quota_signals() {
    let mut banned = candidate("acct_banned", 0, Some(100));
    banned.account = banned.account.with_account_facts(
        true,
        CredentialState::Banned,
        QuotaState::unknown(),
        None,
        None,
    );
    let mut expired = candidate("acct_expired", 0, Some(100));
    expired.account = expired.account.with_account_facts(
        true,
        CredentialState::Expired,
        QuotaState::unknown(),
        None,
        None,
    );
    let mut invalid = candidate("acct_invalid", 0, Some(100));
    invalid.account = invalid.account.with_account_facts(
        true,
        CredentialState::Invalid,
        QuotaState::unknown(),
        None,
        None,
    );
    let healthy = candidate("acct_healthy", 0, Some(100));
    let candidates = vec![banned, expired, invalid, healthy];

    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("healthy candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_healthy");
}

#[test]
fn enforced_eligibility_excludes_authoritative_quota_exhaustion() {
    let mut exhausted = candidate("acct_exhausted", 0, Some(100));
    exhausted.account = exhausted.account.with_account_facts(
        true,
        CredentialState::Ready,
        QuotaState::exhausted(QuotaEvidence::ProviderDenied, SystemTime::now(), None),
        None,
        None,
    );
    let healthy = candidate("acct_healthy", 0, Some(100));
    let candidates = vec![exhausted, healthy];

    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("healthy candidate available");

    assert_eq!(selected.candidate().account.id().as_str(), "acct_healthy");
}

#[test]
fn elapsed_quota_reset_does_not_fabricate_recovery() {
    let now = SystemTime::now();
    let mut exhausted = candidate("acct_exhausted", 0, Some(100));
    exhausted.account = exhausted.account.with_account_facts(
        true,
        CredentialState::Ready,
        QuotaState::exhausted(
            QuotaEvidence::ProviderDenied,
            now - Duration::from_secs(2),
            Some(now - Duration::from_secs(1)),
        ),
        None,
        None,
    );
    let healthy = candidate("acct_healthy", 0, Some(100));

    assert_eq!(
        exhausted.account.status_projection(now, None).status,
        AccountStatus::QuotaExhausted
    );
    let candidates = [exhausted, healthy];
    let selected = AccountSelector
        .select(&candidates, &context(RotationStrategy::Smart))
        .expect("healthy candidate available");
    assert_eq!(selected.candidate().account.id().as_str(), "acct_healthy");
}

#[test]
fn quota_deadline_releases_status_and_selection_at_the_same_instant() {
    let mut selection = context(RotationStrategy::Smart);
    let deadline = selection.now;
    let state = QuotaState::exhausted(
        QuotaEvidence::UsageLimitReached,
        deadline - Duration::from_secs(300),
        None,
    )
    .with_exhaustion_deadline(Some(deadline));
    let mut account = candidate("acct_window", 0, Some(100));
    account.account =
        account
            .account
            .with_account_facts(true, CredentialState::Ready, state, None, None);
    let candidates = [account];
    for (time, status) in [
        (
            deadline - Duration::from_nanos(1),
            AccountStatus::QuotaExhausted,
        ),
        (deadline, AccountStatus::Normal),
    ] {
        selection.now = time;
        assert_eq!(
            candidates[0].account.status_projection(time, None).status,
            status
        );
        assert_eq!(
            AccountSelector.select(&candidates, &selection).is_some(),
            status == AccountStatus::Normal
        );
    }
}

#[test]
fn due_probe_freeze_blocks_scheduling_and_remains_visible_as_rate_limited() {
    use gateway_core::account::{AccountCooldown, AccountCooldownKind};
    let mut candidates = [
        weighted_candidate("acct_frozen", 100, 0),
        weighted_candidate("acct_ready", 1, 0),
    ];
    let selection = context(RotationStrategy::Smart);
    candidates[0].signals.cooldown = Some(AccountCooldown {
        until: selection.now - Duration::from_secs(120),
        kind: AccountCooldownKind::CapacityFreezeProbe,
    });
    let projection = candidates[0]
        .account
        .status_projection(selection.now, candidates[0].signals.cooldown);
    assert_eq!(projection.status, AccountStatus::RateLimited);
    assert!(
        projection
            .cooldown
            .expect("freeze details")
            .kind
            .requires_probe()
    );
    let selected = AccountSelector
        .select(&candidates, &selection)
        .expect("available account");
    assert_eq!(selected.candidate().account.id().as_str(), "acct_ready");
}

#[test]
fn reserved_concurrency_uses_its_own_limit_without_reducing_normal_capacity() {
    let normal = context(RotationStrategy::Smart);
    let candidates = [candidate_with_concurrency("acct_reserved", 4, 5)];
    assert!(AccountSelector.select(&candidates, &normal).is_some());
    let capacity = AccountSelector
        .capacity_snapshot(&candidates, &normal)
        .unwrap();
    assert_eq!((capacity.used_slots(), capacity.total_slots()), (4, 5));

    let mut reserved = normal.clone();
    reserved.reserved_concurrency = 3;
    let candidates = [candidate_with_concurrency("acct_reserved", 2, 5)];
    assert!(AccountSelector.select(&candidates, &reserved).is_some());
    let capacity = AccountSelector
        .capacity_snapshot(&candidates, &reserved)
        .unwrap();
    assert_eq!((capacity.used_slots(), capacity.total_slots()), (2, 3));
    let full = [candidate_with_concurrency("acct_reserved", 3, 5)];
    assert!(AccountSelector.select(&full, &reserved).is_none());
    assert_eq!(AccountSelector.wait_candidates(&full, &reserved).len(), 1);
    assert!(AccountSelector.select(&full, &normal).is_some());

    // 独立额度可以大于账号普通上限，极值不能回绕成无限并发
    reserved.reserved_concurrency = u32::MAX;
    assert_eq!(reserved.concurrency_limit(&candidates[0]).get(), u32::MAX);
    assert_eq!(normal.concurrency_limit(&candidates[0]).get(), 5);
}

#[test]
fn reserved_capacity_stays_bounded_when_normal_concurrency_is_unlimited() {
    let candidates = [candidate("acct_unlimited", 3, None)];
    let mut normal = context(RotationStrategy::Smart);
    normal.policy = AccountSelectionPolicy::new(
        RotationStrategy::Smart,
        gateway_core::account::AccountConcurrency::Unlimited,
    );
    assert!(AccountSelector.select(&candidates, &normal).is_some());
    assert!(
        AccountSelector
            .capacity_snapshot(&candidates, &normal)
            .is_none()
    );
    let mut reserved = normal;
    reserved.reserved_concurrency = 3;
    assert!(AccountSelector.select(&candidates, &reserved).is_none());
    let capacity = AccountSelector
        .capacity_snapshot(&candidates, &reserved)
        .unwrap();
    assert_eq!((capacity.used_slots(), capacity.total_slots()), (3, 3));
}

#[test]
fn soft_rest_blocks_new_sessions_but_retains_existing_and_allows_emergency_fallback() {
    use gateway_core::account::rest::{AccountRestSnapshot, AccountRestState};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    let now = SystemTime::now();
    let provider = ProviderKind::new("openai").expect("provider");
    let acct_a = ProviderAccountId::new("acct_a").expect("id");
    let acct_b = ProviderAccountId::new("acct_b").expect("id");
    let mut accounts = BTreeMap::new();
    accounts.insert(
        acct_a.clone(),
        RuntimeAccount::new(provider.clone(), BTreeSet::new()),
    );
    accounts.insert(acct_b, RuntimeAccount::new(provider, BTreeSet::new()));
    let mut rest_map = BTreeMap::new();
    rest_map.insert(
        acct_a.clone(),
        AccountRestState {
            rest_started_at: Some(now.into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some("rotational_rest".to_owned()),
            rest_group_id: None,
            last_rest_ended_at: None,
            manual_resume_grace_until: None,
            breathing_grace_until: None,
            breathing_grace_kind: None,
            sessions_24h: 20,
            requests_24h: 500,
            usd_24h_micros: 12_000_000,
            requests_1h: 0,
            usd_1h_micros: 0,
        },
    );
    let directory = Arc::new(
        RuntimeAccountDirectory::new(accounts).with_rest_states(AccountRestSnapshot::new(rest_map)),
    );
    let scope = Arc::new(FrozenAccountScope::new(
        directory,
        ClientRoutingScope::AllAccounts,
    ));
    let candidates = [
        weighted_candidate("acct_a", 100, 0),
        weighted_candidate("acct_b", 1, 0),
    ];

    // 1. 新会话跳过软轮休中的高权重账号 acct_a，选 acct_b
    let mut new_session = context(RotationStrategy::Smart);
    new_session.now = now;
    new_session.account_scope = Some(Arc::clone(&scope));
    let selected = AccountSelector
        .select(&candidates, &new_session)
        .expect("new session selects non-resting peer");
    assert_eq!(selected.candidate().account.id().as_str(), "acct_b");

    // 2. 已有显式绑定会话继续由软轮休账号 acct_a 接客
    let mut bound_session = new_session.clone();
    bound_session.bound_session_account = Some(acct_a.clone());
    bound_session.prefer_retained_shift_owner(&candidates);
    let selected = AccountSelector
        .select(&candidates, &bound_session)
        .expect("bound session continues on resting owner");
    assert_eq!(selected.candidate().account.id().as_str(), "acct_a");

    // 3. 仅携带已验证 turn_state 归属的老会话也继续由软轮休账号 acct_a 接客
    let mut turn_state_session = new_session.clone();
    turn_state_session.verified_turn_state_owner = Some(acct_a);
    turn_state_session.prefer_retained_shift_owner(&candidates);
    let selected = AccountSelector
        .select(&candidates, &turn_state_session)
        .expect("verified turn_state session continues on resting owner");
    assert_eq!(selected.candidate().account.id().as_str(), "acct_a");

    // 4. 紧急兜底：当全员均软轮休且启用 allow_soft_rest_fallback 时，允许选出软轮休账号
    let only_resting = [weighted_candidate("acct_a", 100, 0)];
    assert!(
        AccountSelector
            .select(&only_resting, &new_session)
            .is_none()
    );
    let mut fallback_session = new_session;
    fallback_session.allow_soft_rest_fallback = true;
    let selected = AccountSelector
        .select(&only_resting, &fallback_session)
        .expect("emergency fallback selects soft-resting account");
    assert_eq!(selected.candidate().account.id().as_str(), "acct_a");
}

#[test]
fn account_rest_default_policy_validates_and_resolves_plan_caps() {
    use gateway_core::account::rest::{AccountRestOverride, AccountRestPolicy};

    let policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    assert!(policy.validate().is_ok());

    let plus = policy
        .effective_cap_for("acct_0123456789abcdef0123456789abcdef", Some("plus"))
        .unwrap();
    assert_eq!(plus.effective_sessions, 40);
    assert_eq!(plus.requests, 1200);
    assert_eq!(plus.usd, 150);

    let prolite = policy
        .effective_cap_for(
            "acct_0123456789abcdef0123456789abcdef",
            Some("SELF_SERVE_BUSINESS_PROLITE"),
        )
        .unwrap();
    assert_eq!(prolite.effective_sessions, 105);
    assert_eq!(prolite.requests, 4500);
    assert_eq!(prolite.usd, 1500);

    let pro500 = policy
        .effective_cap_for("acct_0123456789abcdef0123456789abcdef", Some("pro500"))
        .unwrap();
    assert_eq!(pro500.effective_sessions, 250);
    assert_eq!(pro500.requests, 12000);
    assert_eq!(pro500.usd, 5000);

    let mut overridden = AccountRestPolicy::default();
    overridden.account_overrides.insert(
        "acct_0123456789abcdef0123456789abcdef".to_owned(),
        AccountRestOverride {
            disabled: true,
            ..Default::default()
        },
    );
    assert!(
        overridden
            .effective_cap_for("acct_0123456789abcdef0123456789abcdef", Some("team"))
            .is_none()
    );
    overridden.account_overrides.insert(
        "acct_0123456789abcdef0123456789abcdef".to_owned(),
        AccountRestOverride {
            disabled: false,
            effective_sessions: Some(0),
            requests: Some(0),
            usd: Some(0),
            requests_1h: Some(575),
            usd_1h: Some(240),
        },
    );
    assert!(
        overridden
            .effective_cap_for("acct_0123456789abcdef0123456789abcdef", Some("team"))
            .is_none()
    );
    let burst_override = overridden
        .effective_burst_cap_for(
            "acct_0123456789abcdef0123456789abcdef",
            Some("self_serve_business_prolite"),
        )
        .unwrap();
    assert_eq!(burst_override.requests, 575);
    assert_eq!(burst_override.usd, 240);
    let burst = policy
        .effective_burst_cap_for(
            "acct_0123456789abcdef0123456789abcdef",
            Some("self_serve_business_prolite"),
        )
        .unwrap();
    assert_eq!(burst.requests, 850);
    assert_eq!(burst.usd, 360);
}

#[test]
fn soft_rest_scales_concurrency_limit_to_three_quarters() {
    use gateway_core::account::AccountConcurrency;
    use gateway_core::account::rest::{AccountRestSnapshot, AccountRestState};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let provider = ProviderKind::new("openai").unwrap();
    let acct_a = ProviderAccountId::new("acct_a").unwrap();
    let mut accounts = BTreeMap::new();
    accounts.insert(
        acct_a.clone(),
        RuntimeAccount::new(provider, BTreeSet::new()),
    );
    let mut rest_map = BTreeMap::new();
    rest_map.insert(
        acct_a,
        AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(20 * 60)).into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some("cap_24h_requests".to_owned()),
            ..Default::default()
        },
    );
    let directory = Arc::new(
        RuntimeAccountDirectory::new(accounts).with_rest_states(AccountRestSnapshot::new(rest_map)),
    );
    let scope = Arc::new(FrozenAccountScope::new(
        directory,
        ClientRoutingScope::AllAccounts,
    ));

    let cand_8 = candidate_with_concurrency("acct_a", 0, 8);
    let cand_6 = candidate_with_concurrency("acct_a", 0, 6);
    let cand_5 = candidate_with_concurrency("acct_a", 0, 5);
    let cand_4 = candidate_with_concurrency("acct_a", 0, 4);
    let cand_3 = candidate_with_concurrency("acct_a", 0, 3);
    let cand_1 = candidate_with_concurrency("acct_a", 0, 1);

    let mut ctx = context(RotationStrategy::Smart);
    ctx.now = now;
    ctx.account_scope = Some(scope);

    // 软休眠期间有效并发自动降至 75%（8 -> 6, 6 -> 4, 5 -> 3, 4 -> 3, 3 -> 2, 1 -> 1）
    assert_eq!(ctx.concurrency_limit(&cand_8), AccountConcurrency::new(6));
    assert_eq!(ctx.concurrency_limit(&cand_6), AccountConcurrency::new(4));
    assert_eq!(ctx.concurrency_limit(&cand_5), AccountConcurrency::new(3));
    assert_eq!(ctx.concurrency_limit(&cand_4), AccountConcurrency::new(3));
    assert_eq!(ctx.concurrency_limit(&cand_3), AccountConcurrency::new(2));
    assert_eq!(ctx.concurrency_limit(&cand_1), AccountConcurrency::new(1));

    // 紧急兜底或诊断模式下保持原配置并发，不降并发
    let mut fallback_ctx = ctx.clone();
    fallback_ctx.allow_soft_rest_fallback = true;
    assert_eq!(
        fallback_ctx.concurrency_limit(&cand_8),
        AccountConcurrency::new(8)
    );
    let mut diag_ctx = ctx;
    diag_ctx.eligibility = AccountEligibilityPolicy::BypassForDiagnostic;
    assert_eq!(
        diag_ctx.concurrency_limit(&cand_8),
        AccountConcurrency::new(8)
    );
}

#[test]
fn soft_rest_cap_1h_stays_halved_and_is_borrowed_last_in_fallback() {
    use gateway_core::account::AccountConcurrency;
    use gateway_core::account::rest::{
        AccountRestSnapshot, AccountRestState, REST_REASON_CAP_1H_REQUESTS,
        REST_REASON_CAP_24H_REQUESTS,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let provider = ProviderKind::new("openai").unwrap();
    let acct_24h = ProviderAccountId::new("acct_24h").unwrap();
    let acct_1h = ProviderAccountId::new("acct_1h").unwrap();
    let mut accounts = BTreeMap::new();
    accounts.insert(
        acct_24h.clone(),
        RuntimeAccount::new(provider.clone(), BTreeSet::new()),
    );
    accounts.insert(
        acct_1h.clone(),
        RuntimeAccount::new(provider, BTreeSet::new()),
    );
    let mut rest_map = BTreeMap::new();
    rest_map.insert(
        acct_24h,
        AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(1800)).into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some(REST_REASON_CAP_24H_REQUESTS.to_owned()),
            ..Default::default()
        },
    );
    rest_map.insert(
        acct_1h,
        AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(600)).into()),
            rest_until: Some((now + Duration::from_secs(1800)).into()),
            rest_reason: Some(REST_REASON_CAP_1H_REQUESTS.to_owned()),
            ..Default::default()
        },
    );
    let directory = Arc::new(
        RuntimeAccountDirectory::new(accounts).with_rest_states(AccountRestSnapshot::new(rest_map)),
    );
    let scope = Arc::new(FrozenAccountScope::new(
        directory,
        ClientRoutingScope::AllAccounts,
    ));

    let cand_24h = candidate_with_concurrency("acct_24h", 3, 8);
    let cand_1h = candidate_with_concurrency("acct_1h", 0, 8);

    let mut ctx = context(RotationStrategy::Smart);
    ctx.now = now;
    ctx.account_scope = Some(scope);

    // 非兜底：cap_24h 降为 75% (8->6)，cap_1h 过热号降为 50% (8->4)
    assert_eq!(ctx.concurrency_limit(&cand_24h), AccountConcurrency::new(6));
    assert_eq!(ctx.concurrency_limit(&cand_1h), AccountConcurrency::new(4));

    // 兜底：cap_24h 恢复满并发 8 且优先被借用；cap_1h 保持 50% (4) 且仅在无非 cap_1h 候选时才借用
    ctx.allow_soft_rest_fallback = true;
    assert_eq!(ctx.concurrency_limit(&cand_24h), AccountConcurrency::new(8));
    assert_eq!(ctx.concurrency_limit(&cand_1h), AccountConcurrency::new(4));

    let both = [cand_24h, cand_1h.clone()];
    let picked = AccountSelector
        .select(&both, &ctx)
        .expect("fallback prefers cap_24h over cap_1h even if cap_1h has lower in_flight");
    assert_eq!(picked.candidate().account.id().as_str(), "acct_24h");

    // 仅剩 cap_1h 号时仍可兜底借用，防止 503
    let only_1h = [cand_1h];
    let picked_1h = AccountSelector
        .select(&only_1h, &ctx)
        .expect("fallback borrows cap_1h when no other resting account is available");
    assert_eq!(picked_1h.candidate().account.id().as_str(), "acct_1h");
}

#[test]
fn prefer_retained_shift_owner_preserves_verified_turn_state_over_soft_resting_root() {
    use gateway_core::account::duty::{AccountSchedules, OffShiftSession, SchedulePolicy};
    use gateway_core::account::rest::{AccountRestSnapshot, AccountRestState};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let provider = ProviderKind::new("openai").unwrap();
    let acct_a = ProviderAccountId::new("acct_a").unwrap();
    let acct_b = ProviderAccountId::new("acct_b").unwrap();
    let mut accounts = BTreeMap::new();
    accounts.insert(
        acct_a.clone(),
        RuntimeAccount::new(provider.clone(), BTreeSet::new()),
    );
    accounts.insert(
        acct_b.clone(),
        RuntimeAccount::new(provider, BTreeSet::new()),
    );
    let mut rest_map = BTreeMap::new();
    rest_map.insert(
        acct_a.clone(),
        AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(600)).into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some("cap_24h_requests".to_owned()),
            ..Default::default()
        },
    );

    let candidates = [
        weighted_candidate("acct_a", 100, 0),
        weighted_candidate("acct_b", 1, 0),
    ];

    // 1. A 仅因软休眠（在班）命中，请求已携带健康在班 B 的 verified_turn_state_owner -> 严禁用 A 覆写 preferred_account
    let soft_rest_scope = Arc::new(FrozenAccountScope::new(
        Arc::new(
            RuntimeAccountDirectory::new(accounts.clone())
                .with_rest_states(AccountRestSnapshot::new(rest_map.clone())),
        ),
        ClientRoutingScope::AllAccounts,
    ));
    let mut ctx = context(RotationStrategy::Smart);
    ctx.now = now;
    ctx.account_scope = Some(soft_rest_scope.clone());
    ctx.bound_session_account = Some(acct_a.clone());
    ctx.verified_turn_state_owner = Some(acct_b.clone());
    ctx.preferred_account = Some(acct_b.clone());
    ctx.prefer_retained_shift_owner(&candidates);
    assert_eq!(ctx.preferred_account, Some(acct_b.clone()));

    // 2. 无 verified_turn_state_owner 或与 bound_session_account 一致时，软休眠根 A 仍保留优先
    let mut same_owner_ctx = context(RotationStrategy::Smart);
    same_owner_ctx.now = now;
    same_owner_ctx.account_scope = Some(soft_rest_scope);
    same_owner_ctx.bound_session_account = Some(acct_a.clone());
    same_owner_ctx.verified_turn_state_owner = Some(acct_a.clone());
    same_owner_ctx.preferred_account = Some(acct_a.clone());
    same_owner_ctx.preferred_account_overrides_weight = false;
    same_owner_ctx.prefer_retained_shift_owner(&candidates);
    assert_eq!(same_owner_ctx.preferred_account, Some(acct_a.clone()));
    assert!(same_owner_ctx.preferred_account_overrides_weight);

    // 3. A 下班且 OffShiftSession::Keep（即便同时软休眠）-> 仍按排班契约覆写为 A
    let mut schedules = AccountSchedules {
        policy: SchedulePolicy {
            enabled: true,
            off_shift_session: OffShiftSession::Keep,
            early_finish: false,
            limit_percent: 80,
        },
        ..AccountSchedules::default()
    };
    schedules
        .accounts
        .insert(acct_a.as_str().to_owned(), vec![]);
    let off_shift_scope = Arc::new(FrozenAccountScope::new(
        Arc::new(
            RuntimeAccountDirectory::new(accounts)
                .with_schedules(schedules)
                .with_rest_states(AccountRestSnapshot::new(rest_map)),
        ),
        ClientRoutingScope::AllAccounts,
    ));
    let mut off_shift_ctx = context(RotationStrategy::Smart);
    off_shift_ctx.now = now;
    off_shift_ctx.account_scope = Some(off_shift_scope);
    off_shift_ctx.bound_session_account = Some(acct_a.clone());
    off_shift_ctx.verified_turn_state_owner = Some(acct_b.clone());
    off_shift_ctx.preferred_account = Some(acct_b);
    off_shift_ctx.prefer_retained_shift_owner(&candidates);
    assert_eq!(off_shift_ctx.preferred_account, Some(acct_a));
    assert!(off_shift_ctx.preferred_account_overrides_weight);
}
