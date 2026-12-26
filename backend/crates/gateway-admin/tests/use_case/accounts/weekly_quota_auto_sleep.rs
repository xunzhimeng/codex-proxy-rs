//! 7 天周额度耗尽自动休眠与重置前自动恢复用例测试

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use gateway_admin::model::{
    account_groups::{AccountGroupColor, AccountGroupRef},
    accounts::{AUTO_DISABLED_REASON_WEEKLY_QUOTA, CredentialState},
    provider_credentials::{ProviderQuota, ProviderQuotaWindow, QuotaLocalUsageAttribution},
    settings::WeeklyQuotaAutoSleepSettings,
};
use gateway_core::routing::AccountGroupId;

use super::*;

fn test_group(id: &str) -> AccountGroupRef {
    AccountGroupRef {
        id: AccountGroupId::new(id).expect("group ID"),
        name: "中转池".to_owned(),
        color: AccountGroupColor::parse("#2563EBFF").expect("color"),
        enabled: true,
    }
}

fn account_in_group(id: &str, group_id: &str) -> AccountRecord {
    let mut record = account_record("openai");
    record.id = id.to_owned();
    record.groups = vec![test_group(group_id)];
    record
}

fn weekly_window(
    used_percent: Option<f64>,
    limit_reached: bool,
    reset_at: DateTime<Utc>,
    attribution: QuotaLocalUsageAttribution,
) -> ProviderQuotaWindow {
    ProviderQuotaWindow {
        upstream: None,
        key: "codex:604800s".into(),
        group: "shortTerm".into(),
        label: "周额度".into(),
        limit_id: None,
        limit_name: None,
        role: None,
        local_usage_attribution: attribution,
        window_seconds: Some(7 * 86_400),
        used_percent,
        reset_at: Some(reset_at),
        limit_reached,
        local_usage: None,
        provider_data: None,
    }
}

fn five_hour_window(
    used_percent: f64,
    limit_reached: bool,
    reset_at: DateTime<Utc>,
) -> ProviderQuotaWindow {
    ProviderQuotaWindow {
        upstream: None,
        key: "codex:18000s".into(),
        group: "shortTerm".into(),
        label: "5小时额度".into(),
        limit_id: None,
        limit_name: None,
        role: None,
        local_usage_attribution: QuotaLocalUsageAttribution::AccountWide,
        window_seconds: Some(5 * 3_600),
        used_percent: Some(used_percent),
        reset_at: Some(reset_at),
        limit_reached,
        local_usage: None,
        provider_data: None,
    }
}

async fn build_services(
    provider: Arc<FakeProviderAdmin>,
    store: Arc<FakeAccountStore>,
    policy: WeeklyQuotaAutoSleepSettings,
) -> AdminServices {
    super::super::AdminHarness::new()
        .accounts(store)
        .settings(Arc::new(StaticSettingsStore {
            weekly_quota_auto_sleep: policy,
            ..Default::default()
        }))
        .provider(provider)
        .probe(Arc::new(SuccessfulAccountProbe))
        .build()
        .await
}

#[tokio::test]
async fn weekly_quota_exhausted_sleeps_until_reset_minus_lead_minutes_without_upstream_refresh() {
    let now = Utc::now();
    let reset_at = now + TimeDelta::hours(24);
    let target_group = "grp_11111111111111111111111111111111";
    let other_group = "grp_22222222222222222222222222222222";

    let events = EventLog::default();
    let provider = FakeProviderAdmin::new("openai", Arc::clone(&events));
    provider.set_quota(ProviderQuota {
        windows: vec![weekly_window(
            Some(100.0),
            true,
            reset_at,
            QuotaLocalUsageAttribution::AccountWide,
        )],
        ..empty_quota()
    });
    let store = FakeAccountStore::new("openai", events);
    store.set_accounts(vec![
        account_in_group("acct_in_scope", target_group),
        account_in_group("acct_out_of_scope", other_group),
    ]);

    let services = build_services(
        Arc::clone(&provider),
        Arc::clone(&store),
        WeeklyQuotaAutoSleepSettings {
            enabled: true,
            lead_minutes: 30,
            group_ids: vec![target_group.to_owned()],
        },
    )
    .await;

    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile weekly auto-sleep");

    // 仅读本地缓存，绝不触发上游刷新
    let requests = provider.quota_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].account_id.as_str(), "acct_in_scope");
    assert!(!requests[0].refresh);

    let accounts = store.accounts.lock().unwrap();
    let slept = accounts.iter().find(|a| a.id == "acct_in_scope").unwrap();
    assert!(!slept.enabled);
    assert_eq!(
        slept.auto_disabled_reason.as_deref(),
        Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA)
    );
    assert_eq!(
        slept.auto_resume_at,
        Some(reset_at - TimeDelta::minutes(30))
    );

    let untouched = accounts
        .iter()
        .find(|a| a.id == "acct_out_of_scope")
        .unwrap();
    assert!(untouched.enabled);
    assert!(untouched.auto_disabled_reason.is_none());
    assert!(untouched.auto_resume_at.is_none());
}

#[tokio::test]
async fn five_hour_exhaustion_and_model_scoped_weekly_windows_do_not_auto_sleep() {
    let now = Utc::now();
    let target_group = "grp_11111111111111111111111111111111";
    let events = EventLog::default();
    let provider = FakeProviderAdmin::new("openai", Arc::clone(&events));
    provider.set_quota(ProviderQuota {
        windows: vec![
            five_hour_window(100.0, true, now + TimeDelta::hours(4)),
            weekly_window(
                Some(65.0),
                false,
                now + TimeDelta::days(3),
                QuotaLocalUsageAttribution::AccountWide,
            ),
            weekly_window(
                Some(100.0),
                true,
                now + TimeDelta::days(3),
                QuotaLocalUsageAttribution::Models(BTreeSet::from(["gpt-5.3-codex-spark".into()])),
            ),
        ],
        ..empty_quota()
    });
    let store = FakeAccountStore::new("openai", events);
    store.set_accounts(vec![account_in_group("acct_5h_only", target_group)]);

    let services = build_services(
        Arc::clone(&provider),
        Arc::clone(&store),
        WeeklyQuotaAutoSleepSettings {
            enabled: true,
            lead_minutes: 30,
            group_ids: vec![target_group.to_owned()],
        },
    )
    .await;

    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile");

    let accounts = store.accounts.lock().unwrap();
    let account = &accounts[0];
    assert!(account.enabled);
    assert!(account.auto_disabled_reason.is_none());
    assert!(account.auto_resume_at.is_none());
}

#[tokio::test]
async fn anti_oscillation_skips_sleep_inside_lead_window_or_after_reset() {
    let now = Utc::now();
    let target_group = "grp_11111111111111111111111111111111";
    let events = EventLog::default();
    let provider = FakeProviderAdmin::new("openai", Arc::clone(&events));
    let store = FakeAccountStore::new("openai", events);
    store.set_accounts(vec![account_in_group("acct_near_reset", target_group)]);

    let services = build_services(
        Arc::clone(&provider),
        Arc::clone(&store),
        WeeklyQuotaAutoSleepSettings {
            enabled: true,
            lead_minutes: 30,
            group_ids: vec![target_group.to_owned()],
        },
    )
    .await;

    // 距离重置仅剩 20 分钟（< 提前量 30 分钟）：不应再次休眠
    provider.set_quota(ProviderQuota {
        windows: vec![weekly_window(
            Some(100.0),
            true,
            now + TimeDelta::minutes(20),
            QuotaLocalUsageAttribution::AccountWide,
        )],
        ..empty_quota()
    });
    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile inside lead window");
    assert!(store.accounts.lock().unwrap()[0].enabled);

    // 过期快照（reset_at <= now）：不应触发休眠
    provider.set_quota(ProviderQuota {
        windows: vec![weekly_window(
            Some(100.0),
            true,
            now - TimeDelta::minutes(1),
            QuotaLocalUsageAttribution::AccountWide,
        )],
        ..empty_quota()
    });
    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile expired snapshot");
    assert!(store.accounts.lock().unwrap()[0].enabled);
}

#[tokio::test]
async fn auto_resume_runs_even_when_policy_disabled_and_never_resumes_manual_or_invalid() {
    let now = Utc::now();
    let target_group = "grp_11111111111111111111111111111111";

    let mut due_auto = account_in_group("acct_due_auto", target_group);
    due_auto.enabled = false;
    due_auto.auto_disabled_reason = Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned());
    due_auto.auto_resume_at = Some(now - TimeDelta::seconds(1));

    let mut manual_disabled = account_in_group("acct_manual", target_group);
    manual_disabled.enabled = false;
    manual_disabled.auto_disabled_reason = None;
    manual_disabled.auto_resume_at = None;

    let mut invalid_auto = account_in_group("acct_invalid_401", target_group);
    invalid_auto.enabled = false;
    invalid_auto.credential_state = CredentialState::Invalid;
    invalid_auto.auto_disabled_reason = Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned());
    invalid_auto.auto_resume_at = Some(now - TimeDelta::seconds(1));

    let mut future_auto = account_in_group("acct_future_auto", target_group);
    future_auto.enabled = false;
    future_auto.auto_disabled_reason = Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned());
    future_auto.auto_resume_at = Some(now + TimeDelta::minutes(10));

    let events = EventLog::default();
    let provider = FakeProviderAdmin::new("openai", Arc::clone(&events));
    let store = FakeAccountStore::new("openai", events);
    store.set_accounts(vec![due_auto, manual_disabled, invalid_auto, future_auto]);

    // 总开关关闭、分组为空时，到期自动恢复仍必须执行
    let services = build_services(
        Arc::clone(&provider),
        Arc::clone(&store),
        WeeklyQuotaAutoSleepSettings {
            enabled: false,
            lead_minutes: 30,
            group_ids: Vec::new(),
        },
    )
    .await;

    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile auto-resume");

    let accounts = store.accounts.lock().unwrap();
    let due = accounts.iter().find(|a| a.id == "acct_due_auto").unwrap();
    assert!(due.enabled);
    assert!(due.auto_disabled_reason.is_none());
    assert!(due.auto_resume_at.is_none());

    let manual = accounts.iter().find(|a| a.id == "acct_manual").unwrap();
    assert!(!manual.enabled);

    let invalid = accounts
        .iter()
        .find(|a| a.id == "acct_invalid_401")
        .unwrap();
    assert!(!invalid.enabled);
    assert!(invalid.auto_disabled_reason.is_none());
    assert!(invalid.auto_resume_at.is_none());

    let future = accounts
        .iter()
        .find(|a| a.id == "acct_future_auto")
        .unwrap();
    assert!(!future.enabled);
    assert_eq!(
        future.auto_disabled_reason.as_deref(),
        Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA)
    );
}

#[test]
fn weekly_quota_auto_sleep_settings_validation_rejects_invalid_values() {
    let valid = WeeklyQuotaAutoSleepSettings {
        enabled: true,
        lead_minutes: 0,
        group_ids: vec!["grp_11111111111111111111111111111111".to_owned()],
    };
    valid.validate().expect("zero lead minutes is valid");

    let too_large = WeeklyQuotaAutoSleepSettings {
        lead_minutes: 1441,
        ..valid.clone()
    };
    assert_eq!(
        too_large.validate().unwrap_err(),
        "weekly_quota_auto_sleep.lead_minutes"
    );

    let duplicate = WeeklyQuotaAutoSleepSettings {
        group_ids: vec![
            "grp_11111111111111111111111111111111".to_owned(),
            "grp_11111111111111111111111111111111".to_owned(),
        ],
        ..valid
    };
    assert_eq!(
        duplicate.validate().unwrap_err(),
        "weekly_quota_auto_sleep.group_ids"
    );

    let bad_group = WeeklyQuotaAutoSleepSettings {
        group_ids: vec!["not-a-valid-group".to_owned()],
        ..valid
    };
    assert_eq!(
        bad_group.validate().unwrap_err(),
        "weekly_quota_auto_sleep.group_ids"
    );
}

#[tokio::test]
async fn early_weekly_quota_reset_resumes_auto_slept_accounts_before_auto_resume_at() {
    let now = Utc::now();
    let target_group = "grp_11111111111111111111111111111111";

    let mut early_reset = account_in_group("acct_early_reset", target_group);
    early_reset.enabled = false;
    early_reset.auto_disabled_reason = Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned());
    early_reset.auto_resume_at = Some(now + TimeDelta::days(2));

    let mut manual_disabled = account_in_group("acct_manual_disabled", target_group);
    manual_disabled.enabled = false;
    manual_disabled.auto_disabled_reason = None;
    manual_disabled.auto_resume_at = None;

    let mut invalid_cred = account_in_group("acct_invalid_early", target_group);
    invalid_cred.enabled = false;
    invalid_cred.credential_state = CredentialState::Invalid;
    invalid_cred.auto_disabled_reason = Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned());
    invalid_cred.auto_resume_at = Some(now + TimeDelta::days(2));

    let events = EventLog::default();
    let provider = FakeProviderAdmin::new("openai", Arc::clone(&events));
    // 上游已提前重置：7d 用量归零且未触顶
    provider.set_quota(ProviderQuota {
        windows: vec![weekly_window(
            Some(0.0),
            false,
            now + TimeDelta::days(7),
            QuotaLocalUsageAttribution::AccountWide,
        )],
        ..empty_quota()
    });
    let store = FakeAccountStore::new("openai", events);
    store.set_accounts(vec![early_reset, manual_disabled, invalid_cred]);

    let services = build_services(
        Arc::clone(&provider),
        Arc::clone(&store),
        WeeklyQuotaAutoSleepSettings {
            enabled: true,
            lead_minutes: 30,
            group_ids: vec![target_group.to_owned()],
        },
    )
    .await;

    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile early weekly reset");

    // 仅查本地缓存且只查符合条件的自动休眠账号，不触发上游刷新
    let requests = provider.quota_requests();
    assert_eq!(requests.len(), 2); // 1 次提前恢复检查 + 1 次恢复后常规休眠候选检查
    assert!(requests.iter().all(|r| !r.refresh));

    let accounts = store.accounts.lock().unwrap();
    let resumed = accounts
        .iter()
        .find(|a| a.id == "acct_early_reset")
        .unwrap();
    assert!(resumed.enabled);
    assert!(resumed.auto_disabled_reason.is_none());
    assert!(resumed.auto_resume_at.is_none());

    let manual = accounts
        .iter()
        .find(|a| a.id == "acct_manual_disabled")
        .unwrap();
    assert!(!manual.enabled);

    let invalid = accounts
        .iter()
        .find(|a| a.id == "acct_invalid_early")
        .unwrap();
    assert!(!invalid.enabled);
}

#[tokio::test]
async fn early_resume_keeps_auto_slept_account_disabled_while_weekly_quota_still_exhausted() {
    let now = Utc::now();
    let target_group = "grp_11111111111111111111111111111111";

    let mut still_full = account_in_group("acct_still_full", target_group);
    still_full.enabled = false;
    still_full.auto_disabled_reason = Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned());
    still_full.auto_resume_at = Some(now + TimeDelta::days(2));

    let events = EventLog::default();
    let provider = FakeProviderAdmin::new("openai", Arc::clone(&events));
    provider.set_quota(ProviderQuota {
        windows: vec![weekly_window(
            Some(100.0),
            true,
            now + TimeDelta::days(2),
            QuotaLocalUsageAttribution::AccountWide,
        )],
        ..empty_quota()
    });
    let store = FakeAccountStore::new("openai", events);
    store.set_accounts(vec![still_full]);

    let services = build_services(
        Arc::clone(&provider),
        Arc::clone(&store),
        WeeklyQuotaAutoSleepSettings {
            enabled: true,
            lead_minutes: 30,
            group_ids: vec![target_group.to_owned()],
        },
    )
    .await;

    services
        .accounts()
        .reconcile_weekly_quota_auto_sleep(now)
        .await
        .expect("reconcile still exhausted");

    let accounts = store.accounts.lock().unwrap();
    let kept = accounts.iter().find(|a| a.id == "acct_still_full").unwrap();
    assert!(!kept.enabled);
    assert_eq!(
        kept.auto_disabled_reason.as_deref(),
        Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA)
    );
}
