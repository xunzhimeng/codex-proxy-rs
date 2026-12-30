//! 账号智能软休眠与组内轮休巡检集成用例测试

use std::sync::Arc;

use chrono::{Duration, Utc};
use gateway_admin::ports::store::AccountRestReconcileRow;
use gateway_core::account::rest::{
    AccountRestOverride, AccountRestPolicy, AccountRestState, REST_REASON_CAP_24H_SESSIONS,
    REST_REASON_ROTATIONAL,
};

use super::*;

#[expect(clippy::too_many_arguments, reason = "测试夹具构造单行软休眠统计")]
fn make_row(
    id: &str,
    plan: &str,
    groups: &[&str],
    s24: u32,
    r24: u32,
    usd: i64,
    s4: u32,
    r4: u32,
) -> AccountRestReconcileRow {
    AccountRestReconcileRow {
        account_id: ProviderAccountId::new(id).expect("valid id"),
        plan_type: Some(plan.to_owned()),
        enabled: true,
        ready_healthy: true,
        group_ids: groups.iter().map(|g| (*g).to_owned()).collect(),
        current_state: AccountRestState::default(),
        effective_sessions_24h: s24,
        requests_24h: r24,
        usd_24h_micros: usd * 1_000_000,
        effective_sessions_4h: s4,
        requests_4h: r4,
    }
}

async fn build_rest_harness(
    rows: Vec<AccountRestReconcileRow>,
    policy: AccountRestPolicy,
) -> (AdminServices, Arc<FakeAccountStore>) {
    let store = FakeAccountStore::new("openai", EventLog::default());
    *store.rest_reconcile_rows.lock().expect("rest rows") = rows;
    let services = super::super::AdminHarness::new()
        .accounts(store.clone())
        .settings(Arc::new(StaticSettingsStore {
            account_rest_policy: policy,
            ..Default::default()
        }))
        .probe(Arc::new(SuccessfulAccountProbe))
        .build()
        .await;
    (services, store)
}

#[tokio::test]
async fn cap_24h_triggers_soft_rest_and_respects_account_exempt_override() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;
    policy.account_overrides.insert(
        "acct_00000000000000000000000000000002".to_owned(),
        AccountRestOverride {
            disabled: true,
            ..Default::default()
        },
    );
    let rows = vec![
        make_row(
            "acct_00000000000000000000000000000001",
            "self_serve_business_prolite",
            &["grp_00000000000000000000000000000001"],
            110,
            3000,
            800,
            20,
            500,
        ),
        make_row(
            "acct_00000000000000000000000000000002",
            "team",
            &["grp_00000000000000000000000000000001"],
            120,
            5000,
            900,
            30,
            800,
        ),
    ];
    let (services, store) = build_rest_harness(rows, policy).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(*store.rest_bumped.lock().unwrap());
    let updates = store.rest_updates.lock().unwrap();
    let acct1 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000001")
        .unwrap();
    assert_eq!(
        acct1.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_24H_SESSIONS)
    );
    assert!(acct1.state.is_resting_at_utc(now));

    let acct2 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert!(!acct2.state.is_resting_at_utc(now));
}

#[tokio::test]
async fn rotational_rest_triggers_on_3_accounts_skips_2_and_protects_cross_group_shared_account() {
    let now = Utc::now();
    let policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    let grp_big = "grp_00000000000000000000000000000001";
    let grp_small = "grp_00000000000000000000000000000002";
    let rows = vec![
        make_row(
            "acct_00000000000000000000000000000001",
            "plus",
            &[grp_big, grp_small],
            15,
            400,
            20,
            10,
            300,
        ),
        make_row(
            "acct_00000000000000000000000000000002",
            "plus",
            &[grp_big],
            12,
            300,
            15,
            6,
            200,
        ),
        make_row(
            "acct_00000000000000000000000000000003",
            "plus",
            &[grp_big],
            5,
            100,
            5,
            2,
            50,
        ),
        make_row(
            "acct_00000000000000000000000000000004",
            "plus",
            &[grp_small],
            4,
            80,
            4,
            1,
            40,
        ),
    ];
    let (services, store) = build_rest_harness(rows, policy).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(*store.rest_bumped.lock().unwrap());
    let updates = store.rest_updates.lock().unwrap();
    let resting: Vec<&str> = updates
        .iter()
        .filter(|u| u.state.is_resting_at_utc(now))
        .map(|u| u.account_id.as_str())
        .collect();
    assert_eq!(resting, vec!["acct_00000000000000000000000000000002"]);
    let rested = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert_eq!(
        rested.state.rest_reason.as_deref(),
        Some(REST_REASON_ROTATIONAL)
    );
    let mins = rested
        .state
        .rest_until
        .unwrap()
        .signed_duration_since(now)
        .num_minutes();
    assert!((60..=120).contains(&mins));
}

#[tokio::test]
async fn early_wake_resumes_rotational_rest_when_peer_drops() {
    let now = Utc::now();
    let policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    let grp = "grp_00000000000000000000000000000001";
    let mut resting_row = make_row(
        "acct_00000000000000000000000000000001",
        "plus",
        &[grp],
        10,
        200,
        10,
        5,
        100,
    );
    resting_row.current_state.rest_started_at = Some(now - Duration::minutes(20));
    resting_row.current_state.rest_until = Some(now + Duration::minutes(60));
    resting_row.current_state.rest_reason = Some(REST_REASON_ROTATIONAL.to_owned());
    resting_row.current_state.rest_group_id = Some(grp.to_owned());
    let active_row = make_row(
        "acct_00000000000000000000000000000002",
        "plus",
        &[grp],
        8,
        150,
        8,
        3,
        80,
    );
    let (services, store) = build_rest_harness(vec![resting_row, active_row], policy).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(*store.rest_bumped.lock().unwrap());
    let updates = store.rest_updates.lock().unwrap();
    let woken = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000001")
        .unwrap();
    assert!(!woken.state.is_resting_at_utc(now));
    assert_eq!(woken.state.last_rest_ended_at, Some(now));
}

#[tokio::test]
async fn disabling_policy_clears_active_rest_states() {
    let now = Utc::now();
    let policy = AccountRestPolicy::default();
    let mut row = make_row(
        "acct_00000000000000000000000000000001",
        "plus",
        &[],
        10,
        200,
        10,
        0,
        0,
    );
    row.current_state.rest_until = Some(now + Duration::minutes(40));
    row.current_state.rest_reason = Some(REST_REASON_ROTATIONAL.to_owned());

    let (services, store) = build_rest_harness(vec![row], policy).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(*store.rest_bumped.lock().unwrap());
    let updates = store.rest_updates.lock().unwrap();
    assert!(!updates[0].state.is_resting_at_utc(now));
}

#[tokio::test]
async fn manually_resumed_account_respects_cap_grace_window() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;
    let mut row = make_row(
        "acct_00000000000000000000000000000001",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        120,
        5000,
        1800,
        20,
        500,
    );
    // 刚在 30 分钟前手动唤醒 -> 120 分钟冷却期内不立刻重新按回 24h 封顶休眠
    row.current_state.last_rest_ended_at = Some(now - Duration::minutes(30));

    let (services, store) = build_rest_harness(vec![row], policy).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(!*store.rest_bumped.lock().unwrap());
    let updates = store.rest_updates.lock().unwrap();
    assert!(!updates[0].state.is_resting_at_utc(now));
}
