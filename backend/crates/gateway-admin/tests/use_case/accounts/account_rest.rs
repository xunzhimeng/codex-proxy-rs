//! 账号智能软休眠与组内轮休巡检集成用例测试

use std::sync::Arc;

use chrono::{Duration, Utc};
use gateway_admin::ports::store::AccountRestReconcileRow;
use gateway_core::account::rest::{
    AccountRestOverride, AccountRestPolicy, AccountRestState, REST_REASON_CAP_1H_REQUESTS,
    REST_REASON_CAP_1H_USD, REST_REASON_CAP_24H_REQUESTS, REST_REASON_CAP_24H_SESSIONS,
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
        requests_1h: 0,
        usd_1h_micros: 0,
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
async fn manually_resumed_account_respects_manual_grace_but_plain_last_rest_end_does_not() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;

    // 1. 管理员手动唤醒设置了 manual_resume_grace_until -> 宽限期内不立刻重新按回 24h 封顶
    let mut manual_row = make_row(
        "acct_00000000000000000000000000000001",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        120,
        5000,
        1800,
        20,
        500,
    );
    manual_row.current_state.last_rest_ended_at = Some(now - Duration::minutes(30));
    manual_row.current_state.manual_resume_grace_until = Some(now + Duration::minutes(30));

    // 2. 仅普通轮休结束（只写了 last_rest_ended_at，无 manual_resume_grace_until）-> 绝不豁免 24h 封顶
    let mut rot_ended_row = make_row(
        "acct_00000000000000000000000000000002",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        5000,
        1000,
        20,
        500,
    );
    rot_ended_row.current_state.last_rest_ended_at = Some(now - Duration::minutes(5));

    let (services, store) = build_rest_harness(vec![manual_row, rot_ended_row], policy).await;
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
    assert!(!acct1.state.is_resting_at_utc(now));

    let acct2 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert!(acct2.state.is_resting_at_utc(now));
    assert_eq!(
        acct2.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_24H_REQUESTS)
    );
}

#[tokio::test]
async fn cap_24h_hysteresis_extends_above_85_percent_and_wakes_below() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;
    let started = now - Duration::minutes(180);

    // 90% of 4500 (4050) -> 到期不解锁，直接续期并保留原 rest_started_at
    let mut still_high = make_row(
        "acct_00000000000000000000000000000001",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        4050,
        800,
        10,
        200,
    );
    still_high.current_state.rest_started_at = Some(started);
    still_high.current_state.rest_until = Some(now - Duration::minutes(1));
    still_high.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    // 80% of 4500 (3600) -> 已回落至 85% 以下，正常解锁唤醒
    let mut cooled_down = make_row(
        "acct_00000000000000000000000000000002",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        3600,
        800,
        10,
        200,
    );
    cooled_down.current_state.rest_started_at = Some(started);
    cooled_down.current_state.rest_until = Some(now - Duration::minutes(1));
    cooled_down.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    let (services, store) = build_rest_harness(vec![still_high, cooled_down], policy).await;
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
    assert!(acct1.state.is_resting_at_utc(now));
    assert_eq!(acct1.state.rest_started_at, Some(started));
    assert_eq!(
        acct1.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_24H_REQUESTS)
    );
    assert!(acct1.state.last_rest_ended_at.is_none());

    let acct2 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert!(!acct2.state.is_resting_at_utc(now));
    assert_eq!(acct2.state.last_rest_ended_at, Some(now));
    assert!(acct2.state.manual_resume_grace_until.is_none());
}

#[tokio::test]
async fn cap_1h_burst_triggers_and_hysteresis_extends_or_escalates() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;

    let mut req_burst = make_row(
        "acct_00000000000000000000000000000001",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        1200,
        400,
        10,
        500,
    );
    req_burst.requests_1h = 860;

    let mut usd_burst = make_row(
        "acct_00000000000000000000000000000002",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        800,
        400,
        10,
        300,
    );
    usd_burst.requests_1h = 200;
    usd_burst.usd_1h_micros = 380 * 1_000_000;

    // 1h 休眠到期时 24h 已超标 -> 直接升级为 cap_24h_requests
    let started = now - Duration::minutes(60);
    let mut escalate = make_row(
        "acct_00000000000000000000000000000003",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        30,
        4600,
        900,
        10,
        400,
    );
    escalate.requests_1h = 100;
    escalate.current_state.rest_started_at = Some(started);
    escalate.current_state.rest_until = Some(now - Duration::minutes(1));
    escalate.current_state.rest_reason = Some(REST_REASON_CAP_1H_REQUESTS.to_owned());

    let (services, store) = build_rest_harness(vec![req_burst, usd_burst, escalate], policy).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    let updates = store.rest_updates.lock().unwrap();

    let a1 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000001")
        .unwrap();
    assert!(a1.state.is_resting_at_utc(now));
    assert_eq!(
        a1.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_1H_REQUESTS)
    );

    let a2 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert!(a2.state.is_resting_at_utc(now));
    assert_eq!(
        a2.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_1H_USD)
    );

    let a3 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000003")
        .unwrap();
    assert!(a3.state.is_resting_at_utc(now));
    assert_eq!(a3.state.rest_started_at, Some(started));
    assert_eq!(
        a3.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_24H_REQUESTS)
    );
}

#[tokio::test]
async fn cap_resting_accounts_do_not_starve_rotational_rest_above_min_active() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.min_active_accounts = 3;
    policy.rotational_rest.max_resting_ratio_percent = 25;
    let grp = "grp_00000000000000000000000000000001";

    // 6 个健康号：2 个已在 cap_24h_requests 休眠，4 个活跃（> min_active=3）；
    // 旧逻辑会把 cap 休眠号计入 25% 名额导致剩余 4 个永远无轮休，新逻辑应挑出最重负载的 03 轮休并保留 3 个活跃
    let mut cap1 = make_row(
        "acct_00000000000000000000000000000001",
        "plus",
        &[grp],
        10,
        1500,
        50,
        5,
        200,
    );
    cap1.current_state.rest_until = Some(now + Duration::minutes(120));
    cap1.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());
    let mut cap2 = make_row(
        "acct_00000000000000000000000000000002",
        "plus",
        &[grp],
        10,
        1500,
        50,
        5,
        200,
    );
    cap2.current_state.rest_until = Some(now + Duration::minutes(120));
    cap2.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    let active_heavy = make_row(
        "acct_00000000000000000000000000000003",
        "plus",
        &[grp],
        15,
        600,
        20,
        8,
        300,
    );
    let active_2 = make_row(
        "acct_00000000000000000000000000000004",
        "plus",
        &[grp],
        10,
        300,
        10,
        4,
        120,
    );
    let active_3 = make_row(
        "acct_00000000000000000000000000000005",
        "plus",
        &[grp],
        8,
        200,
        8,
        2,
        80,
    );
    let active_4 = make_row(
        "acct_00000000000000000000000000000006",
        "plus",
        &[grp],
        5,
        100,
        5,
        1,
        40,
    );

    let (services, store) = build_rest_harness(
        vec![cap1, cap2, active_heavy, active_2, active_3, active_4],
        policy,
    )
    .await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    let updates = store.rest_updates.lock().unwrap();
    let rot_resting: Vec<&str> = updates
        .iter()
        .filter(|u| {
            u.state.is_resting_at_utc(now)
                && u.state.rest_reason.as_deref() == Some(REST_REASON_ROTATIONAL)
        })
        .map(|u| u.account_id.as_str())
        .collect();
    assert_eq!(rot_resting, vec!["acct_00000000000000000000000000000003"]);
}
