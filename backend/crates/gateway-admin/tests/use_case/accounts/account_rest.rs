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
async fn cap_24h_hysteresis_uses_92_percent_and_enforces_5h_max_with_breathing_grace() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;
    let started_under_max = now - Duration::minutes(180);
    let started_at_max = now - Duration::minutes(300);

    // 94% of 4500 (4230) 且未满 5h -> 到期不解锁，直接续期并保留原 rest_started_at
    let mut still_high = make_row(
        "acct_00000000000000000000000000000001",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        4230,
        800,
        10,
        200,
    );
    still_high.current_state.rest_started_at = Some(started_under_max);
    still_high.current_state.rest_until = Some(now - Duration::minutes(1));
    still_high.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    // 88% of 4500 (3960, 介于 85% 与 92% 之间) -> 24h 回滞为 92%，应正常解锁唤醒且不给呼吸窗
    let mut cooled_below_92 = make_row(
        "acct_00000000000000000000000000000002",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        3960,
        800,
        10,
        200,
    );
    cooled_below_92.current_state.rest_started_at = Some(started_under_max);
    cooled_below_92.current_state.rest_until = Some(now - Duration::minutes(1));
    cooled_below_92.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    // 105% of 4500 (4725) 但连续休眠已满 5h (300m) -> 强行解锁并给 45m 呼吸窗防止 60s 巡检立刻反按回去
    let mut reached_5h_cap = make_row(
        "acct_00000000000000000000000000000003",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        4725,
        800,
        10,
        200,
    );
    reached_5h_cap.current_state.rest_started_at = Some(started_at_max);
    reached_5h_cap.current_state.rest_until = Some(now - Duration::minutes(1));
    reached_5h_cap.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    let (services, store) =
        build_rest_harness(vec![still_high, cooled_below_92, reached_5h_cap], policy).await;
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
    assert!(acct1.transition_changed);
    assert!(acct1.state.is_resting_at_utc(now));
    assert_eq!(acct1.state.rest_started_at, Some(started_under_max));
    assert_eq!(
        acct1.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_24H_REQUESTS)
    );
    assert!(acct1.state.last_rest_ended_at.is_none());

    let acct2 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert!(acct2.transition_changed);
    assert!(!acct2.state.is_resting_at_utc(now));
    assert_eq!(acct2.state.last_rest_ended_at, Some(now));
    assert!(acct2.state.manual_resume_grace_until.is_none());

    let acct3 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000003")
        .unwrap();
    assert!(acct3.transition_changed);
    assert!(!acct3.state.is_resting_at_utc(now));
    assert_eq!(acct3.state.last_rest_ended_at, Some(now));
    assert!(acct3.state.manual_resume_grace_until.is_none());
    assert_eq!(
        acct3.state.breathing_grace_until,
        Some(now + Duration::minutes(45))
    );
    assert_eq!(acct3.state.breathing_grace_kind.as_deref(), Some("cap_24h"));
}

#[tokio::test]
async fn cap_1h_burst_triggers_and_hysteresis_extends_escalates_or_caps_at_2h() {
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

    // 1h 休眠到期且已满 2h，但 24h 已超标 -> 仍必须升级为 cap_24h_requests
    let started_over_2h = now - Duration::minutes(130);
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
    escalate.current_state.rest_started_at = Some(started_over_2h);
    escalate.current_state.rest_until = Some(now - Duration::minutes(1));
    escalate.current_state.rest_reason = Some(REST_REASON_CAP_1H_REQUESTS.to_owned());

    // 1h 休眠到期未满 2h 且仍在 85% 以上 (740 / 850 = 87%) -> 续期 cap_1h_requests
    let started_1h = now - Duration::minutes(60);
    let mut extend_1h = make_row(
        "acct_00000000000000000000000000000004",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        1200,
        400,
        10,
        400,
    );
    extend_1h.requests_1h = 740;
    extend_1h.current_state.rest_started_at = Some(started_1h);
    extend_1h.current_state.rest_until = Some(now - Duration::minutes(1));
    extend_1h.current_state.rest_reason = Some(REST_REASON_CAP_1H_REQUESTS.to_owned());

    // 1h 休眠到期且已满 2h (120m)，24h 未超标，即便 1h 仍超标 -> 强行解锁并给 45m 呼吸窗
    let started_2h = now - Duration::minutes(120);
    let mut reached_2h_cap = make_row(
        "acct_00000000000000000000000000000005",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        1200,
        400,
        10,
        400,
    );
    reached_2h_cap.requests_1h = 900;
    reached_2h_cap.current_state.rest_started_at = Some(started_2h);
    reached_2h_cap.current_state.rest_until = Some(now - Duration::minutes(1));
    reached_2h_cap.current_state.rest_reason = Some(REST_REASON_CAP_1H_REQUESTS.to_owned());

    let (services, store) = build_rest_harness(
        vec![req_burst, usd_burst, escalate, extend_1h, reached_2h_cap],
        policy,
    )
    .await;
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
    assert_eq!(a3.state.rest_started_at, Some(started_over_2h));
    assert_eq!(
        a3.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_24H_REQUESTS)
    );

    let a4 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000004")
        .unwrap();
    assert!(a4.state.is_resting_at_utc(now));
    assert_eq!(a4.state.rest_started_at, Some(started_1h));
    assert_eq!(
        a4.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_1H_REQUESTS)
    );

    let a5 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000005")
        .unwrap();
    assert!(!a5.state.is_resting_at_utc(now));
    assert_eq!(a5.state.last_rest_ended_at, Some(now));
    assert!(a5.state.manual_resume_grace_until.is_none());
    assert_eq!(
        a5.state.breathing_grace_until,
        Some(now + Duration::minutes(45))
    );
    assert_eq!(a5.state.breathing_grace_kind.as_deref(), Some("cap_1h"));
}

#[tokio::test]
async fn cap_resting_accounts_count_toward_rotational_rest_quota() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.min_active_accounts = 3;
    policy.rotational_rest.max_resting_ratio_percent = 25;
    let grp = "grp_00000000000000000000000000000001";

    // 6 个健康号、maxRestingRatioPercent=25% -> max_resting = 1；
    // 已有 2 个因 cap_24h_requests 休眠，cap + rotational 总休眠已超过 max_resting，禁止再叠加新轮休压垮活跃池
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

    let rows = vec![cap1, cap2, active_heavy, active_2, active_3, active_4];
    let (services, store) = build_rest_harness(rows.clone(), policy.clone()).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    {
        let updates = store.rest_updates.lock().unwrap();
        assert!(
            !updates.iter().any(|u| {
                u.state.is_resting_at_utc(now)
                    && u.state.rest_reason.as_deref() == Some(REST_REASON_ROTATIONAL)
            }),
            "cap resting accounts must count toward max_resting quota"
        );
    }

    // 放宽 maxRestingRatioPercent=50%（max_resting=3）时，已有 2 个 cap 休眠 -> 仅允许再轮休 1 个（保底 3 活跃）
    policy.rotational_rest.max_resting_ratio_percent = 50;
    let (services2, store2) = build_rest_harness(rows, policy).await;
    services2
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    let updates2 = store2.rest_updates.lock().unwrap();
    let rot_resting2: Vec<&str> = updates2
        .iter()
        .filter(|u| {
            u.state.is_resting_at_utc(now)
                && u.state.rest_reason.as_deref() == Some(REST_REASON_ROTATIONAL)
        })
        .map(|u| u.account_id.as_str())
        .collect();
    assert_eq!(rot_resting2, vec!["acct_00000000000000000000000000000003"]);
}

#[tokio::test]
async fn stats_only_update_marks_transition_changed_false_and_grace_expiry_marks_true() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;

    // 仅统计字段变化 -> transition_changed = false 且不推进 config_revision
    let stats_only = make_row(
        "acct_00000000000000000000000000000001",
        "plus",
        &[],
        5,
        120,
        10,
        2,
        40,
    );
    let (services, store) = build_rest_harness(vec![stats_only.clone()], policy.clone()).await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(!*store.rest_bumped.lock().unwrap());
    {
        let updates = store.rest_updates.lock().unwrap();
        assert_eq!(updates.len(), 1);
        assert!(!updates[0].transition_changed);
    }

    // 宽限期到期清空 manual_resume_grace_until -> transition_changed = true 并推进 revision
    let mut grace_expired = stats_only;
    grace_expired.current_state.manual_resume_grace_until = Some(now - Duration::minutes(1));
    let (services2, store2) = build_rest_harness(vec![grace_expired], policy).await;
    services2
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    assert!(*store2.rest_bumped.lock().unwrap());
    let updates2 = store2.rest_updates.lock().unwrap();
    assert_eq!(updates2.len(), 1);
    assert!(updates2[0].transition_changed);
    assert!(updates2[0].state.manual_resume_grace_until.is_none());
}

#[tokio::test]
async fn breathing_grace_still_enforces_1h_burst_and_pre_expiry_closes_60s_leak_window() {
    let now = Utc::now();
    let mut policy = AccountRestPolicy {
        enabled: true,
        ..Default::default()
    };
    policy.rotational_rest.enabled = false;
    policy.account_overrides.insert(
        "acct_00000000000000000000000000000004".to_owned(),
        AccountRestOverride {
            disabled: false,
            effective_sessions: None,
            requests: Some(4800),
            usd: Some(1800),
            requests_1h: Some(575),
            usd_1h: Some(240),
        },
    );

    // 1. 处于 24h 呼吸窗中（24h 仍超标，跳过 24h 帽），但 1h 突发超标 -> 必须立即触发 cap_1h_requests
    let mut breather_24h_bursting = make_row(
        "acct_00000000000000000000000000000001",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        5000,
        900,
        10,
        400,
    );
    breather_24h_bursting.requests_1h = 880;
    breather_24h_bursting.current_state.breathing_grace_until = Some(now + Duration::minutes(30));
    breather_24h_bursting.current_state.breathing_grace_kind = Some("cap_24h".to_owned());

    // 2. 处于 1h 呼吸窗中：104% 1h（884/850）在 110% 紧急线以下放行；若飙升到 112%（952/850）则立刻重按回 cap_1h
    let mut breather_1h_mild = make_row(
        "acct_00000000000000000000000000000002",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        1500,
        400,
        10,
        400,
    );
    breather_1h_mild.requests_1h = 884;
    breather_1h_mild.current_state.breathing_grace_until = Some(now + Duration::minutes(30));
    breather_1h_mild.current_state.breathing_grace_kind = Some("cap_1h".to_owned());

    let mut breather_1h_runaway = make_row(
        "acct_00000000000000000000000000000003",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        1500,
        400,
        10,
        400,
    );
    breather_1h_runaway.requests_1h = 952;
    breather_1h_runaway.current_state.breathing_grace_until = Some(now + Duration::minutes(30));
    breather_1h_runaway.current_state.breathing_grace_kind = Some("cap_1h".to_owned());

    // 3. 单号 1h override (575 / $240) 生效：600 req/h (<850 套餐帽，但 >=575 override) 触发 cap_1h_requests
    let mut shared_pair_1h = make_row(
        "acct_00000000000000000000000000000004",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        20,
        1200,
        400,
        10,
        300,
    );
    shared_pair_1h.requests_1h = 600;

    // 4. 距离到期仅剩 40s（< 90s 提前续期窗）且仍在 92% 水位以上 -> 提前续期，无缝堵死 60s 放行空窗
    let mut pre_expiry_high = make_row(
        "acct_00000000000000000000000000000005",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        4300,
        800,
        10,
        200,
    );
    pre_expiry_high.current_state.rest_started_at = Some(now - Duration::minutes(90));
    pre_expiry_high.current_state.rest_until = Some(now + Duration::seconds(40));
    pre_expiry_high.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    // 5. 距离到期仅剩 40s 但已回落至 92% 以下 -> 不提前释放，保留原 rest_until 至准点唤醒
    let mut pre_expiry_cooled = make_row(
        "acct_00000000000000000000000000000006",
        "self_serve_business_prolite",
        &["grp_00000000000000000000000000000001"],
        40,
        3500,
        800,
        10,
        200,
    );
    let exact_until = now + Duration::seconds(40);
    pre_expiry_cooled.current_state.rest_started_at = Some(now - Duration::minutes(90));
    pre_expiry_cooled.current_state.rest_until = Some(exact_until);
    pre_expiry_cooled.current_state.rest_reason = Some(REST_REASON_CAP_24H_REQUESTS.to_owned());

    let (services, store) = build_rest_harness(
        vec![
            breather_24h_bursting,
            breather_1h_mild,
            breather_1h_runaway,
            shared_pair_1h,
            pre_expiry_high,
            pre_expiry_cooled,
        ],
        policy,
    )
    .await;
    services
        .accounts()
        .reconcile_account_rest_policy(now)
        .await
        .unwrap();
    let updates = store.rest_updates.lock().unwrap();

    let u1 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000001")
        .unwrap();
    assert!(u1.state.is_resting_at_utc(now));
    assert_eq!(
        u1.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_1H_REQUESTS)
    );

    let u2 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
        .unwrap();
    assert!(!u2.state.is_resting_at_utc(now));

    let u3 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000003")
        .unwrap();
    assert!(u3.state.is_resting_at_utc(now));
    assert_eq!(
        u3.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_1H_REQUESTS)
    );

    let u4 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000004")
        .unwrap();
    assert!(u4.state.is_resting_at_utc(now));
    assert_eq!(
        u4.state.rest_reason.as_deref(),
        Some(REST_REASON_CAP_1H_REQUESTS)
    );

    let u5 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000005")
        .unwrap();
    assert!(u5.transition_changed);
    assert!(u5.state.rest_until.unwrap() > now + Duration::minutes(30));

    let u6 = updates
        .iter()
        .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000006")
        .unwrap();
    assert!(!u6.transition_changed);
    assert_eq!(u6.state.rest_until, Some(exact_until));
}
