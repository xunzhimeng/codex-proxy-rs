//! 通过 quota 服务验证耗尽复核节奏、恢复与正常窗口宽限期

use std::time::Duration;

use super::*;

async fn mount_usage(server: &MockServer, value: serde_json::Value) {
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/codex/usage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(value))
        .mount(server)
        .await;
}

fn reset_grace(reset: i64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs((reset + 120) as u64)
}

async fn advance_clock(now: &mut SystemTime, seconds: u64) {
    let duration = Duration::from_secs(seconds);
    // 只在推进时暂停 Tokio 时钟，HTTP 请求期间保持真实计时
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
    *now += duration;
}

#[tokio::test]
async fn exhausted_reset_bypasses_periodic_throttle_and_rechecks_each_pending_window() {
    let mut now = SystemTime::now();
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_quota_timing").await;
    let account = store.account("acct_quota_timing").expect("account");
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());
    // 显式推进调度时刻，真实 HTTP 与落库路径仍完整执行
    let short_reset = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 5;
    let week_reset = short_reset + 30;
    let usage = |short_used, short_reset, week_used, week_reset| {
        json!({"rate_limit": {
            "allowed": false,
            "primary_window": {
                "used_percent": short_used, "reset_at": short_reset, "limit_window_seconds": 18_000,
            },
            "secondary_window": {
                "used_percent": week_used, "reset_at": week_reset, "limit_window_seconds": 604_800,
            },
        }})
    };
    mount_usage(&server, usage(100, short_reset, 100, week_reset)).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed exhaustion");
    service
        .synchronize_at(now)
        .await
        .expect("initial periodic check");
    let requests = server.received_requests().await.expect("requests").len();

    assert!(
        now < SystemTime::UNIX_EPOCH + Duration::from_secs(short_reset as u64),
        "fixture must precede reset"
    );
    service.synchronize_at(now).await.expect("before reset");
    assert_eq!(
        server.received_requests().await.expect("requests").len(),
        requests
    );

    mount_usage(&server, usage(0, short_reset + 18_000, 100, week_reset)).await;
    for delay in [0, 9] {
        now = SystemTime::UNIX_EPOCH + Duration::from_secs(short_reset as u64 + delay);
        service.synchronize_at(now).await.expect("reset grace");
        assert!(
            server
                .received_requests()
                .await
                .expect("requests")
                .is_empty()
        );
    }
    now = SystemTime::UNIX_EPOCH + Duration::from_secs(short_reset as u64 + 10);
    let partial = service
        .synchronize_at(now)
        .await
        .expect("short reset check");
    assert_eq!(partial.exhausted, 1);
    assert_eq!(
        store
            .account("acct_quota_timing")
            .expect("account")
            .quota()
            .reset_at(),
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(week_reset as u64))
    );
    service
        .synchronize_at(now)
        .await
        .expect("next scan before weekly reset");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 周窗口的到期复核仍未恢复时，也不能每轮扫描重复请求
    now = SystemTime::UNIX_EPOCH + Duration::from_secs(week_reset as u64 + 10);
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("weekly reset check")
            .exhausted,
        1
    );
    service
        .synchronize_at(now)
        .await
        .expect("repeat scan after weekly check");
    assert_eq!(server.received_requests().await.expect("requests").len(), 2);
}

#[tokio::test]
async fn duration_only_denial_schedules_the_weekly_reset_despite_recent_refresh() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_duration_timing").await;
    let account = store.account("acct_duration_timing").unwrap();
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());
    let now = SystemTime::now();
    let reset = Utc::now().timestamp() + 120;
    let usage = |allowed, used, week_reset| {
        json!({"rate_limit": {
            "allowed": allowed,
            "primary_window": {"used_percent": 45, "limit_window_seconds": 18000, "reset_at": reset + 3600},
            "secondary_window": {"used_percent": used, "limit_window_seconds": 604800, "reset_at": week_reset}
        }})
    };
    mount_usage(&server, usage(false, 99, reset)).await;
    service.refresh_account(account.id()).await.unwrap();
    service.synchronize_at(now).await.unwrap();

    let denied = QuotaState::exhausted(QuotaEvidence::UsageLimitReached, SystemTime::now(), None)
        .with_limit_window_minutes(Some(10080));
    store
        .apply_quota_access(QuotaAccessChange {
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            state: denied,
        })
        .await
        .unwrap();
    mount_usage(&server, usage(true, 0, reset + 604800)).await;
    let at_reset = SystemTime::from(chrono::DateTime::from_timestamp(reset, 0).unwrap());
    service
        .synchronize_at(at_reset + Duration::from_secs(9))
        .await
        .unwrap();
    assert!(server.received_requests().await.unwrap().is_empty());
    let summary = service
        .synchronize_at(at_reset + Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(summary.updated, 1);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    assert_eq!(
        store
            .account("acct_duration_timing")
            .unwrap()
            .quota()
            .access(),
        QuotaAccessState::Allowed
    );
}

#[tokio::test]
async fn periodic_checks_continue_when_reset_is_unknown_or_far_in_the_future() {
    for reset in [None, Some(Utc::now().timestamp() + 604_800)] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_quota_periodic").await;
        let account = store.account("acct_quota_periodic").expect("account");
        let server = MockServer::start().await;
        let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());
        let mut usage = json!({"rate_limit": {
            "allowed": false,
            "primary_window": {"used_percent": 100, "limit_window_seconds": 604_800},
        }});
        if let Some(reset) = reset {
            usage["rate_limit"]["primary_window"]["reset_at"] = json!(reset);
        }
        mount_usage(&server, usage.clone()).await;
        service
            .refresh_account(account.id())
            .await
            .expect("seed exhaustion");
        mount_usage(&server, usage).await;

        let mut now = SystemTime::now();
        assert_eq!(
            service
                .synchronize_at(now)
                .await
                .expect("periodic check")
                .exhausted,
            1
        );
        advance_clock(&mut now, 29 * 60).await;
        service
            .synchronize_at(now)
            .await
            .expect("throttled repeat check");
        assert_eq!(server.received_requests().await.expect("requests").len(), 1);
        advance_clock(&mut now, 60).await;
        service.synchronize_at(now).await.expect("periodic retry");
        assert_eq!(server.received_requests().await.expect("requests").len(), 2);
    }
}

#[tokio::test]
async fn exhausted_reset_refreshes_quickly_then_backs_off_and_recovers_from_usage() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_reset_retry").await;
    let account = store.account("acct_reset_retry").expect("account");
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());
    let reset = Utc::now().timestamp();
    let mut now = SystemTime::UNIX_EPOCH + Duration::from_secs(reset as u64);
    let usage = |allowed, used, reset| {
        json!({"rate_limit": {
            "allowed": allowed,
            "primary_window": {"used_percent": used, "reset_at": reset}
        }})
    };
    mount_usage(&server, usage(false, 100, reset)).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed exhaustion");
    service
        .synchronize_at(now)
        .await
        .expect("reset grace without periodic history");
    advance_clock(&mut now, 9).await;
    service
        .synchronize_at(now)
        .await
        .expect("still in reset grace");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
    advance_clock(&mut now, 1).await;
    service
        .synchronize_at(now)
        .await
        .expect("initial reset check");
    assert_eq!(server.received_requests().await.expect("requests").len(), 2);

    // 本次拒绝发生在 reset 之后，滞后的 allowed 不能复用旧边界解封
    mount_usage(&server, usage(true, 100, reset)).await;
    for (elapsed, requests) in [
        (29, 0),
        (1, 1),
        (29, 1),
        (1, 2),
        (229, 3),
        (1, 3),
        (298, 3),
        (1, 4),
    ] {
        advance_clock(&mut now, elapsed).await;
        service.synchronize_at(now).await.expect("scheduled check");
        assert_eq!(
            server.received_requests().await.expect("requests").len(),
            requests
        );
        assert!(
            store
                .account("acct_reset_retry")
                .expect("account")
                .quota()
                .is_exhausted()
        );
    }

    // 查询失败也占用一次尝试，避免网络故障时取消节流
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/codex/usage"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;
    advance_clock(&mut now, 300).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("failed check")
            .transient,
        1
    );
    advance_clock(&mut now, 299).await;
    service
        .synchronize_at(now)
        .await
        .expect("throttled failed check");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    mount_usage(&server, usage(true, 0, reset + 18_000)).await;
    advance_clock(&mut now, 1).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("recovery check")
            .updated,
        1
    );
    assert!(
        !store
            .account("acct_reset_retry")
            .expect("account")
            .quota()
            .is_exhausted()
    );
    advance_clock(&mut now, 300).await;
    service
        .synchronize_at(now)
        .await
        .expect("recovered account leaves retry schedule");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

#[tokio::test]
async fn disabled_account_with_expired_window_synchronizes_at_reset_grace() {
    let mut now = SystemTime::now();
    let store = Arc::new(MemoryAccountStore::default());
    create_account_with_enabled(&store, "acct_allowed_expired_window", false).await;
    let account = store
        .account("acct_allowed_expired_window")
        .expect("account");
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());

    let short_reset = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 114;
    let usage = |used: u32, reset: i64| {
        json!({"rate_limit": {
            "allowed": true,
            "primary_window": {
                "used_percent": used,
                "reset_at": reset,
                "limit_window_seconds": 18_000,
            }
        }})
    };

    mount_usage(&server, usage(100, short_reset)).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed quota with 100% usage");

    assert!(
        now < reset_grace(short_reset),
        "fixture must precede grace deadline"
    );
    let requests = server.received_requests().await.expect("requests").len();
    service
        .synchronize_at(now)
        .await
        .expect("initial periodic check");
    service
        .synchronize_at(now)
        .await
        .expect("repeat check before grace");
    assert_eq!(
        server.received_requests().await.expect("requests").len(),
        requests,
        "正常账号首次复核也必须等待 reset 宽限期"
    );

    // 当到达 reset + 120s 宽限期后，账号虽然处于 allowed 状态，但包含已到期的非零用量窗口，被调度主动同步
    mount_usage(&server, usage(0, short_reset + 18_000)).await;
    now = reset_grace(short_reset);

    let summary = service
        .synchronize_at(now)
        .await
        .expect("synchronize expired window");
    assert_eq!(summary.updated, 1);
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    let snapshot = service
        .read_account(account.id())
        .await
        .expect("read quota")
        .expect("snapshot");
    assert_eq!(snapshot.windows()[0].used_percent(), Some(0.0));
    service
        .synchronize_at(now)
        .await
        .expect("skip fresh window");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

#[tokio::test]
async fn allowed_expired_window_refresh_is_throttled_when_observation_is_unchanged() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_allowed_expired_retry").await;
    let account = store
        .account("acct_allowed_expired_retry")
        .expect("account");
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());
    let usage = json!({"rate_limit": {
        "allowed": true,
        "primary_window": {
            "used_percent": 74,
            "reset_at": Utc::now().timestamp() - 180,
            "limit_window_seconds": 18_000,
        }
    }});
    mount_usage(&server, usage.clone()).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed quota");
    mount_usage(&server, usage).await;

    assert_eq!(service.synchronize().await.expect("first check").updated, 1);
    service.synchronize().await.expect("throttled repeat check");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

async fn create_weekly_quota_auto_disabled_account(
    store: &Arc<MemoryAccountStore>,
    account_id: &str,
) {
    let mut prepared = provider_openai::credential::CodexCredentialAdmin
        .prepare_import(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret(&format!("token-{account_id}")),
            verified_account: profile(&format!("chatgpt-{account_id}")),
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: false,
        })
        .expect("prepare auto-slept OAuth credential");
    prepared.account = prepared.account.with_auto_disabled_reason(Some(
        gateway_core::account::AUTO_DISABLED_REASON_WEEKLY_QUOTA.to_owned(),
    ));
    store
        .create_account(prepared)
        .await
        .expect("seed auto-slept OAuth credential");
}

#[tokio::test]
async fn disabled_credits_account_with_exhausted_weekly_window_refreshes_periodically() {
    let mut now = SystemTime::now();
    let store = Arc::new(MemoryAccountStore::default());
    create_weekly_quota_auto_disabled_account(&store, "acct_sleep_credits").await;
    store.enable_quota_credits("acct_sleep_credits");
    let account = store.account("acct_sleep_credits").expect("account");
    assert!(account.is_weekly_quota_auto_disabled());
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());

    let now_secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let short_reset = now_secs + 18_000;
    let week_reset = now_secs + 604_800;
    let usage = |week_used: u32, allowed: bool| {
        json!({
            "credits": {"has_credits": true, "unlimited": false, "balance": "50"},
            "rate_limit": {
                "allowed": allowed,
                "limit_reached": !allowed,
                "primary_window": {
                    "used_percent": 0,
                    "reset_at": short_reset,
                    "limit_window_seconds": 18_000,
                },
                "secondary_window": {
                    "used_percent": week_used,
                    "reset_at": week_reset,
                    "limit_window_seconds": 604_800,
                },
            }
        })
    };

    mount_usage(&server, usage(100, false)).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed exhausted weekly window with credits");
    // 开启自动使用点数且有可用点数时，QuotaState 仍为 Allowed（非 Exhausted）
    assert_eq!(
        store
            .account("acct_sleep_credits")
            .expect("account")
            .quota()
            .access(),
        QuotaAccessState::Allowed
    );

    mount_usage(&server, usage(100, false)).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("initial 30m periodic check")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 30 分钟内节流不重复轮询
    advance_clock(&mut now, 29 * 60).await;
    service
        .synchronize_at(now)
        .await
        .expect("throttled check within 30m");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 30 分钟后再次复核并观测到上游提前重置周额度
    mount_usage(&server, usage(0, true)).await;
    advance_clock(&mut now, 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("early reset check at 30m")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 周额度已恢复后退出 30 分钟周期复核
    advance_clock(&mut now, 35 * 60).await;
    service
        .synchronize_at(now)
        .await
        .expect("recovered account leaves 30m periodic schedule");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

#[tokio::test]
async fn weekly_quota_auto_disabled_account_refreshes_when_used_percent_reaches_100_without_limit_reached()
 {
    let mut now = SystemTime::now();
    let store = Arc::new(MemoryAccountStore::default());
    create_weekly_quota_auto_disabled_account(&store, "acct_sleep_percent_100").await;
    store.enable_quota_credits("acct_sleep_percent_100");
    let account = store.account("acct_sleep_percent_100").expect("account");
    assert!(account.is_weekly_quota_auto_disabled());
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());

    let now_secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let short_reset = now_secs + 18_000;
    let week_reset = now_secs + 604_800;
    let usage = |week_used: u32| {
        json!({
            "credits": {"has_credits": true, "unlimited": false, "balance": "50"},
            "rate_limit": {
                "allowed": true,
                "limit_reached": false,
                "primary_window": {
                    "used_percent": 0,
                    "reset_at": short_reset,
                    "limit_window_seconds": 18_000,
                },
                "secondary_window": {
                    "used_percent": week_used,
                    "limit_reached": false,
                    "reset_at": week_reset,
                    "limit_window_seconds": 604_800,
                },
            }
        })
    };

    mount_usage(&server, usage(100)).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed 100% weekly window without limit_reached");
    assert_eq!(
        store
            .account("acct_sleep_percent_100")
            .expect("account")
            .quota()
            .access(),
        QuotaAccessState::Allowed
    );

    mount_usage(&server, usage(100)).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("initial 30m periodic check")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    advance_clock(&mut now, 29 * 60).await;
    service
        .synchronize_at(now)
        .await
        .expect("throttled check within 30m");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    mount_usage(&server, usage(0)).await;
    advance_clock(&mut now, 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("early reset check at 30m")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    advance_clock(&mut now, 35 * 60).await;
    service
        .synchronize_at(now)
        .await
        .expect("recovered account leaves 30m periodic schedule");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

#[tokio::test]
async fn manually_disabled_credits_account_with_exhausted_weekly_window_skips_periodic_refresh() {
    let mut now = SystemTime::now();
    let store = Arc::new(MemoryAccountStore::default());
    create_account_with_enabled(&store, "acct_manual_disabled_credits", false).await;
    store.enable_quota_credits("acct_manual_disabled_credits");
    let account = store
        .account("acct_manual_disabled_credits")
        .expect("account");
    assert!(account.auto_disabled_reason().is_none());
    assert!(!account.is_weekly_quota_auto_disabled());
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());

    let now_secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let short_reset = now_secs + 18_000;
    let week_reset = now_secs + 604_800;
    let usage = json!({
        "credits": {"has_credits": true, "unlimited": false, "balance": "50"},
        "rate_limit": {
            "allowed": false,
            "limit_reached": true,
            "primary_window": {
                "used_percent": 0,
                "reset_at": short_reset,
                "limit_window_seconds": 18_000,
            },
            "secondary_window": {
                "used_percent": 100,
                "reset_at": week_reset,
                "limit_window_seconds": 604_800,
            },
        }
    });

    mount_usage(&server, usage.clone()).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed exhausted weekly window on manually disabled account");
    assert_eq!(
        store
            .account("acct_manual_disabled_credits")
            .expect("account")
            .quota()
            .access(),
        QuotaAccessState::Allowed
    );

    mount_usage(&server, usage).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("manual disabled account skipped on first scan")
            .updated,
        0
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );

    advance_clock(&mut now, 35 * 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("manual disabled account still skipped after 35m")
            .updated,
        0
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn weekly_quota_paused_account_rechecks_every_two_hours_and_recovers_on_early_reset() {
    let mut now = SystemTime::now();
    let store = Arc::new(MemoryAccountStore::default());
    let id = "acct_weekly_paused_early_reset";
    let mut verified_account = profile(&format!("chatgpt-{id}"));
    verified_account.access_token_expires_at = Some(Utc::now() + chrono::Duration::hours(24));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: id.to_owned(),
            name: id.to_owned(),
            secret: secret(&format!("token-{id}")),
            verified_account,
            next_refresh_at: Some(Utc::now() + chrono::Duration::hours(12)),
            enabled: true,
        })
        .await;
    store.set_quota_settings(
        id,
        serde_json::from_value(json!({"codex:604800s": {"limitPercent": 98}})).unwrap(),
    );
    let account = store.account(id).expect("account");
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());

    let now_secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let short_reset = now_secs + 18_000;
    let week_reset = now_secs + 604_800;
    let usage = |week_used: u32| {
        json!({
            "rate_limit": {
                "allowed": true,
                "limit_reached": false,
                "primary_window": {
                    "used_percent": 0,
                    "reset_at": short_reset,
                    "limit_window_seconds": 18_000,
                },
                "secondary_window": {
                    "used_percent": week_used,
                    "limit_reached": false,
                    "reset_at": week_reset,
                    "limit_window_seconds": 604_800,
                },
            }
        })
    };

    mount_usage(&server, usage(98)).await;
    service
        .refresh_account(account.id())
        .await
        .expect("seed 98% weekly quota pause");
    assert!(store.account(id).expect("account").quota_paused());
    // 以实际观测完成时刻作为起点，避免测试 HTTP 往返毫秒差导致 120m 边界少几毫秒
    now = SystemTime::now();

    mount_usage(&server, usage(98)).await;
    // 刚触发暂停未满 2 小时，不空转拉取上游
    advance_clock(&mut now, 119 * 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("before 2h window")
            .updated,
        0
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );

    // 满 2 小时触发一次低频复核；若上游仍为 98%，继续保持暂停且进入下个 2 小时节流
    advance_clock(&mut now, 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("2h early-reset check")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
    assert!(store.account(id).expect("account").quota_paused());

    // 再次未满 2 小时不重复拉取
    advance_clock(&mut now, 90 * 60).await;
    service
        .synchronize_at(now)
        .await
        .expect("throttled inside second 2h window");
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 下一个 2 小时到达时上游已提前重置周额度 -> 自动解除 quota_paused
    mount_usage(&server, usage(0)).await;
    advance_clock(&mut now, 30 * 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("second 2h check catches early reset")
            .updated,
        1
    );
    assert!(!store.account(id).expect("account").quota_paused());
}

#[tokio::test]
async fn early_weekly_reset_on_one_account_triggers_catchup_refresh_across_used_accounts() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_canary").await;
    create_account(&store, "acct_peer_active").await;
    create_account(&store, "acct_peer_zero").await;
    create_account_with_enabled(&store, "acct_manual_disabled", false).await;

    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());
    let now_secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old_week_reset = now_secs + 4 * 86_400;
    let new_week_reset = now_secs + 7 * 86_400;
    let weekly_usage = |used: u32, reset_at: i64| {
        json!({
            "rate_limit": {
                "allowed": true,
                "limit_reached": false,
                "primary_window": {
                    "used_percent": used,
                    "reset_at": reset_at,
                    "limit_window_seconds": 604_800,
                }
            }
        })
    };

    for (id, used) in [
        ("acct_canary", 42),
        ("acct_peer_active", 65),
        ("acct_peer_zero", 0),
        ("acct_manual_disabled", 50),
    ] {
        mount_usage(&server, weekly_usage(used, old_week_reset)).await;
        let account = store.account(id).expect("account");
        service
            .refresh_account(account.id())
            .await
            .expect("seed initial weekly snapshot");
    }

    server.reset().await;
    mount_usage(&server, weekly_usage(0, new_week_reset)).await;
    let now = SystemTime::now();
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("no early reset yet")
            .updated,
        0
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );

    // 任意活跃账号在真实请求响应头中先观测到上游提前重置周额度（42% -> 1%，reset_at 跳到 7 天后）
    tokio::time::sleep(Duration::from_millis(5)).await;
    let canary = store.account("acct_canary").expect("canary");
    let headers = vec![
        ("x-codex-active-limit".to_owned(), "codex".to_owned()),
        ("x-codex-primary-used-percent".to_owned(), "1".to_owned()),
        (
            "x-codex-primary-window-minutes".to_owned(),
            "10080".to_owned(),
        ),
        (
            "x-codex-primary-reset-at".to_owned(),
            new_week_reset.to_string(),
        ),
    ];
    assert!(
        service
            .synchronize_passive_rate_limits(
                &canary,
                &crate::support::quota_header_observations(&headers, SystemTime::now()),
            )
            .await
            .expect("passive early weekly reset")
    );

    // 下一轮后台同步立即仅跟进刷新其余已启用且周用量非零的账号（跳过已为 0% 与手动禁用账号）
    let summary = service
        .synchronize_at(SystemTime::now())
        .await
        .expect("catch-up refresh after early weekly reset");
    assert_eq!(summary.updated, 1);
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 1);
    let auth_header = requests[0]
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok());
    assert_eq!(auth_header, Some("Bearer token-acct_peer_active"));

    let peer_snapshot = service
        .read_account(store.account("acct_peer_active").unwrap().id())
        .await
        .expect("read peer snapshot")
        .expect("snapshot");
    assert_eq!(peer_snapshot.windows()[0].used_percent(), Some(0.0));

    // 已完成跟进刷新后不再重复级联请求
    assert_eq!(
        service
            .synchronize_at(SystemTime::now())
            .await
            .expect("no cascade repeat")
            .updated,
        0
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

#[tokio::test]
async fn active_used_weekly_account_rechecks_every_four_hours_when_idle_and_wakes_peers_on_reset() {
    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_idle_a", "acct_idle_b"] {
        let mut verified_account = profile(&format!("chatgpt-{id}"));
        verified_account.access_token_expires_at = Some(Utc::now() + chrono::Duration::hours(24));
        store
            .seed_oauth_credential(ImportCodexOAuthCredential {
                account_id: id.to_owned(),
                name: id.to_owned(),
                secret: secret(&format!("token-{id}")),
                verified_account,
                next_refresh_at: Some(Utc::now() + chrono::Duration::hours(12)),
                enabled: true,
            })
            .await;
    }
    let server = MockServer::start().await;
    let service = quota_service_with_base_url(&store, reqwest::Client::new(), server.uri());

    let base_now = SystemTime::now();
    let now_secs = base_now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old_week_reset = now_secs + 5 * 86_400;
    let new_week_reset = now_secs + 7 * 86_400;
    let weekly_usage = |used: u32, reset_at: i64| {
        json!({
            "rate_limit": {
                "allowed": true,
                "limit_reached": false,
                "primary_window": {
                    "used_percent": used,
                    "reset_at": reset_at,
                    "limit_window_seconds": 604_800,
                }
            }
        })
    };

    // acct_idle_a 比 acct_idle_b 早 30 分钟进入静默，模拟池内错峰空闲探针
    let acct_a = store.account("acct_idle_a").expect("acct_idle_a");
    let seeded_a_at = base_now - Duration::from_secs(30 * 60);
    let seeded_a_headers = vec![
        ("x-codex-active-limit".to_owned(), "codex".to_owned()),
        ("x-codex-primary-used-percent".to_owned(), "35".to_owned()),
        (
            "x-codex-primary-window-minutes".to_owned(),
            "10080".to_owned(),
        ),
        (
            "x-codex-primary-reset-at".to_owned(),
            old_week_reset.to_string(),
        ),
    ];
    assert!(
        service
            .synchronize_passive_rate_limits(
                &acct_a,
                &crate::support::quota_header_observations(&seeded_a_headers, seeded_a_at),
            )
            .await
            .expect("seed acct_idle_a 30m earlier")
    );

    mount_usage(&server, weekly_usage(58, old_week_reset)).await;
    let acct_b = store.account("acct_idle_b").expect("acct_idle_b");
    service
        .refresh_account(acct_b.id())
        .await
        .expect("seed acct_idle_b");
    let mut now = SystemTime::now();
    server.reset().await;

    // 距离 acct_idle_a 观测 3h59m（未满 4 小时）时不发起请求
    mount_usage(&server, weekly_usage(35, old_week_reset)).await;
    advance_clock(&mut now, 209 * 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("before 4h idle check")
            .updated,
        0
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );

    // 满 4 小时时仅探针刷新 acct_idle_a；此时上游尚未重置，不触发广播，acct_idle_b（3h30m）不刷新
    advance_clock(&mut now, 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("4h idle check on acct_idle_a")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 再过 30 分钟（acct_idle_b 满 4 小时，acct_idle_a 距上次复核仅 30 分钟），此时上游已提前全局重置
    mount_usage(&server, weekly_usage(0, new_week_reset)).await;
    advance_clock(&mut now, 30 * 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("acct_idle_b 4h check catches global reset")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);

    // 紧接着下一轮 worker tick（无需再等 3.5 小时），acct_idle_a 被跨账号重置波次立即唤醒并同步归零
    advance_clock(&mut now, 30).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("acct_idle_a wakes immediately on broadcast")
            .updated,
        1
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 2);
    for id in ["acct_idle_a", "acct_idle_b"] {
        let snap = service
            .read_account(store.account(id).unwrap().id())
            .await
            .expect("read snapshot")
            .expect("snapshot");
        assert_eq!(snap.windows()[0].used_percent(), Some(0.0));
    }

    // 归零后即使继续静默 5 小时也不再产生后台轮询
    advance_clock(&mut now, 5 * 60 * 60).await;
    assert_eq!(
        service
            .synchronize_at(now)
            .await
            .expect("zero usage accounts stay quiet")
            .updated,
        0
    );
    assert_eq!(server.received_requests().await.expect("requests").len(), 2);
}
