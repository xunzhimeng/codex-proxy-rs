//! 首查随机启动延迟与失败重排的确定性边界（通过注入延迟采样器驱动）。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use provider_openai::credential::CodexInitialSyncDelays;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

fn usage_ok() -> serde_json::Value {
    serde_json::json!({
        "rate_limit": {"allowed": true, "primary_window": {"used_percent": 10}}
    })
}

fn zero_delays() -> CodexInitialSyncDelays {
    Arc::new(|| Duration::ZERO)
}

fn fixed_delays(delay: Duration) -> CodexInitialSyncDelays {
    Arc::new(move || delay)
}

/// 按给定顺序逐个返回脚本化延迟，耗尽后退化为零延迟。
fn scripted_delays(delays: Vec<Duration>) -> CodexInitialSyncDelays {
    let queue = Arc::new(Mutex::new(VecDeque::from(delays)));
    Arc::new(move || {
        queue
            .lock()
            .expect("delay queue")
            .pop_front()
            .unwrap_or(Duration::ZERO)
    })
}

async fn mount_usage(server: &MockServer, status: u16) {
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/codex/usage"))
        .respond_with(ResponseTemplate::new(status).set_body_json(usage_ok()))
        .mount(server)
        .await;
}

async fn usage_requests(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .expect("requests")
        .iter()
        .filter(|request| request.url.path() == "/api/codex/usage")
        .count()
}

fn local_service(
    store: &Arc<MemoryAccountStore>,
    server: &MockServer,
    delays: CodexInitialSyncDelays,
) -> CodexCredentialQuotaService {
    quota_service_with_initial_delays(
        store,
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client"),
        server.uri(),
        delays,
    )
    .with_egress_spacing(Duration::ZERO)
}

#[tokio::test]
async fn shutdown_interrupts_pending_usage_and_preserves_completed_observations() {
    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_quota_a", "acct_quota_b", "acct_quota_c"] {
        create_account(&store, id).await;
    }
    let server = MockServer::start().await;
    let second = Arc::new(tokio::sync::Notify::new());
    let received = second.clone();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    Mock::given(method("GET"))
        .and(path("/api/codex/usage"))
        .respond_with(move |_: &wiremock::Request| {
            let response = ResponseTemplate::new(200).set_body_json(usage_ok());
            if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
                received.notify_one();
                return response.set_delay(Duration::from_secs(60));
            }
            response
        })
        .mount(&server)
        .await;
    let service = local_service(&store, &server, zero_delays());
    let cancellation = gateway_core::lifecycle::CancellationToken::new();
    let cycle = service.synchronize_until(SystemTime::now(), &cancellation);
    let stop = async {
        second.notified().await;
        cancellation.cancel();
    };
    let (summary, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(cycle, stop) })
            .await
            .expect("shutdown while upstream is pending");
    assert_eq!(summary.unwrap().updated, 1);
    assert_eq!(usage_requests(&server).await, 2);
    mount_usage(&server, 200).await;
    assert_eq!(service.synchronize().await.unwrap().updated, 2);
}

#[tokio::test]
async fn disabled_account_without_quota_is_observed_when_initial_delay_expires() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account_with_enabled(&store, "acct_initial_zero", false).await;
    let server = MockServer::start().await;
    mount_usage(&server, 200).await;
    let service = local_service(&store, &server, zero_delays());

    assert_eq!(
        service.synchronize().await.expect("first cycle").updated,
        1,
        "零延迟必须在首轮查询额度"
    );
    // 已产生快照后退出首查路径，正常账号也不满足周期复核条件。
    service.synchronize().await.expect("second cycle");
    assert_eq!(usage_requests(&server).await, 1);
}

#[tokio::test]
async fn deferred_initial_delay_holds_back_first_observation() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_initial_deferred").await;
    let server = MockServer::start().await;
    mount_usage(&server, 200).await;
    let service = local_service(&store, &server, fixed_delays(Duration::from_secs(3600)));

    for cycle in 0..2 {
        assert_eq!(
            service
                .synchronize()
                .await
                .unwrap_or_else(|_| panic!("deferred cycle {cycle} failed"))
                .updated,
            0,
            "随机延迟未到期前不得发起首查"
        );
    }
    assert_eq!(usage_requests(&server).await, 0);
}

#[tokio::test]
async fn per_account_delays_are_drawn_independently() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_initial_first").await;
    create_account(&store, "acct_initial_second").await;
    let server = MockServer::start().await;
    mount_usage(&server, 200).await;
    // 首个候选账号零延迟立即观察，次个账号延迟 1 小时。
    let service = local_service(
        &store,
        &server,
        scripted_delays(vec![Duration::ZERO, Duration::from_secs(3600)]),
    );

    assert_eq!(
        service.synchronize().await.expect("first cycle").updated,
        1,
        "只有延迟到期的账号参与本轮首查"
    );
    service.synchronize().await.expect("second cycle");
    assert_eq!(usage_requests(&server).await, 1);
}

#[tokio::test]
async fn initial_sync_batch_cap_bounds_first_round() {
    let store = Arc::new(MemoryAccountStore::default());
    for index in 0..150 {
        create_account(&store, &format!("acct_initial_cap_{index:03}")).await;
    }
    let server = MockServer::start().await;
    mount_usage(&server, 200).await;
    let service = local_service(&store, &server, zero_delays());

    assert_eq!(
        service.synchronize().await.expect("first round").updated,
        100,
        "单轮首查仍受批量上限约束"
    );
    assert_eq!(
        service.synchronize().await.expect("second round").updated,
        50,
        "剩余候选在后续轮次补齐"
    );
    assert_eq!(usage_requests(&server).await, 150);
}

#[tokio::test]
async fn quota_sync_interleaves_and_staggers_accounts_sharing_outbound_proxy() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    async fn spawn_usage_proxy(
        label: &'static str,
        records: Arc<
            std::sync::Mutex<
                Vec<(
                    &'static str,
                    String,
                    tokio::time::Instant,
                    tokio::time::Instant,
                )>,
            >,
        >,
    ) -> gateway_core::account::OutboundProxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = serde_json::to_vec(&usage_ok()).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let records = Arc::clone(&records);
                let body = body.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(socket);
                    let mut account_header = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((name, val)) = line.split_once(':')
                            && name.trim().eq_ignore_ascii_case("chatgpt-account-id")
                        {
                            account_header = val.trim().to_owned();
                        }
                    }
                    let started = tokio::time::Instant::now();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let finished = tokio::time::Instant::now();
                    records
                        .lock()
                        .unwrap()
                        .push((label, account_header, started, finished));
                    let mut socket = reader.into_inner();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        gateway_core::account::OutboundProxy::parse(&format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
    }

    let records = Arc::new(std::sync::Mutex::new(Vec::new()));
    let proxy_1 = spawn_usage_proxy("p1", Arc::clone(&records)).await;
    let proxy_2 = spawn_usage_proxy("p2", Arc::clone(&records)).await;

    let store = Arc::new(MemoryAccountStore::default());
    for (id, proxy) in [
        ("acct_q_p1_a", &proxy_1),
        ("acct_q_p1_b", &proxy_1),
        ("acct_q_p2_a", &proxy_2),
        ("acct_q_p2_b", &proxy_2),
    ] {
        create_account(&store, id).await;
        store.set_egress(id, Some(proxy.clone()), None);
    }

    let service = quota_service_with_initial_delays(
        &store,
        reqwest::Client::builder().no_proxy().build().unwrap(),
        "http://quota-origin.invalid".to_owned(),
        zero_delays(),
    )
    .with_egress_spacing(Duration::from_millis(160));
    let summary = service.synchronize().await.expect("quota sync");
    assert_eq!(summary.updated, 4);

    let captured = records.lock().unwrap();
    assert_eq!(captured.len(), 4);
    assert_ne!(
        captured[0].0, captured[1].0,
        "consecutive quota fetches should interleave across distinct egresses"
    );
    for label in ["p1", "p2"] {
        let mut lane: Vec<_> = captured.iter().filter(|r| r.0 == label).collect();
        lane.sort_by_key(|r| r.2);
        assert_eq!(lane.len(), 2);
        let gap = lane[1].2.saturating_duration_since(lane[0].3);
        assert!(
            gap >= Duration::from_millis(120),
            "expected quota egress {label} spacing gap >= 120ms, got {gap:?} ({} -> {})",
            lane[0].1,
            lane[1].1
        );
    }
}

#[tokio::test]
async fn failed_initial_attempt_is_rearmed_with_fresh_delay() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_initial_retry").await;
    let server = MockServer::start().await;
    // 429 属非 5xx 的瞬时上游拒绝，不触发 usage 拉取自身的退避重试。
    mount_usage(&server, 429).await;
    // 首查分配零延迟（立即观察），失败后重排 1 小时。
    let service = local_service(
        &store,
        &server,
        scripted_delays(vec![Duration::ZERO, Duration::from_secs(3600)]),
    );

    assert_eq!(
        service
            .synchronize()
            .await
            .expect("failing first attempt")
            .transient,
        1
    );
    assert_eq!(usage_requests(&server).await, 1);
    service.synchronize().await.expect("rearmed cycle");
    assert_eq!(
        usage_requests(&server).await,
        1,
        "失败重排的随机延迟未到期，不得回到固定 30s 节奏重复请求"
    );
}
