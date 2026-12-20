//! 对应生产职责的行为测试

use super::*;
use gateway_protocol::openai::OPENAI_PROTOCOL;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn invalidation_queues_background_refresh_without_an_upstream_etag() {
    let store = Arc::new(MemoryAccountStore::default());
    let service = service(&store);
    service
        .invalidate_accounts(&[ProviderAccountId::new("acct_first").unwrap()])
        .await
        .unwrap();
    service
        .invalidate_accounts(&[ProviderAccountId::new("acct_first").unwrap()])
        .await
        .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        service.wait_for_refresh(),
    )
    .await
    .expect("configuration invalidation must wake the catalog worker");
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            service.wait_for_refresh(),
        )
        .await
        .is_err(),
        "duplicate invalidations should share one pending refresh"
    );
}

#[tokio::test]
async fn matching_etag_renews_only_its_account_until_the_next_change_or_expiry() {
    use gateway_core::account::AccountCatalogObservation;
    use std::time::{Duration, SystemTime};

    let store = Arc::new(MemoryAccountStore::default());
    let active = seed_account(&store, "acct_active").await;
    let idle = seed_account(&store, "acct_idle").await;
    let document = [&[0_u8][..], OFFICIAL_FIXTURE].concat();
    let old_tag = r#""v1""#;
    let new_tag = r#""v2""#;
    let observed_at = SystemTime::now() - Duration::from_mins(361);
    for account in [&active, &idle] {
        assert!(
            store
                .save_account_catalog(
                    &AccountCatalogObservation {
                        account_id: account.id().clone(),
                        revision: account.revision(),
                        plan: account.plan_type().map(str::to_owned),
                        observed_at,
                        etag: Some(old_tag.to_owned()),
                    },
                    &document
                )
                .await
                .unwrap()
        );
    }
    let server = MockServer::start().await;
    for account in [&active, &idle] {
        Mock::given(method("GET"))
            .and(path("/codex/models"))
            .and(header(
                "chatgpt-account-id",
                format!("chatgpt-{}", account.id()),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", old_tag)
                    .set_body_raw(OFFICIAL_FIXTURE, "application/json"),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let service = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    service.restore().await.unwrap();
    assert!(!service.observe_response_etag(&active, old_tag).unwrap());
    service.refresh_catalogs().await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers["chatgpt-account-id"],
        "chatgpt-acct_idle"
    );

    tokio::time::pause();
    tokio::time::advance(Duration::from_mins(359)).await;
    service.refresh_catalogs().await.unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    tokio::time::advance(Duration::from_mins(1)).await;
    tokio::time::resume();
    service.refresh_catalogs().await.unwrap();
    server.verify().await;

    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .and(header("chatgpt-account-id", "chatgpt-acct_active"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", new_tag)
                .set_body_json(
                    serde_json::json!({"models":[{"slug":"active-only","display_name":"Active"}]}),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert!(!service.observe_response_etag(&active, old_tag).unwrap());
    assert!(
        service
            .observe_response_etag(&active, "change-hint")
            .unwrap()
    );
    assert!(!service.observe_response_etag(&active, old_tag).unwrap());
    service.refresh_catalogs().await.unwrap();
    assert!(
        !service
            .observe_response_etag(&active, "change-hint")
            .unwrap()
    );
    assert!(!service.observe_response_etag(&active, new_tag).unwrap());
    service.refresh_catalogs().await.unwrap();
    assert_eq!(
        service.cached_account_models(&active).unwrap().unwrap(),
        ["active-only"]
    );
    server.verify().await;
}

#[tokio::test]
async fn simultaneous_periodic_refreshes_share_the_completed_scan() {
    let store = Arc::new(MemoryAccountStore::default());
    for index in 0..64 {
        seed_account(&store, &format!("acct_refresh_{index:02}")).await;
    }
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(OFFICIAL_FIXTURE.to_vec(), "application/json")
                .set_delay(std::time::Duration::from_millis(20)),
        )
        .expect(64)
        .mount(&server)
        .await;
    let service = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    tokio::try_join!(
        service.refresh_catalogs(),
        service.refresh_catalogs(),
        service.refresh_catalogs(),
    )
    .unwrap();
    server.verify().await;
}

#[tokio::test]
async fn api_key_background_catalog_preserves_negotiated_reasoning_levels_and_entitlements() {
    use gateway_core::routing::ProviderModelContent;
    use provider_openai::credential::ResponsesTransport;
    use provider_openai::transport::CodexCatalogCapabilityEvidence;
    use serde_json::json;

    let upstream = MockServer::start().await;
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_api_key("acct_api", upstream.uri(), ResponsesTransport::Http)
        .await;
    let original = json!({"slug":"z-unknown-reasoning", "display_name":"Unknown reasoning"});
    let second = json!({
        "slug":"vendor/model", "display_name":"Second upstream model",
        "default_reasoning_level":"high",
        "supported_reasoning_levels":[{"effort":"high","description":"Upstream description"}]
    });
    Mock::given(method("GET"))
        .and(path("/models"))
        .respond_with({
            let native = json!({"models":[original, second]});
            move |request: &Request| {
                if request.url.query() == Some("client_version=0.144.0") {
                    ResponseTemplate::new(200).set_body_json(&native)
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({"data":[
                        {"id":"z-unknown-reasoning"}, {"id":"vendor/model"}
                    ]}))
                }
            }
        })
        .expect(1)
        .mount(&upstream)
        .await;
    let service = service_with_catalog_cache(&store, upstream.uri(), catalog_cache());
    service
        .refresh_catalogs()
        .await
        .expect("native background directory");
    let snapshot = service.cached().unwrap().unwrap();
    assert_eq!(
        snapshot.models()[0].capabilities().reasoning(),
        CodexCatalogCapabilityEvidence::Unknown
    );
    let account = store.account("acct_api").unwrap();
    assert_eq!(
        service.cached_account_models(&account).unwrap().unwrap(),
        ["z-unknown-reasoning", "vendor/model"]
    );
    let models = service
        .client_model_catalog(&client_scope(&[account]), OPENAI_PROTOCOL, false)
        .await
        .unwrap();
    assert_eq!(
        models
            .iter()
            .map(|model| model.model.as_str())
            .collect::<Vec<_>>(),
        ["z-unknown-reasoning", "vendor/model"]
    );
    for (model, expected) in models.iter().zip([original, second]) {
        let ProviderModelContent::Native(payload) = &model.content else {
            panic!("native model expected")
        };
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(payload.body()).unwrap(),
            expected
        );
    }
    upstream.verify().await;
}

#[tokio::test]
async fn failed_catalog_write_keeps_the_snapshot_and_retries_without_account_backoff() {
    let store = Arc::new(MemoryAccountStore::default());
    let account = seed_account(&store, "acct_write").await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(SequencedCatalogResponder {
            calls: Arc::new(AtomicUsize::new(0)),
            bodies: [
                br#"{"models":[{"slug":"before","display_name":"Before"}]}"#,
                br#"{"models":[{"slug":"after","display_name":"After"}]}"#,
            ],
        })
        .expect(3)
        .mount(&server)
        .await;
    let service = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    service.refresh_catalogs().await.unwrap();
    service.observe_response_etag(&account, "updated").unwrap();
    store.fail_catalog_write.store(true, Ordering::SeqCst);
    assert!(matches!(
        service.refresh_catalogs().await,
        Err(CodexCredentialCatalogError::Store(_))
    ));
    assert_eq!(
        service.cached_account_models(&account).unwrap().unwrap(),
        ["before"]
    );
    store.fail_catalog_write.store(false, Ordering::SeqCst);
    service.refresh_catalogs().await.unwrap();
    assert_eq!(
        service.cached_account_models(&account).unwrap().unwrap(),
        ["after"]
    );
    server.verify().await;
}

#[tokio::test]
async fn manual_catalog_recovery_releases_backoff_and_keeps_a_newer_etag() {
    let store = Arc::new(MemoryAccountStore::default());
    let account = seed_account(&store, "acct_manual").await;
    let healthy = seed_account(&store, "acct_healthy").await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .and(header("chatgpt-account-id", "chatgpt-acct_manual"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", r#""v1""#)
                .set_body_raw(OFFICIAL_FIXTURE, "application/json"),
        )
        .expect(4)
        .mount(&server)
        .await;
    let service = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    service.refresh_catalogs().await.unwrap();
    assert!(service.observe_response_etag(&account, "v2").unwrap());
    assert!(
        service
            .observe_response_etag(&healthy, "healthy-change")
            .unwrap()
    );
    service.wait_for_refresh().await;
    service.refresh_catalogs().await.unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
    assert!(service.cached_account_models(&account).unwrap().is_none());
    service.refresh_account_catalog(account.id()).await.unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        service.wait_for_refresh(),
    )
    .await
    .unwrap();
    service.refresh_catalogs().await.unwrap();
    assert!(!service.observe_response_etag(&account, "v2").unwrap());
    server.verify().await;
}

#[tokio::test]
async fn periodic_failure_arms_an_idle_catalog_worker_without_an_etag() {
    use std::time::Duration;
    let store = Arc::new(MemoryAccountStore::default());
    let account = seed_account(&store, "acct_periodic").await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(OFFICIAL_FIXTURE, "application/json"))
        .expect(1)
        .mount(&server)
        .await;
    let service = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    let wake = service.wait_for_refresh();
    tokio::pin!(wake);
    tokio::select! {
        biased;
        () = &mut wake => panic!("idle worker woke without a due account"),
        result = service.refresh_catalogs() => result.unwrap(),
    }
    tokio::time::pause();
    assert!(
        tokio::time::timeout(Duration::from_secs(59), &mut wake)
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(2), wake)
        .await
        .expect("periodic failure must arm the retry");
    tokio::time::resume();
    service.refresh_catalogs().await.unwrap();
    assert!(service.cached_account_models(&account).unwrap().is_some());
    server.verify().await;
}

async fn accept_catalog_request(listener: &TcpListener) -> TcpStream {
    let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("expected an upstream catalog request")
        .unwrap();
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("GET /codex/models?"));
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            return reader.into_inner();
        }
    }
}

const PARTIAL_CATALOG: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{";

async fn stalled_catalog<T>(
    listener: &TcpListener,
    request: impl Future<Output = T>,
    partial_body: bool,
) -> (T, u64) {
    tokio::pin!(request);
    let mut socket = tokio::select! {
        _ = &mut request => panic!("catalog request ended before reaching the upstream"),
        socket = accept_catalog_request(listener) => socket,
    };
    if partial_body {
        socket.write_all(PARTIAL_CATALOG).await.unwrap();
    }
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(35), request)
        .await
        .expect("stalled catalog request must release the connection");
    let elapsed = start.elapsed().as_secs();
    tokio::time::resume();
    (result, elapsed)
}

async fn send_slow_catalog(listener: &TcpListener) {
    let mut socket = accept_catalog_request(listener).await;
    socket.write_all(PARTIAL_CATALOG).await.unwrap();
    for chunk in [
        br#""models":"#.as_slice(),
        b"[",
        br#"{"slug":"#,
        br#""slow","#,
        br#""display_name":"#,
        br#""Slow"}"#,
        b"]}",
    ] {
        tokio::time::pause();
        tokio::time::sleep(Duration::from_secs(20)).await;
        tokio::time::resume();
        socket.write_all(chunk).await.unwrap();
    }
}

#[tokio::test]
async fn discovery_times_out_but_a_due_retry_can_publish_a_slow_catalog() {
    let store = Arc::new(MemoryAccountStore::default());
    let account = seed_account(&store, "acct_slow_retry").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let service = service_with_catalog_cache(&store, url, catalog_cache());

    let (scan, elapsed) = stalled_catalog(&listener, service.refresh_catalogs(), true).await;
    scan.unwrap();
    assert!((14..=15).contains(&elapsed));
    assert!(service.cached_account_models(&account).unwrap().is_none());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    let (retry, ()) = tokio::join!(service.refresh_catalogs(), send_slow_catalog(&listener));
    retry.unwrap();
    assert_eq!(
        service.cached_account_models(&account).unwrap().unwrap(),
        ["slow"]
    );
}

#[tokio::test]
async fn manual_refresh_tracks_body_progress_and_keeps_the_catalog_on_stall() {
    let store = Arc::new(MemoryAccountStore::default());
    let account = seed_account(&store, "acct_slow_manual").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let service = service_with_catalog_cache(&store, url, catalog_cache());
    let (miss, elapsed) = stalled_catalog(
        &listener,
        service.cached_or_refresh_account_catalog(&account),
        true,
    )
    .await;
    assert!(matches!(
        miss,
        Err(CodexCredentialCatalogError::Upstream { .. })
    ));
    assert!((14..=15).contains(&elapsed));

    let (refresh, ()) = tokio::join!(
        service.refresh_account_catalog(account.id()),
        send_slow_catalog(&listener)
    );
    assert_eq!(refresh.unwrap().models(), ["slow"]);
    for partial_body in [false, true] {
        let (refresh, elapsed) = stalled_catalog(
            &listener,
            service.refresh_account_catalog(account.id()),
            partial_body,
        )
        .await;
        assert!(matches!(
            refresh,
            Err(CodexCredentialCatalogError::Upstream { .. })
        ));
        assert!((29..=30).contains(&elapsed));
        assert_eq!(
            service.cached_account_models(&account).unwrap().unwrap(),
            ["slow"]
        );
    }
}

struct CatalogNoopCredentialState;

impl gateway_core::provider_ports::ProviderCredentialStatePort for CatalogNoopCredentialState {
    fn replace(
        &self,
        _: gateway_core::provider_ports::ProviderCredentialState,
    ) -> futures::future::BoxFuture<'_, Result<(), gateway_core::provider_ports::ProviderStoreError>>
    {
        Box::pin(async { Ok(()) })
    }

    fn read<'a>(
        &'a self,
        _: &'a ProviderAccountId,
    ) -> futures::future::BoxFuture<
        'a,
        Result<
            Option<gateway_core::provider_ports::ProviderCredentialState>,
            gateway_core::provider_ports::ProviderStoreError,
        >,
    > {
        Box::pin(async { Ok(None) })
    }

    fn clear<'a>(
        &'a self,
        _: &'a ProviderAccountId,
    ) -> futures::future::BoxFuture<
        'a,
        Result<bool, gateway_core::provider_ports::ProviderStoreError>,
    > {
        Box::pin(async { Ok(false) })
    }

    fn record_refresh_backoff<'a>(
        &'a self,
        _: &'a ProviderAccountId,
        _: Duration,
    ) -> futures::future::BoxFuture<'a, Result<u32, gateway_core::provider_ports::ProviderStoreError>>
    {
        Box::pin(async { Ok(0) })
    }

    fn clear_refresh_backoff<'a>(
        &'a self,
        _: &'a ProviderAccountId,
    ) -> futures::future::BoxFuture<'a, Result<(), gateway_core::provider_ports::ProviderStoreError>>
    {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn catalog_401_expires_access_token_and_wakes_immediate_refresh_while_500_does_not() {
    let models_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {"code": "token_revoked"}
        })))
        .mount(&models_server)
        .await;
    let oauth_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {"code": "refresh_token_invalidated", "message": "revoked"}
        })))
        .mount(&oauth_server)
        .await;

    let store = Arc::new(MemoryAccountStore::default());
    let account_id = "acct_catalog_401_wakeup";
    let mut verified_account = profile("chatgpt-catalog-401-wakeup");
    verified_account.access_token_expires_at = Some(Utc::now() + chrono::Duration::days(1));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret("token-catalog-401-wakeup"),
            verified_account,
            next_refresh_at: None,
            enabled: true,
        })
        .await;

    let refresher = Arc::new(
        provider_openai::credential::token_client::OpenAiTokenClient::new(
            reqwest::Client::builder().no_proxy().build().unwrap(),
            provider_openai::credential::token_client::TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", oauth_server.uri()),
            },
            CodexWireProfileState::new(CodexWireProfile::default()),
            crate::support::runtime_policy(),
        ),
    );
    let refresh = Arc::new(
        provider_openai::credential::CodexCredentialRefreshService::new(
            store.repository(),
            refresher,
            Arc::new(crate::support::TestLeaseCoordinator::default()),
            Arc::new(CatalogNoopCredentialState),
            crate::support::runtime_policy(),
            Arc::new(crate::RecordingDiagnostics::default()),
        ),
    );
    let catalog = service_with_catalog_cache(&store, models_server.uri(), catalog_cache());
    catalog.bind_oauth_refresh(refresh);

    let err = catalog
        .refresh_account_catalog(&ProviderAccountId::new(account_id).unwrap())
        .await;
    assert!(matches!(
        err,
        Err(CodexCredentialCatalogError::Upstream {
            status: Some(401),
            ..
        })
    ));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if store.account(account_id).unwrap().credential_state()
            == gateway_core::account::CredentialState::Expired
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "catalog 401 should wake immediate OAuth refresh"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let requests = oauth_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        String::from_utf8_lossy(&requests[0].body).contains("unauthorized_recovery"),
        "expected unauthorized_recovery refresh reason"
    );

    // Non-401 (500) must not expire AT or wake OAuth refresh
    let server_500 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
        .mount(&server_500)
        .await;
    let oauth_500 = MockServer::start().await;
    let store_500 = Arc::new(MemoryAccountStore::default());
    let id_500 = "acct_catalog_500_no_wakeup";
    let mut verified_500 = profile("chatgpt-catalog-500-no-wakeup");
    verified_500.access_token_expires_at = Some(Utc::now() + chrono::Duration::days(1));
    store_500
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: id_500.to_owned(),
            name: id_500.to_owned(),
            secret: secret("token-catalog-500-no-wakeup"),
            verified_account: verified_500,
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let refresher_500 = Arc::new(
        provider_openai::credential::token_client::OpenAiTokenClient::new(
            reqwest::Client::builder().no_proxy().build().unwrap(),
            provider_openai::credential::token_client::TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", oauth_500.uri()),
            },
            CodexWireProfileState::new(CodexWireProfile::default()),
            crate::support::runtime_policy(),
        ),
    );
    let refresh_500 = Arc::new(
        provider_openai::credential::CodexCredentialRefreshService::new(
            store_500.repository(),
            refresher_500,
            Arc::new(crate::support::TestLeaseCoordinator::default()),
            Arc::new(CatalogNoopCredentialState),
            crate::support::runtime_policy(),
            Arc::new(crate::RecordingDiagnostics::default()),
        ),
    );
    let catalog_500 = service_with_catalog_cache(&store_500, server_500.uri(), catalog_cache());
    catalog_500.bind_oauth_refresh(refresh_500);
    let err_500 = catalog_500
        .refresh_account_catalog(&ProviderAccountId::new(id_500).unwrap())
        .await;
    assert!(matches!(
        err_500,
        Err(CodexCredentialCatalogError::Upstream {
            status: Some(500),
            ..
        })
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(oauth_500.received_requests().await.unwrap().is_empty());
    assert_eq!(
        store_500.account(id_500).unwrap().credential_state(),
        gateway_core::account::CredentialState::Ready
    );
}

#[derive(Clone)]
struct ProxyRecord {
    proxy: &'static str,
    account_header: String,
    started: tokio::time::Instant,
    finished: tokio::time::Instant,
}

async fn spawn_recording_http_proxy(
    label: &'static str,
    body: Vec<u8>,
    delay: Duration,
    records: Arc<std::sync::Mutex<Vec<ProxyRecord>>>,
    max_in_flight: Arc<AtomicUsize>,
    global_in_flight: Arc<AtomicUsize>,
    global_max_in_flight: Arc<AtomicUsize>,
) -> gateway_core::account::OutboundProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let local_in_flight = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            let records = Arc::clone(&records);
            let local_in_flight = Arc::clone(&local_in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let global_in_flight = Arc::clone(&global_in_flight);
            let global_max_in_flight = Arc::clone(&global_max_in_flight);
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
                let local_cur = local_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                max_in_flight.fetch_max(local_cur, Ordering::SeqCst);
                let global_cur = global_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                global_max_in_flight.fetch_max(global_cur, Ordering::SeqCst);

                tokio::time::sleep(delay).await;
                let finished = tokio::time::Instant::now();

                local_in_flight.fetch_sub(1, Ordering::SeqCst);
                global_in_flight.fetch_sub(1, Ordering::SeqCst);
                records.lock().unwrap().push(ProxyRecord {
                    proxy: label,
                    account_header,
                    started,
                    finished,
                });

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

#[tokio::test]
async fn catalog_refresh_staggers_same_egress_and_runs_distinct_egresses_concurrently() {
    let records = Arc::new(std::sync::Mutex::new(Vec::new()));
    let p1_max = Arc::new(AtomicUsize::new(0));
    let p2_max = Arc::new(AtomicUsize::new(0));
    let global_cur = Arc::new(AtomicUsize::new(0));
    let global_max = Arc::new(AtomicUsize::new(0));
    let proxy_1 = spawn_recording_http_proxy(
        "p1",
        OFFICIAL_FIXTURE.to_vec(),
        Duration::from_millis(80),
        Arc::clone(&records),
        Arc::clone(&p1_max),
        Arc::clone(&global_cur),
        Arc::clone(&global_max),
    )
    .await;
    let proxy_2 = spawn_recording_http_proxy(
        "p2",
        OFFICIAL_FIXTURE.to_vec(),
        Duration::from_millis(80),
        Arc::clone(&records),
        Arc::clone(&p2_max),
        Arc::clone(&global_cur),
        Arc::clone(&global_max),
    )
    .await;

    let store = Arc::new(MemoryAccountStore::default());
    for (id, proxy) in [
        ("acct_cat_p1_a", &proxy_1),
        ("acct_cat_p1_b", &proxy_1),
        ("acct_cat_p2_a", &proxy_2),
        ("acct_cat_p2_b", &proxy_2),
    ] {
        seed_account(&store, id).await;
        store.set_egress(id, Some(proxy.clone()), None);
    }

    let service = service_with_catalog_cache(
        &store,
        "http://catalog-origin.invalid".to_owned(),
        catalog_cache(),
    )
    .with_refresh_spacing(Duration::from_millis(10))
    .with_egress_spacing(Duration::from_millis(160));
    service.restore().await.unwrap();
    service.refresh_catalogs().await.unwrap();

    assert_eq!(
        p1_max.load(Ordering::SeqCst),
        1,
        "proxy 1 must be serialized"
    );
    assert_eq!(
        p2_max.load(Ordering::SeqCst),
        1,
        "proxy 2 must be serialized"
    );
    assert!(
        global_max.load(Ordering::SeqCst) >= 2,
        "distinct egresses should still refresh concurrently"
    );

    let captured = records.lock().unwrap();
    assert_eq!(captured.len(), 4);
    for label in ["p1", "p2"] {
        let mut lane: Vec<_> = captured.iter().filter(|r| r.proxy == label).collect();
        lane.sort_by_key(|r| r.started);
        assert_eq!(lane.len(), 2);
        let gap = lane[1].started.saturating_duration_since(lane[0].finished);
        assert!(
            gap >= Duration::from_millis(120),
            "expected egress {label} spacing gap >= 120ms, got {gap:?} (accounts {} -> {})",
            lane[0].account_header,
            lane[1].account_header
        );
    }
}

#[tokio::test]
async fn catalog_refresh_self_401_invalidation_avoids_concurrent_update_while_external_still_fails()
{
    use gateway_core::account::AccountCatalogObservation;

    // 第一部分：同轮 refresh_catalogs() 内 acct_revoked 触发 401 -> 立即刷新 -> 终态失效，
    // 在 acct_scan_ok 尚未返回前就完成 invalidate_accounts_for_scan 并驱逐 acct_scan_revoked；
    // 随后 acct_scan_ok 返回时不得报错 ConcurrentUpdate，且 acct_revoked 不得被复活或重新退避
    let models_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .and(header("chatgpt-account-id", "chatgpt-acct_scan_revoked"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {"code": "token_revoked"}
        })))
        .mount(&models_server)
        .await;
    let oauth_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {"code": "refresh_token_invalidated", "message": "revoked"}
        })))
        .mount(&oauth_server)
        .await;

    // acct_scan_ok 走独立代理出口，确保与直连的 acct_scan_revoked 并发执行；
    // 代理在收到放行信号前挂起响应，保证自失效严格发生在 acct_scan_ok 合并之前
    let ok_started = Arc::new(tokio::sync::Notify::new());
    let ok_release = Arc::new(tokio::sync::Notify::new());
    let ok_proxy = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ok_started = Arc::clone(&ok_started);
        let ok_release = Arc::clone(&ok_release);
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            ok_started.notify_one();
            ok_release.notified().await;
            let mut socket = reader.into_inner();
            let header = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                OFFICIAL_FIXTURE.len()
            );
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(OFFICIAL_FIXTURE).await;
            let _ = socket.shutdown().await;
        });
        gateway_core::account::OutboundProxy::parse(&format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
    };

    let store = Arc::new(MemoryAccountStore::default());
    let mut verified_revoked = profile("chatgpt-acct_scan_revoked");
    verified_revoked.access_token_expires_at = Some(Utc::now() + chrono::Duration::days(1));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_scan_revoked".to_owned(),
            name: "acct_scan_revoked".to_owned(),
            secret: secret("tok-scan-revoked"),
            verified_account: verified_revoked,
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let revoked_account = store.account("acct_scan_revoked").unwrap();
    // 预置旧目录（超过 1h 已到期），验证自失效确实会在同轮中立即驱逐旧条目
    let stale_document = [&[0_u8][..], OFFICIAL_FIXTURE].concat();
    assert!(
        store
            .save_account_catalog(
                &AccountCatalogObservation {
                    account_id: revoked_account.id().clone(),
                    revision: revoked_account.revision(),
                    plan: revoked_account.plan_type().map(str::to_owned),
                    observed_at: std::time::SystemTime::now() - Duration::from_mins(361),
                    etag: None,
                },
                &stale_document,
            )
            .await
            .unwrap()
    );
    let ok_account = seed_account(&store, "acct_scan_ok").await;
    store.set_egress("acct_scan_ok", Some(ok_proxy), None);

    let refresher = Arc::new(
        provider_openai::credential::token_client::OpenAiTokenClient::new(
            reqwest::Client::builder().no_proxy().build().unwrap(),
            provider_openai::credential::token_client::TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", oauth_server.uri()),
            },
            CodexWireProfileState::new(CodexWireProfile::default()),
            crate::support::runtime_policy(),
        ),
    );
    let refresh = Arc::new(
        provider_openai::credential::CodexCredentialRefreshService::new(
            store.repository(),
            refresher,
            Arc::new(crate::support::TestLeaseCoordinator::default()),
            Arc::new(CatalogNoopCredentialState),
            crate::support::runtime_policy(),
            Arc::new(crate::RecordingDiagnostics::default()),
        ),
    );
    let catalog = Arc::new(
        service_with_catalog_cache(&store, models_server.uri(), catalog_cache())
            .with_egress_spacing(Duration::ZERO),
    );
    catalog.bind_oauth_refresh(refresh);
    catalog.restore().await.unwrap();
    assert!(
        catalog
            .cached()
            .unwrap()
            .unwrap()
            .account_models(&revoked_account)
            .is_some()
    );

    let scan = tokio::spawn({
        let catalog = Arc::clone(&catalog);
        async move { catalog.refresh_catalogs().await }
    });
    ok_started.notified().await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let evicted = catalog
            .cached()
            .unwrap()
            .is_none_or(|snap| snap.account_models(&revoked_account).is_none());
        let expired = store
            .account("acct_scan_revoked")
            .unwrap()
            .credential_state()
            == gateway_core::account::CredentialState::Expired;
        if evicted && expired {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "immediate OAuth refresh should evict revoked catalog entry while scan is still active"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ok_release.notify_one();
    scan.await
        .unwrap()
        .expect("self-triggered 401 invalidation must not raise ConcurrentUpdate");

    let snapshot = catalog.cached().unwrap().expect("snapshot published");
    assert!(
        snapshot.account_models(&ok_account).is_some(),
        "healthy peer catalog must still be published"
    );
    assert!(
        snapshot.account_models(&revoked_account).is_none(),
        "revoked account must remain evicted"
    );

    // 第二部分：外部并发 invalidate_accounts 仍须触发 ConcurrentUpdate 保护
    let ext_server = MockServer::start().await;
    let ext_started = Arc::new(tokio::sync::Notify::new());
    let ext_started_hook = Arc::clone(&ext_started);
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(move |_: &Request| {
            ext_started_hook.notify_one();
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(200))
                .set_body_raw(OFFICIAL_FIXTURE.to_vec(), "application/json")
        })
        .mount(&ext_server)
        .await;
    let ext_store = Arc::new(MemoryAccountStore::default());
    seed_account(&ext_store, "acct_ext_ok").await;
    let ext_other = seed_account(&ext_store, "acct_ext_other").await;
    let ext_catalog = Arc::new(
        service_with_catalog_cache(&ext_store, ext_server.uri(), catalog_cache())
            .with_egress_spacing(Duration::ZERO),
    );
    ext_catalog.restore().await.unwrap();
    let inv = tokio::spawn({
        let ext_catalog = Arc::clone(&ext_catalog);
        let ext_other_id = ext_other.id().clone();
        async move {
            ext_started.notified().await;
            ext_catalog.invalidate_accounts(&[ext_other_id]).await
        }
    });
    let err = ext_catalog.refresh_catalogs().await;
    inv.await.unwrap().unwrap();
    assert!(
        matches!(err, Err(CodexCredentialCatalogError::ConcurrentUpdate)),
        "external invalidation must still return ConcurrentUpdate, got {err:?}"
    );
}

#[tokio::test]
async fn credential_revision_conflict_skips_only_conflicting_account_and_reschedules() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(OFFICIAL_FIXTURE.to_vec(), "application/json"),
        )
        .mount(&server)
        .await;

    let store = Arc::new(MemoryAccountStore::default());
    let conflict_id = ProviderAccountId::new("acct_rev_conflict").unwrap();
    let _conflict_v1 = seed_account(&store, "acct_rev_conflict").await;
    let ok_account = seed_account(&store, "acct_rev_ok").await;

    let bumped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_target = conflict_id.clone();
    let hook_bumped = Arc::clone(&bumped);
    store.on_credential_load(Arc::new(move |store, account_id, _| {
        let target = hook_target.clone();
        let bumped = Arc::clone(&hook_bumped);
        Box::pin(async move {
            if *account_id == target && !bumped.swap(true, std::sync::atomic::Ordering::SeqCst) {
                let loaded = store.load_current_credential(account_id).await?;
                let _ = store
                    .compare_and_swap_session_data(&loaded.account, loaded.credential)
                    .await?;
            }
            Ok(())
        })
    }));

    let catalog = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    catalog.restore().await.unwrap();

    catalog
        .refresh_catalogs()
        .await
        .expect("single-account credential revision conflict must not fail the refresh cycle");

    let snapshot = catalog.cached().unwrap().expect("snapshot published");
    assert!(
        snapshot.account_models(&ok_account).is_some(),
        "healthy peer catalog must still be published in the same cycle"
    );
    let conflict_v2 = store.account("acct_rev_conflict").unwrap();
    assert_eq!(conflict_v2.revision().get(), 2);
    assert!(
        snapshot.account_models(&conflict_v2).is_none(),
        "conflicting account waits for the rescheduled scan at its new revision"
    );

    tokio::time::timeout(Duration::from_secs(1), catalog.wait_for_refresh())
        .await
        .expect("revision conflict must schedule a follow-up refresh");

    catalog
        .refresh_catalogs()
        .await
        .expect("rescheduled scan must refresh the updated revision cleanly");
    let snapshot = catalog.cached().unwrap().expect("snapshot updated");
    assert!(
        snapshot.account_models(&conflict_v2).is_some(),
        "updated revision must be cached on the follow-up scan"
    );
}

#[tokio::test]
async fn invalid_account_client_profile_defers_only_bad_account_without_failing_cycle() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"ok-v1\"")
                .set_body_bytes(OFFICIAL_FIXTURE),
        )
        .mount(&server)
        .await;

    let store = Arc::new(MemoryAccountStore::default());
    let bad_account = seed_account(&store, "acct_bad_profile").await;
    let ok_account = seed_account(&store, "acct_good_profile").await;
    let bad_doc = gateway_core::account::OpaqueProviderData::new(
        serde_json::json!({"mode": "passthrough"})
            .as_object()
            .unwrap()
            .clone(),
    );
    store.set_client_profile("acct_bad_profile", Some(bad_doc));

    let catalog = service_with_catalog_cache(&store, server.uri(), catalog_cache())
        .with_egress_spacing(Duration::ZERO);
    catalog.restore().await.unwrap();

    catalog
        .refresh_catalogs()
        .await
        .expect("single-account invalid client_profile must not abort catalog cycle");
    let snapshot = catalog.cached().unwrap().expect("snapshot published");
    assert!(snapshot.account_models(&ok_account).is_some());
    assert!(snapshot.account_models(&bad_account).is_none());
}
