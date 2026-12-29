//! 验证 Responses 上游传输选择、HTTP 连接复用、压缩请求与 WS 连接约束

use super::*;
use crate::transport::read_http_request_with_body;

fn etag_provider(
    store: &Arc<MemoryAccountStore>,
    base_url: String,
) -> (Arc<CodexProvider>, Arc<CodexCredentialCatalogService>) {
    let (provider, _, _, catalog) = provider_and_quota_with_runtime_ports(
        store,
        Arc::new(MemorySessionAffinity::default()),
        base_url,
        Arc::new(TestLeaseCoordinator::default()),
        0,
        Arc::new(MemoryCooldownPort::new()),
        crate::support::runtime_policy(),
    );
    (provider, catalog)
}

const ETAG_ACCOUNT: &str = "acct_provider_contract";
const CATALOG_TAG: &str = r#""catalog-a""#;

async fn send_http_etag(
    provider: &Arc<CodexProvider>,
    server: &MockServer,
    tag: &'static str,
    full: bool,
) {
    let mut response = ResponseTemplate::new(200)
        .insert_header("x-model-etag", tag)
        .set_body_raw(CAPTURE_COMPLETED_SSE, "text/event-stream");
    if full {
        response = response.insert_header("x-models-etag", CATALOG_TAG);
    }
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(response)
        .up_to_n_times(1)
        .expect(1)
        .mount(server)
        .await;
    let mut stream = provider
        .clone()
        .execute(
            planned_request("openai", http_generate_operation()),
            context("req_http_etag", CancellationToken::new()),
        )
        .await
        .unwrap();
    let mut forwarded = false;
    while let Some(event) = stream.next().await {
        if let Some(observation) = event.unwrap().response_observation() {
            forwarded |= observation.client_headers().iter().any(|header| {
                header.name() == "x-model-etag" && header.value().as_ref() == tag.as_bytes()
            });
        }
    }
    assert!(forwarded);
}

#[tokio::test]
async fn http_model_etag_never_renews_a_catalog_or_overrides_its_etag() {
    use gateway_core::account::AccountCatalogObservation;
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, ETAG_ACCOUNT).await;
    let account = store.account(ETAG_ACCOUNT).unwrap();
    let row = json!({"models":[{"slug":"gpt-5.4","display_name":"Test","model_etag":"row-a"}]});
    let mut document = vec![0];
    serde_json::to_writer(&mut document, &row).unwrap();
    store
        .save_account_catalog(
            &AccountCatalogObservation {
                account_id: account.id().clone(),
                revision: account.revision(),
                plan: account.plan_type().map(str::to_owned),
                etag: Some(CATALOG_TAG.to_owned()),
                observed_at: SystemTime::now() - Duration::from_hours(6) - Duration::from_mins(1),
            },
            &document,
        )
        .await
        .unwrap();
    let server = MockServer::start().await;
    let (provider, catalog) = etag_provider(&store, server.uri());
    catalog.restore().await.unwrap();
    Mock::given(method("GET"))
        .and(path("/codex/models"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", CATALOG_TAG)
                .set_body_json(row),
        )
        .expect(1)
        .mount(&server)
        .await;
    // 同一模型的版本匹配不能阻止过期刷新，目录版本匹配优先于同帧的单模型变化
    for (tag, full) in [("row-a", false), ("row-a", false), ("row-b", true)] {
        send_http_etag(&provider, &server, tag, full).await;
        catalog.refresh_catalogs().await.unwrap();
        server.verify().await;
    }
}

#[tokio::test]
async fn http_model_etag_coalesces_changes_during_account_backoff() {
    let store = Arc::new(MemoryAccountStore::default());
    for (id, tag) in [(ETAG_ACCOUNT, None), ("acct_other", Some("row-b"))] {
        create_account(&store, id).await;
        seed_account_catalog(
            &store,
            id,
            0,
            json!({"models":[
                {"slug":"gpt-5.4","display_name":"Test","model_etag":tag}
            ]}),
        )
        .await;
    }
    let server = MockServer::start().await;
    let (provider, catalog) = etag_provider(&store, server.uri());
    catalog.restore().await.unwrap();
    for (priority, response) in [
        (1, ResponseTemplate::new(503)),
        (
            2,
            ResponseTemplate::new(200).set_body_json(json!({"models":[
                {"slug":"gpt-5.4","display_name":"Updated","model_etag":"row-c"}
            ]})),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path("/codex/models"))
            .and(header(
                "chatgpt-account-id",
                format!("chatgpt-{ETAG_ACCOUNT}"),
            ))
            .respond_with(response)
            .with_priority(priority)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
    }
    send_http_etag(&provider, &server, "row-b", false).await;
    timeout(Duration::from_secs(1), catalog.wait_for_refresh())
        .await
        .unwrap();
    catalog.refresh_catalogs().await.unwrap();
    send_http_etag(&provider, &server, "row-c", false).await;
    catalog.refresh_catalogs().await.unwrap();
    tokio::time::pause();
    assert!(
        timeout(Duration::from_secs(59), catalog.wait_for_refresh())
            .await
            .is_err()
    );
    timeout(Duration::from_secs(2), catalog.wait_for_refresh())
        .await
        .unwrap();
    tokio::time::resume();
    catalog.refresh_catalogs().await.unwrap();
    server.verify().await;
    let saved = store
        .load_account_catalogs(&ProviderKind::new("openai").unwrap())
        .await
        .unwrap();
    assert!(
        saved
            .iter()
            .flat_map(|group| &group.accounts)
            .all(|row| row.etag.is_none())
    );
    let (provider, restored) = etag_provider(&store, server.uri());
    restored.restore().await.unwrap();
    send_http_etag(&provider, &server, "row-c", false).await;
    restored.refresh_catalogs().await.unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/codex/models")
            .count(),
        2
    );
}

#[tokio::test]
async fn websocket_etag_observes_only_codex_metadata_for_the_sent_model() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, ETAG_ACCOUNT).await;
    seed_account_catalog(
        &store,
        ETAG_ACCOUNT,
        0,
        json!({"models":[
            {"slug":"gpt-5.4","display_name":"Test","model_etag":"row-a"}
        ]}),
    )
    .await;
    for (kind, headers, refresh) in [
        ("response.metadata", json!({"x-model-etag":"row-b"}), false),
        (
            "codex.response.metadata",
            json!({"x-model-etag":["row-b"]}),
            false,
        ),
        (
            "codex.response.metadata",
            json!({"x-model-etag":"row-a"}),
            false,
        ),
        (
            "codex.response.metadata",
            json!({"X-Model-Etag":"row-b"}),
            true,
        ),
        (
            "codex.response.metadata",
            json!({"x-models-etag":"catalog-b"}),
            true,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (provider, catalog) =
            etag_provider(&store, format!("http://{}", listener.local_addr().unwrap()));
        catalog.restore().await.unwrap();
        let metadata = json!({"type":kind,"headers":headers});
        let upstream = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = accept_codex_test_websocket(socket).await;
            let request = ws.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
            assert_eq!(request["model"], "gpt-5.4");
            for event in [
                metadata.clone(),
                json!({"type":"response.completed","response":{"id":"resp_etag","model":"reported","status":"completed","output":[]}}),
            ] {
                ws.send(Message::Text(event.to_string().into()))
                    .await
                    .unwrap();
            }
        };
        let downstream = async {
            let operation = Operation::Generate(request(
                json!({"model":"public-alias","input":"hello"}),
                Map::from_iter([("use_websocket".to_owned(), json!(true))]),
            ));
            let mut stream = provider
                .execute(
                    planned_request("openai", operation),
                    context("req_ws_etag", CancellationToken::new()),
                )
                .await
                .unwrap();
            let mut forwarded = false;
            while let Some(event) = stream.next().await {
                if let Some(wire) = event.unwrap().wire_event() {
                    forwarded |= wire.data() == &metadata;
                }
            }
            assert!(forwarded);
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(upstream, downstream)
        })
        .await
        .unwrap();
        tokio::time::pause();
        assert_eq!(
            timeout(Duration::from_secs(1), catalog.wait_for_refresh())
                .await
                .is_ok(),
            refresh,
            "{metadata}"
        );
        tokio::time::resume();
    }
}

async fn receive_completed(provider: Arc<CodexProvider>, id: &str) {
    let mut stream = provider
        .execute(
            planned_request("openai", http_generate_operation()),
            context(id, CancellationToken::new()),
        )
        .await
        .unwrap();
    while let Some(event) = stream.next().await {
        let event = event.unwrap();
        if event
            .canonical_facts()
            .iter()
            .any(|fact| matches!(fact, GatewayEvent::Completed(_)))
        {
            assert_eq!(
                event.wire_event().unwrap().data()["x_extension"],
                "preserved"
            );
            return;
        }
    }
    panic!("missing completed response");
}

async fn chunked_upstream() -> (
    Arc<CodexProvider>,
    Arc<CodexCredentialQuotaService>,
    TcpListener,
) {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_provider_contract").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (provider, quota) = provider_and_quota_with_affinity_and_base_url_and_leases(
        &store,
        Arc::new(MemorySessionAffinity::default()),
        format!("http://{}", listener.local_addr().unwrap()),
        Arc::new(TestLeaseCoordinator::default()),
        0,
    );
    (provider, quota, listener)
}

#[tokio::test]
async fn http_stream_setup_deadline_covers_headers_and_incomplete_errors_without_replay() {
    for partial_error in [false, true] {
        let (provider, _quota, listener) = chunked_upstream().await;
        let mut stream = provider
            .execute(
                planned_request("openai", http_generate_operation()),
                context("req_http_setup", CancellationToken::new()),
            )
            .await
            .unwrap();
        let failure = async {
            let mut observation = None;
            while let Some(event) = stream.next().await {
                match event {
                    Ok(event) => {
                        if let Some(current) = event.response_observation() {
                            observation = Some(current.clone());
                        }
                    }
                    Err(error) => return (error, observation),
                }
            }
            panic!("expected HTTP stream setup timeout");
        };
        tokio::pin!(failure);
        let mut socket = tokio::select! {
            _ = &mut failure => panic!("request failed before upload"),
            socket = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_http_request_with_body(&mut socket).await;
                socket
            } => socket,
        };
        tokio::time::pause();
        assert!(
            timeout(Duration::from_secs(240), &mut failure)
                .await
                .is_err()
        );
        if partial_error {
            socket
                .write_all(
                    concat!(
                        "HTTP/1.1 429 Too Many Requests\r\ncontent-length: 4096\r\n",
                        "x-request-id: req-stalled\r\nx-codex-turn-state: test-state\r\n",
                        "retry-after: 99\r\nconnection: close\r\n\r\n",
                        "{\"error\":{\"message\":\"synthetic-private",
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
        // 第 240 秒收到错误响应头后，正文只剩 60 秒，不重新计时
        assert!(
            timeout(Duration::from_secs(59), &mut failure)
                .await
                .is_err()
        );
        let (error, observation) = timeout(Duration::from_secs(2), failure)
            .await
            .expect("shared 300 second setup deadline");
        tokio::time::resume();

        assert_eq!(error.kind(), ProviderErrorKind::Timeout);
        assert_eq!(error.send_state(), UpstreamSendState::Ambiguous);
        assert!(!error.replay_is_safe());
        assert!(error.pre_delivery_retry().is_none());
        assert!(error.retry_after().is_none());
        assert!(error.client_visible_upstream_response().is_none());
        assert!(error.raw_upstream_error().is_none());
        let diagnostic = error.diagnostic().unwrap();
        assert_eq!(diagnostic.code(), Some("http_timeout"));
        assert_eq!(
            diagnostic.stage(),
            Some(if partial_error { "receive" } else { "exchange" })
        );
        assert!(!diagnostic.as_str().contains("synthetic-private"));
        let observation = observation.expect("HTTP transport observation");
        assert_eq!(error.upstream_status(), partial_error.then_some(429));
        assert_eq!(observation.status_code(), error.upstream_status());
        assert_eq!(
            error.upstream_request_id().map(|id| id.as_str()),
            partial_error.then_some("req-stalled")
        );
        assert_eq!(observation.request_id(), error.upstream_request_id());
        if partial_error {
            assert!(observation.client_headers().iter().any(|header| {
                header.name() == "x-codex-turn-state" && header.value().as_ref() == b"test-state"
            }));
        }
    }
}

async fn start_chunked_completion(socket: &mut TcpStream, encoding: Option<&str>) -> String {
    let request = read_http_request_with_body(socket).await;
    assert!(request.starts_with(b"POST /codex/responses HTTP/1.1"));
    let headers = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream\r\n",
        "Transfer-Encoding: chunked\r\n",
    );
    socket.write_all(headers.as_bytes()).await.unwrap();
    if let Some(encoding) = encoding {
        socket
            .write_all(format!("Content-Encoding: {encoding}\r\n").as_bytes())
            .await
            .unwrap();
    }
    socket.write_all(b"\r\n").await.unwrap();
    let response =
        json!({"id":"resp_chunked", "model":"gpt-5.4", "status":"completed", "output":[]});
    let created =
        json!({"type":"response.created","response":{"id":"resp_chunked","model":"gpt-5.4"}});
    let completed =
        json!({"type":"response.completed","response":response,"x_extension":"preserved"});
    format!("data: {created}\n\ndata: {completed}\n\n")
}

async fn write_chunked_completion(socket: &mut TcpStream) {
    let body = start_chunked_completion(socket, None).await;
    write_http_chunk(socket, &body).await;
}

async fn accept_chunked_response(listener: &TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    socket.set_nodelay(true).unwrap();
    write_chunked_completion(&mut socket).await;
    socket
}

async fn completed_before_final_chunk() -> (Arc<CodexProvider>, TcpListener, TcpStream) {
    let (provider, _, listener) = chunked_upstream().await;
    // 先交付完成事件并释放消费端，随后上游才会写入结束块
    let ((), socket) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            receive_completed(provider.clone(), "req_first"),
            accept_chunked_response(&listener)
        )
    })
    .await
    .unwrap();
    (provider, listener, socket)
}

async fn assert_reused(provider: Arc<CodexProvider>, listener: TcpListener, mut socket: TcpStream) {
    let upstream = async {
        tokio::select! {
            () = write_chunked_completion(&mut socket) => {},
            _ = listener.accept() => panic!("second request opened a new connection"),
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(receive_completed(provider, "req_second"), upstream);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn chunked_responses_reuse_http_connection_after_a_late_split_done() {
    let (provider, listener, mut socket) = completed_before_final_chunk().await;
    write_http_chunk(&mut socket, "data: [DO").await;
    write_http_chunk(&mut socket, "NE]\r\n\r\n").await;
    socket.write_all(b"0\r\n\r\n").await.unwrap();
    // 让 HTTP 驱动读到 EOF 并将连接放回空闲池
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_reused(provider, listener, socket).await;
}

#[tokio::test]
async fn compressed_sse_delivers_before_the_footer_and_reuses_the_connection() {
    for encoding in ["gzip", "zstd"] {
        let (provider, _, listener) = chunked_upstream().await;
        let upstream = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let body = start_chunked_completion(&mut socket, Some(encoding)).await;
            // 只送出 flush 的数据，等调用方收到终态后才发送压缩尾部和结束块
            let (bytes, split) = if encoding == "gzip" {
                let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                encoder.write_all(body.as_bytes()).unwrap();
                encoder.flush().unwrap();
                let split = encoder.get_ref().len();
                (encoder.finish().unwrap(), split)
            } else {
                let mut encoder = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
                encoder.write_all(body.as_bytes()).unwrap();
                encoder.flush().unwrap();
                let split = encoder.get_ref().len();
                (encoder.finish().unwrap(), split)
            };
            write_http_chunk_bytes(&mut socket, &bytes[..split]).await;
            (socket, bytes, split)
        };
        let ((), (mut socket, bytes, split)) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                receive_completed(provider.clone(), "req_compressed"),
                upstream
            )
        })
        .await
        .expect("SSE must not wait for the compression footer");
        assert!(bytes.len() > split);
        write_http_chunk_bytes(&mut socket, &bytes[split..]).await;
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_reused(provider, listener, socket).await;
    }
}

#[tokio::test]
async fn generation_reuses_warmup_connection_after_a_late_final_chunk() {
    let (provider, quota, listener) = chunked_upstream().await;
    let upstream = async {
        let mut socket = accept_chunked_response(&listener).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        socket
    };
    let (summary, socket) = timeout(Duration::from_secs(5), async {
        tokio::join!(quota.execute_warmup("gpt-5.4"), upstream)
    })
    .await
    .unwrap();
    assert_eq!(summary.unwrap().warmed_up, 1);
    assert_reused(provider, listener, socket).await;
}

#[tokio::test]
async fn stalled_final_chunk_releases_the_http_connection() {
    let (_provider, _listener, mut socket) = completed_before_final_chunk().await;
    let mut byte = [0];
    let read = timeout(Duration::from_secs(1), socket.read(&mut byte))
        .await
        .expect("bounded wait for final chunk");
    assert_eq!(read.unwrap(), 0);
}

#[tokio::test]
async fn excess_tail_across_chunks_closes_before_the_final_chunk_timeout() {
    let (_provider, _listener, mut socket) = completed_before_final_chunk().await;
    socket
        .write_all(b"9\r\ndata: [DO\r\n8\r\nNE]\r\n\r\n!\r\n")
        .await
        .unwrap();
    let mut byte = [0];
    let read = timeout(Duration::from_millis(75), socket.read(&mut byte))
        .await
        .expect("oversized tail should stop reading immediately");
    // 超限后关闭时，若内核还有未读的分块边界，服务端会收到 RST
    match read {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected a closed connection, got {other:?}"),
    }
}

fn compaction_body() -> Value {
    json!({
        "model": "gpt-5.4", "stream": true, "store": false,
        "input": [{"role": "user", "content": "Summarize this conversation."}]
    })
}

fn request(body: Value, protocol_context: Map<String, Value>) -> GenerateRequest {
    GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
            .unwrap()
            .with_context(protocol_context),
    )
}

#[tokio::test]
async fn siwc_selection_uses_effective_storage_before_leasing_an_http_account() {
    use provider_openai::credential::ResponsesTransport::{Http, PreferWebsocket};

    enum SecondaryAccount {
        None,
        OAuth(provider_openai::credential::ResponsesTransport),
        ApiKeyHttp,
    }

    // SIWC 与 Codex OAuth 出站均强制 store=false，仅支持连接内续接；
    // 只有 Responses API Key 账号支持显式 store=true 走 HTTP 持久化续接
    for (persist, secondary, expected) in [
        (false, SecondaryAccount::None, None),
        (true, SecondaryAccount::None, None),
        (false, SecondaryAccount::OAuth(Http), None),
        (true, SecondaryAccount::OAuth(Http), None),
        (
            true,
            SecondaryAccount::OAuth(PreferWebsocket),
            Some("websocket"),
        ),
        (false, SecondaryAccount::ApiKeyHttp, None),
        (true, SecondaryAccount::ApiKeyHttp, Some("http_sse")),
    ] {
        let store = Arc::new(MemoryAccountStore::default());
        store
            .seed_siwc_with_transport("acct_provider_contract", Http)
            .await;
        match secondary {
            SecondaryAccount::None => {}
            SecondaryAccount::OAuth(transport) => {
                create_account(&store, "acct_scope_new").await;
                store.set_oauth_transport("acct_scope_new", transport);
            }
            SecondaryAccount::ApiKeyHttp => {
                store
                    .seed_api_key("acct_scope_new", "http://127.0.0.1:1".to_owned(), Http)
                    .await;
            }
        }
        let mut body = compaction_body();
        body["store"] = json!(persist);
        let context_fields = Map::from_iter([(
            "downstream_websocket_connection_id".to_owned(),
            json!("ws_local"),
        )]);
        let result = provider(&store)
            .execute(
                planned_request("openai", Operation::Generate(request(body, context_fields))),
                context("req_siwc_ws", CancellationToken::new()),
            )
            .await;
        if let Some(transport) = expected {
            let stream = result.unwrap();
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_scope_new"
            );
            assert_eq!(stream.metadata().transport().as_str(), transport);
        } else {
            let error = result.err().expect("no eligible WebSocket account");
            assert_eq!(error.send_state(), UpstreamSendState::NotSent);
            assert_eq!(
                gateway_core::error::GatewayError::from_provider(&error).client_error_code(),
                Some("websocket_account_unavailable")
            );
        }
    }
}

#[tokio::test]
async fn siwc_rejects_references_before_account_scoping_can_remove_them() {
    let store = Arc::new(MemoryAccountStore::default());
    store.seed_siwc("acct_provider_contract").await;
    for (key, value) in [
        ("conversation", json!("conv_id")),
        ("prompt", json!({"id":"pmpt_id"})),
        ("background", json!(true)),
    ] {
        let mut body = compaction_body();
        body[key] = value;
        let result = provider(&store)
            .execute(
                planned_request("openai", Operation::Generate(request(body, Map::new()))),
                context("req_siwc_reference", CancellationToken::new()),
            )
            .await;
        let Err(error) = result else {
            panic!("accepted unsupported {key}")
        };
        assert_eq!(error.send_state(), UpstreamSendState::NotSent);
        assert_eq!(error.kind(), ProviderErrorKind::InvalidRequest);
    }
}

#[tokio::test]
async fn siwc_audio_input_skips_siwc_and_selects_oauth_account() {
    let store = Arc::new(MemoryAccountStore::default());
    store.seed_siwc("acct_provider_contract").await;
    create_account(&store, "acct_scope_new").await;

    let body = json!({
        "model": "gpt-6.3-astra",
        "stream": true,
        "input": [{
            "role": "user",
            "content": [
                {"type": "input_text", "text": "listen"},
                {"type": "input_audio", "audio_url": "data:audio/wav;base64,UklGRg=="}
            ]
        }]
    });
    let stream = provider(&store)
        .execute(
            planned_request("openai", Operation::Generate(request(body, Map::new()))),
            context("req_siwc_audio_mixed", CancellationToken::new()),
        )
        .await
        .expect("mixed pool should route audio input to OAuth account");
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_scope_new"
    );

    // 仅剩 SIWC 账号时不得向 SIWC 上游发送音频请求
    let siwc_only = Arc::new(MemoryAccountStore::default());
    siwc_only.seed_siwc("acct_provider_contract").await;
    let body = json!({
        "model": "gpt-6.3-astra",
        "stream": true,
        "input": [{
            "role": "user",
            "content": [
                {"type": "input_audio", "audio_url": "data:audio/wav;base64,UklGRg=="}
            ]
        }]
    });
    let error = provider(&siwc_only)
        .execute(
            planned_request("openai", Operation::Generate(request(body, Map::new()))),
            context("req_siwc_audio_only", CancellationToken::new()),
        )
        .await
        .err()
        .expect("SIWC-only pool must reject audio input before upstream");
    assert_eq!(error.send_state(), UpstreamSendState::NotSent);
    assert_eq!(error.kind(), ProviderErrorKind::NoEligibleAccount);
}

#[tokio::test]
async fn siwc_ignores_unsent_middleware_headers_when_preparing_a_websocket() {
    let store = Arc::new(MemoryAccountStore::default());
    store.seed_siwc("acct_provider_contract").await;
    let stream = provider(&store)
        .execute(
            planned_request(
                "openai",
                Operation::Generate(request(compaction_body(), Map::new())),
            ),
            context_with_middleware(
                "req_siwc_ws_headers",
                Arc::new(RecordingMiddleware {
                    observed: Arc::default(),
                    replacement: ("service_tier".to_owned(), json!("priority")),
                    request_headers: vec![MiddlewareHeader::new(
                        "x-business-context",
                        Bytes::from_static(&[0x80]),
                    )],
                }),
                FastMode::Default,
            ),
        )
        .await
        .unwrap();
    assert_eq!(stream.metadata().transport().as_str(), "websocket");
}

#[tokio::test]
async fn siwc_selects_transport_before_removing_client_metadata() {
    let store = Arc::new(MemoryAccountStore::default());
    store.seed_siwc("acct_provider_contract").await;
    for (prefer_ws, expected) in [(None, "http_sse"), (Some(true), "websocket")] {
        let mut body = compaction_body();
        body["client_metadata"] =
            json!({"x-codex-turn-metadata":json!({"request_kind":"compaction"}).to_string()});
        let mut fields = Map::new();
        if let Some(ws) = prefer_ws {
            fields.insert("use_websocket".to_owned(), json!(ws));
        }
        // 只验证 Provider 选择的传输，不轮询会向固定上游发包的响应流
        let stream = provider(&store)
            .execute(
                planned_request("openai", Operation::Generate(request(body, fields))),
                context("req_siwc_compaction", CancellationToken::new()),
            )
            .await
            .unwrap();
        assert_eq!(stream.metadata().transport().as_str(), expected);
    }
}

#[tokio::test]
async fn http_compaction_preserves_http_and_account_policy() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_provider_contract").await;
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-codex-turn-state", "compaction-routing-token")
                .set_body_raw(CAPTURE_COMPLETED_SSE, "text/event-stream"),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(header("x-codex-turn-state", "compaction-routing-token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(CAPTURE_COMPLETED_SSE, "text/event-stream"),
        )
        .expect(5)
        .mount(&upstream)
        .await;

    let provider = provider_with_base_url(&store, upstream.uri());
    let mut seed = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                Operation::Generate(request(
                    compaction_body(),
                    Map::from_iter([("use_websocket".to_owned(), json!(false))]),
                )),
            ),
            context("req_compaction_seed", CancellationToken::new()),
        )
        .await
        .unwrap();
    while let Some(event) = seed.next().await {
        event.unwrap();
    }

    for case in [
        "header",
        "metadata",
        "trigger",
        "explicit_http",
        "account_http",
    ] {
        let mut body = compaction_body();
        let mut protocol_context =
            Map::from_iter([("turn_state".to_owned(), json!("compaction-routing-token"))]);
        let turn_metadata = json!({"request_kind": "compaction"}).to_string();
        match case {
            "header" => {
                protocol_context.insert("turn_metadata".to_owned(), json!(turn_metadata));
            }
            "metadata" => {
                body["client_metadata"] = json!({"x-codex-turn-metadata": turn_metadata});
            }
            _ => {
                body["input"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"type": "compaction_trigger"}));
                if case == "explicit_http" {
                    protocol_context.insert("use_websocket".to_owned(), json!(false));
                } else if case == "account_http" {
                    store.set_oauth_transport(
                        "acct_provider_contract",
                        provider_openai::credential::ResponsesTransport::Http,
                    );
                    protocol_context.insert("use_websocket".to_owned(), json!(true));
                }
            }
        }
        timeout(Duration::from_secs(10), async {
            let mut stream = provider
                .clone()
                .execute(
                    planned_request(
                        "openai",
                        Operation::Generate(request(body, protocol_context)),
                    ),
                    context("req_compaction_http", CancellationToken::new()),
                )
                .await
                .unwrap();
            assert_eq!(stream.metadata().transport().as_str(), "http_sse", "{case}");
            let mut completed = false;
            while let Some(event) = stream.next().await {
                completed |= event
                    .unwrap()
                    .wire_event()
                    .is_some_and(|wire| wire.data()["type"] == "response.completed");
            }
            assert!(
                completed,
                "{case}: HTTP compaction must deliver a terminal event"
            );
        })
        .await
        .expect("HTTP compaction completes");
    }
    assert_eq!(
        upstream.received_requests().await.unwrap().len(),
        6,
        "seed plus 5 compaction HTTP requests, no WS opening or replay"
    );
    upstream.verify().await;
}

#[tokio::test]
async fn compaction_preserves_websocket_requirements_and_explicit_preference() {
    for case in [
        "explicit_ws",
        "ws_frame",
        "ws_connection",
        "ws_chain",
        "warmup",
        "ordinary_turn",
    ] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_provider_contract").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = accept_codex_test_websocket(socket).await;
            let message = socket.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            socket.send(Message::text(json!({
                "type": "response.completed",
                "response": {"id": "resp_compaction", "model": "gpt-5.4", "status": "completed", "output": []}
            }).to_string())).await.unwrap();
            request
        });
        let mut body = compaction_body();
        body["input"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "compaction_trigger"}));
        let mut protocol_context = Map::new();
        match case {
            "explicit_ws" => {
                protocol_context.insert("use_websocket".to_owned(), json!(true));
            }
            "ws_frame" => {
                body["store"] = json!(true);
                protocol_context.insert("websocket_frame".to_owned(), json!(true));
            }
            "ws_connection" | "ws_chain" => {
                body["store"] = json!(case == "ws_connection");
                protocol_context.insert(
                    "downstream_websocket_connection_id".to_owned(),
                    json!("client-compaction-ws"),
                );
            }
            "warmup" => {
                body["generate"] = json!(false);
            }
            "ordinary_turn" => {
                // 历史中的压缩结果不是本次压缩触发，普通请求继续使用账号的 WS 优先策略
                body["input"] = json!([{"type": "compaction", "encrypted_content": "prior-compaction"},
                    {"role": "user", "content": "Continue."}]);
            }
            _ => unreachable!(),
        }
        // 测试 Provider 未安装会话身份服务，显式提供本地会话以满足 WS 连接池约束
        let request = request(body.clone(), protocol_context).with_provider_session_state(
            ProviderSessionState::new(
                "openai",
                Map::from_iter([
                    ("account_id".to_owned(), json!("acct_provider_contract")),
                    (
                        "conversation_id".to_owned(),
                        json!("compaction-transport-session"),
                    ),
                    ("continuation_scope".to_owned(), json!("persisted")),
                ]),
            )
            .unwrap(),
        );
        let provider = provider_with_base_url(&store, base_url);
        timeout(Duration::from_secs(10), async {
            let mut stream = Arc::clone(&provider)
                .execute(
                    planned_request("openai", Operation::Generate(request)),
                    context("req_compaction_ws", CancellationToken::new()),
                )
                .await
                .unwrap();
            assert_eq!(
                stream.metadata().transport().as_str(),
                "websocket",
                "{case}"
            );
            while let Some(event) = stream.next().await {
                event.unwrap_or_else(|error| panic!("{case}: {error:?}"));
            }
            let request = server.await.unwrap();
            assert_eq!(request["type"], "response.create", "{case}");
            assert_eq!(request["input"], body["input"], "{case}");
        })
        .await
        .expect("WS request completes");
    }
}

#[tokio::test]
async fn siwc_model_quota_blocks_only_the_rejected_model_even_after_probe_time() {
    use gateway_core::provider_ports::{
        ModelQuotaProbe, ProviderCooldownPort as _, ProviderCooldownScope, ProviderScopedCooldown,
    };
    let store = Arc::new(MemoryAccountStore::default());
    let account = store.seed_siwc("acct_provider_contract").await;
    let cooldowns = Arc::new(MemoryCooldownPort::new());
    let pending = ModelQuotaProbe::schedule(SystemTime::now() - Duration::from_secs(600), 0, None);
    cooldowns
        .put_scoped_if_later(
            ProviderScopedCooldown::new(
                account.id().clone(),
                account.revision(),
                ProviderCooldownScope::upstream_model(UpstreamModelId::new("gpt-5.4").unwrap()),
                SystemTime::UNIX_EPOCH,
            )
            .with_quota_probe(Some(pending)),
        )
        .await
        .unwrap();
    let (provider, _) = provider_with_cooldowns(&store, "http://127.0.0.1:1".to_owned(), cooldowns);
    let error = Arc::clone(&provider)
        .execute(
            planned_request("openai", generate_operation()),
            context("req_quota_waiting", CancellationToken::new()),
        )
        .await
        .err()
        .expect("model quota must block scheduling");
    assert_eq!(error.kind(), ProviderErrorKind::AccountPoolQuotaExhausted);
    // 只检查选号，不消费惰性网络流
    let other = provider
        .execute(
            planned_request_for_model("openai", generate_operation(), "gpt-5.5"),
            context("req_other_model", CancellationToken::new()),
        )
        .await
        .unwrap();
    drop(other);
}

#[tokio::test]
async fn siwc_unsupported_input_items_and_modalities_skip_siwc_and_route_to_oauth() {
    for (label, input) in [
        (
            "agent_message",
            json!([{"type": "agent_message", "id": "am_1", "content": [{"type": "output_text", "text": "subagent"}]}]),
        ),
        (
            "local_shell_call",
            json!([{"type": "local_shell_call", "call_id": "ls_1", "action": {"type": "exec", "command": ["pwd"]}}]),
        ),
        (
            "ghost_snapshot",
            json!([{"type": "ghost_snapshot", "id": "gs_1"}]),
        ),
        (
            "image_generation_call",
            json!([{"type": "image_generation_call", "id": "ig_1"}]),
        ),
        (
            "input_video",
            json!([{"role": "user", "content": [{"type": "input_video", "video_url": "https://example.com/v.mp4"}]}]),
        ),
    ] {
        let mixed = Arc::new(MemoryAccountStore::default());
        mixed.seed_siwc("acct_provider_contract").await;
        create_account(&mixed, "acct_scope_new").await;

        let body = json!({"model": "gpt-6.3-astra", "stream": true, "input": input});
        let stream = provider(&mixed)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(body.clone(), Map::new())),
                ),
                context(&format!("req_siwc_mixed_{label}"), CancellationToken::new()),
            )
            .await
            .unwrap_or_else(|error| panic!("{label}: expected OAuth selection, got {error:?}"));
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{label}"
        );

        let siwc_only = Arc::new(MemoryAccountStore::default());
        siwc_only.seed_siwc("acct_provider_contract").await;
        let error = provider(&siwc_only)
            .execute(
                planned_request("openai", Operation::Generate(request(body, Map::new()))),
                context(&format!("req_siwc_only_{label}"), CancellationToken::new()),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{label}: SIWC-only pool must reject unsupported input"));
        assert_eq!(error.send_state(), UpstreamSendState::NotSent, "{label}");
        assert_eq!(
            error.kind(),
            ProviderErrorKind::NoEligibleAccount,
            "{label}"
        );
    }
}

#[tokio::test]
async fn siwc_encrypted_history_prefers_oauth_unless_verified_siwc_owner() {
    for (label, encrypted_item) in [
        (
            "compaction",
            json!({"type": "compaction", "id": "cmp_abc", "encrypted_content": "WkhGcompaction"}),
        ),
        (
            "reasoning",
            json!({"type": "reasoning", "id": "rs_abc", "summary": [], "encrypted_content": "WkhGreasoning"}),
        ),
    ] {
        let body = json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "input": [
                encrypted_item,
                {"role": "user", "content": "continue"}
            ]
        });

        // 1. 混合池且无归属信息时优先避开 SIWC，路由到 OAuth 账号
        let mixed = Arc::new(MemoryAccountStore::default());
        mixed.seed_siwc("acct_provider_contract").await;
        create_account(&mixed, "acct_scope_new").await;
        let stream = provider(&mixed)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(body.clone(), Map::new())),
                ),
                context(&format!("req_enc_mixed_{label}"), CancellationToken::new()),
            )
            .await
            .unwrap_or_else(|error| panic!("{label}: mixed pool should pick OAuth: {error:?}"));
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{label}"
        );

        // 2. 已确权归属为原 SIWC 账号时允许继续使用该 SIWC 账号（即便池内无其他账号或按原账号亲和续接）
        let owned_req = request(body.clone(), Map::new()).with_provider_session_state(
            ProviderSessionState::new(
                "openai",
                Map::from_iter([
                    ("account_id".to_owned(), json!("acct_provider_contract")),
                    ("conversation_id".to_owned(), json!("conv_siwc_owned")),
                    ("continuation_scope".to_owned(), json!("replay_required")),
                ]),
            )
            .unwrap(),
        );
        let owned_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_enc_owned_{label}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(
                BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                None,
                None,
            )
            .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let owned_stream = provider(&mixed)
            .execute(
                planned_request("openai", Operation::Generate(owned_req)),
                owned_ctx,
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{label}: verified SIWC owner should stay eligible: {error:?}")
            });
        assert_eq!(
            owned_stream.metadata().provider_account_id().as_str(),
            "acct_provider_contract",
            "{label}"
        );

        // 3. 原归属 OAuth 账号仍健康可用时继续路由到该 OAuth 账号，不落入 SIWC
        let foreign_req = request(body.clone(), Map::new()).with_provider_session_state(
            ProviderSessionState::new(
                "openai",
                Map::from_iter([
                    ("account_id".to_owned(), json!("acct_scope_new")),
                    ("conversation_id".to_owned(), json!("conv_oauth_owned")),
                    ("continuation_scope".to_owned(), json!("replay_required")),
                ]),
            )
            .unwrap(),
        );
        let foreign_healthy_stream = provider(&mixed)
            .execute(
                planned_request("openai", Operation::Generate(foreign_req.clone())),
                context(
                    &format!("req_enc_foreign_healthy_{label}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{label}: healthy OAuth owner should stay preferred over SIWC: {error:?}")
            });
        assert_eq!(
            foreign_healthy_stream
                .metadata()
                .provider_account_id()
                .as_str(),
            "acct_scope_new",
            "{label}"
        );

        // 4. 原归属 OAuth 账号不可用（被排除或耗尽）且池内无其他健康非 SIWC 账号时，允许故障转移至健康 SIWC 账号
        let oauth_excluded_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_enc_oauth_failover_{label}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(
                BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                None,
                None,
            )
            .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let oauth_failover_stream = provider(&mixed)
            .execute(
                planned_request("openai", Operation::Generate(foreign_req)),
                oauth_excluded_ctx,
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{label}: unavailable OAuth owner with no non-SIWC left should fail over to healthy SIWC: {error:?}"
                )
            });
        assert_eq!(
            oauth_failover_stream
                .metadata()
                .provider_account_id()
                .as_str(),
            "acct_provider_contract",
            "{label}"
        );

        // 5. 纯 SIWC 多号池：原归属 SIWC 健康时留在原账号；原归属 SIWC 不可用时故障转移至池内其他健康 SIWC 账号
        let siwc_multi = Arc::new(MemoryAccountStore::default());
        siwc_multi.seed_siwc("acct_provider_contract").await;
        siwc_multi.seed_siwc("acct_scope_new").await;
        let siwc_owned_req = request(body.clone(), Map::new()).with_provider_session_state(
            ProviderSessionState::new(
                "openai",
                Map::from_iter([
                    ("account_id".to_owned(), json!("acct_provider_contract")),
                    ("conversation_id".to_owned(), json!("conv_siwc_multi")),
                    ("continuation_scope".to_owned(), json!("replay_required")),
                ]),
            )
            .unwrap(),
        );
        let siwc_stay_stream = provider(&siwc_multi)
            .execute(
                planned_request("openai", Operation::Generate(siwc_owned_req.clone())),
                context(
                    &format!("req_enc_siwc_stay_{label}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{label}: healthy SIWC owner should stay selected: {error:?}")
            });
        assert_eq!(
            siwc_stay_stream.metadata().provider_account_id().as_str(),
            "acct_provider_contract",
            "{label}"
        );

        let siwc_owner_excluded_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_enc_siwc_failover_{label}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(
                BTreeSet::from([ProviderAccountId::new("acct_provider_contract").unwrap()]),
                None,
                None,
            )
            .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let siwc_failover_stream = provider(&siwc_multi)
            .execute(
                planned_request("openai", Operation::Generate(siwc_owned_req)),
                siwc_owner_excluded_ctx,
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{label}: unavailable SIWC owner should fail over to another healthy SIWC account: {error:?}"
                )
            });
        assert_eq!(
            siwc_failover_stream
                .metadata()
                .provider_account_id()
                .as_str(),
            "acct_scope_new",
            "{label}"
        );

        // 6. 纯 SIWC 池在无归属信息时仍允许 SIWC 兜底
        let siwc_only = Arc::new(MemoryAccountStore::default());
        siwc_only.seed_siwc("acct_provider_contract").await;
        let siwc_only_stream = provider(&siwc_only)
            .execute(
                planned_request("openai", Operation::Generate(request(body, Map::new()))),
                context(
                    &format!("req_enc_siwc_only_{label}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{label}: SIWC-only pool should still allow unknown owner: {error:?}")
            });
        assert_eq!(
            siwc_only_stream.metadata().provider_account_id().as_str(),
            "acct_provider_contract",
            "{label}"
        );
    }
}

#[tokio::test]
async fn siwc_rejected_request_options_prefer_non_siwc_in_mixed_pool() {
    for (key, value) in [
        ("conversation", json!("conv_mixed")),
        ("prompt", json!({"id": "pmpt_mixed"})),
        ("background", json!(true)),
    ] {
        let mut body = json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "input": [{"role": "user", "content": "hello"}]
        });
        body[key] = value;

        // 混合池（SIWC + OAuth）：即使会话此前已归属 SIWC，仍避开 SIWC 路由至 OAuth 账号而非触发 SIWC 400
        let mixed_oauth = Arc::new(MemoryAccountStore::default());
        mixed_oauth.seed_siwc("acct_provider_contract").await;
        create_account(&mixed_oauth, "acct_scope_new").await;
        let affinity = Arc::new(MemorySessionAffinity::default());
        let mixed_provider = provider_with_affinity_and_base_url_and_leases(
            &mixed_oauth,
            affinity,
            "http://127.0.0.1:1".to_owned(),
            Arc::new(TestLeaseCoordinator::default()),
        );

        let turn1 = request(
            json!({
                "model": "gpt-6.3-astra",
                "stream": true,
                "prompt_cache_key": format!("cache-siwc-opt-{key}"),
                "input": [{"role": "user", "content": "warmup"}]
            }),
            Map::new(),
        );
        let turn1_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_siwc_opt_turn1_{key}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(
                BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                None,
                None,
            )
            .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let seeded = Arc::clone(&mixed_provider)
            .execute(
                planned_request("openai", Operation::Generate(turn1)),
                turn1_ctx,
            )
            .await
            .unwrap_or_else(|error| panic!("{key}: turn 1 should bind SIWC: {error:?}"));
        assert_eq!(
            seeded.metadata().provider_account_id().as_str(),
            "acct_provider_contract"
        );

        let mut bound_body = body.clone();
        bound_body["prompt_cache_key"] = json!(format!("cache-siwc-opt-{key}"));
        let oauth_stream = mixed_provider
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(bound_body, Map::new())),
                ),
                context(
                    &format!("req_siwc_opt_oauth_{key}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{key}: mixed SIWC+OAuth pool should route to OAuth: {error:?}")
            });
        assert_eq!(
            oauth_stream.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{key}"
        );

        // 混合池（SIWC + API Key）：同样避开 SIWC 路由至 API Key 账号
        let mixed_api_key = Arc::new(MemoryAccountStore::default());
        mixed_api_key.seed_siwc("acct_provider_contract").await;
        mixed_api_key
            .seed_api_key(
                "acct_scope_new",
                "http://127.0.0.1:1/v1".to_owned(),
                provider_openai::credential::ResponsesTransport::Http,
            )
            .await;
        let api_key_stream = provider(&mixed_api_key)
            .execute(
                planned_request("openai", Operation::Generate(request(body, Map::new()))),
                context(
                    &format!("req_siwc_opt_apikey_{key}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{key}: mixed SIWC+API-Key pool should route to API Key: {error:?}")
            });
        assert_eq!(
            api_key_stream.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{key}"
        );
    }
}

#[tokio::test]
async fn siwc_unsupported_hosted_tools_skip_siwc_and_route_to_oauth() {
    for tool_type in [
        "image_generation",
        "local_shell",
        "shell",
        "apply_patch",
        "mcp",
        "code_interpreter",
        "file_search",
        "computer_use_preview",
    ] {
        let mixed = Arc::new(MemoryAccountStore::default());
        mixed.seed_siwc("acct_provider_contract").await;
        create_account(&mixed, "acct_scope_new").await;

        let body = json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "tools": [{"type": tool_type}],
            "input": [{"role": "user", "content": "run tool"}]
        });
        let stream = provider(&mixed)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(body.clone(), Map::new())),
                ),
                context(
                    &format!("req_siwc_tool_mixed_{tool_type}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .unwrap_or_else(|error| panic!("{tool_type}: expected OAuth selection: {error:?}"));
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{tool_type}"
        );

        let siwc_only = Arc::new(MemoryAccountStore::default());
        siwc_only.seed_siwc("acct_provider_contract").await;
        let error = provider(&siwc_only)
            .execute(
                planned_request("openai", Operation::Generate(request(body, Map::new()))),
                context(
                    &format!("req_siwc_tool_only_{tool_type}"),
                    CancellationToken::new(),
                ),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{tool_type}: SIWC-only pool must reject hosted tool"));
        assert_eq!(
            error.send_state(),
            UpstreamSendState::NotSent,
            "{tool_type}"
        );
        assert_eq!(
            error.kind(),
            ProviderErrorKind::NoEligibleAccount,
            "{tool_type}"
        );
    }
}

#[tokio::test]
async fn siwc_smart_scheduling_prefers_healthy_oauth_over_opaque_quota_siwc() {
    use gateway_core::account::{AccountSelectionPolicy, RotationStrategy};
    let mixed = Arc::new(MemoryAccountStore::default());
    mixed.seed_siwc("acct_provider_contract").await;
    create_account(&mixed, "acct_scope_new").await;

    let smart_policy =
        AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(10).unwrap());
    let smart_context = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_siwc_smart").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        ),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(30),
        smart_policy,
        AccountAttemptContext::new(BTreeSet::new(), None, None)
            .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let stream = provider(&mixed)
        .execute(
            planned_request(
                "openai",
                Operation::Generate(request(compaction_body(), Map::new())),
            ),
            smart_context,
        )
        .await
        .expect("Smart scheduling should route to healthy OAuth over opaque-quota SIWC");
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_scope_new"
    );

    // 纯 SIWC 池在 Smart 策略下仍可正常调度 SIWC
    let siwc_only = Arc::new(MemoryAccountStore::default());
    siwc_only.seed_siwc("acct_provider_contract").await;
    let siwc_only_context = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_siwc_smart_only").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        ),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(30),
        smart_policy,
        AccountAttemptContext::new(BTreeSet::new(), None, None)
            .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let only_stream = provider(&siwc_only)
        .execute(
            planned_request(
                "openai",
                Operation::Generate(request(compaction_body(), Map::new())),
            ),
            siwc_only_context,
        )
        .await
        .expect("SIWC-only pool remains eligible under Smart scheduling");
    assert_eq!(
        only_stream.metadata().provider_account_id().as_str(),
        "acct_provider_contract"
    );
}

#[tokio::test]
async fn subscription_sharing_unsupported_capability_maps_to_replay_safe_failover_without_cooldown()
{
    use gateway_core::provider_ports::ProviderCooldownPort as _;

    let error_payload = json!({
        "error": {
            "type": "invalid_request_error",
            "code": "subscription_sharing_unsupported_capability",
            "param": "input",
            "message": "User subscription sharing currently supports only text, image, and file messages."
        }
    });

    // 1. HTTP 400 -> Unsupported + replay_safe + !retry_prohibited + no cooldown
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_provider_contract").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(ResponseTemplate::new(400).set_body_json(error_payload.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let cooldowns = Arc::new(MemoryCooldownPort::new());
    let (provider, _) = provider_with_cooldowns(&store, server.uri(), Arc::clone(&cooldowns));
    let mut stream = provider
        .execute(
            planned_request("openai", http_generate_operation()),
            context("req_siwc_cap_http", CancellationToken::new()),
        )
        .await
        .unwrap();
    let mut http_err = None;
    while let Some(item) = stream.next().await {
        if let Err(err) = item {
            http_err = Some(err);
        }
    }
    let http_err = http_err.expect("expected upstream error");
    assert_eq!(http_err.kind(), ProviderErrorKind::Unsupported);
    assert!(http_err.replay_is_safe());
    assert!(!http_err.retry_is_prohibited());
    assert!(
        cooldowns
            .read(&ProviderAccountId::new("acct_provider_contract").unwrap())
            .await
            .unwrap()
            .is_none()
    );

    // 2. WebSocket 400 error frame -> Unsupported + replay_safe + HTTP 400 JSON projection
    let ws_store = Arc::new(MemoryAccountStore::default());
    create_account(&ws_store, "acct_provider_contract").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_base_url = format!("http://{}", listener.local_addr().unwrap());
    let ws_error = json!({
        "type": "error",
        "status": 400,
        "error": error_payload["error"]
    });
    let ws_server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut websocket = accept_codex_test_websocket(socket).await;
        let _ = websocket.next().await.unwrap().unwrap();
        websocket
            .send(Message::Text(ws_error.to_string().into()))
            .await
            .unwrap();
    });
    let ws_provider = provider_with_base_url(&ws_store, ws_base_url);
    let ws_context = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_siwc_cap_ws").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_middleware(
            None,
            Arc::from([]),
            gateway_protocol::openai::RESPONSES_PATH.to_owned(),
            gateway_core::engine::execution::ClientTransport::HttpSse,
        ),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(30),
        account_policy(),
        AccountAttemptContext::new(BTreeSet::new(), None, None)
            .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let mut ws_stream = ws_provider
        .execute(
            planned_request(
                "openai",
                Operation::Generate(request(
                    compaction_body(),
                    Map::from_iter([("use_websocket".to_owned(), json!(true))]),
                )),
            ),
            ws_context,
        )
        .await
        .unwrap();
    let mut ws_err = None;
    while let Some(item) = ws_stream.next().await {
        if let Err(err) = item {
            ws_err = Some(err);
        }
    }
    timeout(Duration::from_secs(5), ws_server)
        .await
        .unwrap()
        .unwrap();
    let ws_err = ws_err.expect("expected WS upstream error");
    assert_eq!(ws_err.kind(), ProviderErrorKind::Unsupported);
    assert!(ws_err.replay_is_safe());
    assert!(!ws_err.retry_is_prohibited());
    assert_eq!(
        ws_err
            .client_visible_upstream_response()
            .map(|resp| resp.status()),
        Some(400)
    );
}

fn scheduled_contract_scope(
    account_ids: &[&str],
    off_shift_accounts: &[&str],
    off_shift_session: gateway_core::account::duty::OffShiftSession,
) -> Arc<FrozenAccountScope> {
    use gateway_core::account::duty::{AccountSchedules, SchedulePolicy};

    let provider_kind = ProviderKind::new("openai").unwrap();
    let mut schedules = AccountSchedules {
        policy: SchedulePolicy {
            enabled: true,
            off_shift_session,
            early_finish: false,
            limit_percent: 80,
        },
        ..AccountSchedules::default()
    };
    for &id in off_shift_accounts {
        schedules.accounts.insert(id.to_owned(), Vec::new());
    }
    let directory = RuntimeAccountDirectory::new(
        account_ids
            .iter()
            .map(|&id| {
                (
                    ProviderAccountId::new(id).unwrap(),
                    RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                )
            })
            .collect(),
    )
    .with_schedules(schedules);
    Arc::new(FrozenAccountScope::new(
        Arc::new(directory),
        ClientRoutingScope::all_accounts(),
    ))
}

#[tokio::test]
async fn siwc_encrypted_history_respects_account_shift_schedules() {
    use gateway_core::account::duty::OffShiftSession;

    for (label, encrypted_item) in [
        (
            "compaction",
            json!({"type": "compaction", "id": "cmp_shift", "encrypted_content": "WkhGcompaction"}),
        ),
        (
            "reasoning",
            json!({"type": "reasoning", "id": "rs_shift", "summary": [], "encrypted_content": "WkhGreasoning"}),
        ),
    ] {
        let body = json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "input": [
                encrypted_item,
                {"role": "user", "content": "continue"}
            ]
        });
        let make_ctx = |req_id: &str, scope: Arc<FrozenAccountScope>| {
            AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new(req_id).unwrap(),
                    ClientApiKeyId::new("key_openai_contract").unwrap(),
                ),
                NonZeroU32::MIN,
                SystemTime::now() + Duration::from_secs(30),
                account_policy(),
                AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
                None,
                CancellationToken::new(),
            )
        };

        // 1. 混合池（OAuth 下班 + SIWC 值班）：无论 Rebind 还是无绑定的 Keep，均应故障转移至值班 SIWC，而非 503 NoEligibleAccount
        let mixed = Arc::new(MemoryAccountStore::default());
        mixed.seed_siwc("acct_provider_contract").await;
        create_account(&mixed, "acct_scope_new").await;
        for (mode_label, off_shift_session) in [
            ("rebind", OffShiftSession::Rebind),
            ("keep_unbound", OffShiftSession::Keep),
        ] {
            let scope = scheduled_contract_scope(
                &["acct_provider_contract", "acct_scope_new"],
                &["acct_scope_new"],
                off_shift_session,
            );
            let stream = provider(&mixed)
                .execute(
                    planned_request(
                        "openai",
                        Operation::Generate(request(body.clone(), Map::new())),
                    ),
                    make_ctx(
                        &format!("req_siwc_shift_mixed_{mode_label}_{label}"),
                        scope,
                    ),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{label}/{mode_label}: off-shift OAuth with on-shift SIWC must fail over to SIWC: {error:?}"
                    )
                });
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_provider_contract",
                "{label}/{mode_label}"
            );
        }

        // 2. 纯 SIWC 多号池：原归属 SIWC 下班（Rebind 或无真实会话绑定的显式归属 Keep），值班 SIWC 应接管而非返回 NoEligibleAccount
        let siwc_multi = Arc::new(MemoryAccountStore::default());
        siwc_multi.seed_siwc("acct_provider_contract").await;
        siwc_multi.seed_siwc("acct_scope_new").await;
        let explicit_siwc_owner_req = request(body.clone(), Map::new())
            .with_provider_session_state(
                ProviderSessionState::new(
                    "openai",
                    Map::from_iter([
                        ("account_id".to_owned(), json!("acct_provider_contract")),
                        ("conversation_id".to_owned(), json!("conv_siwc_shift")),
                        ("continuation_scope".to_owned(), json!("replay_required")),
                    ]),
                )
                .unwrap(),
            );
        for (mode_label, off_shift_session) in [
            ("rebind", OffShiftSession::Rebind),
            ("keep_unbound", OffShiftSession::Keep),
        ] {
            let scope = scheduled_contract_scope(
                &["acct_provider_contract", "acct_scope_new"],
                &["acct_provider_contract"],
                off_shift_session,
            );
            let stream = provider(&siwc_multi)
                .execute(
                    planned_request(
                        "openai",
                        Operation::Generate(explicit_siwc_owner_req.clone()),
                    ),
                    make_ctx(
                        &format!("req_siwc_shift_owner_{mode_label}_{label}"),
                        scope,
                    ),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{label}/{mode_label}: off-shift SIWC owner must fail over to on-shift SIWC: {error:?}"
                    )
                });
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_scope_new",
                "{label}/{mode_label}"
            );
        }

        // 3. 已真实会话绑定（!selection_hint）的原 SIWC 归属下班：Rebind 迁移至值班 SIWC；Keep 保留原下班归属 SIWC
        let affinity = Arc::new(MemorySessionAffinity::default());
        let bound_provider = provider_with_affinity(&siwc_multi, affinity);
        let session_ctx = Map::from_iter([(
            "session_id".to_owned(),
            json!(format!("sess_shift_{label}")),
        )]);
        let seed_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_siwc_shift_seed_{label}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(
                BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                None,
                None,
            )
            .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let seeded = Arc::clone(&bound_provider)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(
                        json!({
                            "model": "gpt-6.3-astra",
                            "stream": true,
                            "input": [{"role": "user", "content": "bind owner"}]
                        }),
                        session_ctx.clone(),
                    )),
                ),
                seed_ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            seeded.metadata().provider_account_id().as_str(),
            "acct_provider_contract"
        );
        drop(seeded);

        let keep_scope = scheduled_contract_scope(
            &["acct_provider_contract", "acct_scope_new"],
            &["acct_provider_contract"],
            OffShiftSession::Keep,
        );
        let kept = Arc::clone(&bound_provider)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(body.clone(), session_ctx.clone())),
                ),
                make_ctx(&format!("req_siwc_shift_bound_keep_{label}"), keep_scope),
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{label}: OffShiftSession::Keep should retain bound SIWC owner: {error:?}")
            });
        assert_eq!(
            kept.metadata().provider_account_id().as_str(),
            "acct_provider_contract",
            "{label}"
        );

        let rebind_scope = scheduled_contract_scope(
            &["acct_provider_contract", "acct_scope_new"],
            &["acct_provider_contract"],
            OffShiftSession::Rebind,
        );
        let rebound = bound_provider
            .execute(
                planned_request("openai", Operation::Generate(request(body, session_ctx))),
                make_ctx(&format!("req_siwc_shift_bound_rebind_{label}"), rebind_scope),
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "{label}: OffShiftSession::Rebind should fail over off-shift bound SIWC owner to on-shift SIWC: {error:?}"
                )
            });
        assert_eq!(
            rebound.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{label}"
        );
    }
}

#[tokio::test]
async fn siwc_rejected_request_options_reach_validate_when_non_siwc_is_off_shift() {
    use gateway_core::account::duty::OffShiftSession;

    let mixed = Arc::new(MemoryAccountStore::default());
    mixed.seed_siwc("acct_provider_contract").await;
    create_account(&mixed, "acct_scope_new").await;

    for (key, value) in [
        ("conversation", json!("conv_off_shift")),
        ("prompt", json!({"id": "pmpt_off_shift"})),
        ("background", json!(true)),
    ] {
        let mut body = json!({
            "model": "gpt-6.3-astra",
            "stream": true,
            "input": [{"role": "user", "content": "hello"}]
        });
        body[key] = value;

        for (mode_label, off_shift_session) in [
            ("rebind", OffShiftSession::Rebind),
            ("keep_unbound", OffShiftSession::Keep),
        ] {
            let scope = scheduled_contract_scope(
                &["acct_provider_contract", "acct_scope_new"],
                &["acct_scope_new"],
                off_shift_session,
            );
            let ctx = AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new(format!("req_siwc_opt_offshift_{mode_label}_{key}"))
                        .unwrap(),
                    ClientApiKeyId::new("key_openai_contract").unwrap(),
                ),
                NonZeroU32::MIN,
                SystemTime::now() + Duration::from_secs(30),
                account_policy(),
                AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
                None,
                CancellationToken::new(),
            );
            let error = provider(&mixed)
                .execute(
                    planned_request(
                        "openai",
                        Operation::Generate(request(body.clone(), Map::new())),
                    ),
                    ctx,
                )
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!(
                        "{key}/{mode_label}: off-shift OAuth with on-shift SIWC must reach siwc::validate"
                    )
                });
            assert_eq!(
                error.send_state(),
                UpstreamSendState::NotSent,
                "{key}/{mode_label}"
            );
            assert_eq!(
                error.kind(),
                ProviderErrorKind::InvalidRequest,
                "{key}/{mode_label}: expected 400 InvalidRequest from siwc::validate, got {error:?}"
            );
        }

        // 对照：真实会话已绑定到下班 OAuth 且策略为 OffShiftSession::Keep 时，OAuth 仍允许接单并避开 SIWC
        let affinity = Arc::new(MemorySessionAffinity::default());
        let bound_provider = provider_with_affinity(&mixed, affinity);
        let session_ctx = Map::from_iter([(
            "session_id".to_owned(),
            json!(format!("sess_opt_keep_{key}")),
        )]);
        let seed_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_siwc_opt_seed_{key}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(
                BTreeSet::from([ProviderAccountId::new("acct_provider_contract").unwrap()]),
                None,
                None,
            )
            .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let seeded = Arc::clone(&bound_provider)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(request(
                        json!({
                            "model": "gpt-6.3-astra",
                            "stream": true,
                            "input": [{"role": "user", "content": "bind oauth"}]
                        }),
                        session_ctx.clone(),
                    )),
                ),
                seed_ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            seeded.metadata().provider_account_id().as_str(),
            "acct_scope_new"
        );
        drop(seeded);
        let keep_scope = scheduled_contract_scope(
            &["acct_provider_contract", "acct_scope_new"],
            &["acct_scope_new"],
            OffShiftSession::Keep,
        );
        let keep_ctx = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(format!("req_siwc_opt_keep_{key}")).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            ),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy(),
            AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(keep_scope),
            None,
            CancellationToken::new(),
        );
        let kept_stream = bound_provider
            .execute(
                planned_request("openai", Operation::Generate(request(body, session_ctx))),
                keep_ctx,
            )
            .await
            .unwrap_or_else(|error| {
                panic!("{key}: OffShiftSession::Keep bound OAuth should stay selected: {error:?}")
            });
        assert_eq!(
            kept_stream.metadata().provider_account_id().as_str(),
            "acct_scope_new",
            "{key}"
        );
    }
}

#[tokio::test]
async fn siwc_encrypted_history_ignores_selection_hint_as_verified_owner() {
    use gateway_core::account::AccountAffinity;

    for (label, encrypted_item) in [
        (
            "compaction",
            json!({"type": "compaction", "id": "cmp_hint", "encrypted_content": "WkhGcompaction"}),
        ),
        (
            "reasoning",
            json!({"type": "reasoning", "id": "rs_hint", "summary": [], "encrypted_content": "WkhGreasoning"}),
        ),
    ] {
        for (mode_label, affinity_mode) in [
            ("preferred", AccountAffinity::Preferred),
            ("strict", AccountAffinity::Strict),
        ] {
            let mixed = Arc::new(MemoryAccountStore::default());
            mixed.seed_siwc("acct_provider_contract").await;
            create_account(&mixed, "acct_scope_new").await;

            let make_ctx = |req_id: &str, excluded: BTreeSet<ProviderAccountId>| {
                AttemptContext::new(
                    RequestAttemptContext::new(
                        ModelRequestId::new(req_id).unwrap(),
                        ClientApiKeyId::new("key_openai_contract").unwrap(),
                    ),
                    NonZeroU32::MIN,
                    SystemTime::now() + Duration::from_secs(30),
                    account_policy().with_account_affinity(affinity_mode),
                    AccountAttemptContext::new(excluded, None, None)
                        .with_account_scope(contract_account_scope()),
                    None,
                    CancellationToken::new(),
                )
            };

            // 1. prompt_cache_key (CLIENT_CACHE_PREFERENCE, selection_hint=true) 绑定到 SIWC 后，
            //    跨会话携带 encrypted_content 不得将该 SIWC 视作 verified_owner，必须避开 SIWC 路由到 OAuth
            let cache_affinity = Arc::new(MemorySessionAffinity::default());
            let cache_provider = provider_with_affinity(&mixed, cache_affinity.clone());
            let cache_key = format!("shared-cache-key-{mode_label}-{label}");
            let turn1 = request(
                json!({
                    "model": "gpt-6.3-astra",
                    "stream": true,
                    "prompt_cache_key": cache_key,
                    "input": [{"role": "user", "content": "session 1 warmup"}]
                }),
                Map::new(),
            );
            let seeded = Arc::clone(&cache_provider)
                .execute(
                    planned_request("openai", Operation::Generate(turn1)),
                    make_ctx(
                        &format!("req_hint_cache_seed_{mode_label}_{label}"),
                        BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                    ),
                )
                .await
                .unwrap();
            assert_eq!(
                seeded.metadata().provider_account_id().as_str(),
                "acct_provider_contract"
            );
            drop(seeded);
            let cache_lookups_before = cache_affinity.lookup_keys().len();

            let turn2 = request(
                json!({
                    "model": "gpt-6.3-astra",
                    "stream": true,
                    "prompt_cache_key": cache_key,
                    "input": [
                        encrypted_item.clone(),
                        {"role": "user", "content": "session 2 foreign encrypted history"}
                    ]
                }),
                Map::new(),
            );
            let routed = cache_provider
                .execute(
                    planned_request("openai", Operation::Generate(turn2)),
                    make_ctx(
                        &format!("req_hint_cache_enc_{mode_label}_{label}"),
                        BTreeSet::new(),
                    ),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{label}/{mode_label}: prompt_cache_key hint must not route encrypted_content to SIWC: {error:?}"
                    )
                });
            assert!(
                cache_affinity.lookup_keys().len() > cache_lookups_before,
                "{label}/{mode_label}: expected prompt_cache_key lookup on turn 2"
            );
            assert_eq!(
                routed.metadata().provider_account_id().as_str(),
                "acct_scope_new",
                "{label}/{mode_label}: prompt_cache_key selection_hint must not count as verified SIWC owner"
            );
            drop(routed);

            // 2. 同开场提示词哈希 (CONTENT_PREFERENCE, selection_hint=true) 绑定到 SIWC 后，
            //    携带 encrypted_content 的续轮同样不得把该 SIWC 视作 verified_owner
            let content_affinity = Arc::new(MemorySessionAffinity::default());
            let content_provider = provider_with_affinity(&mixed, content_affinity.clone());
            let opening_prompt = format!("shared opening prompt {mode_label} {label}");
            let content_turn1 = request(
                json!({
                    "model": "gpt-6.3-astra",
                    "stream": true,
                    "instructions": "shared system instructions",
                    "input": [{"role": "user", "content": opening_prompt}]
                }),
                Map::new(),
            );
            let content_seeded = Arc::clone(&content_provider)
                .execute(
                    planned_request("openai", Operation::Generate(content_turn1)),
                    make_ctx(
                        &format!("req_hint_content_seed_{mode_label}_{label}"),
                        BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                    ),
                )
                .await
                .unwrap();
            assert_eq!(
                content_seeded.metadata().provider_account_id().as_str(),
                "acct_provider_contract"
            );
            drop(content_seeded);
            let content_lookups_before = content_affinity.lookup_keys().len();

            let content_turn2 = request(
                json!({
                    "model": "gpt-6.3-astra",
                    "stream": true,
                    "instructions": "shared system instructions",
                    "input": [
                        {"role": "user", "content": opening_prompt},
                        encrypted_item.clone(),
                        {"role": "user", "content": "follow-up with foreign encrypted history"}
                    ]
                }),
                Map::new(),
            );
            let content_routed = content_provider
                .execute(
                    planned_request("openai", Operation::Generate(content_turn2)),
                    make_ctx(
                        &format!("req_hint_content_enc_{mode_label}_{label}"),
                        BTreeSet::new(),
                    ),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{label}/{mode_label}: content preference hint must not route encrypted_content to SIWC: {error:?}"
                    )
                });
            assert!(
                content_affinity.lookup_keys().len() > content_lookups_before,
                "{label}/{mode_label}: expected content-preference lookup on turn 2"
            );
            assert_eq!(
                content_routed.metadata().provider_account_id().as_str(),
                "acct_scope_new",
                "{label}/{mode_label}: content-preference selection_hint must not count as verified SIWC owner"
            );
            drop(content_routed);

            // 3. 对照：真实 session_id（root-session, selection_hint=false）绑定的 SIWC 仍被识别为 verified_owner
            let real_affinity = Arc::new(MemorySessionAffinity::default());
            let real_provider = provider_with_affinity(&mixed, real_affinity);
            let real_ctx = Map::from_iter([(
                "session_id".to_owned(),
                json!(format!("real-session-{mode_label}-{label}")),
            )]);
            let real_turn1 = request(
                json!({
                    "model": "gpt-6.3-astra",
                    "stream": true,
                    "input": [{"role": "user", "content": "bind real session"}]
                }),
                real_ctx.clone(),
            );
            let real_seeded = Arc::clone(&real_provider)
                .execute(
                    planned_request("openai", Operation::Generate(real_turn1)),
                    make_ctx(
                        &format!("req_real_sess_seed_{mode_label}_{label}"),
                        BTreeSet::from([ProviderAccountId::new("acct_scope_new").unwrap()]),
                    ),
                )
                .await
                .unwrap();
            assert_eq!(
                real_seeded.metadata().provider_account_id().as_str(),
                "acct_provider_contract"
            );
            drop(real_seeded);

            let real_turn2 = request(
                json!({
                    "model": "gpt-6.3-astra",
                    "stream": true,
                    "input": [
                        encrypted_item.clone(),
                        {"role": "user", "content": "continue real SIWC session"}
                    ]
                }),
                real_ctx,
            );
            let real_routed = real_provider
                .execute(
                    planned_request("openai", Operation::Generate(real_turn2)),
                    make_ctx(
                        &format!("req_real_sess_enc_{mode_label}_{label}"),
                        BTreeSet::new(),
                    ),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "{label}/{mode_label}: verified session_id SIWC owner should stay selected: {error:?}"
                    )
                });
            assert_eq!(
                real_routed.metadata().provider_account_id().as_str(),
                "acct_provider_contract",
                "{label}/{mode_label}: real session_id binding must remain verified SIWC owner"
            );
        }
    }
}
