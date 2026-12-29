//! 验证客户端轮次 token 的全量回传、失败重试与账号状态隔离

use super::*;

const TOKEN: &str = "upstream-turn-state";

fn full_body() -> Value {
    json!({
        "model": "gpt-5.4", "store": false,
        "input": [{"role": "user", "content": "hello"}],
        "client_metadata": {
            "session_id": "turn-state-session",
            "thread_id": "turn-state-thread",
            "turn_id": "turn-state-turn"
        }
    })
}

fn full_request(body: Value, token: Option<&str>, websocket: bool) -> Operation {
    let mut protocol_context = Map::from_iter([
        ("use_websocket".to_owned(), json!(websocket)),
        (
            "session_id".to_owned(),
            body["client_metadata"]["session_id"].clone(),
        ),
        (
            "thread_id".to_owned(),
            body["client_metadata"]["thread_id"].clone(),
        ),
        (
            "turn_metadata".to_owned(),
            json!(body["client_metadata"].to_string()),
        ),
    ]);
    if let Some(token) = token {
        protocol_context.insert("turn_state".to_owned(), json!(token));
        protocol_context.insert(
            "opaque_request_headers".to_owned(),
            json!([["x-codex-turn-state", STANDARD.encode(token)]]),
        );
    }
    Operation::Generate(GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
            .unwrap()
            .with_context(protocol_context),
    ))
}

async fn collect_response(
    provider: &Arc<CodexProvider>,
    operation: Operation,
    context: AttemptContext,
) -> Result<bool, gateway_core::error::ProviderError> {
    let mut stream = provider
        .clone()
        .execute(planned_request("openai", operation), context)
        .await?;
    let mut observed_token = false;
    while let Some(event) = stream.next().await {
        let event = event?;
        if let Some(observation) = event.response_observation() {
            observed_token |= observation.client_headers().iter().any(|header| {
                header.name() == "x-codex-turn-state" && header.value().as_ref() == TOKEN.as_bytes()
            });
        }
    }
    Ok(observed_token)
}

async fn http_fixture() -> (Arc<MemoryAccountStore>, MockServer, Arc<CodexProvider>) {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", TOKEN)
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .mount(&server)
        .await;
    let provider = provider_with_base_url(&store, server.uri());
    (store, server, provider)
}

#[tokio::test]
async fn same_turn_full_http_request_preserves_observed_token_without_restoring_other_account_state()
 {
    let (_store, server, provider) = http_fixture().await;
    assert!(
        collect_response(
            &provider,
            full_request(full_body(), None, false),
            context("req_turn_first", CancellationToken::new())
        )
        .await
        .unwrap()
    );
    let mut body = full_body();
    body["client_metadata"]["x-codex-turn-state"] = json!(TOKEN);
    body["client_metadata"]["response_id"] = json!("unowned-response");
    body["client_metadata"]["parent_response_id"] = json!("unowned-parent");
    body["client_metadata"]["account_id"] = json!("unowned-account");
    collect_response(
        &provider,
        full_request(body, Some(TOKEN), false),
        context("req_turn_echo", CancellationToken::new()),
    )
    .await
    .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].headers["x-codex-turn-state"], TOKEN);
    let body = captured_request_body(&requests[1]);
    assert_eq!(body["client_metadata"]["x-codex-turn-state"], TOKEN);
    assert!(body.get("previous_response_id").is_none());
    for field in ["response_id", "parent_response_id", "account_id"] {
        assert!(
            body["client_metadata"].get(field).is_none(),
            "{field} must remain scoped"
        );
    }
}

#[tokio::test]
async fn full_http_request_strips_unobserved_client_header_and_metadata_tokens() {
    let (_store, server, provider) = http_fixture().await;
    let mut body = full_body();
    body["client_metadata"]["x-codex-turn-state"] = json!("unobserved-token");
    collect_response(
        &provider,
        full_request(body, Some(TOKEN), false),
        context("req_turn_echo", CancellationToken::new()),
    )
    .await
    .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert!(!requests[0].headers.contains_key("x-codex-turn-state"));
    assert!(
        captured_request_body(&requests[0])["client_metadata"]
            .get("x-codex-turn-state")
            .is_none()
    );
}

#[tokio::test]
async fn turn_state_from_failed_http_response_survives_client_retry() {
    let (_store, server, provider) = http_fixture().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(ResponseTemplate::new(400)
            .insert_header("x-codex-turn-state", TOKEN)
            .set_body_json(json!({"error": {"type": "invalid_request_error", "message": "Invalid request."}})))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server).await;
    assert!(
        collect_response(
            &provider,
            full_request(full_body(), None, false),
            context("req_turn_first", CancellationToken::new())
        )
        .await
        .is_err()
    );
    collect_response(
        &provider,
        full_request(full_body(), Some(TOKEN), false),
        context("req_turn_echo", CancellationToken::new()),
    )
    .await
    .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].headers["x-codex-turn-state"], TOKEN);
}

#[tokio::test]
async fn client_turn_state_does_not_authorize_an_unowned_previous_response_id() {
    let (_store, server, provider) = http_fixture().await;
    collect_response(
        &provider,
        full_request(full_body(), None, false),
        context("req_turn_first", CancellationToken::new()),
    )
    .await
    .unwrap();
    let mut body = full_body();
    body["previous_response_id"] = json!("unowned-response");
    let error = collect_response(
        &provider,
        full_request(body, Some(TOKEN), false),
        context("req_turn_echo", CancellationToken::new()),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error
            .client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("previous_response_not_found")
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn full_http_replay_requires_observed_turn_state_ownership() {
    for case in ["new_provider", "expired_affinity", "missing_turn"] {
        let (store, server, provider) = http_fixture().await;
        let first_context = if case == "expired_affinity" {
            AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new("req_turn_first").unwrap(),
                    ClientApiKeyId::new("key_openai_contract").unwrap(),
                ),
                NonZeroU32::new(1).unwrap(),
                SystemTime::now() + Duration::from_secs(30),
                account_policy().with_session_affinity_ttl(Duration::ZERO),
                AccountAttemptContext::new(BTreeSet::new(), None, None)
                    .with_account_scope(contract_account_scope()),
                None,
                CancellationToken::new(),
            )
        } else {
            context("req_turn_first", CancellationToken::new())
        };
        collect_response(
            &provider,
            full_request(full_body(), None, false),
            first_context,
        )
        .await
        .unwrap();
        let provider = if case == "new_provider" {
            provider_with_base_url(&store, server.uri())
        } else {
            provider
        };
        let mut body = full_body();
        if case == "missing_turn" {
            body["client_metadata"]
                .as_object_mut()
                .unwrap()
                .remove("turn_id");
        }
        for key in ["turnState", "turn_state", "x-codex-turn-state"] {
            body[key] = json!(TOKEN);
            body["client_metadata"][key] = json!(TOKEN);
        }
        collect_response(
            &provider,
            full_request(body, Some(TOKEN), false),
            context("req_turn_echo", CancellationToken::new()),
        )
        .await
        .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        let requests = server.received_requests().await.unwrap();
        let body = captured_request_body(&requests[1]);
        let metadata: Value = serde_json::from_str(
            requests[1].headers["x-codex-turn-metadata"]
                .to_str()
                .unwrap(),
        )
        .unwrap();
        if case == "new_provider" {
            // 重启或无归属证明的新实例必须按零信任清除未观测的 turn_state，防止旧账号票据串号
            assert!(
                !requests[1].headers.contains_key("x-codex-turn-state"),
                "{case}"
            );
            for key in ["turnState", "turn_state", "x-codex-turn-state"] {
                assert!(body.get(key).is_none(), "{case}: {key}");
                assert!(body["client_metadata"].get(key).is_none(), "{case}: {key}");
                assert!(metadata.get(key).is_none(), "{case}: {key}");
            }
        } else {
            assert_eq!(requests[1].headers["x-codex-turn-state"], TOKEN, "{case}");
            for key in ["turnState", "turn_state", "x-codex-turn-state"] {
                assert_eq!(body[key], TOKEN, "{case}: {key}");
                assert_eq!(body["client_metadata"][key], TOKEN, "{case}: {key}");
                assert_eq!(metadata[key], TOKEN, "{case}: {key}");
            }
        }
    }
}

#[tokio::test]
async fn conflicting_account_owner_clears_client_turn_state() {
    let (_store, server, provider) = http_fixture().await;
    let mut body = full_body();
    for key in ["turnState", "turn_state", "x-codex-turn-state"] {
        body[key] = json!(TOKEN);
        body["client_metadata"][key] = json!(TOKEN);
    }
    collect_response(
        &provider,
        full_request(body, Some(TOKEN), false),
        context_with_state_owner("req_turn_switch", "acct_scope_old"),
    )
    .await
    .unwrap();
    let requests = server.received_requests().await.unwrap();
    assert!(!requests[0].headers.contains_key("x-codex-turn-state"));
    let body = captured_request_body(&requests[0]);
    let metadata: Value = serde_json::from_str(
        requests[0].headers["x-codex-turn-metadata"]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    for key in ["turnState", "turn_state", "x-codex-turn-state"] {
        assert!(body.get(key).is_none(), "{key}");
        assert!(body["client_metadata"].get(key).is_none(), "{key}");
        assert!(metadata.get(key).is_none(), "{key}");
    }
}

#[tokio::test]
async fn full_http_request_does_not_restore_a_token_omitted_by_the_client() {
    let (_store, server, provider) = http_fixture().await;
    for request_id in ["req_turn_first", "req_turn_omitted"] {
        collect_response(
            &provider,
            full_request(full_body(), None, false),
            context(request_id, CancellationToken::new()),
        )
        .await
        .unwrap();
    }
    let requests = server.received_requests().await.unwrap();
    assert!(!requests[1].headers.contains_key("x-codex-turn-state"));
    assert!(
        captured_request_body(&requests[1])["client_metadata"]
            .get("x-codex-turn-state")
            .is_none()
    );
}

#[tokio::test]
async fn websocket_metadata_turn_state_survives_full_replay_after_completion_or_failure() {
    for (fail_first, new_provider) in [(false, false), (true, false), (false, true), (true, true)] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_session_affinity").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = accept_codex_test_websocket(stream).await;
            websocket.next().await.unwrap().unwrap();
            websocket
                .send(Message::Text(
                    json!({
                        "type": "response.metadata", "headers": {"x-codex-turn-state": [TOKEN]}
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            if !fail_first {
                websocket
                    .send(Message::Text(
                        CAPTURE_COMPLETED_SSE
                            .lines()
                            .find_map(|line| line.strip_prefix("data: "))
                            .unwrap()
                            .to_owned()
                            .into(),
                    ))
                    .await
                    .unwrap();
            }
            websocket.close(None).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            websocket = accept_codex_test_websocket(stream).await;
            let echo: Value = loop {
                match websocket.next().await.unwrap().unwrap() {
                    Message::Text(text) => break serde_json::from_str(&text).unwrap(),
                    Message::Ping(payload) => websocket.send(Message::Pong(payload)).await.unwrap(),
                    Message::Close(_) => {
                        let (stream, _) = listener.accept().await.unwrap();
                        websocket = accept_codex_test_websocket(stream).await;
                    }
                    other => panic!("expected response.create, got {other:?}"),
                }
            };
            websocket
                .send(Message::Text(
                    CAPTURE_COMPLETED_SSE
                        .lines()
                        .find_map(|line| line.strip_prefix("data: "))
                        .unwrap()
                        .to_owned()
                        .into(),
                ))
                .await
                .unwrap();
            echo
        });
        let provider = provider_with_base_url(&store, base_url.clone());
        let first = collect_response(
            &provider,
            full_request(full_body(), None, true),
            context("req_turn_first", CancellationToken::new()),
        )
        .await;
        assert_eq!(first.is_err(), fail_first);
        let provider = if new_provider {
            provider_with_base_url(&store, base_url)
        } else {
            provider
        };
        let mut body = full_body();
        body["client_metadata"]["x-codex-turn-state"] = json!(TOKEN);
        collect_response(
            &provider,
            full_request(body, None, true),
            context("req_turn_echo", CancellationToken::new()),
        )
        .await
        .unwrap();
        let echo = timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        if new_provider {
            assert!(
                echo["client_metadata"].get("x-codex-turn-state").is_none(),
                "new provider without ownership proof must strip turn state (fail_first: {fail_first})"
            );
        } else {
            assert_eq!(
                echo["client_metadata"]["x-codex-turn-state"], TOKEN,
                "failed first response: {fail_first}, new provider: {new_provider}"
            );
        }
        assert!(echo.get("previous_response_id").is_none());
    }
}

#[tokio::test]
async fn foreign_account_turn_state_is_stripped_and_scrubs_cross_account_headers_even_after_failover()
 {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_scope_same").await;
    let server = MockServer::start().await;
    let calls = std::sync::atomic::AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |_: &wiremock::Request| {
            let token = if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                "acct-a-turn-state"
            } else {
                "acct-b-turn-state"
            };
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", token)
                .set_body_string(CAPTURE_COMPLETED_SSE)
        })
        .expect(4)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let build_request = |token: Option<&str>| {
        let mut body = full_body();
        // 根会话 thread_id == session_id，才能触发正常跨账号故障切换而非子线程排队等待
        body["client_metadata"]["thread_id"] = body["client_metadata"]["session_id"].clone();
        body["client_metadata"]["sentry-trace"] = json!("client-trace");
        if let Some(token) = token {
            body["client_metadata"]["x-codex-turn-state"] = json!(token);
        }
        let mut headers = vec![
            json!([
                "traceparent",
                STANDARD.encode("00-11111111111111111111111111111111-2222222222222222-01")
            ]),
            json!(["sentry-trace", STANDARD.encode("client-trace")]),
            json!(["baggage", STANDARD.encode("sentry-environment=prod")]),
        ];
        let mut protocol_context = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            (
                "session_id".to_owned(),
                body["client_metadata"]["session_id"].clone(),
            ),
            (
                "thread_id".to_owned(),
                body["client_metadata"]["thread_id"].clone(),
            ),
            (
                "turn_metadata".to_owned(),
                json!(body["client_metadata"].to_string()),
            ),
        ]);
        if let Some(token) = token {
            protocol_context.insert("turn_state".to_owned(), json!(token));
            headers.push(json!(["x-codex-turn-state", STANDARD.encode(token)]));
        }
        protocol_context.insert("opaque_request_headers".to_owned(), json!(headers));
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                .unwrap()
                .with_context(protocol_context),
        ))
    };

    // 第 1 轮命中账号 A，签发 acct-a-turn-state
    collect_response(
        &provider,
        build_request(None),
        context("req_turn_a1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // 账号 A 停用后切换到账号 B
    store
        .set_enabled(&ProviderAccountId::new("acct_scope_same").unwrap(), false)
        .await
        .unwrap();
    create_account(&store, "acct_scope_new").await;

    // 第 2 轮（首次换号）客户端仍回传账号 A 的票据 -> 清除并由账号 B 签发 acct-b-turn-state
    collect_response(
        &provider,
        build_request(Some("acct-a-turn-state")),
        context("req_turn_b1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // 第 3 轮（换号后的后续请求，account_switch=false）：模拟 Codex Desktop OnceLock 继续回传账号 A 票据
    collect_response(
        &provider,
        build_request(Some("acct-a-turn-state")),
        context("req_turn_b2_stale_a", CancellationToken::new()),
    )
    .await
    .unwrap();

    // 第 4 轮回传账号 B 自己签发的票据 -> 校验通过并保留
    collect_response(
        &provider,
        build_request(Some("acct-b-turn-state")),
        context("req_turn_b3_own", CancellationToken::new()),
    )
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests[0].headers["chatgpt-account-id"],
        "chatgpt-acct_scope_same"
    );
    for idx in [1, 2] {
        assert_eq!(
            requests[idx].headers["chatgpt-account-id"],
            "chatgpt-acct_scope_new"
        );
        assert!(
            !requests[idx].headers.contains_key("x-codex-turn-state"),
            "req {idx}"
        );
        assert!(
            !requests[idx].headers.contains_key("traceparent"),
            "req {idx}"
        );
        assert!(
            !requests[idx].headers.contains_key("sentry-trace"),
            "req {idx}"
        );
        assert!(!requests[idx].headers.contains_key("baggage"), "req {idx}");
        let body = captured_request_body(&requests[idx]);
        assert!(
            body["client_metadata"].get("x-codex-turn-state").is_none(),
            "req {idx}"
        );
        assert!(
            body["client_metadata"].get("sentry-trace").is_none(),
            "req {idx}"
        );
        let metadata: Value = serde_json::from_str(
            requests[idx].headers["x-codex-turn-metadata"]
                .to_str()
                .unwrap(),
        )
        .unwrap();
        assert!(metadata.get("x-codex-turn-state").is_none(), "req {idx}");
        assert!(metadata.get("sentry-trace").is_none(), "req {idx}");
    }
    assert_eq!(
        requests[3].headers["chatgpt-account-id"],
        "chatgpt-acct_scope_new"
    );
    assert_eq!(
        requests[3].headers["x-codex-turn-state"],
        "acct-b-turn-state"
    );
    assert_eq!(requests[3].headers["sentry-trace"], "client-trace");
}

#[tokio::test]
async fn foreign_account_turn_state_is_blocked_across_different_client_api_keys() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_scope_same").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "cross-key-acct-a-token")
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .expect(2)
        .mount(&server)
        .await;
    let provider = provider_with_base_url(&store, server.uri());

    // Key A 走账号 A 签发 cross-key-acct-a-token
    collect_response(
        &provider,
        full_request(full_body(), None, false),
        context_for_request(
            RequestAttemptContext::new(
                ModelRequestId::new("req_key_a").unwrap(),
                ClientApiKeyId::new("key_a").unwrap(),
            ),
            CancellationToken::new(),
        ),
    )
    .await
    .unwrap();

    // 停用账号 A，启用账号 B，模拟上游中转切到另一把 Client API Key B 并继续携带账号 A 票据
    store
        .set_enabled(&ProviderAccountId::new("acct_scope_same").unwrap(), false)
        .await
        .unwrap();
    create_account(&store, "acct_scope_new").await;

    let mut body = full_body();
    body["client_metadata"]["x-codex-turn-state"] = json!("cross-key-acct-a-token");
    collect_response(
        &provider,
        full_request(body, Some("cross-key-acct-a-token"), false),
        context_for_request(
            RequestAttemptContext::new(
                ModelRequestId::new("req_key_b").unwrap(),
                ClientApiKeyId::new("key_b").unwrap(),
            ),
            CancellationToken::new(),
        ),
    )
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].headers["chatgpt-account-id"],
        "chatgpt-acct_scope_same"
    );
    assert_eq!(
        requests[1].headers["chatgpt-account-id"],
        "chatgpt-acct_scope_new"
    );
    assert!(!requests[1].headers.contains_key("x-codex-turn-state"));
    assert!(
        captured_request_body(&requests[1])["client_metadata"]
            .get("x-codex-turn-state")
            .is_none()
    );
}

#[tokio::test]
async fn same_account_pinned_continuation_strips_foreign_turn_state_and_allows_replay() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_scope_same").await;
    let server = MockServer::start().await;
    let calls = std::sync::atomic::AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |_: &wiremock::Request| {
            let token = if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                "acct-a-turn-state"
            } else {
                "acct-b-turn-state"
            };
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", token)
                .set_body_string(CAPTURE_COMPLETED_SSE)
        })
        .expect(3)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let build_request = |token: Option<&str>, previous_response_id: Option<&str>| {
        let mut body = full_body();
        body["client_metadata"]["thread_id"] = body["client_metadata"]["session_id"].clone();
        body["client_metadata"]["sentry-trace"] = json!("client-trace");
        if let Some(token) = token {
            body["client_metadata"]["x-codex-turn-state"] = json!(token);
        }
        if let Some(previous_response_id) = previous_response_id {
            body["previous_response_id"] = json!(previous_response_id);
        }
        let mut headers = vec![
            json!([
                "traceparent",
                STANDARD.encode("00-11111111111111111111111111111111-2222222222222222-01")
            ]),
            json!(["sentry-trace", STANDARD.encode("client-trace")]),
            json!(["baggage", STANDARD.encode("sentry-environment=prod")]),
        ];
        let mut protocol_context = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            (
                "session_id".to_owned(),
                body["client_metadata"]["session_id"].clone(),
            ),
            (
                "thread_id".to_owned(),
                body["client_metadata"]["thread_id"].clone(),
            ),
            (
                "turn_metadata".to_owned(),
                json!(body["client_metadata"].to_string()),
            ),
        ]);
        if let Some(token) = token {
            protocol_context.insert("turn_state".to_owned(), json!(token));
            headers.push(json!(["x-codex-turn-state", STANDARD.encode(token)]));
        }
        headers.push(json!([
            "x-codex-turn-metadata",
            STANDARD.encode(body["client_metadata"].to_string())
        ]));
        protocol_context.insert("opaque_request_headers".to_owned(), json!(headers));
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                .unwrap()
                .with_context(protocol_context),
        ))
    };

    // 第 1 轮在账号 A 签发 acct-a-turn-state
    collect_response(
        &provider,
        build_request(None, None),
        context("req_pin_a1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // 停用账号 A，切换到账号 B
    store
        .set_enabled(&ProviderAccountId::new("acct_scope_same").unwrap(), false)
        .await
        .unwrap();
    create_account(&store, "acct_scope_new").await;

    // 第 2 轮切到账号 B 建立亲和
    collect_response(
        &provider,
        build_request(Some("acct-a-turn-state"), None),
        context("req_pin_b1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // 第 3 轮带着明确归属账号 B 的 previous_response_id 与旧账号 A 的 OnceLock 票据
    let provider_kind = ProviderKind::new("openai").unwrap();
    let owner_b = ProviderAccountStateOwner::new(
        provider_kind.clone(),
        ProviderAccountId::new("acct_scope_new").unwrap(),
    );
    let pin_b = NativeContinuationPin::new(
        PreviousResponseId::new("resp_b_client"),
        PreviousResponseId::new("resp_b_upstream"),
        ClientApiKeyId::new("key_openai_contract").unwrap(),
        provider_kind,
        ProviderAccountId::new("acct_scope_new").unwrap(),
    );
    let ctx_b = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_pin_b2_foreign_ts").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_request_location(Some(global_request_location())),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(30),
        account_policy(),
        AccountAttemptContext::new(BTreeSet::new(), None, Some(owner_b))
            .with_account_scope(contract_account_scope()),
        Some(ContinuationBinding::Pinned(pin_b)),
        CancellationToken::new(),
    )
    .with_continuation_attempt(ContinuationAttempt::Native);

    collect_response(
        &provider,
        build_request(Some("acct-a-turn-state"), Some("resp_b_client")),
        ctx_b,
    )
    .await
    .unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    let req = &requests[2];
    assert_eq!(req.headers["chatgpt-account-id"], "chatgpt-acct_scope_new");
    assert!(!req.headers.contains_key("x-codex-turn-state"));
    assert!(!req.headers.contains_key("traceparent"));
    assert!(!req.headers.contains_key("sentry-trace"));
    assert!(!req.headers.contains_key("baggage"));
    let body = captured_request_body(req);
    assert_eq!(body["previous_response_id"], "resp_b_upstream");
    assert!(body["client_metadata"].get("x-codex-turn-state").is_none());
    assert!(body["client_metadata"].get("sentry-trace").is_none());
    let metadata: Value =
        serde_json::from_str(req.headers["x-codex-turn-metadata"].to_str().unwrap()).unwrap();
    assert!(metadata.get("x-codex-turn-state").is_none());
    assert!(metadata.get("sentry-trace").is_none());
}

#[tokio::test]
async fn cross_account_or_external_continuation_with_foreign_turn_state_stays_blocked() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_scope_same").await;
    let server = MockServer::start().await;
    let calls = std::sync::atomic::AtomicUsize::new(0);
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |_: &wiremock::Request| {
            let token = if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                "acct-a-turn-state"
            } else {
                "acct-b-turn-state"
            };
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", token)
                .set_body_string(CAPTURE_COMPLETED_SSE)
        })
        .expect(2)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let build_request = |token: Option<&str>, previous_response_id: Option<&str>| {
        let mut body = full_body();
        body["client_metadata"]["thread_id"] = body["client_metadata"]["session_id"].clone();
        if let Some(token) = token {
            body["client_metadata"]["x-codex-turn-state"] = json!(token);
        }
        if let Some(previous_response_id) = previous_response_id {
            body["previous_response_id"] = json!(previous_response_id);
        }
        let mut protocol_context = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            (
                "session_id".to_owned(),
                body["client_metadata"]["session_id"].clone(),
            ),
            (
                "thread_id".to_owned(),
                body["client_metadata"]["thread_id"].clone(),
            ),
            (
                "turn_metadata".to_owned(),
                json!(body["client_metadata"].to_string()),
            ),
        ]);
        if let Some(token) = token {
            protocol_context.insert("turn_state".to_owned(), json!(token));
            protocol_context.insert(
                "opaque_request_headers".to_owned(),
                json!([["x-codex-turn-state", STANDARD.encode(token)]]),
            );
        }
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                .unwrap()
                .with_context(protocol_context),
        ))
    };

    // 第 1 轮在账号 A 签发 acct-a-turn-state，随后切到账号 B
    collect_response(
        &provider,
        build_request(None, None),
        context("req_blk_a1", CancellationToken::new()),
    )
    .await
    .unwrap();
    store
        .set_enabled(&ProviderAccountId::new("acct_scope_same").unwrap(), false)
        .await
        .unwrap();
    create_account(&store, "acct_scope_new").await;
    collect_response(
        &provider,
        build_request(Some("acct-a-turn-state"), None),
        context("req_blk_b1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // (a) 明确跨号（previous_response_id 属于 A）+ foreign_turn_state -> 仍拒 400 scope_unavailable
    let provider_kind = ProviderKind::new("openai").unwrap();
    let owner_a = ProviderAccountStateOwner::new(
        provider_kind.clone(),
        ProviderAccountId::new("acct_scope_same").unwrap(),
    );
    let pin_a = NativeContinuationPin::new(
        PreviousResponseId::new("resp_a_client"),
        PreviousResponseId::new("resp_a_upstream"),
        ClientApiKeyId::new("key_openai_contract").unwrap(),
        provider_kind.clone(),
        ProviderAccountId::new("acct_scope_same").unwrap(),
    );
    let ctx_cross = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_blk_cross").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_request_location(Some(global_request_location())),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(30),
        account_policy(),
        AccountAttemptContext::new(BTreeSet::new(), None, Some(owner_a))
            .with_account_scope(contract_account_scope()),
        Some(ContinuationBinding::Pinned(pin_a)),
        CancellationToken::new(),
    )
    .with_continuation_attempt(ContinuationAttempt::Native);
    let err_cross = collect_response(
        &provider,
        build_request(Some("acct-a-turn-state"), Some("resp_a_client")),
        ctx_cross,
    )
    .await
    .unwrap_err();
    assert_eq!(
        err_cross.kind(),
        gateway_core::error::ProviderErrorKind::ContinuationRecoveryRequired
    );

    // (b) 未确权的 External previous_response_id + foreign_turn_state（即便 account_state_owner 为 B）-> 仍拒
    let owner_b = ProviderAccountStateOwner::new(
        provider_kind,
        ProviderAccountId::new("acct_scope_new").unwrap(),
    );
    let ctx_ext = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_blk_ext").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_request_location(Some(global_request_location())),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(30),
        account_policy(),
        AccountAttemptContext::new(BTreeSet::new(), None, Some(owner_b))
            .with_account_scope(contract_account_scope()),
        Some(ContinuationBinding::External(PreviousResponseId::new(
            "resp_ext",
        ))),
        CancellationToken::new(),
    )
    .with_continuation_attempt(ContinuationAttempt::ReplayAny);
    let err_ext = collect_response(
        &provider,
        build_request(Some("acct-a-turn-state"), Some("resp_ext")),
        ctx_ext,
    )
    .await
    .unwrap_err();
    assert_eq!(
        err_ext.kind(),
        gateway_core::error::ProviderErrorKind::ContinuationRecoveryRequired
    );

    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

async fn collect_turn_state_check(
    provider: &Arc<CodexProvider>,
    operation: Operation,
    context: AttemptContext,
) -> Result<Option<Value>, gateway_core::error::ProviderError> {
    let mut stream = provider
        .clone()
        .execute(planned_request("openai", operation), context)
        .await?;
    let mut last_check = None;
    while let Some(event) = stream.next().await {
        let event = event?;
        if let Some(observation) = event.response_observation()
            && let Some(raw) = observation.provider_metadata()
            && let Ok(parsed) = serde_json::from_str::<Value>(raw.as_json())
            && let Some(check) = parsed.get("turnStateCheck")
        {
            last_check = Some(check.clone());
        }
    }
    Ok(last_check)
}

fn session_body(session_id: &str, model: &str) -> Value {
    session_turn_body(session_id, "turn-obs-1", model)
}

fn session_turn_body(session_id: &str, turn_id: &str, model: &str) -> Value {
    json!({
        "model": model,
        "store": false,
        "input": [{"role": "user", "content": "hello"}],
        "client_metadata": {
            "session_id": session_id,
            "thread_id": session_id,
            "turn_id": turn_id
        }
    })
}

fn completed_sse(model: &str) -> String {
    format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_scope_capture\",\"model\":\"{model}\",\"status\":\"in_progress\",\"output\":[]}}}}\n\n{CAPTURE_COMPLETED_SSE}"
    )
}

fn provider_with_local_routing_cookie(
    store: &Arc<MemoryAccountStore>,
    base_url: String,
) -> Arc<CodexProvider> {
    let profile = wire_profile();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let cooldowns = Arc::new(MemoryCooldownPort::new());
    let catalog = Arc::new(CodexCredentialCatalogService::new(
        store.repository(),
        profile.clone(),
        http.clone(),
        base_url.clone(),
        catalog_cache(),
        crate::support::runtime_policy(),
    ));
    let quota = Arc::new(CodexCredentialQuotaService::new(
        store.repository(),
        profile.clone(),
        http.clone(),
        base_url.clone(),
        cooldowns.clone(),
        crate::support::runtime_policy(),
        Default::default(),
    ));
    let feedback = Arc::new(AccountFeedbackStats::default());
    let selector = Arc::new(CodexCredentialSelector::new(
        ProviderKind::new("openai").unwrap(),
        store.repository(),
        leases,
        Arc::new(MemorySessionAffinity::default()),
        Arc::new(MemorySessionExclusions::default()),
        Arc::clone(&quota),
        Arc::clone(&catalog),
        cooldowns,
        Arc::clone(&feedback),
        // 仅测试本机模拟上游，生产 Cookie 白名单不变
        CodexCookiePolicy::new(["__oailb"], ["127.0.0.1"]).unwrap(),
        store.clone(),
    ));
    Arc::new(
        CodexProvider::new(
            selector,
            catalog,
            quota,
            feedback,
            http,
            profile,
            base_url,
            Arc::new(CodexWebSocketPool::default()),
            0,
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn passive_rotation_detects_across_two_sessions_resets_on_unchanged_and_redacts_secrets() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = counter_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let ticket = match n {
                0 => "secret-ticket-s1-a",
                1 => "secret-ticket-s1-b",
                2 => "secret-ticket-s2-a",
                3 => "secret-ticket-s2-b",
                _ => "secret-ticket-s2-b",
            };
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", ticket)
                .insert_header("set-cookie", "__oailb=secret-lb-cookie; Path=/; HttpOnly")
                .set_body_string(completed_sse("gpt-5.4"))
        })
        .mount(&server)
        .await;
    let provider = provider_with_local_routing_cookie(&store, server.uri());

    // Turn 1 (s1): mints baseline t1 + __oailb
    assert!(
        collect_turn_state_check(
            &provider,
            full_request(
                session_turn_body("sess-secret-1", "turn-obs-1", "gpt-5.4"),
                None,
                false
            ),
            context("req_rot_1", CancellationToken::new())
        )
        .await
        .unwrap()
        .is_none()
    );

    // Turn 2 (s1): echoes t1 -> receives t2 (1 session rotated, not suspected yet)
    let c2 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-secret-1", "turn-obs-2", "gpt-5.4"),
            Some("secret-ticket-s1-a"),
            false,
        ),
        context("req_rot_2", CancellationToken::new()),
    )
    .await
    .unwrap()
    .expect("turn 2 should emit turnStateCheck");
    assert_eq!(c2["status"], "rotated");
    assert_eq!(c2["transport"], "http_sse");
    assert_eq!(c2["distinctSessions"], 1);
    assert_eq!(c2["distinctTokens"], 1);
    assert_eq!(c2["suspected"], false);

    // Turn 3 (s2): mints baseline s2-a
    assert!(
        collect_turn_state_check(
            &provider,
            full_request(
                session_turn_body("sess-secret-2", "turn-obs-3", "gpt-5.4"),
                None,
                false
            ),
            context("req_rot_3", CancellationToken::new())
        )
        .await
        .unwrap()
        .is_none()
    );

    // Turn 4 (s2): echoes s2-a -> receives s2-b (2 distinct sessions & tokens -> suspected=true)
    let c4 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-secret-2", "turn-obs-4", "gpt-5.4"),
            Some("secret-ticket-s2-a"),
            false,
        ),
        context("req_rot_4", CancellationToken::new()),
    )
    .await
    .unwrap()
    .expect("turn 4 should emit turnStateCheck");
    assert_eq!(c4["status"], "rotated");
    assert_eq!(c4["distinctSessions"], 2);
    assert_eq!(c4["distinctTokens"], 2);
    assert_eq!(c4["suspected"], true);
    let dumped = c4.to_string();
    for secret in [
        "secret-ticket-s1-a",
        "secret-ticket-s2-a",
        "secret-ticket-s2-b",
        "sess-secret-1",
        "sess-secret-2",
        "secret-lb-cookie",
    ] {
        assert!(!dumped.contains(secret), "leaked {secret}");
    }

    // Turn 5 (s2): echoes s2-b -> receives s2-b (unchanged -> resets window)
    let c5 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-secret-2", "turn-obs-5", "gpt-5.4"),
            Some("secret-ticket-s2-b"),
            false,
        ),
        context("req_rot_5", CancellationToken::new()),
    )
    .await
    .unwrap()
    .expect("turn 5 should emit turnStateCheck");
    assert_eq!(c5["status"], "unchanged");
    assert_eq!(c5["distinctSessions"], 0);
    assert_eq!(c5["suspected"], false);
}

#[tokio::test]
async fn passive_rotation_skips_missing_cookie_model_change_and_multiple_tokens() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "tok-no-cookie")
                .set_body_string(completed_sse("gpt-5.4")),
        )
        .mount(&server)
        .await;
    let provider = provider_with_base_url(&store, server.uri());

    // Turn 1 mints tok-no-cookie without __oailb/__cflb
    collect_turn_state_check(
        &provider,
        full_request(session_body("sess-skip", "gpt-5.4"), None, false),
        context("req_skip_1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // Turn 2 lacks routing cookie -> skipped(missing_routing_cookie)
    let missing_cookie = collect_turn_state_check(
        &provider,
        full_request(
            session_body("sess-skip", "gpt-5.4"),
            Some("tok-no-cookie"),
            false,
        ),
        context("req_skip_2", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(missing_cookie["status"], "skipped");
    assert_eq!(missing_cookie["reason"], "missing_routing_cookie");

    // Multiple conflicting incoming tokens -> skipped(multiple_incoming_tokens)
    let mut conflict_body = session_body("sess-skip", "gpt-5.4");
    conflict_body["client_metadata"]["x-codex-turn-state"] = json!("tok-other");
    let conflict = collect_turn_state_check(
        &provider,
        full_request(conflict_body, Some("tok-no-cookie"), false),
        context("req_skip_3", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(conflict["status"], "skipped");
    assert_eq!(conflict["reason"], "multiple_incoming_tokens");
}

#[tokio::test]
async fn passive_rotation_ignores_incomplete_stream() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    let incomplete_sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_inc\",\"model\":\"gpt-5.4\",\"status\":\"in_progress\",\"output\":[]}}\n\n",
        "event: response.incomplete\n",
        "data: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_inc\",\"status\":\"incomplete\",\"output\":[]}}\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "tok-inc-1")
                .insert_header("set-cookie", "__oailb=lb-inc; Path=/; HttpOnly")
                .set_body_string(completed_sse("gpt-5.4")),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "tok-inc-2")
                .set_body_string(incomplete_sse),
        )
        .mount(&server)
        .await;
    let provider = provider_with_base_url(&store, server.uri());

    collect_turn_state_check(
        &provider,
        full_request(session_body("sess-inc", "gpt-5.4"), None, false),
        context("req_inc_1", CancellationToken::new()),
    )
    .await
    .unwrap();

    // response.incomplete 不得触发 turnStateCheck 判定
    assert!(
        collect_turn_state_check(
            &provider,
            full_request(
                session_body("sess-inc", "gpt-5.4"),
                Some("tok-inc-1"),
                false
            ),
            context("req_inc_2", CancellationToken::new()),
        )
        .await
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn passive_rotation_skips_model_change_and_warmup_generate_false() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "tok-m1")
                .insert_header("set-cookie", "__oailb=lb-m; Path=/; HttpOnly")
                .set_body_string(completed_sse("gpt-5.4")),
        )
        .mount(&server)
        .await;
    let provider = provider_with_local_routing_cookie(&store, server.uri());

    collect_turn_state_check(
        &provider,
        full_request(session_body("sess-model", "gpt-5.4"), None, false),
        context("req_m_1", CancellationToken::new()),
    )
    .await
    .unwrap();

    let mut stream = provider
        .clone()
        .execute(
            planned_request_for_model(
                "openai",
                full_request(session_body("sess-model", "gpt-5.5"), Some("tok-m1"), false),
                "gpt-5.5",
            ),
            context("req_m_2", CancellationToken::new()),
        )
        .await
        .unwrap();
    let mut model_changed = None;
    while let Some(event) = stream.next().await {
        let event = event.unwrap();
        if let Some(observation) = event.response_observation()
            && let Some(raw) = observation.provider_metadata()
            && let Ok(parsed) = serde_json::from_str::<Value>(raw.as_json())
            && let Some(check) = parsed.get("turnStateCheck")
        {
            model_changed = Some(check.clone());
        }
    }
    let model_changed = model_changed.unwrap();
    assert_eq!(model_changed["status"], "skipped");
    assert_eq!(model_changed["reason"], "model_changed");

    // subagent 辅助请求即使 HTTP 200 完整完成也不得进入被动轮换检测
    let mut subagent = session_turn_body("sess-model", "turn-obs-sub", "gpt-5.4");
    subagent["client_metadata"]["x-openai-subagent"] = json!("review");
    assert!(
        collect_turn_state_check(
            &provider,
            full_request(subagent, Some("tok-m1"), false),
            context("req_m_3", CancellationToken::new()),
        )
        .await
        .unwrap()
        .is_none()
    );

    // generate=false 预热请求也不会产出 turnStateCheck（HTTP 侧直接被路由拒绝）
    let mut warmup = session_turn_body("sess-model", "turn-obs-warm", "gpt-5.4");
    warmup["generate"] = json!(false);
    let warmup_result = collect_turn_state_check(
        &provider,
        full_request(warmup, Some("tok-m1"), false),
        context("req_m_4", CancellationToken::new()),
    )
    .await;
    assert!(matches!(warmup_result, Ok(None) | Err(_)));
}

#[tokio::test]
async fn passive_rotation_dedupes_same_incoming_token_and_omitted_preserves_window() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |_req: &wiremock::Request| {
            let n = counter_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut resp = ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("set-cookie", "__oailb=lb-dedupe; Path=/; HttpOnly")
                .set_body_string(completed_sse("gpt-5.4"));
            match n {
                0 => resp = resp.insert_header("x-codex-turn-state", "dup-tok-1"),
                1 => resp = resp.insert_header("x-codex-turn-state", "dup-tok-2"),
                2 => resp = resp.insert_header("x-codex-turn-state", "dup-tok-3"),
                3 => {}
                4 => resp = resp.insert_header("x-codex-turn-state", "dup-tok-4"),
                _ => resp = resp.insert_header("x-codex-turn-state", "dup-tok-5"),
            }
            resp
        })
        .mount(&server)
        .await;
    let provider = provider_with_local_routing_cookie(&store, server.uri());

    collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-dup", "turn-dup-1", "gpt-5.4"),
            None,
            false,
        ),
        context("req_dup_1", CancellationToken::new()),
    )
    .await
    .unwrap();

    let c2 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-dup", "turn-dup-2", "gpt-5.4"),
            Some("dup-tok-1"),
            false,
        ),
        context("req_dup_2", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(c2["distinctTokens"], 1);
    assert_eq!(c2["suspected"], false);

    let c3 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-dup", "turn-dup-3", "gpt-5.4"),
            Some("dup-tok-1"),
            false,
        ),
        context("req_dup_3", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(c3["distinctTokens"], 1);
    assert_eq!(c3["suspected"], false);

    let c4 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-dup", "turn-dup-4", "gpt-5.4"),
            Some("dup-tok-3"),
            false,
        ),
        context("req_dup_4", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(c4["status"], "omitted");
    assert_eq!(c4["suspected"], false);

    collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-dup-2", "turn-dup-5", "gpt-5.4"),
            None,
            false,
        ),
        context("req_dup_5", CancellationToken::new()),
    )
    .await
    .unwrap();
    let c6 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-dup-2", "turn-dup-6", "gpt-5.4"),
            Some("dup-tok-4"),
            false,
        ),
        context("req_dup_6", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(c6["distinctSessions"], 2);
    assert_eq!(c6["distinctTokens"], 2);
    assert_eq!(c6["suspected"], true);
}

#[tokio::test]
async fn passive_rotation_preserves_completed_baseline_after_failed_400_response() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "tok-keep")
                .insert_header("set-cookie", "__oailb=lb-keep; Path=/; HttpOnly")
                .set_body_string(completed_sse("gpt-5.4")),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("x-codex-turn-state", "tok-keep")
                .set_body_json(json!({"error":{"type":"invalid_request_error","message":"bad"}})),
        )
        .up_to_n_times(1)
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "tok-keep")
                .set_body_string(completed_sse("gpt-5.4")),
        )
        .mount(&server)
        .await;
    let provider = provider_with_local_routing_cookie(&store, server.uri());

    collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-keep", "turn-keep-1", "gpt-5.4"),
            None,
            false,
        ),
        context("req_keep_1", CancellationToken::new()),
    )
    .await
    .unwrap();
    let _ = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-keep", "turn-keep-2", "gpt-5.4"),
            Some("tok-keep"),
            false,
        ),
        context("req_keep_2", CancellationToken::new()),
    )
    .await;
    let c3 = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-keep", "turn-keep-3", "gpt-5.4"),
            Some("tok-keep"),
            false,
        ),
        context("req_keep_3", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(c3["status"], "unchanged");
}

#[tokio::test]
async fn passive_rotation_tracks_per_session_streak_independently_and_bounds_capacity() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let server = MockServer::start().await;
    let response_token = Arc::new(std::sync::Mutex::new(String::new()));
    let response_token_clone = Arc::clone(&response_token);
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |_req: &wiremock::Request| {
            let token = response_token_clone.lock().unwrap().clone();
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", token.as_str())
                .insert_header("set-cookie", "__oailb=lb-streak; Path=/; HttpOnly")
                .set_body_string(completed_sse("gpt-5.4"))
        })
        .mount(&server)
        .await;
    let provider = provider_with_local_routing_cookie(&store, server.uri());

    // 1) 同一 session + 同一 incoming token 连续 11 次 rotated：distinctSessions/Tokens 保持 1，sessionStreak 增至 11
    *response_token.lock().unwrap() = "streak-tok-in".to_owned();
    collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-streak", "turn-s-0", "gpt-5.4"),
            None,
            false,
        ),
        context("req_streak_0", CancellationToken::new()),
    )
    .await
    .unwrap();
    for i in 1..=11 {
        *response_token.lock().unwrap() = format!("streak-tok-out-{i}");
        let check = collect_turn_state_check(
            &provider,
            full_request(
                session_turn_body("sess-streak", &format!("turn-s-{i}"), "gpt-5.4"),
                Some("streak-tok-in"),
                false,
            ),
            context(&format!("req_streak_{i}"), CancellationToken::new()),
        )
        .await
        .unwrap()
        .expect("rotated turn should emit turnStateCheck");
        assert_eq!(check["status"], "rotated");
        assert_eq!(check["distinctSessions"], 1);
        assert_eq!(check["distinctTokens"], 1);
        assert_eq!(check["sessionStreak"], i);
        assert_eq!(check["suspected"], false);
    }

    // 2) 其他会话出现 unchanged：账号级 events 被清空，但不得清零 sess-streak 的连续计数
    *response_token.lock().unwrap() = "other-tok".to_owned();
    collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-other", "turn-o-0", "gpt-5.4"),
            None,
            false,
        ),
        context("req_other_0", CancellationToken::new()),
    )
    .await
    .unwrap();
    let other_unchanged = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-other", "turn-o-1", "gpt-5.4"),
            Some("other-tok"),
            false,
        ),
        context("req_other_1", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(other_unchanged["status"], "unchanged");
    assert_eq!(other_unchanged["sessionStreak"], 0);

    *response_token.lock().unwrap() = "streak-tok-out-12".to_owned();
    let after_other = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-streak", "turn-s-12", "gpt-5.4"),
            Some("streak-tok-in"),
            false,
        ),
        context("req_streak_12", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(after_other["status"], "rotated");
    assert_eq!(after_other["distinctSessions"], 1);
    assert_eq!(after_other["sessionStreak"], 12);

    // 3) 本会话出现 unchanged：本会话 streak 清零，后续 rotated 从 1 重新计数
    *response_token.lock().unwrap() = "streak-tok-out-12".to_owned();
    let self_unchanged = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-streak", "turn-s-13", "gpt-5.4"),
            Some("streak-tok-out-12"),
            false,
        ),
        context("req_streak_13", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(self_unchanged["status"], "unchanged");
    assert_eq!(self_unchanged["sessionStreak"], 0);

    *response_token.lock().unwrap() = "streak-tok-out-13".to_owned();
    let restarted = collect_turn_state_check(
        &provider,
        full_request(
            session_turn_body("sess-streak", "turn-s-14", "gpt-5.4"),
            Some("streak-tok-out-12"),
            false,
        ),
        context("req_streak_14", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(restarted["status"], "rotated");
    assert_eq!(restarted["sessionStreak"], 1);

    // 4) 单账号 streak 表容量有界（16）：写入 17 个新会话淘汰最旧项
    let cap_provider = provider_with_local_routing_cookie(&store, server.uri());
    for i in 0..17 {
        let session = format!("sess-cap-{i:02}");
        let init_tok = format!("cap-init-{i:02}");
        *response_token.lock().unwrap() = init_tok.clone();
        collect_turn_state_check(
            &cap_provider,
            full_request(
                session_turn_body(&session, &format!("cap-b-{i}"), "gpt-5.4"),
                None,
                false,
            ),
            context(&format!("req_cap_b_{i}"), CancellationToken::new()),
        )
        .await
        .unwrap();
        *response_token.lock().unwrap() = format!("cap-rot-{i:02}");
        let first = collect_turn_state_check(
            &cap_provider,
            full_request(
                session_turn_body(&session, &format!("cap-r1-{i}"), "gpt-5.4"),
                Some(&init_tok),
                false,
            ),
            context(&format!("req_cap_r1_{i}"), CancellationToken::new()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(first["sessionStreak"], 1);
    }
    *response_token.lock().unwrap() = "cap-rot-00-b".to_owned();
    let evicted = collect_turn_state_check(
        &cap_provider,
        full_request(
            session_turn_body("sess-cap-00", "cap-r2-00", "gpt-5.4"),
            Some("cap-init-00"),
            false,
        ),
        context("req_cap_r2_00", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        evicted["sessionStreak"], 1,
        "oldest session must be evicted once capacity 16 is exceeded"
    );
    *response_token.lock().unwrap() = "cap-rot-16-b".to_owned();
    let retained = collect_turn_state_check(
        &cap_provider,
        full_request(
            session_turn_body("sess-cap-16", "cap-r2-16", "gpt-5.4"),
            Some("cap-init-16"),
            false,
        ),
        context("req_cap_r2_16", CancellationToken::new()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        retained["sessionStreak"], 2,
        "newest session must remain in the bounded streak map"
    );
}

#[tokio::test]
async fn passive_rotation_skips_reused_websocket_connections_while_keeping_fresh_handshake_detection()
 {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_session_affinity").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        async fn send_turn(
            ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>,
            resp_id: String,
            emit_metadata_token: Option<&'static str>,
        ) {
            let created = json!({
                "type": "response.created",
                "response": {"id": resp_id, "model": "gpt-5.4", "status": "in_progress", "output": []}
            });
            let completed = json!({
                "type": "response.completed",
                "response": {
                    "id": resp_id,
                    "model": "gpt-5.4",
                    "status": "completed",
                    "output": [],
                    "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}
                }
            });
            ws.send(Message::Text(created.to_string().into()))
                .await
                .unwrap();
            if let Some(tok) = emit_metadata_token {
                ws.send(Message::Text(
                    json!({
                        "type": "response.metadata",
                        "headers": {"x-codex-turn-state": [tok]}
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            }
            ws.send(Message::Text(completed.to_string().into()))
                .await
                .unwrap();
        }

        // 连接 1：首次建连签发 ws-tok-1，完成后关闭连接模拟后续重连
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws1 = crate::transport::accept_codex_test_websocket_with(stream, |_, response| {
            response
                .headers_mut()
                .append("x-codex-turn-state", "ws-tok-1".parse().unwrap());
        })
        .await;
        ws1.next().await.unwrap().unwrap();
        send_turn(&mut ws1, "resp_ws_0".to_owned(), None).await;
        ws1.close(None).await.unwrap();

        // 连接 2：重连握手签发 ws-tok-2，并在后续复用轮次模拟上游 response.metadata 携带 ws-tok-2
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws2 = crate::transport::accept_codex_test_websocket_with(stream, |_, response| {
            response
                .headers_mut()
                .append("x-codex-turn-state", "ws-tok-2".parse().unwrap());
        })
        .await;
        for turn in 1..=3 {
            loop {
                match ws2.next().await.unwrap().unwrap() {
                    Message::Text(_) => break,
                    Message::Ping(payload) => ws2.send(Message::Pong(payload)).await.unwrap(),
                    other => panic!("expected response.create text frame, got {other:?}"),
                }
            }
            let meta_tok = if turn >= 2 { Some("ws-tok-2") } else { None };
            send_turn(&mut ws2, format!("resp_ws_{turn}"), meta_tok).await;
        }
        ws2.close(None).await.unwrap();
    });

    let ws_request = |turn_id: &str, token: Option<&str>| {
        let mut body = session_turn_body("sess-ws-reuse", turn_id, "gpt-5.4");
        body["prompt_cache_key"] = json!("sess-ws-reuse");
        let Operation::Generate(generate) = full_request(body, token, true) else {
            unreachable!();
        };
        Operation::Generate(
            generate.with_provider_session_state(
                ProviderSessionState::new(
                    "openai",
                    Map::from_iter([
                        ("account_id".to_owned(), json!("acct_session_affinity")),
                        ("conversation_id".to_owned(), json!("conv-ws-reuse")),
                        ("continuation_scope".to_owned(), json!("persisted")),
                    ]),
                )
                .unwrap(),
            ),
        )
    };
    let provider = provider_with_base_url(&store, base_url);

    // 1) 首轮建连拿到 ws-tok-1（无 incoming 票据，不触发换票判定）
    let first = collect_turn_state_check(
        &provider,
        ws_request("turn-0", None),
        context("req_ws_reuse_0", CancellationToken::new()),
    )
    .await
    .unwrap();
    assert!(first.is_none());
    // 等服务端关闭 ws1 帧到达客户端连接池，确保下一轮走 ws_new 新建连接 2
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 2) 新建连接 2（ws_new），下游仍携带旧票 ws-tok-1，101 握手返回 ws-tok-2 -> 真实新建连换票记 1 次 rotated
    let fresh_handshake = collect_turn_state_check(
        &provider,
        ws_request("turn-1", Some("ws-tok-1")),
        context("req_ws_reuse_1", CancellationToken::new()),
    )
    .await
    .unwrap()
    .expect("fresh websocket handshake should emit turnStateCheck");
    assert_eq!(fresh_handshake["transport"], "websocket");
    assert_eq!(fresh_handshake["status"], "rotated");
    assert_eq!(fresh_handshake["sessionStreak"], 1);

    // 3) 后续 2 轮复用同一条 WS 连接（ws_reused），即便上游在 response.metadata 里带出 ws-tok-2
    //    且下游仍带旧票 ws-tok-1，也不得再重复误报 rotated
    for turn in 2..=3 {
        let reused = collect_turn_state_check(
            &provider,
            ws_request(&format!("turn-{turn}"), Some("ws-tok-1")),
            context(&format!("req_ws_reuse_{turn}"), CancellationToken::new()),
        )
        .await
        .unwrap()
        .expect("reused websocket turn should emit skipped turnStateCheck");
        assert_eq!(reused["transport"], "websocket");
        assert_eq!(reused["status"], "skipped");
        assert_eq!(reused["reason"], "reused_websocket_connection");
        assert_eq!(reused["sessionStreak"], 0);
        assert_eq!(reused["suspected"], false);
    }

    timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}
