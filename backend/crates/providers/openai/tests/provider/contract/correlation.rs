//! (Client Key, 账号) 关联域的稳定性、换号隔离、UUIDv7 时间戳去关联与 HTTP/WS 一致性回归

use super::*;

const SESSION_ID: &str = "019b1234-5678-7abc-8def-0123456789ab";
const THREAD_ID: &str = "019b1234-5679-7def-8abc-0123456789ab";
const CONTEXT_WINDOW_ID: &str = "3b11bc82-c666-417d-b9ff-2a34fd040385";
const CLIENT_SESSION_START_TS: u64 = 1_760_000_000_000;
const CLIENT_SESSION_RAW: &str = r#"{"client_session_id":"019b1234-5678-7abc-8def-0123456789ab","client_session_start_ts":1760000000000}"#;

fn metadata(window_number: u64) -> Value {
    json!({"session_id":SESSION_ID, "thread_id":THREAD_ID, "turn_id":"source-turn",
        "parent_thread_id":SESSION_ID, "forked_from_thread_id":SESSION_ID,
        "guardian_classifier_source_thread_id":SESSION_ID,
        "prediction_source_thread_id":SESSION_ID, "prediction_source_turn_id":"source-turn",
        "parent_turn_id":"source-turn", "root_turn_id":"source-turn",
        "window_id":format!("{THREAD_ID}:{window_number}"), "window_number":window_number,
        "context_window_id":CONTEXT_WINDOW_ID, "future":{"keep":true},
        "sentry-trace":"source-trace", "baggage":"sentry-environment=synthetic"})
}

pub(super) fn desktop_git_context() -> String {
    let git = json!({
        "sessionId":SESSION_ID, "threadId":THREAD_ID, "clientUserMessageId":"source-turn",
        "appVersion":"previous", "appServerVersion":"previous", "path":"/workspace/project",
        "branch":"main", "headCommitSha":"a".repeat(40), "detached":false
    });
    format!(
        r#"<environment_context><git source="app" trust="untrusted">{git}</git></environment_context>"#
    )
}

pub(super) fn desktop_git_state(context: &str) -> Value {
    let document = roxmltree::Document::parse(context).unwrap();
    let git = document
        .descendants()
        .find(|node| node.has_tag_name("git"))
        .unwrap();
    serde_json::from_str(git.text().unwrap()).unwrap()
}

fn payload(websocket: bool, window_number: u64) -> ProtocolPayload {
    let mut full = metadata(window_number);
    full["tool_namespaces_info"] = json!({"inventory":"body-only"});
    let mut input = account_isolation::isolation_history()
        .as_array()
        .unwrap()
        .clone();
    for (index, item) in input.iter_mut().enumerate() {
        let metadata = item
            .as_object_mut()
            .unwrap()
            .entry("internal_chat_message_metadata_passthrough")
            .or_insert_with(|| json!({}));
        metadata["turn_id"] = json!(if index == 3 {
            "source-turn"
        } else {
            "source-previous-turn"
        });
    }
    let context = desktop_git_context();
    input.insert(
        0,
        json!({"role":"user", "content":[{"type":"input_text",
            "text":format!("<external_codex_git_state>{context}</external_codex_git_state>")
        }], "internal_chat_message_metadata_passthrough":{
            "turn_id":"source-turn", "content_item_kinds":["additional_content.codex_git_state"]
        }}),
    );
    input.insert(
        1,
        json!({"type":"function_call_output","namespace":"agent",
        "name":"codex_git_state","output":context}),
    );
    ProtocolPayload::json_object("openai", json!({
        "model":"gpt-5.4", "input":input,
        "prompt_cache_key":SESSION_ID, "client_metadata":{
            "originator":"codex_exec",
            "session_id":SESSION_ID, "thread_id":THREAD_ID, "turn_id":"source-turn",
            "x-client-turn-id":"source-turn",
            "x-codex-window-id":format!("{THREAD_ID}:{window_number}"), "x-codex-parent-thread-id":SESSION_ID,
            "x-codex-turn-metadata":full.to_string(),
            "ws_request_header_oai_client_session":CLIENT_SESSION_RAW,
            "ws_request_header_thread-id":THREAD_ID,
            "ws_request_header_traceparent":"00-11111111111111111111111111111111-2222222222222222-01",
            "ws_request_header_tracestate":"vendor=source",
            "ws_request_header_sentry-trace":"source-trace",
            "ws_request_header_baggage":"sentry-environment=synthetic"
        }
    }).as_object().unwrap().clone()).unwrap().with_context(Map::from_iter([
        ("use_websocket".into(), json!(websocket)),
        ("session_id".into(), json!(SESSION_ID)),
        ("thread_id".into(), json!(THREAD_ID)),
        ("turn_metadata".into(), json!(metadata(window_number).to_string())),
        ("codex_window_id".into(), json!(format!("{THREAD_ID}:{window_number}"))),
        ("opaque_request_headers".into(), json!([
            ["x-client-turn-id",STANDARD.encode("source-turn")],
            ["user-agent", STANDARD.encode("my-client/4.5")],
            ["originator", STANDARD.encode("my-origin")],
            ["traceparent",STANDARD.encode("00-11111111111111111111111111111111-2222222222222222-01")],
            ["tracestate",STANDARD.encode("vendor=source")],
            ["Sentry-Trace",STANDARD.encode("source-trace")],
            ["baggage",STANDARD.encode("sentry-environment=synthetic")],
            ["baggage",STANDARD.encode("sentry-release=synthetic")]
        ])),
    ]))
}

#[tokio::test]
async fn responses_sync_only_existing_string_originators_including_websocket_warmup() {
    let originator = wire_profile().snapshot().originator;
    for api_key in [false, true] {
        for (websocket, warmup) in [(false, false), (true, false), (true, true)] {
            let mut body = json!({"model":"gpt-5.4", "input":[], "client_metadata":{
                "originator":"codex_exec", "extension":{"originator":"nested"}
            }});
            if warmup {
                body["generate"] = json!(false);
            }
            let sent = capture_downstream_request(body, api_key, websocket, false).await;
            assert_eq!(sent["client_metadata"]["originator"], originator);
            assert_eq!(sent["client_metadata"]["extension"]["originator"], "nested");
        }
    }
    for metadata in [
        json!({}),
        json!({"originator":null}),
        json!({"originator":42}),
    ] {
        let body = json!({"model":"gpt-5.4", "input":[], "client_metadata":metadata});
        let sent = capture_downstream_request(body, false, true, false).await;
        assert_eq!(
            sent["client_metadata"].get("originator"),
            metadata.get("originator")
        );
    }
}

#[test]
fn replay_turn_matches_across_transports_only_within_the_same_client_key() {
    let provider = provider_with_base_url(
        &Arc::new(MemoryAccountStore::default()),
        "http://127.0.0.1:1".to_owned(),
    );
    let turn = |ws, client| {
        let op = Operation::Generate(GenerateRequest::from_protocol_payload(payload(ws, 0)));
        provider
            .request_observation(&op, &ClientApiKeyId::new(client).unwrap())
            .continuation
            .turn_hash
            .unwrap()
    };
    let source = turn(true, "key_a");
    assert_eq!(source, turn(false, "key_a"));
    assert_ne!(source, turn(true, "key_b"));
    assert!(!source.contains("source-turn"));
}

fn uuidv7_millis(id: &str) -> u64 {
    let bytes = uuid::Uuid::parse_str(id).unwrap().into_bytes();
    (u64::from(bytes[0]) << 40)
        | (u64::from(bytes[1]) << 32)
        | (u64::from(bytes[2]) << 24)
        | (u64::from(bytes[3]) << 16)
        | (u64::from(bytes[4]) << 8)
        | u64::from(bytes[5])
}

#[tokio::test]
async fn client_account_correlation_isolates_accounts_and_keys_across_transports() {
    let stores = [
        Arc::new(MemoryAccountStore::default()),
        Arc::new(MemoryAccountStore::default()),
    ];
    create_account(&stores[0], "acct_scope_same").await;
    create_account(&stores[1], "acct_scope_new").await;
    let mut captures = Vec::new();
    let mut installations = Vec::new();
    for (account, key, passthrough) in [
        (0, "key_a", false),
        (0, "key_a", true),
        (1, "key_a", false),
        (0, "key_b", false),
        (0, "key_a", false),
    ] {
        for (window_number, websocket) in [(0, false), (0, true), (1, false), (1, true)] {
            let (base_url, capture): (
                String,
                BoxFuture<'static, (reqwest::header::HeaderMap, Value)>,
            ) = if websocket {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let task = tokio::spawn(async move {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut headers = None;
                    let mut socket =
                        crate::transport::accept_codex_test_websocket_with(socket, |request, _| {
                            headers = Some(request.headers().clone());
                        })
                        .await;
                    let frame = socket.next().await.unwrap().unwrap();
                    let body = serde_json::from_str(frame.to_text().unwrap()).unwrap();
                    socket.send(Message::Text(json!({"type":"response.completed", "response":{
                        "id":"resp_scoped", "model":"gpt-5.4", "status":"completed", "output":[]
                    }}).to_string().into())).await.unwrap();
                    (headers.unwrap(), body)
                });
                (url, Box::pin(async { task.await.unwrap() }))
            } else {
                let server = MockServer::start().await;
                Mock::given(method("POST"))
                    .and(path("/codex/responses"))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .insert_header("content-type", "text/event-stream")
                            .set_body_string(CAPTURE_COMPLETED_SSE),
                    )
                    .expect(1)
                    .mount(&server)
                    .await;
                (
                    server.uri(),
                    Box::pin(async move {
                        let requests = server.received_requests().await.unwrap();
                        (
                            requests[0].headers.clone(),
                            captured_request_body(&requests[0]),
                        )
                    }),
                )
            };
            let provider = provider_with_base_url(&stores[account], base_url);
            let profile = passthrough.then(|| {
                provider
                    .resolve_request_profile(&OpaqueProviderData::new(
                        json!({"mode":"passthrough"}).as_object().unwrap().clone(),
                    ))
                    .unwrap()
            });
            let mut stream = provider
                .execute(
                    planned_request(
                        "openai",
                        Operation::Generate(GenerateRequest::from_protocol_payload(payload(
                            websocket,
                            window_number,
                        ))),
                    ),
                    context_for_request(
                        RequestAttemptContext::new(
                            ModelRequestId::new("req_correlation").unwrap(),
                            ClientApiKeyId::new(key).unwrap(),
                        )
                        .with_request_profile(profile)
                        .with_request_location(Some(global_request_location())),
                        CancellationToken::new(),
                    ),
                )
                .await
                .unwrap();
            while let Some(event) = stream.next().await {
                event.unwrap();
            }
            let (headers, body) = capture.await;
            let account_id = ["acct_scope_same", "acct_scope_new"][account];
            assert_eq!(headers["authorization"], format!("Bearer at-{account_id}"));
            assert_eq!(
                headers["chatgpt-account-id"],
                format!("chatgpt-{account_id}")
            );
            if passthrough {
                assert_eq!(headers["user-agent"], "my-client/4.5");
                assert_eq!(headers["originator"], "my-origin");
                assert_eq!(body["client_metadata"]["originator"], "codex_exec");
                assert!(!headers.contains_key("version"));
            } else {
                assert_ne!(headers["user-agent"], "my-client/4.5");
                assert_ne!(headers["originator"], "my-origin");
                assert_eq!(
                    body["client_metadata"]["originator"],
                    headers["originator"].to_str().unwrap()
                );
                assert!(headers.contains_key("version"));
            }
            installations.push(headers["x-codex-installation-id"].clone());
            assert_eq!(
                headers["traceparent"],
                "00-11111111111111111111111111111111-2222222222222222-01"
            );
            assert_eq!(headers["tracestate"], "vendor=source");
            assert_eq!(headers["sentry-trace"], "source-trace");
            assert_eq!(
                headers
                    .get_all("baggage")
                    .iter()
                    .map(|value| value.to_str().unwrap())
                    .collect::<Vec<_>>(),
                ["sentry-environment=synthetic", "sentry-release=synthetic"]
            );
            let flat = &body["client_metadata"];
            assert_eq!(
                flat["ws_request_header_traceparent"],
                headers["traceparent"].to_str().unwrap()
            );
            assert_eq!(flat["ws_request_header_tracestate"], "vendor=source");
            assert_eq!(flat["ws_request_header_sentry-trace"], "source-trace");
            assert_eq!(
                flat["ws_request_header_baggage"],
                "sentry-environment=synthetic"
            );
            assert_eq!(
                headers["x-codex-installation-id"],
                flat["x-codex-installation-id"].as_str().unwrap()
            );
            let header: Value =
                serde_json::from_str(headers["x-codex-turn-metadata"].to_str().unwrap()).unwrap();
            let full: Value =
                serde_json::from_str(flat["x-codex-turn-metadata"].as_str().unwrap()).unwrap();
            for (field, original) in [("session_id", SESSION_ID), ("thread_id", THREAD_ID)] {
                let mapped = flat[field].as_str().unwrap();
                assert_scoped_id(mapped, original);
                let mapped_uuid = uuid::Uuid::parse_str(mapped).unwrap();
                assert_eq!(mapped_uuid.get_version(), Some(uuid::Version::SortRand));
                let orig_ms = uuidv7_millis(original);
                let mapped_ms = uuidv7_millis(mapped);
                assert_ne!(mapped_ms, orig_ms);
                assert!(mapped_ms < orig_ms && orig_ms - mapped_ms <= 3_600_000);
                assert_eq!(flat[field], header[field]);
                assert_eq!(flat[field], full[field]);
            }
            assert_eq!(
                uuidv7_millis(flat["thread_id"].as_str().unwrap())
                    - uuidv7_millis(flat["session_id"].as_str().unwrap()),
                uuidv7_millis(THREAD_ID) - uuidv7_millis(SESSION_ID),
            );
            assert_eq!(headers["session-id"].to_str().unwrap(), flat["session_id"]);
            assert_eq!(headers["thread-id"].to_str().unwrap(), flat["thread_id"]);
            assert_eq!(headers["x-client-turn-id"], "source-turn");
            assert_eq!(flat["x-client-turn-id"], "source-turn");
            assert_eq!(flat["turn_id"], "source-turn");
            for metadata in [&header, &full] {
                assert_eq!(metadata["sentry-trace"], "source-trace");
                assert_eq!(metadata["baggage"], "sentry-environment=synthetic");
                assert_eq!(metadata["turn_id"], "source-turn");
                assert_eq!(metadata["parent_turn_id"], "source-turn");
                assert_eq!(metadata["root_turn_id"], "source-turn");
                assert_eq!(metadata["prediction_source_thread_id"], flat["session_id"]);
                assert_eq!(metadata["prediction_source_turn_id"], "source-turn");
            }
            assert_eq!(full["parent_thread_id"], flat["session_id"]);
            assert_eq!(full["forked_from_thread_id"], flat["session_id"]);
            assert_eq!(
                full["guardian_classifier_source_thread_id"],
                flat["session_id"]
            );
            let mapped_thread = flat["thread_id"].as_str().unwrap();
            let expected_window = format!("{mapped_thread}:{window_number}");
            assert_eq!(headers["x-codex-window-id"], expected_window);
            assert_eq!(flat["x-codex-window-id"], expected_window);
            assert_eq!(
                headers["x-client-request-id"].to_str().unwrap(),
                mapped_thread
            );
            for metadata in [&header, &full] {
                assert_eq!(metadata["window_id"], expected_window);
                assert_eq!(metadata["window_number"], window_number);
                assert_scoped_id(
                    metadata["context_window_id"].as_str().unwrap(),
                    CONTEXT_WINDOW_ID,
                );
                assert_ne!(metadata["context_window_id"], metadata["window_id"]);
            }
            assert!(header.get("tool_namespaces_info").is_none());
            assert_eq!(full["tool_namespaces_info"]["inventory"], "body-only");
            assert_eq!(full["future"], metadata(window_number)["future"]);
            let input = body["input"].as_array().unwrap();
            assert_eq!(
                input[0]["internal_chat_message_metadata_passthrough"],
                json!({"turn_id":flat["turn_id"], "content_item_kinds":["additional_content.codex_git_state"]}),
            );
            let previous_turn = &input[2]["internal_chat_message_metadata_passthrough"]["turn_id"];
            assert_eq!(previous_turn, "source-previous-turn");
            assert_ne!(previous_turn, &flat["turn_id"]);
            let mut expected_history = account_isolation::isolation_history();
            for (index, item) in expected_history
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .enumerate()
            {
                let metadata = item
                    .as_object_mut()
                    .unwrap()
                    .entry("internal_chat_message_metadata_passthrough")
                    .or_insert_with(|| json!({}));
                metadata["turn_id"] = json!(if index == 3 {
                    "source-turn"
                } else {
                    "source-previous-turn"
                });
            }
            assert_eq!(json!(&input[2..]), expected_history);
            let context = input[1]["output"].as_str().unwrap();
            assert_eq!(
                input[0]["content"][0]["text"],
                format!("<external_codex_git_state>{context}</external_codex_git_state>")
            );
            let git = desktop_git_state(context);
            for (desktop, wire) in [
                ("sessionId", "session_id"),
                ("threadId", "thread_id"),
                ("clientUserMessageId", "turn_id"),
            ] {
                assert_eq!(git[desktop], flat[wire]);
            }
            assert_eq!(git["path"], "/workspace/project");
            if passthrough {
                assert_eq!(git["appServerVersion"], "previous");
                assert_eq!(git["appVersion"], "previous");
            } else {
                assert_eq!(
                    git["appServerVersion"],
                    wire_profile().snapshot().codex_version
                );
                assert_eq!(git["appVersion"], wire_profile().snapshot().desktop_version);
            }
            assert_eq!(git["branch"], "main");
            assert_eq!(git["headCommitSha"], "a".repeat(40));
            assert_eq!(git["detached"], false);
            assert_eq!(flat["ws_request_header_thread-id"], flat["thread_id"]);
            let client_session_raw = flat["ws_request_header_oai_client_session"]
                .as_str()
                .expect("scoped oai_client_session");
            assert_ne!(client_session_raw, CLIENT_SESSION_RAW);
            let client_session: Value = serde_json::from_str(client_session_raw).unwrap();
            assert_eq!(client_session["client_session_id"], flat["session_id"]);
            let mapped_start_ts = client_session["client_session_start_ts"].as_u64().unwrap();
            assert_eq!(
                CLIENT_SESSION_START_TS - mapped_start_ts,
                uuidv7_millis(SESSION_ID) - uuidv7_millis(flat["session_id"].as_str().unwrap()),
            );
            assert_scoped_id(body["prompt_cache_key"].as_str().unwrap(), SESSION_ID);
            assert_eq!(body["prompt_cache_key"], flat["session_id"]);
            captures.push((
                [
                    flat["session_id"].clone(),
                    flat["thread_id"].clone(),
                    flat["turn_id"].clone(),
                    flat["ws_request_header_oai_client_session"].clone(),
                ],
                body["prompt_cache_key"].clone(),
                previous_turn.clone(),
            ));
        }
    }
    for index in [1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19] {
        assert_eq!(captures[0], captures[index]);
    }
    for index in [9, 10, 11] {
        assert_eq!(captures[8], captures[index]);
    }
    for index in [13, 14, 15] {
        assert_eq!(captures[12], captures[index]);
    }
    // 同 Client Key 换号必须彻底切换会话、线程、缓存键、客户端会话及 UUIDv7 时间戳
    assert_ne!(captures[0].0, captures[8].0);
    assert_ne!(captures[0].0[3], captures[8].0[3]);
    assert_ne!(captures[0].1, captures[8].1);
    assert_ne!(
        uuidv7_millis(captures[0].0[0].as_str().unwrap()),
        uuidv7_millis(captures[8].0[0].as_str().unwrap()),
    );
    assert_eq!(captures[0].2, captures[8].2);
    // 不同 Client Key 落在同账号也必须保持隔离
    assert_ne!(captures[0].0, captures[12].0);
    assert_ne!(captures[0].0[3], captures[12].0[3]);
    assert_ne!(captures[0].1, captures[12].1);
    assert_ne!(captures[8].0, captures[12].0);
    assert_ne!(captures[8].0[3], captures[12].0[3]);
    assert_ne!(captures[8].1, captures[12].1);
    assert_ne!(
        uuidv7_millis(captures[0].0[0].as_str().unwrap()),
        uuidv7_millis(captures[12].0[0].as_str().unwrap()),
    );
    assert_eq!(captures[0].2, captures[12].2);
    assert_ne!(installations[0], installations[8]);
    assert_eq!(installations[0], installations[12]);
    assert_eq!(installations[0], installations[16]);
}

#[tokio::test]
async fn account_switch_remaps_session_fields_in_turn_metadata_and_desktop_git() {
    let payload = payload(false, 1);
    let mut context = payload.context().clone();
    context.insert("client_request_id".into(), json!(SESSION_ID));
    context["opaque_request_headers"]
        .as_array_mut()
        .unwrap()
        .push(json!(["x-client-request-id", STANDARD.encode(SESSION_ID)]));
    let request = capture_scoped_http_request(
        "req_switch_metadata",
        "acct_scope_new",
        "acct_scope_same",
        payload.body().clone(),
        context,
    )
    .await;
    let body = captured_request_body(&request);
    assert_eq!(
        request.headers["x-client-request-id"],
        body["prompt_cache_key"].as_str().unwrap()
    );
    for encoded in [
        request.headers["x-codex-turn-metadata"].to_str().unwrap(),
        body["client_metadata"]["x-codex-turn-metadata"]
            .as_str()
            .unwrap(),
    ] {
        let turn: Value = serde_json::from_str(encoded).unwrap();
        assert_eq!(turn["session_id"], body["prompt_cache_key"]);
        assert_eq!(
            turn["thread_id"],
            request.headers["thread-id"].to_str().unwrap()
        );
        assert_eq!(
            turn["window_id"],
            request.headers["x-codex-window-id"].to_str().unwrap()
        );
        assert_scoped_id(
            turn["context_window_id"].as_str().unwrap(),
            CONTEXT_WINDOW_ID,
        );
        assert_eq!(turn["turn_id"], "source-turn");
        assert_eq!(turn["future"], json!({"keep":true}));
    }
    for context in [
        &body["input"][0]["content"][0]["text"],
        &body["input"][1]["output"],
    ] {
        let git = desktop_git_state(context.as_str().unwrap());
        assert_eq!(git["sessionId"], body["prompt_cache_key"]);
        assert_eq!(
            git["threadId"],
            request.headers["thread-id"].to_str().unwrap()
        );
        assert_eq!(git["clientUserMessageId"], "source-turn");
        assert_eq!(git["path"], "/workspace/project");
    }
}

#[tokio::test]
async fn window_aliases_preserve_structure_without_reinterpreting_opaque_ids() {
    for (original, number) in [
        (format!("{THREAD_ID}:0"), Some(0)),
        (format!("{THREAD_ID}:1"), Some(1)),
        ("custom-window".to_owned(), None),
        (format!("{THREAD_ID}:next"), None),
    ] {
        let metadata = json!({
            "thread_id": THREAD_ID,
            "window_id": original,
            "codexWindowId": original,
            "x-codex-window-id": original,
            "context_window_id": original,
        });
        let request = capture_scoped_http_request(
            "req_window_aliases",
            "acct_scope_same",
            "acct_scope_same",
            json!({
                "model":"gpt-5.4", "input":[],
                "turnMetadata": metadata,
                "turn_metadata": metadata.to_string(),
                "client_metadata": metadata,
            })
            .as_object()
            .unwrap()
            .clone(),
            Map::new(),
        )
        .await;
        let body = captured_request_body(&request);
        let encoded: Value = serde_json::from_str(body["turn_metadata"].as_str().unwrap()).unwrap();
        for mapped in [&body["turnMetadata"], &encoded, &body["client_metadata"]] {
            let window = mapped["window_id"].as_str().unwrap();
            assert_eq!(mapped["codexWindowId"], window);
            assert_eq!(mapped["x-codex-window-id"], window);
            if let Some(number) = number {
                assert_eq!(
                    window,
                    format!("{}:{number}", mapped["thread_id"].as_str().unwrap())
                );
                assert_ne!(mapped["context_window_id"], window);
            } else {
                assert_scoped_id(window, &original);
                assert_eq!(mapped["context_window_id"], window);
            }
            let context =
                uuid::Uuid::parse_str(mapped["context_window_id"].as_str().unwrap()).unwrap();
            assert_eq!(context.get_version(), Some(uuid::Version::Random));
        }
    }
}

#[tokio::test]
async fn image_generation_and_edit_preserve_the_client_turn_identity() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_provider_contract").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data":[]})))
        .expect(2)
        .mount(&server)
        .await;
    let provider = provider_with_base_url(&store, server.uri());
    let body = Bytes::from_static(br#"{ "prompt":"test", "future":1, "future":2 }"#);
    for kind in [ImageRequestKind::Generation, ImageRequestKind::Edit] {
        let operation = Operation::GenerateImage(ImageRequest::from_raw_json(
            kind,
            RawJsonPayload::new("openai", body.clone())
                .unwrap()
                .with_context(Map::from_iter([
                    ("image_turn_id".into(), json!("source-turn")),
                    ("turn_metadata".into(), json!(metadata(0).to_string())),
                ])),
        ));
        let mut stream = provider
            .clone()
            .execute(
                planned_provider_endpoint_request("openai", operation),
                context("req_image_correlation", CancellationToken::new()),
            )
            .await
            .unwrap();
        while let Some(event) = stream.next().await {
            event.unwrap();
        }
    }
    let requests = server.received_requests().await.unwrap();
    let first = &requests[0].headers["x-codex-image-turn-id"];
    assert_eq!(first, "source-turn");
    for request in &requests {
        assert_eq!(request.body.as_slice(), body.as_ref());
        assert_eq!(&request.headers["x-codex-image-turn-id"], first);
        let metadata: Value =
            serde_json::from_str(request.headers["x-codex-turn-metadata"].to_str().unwrap())
                .unwrap();
        assert_eq!(metadata["turn_id"], first.to_str().unwrap());
        assert_eq!(metadata["parent_turn_id"], metadata["turn_id"]);
    }
}

#[tokio::test]
async fn internal_cache_keys_reference_the_scoped_source_thread_on_http_and_websocket() {
    for websocket in [false, true] {
        for (source, prefix, cache_id, linked) in [
            ("guardian_review", "guardian", THREAD_ID, true),
            ("guardian_classifier", "guardian-v2", THREAD_ID, true),
            ("guardian_classifier", "guardian-v2", SESSION_ID, false),
            ("guardian_classifier", "custom", THREAD_ID, false),
            ("ordinary", "guardian", THREAD_ID, false),
            (
                "memory_consolidation",
                "memory_consolidation",
                THREAD_ID,
                true,
            ),
            (
                "memory_consolidation",
                "memory_consolidation",
                SESSION_ID,
                false,
            ),
            ("ordinary", "memory_consolidation", THREAD_ID, false),
        ] {
            let cache = format!("{prefix}:{cache_id}");
            let subagent = if source == "memory_consolidation" {
                "memory_consolidation"
            } else {
                "guardian"
            };
            let body = capture_downstream_request(json!({
                "model":"gpt-5.4","input":[],"prompt_cache_key":cache,"client_metadata":{
                    "x-openai-subagent":subagent, "x-codex-parent-thread-id":THREAD_ID,
                    "x-codex-turn-metadata":json!({"thread_source":source, "guardian_classifier_source_thread_id":THREAD_ID}).to_string()
                }
            }), false, websocket, false).await;
            let parent = body["client_metadata"]["x-codex-parent-thread-id"]
                .as_str()
                .unwrap();
            let turn: Value = serde_json::from_str(
                body["client_metadata"]["x-codex-turn-metadata"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(turn["guardian_classifier_source_thread_id"], parent);
            if linked {
                assert_eq!(body["prompt_cache_key"], format!("{prefix}:{parent}"));
            } else {
                assert_scoped_id(body["prompt_cache_key"].as_str().unwrap(), &cache);
            }
        }
    }
}

#[tokio::test]
async fn cache_key_preserves_explicit_sharing_and_omission_within_a_client_key() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_provider_contract").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .expect(4)
        .mount(&server)
        .await;
    let provider = provider_with_base_url(&store, server.uri());
    for (index, cache) in [Some("shared"), Some("shared"), None, Some("different")]
        .into_iter()
        .enumerate()
    {
        let mut body =
            json!({"model":"gpt-5.4", "input":[], "session_id":format!("session-{index}")});
        if let Some(cache) = cache {
            body["prompt_cache_key"] = json!(cache);
        }
        let payload = ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
            .unwrap()
            .with_context(Map::from_iter([("use_websocket".into(), json!(false))]));
        let mut stream = Arc::clone(&provider)
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(GenerateRequest::from_protocol_payload(payload)),
                ),
                context("req_cache_scope", CancellationToken::new()),
            )
            .await
            .unwrap();
        while let Some(event) = stream.next().await {
            event.unwrap();
        }
    }
    let bodies: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(captured_request_body)
        .collect();
    assert_scoped_id(bodies[0]["prompt_cache_key"].as_str().unwrap(), "shared");
    assert_eq!(bodies[0]["prompt_cache_key"], bodies[1]["prompt_cache_key"]);
    assert_ne!(bodies[0]["session_id"], bodies[1]["session_id"]);
    assert!(bodies[2].get("prompt_cache_key").is_none());
    assert_ne!(bodies[0]["prompt_cache_key"], bodies[3]["prompt_cache_key"]);
}

#[tokio::test]
async fn body_context_session_and_thread_ids_are_scoped_per_account_preserving_extensions() {
    let body_obj = || {
        json!({
            "model": "gpt-5.4",
            "input": [],
            "context": {
                "session_id": SESSION_ID,
                "thread_id": THREAD_ID,
                "custom_extension": "preserve-me"
            }
        })
        .as_object()
        .unwrap()
        .clone()
    };
    let req_a = capture_scoped_http_request(
        "req_ctx_a",
        "acct_scope_same",
        "acct_scope_same",
        body_obj(),
        Map::new(),
    )
    .await;
    let req_b = capture_scoped_http_request(
        "req_ctx_b",
        "acct_scope_new",
        "acct_scope_new",
        body_obj(),
        Map::new(),
    )
    .await;
    let body_a = captured_request_body(&req_a);
    let body_b = captured_request_body(&req_b);
    let ctx_a = &body_a["context"];
    let ctx_b = &body_b["context"];
    assert_eq!(ctx_a["custom_extension"], "preserve-me");
    assert_eq!(ctx_b["custom_extension"], "preserve-me");
    assert_scoped_id(ctx_a["session_id"].as_str().unwrap(), SESSION_ID);
    assert_scoped_id(ctx_a["thread_id"].as_str().unwrap(), THREAD_ID);
    assert_scoped_id(ctx_b["session_id"].as_str().unwrap(), SESSION_ID);
    assert_scoped_id(ctx_b["thread_id"].as_str().unwrap(), THREAD_ID);
    // 请求头与正文 context 保持同作用域映射一致，换号后彻底隔离
    assert_eq!(
        req_a.headers["session-id"],
        ctx_a["session_id"].as_str().unwrap()
    );
    assert_eq!(
        req_a.headers["thread-id"],
        ctx_a["thread_id"].as_str().unwrap()
    );
    assert_eq!(
        req_b.headers["session-id"],
        ctx_b["session_id"].as_str().unwrap()
    );
    assert_eq!(
        req_b.headers["thread-id"],
        ctx_b["thread_id"].as_str().unwrap()
    );
    assert_ne!(ctx_a["session_id"], ctx_b["session_id"]);
    assert_ne!(ctx_a["thread_id"], ctx_b["thread_id"]);
}

#[tokio::test]
async fn uuidv7_small_timestamps_saturate_to_zero_without_losing_v7_shape() {
    const ZERO_TS_V7: &str = "00000000-0000-7000-8000-000000000001";
    const SMALL_TS_V7: &str = "00000000-04d2-7000-8000-000000000002";
    let body_obj = || {
        json!({
            "model": "gpt-5.4",
            "input": [],
            "session_id": ZERO_TS_V7,
            "thread_id": SMALL_TS_V7,
        })
        .as_object()
        .unwrap()
        .clone()
    };
    let req_a = capture_scoped_http_request(
        "req_v7_sat_a",
        "acct_scope_same",
        "acct_scope_same",
        body_obj(),
        Map::new(),
    )
    .await;
    let req_b = capture_scoped_http_request(
        "req_v7_sat_b",
        "acct_scope_new",
        "acct_scope_new",
        body_obj(),
        Map::new(),
    )
    .await;
    let body_a = captured_request_body(&req_a);
    let body_b = captured_request_body(&req_b);
    for field in ["session_id", "thread_id"] {
        let mapped_a = body_a[field].as_str().unwrap();
        let mapped_b = body_b[field].as_str().unwrap();
        let parsed_a = uuid::Uuid::parse_str(mapped_a).unwrap();
        let parsed_b = uuid::Uuid::parse_str(mapped_b).unwrap();
        assert_eq!(parsed_a.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_a.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(parsed_b.get_version(), Some(uuid::Version::SortRand));
        assert_eq!(parsed_b.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(uuidv7_millis(mapped_a), 0);
        assert_eq!(uuidv7_millis(mapped_b), 0);
        assert_ne!(mapped_a, mapped_b);
    }
    assert_ne!(body_a["session_id"], body_a["thread_id"]);
}

#[tokio::test]
async fn inbound_conversation_id_headers_are_filtered_and_do_not_leak_across_accounts() {
    const RAW_CONV_UNDERSCORE: &str = "raw-client-conv-underscore-secret";
    const RAW_CONV_HYPHEN: &str = "raw-client-conv-hyphen-secret";

    let body_obj = || {
        json!({
            "model": "gpt-5.4",
            "input": [],
            "prompt_cache_key": RAW_CONV_HYPHEN,
        })
        .as_object()
        .unwrap()
        .clone()
    };
    let mut ctx = Map::new();
    ctx.insert("conversation_id".to_owned(), json!(RAW_CONV_HYPHEN));
    ctx.insert("session_id".to_owned(), json!(SESSION_ID));
    ctx.insert(
        "opaque_request_headers".to_owned(),
        json!([
            ["conversation_id", STANDARD.encode(RAW_CONV_UNDERSCORE)],
            ["conversation-id", STANDARD.encode(RAW_CONV_HYPHEN)],
            ["x-conversation-id", STANDARD.encode("keep-extension-conv")],
        ]),
    );

    let req_a = capture_scoped_http_request(
        "req_conv_hdr_a",
        "acct_scope_same",
        "acct_scope_same",
        body_obj(),
        ctx.clone(),
    )
    .await;
    let req_b = capture_scoped_http_request(
        "req_conv_hdr_b",
        "acct_scope_new",
        "acct_scope_new",
        body_obj(),
        ctx,
    )
    .await;

    for req in [&req_a, &req_b] {
        assert!(!req.headers.contains_key("conversation_id"));
        assert!(!req.headers.contains_key("conversation-id"));
        assert_eq!(req.headers["x-conversation-id"], "keep-extension-conv");
        let serialized_headers = format!("{:?}", req.headers);
        assert!(!serialized_headers.contains(RAW_CONV_UNDERSCORE));
        assert!(!serialized_headers.contains(RAW_CONV_HYPHEN));
        let body = captured_request_body(req);
        assert!(!body.to_string().contains(RAW_CONV_UNDERSCORE));
        assert!(!body.to_string().contains(RAW_CONV_HYPHEN));
    }
    assert_ne!(req_a.headers["session-id"], req_b.headers["session-id"]);
    assert_ne!(
        captured_request_body(&req_a)["prompt_cache_key"],
        captured_request_body(&req_b)["prompt_cache_key"]
    );
}
