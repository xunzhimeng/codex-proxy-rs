//! 验证会话主账号偏好、严格绑定、最终请求身份与轮次关联

use super::*;
use gateway_core::engine::policy::AccountScheduleRole;

#[tokio::test]
async fn session_affinity_storage_tolerates_delays_but_rejects_expired_requests_before_sending() {
    for (delay_ms, should_succeed) in [(250, true), (750, false)] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_subagent_a").await;
        let affinity = Arc::new(MemorySessionAffinity::with_operation_delay(
            Duration::from_millis(delay_ms),
        ));
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codex/responses"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(
                    format!("event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_scope_capture\",\"status\":\"in_progress\"}}}}\n\n{CAPTURE_COMPLETED_SSE}"),
                    "text/event-stream",
                ),
            )
            .expect(if should_succeed { 1 } else { 0 })
            .mount(&server)
            .await;
        let provider = provider_with_affinity_and_base_url(&store, affinity.clone(), server.uri());

        // 只推进存储等待的虚拟时间，网络交付恢复真实时钟，避免依赖宿主调度速度
        tokio::time::pause();
        let result = provider
            .execute(
                planned_request("openai", turn_request("delayed-session", "delayed-turn")),
                context("req_affinity_delay", CancellationToken::new()),
            )
            .await;
        tokio::time::resume();

        if should_succeed {
            let mut stream = result.expect("delayed binding and turn association must succeed");
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_subagent_a"
            );
            assert_eq!(affinity.binding_count(), 1);
            assert_eq!(affinity.alias_ttls().len(), 1);
            let mut completed = false;
            while let Some(event) = stream.next().await {
                completed |= event
                    .unwrap()
                    .canonical_facts()
                    .iter()
                    .any(|event| matches!(event, GatewayEvent::Completed(_)));
            }
            assert!(completed, "admitted request must complete through upstream");
        } else {
            let error = result
                .err()
                .expect("expired storage wait must reject the request");
            assert_eq!(
                error.kind(),
                ProviderErrorKind::ProviderInfrastructureUnavailable
            );
            assert_eq!(error.send_state(), UpstreamSendState::NotSent);
            assert!(error.retry_is_prohibited());
            assert_eq!(affinity.binding_count(), 0);
        }
        server.verify().await;
    }
}

#[tokio::test]
async fn cyber_policy_session_exclusion_has_actionable_non_retryable_error() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": {"code":"cyber_policy","type":"invalid_request_error","message":"synthetic policy rejection"}
        })))
        .mount(&server).await;
    let provider = provider_with_affinity_and_base_url(
        &store,
        Arc::new(MemorySessionAffinity::default()),
        server.uri(),
    );
    let request = || planned_request("openai", turn_request("policy-session", "policy-turn"));
    let mut stream = provider
        .clone()
        .execute(
            request(),
            context("req_policy_first", CancellationToken::new()),
        )
        .await
        .unwrap();
    let first_error = loop {
        match stream.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("upstream rejection must surface"),
        }
    };
    assert_eq!(first_error.upstream_status(), Some(400));
    assert_eq!(
        first_error
            .client_visible_upstream_error()
            .unwrap()
            .message(),
        "synthetic policy rejection"
    );
    assert!(
        first_error
            .error_details()
            .unwrap()
            .contains("synthetic policy rejection")
    );
    let error = provider
        .clone()
        .execute(
            request(),
            context("req_policy_retry", CancellationToken::new()),
        )
        .await
        .err()
        .expect("excluded session must fail before upstream");
    assert_eq!(error.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert!(error.retry_is_prohibited());
    let visible = error
        .client_visible_upstream_error()
        .expect("actionable client message");
    assert_eq!(visible.code(), Some("cyber_policy"));
    assert_eq!(
        visible.message(),
        "The gateway found no eligible account for this session after an upstream cyber policy rejection."
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    // 可见但不属于固定账号范围的候选不能掩盖会话限制
    create_account(&store, "acct_subagent_b").await;
    let pinned = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_policy_pinned").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_request_location(Some(global_request_location())),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(5),
        account_policy(),
        AccountAttemptContext::new(
            BTreeSet::new(),
            Some(ProviderAccountId::new("acct_subagent_a").unwrap()),
            None,
        )
        .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let error = provider
        .clone()
        .execute(request(), pinned)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert!(error.retry_is_prohibited());
    assert_eq!(
        error.client_visible_upstream_error().unwrap().code(),
        Some("cyber_policy")
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    // 其他账号仍可用于该会话时，不能误报全部账号受限
    let available = provider
        .clone()
        .execute(
            request(),
            context("req_policy_available", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        available.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    drop(available);
    // 会话限制不能影响同一密钥的其他会话
    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_b").unwrap(), false)
        .await
        .unwrap();
    drop(
        provider
            .execute(
                planned_request("openai", turn_request("unrelated-session", "other-turn")),
                context("req_other_session", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
}

#[tokio::test]
async fn chat_session_follows_the_bound_account_and_only_the_root_migrates_on_model_denial() {
    use gateway_core::account::{AccountModelAccess, AccountModelAccessMode};
    use gateway_core::concurrency::ConcurrencyQueuePolicy;

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(CAPTURE_COMPLETED_SSE, "text/event-stream"),
        )
        .expect(3)
        .mount(&server)
        .await;
    let store = Arc::new(MemoryAccountStore::default());
    let mut accounts = BTreeMap::new();
    for (id, denied) in [
        ("acct_subagent_a", "model-b"),
        ("acct_subagent_b", "model-a"),
    ] {
        create_account(&store, id).await;
        let access =
            AccountModelAccess::new(AccountModelAccessMode::Denylist, vec![denied.to_owned()])
                .unwrap();
        accounts.insert(
            ProviderAccountId::new(id).unwrap(),
            RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new())
                .with_model_access(access),
        );
    }
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(accounts)),
        ClientRoutingScope::all_accounts(),
    ));
    let provider = provider_with_affinity_and_base_url(&store, Arc::default(), server.uri());
    let policy = account_policy().with_queue(ConcurrencyQueuePolicy {
        max_waiting: 1,
        timeout: Duration::from_millis(50),
    });
    for (thread, model, expected) in [
        ("root", "model-a", Some("acct_subagent_a")),
        ("child", "model-b", None),
        ("root", "model-b", Some("acct_subagent_b")),
        ("child", "shared-model", Some("acct_subagent_b")),
    ] {
        let metadata = json!({"session_id":"root","thread_id":thread}).to_string();
        let payload = ProtocolPayload::json_object(
            gateway_protocol::chat_completions::CHAT_PROTOCOL,
            json!({"model":model,"messages":[{"role":"user","content":"hello"}],"stream":true})
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap()
        .with_context(Map::from_iter([("turn_metadata".into(), json!(metadata))]));
        let request = planned_request_for_model(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(payload)),
            model,
        );
        let attempt = context_with_affinity_policy("req_chat_session", scope.clone(), policy)
            .with_transport(AttemptTransport::Fallback);
        let result = provider.clone().execute(request, attempt).await;
        if let Some(expected) = expected {
            let mut stream = result.unwrap();
            assert_eq!(stream.metadata().provider_account_id().as_str(), expected);
            while let Some(event) = stream.next().await {
                event.unwrap();
            }
        } else {
            let error = result
                .err()
                .expect("child must wait for the root to migrate");
            assert_eq!(error.kind(), ProviderErrorKind::ConcurrencyQueueTimeout);
            assert_eq!(error.send_state(), UpstreamSendState::NotSent);
        }
    }
    server.verify().await;
}

#[derive(Debug)]
struct ChangeTurnMetadata(&'static [u8]);

impl MiddlewarePlan for ChangeTurnMetadata {
    fn handle(
        &self,
        _context: MiddlewareContext,
        request: MiddlewareRequest,
        next: MiddlewareNext,
    ) -> BoxFuture<'static, Result<MiddlewareResponse, MiddlewareError>> {
        let metadata = self.0;
        Box::pin(async move {
            let protocol = request.protocol().to_owned();
            let mut headers = request.headers().to_vec();
            let body = request.body().clone();
            headers.push(MiddlewareHeader::new(
                "x-codex-turn-metadata",
                Bytes::from_static(metadata),
            ));
            next.run(request.replace_parts(protocol, headers, body, None)?)
                .await
        })
    }
}

#[tokio::test]
async fn final_middleware_session_header_cannot_use_another_sessions_account() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let request = |session| {
        planned_request(
            "openai",
            Operation::Generate(generate_with_session_context(session, None, None)),
        )
    };
    drop(
        provider
            .clone()
            .execute(
                request("session-a"),
                context("req_seed_a", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(100).unwrap());
    drop(
        provider
            .clone()
            .execute(
                request("session-b"),
                context("req_seed_b", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    let error = provider
        .execute(
            request("session-a"),
            context_with_middleware(
                "req_final_identity",
                Arc::new(ChangeTurnMetadata(br#"{"session_id":"session-b"}"#)),
                FastMode::Default,
            ),
        )
        .await
        .err()
        .expect("mismatched owner must fail before send");
    assert!(error.retry_is_prohibited());
    assert!(server.received_requests().await.unwrap().is_empty());
}

pub(super) fn turn_request(session: &str, turn: &str) -> Operation {
    Operation::Generate(GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", json!({
            "model":"gpt-5.4", "input":"hello",
            "client_metadata":{"x-codex-turn-metadata":json!({"session_id":session,"thread_id":session,"turn_id":turn}).to_string()}
        }).as_object().unwrap().clone()).unwrap()
        .with_context(Map::from_iter([("use_websocket".into(), json!(false))])),
    ))
}

fn image_for_turn(kind: ImageRequestKind, turn: &str) -> Operation {
    Operation::GenerateImage(ImageRequest::from_raw_json(
        kind,
        RawJsonPayload::new(
            "openai",
            Bytes::from_static(br#"{"prompt":"a square","model":"gpt-image-1"}"#),
        )
        .unwrap()
        .with_context(Map::from_iter([("image_turn_id".into(), json!(turn))])),
    ))
}

#[tokio::test]
async fn independent_requests_claim_and_reuse_their_session_account() {
    for source in [
        None,
        Some("memory_consolidation"),
        Some("future_background_task"),
    ] {
        assert_independent_session_can_claim(source).await;
    }
}

async fn assert_independent_session_can_claim(source: Option<&str>) {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(
                format!("event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_scope_capture\",\"status\":\"in_progress\"}}}}\n\n{CAPTURE_COMPLETED_SSE}"),
                "text/event-stream",
            ),
        )
        .expect(1)
        .mount(&server)
        .await;
    let provider = provider_with_affinity_and_base_url(&store, affinity.clone(), server.uri());

    // 独立后台任务无需另一根线程先发请求，预热与正式请求共用自身会话绑定
    for prewarm in [true, false] {
        let metadata = json!({
            "session_id": "independent-session",
            "thread_id": "independent-worker",
            "thread_source": source,
            "request_kind": if prewarm { "prewarm" } else { "turn" },
            "turn_id": "independent-turn"
        });
        let mut body = json!({
            "model": "gpt-5.4",
            "input": "run background task",
            "client_metadata": {
                "session_id": "independent-session",
                "thread_id": "independent-worker",
                "x-openai-subagent": source,
                "x-codex-turn-metadata": metadata.to_string()
            }
        });
        if prewarm {
            body["generate"] = json!(false);
        }
        let payload = ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
            .unwrap()
            .with_context(Map::from_iter([("use_websocket".into(), json!(prewarm))]));
        let mut stream = timeout(
            Duration::from_secs(1),
            provider.clone().execute(
                planned_request(
                    "openai",
                    Operation::Generate(GenerateRequest::from_protocol_payload(payload)),
                ),
                context(
                    if prewarm {
                        "req_independent_prewarm"
                    } else {
                        "req_independent_turn"
                    },
                    CancellationToken::new(),
                ),
            ),
        )
        .await
        .expect("independent request must not wait for a nonexistent root")
        .expect("independent request obtains an account");
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_subagent_a"
        );
        assert_eq!(affinity.binding_count(), 1);
        if prewarm {
            drop(stream);
            create_account(&store, "acct_subagent_b").await;
            store.set_scheduling("acct_subagent_b", None, AccountWeight::new(100).unwrap());
        } else {
            let mut completed = false;
            while let Some(event) = stream.next().await {
                completed |= event
                    .unwrap()
                    .canonical_facts()
                    .iter()
                    .any(|event| matches!(event, GatewayEvent::Completed(_)));
            }
            assert!(
                completed,
                "independent turn must reach the upstream and complete"
            );
        }
    }
}

#[tokio::test]
async fn concurrent_root_and_child_requests_claim_one_session_account() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    let affinity = Arc::new(MemorySessionAffinity::with_initial_claim_barrier(2));
    let provider = provider_with_affinity(&store, affinity.clone());
    let select = |thread| {
        provider.clone().execute(
            planned_request(
                "openai",
                Operation::Generate(generate_with_session_context(
                    "req_root",
                    Some(thread),
                    Some(if thread == "req_root" {
                        "{}"
                    } else {
                        r#"{"subagent_kind":"thread_spawn"}"#
                    }),
                )),
            ),
            context(thread, CancellationToken::new()),
        )
    };
    let (first, second) = timeout(Duration::from_secs(2), async {
        tokio::join!(select("req_root"), select("req_child"))
    })
    .await
    .expect("concurrent claims settle without waiting for a parent");
    let first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(
        first.metadata().provider_account_id(),
        second.metadata().provider_account_id()
    );
    assert_eq!(affinity.binding_count(), 1);
}

#[tokio::test]
async fn parent_metadata_without_a_session_does_not_invent_a_binding() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity(&store, affinity.clone());
    let generate = GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object(
            "openai",
            json!({
                "model":"gpt-5.4", "input":"hello",
                "client_metadata":{"x-codex-turn-metadata":json!({
                    "thread_id":"child", "parent_thread_id":"parent", "subagent_kind":"thread_spawn"
                }).to_string()}
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .unwrap(),
    );
    let stream = timeout(
        Duration::from_secs(1),
        provider.execute(
            planned_request("openai", Operation::Generate(generate)),
            context("req_no_session", CancellationToken::new()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    assert_eq!(affinity.binding_count(), 0);
}

#[tokio::test]
async fn final_middleware_child_identity_can_claim_a_missing_binding() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url(&store, affinity.clone(), server.uri());
    let stream = provider.execute(
        planned_request("openai", generate_operation()),
        context_with_middleware(
            "req_final_child_claim",
            Arc::new(ChangeTurnMetadata(br#"{"session_id":"new-session","thread_id":"child","subagent_kind":"thread_spawn"}"#)),
            FastMode::Default,
        ),
    ).await.expect("final child identity can atomically claim its session");
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    drop(stream);
    // 初始正文的缓存偏好与中间件最终声明的会话分别准入；后续显式会话直接复用后者。
    let claimed = affinity.lookup_keys();
    assert_eq!(claimed.iter().collect::<BTreeSet<_>>().len(), 2);
    let follow = provider_with_affinity_and_base_url(&store, affinity.clone(), server.uri())
        .execute(
            planned_request("openai", turn_request("new-session", "next")),
            context("req_final_child_follow", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        follow.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    assert_eq!(affinity.lookup_keys().last(), claimed.last());
    assert_eq!(affinity.binding_count(), 2);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn official_image_turn_uses_current_session_owner_even_after_migration() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url(&store, affinity.clone(), server.uri());
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", turn_request("root", "known-turn")),
                context("req_seed_turn", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(100).unwrap());
    for expected in ["acct_subagent_a", "acct_subagent_b"] {
        if expected == "acct_subagent_b" {
            let current = store.account("acct_subagent_a").unwrap();
            store.set_enabled(current.id(), false).await.unwrap();
            drop(
                provider
                    .clone()
                    .execute(
                        planned_request("openai", turn_request("root", "next-turn")),
                        context("req_migrate_turn", CancellationToken::new()),
                    )
                    .await
                    .unwrap(),
            );
        }
        for kind in [ImageRequestKind::Generation, ImageRequestKind::Edit] {
            let stream = provider
                .clone()
                .execute(
                    planned_provider_endpoint_request("openai", image_for_turn(kind, "known-turn")),
                    context("req_known_image_turn", CancellationToken::new()),
                )
                .await
                .unwrap();
            assert_eq!(stream.metadata().provider_account_id().as_str(), expected);
        }
        assert_eq!(affinity.binding_count(), 1);
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn unknown_image_turn_does_not_infer_a_conversation() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity(&store, affinity.clone());
    drop(
        provider
            .execute(
                planned_provider_endpoint_request(
                    "openai",
                    image_for_turn(ImageRequestKind::Generation, "unknown-turn"),
                ),
                context("req_unknown_image_turn", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    assert_eq!(affinity.binding_count(), 0);
}

#[tokio::test]
async fn child_claims_before_root_and_then_follows_the_bound_account() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let child = || {
        planned_request(
            "openai",
            Operation::Generate(generate_with_session_context(
                "root",
                Some("child"),
                Some(r#"{"subagent_kind":"thread_spawn"}"#),
            )),
        )
    };
    let stream = timeout(
        Duration::from_secs(1),
        provider.clone().execute(
            child(),
            context("req_child_first", CancellationToken::new()),
        ),
    )
    .await
    .expect("child can claim before the root arrives")
    .unwrap();
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    drop(stream);
    assert_eq!(affinity.binding_count(), 1);
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(100).unwrap());
    let root = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("root", "root-turn")),
            context("req_root_after_child", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        root.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    drop(root);

    // 子线程可首次认领，但已有绑定后不能因为主账号繁忙而自行迁移
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
    let cancel = CancellationToken::new();
    let mut pending = Box::pin(
        provider
            .clone()
            .execute(child(), context("req_child_wait", cancel.clone())),
    );
    assert!(
        timeout(Duration::from_millis(150), pending.as_mut())
            .await
            .is_err()
    );
    cancel.cancel();
    let error = pending.await.err().expect("cancelled child");
    assert_eq!(error.kind(), ProviderErrorKind::Cancelled);
    assert!(error.retry_is_prohibited());
    let mut pending = Box::pin(provider.clone().execute(
        child(),
        context("req_child_wait_again", CancellationToken::new()),
    ));
    assert!(
        timeout(Duration::from_millis(150), pending.as_mut())
            .await
            .is_err()
    );
    let root = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("root", "root-migrate")),
            context("req_root_migrate", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        root.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    drop(root);
    let resumed = timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        resumed.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    assert_eq!(affinity.binding_count(), 1);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn descendant_images_wait_for_the_owner_even_when_ordinary_queues_are_disabled() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", turn_request("root", "root-turn")),
                context("req_seed_root", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    let child_turn = Operation::Generate(GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", json!({"model":"gpt-5.4","input":"child","client_metadata":{"session_id":"root","thread_id":"child","turn_id":"child-turn"}}).as_object().unwrap().clone()).unwrap()
    ));
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", child_turn),
                context("req_seed_child", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
    for (kind, turn, explicit_child) in [
        (ImageRequestKind::Generation, "child-turn", false),
        (ImageRequestKind::Edit, "child-turn", false),
        (ImageRequestKind::Generation, "root-turn", true),
        (ImageRequestKind::Edit, "root-turn", true),
    ] {
        let image = if explicit_child {
            Operation::GenerateImage(ImageRequest::from_raw_json(
                kind,
                RawJsonPayload::new(
                    "openai",
                    Bytes::from_static(
                        br#"{"prompt":"a square","model":"gpt-image-1","session_id":"root"}"#,
                    ),
                )
                .unwrap()
                .with_context(Map::from_iter([
                    ("image_turn_id".into(), json!(turn)),
                    (
                        "turn_metadata".into(),
                        json!(json!({"session_id":"root","thread_id":"child"}).to_string()),
                    ),
                ])),
            ))
        } else {
            image_for_turn(kind, turn)
        };
        let mut pending = Box::pin(provider.clone().execute(
            planned_provider_endpoint_request("openai", image),
            context("req_child_image_wait", CancellationToken::new()),
        ));
        assert!(
            timeout(Duration::from_millis(150), pending.as_mut())
                .await
                .is_err()
        );
        assert!(
            leases
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|request| request.account_id().as_str() == "acct_subagent_a")
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        leases.busy_accounts.lock().unwrap().clear();
        let stream = timeout(Duration::from_secs(2), pending)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_subagent_a"
        );
        drop(stream);
        leases
            .busy_accounts
            .lock()
            .unwrap()
            .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
    }
}

#[tokio::test]
async fn child_queue_timeout_does_not_rebind_or_allow_provider_fallback() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", turn_request("root", "root-turn")),
                context("req_timeout_seed_root", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
    let attempt = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_child_timeout").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        account_policy().with_queue(gateway_core::concurrency::ConcurrencyQueuePolicy {
            max_waiting: 1,
            timeout: Duration::from_millis(120),
        }),
        AccountAttemptContext::new(BTreeSet::new(), None, None)
            .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let error = provider
        .execute(
            planned_request(
                "openai",
                Operation::Generate(generate_with_session_context("root", Some("child"), None)),
            ),
            attempt,
        )
        .await
        .err()
        .expect("queue timeout");
    assert_eq!(error.kind(), ProviderErrorKind::ConcurrencyQueueTimeout);
    assert_eq!(
        gateway_core::error::GatewayError::from_provider(&error).client_message(),
        "Timed out waiting for available concurrency in the gateway."
    );
    assert!(error.retry_is_prohibited());
    assert_eq!(affinity.binding_count(), 1);
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[derive(Debug)]
struct SessionScheduler {
    expected_owner: (bool, AccountScheduleRole),
    decision: gateway_core::engine::policy::AccountScheduleDecision,
}
impl gateway_core::engine::policy::RequestPolicyPlan for SessionScheduler {
    fn route_model(
        &self,
        _: gateway_core::engine::policy::ModelRouteInput,
    ) -> BoxFuture<
        'static,
        Result<
            gateway_core::engine::policy::ModelRouteDecision,
            gateway_core::engine::policy::RequestPolicyFault,
        >,
    > {
        Box::pin(async { Ok(gateway_core::engine::policy::ModelRouteDecision::Unhandled) })
    }
    fn schedule_account(
        &self,
        input: gateway_core::engine::policy::AccountScheduleInput,
    ) -> BoxFuture<
        'static,
        Result<
            gateway_core::engine::policy::AccountScheduleDecision,
            gateway_core::engine::policy::RequestPolicyFault,
        >,
    > {
        for (id, (bound, role)) in [
            ("acct_subagent_a", self.expected_owner),
            ("acct_subagent_b", (false, AccountScheduleRole::Ordinary)),
        ] {
            let candidate = input
                .candidates()
                .iter()
                .find(|candidate| candidate.account_id().as_str() == id)
                .unwrap();
            assert_eq!((candidate.session_bound(), candidate.role()), (bound, role));
        }
        let decision = self.decision.clone();
        Box::pin(async move { Ok(decision) })
    }
}
struct SessionExtensionLease;
impl gateway_core::routing::extensions::ExtensionSetLease for SessionExtensionLease {
    fn is_ready(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn scheduler_distinguishes_session_bindings_from_cache_preferences_and_keeps_native_selection()
 {
    use AccountScheduleRole::{FollowOnly, Ordinary, Preferred};
    use gateway_core::account::AccountAffinity;
    use gateway_core::engine::policy::RequestPolicyContext;
    use gateway_core::routing::extensions::{ExtensionSetId, ExtensionSetReference};
    for (choice, mode, expected_owner) in [
        ("delegate", AccountAffinity::Strict, (true, FollowOnly)),
        ("pick", AccountAffinity::Strict, (true, FollowOnly)),
        ("filter", AccountAffinity::Strict, (true, FollowOnly)),
        ("filter", AccountAffinity::Preferred, (true, Preferred)),
        ("filter", AccountAffinity::Relaxed, (true, Ordinary)),
        ("cache", AccountAffinity::Preferred, (false, Preferred)),
        ("new", AccountAffinity::Preferred, (false, Ordinary)),
    ] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_subagent_a").await;
        let affinity = Arc::new(MemorySessionAffinity::default());
        let leases = Arc::new(TestLeaseCoordinator::default());
        let server = MockServer::start().await;
        let provider = provider_with_affinity_and_base_url_and_leases(
            &store,
            affinity,
            server.uri(),
            leases.clone(),
        );
        let cache_request = || {
            let payload = ProtocolPayload::json_object(
                "openai",
                json!({"prompt_cache_key": "shared", "input": "hello"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap();
            Operation::Generate(GenerateRequest::from_protocol_payload(payload))
        };
        let seed = if choice == "cache" {
            cache_request()
        } else {
            turn_request("root", "root-turn")
        };
        drop(
            provider
                .clone()
                .execute(
                    planned_request("openai", seed),
                    context("req_plugin_root", CancellationToken::new()),
                )
                .await
                .unwrap(),
        );
        create_account(&store, "acct_subagent_b").await;
        leases
            .busy_accounts
            .lock()
            .unwrap()
            .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
        let id = ModelRequestId::new("req_plugin_child").unwrap();
        let key = ClientApiKeyId::new("key_openai_contract").unwrap();
        let policy = RequestPolicyContext::new(
            Arc::new(SessionScheduler {
                expected_owner,
                decision: match choice {
                    "pick" => gateway_core::engine::policy::AccountScheduleDecision::Pick(
                        ProviderAccountId::new("acct_subagent_b").unwrap(),
                    ),
                    "filter" | "cache" | "new" => {
                        gateway_core::engine::policy::AccountScheduleDecision::DelegateFiltered(
                            BTreeSet::from([ProviderAccountId::new("acct_subagent_a").unwrap()]),
                        )
                    }
                    _ => gateway_core::engine::policy::AccountScheduleDecision::Delegate,
                },
            }),
            ExtensionSetReference::new(
                ExtensionSetId::new("session-choice".into()).unwrap(),
                Arc::new(SessionExtensionLease),
            ),
            id.clone(),
            key.clone(),
            vec![],
        );
        let attempt = AttemptContext::new(
            RequestAttemptContext::new(id, key).with_request_policy(Some(policy)),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            account_policy().with_account_affinity(mode),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        );
        let mut pending = Box::pin(provider.clone().execute(
            planned_request(
                "openai",
                match choice {
                    "cache" => cache_request(),
                    "new" => turn_request("separate-session", "separate-turn"),
                    _ => Operation::Generate(generate_with_session_context(
                        "root",
                        Some("child"),
                        None,
                    )),
                },
            ),
            attempt,
        ));
        if choice == "filter" && mode == AccountAffinity::Strict {
            let error = timeout(Duration::from_secs(2), pending)
                .await
                .unwrap()
                .err()
                .expect("excluded child owner must be terminal");
            assert_eq!(error.kind(), ProviderErrorKind::RequestPolicyDenied);
            assert_eq!(
                error.send_state(),
                gateway_core::upstream::UpstreamSendState::NotSent
            );
        } else if choice != "delegate" {
            let stream = timeout(Duration::from_secs(2), pending)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_subagent_b"
            );
        } else {
            assert!(
                timeout(Duration::from_millis(150), pending.as_mut())
                    .await
                    .is_err()
            );
            leases.busy_accounts.lock().unwrap().clear();
            let stream = timeout(Duration::from_secs(2), pending)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_subagent_a"
            );
        }
    }
}

#[tokio::test]
async fn connection_local_replay_does_not_claim_or_migrate_a_session() {
    use gateway_core::engine::continuation::NativeContinuationScope;

    for existing_binding in [true, false] {
        for scope_from_state in [false, true] {
            for recovery in [
                ContinuationAttempt::ReplayOwner,
                ContinuationAttempt::ReplayAny,
            ] {
                let store = Arc::new(MemoryAccountStore::default());
                create_account(&store, "acct_subagent_a").await;
                let affinity = Arc::new(MemorySessionAffinity::default());
                let leases = Arc::new(TestLeaseCoordinator::default());
                let server = MockServer::start().await;
                let provider = provider_with_affinity_and_base_url_and_leases(
                    &store,
                    affinity.clone(),
                    server.uri(),
                    leases.clone(),
                );
                if existing_binding {
                    drop(
                        provider
                            .clone()
                            .execute(
                                planned_request("openai", turn_request("root", "seed-turn")),
                                context("req_seed_owner", CancellationToken::new()),
                            )
                            .await
                            .unwrap(),
                    );
                }
                create_account(&store, "acct_subagent_b").await;
                let renewals = affinity.renewal_ttls();
                let aliases = affinity.alias_ttls();
                leases.requests.lock().unwrap().clear();

                let provider_kind = ProviderKind::new("openai").unwrap();
                let account = ProviderAccountId::new("acct_subagent_a").unwrap();
                let client = ClientApiKeyId::new("key_openai_contract").unwrap();
                let owner = ProviderAccountStateOwner::new(provider_kind.clone(), account.clone());
                let pin = NativeContinuationPin::new(
                    PreviousResponseId::new("client-previous"),
                    PreviousResponseId::new("upstream-previous"),
                    client.clone(),
                    provider_kind,
                    account.clone(),
                )
                .with_scope(if scope_from_state {
                    NativeContinuationScope::Persisted
                } else {
                    NativeContinuationScope::ConnectionLocal
                });
                // 覆盖 Coordinator 排除旧 owner 后改走 ReplayAny 的入口
                let excluded = if recovery == ContinuationAttempt::ReplayAny {
                    BTreeSet::from([account])
                } else {
                    BTreeSet::new()
                };
                let attempt = AttemptContext::new(
                    RequestAttemptContext::new(
                        ModelRequestId::new("req_invalid_replay").unwrap(),
                        client,
                    ),
                    NonZeroU32::new(2).unwrap(),
                    SystemTime::now() + Duration::from_secs(5),
                    account_policy(),
                    AccountAttemptContext::new(excluded, None, Some(owner))
                        .with_account_scope(contract_account_scope()),
                    Some(ContinuationBinding::Pinned(pin)),
                    CancellationToken::new(),
                )
                .with_continuation_attempt(recovery);
                let mut generate = generate_with_session_context("root", Some("root"), None);
                if scope_from_state {
                    // Provider 保存的状态比通用 pin 更精确，不能只检查 pin 的作用域
                    generate = generate.with_provider_session_state(ProviderSessionState::new(
                        "openai", json!({
                            "account_id":"acct_subagent_a", "conversation_id":"conversation-root",
                            "continuation_scope":"connection_local"
                        }).as_object().unwrap().clone(),
                    ).unwrap());
                }
                let error = provider
                    .clone()
                    .execute(
                        planned_request("openai", Operation::Generate(generate)),
                        attempt,
                    )
                    .await
                    .err()
                    .expect("connection-local replay requires client recovery");
                assert_eq!(
                    error.kind(),
                    ProviderErrorKind::ContinuationRecoveryRequired
                );
                assert_eq!(error.send_state(), UpstreamSendState::NotSent);
                assert_eq!(
                    error.continuation_recovery_disposition(),
                    Some(ContinuationRecoveryDisposition::ClientReplayRequired)
                );
                assert_eq!(
                    affinity.renewal_ttls(),
                    renewals,
                    "rejected replay must not write a binding"
                );
                assert_eq!(affinity.alias_ttls(), aliases);
                assert_eq!(affinity.binding_count(), usize::from(existing_binding));
                assert!(
                    leases.requests.lock().unwrap().is_empty(),
                    "rejected replay must not acquire a lease"
                );
                if existing_binding {
                    let child = provider
                        .clone()
                        .execute(
                            planned_request(
                                "openai",
                                Operation::Generate(generate_with_session_context(
                                    "root",
                                    Some("child"),
                                    None,
                                )),
                            ),
                            context("req_child_after_rejected_replay", CancellationToken::new()),
                        )
                        .await
                        .unwrap();
                    assert_eq!(
                        child.metadata().provider_account_id().as_str(),
                        "acct_subagent_a"
                    );
                }
                assert!(server.received_requests().await.unwrap().is_empty());
            }
        }
    }
}

#[tokio::test]
async fn old_native_continuation_cannot_restore_the_pre_migration_account() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    let root = || planned_request("openai", turn_request("root", "native-root-turn"));
    drop(
        provider
            .clone()
            .execute(root(), context("req_native_root", CancellationToken::new()))
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
    drop(
        provider
            .clone()
            .execute(
                root(),
                context("req_native_migration", CancellationToken::new()),
            )
            .await
            .unwrap(),
    );
    leases.busy_accounts.lock().unwrap().clear();
    let error = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                Operation::Generate(generate_with_session_context("root", Some("child"), None)),
            ),
            pinned_continuation_context(
                "req_old_native_state",
                "acct_subagent_a",
                "resp_old",
                "resp_old",
                1,
                ContinuationAttempt::Native,
            ),
        )
        .await
        .err()
        .expect("old native state requires full replay");
    assert_eq!(
        error.kind(),
        ProviderErrorKind::ContinuationRecoveryRequired
    );
    let stream = provider
        .execute(
            root(),
            context("req_native_still_current", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

fn preferred_context(request_id: &str, scope: Arc<FrozenAccountScope>) -> AttemptContext {
    preferred_context_with_ttl(request_id, scope, Duration::from_secs(24 * 3600))
}

fn preferred_context_with_ttl(
    request_id: &str,
    scope: Arc<FrozenAccountScope>,
    ttl: Duration,
) -> AttemptContext {
    context_with_affinity_policy(
        request_id,
        scope,
        account_policy()
            .with_account_affinity(gateway_core::account::AccountAffinity::Preferred)
            .with_session_affinity_ttl(ttl),
    )
}

pub(super) fn context_with_affinity_policy(
    request_id: &str,
    scope: Arc<FrozenAccountScope>,
    policy: gateway_core::account::AccountSelectionPolicy,
) -> AttemptContext {
    AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new(request_id).unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        ),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(5),
        policy,
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
        None,
        CancellationToken::new(),
    )
}

#[tokio::test]
async fn relaxed_and_preferred_session_requests_apply_distinct_scheduling_policies() {
    use gateway_core::account::{AccountAffinity, SmartSchedulingConfig};
    use gateway_core::concurrency::ConcurrencyQueuePolicy;
    use gateway_core::operation::{
        ProviderHttpHeader, ProviderHttpMethod, ProviderHttpRequest, RawHttpPayload,
    };

    for (mode, max_waiting) in [
        (AccountAffinity::Relaxed, 0),
        (AccountAffinity::Relaxed, 10),
        (AccountAffinity::Preferred, 0),
        (AccountAffinity::Preferred, 10),
    ] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_subagent_a").await;
        let affinity = Arc::new(MemorySessionAffinity::default());
        let leases = Arc::new(TestLeaseCoordinator::default());
        let server = MockServer::start().await;
        let provider = provider_with_affinity_and_base_url_and_leases(
            &store,
            affinity.clone(),
            server.uri(),
            leases.clone(),
        );
        let policy = account_policy()
            .with_account_affinity(mode)
            .with_smart_scheduling(SmartSchedulingConfig::new([1.0; 6]).unwrap())
            .with_queue(ConcurrencyQueuePolicy {
                max_waiting,
                timeout: Duration::from_secs(1),
            });
        let select = |operation| {
            let request = if matches!(operation, Operation::Generate(_)) {
                planned_request("openai", operation)
            } else if matches!(operation, Operation::ProviderHttp(_)) {
                let provider_kind = ProviderKind::new("openai").unwrap();
                let snapshot = RuntimeSnapshot::new(
                    ConfigRevision::new(1).unwrap(),
                    SettingsValues::new(2, "smart", BTreeMap::new(), None, None),
                    vec![provider_kind.clone()],
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap();
                let plan = snapshot
                    .plan_provider_endpoint(
                        &provider_kind,
                        Some(&UpstreamModelId::new("gpt-live-1-codex").unwrap()),
                        &operation,
                        contract_account_scope(),
                        &RoutingContext::default(),
                    )
                    .unwrap();
                ProviderRequest::new(operation, plan.candidates()[0].clone())
            } else {
                planned_provider_endpoint_request("openai", operation)
            };
            provider.clone().execute(
                request,
                context_with_affinity_policy(
                    "req_preferred_session",
                    contract_account_scope(),
                    policy,
                ),
            )
        };
        drop(select(turn_request("root", "shared-turn")).await.unwrap());
        create_account(&store, "acct_subagent_b").await;
        store.set_scheduling("acct_subagent_b", None, AccountWeight::new(100).unwrap());
        // 后备池中另有低权重账号，验证分流继续遵循配置的调度策略
        create_account(&store, "acct_provider_contract").await;
        for operation in [
            turn_request("root", "next-turn"),
            Operation::Generate(generate_with_session_context("root", Some("child"), None)),
            Operation::Generate(generate_with_session_context("root", Some("sibling"), None)),
            image_for_turn(ImageRequestKind::Generation, "shared-turn"),
            image_for_turn(ImageRequestKind::Edit, "shared-turn"),
            Operation::ProviderHttp(
                ProviderHttpRequest::new(
                    "realtime-calls",
                    ProviderHttpMethod::Post,
                    None,
                    vec![
                        ProviderHttpHeader::new("session-id", Bytes::from_static(b"root")),
                        ProviderHttpHeader::new("thread-id", Bytes::from_static(b"live-child")),
                    ],
                    RawHttpPayload::new(
                        "openai",
                        Bytes::from_static(
                            br#"{"sdp":"v=0","session":{"model":"gpt-live-1-codex"}}"#,
                        ),
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
            Operation::Search(StandaloneSearchRequest::from_raw_json(
                RawJsonPayload::new(
                    "openai",
                    Bytes::from_static(br#"{"id":"root","commands":{"search_query":[]}}"#),
                )
                .unwrap(),
            )),
        ] {
            for busy in [false, true, false] {
                if busy {
                    leases
                        .busy_accounts
                        .lock()
                        .unwrap()
                        .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
                } else {
                    leases.busy_accounts.lock().unwrap().clear();
                }
                let stream =
                    tokio::time::timeout(Duration::from_millis(500), select(operation.clone()))
                        .await
                        .expect("an idle fallback must be admitted without waiting for the primary")
                        .unwrap();
                assert_eq!(
                    stream.metadata().provider_account_id().as_str(),
                    if busy || mode == AccountAffinity::Relaxed {
                        "acct_subagent_b"
                    } else {
                        "acct_subagent_a"
                    }
                );
            }
        }
        assert_eq!(affinity.binding_count(), 1);
    }
}

#[tokio::test]
async fn child_model_mismatch_waits_for_the_parent_or_splits_by_affinity_mode() {
    use gateway_core::account::{AccountModelAccess, AccountModelAccessMode};
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity(&store, affinity.clone());
    let preferred = |scope| preferred_context("req_preferred_model", scope);
    let select = |thread, model: &'static str, attempt| {
        provider.clone().execute(
            planned_request_for_model(
                "openai",
                Operation::Generate(generate_with_session_context("root", Some(thread), None)),
                model,
            ),
            attempt,
        )
    };
    drop(
        select(
            "early-child",
            "gpt-5.4",
            preferred(contract_account_scope()),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        affinity.binding_count(),
        1,
        "the first session request claims the shared primary"
    );
    drop(
        select("root", "gpt-5.4", preferred(contract_account_scope()))
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    let directory = RuntimeAccountDirectory::new(
        [
            ("acct_subagent_a", "gpt-5.4"),
            ("acct_subagent_b", "gpt-5.5"),
        ]
        .into_iter()
        .map(|(id, model)| {
            (
                ProviderAccountId::new(id).unwrap(),
                RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new())
                    .with_model_access(
                        AccountModelAccess::new(
                            AccountModelAccessMode::Allowlist,
                            vec![model.to_owned()],
                        )
                        .unwrap(),
                    ),
            )
        })
        .collect(),
    );
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(directory),
        ClientRoutingScope::all_accounts(),
    ));
    for (scope, reason) in [
        (
            scope.clone(),
            "The parent session's account does not allow the requested model.",
        ),
        (
            Arc::new(scope.excluding_account(ProviderAccountId::new("acct_subagent_a").unwrap())),
            "The parent session's account cannot serve this request.",
        ),
    ] {
        let strict = context_with_affinity_policy(
            "req_strict_model",
            scope,
            account_policy().with_queue(gateway_core::concurrency::ConcurrencyQueuePolicy {
                max_waiting: 1,
                timeout: Duration::from_millis(120),
            }),
        );
        let error = select("model-child", "gpt-5.5", strict)
            .await
            .err()
            .expect("strict child waits for the parent to switch accounts");
        assert_eq!(error.kind(), ProviderErrorKind::ConcurrencyQueueTimeout);
        assert!(error.retry_is_prohibited());
        let gateway = gateway_core::error::GatewayError::from_provider(&error);
        assert_eq!(
            gateway.client_message(),
            format!("{reason} Timed out waiting for the session to switch accounts.")
        );
        assert!(
            error
                .error_details()
                .unwrap()
                .contains(gateway.client_message())
        );
    }

    let child = select("model-child", "gpt-5.5", preferred(scope.clone()))
        .await
        .unwrap();
    assert_eq!(
        child.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    drop(child);
    assert_eq!(
        select("root", "gpt-5.4", preferred(scope))
            .await
            .unwrap()
            .metadata()
            .provider_account_id()
            .as_str(),
        "acct_subagent_a"
    );
    assert_eq!(affinity.binding_count(), 1);
}

#[tokio::test]
async fn preferred_image_turn_prefers_the_session_primary_and_accepts_matching_root_identity() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", turn_request("root", "root-turn")),
                preferred_context("req_preferred_root", contract_account_scope()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
    let child = Operation::Generate(GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", json!({"model":"gpt-5.4","input":"child","client_metadata":{"session_id":"root","thread_id":"child","turn_id":"child-turn"}}).as_object().unwrap().clone()).unwrap()
    ));
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", child),
                preferred_context("req_preferred_child", contract_account_scope()),
            )
            .await
            .unwrap(),
    );
    leases.busy_accounts.lock().unwrap().clear();
    for session in [None, Some("root")] {
        let mut body = json!({"prompt":"a square", "model":"gpt-image-1"});
        if let Some(session) = session {
            body["session_id"] = json!(session);
        }
        let image = Operation::GenerateImage(ImageRequest::from_raw_json(
            ImageRequestKind::Generation,
            RawJsonPayload::new("openai", Bytes::from(serde_json::to_vec(&body).unwrap()))
                .unwrap()
                .with_context(Map::from_iter([(
                    "image_turn_id".into(),
                    json!("child-turn"),
                )])),
        ));
        let stream = provider
            .clone()
            .execute(
                planned_provider_endpoint_request("openai", image),
                preferred_context("req_preferred_image", contract_account_scope()),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_subagent_a"
        );
    }
    // 轮次只关联会话身份，模式切换不能恢复一次临时分流的账号
    for strict in [true, false] {
        let attempt = if strict {
            context("req_strict_old_turn", CancellationToken::new())
        } else {
            preferred_context("req_preferred_old_turn", contract_account_scope())
        };
        let stream = provider
            .clone()
            .execute(
                planned_provider_endpoint_request(
                    "openai",
                    image_for_turn(ImageRequestKind::Generation, "child-turn"),
                ),
                attempt,
            )
            .await
            .unwrap();
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_subagent_a"
        );
    }
}

#[tokio::test]
async fn configured_ttl_renews_binding_and_image_alias_only_at_successful_admission() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url(&store, affinity.clone(), server.uri());
    let week = Duration::from_secs(7 * 24 * 3600);
    let hour = Duration::from_secs(3600);
    for ttl in [week, hour] {
        let stream = provider
            .clone()
            .execute(
                planned_request("openai", turn_request("root", "ttl-turn")),
                preferred_context_with_ttl("req_ttl_root", contract_account_scope(), ttl),
            )
            .await
            .unwrap();
        let before = affinity.renewal_ttls();
        assert_eq!(before.last(), Some(&ttl));
        assert_eq!(affinity.alias_ttls().last(), Some(&ttl));
        drop(stream);
        assert_eq!(
            affinity.renewal_ttls(),
            before,
            "dropping the response cannot renew the binding"
        );
    }
    drop(
        provider
            .execute(
                planned_provider_endpoint_request(
                    "openai",
                    image_for_turn(ImageRequestKind::Generation, "ttl-turn"),
                ),
                preferred_context_with_ttl("req_ttl_image", contract_account_scope(), week),
            )
            .await
            .unwrap(),
    );
    assert_eq!(affinity.renewal_ttls(), vec![week, hour, week]);
    assert_eq!(affinity.alias_ttls(), vec![week, hour, week]);
}

#[tokio::test]
async fn preferred_final_thread_rewrite_within_the_session_preserves_the_primary() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    let request = |thread| {
        planned_request(
            "openai",
            Operation::Generate(generate_with_session_context("root", Some(thread), None)),
        )
    };
    drop(
        provider
            .clone()
            .execute(
                request("root"),
                preferred_context("req_seed_root", contract_account_scope()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    let a = store.account("acct_subagent_a").unwrap();
    leases.signals.lock().unwrap().insert(
        a.id().clone(),
        gateway_core::account::AccountRuntimeSignals {
            in_flight: 100,
            recent_requests: 0,
            last_started_at: None,
            quota_reset_at: None,
            shift_usage: None,
            quota_reset_windows: None,
            quota_remaining_rank: None,
            cooldown: None,
            failure_rate_basis_points: None,
            first_output_latency_ms: None,
        },
    );
    drop(
        provider
            .clone()
            .execute(
                request("child"),
                preferred_context("req_seed_child", contract_account_scope()),
            )
            .await
            .unwrap(),
    );
    leases.signals.lock().unwrap().clear();
    let plan = FrozenMiddlewarePlan::new(
        Arc::new(ChangeTurnMetadata(
            br#"{"session_id":"root","thread_id":"child"}"#,
        )),
        ExtensionSetReference::new(
            ExtensionSetId::new("rewrite-thread".into()).unwrap(),
            Arc::new(TestExtensionLease),
        ),
    );
    let attempt = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_final_thread").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_middleware(
            Some(plan),
            Arc::from([]),
            "/v1/responses".into(),
            ClientTransport::HttpSse,
        ),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(5),
        account_policy().with_account_affinity(gateway_core::account::AccountAffinity::Preferred),
        AccountAttemptContext::new(BTreeSet::new(), None, None)
            .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let stream = provider.execute(request("root"), attempt).await.unwrap();
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn preferred_spillover_uses_selected_credentials_on_the_wire() {
    assert_spillover_on_wire(false).await;
}

#[tokio::test]
async fn content_preference_spills_over_in_preferred_mode_and_strips_unverified_turn_state() {
    assert_spillover_on_wire(true).await;
}

async fn assert_spillover_on_wire(anonymous: bool) {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .expect(3)
        .mount(&server)
        .await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    for (turn, busy) in [("first", false), ("spillover", true), ("recovered", false)] {
        if busy {
            create_account(&store, "acct_subagent_b").await;
            leases
                .busy_accounts
                .lock()
                .unwrap()
                .insert(ProviderAccountId::new("acct_subagent_a").unwrap());
        } else {
            leases.busy_accounts.lock().unwrap().clear();
        }
        let (operation, attempt) = if anonymous {
            let mut input = vec![
                json!({"role":"developer", "content":"review"}),
                json!({"role":"user","content":"check this patch"}),
            ];
            if turn != "first" {
                input.push(json!({"role":"assistant","content":"ready"}));
                input.push(json!({"role":"user","content":turn}));
            }
            let payload = ProtocolPayload::json_object(
                "openai",
                Map::from_iter([("input".into(), json!(input))]),
            )
            .unwrap()
            .with_context(Map::from_iter([
                ("use_websocket".to_owned(), json!(false)),
                ("turn_id".to_owned(), json!(turn)),
                ("turn_state".to_owned(), json!("unowned-turn-state")),
            ]));
            (
                Operation::Generate(GenerateRequest::from_protocol_payload(payload)),
                preferred_context("req_preference_wire", contract_account_scope()),
            )
        } else {
            (
                turn_request("root", turn),
                preferred_context("req_preferred_wire", contract_account_scope()),
            )
        };
        let mut stream = provider
            .clone()
            .execute(planned_request("openai", operation), attempt)
            .await
            .unwrap();
        while let Some(event) = stream.next().await {
            event.unwrap();
        }
    }
    let sent = server.received_requests().await.unwrap();
    let accounts = sent
        .iter()
        .map(|request| request.headers["chatgpt-account-id"].to_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        accounts,
        [
            "chatgpt-acct_subagent_a",
            "chatgpt-acct_subagent_b",
            "chatgpt-acct_subagent_a"
        ]
    );
    assert_eq!(affinity.binding_count(), 1);
    if anonymous {
        assert!(affinity.alias_ttls().is_empty());
        for request in &sent {
            assert!(
                captured_request_body(request)
                    .get("prompt_cache_key")
                    .is_none()
            );
            assert!(!request.headers.contains_key("session-id"));
            assert!(!request.headers.contains_key("session_id"));
            assert!(
                captured_header_values(request, "x-codex-turn-state").is_empty(),
                "unobserved turn_state must never leak across accounts"
            );
        }
    }
    server.verify().await;
}

#[tokio::test]
async fn preferred_primary_migration_distinguishes_temporary_and_persistent_unavailability() {
    use gateway_core::account::{
        AccountAffinity, AccountRuntimeSignals, AccountSelectionPolicy, AccountStateChange,
        RotationStrategy,
    };
    use gateway_core::concurrency::ConcurrencyQueuePolicy;

    for (reason, migrated) in [
        ("concurrency", false),
        ("quota_soon", false),
        ("quota_just_reset", false),
        ("disabled", true),
        ("deleted", true),
        ("expired", true),
        ("invalid", true),
        ("banned", true),
        ("quota_unknown", true),
        ("quota_later", true),
        ("quota_stale", true),
    ] {
        let store = Arc::new(MemoryAccountStore::default());
        create_account(&store, "acct_subagent_a").await;
        let leases = Arc::new(TestLeaseCoordinator::default());
        let server = MockServer::start().await;
        let provider = provider_with_affinity_and_base_url_and_leases(
            &store,
            Arc::new(MemorySessionAffinity::default()),
            server.uri(),
            leases.clone(),
        );
        let policy =
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(2).unwrap())
                .with_account_affinity(AccountAffinity::Preferred)
                .with_queue(ConcurrencyQueuePolicy {
                    max_waiting: 10,
                    timeout: Duration::from_secs(30),
                });
        let select = || {
            provider.clone().execute(
                planned_request("openai", turn_request("root", "availability-turn")),
                context_with_affinity_policy(
                    "req_primary_availability",
                    contract_account_scope(),
                    policy,
                ),
            )
        };
        drop(select().await.unwrap());
        create_account(&store, "acct_subagent_b").await;
        let primary = ProviderAccountId::new("acct_subagent_a").unwrap();
        let account = store.account(primary.as_str()).unwrap();
        let now = SystemTime::now();
        match reason {
            "concurrency" => {
                leases.signals.lock().unwrap().insert(
                    primary.clone(),
                    AccountRuntimeSignals {
                        in_flight: 2,
                        recent_requests: 0,
                        last_started_at: None,
                        quota_reset_at: None,
                        shift_usage: None,
                        quota_reset_windows: None,
                        quota_remaining_rank: None,
                        cooldown: None,
                        failure_rate_basis_points: None,
                        first_output_latency_ms: None,
                    },
                );
            }
            "disabled" => store.set_enabled(&primary, false).await.unwrap(),
            "deleted" => store.delete_account(&primary).await.unwrap(),
            "expired" | "invalid" | "banned" => {
                let state = CredentialState::parse(reason).unwrap();
                store
                    .apply_state_change(AccountStateChange {
                        account_id: primary.clone(),
                        expected_revision: account.revision(),
                        credential_state: state,
                        observed_at: now,
                        error_reason: state.error_reason(),
                        message: None,
                    })
                    .await
                    .unwrap();
            }
            _ => {
                let reset = match reason {
                    "quota_soon" => Some(now + Duration::from_secs(10)),
                    "quota_just_reset" => Some(now - Duration::from_secs(10)),
                    "quota_later" => Some(now + Duration::from_secs(3600)),
                    "quota_stale" => Some(now - Duration::from_secs(3600)),
                    _ => None,
                };
                store
                    .apply_quota_access(QuotaAccessChange {
                        account_id: primary.clone(),
                        expected_revision: account.revision(),
                        state: QuotaState::exhausted(QuotaEvidence::UsageLimitReached, now, reset),
                    })
                    .await
                    .unwrap();
            }
        }
        let fallback = tokio::time::timeout(Duration::from_millis(500), select())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fallback.metadata().provider_account_id().as_str(),
            "acct_subagent_b",
            "{reason}"
        );
        drop(fallback);
        leases.signals.lock().unwrap().clear();
        if reason == "deleted" {
            create_account(&store, primary.as_str()).await;
        }
        store.set_enabled(&primary, true).await.unwrap();
        store
            .apply_state_change(AccountStateChange {
                account_id: primary.clone(),
                expected_revision: store.account(primary.as_str()).unwrap().revision(),
                credential_state: CredentialState::Ready,
                observed_at: SystemTime::now(),
                error_reason: None,
                message: None,
            })
            .await
            .unwrap();
        store
            .apply_quota_access(QuotaAccessChange {
                account_id: primary.clone(),
                expected_revision: store.account(primary.as_str()).unwrap().revision(),
                state: QuotaState::allowed(SystemTime::now()),
            })
            .await
            .unwrap();
        assert_eq!(
            select()
                .await
                .unwrap()
                .metadata()
                .provider_account_id()
                .as_str(),
            if migrated {
                "acct_subagent_b"
            } else {
                "acct_subagent_a"
            },
            "{reason}",
        );
    }
}

#[tokio::test]
async fn preferred_spillover_stays_stable_and_concurrent_migration_claims_one_primary() {
    use gateway_core::account::AccountRuntimeSignals;

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let leases = Arc::new(TestLeaseCoordinator::default());
    let affinity = Arc::new(MemorySessionAffinity::with_operation_delay(
        Duration::from_millis(5),
    ));
    let server = MockServer::start().await;
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let select = || {
        provider.clone().execute(
            planned_request("openai", turn_request("root", "stable-spillover")),
            preferred_context("req_stable_spillover", contract_account_scope()),
        )
    };
    drop(select().await.unwrap());
    create_account(&store, "acct_subagent_b").await;
    create_account(&store, "acct_session_affinity").await;
    let primary = ProviderAccountId::new("acct_subagent_a").unwrap();
    leases.signals.lock().unwrap().insert(
        primary.clone(),
        AccountRuntimeSignals {
            in_flight: 100,
            recent_requests: 0,
            last_started_at: None,
            quota_reset_at: None,
            shift_usage: None,
            quota_reset_windows: None,
            quota_remaining_rank: None,
            cooldown: None,
            failure_rate_basis_points: None,
            first_output_latency_ms: None,
        },
    );
    let fallback = select()
        .await
        .unwrap()
        .metadata()
        .provider_account_id()
        .clone();
    assert_ne!(fallback, primary);
    for _ in 0..4 {
        assert_eq!(
            select().await.unwrap().metadata().provider_account_id(),
            &fallback
        );
    }
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(fallback.clone());
    let alternate = select()
        .await
        .unwrap()
        .metadata()
        .provider_account_id()
        .clone();
    assert_ne!(alternate, fallback);
    assert_ne!(alternate, primary);
    leases.busy_accounts.lock().unwrap().clear();
    assert_eq!(
        select().await.unwrap().metadata().provider_account_id(),
        &fallback
    );
    leases.signals.lock().unwrap().clear();
    assert_eq!(
        select().await.unwrap().metadata().provider_account_id(),
        &primary
    );

    store.set_enabled(&primary, false).await.unwrap();
    let (first, second) = tokio::join!(select(), select());
    let migrated = first.unwrap().metadata().provider_account_id().clone();
    assert_ne!(migrated, primary);
    assert_eq!(second.unwrap().metadata().provider_account_id(), &migrated);
    store.set_enabled(&primary, true).await.unwrap();
    assert_eq!(
        select().await.unwrap().metadata().provider_account_id(),
        &migrated
    );
    assert_eq!(affinity.binding_count(), 1);
}

#[tokio::test]
async fn preferred_native_continuation_keeps_its_actual_owner_without_rebinding_the_primary() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let provider = provider_with_affinity(&store, Arc::new(MemorySessionAffinity::default()));
    let request = || planned_request("openai", turn_request("root", "continuation-turn"));
    drop(
        provider
            .clone()
            .execute(
                request(),
                preferred_context("req_primary", contract_account_scope()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    for continuation_attempt in [
        ContinuationAttempt::Native,
        ContinuationAttempt::ReplayOwner,
        ContinuationAttempt::ReplayAny,
    ] {
        let account = ProviderAccountId::new("acct_subagent_b").unwrap();
        let provider_kind = ProviderKind::new("openai").unwrap();
        let client = ClientApiKeyId::new("key_openai_contract").unwrap();
        let owner = ProviderAccountStateOwner::new(provider_kind.clone(), account.clone());
        let pin = NativeContinuationPin::new(
            PreviousResponseId::new("resp_spillover"),
            PreviousResponseId::new("resp_spillover"),
            client.clone(),
            provider_kind,
            account,
        )
        .with_scope(gateway_core::engine::continuation::NativeContinuationScope::Persisted);
        let attempt = AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new("req_spillover_continuation").unwrap(),
                client,
            )
            .with_request_location(Some(global_request_location())),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(5),
            account_policy()
                .with_account_affinity(gateway_core::account::AccountAffinity::Preferred),
            AccountAttemptContext::new(BTreeSet::new(), None, Some(owner))
                .with_account_scope(contract_account_scope()),
            Some(ContinuationBinding::Pinned(pin)),
            CancellationToken::new(),
        )
        .with_continuation_attempt(continuation_attempt);
        let result = provider.clone().execute(request(), attempt).await;
        if continuation_attempt == ContinuationAttempt::ReplayAny {
            // 仍携带原生句柄的请求不能越过状态归属约束切回主账号
            assert_eq!(
                result.err().unwrap().kind(),
                ProviderErrorKind::ContinuationRecoveryRequired
            );
        } else {
            let stream = result.unwrap();
            assert_eq!(
                stream.metadata().provider_account_id().as_str(),
                "acct_subagent_b"
            );
        }
        assert_eq!(
            provider
                .clone()
                .execute(
                    request(),
                    preferred_context("req_after_continuation", contract_account_scope())
                )
                .await
                .unwrap()
                .metadata()
                .provider_account_id()
                .as_str(),
            "acct_subagent_a"
        );
    }
}

#[tokio::test]
async fn legacy_thread_turn_alias_resumes_on_the_session_primary_without_rewriting_identity() {
    use gateway_core::provider_ports::{
        ProviderSessionAffinityKey, ProviderSessionAffinityPort, ProviderSessionAlias,
    };
    use sha2::Digest;

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity(&store, affinity.clone());
    let client = ClientApiKeyId::new("key_openai_contract").unwrap();
    let provider_kind = ProviderKind::new("openai").unwrap();
    let root = turn_request("root", "root-turn");
    let root_key = ProviderSessionAffinityKey::try_new(
        provider
            .request_observation(&root, &client)
            .continuation
            .affinity_hash
            .unwrap(),
    )
    .unwrap();
    drop(
        provider
            .clone()
            .execute(
                planned_request("openai", root),
                preferred_context("req_legacy_root", contract_account_scope()),
            )
            .await
            .unwrap(),
    );
    create_account(&store, "acct_subagent_b").await;
    let child_key = ProviderSessionAffinityKey::try_new("legacy-child-binding").unwrap();
    affinity.seed_binding(
        &provider_kind,
        child_key.expose_to_store(),
        ProviderAccountId::new("acct_subagent_b").unwrap(),
    );
    // 持久化轮次键沿用既有哈希合同，模拟升级前的 child → root 关联
    let turn_key = ProviderSessionAffinityKey::try_new(hex::encode(sha2::Sha256::digest(
        b"codex-session-affinity-v1\0client-turn\0key_openai_contract\0legacy-turn",
    )))
    .unwrap();
    let legacy = ProviderSessionAlias {
        session_key: child_key,
        root_session_key: Some(root_key),
        follow_only: false,
    };
    affinity
        .bind_alias(
            &provider_kind,
            &turn_key,
            &legacy,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let resume = Operation::Generate(GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", json!({"model":"gpt-5.4","input":"resume","client_metadata":{"session_id":"root","thread_id":"child","turn_id":"legacy-turn"}}).as_object().unwrap().clone()).unwrap(),
    ));
    let stream = provider
        .clone()
        .execute(
            planned_request("openai", resume),
            preferred_context("req_legacy_resume", contract_account_scope()),
        )
        .await
        .unwrap();
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    drop(stream);
    for attempt in [
        preferred_context("req_legacy_image", contract_account_scope()),
        context("req_legacy_strict_image", CancellationToken::new()),
    ] {
        let stream = provider
            .clone()
            .execute(
                planned_provider_endpoint_request(
                    "openai",
                    image_for_turn(ImageRequestKind::Generation, "legacy-turn"),
                ),
                attempt,
            )
            .await
            .unwrap();
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            "acct_subagent_a"
        );
    }
    assert_eq!(
        affinity
            .load_alias(&provider_kind, &turn_key)
            .await
            .unwrap(),
        Some(legacy)
    );
}

#[tokio::test]
async fn strict_session_observes_multi_account_hops_without_blocking_failover() {
    let store = Arc::new(MemoryAccountStore::default());
    for (id, weight) in [
        ("acct_subagent_a", 100),
        ("acct_subagent_b", 90),
        ("acct_scope_new", 80),
    ] {
        create_account(&store, id).await;
        store.set_scheduling(id, None, AccountWeight::new(weight).unwrap());
    }
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .expect(3)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let policy = account_policy()
        .with_account_affinity(gateway_core::account::AccountAffinity::Strict)
        .with_max_account_rotations(1);
    let traced_context = |req_id: &str, trace: gateway_core::diagnostics::TraceContext| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            )
            .with_trace(trace)
            .with_request_location(Some(global_request_location())),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            policy,
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        )
    };

    for (req_id, turn, expected_account, disable_after, expected_hop_count) in [
        (
            "req_hop_1",
            "turn-1",
            "acct_subagent_a",
            Some("acct_subagent_a"),
            None,
        ),
        (
            "req_hop_2",
            "turn-2",
            "acct_subagent_b",
            Some("acct_subagent_b"),
            Some(2),
        ),
        ("req_hop_3", "turn-3", "acct_scope_new", None, Some(3)),
    ] {
        let trace = gateway_core::diagnostics::TraceContext::new(req_id);
        let request = Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object(
                "openai",
                json!({
                    "model": "gpt-5.4",
                    "input": "hello",
                    "prompt_cache_key": "session-multi-hop",
                    "client_metadata": {
                        "x-codex-turn-metadata": json!({
                            "session_id": "session-multi-hop",
                            "thread_id": "session-multi-hop",
                            "turn_id": turn,
                        }).to_string()
                    }
                })
                .as_object()
                .unwrap()
                .clone(),
            )
            .unwrap()
            .with_context(Map::from_iter([("use_websocket".into(), json!(false))])),
        ));
        let mut stream = provider
            .clone()
            .execute(
                planned_request("openai", request),
                traced_context(req_id, trace.clone()),
            )
            .await
            .unwrap();
        assert_eq!(
            stream.metadata().provider_account_id().as_str(),
            expected_account
        );
        while let Some(event) = stream.next().await {
            event.unwrap();
        }
        let snapshot = trace.snapshot().unwrap();
        let hop_event = snapshot["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["stage"] == "account.session_hop_observed");
        assert_eq!(
            hop_event.and_then(|event| event["data"]["distinctAccountCount"].as_u64()),
            expected_hop_count,
            "{req_id}"
        );
        if let Some(disable) = disable_after {
            store
                .set_enabled(&ProviderAccountId::new(disable).unwrap(), false)
                .await
                .unwrap();
        }
    }
    // 3 个账号切号全部放行；首跳保留 session-id，后续切号按 omit_session_ids 省略 session-id，
    // 且各自生成完全独立的 prompt_cache_key
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].headers.contains_key("session-id"));
    assert!(!requests[1].headers.contains_key("session-id"));
    assert!(!requests[2].headers.contains_key("session-id"));
    let cache_keys: BTreeSet<_> = requests
        .iter()
        .map(|req| {
            captured_request_body(req)["prompt_cache_key"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(cache_keys.len(), 3);
    server.verify().await;
}

#[tokio::test]
async fn session_401_fails_immediately_and_blocks_switching_to_new_account() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "token_revoked", "type": "invalid_request_error", "message": "token revoked"}
        })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let completed_sse = format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_scope_capture\",\"status\":\"in_progress\"}}}}\n\n{CAPTURE_COMPLETED_SSE}"
    );
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(completed_sse),
        )
        .expect(3)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());

    // 第 1 次命中账号 A 返回 401 -> 必须禁止自动换号重试，直接向上返回错误
    let mut s1 = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-401", "turn-1")),
            context("req_401_first", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        s1.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    let err = loop {
        match s1.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected 401 error"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);
    assert!(err.retry_is_prohibited());
    assert!(
        err.client_visible_upstream_response().is_none(),
        "upstream 401 must not passthrough raw 401 response"
    );
    assert_eq!(
        err.client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("upstream_account_auth_failed")
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    // 模拟账号 A 因 401 不可用（停用/过期），池中账号 B 仍健康 -> 同会话禁止换到账号 B
    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    let blocked = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-401", "turn-2")),
            context("req_401_blocked", CancellationToken::new()),
        )
        .await
        .err()
        .expect("401 session must not switch to a fresh account");
    assert_eq!(blocked.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert!(blocked.retry_is_prohibited());
    assert_eq!(
        blocked
            .client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("session_account_auth_failed")
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    // 全新会话不受影响，可直接落到健康的账号 B
    let mut fresh = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-brand-new", "turn-3")),
            context("req_401_fresh_session", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        fresh.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = fresh.next().await {
        event.unwrap();
    }

    // 若原账号 A 经 OAuth 刷新恢复正常，旧会话可回到原账号 A 成功继续
    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), true)
        .await
        .unwrap();
    store
        .repository()
        .rotate_refreshed_oauth_secret(
            &store.account("acct_subagent_a").unwrap(),
            secret("at-acct_subagent_a-refreshed"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
            None,
        )
        .await
        .unwrap();
    let mut recovered = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-401", "turn-4")),
            context("req_401_recovered_a", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        recovered.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    while let Some(event) = recovered.next().await {
        event.unwrap();
    }

    // 恢复成功后保护标记已清除：后续账号 A 正常停用/不可用时，允许重新切换到账号 B
    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    let mut failover = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-401", "turn-5")),
            context("req_401_post_recovery_failover", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        failover.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = failover.next().await {
        event.unwrap();
    }
    server.verify().await;
}

#[tokio::test]
async fn concurrent_stale_success_does_not_clear_newer_401_session_guard() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let completed_sse = format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_scope_capture\",\"status\":\"in_progress\"}}}}\n\n{CAPTURE_COMPLETED_SSE}"
    );
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(move |req: &wiremock::Request| {
            let body = captured_request_body(req);
            if body.to_string().contains("input-fast-401") {
                ResponseTemplate::new(401).set_body_json(json!({
                    "error": {"code": "token_revoked", "type": "invalid_request_error", "message": "token revoked"}
                }))
            } else {
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(completed_sse.clone())
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let tagged_turn = |session: &str, turn: &str, input: &str| {
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object(
                "openai",
                json!({
                    "model": "gpt-5.4",
                    "input": input,
                    "client_metadata": {"x-codex-turn-metadata": json!({"session_id": session, "thread_id": session, "turn_id": turn}).to_string()}
                })
                .as_object()
                .unwrap()
                .clone(),
            )
            .unwrap()
            .with_context(Map::from_iter([("use_websocket".into(), json!(false))])),
        ))
    };

    // R1 与 R2 并发准入同一会话和账号 A：R1 尚未完成前，R2 先收到 401 写入保护
    let mut r1 = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                tagged_turn("session-race-401", "turn-slow-ok", "input-slow-ok"),
            ),
            context("req_race_r1", CancellationToken::new()),
        )
        .await
        .unwrap();
    let mut r2 = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                tagged_turn("session-race-401", "turn-fast-401", "input-fast-401"),
            ),
            context("req_race_r2", CancellationToken::new()),
        )
        .await
        .unwrap();
    let r2_err = loop {
        match r2.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected R2 401 error"),
        }
    };
    assert_eq!(r2_err.kind(), ProviderErrorKind::Unauthorized);
    assert!(r2_err.retry_is_prohibited());

    // R1（401 之前准入的旧请求）随后真正完成（含 Completed 事实），仍不得清除 R2 新写入的 401 保护标记
    let mut r1_completed = false;
    while let Some(event) = r1.next().await {
        r1_completed |= event
            .unwrap()
            .canonical_facts()
            .iter()
            .any(|fact| matches!(fact, GatewayEvent::Completed(_)));
    }
    assert!(
        r1_completed,
        "R1 must emit Completed to prove generation guard prevented clearing"
    );

    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    let blocked = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                turn_request("session-race-401", "turn-after-race"),
            ),
            context("req_race_after", CancellationToken::new()),
        )
        .await
        .err()
        .expect("stale concurrent success must not clear newer 401 session guard");
    assert_eq!(blocked.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert_eq!(
        blocked
            .client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("session_account_auth_failed")
    );
    server.verify().await;
}

#[tokio::test]
async fn stale_token_401_after_rotation_does_not_lock_session() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "token_revoked", "type": "invalid_request_error", "message": "stale token"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_b",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .expect(1)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());

    // R1 拿到旧 revision 凭据的租约，但尚未收到响应前凭据已轮换到新 AT
    let mut stale = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-stale-401", "turn-1")),
            context("req_stale_401", CancellationToken::new()),
        )
        .await
        .unwrap();
    store
        .repository()
        .rotate_refreshed_oauth_secret(
            &store.account("acct_subagent_a").unwrap(),
            secret("at-acct_subagent_a-new-rev"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
            None,
        )
        .await
        .unwrap();
    let err = loop {
        match stale.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected stale 401"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);

    // 迟到的旧令牌 401 被凭据版本核验忽略，不得锁定会话；账号 A 停用后可正常切到 B
    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    let mut switched = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-stale-401", "turn-2")),
            context("req_stale_after", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        switched.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = switched.next().await {
        event.unwrap();
    }
    server.verify().await;
}

#[tokio::test]
async fn non_401_credential_expired_does_not_trigger_401_session_guard() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"code": "token_expired", "type": "invalid_request_error", "message": "unauthorized: token expired"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_b",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(CAPTURE_COMPLETED_SSE),
        )
        .expect(1)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());

    // HTTP 403 token_expired 虽归类为 CredentialExpired，但非真实 HTTP 401，不触发 401 阻断策略
    let mut s1 = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-403-expired", "turn-1")),
            context("req_403_expired", CancellationToken::new()),
        )
        .await
        .unwrap();
    let err = loop {
        match s1.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected 403 error"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);
    assert!(!err.retry_is_prohibited());

    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    let mut s2 = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-403-expired", "turn-2")),
            context("req_403_failover", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        s2.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = s2.next().await {
        event.unwrap();
    }
    server.verify().await;
}

#[tokio::test]
async fn strict_descendant_fails_fast_with_session_auth_switch_blocked_after_root_401() {
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "token_revoked", "type": "invalid_request_error", "message": "token revoked"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider = provider_with_affinity_and_base_url(&store, affinity, server.uri());
    let strict = || {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new("req_strict_descendant_401").unwrap(),
                ClientApiKeyId::new("key_openai_contract").unwrap(),
            )
            .with_request_location(Some(global_request_location())),
            NonZeroU32::MIN,
            SystemTime::now() + Duration::from_secs(30),
            account_policy().with_account_affinity(gateway_core::account::AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(contract_account_scope()),
            None,
            CancellationToken::new(),
        )
    };

    let mut root = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-desc-401", "turn-1")),
            strict(),
        )
        .await
        .unwrap();
    let err = loop {
        match root.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected root 401"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);

    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    // 严格亲和后代线程（follow_only）不得挂在排队等待直到超时，应立刻返回 session_account_auth_failed
    let child_op = Operation::Generate(generate_with_session_context(
        "session-desc-401",
        Some("child-thread-1"),
        Some(r#"{"subagent_kind":"thread_spawn"}"#),
    ));
    let blocked = timeout(
        Duration::from_millis(500),
        provider.execute(planned_request("openai", child_op), strict()),
    )
    .await
    .expect("strict descendant must fail fast instead of waiting for queue timeout")
    .err()
    .expect("descendant must be rejected with SessionAuthSwitchBlocked");
    assert_eq!(blocked.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert_eq!(
        blocked
            .client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("session_account_auth_failed")
    );
    server.verify().await;
}

#[tokio::test]
async fn session_401_while_oauth_account_refreshing_returns_503_and_wakes_immediate_refresh() {
    use gateway_core::provider_ports::{
        ProviderCredentialState, ProviderCredentialStatePort, ProviderLeasePort, ProviderStoreError,
    };
    use provider_openai::credential::token_client::{RefreshFailure, TokenPair, TokenRefresher};
    use provider_openai::credential::{CodexCredentialRefreshService, CodexCredentialSelector};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct NoopCredentialState;

    impl ProviderCredentialStatePort for NoopCredentialState {
        fn replace(
            &self,
            _: ProviderCredentialState,
        ) -> BoxFuture<'_, Result<(), ProviderStoreError>> {
            Box::pin(async { Ok(()) })
        }

        fn read<'a>(
            &'a self,
            _: &'a ProviderAccountId,
        ) -> BoxFuture<'a, Result<Option<ProviderCredentialState>, ProviderStoreError>> {
            Box::pin(async { Ok(None) })
        }

        fn clear<'a>(
            &'a self,
            _: &'a ProviderAccountId,
        ) -> BoxFuture<'a, Result<bool, ProviderStoreError>> {
            Box::pin(async { Ok(false) })
        }

        fn record_refresh_backoff<'a>(
            &'a self,
            _: &'a ProviderAccountId,
            _: Duration,
        ) -> BoxFuture<'a, Result<u32, ProviderStoreError>> {
            Box::pin(async { Ok(1) })
        }

        fn clear_refresh_backoff<'a>(
            &'a self,
            _: &'a ProviderAccountId,
        ) -> BoxFuture<'a, Result<(), ProviderStoreError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct GatedRefresher {
        started: Arc<Notify>,
        release: Arc<Notify>,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TokenRefresher for GatedRefresher {
        async fn refresh(&self, _refresh_token: &str) -> Result<TokenPair, RefreshFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            self.release.notified().await;
            Ok(TokenPair {
                access_token: Some("at-acct_subagent_a-woken".to_owned()),
                refresh_token: Some("rt-acct_subagent_a-woken".to_owned()),
                id_token: None,
                expires_in: Some(3600),
            })
        }
    }

    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_subagent_a".to_owned(),
            name: "acct_subagent_a".to_owned(),
            secret: secret("at-acct_subagent_a"),
            verified_account: profile("chatgpt-acct_subagent_a"),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "token_revoked", "type": "invalid_request_error", "message": "token revoked"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let completed_sse = format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_woken_ok\",\"status\":\"in_progress\"}}}}\n\n{CAPTURE_COMPLETED_SSE}"
    );
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_a-woken",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(completed_sse),
        )
        .expect(1)
        .mount(&server)
        .await;

    // 模拟 Redis 租约语义：Refresh 租约 Drop 不会同步释放，只有显式 release().await 才会释放
    struct ExplicitReleaseRefreshLeasePort {
        inner: TestLeaseCoordinator,
        refresh_locks: Arc<Mutex<BTreeSet<ProviderAccountId>>>,
        explicit_refresh_releases: Arc<AtomicUsize>,
    }

    struct ExplicitReleaseGuard {
        account_id: ProviderAccountId,
        refresh_locks: Arc<Mutex<BTreeSet<ProviderAccountId>>>,
        explicit_refresh_releases: Arc<AtomicUsize>,
    }

    impl gateway_core::provider_ports::ProviderLeaseGuard for ExplicitReleaseGuard {
        fn release(
            self: Box<Self>,
        ) -> futures::future::BoxFuture<
            'static,
            Result<(), gateway_core::provider_ports::ProviderStoreError>,
        > {
            Box::pin(async move {
                self.refresh_locks.lock().unwrap().remove(&self.account_id);
                self.explicit_refresh_releases
                    .fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    impl ProviderLeasePort for ExplicitReleaseRefreshLeasePort {
        fn load_state<'a>(
            &'a self,
            client_api_key_id: &'a ClientApiKeyId,
            provider_kind: &'a ProviderKind,
            accounts: &'a [ProviderAccountId],
            pool: gateway_core::provider_ports::ProviderConcurrencyPool,
        ) -> futures::future::BoxFuture<
            'a,
            Result<
                gateway_core::provider_ports::ProviderSchedulingState,
                gateway_core::provider_ports::ProviderStoreError,
            >,
        > {
            self.inner
                .load_state(client_api_key_id, provider_kind, accounts, pool)
        }

        fn try_acquire(
            &self,
            request: gateway_core::provider_ports::ProviderLeaseRequest,
        ) -> futures::future::BoxFuture<
            '_,
            Result<
                gateway_core::provider_ports::ProviderLeaseAcquisition,
                gateway_core::provider_ports::ProviderStoreError,
            >,
        > {
            match request {
                gateway_core::provider_ports::ProviderLeaseRequest::Refresh(refresh) => {
                    let account_id = refresh.account_id().clone();
                    let refresh_locks = Arc::clone(&self.refresh_locks);
                    let explicit_refresh_releases = Arc::clone(&self.explicit_refresh_releases);
                    Box::pin(async move {
                        if !refresh_locks.lock().unwrap().insert(account_id.clone()) {
                            return Ok(
                                gateway_core::provider_ports::ProviderLeaseAcquisition::Busy {
                                    retry_after: None,
                                },
                            );
                        }
                        Ok(
                            gateway_core::provider_ports::ProviderLeaseAcquisition::Acquired(
                                Box::new(ExplicitReleaseGuard {
                                    account_id,
                                    refresh_locks,
                                    explicit_refresh_releases,
                                }),
                            ),
                        )
                    })
                }
                other => self.inner.try_acquire(other),
            }
        }
    }

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let refresher = Arc::new(GatedRefresher {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
        calls: AtomicUsize::new(0),
    });
    let explicit_refresh_releases = Arc::new(AtomicUsize::new(0));
    let leases: Arc<dyn ProviderLeasePort> = Arc::new(ExplicitReleaseRefreshLeasePort {
        inner: TestLeaseCoordinator::default(),
        refresh_locks: Arc::new(Mutex::new(BTreeSet::new())),
        explicit_refresh_releases: Arc::clone(&explicit_refresh_releases),
    });
    let refresh_service = Arc::new(CodexCredentialRefreshService::new(
        store.repository(),
        Arc::clone(&refresher) as Arc<dyn TokenRefresher>,
        Arc::clone(&leases),
        Arc::new(NoopCredentialState),
        crate::support::runtime_policy(),
        Arc::new(crate::RecordingDiagnostics::default()),
    ));
    let affinity = Arc::new(MemorySessionAffinity::default());
    let profile = wire_profile();
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("HTTP client");
    let cooldowns = Arc::new(MemoryCooldownPort::new());
    let catalog = Arc::new(CodexCredentialCatalogService::new(
        store.repository(),
        profile.clone(),
        http.clone(),
        server.uri(),
        catalog_cache(),
        crate::support::runtime_policy(),
    ));
    let quota = Arc::new(CodexCredentialQuotaService::new(
        store.repository(),
        profile.clone(),
        http.clone(),
        server.uri(),
        cooldowns.clone(),
        crate::support::runtime_policy(),
        Default::default(),
    ));
    let feedback = Arc::new(AccountFeedbackStats::default());
    let selector = Arc::new(
        CodexCredentialSelector::new(
            ProviderKind::new("openai").unwrap(),
            store.repository(),
            leases,
            affinity,
            Arc::new(MemorySessionExclusions::default()),
            Arc::clone(&quota),
            Arc::clone(&catalog),
            cooldowns,
            Arc::clone(&feedback),
            CodexCookiePolicy::official().unwrap(),
            store.clone(),
        )
        .with_oauth_refresh(refresh_service),
    );
    let provider = Arc::new(
        CodexProvider::new(
            selector,
            catalog,
            quota,
            feedback,
            http,
            profile,
            server.uri(),
            Arc::new(CodexWebSocketPool::default()),
            0,
        )
        .unwrap(),
    );

    // 1. 账号 A 触发 401 -> 立刻到期 AT 并唤醒后台单账号 OAuth 刷新，不透传原始 401
    let mut s1 = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-refreshing-401", "turn-1")),
            context("req_401_wake", CancellationToken::new()),
        )
        .await
        .unwrap();
    let err = loop {
        match s1.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected 401"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);
    assert!(err.retry_is_prohibited());
    assert!(err.client_visible_upstream_response().is_none());
    assert_eq!(
        err.client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("upstream_account_auth_failed")
    );
    let gateway_err = gateway_core::error::GatewayError::from_provider(&err);
    assert_eq!(
        gateway_err.kind(),
        gateway_core::error::GatewayErrorKind::UpstreamUnavailable
    );
    assert_eq!(
        gateway_err.client_error_code(),
        Some("upstream_account_auth_failed")
    );

    // 后台刷新已被 401 立刻唤醒（且必然先显式 release 掉了到期写入阶段的 Refresh 租约，否则 Redis 异步 Drop 语义下会自竞争失败）
    timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("401 must immediately wake up OAuth refresh");
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    assert!(
        explicit_refresh_releases.load(Ordering::SeqCst) >= 1,
        "401 handler must explicitly release refresh lease before waking background refresh"
    );

    // 2. 刷新尚未完成期间，同会话请求与严格亲和后代线程均应快速返回可重试 503 session_account_auth_refreshing + Retry-After: 2
    let refreshing = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-refreshing-401", "turn-2")),
            context("req_401_while_refreshing", CancellationToken::new()),
        )
        .await
        .err()
        .expect("refreshing session must not switch to account B");
    assert_eq!(
        refreshing.kind(),
        ProviderErrorKind::AccountCapacityUnavailable
    );
    assert!(refreshing.retry_is_prohibited());
    assert_eq!(refreshing.retry_after(), Some(Duration::from_secs(2)));
    assert_eq!(
        refreshing
            .client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("session_account_auth_refreshing")
    );
    assert!(
        refreshing
            .client_visible_upstream_error()
            .is_some_and(|detail| detail.message().contains("正在自动刷新鉴权凭证")),
        "503 refreshing message should be clear Chinese"
    );
    let refreshing_gateway = gateway_core::error::GatewayError::from_provider(&refreshing);
    assert_eq!(
        refreshing_gateway.kind(),
        gateway_core::error::GatewayErrorKind::AccountCapacityUnavailable
    );
    assert_eq!(
        refreshing_gateway.retry_after(),
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        refreshing_gateway.client_error_code(),
        Some("session_account_auth_refreshing")
    );
    let strict_child_op = Operation::Generate(generate_with_session_context(
        "session-refreshing-401",
        Some("child-thread-refreshing"),
        Some(r#"{"subagent_kind":"thread_spawn"}"#),
    ));
    let strict_ctx = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_strict_child_refreshing").unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        )
        .with_request_location(Some(global_request_location())),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(30),
        account_policy().with_account_affinity(gateway_core::account::AccountAffinity::Strict),
        AccountAttemptContext::new(BTreeSet::new(), None, None)
            .with_account_scope(contract_account_scope()),
        None,
        CancellationToken::new(),
    );
    let child_refreshing = timeout(
        Duration::from_millis(500),
        provider
            .clone()
            .execute(planned_request("openai", strict_child_op), strict_ctx),
    )
    .await
    .expect("strict descendant must fail fast during OAuth refresh instead of waiting 30s")
    .err()
    .expect("descendant must receive session_account_auth_refreshing");
    assert_eq!(
        child_refreshing.kind(),
        ProviderErrorKind::AccountCapacityUnavailable
    );
    assert_eq!(
        child_refreshing
            .client_visible_upstream_error()
            .and_then(|detail| detail.code()),
        Some("session_account_auth_refreshing")
    );
    assert_eq!(child_refreshing.retry_after(), Some(Duration::from_secs(2)));

    // 3. 放行后台刷新后，账号 A 自动获得新 AT，同会话直接回到账号 A 成功恢复
    release.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if store
            .account("acct_subagent_a")
            .unwrap()
            .access_token_expires_at()
            .is_some_and(|exp| exp > SystemTime::now())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "immediate OAuth refresh did not persist refreshed access token in time"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut recovered = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-refreshing-401", "turn-3")),
            context("req_401_after_wake_refresh", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        recovered.metadata().provider_account_id().as_str(),
        "acct_subagent_a"
    );
    while let Some(event) = recovered.next().await {
        event.unwrap();
    }
    server.verify().await;
}

#[tokio::test]
async fn openai_401_with_set_cookie_and_transient_lease_busy_wakes_immediate_refresh() {
    use gateway_core::provider_ports::{
        ProviderCredentialState, ProviderCredentialStatePort, ProviderLeasePort, ProviderStoreError,
    };
    use provider_openai::credential::token_client::{RefreshFailure, TokenPair, TokenRefresher};
    use provider_openai::credential::{CodexCredentialRefreshService, CodexCredentialSelector};
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::Notify;
    use tokio::time::timeout;

    struct NoopCredentialState;

    impl ProviderCredentialStatePort for NoopCredentialState {
        fn replace(
            &self,
            _: ProviderCredentialState,
        ) -> BoxFuture<'_, Result<(), ProviderStoreError>> {
            Box::pin(async { Ok(()) })
        }

        fn read<'a>(
            &'a self,
            _: &'a ProviderAccountId,
        ) -> BoxFuture<'a, Result<Option<ProviderCredentialState>, ProviderStoreError>> {
            Box::pin(async { Ok(None) })
        }

        fn clear<'a>(
            &'a self,
            _: &'a ProviderAccountId,
        ) -> BoxFuture<'a, Result<bool, ProviderStoreError>> {
            Box::pin(async { Ok(false) })
        }

        fn record_refresh_backoff<'a>(
            &'a self,
            _: &'a ProviderAccountId,
            _: Duration,
        ) -> BoxFuture<'a, Result<u32, ProviderStoreError>> {
            Box::pin(async { Ok(1) })
        }

        fn clear_refresh_backoff<'a>(
            &'a self,
            _: &'a ProviderAccountId,
        ) -> BoxFuture<'a, Result<(), ProviderStoreError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct ImmediateRefresher {
        started: Arc<Notify>,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TokenRefresher for ImmediateRefresher {
        async fn refresh(&self, _refresh_token: &str) -> Result<TokenPair, RefreshFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            Ok(TokenPair {
                access_token: Some("at-acct_subagent_a-refreshed".to_owned()),
                refresh_token: Some("rt-acct_subagent_a-refreshed".to_owned()),
                id_token: None,
                expires_in: Some(3600),
            })
        }
    }

    // 模拟 Redis 租约语义（仅显式 release().await 才释放），并在即时刷新首次争锁时注入一次瞬态 Busy
    struct TransientBusyRefreshLeasePort {
        inner: TestLeaseCoordinator,
        refresh_locks: Arc<Mutex<BTreeSet<ProviderAccountId>>>,
        explicit_refresh_releases: Arc<AtomicUsize>,
        remaining_injected_busy: Arc<AtomicUsize>,
        acquire_attempts: Arc<AtomicUsize>,
    }

    struct ExplicitReleaseGuard {
        account_id: ProviderAccountId,
        refresh_locks: Arc<Mutex<BTreeSet<ProviderAccountId>>>,
        explicit_refresh_releases: Arc<AtomicUsize>,
    }

    impl gateway_core::provider_ports::ProviderLeaseGuard for ExplicitReleaseGuard {
        fn release(
            self: Box<Self>,
        ) -> futures::future::BoxFuture<
            'static,
            Result<(), gateway_core::provider_ports::ProviderStoreError>,
        > {
            Box::pin(async move {
                self.refresh_locks.lock().unwrap().remove(&self.account_id);
                self.explicit_refresh_releases
                    .fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    impl ProviderLeasePort for TransientBusyRefreshLeasePort {
        fn load_state<'a>(
            &'a self,
            client_api_key_id: &'a ClientApiKeyId,
            provider_kind: &'a ProviderKind,
            accounts: &'a [ProviderAccountId],
            pool: gateway_core::provider_ports::ProviderConcurrencyPool,
        ) -> futures::future::BoxFuture<
            'a,
            Result<
                gateway_core::provider_ports::ProviderSchedulingState,
                gateway_core::provider_ports::ProviderStoreError,
            >,
        > {
            self.inner
                .load_state(client_api_key_id, provider_kind, accounts, pool)
        }

        fn try_acquire(
            &self,
            request: gateway_core::provider_ports::ProviderLeaseRequest,
        ) -> futures::future::BoxFuture<
            '_,
            Result<
                gateway_core::provider_ports::ProviderLeaseAcquisition,
                gateway_core::provider_ports::ProviderStoreError,
            >,
        > {
            match request {
                gateway_core::provider_ports::ProviderLeaseRequest::Refresh(refresh) => {
                    let account_id = refresh.account_id().clone();
                    let refresh_locks = Arc::clone(&self.refresh_locks);
                    let explicit_refresh_releases = Arc::clone(&self.explicit_refresh_releases);
                    let remaining_injected_busy = Arc::clone(&self.remaining_injected_busy);
                    let attempt = self.acquire_attempts.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async move {
                        // 第 0 次为 401 到期写入租约；第 1 次为即时刷新首次拿锁，注入一次瞬态 Busy 验证短退避重试
                        if attempt >= 1
                            && remaining_injected_busy
                                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                                    v.checked_sub(1)
                                })
                                .is_ok()
                        {
                            return Ok(
                                gateway_core::provider_ports::ProviderLeaseAcquisition::Busy {
                                    retry_after: None,
                                },
                            );
                        }
                        if !refresh_locks.lock().unwrap().insert(account_id.clone()) {
                            return Ok(
                                gateway_core::provider_ports::ProviderLeaseAcquisition::Busy {
                                    retry_after: None,
                                },
                            );
                        }
                        Ok(
                            gateway_core::provider_ports::ProviderLeaseAcquisition::Acquired(
                                Box::new(ExplicitReleaseGuard {
                                    account_id,
                                    refresh_locks,
                                    explicit_refresh_releases,
                                }),
                            ),
                        )
                    })
                }
                other => self.inner.try_acquire(other),
            }
        }
    }

    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_subagent_a".to_owned(),
            name: "acct_subagent_a".to_owned(),
            secret: secret("at-acct_subagent_a"),
            verified_account: profile("chatgpt-acct_subagent_a"),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_a",
        ))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("set-cookie", "__cf_bm=from_401; Path=/; Secure; HttpOnly")
                .set_body_json(json!({
                    "error": {"code": "token_revoked", "type": "invalid_request_error", "message": "token revoked"}
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let started = Arc::new(Notify::new());
    let refresher = Arc::new(ImmediateRefresher {
        started: Arc::clone(&started),
        calls: AtomicUsize::new(0),
    });
    let refresh_locks = Arc::new(Mutex::new(BTreeSet::new()));
    let explicit_refresh_releases = Arc::new(AtomicUsize::new(0));
    let leases: Arc<dyn ProviderLeasePort> = Arc::new(TransientBusyRefreshLeasePort {
        inner: TestLeaseCoordinator::default(),
        refresh_locks: Arc::clone(&refresh_locks),
        explicit_refresh_releases: Arc::clone(&explicit_refresh_releases),
        remaining_injected_busy: Arc::new(AtomicUsize::new(1)),
        acquire_attempts: Arc::new(AtomicUsize::new(0)),
    });
    let refresh_service = Arc::new(CodexCredentialRefreshService::new(
        store.repository(),
        Arc::clone(&refresher) as Arc<dyn TokenRefresher>,
        Arc::clone(&leases),
        Arc::new(NoopCredentialState),
        crate::support::runtime_policy(),
        Arc::new(crate::RecordingDiagnostics::default()),
    ));
    let affinity = Arc::new(MemorySessionAffinity::default());
    let profile = wire_profile();
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("HTTP client");
    let cooldowns = Arc::new(MemoryCooldownPort::new());
    let catalog = Arc::new(CodexCredentialCatalogService::new(
        store.repository(),
        profile.clone(),
        http.clone(),
        server.uri(),
        catalog_cache(),
        crate::support::runtime_policy(),
    ));
    let quota = Arc::new(CodexCredentialQuotaService::new(
        store.repository(),
        profile.clone(),
        http.clone(),
        server.uri(),
        cooldowns.clone(),
        crate::support::runtime_policy(),
        Default::default(),
    ));
    let feedback = Arc::new(AccountFeedbackStats::default());
    let selector = Arc::new(
        CodexCredentialSelector::new(
            ProviderKind::new("openai").unwrap(),
            store.repository(),
            leases,
            affinity,
            Arc::new(MemorySessionExclusions::default()),
            Arc::clone(&quota),
            Arc::clone(&catalog),
            cooldowns,
            Arc::clone(&feedback),
            CodexCookiePolicy::official().unwrap(),
            store.clone(),
        )
        .with_oauth_refresh(refresh_service),
    );
    let provider = Arc::new(
        CodexProvider::new(
            Arc::clone(&selector),
            catalog,
            quota,
            feedback,
            http,
            profile,
            server.uri(),
            Arc::new(CodexWebSocketPool::default()),
            0,
        )
        .unwrap(),
    );

    // 1. 401 带 Set-Cookie 时不得抢锁持久化 401 Cookie，且即时刷新遇瞬态 LeaseUnavailable 应短退避重试并立刻完成
    let mut s1 = provider
        .execute(
            planned_request("openai", turn_request("session-cookie-401", "turn-1")),
            context("req_cookie_401_wake", CancellationToken::new()),
        )
        .await
        .unwrap();
    let err = loop {
        match s1.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected 401"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);

    timeout(Duration::from_secs(2), started.notified())
        .await
        .expect(
            "immediate OAuth refresh must retry past transient LeaseUnavailable and wake promptly",
        );
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if store
            .account("acct_subagent_a")
            .unwrap()
            .access_token_expires_at()
            .is_some_and(|exp| exp > SystemTime::now())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "refreshed access token was not persisted in time"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. 验证普通非 401 响应的 capture_response_cookies 也会显式 release Refresh 租约，不留异步 Drop 竞态
    refresh_locks.lock().unwrap().clear();
    let releases_before = explicit_refresh_releases.load(Ordering::SeqCst);
    let refreshed_account = store.account("acct_subagent_a").unwrap();
    let cookie_outcome = selector
        .capture_response_cookies(
            &refreshed_account,
            &url::Url::parse("https://chatgpt.com/backend-api/codex/responses").unwrap(),
            &["__cf_bm=fresh_cookie; Path=/; Secure; HttpOnly".to_owned()],
        )
        .await
        .expect("capture cookies");
    assert!(cookie_outcome.credential_revision.is_some());
    assert!(
        explicit_refresh_releases.load(Ordering::SeqCst) > releases_before,
        "capture_response_cookies must explicitly release refresh lease before returning"
    );
    assert!(
        refresh_locks.lock().unwrap().is_empty(),
        "refresh lock must already be released when capture_response_cookies returns"
    );
    server.verify().await;
}

#[tokio::test]
async fn non_high_risk_401_releases_lock_and_escalates_if_session_ended() {
    use gateway_core::account::{AccountErrorReason, AccountStateChange, CredentialState};

    // 1. 非高危 401（token_expired，非吊销/封禁）在原账号不可用且未在刷新后，允许隔离 ID 切到健康号
    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    store.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "token_expired", "type": "invalid_request_error", "message": "Provided authentication token is expired."}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let completed_sse = format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_non_high_risk_ok\",\"status\":\"in_progress\"}}}}\n\n{CAPTURE_COMPLETED_SSE}"
    );
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_b",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(completed_sse),
        )
        .expect(1)
        .mount(&server)
        .await;
    let provider = provider_with_affinity_and_base_url(
        &store,
        Arc::new(MemorySessionAffinity::default()),
        server.uri(),
    );

    // 单次请求内仍不切号重试，直接返回 502 投影错误
    let mut s1 = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-benign-401", "turn-1")),
            context("req_benign_401_first", CancellationToken::new()),
        )
        .await
        .unwrap();
    let err = loop {
        match s1.next().await {
            Some(Err(error)) => break error,
            Some(Ok(_)) => {}
            None => panic!("expected 401"),
        }
    };
    assert_eq!(err.kind(), ProviderErrorKind::Unauthorized);
    assert!(err.retry_is_prohibited());

    // 原账号已不可用且非高危、未在刷新 -> 后续请求允许切到账号 B，且出站 session-id 已按账号隔离
    store
        .set_enabled(&ProviderAccountId::new("acct_subagent_a").unwrap(), false)
        .await
        .unwrap();
    let mut switched = provider
        .clone()
        .execute(
            planned_request("openai", turn_request("session-benign-401", "turn-2")),
            context("req_benign_401_switched", CancellationToken::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        switched.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = switched.next().await {
        event.unwrap();
    }
    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 2);
    assert_ne!(
        received[0].headers.get("session-id"),
        received[1].headers.get("session-id"),
        "switching accounts after non-high-risk 401 must isolate outbound session-id"
    );

    // 2. 非高危 401 后若原账号升级为会话强制终止（如 refresh_token_invalidated），仍须阻断切换最长 1 小时
    let store2 = Arc::new(MemoryAccountStore::default());
    create_account(&store2, "acct_subagent_a").await;
    create_account(&store2, "acct_subagent_b").await;
    store2.set_scheduling("acct_subagent_a", None, AccountWeight::new(100).unwrap());
    store2.set_scheduling("acct_subagent_b", None, AccountWeight::new(90).unwrap());
    let server2 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "chatgpt-account-id",
            "chatgpt-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "token_expired", "type": "invalid_request_error", "message": "Provided authentication token is expired."}
        })))
        .expect(1)
        .mount(&server2)
        .await;
    let provider2 = provider_with_affinity_and_base_url(
        &store2,
        Arc::new(MemorySessionAffinity::default()),
        server2.uri(),
    );
    let mut s_esc = provider2
        .clone()
        .execute(
            planned_request("openai", turn_request("session-escalated-401", "turn-1")),
            context("req_escalated_401_first", CancellationToken::new()),
        )
        .await
        .unwrap();
    loop {
        match s_esc.next().await {
            Some(Err(error)) => {
                assert_eq!(error.kind(), ProviderErrorKind::Unauthorized);
                break;
            }
            Some(Ok(_)) => {}
            None => panic!("expected 401"),
        }
    }
    let acct_a = store2.account("acct_subagent_a").unwrap();
    store2
        .apply_state_change(AccountStateChange {
            account_id: acct_a.id().clone(),
            expected_revision: acct_a.revision(),
            credential_state: CredentialState::Expired,
            observed_at: SystemTime::now(),
            error_reason: Some(AccountErrorReason::CredentialExpired),
            message: Some("Your session has ended. Please log in again.".to_owned()),
        })
        .await
        .unwrap();
    let blocked = provider2
        .execute(
            planned_request("openai", turn_request("session-escalated-401", "turn-2")),
            context("req_escalated_401_blocked", CancellationToken::new()),
        )
        .await
        .err()
        .expect("refresh_token_invalidated escalation must block session switching");
    assert_eq!(blocked.kind(), ProviderErrorKind::SessionPolicyRestricted);
    let detail = blocked.client_visible_upstream_error().unwrap();
    assert_eq!(detail.code(), Some("session_account_auth_failed"));
    assert!(
        detail.message().contains("最长 1 小时"),
        "blocked message should state 1-hour bound in Chinese"
    );
    server.verify().await;
    server2.verify().await;
}
