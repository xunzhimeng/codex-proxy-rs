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
    // 严格模式下并发根线程与 thread_spawn 子线程不得相互折叠；
    // 校验两种首占顺序下的精确 root / child 绑定
    let root_acct = first.metadata().provider_account_id().clone();
    let child_acct = second.metadata().provider_account_id().clone();
    assert_eq!(
        BTreeSet::from([root_acct.as_str(), child_acct.as_str()]),
        BTreeSet::from(["acct_subagent_a", "acct_subagent_b"])
    );
    let provider_kind = ProviderKind::new("openai").unwrap();
    let root_key = test_root_affinity_key("req_root", "key_openai_contract");
    let child_key = test_child_affinity_key("req_root", "req_child", "key_openai_contract");
    let bound_root = affinity
        .load(&provider_kind, &root_key)
        .await
        .unwrap()
        .expect("root binding must exist");
    let bound_child = affinity.load(&provider_kind, &child_key).await.unwrap();
    if bound_root == root_acct {
        // 根线程先首占：子线程必须建立独立 child_key -> child_acct
        assert_eq!(bound_child.as_ref(), Some(&child_acct));
        assert_eq!(affinity.binding_count(), 2);
    } else {
        // 子线程先首占：根线程纯临时溢出不建立 child_key、不改写 root 绑定
        assert_eq!(bound_root, child_acct);
        assert_eq!(bound_child, None);
        assert_eq!(affinity.binding_count(), 1);
    }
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
async fn strict_child_waits_for_quota_recovery_or_parent_migration() {
    use gateway_core::concurrency::ConcurrencyQueuePolicy;
    let store = Arc::new(MemoryAccountStore::default());
    let primary = "acct_subagent_a";
    let spare = "acct_subagent_b";
    create_account(&store, primary).await;
    store.set_quota_settings(
        primary,
        serde_json::from_value(json!({"codex:18000s": {"limitPercent": 95}})).unwrap(),
    );
    let server = MockServer::start().await;
    let leases = Arc::new(TestLeaseCoordinator::default());
    let (provider, quota) = provider_and_quota_with_affinity_and_base_url_and_leases(
        &store,
        Arc::new(MemorySessionAffinity::default()),
        server.uri(),
        leases.clone(),
        0,
    );
    let observe_usage = async |used: u8| {
        let headers = [
            ("x-codex-primary-used-percent".to_owned(), used.to_string()),
            (
                "x-codex-primary-window-minutes".to_owned(),
                "300".to_owned(),
            ),
        ];
        quota
            .synchronize_passive_rate_limits(
                &store.account(primary).unwrap(),
                &crate::support::quota_header_observations(&headers, SystemTime::now()),
            )
            .await
            .unwrap();
        assert_eq!(store.account(primary).unwrap().quota_paused(), used >= 95);
    };
    let root = |id| {
        provider.clone().execute(
            planned_request("openai", turn_request("root", id)),
            context(id, CancellationToken::new()),
        )
    };
    let child = async |id: &str, timeout| {
        provider
            .clone()
            .execute(
                planned_request(
                    "openai",
                    Operation::Generate(generate_with_session_context("root", Some("child"), None)),
                ),
                context_with_affinity_policy(
                    id,
                    contract_account_scope(),
                    account_policy().with_queue(ConcurrencyQueuePolicy {
                        max_waiting: 1,
                        timeout,
                    }),
                ),
            )
            .await
            .map(|stream| stream.metadata().provider_account_id().clone())
    };
    drop(root("req_seed").await.unwrap());
    create_account(&store, spare).await;
    observe_usage(96).await;
    let error = child("req_timeout", Duration::from_millis(120))
        .await
        .expect_err("the child cannot migrate to the idle account");
    assert_eq!(error.kind(), ProviderErrorKind::ConcurrencyQueueTimeout);
    assert_eq!(error.send_state(), UpstreamSendState::NotSent);
    assert!(error.retry_is_prohibited());
    assert!(
        gateway_core::error::GatewayError::from_provider(&error)
            .client_message()
            .contains("quota")
    );
    assert_eq!(leases.requests.lock().unwrap().len(), 1);

    let mut waiting = std::pin::pin!(child("req_resume", Duration::from_secs(3)));
    assert!(futures::FutureExt::now_or_never(waiting.as_mut()).is_none());
    let full = child("req_full", Duration::from_secs(1)).await.unwrap_err();
    assert_eq!(full.kind(), ProviderErrorKind::ConcurrencyQueueFull);
    observe_usage(10).await;
    assert_eq!(waiting.await.unwrap().as_str(), primary);

    observe_usage(96).await;
    let mut waiting = std::pin::pin!(child("req_follow", Duration::from_secs(3)));
    assert!(futures::FutureExt::now_or_never(waiting.as_mut()).is_none());
    let migrated = root("req_migrate").await.unwrap();
    assert_eq!(migrated.metadata().provider_account_id().as_str(), spare);
    assert_eq!(waiting.await.unwrap().as_str(), spare);
    assert!(server.received_requests().await.unwrap().is_empty());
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
    // 无同权替代账号时，严格后代线程仍须等待父会话账号且不得改写根绑定
    store.set_scheduling("acct_subagent_b", None, AccountWeight::new(50).unwrap());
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
    let root_key = test_root_affinity_key("root", "key_openai_contract");
    assert_eq!(
        affinity
            .load(&ProviderKind::new("openai").unwrap(), &root_key)
            .await
            .unwrap()
            .as_ref()
            .map(ProviderAccountId::as_str),
        Some("acct_subagent_a")
    );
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
        if choice == "delegate" && mode == AccountAffinity::Strict {
            // 无同权替代账号时，严格模式委托内置调度仍须等待主账号
            store.set_scheduling("acct_subagent_b", None, AccountWeight::new(50).unwrap());
        }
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
    // 永久不可用触发真实根迁移 A -> B（临时租约 Busy 按 P0-2 语义保留根绑定 A）
    let primary = ProviderAccountId::new("acct_subagent_a").unwrap();
    store.set_enabled(&primary, false).await.unwrap();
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
    store.set_enabled(&primary, true).await.unwrap();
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
    affinity_attempt(request_id, scope, policy, None)
}

pub(super) fn affinity_attempt(
    request_id: &str,
    scope: Arc<FrozenAccountScope>,
    policy: gateway_core::account::AccountSelectionPolicy,
    required: Option<ProviderAccountId>,
) -> AttemptContext {
    AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new(request_id).unwrap(),
            ClientApiKeyId::new("key_openai_contract").unwrap(),
        ),
        NonZeroU32::MIN,
        SystemTime::now() + Duration::from_secs(5),
        policy,
        AccountAttemptContext::new(BTreeSet::new(), required, None).with_account_scope(scope),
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
async fn preferred_session_migrates_when_the_primary_leaves_the_last_authorized_group() {
    use gateway_core::account::AccountAffinity;
    use gateway_core::routing::{AccountGroupId, RoutingGroupSnapshot};

    let store = Arc::new(MemoryAccountStore::default());
    let primary = ProviderAccountId::new("acct_subagent_a").unwrap();
    let fallback = ProviderAccountId::new("acct_subagent_b").unwrap();
    create_account(&store, primary.as_str()).await;
    let provider = provider_with_affinity(&store, Arc::default());
    let openai = ProviderKind::new("openai").unwrap();
    let first = AccountGroupId::new("grp_11111111111111111111111111111111").unwrap();
    let shared = AccountGroupId::new("grp_22222222222222222222222222222222").unwrap();
    let other = AccountGroupId::new("grp_33333333333333333333333333333333").unwrap();
    let key = ClientRoutingScope::restricted(
        vec![
            RoutingGroupSnapshot::new(first.clone(), "First".into()),
            RoutingGroupSnapshot::new(shared.clone(), "Shared".into()),
        ],
        [first.clone(), shared.clone()].into(),
        [openai.clone()].into(),
    )
    .unwrap();
    let scope = |group: &AccountGroupId| {
        FrozenAccountScope::new(
            Arc::new(RuntimeAccountDirectory::new(BTreeMap::from([
                (
                    primary.clone(),
                    RuntimeAccount::new(openai.clone(), [group.clone()].into()),
                ),
                (
                    fallback.clone(),
                    RuntimeAccount::new(openai.clone(), [first.clone()].into()),
                ),
            ]))),
            key.clone(),
        )
    };
    let policy = account_policy().with_account_affinity(AccountAffinity::Preferred);
    let select = async |scope, policy| {
        provider
            .clone()
            .execute(
                planned_request("openai", turn_request("root", "group-change")),
                context_with_affinity_policy("req_group_change", Arc::new(scope), policy),
            )
            .await
            .unwrap()
            .metadata()
            .provider_account_id()
            .clone()
    };
    assert_eq!(select(scope(&first), policy).await, primary);
    create_account(&store, fallback.as_str()).await;

    // 另一个启用组仍授权主账号，本次请求排除它只应临时分流
    assert_eq!(
        select(scope(&shared).excluding_account(primary.clone()), policy).await,
        fallback
    );
    assert_eq!(select(scope(&shared), policy).await, primary);

    assert_eq!(select(scope(&other), policy).await, fallback);
    assert_eq!(select(scope(&first), policy).await, fallback);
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
    // 3 个账号切号全部放行；每次切号都将 session-id 与 prompt_cache_key 重映射到目标账号隔离域，
    // 三跳的 session-id 与 prompt_cache_key 各自独立且互不相同
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    let session_ids: BTreeSet<_> = requests
        .iter()
        .map(|req| req.headers["session-id"].to_str().unwrap().to_owned())
        .collect();
    assert_eq!(session_ids.len(), 3);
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

#[tokio::test]
async fn non_continuation_concurrent_same_aff_hash_overflows_and_strips_tier_header() {
    use base64::Engine as _;
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = Arc::new(gateway_core::routing::FrozenAccountScope::new(
        Arc::new(gateway_core::routing::RuntimeAccountDirectory::new(
            ["acct_subagent_a", "acct_subagent_b"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        gateway_core::routing::RuntimeAccount::new(
                            ProviderKind::new("openai").unwrap(),
                            BTreeSet::new(),
                        ),
                    )
                })
                .collect(),
        )),
        gateway_core::routing::ClientRoutingScope::all_accounts(),
    ));
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    // wiremock 按先挂载优先匹配（FIFO）：首个响应回传 x-codex-turn-state 以写入真实归属缓存
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-verified-root")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_overflow_seed\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_overflow_seed\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_overflow_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_overflow_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(5)
        .mount(&server)
        .await;
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );

    let make_req = |session: &str, thread: &str, subagent: bool, tier: Option<&str>| {
        let mut meta = json!({"session_id": session, "thread_id": thread});
        if subagent {
            meta["subagent_kind"] = json!("thread_spawn");
        }
        let mut ctx = Map::from_iter([("use_websocket".into(), json!(false))]);
        if let Some(tier) = tier {
            let encoded = base64::engine::general_purpose::STANDARD.encode(tier.as_bytes());
            ctx.insert(
                "opaque_request_headers".into(),
                json!([["x-jx-client-tier", encoded]]),
            );
        }
        let body = json!({
            "model": "gpt-5.4",
            "input": "hello",
            "client_metadata": {
                "x-codex-turn-metadata": meta.to_string(),
            }
        });
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                    .unwrap()
                    .with_context(ctx),
            )),
        )
    };

    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. 首个请求将 session-collapse 绑定至 acct_subagent_a
    let mut first = provider
        .clone()
        .execute(
            make_req("session-collapse", "session-collapse", false, Some("auto")),
            strict_ctx("req_collapse_1"),
        )
        .await
        .unwrap();
    let first_acct = first.metadata().provider_account_id().clone();
    while let Some(event) = first.next().await {
        event.expect("first stream event");
    }
    let other_acct = if first_acct.as_str() == "acct_subagent_a" {
        "acct_subagent_b"
    } else {
        "acct_subagent_a"
    };

    // 2. 模拟原账号已有 in_flight=1；非续写 thread_spawn 并发撞号必须溢出至另一账号且不覆盖原绑定
    leases.signals.lock().unwrap().insert(
        first_acct.clone(),
        gateway_core::account::AccountRuntimeSignals {
            in_flight: 1,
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
    let mut second = provider
        .clone()
        .execute(
            make_req("session-collapse", "child-thread-2", true, Some("auto")),
            strict_ctx("req_collapse_2"),
        )
        .await
        .unwrap();
    let second_acct = second.metadata().provider_account_id().clone();
    while let Some(event) = second.next().await {
        event.expect("second stream event");
    }
    assert_eq!(second_acct.as_str(), other_acct);

    // 3. 顺序请求（in_flight=0）仍严格命中原绑定账号（验证未破坏原绑定）
    leases.signals.lock().unwrap().clear();
    let mut third = provider
        .clone()
        .execute(
            make_req("session-collapse", "session-collapse", false, Some("auto")),
            strict_ctx("req_collapse_3"),
        )
        .await
        .unwrap();
    let third_acct = third.metadata().provider_account_id().clone();
    while let Some(event) = third.next().await {
        event.expect("third stream event");
    }
    assert_eq!(third_acct, first_acct);

    // 4a. 已验签归属 first_acct 的真实 turn_state（响应头已记录）即使 in_flight=1 仍严格亲和
    leases.signals.lock().unwrap().insert(
        first_acct.clone(),
        gateway_core::account::AccountRuntimeSignals {
            in_flight: 1,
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
    let cont_body = json!({
        "model": "gpt-5.4",
        "input": "continue",
        "client_metadata": {
            "x-codex-turn-metadata": json!({"session_id": "session-collapse", "thread_id": "child-thread-3", "subagent_kind": "thread_spawn"}).to_string(),
        }
    });
    let mut fourth = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                Operation::Generate(GenerateRequest::from_protocol_payload(
                    ProtocolPayload::json_object("openai", cont_body.as_object().unwrap().clone())
                        .unwrap()
                        .with_context(Map::from_iter([
                            ("use_websocket".into(), json!(false)),
                            ("turn_state".into(), json!("ts-verified-root")),
                        ])),
                )),
            ),
            strict_ctx("req_collapse_4a"),
        )
        .await
        .unwrap();
    let fourth_acct = fourth.metadata().provider_account_id().clone();
    while let Some(event) = fourth.next().await {
        event.expect("fourth stream event");
    }
    assert_eq!(fourth_acct, first_acct);

    // 4b. 未验签 turn_state（执行层会剥离）不阻断非续写溢出 -> 溢出至 other_acct
    let unverified_body = json!({
        "model": "gpt-5.4",
        "input": "unverified",
        "client_metadata": {
            "x-codex-turn-metadata": json!({"session_id": "session-collapse", "thread_id": "child-thread-4", "subagent_kind": "thread_spawn"}).to_string(),
        }
    });
    let mut unverified = provider
        .clone()
        .execute(
            planned_request(
                "openai",
                Operation::Generate(GenerateRequest::from_protocol_payload(
                    ProtocolPayload::json_object(
                        "openai",
                        unverified_body.as_object().unwrap().clone(),
                    )
                    .unwrap()
                    .with_context(Map::from_iter([
                        ("use_websocket".into(), json!(false)),
                        ("turn_state".into(), json!("ts-unverified-bogus")),
                    ])),
                )),
            ),
            strict_ctx("req_collapse_4b"),
        )
        .await
        .unwrap();
    let unverified_acct = unverified.metadata().provider_account_id().clone();
    while let Some(event) = unverified.next().await {
        event.expect("unverified stream event");
    }
    assert_eq!(unverified_acct.as_str(), other_acct);

    // 4c. 位于 x-codex-turn-metadata 内的已验签 turn_state 同样严格保持亲和
    let meta_ts_body = json!({
        "model": "gpt-5.4",
        "input": "continue-meta",
        "client_metadata": {
            "x-codex-turn-metadata": json!({
                "session_id": "session-collapse",
                "thread_id": "child-thread-5",
                "subagent_kind": "thread_spawn",
                "x-codex-turn-state": "ts-verified-root"
            }).to_string(),
        }
    });
    let mut meta_ts = provider
        .execute(
            planned_request(
                "openai",
                Operation::Generate(GenerateRequest::from_protocol_payload(
                    ProtocolPayload::json_object(
                        "openai",
                        meta_ts_body.as_object().unwrap().clone(),
                    )
                    .unwrap()
                    .with_context(Map::from_iter([("use_websocket".into(), json!(false))])),
                )),
            ),
            strict_ctx("req_collapse_4c"),
        )
        .await
        .unwrap();
    let meta_ts_acct = meta_ts.metadata().provider_account_id().clone();
    while let Some(event) = meta_ts.next().await {
        event.expect("meta turn state stream event");
    }
    assert_eq!(meta_ts_acct, first_acct);

    // 5. 内部协作头 x-jx-client-tier 绝不透传至上游 OpenAI
    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 6);
    for req in &received {
        assert!(
            req.headers.get("x-jx-client-tier").is_none(),
            "internal x-jx-client-tier header must never leak upstream"
        );
    }
}

#[tokio::test]
async fn auto_tier_bursting_same_aff_hash_overflows_while_interactive_stays_affine() {
    use base64::Engine as _;
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = Arc::new(gateway_core::routing::FrozenAccountScope::new(
        Arc::new(gateway_core::routing::RuntimeAccountDirectory::new(
            ["acct_subagent_a", "acct_subagent_b"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        gateway_core::routing::RuntimeAccount::new(
                            ProviderKind::new("openai").unwrap(),
                            BTreeSet::new(),
                        ),
                    )
                })
                .collect(),
        )),
        gateway_core::routing::ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tier_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tier_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(13)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let make_req = |tiers: &[&str]| {
        let headers: Vec<Value> = tiers
            .iter()
            .map(|tier| {
                json!([
                    "x-jx-client-tier",
                    base64::engine::general_purpose::STANDARD.encode(tier.as_bytes())
                ])
            })
            .collect();
        let body = json!({
            "model": "gpt-5.4",
            "input": "hello",
            "client_metadata": {
                "x-codex-turn-metadata": json!({"session_id": "session-tier", "thread_id": "session-tier"}).to_string(),
            }
        });
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                    .unwrap()
                    .with_context(Map::from_iter([
                        ("use_websocket".into(), json!(false)),
                        ("opaque_request_headers".into(), Value::Array(headers)),
                    ])),
            )),
        )
    };
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. 连续发送 10 次 interactive 请求（in_flight 均为 0），积累 recent_requests=10
    let mut primary = None;
    for i in 0..10 {
        let mut s = provider
            .clone()
            .execute(
                make_req(&["interactive"]),
                strict_ctx(&format!("req_tier_warm_{i}")),
            )
            .await
            .unwrap();
        let acct = s.metadata().provider_account_id().clone();
        while let Some(event) = s.next().await {
            event.expect("warmup stream event");
        }
        match &primary {
            None => primary = Some(acct),
            Some(expected) => assert_eq!(&acct, expected, "i={i}"),
        }
    }
    let primary = primary.unwrap();
    let other = if primary.as_str() == "acct_subagent_a" {
        "acct_subagent_b"
    } else {
        "acct_subagent_a"
    };

    // 2. 第 11 次仍为 interactive（in_flight=0, recent_requests=10）-> 保持原绑定账号亲和
    let mut interactive = provider
        .clone()
        .execute(
            make_req(&["interactive"]),
            strict_ctx("req_tier_interactive_11"),
        )
        .await
        .unwrap();
    let interactive_acct = interactive.metadata().provider_account_id().clone();
    while let Some(event) = interactive.next().await {
        event.expect("interactive stream event");
    }
    assert_eq!(interactive_acct, primary);

    // 3. 第 12 次携带 x-jx-client-tier: auto（in_flight=0, recent_requests=11）-> 触发溢出至另一账号
    let mut auto = provider
        .clone()
        .execute(make_req(&["auto"]), strict_ctx("req_tier_auto_12"))
        .await
        .unwrap();
    let auto_acct = auto.metadata().provider_account_id().clone();
    while let Some(event) = auto.next().await {
        event.expect("auto stream event");
    }
    assert_eq!(auto_acct.as_str(), other);

    // 4. 多值头 ["interactive", "auto"] 按最严格层级 auto 解析 -> 同样溢出至另一账号
    let mut multi = provider
        .clone()
        .execute(
            make_req(&["interactive", "auto"]),
            strict_ctx("req_tier_multi_13"),
        )
        .await
        .unwrap();
    let multi_acct = multi.metadata().provider_account_id().clone();
    while let Some(event) = multi.next().await {
        event.expect("multi stream event");
    }
    assert_eq!(multi_acct.as_str(), other);

    // 5. 全部 13 次请求均不得将 x-jx-client-tier 透传至上游 OpenAI
    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 13);
    for req in &received {
        assert!(
            req.headers.get("x-jx-client-tier").is_none(),
            "internal x-jx-client-tier header must never leak upstream"
        );
    }
}

fn test_root_affinity_key(
    session_id: &str,
    client_key: &str,
) -> gateway_core::provider_ports::ProviderSessionAffinityKey {
    use sha2::{Digest, Sha256};

    let mut session_hasher = Sha256::new();
    session_hasher.update(b"codex-session-affinity-v1\0root-session\0");
    session_hasher.update(session_id.as_bytes());
    let session_hex = hex::encode(session_hasher.finalize());

    let mut key_hasher = Sha256::new();
    key_hasher.update(b"codex-session-affinity-v1\0client-session\0");
    key_hasher.update(client_key.as_bytes());
    key_hasher.update(b"\0");
    key_hasher.update(session_hex.as_bytes());
    gateway_core::provider_ports::ProviderSessionAffinityKey::try_new(hex::encode(
        key_hasher.finalize(),
    ))
    .unwrap()
}

fn test_child_affinity_key(
    session_id: &str,
    thread_id: &str,
    client_key: &str,
) -> gateway_core::provider_ports::ProviderSessionAffinityKey {
    use sha2::{Digest, Sha256};

    let root = test_root_affinity_key(session_id, client_key);
    let mut hasher = Sha256::new();
    hasher.update(b"codex-session-affinity-v1\0client-session-thread\0");
    hasher.update(client_key.as_bytes());
    hasher.update(b"\0");
    hasher.update(root.expose_to_store().as_bytes());
    hasher.update(b"\0");
    hasher.update(thread_id.as_bytes());
    gateway_core::provider_ports::ProviderSessionAffinityKey::try_new(hex::encode(
        hasher.finalize(),
    ))
    .unwrap()
}

fn two_account_scope(a: &str, b: &str) -> Arc<FrozenAccountScope> {
    let provider = ProviderKind::new("openai").unwrap();
    Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            [a, b]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ))
}

fn make_signals(
    in_flight: u32,
    recent_requests: u64,
    quota: Option<u64>,
) -> gateway_core::account::AccountRuntimeSignals {
    gateway_core::account::AccountRuntimeSignals {
        in_flight,
        recent_requests,
        last_started_at: None,
        quota_reset_at: None,
        shift_usage: None,
        quota_reset_windows: None,
        quota_remaining_rank: quota,
        cooldown: None,
        failure_rate_basis_points: None,
        first_output_latency_ms: None,
    }
}

fn make_codex_req(
    session: &str,
    thread: &str,
    subagent: bool,
    model: &str,
    tiers: &[&str],
) -> ProviderRequest {
    use base64::Engine as _;

    let mut meta = json!({"session_id": session, "thread_id": thread});
    if subagent {
        meta["subagent_kind"] = json!("thread_spawn");
    }
    let mut ctx = Map::from_iter([("use_websocket".into(), json!(false))]);
    if !tiers.is_empty() {
        let headers: Vec<Value> = tiers
            .iter()
            .map(|tier| {
                json!([
                    "x-jx-client-tier",
                    base64::engine::general_purpose::STANDARD.encode(tier.as_bytes())
                ])
            })
            .collect();
        ctx.insert("opaque_request_headers".into(), Value::Array(headers));
    }
    let body = json!({
        "model": model,
        "input": "hello",
        "client_metadata": {
            "x-codex-turn-metadata": meta.to_string(),
        }
    });
    planned_request_for_model(
        "openai",
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                .unwrap()
                .with_context(ctx),
        )),
        model,
    )
}

#[tokio::test]
async fn overflowed_child_keeps_independent_continuation_binding_and_root_stays_on_parent() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let affinity = Arc::new(MemorySessionAffinity::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_child_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_child_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(4)
        .mount(&server)
        .await;
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. parent 绑定至 A
    let mut parent1 = provider
        .clone()
        .execute(
            make_codex_req("root-p01", "root-p01", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p01_parent_1"),
        )
        .await
        .unwrap();
    let parent_acct = parent1.metadata().provider_account_id().clone();
    while let Some(event) = parent1.next().await {
        event.expect("parent1 event");
    }
    let child_expected = if parent_acct.as_str() == "acct_subagent_a" {
        "acct_subagent_b"
    } else {
        "acct_subagent_a"
    };

    // 2. child_1 在 parent 账号 in_flight=1 下非续写溢出至 B（建立独立子绑定，不动根绑定）
    leases
        .signals
        .lock()
        .unwrap()
        .insert(parent_acct.clone(), make_signals(1, 0, None));
    let mut child1 = provider
        .clone()
        .execute(
            make_codex_req("root-p01", "child-p01", true, "gpt-5.4", &["auto"]),
            strict_ctx("req_p01_child_1"),
        )
        .await
        .unwrap();
    let child_acct = child1.metadata().provider_account_id().clone();
    while let Some(event) = child1.next().await {
        event.expect("child1 event");
    }
    assert_eq!(child_acct.as_str(), child_expected);
    assert_eq!(
        affinity.binding_count(),
        2,
        "child overflow must store independent child binding"
    );

    // 3. 同一 child_1 发送 turn 2（Strict + Native continuation pinned 到 B）-> 必须成功续接在 B
    leases.signals.lock().unwrap().clear();
    let child_turn2_ctx = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_p01_child_2").unwrap(),
            ClientApiKeyId::new("key_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
            .with_account_affinity(AccountAffinity::Strict),
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope.clone()),
        Some(ContinuationBinding::Pinned(NativeContinuationPin::new(
            PreviousResponseId::new("resp_child_ok"),
            PreviousResponseId::new("resp_child_ok"),
            ClientApiKeyId::new("key_contract").unwrap(),
            ProviderKind::new("openai").unwrap(),
            child_acct.clone(),
        ))),
        CancellationToken::new(),
    )
    .with_continuation_attempt(ContinuationAttempt::Native);
    let mut child2 = provider
        .clone()
        .execute(
            make_codex_req("root-p01", "child-p01", true, "gpt-5.4", &["auto"]),
            child_turn2_ctx,
        )
        .await
        .expect("overflowed child turn 2 continuation must succeed on child account B");
    assert_eq!(child2.metadata().provider_account_id(), &child_acct);
    while let Some(event) = child2.next().await {
        event.expect("child2 event");
    }

    // 4. 从未溢出过的 sibling child 携带陈旧跨号 pin(B) 仍必须拒绝 ContinuationRecoveryRequired
    let stale_sibling_ctx = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_p01_stale_sibling").unwrap(),
            ClientApiKeyId::new("key_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
            .with_account_affinity(AccountAffinity::Strict),
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope.clone()),
        Some(ContinuationBinding::Pinned(NativeContinuationPin::new(
            PreviousResponseId::new("resp_stale"),
            PreviousResponseId::new("resp_stale"),
            ClientApiKeyId::new("key_contract").unwrap(),
            ProviderKind::new("openai").unwrap(),
            child_acct.clone(),
        ))),
        CancellationToken::new(),
    )
    .with_continuation_attempt(ContinuationAttempt::Native);
    let err = provider
        .clone()
        .execute(
            make_codex_req(
                "root-p01",
                "sibling-never-overflowed",
                true,
                "gpt-5.4",
                &["auto"],
            ),
            stale_sibling_ctx,
        )
        .await
        .err()
        .expect("never-overflowed child with cross-account pin must still be rejected");
    assert_eq!(err.kind(), ProviderErrorKind::ContinuationRecoveryRequired);

    // 5. parent 再次请求仍严格回到 A
    let mut parent2 = provider
        .execute(
            make_codex_req("root-p01", "root-p01", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p01_parent_2"),
        )
        .await
        .unwrap();
    assert_eq!(parent2.metadata().provider_account_id(), &parent_acct);
    while let Some(event) = parent2.next().await {
        event.expect("parent2 event");
    }
    server.verify().await;
}

#[tokio::test]
async fn overflow_filters_equal_weight_before_global_best_and_handles_concurrency_limit_and_lease_busy()
 {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for (id, weight) in [
        ("acct_subagent_a", 50),
        ("acct_subagent_b", 50),
        ("acct_provider_contract", 100),
    ] {
        create_account(&store, id).await;
        store.set_scheduling(
            id,
            AccountConcurrencyLimit::new(3),
            AccountWeight::new(weight).unwrap(),
        );
    }
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            [
                "acct_subagent_a",
                "acct_subagent_b",
                "acct_provider_contract",
            ]
            .into_iter()
            .map(|id| {
                (
                    ProviderAccountId::new(id).unwrap(),
                    RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new()),
                )
            })
            .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_p02_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_p02_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(3)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let alt_id = ProviderAccountId::new("acct_subagent_b").unwrap();
    let key = test_root_affinity_key("root-p02", "key_contract");
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_queued_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict)
                .with_queue(gateway_core::concurrency::ConcurrencyQueuePolicy {
                    max_waiting: 4,
                    timeout: Duration::from_millis(200),
                }),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // (a) Hit 撞号：高权重 acct_provider_contract 不得遮蔽同权 acct_subagent_b
    {
        let mut signals = leases.signals.lock().unwrap();
        signals.insert(primary_id.clone(), make_signals(1, 0, Some(8_000)));
        signals.insert(alt_id.clone(), make_signals(0, 0, Some(8_000)));
        signals.insert(
            ProviderAccountId::new("acct_provider_contract").unwrap(),
            make_signals(0, 0, Some(10_000)),
        );
    }
    let mut hit = provider
        .clone()
        .execute(
            make_codex_req("root-p02", "child-hit", true, "gpt-5.4", &["auto"]),
            strict_queued_ctx("req_p02_hit"),
        )
        .await
        .unwrap();
    assert_eq!(hit.metadata().provider_account_id(), &alt_id);
    while let Some(event) = hit.next().await {
        event.expect("hit overflow event");
    }

    // (c) 正常 configured ConcurrencyLimit(3/3) + follow_only + max_waiting>0 -> 溢出至同权 B（不等待 30s）
    leases.signals.lock().unwrap().clear();
    leases
        .signals
        .lock()
        .unwrap()
        .insert(primary_id.clone(), make_signals(3, 0, Some(8_000)));
    leases
        .signals
        .lock()
        .unwrap()
        .insert(alt_id.clone(), make_signals(0, 0, Some(8_000)));
    let mut cap = tokio::time::timeout(
        Duration::from_secs(2),
        provider.clone().execute(
            make_codex_req("root-p02", "child-cap", true, "gpt-5.4", &["interactive"]),
            strict_queued_ctx("req_p02_cap"),
        ),
    )
    .await
    .expect("must overflow instead of blocking on strict wait")
    .unwrap();
    assert_eq!(cap.metadata().provider_account_id(), &alt_id);
    while let Some(event) = cap.next().await {
        event.expect("cap overflow event");
    }

    // (d) 租约 acquire Busy 重选 + follow_only + max_waiting>0 -> 溢出至同权 B 且不覆盖根绑定
    leases.signals.lock().unwrap().clear();
    leases
        .busy_accounts
        .lock()
        .unwrap()
        .insert(primary_id.clone());
    let mut busy = tokio::time::timeout(
        Duration::from_secs(2),
        provider.clone().execute(
            make_codex_req("root-p02", "child-busy", true, "gpt-5.4", &["interactive"]),
            strict_queued_ctx("req_p02_busy"),
        ),
    )
    .await
    .expect("lease-busy must overflow to equal-weight alternate")
    .unwrap();
    assert_eq!(busy.metadata().provider_account_id(), &alt_id);
    while let Some(event) = busy.next().await {
        event.expect("busy overflow event");
    }
    assert_eq!(
        affinity
            .load(&ProviderKind::new("openai").unwrap(), &key)
            .await
            .unwrap()
            .as_ref(),
        Some(&primary_id),
        "root binding must remain untouched across all TemporaryOverflow triggers"
    );
    server.verify().await;
}

#[tokio::test]
async fn temporary_overflow_spreads_away_from_cross_group_busy_shared_proxy() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let sse_body = concat!(
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ovf_egress\",\"model\":\"gpt-5.4\"}}\n\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ovf_egress\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
    );
    let spawn_sse_proxy = |hold: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>| {
        let sse_body = sse_body.to_owned();
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let sse_body = sse_body.clone();
                    let hold = hold.clone();
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(socket);
                        let mut content_length = 0_usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                        if content_length > 0 {
                            use tokio::io::AsyncReadExt;
                            let mut buf = vec![0_u8; content_length];
                            let _ = reader.read_exact(&mut buf).await;
                        }
                        if let Some((started, release)) = hold {
                            started.notify_one();
                            release.notified().await;
                        }
                        let mut socket = reader.into_inner();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            sse_body.len()
                        );
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(sse_body.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    });
                }
            });
            gateway_core::account::OutboundProxy::parse(&format!(
                "http://127.0.0.1:{}",
                addr.port()
            ))
            .unwrap()
        }
    };

    let plus_started = Arc::new(tokio::sync::Notify::new());
    let plus_release = Arc::new(tokio::sync::Notify::new());
    let proxy_primary = spawn_sse_proxy(None).await;
    let proxy_shared =
        spawn_sse_proxy(Some((Arc::clone(&plus_started), Arc::clone(&plus_release)))).await;
    let proxy_idle = spawn_sse_proxy(None).await;

    let store = Arc::new(MemoryAccountStore::default());
    for id in [
        "acct_plus_active",
        "acct_subagent_a",
        "acct_subagent_shared",
        "acct_subagent_idle",
    ] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    store.set_egress("acct_plus_active", Some(proxy_shared.clone()), None);
    store.set_egress("acct_subagent_a", Some(proxy_primary), None);
    store.set_egress("acct_subagent_shared", Some(proxy_shared), None);
    store.set_egress("acct_subagent_idle", Some(proxy_idle), None);

    let make_scope = |ids: &[&str]| {
        Arc::new(FrozenAccountScope::new(
            Arc::new(RuntimeAccountDirectory::new(
                ids.iter()
                    .map(|id| {
                        (
                            ProviderAccountId::new(*id).unwrap(),
                            RuntimeAccount::new(
                                ProviderKind::new("openai").unwrap(),
                                BTreeSet::new(),
                            ),
                        )
                    })
                    .collect(),
            )),
            ClientRoutingScope::all_accounts(),
        ))
    };

    let affinity = Arc::new(MemorySessionAffinity::default());
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let shared_id = ProviderAccountId::new("acct_subagent_shared").unwrap();
    let idle_id = ProviderAccountId::new("acct_subagent_idle").unwrap();
    let key = test_root_affinity_key("root-ovf-egress", "key_team");
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();

    let leases = Arc::new(TestLeaseCoordinator::default());
    {
        let mut signals = leases.signals.lock().unwrap();
        let make = |in_flight, quota| gateway_core::account::AccountRuntimeSignals {
            in_flight,
            recent_requests: 0,
            last_started_at: None,
            quota_reset_at: None,
            shift_usage: None,
            quota_reset_windows: None,
            quota_remaining_rank: Some(quota),
            cooldown: None,
            failure_rate_basis_points: None,
            first_output_latency_ms: None,
        };
        // 主账号 in_flight=1 触发 Hit 撞号 TemporaryOverflow（未满 3 并发上限，仍留在 candidates 中）；
        // acct_subagent_shared 分数略高于 acct_subagent_idle 且在分差容忍范围内
        signals.insert(primary_id.clone(), make(1, 10_000));
        signals.insert(shared_id.clone(), make(0, 9_800));
        signals.insert(idle_id.clone(), make(0, 9_500));
    }

    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        "http://overflow-origin.invalid".to_owned(),
        leases,
    );
    let make_ctx = |req_id: &str, key_id: &str, scope: Arc<FrozenAccountScope>| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new(key_id).unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict)
                .with_queue(gateway_core::concurrency::ConcurrencyQueuePolicy {
                    max_waiting: 4,
                    timeout: Duration::from_millis(200),
                }),
            AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
            None,
            CancellationToken::new(),
        )
    };

    // 另一分组 acct_plus_active 持住共享代理在途连接
    let plus_task = tokio::spawn({
        let provider = Arc::clone(&provider);
        let plus_scope = make_scope(&["acct_plus_active"]);
        async move {
            let mut stream = provider
                .execute(
                    make_codex_req("root-plus-hold", "child-plus", false, "gpt-5.4", &["auto"]),
                    make_ctx("req_ovf_plus", "key_plus", plus_scope),
                )
                .await
                .unwrap();
            while let Some(event) = stream.next().await {
                event.expect("plus stream event");
            }
        }
    });
    plus_started.notified().await;

    // 临时溢出必须避开繁忙共享代理 acct_subagent_shared，且不得反跳回未满载的 acct_subagent_a
    let team_scope = make_scope(&[
        "acct_subagent_a",
        "acct_subagent_shared",
        "acct_subagent_idle",
    ]);
    let mut overflow = provider
        .execute(
            make_codex_req("root-ovf-egress", "child-ovf", true, "gpt-5.4", &["auto"]),
            make_ctx("req_ovf_team", "key_team", team_scope),
        )
        .await
        .unwrap();
    assert_eq!(overflow.metadata().provider_account_id(), &idle_id);
    while let Some(event) = overflow.next().await {
        event.expect("overflow event");
    }
    plus_release.notify_one();
    plus_task.await.unwrap();
    assert_eq!(
        affinity
            .load(&ProviderKind::new("openai").unwrap(), &key)
            .await
            .unwrap()
            .as_ref(),
        Some(&primary_id),
        "TemporaryOverflow egress spread must leave root binding untouched"
    );
}

#[tokio::test]
async fn temporary_overflow_401_does_not_lock_parent_root_session() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header("authorization", "Bearer at-acct_subagent_a"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_a_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_a_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_b",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "account_deactivated", "message": "account deactivated"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let key = test_root_affinity_key("root-p13", "key_contract");
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. parent A 正常完成
    let mut parent1 = provider
        .clone()
        .execute(
            make_codex_req("root-p13", "root-p13", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p13_parent_1"),
        )
        .await
        .unwrap();
    assert_eq!(parent1.metadata().provider_account_id(), &primary_id);
    while let Some(event) = parent1.next().await {
        event.expect("parent1 ok");
    }

    // 2. child 临时溢出至 B 并遭遇高危 401 -> 不得锁定 parent A 的根会话
    leases
        .signals
        .lock()
        .unwrap()
        .insert(primary_id.clone(), make_signals(1, 0, None));
    let mut child = provider
        .clone()
        .execute(
            make_codex_req("root-p13", "child-p13", true, "gpt-5.4", &["auto"]),
            strict_ctx("req_p13_child_401"),
        )
        .await
        .unwrap();
    assert_eq!(
        child.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    let mut saw_401 = false;
    while let Some(event) = child.next().await {
        if let Err(err) = event {
            assert_eq!(err.upstream_status(), Some(401));
            saw_401 = true;
            break;
        }
    }
    assert!(saw_401, "B must surface 401");

    // 3. parent A 仍正常通过，未被 B 的 401 锁成 SessionAuthSwitchBlocked
    leases.signals.lock().unwrap().clear();
    let mut parent2 = provider
        .execute(
            make_codex_req("root-p13", "root-p13", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p13_parent_2"),
        )
        .await
        .expect("parent root session must not be locked by overflowed child 401");
    assert_eq!(parent2.metadata().provider_account_id(), &primary_id);
    while let Some(event) = parent2.next().await {
        event.expect("parent2 ok");
    }
    server.verify().await;
}

#[tokio::test]
async fn serial_interactive_stays_affine_with_unrelated_in_flight_while_model_switch_uses_previous_bucket()
 {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_p14_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_p14_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(12)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let alt_id = ProviderAccountId::new("acct_subagent_b").unwrap();
    let key = test_root_affinity_key("root-p14", "key_contract");
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. 无关用户造成账号 in_flight=1 时，串行 interactive 主线程不得被误分流
    leases
        .signals
        .lock()
        .unwrap()
        .insert(primary_id.clone(), make_signals(1, 0, None));
    let mut serial = provider
        .clone()
        .execute(
            make_codex_req("root-p14", "root-p14", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p14_serial"),
        )
        .await
        .unwrap();
    assert_eq!(serial.metadata().provider_account_id(), &primary_id);
    while let Some(event) = serial.next().await {
        event.expect("serial event");
    }

    // 2. 在 gpt-5.4 上累积满 10 次请求后切换至 gpt-5.5（新模型 bucket 为 0）-> 读取旧模型 bucket 并溢出至 B
    leases.signals.lock().unwrap().clear();
    for i in 0..9 {
        let mut warm = provider
            .clone()
            .execute(
                make_codex_req("root-p14", "root-p14", false, "gpt-5.4", &["interactive"]),
                strict_ctx(&format!("req_p14_warm_{i}")),
            )
            .await
            .unwrap();
        assert_eq!(warm.metadata().provider_account_id(), &primary_id);
        while let Some(event) = warm.next().await {
            event.expect("warm event");
        }
    }
    let mut switched = provider
        .clone()
        .execute(
            make_codex_req("root-p14", "root-p14", false, "gpt-5.5", &["interactive"]),
            strict_ctx("req_p14_switch"),
        )
        .await
        .unwrap();
    assert_eq!(switched.metadata().provider_account_id(), &alt_id);
    while let Some(event) = switched.next().await {
        event.expect("switched event");
    }

    // 3. Priority-2 校验：主账号 in_flight=0、recent=10，alt 在途=1（cold_ramping）-> 保持在主账号不往更忙账号溢出
    leases
        .signals
        .lock()
        .unwrap()
        .insert(alt_id.clone(), make_signals(1, 0, None));
    let mut stay = provider
        .execute(
            make_codex_req("root-p14", "root-p14", false, "gpt-5.4", &["auto"]),
            strict_ctx("req_p14_stay"),
        )
        .await
        .unwrap();
    assert_eq!(stay.metadata().provider_account_id(), &primary_id);
    while let Some(event) = stay.next().await {
        event.expect("stay event");
    }
    server.verify().await;
}

#[tokio::test]
async fn concurrent_same_aff_hash_barrier_splits_requests_across_accounts() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(120))
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_barrier_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_barrier_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let key = test_root_affinity_key("root-barrier", "key_contract");
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases,
    );
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for (idx, thread) in ["child-b1", "child-b2"].into_iter().enumerate() {
        let provider = provider.clone();
        let scope = scope.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            let ctx = AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new(format!("req_barrier_{idx}")).unwrap(),
                    ClientApiKeyId::new("key_contract").unwrap(),
                ),
                NonZeroU32::new(1).unwrap(),
                SystemTime::now() + Duration::from_secs(5),
                AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                    .with_account_affinity(AccountAffinity::Strict),
                AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
                None,
                CancellationToken::new(),
            );
            barrier.wait().await;
            let mut stream = provider
                .execute(
                    make_codex_req("root-barrier", thread, true, "gpt-5.4", &["auto"]),
                    ctx,
                )
                .await
                .unwrap();
            let acct = stream.metadata().provider_account_id().as_str().to_owned();
            while let Some(event) = stream.next().await {
                event.expect("barrier stream event");
            }
            acct
        }));
    }
    let a = handles.pop().unwrap().await.unwrap();
    let b = handles.pop().unwrap().await.unwrap();
    let picked = BTreeSet::from([a, b]);
    assert_eq!(
        picked,
        BTreeSet::from(["acct_subagent_a".to_owned(), "acct_subagent_b".to_owned()]),
        "concurrent same-aff_hash children entering at in_flight=0 must split across A and B"
    );
    assert_eq!(
        affinity
            .load(&ProviderKind::new("openai").unwrap(), &key)
            .await
            .unwrap()
            .as_ref(),
        Some(&primary_id),
        "root binding must remain on primary account"
    );
    server.verify().await;
}

#[tokio::test]
async fn client_tier_header_is_stripped_on_live_and_post_middleware_http_and_ws_outbound_paths() {
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    let http_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_strip_http\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_strip_http\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(1)
        .mount(&http_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/realtime/calls"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("location", "/v1/live/call_strip_tier")
                .insert_header("content-type", "application/sdp")
                .set_body_string("v=0\r\n"),
        )
        .expect(1)
        .mount(&http_server)
        .await;
    let provider = provider_with_affinity_and_base_url(
        &store,
        Arc::new(MemorySessionAffinity::default()),
        http_server.uri(),
    );

    // 1. Live 出站剥离（即使调用方或出站插件写入混合大小写 X-JX-Client-Tier）
    let live_op = Operation::ProviderHttp(
        gateway_core::operation::ProviderHttpRequest::new(
            "realtime-calls",
            gateway_core::operation::ProviderHttpMethod::Post,
            None,
            vec![gateway_core::operation::ProviderHttpHeader::new(
                "X-JX-Client-Tier",
                Bytes::from_static(b"auto"),
            )],
            gateway_core::operation::RawHttpPayload::new(
                "openai",
                Bytes::from(
                    json!({"sdp":"v=0","session":{"model":"gpt-live-1-codex"}}).to_string(),
                ),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    let live_provider_kind = ProviderKind::new("openai").unwrap();
    let live_snapshot = RuntimeSnapshot::new(
        ConfigRevision::new(1).unwrap(),
        SettingsValues::new(2, "smart", BTreeMap::new(), None, None),
        vec![live_provider_kind.clone()],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let live_plan = live_snapshot
        .plan_provider_endpoint(
            &live_provider_kind,
            Some(&UpstreamModelId::new("gpt-live-1-codex").unwrap()),
            &live_op,
            contract_account_scope(),
            &RoutingContext::default(),
        )
        .unwrap();
    let live_request = ProviderRequest::new(live_op, live_plan.candidates()[0].clone());
    let mut live_stream = provider
        .clone()
        .execute(
            live_request,
            super::outbound::outbound_context("req_strip_live", |req| {
                req.headers.push(MiddlewareHeader::new(
                    "X-JX-Client-Tier",
                    Bytes::from_static(b"orca"),
                ));
                Ok(())
            }),
        )
        .await
        .unwrap();
    while let Some(event) = live_stream.next().await {
        event.expect("live strip event");
    }

    // 2. Post-middleware HTTP 出站剥离
    let mut http_stream = provider
        .execute(
            make_codex_req("strip-http", "strip-http", false, "gpt-5.4", &["auto"]),
            super::outbound::outbound_context("req_strip_http", |req| {
                req.headers.push(MiddlewareHeader::new(
                    "X-JX-Client-Tier",
                    Bytes::from_static(b"auto"),
                ));
                Ok(())
            }),
        )
        .await
        .unwrap();
    while let Some(event) = http_stream.next().await {
        event.expect("http strip event");
    }
    let received = http_server.received_requests().await.unwrap();
    assert_eq!(received.len(), 2);
    for req in &received {
        assert!(
            req.headers.get("x-jx-client-tier").is_none(),
            "x-jx-client-tier must be stripped after outbound middleware on {}",
            req.url.path()
        );
    }
    http_server.verify().await;

    // 3. Post-middleware WebSocket 握手出站剥离
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = crate::transport::accept_codex_test_websocket_with(
            tcp,
            |request: &tokio_tungstenite::tungstenite::handshake::server::Request, _response| {
                assert!(
                    request.headers().get("x-jx-client-tier").is_none(),
                    "x-jx-client-tier must be stripped after outbound middleware on WebSocket handshake"
                );
            },
        )
        .await;
        let _frame = ws.next().await.unwrap().unwrap();
        ws.send(Message::Text(
            json!({"type":"response.completed","response":{"id":"resp_strip_ws","model":"gpt-5.4","status":"completed","output":[],"store":false}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    });
    let ws_provider = provider_with_affinity_and_base_url(
        &store,
        Arc::new(MemorySessionAffinity::default()),
        format!("http://{addr}"),
    );
    let ws_body = json!({"model": "gpt-5.4", "input": "hello"});
    let mut ws_stream = ws_provider
        .execute(
            planned_request(
                "openai",
                Operation::Generate(GenerateRequest::from_protocol_payload(
                    ProtocolPayload::json_object("openai", ws_body.as_object().unwrap().clone())
                        .unwrap()
                        .with_context(Map::from_iter([("use_websocket".into(), json!(true))])),
                )),
            ),
            super::outbound::outbound_context("req_strip_ws", |req| {
                req.headers.push(MiddlewareHeader::new(
                    "X-JX-Client-Tier",
                    Bytes::from_static(b"auto"),
                ));
                Ok(())
            }),
        )
        .await
        .unwrap();
    while let Some(event) = ws_stream.next().await {
        event.expect("ws strip event");
    }
    ws_task.await.unwrap();
}

#[tokio::test]
async fn overflowed_child_migrates_own_binding_when_child_account_dies_without_touching_root() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in [
        "acct_subagent_a",
        "acct_subagent_b",
        "acct_provider_contract",
    ] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            [
                "acct_subagent_a",
                "acct_subagent_b",
                "acct_provider_contract",
            ]
            .into_iter()
            .map(|id| {
                (
                    ProviderAccountId::new(id).unwrap(),
                    RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new()),
                )
            })
            .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_child_mig\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_child_mig\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(4)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let root_key = test_root_affinity_key("root-child-die", "key_contract");
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_queued_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict)
                .with_queue(gateway_core::concurrency::ConcurrencyQueuePolicy {
                    max_waiting: 1,
                    timeout: Duration::from_millis(200),
                }),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. parent 绑定至 A
    let mut parent1 = provider
        .clone()
        .execute(
            make_codex_req(
                "root-child-die",
                "root-child-die",
                false,
                "gpt-5.4",
                &["interactive"],
            ),
            strict_queued_ctx("req_cdie_parent_1"),
        )
        .await
        .unwrap();
    let parent_acct = parent1.metadata().provider_account_id().clone();
    while let Some(event) = parent1.next().await {
        event.expect("parent1 ok");
    }

    // 2. child 溢出至 B 并持有独立 child_binding_key -> B
    leases
        .signals
        .lock()
        .unwrap()
        .insert(parent_acct.clone(), make_signals(1, 0, None));
    let mut child1 = provider
        .clone()
        .execute(
            make_codex_req("root-child-die", "child-die-1", true, "gpt-5.4", &["auto"]),
            strict_queued_ctx("req_cdie_child_1"),
        )
        .await
        .unwrap();
    let child_acct = child1.metadata().provider_account_id().clone();
    while let Some(event) = child1.next().await {
        event.expect("child1 ok");
    }
    assert_ne!(child_acct, parent_acct);
    assert_eq!(affinity.binding_count(), 2);

    // 3. 停用 B（永久不可用）-> 非续接 child Turn 2 不得死等 30s，必须立即迁移至 C 且不动根绑定 A
    leases.signals.lock().unwrap().clear();
    store.set_enabled(&child_acct, false).await.unwrap();
    let mut child2 = tokio::time::timeout(
        Duration::from_secs(2),
        provider.clone().execute(
            make_codex_req("root-child-die", "child-die-1", true, "gpt-5.4", &["auto"]),
            strict_queued_ctx("req_cdie_child_2"),
        ),
    )
    .await
    .expect("child with dead own binding must migrate instead of deadlocking")
    .unwrap();
    let migrated_child_acct = child2.metadata().provider_account_id().clone();
    while let Some(event) = child2.next().await {
        event.expect("child2 migrated ok");
    }
    assert_ne!(migrated_child_acct, child_acct);
    assert_ne!(migrated_child_acct, parent_acct);
    assert_eq!(
        affinity
            .load(&ProviderKind::new("openai").unwrap(), &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&parent_acct),
        "root binding must remain on parent account A"
    );

    // 4. parent 再次请求仍严格回到 A
    let mut parent2 = provider
        .execute(
            make_codex_req(
                "root-child-die",
                "root-child-die",
                false,
                "gpt-5.4",
                &["interactive"],
            ),
            strict_queued_ctx("req_cdie_parent_2"),
        )
        .await
        .unwrap();
    assert_eq!(parent2.metadata().provider_account_id(), &parent_acct);
    while let Some(event) = parent2.next().await {
        event.expect("parent2 ok");
    }
    server.verify().await;
}

#[tokio::test]
async fn parent_root_401_does_not_block_already_overflowed_child_turn_2() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let server = MockServer::start().await;
    // wiremock 按先挂载优先匹配：parent Turn 2 在 A 上返回高危 401，锁定 root 会话
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_a",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_pa_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_pa_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_a",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "account_deactivated", "message": "account deactivated"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_b",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_cb_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_cb_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let root_key = test_root_affinity_key("root-p401", "key_contract");
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &root_key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. parent A 正常完成
    let mut p1 = provider
        .clone()
        .execute(
            make_codex_req("root-p401", "root-p401", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p401_p1"),
        )
        .await
        .unwrap();
    while let Some(event) = p1.next().await {
        event.expect("p1 ok");
    }

    // 2. child 溢出至 B 建立独立子绑定
    leases
        .signals
        .lock()
        .unwrap()
        .insert(primary_id.clone(), make_signals(1, 0, None));
    let mut c1 = provider
        .clone()
        .execute(
            make_codex_req("root-p401", "child-p401", true, "gpt-5.4", &["auto"]),
            strict_ctx("req_p401_c1"),
        )
        .await
        .unwrap();
    assert_eq!(
        c1.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = c1.next().await {
        event.expect("c1 ok");
    }

    // 3. parent A 在 root 上遭遇高危 401，锁定根会话
    leases.signals.lock().unwrap().clear();
    let mut p2 = provider
        .clone()
        .execute(
            make_codex_req("root-p401", "root-p401", false, "gpt-5.4", &["interactive"]),
            strict_ctx("req_p401_p2"),
        )
        .await
        .unwrap();
    let mut saw_401 = false;
    while let Some(event) = p2.next().await {
        if let Err(err) = event {
            assert_eq!(err.upstream_status(), Some(401));
            saw_401 = true;
            break;
        }
    }
    assert!(saw_401);

    // 4. 已独立绑定 B 的 child Turn 2 仍须成功通过（不得被 validate_selected_affinity 误查根会话 401 拦截）
    let child_turn2_ctx = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_p401_c2").unwrap(),
            ClientApiKeyId::new("key_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
            .with_account_affinity(AccountAffinity::Strict),
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope.clone()),
        Some(ContinuationBinding::Pinned(NativeContinuationPin::new(
            PreviousResponseId::new("resp_cb_ok"),
            PreviousResponseId::new("resp_cb_ok"),
            ClientApiKeyId::new("key_contract").unwrap(),
            ProviderKind::new("openai").unwrap(),
            ProviderAccountId::new("acct_subagent_b").unwrap(),
        ))),
        CancellationToken::new(),
    )
    .with_continuation_attempt(ContinuationAttempt::Native);
    let mut c2 = provider
        .clone()
        .execute(
            make_codex_req("root-p401", "child-p401", true, "gpt-5.4", &["auto"]),
            child_turn2_ctx,
        )
        .await
        .expect("already overflowed child turn 2 on B must not be blocked by root 401 on A");
    assert_eq!(
        c2.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = c2.next().await {
        event.expect("c2 ok");
    }

    // 5. 未曾溢出的新 sibling child 仍受 root 401 锁约束，不可切换至 B
    store.set_enabled(&primary_id, false).await.unwrap();
    let blocked = provider
        .execute(
            make_codex_req("root-p401", "sibling-blocked", true, "gpt-5.4", &["auto"]),
            strict_ctx("req_p401_sib"),
        )
        .await
        .err()
        .expect("root 401 guard must stay active for un-overflowed sibling");
    assert_eq!(blocked.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert_eq!(
        blocked.client_visible_upstream_error().unwrap().code(),
        Some("session_account_auth_failed")
    );
    server.verify().await;
}

#[tokio::test]
async fn temporary_overflow_strips_cross_account_trace_and_session_headers() {
    use base64::Engine as _;
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_xacct_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_xacct_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(1)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let root_key = test_root_affinity_key("root-xacct", "key_contract");
    affinity
        .bind(
            &ProviderKind::new("openai").unwrap(),
            &root_key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(primary_id, make_signals(1, 0, None));
    let provider =
        provider_with_affinity_and_base_url_and_leases(&store, affinity, server.uri(), leases);
    let encode = |v: &str| base64::engine::general_purpose::STANDARD.encode(v.as_bytes());
    let body = json!({
        "model": "gpt-5.4",
        "input": "hello",
        "client_metadata": {
            "x-codex-turn-metadata": json!({
                "session_id": "root-xacct",
                "thread_id": "child-xacct",
                "subagent_kind": "thread_spawn"
            }).to_string(),
        }
    });
    let ctx = Map::from_iter([
        ("use_websocket".into(), json!(false)),
        (
            "opaque_request_headers".into(),
            json!([
                ["x-jx-client-tier", encode("auto")],
                [
                    "traceparent",
                    encode("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
                ],
                ["tracestate", encode("vendor=alpha")],
                [
                    "sentry-trace",
                    encode("0123456789abcdef0123456789abcdef-0123456789abcdef-1")
                ],
                ["baggage", encode("sentry-environment=prod")],
            ]),
        ),
    ]);
    let attempt = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_xacct_overflow").unwrap(),
            ClientApiKeyId::new("key_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
            .with_account_affinity(AccountAffinity::Strict),
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
        None,
        CancellationToken::new(),
    );
    let mut stream = provider
        .execute(
            planned_request(
                "openai",
                Operation::Generate(GenerateRequest::from_protocol_payload(
                    ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                        .unwrap()
                        .with_context(ctx),
                )),
            ),
            attempt,
        )
        .await
        .unwrap();
    assert_eq!(
        stream.metadata().provider_account_id().as_str(),
        "acct_subagent_b"
    );
    while let Some(event) = stream.next().await {
        event.expect("xacct overflow ok");
    }
    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    for header in [
        "traceparent",
        "tracestate",
        "sentry-trace",
        "baggage",
        "x-jx-client-tier",
    ] {
        assert!(
            received[0].headers.get(header).is_none(),
            "temporary overflow from A to B must enter RequestAccountScope::Different and strip {header}"
        );
    }
    let mapped_session = received[0]
        .headers
        .get("session-id")
        .and_then(|v| v.to_str().ok())
        .expect("temporary overflow must remap session-id to account B's isolated scope");
    let mapped_thread = received[0]
        .headers
        .get("thread-id")
        .and_then(|v| v.to_str().ok())
        .expect("temporary overflow must remap thread-id to account B's isolated scope");
    assert_scoped_id(mapped_session, "root-xacct");
    assert_scoped_id(mapped_thread, "child-xacct");
    server.verify().await;
}

#[tokio::test]
async fn ws_handshake_vs_frame_logical_thread_id_isolates_child_bindings() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in [
        "acct_subagent_a",
        "acct_subagent_b",
        "acct_provider_contract",
    ] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            [
                "acct_subagent_a",
                "acct_subagent_b",
                "acct_provider_contract",
            ]
            .into_iter()
            .map(|id| {
                (
                    ProviderAccountId::new(id).unwrap(),
                    RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new()),
                )
            })
            .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ws_logic\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ws_logic\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(3)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider_kind = ProviderKind::new("openai").unwrap();
    let primary_id = ProviderAccountId::new("acct_subagent_a").unwrap();
    let root_key = test_root_affinity_key("root-ws-logic", "key_contract");
    affinity
        .bind(
            &provider_kind,
            &root_key,
            &primary_id,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(primary_id.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases,
    );
    let make_ws_frame_req = |handshake_thread: &str, meta_thread: &str| {
        let body = json!({
            "model": "gpt-5.4",
            "input": "hello",
            "client_metadata": {
                "x-codex-turn-metadata": json!({
                    "session_id": "root-ws-logic",
                    "thread_id": meta_thread,
                    "subagent_kind": "thread_spawn"
                }).to_string(),
            }
        });
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                    .unwrap()
                    .with_context(Map::from_iter([
                        ("use_websocket".into(), json!(false)),
                        ("thread_id".into(), json!(handshake_thread)),
                    ])),
            )),
        )
    };
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. 握手 thread_id=root，但帧 metadata 逻辑 thread_id=child-a -> 仍须按 child-a 建立独立子绑定
    let mut c_a = provider
        .clone()
        .execute(
            make_ws_frame_req("root-ws-logic", "child-a"),
            strict_ctx("req_ws_logic_a"),
        )
        .await
        .unwrap();
    let acct_a = c_a.metadata().provider_account_id().clone();
    while let Some(event) = c_a.next().await {
        event.expect("child-a ok");
    }
    assert_ne!(acct_a, primary_id);

    // 2. 两个子线程共享非 root 握手 thread_id="shared-ws"，但逻辑 metadata 分别为 child-1 / child-2 -> 独立建键
    for (req_id, meta_thread) in [("req_ws_logic_1", "child-1"), ("req_ws_logic_2", "child-2")] {
        let mut s = provider
            .clone()
            .execute(
                make_ws_frame_req("shared-ws", meta_thread),
                strict_ctx(req_id),
            )
            .await
            .unwrap();
        while let Some(event) = s.next().await {
            event.expect("shared-ws child ok");
        }
    }
    for tid in ["child-a", "child-1", "child-2"] {
        let ck = test_child_affinity_key("root-ws-logic", tid, "key_contract");
        assert!(
            affinity.load(&provider_kind, &ck).await.unwrap().is_some(),
            "logical thread_id {tid} must own its independent binding"
        );
    }
    let wrong_handshake_key = test_child_affinity_key("root-ws-logic", "shared-ws", "key_contract");
    assert!(
        affinity
            .load(&provider_kind, &wrong_handshake_key)
            .await
            .unwrap()
            .is_none(),
        "transport handshake thread_id must not be used as logical child binding key"
    );
    server.verify().await;
}

#[tokio::test]
async fn strict_root_busy_counterexamples_stay_equal_weight_and_preserve_root() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for (id, weight) in [
        ("acct_subagent_a", 50),
        ("acct_subagent_b", 50),
        ("acct_provider_contract", 100),
    ] {
        create_account(&store, id).await;
        store.set_scheduling(
            id,
            AccountConcurrencyLimit::new(3),
            AccountWeight::new(weight).unwrap(),
        );
    }
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            [
                "acct_subagent_a",
                "acct_subagent_b",
                "acct_provider_contract",
            ]
            .into_iter()
            .map(|id| {
                (
                    ProviderAccountId::new(id).unwrap(),
                    RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new()),
                )
            })
            .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_p02_ce\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_p02_ce\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_subagent_a").unwrap();
    let b = ProviderAccountId::new("acct_subagent_b").unwrap();
    let root_key = test_root_affinity_key("root-busy-ce", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_no_queue = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 反例 (a)：Strict root、max_waiting=0、A/B 同权 50、C 高权 100、A 租约 Busy -> 必须选 B 且根仍为 A
    leases.busy_accounts.lock().unwrap().insert(a.clone());
    let mut ce_a = provider
        .clone()
        .execute(
            make_codex_req(
                "root-busy-ce",
                "root-busy-ce",
                false,
                "gpt-5.4",
                &["interactive"],
            ),
            strict_no_queue("req_busy_ce_a"),
        )
        .await
        .unwrap();
    assert_eq!(ce_a.metadata().provider_account_id(), &b);
    while let Some(event) = ce_a.next().await {
        event.expect("ce_a ok");
    }
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a)
    );

    // 反例 (b)：A Hit 撞号选出 B -> B 租约 Busy -> 不得穿透至高权 C，回退 A 且根仍为 A
    leases.busy_accounts.lock().unwrap().clear();
    leases.busy_accounts.lock().unwrap().insert(b.clone());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let mut ce_b = provider
        .execute(
            make_codex_req("root-busy-ce", "root-busy-ce", false, "gpt-5.4", &["auto"]),
            strict_no_queue("req_busy_ce_b"),
        )
        .await
        .unwrap();
    assert_eq!(ce_b.metadata().provider_account_id(), &a);
    while let Some(event) = ce_b.next().await {
        event.expect("ce_b ok");
    }
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a)
    );
    server.verify().await;
}

#[tokio::test]
async fn cold_capped_strict_root_with_queue_waits_instead_of_migrating_to_different_weight() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_provider_contract").await;
    store.set_scheduling(
        "acct_subagent_a",
        AccountConcurrencyLimit::new(4),
        AccountWeight::new(50).unwrap(),
    );
    store.set_scheduling(
        "acct_provider_contract",
        AccountConcurrencyLimit::new(4),
        AccountWeight::new(100).unwrap(),
    );
    let scope = two_account_scope("acct_subagent_a", "acct_provider_contract");
    let server = MockServer::start().await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_subagent_a").unwrap();
    let root_key = test_root_affinity_key("root-cold-diff-w", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    // A 冷启动受限 2/4，仅存在不同权重的 C (100)
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(2, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let ctx = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_cold_diff_weight_wait").unwrap(),
            ClientApiKeyId::new("key_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
            .with_account_affinity(AccountAffinity::Strict)
            .with_queue(gateway_core::concurrency::ConcurrencyQueuePolicy {
                max_waiting: 1,
                timeout: Duration::from_millis(80),
            }),
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
        None,
        CancellationToken::new(),
    );
    let err = provider
        .execute(
            make_codex_req(
                "root-cold-diff-w",
                "root-cold-diff-w",
                false,
                "gpt-5.4",
                &["auto"],
            ),
            ctx,
        )
        .await
        .err()
        .expect("cold-capped strict root with only different-weight C must queue on A");
    assert_eq!(err.kind(), ProviderErrorKind::ConcurrencyQueueTimeout);
    assert!(leases.requests.lock().unwrap().is_empty());
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a)
    );
}

#[tokio::test]
async fn normal_non_cold_saturation_and_bound_child_secondary_collision_invariant() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in [
        "acct_subagent_a",
        "acct_subagent_b",
        "acct_provider_contract",
    ] {
        create_account(&store, id).await;
        // configured=2 时 min(2,2)==2，即使 t=0 也不会被标记为 cold_capped，验证正常容量饱和路径
        store.set_scheduling(id, AccountConcurrencyLimit::new(2), AccountWeight::DEFAULT);
    }
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            [
                "acct_subagent_a",
                "acct_subagent_b",
                "acct_provider_contract",
            ]
            .into_iter()
            .map(|id| {
                (
                    ProviderAccountId::new(id).unwrap(),
                    RuntimeAccount::new(ProviderKind::new("openai").unwrap(), BTreeSet::new()),
                )
            })
            .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_norm_sat\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_norm_sat\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_subagent_a").unwrap();
    let root_key = test_root_affinity_key("root-norm-sat", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_no_queue = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(2).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. 正常饱和（2/2，非 cold_capped）-> child 溢出至 B 并建立独立子绑定
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(2, 0, None));
    let mut c1 = provider
        .clone()
        .execute(
            make_codex_req("root-norm-sat", "child-bound", true, "gpt-5.4", &["auto"]),
            strict_no_queue("req_norm_sat_c1"),
        )
        .await
        .unwrap();
    let b = c1.metadata().provider_account_id().clone();
    assert_ne!(b, a);
    while let Some(event) = c1.next().await {
        event.expect("c1 ok");
    }

    // 2. 已绑定 child -> B 在 B 健康但 in_flight=1 时禁止二次临时溢出至 C（固定留在 B）
    leases.signals.lock().unwrap().clear();
    leases
        .signals
        .lock()
        .unwrap()
        .insert(b.clone(), make_signals(1, 0, None));
    let mut c2 = provider
        .clone()
        .execute(
            make_codex_req("root-norm-sat", "child-bound", true, "gpt-5.4", &["auto"]),
            strict_no_queue("req_norm_sat_c2"),
        )
        .await
        .unwrap();
    assert_eq!(c2.metadata().provider_account_id(), &b);
    while let Some(event) = c2.next().await {
        event.expect("c2 stays on B");
    }

    // 3. 已绑定 child 遵守配置 max_waiting=0（P2-2）：B 满载 2/2 时立即返回容量不可用，不强制等待 30s
    leases
        .signals
        .lock()
        .unwrap()
        .insert(b, make_signals(2, 0, None));
    let err = tokio::time::timeout(
        Duration::from_millis(500),
        provider.execute(
            make_codex_req("root-norm-sat", "child-bound", true, "gpt-5.4", &["auto"]),
            strict_no_queue("req_norm_sat_c3"),
        ),
    )
    .await
    .expect("already-bound child must honor max_waiting=0 without forcing 30s wait")
    .err()
    .expect("saturated bound child returns capacity error");
    assert_eq!(err.kind(), ProviderErrorKind::AccountCapacityUnavailable);
    server.verify().await;
}

#[tokio::test]
async fn first_time_child_overflow_401_locks_child_binding_and_leaves_root_unlocked() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_subagent_a").await;
    create_account(&store, "acct_subagent_b").await;
    for id in ["acct_subagent_a", "acct_subagent_b"] {
        store.set_scheduling(id, AccountConcurrencyLimit::new(3), AccountWeight::DEFAULT);
    }
    let scope = two_account_scope("acct_subagent_a", "acct_subagent_b");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_b",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": "account_deactivated", "message": "account deactivated"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_subagent_a",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_root_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_root_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(1)
        .mount(&server)
        .await;
    let affinity = Arc::new(MemorySessionAffinity::default());
    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_subagent_a").unwrap();
    let b = ProviderAccountId::new("acct_subagent_b").unwrap();
    let root_key = test_root_affinity_key("root-first-child-401", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity,
        server.uri(),
        leases.clone(),
    );
    let strict_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(3).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. child 首次溢出至 B 并立即遭遇高危 401 -> 须锁定 child_binding_key
    let mut c1 = provider
        .clone()
        .execute(
            make_codex_req(
                "root-first-child-401",
                "child-401",
                true,
                "gpt-5.4",
                &["auto"],
            ),
            strict_ctx("req_fc401_c1"),
        )
        .await
        .unwrap();
    assert_eq!(c1.metadata().provider_account_id(), &b);
    let mut saw_401 = false;
    while let Some(event) = c1.next().await {
        if let Err(err) = event {
            assert_eq!(err.upstream_status(), Some(401));
            saw_401 = true;
            break;
        }
    }
    assert!(saw_401);

    // 2. 停用 B 后，child Turn 2 不得迁移至 A（child_binding_key 已被首次 401 锁定）
    leases.signals.lock().unwrap().clear();
    store.set_enabled(&b, false).await.unwrap();
    let blocked = provider
        .clone()
        .execute(
            make_codex_req(
                "root-first-child-401",
                "child-401",
                true,
                "gpt-5.4",
                &["auto"],
            ),
            strict_ctx("req_fc401_c2"),
        )
        .await
        .err()
        .expect("first-time child 401 must lock child_binding_key");
    assert_eq!(blocked.kind(), ProviderErrorKind::SessionPolicyRestricted);
    assert_eq!(
        blocked.client_visible_upstream_error().unwrap().code(),
        Some("session_account_auth_failed")
    );

    // 3. 父会话 root 在 A 上不受任何影响，仍正常完成 200
    let mut p1 = provider
        .execute(
            make_codex_req(
                "root-first-child-401",
                "root-first-child-401",
                false,
                "gpt-5.4",
                &["interactive"],
            ),
            strict_ctx("req_fc401_p1"),
        )
        .await
        .expect("root A must stay unlocked after child first-time 401 on B");
    assert_eq!(p1.metadata().provider_account_id(), &a);
    while let Some(event) = p1.next().await {
        event.expect("parent ok");
    }
    server.verify().await;
}

#[tokio::test]
async fn temporary_overflow_verified_turn_state_sticks_to_overflow_owner_without_ping_pong() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_ts_ovf_a", "acct_ts_ovf_b", "acct_ts_ovf_c"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            ["acct_ts_ovf_a", "acct_ts_ovf_b", "acct_ts_ovf_c"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-overflow-owner")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ts_ovf\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ts_ovf\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(3)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let a = ProviderAccountId::new("acct_ts_ovf_a").unwrap();
    let root_key = test_root_affinity_key("sess-ts-pingpong", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();

    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_smart = |req_id: &str, trace: gateway_core::diagnostics::TraceContext| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            )
            .with_trace(trace),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-ts-pingpong")),
            ("thread_id".to_owned(), json!("sess-ts-pingpong")),
            (
                "opaque_request_headers".to_owned(),
                json!([["x-jx-client-tier", STANDARD.encode("auto")]]),
            ),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([
                    ["x-jx-client-tier", STANDARD.encode("auto")],
                    ["x-codex-turn-state", STANDARD.encode(ts)]
                ]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-ts-pingpong",
                            "thread_id": "sess-ts-pingpong"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };
    let header_str = |req: &wiremock::Request, name: &str| -> Option<String> {
        req.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let trace_event = |trace: &gateway_core::diagnostics::TraceContext, stage: &str| {
        trace
            .snapshot()
            .unwrap()
            .get("events")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .find(|event| event["stage"] == stage)
    };

    // 1. 根绑定 A 在途 in_flight=1，Smart+Strict 触发临时溢出，落到替代号 B（或 C）并签发 turn_state
    let trace1 = gateway_core::diagnostics::TraceContext::new("req_ts_ovf_1");
    let mut r1 = provider
        .clone()
        .execute(
            make_turn(None),
            strict_smart("req_ts_ovf_1", trace1.clone()),
        )
        .await
        .unwrap();
    let owner = r1.metadata().provider_account_id().clone();
    assert_ne!(
        owner, a,
        "Turn 1 must temporarily overflow away from busy A"
    );
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }
    let scope1 = trace_event(&trace1, "provider.request.account_scope").unwrap();
    assert_eq!(scope1["data"]["accountSwitch"], json!(true));
    assert_eq!(scope1["data"]["scope"], json!("different"));

    // 2. Turn 2 携带已验签的 turn_state（归属 owner），即使 owner 刚跑过有 recentRequests=1，
    //    也必须固定回到 owner，不得横跳到第三号，且必须保留 turn_state 与 session/thread 头、
    //    accountSwitch=false、无虚假 session_hop_observed
    let trace2 = gateway_core::diagnostics::TraceContext::new("req_ts_ovf_2");
    let mut r2 = provider
        .clone()
        .execute(
            make_turn(Some("ts-overflow-owner")),
            strict_smart("req_ts_ovf_2", trace2.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        r2.metadata().provider_account_id(),
        &owner,
        "Turn 2 with verified turn_state must stick to overflow owner"
    );
    while let Some(ev) = r2.next().await {
        ev.expect("turn 2 ok");
    }
    let scope2 = trace_event(&trace2, "provider.request.account_scope").unwrap();
    assert_eq!(
        scope2["data"]["accountSwitch"],
        json!(false),
        "turn_state_preferred hit must not trigger accountSwitch"
    );
    assert_eq!(
        scope2["data"]["turnStateVerification"],
        json!("verified_same")
    );
    assert_eq!(scope2["data"]["scope"], json!("unknown"));
    assert!(
        trace_event(&trace2, "account.session_hop_observed").is_none(),
        "turn_state_preferred hit must not emit spurious session_hop_observed"
    );

    // 3. A 恢复空闲（in_flight=0）后，Turn 3 再次携带同一 verified turn_state，仍固定在 owner，
    //    继续保留出站 turn_state/session-id/thread-id，且根绑定 A 保持不动
    leases.signals.lock().unwrap().clear();
    let trace3 = gateway_core::diagnostics::TraceContext::new("req_ts_ovf_3");
    let mut r3 = provider
        .clone()
        .execute(
            make_turn(Some("ts-overflow-owner")),
            strict_smart("req_ts_ovf_3", trace3.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        r3.metadata().provider_account_id(),
        &owner,
        "Turn 3 with verified turn_state must remain on overflow owner even after A is idle"
    );
    while let Some(ev) = r3.next().await {
        ev.expect("turn 3 ok");
    }
    let scope3 = trace_event(&trace3, "provider.request.account_scope").unwrap();
    assert_eq!(scope3["data"]["accountSwitch"], json!(false));
    assert_eq!(scope3["data"]["scope"], json!("unknown"));
    assert!(trace_event(&trace3, "account.session_hop_observed").is_none());

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    let turn1_session_id = header_str(&requests[0], "session-id");
    let turn1_thread_id = header_str(&requests[0], "thread-id");
    assert!(
        turn1_session_id.as_deref().is_some_and(|s| !s.is_empty()),
        "Turn 1 overflow must remap outbound session-id to overflow owner's scope"
    );
    assert!(
        turn1_thread_id.as_deref().is_some_and(|s| !s.is_empty()),
        "Turn 1 overflow must remap outbound thread-id to overflow owner's scope"
    );
    let turn2_session_id = header_str(&requests[1], "session-id");
    let turn2_thread_id = header_str(&requests[1], "thread-id");
    assert_eq!(
        turn2_session_id, turn1_session_id,
        "Turn 2 must keep the same scoped outbound session-id as Turn 1 on the overflow owner"
    );
    assert_eq!(
        turn2_thread_id, turn1_thread_id,
        "Turn 2 must keep the same scoped outbound thread-id as Turn 1 on the overflow owner"
    );
    for (idx, req) in requests[1..].iter().enumerate() {
        assert_eq!(
            header_str(req, "x-codex-turn-state").as_deref(),
            Some("ts-overflow-owner"),
            "Turn {} must preserve outbound x-codex-turn-state",
            idx + 2
        );
        assert_eq!(
            header_str(req, "session-id"),
            turn2_session_id,
            "Turn {} must preserve deterministic outbound session-id",
            idx + 2
        );
        assert_eq!(
            header_str(req, "thread-id"),
            turn2_thread_id,
            "Turn {} must preserve deterministic outbound thread-id",
            idx + 2
        );
    }
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a),
        "root binding A must remain untouched while overflowed turns stick to turn_state owner"
    );
    server.verify().await;
}

#[tokio::test]
async fn turn_state_preferred_hit_401_does_not_poison_root_session_lock() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_ts401_a", "acct_ts401_b"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            ["acct_ts401_a", "acct_ts401_b"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    // Turn 1 on B succeeds and issues turn_state
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_ts401_b",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-401-owner")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ts401_1\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ts401_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    // Turn 2 on B returns 401
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_ts401_b",
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {
                "message": "Invalid authentication credentials",
                "type": "invalid_request_error",
                "code": "invalid_api_key"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Turn 3 on healthy root A must still succeed 200
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .and(wiremock::matchers::header(
            "authorization",
            "Bearer at-acct_ts401_a",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ts401_root\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ts401_root\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let a = ProviderAccountId::new("acct_ts401_a").unwrap();
    let b = ProviderAccountId::new("acct_ts401_b").unwrap();
    let root_key = test_root_affinity_key("sess-ts-401-guard", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_smart = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-ts-401-guard")),
            ("thread_id".to_owned(), json!("sess-ts-401-guard")),
            (
                "opaque_request_headers".to_owned(),
                json!([["x-jx-client-tier", STANDARD.encode("auto")]]),
            ),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([
                    ["x-jx-client-tier", STANDARD.encode("auto")],
                    ["x-codex-turn-state", STANDARD.encode(ts)]
                ]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-ts-401-guard",
                            "thread_id": "sess-ts-401-guard"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // Turn 1 overflows to B and records ts-401-owner -> B
    let mut r1 = provider
        .clone()
        .execute(make_turn(None), strict_smart("req_ts401_1"))
        .await
        .unwrap();
    assert_eq!(r1.metadata().provider_account_id(), &b);
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }

    // Turn 2 routes to B via turn_state_preferred and gets 401 -> must NOT lock root_key onto B
    let mut r2 = provider
        .clone()
        .execute(make_turn(Some("ts-401-owner")), strict_smart("req_ts401_2"))
        .await
        .unwrap();
    assert_eq!(r2.metadata().provider_account_id(), &b);
    let mut saw_401 = false;
    while let Some(ev) = r2.next().await {
        if let Err(err) = ev {
            assert_eq!(err.upstream_status(), Some(401));
            saw_401 = true;
            break;
        }
    }
    assert!(saw_401, "Turn 2 must observe upstream 401 on B");

    // Turn 3 with B disabled and A idle must succeed on root A without 401 session lock blocking it
    leases.signals.lock().unwrap().clear();
    store.set_enabled(&b, false).await.unwrap();
    let mut r3 = provider
        .execute(make_turn(None), strict_smart("req_ts401_3"))
        .await
        .expect("healthy root A must remain usable after 401 on turn_state_preferred B");
    assert_eq!(r3.metadata().provider_account_id(), &a);
    while let Some(ev) = r3.next().await {
        ev.expect("turn 3 ok");
    }
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a)
    );
    server.verify().await;
}

#[tokio::test]
async fn turn_state_preferred_saturated_strict_handles_queue_and_no_queue_without_overwriting_root()
{
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };
    use gateway_core::concurrency::ConcurrencyQueuePolicy;

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_tssat_a", "acct_tssat_b", "acct_tssat_c"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            ["acct_tssat_a", "acct_tssat_b", "acct_tssat_c"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    // Only Turn 1 (on overflow owner) issues ts-sat-strict so fallback turns on A/C never re-own it
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-sat-strict")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tssat_1\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tssat_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tssat\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tssat\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let a = ProviderAccountId::new("acct_tssat_a").unwrap();
    let b = ProviderAccountId::new("acct_tssat_b").unwrap();
    let c = ProviderAccountId::new("acct_tssat_c").unwrap();
    let root_key = test_root_affinity_key("sess-ts-sat-strict", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let make_ctx =
        |req_id: &str, max_waiting: u32, trace: gateway_core::diagnostics::TraceContext| {
            AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new(req_id).unwrap(),
                    ClientApiKeyId::new("key_contract").unwrap(),
                )
                .with_trace(trace),
                NonZeroU32::new(1).unwrap(),
                SystemTime::now() + Duration::from_secs(5),
                AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                    .with_account_affinity(AccountAffinity::Strict)
                    .with_queue(ConcurrencyQueuePolicy {
                        max_waiting,
                        timeout: Duration::from_millis(80),
                    }),
                AccountAttemptContext::new(BTreeSet::new(), None, None)
                    .with_account_scope(scope.clone()),
                None,
                CancellationToken::new(),
            )
        };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-ts-sat-strict")),
            ("thread_id".to_owned(), json!("sess-ts-sat-strict")),
            (
                "opaque_request_headers".to_owned(),
                json!([["x-jx-client-tier", STANDARD.encode("auto")]]),
            ),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([
                    ["x-jx-client-tier", STANDARD.encode("auto")],
                    ["x-codex-turn-state", STANDARD.encode(ts)]
                ]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-ts-sat-strict",
                            "thread_id": "sess-ts-sat-strict"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // Turn 1 overflows A -> owner (B or C)
    let mut r1 = provider
        .clone()
        .execute(
            make_turn(None),
            make_ctx(
                "req_tssat_1",
                0,
                gateway_core::diagnostics::TraceContext::new("req_tssat_1"),
            ),
        )
        .await
        .unwrap();
    let owner = r1.metadata().provider_account_id().clone();
    let other = if owner == b { c.clone() } else { b.clone() };
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }

    // 1. Strict + max_waiting > 0: owner 满载、A/other 空闲时必须等待 owner（超时拒单而非横跳）
    {
        let mut signals = leases.signals.lock().unwrap();
        signals.clear();
        signals.insert(owner.clone(), make_signals(4, 0, None));
    }
    let queued_err = provider
        .clone()
        .execute(
            make_turn(Some("ts-sat-strict")),
            make_ctx(
                "req_tssat_wait",
                2,
                gateway_core::diagnostics::TraceContext::new("req_tssat_wait"),
            ),
        )
        .await
        .err()
        .expect("Strict + max_waiting > 0 must wait on saturated turn_state owner");
    assert_eq!(
        queued_err.kind(),
        ProviderErrorKind::ConcurrencyQueueTimeout
    );
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a)
    );

    // 2. Strict + max_waiting == 0: owner 满载但根 A 健康空闲 -> 回退到根 A（而非第三号 other）
    {
        let mut signals = leases.signals.lock().unwrap();
        signals.clear();
        signals.insert(owner.clone(), make_signals(4, 0, None));
        signals.insert(a.clone(), make_signals(0, 5, None));
    }
    let trace_fallback_a = gateway_core::diagnostics::TraceContext::new("req_tssat_fallback_a");
    let mut r2 = provider
        .clone()
        .execute(
            make_turn(Some("ts-sat-strict")),
            make_ctx("req_tssat_fallback_a", 0, trace_fallback_a.clone()),
        )
        .await
        .unwrap();
    assert_eq!(
        r2.metadata().provider_account_id(),
        &a,
        "Strict + max_waiting == 0 with saturated owner and healthy A must fall back to root A"
    );
    while let Some(ev) = r2.next().await {
        ev.expect("turn 2 ok");
    }
    let scope_a = trace_fallback_a
        .snapshot()
        .unwrap()
        .get("events")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["stage"] == "provider.request.account_scope")
        .unwrap()
        .clone();
    assert_eq!(scope_a["data"]["accountSwitch"], json!(false));
    assert_eq!(scope_a["data"]["foreignTurnState"], json!(true));
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a)
    );

    // 3. Strict + max_waiting == 0: owner 与 A 均满载，落到第三号 other，必须保留根绑定 A 不被改写成 A -> other
    {
        let mut signals = leases.signals.lock().unwrap();
        signals.clear();
        signals.insert(owner.clone(), make_signals(4, 0, None));
        signals.insert(a.clone(), make_signals(4, 0, None));
    }
    let trace_fallback_c = gateway_core::diagnostics::TraceContext::new("req_tssat_fallback_c");
    let mut r3 = provider
        .clone()
        .execute(
            make_turn(Some("ts-sat-strict")),
            make_ctx("req_tssat_fallback_c", 0, trace_fallback_c.clone()),
        )
        .await
        .unwrap();
    assert_eq!(r3.metadata().provider_account_id(), &other);
    while let Some(ev) = r3.next().await {
        ev.expect("turn 3 ok");
    }
    let scope_c = trace_fallback_c
        .snapshot()
        .unwrap()
        .get("events")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["stage"] == "provider.request.account_scope")
        .unwrap()
        .clone();
    assert_eq!(scope_c["data"]["accountSwitch"], json!(true));
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a),
        "Strict + max_waiting == 0 fallthrough to C must not overwrite root binding A -> C"
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert!(
        !requests[2].headers.contains_key("x-codex-turn-state"),
        "fallthrough to C must strip B's turn_state"
    );
    let b_session = requests[1]
        .headers
        .get("session-id")
        .and_then(|v| v.to_str().ok())
        .expect("B session-id");
    let c_session = requests[2]
        .headers
        .get("session-id")
        .and_then(|v| v.to_str().ok())
        .expect("C remapped session-id");
    assert_ne!(
        c_session, b_session,
        "fallthrough to C must remap session-id into C's isolated account scope"
    );
    server.verify().await;
}

#[tokio::test]
async fn turn_state_preferred_saturated_preferred_affinity_falls_back_to_root_and_preserves_binding()
 {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };
    use gateway_core::concurrency::ConcurrencyQueuePolicy;

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_tspref_a", "acct_tspref_b", "acct_tspref_c"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            ["acct_tspref_a", "acct_tspref_b", "acct_tspref_c"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    // Only Turn 1 (on overflow owner) issues ts-sat-pref so fallback turns on A/C never re-own it
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-sat-pref")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tspref_1\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tspref_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tspref\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tspref\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let a = ProviderAccountId::new("acct_tspref_a").unwrap();
    let b = ProviderAccountId::new("acct_tspref_b").unwrap();
    let c = ProviderAccountId::new("acct_tspref_c").unwrap();
    let root_key = test_root_affinity_key("sess-ts-sat-pref", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let make_ctx = |req_id: &str, mode: AccountAffinity| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(mode)
                .with_queue(ConcurrencyQueuePolicy {
                    max_waiting: 4,
                    timeout: Duration::from_millis(50),
                }),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-ts-sat-pref")),
            ("thread_id".to_owned(), json!("sess-ts-sat-pref")),
            (
                "opaque_request_headers".to_owned(),
                json!([["x-jx-client-tier", STANDARD.encode("auto")]]),
            ),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([
                    ["x-jx-client-tier", STANDARD.encode("auto")],
                    ["x-codex-turn-state", STANDARD.encode(ts)]
                ]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-ts-sat-pref",
                            "thread_id": "sess-ts-sat-pref"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // Turn 1 overflows A -> owner (B or C)
    let mut r1 = provider
        .clone()
        .execute(
            make_turn(None),
            make_ctx("req_tspref_1", AccountAffinity::Strict),
        )
        .await
        .unwrap();
    let owner = r1.metadata().provider_account_id().clone();
    let other = if owner == b { c.clone() } else { b.clone() };
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }

    // 1. Preferred 模式下 owner 满载、A 健康（即使 A 有更高 recentRequests）-> 必须回退到根 A 而非散落到 other
    {
        let mut signals = leases.signals.lock().unwrap();
        signals.clear();
        signals.insert(owner.clone(), make_signals(4, 0, None));
        signals.insert(a.clone(), make_signals(0, 8, None));
    }
    let mut r2 = provider
        .clone()
        .execute(
            make_turn(Some("ts-sat-pref")),
            make_ctx("req_tspref_2", AccountAffinity::Preferred),
        )
        .await
        .unwrap();
    assert_eq!(
        r2.metadata().provider_account_id(),
        &a,
        "Preferred mode must fall back to healthy bound root A when turn_state owner is saturated"
    );
    while let Some(ev) = r2.next().await {
        ev.expect("turn 2 ok");
    }

    // 2. Preferred 模式下 owner 与 A 均满载 -> 落到 other，但根绑定 A 仍不得被覆盖成 A -> other
    {
        let mut signals = leases.signals.lock().unwrap();
        signals.clear();
        signals.insert(owner.clone(), make_signals(4, 0, None));
        signals.insert(a.clone(), make_signals(4, 0, None));
    }
    let mut r3 = provider
        .clone()
        .execute(
            make_turn(Some("ts-sat-pref")),
            make_ctx("req_tspref_3", AccountAffinity::Preferred),
        )
        .await
        .unwrap();
    assert_eq!(r3.metadata().provider_account_id(), &other);
    while let Some(ev) = r3.next().await {
        ev.expect("turn 3 ok");
    }
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a),
        "Preferred fallthrough to C while healthy A is saturated must preserve root binding A"
    );
    server.verify().await;
}

#[tokio::test]
async fn turn_state_preferred_does_not_hijack_independent_child_binding() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_tschild_a", "acct_tschild_b", "acct_tschild_c"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            ["acct_tschild_a", "acct_tschild_b", "acct_tschild_c"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-owned-by-c")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tschild\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tschild\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let a = ProviderAccountId::new("acct_tschild_a").unwrap();
    let b = ProviderAccountId::new("acct_tschild_b").unwrap();
    let c = ProviderAccountId::new("acct_tschild_c").unwrap();
    let root_key = test_root_affinity_key("root-ts-child", "key_contract");
    let child_key =
        test_child_affinity_key("root-ts-child", "child-ts-independent", "key_contract");
    let seed_c_key = test_root_affinity_key("seed-c-session", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    affinity
        .bind(&provider_kind, &child_key, &b, Duration::from_secs(3600))
        .await
        .unwrap();
    affinity
        .bind(&provider_kind, &seed_c_key, &c, Duration::from_secs(3600))
        .await
        .unwrap();

    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_smart = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };

    // 1. 先经独立会话在 C 上签发并缓存 ts-owned-by-c -> C
    let seed_req = planned_request(
        "openai",
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object(
                "openai",
                json!({
                    "model": "gpt-5.4",
                    "input": "seed c",
                    "client_metadata": {
                        "session_id": "seed-c-session",
                        "thread_id": "seed-c-session"
                    }
                })
                .as_object()
                .unwrap()
                .clone(),
            )
            .unwrap()
            .with_context(Map::from_iter([
                ("use_websocket".to_owned(), json!(false)),
                ("session_id".to_owned(), json!("seed-c-session")),
                ("thread_id".to_owned(), json!("seed-c-session")),
            ])),
        )),
    );
    let mut r_seed = provider
        .clone()
        .execute(seed_req, strict_smart("req_tschild_seed"))
        .await
        .unwrap();
    assert_eq!(r_seed.metadata().provider_account_id(), &c);
    while let Some(ev) = r_seed.next().await {
        ev.expect("seed ok");
    }

    // 2. 已独立绑定到 B 的子线程携带归属 C 的 turn_state，必须留在 B 上不得被劫持到 C
    let child_req = planned_request(
        "openai",
        Operation::Generate(GenerateRequest::from_protocol_payload(
            ProtocolPayload::json_object(
                "openai",
                json!({
                    "model": "gpt-5.4",
                    "input": "child turn",
                    "client_metadata": {
                        "session_id": "root-ts-child",
                        "thread_id": "child-ts-independent"
                    }
                })
                .as_object()
                .unwrap()
                .clone(),
            )
            .unwrap()
            .with_context(Map::from_iter([
                ("use_websocket".to_owned(), json!(false)),
                ("session_id".to_owned(), json!("root-ts-child")),
                ("thread_id".to_owned(), json!("child-ts-independent")),
                ("turn_state".to_owned(), json!("ts-owned-by-c")),
                (
                    "opaque_request_headers".to_owned(),
                    json!([
                        ["x-openai-subagent", STANDARD.encode("explore")],
                        ["x-jx-client-tier", STANDARD.encode("auto")],
                        ["x-codex-turn-state", STANDARD.encode("ts-owned-by-c")]
                    ]),
                ),
            ])),
        )),
    );
    let mut r_child = provider
        .clone()
        .execute(child_req, strict_smart("req_tschild_turn"))
        .await
        .unwrap();
    assert_eq!(
        r_child.metadata().provider_account_id(),
        &b,
        "independent child binding B must not be hijacked by C's turn_state"
    );
    while let Some(ev) = r_child.next().await {
        ev.expect("child ok");
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        !requests[1].headers.contains_key("x-codex-turn-state"),
        "foreign C turn_state on child B must be stripped"
    );
    assert_eq!(
        affinity
            .load(&provider_kind, &child_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&b)
    );
    server.verify().await;
}

#[tokio::test]
async fn turn_state_preferred_reconciles_off_shift_retained_root_and_rejects_ineligible_owner() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
        duty::{AccountSchedules, OffShiftSession, SchedulePolicy},
    };
    use gateway_core::concurrency::ConcurrencyQueuePolicy;
    use gateway_core::routing::{AccountGroupId, RoutingGroupSnapshot};

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_tsshift_a", "acct_tsshift_b"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_tsshift_a").unwrap();
    let b = ProviderAccountId::new("acct_tsshift_b").unwrap();

    let server = MockServer::start().await;
    // Only Turn 1 (on B) issues ts-shift-b so subsequent turns on A never re-own it
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-shift-b")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tsshift_1\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tsshift_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tsshift\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tsshift\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(4)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let root_key = test_root_affinity_key("sess-ts-shift", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );

    let make_scope = |schedules: AccountSchedules, allow_b: bool| {
        let group_a = AccountGroupId::new("grp_000000000000000000000000000000a1").unwrap();
        let group_b = AccountGroupId::new("grp_000000000000000000000000000000b2").unwrap();
        let client_scope = if allow_b {
            ClientRoutingScope::all_accounts()
        } else {
            ClientRoutingScope::restricted(
                vec![RoutingGroupSnapshot::new(group_a.clone(), "Group A".into())],
                BTreeSet::from([group_a.clone()]),
                BTreeSet::from([provider_kind.clone()]),
            )
            .unwrap()
        };
        Arc::new(FrozenAccountScope::new(
            Arc::new(
                RuntimeAccountDirectory::new(BTreeMap::from([
                    (
                        a.clone(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::from([group_a])),
                    ),
                    (
                        b.clone(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::from([group_b])),
                    ),
                ]))
                .with_schedules(schedules),
            ),
            client_scope,
        ))
    };
    let make_ctx = |req_id: &str,
                    scope: Arc<FrozenAccountScope>,
                    excluded: BTreeSet<ProviderAccountId>,
                    max_waiting: u32| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(AccountAffinity::Strict)
                .with_queue(ConcurrencyQueuePolicy {
                    max_waiting,
                    timeout: Duration::from_millis(80),
                }),
            AccountAttemptContext::new(excluded, None, None).with_account_scope(scope),
            None,
            CancellationToken::new(),
        )
    };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-ts-shift")),
            ("thread_id".to_owned(), json!("sess-ts-shift")),
            (
                "opaque_request_headers".to_owned(),
                json!([["x-jx-client-tier", STANDARD.encode("auto")]]),
            ),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([
                    ["x-jx-client-tier", STANDARD.encode("auto")],
                    ["x-codex-turn-state", STANDARD.encode(ts)]
                ]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-ts-shift",
                            "thread_id": "sess-ts-shift"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // 1. Turn 1 临时溢出到 B 并签发 ts-shift-b -> B
    let all_on_duty = make_scope(AccountSchedules::default(), true);
    let mut r1 = provider
        .clone()
        .execute(
            make_turn(None),
            make_ctx("req_tsshift_1", all_on_duty.clone(), BTreeSet::new(), 0),
        )
        .await
        .unwrap();
    assert_eq!(r1.metadata().provider_account_id(), &b);
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }
    leases.signals.lock().unwrap().clear();

    // 2. 根 A 下班且 OffShiftSession::Keep，B 在班：prefer_retained_shift_owner 选 A，
    //    turn_state_preferred/preferred 必须与 A 对齐（不发生选 A 等 B 脑裂）
    let mut a_off_shift = AccountSchedules {
        policy: SchedulePolicy {
            enabled: true,
            off_shift_session: OffShiftSession::Keep,
            early_finish: false,
            limit_percent: 80,
        },
        ..AccountSchedules::default()
    };
    a_off_shift.accounts.insert(a.as_str().to_owned(), vec![]);
    let scope_a_off = make_scope(a_off_shift, true);
    let mut r2 = provider
        .clone()
        .execute(
            make_turn(Some("ts-shift-b")),
            make_ctx("req_tsshift_2", scope_a_off.clone(), BTreeSet::new(), 0),
        )
        .await
        .unwrap();
    assert_eq!(
        r2.metadata().provider_account_id(),
        &a,
        "retained off-shift root A must take precedence over B's turn_state"
    );
    while let Some(ev) = r2.next().await {
        ev.expect("turn 2 ok");
    }

    // 2b. 当离班保留的 A 满载且不可溢出（Sticky）、max_waiting > 0、B 空闲时，
    //     preferred_wait 必须等待 A（超时拒单而非因 preferred=B 脑裂漏等打到 B）
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(4, 0, None));
    let wait_a_ctx = AttemptContext::new(
        RequestAttemptContext::new(
            ModelRequestId::new("req_tsshift_wait_a").unwrap(),
            ClientApiKeyId::new("key_contract").unwrap(),
        ),
        NonZeroU32::new(1).unwrap(),
        SystemTime::now() + Duration::from_secs(5),
        AccountSelectionPolicy::new(RotationStrategy::Sticky, NonZeroU32::new(4).unwrap())
            .with_account_affinity(AccountAffinity::Strict)
            .with_queue(ConcurrencyQueuePolicy {
                max_waiting: 2,
                timeout: Duration::from_millis(80),
            }),
        AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope_a_off),
        None,
        CancellationToken::new(),
    );
    let wait_a_err = provider
        .clone()
        .execute(make_turn(Some("ts-shift-b")), wait_a_ctx)
        .await
        .err()
        .expect("saturated retained off-shift root A must queue on A instead of spilling to B");
    assert_eq!(
        wait_a_err.kind(),
        ProviderErrorKind::ConcurrencyQueueTimeout
    );
    leases.signals.lock().unwrap().clear();

    // 3. B 被 excluded 时忽略 turn_state_preferred，回落到根 A
    let mut r3 = provider
        .clone()
        .execute(
            make_turn(Some("ts-shift-b")),
            make_ctx(
                "req_tsshift_excl",
                all_on_duty.clone(),
                BTreeSet::from([b.clone()]),
                0,
            ),
        )
        .await
        .unwrap();
    assert_eq!(r3.metadata().provider_account_id(), &a);
    while let Some(ev) = r3.next().await {
        ev.expect("excluded ok");
    }

    // 4. B 下班（OffDuty）时忽略 turn_state_preferred，回落到根 A
    let mut b_off_shift = AccountSchedules {
        policy: SchedulePolicy {
            enabled: true,
            off_shift_session: OffShiftSession::Keep,
            early_finish: false,
            limit_percent: 80,
        },
        ..AccountSchedules::default()
    };
    b_off_shift.accounts.insert(b.as_str().to_owned(), vec![]);
    let scope_b_off = make_scope(b_off_shift, true);
    let mut r4 = provider
        .clone()
        .execute(
            make_turn(Some("ts-shift-b")),
            make_ctx("req_tsshift_boff", scope_b_off, BTreeSet::new(), 0),
        )
        .await
        .unwrap();
    assert_eq!(r4.metadata().provider_account_id(), &a);
    while let Some(ev) = r4.next().await {
        ev.expect("b off-shift ok");
    }

    // 5. B 超出 client account_scope 时忽略 turn_state_preferred，回落到根 A
    let scope_only_a = make_scope(AccountSchedules::default(), false);
    let mut r5 = provider
        .clone()
        .execute(
            make_turn(Some("ts-shift-b")),
            make_ctx("req_tsshift_scope", scope_only_a, BTreeSet::new(), 0),
        )
        .await
        .unwrap();
    assert_eq!(r5.metadata().provider_account_id(), &a);
    while let Some(ev) = r5.next().await {
        ev.expect("out of scope ok");
    }

    server.verify().await;
}

#[tokio::test]
async fn turn_state_preferred_bypasses_warm_scheduling_projection_for_newly_available_owner() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_tsproj_a", "acct_tsproj_b"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }
    let provider_kind = ProviderKind::new("openai").unwrap();
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(RuntimeAccountDirectory::new(
            ["acct_tsproj_a", "acct_tsproj_b"]
                .into_iter()
                .map(|id| {
                    (
                        ProviderAccountId::new(id).unwrap(),
                        RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                    )
                })
                .collect(),
        )),
        ClientRoutingScope::all_accounts(),
    ));
    let server = MockServer::start().await;
    // Only Turn 1 (on B) issues ts-proj-b so warm-up Turn on A never overwrites its owner
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-proj-b")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tsproj_1\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tsproj_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_tsproj\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_tsproj\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(2)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let a = ProviderAccountId::new("acct_tsproj_a").unwrap();
    let b = ProviderAccountId::new("acct_tsproj_b").unwrap();
    let root_key = test_root_affinity_key("sess-ts-proj", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(1, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );
    let strict_smart = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-ts-proj")),
            ("thread_id".to_owned(), json!("sess-ts-proj")),
            (
                "opaque_request_headers".to_owned(),
                json!([["x-jx-client-tier", STANDARD.encode("auto")]]),
            ),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([
                    ["x-jx-client-tier", STANDARD.encode("auto")],
                    ["x-codex-turn-state", STANDARD.encode(ts)]
                ]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-ts-proj",
                            "thread_id": "sess-ts-proj"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // 1. Turn 1 溢出到 B 并缓存 ts-proj-b -> B
    let mut r1 = provider
        .clone()
        .execute(make_turn(None), strict_smart("req_tsproj_1"))
        .await
        .unwrap();
    assert_eq!(r1.metadata().provider_account_id(), &b);
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }

    // 2. 停用 B 并在根 A 上跑一次无 turn_state 请求，把“B 不可用”写入 200ms 调度投影缓存
    leases.signals.lock().unwrap().clear();
    store.set_enabled(&b, false).await.unwrap();
    let mut r_warm = provider
        .clone()
        .execute(make_turn(None), strict_smart("req_tsproj_warm"))
        .await
        .unwrap();
    assert_eq!(r_warm.metadata().provider_account_id(), &a);
    while let Some(ev) = r_warm.next().await {
        ev.expect("warm ok");
    }

    // 3. 在 200ms 投影缓存仍然有效期内立刻恢复 B，并携带 ts-proj-b 请求：
    //    必须绕过过期投影发现新恢复的 B，直接命中 B 并保留出站 x-codex-turn-state
    store.set_enabled(&b, true).await.unwrap();
    let mut r2 = provider
        .clone()
        .execute(make_turn(Some("ts-proj-b")), strict_smart("req_tsproj_2"))
        .await
        .unwrap();
    assert_eq!(
        r2.metadata().provider_account_id(),
        &b,
        "verified turn_state owner must bypass stale warm scheduling_projection and reach recovered B"
    );
    while let Some(ev) = r2.next().await {
        ev.expect("turn 2 ok");
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2]
            .headers
            .get("x-codex-turn-state")
            .and_then(|v| v.to_str().ok()),
        Some("ts-proj-b")
    );
    server.verify().await;
}

#[tokio::test]
async fn soft_rest_root_preserves_verified_turn_state_owner_and_outbound_header() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountRestSnapshot, AccountRestState,
        AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_srts_a", "acct_srts_b"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }

    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_srts_a").unwrap();
    let b = ProviderAccountId::new("acct_srts_b").unwrap();
    let now = SystemTime::now();

    let mut rest_map = BTreeMap::new();
    rest_map.insert(
        a.clone(),
        AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(20 * 60)).into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some("cap_24h_requests".to_owned()),
            ..Default::default()
        },
    );
    let scope = Arc::new(FrozenAccountScope::new(
        Arc::new(
            RuntimeAccountDirectory::new(
                [a.clone(), b.clone()]
                    .into_iter()
                    .map(|id| {
                        (
                            id,
                            RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                        )
                    })
                    .collect(),
            )
            .with_rest_states(AccountRestSnapshot::new(rest_map)),
        ),
        ClientRoutingScope::all_accounts(),
    ));

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .insert_header("x-codex-turn-state", "ts-sr-b")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_srts_1\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_srts_1\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_srts_2\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_srts_2\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(1)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let root_key = test_root_affinity_key("sess-sr-ts", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    // 软休眠根 A 并发降为 75%（4 -> 3）满载时触发临时溢出到活跃健康号 B
    leases
        .signals
        .lock()
        .unwrap()
        .insert(a.clone(), make_signals(3, 0, None));
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );

    let make_ctx = |req_id: &str| {
        AttemptContext::new(
            RequestAttemptContext::new(
                ModelRequestId::new(req_id).unwrap(),
                ClientApiKeyId::new("key_contract").unwrap(),
            ),
            NonZeroU32::new(1).unwrap(),
            SystemTime::now() + Duration::from_secs(5),
            AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                .with_account_affinity(AccountAffinity::Strict),
            AccountAttemptContext::new(BTreeSet::new(), None, None)
                .with_account_scope(scope.clone()),
            None,
            CancellationToken::new(),
        )
    };
    let make_turn = |turn_state: Option<&str>| {
        let mut ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!("sess-sr-ts")),
            ("thread_id".to_owned(), json!("sess-sr-ts")),
        ]);
        if let Some(ts) = turn_state {
            ctx.insert("turn_state".to_owned(), json!(ts));
            ctx.insert(
                "opaque_request_headers".to_owned(),
                json!([["x-codex-turn-state", STANDARD.encode(ts)]]),
            );
        }
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": "sess-sr-ts",
                            "thread_id": "sess-sr-ts"
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // Turn 1: 根 A 软休眠且满载（2/2）-> 溢出到 B 并返回 x-codex-turn-state: ts-sr-b
    let mut r1 = provider
        .clone()
        .execute(make_turn(None), make_ctx("req_srts_1"))
        .await
        .unwrap();
    assert_eq!(r1.metadata().provider_account_id(), &b);
    while let Some(ev) = r1.next().await {
        ev.expect("turn 1 ok");
    }

    // Turn 2: A 仍有空槽但仍处于软休眠；携带 B 签发的 ts-sr-b 时必须继续锁在 B 且保留出站 x-codex-turn-state
    leases.signals.lock().unwrap().clear();
    let mut r2 = provider
        .clone()
        .execute(make_turn(Some("ts-sr-b")), make_ctx("req_srts_2"))
        .await
        .unwrap();
    assert_eq!(
        r2.metadata().provider_account_id(),
        &b,
        "soft-resting root A must not override verified turn_state owner B"
    );
    while let Some(ev) = r2.next().await {
        ev.expect("turn 2 ok");
    }

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1]
            .headers
            .get("x-codex-turn-state")
            .and_then(|v| v.to_str().ok()),
        Some("ts-sr-b"),
        "outbound x-codex-turn-state must be preserved without account_switch"
    );
    assert_eq!(
        affinity
            .load(&provider_kind, &root_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a),
        "root session binding should remain on A during turn_state borrow"
    );
    server.verify().await;
}

#[tokio::test]
async fn soft_rest_keeps_bound_root_skips_new_session_fallback_claim_and_updates_migration_binding()
{
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountRestSnapshot, AccountRestState,
        AccountSelectionPolicy, RotationStrategy,
    };

    let store = Arc::new(MemoryAccountStore::default());
    create_account(&store, "acct_sr_a").await;
    create_account(&store, "acct_sr_b").await;
    store.set_scheduling(
        "acct_sr_a",
        AccountConcurrencyLimit::new(4),
        AccountWeight::new(1).unwrap(),
    );
    store.set_scheduling(
        "acct_sr_b",
        AccountConcurrencyLimit::new(4),
        AccountWeight::new(10).unwrap(),
    );

    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_sr_a").unwrap();
    let b = ProviderAccountId::new("acct_sr_b").unwrap();
    let now = SystemTime::now();

    let make_scope = |both_resting: bool| {
        let mut rest_map = BTreeMap::new();
        let resting_state = AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(20 * 60)).into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some("cap_24h_requests".to_owned()),
            ..Default::default()
        };
        rest_map.insert(a.clone(), resting_state.clone());
        if both_resting {
            rest_map.insert(b.clone(), resting_state);
        }
        Arc::new(FrozenAccountScope::new(
            Arc::new(
                RuntimeAccountDirectory::new(
                    [a.clone(), b.clone()]
                        .into_iter()
                        .map(|id| {
                            (
                                id,
                                RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                            )
                        })
                        .collect(),
                )
                .with_rest_states(AccountRestSnapshot::new(rest_map)),
            ),
            ClientRoutingScope::all_accounts(),
        ))
    };

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_sr_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_sr_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(4)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let root_key = test_root_affinity_key("sess-sr-keep", "key_contract");
    affinity
        .bind(&provider_kind, &root_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let migration_key = test_root_affinity_key("sess-sr-mig", "key_contract");
    affinity
        .bind(
            &provider_kind,
            &migration_key,
            &a,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();

    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases,
    );

    let make_ctx =
        |req_id: &str, scope: Arc<FrozenAccountScope>, cont: Option<ContinuationBinding>| {
            let ctx = AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new(req_id).unwrap(),
                    ClientApiKeyId::new("key_contract").unwrap(),
                ),
                NonZeroU32::new(1).unwrap(),
                SystemTime::now() + Duration::from_secs(5),
                AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                    .with_account_affinity(AccountAffinity::Strict),
                AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
                cont.clone(),
                CancellationToken::new(),
            );
            if cont.is_some() {
                ctx.with_continuation_attempt(ContinuationAttempt::Native)
            } else {
                ctx
            }
        };
    let make_stateless = |session_id: &str| {
        let ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!(session_id)),
            ("thread_id".to_owned(), json!(session_id)),
        ]);
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": session_id,
                            "thread_id": session_id
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // 1. 已移除 15m soft_rest_past_grace 排空：软休眠 20m 且有空余折半并发槽的根 A 继续服务原绑定会话
    let mut r1 = provider
        .clone()
        .execute(
            make_stateless("sess-sr-keep"),
            make_ctx("req_sr_keep_1", make_scope(false), None),
        )
        .await
        .unwrap();
    assert_eq!(
        r1.metadata().provider_account_id(),
        &a,
        "bound session on soft-resting healthy root A should stay on A without 15m drain"
    );
    while let Some(ev) = r1.next().await {
        ev.expect("keep ok");
    }

    // 2. 全池软休眠下纯新会话（binding.is_none()）借号成功且仅落 15m 短 TTL 软绑定（避免高峰逐轮漂移，也不焊死 3h）
    let mut r2 = provider
        .clone()
        .execute(
            make_stateless("sess-sr-fallback"),
            make_ctx("req_sr_fallback_1", make_scope(true), None),
        )
        .await
        .unwrap();
    let borrowed_acct = r2.metadata().provider_account_id().clone();
    while let Some(ev) = r2.next().await {
        ev.expect("fallback ok");
    }
    let fallback_key = test_root_affinity_key("sess-sr-fallback", "key_contract");
    let fallback_binding = affinity.load(&provider_kind, &fallback_key).await.unwrap();
    assert_eq!(
        fallback_binding.as_ref(),
        Some(&borrowed_acct),
        "emergency soft-rest fallback must persist a short soft binding to prevent per-turn thrashing"
    );
    assert_eq!(
        affinity.renewal_ttls().last().copied(),
        Some(Duration::from_secs(15 * 60)),
        "emergency soft-rest fallback binding must be capped to 15m short TTL"
    );

    // 3. UnavailableMigration（原绑定号 A 停用，剩余号 B 软休眠）：借用 B 后必须更新根绑定为 B，
    //    第 2 轮携带 previous_response_id 正常续接在 B，绝不报 ContinuationOwnerChanged
    store.set_enabled(&a, false).await.unwrap();
    let both_resting_scope = make_scope(true);
    let mut r3 = provider
        .clone()
        .execute(
            make_stateless("sess-sr-mig"),
            make_ctx("req_sr_mig_1", both_resting_scope.clone(), None),
        )
        .await
        .unwrap();
    assert_eq!(r3.metadata().provider_account_id(), &b);
    while let Some(ev) = r3.next().await {
        ev.expect("mig turn 1 ok");
    }
    assert_eq!(
        affinity
            .load(&provider_kind, &migration_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&b),
        "UnavailableMigration onto a soft-resting fallback account must update root binding to B"
    );

    let cont_pin = ContinuationBinding::Pinned(NativeContinuationPin::new(
        PreviousResponseId::new("resp_sr_ok"),
        PreviousResponseId::new("resp_sr_ok"),
        ClientApiKeyId::new("key_contract").unwrap(),
        provider_kind.clone(),
        b.clone(),
    ));
    let mut r4 = provider
        .clone()
        .execute(
            make_stateless("sess-sr-mig"),
            make_ctx("req_sr_mig_2", both_resting_scope, Some(cont_pin)),
        )
        .await
        .expect("turn 2 native continuation on migrated soft-resting B must not fail with ContinuationOwnerChanged");
    assert_eq!(r4.metadata().provider_account_id(), &b);
    while let Some(ev) = r4.next().await {
        ev.expect("mig turn 2 ok");
    }

    server.verify().await;
}

#[tokio::test]
async fn soft_rest_fallback_unifies_concurrency_across_bound_native_and_saturated_active_pool() {
    use gateway_core::account::{
        AccountAffinity, AccountConcurrencyLimit, AccountRestSnapshot, AccountRestState,
        AccountSelectionPolicy, RotationStrategy,
    };
    use gateway_core::concurrency::ConcurrencyQueuePolicy;

    let store = Arc::new(MemoryAccountStore::default());
    for id in ["acct_srf_a", "acct_srf_b"] {
        create_account(&store, id).await;
        store.set_scheduling(id, AccountConcurrencyLimit::new(4), AccountWeight::DEFAULT);
    }

    let provider_kind = ProviderKind::new("openai").unwrap();
    let a = ProviderAccountId::new("acct_srf_a").unwrap();
    let b = ProviderAccountId::new("acct_srf_b").unwrap();
    let now = SystemTime::now();

    let make_scope = |b_resting: bool| {
        let mut rest_map = BTreeMap::new();
        let resting_state = AccountRestState {
            rest_started_at: Some((now - Duration::from_secs(10 * 60)).into()),
            rest_until: Some((now + Duration::from_secs(3600)).into()),
            rest_reason: Some("cap_24h_requests".to_owned()),
            ..Default::default()
        };
        rest_map.insert(a.clone(), resting_state.clone());
        if b_resting {
            rest_map.insert(b.clone(), resting_state);
        }
        Arc::new(FrozenAccountScope::new(
            Arc::new(
                RuntimeAccountDirectory::new(
                    [a.clone(), b.clone()]
                        .into_iter()
                        .map(|id| {
                            (
                                id,
                                RuntimeAccount::new(provider_kind.clone(), BTreeSet::new()),
                            )
                        })
                        .collect(),
                )
                .with_rest_states(AccountRestSnapshot::new(rest_map)),
            ),
            ClientRoutingScope::all_accounts(),
        ))
    };

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_srf_ok\",\"model\":\"gpt-5.4\"}}\n\n",
                    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_srf_ok\",\"model\":\"gpt-5.4\",\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
                )),
        )
        .expect(3)
        .mount(&server)
        .await;

    let affinity = Arc::new(MemorySessionAffinity::default());
    let bound_key = test_root_affinity_key("sess-srf-bound", "key_contract");
    affinity
        .bind(&provider_kind, &bound_key, &a, Duration::from_secs(3600))
        .await
        .unwrap();
    let leases = Arc::new(TestLeaseCoordinator::default());
    let provider = provider_with_affinity_and_base_url_and_leases(
        &store,
        affinity.clone(),
        server.uri(),
        leases.clone(),
    );

    let make_ctx =
        |req_id: &str, scope: Arc<FrozenAccountScope>, cont: Option<ContinuationBinding>| {
            let ctx = AttemptContext::new(
                RequestAttemptContext::new(
                    ModelRequestId::new(req_id).unwrap(),
                    ClientApiKeyId::new("key_contract").unwrap(),
                ),
                NonZeroU32::new(1).unwrap(),
                SystemTime::now() + Duration::from_secs(5),
                AccountSelectionPolicy::new(RotationStrategy::Smart, NonZeroU32::new(4).unwrap())
                    .with_account_affinity(AccountAffinity::Strict)
                    .with_queue(ConcurrencyQueuePolicy {
                        max_waiting: 0,
                        timeout: Duration::from_millis(50),
                    }),
                AccountAttemptContext::new(BTreeSet::new(), None, None).with_account_scope(scope),
                cont.clone(),
                CancellationToken::new(),
            );
            if cont.is_some() {
                ctx.with_continuation_attempt(ContinuationAttempt::Native)
            } else {
                ctx
            }
        };
    let make_req = |session_id: &str| {
        let ctx = Map::from_iter([
            ("use_websocket".to_owned(), json!(false)),
            ("session_id".to_owned(), json!(session_id)),
            ("thread_id".to_owned(), json!(session_id)),
        ]);
        planned_request(
            "openai",
            Operation::Generate(GenerateRequest::from_protocol_payload(
                ProtocolPayload::json_object(
                    "openai",
                    json!({
                        "model": "gpt-5.4",
                        "input": "hello",
                        "client_metadata": {
                            "session_id": session_id,
                            "thread_id": session_id
                        }
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                )
                .unwrap()
                .with_context(ctx),
            )),
        )
    };

    // 1. 全池软休眠且 A、B 均已达软休眠 75% 并发（3/4）：
    //    老绑定会话与原生续接（pinned_account）均与新会话同口径解除降并发（按满并发 4 放行，不被饿死）
    {
        let mut sigs = leases.signals.lock().unwrap();
        sigs.insert(a.clone(), make_signals(3, 0, None));
        sigs.insert(b.clone(), make_signals(3, 0, None));
    }
    let all_resting = make_scope(true);
    let mut r_bound = provider
        .clone()
        .execute(
            make_req("sess-srf-bound"),
            make_ctx("req_srf_bound", all_resting.clone(), None),
        )
        .await
        .expect("bound session must not be halved when entire pool is soft-resting");
    assert_eq!(r_bound.metadata().provider_account_id(), &a);
    while let Some(ev) = r_bound.next().await {
        ev.expect("bound ok");
    }

    let pin_a = ContinuationBinding::Pinned(NativeContinuationPin::new(
        PreviousResponseId::new("resp_srf_prev"),
        PreviousResponseId::new("resp_srf_prev"),
        ClientApiKeyId::new("key_contract").unwrap(),
        provider_kind.clone(),
        a.clone(),
    ));
    let mut r_native = provider
        .clone()
        .execute(
            make_req("sess-srf-bound"),
            make_ctx("req_srf_native_all_rest", all_resting, Some(pin_a.clone())),
        )
        .await
        .expect("native continuation must not be halved when entire pool is soft-resting");
    assert_eq!(r_native.metadata().provider_account_id(), &a);
    while let Some(ev) = r_native.next().await {
        ev.expect("native ok");
    }

    // 2. 对照：当活跃号 B 有空余容量（0/4）时，软休眠 A 上的原生续接仍按 75% 并发 3 限流
    {
        let mut sigs = leases.signals.lock().unwrap();
        sigs.clear();
        sigs.insert(a.clone(), make_signals(3, 0, None));
    }
    let one_active = make_scope(false);
    let native_halved_err = provider
        .clone()
        .execute(
            make_req("sess-srf-bound"),
            make_ctx("req_srf_native_halved", one_active.clone(), Some(pin_a)),
        )
        .await
        .err()
        .expect("native continuation on soft-resting A must stay halved when active peer B has capacity");
    assert_eq!(
        native_halved_err.kind(),
        ProviderErrorKind::AccountCapacityUnavailable
    );

    // 3. 容量悬崖：1 满载活跃号 B（4/4）+ 1 空闲休眠号 A（0/4）-> 纯新会话可借用空闲休眠号 A 且不落长绑定
    {
        let mut sigs = leases.signals.lock().unwrap();
        sigs.clear();
        sigs.insert(b.clone(), make_signals(4, 0, None));
    }
    let mut r_cliff = provider
        .clone()
        .execute(
            make_req("sess-srf-cliff"),
            make_ctx("req_srf_cliff", one_active, None),
        )
        .await
        .expect("new session should borrow idle soft-resting A when active peer B is saturated");
    assert_eq!(r_cliff.metadata().provider_account_id(), &a);
    while let Some(ev) = r_cliff.next().await {
        ev.expect("cliff ok");
    }
    let cliff_key = test_root_affinity_key("sess-srf-cliff", "key_contract");
    assert_eq!(
        affinity
            .load(&provider_kind, &cliff_key)
            .await
            .unwrap()
            .as_ref(),
        Some(&a),
        "borrowing idle soft-resting A under active saturation writes a 15m short soft binding"
    );
    assert_eq!(
        affinity.renewal_ttls().last().copied(),
        Some(Duration::from_secs(15 * 60)),
        "borrowing idle soft-resting A must cap TTL to 15m instead of full sticky TTL"
    );

    server.verify().await;
}
