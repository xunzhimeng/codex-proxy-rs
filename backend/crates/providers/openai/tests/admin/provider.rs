//! 验证 ProviderAdmin 端口的授权、账号和管理合同

use super::*;

#[tokio::test]
async fn registered_privacy_compiler_and_preview_apply_the_same_policy() {
    use crate::transport::privacy::{policy, rule};
    use gateway_admin::ports::provider::ProviderAdminRegistry;
    use gateway_core::settings::privacy::{PrivacyAction, PrivacyPreviewRequest, PrivacyScope};

    let bundle = provider_openai::initialize(
        valid_config().config,
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let registry = ProviderAdminRegistry::new([bundle.admin.clone()]).unwrap();
    let policy = policy(vec![rule(
        PrivacyScope::RequestBody,
        "$.private",
        PrivacyAction::RemoveField,
    )]);
    let mut body = json!({"private": "sample", "keep": true});
    let compiled = registry
        .privacy_compiler()
        .unwrap()
        .compile(&policy)
        .unwrap();
    let preview = bundle
        .admin
        .privacy_policy()
        .unwrap()
        .preview(PrivacyPreviewRequest {
            policy,
            body: body.clone(),
            headers: Default::default(),
            turn_metadata: None,
        })
        .unwrap();
    let outcomes = compiled
        .apply(&mut body, &mut Default::default(), &mut None, None, &|| {
            false
        })
        .unwrap();
    assert_eq!(body, json!({"keep": true}));
    assert_eq!(body, preview.body);
    assert_eq!(outcomes, preview.outcomes);
}

#[tokio::test]
async fn plan_display_uses_pro_short_names_and_codex_status_labels_for_other_known_plans() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let admin = bundle.admin.clone();
    for (raw, display) in [
        ("prolite", "ProLite"),
        ("pro", "Pro"),
        ("promax", "ProMax"),
        ("free", "Free"),
        ("go", "Go"),
        ("plus", "Plus"),
        ("team", "Business"),
        ("self_serve_business_prolite", "Business Premium"),
        ("self_serve_business_usage_based", "Business"),
        ("business", "Enterprise"),
        ("ent26", "Enterprise"),
        ("enterprise", "Enterprise"),
        ("hc", "Enterprise"),
        ("enterprise_cbp_automation", "Enterprise (Automation)"),
        ("enterprise_cbp_usage_based", "Enterprise"),
        ("edu", "Edu"),
        ("education", "Edu"),
        ("edu_plus", "Edu Plus"),
        ("edu_pro", "Edu Pro"),
        ("sci", "Academic Researchers"),
        ("sci_plus", "Academic Researchers Plus"),
        ("SCI_PLUS", "Academic Researchers Plus"),
        ("Future_Plan", "Future_Plan"),
    ] {
        assert_eq!(
            admin.plan_type_display(raw).as_deref(),
            Some(display),
            "{raw}"
        );
    }
}

#[tokio::test]
async fn account_capabilities_distinguish_oauth_siwc_api_key_and_unknown_credentials() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let provider = bundle.admin.clone();
    for (kind, direct) in [
        ("oauth", true),
        ("siwc", true),
        ("api_key", false),
        ("unknown", false),
    ] {
        assert_eq!(bundle.core.is_direct_account(kind), direct);
        assert_eq!(provider.is_direct_account(kind), direct);
    }
    assert!(!provider.supports_peer_connection("siwc"));
    let id = ProviderAccountId::new("acct_capabilities").unwrap();
    let oauth = provider.account_capabilities(&id, "oauth");
    assert!(
        oauth.quota
            && oauth.quota_refresh
            && oauth.quota_forecast
            && oauth.profile
            && oauth.subscription
            && oauth.avatar
            && oauth.reset_credits
            && oauth.consume_reset_credit
    );
    assert!(
        oauth.credential_refresh
            && oauth.reauthorize
            && oauth.credential_export
            && oauth.model_catalog_download
    );
    let siwc = provider.account_capabilities(&id, "siwc");
    assert!(siwc.credential_refresh && siwc.reauthorize && siwc.credential_export);
    assert!(!siwc.quota && !siwc.quota_refresh);
    assert_eq!(
        provider.account_capabilities(&id, "api_key"),
        gateway_admin::model::accounts::ProviderAccountCapabilities {
            credential_export: true,
            ..Default::default()
        }
    );
    assert_eq!(
        provider.account_capabilities(&id, "unknown"),
        Default::default()
    );
}

#[tokio::test]
async fn custom_identity_preview_and_dashboard_share_the_exact_request_profile() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let provider = bundle.admin.clone();
    let user_agent =
        "codex_exec/0.156.1 (Ubuntu 24.4.0; x86_64) xterm-256color (codex_exec; 0.156.1)";
    let configuration = OpaqueProviderData::new(
        json!({"mode":"custom", "userAgent":user_agent})
            .as_object()
            .unwrap()
            .clone(),
    );
    let preview = provider.preview_client_profile(&configuration).unwrap();
    let dashboard = provider.configured_wire_profile(&configuration).unwrap();
    assert_eq!(preview.expose_to_provider()["userAgent"], user_agent);
    assert_eq!(dashboard.user_agent, user_agent);
    assert_eq!(dashboard.product, "codex_exec");
    assert_eq!(dashboard.version, "0.156.1");
    assert!(dashboard.verified_at.is_none());
    assert!(dashboard.release.is_none());
    assert_ne!(
        provider.dashboard_wire_profile().unwrap().user_agent,
        user_agent
    );
}

#[tokio::test]
async fn installation_seed_is_optional_and_validated_only_for_key_profiles() {
    let bundle = provider_openai::initialize(
        valid_config().config,
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let provider = bundle.admin.clone();
    assert!(provider.supports_installation_seed());
    let id = "3B11BC82-C666-417D-B9FF-2A34FD040385";
    for (value, valid) in [
        (json!(id), true),
        (json!(null), true),
        (json!(""), true),
        (json!(id.replace('-', "")), false),
        (json!("bad"), false),
        (json!(42), false),
    ] {
        let configuration = OpaqueProviderData::new(
            json!({
                "mode": "custom", "userAgent": "codex-tui/1.0.0", "installationSeed": value
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let preview = provider.preview_key_client_profile(&configuration, None);
        assert_eq!(preview.is_ok(), valid);
        if value == id {
            assert_eq!(
                preview.unwrap().expose_to_provider()["configuration"]["installationSeed"],
                id.to_lowercase()
            );
            assert!(provider.preview_client_profile(&configuration).is_err());
        }
    }
    let doc =
        |value: serde_json::Value| OpaqueProviderData::new(value.as_object().unwrap().clone());
    let global = doc(json!({"mode": "custom", "userAgent": "codex-tui/2.0.0"}));
    let key = doc(json!({"inherit":{"installationSeed":id}}));
    let preview = provider
        .preview_key_client_profile(&key, Some(&global))
        .unwrap()
        .into_inner();
    assert_eq!(preview["userAgent"], "codex-tui/2.0.0");
    assert_eq!(
        preview["configuration"]["installationSeed"],
        id.to_lowercase()
    );
    let options = provider.client_profile_options().unwrap();
    let pass = doc(options.expose_to_provider()["passthroughConfiguration"].clone());
    let preview = provider
        .preview_key_client_profile(&key, Some(&pass))
        .unwrap()
        .into_inner();
    assert_eq!(
        preview["configuration"],
        json!({"mode":"passthrough","installationSeed":id.to_lowercase()})
    );
    assert_eq!(preview["versionSource"], "passthrough");
    assert_eq!(preview.get("userAgent"), Some(&serde_json::Value::Null));
    assert!(
        provider
            .configured_wire_profile(&pass)
            .unwrap()
            .release
            .is_none()
    );
    assert!(
        provider
            .preview_client_profile(&doc(json!({"mode":"passthrough","userAgent":"other"})))
            .is_err()
    );
    assert!(provider.preview_client_profile(&key).is_err());
    assert!(
        provider
            .preview_key_client_profile(
                &doc(json!({"inherit":{"userAgent":"other"}})),
                Some(&global)
            )
            .is_err()
    );
}

#[tokio::test]
async fn openai_bundle_exposes_one_core_provider_and_drains_worker_contributions_once() {
    let config = valid_config();
    let mut bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");

    assert_eq!(bundle.core.clone().name(), "openai");
    assert_eq!(bundle.admin.provider_kind().as_str(), "openai");
    let contributions = std::mem::take(&mut bundle.workers);
    assert_eq!(contributions.len(), 8);
    assert!(
        contributions
            .iter()
            .any(|item| item.kind() == WorkerKind::OAuthRefresh)
    );
    assert!(
        contributions
            .iter()
            .any(|item| item.kind() == WorkerKind::QuotaCatalogHealth)
    );
    let release_worker = contributions
        .iter()
        .find_map(|contribution| match contribution {
            WorkerContribution::Registration(registration)
                if registration.id.owner() == "openai-desktop-release" =>
            {
                Some(registration)
            }
            WorkerContribution::Registration(_) | WorkerContribution::Disabled { .. } => None,
        })
        .expect("Desktop release worker");
    assert_eq!(release_worker.id.kind(), WorkerKind::QuotaCatalogHealth);
    let WorkerRunnable::Scheduled { schedule, .. } = &release_worker.runnable else {
        panic!("Desktop release worker must be scheduled");
    };
    assert_eq!(schedule.interval(), APPCAST_POLL_INTERVAL);
    for (owner, interval) in [
        ("openai-cli-release", APPCAST_POLL_INTERVAL),
        ("openai-platform-desktop-release", APPCAST_POLL_INTERVAL),
        ("openai", Duration::from_secs(30)),
        ("openai-account-warmup", Duration::from_secs(30)),
        (
            "openai-model-catalog",
            config.config.quota_refresh_policy().interval(),
        ),
    ] {
        let schedule = contributions
            .iter()
            .find_map(|contribution| match contribution {
                WorkerContribution::Registration(registration)
                    if registration.id.kind() == WorkerKind::QuotaCatalogHealth
                        && registration.id.owner() == owner =>
                {
                    match &registration.runnable {
                        WorkerRunnable::Scheduled { schedule, .. } => Some(schedule),
                        WorkerRunnable::Daemon { .. } => None,
                    }
                }
                _ => None,
            })
            .expect("quota/catalog scheduled worker");
        assert_eq!(schedule.interval(), interval, "{owner}");
    }
    assert!(contributions.iter().any(|contribution| {
        matches!(
            contribution,
            WorkerContribution::Registration(registration)
                if registration.id.owner() == "openai-model-etag"
                    && matches!(&registration.runnable, WorkerRunnable::Daemon { .. })
        )
    }));
    assert!(std::mem::take(&mut bundle.workers).is_empty());
}

#[tokio::test]
async fn request_credit_indicator_requires_exhaustion_of_the_active_limit_and_available_credits() {
    let provider = provider_openai::initialize(
        valid_config().config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap()
    .admin;
    for (active, reached, allowed, credits, expected) in [
        ("codex", "true", "false", "true", true),
        ("codex", "false", "true", "true", false),
        ("premium", "true", "false", "true", false),
        ("codex", "true", "false", "false", false),
        ("codex", "true", "true", "true", false),
    ] {
        let headers = json!([
            ["x-codex-active-limit", active],
            ["x-codex-limit-reached", reached],
            ["x-codex-allowed", allowed],
            ["x-codex-credits-has-credits", credits],
            ["x-codex-credits-unlimited", "false"],
        ]);
        assert_eq!(
            provider.response_used_quota_credits(&headers),
            expected,
            "{headers}"
        );
    }
    assert!(!provider.response_used_quota_credits(&json!(null)));
}

#[tokio::test]
async fn quota_forecast_observation_reuses_protocol_parser_and_keeps_window_identity() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let provider = bundle.admin.clone();
    let mut window = gateway_admin::model::provider_credentials::ProviderQuotaWindow {
        upstream: None,
        key: "codex:604800s".to_owned(),
        group: "shortTerm".to_owned(),
        label: "周额度".to_owned(),
        limit_id: Some("codex".to_owned()),
        limit_name: None,
        role: Some(ProviderQuotaWindowRole::Primary),
        local_usage_attribution: QuotaLocalUsageAttribution::AccountWide,
        window_seconds: Some(604_800),
        used_percent: Some(50.0),
        reset_at: None,
        limit_reached: false,
        local_usage: None,
        provider_data: None,
    };
    let document = ProviderDocument::new(OpaqueProviderData::new(
        json!({
            "requestSummary": {"ignored": true},
            "rateLimitHeaders": [
                ["x-codex-primary-used-percent", "32.5"],
                ["x-codex-primary-window-minutes", "10080"],
                ["x-codex-primary-reset-at", "1789805447"],
                ["x-codex-secondary-used-percent", "4"],
                ["x-codex-secondary-window-minutes", "300"],
                ["x-codex-secondary-reset-at", "1789218647"],
                ["x-codex-plan-type", "pro"]
            ]
        })
        .as_object()
        .unwrap()
        .clone(),
    ));
    let history = provider.quota_history_parser().unwrap();
    let short = history(&document, "codex:18000s").unwrap();
    assert_eq!(short.used_percent, 4.0);
    assert_eq!(short.reset_at.unwrap().timestamp(), 1_789_218_647);
    assert!(history(&document, "other:18000s").is_none());
    let named = ProviderDocument::new(OpaqueProviderData::new(
        json!({
            "rateLimitHeaders": [
                ["x-codex-primary-used-percent","23"],["x-codex-primary-window-minutes","1"],
                ["x-feature-primary-used-percent","23"],["x-feature-primary-window-minutes","1"],
                ["x-feature-secondary-used-percent","56"],["x-feature-secondary-window-minutes","1"]
            ]
        })
        .as_object()
        .unwrap()
        .clone(),
    ));
    assert!(history(&named, "codex:60s").is_none());
    assert!(history(&named, "feature:60s").is_none());
    let primary = history(&named, "feature:60s:primary_window").unwrap();
    assert_eq!((primary.used_percent, primary.reset_at), (23.0, None));
    assert_eq!(
        history(&named, "feature:60s:secondary_window")
            .unwrap()
            .used_percent,
        56.0
    );
    let observed = provider
        .quota_forecast_observation(&document, &window)
        .unwrap();
    assert_eq!(observed.used_percent, 32.5);
    assert_eq!(observed.plan_type.as_deref(), Some("pro"));
    assert_eq!(observed.reset_at.timestamp(), 1_789_805_447);
    window.role = Some(ProviderQuotaWindowRole::Secondary);
    assert!(
        provider
            .quota_forecast_observation(&document, &window)
            .is_none()
    );
    window.role = Some(ProviderQuotaWindowRole::Primary);
    window.limit_id = Some("other_bucket".to_owned());
    assert!(
        provider
            .quota_forecast_observation(&document, &window)
            .is_none()
    );
    let malformed = ProviderDocument::new(OpaqueProviderData::new(
        json!({
            "rateLimitHeaders": "not-a-header-list"
        })
        .as_object()
        .unwrap()
        .clone(),
    ));
    assert!(
        provider
            .quota_forecast_observation(&malformed, &window)
            .is_none()
    );
}

#[tokio::test]
async fn initialized_provider_keeps_thread_spawn_transport_conversations_distinct() {
    let account_id = "acct_initialized_thread_spawn";
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret("at-initialized-thread-spawn"),
            verified_account: profile("chatgpt-initialized-thread-spawn"),
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(COMPLETED_SESSION_SSE),
        )
        .expect(2)
        .mount(&server)
        .await;
    let mut config = valid_config();
    config.config.api.base_url = server.uri();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(store, Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("initialized OpenAI provider");
    let provider = bundle.core.clone();
    let root = Operation::Generate(GenerateRequest::from_protocol_payload(
        ProtocolPayload::json_object("openai", json!({"model":"gpt-5.4","input":"root","session_id":"parent-session","thread_id":"parent-session"}).as_object().unwrap().clone()).unwrap()
            .with_context(Map::from_iter([("use_websocket".to_owned(), json!(false))])),
    ));
    drop(
        provider
            .clone()
            .execute(
                initialized_provider_request(root, account_id),
                initialized_attempt_context("req_initialized_root", account_id),
            )
            .await
            .unwrap(),
    );
    let thread_spawn = r#"{"subagent_kind":"thread_spawn"}"#;
    let mut conversation_ids = Vec::new();

    for (request_id, thread_id) in [
        ("req_initialized_thread_spawn_first", "child-one"),
        ("req_initialized_thread_spawn_second", "child-two"),
    ] {
        let payload = ProtocolPayload::json_object(
            "openai",
            Map::from_iter([
                ("model".to_owned(), json!("gpt-5.4")),
                ("input".to_owned(), json!("child task")),
                ("session_id".to_owned(), json!("parent-session")),
                ("thread_id".to_owned(), json!(thread_id)),
                ("turnMetadata".to_owned(), json!(thread_spawn)),
            ]),
        )
        .expect("OpenAI payload")
        .with_context(Map::from_iter([("use_websocket".to_owned(), json!(false))]));
        let operation = Operation::Generate(GenerateRequest::from_protocol_payload(payload));
        let mut stream = Arc::clone(&provider)
            .execute(
                initialized_provider_request(operation, account_id),
                initialized_attempt_context(request_id, account_id),
            )
            .await
            .expect("prepare child provider stream");
        let mut conversation_id = None;
        while let Some(event) = stream.next().await {
            let event = event.expect("child provider response");
            if let Some(update) = event.session_update() {
                conversation_id = update
                    .payload()
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
            }
        }
        conversation_ids.push(conversation_id.expect("child transport conversation id"));
    }

    assert_ne!(conversation_ids[0], conversation_ids[1]);
}

#[tokio::test]
async fn copying_builtin_prices_keeps_cache_read_and_write_fallback_costs() {
    use crate::billing::{
        OpenAiBillingUsage, openai_billing_breakdown, openai_billing_breakdown_with_override,
    };
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let prices = bundle.admin.pricing_catalog();
    for model in [
        "gpt-4",
        "gpt-4o",
        "gpt-6.3-astra",
        "gpt-6.2-astra",
        "gpt-6.2-sol",
        "gpt-6-astra",
        "gpt-6.1-sol",
        "gpt-6.1-terra",
        "gpt-6-sol",
        "gpt-6-luna",
    ] {
        let ultrafast_supported = matches!(
            model,
            "gpt-6.2-astra" | "gpt-6.2-sol" | "gpt-6-astra" | "gpt-6.1-sol"
        );
        for band in ["ultrafast", "long_ultrafast"] {
            assert_eq!(prices[model].bands.contains_key(band), ultrafast_supported);
        }
        for tier in [None, Some("ultrafast")] {
            if tier.is_some() && !ultrafast_supported {
                continue;
            }
            for input in [100, 272_001] {
                let usage = OpenAiBillingUsage::new(input, 10, 20, 15);
                let inherited = openai_billing_breakdown(model, usage, tier).unwrap();
                let copied = openai_billing_breakdown_with_override(
                    model,
                    usage,
                    tier,
                    Some(&prices[model]),
                )
                .unwrap();
                assert_eq!(
                    inherited.total_amount(),
                    copied.total_amount(),
                    "{model} {tier:?} {input}"
                );
            }
        }
    }
}

#[tokio::test]
async fn openai_admin_provider_exposes_live_wire_profile_and_validated_billing() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();
    let baseline = admin.dashboard_wire_profile().expect("official baseline");
    assert_eq!(
        baseline.release.as_ref().map(|release| release.status),
        Some(DesktopReleaseStatus::Unchecked)
    );
    let selection = OpaqueProviderData::new(json!({
        "client": "desktop", "platform": "macos", "versionMode": "fixed",
        "codexVersion": "0.102.0", "desktopVersion": "1.2026.190", "desktopBuild": "19012345678",
        "osVersion": "15.5.0", "arch": "arm64", "terminal": "xterm-256color"
    }).as_object().unwrap().clone());
    let profile = admin
        .configured_wire_profile(&selection)
        .expect("managed fixed profile");
    assert_eq!(profile.version, "0.102.0");
    assert_eq!(profile.build, None);
    assert_eq!(profile.target.os_type, "Mac OS");
    assert_eq!(profile.target.os_version, "15.5.0");
    assert_eq!(
        profile.user_agent,
        "Codex Desktop/0.102.0 (Mac OS 15.5.0; arm64) xterm-256color (Codex Desktop; 1.2026.190)"
    );
    assert_eq!(
        profile
            .attributes
            .iter()
            .find(|attribute| attribute.key == "client_identifier")
            .map(|attribute| attribute.value.as_str()),
        Some("Codex Desktop; 1.2026.190")
    );
    assert_eq!(
        profile
            .attributes
            .iter()
            .find(|attribute| attribute.key == "version_policy")
            .map(|attribute| attribute.value.as_str()),
        Some("fixed")
    );
    assert!(profile.release.is_none());
    let billing = admin
        .calculated_billing(&ProviderBillingInput {
            upstream_model_id: "gpt-4o".to_owned(),
            service_tier: None,
            input_tokens: Some(1_000_000),
            output_tokens: Some(0),
            cached_input_tokens: Some(0),
            cache_write_input_tokens: Some(0),
            total: CurrencyCost {
                currency: "USD".to_owned(),
                amount: "2.5".parse().expect("amount"),
            },
        })
        .expect("billing")
        .expect("known pricing");
    assert_eq!(billing.total_amount.amount.as_str(), "2.5");
    assert_eq!(billing.input_price_per_million.amount.as_str(), "2.5");

    let fast_billing = admin
        .calculated_billing(&ProviderBillingInput {
            upstream_model_id: "gpt-4o".to_owned(),
            service_tier: Some("priority".to_owned()),
            input_tokens: Some(1_000_000),
            output_tokens: Some(0),
            cached_input_tokens: Some(0),
            cache_write_input_tokens: Some(0),
            total: CurrencyCost {
                currency: "USD".to_owned(),
                amount: "4.25".parse().expect("fast amount"),
            },
        })
        .expect("fast billing")
        .expect("known fast pricing");
    assert_eq!(fast_billing.service_tier.as_deref(), Some("priority"));
    assert_eq!(fast_billing.multiplier_percent, 170);
    assert_eq!(fast_billing.standard_amount.amount.as_str(), "2.5");
    assert_eq!(fast_billing.total_amount.amount.as_str(), "4.25");
}

#[tokio::test]
async fn openai_billing_reconstruction_does_not_infer_long_context_flag() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let billing = bundle
        .admin
        .calculated_billing(&ProviderBillingInput {
            upstream_model_id: "gpt-5.4".to_owned(),
            service_tier: None,
            input_tokens: Some(300_000),
            output_tokens: Some(0),
            cached_input_tokens: Some(0),
            cache_write_input_tokens: Some(0),
            total: CurrencyCost {
                currency: "USD".to_owned(),
                amount: "1.5".parse().expect("stored total"),
            },
        })
        .expect("reconstructed billing")
        .expect("matching billing breakdown");

    assert_eq!(billing.total_amount.amount.as_str(), "1.5");
    assert_eq!(billing.input_price_per_million.amount.as_str(), "5");
    assert!(!billing.long_context_billing_applied);
}

#[tokio::test]
async fn reset_credit_success_with_invalid_body_should_remain_an_unknown_consume_result() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/codex/rate-limit-reset-credits/consume"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("{}", "application/json"))
        .expect(1)
        .mount(&server)
        .await;
    let (bundle, account_id, _config) = reset_credit_admin(&server).await;

    let error = bundle
        .admin
        .consume_reset_credit(reset_credit_command(account_id))
        .await
        .expect_err("invalid success body must be ambiguous");

    assert_eq!(error.kind(), ProviderAdminErrorKind::Ambiguous);
    assert_eq!(
        error.message(),
        Some(
            "OpenAI reset-credit consume result is unknown; refresh the credit list before retrying"
        )
    );
}

#[tokio::test]
async fn reset_credit_explicit_http_rejection_should_preserve_the_raw_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/codex/rate-limit-reset-credits/consume"))
        .respond_with(ResponseTemplate::new(409).set_body_raw(
            r#"{"code":"nothing_to_reset","detail":"window is fresh"}"#,
            "application/json",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let (bundle, account_id, _config) = reset_credit_admin(&server).await;

    let error = bundle
        .admin
        .consume_reset_credit(reset_credit_command(account_id))
        .await
        .expect_err("explicit upstream rejection");

    assert_eq!(error.kind(), ProviderAdminErrorKind::BadGateway);
    assert_eq!(
        error.message(),
        Some(
            r#"OpenAI reset-credit upstream returned HTTP 409: {"code":"nothing_to_reset","detail":"window is fresh"}"#
        )
    );
    let debug = format!("{error:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("window is fresh"));
}

#[tokio::test]
async fn openai_core_provider_projects_private_request_observation_without_execution() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let payload = ProtocolPayload::json_object(
        "openai",
        Map::from_iter([
            ("model".to_owned(), json!("gpt-5.4")),
            ("input".to_owned(), json!("summarize")),
            ("session_id".to_owned(), json!("observation-session")),
            ("previous_response_id".to_owned(), json!("resp_previous")),
        ]),
    )
    .expect("OpenAI payload");
    let operation = Operation::Generate(GenerateRequest::from_protocol_payload(payload));

    let client_key_id = ClientApiKeyId::new("key_openai_admin_observation").expect("client key");
    let observation = bundle
        .core
        .clone()
        .request_observation(&operation, &client_key_id);

    assert!(observation.continuation.requested);
    assert!(observation.continuation.previous_response_id_hash.is_some());
    assert!(observation.continuation.affinity_hash.is_some());
}

#[tokio::test]
async fn openai_admin_provider_persists_the_full_pending_envelope_and_binds_owner() {
    let pending = Arc::new(TestOAuthPending::default());
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(
            Arc::new(MemoryAccountStore::default()),
            Arc::clone(&pending),
        ),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let start_context = MutationContext {
        actor: MutationActor::AdminSession {
            admin_user_id: "admin-owner".to_owned(),
        },
        request_id: "request-start".to_owned(),
    };
    let started = bundle
        .admin
        .start_authorization(PendingAuthorizationMutation::new(
            ProviderKind::new("openai").expect("provider"),
            AuthorizationMutationTarget::Create {
                name: "OAuth account".to_owned(),
            },
            AuthorizationOwnerBinding::from_context(&start_context),
        ))
        .await
        .expect("start authorization");
    {
        let values = pending.values.lock().expect("OAuth pending");
        let (_, payload, _, _) = values.values().next().expect("stored pending");
        let mutation = payload
            .expose_to_provider()
            .get("mutation")
            .and_then(Value::as_object)
            .expect("pending mutation");
        assert!(
            payload
                .expose_to_provider()
                .get("installation_id")
                .and_then(Value::as_str)
                .and_then(|value| uuid::Uuid::parse_str(value).ok())
                .is_some_and(|value| value.get_version_num() == 4)
        );
        assert_eq!(
            mutation.get("schema_version").and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(mutation["target"]["kind"], "create");
        assert_eq!(mutation["target"]["name"], "OAuth account");
        assert_eq!(
            mutation.get("started_request_id").and_then(Value::as_str),
            Some("request-start")
        );
    }
    let error = bundle
        .admin
        .complete_authorization(CompleteAuthorization {
            settings: None,
            context: MutationContext {
                actor: MutationActor::AdminSession {
                    admin_user_id: "different-owner".to_owned(),
                },
                request_id: "request-complete".to_owned(),
            },
            flow_id: started.flow_id,
            callback_url: "http://127.0.0.1:1455/auth/callback?code=unused&state=unused".to_owned(),
        })
        .await
        .expect_err("wrong owner");
    assert_eq!(error.kind(), ProviderAdminErrorKind::NotFound);
    assert_eq!(pending.values.lock().expect("OAuth pending").len(), 1);
}

#[tokio::test]
async fn oauth_connection_failures_preserve_safe_diagnostics_and_release_the_claim() {
    use std::error::Error as _;
    use tokio::io::AsyncReadExt as _;

    for timed_out in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let proxy_task = if timed_out {
            Some(tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let count = socket.read(&mut request).await.unwrap();
                assert!(request[..count].starts_with(b"CONNECT "));
                std::future::pending::<()>().await;
            }))
        } else {
            drop(listener);
            None
        };
        let pending = Arc::new(TestOAuthPending::default());
        let mut config = valid_config();
        config.config.auth.oauth_token_endpoint =
            "https://oauth.example.invalid/oauth/token?PRIVATE_URL_MARKER".to_owned();
        let bundle = provider_openai::initialize(
            config.config.clone(),
            provider_ports_with(Arc::new(MemoryAccountStore::default()), pending.clone()),
            Arc::new(gateway_core::account::UpstreamInfoReader::default()),
        )
        .await
        .unwrap();
        let context = MutationContext {
            actor: MutationActor::System,
            request_id: "oauth-connection-failure".to_owned(),
        };
        let started = bundle
            .admin
            .start_authorization(
                PendingAuthorizationMutation::new(
                    ProviderKind::new("openai").unwrap(),
                    AuthorizationMutationTarget::Create {
                        name: String::new(),
                    },
                    AuthorizationOwnerBinding::from_context(&context),
                )
                .with_outbound_proxy(Some(
                    gateway_core::account::OutboundProxy::parse(&format!(
                        "http://proxy-user:PRIVATE_PROXY_PASSWORD@{address}"
                    ))
                    .unwrap(),
                )),
            )
            .await
            .unwrap();
        let state = {
            let values = pending.values.lock().unwrap();
            let (_, payload, _, _) = values.values().next().unwrap();
            payload.expose_to_provider()["state"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let error = bundle
            .admin
            .complete_authorization(CompleteAuthorization {
                settings: None,
                context,
                flow_id: started.flow_id,
                callback_url: format!(
                    "http://127.0.0.1:1455/auth/callback?code=PRIVATE_CODE&state={state}"
                ),
            })
            .await
            .unwrap_err();
        if let Some(task) = proxy_task {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
        assert_eq!(error.kind(), ProviderAdminErrorKind::Unavailable);
        assert_eq!(
            error.public_message(),
            Some(if timed_out {
                "连接授权服务超时，请检查出站连接"
            } else {
                "无法连接授权服务，请检查出站连接"
            }),
        );
        let mut source = error.source();
        let transport = loop {
            let cause = source.expect("transport cause must reach the admin boundary");
            if let Some(transport) = cause.downcast_ref::<reqwest::Error>() {
                break transport;
            }
            source = cause.source();
        };
        assert!(transport.is_connect());
        assert_eq!(transport.is_timeout(), timed_out);
        assert!(transport.url().is_none());
        assert!(!format!("{error:?} {error}").contains("PRIVATE_"));
        let details =
            gateway_core::error::ErrorDetails::capture(Some(&error.into()), None, true).unwrap();
        assert!(!details.as_str().contains("PRIVATE_"));
        let values = pending.values.lock().unwrap();
        assert!(values.values().next().unwrap().3.is_none());
    }
}

#[tokio::test]
async fn openai_reauthorization_pending_payload_reuses_the_account_installation_id() {
    let accounts = Arc::new(MemoryAccountStore::default());
    accounts
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_pending_reauth".to_owned(),
            name: "pending reauthorization".to_owned(),
            secret: secret("pending-reauth-access"),
            verified_account: profile("chatgpt-pending-reauth"),
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let account_id = ProviderAccountId::new("acct_pending_reauth").expect("account id");
    let existing = accounts
        .load_current_credential(&account_id)
        .await
        .expect("seeded credential");
    let expected_installation_id = CodexCredentialCodec::decode(&existing.credential)
        .expect("decode seeded credential")
        .installation_id;
    let pending = Arc::new(TestOAuthPending::default());
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(accounts, Arc::clone(&pending)),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let context = MutationContext {
        actor: MutationActor::AdminApiKey,
        request_id: "request-pending-reauth".to_owned(),
    };

    bundle
        .admin
        .start_authorization(PendingAuthorizationMutation::new(
            ProviderKind::new("openai").expect("provider"),
            AuthorizationMutationTarget::Reauthorize { account_id },
            AuthorizationOwnerBinding::from_context(&context),
        ))
        .await
        .expect("start reauthorization");

    let values = pending.values.lock().expect("OAuth pending");
    let (_, payload, _, _) = values.values().next().expect("stored pending");
    let document = payload.expose_to_provider();
    let mutation = document
        .get("mutation")
        .and_then(Value::as_object)
        .expect("pending mutation");
    let target = mutation
        .get("target")
        .and_then(Value::as_object)
        .expect("pending target");
    assert_eq!(
        mutation.get("schema_version").and_then(Value::as_u64),
        Some(3)
    );
    assert_eq!(
        document
            .get("reauthorization_account_id")
            .and_then(Value::as_str),
        Some("acct_pending_reauth")
    );
    assert_eq!(
        document.get("installation_id").and_then(Value::as_str),
        Some(expected_installation_id.as_str())
    );
    assert_eq!(
        target.get("kind").and_then(Value::as_str),
        Some("reauthorize")
    );
    assert_eq!(
        target.get("account_id").and_then(Value::as_str),
        Some("acct_pending_reauth")
    );
}

#[tokio::test]
async fn openai_admin_reads_a_full_quota_page_in_one_store_call() {
    let store = Arc::new(MemoryAccountStore::default());
    let mut records = Vec::new();
    for index in 0..200 {
        let id = format!("acct_admin_quota_page_{index}");
        store
            .seed_oauth_credential(ImportCodexOAuthCredential {
                account_id: id.clone(),
                name: id.clone(),
                secret: secret("synthetic-quota-page-access"),
                verified_account: profile(&format!("chatgpt-quota-page-{index}")),
                next_refresh_at: None,
                enabled: false,
            })
            .await;
        records.push(account_record(&store.account(&id).expect("stored account")));
    }
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let requests = records
        .iter()
        .map(|account| ProviderQuotaReadRequest {
            account,
            rolling_usage: None,
        })
        .collect::<Vec<_>>();
    let account_reads = store.account_reads();
    let credential_loads = store.credential_loads();
    let quota_reads = store.quota_reads();

    let results = bundle.admin.read_quotas(&requests).await;

    assert_eq!(results.len(), records.len());
    assert!(
        results
            .into_iter()
            .all(|result| result.expect("cached quota").windows.is_empty())
    );
    assert_eq!(store.quota_reads() - quota_reads, 1);
    assert_eq!(store.account_reads(), account_reads);
    assert_eq!(store.credential_loads(), credential_loads);
}

#[tokio::test]
async fn openai_admin_batch_quota_isolates_stale_and_invalid_observations() {
    let store = Arc::new(MemoryAccountStore::default());
    let mut records = Vec::new();
    for suffix in ["healthy", "stale", "invalid", "missing"] {
        let id = format!("acct_admin_quota_batch_{suffix}");
        store
            .seed_oauth_credential(ImportCodexOAuthCredential {
                account_id: id.clone(),
                name: id.clone(),
                secret: secret("synthetic-quota-batch-access"),
                verified_account: profile(&format!("chatgpt-quota-batch-{suffix}")),
                next_refresh_at: None,
                enabled: false,
            })
            .await;
        let account = store.account(&id).expect("stored account");
        if suffix != "missing" {
            let used = if suffix == "invalid" {
                json!("invalid")
            } else {
                json!(25)
            };
            store
                .compare_and_swap_quota(QuotaObservation {
                    merge_base: None,
                    quota_pause: None,
                    expected_connection: None,
                    account_id: account.id().clone(),
                    expected_revision: account.revision(),
                    observed_at: SystemTime::now(),
                    plan_type: None,
                    state: QuotaState::allowed(SystemTime::now()),
                    quota: OpaqueProviderData::new(
                        json!({
                            "rate_limit": { "primary_window": {
                                "used_percent": used,
                                "reset_at": Utc::now().timestamp() + 3600,
                                "limit_window_seconds": 18000
                            }}
                        })
                        .as_object()
                        .expect("quota object")
                        .clone(),
                    ),
                })
                .await
                .expect("store quota");
        }
        let mut record = account_record(&store.account(&id).expect("stored quota facts"));
        if suffix == "stale" {
            record.credential_revision =
                Revision::new(record.credential_revision.get() + 1).unwrap();
        }
        records.push(record);
    }
    store
        .seed_api_key(
            "acct_admin_quota_batch_api_key",
            "http://127.0.0.1:9".to_owned(),
            provider_openai::credential::ResponsesTransport::Http,
        )
        .await;
    records.push(account_record(
        &store.account("acct_admin_quota_batch_api_key").unwrap(),
    ));
    let mut foreign = records[0].clone();
    foreign.provider_kind = ProviderKind::new("xai").unwrap();
    records.push(foreign);
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let requests = records
        .iter()
        .map(|account| ProviderQuotaReadRequest {
            account,
            rolling_usage: None,
        })
        .collect::<Vec<_>>();
    let quota_reads = store.quota_reads();
    let account_reads = store.account_reads();

    let results = bundle.admin.read_quotas(&requests).await;

    assert_eq!(results.len(), 6);
    assert_eq!(
        results[0].as_ref().unwrap().windows[0].used_percent,
        Some(25.0)
    );
    assert_eq!(
        results[1].as_ref().unwrap_err().kind(),
        ProviderAdminErrorKind::Conflict
    );
    assert_eq!(
        results[2].as_ref().unwrap_err().kind(),
        ProviderAdminErrorKind::Invalid
    );
    assert!(results[3].as_ref().unwrap().windows.is_empty());
    assert!(results[4].as_ref().unwrap().windows.is_empty());
    assert_eq!(
        results[5].as_ref().unwrap_err().kind(),
        ProviderAdminErrorKind::NotFound
    );
    assert_eq!(store.quota_reads() - quota_reads, 1);
    assert_eq!(store.account_reads(), account_reads);

    let api_only = bundle.admin.read_quotas(&requests[4..5]).await;
    assert!(api_only[0].as_ref().unwrap().windows.is_empty());
    assert!(bundle.admin.read_quotas(&[]).await.is_empty());
    assert_eq!(store.quota_reads() - quota_reads, 1);
}

#[tokio::test]
async fn openai_admin_provider_projects_cached_quota_models_and_canonical_export() {
    let store = Arc::new(MemoryAccountStore::default());
    let mut oauth_secret = secret("admin-projection-access");
    oauth_secret.id_token = Some(SecretString::from("header.id-token.signature"));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_admin_projection".to_owned(),
            name: "admin projection".to_owned(),
            secret: oauth_secret,
            verified_account: profile("chatgpt-admin-projection"),
            next_refresh_at: Some(chrono::Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let account = store
        .account("acct_admin_projection")
        .expect("stored account");
    let record = account_record(&account);
    let config = valid_config();
    let catalog_cache = Arc::new(TestCatalogCache::default());
    catalog_cache.seed(
        provider_openai::credential::CodexCatalogScope::for_account(&account)
            .cache_scope()
            .unwrap()
            .as_str(),
        ["gpt-5.4"],
    );
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with_catalog(
            Arc::clone(&store),
            Arc::new(TestOAuthPending::default()),
            catalog_cache,
        ),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();

    let operation = admin
        .connection_test_operation(
            &UpstreamModelId::new("gpt-5.4").expect("upstream model"),
            "Reply with exactly OK.",
        )
        .await
        .expect("connection test operation");
    let Operation::Generate(request) = operation else {
        panic!("connection test must be a generate operation");
    };
    let encoded = provider_openai::encode_generate_request(&request, "gpt-5.4", None)
        .expect("official OpenAI request");
    assert_eq!(
        encoded.body().get("model").and_then(Value::as_str),
        Some("gpt-5.4")
    );
    assert_eq!(
        encoded.body().get("stream").and_then(Value::as_bool),
        Some(true)
    );

    let account_id = account.id().clone();
    let quota = admin
        .quota(ProviderQuotaRequest {
            account_id: account_id.clone(),
            refresh: false,
            rolling_usage: None,
        })
        .await
        .expect("cached quota");
    assert!(quota.windows.is_empty());
    let models = admin
        .models(&account_id, false)
        .await
        .expect("cached models");
    assert_eq!(models.models[0].id.as_str(), "gpt-5.4");
    let loaded = store
        .load_credential(account.id(), account.revision())
        .await
        .expect("loaded credential");
    let exported = admin
        .export_credentials(vec![ProviderExportCredentialInput {
            account: record,
            provider_material: ProviderDocument::new(OpaqueProviderData::new(
                loaded.credential.into_inner(),
            )),
        }])
        .await
        .expect("canonical export");
    assert_eq!(exported.account_ids, vec![account_id]);
    let document = exported.document.expose_to_provider().expose_to_provider();
    assert_eq!(document.len(), 1);
    let exported_account = document
        .get("accounts")
        .and_then(Value::as_array)
        .and_then(|accounts| accounts.first())
        .expect("exported OAuth account");
    assert_eq!(exported_account["authenticationKind"], "oauth");
    assert_eq!(exported_account["credentials"]["schemaVersion"], 2);
    assert!(exported_account["credentials"]["installationId"].is_string());
    assert!(exported_account["credentials"]["principal"]["oauthSubject"].is_string());
    assert_eq!(exported_account["credentials"]["cookies"], json!([]));
    let exported_account = &exported_account["credentials"];
    assert_eq!(
        exported_account.get("accessToken").and_then(Value::as_str),
        Some("admin-projection-access")
    );
    assert_eq!(
        exported_account.get("idToken").and_then(Value::as_str),
        Some("header.id-token.signature")
    );
    assert!(exported_account.get("token").is_none());
}

#[tokio::test]
async fn siwc_export_restores_registration_and_refresh_schedule_alone_and_in_mixed_files() {
    let store = Arc::new(MemoryAccountStore::default());
    let siwc = store.seed_siwc("acct_siwc").await;
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_oauth".to_owned(),
            name: "oauth".to_owned(),
            secret: secret("test-oauth-access"),
            verified_account: profile("chatgpt-oauth"),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    store
        .seed_api_key(
            "acct_key",
            "https://example.org/v1".into(),
            provider_openai::credential::ResponsesTransport::Http,
        )
        .await;
    let config = valid_config();
    let admin = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(store.clone(), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap()
    .admin
    .clone();
    // 独立目标实例用于验证跨实例恢复；原实例 `admin` 用于验证同实例重导入保留 installation_id/transport
    let target_admin = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(
            Arc::new(MemoryAccountStore::default()),
            Arc::new(TestOAuthPending::default()),
        ),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap()
    .admin
    .clone();
    let earliest = Utc::now() + chrono::Duration::minutes(30);
    let mut inputs = Vec::new();
    for account in [
        &siwc,
        &store.account("acct_oauth").unwrap(),
        &store.account("acct_key").unwrap(),
    ] {
        let mut record = account_record(account);
        let mut material = store
            .load_current_credential(account.id())
            .await
            .unwrap()
            .credential
            .into_inner();
        if account.id() == siwc.id() {
            record.next_refresh_at = Some(earliest);
            record.email = Some("siwc@example.org".to_owned());
            material.insert("earliest_refresh_at".into(), json!(earliest));
            material.insert("transport".into(), json!("http"));
        } else if account.authentication_kind() == "oauth" {
            material.insert("client_id".into(), json!("test-client"));
            material.insert("scopes".into(), json!(["profile", "offline_access"]));
            material.insert("transport".into(), json!("http"));
            material.insert("cookies".into(),json!([{
                "name":"oai-did", "value":"fixture-cookie-value", "domain":"chatgpt.com", "path":"/",
                "secure":true, "host_only":true, "expires_at":null
            }]));
        }
        inputs.push(ProviderExportCredentialInput {
            account: record,
            provider_material: ProviderDocument::new(OpaqueProviderData::new(material)),
        });
    }
    for selected in [&inputs[..1], &inputs[..]] {
        let exported = admin.export_credentials(selected.to_vec()).await.unwrap();
        assert_eq!(exported.account_ids.len(), selected.len());
        assert!(!format!("{exported:?}").contains("opaque-test-"));
        assert!(!format!("{exported:?}").contains("fixture-cookie-value"));
        let items = &exported.document.expose_to_provider().expose_to_provider()["accounts"];
        assert_eq!(items[0]["credentials"]["idToken"], "test-identity");
        assert_eq!(items[0]["connection"], json!({"transport":"http"}));
        if selected.len() > 1 {
            assert_eq!(items[1]["credentials"].get("idToken"), Some(&Value::Null));
            assert_eq!(items[1]["credentials"]["cookies"][0]["hostOnly"], true);
            assert_eq!(
                items[1]["credentials"]["cookies"][0]["value"],
                "fixture-cookie-value"
            );
        }
        let imported = target_admin
            .prepare_import(PrepareCredentialImport {
                default_outbound_proxy: None,
                document: exported.document.clone(),
            })
            .await
            .unwrap();
        assert_eq!(imported.credentials.len(), selected.len());
        for (original, restored) in selected.iter().zip(&imported.credentials) {
            assert_eq!(
                restored.authentication_kind,
                original.account.authentication_kind
            );
            let source = original
                .provider_material
                .expose_to_provider()
                .expose_to_provider();
            let stored = restored
                .provider_material
                .expose_to_provider()
                .expose_to_provider();
            assert_eq!(source["installation_id"], stored["installation_id"]);
            if restored.authentication_kind == "oauth" {
                for field in [
                    "access_token",
                    "refresh_token",
                    "client_id",
                    "scopes",
                    "transport",
                ] {
                    assert_eq!(stored[field], source[field]);
                }
                assert_eq!(stored.get("id_token"), source.get("id_token"));
                assert_eq!(stored["cookies"], json!([]));
                assert!(!stored.contains_key("principal"));
            }
        }
        let restored = &imported.credentials[0];
        assert_eq!(restored.provider_material, selected[0].provider_material);
        assert_eq!(
            restored.upstream_user_id,
            selected[0].account.upstream_user_id
        );
        assert_eq!(restored.email, selected[0].account.email);
        assert_eq!(
            restored.access_token_expires_at,
            selected[0].account.access_token_expires_at
        );
        assert_eq!(restored.next_refresh_at, Some(earliest));
        assert!(restored.has_refresh_token);
    }
    let exported = admin
        .export_credentials(vec![inputs.remove(0)])
        .await
        .unwrap();
    let data = exported.document.expose_to_provider().expose_to_provider();
    // 同实例重导入已有 SIWC 账号须保留既有 installation_id 与 transport（默认 PreferWebsocket）
    let existing_siwc = store.load_current_credential(siwc.id()).await.unwrap();
    let reimported = admin
        .prepare_import(PrepareCredentialImport {
            default_outbound_proxy: None,
            document: exported.document.clone(),
        })
        .await
        .unwrap();
    assert_eq!(reimported.credentials.len(), 1);
    let reimported_material = reimported.credentials[0]
        .provider_material
        .expose_to_provider()
        .expose_to_provider();
    assert_eq!(
        reimported_material["installation_id"],
        existing_siwc.credential.expose_to_provider()["installation_id"]
    );
    assert!(!reimported_material.contains_key("transport"));
    let mut legacy = data["accounts"][0].clone();
    legacy.as_object_mut().unwrap().remove("connection");
    let imported = target_admin
        .prepare_import(PrepareCredentialImport {
            default_outbound_proxy: None,
            document: ProviderDocument::new(OpaqueProviderData::new(
                legacy.as_object().unwrap().clone(),
            )),
        })
        .await
        .unwrap();
    assert!(
        !imported.credentials[0]
            .provider_material
            .expose_to_provider()
            .expose_to_provider()
            .contains_key("transport")
    );
    for (field, invalid) in [
        (
            "/connection",
            json!({"transport":"http","baseUrl":"https://other.example"}),
        ),
        ("/connection/transport", json!("invalid")),
        ("/authenticationKind", json!("oauth")),
        ("/credentials/schemaVersion", json!(10)),
        ("/userId", json!("wrong-subject")),
        ("/credentials/clientId", json!("dynamic_agent_client")),
        ("/credentials/refreshToken", Value::Null),
        ("/credentials/scopes", json!(["openid", "profile"])),
        ("/credentials/accessTokenExpiresAt", Value::Null),
    ] {
        let mut item = data["accounts"][0].clone();
        *item.pointer_mut(field).unwrap() = invalid;
        let err = target_admin
            .prepare_import(PrepareCredentialImport {
                default_outbound_proxy: None,
                document: ProviderDocument::new(OpaqueProviderData::new(
                    item.as_object().unwrap().clone(),
                )),
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ProviderAdminErrorKind::Invalid);
        assert!(!format!("{err:?}").contains("opaque-test-"));
    }
}

#[tokio::test]
async fn openai_admin_quota_refresh_updates_the_account_plan() {
    let store = Arc::new(MemoryAccountStore::default());
    let mut verified_account = profile("chatgpt-upgraded-plan");
    verified_account.plan_type = Some("plus".to_owned());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_upgraded_plan".to_owned(),
            name: "upgraded plan".to_owned(),
            secret: secret("upgraded-plan-test-token"),
            verified_account,
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let account = store.account("acct_upgraded_plan").unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/api/codex/usage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "plan_type": "pro", "rate_limit": {"allowed": true, "primary_window": {"used_percent": 1}}
        })))
        .expect(1).mount(&server).await;
    let mut config = valid_config();
    config.config.api.base_url = server.uri();
    let bundle = provider_openai::initialize(
        config.config,
        provider_ports_with(store.clone(), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    for refresh in [true, false] {
        let quota = bundle
            .admin
            .quota(ProviderQuotaRequest {
                account_id: account.id().clone(),
                refresh,
                rolling_usage: None,
            })
            .await
            .unwrap();
        assert_eq!(quota.plan_type.as_deref(), Some("pro"));
        assert_eq!(
            store.account("acct_upgraded_plan").unwrap().plan_type(),
            Some("pro")
        );
    }
}

#[tokio::test]
async fn weekly_recovery_waits_for_confirmation_on_refresh_and_cached_reads() {
    let server = MockServer::start().await;
    let (bundle, account_id, _config) = reset_credit_admin(&server).await;
    let now = Utc::now().timestamp();
    // 周窗口未滚动时，连续两次未触顶才能放行，后续单独耗尽短窗口不影响周额度
    for (short, weekly, exhausted, pending) in [
        (0, 100, true, true),
        (0, 18, true, true),
        (0, 18, false, false),
        (100, 18, true, false),
    ] {
        let denied = short == 100 || weekly == 100;
        let _mock = Mock::given(method("GET"))
            .and(path("/api/codex/usage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "rate_limit": {
                    "allowed": !denied, "limit_reached": denied,
                    "primary_window": {
                        "used_percent": short, "reset_at": now + 18_000,
                        "limit_window_seconds": 18_000
                    },
                    "secondary_window": {
                        "used_percent": weekly, "reset_at": now + 604_800,
                        "limit_window_seconds": 604_800
                    }
                }
            })))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        for refresh in [true, false] {
            let quota = bundle
                .admin
                .quota(ProviderQuotaRequest {
                    account_id: account_id.clone(),
                    refresh,
                    rolling_usage: None,
                })
                .await
                .unwrap();
            assert_eq!(quota.limit_reached, exhausted);
            assert_eq!(quota.weekly_recovery_pending, pending);
        }
    }
}

#[tokio::test]
async fn openai_admin_quota_projects_credit_balance_from_refresh_and_cached_observation() {
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_credit_balance".to_owned(),
            name: "credit balance".to_owned(),
            secret: secret("credit-balance-test-token"),
            verified_account: profile("chatgpt-credit-balance"),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let account = store.account("acct_credit_balance").unwrap();
    let server = MockServer::start().await;
    let mut config = valid_config();
    config.config.api.base_url = server.uri();
    let bundle = provider_openai::initialize(
        config.config,
        provider_ports_with(store.clone(), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    for (wire, expected) in [
        (
            json!({"has_credits": true, "unlimited": false, "balance": "62500"}),
            Some((true, false, Some("62500"))),
        ),
        (
            json!({"has_credits": false, "unlimited": false, "balance": 0}),
            Some((false, false, Some("0"))),
        ),
        (
            json!({"has_credits": true, "unlimited": false, "balance": "9007199254740993.1234567890"}),
            Some((true, false, Some("9007199254740993.1234567890"))),
        ),
        (
            json!({"has_credits": true, "unlimited": false, "balance": null}),
            Some((true, false, None)),
        ),
        (
            json!({"has_credits": false, "unlimited": true}),
            Some((false, true, None)),
        ),
        (Value::Null, None),
    ] {
        let _mock = Mock::given(method("GET"))
            .and(path("/api/codex/usage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "rate_limit": {"allowed": true, "primary_window": {"used_percent": 28}},
                "credits": wire,
            })))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        for refresh in [true, false] {
            let quota = bundle
                .admin
                .quota(ProviderQuotaRequest {
                    account_id: account.id().clone(),
                    refresh,
                    rolling_usage: None,
                })
                .await
                .expect("quota with credits");
            assert_eq!(
                quota.credits.as_ref().map(|credits| (
                    credits.has_credits,
                    credits.unlimited,
                    credits.balance.as_deref(),
                )),
                expected
            );
            assert_eq!(quota.windows[0].used_percent, Some(28.0));
            assert!(!quota.limit_reached);
        }
    }
}

#[tokio::test]
async fn openai_admin_projects_free_plan_from_cached_quota_when_account_claims_omit_it() {
    let store = Arc::new(MemoryAccountStore::default());
    let mut verified_account = profile("chatgpt-free-plan");
    verified_account.plan_type = None;
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_free_plan".to_owned(),
            name: "free plan".to_owned(),
            secret: secret("free-plan-test-token"),
            verified_account,
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let account = store.account("acct_free_plan").expect("stored account");
    let observed_at = SystemTime::now();
    store
        .compare_and_swap_quota(QuotaObservation {
            merge_base: None,
            quota_pause: None,
            expected_connection: None,
            plan_type: None,
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            quota: OpaqueProviderData::new(
                json!({
                    "plan_type": "free",
                    "rate_limit": {
                        "allowed": true,
                        "primary_window": {
                            "used_percent": 0,
                            "limit_window_seconds": 2_592_000,
                            "reset_at": 1_900_000_000
                        }
                    }
                })
                .as_object()
                .expect("quota object")
                .clone(),
            ),
            observed_at,
            state: QuotaState::allowed(observed_at),
        })
        .await
        .expect("persist existing quota");
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(store, Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();
    let quota = admin
        .quota(ProviderQuotaRequest {
            account_id: account.id().clone(),
            refresh: false,
            rolling_usage: None,
        })
        .await
        .expect("read cached free quota");
    assert_eq!(quota.plan_type.as_deref(), Some("free"));
    assert_eq!(
        admin
            .plan_type_display(quota.plan_type.as_deref().expect("plan"))
            .as_deref(),
        Some("Free")
    );
}

#[tokio::test]
async fn openai_admin_provider_projects_official_codex_quota_and_independent_buckets_with_chinese_labels()
 {
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_admin_canonical_quota".to_owned(),
            name: "admin canonical quota".to_owned(),
            secret: secret("admin-canonical-quota-access"),
            verified_account: profile("chatgpt-admin-canonical-quota"),
            next_refresh_at: Some(chrono::Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let account = store
        .account("acct_admin_canonical_quota")
        .expect("stored account");
    let raw = json!({
        "active_limit": "premium",
        "rate_limit": {
            "primary_window": {
                "used_percent": 91,
                "reset_at": 1_900_000_000,
                "limit_window_seconds": 2_592_000
            },
            "secondary_window": {
                "used_percent": 88
            }
        },
        "additional_rate_limits": [{
            "limit_name": "custom_codex_label",
            "metered_feature": "codex",
            "rate_limit": {
                "primary_window": {
                    "used_percent": 2,
                    "reset_at": 1_900_000_000,
                    "limit_window_seconds": 2_592_000
                },
                "secondary_window": {
                    "used_percent": 0
                }
            }
        }, {
            "limit_name": "code_review",
            "metered_feature": "code_review",
            "rate_limit": {
                "primary_window": {
                    "used_percent": 12,
                    "reset_at": 1_900_000_000,
                    "limit_window_seconds": 604_800
                }
            }
        }, {
            "limit_name": "GPT-5.3-Codex-Spark",
            "metered_feature": "codex_bengalfox",
            "rate_limit": {
                "primary_window": {
                    "used_percent": 0,
                    "reset_at": 1_900_000_000,
                    "limit_window_seconds": 604_800
                }
            }
        }]
    });
    let observed_at = SystemTime::now();
    store
        .compare_and_swap_quota(QuotaObservation {
            merge_base: None,
            quota_pause: None,
            expected_connection: None,
            plan_type: None,
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            quota: OpaqueProviderData::new(raw.as_object().expect("quota object").clone()),
            observed_at,
            state: QuotaState::observed_unknown(observed_at),
        })
        .await
        .expect("persist quota");
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");

    let quota = bundle
        .admin
        .quota(ProviderQuotaRequest {
            account_id: account.id().clone(),
            refresh: false,
            rolling_usage: None,
        })
        .await
        .expect("cached quota");
    let monthly = quota
        .windows
        .iter()
        .filter(|window| window.group == "monthly")
        .collect::<Vec<_>>();

    assert_eq!(monthly.len(), 1);
    assert_eq!(
        monthly[0].local_usage_attribution,
        QuotaLocalUsageAttribution::AccountWide
    );
    assert!(monthly.iter().any(|window| {
        window.label == "月额度"
            && window.limit_id.as_deref() == Some("codex")
            && window.used_percent == Some(91.0)
    }));
    assert!(
        !quota
            .windows
            .iter()
            .any(|window| window.key.starts_with("additional-0-codex")),
        "the additional codex alias should not become a second display bucket"
    );
    let secondary = quota
        .windows
        .iter()
        .find(|window| {
            window.limit_id.as_deref() == Some("codex")
                && window.role == Some(ProviderQuotaWindowRole::Secondary)
        })
        .expect("core secondary quota");
    assert_eq!(secondary.label, "次级额度");
    assert_eq!(secondary.used_percent, Some(88.0));
    let review = quota
        .windows
        .iter()
        .find(|window| window.limit_id.as_deref() == Some("code_review"))
        .expect("code review quota");
    assert_eq!(review.label, "周额度");
    assert_eq!(review.limit_name.as_deref(), Some("code_review"));
    assert_eq!(review.role, Some(ProviderQuotaWindowRole::Primary));
    assert_eq!(
        review.local_usage_attribution,
        QuotaLocalUsageAttribution::Unavailable
    );
    let spark = quota
        .windows
        .iter()
        .find(|window| window.limit_id.as_deref() == Some("codex_bengalfox"))
        .expect("Spark quota");
    assert_eq!(
        spark.local_usage_attribution,
        QuotaLocalUsageAttribution::Unavailable
    );
}

#[tokio::test]
async fn openai_admin_keeps_confirmed_exhaustion_separate_from_raw_usage_display() {
    let store = Arc::new(MemoryAccountStore::default());
    let account_id = "acct_admin_confirmed_exhaustion";
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: "admin confirmed exhaustion".to_owned(),
            secret: secret("admin-confirmed-exhaustion-access"),
            verified_account: profile("chatgpt-admin-confirmed-exhaustion"),
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let account = store.account(account_id).expect("stored account");
    let reset_at = 1_900_000_000_u64;
    let observed_at = SystemTime::now();
    store
        .compare_and_swap_quota(QuotaObservation {
            merge_base: None,
            quota_pause: None,
            expected_connection: None,
            plan_type: None,
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            quota: OpaqueProviderData::new(
                json!({
                    "rate_limit": {
                        "allowed": true,
                        "limit_reached": false,
                        "primary_window": {"used_percent": 86, "reset_at": reset_at}
                    }
                })
                .as_object()
                .expect("quota object")
                .clone(),
            ),
            observed_at,
            state: QuotaState::allowed(observed_at),
        })
        .await
        .expect("persist raw quota");
    store
        .apply_quota_access(QuotaAccessChange {
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            state: QuotaState::exhausted(QuotaEvidence::UsageLimitReached, SystemTime::now(), None),
        })
        .await
        .expect("mark account exhausted");
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");

    let exhausted = bundle
        .admin
        .quota(ProviderQuotaRequest {
            account_id: account.id().clone(),
            refresh: false,
            rolling_usage: None,
        })
        .await
        .expect("project exhausted quota");

    assert_eq!(exhausted.windows.len(), 1);
    assert_eq!(exhausted.windows[0].used_percent, Some(86.0));
    let raw = store
        .get_quotas(std::slice::from_ref(account.id()))
        .await
        .expect("read raw quota")
        .pop()
        .expect("raw quota");
    assert_eq!(
        raw.quota.expose_to_provider()["rate_limit"]["primary_window"]["used_percent"],
        86
    );

    store
        .apply_quota_access(QuotaAccessChange {
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            state: QuotaState::allowed(SystemTime::now()),
        })
        .await
        .expect("recover account");
    let recovered = bundle
        .admin
        .quota(ProviderQuotaRequest {
            account_id: account.id().clone(),
            refresh: false,
            rolling_usage: None,
        })
        .await
        .expect("project recovered quota");

    assert_eq!(recovered.windows[0].used_percent, Some(86.0));
}

#[tokio::test]
async fn openai_admin_preserves_expired_window_usage_and_exhaustion_attribution() {
    for exhausted in [false, true] {
        let store = Arc::new(MemoryAccountStore::default());
        let account_id = "acct_admin_expired_window";
        store
            .seed_oauth_credential(ImportCodexOAuthCredential {
                account_id: account_id.to_owned(),
                name: "admin expired window".to_owned(),
                secret: secret("admin-expired-window-access"),
                verified_account: profile("chatgpt-admin-expired-window"),
                next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
                enabled: true,
            })
            .await;
        let account = store.account(account_id).expect("stored account");
        let past_reset_at = Utc::now().timestamp() - 60;
        let observed_at = SystemTime::now() - Duration::from_secs(300);
        let weekly_used = if exhausted { 100.0 } else { 74.0 };
        let state = if exhausted {
            QuotaState::exhausted(
                QuotaEvidence::ProviderDenied,
                observed_at,
                Some(SystemTime::UNIX_EPOCH + Duration::from_secs(past_reset_at as u64)),
            )
        } else {
            QuotaState::allowed(observed_at)
        };
        store
            .compare_and_swap_quota(QuotaObservation {
                merge_base: None,
                quota_pause: None,
                expected_connection: None,
                plan_type: None,
                account_id: account.id().clone(),
                expected_revision: account.revision(),
                quota: OpaqueProviderData::new(
                    json!({
                        "rate_limit": {
                            "allowed": !exhausted,
                            "limit_reached": exhausted,
                            "primary_window": {
                                "used_percent": 15,
                                "reset_at": past_reset_at + 18_000,
                                "limit_window_seconds": 18_000,
                            },
                            "secondary_window": {
                                "used_percent": weekly_used,
                                "reset_at": past_reset_at,
                                "limit_window_seconds": 604_800,
                            }
                        }
                    })
                    .as_object()
                    .expect("quota object")
                    .clone(),
                ),
                observed_at,
                state,
            })
            .await
            .expect("persist raw quota");

        let config = valid_config();
        let bundle = provider_openai::initialize(
            config.config.clone(),
            provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
            Arc::new(gateway_core::account::UpstreamInfoReader::default()),
        )
        .await
        .expect("OpenAI bundle");
        let mut projected = bundle
            .admin
            .quota(ProviderQuotaRequest {
                account_id: account.id().clone(),
                refresh: false,
                rolling_usage: None,
            })
            .await
            .expect("project quota");
        let record = account_record(&store.account(account_id).expect("stored quota facts"));
        let batch = bundle
            .admin
            .read_quotas(&[ProviderQuotaReadRequest {
                account: &record,
                rolling_usage: None,
            }])
            .await;
        assert_eq!(batch[0].as_ref().expect("batch quota"), &projected);
        assert_eq!(projected.limit_reached, exhausted);
        // 账号接口还会归一化耗尽展示；过期周窗口不能把触顶错误转移到短期窗口
        projected.apply_limit_reached_display();
        let primary = projected
            .windows
            .iter()
            .find(|w| w.window_seconds == Some(18_000))
            .expect("primary");
        let weekly = projected
            .windows
            .iter()
            .find(|w| w.window_seconds == Some(604_800))
            .expect("weekly");
        assert_eq!(
            (primary.used_percent, primary.limit_reached),
            (Some(15.0), false)
        );
        assert_eq!(
            (weekly.used_percent, weekly.limit_reached),
            (Some(weekly_used), exhausted)
        );
        assert_eq!(
            weekly.reset_at.map(|reset| reset.timestamp()),
            Some(past_reset_at)
        );
        let raw = store
            .get_quotas(std::slice::from_ref(account.id()))
            .await
            .expect("raw quota")
            .pop()
            .expect("observation");
        assert_eq!(raw.observed_at, observed_at);
        assert_eq!(
            raw.quota.expose_to_provider()["rate_limit"]["secondary_window"]["used_percent"],
            weekly_used
        );
    }
}

#[tokio::test]
async fn openai_admin_provider_rejects_unprepared_mutations_before_store_commit() {
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_admin_invalid".to_owned(),
            name: "admin invalid".to_owned(),
            secret: secret("admin-invalid-access"),
            verified_account: profile("chatgpt-admin-invalid"),
            next_refresh_at: Some(chrono::Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let account = store.account("acct_admin_invalid").expect("stored account");
    let record = account_record(&account);
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(store, Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();
    let import_error = admin
        .prepare_import(PrepareCredentialImport {
            default_outbound_proxy: None,
            document: ProviderDocument::new(OpaqueProviderData::new(Map::new())),
        })
        .await
        .expect_err("invalid import");
    assert_eq!(import_error.kind(), ProviderAdminErrorKind::Invalid);
    let mut stale_record = record.clone();
    stale_record.name = "stale name".to_owned();
    stale_record.email = None;
    stale_record.plan_type = None;
    stale_record.credential_revision = Revision::new(99).expect("stale revision");
    stale_record.has_refresh_token = false;
    stale_record.access_token_expires_at = None;
    stale_record.next_refresh_at = None;
    stale_record.enabled = false;
    stale_record.credential_state = CredentialState::Banned;
    let rotation_error = admin
        .prepare_rotation(PrepareCredentialRotation {
            account: stale_record,
            provider_material: ProviderDocument::new(OpaqueProviderData::new(Map::new())),
        })
        .await
        .expect_err("invalid rotation");
    assert_eq!(rotation_error.kind(), ProviderAdminErrorKind::Invalid);
    let mut missing = record;
    missing.id = "acct_admin_missing".to_owned();
    let refresh_error = admin
        .prepare_refresh(PrepareCredentialRefresh { account: missing })
        .await
        .expect_err("missing refresh target");
    assert_eq!(refresh_error.kind(), ProviderAdminErrorKind::NotFound);
}

#[tokio::test]
async fn initialized_provider_reports_a_safe_pat_format_error_before_network_access() {
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let error = bundle
        .admin
        .prepare_import(PrepareCredentialImport {
            default_outbound_proxy: None,
            document: ProviderDocument::new(OpaqueProviderData::new(Map::from_iter([(
                "accessToken".to_owned(),
                json!("at-sensitive-token with whitespace"),
            )]))),
        })
        .await
        .expect_err("PAT format must be checked by the initialized provider");
    assert_eq!(error.kind(), ProviderAdminErrorKind::Invalid);
    assert_eq!(
        error.public_message(),
        Some("请输入完整 PAT，以 at- 开头且不含空白或控制字符")
    );
    assert!(error.message().is_none());
    assert!(!format!("{error:?}").contains("sensitive-token"));
}

#[tokio::test]
async fn openai_rotation_preserves_the_new_access_token_jwt_expiration() {
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_admin_rotation_expiration".to_owned(),
            name: "admin rotation expiration".to_owned(),
            secret: secret("admin-rotation-access"),
            verified_account: profile("chatgpt-admin-rotation-expiration"),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let account = store
        .account("acct_admin_rotation_expiration")
        .expect("stored account");
    let record = account_record(&account);
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(store, Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");

    let expires_at = Utc
        .timestamp_opt(2_000_000_000, 0)
        .single()
        .expect("valid test timestamp");
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({"exp": expires_at.timestamp()}))
            .expect("test JWT payload"),
    );
    let mut material = Map::new();
    material.insert(
        "access_token".to_owned(),
        Value::String(format!("unverified-header.{payload}.unverified-signature")),
    );
    material.insert(
        "refresh_token".to_owned(),
        Value::String("admin-rotation-refresh".to_owned()),
    );

    let prepared = bundle
        .admin
        .prepare_rotation(PrepareCredentialRotation {
            account: record,
            provider_material: ProviderDocument::new(OpaqueProviderData::new(material)),
        })
        .await
        .expect("JWT rotation should be prepared");

    assert_eq!(prepared.facts().access_token_expires_at, Some(expires_at));
}

#[tokio::test]
async fn api_key_admin_exposes_only_configuration_and_preserves_key_when_rotating_address() {
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_api_key(
            "acct_api_admin",
            "https://first.example/v1".to_owned(),
            provider_openai::credential::ResponsesTransport::Http,
        )
        .await;
    let account = store.account("acct_api_admin").unwrap();
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let admin = bundle.admin.clone();
    let configuration = admin
        .account_configuration(account.id())
        .await
        .unwrap()
        .unwrap();
    let configuration = configuration.expose_to_provider().expose_to_provider();
    assert_eq!(configuration.len(), 3);
    assert_eq!(configuration.get("protocol"), Some(&json!("responses")));
    assert_eq!(
        configuration.get("base_url"),
        Some(&json!("https://first.example/v1"))
    );
    assert!(!configuration.contains_key("api_key"));
    for base_url in [
        "https://second.example/root",
        "http://10.0.0.7:8080/v1",
        "http://[fd00::7]:8080/v1",
        "http://relay:8080/v1",
    ] {
        let prepared = admin
            .prepare_rotation(PrepareCredentialRotation {
                account: account_record(&account),
                provider_material: ProviderDocument::new(OpaqueProviderData::new(
                    json!({"base_url":base_url, "transport":"prefer_websocket"})
                        .as_object()
                        .unwrap()
                        .clone(),
                )),
            })
            .await
            .unwrap();
        let material = prepared
            .facts()
            .provider_material
            .expose_to_provider()
            .expose_to_provider();
        assert_eq!(material.get("api_key"), Some(&json!("sk-api-test-only")));
        assert_eq!(material.get("base_url"), Some(&json!(base_url)));
        assert!(!prepared.facts().has_refresh_token);
        assert_eq!(prepared.facts().account_id, *account.id());
    }
    assert_eq!(
        admin
            .prepare_refresh(PrepareCredentialRefresh {
                account: account_record(&account)
            })
            .await
            .unwrap_err()
            .kind(),
        ProviderAdminErrorKind::Unsupported
    );
    assert_eq!(
        admin.subscription(account.id()).await.unwrap_err().kind(),
        ProviderAdminErrorKind::Unsupported
    );
    assert_eq!(
        admin.reset_credits(account.id()).await.unwrap_err().kind(),
        ProviderAdminErrorKind::Unsupported
    );
}

#[tokio::test]
async fn oauth_transport_settings_preserve_tokens_refresh_schedule_and_health() {
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_oauth_transport".to_owned(),
            name: "OAuth transport".to_owned(),
            secret: secret("test-oauth-transport"),
            verified_account: profile("chatgpt-oauth-transport"),
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let account = store.account("acct_oauth_transport").unwrap();
    let siwc = store.seed_siwc("acct_siwc_transport").await;
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let admin = bundle.admin.clone();
    for account in [&account, &siwc] {
        let current = store.load_current_credential(account.id()).await.unwrap();
        let configuration = admin
            .account_configuration(account.id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            configuration.expose_to_provider().expose_to_provider(),
            json!({"transport":"prefer_websocket"}).as_object().unwrap()
        );
        for transport in ["http", "prefer_websocket"] {
            let prepared = admin
                .prepare_rotation(PrepareCredentialRotation {
                    account: account_record(account),
                    provider_material: ProviderDocument::new(OpaqueProviderData::new(
                        json!({"transport":transport}).as_object().unwrap().clone(),
                    )),
                })
                .await
                .unwrap();
            let facts = prepared.facts();
            let mut expected = current.credential.expose_to_provider().clone();
            if transport == "http" {
                expected.insert("transport".to_owned(), json!(transport));
            }
            assert_eq!(
                facts
                    .provider_material
                    .expose_to_provider()
                    .expose_to_provider(),
                &expected
            );
            assert_eq!(
                facts.next_refresh_at,
                account.next_refresh_at().map(DateTime::<Utc>::from)
            );
            assert_eq!(
                facts.access_token_expires_at,
                account.access_token_expires_at().map(DateTime::<Utc>::from)
            );
            assert_eq!(facts.has_refresh_token, account.has_refresh_token());
            assert!(facts.preserve_profile && facts.preserve_credential_state);
            assert!(facts.preserve_access_token_expiry);
        }
        for invalid in [
            json!({"transport":"invalid"}),
            json!({"transport":"http", "base_url":"https://other.example"}),
            json!({"transport":"http", "api_key":"test-key"}),
        ] {
            let error = admin
                .prepare_rotation(PrepareCredentialRotation {
                    account: account_record(account),
                    provider_material: ProviderDocument::new(OpaqueProviderData::new(
                        invalid.as_object().unwrap().clone(),
                    )),
                })
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ProviderAdminErrorKind::Invalid);
        }
    }
    store.set_oauth_transport(
        "acct_oauth_transport",
        provider_openai::credential::ResponsesTransport::Http,
    );
    let configuration = admin
        .account_configuration(account.id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        configuration.expose_to_provider().expose_to_provider(),
        json!({"transport":"http"}).as_object().unwrap()
    );
}

#[tokio::test]
async fn usage_quote_reuses_native_override_and_reports_incomplete_input() {
    use gateway_admin::ports::provider::ProviderUsagePricingInput;
    use gateway_core::metering::{ModelPriceOverride, Usage};
    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .unwrap();
    let admin = bundle.admin.clone();
    let mut input = ProviderUsagePricingInput {
        upstream_model_id: "gpt-6-sol".into(),
        service_tier: None,
        usage: Usage {
            input_tokens: Some(1_000_000),
            output_tokens: Some(100_000),
            cached_input_tokens: Some(200_000),
            cache_write_input_tokens: Some(0),
            image_input_tokens: Some(0),
            image_output_tokens: Some(0),
            ..Default::default()
        },
    };
    let custom:ModelPriceOverride=serde_json::from_value(json!({"multiplierBps":10000,"bands":{"standard":{"input":"2","output":"10","cacheRead":"0.5","cacheWrite":"2"},"long_standard":{"input":"2","output":"10","cacheRead":"0.5","cacheWrite":"2"}}})).unwrap();
    let price = admin
        .evaluate_usage_pricing(&input, Some(&custom))
        .unwrap()
        .unwrap();
    assert_eq!(price.total_amount().amount().canonical(), "2.7");
    input.usage.cached_input_tokens = None;
    assert!(
        admin
            .evaluate_usage_pricing(&input, Some(&custom))
            .unwrap()
            .is_none()
    );
}

fn unsigned_test_jwt(payload: Value) -> String {
    format!(
        "header.{}.signature",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("test JWT payload"))
    )
}

fn decode_prepared_oauth_credential(
    credential: &gateway_admin::model::provider_credentials::PreparedCredentialCreate,
) -> provider_openai::credential::CodexRuntimeCredential {
    let raw = gateway_core::account::PlaintextCredential::new(
        credential
            .provider_material
            .expose_to_provider()
            .expose_to_provider()
            .clone(),
    );
    CodexCredentialCodec::decode(&raw).expect("valid prepared credential")
}

fn assert_valid_v4_installation_id(value: &str) {
    let parsed = Uuid::parse_str(value).expect("UUID installation_id");
    assert_eq!(parsed.get_version_num(), 4);
    assert_eq!(parsed.get_variant(), uuid::Variant::RFC4122);
    assert_eq!(value, parsed.hyphenated().to_string());
}

#[tokio::test]
async fn reimport_preserves_existing_installation_id_and_transport_by_upstream_identity() {
    use gateway_admin::model::credential_file::CREDENTIAL_SCHEMA_VERSION;
    use gateway_core::account::{NewProviderAccount, PlaintextCredential};
    use provider_openai::credential::{
        ApiKeyCredentialData, ApiKeyProtocol, CodexCredentialData, ResponsesTransport,
    };

    let store = Arc::new(MemoryAccountStore::default());
    // 1. 启用状态账号（含自定义 Http 传输）
    let enabled_profile = profile("chatgpt-reimport-enabled");
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_existing_enabled".to_owned(),
            name: "existing enabled".to_owned(),
            secret: secret("existing-enabled-at"),
            verified_account: enabled_profile.clone(),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    store.set_oauth_transport("acct_existing_enabled", ResponsesTransport::Http);
    let enabled_existing = store
        .load_current_credential(&ProviderAccountId::new("acct_existing_enabled").unwrap())
        .await
        .unwrap();
    let enabled_installation_id = CodexCredentialCodec::decode(&enabled_existing.credential)
        .unwrap()
        .installation_id;

    // 2. 已停用账号，且 upstream_account_id 为 None（导入携带空字符串 "" 应按 coalesce 语义命中）
    let disabled_installation_id = Uuid::new_v4().to_string();
    let disabled_cred = CodexCredentialCodec::encode_complete(CodexCredentialData::OAuth(
        provider_openai::credential::CodexOAuthCredentialData {
            transport: ResponsesTransport::Http,
            schema_version: CREDENTIAL_SCHEMA_VERSION,
            principal: None,
            installation_id: disabled_installation_id.clone(),
            access_token: "disabled-at".to_owned(),
            pat_fedramp: false,
            refresh_token: Some("disabled-rt".to_owned()),
            id_token: None,
            client_id: None,
            scopes: None,
            cookies: Vec::new(),
        },
    ))
    .unwrap();
    let disabled_account = ProviderAccount::new(
        ProviderAccountId::new("acct_existing_disabled").unwrap(),
        ProviderKind::new("openai").unwrap(),
        "existing disabled".to_owned(),
        Some("user-disabled-coalesce".to_owned()),
        "oauth".to_owned(),
        CredentialRevision::new(1).unwrap(),
        None,
    )
    .with_profile(None, None, None)
    .with_account_facts(
        false,
        CredentialState::Ready,
        QuotaState::unknown(),
        None,
        None,
    );
    store
        .create_account(NewProviderAccount {
            account: disabled_account,
            credential: disabled_cred,
            model_access: None,
        })
        .await
        .unwrap();

    // 3. 认证类型不匹配的既有记录（ApiKey 与 OAuth 共享同一 upstream_user_id 时跳过保留，不阻断导入）
    let mismatched_installation_id = Uuid::new_v4().to_string();
    let api_key_cred =
        CodexCredentialCodec::encode_complete(CodexCredentialData::ApiKey(ApiKeyCredentialData {
            schema_version: CREDENTIAL_SCHEMA_VERSION,
            installation_id: mismatched_installation_id.clone(),
            api_key: "sk-existing-mismatch".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            protocol: ApiKeyProtocol::Responses,
            transport: ResponsesTransport::Http,
        }))
        .unwrap();
    let mismatched_account = ProviderAccount::new(
        ProviderAccountId::new("acct_existing_apikey_mismatch").unwrap(),
        ProviderKind::new("openai").unwrap(),
        "mismatched api key".to_owned(),
        Some("user-kind-mismatch".to_owned()),
        "api_key".to_owned(),
        CredentialRevision::new(1).unwrap(),
        None,
    )
    .with_profile(None, Some("ws-kind-mismatch".to_owned()), None);
    store
        .create_account(NewProviderAccount {
            account: mismatched_account,
            credential: api_key_cred,
            model_access: None,
        })
        .await
        .unwrap();

    let config = valid_config();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();

    let enabled_jwt = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": enabled_profile.chatgpt_user_id,
            "chatgpt_account_id": enabled_profile.chatgpt_account_id
        }
    }));
    let disabled_jwt = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-disabled-coalesce",
            "chatgpt_account_id": ""
        }
    }));
    let mismatch_jwt = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-kind-mismatch",
            "chatgpt_account_id": "ws-kind-mismatch"
        }
    }));

    // 含同批次重复身份（两条 enabled_jwt）与停用/空 workspace/类型不匹配记录
    let prepared = admin
        .prepare_import(PrepareCredentialImport {
            default_outbound_proxy: None,
            document: ProviderDocument::new(OpaqueProviderData::new(
                json!({
                    "accounts": [
                        {"accessToken": enabled_jwt, "refreshToken": "rt-new-1"},
                        {"accessToken": enabled_jwt, "refreshToken": "rt-new-2"},
                        {"accessToken": disabled_jwt, "refreshToken": "rt-disabled-new"},
                        {"accessToken": mismatch_jwt, "refreshToken": "rt-mismatch-new"}
                    ]
                })
                .as_object()
                .unwrap()
                .clone(),
            )),
        })
        .await
        .expect("re-import succeeds");

    assert_eq!(prepared.credentials.len(), 4);
    for duplicate in &prepared.credentials[..2] {
        assert_ne!(duplicate.account_id.as_str(), "acct_existing_enabled");
        let runtime = decode_prepared_oauth_credential(duplicate);
        assert_eq!(runtime.installation_id, enabled_installation_id);
        assert_eq!(runtime.transport, ResponsesTransport::Http);
    }

    let disabled_runtime = decode_prepared_oauth_credential(&prepared.credentials[2]);
    assert_eq!(disabled_runtime.installation_id, disabled_installation_id);
    assert_eq!(disabled_runtime.transport, ResponsesTransport::Http);

    let mismatch_runtime = decode_prepared_oauth_credential(&prepared.credentials[3]);
    assert_valid_v4_installation_id(&mismatch_runtime.installation_id);
    assert_ne!(mismatch_runtime.installation_id, mismatched_installation_id);
    assert_eq!(
        mismatch_runtime.transport,
        ResponsesTransport::PreferWebsocket
    );
    // 确认未改动原始内存库里的 api_key 凭据
    let still_raw = PlaintextCredential::new(
        store
            .load_current_credential(
                &ProviderAccountId::new("acct_existing_apikey_mismatch").unwrap(),
            )
            .await
            .unwrap()
            .credential
            .expose_to_provider()
            .clone(),
    );
    assert_eq!(
        CodexCredentialCodec::decode(&still_raw)
            .unwrap()
            .installation_id,
        mismatched_installation_id
    );
}

#[tokio::test]
async fn import_derives_deterministic_v4_installation_id_per_deployment_secret_and_identity() {
    let config_a = valid_config();
    let config_b = valid_config();
    let bundle_a1 = provider_openai::initialize(
        config_a.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("bundle A1");
    // 同部署目录复用同一 identity_hmac_secret（模拟删除后重启/重新导入）
    let bundle_a2 = provider_openai::initialize(
        config_a.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("bundle A2");
    // 独立部署目录拥有不同的 identity_hmac_secret
    let bundle_b = provider_openai::initialize(
        config_b.config.clone(),
        provider_ports(),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("bundle B");

    let import_doc = |accounts: Value| PrepareCredentialImport {
        default_outbound_proxy: None,
        document: ProviderDocument::new(OpaqueProviderData::new(
            json!({ "accounts": accounts }).as_object().unwrap().clone(),
        )),
    };

    let jwt_user1_ws1 = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-alpha",
            "chatgpt_account_id": "ws-1"
        }
    }));
    let jwt_user1_ws2 = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-alpha",
            "chatgpt_account_id": "ws-2"
        }
    }));
    let jwt_user1_none = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-alpha"
        }
    }));
    let jwt_user1_empty = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-alpha",
            "chatgpt_account_id": ""
        }
    }));
    let jwt_boundary_1 = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "ab",
            "chatgpt_account_id": "c"
        }
    }));
    let jwt_boundary_2 = unsigned_test_jwt(json!({
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "a",
            "chatgpt_account_id": "bc"
        }
    }));

    // 1. 同一部署下删除/重复导入与同批次重复项得到完全相同的确定性 UUIDv4
    let first = bundle_a1
        .admin
        .prepare_import(import_doc(json!([
            {"accessToken": jwt_user1_ws1, "refreshToken": "rt-1"},
            {"accessToken": jwt_user1_ws1, "refreshToken": "rt-2"},
            {"accessToken": jwt_user1_ws2, "refreshToken": "rt-3"},
            {"accessToken": jwt_user1_none, "refreshToken": "rt-4"},
            {"accessToken": jwt_user1_empty, "refreshToken": "rt-5"},
            {"accessToken": jwt_boundary_1, "refreshToken": "rt-6"},
            {"accessToken": jwt_boundary_2, "refreshToken": "rt-7"}
        ])))
        .await
        .expect("first import");
    let second = bundle_a2
        .admin
        .prepare_import(import_doc(json!([
            {"accessToken": jwt_user1_ws1, "refreshToken": "rt-after-delete"}
        ])))
        .await
        .expect("re-import after delete");
    let other_secret = bundle_b
        .admin
        .prepare_import(import_doc(json!([
            {"accessToken": jwt_user1_ws1, "refreshToken": "rt-other-deploy"}
        ])))
        .await
        .expect("other deployment import");

    let ids: Vec<String> = first
        .credentials
        .iter()
        .map(|cred| decode_prepared_oauth_credential(cred).installation_id)
        .collect();
    for id in &ids {
        assert_valid_v4_installation_id(id);
    }
    let after_delete_id = decode_prepared_oauth_credential(&second.credentials[0]).installation_id;
    let other_secret_id =
        decode_prepared_oauth_credential(&other_secret.credentials[0]).installation_id;
    assert_valid_v4_installation_id(&after_delete_id);
    assert_valid_v4_installation_id(&other_secret_id);

    // 同身份批内重复与删除后重导入一致
    assert_eq!(ids[0], ids[1]);
    assert_eq!(ids[0], after_delete_id);
    // 不同部署密钥派生结果不同
    assert_ne!(ids[0], other_secret_id);
    // upstream_account_id None 与 "" 归一一致
    assert_eq!(ids[3], ids[4]);
    // 不同 workspace、缺失 workspace 与边界拼接对均互不相同
    assert_ne!(ids[0], ids[2]);
    assert_ne!(ids[0], ids[3]);
    assert_ne!(ids[5], ids[6]);

    // 2. 缺失 upstream_user_id 的不透明令牌与 API Key 每次保持全新随机 UUIDv4
    let unkeyed = bundle_a1
        .admin
        .prepare_import(import_doc(json!([
            {"accessToken": "opaque-no-jwt-1", "refreshToken": "rt-o1"},
            {"accessToken": "opaque-no-jwt-2", "refreshToken": "rt-o2"},
            {
                "provider": "openai",
                "authentication_kind": "api_key",
                "name": "key-1",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-test-1"
            },
            {
                "provider": "openai",
                "authentication_kind": "api_key",
                "name": "key-2",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-test-1"
            }
        ])))
        .await
        .expect("unkeyed import");
    let opaque_1 = decode_prepared_oauth_credential(&unkeyed.credentials[0]).installation_id;
    let opaque_2 = decode_prepared_oauth_credential(&unkeyed.credentials[1]).installation_id;
    let apikey_1 = decode_prepared_oauth_credential(&unkeyed.credentials[2]).installation_id;
    let apikey_2 = decode_prepared_oauth_credential(&unkeyed.credentials[3]).installation_id;
    for id in [&opaque_1, &opaque_2, &apikey_1, &apikey_2] {
        assert_valid_v4_installation_id(id);
    }
    assert_ne!(opaque_1, opaque_2);
    assert_ne!(apikey_1, apikey_2);
}

#[tokio::test]
async fn oauth_create_preserves_existing_installation_id_and_keeps_pending_id_for_new_account() {
    use gateway_admin::model::provider_credentials::PreparedAuthorizationCredential;
    use provider_openai::credential::ResponsesTransport;

    let store = Arc::new(MemoryAccountStore::default());
    let existing_profile = profile("chatgpt-oauth-create-existing");
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: "acct_oauth_create_existing".to_owned(),
            name: "existing oauth".to_owned(),
            secret: secret("existing-oauth-at"),
            verified_account: existing_profile.clone(),
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    store.set_oauth_transport("acct_oauth_create_existing", ResponsesTransport::Http);
    let existing_installation_id = CodexCredentialCodec::decode(
        &store
            .load_current_credential(&ProviderAccountId::new("acct_oauth_create_existing").unwrap())
            .await
            .unwrap()
            .credential,
    )
    .unwrap()
    .installation_id;

    let server = MockServer::start().await;
    let existing_id_token = unsigned_test_jwt(json!({
        "email": "existing@example.com",
        "https://api.openai.com/auth": {
            "chatgpt_user_id": existing_profile.chatgpt_user_id,
            "chatgpt_account_id": existing_profile.chatgpt_account_id
        }
    }));
    let fresh_id_token = unsigned_test_jwt(json!({
        "email": "fresh@example.com",
        "https://api.openai.com/auth": {
            "chatgpt_user_id": "user-oauth-brand-new",
            "chatgpt_account_id": "ws-oauth-brand-new"
        }
    }));

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(wiremock::matchers::body_string_contains(
            "code=code-existing",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "new-existing-at",
            "refresh_token": "new-existing-rt",
            "id_token": existing_id_token
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(wiremock::matchers::body_string_contains("code=code-fresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fresh-at",
            "refresh_token": "fresh-rt",
            "id_token": fresh_id_token
        })))
        .expect(1)
        .mount(&server)
        .await;

    let pending = Arc::new(TestOAuthPending::default());
    let mut config = valid_config();
    config.config.auth.oauth_token_endpoint = format!("{}/oauth/token", server.uri());
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::clone(&pending)),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();
    let context = MutationContext {
        actor: MutationActor::AdminApiKey,
        request_id: "req-oauth-create".to_owned(),
    };

    // 1. 已有身份走 OAuth Create：保留库内既有 installation_id 与 transport
    let started_existing = admin
        .start_authorization(PendingAuthorizationMutation::new(
            ProviderKind::new("openai").unwrap(),
            AuthorizationMutationTarget::Create {
                name: "recreate existing".to_owned(),
            },
            AuthorizationOwnerBinding::from_context(&context),
        ))
        .await
        .expect("start existing oauth");
    let (existing_state, existing_pending_installation_id) = {
        let values = pending.values.lock().unwrap();
        let (_, payload, _, _) = values
            .get(&("openai".to_owned(), started_existing.flow_id.clone()))
            .unwrap();
        let doc = payload.expose_to_provider();
        (
            doc["state"].as_str().unwrap().to_owned(),
            doc["installation_id"].as_str().unwrap().to_owned(),
        )
    };
    let committed_existing = admin
        .complete_authorization(CompleteAuthorization {
            settings: None,
            context: context.clone(),
            flow_id: started_existing.flow_id,
            callback_url: format!(
                "http://127.0.0.1:1455/auth/callback?code=code-existing&state={existing_state}"
            ),
        })
        .await
        .expect("complete existing oauth");
    let PreparedAuthorizationCredential::Create(created_existing) = committed_existing.credential
    else {
        panic!("expected Create credential");
    };
    let runtime_existing = decode_prepared_oauth_credential(&created_existing);
    assert_ne!(existing_pending_installation_id, existing_installation_id);
    assert_eq!(runtime_existing.installation_id, existing_installation_id);
    assert_eq!(runtime_existing.transport, ResponsesTransport::Http);

    // 2. 全新账号走 OAuth Create：继续沿用登录 URL 绑定的 pending installation_id
    let started_fresh = admin
        .start_authorization(PendingAuthorizationMutation::new(
            ProviderKind::new("openai").unwrap(),
            AuthorizationMutationTarget::Create {
                name: "brand new oauth".to_owned(),
            },
            AuthorizationOwnerBinding::from_context(&context),
        ))
        .await
        .expect("start fresh oauth");
    let (fresh_state, fresh_pending_installation_id) = {
        let values = pending.values.lock().unwrap();
        let (_, payload, _, _) = values
            .get(&("openai".to_owned(), started_fresh.flow_id.clone()))
            .unwrap();
        let doc = payload.expose_to_provider();
        (
            doc["state"].as_str().unwrap().to_owned(),
            doc["installation_id"].as_str().unwrap().to_owned(),
        )
    };
    let committed_fresh = admin
        .complete_authorization(CompleteAuthorization {
            settings: None,
            context,
            flow_id: started_fresh.flow_id,
            callback_url: format!(
                "http://127.0.0.1:1455/auth/callback?code=code-fresh&state={fresh_state}"
            ),
        })
        .await
        .expect("complete fresh oauth");
    let PreparedAuthorizationCredential::Create(created_fresh) = committed_fresh.credential else {
        panic!("expected Create credential");
    };
    let runtime_fresh = decode_prepared_oauth_credential(&created_fresh);
    assert_eq!(runtime_fresh.installation_id, fresh_pending_installation_id);
    assert_eq!(runtime_fresh.transport, ResponsesTransport::PreferWebsocket);
}

#[tokio::test]
async fn reimport_stale_token_guard_protects_fresher_rt_and_allows_recovery_paths() {
    use gateway_admin::model::credential_file::CREDENTIAL_SCHEMA_VERSION;
    use gateway_core::account::{NewProviderAccount, OutboundProxy};
    use provider_openai::credential::{
        CodexCookie, CodexCredentialData, CodexOAuthCredentialData, ResponsesTransport,
    };
    use secrecy::ExposeSecret;

    let seed_oauth = |store: Arc<MemoryAccountStore>,
                      id: &'static str,
                      user_id: &'static str,
                      ws: &'static str,
                      access_token: String,
                      refresh_token: Option<&'static str>,
                      expires_at: Option<DateTime<Utc>>,
                      next_refresh_at: Option<DateTime<Utc>>,
                      enabled: bool,
                      state: CredentialState,
                      with_cookie: bool| async move {
        let installation_id = Uuid::new_v4().to_string();
        let cookies = if with_cookie {
            vec![CodexCookie {
                name: "__oailb".to_owned(),
                value: "sticky-route".to_owned(),
                domain: "chatgpt.com".to_owned(),
                path: "/".to_owned(),
                host_only: false,
                secure: true,
                expires_at: None,
            }]
        } else {
            Vec::new()
        };
        let cred = CodexCredentialCodec::encode_complete(CodexCredentialData::OAuth(
            CodexOAuthCredentialData {
                transport: ResponsesTransport::Http,
                schema_version: CREDENTIAL_SCHEMA_VERSION,
                principal: None,
                installation_id: installation_id.clone(),
                access_token,
                pat_fedramp: false,
                refresh_token: refresh_token.map(str::to_owned),
                id_token: Some("stored-id-token".to_owned()),
                client_id: None,
                scopes: None,
                cookies,
            },
        ))
        .unwrap();
        let account = ProviderAccount::new(
            ProviderAccountId::new(id).unwrap(),
            ProviderKind::new("openai").unwrap(),
            id.to_owned(),
            Some(user_id.to_owned()),
            "oauth".to_owned(),
            CredentialRevision::new(1).unwrap(),
            expires_at.map(SystemTime::from),
        )
        .with_profile(None, Some(ws.to_owned()), None)
        .with_account_facts(enabled, state, QuotaState::unknown(), None, None)
        .with_refresh_schedule(
            refresh_token.is_some(),
            next_refresh_at.map(SystemTime::from),
        );
        store
            .create_account(NewProviderAccount {
                account,
                credential: cred,
                model_access: None,
            })
            .await
            .unwrap();
        installation_id
    };

    let jwt_with_times = |user_id: &str, ws: &str, iat: Option<i64>, exp: Option<i64>| {
        let mut payload = json!({
            "https://api.openai.com/auth": {
                "chatgpt_user_id": user_id,
                "chatgpt_account_id": ws
            }
        });
        if let Some(iat) = iat {
            payload["iat"] = json!(iat);
        }
        if let Some(exp) = exp {
            payload["exp"] = json!(exp);
        }
        unsigned_test_jwt(payload)
    };

    let store = Arc::new(MemoryAccountStore::default());
    let stored_exp = Utc.timestamp_opt(2_000_000_800, 0).single().unwrap();
    let stored_next_refresh = Utc.timestamp_opt(2_000_000_400, 0).single().unwrap();

    // 1. 健康启用账号（iat=2000，含 Http + cookie + stored_exp）
    let stored_healthy_at = jwt_with_times(
        "user-guard-healthy",
        "ws-1",
        Some(2000),
        Some(stored_exp.timestamp()),
    );
    let healthy_install_id = seed_oauth(
        Arc::clone(&store),
        "acct_guard_healthy",
        "user-guard-healthy",
        "ws-1",
        stored_healthy_at.clone(),
        Some("rt-stored-newer"),
        Some(stored_exp),
        Some(stored_next_refresh),
        true,
        CredentialState::Ready,
        true,
    )
    .await;

    // 2. 仅有 exp（无 iat）的健康账号
    let exp_only_install_id = seed_oauth(
        Arc::clone(&store),
        "acct_guard_exp_only",
        "user-guard-exp-only",
        "ws-1",
        jwt_with_times("user-guard-exp-only", "ws-1", None, Some(2_000_000_500)),
        Some("rt-exp-stored"),
        Some(Utc.timestamp_opt(2_000_000_500, 0).single().unwrap()),
        None,
        true,
        CredentialState::Ready,
        false,
    )
    .await;

    // 3. 已失效（Expired）、已停用（enabled=false）、无 RT（has_refresh_token=false）账号：均允许旧令牌恢复
    let expired_install_id = seed_oauth(
        Arc::clone(&store),
        "acct_guard_expired",
        "user-guard-expired",
        "ws-1",
        jwt_with_times(
            "user-guard-expired",
            "ws-1",
            Some(2000),
            Some(2_000_000_800),
        ),
        Some("rt-dead"),
        None,
        None,
        true,
        CredentialState::Expired,
        false,
    )
    .await;
    let disabled_install_id = seed_oauth(
        Arc::clone(&store),
        "acct_guard_disabled",
        "user-guard-disabled",
        "ws-1",
        jwt_with_times(
            "user-guard-disabled",
            "ws-1",
            Some(2000),
            Some(2_000_000_800),
        ),
        Some("rt-disabled-stored"),
        None,
        None,
        false,
        CredentialState::Ready,
        false,
    )
    .await;
    let no_rt_install_id = seed_oauth(
        Arc::clone(&store),
        "acct_guard_no_rt",
        "user-guard-no-rt",
        "ws-1",
        jwt_with_times("user-guard-no-rt", "ws-1", Some(2000), Some(2_000_000_800)),
        None,
        None,
        None,
        true,
        CredentialState::Ready,
        false,
    )
    .await;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/accounts/v1/user-auth-credential/whoami"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "email": "pat@example.com",
            "chatgpt_user_id": "user-guard-healthy",
            "chatgpt_account_id": "ws-1",
            "chatgpt_plan_type": "team",
            "chatgpt_account_is_fedramp": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    let mut config = valid_config();
    config.config.auth.oauth_token_endpoint = format!("{}/oauth/token", server.uri());
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();

    let import_one = |doc: Value| PrepareCredentialImport {
        default_outbound_proxy: None,
        document: ProviderDocument::new(OpaqueProviderData::new(doc.as_object().unwrap().clone())),
    };

    // (a) 健康账号：incoming iat < stored iat 且 RT 不同 -> 拒绝 Conflict
    let stale_err = admin
        .prepare_import(import_one(json!({
            "accessToken": jwt_with_times("user-guard-healthy", "ws-1", Some(1000), Some(2_000_000_100)),
            "refreshToken": "rt-older"
        })))
        .await
        .expect_err("stale import must be rejected");
    assert_eq!(stale_err.kind(), ProviderAdminErrorKind::Conflict);
    assert_eq!(
        stale_err.public_message(),
        Some(
            "导入令牌早于 CPR 当前令牌，已拒绝覆盖以保护较新的 RT（如需强制恢复请先停用或重新授权）"
        )
    );

    // (b) 健康账号：incoming RT == stored RT（即使入参 AT 更旧）-> 放行并完整保留库内令牌/Cookie/到期/刷新计划，同时应用新名称与代理
    let proxy = OutboundProxy::parse("http://127.0.0.1:18080").unwrap();
    let same_rt_prepared = admin
        .prepare_import(PrepareCredentialImport {
            default_outbound_proxy: Some(proxy.clone()),
            document: ProviderDocument::new(OpaqueProviderData::new(
                json!({
                    "name": "updated-label",
                    "accessToken": jwt_with_times("user-guard-healthy", "ws-1", Some(1000), Some(2_000_000_100)),
                    "refreshToken": "rt-stored-newer"
                })
                .as_object()
                .unwrap()
                .clone(),
            )),
        })
        .await
        .expect("same RT import keeps stored secret");
    let same_rt_cred = &same_rt_prepared.credentials[0];
    assert_eq!(
        same_rt_cred.expected_credential_revision,
        Some(gateway_admin::model::Revision::new(1).unwrap())
    );
    assert_eq!(same_rt_cred.name, "updated-label");
    assert_eq!(same_rt_cred.outbound_proxy.as_ref(), Some(&proxy));
    assert_eq!(same_rt_cred.access_token_expires_at, Some(stored_exp));
    assert_eq!(same_rt_cred.next_refresh_at, Some(stored_next_refresh));
    let same_rt_runtime = decode_prepared_oauth_credential(same_rt_cred);
    assert_eq!(same_rt_runtime.installation_id, healthy_install_id);
    assert_eq!(same_rt_runtime.transport, ResponsesTransport::Http);
    assert_eq!(same_rt_runtime.cookies.len(), 1);
    assert_eq!(same_rt_runtime.cookies[0].name, "__oailb");
    let same_rt_oauth = same_rt_runtime.authentication.oauth().unwrap();
    assert_eq!(
        same_rt_oauth.access_token.expose_secret(),
        stored_healthy_at
    );
    assert_eq!(
        same_rt_oauth
            .id_token
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("stored-id-token")
    );

    // (c) 健康账号：incoming iat == stored iat 与 iat > stored iat（不同 RT）均放行并保留 installation_id + transport
    for (iat, rt) in [(2000, "rt-equal-iat"), (3000, "rt-newer-iat")] {
        let allowed = admin
            .prepare_import(import_one(json!({
                "accessToken": jwt_with_times("user-guard-healthy", "ws-1", Some(iat), Some(2_000_001_000)),
                "refreshToken": rt
            })))
            .await
            .expect("equal or newer iat allowed");
        assert_eq!(
            allowed.credentials[0].expected_credential_revision,
            Some(gateway_admin::model::Revision::new(1).unwrap())
        );
        let runtime = decode_prepared_oauth_credential(&allowed.credentials[0]);
        assert_eq!(runtime.installation_id, healthy_install_id);
        assert_eq!(runtime.transport, ResponsesTransport::Http);
        assert_eq!(
            runtime
                .authentication
                .oauth()
                .unwrap()
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some(rt)
        );
    }

    // (d) 缺少 iat 时成对回退比较 exp
    let stale_exp_err = admin
        .prepare_import(import_one(json!({
            "accessToken": jwt_with_times("user-guard-exp-only", "ws-1", None, Some(2_000_000_100)),
            "refreshToken": "rt-exp-older"
        })))
        .await
        .expect_err("older exp must be rejected when iat is absent");
    assert_eq!(stale_exp_err.kind(), ProviderAdminErrorKind::Conflict);
    let newer_exp = admin
        .prepare_import(import_one(json!({
            "accessToken": jwt_with_times("user-guard-exp-only", "ws-1", None, Some(2_000_000_900)),
            "refreshToken": "rt-exp-newer"
        })))
        .await
        .expect("newer exp allowed");
    assert_eq!(
        decode_prepared_oauth_credential(&newer_exp.credentials[0]).installation_id,
        exp_only_install_id
    );

    // (e) 双方既无成对 iat 又无成对 exp 时不误拦（打 warn 放行）
    let uncomparable = admin
        .prepare_import(import_one(json!({
            "accessToken": jwt_with_times("user-guard-exp-only", "ws-1", Some(1000), None),
            "refreshToken": "rt-uncomparable"
        })))
        .await
        .expect("uncomparable claims must not cross-compare iat vs exp");
    assert_eq!(
        decode_prepared_oauth_credential(&uncomparable.credentials[0]).installation_id,
        exp_only_install_id
    );

    // (f) Expired / 已停用 / 无 RT 账号允许较旧令牌覆盖恢复，并仍保留 installation_id 与 transport
    for (user_id, expected_install_id) in [
        ("user-guard-expired", expired_install_id),
        ("user-guard-disabled", disabled_install_id),
        ("user-guard-no-rt", no_rt_install_id),
    ] {
        let recovered = admin
            .prepare_import(import_one(json!({
                "accessToken": jwt_with_times(user_id, "ws-1", Some(1000), Some(2_000_000_100)),
                "refreshToken": "rt-recovery"
            })))
            .await
            .expect("non-ready, disabled, or no-RT account must allow recovery import");
        let runtime = decode_prepared_oauth_credential(&recovered.credentials[0]);
        assert_eq!(runtime.installation_id, expected_install_id);
        assert_eq!(runtime.transport, ResponsesTransport::Http);
    }

    // (g) at- PAT 导入不受 OAuth RT 旧令牌保护拦截，且仍保留 installation_id 与 transport
    let pat_imported = admin
        .prepare_import(import_one(json!({
            "accessToken": "at-guard-bypass-token"
        })))
        .await
        .expect("PAT import bypasses OAuth stale-token guard");
    let pat_runtime = decode_prepared_oauth_credential(&pat_imported.credentials[0]);
    assert_eq!(pat_runtime.installation_id, healthy_install_id);
    assert_eq!(pat_runtime.transport, ResponsesTransport::Http);
    assert!(pat_imported.credentials[0].client_profile.is_none());

    // (h) 首次导入全新身份时 expected_credential_revision 为 None，且自动快照全局画像
    let fresh_import = admin
        .prepare_import(import_one(json!({
            "accessToken": jwt_with_times("user-guard-brand-new", "ws-new", Some(3000), Some(2_000_001_000)),
            "refreshToken": "rt-brand-new"
        })))
        .await
        .expect("brand new identity import");
    assert_eq!(
        fresh_import.credentials[0].expected_credential_revision,
        None
    );
    assert_eq!(
        fresh_import.credentials[0].client_profile,
        Some(
            provider_openai::profile::selection::ClientProfileSelection::default()
                .document()
                .unwrap()
        )
    );
}

#[tokio::test]
async fn plugin_auth_rejection_expires_and_wakes_only_authoritative_matching_revision() {
    let oauth_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {
                "code": "refresh_token_invalidated",
                "message": "Your session has ended. Please log in again."
            }
        })))
        .expect(1)
        .mount(&oauth_server)
        .await;

    let store = Arc::new(MemoryAccountStore::default());
    let account_id = "acct_plugin_401_writeback";
    let mut verified_account = profile("chatgpt-plugin-401");
    verified_account.access_token_expires_at = Some(Utc::now() + chrono::Duration::days(1));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret("token-plugin-401"),
            verified_account,
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let typed_id = ProviderAccountId::new(account_id).unwrap();
    let original_expiry = store
        .account(account_id)
        .unwrap()
        .access_token_expires_at()
        .unwrap();

    let mut config = valid_config();
    config.config.auth.oauth_token_endpoint = format!("{}/oauth/token", oauth_server.uri());
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let admin = bundle.admin.clone();
    let rev1 = gateway_admin::model::Revision::new(1).unwrap();
    let rev2 = gateway_admin::model::Revision::new(2).unwrap();

    // (a) 非权威主机 / 前缀伪造 / 携带 userinfo / 非 401 / 过期版本 均不得过期或唤醒刷新
    for (url, status, rev) in [
        (
            "https://evil.example/backend-api/codex/responses",
            401,
            rev1,
        ),
        (
            "https://chatgpt.com/backend-api-evil/codex/responses",
            401,
            rev1,
        ),
        ("http://chatgpt.com/backend-api/codex/responses", 401, rev1),
        (
            "https://user:pass@chatgpt.com/backend-api/codex/responses",
            401,
            rev1,
        ),
        ("https://chatgpt.com/backend-api/codex/responses", 200, rev1),
        ("https://chatgpt.com/backend-api/codex/responses", 401, rev2),
    ] {
        assert!(
            !admin
                .report_auth_rejection(&typed_id, rev, url, status)
                .await
                .unwrap(),
            "must ignore url={url} status={status} rev={}",
            rev.get()
        );
    }
    assert_eq!(
        store.account(account_id).unwrap().access_token_expires_at(),
        Some(original_expiry)
    );
    assert_eq!(
        store.account(account_id).unwrap().credential_state(),
        CredentialState::Ready
    );
    assert!(oauth_server.received_requests().await.unwrap().is_empty());

    // (b) 权威端点 + 匹配版本 + HTTP 401 立即钳位 AT 并唤醒刷新（unauthorized_recovery）
    assert!(
        admin
            .report_auth_rejection(
                &typed_id,
                rev1,
                "https://chatgpt.com/backend-api/codex/responses",
                401,
            )
            .await
            .unwrap()
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if store.account(account_id).unwrap().credential_state() == CredentialState::Expired {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "plugin 401 writeback should trigger immediate OAuth refresh"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let requests = oauth_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(body["refresh_reason"], "unauthorized_recovery");
}

#[tokio::test]
async fn plugin_401_writeback_skips_expiry_and_refresh_while_in_backoff() {
    let oauth_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "should-not-happen"
        })))
        .expect(0)
        .mount(&oauth_server)
        .await;

    let store = Arc::new(MemoryAccountStore::default());
    let account_id = "acct_plugin_401_backoff";
    let mut verified_account = profile("chatgpt-plugin-401-backoff");
    verified_account.access_token_expires_at = Some(Utc::now() + chrono::Duration::days(1));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret("token-plugin-401-backoff"),
            verified_account,
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let typed_id = ProviderAccountId::new(account_id).unwrap();
    let original_expiry = store
        .account(account_id)
        .unwrap()
        .access_token_expires_at()
        .unwrap();

    let mut config = valid_config();
    config.config.auth.oauth_token_endpoint = format!("{}/oauth/token", oauth_server.uri());
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(Arc::clone(&store), Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("OpenAI bundle");
    let rev1 = gateway_admin::model::Revision::new(1).unwrap();

    assert!(
        !bundle
            .admin
            .report_auth_rejection(
                &typed_id,
                rev1,
                "https://chatgpt.com/backend-api/codex/responses",
                401,
            )
            .await
            .unwrap()
    );
    assert_eq!(
        store.account(account_id).unwrap().access_token_expires_at(),
        Some(original_expiry)
    );
    assert_eq!(
        store.account(account_id).unwrap().credential_state(),
        CredentialState::Ready
    );
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(oauth_server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn initialized_provider_derives_conversation_anchor_from_affinity_headers_and_leading_guidance()
 {
    let account_id = "acct_initialized_anchor";
    let store = Arc::new(MemoryAccountStore::default());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret("at-initialized-anchor"),
            verified_account: profile("chatgpt-initialized-anchor"),
            next_refresh_at: Some(Utc::now() + chrono::Duration::minutes(30)),
            enabled: true,
        })
        .await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/codex/responses"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(COMPLETED_SESSION_SSE),
        )
        .expect(6)
        .mount(&server)
        .await;
    let mut config = valid_config();
    config.config.api.base_url = server.uri();
    let bundle = provider_openai::initialize(
        config.config.clone(),
        provider_ports_with(store, Arc::new(TestOAuthPending::default())),
        Arc::new(gateway_core::account::UpstreamInfoReader::default()),
    )
    .await
    .expect("initialized OpenAI provider");
    let provider = bundle.core.clone();

    let run_turn = |req_id: &str, body: Value, headers: Vec<(&str, &str)>| {
        let provider = Arc::clone(&provider);
        let req_id = req_id.to_owned();
        let encoded_headers: Vec<Value> = headers
            .into_iter()
            .map(|(k, v)| json!([k, base64::engine::general_purpose::STANDARD.encode(v)]))
            .collect();
        async move {
            let mut ctx = Map::from_iter([("use_websocket".to_owned(), json!(false))]);
            if !encoded_headers.is_empty() {
                ctx.insert(
                    "opaque_request_headers".to_owned(),
                    Value::Array(encoded_headers),
                );
            }
            let payload = ProtocolPayload::json_object("openai", body.as_object().unwrap().clone())
                .unwrap()
                .with_context(ctx);
            let operation = Operation::Generate(GenerateRequest::from_protocol_payload(payload));
            let mut stream = provider
                .execute(
                    initialized_provider_request(operation, account_id),
                    initialized_attempt_context(&req_id, account_id),
                )
                .await
                .expect("execute provider stream");
            let mut conversation_id = None;
            while let Some(event) = stream.next().await {
                let event = event.expect("provider event");
                if let Some(update) = event.session_update() {
                    conversation_id = update
                        .payload()
                        .get("conversation_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                }
            }
            conversation_id.expect("derived local_conversation_id")
        }
    };

    // 1. x-session-id 派生稳定会话锚点且不出站透传
    let sess_a = run_turn(
        "req_anchor_sess_1",
        json!({"model": "gpt-5.4", "input": [{"role": "user", "content": "turn 1"}]}),
        vec![
            ("x-session-id", "non-codex-sess-1"),
            ("x-conversation-id", "non-codex-conv-1"),
        ],
    )
    .await;
    let sess_b = run_turn(
        "req_anchor_sess_2",
        json!({"model": "gpt-5.4", "input": [{"role": "user", "content": "turn 2"}]}),
        vec![
            ("x-session-id", "non-codex-sess-1"),
            ("x-conversation-id", "non-codex-conv-1"),
        ],
    )
    .await;
    assert_eq!(sess_a, sess_b);

    // 2. 仅传 x-conversation-id 同样派生稳定锚点，与 x-session-id 区分
    let conv_a = run_turn(
        "req_anchor_conv_1",
        json!({"model": "gpt-5.4", "input": [{"role": "user", "content": "turn 1"}]}),
        vec![("x-conversation-id", "non-codex-conv-only")],
    )
    .await;
    assert_ne!(conv_a, sess_a);

    // 3. 无 instructions/session/prompt_cache_key 的无状态请求按前导 developer/system 指令稳定哈希
    let guidance_a1 = run_turn(
        "req_anchor_guide_a1",
        json!({
            "model": "gpt-5.4",
            "input": [
                {"role": "developer", "content": "System A"},
                {"role": "user", "content": "Hello"}
            ]
        }),
        vec![],
    )
    .await;
    let guidance_a2 = run_turn(
        "req_anchor_guide_a2",
        json!({
            "model": "gpt-5.4",
            "input": [
                {"role": "developer", "content": "System A"},
                {"role": "user", "content": "Hello"},
                {"role": "assistant", "content": "Hi"},
                {"role": "user", "content": "Follow up"}
            ]
        }),
        vec![],
    )
    .await;
    let guidance_b = run_turn(
        "req_anchor_guide_b",
        json!({
            "model": "gpt-5.4",
            "input": [
                {"role": "developer", "content": "System B"},
                {"role": "user", "content": "Hello"}
            ]
        }),
        vec![],
    )
    .await;
    assert_eq!(guidance_a1, guidance_a2);
    assert_ne!(guidance_a1, guidance_b);

    let received = server.received_requests().await.unwrap();
    for req in received {
        assert!(!req.headers.contains_key("x-session-id"));
        assert!(!req.headers.contains_key("x-conversation-id"));
    }
}
