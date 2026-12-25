//! 通过管理入口核对后台账号操作切换凭据及账号固定画像时的出站身份

use std::sync::Arc;

use gateway_admin::model::provider_credentials::{
    ConsumeProviderResetCredit, ProviderQuotaRequest,
};
use gateway_core::account::OpaqueProviderData;
use provider_openai::credential::ImportCodexOAuthCredential;
use serde_json::json;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

use crate::admin::initialized_test_bundle;
use crate::support::{MemoryAccountStore, fedramp_secret, profile, secret};

#[tokio::test]
async fn desktop_requests_bind_device_and_routing_to_the_selected_account() {
    let server = MockServer::start().await;
    for (endpoint, body) in [
        (
            "/api/codex/usage",
            json!({
                "rate_limit":{"allowed":true,"primary_window":{"used_percent":10}},
                "credits":{"has_credits":true,"unlimited":false,"balance":"42"}
            }),
        ),
        (
            "/api/codex/rate-limit-reset-credits",
            json!({"available_count":1,"credits":[]}),
        ),
        (
            "/api/codex/rate-limit-reset-credits/consume",
            json!({"code":"reset"}),
        ),
        ("/api/codex/profiles/me", json!({"profile":{},"stats":{}})),
        (
            "/backend-api/subscriptions",
            json!({"active_until":"2027-01-01T00:00:00Z"}),
        ),
    ] {
        Mock::given(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(2)
            .mount(&server)
            .await;
    }
    let store = Arc::new(MemoryAccountStore::default());
    let admin = initialized_test_bundle(store.clone(), server.uri())
        .await
        .admin;
    for (id, fedramp) in [("acct_fedramp", true), ("acct_regular", false)] {
        let upstream = format!("upstream-{id}");
        store
            .seed_oauth_credential(ImportCodexOAuthCredential {
                account_id: id.into(),
                name: id.into(),
                secret: if fedramp {
                    fedramp_secret(id)
                } else {
                    secret(id)
                },
                verified_account: profile(&upstream),
                next_refresh_at: None,
                enabled: true,
            })
            .await;
        let account = store.account(id).unwrap();
        let credential = store
            .repository()
            .load_runtime_credential(&account)
            .await
            .unwrap();
        let before = server.received_requests().await.unwrap().len();
        let quota = admin
            .quota(ProviderQuotaRequest {
                account_id: account.id().clone(),
                refresh: true,
                rolling_usage: None,
            })
            .await
            .unwrap();
        assert_eq!(quota.credits.unwrap().balance.as_deref(), Some("42"));
        admin.reset_credits(account.id()).await.unwrap();
        admin
            .consume_reset_credit(ConsumeProviderResetCredit {
                account_id: account.id().clone(),
                credit_id: None,
                redeem_request_id: uuid::Uuid::new_v4(),
            })
            .await
            .unwrap();
        admin.profile_statistics(account.id()).await.unwrap();
        admin.subscription(account.id()).await.unwrap().unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len() - before, 5);
        for request in &requests[before..] {
            let headers = &request.headers;
            assert_eq!(headers["authorization"], format!("Bearer {id}"));
            assert_eq!(headers["chatgpt-account-id"], upstream);
            assert_eq!(headers["oai-did"], credential.installation_id);
            assert_eq!(
                headers
                    .get("x-openai-fedramp")
                    .map(|value| value.to_str().unwrap()),
                fedramp.then_some("true")
            );
            assert!(!headers.contains_key("cookie"));
        }
    }
}

#[tokio::test]
async fn account_requests_honor_per_account_pinned_client_profile() {
    let server = MockServer::start().await;
    for (endpoint, body) in [
        (
            "/api/codex/usage",
            json!({
                "rate_limit":{"allowed":true,"primary_window":{"used_percent":10}},
                "credits":{"has_credits":true,"unlimited":false,"balance":"10"}
            }),
        ),
        (
            "/api/codex/rate-limit-reset-credits",
            json!({"available_count":1,"credits":[]}),
        ),
        ("/api/codex/profiles/me", json!({"profile":{},"stats":{}})),
        (
            "/backend-api/subscriptions",
            json!({"active_until":"2027-01-01T00:00:00Z"}),
        ),
    ] {
        Mock::given(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(2)
            .mount(&server)
            .await;
    }
    let store = Arc::new(MemoryAccountStore::default());
    let admin = initialized_test_bundle(store.clone(), server.uri())
        .await
        .admin;
    let cli_ua = "codex_cli_rs/0.170.0 (Linux 6.8; x86_64) pinned-cli";
    let desktop_ua = "Codex Desktop/0.170.0 (Mac OS 27.0.1; arm64) pinned-desktop";
    for (id, ua, desktop) in [
        ("acct_pinned_cli", cli_ua, false),
        ("acct_pinned_desktop", desktop_ua, true),
    ] {
        let upstream = format!("upstream-{id}");
        store
            .seed_oauth_credential(ImportCodexOAuthCredential {
                account_id: id.into(),
                name: id.into(),
                secret: secret(id),
                verified_account: profile(&upstream),
                next_refresh_at: None,
                enabled: true,
            })
            .await;
        let pinned = OpaqueProviderData::new(
            json!({"mode": "custom", "userAgent": ua})
                .as_object()
                .unwrap()
                .clone(),
        );
        store.set_client_profile(id, Some(pinned));
        let account = store.account(id).unwrap();
        let before = server.received_requests().await.unwrap().len();
        admin
            .quota(ProviderQuotaRequest {
                account_id: account.id().clone(),
                refresh: true,
                rolling_usage: None,
            })
            .await
            .unwrap();
        admin.reset_credits(account.id()).await.unwrap();
        admin.profile_statistics(account.id()).await.unwrap();
        admin.subscription(account.id()).await.unwrap().unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len() - before, 4);
        for request in &requests[before..] {
            let headers = &request.headers;
            assert_eq!(headers["user-agent"], ua);
            assert_eq!(headers.contains_key("x-openai-web-frontend"), desktop);
            assert_eq!(headers.contains_key("oai-did"), desktop);
            assert_eq!(
                headers.contains_key("oai-app-brand"),
                desktop && request.url.path().ends_with("/usage")
            );
        }
    }
}
