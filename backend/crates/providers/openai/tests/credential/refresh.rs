//! 验证 OpenAI 令牌刷新、凭据状态与失败反馈的持久化

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone as _, Utc};
use futures::future::BoxFuture;
use gateway_core::account::{
    AccountErrorReason, AccountStateChange, AccountStatus, CredentialState, ProviderAccountId,
    ProviderAccountStore, QuotaAccessChange, QuotaEvidence, QuotaState, QuotaWriteOutcome,
};
use gateway_core::policy::ClientApiKeyId;
use gateway_core::provider_ports::{
    ProviderCredentialState, ProviderCredentialStatePort, ProviderLeaseAcquisition,
    ProviderLeasePort, ProviderLeaseRequest, ProviderRefreshPolicy, ProviderRuntimePolicyPort,
    ProviderSchedulingState, ProviderStoreError,
};
use gateway_core::routing::ProviderKind;
use provider_openai::credential::token_client::{
    OpenAiTokenClient, RefreshFailure, TokenClientConfig, TokenPair, TokenRefresher,
};
use provider_openai::credential::{
    CodexCredentialCodec, CodexCredentialRefreshOutcome, CodexCredentialRefreshService,
    ImportCodexOAuthCredential,
};
use secrecy::{ExposeSecret as _, SecretString};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::support::{MemoryAccountStore, profile, secret};

struct SingleUseRefresher {
    calls: AtomicUsize,
    response: Mutex<Option<TokenPair>>,
}

impl SingleUseRefresher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            response: Mutex::new(Some(TokenPair {
                access_token: Some("refreshed-access-token".to_owned()),
                refresh_token: None,
                id_token: None,
                expires_in: None,
            })),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn with_id_token(id_token: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            response: Mutex::new(Some(TokenPair {
                access_token: Some("refreshed-access-token".to_owned()),
                refresh_token: None,
                id_token: Some(id_token.to_owned()),
                expires_in: None,
            })),
        })
    }

    fn with_access_token(access_token: String) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            response: Mutex::new(Some(TokenPair {
                access_token: Some(access_token),
                refresh_token: None,
                id_token: None,
                expires_in: None,
            })),
        })
    }

    fn without_rotated_tokens() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            response: Mutex::new(Some(TokenPair {
                access_token: None,
                refresh_token: None,
                id_token: None,
                expires_in: None,
            })),
        })
    }
}

#[async_trait]
impl TokenRefresher for SingleUseRefresher {
    async fn refresh(&self, _: &str) -> Result<TokenPair, RefreshFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.response
            .lock()
            .expect("refresh response lock")
            .take()
            .ok_or_else(|| RefreshFailure::Transport {
                redacted: false,
                source: None,
                message: Some("test refresh response is exhausted".to_owned()),
                upstream: None,
            })
    }
}

struct FailingRefresher {
    failure: RefreshFailure,
}

#[async_trait]
impl TokenRefresher for FailingRefresher {
    async fn refresh(&self, _: &str) -> Result<TokenPair, RefreshFailure> {
        Err(self.failure.clone())
    }
}

#[derive(Default)]
struct RefreshLeases {
    rotate_before_acquire: Option<Arc<MemoryAccountStore>>,
}

impl ProviderLeasePort for RefreshLeases {
    fn load_state<'a>(
        &'a self,
        _: &'a ClientApiKeyId,
        _: &'a ProviderKind,
        _: &'a [ProviderAccountId],
        _pool: gateway_core::provider_ports::ProviderConcurrencyPool,
    ) -> BoxFuture<'a, Result<ProviderSchedulingState, ProviderStoreError>> {
        Box::pin(async { panic!("scheduled credential refresh does not load scheduling state") })
    }

    fn try_acquire(
        &self,
        request: ProviderLeaseRequest,
    ) -> BoxFuture<'_, Result<ProviderLeaseAcquisition, ProviderStoreError>> {
        Box::pin(async move {
            if let (ProviderLeaseRequest::Refresh(request), Some(store)) =
                (&request, &self.rotate_before_acquire)
            {
                let before = store.account(request.account_id().as_str()).unwrap();
                store
                    .repository()
                    .rotate_refreshed_oauth_secret(
                        &before,
                        secret("another-refresh"),
                        Some(SystemTime::now() + Duration::from_secs(3600)),
                        None,
                    )
                    .await
                    .unwrap();
            }
            match request {
                ProviderLeaseRequest::RefreshCapacity(_) | ProviderLeaseRequest::Refresh(_) => {
                    Ok(ProviderLeaseAcquisition::Acquired(Box::new(())))
                }
                ProviderLeaseRequest::Scheduling(_) => {
                    panic!("scheduled credential refresh must not acquire a scheduling lease")
                }
            }
        })
    }
}

struct RefreshCredentialState;

impl ProviderCredentialStatePort for RefreshCredentialState {
    fn replace(&self, _: ProviderCredentialState) -> BoxFuture<'_, Result<(), ProviderStoreError>> {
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

struct MutableRuntimePolicy {
    policy: Mutex<ProviderRefreshPolicy>,
}

impl MutableRuntimePolicy {
    fn new(margin: Duration) -> Arc<Self> {
        Arc::new(Self {
            policy: Mutex::new(refresh_policy(margin)),
        })
    }

    fn set_margin(&self, margin: Duration) {
        *self.policy.lock().expect("runtime policy lock") = refresh_policy(margin);
    }
}

impl ProviderRuntimePolicyPort for MutableRuntimePolicy {
    fn load_refresh_policy(
        &self,
    ) -> BoxFuture<'_, Result<ProviderRefreshPolicy, ProviderStoreError>> {
        Box::pin(async { Ok(*self.policy.lock().expect("runtime policy lock")) })
    }
}

fn refresh_policy(margin: Duration) -> ProviderRefreshPolicy {
    ProviderRefreshPolicy::try_new(margin, NonZeroU32::new(1).expect("positive concurrency"))
        .expect("valid refresh policy")
}

fn refresh_service(
    store: &Arc<MemoryAccountStore>,
    refresher: Arc<SingleUseRefresher>,
    runtime_policy: Arc<MutableRuntimePolicy>,
) -> CodexCredentialRefreshService {
    CodexCredentialRefreshService::new(
        store.repository(),
        refresher,
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        runtime_policy,
        Arc::new(crate::RecordingDiagnostics::default()),
    )
}

async fn seed_refreshable_account(
    store: &Arc<MemoryAccountStore>,
    account_id: &str,
    access_token_expires_at: SystemTime,
    retry_not_before: Option<SystemTime>,
) {
    let mut verified_account = profile(&format!("chatgpt-{account_id}"));
    verified_account.access_token_expires_at = Some(DateTime::<Utc>::from(access_token_expires_at));
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.to_owned(),
            name: account_id.to_owned(),
            secret: secret(&format!("access-{account_id}")),
            verified_account,
            next_refresh_at: retry_not_before.map(DateTime::<Utc>::from),
            enabled: true,
        })
        .await;
}

#[tokio::test]
async fn shutdown_preserves_inflight_token_rotation_and_skips_queued_accounts() {
    struct RotatingRefresher(gateway_core::lifecycle::CancellationToken);
    #[async_trait]
    impl TokenRefresher for RotatingRefresher {
        async fn refresh(&self, _: &str) -> Result<TokenPair, RefreshFailure> {
            self.0.cancel();
            tokio::task::yield_now().await;
            Ok(TokenPair {
                access_token: Some("new-access".to_owned()),
                refresh_token: Some("new-refresh".to_owned()),
                id_token: None,
                expires_in: None,
            })
        }
    }

    let store = Arc::new(MemoryAccountStore::default());
    let cancellation = gateway_core::lifecycle::CancellationToken::new();
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(RotatingRefresher(cancellation.clone())),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(300)),
        Arc::new(crate::RecordingDiagnostics::default()),
    );
    for id in ["acct_rotation_a", "acct_rotation_b"] {
        seed_refreshable_account(&store, id, SystemTime::now(), None).await;
    }
    let outcomes = service.refresh_due_until(&cancellation).await.unwrap();
    let [CodexCredentialRefreshOutcome::Refreshed { account_id, .. }] = outcomes.as_slice() else {
        panic!("only the started exchange should finish");
    };
    let account = store.account(account_id).expect("refreshed account");
    let stored = store
        .load_credential(account.id(), account.revision())
        .await
        .expect("stored rotation");
    let runtime = CodexCredentialCodec::decode(&stored.credential).expect("runtime credential");
    assert_eq!(
        runtime
            .authentication
            .oauth()
            .expect("OAuth credential")
            .refresh_token
            .as_ref()
            .expect("rotated refresh token")
            .expose_secret(),
        "new-refresh"
    );
}

#[tokio::test]
async fn scheduled_refresh_rotates_tokens_without_enabling_scheduling() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let refresher = SingleUseRefresher::new();
    let service = refresh_service(&store, Arc::clone(&refresher), policy);
    let account_id = "acct_disabled_refresh";
    seed_refreshable_account(&store, account_id, SystemTime::now(), None).await;
    let before = store.account(account_id).expect("seeded account");
    store
        .set_enabled(before.id(), false)
        .await
        .expect("disable scheduling");

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { account_id: refreshed_id, .. }]
            if refreshed_id == account_id
    ));
    assert_eq!(refresher.calls(), 1);
    let after = store.account(account_id).expect("refreshed account");
    assert!(!after.enabled());
    assert_eq!(after.quota(), before.quota());
    assert_eq!(
        after.status_projection(SystemTime::now(), None).status,
        AccountStatus::Disabled
    );
    let loaded = store
        .load_credential(after.id(), after.revision())
        .await
        .expect("refreshed credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime credential");
    assert_eq!(
        runtime
            .authentication
            .oauth()
            .expect("OAuth credential")
            .access_token
            .expose_secret(),
        "refreshed-access-token"
    );
}

#[tokio::test]
async fn scheduled_refresh_stops_retrying_rejected_disabled_credentials() {
    let store = Arc::new(MemoryAccountStore::default());
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(FailingRefresher {
            failure: RefreshFailure::InvalidGrant {
                message: None,
                upstream: None,
            },
        }),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        Arc::new(crate::RecordingDiagnostics::default()),
    );
    let account_id = "acct_disabled_rejected";
    seed_refreshable_account(&store, account_id, SystemTime::now(), None).await;
    let account = store.account(account_id).expect("seeded account");
    store
        .set_enabled(account.id(), false)
        .await
        .expect("disable scheduling");

    assert!(matches!(
        service
            .refresh_due()
            .await
            .expect("refresh cycle")
            .as_slice(),
        [CodexCredentialRefreshOutcome::Invalidated { .. }]
    ));
    let account = store.account(account_id).expect("rejected account");
    assert!(!account.enabled());
    assert_eq!(account.credential_state(), CredentialState::Expired);
    assert!(
        service
            .refresh_due()
            .await
            .expect("next refresh cycle")
            .is_empty()
    );
}

#[tokio::test]
async fn scheduled_refresh_uses_the_current_margin_without_persisting_a_normal_schedule() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(1));
    let refresher = SingleUseRefresher::new();
    let service = refresh_service(&store, Arc::clone(&refresher), Arc::clone(&policy));
    let account_id = "acct_dynamic_margin";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_add(Duration::from_secs(120))
            .expect("test expiry"),
        None,
    )
    .await;

    assert!(
        service
            .refresh_due()
            .await
            .expect("refresh cycle below margin")
            .is_empty()
    );
    assert_eq!(refresher.calls(), 0);
    assert!(
        store
            .account(account_id)
            .expect("seeded account")
            .next_refresh_at()
            .is_none()
    );

    policy.set_margin(Duration::from_secs(5 * 60));
    let outcomes = service
        .refresh_due()
        .await
        .expect("refresh cycle inside margin");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed {
            account_id: refreshed_account_id,
            ..
        }] if refreshed_account_id == account_id
    ));
    assert_eq!(refresher.calls(), 1);
    assert!(
        store
            .account(account_id)
            .expect("refreshed account")
            .next_refresh_at()
            .is_none()
    );
}

#[tokio::test]
async fn scheduled_refresh_staggers_accounts_sharing_the_same_expiry() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let refresher = SingleUseRefresher::new();
    let service = refresh_service(&store, Arc::clone(&refresher), policy);
    // margin=300s：寻找一个错峰偏移覆盖到 exp、一个未覆盖的账号，两者共享同一到期时刻。
    let policy_value = refresh_policy(Duration::from_secs(5 * 60));
    let mut covered = None;
    let mut pending = None;
    for index in 0..64 {
        let candidate =
            ProviderAccountId::new(format!("acct_stagger_{index}")).expect("valid account");
        let stagger = policy_value.refresh_stagger(&candidate).as_secs();
        if stagger >= 150 && covered.is_none() {
            covered = Some(candidate.clone());
        }
        if stagger < 60 && pending.is_none() {
            pending = Some(candidate);
        }
    }
    let covered = covered.expect("an account covered by its stagger");
    let pending = pending.expect("an account not yet covered by its stagger");
    // exp = now+400s：covered 的有效提前量 ≥ 450s（到期）；pending 的 ≤ 360s，
    // 即使种子与扫描之间存在秒级耗时也不会提前触发。
    let expires_at = SystemTime::now()
        .checked_add(Duration::from_secs(400))
        .expect("test expiry");
    seed_refreshable_account(&store, covered.as_str(), expires_at, None).await;
    seed_refreshable_account(&store, pending.as_str(), expires_at, None).await;

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { account_id, .. }] if account_id == covered.as_str()
    ));
    assert_eq!(refresher.calls(), 1);
    // 未到错峰窗口的账号本轮零接触：不刷新、也不落退避计划。
    let pending_account = store.account(pending.as_str()).expect("seeded account");
    assert!(pending_account.next_refresh_at().is_none());
    assert_eq!(pending_account.credential_state(), CredentialState::Ready);
}

#[tokio::test]
async fn quota_revocation_overrides_exhaustion_until_scheduled_refresh_replaces_the_token() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let service = refresh_service(&store, SingleUseRefresher::new(), policy);
    let account_id = "acct_exhausted_quota_refresh";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_add(Duration::from_secs(24 * 3600))
            .expect("test expiry"),
        None,
    )
    .await;
    let account = store.account(account_id).expect("seeded account");
    assert_eq!(
        store
            .apply_quota_access(QuotaAccessChange {
                account_id: account.id().clone(),
                expected_revision: account.revision(),
                state: QuotaState::exhausted(
                    QuotaEvidence::UsageLimitReached,
                    SystemTime::now(),
                    None,
                ),
            })
            .await
            .expect("persist exhausted quota"),
        QuotaWriteOutcome::Updated
    );

    let before = store.account(account_id).expect("exhausted account");
    assert_eq!(
        before.status_projection(SystemTime::now(), None).status,
        AccountStatus::QuotaExhausted
    );
    assert!(service.refresh_due().await.unwrap().is_empty());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/codex/usage"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_raw(r#"{"detail":{"code":"token_revoked"}}"#, "text/plain"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let quota = super::quota::quota_service_with_base_url(
        &store,
        reqwest::Client::builder().no_proxy().build().unwrap(),
        server.uri(),
    );
    assert_eq!(quota.synchronize().await.unwrap().revoked, 1);
    let revoked = store.account(account_id).expect("revoked account");
    let status = revoked.status_projection(SystemTime::now(), None);
    assert_eq!(status.status, AccountStatus::Error);
    assert_eq!(
        status.error_reason,
        Some(AccountErrorReason::AccessTokenExpired)
    );
    assert_eq!(revoked.quota(), before.quota());
    assert_eq!(revoked.revision(), before.revision());

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed {
            account_id: refreshed_account_id,
            ..
        }] if refreshed_account_id == account_id
    ));
    let account = store.account(account_id).expect("refreshed account");
    assert!(account.quota().is_exhausted());
    assert_eq!(
        account.status_projection(SystemTime::now(), None).status,
        AccountStatus::QuotaExhausted
    );
    assert!(
        !store
            .expire_access_token(&before, SystemTime::now())
            .await
            .unwrap()
    );
    let loaded = store
        .load_credential(account.id(), account.revision())
        .await
        .expect("refreshed credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime credential");
    let oauth = runtime.authentication.oauth().expect("OAuth credential");
    assert_eq!(oauth.access_token.expose_secret(), "refreshed-access-token");
    let expected_refresh_token = format!("rt-access-{account_id}");
    assert_eq!(
        oauth
            .refresh_token
            .as_ref()
            .map(SecretString::expose_secret),
        Some(expected_refresh_token.as_str())
    );
}

#[tokio::test]
async fn scheduled_refresh_stops_on_revoked_refresh_token_and_preserves_the_message() {
    let store = Arc::new(MemoryAccountStore::default());
    let server = MockServer::start().await;
    let upstream_message = "Your session has ended. Please log in again.";
    let service = unauthorized_refresh_service(
        &store,
        &server,
        "refresh_token_invalidated",
        upstream_message,
    )
    .await;
    let account_id = "acct_invalid_refresh_token";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_add(Duration::from_secs(120))
            .expect("test expiry"),
        None,
    )
    .await;

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Invalidated {
            account_id: invalidated_account_id,
        }] if invalidated_account_id == account_id
    ));
    let account = store.account(account_id).expect("invalidated account");
    assert_eq!(account.credential_state(), CredentialState::Expired);
    assert_eq!(
        account.last_error_reason(),
        Some(AccountErrorReason::CredentialExpired)
    );
    assert_eq!(account.last_error_message(), Some(upstream_message));
    assert_eq!(account.next_refresh_at(), None);
    assert!(
        service
            .refresh_due()
            .await
            .expect("next refresh cycle")
            .is_empty()
    );
}

async fn unauthorized_refresh_service(
    store: &Arc<MemoryAccountStore>,
    server: &MockServer,
    code: &str,
    message: &str,
) -> CodexCredentialRefreshService {
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(wiremock::matchers::body_partial_json(
            serde_json::json!({"refresh_reason": "proactive_expiry"}),
        ))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {
                "message": message,
                "type": "invalid_request_error",
                "code": code
            }
        })))
        .expect(1)
        .mount(server)
        .await;
    http_refresh_service(store, server)
}

fn http_refresh_service(
    store: &Arc<MemoryAccountStore>,
    server: &MockServer,
) -> CodexCredentialRefreshService {
    CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(OpenAiTokenClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("test HTTP client"),
            TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", server.uri()),
            },
            provider_openai::profile::CodexWireProfileState::new(Default::default()),
            crate::support::runtime_policy(),
        )),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        Arc::new(crate::RecordingDiagnostics::default()),
    )
}

#[tokio::test]
async fn early_access_token_rejection_uses_unauthorized_recovery_reason() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(wiremock::matchers::body_partial_json(serde_json::json!({
            "refresh_reason": "unauthorized_recovery"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "replacement"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let store = Arc::new(MemoryAccountStore::default());
    let account_id = "acct_rejected_early";
    let mut verified_account = profile("rejected-workspace");
    let deadline = Utc::now().timestamp() + 3600;
    verified_account.access_token_expires_at = DateTime::from_timestamp(deadline, 0);
    let claims = URL_SAFE_NO_PAD.encode(serde_json::json!({"exp": deadline}).to_string());
    store
        .seed_oauth_credential(ImportCodexOAuthCredential {
            account_id: account_id.into(),
            name: account_id.into(),
            secret: secret(&format!("header.{claims}.signature")),
            verified_account,
            next_refresh_at: None,
            enabled: true,
        })
        .await;
    let account = store.account(account_id).unwrap();
    let service = http_refresh_service(&store, &server);
    assert!(service.refresh_due().await.unwrap().is_empty());
    assert!(
        store
            .expire_access_token(&account, SystemTime::now())
            .await
            .unwrap()
    );
    let outcomes = service.refresh_due().await.unwrap();
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { .. }]
    ));
}

#[tokio::test]
async fn scheduled_refresh_persists_retryable_message_inside_the_two_hour_window() {
    let store = Arc::new(MemoryAccountStore::default());
    let server = MockServer::start().await;
    let upstream_message = "Invalid refresh token.";
    let service =
        unauthorized_refresh_service(&store, &server, "invalid_refresh_token", upstream_message)
            .await;
    let account_id = "acct_retryable_unauthorized";
    let expires_at = SystemTime::now()
        .checked_sub(Duration::from_secs(30 * 60))
        .expect("expired access token");
    seed_refreshable_account(&store, account_id, expires_at, None).await;

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Transient {
            account_id: deferred_account_id,
        }] if deferred_account_id == account_id
    ));
    let account = store.account(account_id).expect("deferred account");
    assert_eq!(account.credential_state(), CredentialState::Ready);
    assert_eq!(
        account.last_error_reason(),
        Some(AccountErrorReason::AccessTokenExpired)
    );
    assert_eq!(account.last_error_message(), Some(upstream_message));
    let retry_at = account.next_refresh_at().expect("next refresh attempt");
    assert!(retry_at > SystemTime::now());
    assert!(
        retry_at
            <= expires_at
                .checked_add(Duration::from_secs(2 * 60 * 60))
                .expect("recovery deadline")
    );
    let projection = account.status_projection(SystemTime::now(), None);
    assert_eq!(projection.status, AccountStatus::Error);
    assert_eq!(projection.error_message.as_deref(), Some(upstream_message));
}

#[tokio::test]
async fn scheduled_refresh_uses_the_final_message_after_the_two_hour_window() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let upstream_message = "Invalid refresh token.";
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(FailingRefresher {
            failure: RefreshFailure::Transport {
                redacted: false,
                source: None,
                message: Some(upstream_message.to_owned()),
                upstream: None,
            },
        }),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        policy,
        Arc::new(crate::RecordingDiagnostics::default()),
    );
    let account_id = "acct_exhausted_unauthorized";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_sub(Duration::from_secs(2 * 60 * 60 + 60))
            .expect("expired recovery window"),
        None,
    )
    .await;

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Invalidated {
            account_id: invalidated_account_id,
        }] if invalidated_account_id == account_id
    ));
    let account = store.account(account_id).expect("invalidated account");
    assert_eq!(account.credential_state(), CredentialState::Expired);
    assert_eq!(account.last_error_message(), Some(upstream_message));
}

#[tokio::test]
async fn scheduled_refresh_success_clears_a_deferred_failure_message() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let account_id = "acct_recovered_after_backoff";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_sub(Duration::from_secs(60))
            .expect("expired access token"),
        None,
    )
    .await;
    let account = store.account(account_id).expect("seeded account");
    store
        .apply_state_change(AccountStateChange {
            account_id: account.id().clone(),
            expected_revision: account.revision(),
            credential_state: CredentialState::Ready,
            observed_at: SystemTime::now(),
            error_reason: Some(AccountErrorReason::AccessTokenExpired),
            message: Some("Invalid refresh token.".to_owned()),
        })
        .await
        .expect("seed deferred failure");
    let service = refresh_service(&store, SingleUseRefresher::new(), policy);

    let outcomes = service.refresh_due().await.expect("refresh cycle");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed {
            account_id: refreshed_account_id,
            ..
        }] if refreshed_account_id == account_id
    ));
    let account = store.account(account_id).expect("refreshed account");
    assert_eq!(account.credential_state(), CredentialState::Ready);
    assert_eq!(account.last_error_reason(), None);
    assert_eq!(account.last_error_message(), None);
}

#[tokio::test]
async fn scheduled_refresh_persists_a_returned_id_token() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let refresher = SingleUseRefresher::with_id_token("header.rotated-id.signature");
    let service = refresh_service(&store, refresher, policy);
    let account_id = "acct_rotated_id_token";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_add(Duration::from_secs(120))
            .expect("test expiry"),
        None,
    )
    .await;

    service.refresh_due().await.expect("refresh cycle");

    let account = store.account(account_id).expect("refreshed account");
    let loaded = store
        .load_credential(account.id(), account.revision())
        .await
        .expect("refreshed credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime credential");
    assert_eq!(
        runtime
            .authentication
            .oauth()
            .and_then(|oauth| oauth.id_token.as_ref())
            .map(SecretString::expose_secret),
        Some("header.rotated-id.signature")
    );
}

#[tokio::test]
async fn scheduled_refresh_uses_the_rotated_access_token_jwt_expiration() {
    let expires_at = Utc
        .timestamp_opt(2_000_000_000, 0)
        .single()
        .expect("valid test timestamp");
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({"exp": expires_at.timestamp()}))
            .expect("test JWT payload"),
    );
    let refresher = SingleUseRefresher::with_access_token(format!(
        "unverified-header.{payload}.unverified-signature"
    ));
    let store = Arc::new(MemoryAccountStore::default());
    let service = refresh_service(
        &store,
        refresher,
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
    );
    let account_id = "acct_rotated_access_expiration";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now()
            .checked_add(Duration::from_secs(120))
            .expect("test expiry"),
        None,
    )
    .await;

    service.refresh_due().await.expect("refresh cycle");

    assert_eq!(
        store
            .account(account_id)
            .expect("refreshed account")
            .access_token_expires_at()
            .map(DateTime::<Utc>::from),
        Some(expires_at)
    );
}

#[tokio::test]
async fn scheduled_refresh_preserves_the_stored_token_set_when_rotation_fields_are_omitted() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let refresher = SingleUseRefresher::without_rotated_tokens();
    let service = refresh_service(&store, refresher, policy);
    let account_id = "acct_omitted_token_rotation";
    let expires_at = SystemTime::now()
        .checked_add(Duration::from_secs(120))
        .expect("test expiry");
    seed_refreshable_account(&store, account_id, expires_at, None).await;

    store.set_oauth_transport(
        account_id,
        provider_openai::credential::ResponsesTransport::Http,
    );
    service.refresh_due().await.expect("refresh cycle");

    let account = store.account(account_id).expect("refreshed account");
    assert_eq!(account.access_token_expires_at(), Some(expires_at));
    let loaded = store
        .load_credential(account.id(), account.revision())
        .await
        .expect("refreshed credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime credential");
    assert_eq!(
        runtime.transport,
        provider_openai::credential::ResponsesTransport::Http
    );
    let oauth = runtime.authentication.oauth().expect("OAuth credential");
    assert_eq!(
        oauth.access_token.expose_secret(),
        format!("access-{account_id}")
    );
    let expected_refresh_token = format!("rt-access-{account_id}");
    assert_eq!(
        oauth
            .refresh_token
            .as_ref()
            .map(SecretString::expose_secret),
        Some(expected_refresh_token.as_str())
    );
}

#[tokio::test]
async fn scheduled_refresh_respects_retry_not_before_until_it_has_elapsed() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let refresher = SingleUseRefresher::new();
    let service = refresh_service(&store, Arc::clone(&refresher), policy);
    let expires_at = SystemTime::now()
        .checked_add(Duration::from_secs(120))
        .expect("test expiry");
    seed_refreshable_account(
        &store,
        "acct_future_retry",
        expires_at,
        Some(
            SystemTime::now()
                .checked_add(Duration::from_secs(60))
                .expect("future retry"),
        ),
    )
    .await;

    assert!(
        service
            .refresh_due()
            .await
            .expect("refresh cycle before retry")
            .is_empty()
    );
    assert_eq!(refresher.calls(), 0);

    seed_refreshable_account(
        &store,
        "acct_elapsed_retry",
        expires_at,
        Some(
            SystemTime::now()
                .checked_sub(Duration::from_secs(1))
                .expect("past retry"),
        ),
    )
    .await;
    let outcomes = service
        .refresh_due()
        .await
        .expect("refresh cycle after retry");

    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed {
            account_id,
            ..
        }] if account_id == "acct_elapsed_retry"
    ));
    assert_eq!(refresher.calls(), 1);
}

struct QuotaRejectionDuringRefresh {
    quota: provider_openai::credential::CodexCredentialQuotaService,
    account_id: ProviderAccountId,
    background_quota: bool,
    failure: RefreshFailure,
}

#[async_trait]
impl TokenRefresher for QuotaRejectionDuringRefresh {
    async fn refresh(&self, _: &str) -> Result<TokenPair, RefreshFailure> {
        // 模拟 RT 请求在途时，手动或周期额度查询先收到 401
        if self.background_quota {
            assert_eq!(
                self.quota.synchronize().await.expect("quota cycle").revoked,
                1
            );
        } else {
            assert!(self.quota.refresh_account(&self.account_id).await.is_err());
        }
        Err(self.failure.clone())
    }
}

#[tokio::test]
async fn quota_revocation_during_oauth_refresh_preserves_terminal_and_retry_results() {
    for (background_quota, retryable) in [(false, false), (true, false), (true, true)] {
        let store = Arc::new(MemoryAccountStore::default());
        let account_id = "acct_quota_during_refresh";
        seed_refreshable_account(
            &store,
            account_id,
            SystemTime::now() + Duration::from_secs(60),
            None,
        )
        .await;
        let account = store.account(account_id).expect("account");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/codex/usage"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": {"code": "token_revoked"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let quota = super::quota::quota_service_with_base_url(
            &store,
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            server.uri(),
        );
        let service = CodexCredentialRefreshService::new(
            store.repository(),
            Arc::new(QuotaRejectionDuringRefresh {
                quota,
                account_id: account.id().clone(),
                background_quota,
                failure: if retryable {
                    RefreshFailure::Transport {
                        redacted: false,
                        source: None,
                        message: None,
                        upstream: None,
                    }
                } else {
                    RefreshFailure::InvalidGrant {
                        message: Some("refresh token invalidated".to_owned()),
                        upstream: None,
                    }
                },
            }),
            Arc::new(RefreshLeases::default()),
            Arc::new(RefreshCredentialState),
            MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
            Arc::new(crate::RecordingDiagnostics::default()),
        );
        let outcomes = service.refresh_due().await.expect("refresh cycle");
        let current = store.account(account_id).expect("account after refresh");
        if retryable {
            assert!(matches!(
                outcomes.as_slice(),
                [CodexCredentialRefreshOutcome::Transient { .. }]
            ));
            assert!(current.next_refresh_at().is_some());
            assert_eq!(current.credential_state(), CredentialState::Ready);
            assert_eq!(
                current
                    .status_projection(SystemTime::now(), None)
                    .error_reason,
                Some(AccountErrorReason::AccessTokenExpired)
            );
        } else {
            assert!(matches!(
                outcomes.as_slice(),
                [CodexCredentialRefreshOutcome::Invalidated { .. }]
            ));
            assert_eq!(current.credential_state(), CredentialState::Expired);
            assert_eq!(
                current.last_error_message(),
                Some("refresh token invalidated")
            );
        }
    }
}

#[tokio::test]
async fn scheduled_refresh_records_native_failure_once_and_keeps_retry_state() {
    let store = Arc::new(MemoryAccountStore::default());
    let diagnostics = Arc::new(crate::RecordingDiagnostics::default());
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(FailingRefresher {
            failure: RefreshFailure::Transport {
                redacted: false,
                message: Some("safe transport summary".to_owned()),
                upstream: None,
                source: Some(std::io::Error::other("PRIVATE_OAUTH_NATIVE_CAUSE").into()),
            },
        }),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(300)),
        diagnostics.clone(),
    );
    seed_refreshable_account(&store, "acct_diagnostic", SystemTime::now(), None).await;
    let outcomes = service.refresh_due().await.unwrap();
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Transient { .. }]
    ));
    let failures = diagnostics.0.lock().unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(
        failures[0].account_id.as_ref().unwrap().as_str(),
        "acct_diagnostic"
    );
    assert_eq!(failures[0].operation, "scheduled_refresh");
    assert!(
        failures[0]
            .details
            .as_ref()
            .unwrap()
            .as_str()
            .contains("PRIVATE_OAUTH_NATIVE_CAUSE")
    );
    assert!(!format!("{:?}", failures[0]).contains("PRIVATE_OAUTH_NATIVE_CAUSE"));
}

struct PausedRefresher {
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait]
impl TokenRefresher for PausedRefresher {
    async fn refresh(&self, _: &str) -> Result<TokenPair, RefreshFailure> {
        self.entered.notify_one();
        self.resume.notified().await;
        Ok(TokenPair {
            access_token: Some("rotated-access".to_owned()),
            refresh_token: Some("rotated-refresh".to_owned()),
            id_token: None,
            expires_in: None,
        })
    }
}

#[tokio::test]
async fn cookie_feedback_during_token_exchange_cannot_discard_rotated_tokens() {
    let store = Arc::new(MemoryAccountStore::default());
    let id = "acct_cookie_refresh";
    seed_refreshable_account(&store, id, SystemTime::now(), None).await;
    let leases = Arc::new(crate::support::TestLeaseCoordinator::default());
    let selector = super::contract::selector(&store, leases.clone());
    let origin = url::Url::parse("https://chatgpt.com/backend-api/codex/responses").unwrap();
    let headers = vec!["__cf_bm=initial; Path=/; Secure; HttpOnly; Max-Age=3600".to_owned()];
    selector
        .capture_response_cookies(&store.account(id).unwrap(), &origin, &headers)
        .await
        .unwrap();
    let before = store.account(id).unwrap();
    let refresher = Arc::new(PausedRefresher {
        entered: Default::default(),
        resume: Default::default(),
    });
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        refresher.clone(),
        leases,
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(300)),
        Arc::new(crate::RecordingDiagnostics::default()),
    );
    let refresh = tokio::spawn(async move { service.refresh_due().await });
    refresher.entered.notified().await;
    let capture = selector
        .capture_response_cookies(
            &before,
            &origin,
            &["__cf_bm=concurrent; Path=/; Secure; HttpOnly; Max-Age=3600".to_owned()],
        )
        .await
        .unwrap();
    assert_eq!(capture.credential_revision, None);
    selector
        .record_failure(
            &before,
            &provider_openai::credential::CodexRuntimeAuthentication::OAuth(secret(&format!(
                "access-{id}"
            ))),
            provider_openai::credential::CodexAccountFailure::CloudflareChallenge {
                retry_after: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(store.account(id).unwrap().revision(), before.revision());
    refresher.resume.notify_one();
    assert!(matches!(
        refresh.await.unwrap().unwrap().as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { .. }]
    ));
    let after = store.account(id).unwrap();
    let data = store.repository().load_complete_data(&after).await.unwrap();
    let oauth = data.oauth().unwrap();
    assert_eq!(oauth.access_token, "rotated-access");
    assert_eq!(oauth.refresh_token.as_deref(), Some("rotated-refresh"));
    assert_eq!(oauth.cookies[0].value, "initial");
    // 提交后释放租约，后续响应仍能更新 Cookie
    let capture = selector
        .capture_response_cookies(&after, &origin, &headers)
        .await
        .unwrap();
    assert!(capture.credential_revision.is_some());
}

#[tokio::test]
async fn scheduled_refresh_rechecks_revision_after_acquiring_the_lease() {
    let store = Arc::new(MemoryAccountStore::default());
    let id = "acct_refresh_snapshot";
    seed_refreshable_account(&store, id, SystemTime::now(), None).await;
    let refresher = SingleUseRefresher::new();
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        refresher.clone(),
        Arc::new(RefreshLeases {
            rotate_before_acquire: Some(store.clone()),
        }),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(300)),
        Arc::new(crate::RecordingDiagnostics::default()),
    );
    assert_eq!(
        service.refresh_due().await.unwrap(),
        vec![CodexCredentialRefreshOutcome::Stale {
            account_id: id.to_owned()
        }]
    );
    assert_eq!(refresher.calls(), 0);
    let data = store
        .repository()
        .load_complete_data(&store.account(id).unwrap())
        .await
        .unwrap();
    assert_eq!(
        data.oauth().unwrap().refresh_token.as_deref(),
        Some("rt-another-refresh")
    );
}

#[tokio::test]
async fn scheduled_refresh_marks_account_expired_immediately_on_401_terminal_refresh_code() {
    for code in [
        "refresh_token_reused",
        "refresh_token_invalidated",
        "refresh_token_expired",
    ] {
        let store = Arc::new(MemoryAccountStore::default());
        let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": {
                    "message": format!("upstream {code}"),
                    "type": "invalid_request_error",
                    "code": code
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let service = CodexCredentialRefreshService::new(
            store.repository(),
            Arc::new(OpenAiTokenClient::new(
                reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .expect("test HTTP client"),
                TokenClientConfig {
                    client_id: "test-public-client".to_owned(),
                    token_endpoint: format!("{}/oauth/token", server.uri()),
                },
                provider_openai::profile::CodexWireProfileState::new(Default::default()),
                crate::support::runtime_policy(),
            )),
            Arc::new(RefreshLeases::default()),
            Arc::new(RefreshCredentialState),
            policy,
            Arc::new(crate::RecordingDiagnostics::default()),
        );
        let account_id = format!("acct_401_{code}");
        // AT 尚在 2 小时恢复窗口内，明确 401 终态码仍应立即置 Expired 停止重试
        let expires_at = SystemTime::now()
            .checked_add(Duration::from_secs(60))
            .expect("test expiry");
        seed_refreshable_account(&store, &account_id, expires_at, None).await;

        let outcomes = service.refresh_due().await.expect("refresh cycle");
        assert!(matches!(
            outcomes.as_slice(),
            [CodexCredentialRefreshOutcome::Invalidated { account_id: id }] if id == &account_id
        ));
        let account = store.account(&account_id).expect("invalidated account");
        assert_eq!(account.credential_state(), CredentialState::Expired);
        assert!(
            service
                .refresh_due()
                .await
                .expect("follow-up cycle must not retry")
                .is_empty()
        );
    }
}

#[tokio::test]
async fn scheduled_refresh_rescues_rotated_tokens_on_concurrent_revision_bump_with_same_rt() {
    use provider_openai::credential::CodexCookie;

    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let account_id = "acct_cas_rescue";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now() + Duration::from_secs(60),
        None,
    )
    .await;

    // 模拟刷新在途期间并发写入（如 Set-Cookie）推进了 revision，但 RT 仍是刚被上游消耗的旧值
    // count == 1 为取锁后的预校验，count == 2 为令牌轮换返回后的首次写回加载
    store.on_credential_load(Arc::new(|store, id, count| {
        let id = id.clone();
        Box::pin(async move {
            if count == 2 {
                let current = store.load_current_credential(&id).await?;
                let mut data = CodexCredentialCodec::decode_complete(&current.credential)
                    .expect("decode current");
                data.cookies_mut()
                    .expect("oauth cookies")
                    .push(CodexCookie {
                        name: "__cf_bm".to_owned(),
                        value: "fresh-cookie".to_owned(),
                        domain: "chatgpt.com".to_owned(),
                        path: "/".to_owned(),
                        host_only: false,
                        secure: true,
                        expires_at: None,
                    });
                let encoded = CodexCredentialCodec::encode_complete(data).expect("encode");
                let update = gateway_core::account::CredentialCasUpdate::new(
                    id.clone(),
                    current.account.revision(),
                    gateway_core::account::ProviderAccountUpdate {
                        account_id: id,
                        name: current.account.name().to_owned(),
                        email: current.account.email().map(str::to_owned),
                        plan_type: current.account.plan_type().map(str::to_owned),
                    },
                    encoded,
                    current.account.has_refresh_token(),
                    current.account.access_token_expires_at(),
                    current.account.next_refresh_at(),
                )
                .expect("cookie CAS update")
                .preserving_profile();
                assert!(matches!(
                    store.compare_and_swap_credential(update).await?,
                    gateway_core::account::CredentialCasOutcome::Updated(_)
                ));
            }
            Ok(())
        })
    }));

    let refresher = Arc::new(SingleUseRefresher {
        calls: AtomicUsize::new(0),
        response: Mutex::new(Some(TokenPair {
            access_token: Some("rotated-at-rescued".to_owned()),
            refresh_token: Some("rotated-rt-rescued".to_owned()),
            id_token: None,
            expires_in: None,
        })),
    });
    let service = refresh_service(&store, Arc::clone(&refresher), policy);

    let outcomes = service.refresh_due().await.expect("refresh cycle");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed {
            account_id: id,
            credential_revision: 3,
        }] if id == account_id
    ));
    assert_eq!(refresher.calls(), 1);
    let after = store.account(account_id).expect("rescued account");
    let loaded = store
        .load_current_credential(after.id())
        .await
        .expect("rescued credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime");
    let oauth = runtime.authentication.oauth().expect("oauth");
    assert_eq!(oauth.access_token.expose_secret(), "rotated-at-rescued");
    assert_eq!(
        oauth
            .refresh_token
            .as_ref()
            .map(SecretString::expose_secret),
        Some("rotated-rt-rescued")
    );
    // 并发写入的 Cookie 必须保留，不被补写覆盖丢失
    assert_eq!(runtime.cookies.len(), 1);
    assert_eq!(runtime.cookies[0].name, "__cf_bm");
}

#[tokio::test]
async fn scheduled_refresh_returns_stale_when_concurrent_write_already_replaced_rt() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let account_id = "acct_cas_newer_rt";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now() + Duration::from_secs(60),
        None,
    )
    .await;

    // 模拟并发重授权/新导入已将 RT 替换为全新令牌，补写必须放弃避免覆盖更新的 RT
    store.on_credential_load(Arc::new(|store, id, count| {
        let id = id.clone();
        Box::pin(async move {
            if count == 2 {
                let current = store.load_current_credential(&id).await?;
                let mut data = CodexCredentialCodec::decode_complete(&current.credential)
                    .expect("decode current");
                let oauth = data.oauth_mut().expect("oauth");
                oauth.access_token = "already-newer-at".to_owned();
                oauth.refresh_token = Some("already-newer-rt".to_owned());
                let encoded = CodexCredentialCodec::encode_complete(data).expect("encode");
                let update = gateway_core::account::CredentialCasUpdate::new(
                    id.clone(),
                    current.account.revision(),
                    gateway_core::account::ProviderAccountUpdate {
                        account_id: id,
                        name: current.account.name().to_owned(),
                        email: current.account.email().map(str::to_owned),
                        plan_type: current.account.plan_type().map(str::to_owned),
                    },
                    encoded,
                    true,
                    current.account.access_token_expires_at(),
                    current.account.next_refresh_at(),
                )
                .expect("concurrent RT replacement update")
                .preserving_profile();
                assert!(matches!(
                    store.compare_and_swap_credential(update).await?,
                    gateway_core::account::CredentialCasOutcome::Updated(_)
                ));
            }
            Ok(())
        })
    }));

    let refresher = Arc::new(SingleUseRefresher {
        calls: AtomicUsize::new(0),
        response: Mutex::new(Some(TokenPair {
            access_token: Some("stale-refresh-at".to_owned()),
            refresh_token: Some("stale-refresh-rt".to_owned()),
            id_token: None,
            expires_in: None,
        })),
    });
    let service = refresh_service(&store, refresher, policy);

    let outcomes = service.refresh_due().await.expect("refresh cycle");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Stale { account_id: id }] if id == account_id
    ));
    let loaded = store
        .load_current_credential(&ProviderAccountId::new(account_id).unwrap())
        .await
        .expect("stored credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime");
    let oauth = runtime.authentication.oauth().expect("oauth");
    assert_eq!(oauth.access_token.expose_secret(), "already-newer-at");
    assert_eq!(
        oauth
            .refresh_token
            .as_ref()
            .map(SecretString::expose_secret),
        Some("already-newer-rt")
    );
}

#[tokio::test]
async fn scheduled_refresh_stops_after_bounded_cas_rescue_retries() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let account_id = "acct_cas_exhausted";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now() + Duration::from_secs(60),
        None,
    )
    .await;

    // 轮换返回后每次加载前都推进 revision（RT 不变），验证补写严格有界（1 初始 + 2 重试）后返回 Stale
    store.on_credential_load(Arc::new(|store, id, count| {
        let id = id.clone();
        Box::pin(async move {
            if count >= 2 {
                let current = store.load_current_credential(&id).await?;
                let update = gateway_core::account::CredentialCasUpdate::new(
                    id.clone(),
                    current.account.revision(),
                    gateway_core::account::ProviderAccountUpdate {
                        account_id: id,
                        name: current.account.name().to_owned(),
                        email: current.account.email().map(str::to_owned),
                        plan_type: current.account.plan_type().map(str::to_owned),
                    },
                    current.credential,
                    current.account.has_refresh_token(),
                    current.account.access_token_expires_at(),
                    current.account.next_refresh_at(),
                )
                .expect("bump revision update")
                .preserving_profile();
                assert!(matches!(
                    store.compare_and_swap_credential(update).await?,
                    gateway_core::account::CredentialCasOutcome::Updated(_)
                ));
            }
            Ok(())
        })
    }));

    let refresher = Arc::new(SingleUseRefresher {
        calls: AtomicUsize::new(0),
        response: Mutex::new(Some(TokenPair {
            access_token: Some("lost-at".to_owned()),
            refresh_token: Some("lost-rt".to_owned()),
            id_token: None,
            expires_in: None,
        })),
    });
    let service = refresh_service(&store, refresher, policy);

    let outcomes = service.refresh_due().await.expect("refresh cycle");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Stale { account_id: id }] if id == account_id
    ));
    // 1 次预校验 + 1 次初始尝试 + 2 次补写重试 = 4 次 load_credential
    assert_eq!(store.credential_loads(), 4);
}

#[tokio::test]
async fn scheduled_refresh_falls_back_to_expires_in_when_access_token_is_not_jwt() {
    let store = Arc::new(MemoryAccountStore::default());
    let policy = MutableRuntimePolicy::new(Duration::from_secs(5 * 60));
    let account_id = "acct_expires_in_fallback";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now() - Duration::from_secs(5),
        None,
    )
    .await;
    let refresher = Arc::new(SingleUseRefresher {
        calls: AtomicUsize::new(0),
        response: Mutex::new(Some(TokenPair {
            access_token: Some("opaque-non-jwt-access-token".to_owned()),
            refresh_token: Some(" ".to_owned()),
            id_token: None,
            expires_in: Some(3600),
        })),
    });
    let service = refresh_service(&store, refresher, policy);
    let before = SystemTime::now();
    let outcomes = service.refresh_due().await.expect("refresh cycle");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { account_id: id, .. }] if id == account_id
    ));
    let after = store.account(account_id).expect("refreshed account");
    let expires_at = after
        .access_token_expires_at()
        .expect("expires_in fallback must populate access_token_expires_at");
    assert!(expires_at >= before + Duration::from_secs(3595));
    assert!(expires_at <= before + Duration::from_secs(3660));
    // 空白 refresh_token 不应覆盖已有合法 RT
    let loaded = store
        .load_current_credential(after.id())
        .await
        .expect("credential");
    let runtime = CodexCredentialCodec::decode(&loaded.credential).expect("runtime");
    assert_eq!(
        runtime
            .authentication
            .oauth()
            .and_then(|oauth| oauth.refresh_token.as_ref())
            .map(SecretString::expose_secret),
        Some("rt-access-acct_expires_in_fallback")
    );
}

#[tokio::test]
async fn refresh_due_and_refresh_account_now_send_matching_refresh_reasons() {
    let store = Arc::new(MemoryAccountStore::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "rotated-at",
            "refresh_token": "rotated-rt",
            "expires_in": 3600
        })))
        .expect(2)
        .mount(&server)
        .await;
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(OpenAiTokenClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("test HTTP client"),
            TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", server.uri()),
            },
            provider_openai::profile::CodexWireProfileState::new(Default::default()),
            crate::support::runtime_policy(),
        )),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        Arc::new(crate::RecordingDiagnostics::default()),
    );

    seed_refreshable_account(
        &store,
        "acct_reason_proactive",
        SystemTime::now() + Duration::from_secs(60),
        None,
    )
    .await;
    let outcomes = service.refresh_due().await.expect("proactive refresh");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { account_id, .. }]
            if account_id == "acct_reason_proactive"
    ));

    seed_refreshable_account(
        &store,
        "acct_reason_401",
        SystemTime::now() - Duration::from_secs(60),
        None,
    )
    .await;
    let account_id = ProviderAccountId::new("acct_reason_401").expect("account id");
    let outcome = service
        .refresh_account_now(&account_id)
        .await
        .expect("immediate refresh");
    assert!(matches!(
        outcome,
        Some(CodexCredentialRefreshOutcome::Refreshed { account_id: ref id, .. })
            if id == "acct_reason_401"
    ));

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 2);
    let proactive: serde_json::Value =
        serde_json::from_slice(&requests[0].body).expect("proactive JSON");
    let recovery: serde_json::Value =
        serde_json::from_slice(&requests[1].body).expect("recovery JSON");
    assert_eq!(proactive["refresh_reason"], "proactive_expiry");
    assert_eq!(recovery["refresh_reason"], "unauthorized_recovery");
}

#[tokio::test]
async fn scheduled_refresh_marks_account_expired_immediately_on_400_invalid_grant() {
    let store = Arc::new(MemoryAccountStore::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": {
                "message": "Refresh grant revoked.",
                "code": "INVALID_GRANT"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(OpenAiTokenClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("test HTTP client"),
            TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", server.uri()),
            },
            provider_openai::profile::CodexWireProfileState::new(Default::default()),
            crate::support::runtime_policy(),
        )),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        Arc::new(crate::RecordingDiagnostics::default()),
    );
    let account_id = "acct_400_invalid_grant";
    // AT 尚在 2 小时恢复窗口内，HTTP 400 invalid_grant 仍应立即置 Expired 停止重试
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now() + Duration::from_secs(60),
        None,
    )
    .await;

    let outcomes = service.refresh_due().await.expect("refresh cycle");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Invalidated { account_id: id }] if id == account_id
    ));
    let account = store.account(account_id).expect("invalidated account");
    assert_eq!(account.credential_state(), CredentialState::Expired);
    assert_eq!(account.last_error_message(), Some("Refresh grant revoked."));
    assert!(
        service
            .refresh_due()
            .await
            .expect("follow-up cycle must not retry")
            .is_empty()
    );
}

#[tokio::test]
async fn scheduled_refresh_skips_stale_batch_after_unauthorized_recovery_marks_expired() {
    struct UnauthorizedRecoveryBeforeAcquire {
        recovery_service: Arc<CodexCredentialRefreshService>,
        triggered: std::sync::atomic::AtomicBool,
    }

    impl ProviderLeasePort for UnauthorizedRecoveryBeforeAcquire {
        fn load_state<'a>(
            &'a self,
            _: &'a ClientApiKeyId,
            _: &'a ProviderKind,
            _: &'a [ProviderAccountId],
            _pool: gateway_core::provider_ports::ProviderConcurrencyPool,
        ) -> BoxFuture<'a, Result<ProviderSchedulingState, ProviderStoreError>> {
            Box::pin(async { panic!("refresh does not load scheduling state") })
        }

        fn try_acquire(
            &self,
            request: ProviderLeaseRequest,
        ) -> BoxFuture<'_, Result<ProviderLeaseAcquisition, ProviderStoreError>> {
            Box::pin(async move {
                if let ProviderLeaseRequest::Refresh(ref refresh_req) = request
                    && !self.triggered.swap(true, Ordering::SeqCst)
                {
                    // 模拟定时批次快照读取后、获取租约前，401 即时唤醒先命中上游并置 Expired（不递增 revision）
                    let outcome = self
                        .recovery_service
                        .refresh_account_now(refresh_req.account_id())
                        .await
                        .expect("unauthorized recovery run");
                    assert!(matches!(
                        outcome,
                        Some(CodexCredentialRefreshOutcome::Invalidated { .. })
                    ));
                }
                Ok(ProviderLeaseAcquisition::Acquired(Box::new(())))
            })
        }
    }

    let store = Arc::new(MemoryAccountStore::default());
    let diagnostics = Arc::new(crate::RecordingDiagnostics::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": {
                "code": "refresh_token_invalidated",
                "message": "Your refresh token has been invalidated."
            }
        })))
        .expect(1)
        .mount(&server)
        .await;
    let token_client = Arc::new(OpenAiTokenClient::new(
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("test HTTP client"),
        TokenClientConfig {
            client_id: "test-public-client".to_owned(),
            token_endpoint: format!("{}/oauth/token", server.uri()),
        },
        provider_openai::profile::CodexWireProfileState::new(Default::default()),
        crate::support::runtime_policy(),
    ));
    let account_id = "acct_0502_race";
    seed_refreshable_account(
        &store,
        account_id,
        SystemTime::now() - Duration::from_secs(60),
        None,
    )
    .await;
    let before_revision = store
        .account(account_id)
        .expect("seeded account")
        .revision();

    let recovery_service = Arc::new(CodexCredentialRefreshService::new(
        store.repository(),
        token_client.clone(),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        diagnostics.clone(),
    ));
    let scheduled_service = CodexCredentialRefreshService::new(
        store.repository(),
        token_client,
        Arc::new(UnauthorizedRecoveryBeforeAcquire {
            recovery_service,
            triggered: std::sync::atomic::AtomicBool::new(false),
        }),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        diagnostics.clone(),
    );

    let outcomes = scheduled_service
        .refresh_due()
        .await
        .expect("scheduled refresh cycle");
    assert_eq!(
        outcomes,
        vec![CodexCredentialRefreshOutcome::Stale {
            account_id: account_id.to_owned(),
        }]
    );
    let after = store.account(account_id).expect("account after race");
    assert_eq!(after.revision(), before_revision);
    assert_eq!(after.credential_state(), CredentialState::Expired);
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
    let failures = diagnostics.0.lock().expect("diagnostics lock");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].operation, "unauthorized_recovery");
    assert!(
        failures[0].message.contains("[trigger_source=unknown]"),
        "expected trigger_source tag in diagnostic message, got {}",
        failures[0].message
    );
}

#[tokio::test]
async fn scheduled_refresh_skips_stale_batch_on_banned_or_rescheduled_account() {
    struct MutateBeforeAcquire {
        store: Arc<MemoryAccountStore>,
        mode: &'static str,
    }

    impl ProviderLeasePort for MutateBeforeAcquire {
        fn load_state<'a>(
            &'a self,
            _: &'a ClientApiKeyId,
            _: &'a ProviderKind,
            _: &'a [ProviderAccountId],
            _pool: gateway_core::provider_ports::ProviderConcurrencyPool,
        ) -> BoxFuture<'a, Result<ProviderSchedulingState, ProviderStoreError>> {
            Box::pin(async { panic!("refresh does not load scheduling state") })
        }

        fn try_acquire(
            &self,
            request: ProviderLeaseRequest,
        ) -> BoxFuture<'_, Result<ProviderLeaseAcquisition, ProviderStoreError>> {
            Box::pin(async move {
                if let ProviderLeaseRequest::Refresh(ref refresh_req) = request {
                    let current = self
                        .store
                        .account(refresh_req.account_id().as_str())
                        .expect("account");
                    match self.mode {
                        "banned" => {
                            self.store
                                .apply_state_change(AccountStateChange {
                                    account_id: current.id().clone(),
                                    expected_revision: current.revision(),
                                    credential_state: CredentialState::Banned,
                                    observed_at: SystemTime::now(),
                                    error_reason: Some(AccountErrorReason::AccountBanned),
                                    message: Some("account banned".to_owned()),
                                })
                                .await
                                .expect("mark banned without revision bump");
                        }
                        "deferred" => {
                            self.store
                                .repository()
                                .defer_refresh(
                                    &current,
                                    SystemTime::now() + Duration::from_secs(600),
                                    None,
                                    None,
                                )
                                .await
                                .expect("defer refresh");
                        }
                        _ => unreachable!(),
                    }
                }
                Ok(ProviderLeaseAcquisition::Acquired(Box::new(())))
            })
        }
    }

    for mode in ["banned", "deferred"] {
        let store = Arc::new(MemoryAccountStore::default());
        let account_id = format!("acct_stale_{mode}");
        seed_refreshable_account(
            &store,
            &account_id,
            SystemTime::now() - Duration::from_secs(60),
            None,
        )
        .await;
        let refresher = SingleUseRefresher::new();
        let service = CodexCredentialRefreshService::new(
            store.repository(),
            refresher.clone(),
            Arc::new(MutateBeforeAcquire {
                store: Arc::clone(&store),
                mode,
            }),
            Arc::new(RefreshCredentialState),
            MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
            Arc::new(crate::RecordingDiagnostics::default()),
        );
        let outcomes = service.refresh_due().await.expect("refresh cycle");
        assert_eq!(
            outcomes,
            vec![CodexCredentialRefreshOutcome::Stale { account_id }],
            "mode={mode}"
        );
        assert_eq!(refresher.calls(), 0, "mode={mode}");
    }
}

#[tokio::test]
async fn refresh_due_serializes_same_proxy_egress_with_spacing_while_parallelizing_distinct_egresses()
 {
    use gateway_core::account::OutboundProxy;
    use std::collections::BTreeMap;
    use std::time::Instant;

    #[derive(Clone)]
    struct TimingRecord {
        proxy_key: String,
        started: Instant,
        finished: Instant,
    }

    struct RecordingProxyRefresher {
        records: Arc<std::sync::Mutex<Vec<TimingRecord>>>,
        per_proxy_cur: Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
        per_proxy_max: Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
        global_cur: Arc<AtomicUsize>,
        global_max: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl TokenRefresher for RecordingProxyRefresher {
        async fn refresh(&self, _refresh_token: &str) -> Result<TokenPair, RefreshFailure> {
            unreachable!("proxy-aware refresh_with_proxy_and_reason must be called")
        }

        async fn refresh_with_proxy_and_reason(
            &self,
            _refresh_token: &str,
            proxy: Option<&OutboundProxy>,
            _reason: provider_openai::credential::token_client::RefreshReason,
        ) -> Result<TokenPair, RefreshFailure> {
            let proxy_key = proxy
                .and_then(|p| {
                    let url = url::Url::parse(&p.endpoint()).ok()?;
                    Some(format!(
                        "{}:{}",
                        url.host_str()?,
                        url.port_or_known_default()?
                    ))
                })
                .unwrap_or_else(|| "direct".to_owned());
            let started = Instant::now();
            let g = self.global_cur.fetch_add(1, Ordering::SeqCst) + 1;
            self.global_max.fetch_max(g, Ordering::SeqCst);
            {
                let mut cur = self.per_proxy_cur.lock().unwrap();
                let mut max = self.per_proxy_max.lock().unwrap();
                let count = cur.entry(proxy_key.clone()).or_insert(0);
                *count += 1;
                let entry_max = max.entry(proxy_key.clone()).or_insert(0);
                *entry_max = (*entry_max).max(*count);
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            let finished = Instant::now();
            {
                let mut cur = self.per_proxy_cur.lock().unwrap();
                if let Some(count) = cur.get_mut(&proxy_key) {
                    *count -= 1;
                }
            }
            self.global_cur.fetch_sub(1, Ordering::SeqCst);
            self.records.lock().unwrap().push(TimingRecord {
                proxy_key,
                started,
                finished,
            });
            Ok(TokenPair {
                access_token: Some("rotated-at".to_owned()),
                refresh_token: Some("rotated-rt".to_owned()),
                id_token: None,
                expires_in: Some(3600),
            })
        }
    }

    let store = Arc::new(MemoryAccountStore::default());
    let proxy_1 = OutboundProxy::parse("http://127.0.0.1:28001").unwrap();
    let proxy_2 = OutboundProxy::parse("http://127.0.0.1:28002").unwrap();
    let expired = SystemTime::now() - Duration::from_secs(60);
    for (id, proxy) in [
        ("acct_ref_p1_a", &proxy_1),
        ("acct_ref_p1_b", &proxy_1),
        ("acct_ref_p2_a", &proxy_2),
        ("acct_ref_p2_b", &proxy_2),
    ] {
        seed_refreshable_account(&store, id, expired, None).await;
        store.set_egress(id, Some(proxy.clone()), None);
    }
    let records = Arc::new(std::sync::Mutex::new(Vec::new()));
    let per_proxy_cur = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let per_proxy_max = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let global_cur = Arc::new(AtomicUsize::new(0));
    let global_max = Arc::new(AtomicUsize::new(0));
    let refresher = Arc::new(RecordingProxyRefresher {
        records: Arc::clone(&records),
        per_proxy_cur,
        per_proxy_max: Arc::clone(&per_proxy_max),
        global_cur,
        global_max: Arc::clone(&global_max),
    });
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        refresher,
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        Arc::new(MutableRuntimePolicy {
            policy: Mutex::new(
                ProviderRefreshPolicy::try_new(
                    Duration::from_secs(5 * 60),
                    NonZeroU32::new(4).expect("positive concurrency"),
                )
                .expect("valid refresh policy"),
            ),
        }),
        Arc::new(crate::RecordingDiagnostics::default()),
    )
    .with_egress_spacing(Duration::from_millis(160));

    let outcomes = service.refresh_due().await.expect("refresh due");
    assert_eq!(outcomes.len(), 4);
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, CodexCredentialRefreshOutcome::Refreshed { .. }))
    );
    {
        let max = per_proxy_max.lock().unwrap();
        for key in ["127.0.0.1:28001", "127.0.0.1:28002"] {
            assert_eq!(
                max.get(key).copied(),
                Some(1),
                "proxy {key} must be serialized"
            );
        }
    }
    assert!(
        global_max.load(Ordering::SeqCst) >= 2,
        "distinct egresses should refresh concurrently"
    );
    let captured = records.lock().unwrap();
    for key in ["127.0.0.1:28001", "127.0.0.1:28002"] {
        let mut lane: Vec<_> = captured.iter().filter(|r| r.proxy_key == key).collect();
        lane.sort_by_key(|r| r.started);
        assert_eq!(lane.len(), 2);
        let gap = lane[1].started.saturating_duration_since(lane[0].finished);
        assert!(
            gap >= Duration::from_millis(120),
            "expected egress {key} spacing gap >= 120ms, got {gap:?}"
        );
    }
}

#[tokio::test]
async fn refresh_due_uses_unauthorized_recovery_reason_for_expired_accounts() {
    let store = Arc::new(MemoryAccountStore::default());
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "rotated-at",
            "refresh_token": "rotated-rt",
            "expires_in": 3600
        })))
        .expect(2)
        .mount(&server)
        .await;
    let service = CodexCredentialRefreshService::new(
        store.repository(),
        Arc::new(OpenAiTokenClient::new(
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("test HTTP client"),
            TokenClientConfig {
                client_id: "test-public-client".to_owned(),
                token_endpoint: format!("{}/oauth/token", server.uri()),
            },
            provider_openai::profile::CodexWireProfileState::new(Default::default()),
            crate::support::runtime_policy(),
        )),
        Arc::new(RefreshLeases::default()),
        Arc::new(RefreshCredentialState),
        MutableRuntimePolicy::new(Duration::from_secs(5 * 60)),
        Arc::new(crate::RecordingDiagnostics::default()),
    )
    .with_egress_spacing(Duration::ZERO);

    seed_refreshable_account(
        &store,
        "acct_due_expired",
        SystemTime::now() - Duration::from_secs(60),
        None,
    )
    .await;
    let outcomes = service.refresh_due().await.expect("expired due refresh");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { account_id, .. }]
            if account_id == "acct_due_expired"
    ));

    seed_refreshable_account(
        &store,
        "acct_due_proactive",
        SystemTime::now() + Duration::from_secs(60),
        None,
    )
    .await;
    let outcomes = service.refresh_due().await.expect("proactive due refresh");
    assert!(matches!(
        outcomes.as_slice(),
        [CodexCredentialRefreshOutcome::Refreshed { account_id, .. }]
            if account_id == "acct_due_proactive"
    ));

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 2);
    let expired_body: serde_json::Value =
        serde_json::from_slice(&requests[0].body).expect("expired JSON");
    let proactive_body: serde_json::Value =
        serde_json::from_slice(&requests[1].body).expect("proactive JSON");
    assert_eq!(expired_body["refresh_reason"], "proactive_expiry");
    assert_eq!(proactive_body["refresh_reason"], "proactive_expiry");
}
