//! 验证 Codex Cookie 接收范围与回放时的主机和安全属性限制

use url::Url;

use provider_openai::credential::{CodexCookiePolicy, CookiePolicyError};

fn policy() -> CodexCookiePolicy {
    CodexCookiePolicy::new(["session"], ["chatgpt.com"]).expect("valid policy")
}

#[test]
fn capture_should_reject_parent_public_suffix_outside_allowlist() {
    let error = policy()
        .validate_capture(
            &Url::parse("https://chatgpt.com/backend-api").expect("valid URL"),
            Some("com"),
            "session",
            "/",
        )
        .err()
        .expect("public suffix must be rejected");

    assert_eq!(error, CookiePolicyError::InvalidScope);
}

#[test]
fn replay_should_respect_host_only_cookie_scope() {
    let policy = policy();

    assert!(!policy.may_replay(
        &Url::parse("https://api.chatgpt.com/backend-api").expect("valid URL"),
        "chatgpt.com",
        "/",
        true,
        true,
    ));
}

#[test]
fn replay_should_respect_secure_cookie_attribute() {
    let policy = policy();

    assert!(!policy.may_replay(
        &Url::parse("http://chatgpt.com/backend-api").expect("valid URL"),
        "chatgpt.com",
        "/",
        false,
        true,
    ));
}

fn runtime_cookie(
    name: &str,
    value: &str,
    domain: &str,
    secure: bool,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> provider_openai::credential::RuntimeCodexCookie {
    provider_openai::credential::RuntimeCodexCookie {
        name: name.to_owned(),
        value: secrecy::SecretString::from(value.to_owned()),
        domain: domain.to_owned(),
        path: "/".to_owned(),
        host_only: false,
        secure,
        expires_at,
    }
}

fn test_account(id: &str, proxy: Option<&str>) -> gateway_core::account::ProviderAccount {
    let mut account = gateway_core::account::ProviderAccount::new(
        gateway_core::account::ProviderAccountId::new(id).unwrap(),
        gateway_core::routing::ProviderKind::new("openai").unwrap(),
        id.to_owned(),
        None,
        provider_openai::credential::CODEX_AUTHENTICATION_KIND_OAUTH.to_owned(),
        gateway_core::account::CredentialRevision::new(1).unwrap(),
        None,
    );
    if let Some(proxy) = proxy {
        account = account.with_outbound_proxy(Some(
            gateway_core::account::OutboundProxy::parse(proxy).unwrap(),
        ));
    }
    account
}

#[test]
fn replay_cookie_header_filters_expired_insecure_and_foreign_urls() {
    use secrecy::ExposeSecret;
    let future = Some(chrono::Utc::now() + chrono::TimeDelta::hours(1));
    let past = Some(chrono::Utc::now() - chrono::TimeDelta::seconds(5));
    let cookies = vec![
        runtime_cookie("oai-did", "did-ok", "chatgpt.com", true, future),
        runtime_cookie("cf_clearance", "cf-expired", "chatgpt.com", true, past),
        runtime_cookie("__cf_bm", "bm-http", "chatgpt.com", true, future),
    ];

    let official = provider_openai::credential::replay_cookie_header(
        &cookies,
        "https://chatgpt.com/backend-api/codex/models",
    )
    .expect("official HTTPS should replay non-expired cookies");
    assert_eq!(official.expose_secret(), "oai-did=did-ok; __cf_bm=bm-http");

    assert!(
        provider_openai::credential::replay_cookie_header(
            &cookies,
            "http://chatgpt.com/backend-api/codex/models",
        )
        .is_none(),
        "secure cookies must not replay over HTTP"
    );
    assert!(
        provider_openai::credential::replay_cookie_header(
            &cookies,
            "https://example.com/backend-api/codex/models",
        )
        .is_none(),
        "cookies must not replay to foreign hosts"
    );
}

#[test]
fn replay_cookie_header_omits_invalid_and_oversized_cookies() {
    let invalid = vec![runtime_cookie(
        "oai-did",
        "bad;value",
        "chatgpt.com",
        true,
        None,
    )];
    assert!(
        provider_openai::credential::replay_cookie_header(
            &invalid,
            "https://chatgpt.com/backend-api/wham/usage",
        )
        .is_none()
    );

    let oversized_val =
        "a".repeat(provider_openai::credential::MAX_COOKIE_HEADER_BYTES_FOR_TEST + 1);
    let oversized = vec![runtime_cookie(
        "cf_clearance",
        &oversized_val,
        "chatgpt.com",
        true,
        None,
    )];
    assert!(
        provider_openai::credential::replay_cookie_header(
            &oversized,
            "https://chatgpt.com/backend-api/wham/usage",
        )
        .is_none()
    );
}

#[test]
fn infra_cookie_pool_isolates_accounts_and_egresses_and_enforces_allowlist() {
    let pool = provider_openai::credential::InfraCookiePool::default();
    let origin = Url::parse("https://chatgpt.com/backend-api/codex/responses").unwrap();
    let staging = Url::parse("https://chatgpt-staging.com/backend-api/codex/responses").unwrap();
    let http_origin = Url::parse("http://chatgpt.com/backend-api/codex/responses").unwrap();
    let acct_a_p1 = test_account("acct_a", Some("http://198.51.100.1:8080"));
    let acct_b_p1 = test_account("acct_b", Some("http://198.51.100.1:8080"));
    let acct_a_p2 = test_account("acct_a", Some("http://198.51.100.2:8080"));
    let now = chrono::Utc::now();

    pool.capture_at(
        &acct_a_p1,
        &origin,
        &[
            "__oailb=oa-1; Path=/; Secure".to_owned(),
            "__cflb=cf-1; Path=/; Secure".to_owned(),
            "__cfruid=ruid-1; Path=/; Secure".to_owned(),
            "cf_chl_2=chl-1; Path=/; Secure".to_owned(),
            "__Secure-next-auth.session-token=sess-drop; Path=/; Secure".to_owned(),
            "oai-did=did-drop; Path=/; Secure".to_owned(),
            "__cf_bm=bm-drop; Path=/; Secure".to_owned(),
        ],
        now,
    );
    pool.capture_at(
        &acct_b_p1,
        &staging,
        &["__oailb=stg; Path=/".to_owned()],
        now,
    );
    pool.capture_at(
        &acct_b_p1,
        &http_origin,
        &["__oailb=plain; Path=/".to_owned()],
        now,
    );

    let a_pairs = pool.cookie_pairs_for(&acct_a_p1, &origin, now);
    let a_names: Vec<_> = a_pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(a_names, vec!["__cflb", "__cfruid", "__oailb", "cf_chl_2"]);

    assert!(pool.cookie_pairs_for(&acct_b_p1, &origin, now).is_empty());
    assert!(pool.cookie_pairs_for(&acct_a_p2, &origin, now).is_empty());
    assert!(pool.cookie_pairs_for(&acct_a_p1, &origin, now).is_empty());

    pool.capture_at(
        &acct_a_p2,
        &origin,
        &["__oailb=oa-2; Path=/; Max-Age=60".to_owned()],
        now,
    );
    assert_eq!(pool.cookie_pairs_for(&acct_a_p2, &origin, now).len(), 1);
    assert!(
        pool.cookie_pairs_for(&acct_a_p2, &origin, now + chrono::TimeDelta::seconds(61))
            .is_empty()
    );
    pool.capture_at(
        &acct_a_p2,
        &origin,
        &["__oailb=oa-3; Path=/; Max-Age=600".to_owned()],
        now,
    );
    pool.clear_account(acct_a_p2.id());
    assert!(pool.cookie_pairs_for(&acct_a_p2, &origin, now).is_empty());
}

#[test]
fn infra_cookie_pool_merges_with_persistent_and_respects_guardian_pin_override() {
    use secrecy::ExposeSecret;
    let pool = provider_openai::credential::InfraCookiePool::default();
    let origin = Url::parse("https://chatgpt.com/backend-api/codex/responses").unwrap();
    let acct = test_account("acct_merge", Some("http://198.51.100.9:8080"));
    pool.capture(
        &acct,
        &origin,
        &[
            "__oailb=pool-oa; Path=/; Secure".to_owned(),
            "__cflb=pool-cf; Path=/; Secure".to_owned(),
        ],
    );
    let merged = pool
        .merge_cookie_header(
            Some(secrecy::SecretString::from(
                "__cf_bm=persist-bm; __oailb=stale-oa",
            )),
            &acct,
            &origin,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        merged.expose_secret(),
        "__cf_bm=persist-bm; __cflb=pool-cf; __oailb=pool-oa"
    );

    let mut resp_headers = reqwest::header::HeaderMap::new();
    resp_headers.append(
        reqwest::header::SET_COOKIE,
        reqwest::header::HeaderValue::from_static("__oailb=guard-oa; Path=/"),
    );
    resp_headers.append(
        reqwest::header::SET_COOKIE,
        reqwest::header::HeaderValue::from_static("__cflb=guard-cf; Path=/"),
    );
    let affinity = provider_openai::transport::ChatGptRoutingAffinity::from_response(
        origin.as_str(),
        &resp_headers,
    )
    .unwrap();
    let mut outgoing = reqwest::header::HeaderMap::new();
    outgoing.insert(
        reqwest::header::COOKIE,
        reqwest::header::HeaderValue::from_str(merged.expose_secret()).unwrap(),
    );
    affinity.apply(origin.as_str(), &mut outgoing);
    let final_cookie = outgoing
        .get(reqwest::header::COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(final_cookie.contains("__cf_bm=persist-bm"));
    assert!(final_cookie.contains("__oailb=guard-oa"));
    assert!(final_cookie.contains("__cflb=guard-cf"));
    assert!(!final_cookie.contains("pool-oa"));
    assert!(!final_cookie.contains("pool-cf"));
}
