//! 验证 OpenAI 客户端请求上下文与上游错误的诊断脱敏

use provider_openai::transport::CodexUpstreamSendPhase;
use provider_openai::transport::{CodexBackendTransport, CodexClientError, CodexRequestContext};

#[test]
fn upstream_error_formatting_should_redact_body() {
    let secret = "bearer-secret-in-upstream-body";
    let error = CodexClientError::Upstream {
        status: reqwest::StatusCode::UNAUTHORIZED,
        body: secret.to_owned(),
        client_response: None,
        retry_after_seconds: None,
        diagnostics: Box::default(),
        set_cookie_headers: vec!["session=secret".to_owned()],
        rate_limit_headers: Vec::new(),
        transport: CodexBackendTransport::HttpSse,
        transport_metrics: Box::default(),
        send_phase: CodexUpstreamSendPhase::AfterPayload,
    };

    assert!(!format!("{error}").contains(secret));
    assert!(!format!("{error:?}").contains(secret));
    assert!(!format!("{error:?}").contains("session=secret"));
}

#[test]
fn request_context_debug_should_redact_all_identity_material() {
    let context = CodexRequestContext {
        response_control: None,
        trace: None,
        authorization: "Bearer access-secret-marker",
        account_id: Some("account-secret-marker"),
        request_id: "req_safe",
        turn_state: Some("turn-secret-marker"),
        turn_metadata: Some("metadata-secret-marker"),
        version: None,
        codex_window_id: None,
        parent_thread_id: None,
        cookie_header: Some("cookie-secret-marker"),
        installation_id: Some("installation-pseudonym-marker"),
        client_api_key_id: None,
        provider_account_id: None,
        session_id: None,
        thread_id: None,
        client_request_id: None,
        account_selection: Default::default(),
    };
    let debug = format!("{context:?}");

    for secret in [
        "access-secret-marker",
        "account-secret-marker",
        "turn-secret-marker",
        "metadata-secret-marker",
        "cookie-secret-marker",
        "installation-pseudonym-marker",
    ] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("req_safe"));
}

#[test]
fn http_stream_idle_timeout_inherits_pool_setting_and_allows_explicit_override() {
    use provider_openai::profile::{CodexWireProfile, CodexWireProfileState};
    use provider_openai::transport::{
        CodexBackendClient, CodexWebSocketPool, websocket::CodexWebSocketPoolConfig,
    };
    use std::sync::Arc;
    use std::time::Duration;

    let base = CodexBackendClient::new(
        reqwest::Client::new(),
        "https://chatgpt.com/backend-api/codex",
        CodexWireProfileState::new(CodexWireProfile::default()),
    );
    let default_timeout = base.effective_http_stream_idle_timeout();
    assert!(default_timeout > Duration::ZERO);

    let pool = Arc::new(CodexWebSocketPool::with_config(CodexWebSocketPoolConfig {
        maintenance_interval: None,
        stream_idle_timeout: Some(Duration::from_secs(900)),
        ..CodexWebSocketPoolConfig::default()
    }));
    let with_pool = base.with_websocket_pool(pool);
    assert_eq!(
        with_pool.effective_http_stream_idle_timeout(),
        Duration::from_secs(900)
    );

    let overridden = with_pool
        .clone()
        .with_stream_idle_timeout(Some(Duration::from_secs(1200)));
    assert_eq!(
        overridden.effective_http_stream_idle_timeout(),
        Duration::from_secs(1200)
    );

    let zero_override = with_pool.with_stream_idle_timeout(Some(Duration::ZERO));
    assert_eq!(
        zero_override.effective_http_stream_idle_timeout(),
        Duration::from_secs(900)
    );
}

#[tokio::test]
async fn http_sse_stream_enforces_configured_idle_timeout() {
    use futures::StreamExt;
    use provider_openai::profile::{CodexWireProfile, CodexWireProfileState};
    use provider_openai::transport::CodexBackendClient;
    use provider_openai::transport::protocol::responses::CodexResponsesRequest;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
            )
            .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let custom_timeout = Duration::from_millis(80);
    let client = CodexBackendClient::new(
        reqwest::Client::builder().no_proxy().build().unwrap(),
        format!("http://{addr}"),
        CodexWireProfileState::new(CodexWireProfile::default()),
    )
    .with_stream_idle_timeout(Some(custom_timeout));
    let mut request = CodexResponsesRequest::from_body(serde_json::Map::from_iter([
        ("model".to_owned(), serde_json::json!("gpt-5.4")),
        ("stream".to_owned(), serde_json::json!(true)),
    ]));
    request.force_http_sse = true;
    let context = CodexRequestContext::auxiliary(
        "Bearer test-token",
        Some("acct_idle"),
        "req_idle_timeout",
        None,
    );
    let mut response = client
        .create_response_stream_with_pool_account(&mut request, context, Some("acct_idle"))
        .await
        .expect("stream opening");
    let err = response
        .body
        .next()
        .await
        .expect("timeout item")
        .unwrap_err();
    assert!(
        matches!(err, CodexClientError::StreamIdleTimeout { timeout } if timeout == custom_timeout),
        "unexpected error: {err:?}"
    );
    server.abort();
}
