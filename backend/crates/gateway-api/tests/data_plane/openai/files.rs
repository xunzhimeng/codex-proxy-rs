//! OpenAI Files API 路由与 `video_read` Responses 交付校验测试

use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::SystemTime;

use axum::{
    body::{Body, Bytes, to_bytes},
    http::{
        Request, StatusCode,
        header::{AUTHORIZATION, CONTENT_TYPE},
    },
};
use futures::future::BoxFuture;
use gateway_core::engine::execution::{
    AuthenticatedClient, ClientAuthenticationError, ExecutionService, ExecutionSession,
    StartExecution, StartProviderExecution, StartedExecution,
};
use gateway_core::engine::{CommitRequirement, CoordinatedEvent, EngineError, ModelRequestId};
use gateway_core::error::{GatewayError, GatewayErrorKind};
use gateway_core::event::{ProtocolWireEvent, ProviderEvent, ProviderResponseHeader};
use gateway_core::files::{
    FileResourceRequest, FileUploadRequest, FilesBackendPreference, FilesGateway,
    FilesGatewayError, FilesGatewayErrorKind, FilesGatewayOutcome,
};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::data_plane::{api_router, authenticated_client};

const TEST_KEY: &str = "sk_files_test";

#[derive(Default)]
struct RecordingFilesGateway {
    last_backend: Mutex<Option<FilesBackendPreference>>,
    last_file_id: Mutex<Option<String>>,
    upload_response: Mutex<Option<Result<FilesGatewayOutcome, FilesGatewayError>>>,
    retrieve_response: Mutex<Option<Result<FilesGatewayOutcome, FilesGatewayError>>>,
    delete_response: Mutex<Option<Result<FilesGatewayOutcome, FilesGatewayError>>>,
}

impl FilesGateway for RecordingFilesGateway {
    fn upload<'a>(
        &'a self,
        request: FileUploadRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>> {
        *self.last_backend.lock().unwrap() = Some(request.backend);
        let outcome = self
            .upload_response
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| {
                Ok(FilesGatewayOutcome {
                    status: 200,
                    headers: vec![ProviderResponseHeader::new(
                        "content-type",
                        Bytes::from_static(b"application/json"),
                    )],
                    body: Bytes::from(
                        json!({
                            "id": "file-cvx-0123456789abcdef0123456789abcdef",
                            "object": "file",
                            "bytes": request.body.len(),
                            "filename": "clip.mp4",
                            "purpose": "user_data",
                            "status": "processed"
                        })
                        .to_string(),
                    ),
                })
            });
        Box::pin(async move { outcome })
    }

    fn retrieve<'a>(
        &'a self,
        request: FileResourceRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>> {
        *self.last_file_id.lock().unwrap() = Some(request.file_id.to_owned());
        let outcome = self
            .retrieve_response
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| {
                Ok(FilesGatewayOutcome {
                    status: 200,
                    headers: vec![ProviderResponseHeader::new(
                        "content-type",
                        Bytes::from_static(b"application/json"),
                    )],
                    body: Bytes::from(
                        json!({
                            "id": request.file_id,
                            "object": "file",
                            "status": "processed"
                        })
                        .to_string(),
                    ),
                })
            });
        Box::pin(async move { outcome })
    }

    fn delete<'a>(
        &'a self,
        request: FileResourceRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>> {
        *self.last_file_id.lock().unwrap() = Some(request.file_id.to_owned());
        let outcome = self
            .delete_response
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| {
                Ok(FilesGatewayOutcome {
                    status: 200,
                    headers: vec![ProviderResponseHeader::new(
                        "content-type",
                        Bytes::from_static(b"application/json"),
                    )],
                    body: Bytes::from(
                        json!({
                            "id": request.file_id,
                            "object": "file",
                            "deleted": true
                        })
                        .to_string(),
                    ),
                })
            });
        Box::pin(async move { outcome })
    }
}

struct FilesTestExecution {
    files: Arc<RecordingFilesGateway>,
    responses_events: Mutex<Vec<ProviderEvent>>,
}

impl ExecutionService for FilesTestExecution {
    fn files_gateway(&self) -> Option<Arc<dyn FilesGateway>> {
        Some(Arc::clone(&self.files) as Arc<dyn FilesGateway>)
    }

    fn authenticate(
        &self,
        plaintext: &str,
    ) -> Result<AuthenticatedClient, ClientAuthenticationError> {
        if plaintext == TEST_KEY {
            Ok(authenticated_client(TEST_KEY))
        } else {
            Err(ClientAuthenticationError::InvalidKey)
        }
    }

    fn public_models(&self, _: &AuthenticatedClient) -> Vec<gateway_core::routing::PublicModelId> {
        Vec::new()
    }

    fn contains_public_model(
        &self,
        _: &AuthenticatedClient,
        _: &gateway_core::routing::PublicModelId,
    ) -> bool {
        true
    }

    fn start(
        &self,
        request: StartExecution,
    ) -> BoxFuture<'_, Result<StartedExecution, GatewayError>> {
        let events = self.responses_events.lock().unwrap().clone();
        Box::pin(async move {
            Ok(StartedExecution {
                request_id: ModelRequestId::new("req_video_validation").unwrap(),
                created_at: SystemTime::now(),
                stream: request.metadata.stream,
                session: Box::new(StaticResponsesSession {
                    queue: events.clone().into(),
                    all: events,
                    committed: AtomicBool::new(false),
                    finalized: AtomicBool::new(false),
                }),
            })
        })
    }

    fn start_provider_endpoint(
        &self,
        _: StartProviderExecution,
    ) -> BoxFuture<'_, Result<StartedExecution, GatewayError>> {
        Box::pin(async {
            Err(GatewayError::new(
                GatewayErrorKind::Internal,
                "unused in files test",
            ))
        })
    }
}

struct StaticResponsesSession {
    queue: VecDeque<ProviderEvent>,
    all: Vec<ProviderEvent>,
    committed: AtomicBool,
    finalized: AtomicBool,
}

impl ExecutionSession for StaticResponsesSession {
    fn next_event(&mut self) -> BoxFuture<'_, Result<Option<CoordinatedEvent>, EngineError>> {
        let requirement = if self.committed.load(Ordering::Acquire) {
            CommitRequirement::AlreadyCommitted
        } else {
            CommitRequirement::CommitBeforeDelivery
        };
        let next = self
            .queue
            .pop_front()
            .map(|event| CoordinatedEvent::single(event, requirement));
        Box::pin(async move { Ok(next) })
    }

    fn collect_uncommitted(&mut self) -> BoxFuture<'_, Result<Vec<ProviderEvent>, EngineError>> {
        let events = self.all.clone();
        Box::pin(async move { Ok(events) })
    }

    fn response_headers(&self) -> &[ProviderResponseHeader] {
        &[]
    }

    fn commit_downstream(&mut self, _: Option<u16>) -> BoxFuture<'_, Result<(), EngineError>> {
        self.committed.store(true, Ordering::Release);
        self.finalized.store(true, Ordering::Release);
        Box::pin(async { Ok(()) })
    }

    fn is_finalized(&self) -> bool {
        self.finalized.load(Ordering::Acquire)
    }

    fn record_client_status(&mut self, _: u16) -> BoxFuture<'_, Result<(), EngineError>> {
        Box::pin(async { Ok(()) })
    }

    fn cancel(&self) {
        self.finalized.store(true, Ordering::Release);
    }

    fn detach_finalize(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move { self.cancel() })
    }
}

#[tokio::test]
async fn files_routes_handle_upload_retrieve_delete_and_backend_headers() {
    let files = Arc::new(RecordingFilesGateway::default());
    let execution = Arc::new(FilesTestExecution {
        files: Arc::clone(&files),
        responses_events: Mutex::new(Vec::new()),
    });
    let app = api_router(execution).await;

    // 1. Unauthenticated upload returns 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/files")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Upload with X-Codex-Video-Backend: codex forwards Codex backend preference.
    let upload = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/files")
                .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                .header(CONTENT_TYPE, "multipart/form-data; boundary=abc")
                .header("x-codex-video-backend", "codex")
                .body(Body::from("--abc--"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::OK);
    assert_eq!(
        *files.last_backend.lock().unwrap(),
        Some(FilesBackendPreference::Codex)
    );
    let body: Value =
        serde_json::from_slice(&to_bytes(upload.into_body(), 64 * 1024).await.unwrap()).unwrap();
    let file_id = body["id"].as_str().unwrap().to_owned();
    assert!(file_id.starts_with("file-cvx-"));

    // 3. Conflicting backend headers fail closed with 400.
    let conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/files")
                .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                .header(CONTENT_TYPE, "multipart/form-data; boundary=abc")
                .header("x-codex-video-backend", "codex")
                .header("x-sub2api-video-backend", "native")
                .body(Body::from("--abc--"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::BAD_REQUEST);

    // 4. GET /v1/files/{file_id} retrieves metadata.
    let retrieve = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/files/{file_id}"))
                .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retrieve.status(), StatusCode::OK);
    assert_eq!(
        files.last_file_id.lock().unwrap().as_deref(),
        Some(file_id.as_str())
    );

    // 5. DELETE /v1/files/{file_id} deletes file.
    let delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/files/{file_id}"))
                .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::OK);
    let deleted_json: Value =
        serde_json::from_slice(&to_bytes(delete.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(deleted_json["deleted"], Value::Bool(true));

    // 6. Gateway error maps to OpenAI JSON error envelope.
    *files.retrieve_response.lock().unwrap() = Some(Err(FilesGatewayError::new(
        FilesGatewayErrorKind::NotFound,
        "The requested file was not found.",
    )));
    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/files/{file_id}"))
                .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let err_json: Value =
        serde_json::from_slice(&to_bytes(missing.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(err_json["error"]["code"], "file_not_found");

    // 7. Upstream account 401 must never leak raw HTTP 401 to downstream clients.
    for upstream_err in [
        FilesGatewayError::new(
            FilesGatewayErrorKind::UpstreamAuthFailed,
            "Upstream account authentication failed.",
        ),
        FilesGatewayError::new(
            FilesGatewayErrorKind::UpstreamUnavailable,
            "raw upstream 401",
        )
        .with_upstream(
            401,
            Some(Bytes::from_static(
                br#"{"error":{"message":"secret upstream auth failure"}}"#,
            )),
        ),
    ] {
        *files.retrieve_response.lock().unwrap() = Some(Err(upstream_err));
        let auth_failed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/files/{file_id}"))
                    .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_failed.status(), StatusCode::BAD_GATEWAY);
        let raw = to_bytes(auth_failed.into_body(), 64 * 1024).await.unwrap();
        let body_text = String::from_utf8_lossy(&raw);
        assert!(!body_text.contains("secret upstream auth failure"));
        let err_json: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(err_json["error"]["code"], "upstream_account_auth_failed");
        assert_eq!(err_json["error"]["type"], "server_error");
    }
}

#[tokio::test]
async fn responses_validation_allows_paired_video_call_and_output_sharing_call_id() {
    let video_call = json!({
        "id": "vrc_1",
        "type": "video_read_call",
        "call_id": "call_video_1",
        "execution": "server",
        "status": "completed",
        "start_seconds": 0,
        "end_seconds": 4,
        "modalities": ["frames"]
    });
    let video_output = json!({
        "id": "vro_1",
        "type": "video_read_call_output",
        "call_id": "call_video_1",
        "execution": "server",
        "status": "completed",
        "output": { "frames": [] }
    });
    let answer = json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "status": "completed",
        "content": [{ "type": "output_text", "text": "Observed clip." }]
    });
    let final_response = json!({
        "id": "resp_video_pair",
        "object": "response",
        "status": "completed",
        "model": "model-a",
        "output": [video_call, video_output, answer],
        "usage": { "input_tokens": 10, "output_tokens": 5, "total_tokens": 15 }
    });

    let events = vec![
        ProviderEvent::wire(
            ProtocolWireEvent::json(
                "openai",
                Some("response.created".to_owned()),
                json!({
                    "type": "response.created",
                    "response": { "id": "resp_video_pair", "status": "in_progress", "output": [] }
                }),
            )
            .unwrap(),
        ),
        ProviderEvent::wire(
            ProtocolWireEvent::json(
                "openai",
                Some("response.output_item.done".to_owned()),
                json!({ "type": "response.output_item.done", "output_index": 0, "item": video_call }),
            )
            .unwrap(),
        ),
        ProviderEvent::wire(
            ProtocolWireEvent::json(
                "openai",
                Some("response.output_item.done".to_owned()),
                json!({ "type": "response.output_item.done", "output_index": 1, "item": video_output }),
            )
            .unwrap(),
        ),
        ProviderEvent::wire(
            ProtocolWireEvent::json(
                "openai",
                Some("response.output_item.done".to_owned()),
                json!({ "type": "response.output_item.done", "output_index": 2, "item": answer }),
            )
            .unwrap(),
        ),
        ProviderEvent::wire(
            ProtocolWireEvent::json(
                "openai",
                Some("response.completed".to_owned()),
                json!({ "type": "response.completed", "response": final_response }),
            )
            .unwrap(),
        ),
    ];

    let execution = Arc::new(FilesTestExecution {
        files: Arc::new(RecordingFilesGateway::default()),
        responses_events: Mutex::new(events),
    });
    let app = api_router(execution).await;

    for stream in [false, true] {
        let req_body = json!({
            "model": "model-a",
            "stream": stream,
            "tools": [{ "type": "video_read", "execution": "server" }],
            "input": [{
                "role": "user",
                "content": [
                    { "type": "input_text", "text": "Describe the clip." },
                    { "type": "input_video_reference", "execution": "server", "file_id": "file_upstream_1" }
                ]
            }]
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/responses")
                    .header(AUTHORIZATION, format!("Bearer {TEST_KEY}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(req_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let raw = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
        let text = String::from_utf8(raw.to_vec()).unwrap();
        assert!(text.contains("video_read_call"));
        assert!(text.contains("video_read_call_output"));
        assert!(text.contains("Observed clip."));
    }
}
