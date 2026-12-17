//! ChatGPT Codex 后端视频上传（`/files` + Azure Blob + `/uploaded`）与 MCP `video_understanding.video_view` 客户端

use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use gateway_core::lifecycle::{CancellationToken, Deadline};
use gateway_protocol::openai::sse::SseEventDecoder;
use reqwest::StatusCode;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue,
    USER_AGENT,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::transport::client::{read_capped_response_body, retry_after_seconds};
use crate::transport::{CodexUpstreamDiagnostics, endpoint_url, response_meta};

const FILE_URI_PREFIX: &str = "sediment://";
const FILE_USE_CASE: &str = "codex";
const UPLOAD_SAFE_FILENAME: &str = "video.mp4";
const VIDEO_CONNECTOR_ID: &str = "connector_openai_video_tool";
const VIDEO_VIEW_TOOL: &str = "video_understanding.video_view";
const VIDEO_VIEW_ACTION: &str = "video_view";
const VIDEO_VIEW_RESOURCE_URI: &str =
    "/connector_openai_video_tool/implicit_link::connector_openai_video_tool/video_view";
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
const MCP_CLIENT_NAME: &str = "codex-mcp-client";
const DEFAULT_MCP_CLIENT_VERSION: &str = "0.179.0";
const MCP_PRODUCT_SKU: &str = "codex";

pub(crate) const VIEW_RESOLUTION: u32 = 360;
pub(crate) const MAX_FRAMES_PER_CALL: usize = 12;
pub const MAX_TURN_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_AUDIO_CLIP_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_TURN_AUDIO_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_AUDIO_WINDOW_SECONDS: f64 = 30.0;

const BACKEND_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const BLOB_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const FINALIZE_TIMEOUT: Duration = Duration::from_secs(60);
const FINALIZE_INITIAL_DELAY: Duration = Duration::from_millis(250);
const FINALIZE_MAX_DELAY: Duration = Duration::from_secs(1);
const MAX_BLOB_ATTEMPTS: usize = 5;
const BLOB_BACKOFF_BASE_MS: u64 = 125;
const MAX_BLOB_RETRY_DELAY: Duration = Duration::from_secs(10);
const MCP_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BACKEND_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_MCP_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const AUDIO_URL_PREFIX: &str = "data:audio/wav;base64,";

const UPLOAD_HOST_SUFFIXES: &[&str] = &[".blob.core.windows.net", ".oaiusercontent.com"];
const BLOCKED_UPLOAD_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "chatgpt-account-id",
    "x-openai-fedramp",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
];

/// ChatGPT 后端（`/files`、`/uploaded`、`/ps/mcp`）返回的非成功 HTTP 观测
#[derive(Debug)]
pub struct VideoRemoteHttpFailure {
    pub status: StatusCode,
    pub body: String,
    pub retry_after_seconds: Option<u64>,
    pub diagnostics: CodexUpstreamDiagnostics,
    pub set_cookie_headers: Vec<String>,
    pub rate_limit_headers: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum VideoRemoteError {
    Cancelled,
    Timeout,
    PreUploadStatus(Box<VideoRemoteHttpFailure>),
    PostUploadStatus(Box<VideoRemoteHttpFailure>),
    BlobStatus { status: StatusCode, body: String },
    ToolError(String),
    NoFrames,
    BudgetExceeded(&'static str),
    Protocol(String),
    Transport(String),
}

/// 单次 `video_understanding.video_view` 返回的帧与可选原声
#[derive(Debug, Clone)]
pub struct VideoViewResult {
    pub frame_urls: Vec<String>,
    pub audio_url: Option<String>,
    pub audio_duration_secs: f64,
    pub frame_bytes: usize,
    pub audio_bytes: usize,
}

/// 绑定到单个 OAuth 账号出口客户端的 Codex 视频后端访问器
#[derive(Clone)]
pub struct CodexVideoRemote {
    http: reqwest::Client,
    backend_base_url: String,
    authorization: SecretString,
    account_id: Option<String>,
    cookie_header: Option<SecretString>,
    user_agent: String,
    originator: String,
    client_version: String,
    residency: Option<String>,
    account_routing_override: Option<String>,
    is_fedramp: bool,
}

impl CodexVideoRemote {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        http: reqwest::Client,
        backend_base_url: String,
        authorization: SecretString,
        account_id: Option<String>,
        cookie_header: Option<SecretString>,
        user_agent: String,
        originator: String,
        client_version: String,
        residency: Option<String>,
        account_routing_override: Option<String>,
        is_fedramp: bool,
    ) -> Self {
        let client_version = if client_version.trim().is_empty() {
            DEFAULT_MCP_CLIENT_VERSION.to_owned()
        } else {
            client_version.trim().to_owned()
        };
        Self {
            http,
            backend_base_url: backend_base_url.trim_end_matches('/').to_owned(),
            authorization,
            account_id,
            cookie_header,
            user_agent,
            originator,
            client_version,
            residency,
            account_routing_override,
            is_fedramp,
        }
    }

    /// 上传暂存 MP4 到 ChatGPT backend `/files` 并完成 Azure Blob 写入与 finalize，返回 `sediment://...`
    pub async fn upload_video(
        &self,
        data: &Bytes,
        upstream_model: &str,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<String, VideoRemoteError> {
        // 统一使用安全标准文件名，避免泄露客户端本地文件名或因非 .mp4 扩展名被上游拒绝
        let mut create_body = json!({
            "file_name": UPLOAD_SAFE_FILENAME,
            "file_size": data.len(),
            "use_case": FILE_USE_CASE,
        });
        let model = upstream_model.trim();
        if !model.is_empty()
            && let Some(obj) = create_body.as_object_mut()
        {
            obj.insert("codex_connector_id".to_owned(), json!(VIDEO_CONNECTOR_ID));
            obj.insert("codex_action_name".to_owned(), json!(VIDEO_VIEW_ACTION));
            obj.insert("codex_model".to_owned(), json!(model));
        }

        let files_url = endpoint_url(&self.backend_base_url, "/files");
        let create_payload = self
            .post_backend_json(&files_url, &create_body, true, deadline, cancellation)
            .await?;

        #[derive(Deserialize)]
        struct CreateFileResponse {
            file_id: String,
            upload_url: String,
            #[serde(default)]
            upload_headers: HashMap<String, String>,
            #[serde(default)]
            pdf_c2pa_reservation: bool,
        }

        let created: CreateFileResponse = serde_json::from_slice(&create_payload)
            .map_err(|_| VideoRemoteError::Protocol("invalid file create response".to_owned()))?;
        if !is_valid_upstream_file_id(&created.file_id) {
            return Err(VideoRemoteError::Protocol(
                "file create response has an invalid file_id".to_owned(),
            ));
        }
        let upload_url = validate_upload_url(&created.upload_url, &self.backend_base_url)?;
        self.put_blob(
            &upload_url,
            &created.upload_headers,
            data.clone(),
            deadline,
            cancellation,
        )
        .await?;

        let finalize_body = if created.pdf_c2pa_reservation {
            json!({ "pdf_c2pa_create_request": create_body })
        } else {
            json!({})
        };
        self.finalize_upload(&created.file_id, &finalize_body, deadline, cancellation)
            .await?;
        Ok(format!("{FILE_URI_PREFIX}{}", created.file_id))
    }

    /// 打开一个 MCP `video_understanding.video_view` 会话
    pub async fn open_mcp_session(
        &self,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<McpVideoSession, VideoRemoteError> {
        let mut session = McpVideoSession {
            remote: self.clone(),
            mcp_url: endpoint_url(&self.backend_base_url, "/ps/mcp"),
            session_id: None,
            // 仅在 initialize 协商成功后设置 MCP-Protocol-Version，符合官方 MCP/rmcp 约定
            protocol_version: String::new(),
            next_id: 0,
            audio_supported: true,
        };
        session.initialize(deadline, cancellation).await?;
        Ok(session)
    }

    /// 构造与官方 Codex CLI / Desktop 保持一致的 `/files` 与 `/ps/mcp` 出站请求头
    ///
    /// 官方实现不向 `/files` 或 `/ps/mcp` 发送 `version` / `x-codex-installation-id`，
    /// 但必须与 `/codex/responses` 保持一致的 `User-Agent`、`originator` 与区域路由头。
    fn backend_headers(&self) -> Result<HeaderMap, VideoRemoteError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(self.authorization.expose_secret()).map_err(|_| {
                VideoRemoteError::Protocol("invalid authorization header".to_owned())
            })?,
        );
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&self.user_agent)
                .map_err(|_| VideoRemoteError::Protocol("invalid user-agent header".to_owned()))?,
        );
        headers.insert(
            HeaderName::from_static("originator"),
            HeaderValue::from_str(&self.originator)
                .map_err(|_| VideoRemoteError::Protocol("invalid originator header".to_owned()))?,
        );
        if let Some(account_id) = self.account_id.as_deref().filter(|id| !id.is_empty()) {
            headers.insert(
                HeaderName::from_static("chatgpt-account-id"),
                HeaderValue::from_str(account_id)
                    .map_err(|_| VideoRemoteError::Protocol("invalid account id".to_owned()))?,
            );
        }
        if let Some(residency) = self.residency.as_deref().filter(|val| !val.is_empty()) {
            headers.insert(
                HeaderName::from_static("x-openai-internal-codex-residency"),
                HeaderValue::from_str(residency).map_err(|_| {
                    VideoRemoteError::Protocol("invalid residency header".to_owned())
                })?,
            );
        }
        if let Some(routing) = self
            .account_routing_override
            .as_deref()
            .filter(|val| !val.is_empty())
        {
            headers.insert(
                HeaderName::from_static("x-openai-account-routing-override"),
                HeaderValue::from_str(routing).map_err(|_| {
                    VideoRemoteError::Protocol("invalid account routing override header".to_owned())
                })?,
            );
        }
        if self.is_fedramp {
            headers.insert(
                HeaderName::from_static("x-openai-fedramp"),
                HeaderValue::from_static("true"),
            );
        }
        if let Some(cookie) = self.cookie_header.as_ref() {
            headers.insert(
                HeaderName::from_static("cookie"),
                HeaderValue::from_str(cookie.expose_secret())
                    .map_err(|_| VideoRemoteError::Protocol("invalid cookie header".to_owned()))?,
            );
        }
        Ok(headers)
    }

    async fn post_backend_json(
        &self,
        target: &str,
        body: &Value,
        pre_upload: bool,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<Bytes, VideoRemoteError> {
        let mut headers = self.backend_headers()?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let encoded = serde_json::to_vec(body)
            .map_err(|_| VideoRemoteError::Protocol("failed to encode JSON body".to_owned()))?;
        let response = run_cancellable_with_timeout(
            self.http.post(target).headers(headers).body(encoded).send(),
            BACKEND_REQUEST_TIMEOUT,
            deadline,
            cancellation,
        )
        .await?
        .map_err(|error| VideoRemoteError::Transport(sanitize_reqwest_error(error)))?;
        let status = response.status();
        let meta = capture_http_meta(&response);
        let capped = run_cancellable_with_timeout(
            read_capped_response_body(response, MAX_BACKEND_JSON_BYTES),
            BACKEND_REQUEST_TIMEOUT,
            deadline,
            cancellation,
        )
        .await?
        .map_err(|error| VideoRemoteError::Transport(sanitize_reqwest_error(error)))?;
        if capped.limit_exceeded() {
            return Err(VideoRemoteError::Protocol(
                "backend JSON response exceeded size limit".to_owned(),
            ));
        }
        let bytes = capped.into_bytes();
        if !status.is_success() {
            let text: String = String::from_utf8_lossy(&bytes).chars().take(512).collect();
            let failure = Box::new(meta.into_failure(status, text));
            return Err(if pre_upload {
                VideoRemoteError::PreUploadStatus(failure)
            } else {
                VideoRemoteError::PostUploadStatus(failure)
            });
        }
        Ok(bytes)
    }

    async fn put_blob(
        &self,
        upload_url: &Url,
        upload_headers: &HashMap<String, String>,
        data: Bytes,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<(), VideoRemoteError> {
        let content_length = HeaderValue::from_str(&data.len().to_string())
            .map_err(|_| VideoRemoteError::Protocol("invalid blob content length".to_owned()))?;
        for attempt in 1..=MAX_BLOB_ATTEMPTS {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_LENGTH, content_length.clone());
            headers.insert(
                HeaderName::from_static("x-ms-blob-type"),
                HeaderValue::from_static("BlockBlob"),
            );
            headers.insert(
                HeaderName::from_static("x-ms-client-request-id"),
                HeaderValue::from_str(&Uuid::new_v4().to_string()).map_err(|_| {
                    VideoRemoteError::Protocol("invalid blob request id".to_owned())
                })?,
            );
            for (name, value) in upload_headers {
                if BLOCKED_UPLOAD_HEADERS
                    .iter()
                    .any(|blocked| name.eq_ignore_ascii_case(blocked))
                {
                    continue;
                }
                if let (Ok(header_name), Ok(header_value)) = (
                    HeaderName::from_bytes(name.as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    headers.insert(header_name, header_value);
                }
            }
            let result = run_cancellable_with_timeout(
                self.http
                    .put(upload_url.clone())
                    .headers(headers)
                    .body(data.clone())
                    .send(),
                BLOB_ATTEMPT_TIMEOUT,
                deadline,
                cancellation,
            )
            .await?;
            let retry_delay = match result {
                Ok(response) if response.status().is_success() => return Ok(()),
                Ok(response) => {
                    let status = response.status();
                    // 对齐官方 codex-api/src/files.rs：仅重试 502/503/504 临时存储错误
                    let retryable = matches!(
                        status,
                        StatusCode::BAD_GATEWAY
                            | StatusCode::SERVICE_UNAVAILABLE
                            | StatusCode::GATEWAY_TIMEOUT
                    );
                    if !retryable || attempt == MAX_BLOB_ATTEMPTS {
                        return Err(VideoRemoteError::BlobStatus {
                            status,
                            body: format!("blob upload failed with status {}", status.as_u16()),
                        });
                    }
                    blob_retry_delay(response.headers(), attempt)
                }
                Err(error) => {
                    if attempt == MAX_BLOB_ATTEMPTS {
                        // 剥离 URL 防止 Azure Blob SAS 签名 (?sig=...) 泄露进错误链或日志
                        return Err(VideoRemoteError::Transport(sanitize_reqwest_error(error)));
                    }
                    blob_backoff_delay(attempt)
                }
            };
            sleep_cancellable(retry_delay, deadline, cancellation).await?;
        }
        Err(VideoRemoteError::Transport(
            "blob upload retries exhausted".to_owned(),
        ))
    }

    async fn finalize_upload(
        &self,
        file_id: &str,
        body: &Value,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<(), VideoRemoteError> {
        let target = endpoint_url(
            &self.backend_base_url,
            &format!("/files/{file_id}/uploaded"),
        );

        #[derive(Deserialize)]
        struct FinalizeStatus {
            status: String,
            #[serde(default)]
            download_url: String,
            #[serde(default)]
            error_message: String,
        }

        let started = Instant::now();
        let mut delay = FINALIZE_INITIAL_DELAY;
        loop {
            let payload = self
                .post_backend_json(&target, body, false, deadline, cancellation)
                .await?;
            let status: FinalizeStatus = serde_json::from_slice(&payload)
                .map_err(|_| VideoRemoteError::Protocol("invalid finalize response".to_owned()))?;
            match status.status.as_str() {
                "success" => {
                    if status.download_url.is_empty() {
                        return Err(VideoRemoteError::Protocol(
                            "upload finalization missing download_url".to_owned(),
                        ));
                    }
                    return Ok(());
                }
                "retry" => {
                    if started.elapsed() >= FINALIZE_TIMEOUT {
                        return Err(VideoRemoteError::Timeout);
                    }
                    let remaining = FINALIZE_TIMEOUT.saturating_sub(started.elapsed());
                    let wait = delay.min(remaining);
                    if wait.is_zero() {
                        return Err(VideoRemoteError::Timeout);
                    }
                    sleep_cancellable(wait, deadline, cancellation).await?;
                    delay = (delay.saturating_mul(2)).min(FINALIZE_MAX_DELAY);
                }
                _ => {
                    let detail = if status.error_message.is_empty() {
                        "upload finalization returned an error".to_owned()
                    } else {
                        status.error_message
                    };
                    return Err(VideoRemoteError::Protocol(detail));
                }
            }
        }
    }
}

/// 单个桥接请求内的 MCP `video_understanding.video_view` 会话
pub struct McpVideoSession {
    remote: CodexVideoRemote,
    mcp_url: String,
    session_id: Option<String>,
    protocol_version: String,
    next_id: u64,
    audio_supported: bool,
}

impl McpVideoSession {
    async fn initialize(
        &mut self,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<(), VideoRemoteError> {
        let init_id = self.next_request_id();
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "elicitation": {
                        "form": {},
                        "url": {}
                    }
                },
                "clientInfo": {
                    "name": MCP_CLIENT_NAME,
                    "title": "Codex",
                    "version": self.remote.client_version,
                }
            }
        });
        let (result, session_id) = self
            .send_rpc(&init_req, Some(init_id), false, deadline, cancellation)
            .await?;
        if let Some(session_id) = session_id {
            self.session_id = Some(session_id);
        }
        let negotiated = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(MCP_PROTOCOL_VERSION);
        self.protocol_version = negotiated.to_owned();
        let notify = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });
        let _ = self
            .send_rpc(&notify, None, false, deadline, cancellation)
            .await;
        Ok(())
    }

    /// 调用 `video_understanding.video_view`；仅在工具层无音轨报错时自动回退为仅抽帧，
    /// 绝不对 401/403/429/5xx 等 HTTP 或传输故障做静默二次重试。
    #[expect(clippy::too_many_arguments)]
    pub async fn video_view(
        &mut self,
        source_ref: &str,
        start: f64,
        end: f64,
        fps: f64,
        want_audio: bool,
        remaining_frame_budget: usize,
        remaining_audio_budget: usize,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<VideoViewResult, VideoRemoteError> {
        let try_audio = self.audio_supported
            && want_audio
            && remaining_audio_budget > 0
            && end > start
            && (end - start) <= MAX_AUDIO_WINDOW_SECONDS + 1e-6;
        if try_audio {
            match self
                .video_view_with_session_recovery(
                    source_ref,
                    start,
                    end,
                    fps,
                    true,
                    remaining_frame_budget,
                    remaining_audio_budget,
                    deadline,
                    cancellation,
                )
                .await
            {
                Ok(result) => return Ok(result),
                Err(VideoRemoteError::ToolError(_)) => {
                    // 无音轨或音轨提取失败时标记当前视频不支持音频，并无缝回退仅抽帧
                    self.audio_supported = false;
                }
                Err(VideoRemoteError::NoFrames) => {
                    // 带 audio 未拿到帧时尝试仅抽帧一次
                }
                Err(error) => return Err(error),
            }
        }
        self.video_view_with_session_recovery(
            source_ref,
            start,
            end,
            fps,
            false,
            remaining_frame_budget,
            0,
            deadline,
            cancellation,
        )
        .await
    }

    #[expect(clippy::too_many_arguments)]
    async fn video_view_with_session_recovery(
        &mut self,
        source_ref: &str,
        start: f64,
        end: f64,
        fps: f64,
        include_audio: bool,
        remaining_frame_budget: usize,
        remaining_audio_budget: usize,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<VideoViewResult, VideoRemoteError> {
        match self
            .video_view_once(
                source_ref,
                start,
                end,
                fps,
                include_audio,
                remaining_frame_budget,
                remaining_audio_budget,
                deadline,
                cancellation,
            )
            .await
        {
            Err(VideoRemoteError::PostUploadStatus(ref failure))
                if failure.status == StatusCode::NOT_FOUND && self.session_id.is_some() =>
            {
                // MCP 服务端回收会话返回 404 时重建会话并重试当前 tools/call 一次
                self.session_id = None;
                self.protocol_version.clear();
                self.initialize(deadline, cancellation).await?;
                self.video_view_once(
                    source_ref,
                    start,
                    end,
                    fps,
                    include_audio,
                    remaining_frame_budget,
                    remaining_audio_budget,
                    deadline,
                    cancellation,
                )
                .await
            }
            other => other,
        }
    }

    #[expect(clippy::too_many_arguments)]
    async fn video_view_once(
        &mut self,
        source_ref: &str,
        start: f64,
        end: f64,
        fps: f64,
        include_audio: bool,
        remaining_frame_budget: usize,
        remaining_audio_budget: usize,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<VideoViewResult, VideoRemoteError> {
        let req_id = self.next_request_id();
        let modalities = if include_audio {
            json!(["frames", "audio"])
        } else {
            json!(["frames"])
        };
        let mut arguments = json!({
            "source_ref": source_ref,
            "start": start,
            "resolution": VIEW_RESOLUTION,
            "modalities": modalities,
        });
        if let Some(obj) = arguments.as_object_mut() {
            if end > 0.0 {
                obj.insert("end".to_owned(), json!(end));
            }
            if fps > 0.0 {
                obj.insert("fps".to_owned(), json!(fps));
            }
        }
        let call_req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": VIDEO_VIEW_TOOL,
                "arguments": arguments,
                "_meta": {
                    "_codex_apps": {
                        "resource_uri": VIDEO_VIEW_RESOURCE_URI,
                        "contains_mcp_source": true,
                        "call_id": format!("call_{}", Uuid::new_v4()),
                    }
                }
            }
        });
        let (result, _) = self
            .send_rpc(&call_req, Some(req_id), true, deadline, cancellation)
            .await?;
        if result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(VideoRemoteError::ToolError(
                "MCP video_view returned an error result".to_owned(),
            ));
        }
        extract_video_view_result(
            &result,
            include_audio,
            remaining_frame_budget,
            remaining_audio_budget,
            end - start,
        )
    }

    /// 尽力关闭上游 MCP 会话；忽略关闭失败
    pub async fn close(&self) {
        let Some(session_id) = self.session_id.as_deref() else {
            return;
        };
        let Ok(mut headers) = self.mcp_headers() else {
            return;
        };
        if let Ok(value) = HeaderValue::from_str(session_id) {
            headers.insert(HeaderName::from_static("mcp-session-id"), value);
        }
        let _ = tokio::time::timeout(
            MCP_CLOSE_TIMEOUT,
            self.remote
                .http
                .delete(&self.mcp_url)
                .headers(headers)
                .send(),
        )
        .await;
    }

    fn next_request_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn mcp_headers(&self) -> Result<HeaderMap, VideoRemoteError> {
        let mut headers = self.remote.backend_headers()?;
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static("x-openai-product-sku"),
            HeaderValue::from_static(MCP_PRODUCT_SKU),
        );
        if !self.protocol_version.is_empty() {
            headers.insert(
                HeaderName::from_static("mcp-protocol-version"),
                HeaderValue::from_str(&self.protocol_version).map_err(|_| {
                    VideoRemoteError::Protocol("invalid mcp protocol version".to_owned())
                })?,
            );
        }
        if let Some(session_id) = self.session_id.as_deref() {
            headers.insert(
                HeaderName::from_static("mcp-session-id"),
                HeaderValue::from_str(session_id)
                    .map_err(|_| VideoRemoteError::Protocol("invalid mcp session id".to_owned()))?,
            );
        }
        Ok(headers)
    }

    async fn send_rpc(
        &self,
        payload: &Value,
        expected_id: Option<u64>,
        is_tool_call: bool,
        deadline: Deadline,
        cancellation: &CancellationToken,
    ) -> Result<(Value, Option<String>), VideoRemoteError> {
        let headers = self.mcp_headers()?;
        let body = serde_json::to_vec(payload)
            .map_err(|_| VideoRemoteError::Protocol("failed to encode MCP JSON-RPC".to_owned()))?;
        let response = run_cancellable_with_timeout(
            self.remote
                .http
                .post(&self.mcp_url)
                .headers(headers)
                .body(body)
                .send(),
            BACKEND_REQUEST_TIMEOUT,
            deadline,
            cancellation,
        )
        .await?
        .map_err(|error| VideoRemoteError::Transport(sanitize_reqwest_error(error)))?;
        let status = response.status();
        let meta = capture_http_meta(&response);
        let session_id = response
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let capped = run_cancellable_with_timeout(
            read_capped_response_body(response, MAX_MCP_RESPONSE_BYTES),
            BACKEND_REQUEST_TIMEOUT,
            deadline,
            cancellation,
        )
        .await?
        .map_err(|error| VideoRemoteError::Transport(sanitize_reqwest_error(error)))?;
        if capped.limit_exceeded() {
            return Err(VideoRemoteError::BudgetExceeded(
                "Upstream MCP response exceeded the memory limit.",
            ));
        }
        let raw = capped.into_bytes();
        if !status.is_success() {
            let text: String = String::from_utf8_lossy(&raw).chars().take(512).collect();
            return Err(VideoRemoteError::PostUploadStatus(Box::new(
                meta.into_failure(status, text),
            )));
        }
        let Some(expected_id) = expected_id else {
            return Ok((Value::Null, session_id));
        };
        let message = parse_mcp_rpc_message(&raw, &content_type, expected_id)?;
        if let Some(error) = message.get("error") {
            let detail = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("MCP JSON-RPC error");
            return Err(if is_tool_call {
                VideoRemoteError::ToolError(detail.to_owned())
            } else {
                VideoRemoteError::Protocol(detail.to_owned())
            });
        }
        let result = message.get("result").cloned().ok_or_else(|| {
            VideoRemoteError::Protocol("MCP JSON-RPC response missing result".to_owned())
        })?;
        Ok((result, session_id))
    }
}

struct CapturedHttpMeta {
    retry_after_seconds: Option<u64>,
    diagnostics: CodexUpstreamDiagnostics,
    set_cookie_headers: Vec<String>,
    rate_limit_headers: Vec<(String, String)>,
}

impl CapturedHttpMeta {
    fn into_failure(self, status: StatusCode, body: String) -> VideoRemoteHttpFailure {
        VideoRemoteHttpFailure {
            status,
            body,
            retry_after_seconds: self.retry_after_seconds,
            diagnostics: self.diagnostics,
            set_cookie_headers: self.set_cookie_headers,
            rate_limit_headers: self.rate_limit_headers,
        }
    }
}

fn capture_http_meta(response: &reqwest::Response) -> CapturedHttpMeta {
    let status = response.status();
    let headers = response.headers();
    let diagnostics = response_meta::diagnostics(Some(status.as_u16()), headers)
        .with_response_origin(Some(response.url().clone()));
    let set_cookie_headers = response_meta::set_cookie_headers(headers);
    let rate_limit_headers = response_meta::rate_limit_headers(headers);
    let retry_after_seconds = retry_after_seconds(headers, None);
    CapturedHttpMeta {
        retry_after_seconds,
        diagnostics,
        set_cookie_headers,
        rate_limit_headers,
    }
}

fn sanitize_reqwest_error(error: reqwest::Error) -> String {
    // 剔除请求 URL，防止 Azure Blob SAS 查询参数 (?sig=...) 泄露到错误链与日志
    error.without_url().to_string()
}

fn blob_retry_delay(headers: &HeaderMap, attempt: usize) -> Duration {
    if let Some(ms) = headers
        .get("x-ms-retry-after-ms")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|ms| *ms > 0)
    {
        return Duration::from_millis(ms).min(MAX_BLOB_RETRY_DELAY);
    }
    if let Some(secs) = retry_after_seconds(headers, None).filter(|secs| *secs > 0) {
        return Duration::from_secs(secs).min(MAX_BLOB_RETRY_DELAY);
    }
    blob_backoff_delay(attempt)
}

fn blob_backoff_delay(attempt: usize) -> Duration {
    let shift = u32::try_from(attempt.saturating_sub(1))
        .unwrap_or(0)
        .min(10);
    let base_ms = BLOB_BACKOFF_BASE_MS.saturating_mul(1_u64 << shift);
    Duration::from_millis(base_ms).min(MAX_BLOB_RETRY_DELAY)
}

fn parse_mcp_rpc_message(
    raw: &[u8],
    content_type: &str,
    expected_id: u64,
) -> Result<Value, VideoRemoteError> {
    if content_type.contains("text/event-stream") {
        let mut decoder = SseEventDecoder::default();
        let mut events = decoder
            .push(raw)
            .map_err(|_| VideoRemoteError::Protocol("invalid MCP SSE response".to_owned()))?;
        events.extend(
            decoder
                .finish()
                .map_err(|_| VideoRemoteError::Protocol("truncated MCP SSE response".to_owned()))?,
        );
        for event in events {
            let data = event.data.trim();
            if data.is_empty() || data == "[DONE]" {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(data)
                && matches_rpc_id(value.get("id"), expected_id)
            {
                return Ok(value);
            }
        }
        return Err(VideoRemoteError::Protocol(
            "MCP SSE stream did not contain a matching response".to_owned(),
        ));
    }
    let value: Value = serde_json::from_slice(raw)
        .map_err(|_| VideoRemoteError::Protocol("invalid MCP JSON response".to_owned()))?;
    if !matches_rpc_id(value.get("id"), expected_id) {
        return Err(VideoRemoteError::Protocol(
            "MCP JSON response id mismatch".to_owned(),
        ));
    }
    Ok(value)
}

fn matches_rpc_id(id: Option<&Value>, expected: u64) -> bool {
    match id {
        Some(Value::Number(num)) => num.as_u64() == Some(expected),
        Some(Value::String(text)) => text.parse::<u64>().ok() == Some(expected),
        _ => false,
    }
}

fn extract_video_view_result(
    result: &Value,
    include_audio: bool,
    remaining_frame_budget: usize,
    remaining_audio_budget: usize,
    window_secs: f64,
) -> Result<VideoViewResult, VideoRemoteError> {
    let Some(content) = result.get("content").and_then(Value::as_array) else {
        return Err(VideoRemoteError::NoFrames);
    };
    let mut frame_urls = Vec::new();
    let mut frame_bytes = 0_usize;
    let mut audio_url = None;
    let mut audio_duration_secs = 0.0_f64;
    let mut audio_bytes = 0_usize;

    for item in content {
        let Some(obj) = item.as_object() else {
            continue;
        };
        match obj.get("type").and_then(Value::as_str) {
            Some("image") => {
                if frame_urls.len() >= MAX_FRAMES_PER_CALL {
                    continue;
                }
                let Some(data) = obj
                    .get("data")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                else {
                    continue;
                };
                let mime = obj
                    .get("mimeType")
                    .or_else(|| obj.get("mime_type"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| value.starts_with("image/"))
                    .unwrap_or("image/jpeg");
                let data_url = format!("data:{mime};base64,{data}");
                frame_bytes = frame_bytes.saturating_add(data_url.len());
                if frame_bytes > remaining_frame_budget {
                    return Err(VideoRemoteError::BudgetExceeded(
                        "Extracted video frames exceeded the request memory budget.",
                    ));
                }
                frame_urls.push(data_url);
            }
            Some("audio") if include_audio && audio_url.is_none() => {
                let Some(data) = obj
                    .get("data")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                else {
                    continue;
                };
                let mime = obj
                    .get("mimeType")
                    .or_else(|| obj.get("mime_type"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("audio/wav");
                if !mime.eq_ignore_ascii_case("audio/wav")
                    && !mime.eq_ignore_ascii_case("audio/x-wav")
                {
                    continue;
                }
                let data_url = format!("{AUDIO_URL_PREFIX}{data}");
                if data_url.len() > MAX_AUDIO_CLIP_BYTES || data_url.len() > remaining_audio_budget
                {
                    continue;
                }
                if let Ok(duration) = validate_pcm16_wav_base64(data, window_secs) {
                    audio_bytes = data_url.len();
                    audio_url = Some(data_url);
                    audio_duration_secs = duration;
                }
            }
            _ => {}
        }
    }

    if frame_urls.is_empty() {
        return Err(VideoRemoteError::NoFrames);
    }

    Ok(VideoViewResult {
        frame_urls,
        audio_url,
        audio_duration_secs,
        frame_bytes,
        audio_bytes,
    })
}

/// 校验 MCP 返回的 PCM16 WAV 音频并计算时长（秒）
pub fn validate_pcm16_wav_base64(
    base64_data: &str,
    max_window_secs: f64,
) -> Result<f64, &'static str> {
    let raw = STANDARD
        .decode(base64_data.trim())
        .map_err(|_| "invalid base64 audio")?;
    if raw.len() < 44 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return Err("invalid wav header");
    }
    let mut offset = 12_usize;
    let mut sample_rate = 0_u32;
    let mut channels = 0_u16;
    let mut bits_per_sample = 0_u16;
    let mut audio_format = 0_u16;
    let mut data_bytes = 0_usize;

    while offset + 8 <= raw.len() {
        let chunk_id = &raw[offset..offset + 4];
        let chunk_size = u32::from_le_bytes([
            raw[offset + 4],
            raw[offset + 5],
            raw[offset + 6],
            raw[offset + 7],
        ]) as usize;
        offset += 8;
        if offset.saturating_add(chunk_size) > raw.len() {
            return Err("truncated wav chunk");
        }
        if chunk_id == b"fmt " {
            if chunk_size < 16 {
                return Err("short wav fmt chunk");
            }
            audio_format = u16::from_le_bytes([raw[offset], raw[offset + 1]]);
            channels = u16::from_le_bytes([raw[offset + 2], raw[offset + 3]]);
            sample_rate = u32::from_le_bytes([
                raw[offset + 4],
                raw[offset + 5],
                raw[offset + 6],
                raw[offset + 7],
            ]);
            bits_per_sample = u16::from_le_bytes([raw[offset + 14], raw[offset + 15]]);
        } else if chunk_id == b"data" {
            data_bytes = chunk_size;
        }
        offset = offset.saturating_add(chunk_size + (chunk_size & 1));
    }

    if audio_format != 1
        || !(1..=2).contains(&channels)
        || !(8_000..=96_000).contains(&sample_rate)
        || bits_per_sample != 16
        || data_bytes == 0
    {
        return Err("unsupported wav format");
    }
    let bytes_per_sec = f64::from(sample_rate) * f64::from(channels) * 2.0;
    let duration = (data_bytes as f64) / bytes_per_sec;
    let limit = (max_window_secs.max(1.0) + 1.0).min(MAX_AUDIO_WINDOW_SECONDS + 1.0);
    if !duration.is_finite() || duration <= 0.0 || duration > limit {
        return Err("invalid wav duration");
    }
    Ok(duration)
}

fn is_valid_upstream_file_id(file_id: &str) -> bool {
    !file_id.is_empty()
        && file_id.len() <= 256
        && file_id
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'))
}

pub fn validate_upload_url(raw: &str, backend_base_url: &str) -> Result<Url, VideoRemoteError> {
    let url =
        Url::parse(raw).map_err(|_| VideoRemoteError::Protocol("invalid upload_url".to_owned()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(VideoRemoteError::Protocol(
            "upload_url must not contain userinfo".to_owned(),
        ));
    }
    let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
        return Err(VideoRemoteError::Protocol(
            "upload_url is missing host".to_owned(),
        ));
    };
    if url.scheme() == "https"
        && matches!(url.port(), None | Some(443))
        && UPLOAD_HOST_SUFFIXES.iter().any(|suffix| {
            host.strip_suffix(suffix)
                .is_some_and(is_valid_dns_prefix_labels)
        })
    {
        return Ok(url);
    }
    // 仅在 backend_base_url 指向本机回环（本地联调/集成测试）时允许同源回环上传地址
    if let Ok(backend) = Url::parse(backend_base_url)
        && let Some(backend_host) = backend.host_str()
        && matches!(backend_host, "127.0.0.1" | "localhost" | "::1")
        && host == backend_host.to_ascii_lowercase()
        && url.port_or_known_default() == backend.port_or_known_default()
    {
        return Ok(url);
    }
    Err(VideoRemoteError::Protocol(
        "upload_url host is not an allowed storage origin".to_owned(),
    ))
}

fn is_valid_dns_prefix_labels(prefix: &str) -> bool {
    !prefix.is_empty()
        && !prefix.starts_with('.')
        && !prefix.ends_with('.')
        && !prefix.contains("..")
        && prefix.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

async fn run_cancellable_with_timeout<F, T>(
    future: F,
    timeout: Duration,
    deadline: Deadline,
    cancellation: &CancellationToken,
) -> Result<T, VideoRemoteError>
where
    F: std::future::Future<Output = T>,
{
    if cancellation.is_cancelled() {
        return Err(VideoRemoteError::Cancelled);
    }
    if deadline.is_elapsed() {
        return Err(VideoRemoteError::Timeout);
    }
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(VideoRemoteError::Cancelled),
        () = deadline.wait() => Err(VideoRemoteError::Timeout),
        () = tokio::time::sleep(timeout) => Err(VideoRemoteError::Timeout),
        output = future => Ok(output),
    }
}

async fn sleep_cancellable(
    duration: Duration,
    deadline: Deadline,
    cancellation: &CancellationToken,
) -> Result<(), VideoRemoteError> {
    if cancellation.is_cancelled() {
        return Err(VideoRemoteError::Cancelled);
    }
    if deadline.is_elapsed() {
        return Err(VideoRemoteError::Timeout);
    }
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(VideoRemoteError::Cancelled),
        () = deadline.wait() => Err(VideoRemoteError::Timeout),
        () = tokio::time::sleep(duration) => Ok(()),
    }
}
