//! OpenAI Files API 透传与 Codex 视频桥接共用的账号级 HTTP 辅助能力

use std::time::Instant;

use bytes::Bytes;
use gateway_core::diagnostics::TraceContext;
use gateway_core::operation::ProviderHttpHeader;
use gateway_protocol::http::is_transport_managed_request_header;
use reqwest::header::{
    AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT,
};

use crate::compat::is_non_codex_request_header;

use super::backend::{
    CodexBackendClient, CodexClientError, CodexClientResult, CodexTransportMetrics,
    elapsed_duration_millis, http_json_upstream_error, http_version_name,
    read_capped_response_body,
};
use crate::transport::{
    CodexBackendTransport, CodexUpstreamSendPhase,
    endpoints::endpoint_url,
    headers::{
        INTERNAL_CLIENT_TIER_HEADER, is_managed_identity_header, strip_reserved_internal_headers,
    },
    response_meta,
};

const MAX_FILES_API_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// 上游 `/files` 端点的 2xx 原始字节响应
#[derive(Debug)]
pub(crate) struct CodexFilesApiResponse {
    pub(crate) status: u16,
    pub(crate) forwarded_headers: Vec<(String, Bytes)>,
    pub(crate) body: Bytes,
}

impl CodexBackendClient {
    #[must_use]
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub(crate) fn http_client(&self) -> &reqwest::Client {
        &self.client
    }

    /// 向 API Key 上游 `/files` 资源发起账号级 HTTP 请求并保留原始字节正文
    pub(crate) async fn send_files_api_request(
        &self,
        method: reqwest::Method,
        endpoint_path: &str,
        content_type: Option<&str>,
        extra_protocol_headers: &[ProviderHttpHeader],
        body: Option<Bytes>,
        authorization: &str,
    ) -> CodexClientResult<CodexFilesApiResponse> {
        let profile = self.profile.snapshot();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(authorization)?);
        headers.insert(USER_AGENT, HeaderValue::from_str(&profile.user_agent())?);
        for header in extra_protocol_headers {
            let name = HeaderName::from_bytes(header.name().as_bytes())?;
            if is_managed_identity_header(name.as_str())
                || is_transport_managed_request_header(name.as_str())
                || is_non_codex_request_header(name.as_str())
                || name == INTERNAL_CLIENT_TIER_HEADER
                || name == CONTENT_TYPE
            {
                continue;
            }
            headers.append(name, HeaderValue::from_bytes(header.value())?);
        }
        if let Some(content_type) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_str(content_type)?);
        }
        strip_reserved_internal_headers(&mut headers);

        let url = endpoint_url(&self.base_url, endpoint_path);
        let mut builder = self.client.request(method, url).headers(headers);
        if let Some(body) = body {
            builder = builder.body(body);
        }

        let headers_started_at = Instant::now();
        let response = builder.send().await.map_err(CodexClientError::HttpJson)?;
        let upstream_headers_ms = elapsed_duration_millis(headers_started_at.elapsed());
        let http_version = http_version_name(response.version()).to_owned();
        let status = response.status();
        let transport_metrics = CodexTransportMetrics {
            upstream_headers_ms: Some(upstream_headers_ms),
            http_version: Some(http_version),
            ..CodexTransportMetrics::default()
        };

        if !status.is_success() {
            return Err(http_json_upstream_error(
                response,
                &TraceContext::default(),
                transport_metrics,
            )
            .await);
        }

        let mut forwarded_headers = response_meta::client_headers(response.headers());
        forwarded_headers.extend(
            response
                .headers()
                .get_all(CONTENT_TYPE)
                .iter()
                .map(|value| {
                    (
                        "content-type".to_owned(),
                        Bytes::copy_from_slice(value.as_bytes()),
                    )
                }),
        );
        let capped = read_capped_response_body(response, MAX_FILES_API_RESPONSE_BYTES)
            .await
            .map_err(CodexClientError::HttpJson)?;
        if capped.limit_exceeded() {
            return Err(CodexClientError::Upstream {
                status: reqwest::StatusCode::BAD_GATEWAY,
                body: "Upstream Files API response exceeded size limit.".to_owned(),
                client_response: None,
                retry_after_seconds: None,
                diagnostics: Box::default(),
                set_cookie_headers: Vec::new(),
                rate_limit_headers: Vec::new(),
                transport: CodexBackendTransport::HttpJson,
                transport_metrics: Box::new(transport_metrics),
                send_phase: CodexUpstreamSendPhase::AfterPayload,
            });
        }
        let body = capped.into_bytes();
        Ok(CodexFilesApiResponse {
            status: status.as_u16(),
            forwarded_headers,
            body,
        })
    }
}
