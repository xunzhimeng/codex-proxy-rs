//! OpenAI Files API（`/v1/files` 与 `/v1/files/{file_id}`）的 HTTP adapter

use std::time::Duration;

use axum::{
    body::Body,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::Response,
};
use gateway_core::{
    event::ProviderResponseHeader,
    files::{
        FileResourceRequest, FileUploadRequest, FilesBackendPreference, FilesGatewayError,
        FilesGatewayErrorKind, FilesGatewayOutcome,
    },
    operation::ProviderHttpHeader,
};
use tokio::sync::Semaphore;

use crate::{
    ApiState,
    client_error::{ProtocolError, ProtocolErrorBody},
    data_plane::{
        auth::{ClientKeyHeaders, authenticate_client, client_access_error_response},
        error::protocol_error_response,
        headers::{
            passthrough_request_headers, response_connection_options,
            response_header_is_forwardable,
        },
    },
};

/// 单次 `/v1/files` 上传最大原始 HTTP 正文（64 MiB + 1 MiB multipart 封装冗余）
const MAX_FILES_UPLOAD_BODY_BYTES: usize = 65 * 1024 * 1024;
/// 显式 `codex` 暂存通道上传上限（32 MiB 视频 + 1 MiB multipart 封装冗余）
const MAX_CODEX_UPLOAD_BODY_BYTES: usize = 33 * 1024 * 1024;
/// 单个 `/v1/files` 请求体读取超时，防止慢速流长期钉住大内存缓冲
const FILES_UPLOAD_READ_TIMEOUT: Duration = Duration::from_secs(120);
/// 允许同时在途读取 `/v1/files` 上传正文的并发上限，防止大包并发打爆内存
const MAX_CONCURRENT_FILE_UPLOADS: usize = 8;
static UPLOAD_READ_SLOTS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_FILE_UPLOADS);
const VIDEO_BACKEND_HEADERS: [&str; 2] = ["x-codex-video-backend", "x-sub2api-video-backend"];

/// `POST /v1/files`
pub(crate) async fn files_create(
    State(state): State<ApiState>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let service = state.data_plane();
    let client = match authenticate_client(service, &headers, ClientKeyHeaders::Bearer).await {
        Ok(client) => client,
        Err(error) => return client_access_error_response(error),
    };
    let Some(gateway) = service.files_gateway() else {
        return files_error_response(&FilesGatewayError::new(
            FilesGatewayErrorKind::Unsupported,
            "Files API is not available on this gateway.",
        ));
    };
    let backend = match parse_backend_preference(&headers) {
        Ok(backend) => backend,
        Err(error) => return files_error_response(&error),
    };
    let Some(content_type) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return files_error_response(&FilesGatewayError::new(
            FilesGatewayErrorKind::InvalidRequest,
            "Files upload requires a multipart/form-data Content-Type header.",
        ));
    };
    let body_limit = match backend {
        FilesBackendPreference::Codex => MAX_CODEX_UPLOAD_BODY_BYTES,
        FilesBackendPreference::Auto | FilesBackendPreference::Native => {
            MAX_FILES_UPLOAD_BODY_BYTES
        }
    };
    if let Some(declared_len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        && declared_len > body_limit as u64
    {
        return files_error_response(&FilesGatewayError::new(
            FilesGatewayErrorKind::PayloadTooLarge,
            "Uploaded file exceeds the gateway size limit.",
        ));
    }
    let Ok(_upload_slot) = UPLOAD_READ_SLOTS.try_acquire() else {
        return files_error_response(&FilesGatewayError::new(
            FilesGatewayErrorKind::QuotaExceeded,
            "Too many concurrent file uploads are in progress; please retry shortly.",
        ));
    };
    let body = match tokio::time::timeout(
        FILES_UPLOAD_READ_TIMEOUT,
        axum::body::to_bytes(request.into_body(), body_limit),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return files_error_response(&FilesGatewayError::new(
                FilesGatewayErrorKind::PayloadTooLarge,
                "Uploaded file exceeds the gateway size limit.",
            ));
        }
        Err(_) => {
            return files_error_response(&FilesGatewayError::new(
                FilesGatewayErrorKind::InvalidRequest,
                "File upload timed out while reading request body.",
            ));
        }
    };
    let protocol_headers = collect_protocol_headers(&headers);
    match gateway
        .upload(FileUploadRequest {
            client_api_key_id: client.policy().key_id(),
            account_scope: client.policy().account_scope(),
            content_type,
            body,
            backend,
            protocol_headers,
        })
        .await
    {
        Ok(outcome) => outcome_to_response(outcome),
        Err(error) => files_error_response(&error),
    }
}

/// `GET /v1/files/{file_id}`
pub(crate) async fn files_retrieve(
    State(state): State<ApiState>,
    Path(file_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let service = state.data_plane();
    let client = match authenticate_client(service, &headers, ClientKeyHeaders::Bearer).await {
        Ok(client) => client,
        Err(error) => return client_access_error_response(error),
    };
    let Some(gateway) = service.files_gateway() else {
        return files_error_response(&FilesGatewayError::new(
            FilesGatewayErrorKind::Unsupported,
            "Files API is not available on this gateway.",
        ));
    };
    let protocol_headers = collect_protocol_headers(&headers);
    match gateway
        .retrieve(FileResourceRequest {
            file_id: &file_id,
            client_api_key_id: client.policy().key_id(),
            account_scope: client.policy().account_scope(),
            protocol_headers,
        })
        .await
    {
        Ok(outcome) => outcome_to_response(outcome),
        Err(error) => files_error_response(&error),
    }
}

/// `DELETE /v1/files/{file_id}`
pub(crate) async fn files_delete(
    State(state): State<ApiState>,
    Path(file_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let service = state.data_plane();
    let client = match authenticate_client(service, &headers, ClientKeyHeaders::Bearer).await {
        Ok(client) => client,
        Err(error) => return client_access_error_response(error),
    };
    let Some(gateway) = service.files_gateway() else {
        return files_error_response(&FilesGatewayError::new(
            FilesGatewayErrorKind::Unsupported,
            "Files API is not available on this gateway.",
        ));
    };
    let protocol_headers = collect_protocol_headers(&headers);
    match gateway
        .delete(FileResourceRequest {
            file_id: &file_id,
            client_api_key_id: client.policy().key_id(),
            account_scope: client.policy().account_scope(),
            protocol_headers,
        })
        .await
    {
        Ok(outcome) => outcome_to_response(outcome),
        Err(error) => files_error_response(&error),
    }
}

fn parse_backend_preference(
    headers: &HeaderMap,
) -> Result<FilesBackendPreference, FilesGatewayError> {
    let mut selected = None;
    for name in VIDEO_BACKEND_HEADERS {
        for raw in headers.get_all(name) {
            let value = raw.to_str().map(str::trim).map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::InvalidRequest,
                    "Video backend selector header must be valid ASCII.",
                )
            })?;
            if value.is_empty() {
                continue;
            }
            let parsed = if value.eq_ignore_ascii_case("codex") {
                FilesBackendPreference::Codex
            } else if value.eq_ignore_ascii_case("native") {
                FilesBackendPreference::Native
            } else {
                return Err(FilesGatewayError::new(
                    FilesGatewayErrorKind::InvalidRequest,
                    "Video backend selector header must be 'codex' or 'native'.",
                ));
            };
            if selected.is_some_and(|existing| existing != parsed) {
                return Err(FilesGatewayError::new(
                    FilesGatewayErrorKind::InvalidRequest,
                    "Conflicting video backend selector headers.",
                ));
            }
            selected = Some(parsed);
        }
    }
    Ok(selected.unwrap_or(FilesBackendPreference::Auto))
}

fn collect_protocol_headers(headers: &HeaderMap) -> Vec<ProviderHttpHeader> {
    passthrough_request_headers(headers)
        .filter(|(name, _)| {
            !VIDEO_BACKEND_HEADERS
                .iter()
                .any(|blocked| name.as_str().eq_ignore_ascii_case(blocked))
                && !name.as_str().eq_ignore_ascii_case("content-type")
        })
        .map(|(name, value)| {
            ProviderHttpHeader::new(
                name.as_str().to_owned(),
                bytes::Bytes::copy_from_slice(value.as_bytes()),
            )
        })
        .collect()
}

fn outcome_to_response(outcome: FilesGatewayOutcome) -> Response {
    let status = StatusCode::from_u16(outcome.status).unwrap_or(StatusCode::OK);
    let mut response = Response::new(Body::from(outcome.body));
    *response.status_mut() = status;
    let mut has_content_type = false;
    for (name, value) in forwardable_headers(&outcome.headers) {
        if name == header::CONTENT_TYPE {
            has_content_type = true;
            response.headers_mut().insert(name, value);
        } else {
            response.headers_mut().append(name, value);
        }
    }
    if !has_content_type {
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    response
}

fn forwardable_headers(headers: &[ProviderResponseHeader]) -> Vec<(HeaderName, HeaderValue)> {
    let connection_options = response_connection_options(headers);
    headers
        .iter()
        .filter(|header| response_header_is_forwardable(header.name(), &connection_options))
        .filter_map(|header| {
            let name = HeaderName::from_bytes(header.name().as_bytes()).ok()?;
            let value = HeaderValue::from_bytes(header.value()).ok()?;
            Some((name, value))
        })
        .collect()
}

fn files_error_response(error: &FilesGatewayError) -> Response {
    if error.kind() == FilesGatewayErrorKind::UpstreamAuthFailed
        || error.status() == StatusCode::UNAUTHORIZED.as_u16()
    {
        return protocol_error_response(
            StatusCode::BAD_GATEWAY,
            ProtocolErrorBody {
                error: ProtocolError {
                    kind: FilesGatewayErrorKind::UpstreamAuthFailed.error_type(),
                    code: FilesGatewayErrorKind::UpstreamAuthFailed.code(),
                    message: "Upstream account authentication failed.".to_owned(),
                    param: None,
                },
            },
        );
    }
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if let Some(body) = error.body() {
        let mut response = Response::new(Body::from(body.clone()));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        return response;
    }
    protocol_error_response(
        status,
        ProtocolErrorBody {
            error: ProtocolError {
                kind: error.kind().error_type(),
                code: error.kind().code(),
                message: error.message().to_owned(),
                param: None,
            },
        },
    )
}
