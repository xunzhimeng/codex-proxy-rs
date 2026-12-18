//! OpenAI Files API 与服务端视频暂存的 Core 合同
//!
//! Files 接口不进入常规模型生成引擎；Provider 通过 [`FilesGateway`] 暴露
//! 账号级 `/v1/files` 透传与 Codex OAuth 服务端视频暂存，协议 adapter 只消费抽象结果

use std::fmt;

use bytes::Bytes;
use futures::future::BoxFuture;

use crate::account::scope::FrozenAccountScope;
use crate::event::ProviderResponseHeader;
use crate::operation::ProviderHttpHeader;
use crate::policy::ClientApiKeyId;

/// 客户端显式指定的 Files 后端通道偏好
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FilesBackendPreference {
    /// 按账号范围与文件类型自动选择：优先 API Key 原生通道，纯 Codex OAuth 组视频自动暂存
    #[default]
    Auto,
    /// 强制使用网关进程内 Codex 视频暂存（`file-cvx-*`）
    Codex,
    /// 强制使用原生上游 `/v1/files`
    Native,
}

/// `POST /v1/files` 上传请求
#[derive(Debug)]
pub struct FileUploadRequest<'a> {
    pub client_api_key_id: &'a ClientApiKeyId,
    pub account_scope: &'a FrozenAccountScope,
    pub content_type: &'a str,
    pub body: Bytes,
    pub backend: FilesBackendPreference,
    pub protocol_headers: Vec<ProviderHttpHeader>,
}

/// `GET /v1/files/{file_id}` 或 `DELETE /v1/files/{file_id}` 请求
#[derive(Debug)]
pub struct FileResourceRequest<'a> {
    pub file_id: &'a str,
    pub client_api_key_id: &'a ClientApiKeyId,
    pub account_scope: &'a FrozenAccountScope,
    pub protocol_headers: Vec<ProviderHttpHeader>,
}

/// Files 网关成功响应载荷
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesGatewayOutcome {
    pub status: u16,
    pub headers: Vec<ProviderResponseHeader>,
    pub body: Bytes,
}

/// Files 网关错误分类
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesGatewayErrorKind {
    InvalidRequest,
    PayloadTooLarge,
    NotFound,
    Forbidden,
    QuotaExceeded,
    CredentialUnavailable,
    UpstreamAuthFailed,
    UpstreamUnavailable,
    Unsupported,
}

impl FilesGatewayErrorKind {
    /// 默认 HTTP 状态码；上游显式状态优先于此映射（上游账号鉴权失败固定 502）
    #[must_use]
    pub const fn default_status(self) -> u16 {
        match self {
            Self::InvalidRequest => 400,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::PayloadTooLarge => 413,
            Self::QuotaExceeded => 429,
            Self::UpstreamAuthFailed => 502,
            Self::CredentialUnavailable | Self::UpstreamUnavailable => 503,
            Self::Unsupported => 501,
        }
    }

    /// OpenAI 错误 `type` 字段
    #[must_use]
    pub const fn error_type(self) -> &'static str {
        match self {
            Self::InvalidRequest | Self::PayloadTooLarge | Self::Unsupported => {
                "invalid_request_error"
            }
            Self::Forbidden => "permission_error",
            Self::NotFound => "not_found_error",
            Self::QuotaExceeded => "rate_limit_error",
            Self::CredentialUnavailable | Self::UpstreamAuthFailed | Self::UpstreamUnavailable => {
                "server_error"
            }
        }
    }

    /// 稳定机器错误码
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_file_request",
            Self::PayloadTooLarge => "file_too_large",
            Self::NotFound => "file_not_found",
            Self::Forbidden => "file_access_denied",
            Self::QuotaExceeded => "file_storage_quota_exceeded",
            Self::CredentialUnavailable => "credential_unavailable",
            Self::UpstreamAuthFailed => "upstream_account_auth_failed",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::Unsupported => "files_unsupported",
        }
    }
}

/// Files 网关错误，保留安全提示与可选上游原文
#[derive(Clone, PartialEq, Eq)]
pub struct FilesGatewayError {
    kind: FilesGatewayErrorKind,
    message: String,
    upstream_status: Option<u16>,
    upstream_body: Option<Bytes>,
}

impl FilesGatewayError {
    #[must_use]
    pub fn new(kind: FilesGatewayErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            upstream_status: None,
            upstream_body: None,
        }
    }

    #[must_use]
    pub fn with_upstream(mut self, status: u16, body: Option<Bytes>) -> Self {
        self.upstream_status = Some(status);
        self.upstream_body = body;
        self
    }

    #[must_use]
    pub const fn kind(&self) -> FilesGatewayErrorKind {
        self.kind
    }

    #[must_use]
    pub fn status(&self) -> u16 {
        if matches!(self.kind, FilesGatewayErrorKind::UpstreamAuthFailed) {
            return self.kind.default_status();
        }
        self.upstream_status
            .unwrap_or_else(|| self.kind.default_status())
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub fn body(&self) -> Option<&Bytes> {
        if matches!(self.kind, FilesGatewayErrorKind::UpstreamAuthFailed) {
            return None;
        }
        self.upstream_body.as_ref()
    }
}

impl fmt::Debug for FilesGatewayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FilesGatewayError")
            .field("kind", &self.kind)
            .field("status", &self.status())
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for FilesGatewayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for FilesGatewayError {}

/// Provider 暴露给协议 adapter 的 Files 能力端口
pub trait FilesGateway: Send + Sync {
    /// 处理 `POST /v1/files`
    fn upload<'a>(
        &'a self,
        request: FileUploadRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>>;

    /// 处理 `GET /v1/files/{file_id}`
    fn retrieve<'a>(
        &'a self,
        request: FileResourceRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>>;

    /// 处理 `DELETE /v1/files/{file_id}`
    fn delete<'a>(
        &'a self,
        request: FileResourceRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>>;
}
