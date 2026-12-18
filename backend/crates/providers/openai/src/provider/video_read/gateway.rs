//! OpenAI Files API 网关实现：API Key 原生透传与 Codex OAuth 服务端 MP4 暂存

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use futures::future::BoxFuture;
use gateway_core::account::{ProviderAccount, ProviderAccountId};
use gateway_core::event::ProviderResponseHeader;
use gateway_core::files::{
    FileResourceRequest, FileUploadRequest, FilesBackendPreference, FilesGateway,
    FilesGatewayError, FilesGatewayErrorKind, FilesGatewayOutcome,
};
use serde_json::{Value, json};

use crate::CODEX_AUTHENTICATION_KIND_API_KEY;
use crate::credential::{CODEX_AUTHENTICATION_KIND_OAUTH, CodexCredentialRepository};
use crate::transport::{CodexBackendClient, CodexClientError, CodexFilesApiResponse};

use super::has_staged_video_prefix;
use super::store::{OpenAiFilesRegistry, StagedVideoMeta, parse_multipart_file_upload};

/// Core [`FilesGateway`] 的 OpenAI 实现
pub struct CodexFilesGateway {
    registry: Arc<OpenAiFilesRegistry>,
    repository: CodexCredentialRepository,
    client: CodexBackendClient,
    next_api_key_index: AtomicUsize,
}

impl CodexFilesGateway {
    pub fn new(
        registry: Arc<OpenAiFilesRegistry>,
        repository: CodexCredentialRepository,
        client: CodexBackendClient,
    ) -> Self {
        Self {
            registry,
            repository,
            client,
            next_api_key_index: AtomicUsize::new(0),
        }
    }

    fn select_api_key_account<'a>(
        &self,
        accounts: &'a [ProviderAccount],
    ) -> Option<&'a ProviderAccount> {
        let api_key_accounts: Vec<&ProviderAccount> = accounts
            .iter()
            .filter(|account| account.authentication_kind() == CODEX_AUTHENTICATION_KIND_API_KEY)
            .collect();
        if api_key_accounts.is_empty() {
            return None;
        }
        let idx = self.next_api_key_index.fetch_add(1, Ordering::Relaxed) % api_key_accounts.len();
        Some(api_key_accounts[idx])
    }

    async fn load_scoped_enabled_accounts(
        &self,
        scope: &gateway_core::account::scope::FrozenAccountScope,
    ) -> Result<Vec<ProviderAccount>, FilesGatewayError> {
        let account_ids = scope.allowed_account_ids().cloned().collect::<Vec<_>>();
        let accounts = self
            .repository
            .list_for_accounts(&account_ids)
            .await
            .map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::CredentialUnavailable,
                    "OpenAI accounts are temporarily unavailable.",
                )
            })?;
        Ok(accounts
            .into_iter()
            .filter(|account| account.enabled())
            .collect())
    }

    async fn load_api_key_account_by_id(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<ProviderAccount, FilesGatewayError> {
        let account = self
            .repository
            .store()
            .get_account(account_id)
            .await
            .map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::CredentialUnavailable,
                    "The account for this file is temporarily unavailable.",
                )
            })?
            .ok_or_else(|| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::NotFound,
                    "The account for this file is no longer available.",
                )
            })?;
        if !account.enabled() {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::Forbidden,
                "The account for this file is disabled.",
            ));
        }
        if account.authentication_kind() != CODEX_AUTHENTICATION_KIND_API_KEY {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::Unsupported,
                "Native OpenAI Files API requires an OpenAI API key account.",
            ));
        }
        Ok(account)
    }

    async fn forward_to_api_key_account(
        &self,
        account: &ProviderAccount,
        method: reqwest::Method,
        endpoint_path: &str,
        content_type: Option<&str>,
        protocol_headers: &[gateway_core::operation::ProviderHttpHeader],
        body: Option<Bytes>,
    ) -> Result<CodexFilesApiResponse, FilesGatewayError> {
        let credential = self
            .repository
            .load_runtime_credential(account)
            .await
            .map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::CredentialUnavailable,
                    "The OpenAI API key credential is unavailable.",
                )
            })?;
        let authorization = credential
            .authentication
            .authorization_header()
            .map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::CredentialUnavailable,
                    "The OpenAI API key credential is invalid.",
                )
            })?;
        let client = credential
            .authentication
            .model_client_for_account(&self.client, account)
            .map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::CredentialUnavailable,
                    "The account connection for Files API is unavailable.",
                )
            })?;
        client
            .send_files_api_request(
                method,
                endpoint_path,
                content_type,
                protocol_headers,
                body,
                secrecy::ExposeSecret::expose_secret(&authorization),
            )
            .await
            .map_err(map_files_client_error)
    }
}

impl FilesGateway for CodexFilesGateway {
    fn upload<'a>(
        &'a self,
        request: FileUploadRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>> {
        Box::pin(async move {
            let accounts = self
                .load_scoped_enabled_accounts(request.account_scope)
                .await?;
            let api_key_account = self.select_api_key_account(&accounts);
            let has_oauth = accounts
                .iter()
                .any(|account| account.authentication_kind() == CODEX_AUTHENTICATION_KIND_OAUTH);

            match request.backend {
                FilesBackendPreference::Codex => {
                    if !has_oauth {
                        return Err(FilesGatewayError::new(
                            FilesGatewayErrorKind::Unsupported,
                            "Codex video staging requires an enabled OpenAI OAuth account.",
                        ));
                    }
                    let parsed = parse_multipart_file_upload(request.content_type, &request.body)?;
                    let meta = self.registry.stage_video(
                        request.client_api_key_id,
                        parsed.filename,
                        parsed.purpose,
                        parsed.data,
                    )?;
                    Ok(staged_meta_outcome(&meta))
                }
                FilesBackendPreference::Native => {
                    let Some(account) = api_key_account else {
                        return Err(FilesGatewayError::new(
                            FilesGatewayErrorKind::Unsupported,
                            "Native Files API requires an enabled OpenAI API key account.",
                        ));
                    };
                    let response = self
                        .forward_to_api_key_account(
                            account,
                            reqwest::Method::POST,
                            "/files",
                            Some(request.content_type),
                            &request.protocol_headers,
                            Some(request.body),
                        )
                        .await?;
                    if let Some(file_id) = extract_file_id(&response.body) {
                        self.registry.register_upstream_file(
                            file_id,
                            request.client_api_key_id.clone(),
                            account.id().clone(),
                        );
                    }
                    Ok(upstream_outcome(response))
                }
                FilesBackendPreference::Auto => {
                    if let Some(account) = api_key_account {
                        let response = self
                            .forward_to_api_key_account(
                                account,
                                reqwest::Method::POST,
                                "/files",
                                Some(request.content_type),
                                &request.protocol_headers,
                                Some(request.body),
                            )
                            .await?;
                        if let Some(file_id) = extract_file_id(&response.body) {
                            self.registry.register_upstream_file(
                                file_id,
                                request.client_api_key_id.clone(),
                                account.id().clone(),
                            );
                        }
                        return Ok(upstream_outcome(response));
                    }
                    if has_oauth {
                        let parsed =
                            parse_multipart_file_upload(request.content_type, &request.body)?;
                        if !parsed.is_video_upload() {
                            return Err(FilesGatewayError::new(
                                FilesGatewayErrorKind::Unsupported,
                                "OpenAI OAuth accounts only support MP4 video uploads via /v1/files.",
                            ));
                        }
                        let meta = self.registry.stage_video(
                            request.client_api_key_id,
                            parsed.filename,
                            parsed.purpose,
                            parsed.data,
                        )?;
                        return Ok(staged_meta_outcome(&meta));
                    }
                    Err(FilesGatewayError::new(
                        FilesGatewayErrorKind::CredentialUnavailable,
                        "No enabled OpenAI account is available for Files API.",
                    ))
                }
            }
        })
    }

    fn retrieve<'a>(
        &'a self,
        request: FileResourceRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>> {
        Box::pin(async move {
            validate_file_id_segment(request.file_id)?;
            if has_staged_video_prefix(request.file_id) {
                let meta = self
                    .registry
                    .get_staged_meta(request.file_id, request.client_api_key_id)?;
                return Ok(staged_meta_outcome(&meta));
            }
            let account = self
                .resolve_upstream_account(
                    request.file_id,
                    request.client_api_key_id,
                    request.account_scope,
                )
                .await?;
            let path = format!("/files/{}", request.file_id);
            let response = self
                .forward_to_api_key_account(
                    &account,
                    reqwest::Method::GET,
                    &path,
                    None,
                    &request.protocol_headers,
                    None,
                )
                .await?;
            Ok(upstream_outcome(response))
        })
    }

    fn delete<'a>(
        &'a self,
        request: FileResourceRequest<'a>,
    ) -> BoxFuture<'a, Result<FilesGatewayOutcome, FilesGatewayError>> {
        Box::pin(async move {
            validate_file_id_segment(request.file_id)?;
            if has_staged_video_prefix(request.file_id) {
                self.registry
                    .delete_staged(request.file_id, request.client_api_key_id)?;
                let body = serde_json::to_vec(&json!({
                    "id": request.file_id,
                    "object": "file",
                    "deleted": true,
                }))
                .unwrap_or_default();
                return Ok(FilesGatewayOutcome {
                    status: 200,
                    headers: vec![ProviderResponseHeader::new(
                        "content-type",
                        Bytes::from_static(b"application/json"),
                    )],
                    body: Bytes::from(body),
                });
            }
            let account = self
                .resolve_upstream_account(
                    request.file_id,
                    request.client_api_key_id,
                    request.account_scope,
                )
                .await?;
            let path = format!("/files/{}", request.file_id);
            let result = self
                .forward_to_api_key_account(
                    &account,
                    reqwest::Method::DELETE,
                    &path,
                    None,
                    &request.protocol_headers,
                    None,
                )
                .await;
            match result {
                Ok(response) => {
                    self.registry.remove_upstream_file(request.file_id);
                    Ok(upstream_outcome(response))
                }
                Err(error) => {
                    if error.status() == 404 {
                        self.registry.remove_upstream_file(request.file_id);
                    }
                    Err(error)
                }
            }
        })
    }
}

impl CodexFilesGateway {
    async fn resolve_upstream_account(
        &self,
        file_id: &str,
        client_api_key_id: &gateway_core::policy::ClientApiKeyId,
        account_scope: &gateway_core::account::scope::FrozenAccountScope,
    ) -> Result<ProviderAccount, FilesGatewayError> {
        if let Some(account_id) = self
            .registry
            .lookup_upstream_file(file_id, client_api_key_id)?
        {
            if !account_scope.allows(&account_id) {
                return Err(FilesGatewayError::new(
                    FilesGatewayErrorKind::Forbidden,
                    "This API key cannot access the account that owns the requested file.",
                ));
            }
            return self.load_api_key_account_by_id(&account_id).await;
        }
        // 安全 fail-closed：未在本网关归属表登记的 file_id 绝不回退到共享 API Key 账号，
        // 防止共享上游账号的跨 Client API Key 越权读取或删除他人文件。
        Err(FilesGatewayError::new(
            FilesGatewayErrorKind::NotFound,
            "The requested file was not found or its ownership binding has expired.",
        ))
    }
}

fn validate_file_id_segment(file_id: &str) -> Result<(), FilesGatewayError> {
    if file_id.is_empty()
        || file_id.len() > 160
        || !file_id.bytes().all(
            |byte| matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.'),
        )
        || file_id.contains("..")
    {
        return Err(FilesGatewayError::new(
            FilesGatewayErrorKind::InvalidRequest,
            "The file ID is invalid.",
        ));
    }
    Ok(())
}

fn staged_meta_outcome(meta: &StagedVideoMeta) -> FilesGatewayOutcome {
    let body = serde_json::to_vec(&json!({
        "id": meta.file_id,
        "object": "file",
        "bytes": meta.bytes,
        "created_at": meta.created_at,
        "expires_at": meta.expires_at,
        "filename": meta.filename,
        "purpose": meta.purpose,
        "status": "processed",
    }))
    .unwrap_or_default();
    FilesGatewayOutcome {
        status: 200,
        headers: vec![ProviderResponseHeader::new(
            "content-type",
            Bytes::from_static(b"application/json"),
        )],
        body: Bytes::from(body),
    }
}

fn upstream_outcome(response: CodexFilesApiResponse) -> FilesGatewayOutcome {
    FilesGatewayOutcome {
        status: response.status,
        headers: response
            .forwarded_headers
            .into_iter()
            .map(|(name, value)| ProviderResponseHeader::new(name, value))
            .collect(),
        body: response.body,
    }
}

fn extract_file_id(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(body)
        .ok()?
        .get("id")?
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn map_files_client_error(error: CodexClientError) -> FilesGatewayError {
    match error {
        CodexClientError::Upstream {
            status,
            client_response: Some(response),
            ..
        } => {
            if status.as_u16() == 401 || response.status() == 401 {
                return FilesGatewayError::new(
                    FilesGatewayErrorKind::UpstreamAuthFailed,
                    "Upstream account authentication failed.",
                );
            }
            FilesGatewayError::new(
                FilesGatewayErrorKind::UpstreamUnavailable,
                format!(
                    "Upstream Files API failed with status {}.",
                    response.status()
                ),
            )
            .with_upstream(response.status(), Some(response.body().clone()))
        }
        CodexClientError::Upstream { status, body, .. } => {
            if status.as_u16() == 401 {
                return FilesGatewayError::new(
                    FilesGatewayErrorKind::UpstreamAuthFailed,
                    "Upstream account authentication failed.",
                );
            }
            FilesGatewayError::new(
                FilesGatewayErrorKind::UpstreamUnavailable,
                format!("Upstream Files API failed with status {}.", status.as_u16()),
            )
            .with_upstream(status.as_u16(), Some(Bytes::from(body)))
        }
        CodexClientError::ErrorBodyRead { status, .. } if status.as_u16() == 401 => {
            FilesGatewayError::new(
                FilesGatewayErrorKind::UpstreamAuthFailed,
                "Upstream account authentication failed.",
            )
        }
        _ => FilesGatewayError::new(
            FilesGatewayErrorKind::UpstreamUnavailable,
            "The upstream Files API request could not be completed.",
        ),
    }
}
