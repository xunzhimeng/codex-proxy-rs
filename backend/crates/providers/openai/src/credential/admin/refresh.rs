//! 手动刷新按容量和账号依次取得租约，交换后随更新命令交给提交方

use chrono::{DateTime, Utc};
use gateway_core::account::{LoadedCredential, ProviderAccount};
use gateway_core::provider_ports::{
    ProviderLeaseAcquisition, ProviderLeaseRequest, ProviderRefreshCapacityRequest,
    ProviderRefreshLeaseRequest,
};
use secrecy::{ExposeSecret, SecretString};

use super::{
    CodexCredentialAdmin, CodexCredentialAdminError, CodexCredentialAdminService, PROVIDER_NAME,
    PreparedCodexCredentialRotation, ProviderRefreshGuards, map_refresh_failure,
};
use crate::credential::codec::CodexCredentialCodec;
use crate::credential::recovery_log::CodexOAuthRecoveryOperation;
use crate::credential::token_client::RefreshReason;
use crate::credential::types::{CodexCredentialData, CodexOAuthSecret};

impl CodexCredentialAdminService {
    /// 调用方必须在取得租约后重新读取凭据，并让租约覆盖交换与提交
    pub(crate) async fn acquire_refresh_guards(
        &self,
        account: &ProviderAccount,
    ) -> Result<ProviderRefreshGuards, CodexCredentialAdminError> {
        let account_id = account.id();
        let expected_revision = account.revision();
        let policy = self
            .runtime_policy
            .load_refresh_policy()
            .await
            .map_err(|_| CodexCredentialAdminError::RefreshUnavailable)?;
        let capacity_guard = match self
            .leases
            .try_acquire(ProviderLeaseRequest::RefreshCapacity(
                ProviderRefreshCapacityRequest::new(policy.concurrency()),
            ))
            .await
            .map_err(|_| CodexCredentialAdminError::RefreshUnavailable)?
        {
            ProviderLeaseAcquisition::Acquired(guard) => guard,
            ProviderLeaseAcquisition::Busy { .. } => {
                return Err(CodexCredentialAdminError::RefreshLeaseUnavailable);
            }
        };
        let account_guard = match self
            .leases
            .try_acquire(ProviderLeaseRequest::Refresh(
                ProviderRefreshLeaseRequest::new(account_id.clone(), expected_revision),
            ))
            .await
            .map_err(|_| CodexCredentialAdminError::RefreshUnavailable)?
        {
            ProviderLeaseAcquisition::Acquired(guard) => guard,
            ProviderLeaseAcquisition::Busy { .. } => {
                return Err(CodexCredentialAdminError::RefreshLeaseUnavailable);
            }
        };
        Ok(ProviderRefreshGuards {
            _capacity: capacity_guard,
            _account: account_guard,
        })
    }

    /// 官方 RT exchange；结果由 App 在同一 revision/audit 事务中提交
    pub(crate) async fn manual_refresh(
        &self,
        current: LoadedCredential,
        guards: ProviderRefreshGuards,
    ) -> Result<PreparedCodexCredentialRotation, CodexCredentialAdminError> {
        let account_id = current.account.id().clone();
        if current.account.provider().as_str() != PROVIDER_NAME {
            return Err(CodexCredentialAdminError::NotFound);
        }
        let data = CodexCredentialCodec::decode_complete(&current.credential)
            .map_err(|_| CodexCredentialAdminError::InvalidCredential)?;
        if data.authentication_kind() != current.account.authentication_kind() {
            return Err(CodexCredentialAdminError::InvalidCredential);
        }
        if let CodexCredentialData::Siwc(data) = data {
            let grant = crate::credential::siwc::refresh(data, current.account.outbound_proxy())
                .await
                .map_err(map_refresh_failure)?;
            let mut prepared = grant.rotation(&current.account)?;
            prepared.refresh_guards = Some(guards);
            return Ok(prepared);
        }
        let runtime = data.into_runtime();
        let oauth = runtime
            .authentication
            .oauth()
            .ok_or(CodexCredentialAdminError::MissingRefreshToken)?;
        let refresh_token = oauth
            .refresh_token
            .as_ref()
            .ok_or(CodexCredentialAdminError::MissingRefreshToken)?;
        let observed_at = std::time::SystemTime::now();
        let tokens = self
            .refresher
            .refresh_with_proxy_reason_and_profile(
                refresh_token.expose_secret(),
                current.account.outbound_proxy(),
                RefreshReason::Forced,
                current.account.client_profile(),
            )
            .await;
        let tokens = match tokens {
            Ok(tokens) => tokens,
            Err(error) => {
                crate::credential::diagnostics::record_refresh_failure(
                    self.diagnostics.as_ref(),
                    &current.account,
                    "manual_refresh",
                    None,
                    &error,
                )
                .await;
                return Err(map_refresh_failure(error));
            }
        };
        let access_token_expires_at = match tokens
            .access_token
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            Some(_) => tokens
                .access_token_expiration(observed_at)
                .map(DateTime::<Utc>::from),
            None => current
                .account
                .access_token_expires_at()
                .map(DateTime::<Utc>::from),
        };
        let secret = CodexOAuthSecret {
            pat_fedramp: false,
            access_token: tokens
                .access_token
                .filter(|value| !value.trim().is_empty())
                .map(SecretString::from)
                .unwrap_or_else(|| oauth.access_token.clone()),
            refresh_token: tokens
                .refresh_token
                .filter(|value| !value.trim().is_empty())
                .map(SecretString::from)
                .or_else(|| oauth.refresh_token.clone()),
            id_token: tokens
                .id_token
                .filter(|value| !value.trim().is_empty())
                .map(SecretString::from)
                .or_else(|| oauth.id_token.clone()),
        };
        Self::record_recovery_log(
            CodexOAuthRecoveryOperation::ManualRefresh,
            Some(account_id.as_str()),
            &secret,
        );
        // 正常预刷新由 worker 读取当时的 runtime policy 动态判断；这里仅清除
        // 之前瞬态失败留下的 retry-not-before
        let next_refresh_at = None;
        let mut prepared = CodexCredentialAdmin.prepare_oauth_rotation(
            current,
            secret,
            None,
            access_token_expires_at,
            next_refresh_at,
        )?;
        prepared.refresh_guards = Some(guards);
        Ok(prepared)
    }
}
