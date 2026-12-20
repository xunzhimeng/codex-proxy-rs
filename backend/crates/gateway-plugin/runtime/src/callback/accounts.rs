//! 账号域回调；账号归属与凭据版本由 Admin 复核，不接受插件伪造归属

use std::sync::{Arc, OnceLock, Weak};

use chrono::{DateTime, Utc};
use gateway_admin::{
    model::{
        AdminError, PageSize, Revision,
        provider_credentials::{
            PluginAccountListQuery, PreparedCredentialCreate, PreparedCredentialRotationFacts,
            PreparedPluginAccountSave, ProviderDocument,
        },
    },
    ports::plugin_accounts::PluginAccountAccess,
};
use gateway_core::{
    account::{CredentialState, OpaqueProviderData, ProviderAccountId, ProviderAccountIdentity},
    routing::ProviderKind,
};
use gateway_plugin_sdk::{
    CallContext, ErrorCode, PluginFault,
    call::host::{
        self as wire, AuthCredential, AuthGetRequest, AuthListRequest, AuthListResult,
        AuthRuntimeAccount, AuthSaveRequest, AuthSaveResult, CredentialFacts,
    },
};

use super::{
    CallbackScope,
    admin::{encode, map_admin_error, mutation_context},
    invalid,
};
use crate::RpcReply;

pub(crate) struct PluginAccountPortSlot {
    access: OnceLock<Weak<dyn PluginAccountAccess>>,
}

impl PluginAccountPortSlot {
    pub(crate) const fn new() -> Self {
        Self {
            access: OnceLock::new(),
        }
    }

    pub(crate) fn bind(&self, access: &Arc<dyn PluginAccountAccess>) -> Result<(), AdminError> {
        self.access
            .set(Arc::downgrade(access))
            .map_err(|_| AdminError::conflict("插件账号端口已经绑定"))
    }

    pub(crate) fn upgrade(&self) -> Result<Arc<dyn PluginAccountAccess>, AdminError> {
        self.access
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| AdminError::unavailable("插件账号服务暂不可用"))
    }
}

pub(super) struct PluginAccounts {
    slot: Arc<PluginAccountPortSlot>,
}

impl PluginAccounts {
    pub(super) fn new(slot: Arc<PluginAccountPortSlot>) -> Self {
        Self { slot }
    }

    pub(super) async fn http_proxy(
        &self,
        account_id: String,
        credential_revision: u64,
    ) -> Result<Option<gateway_core::account::OutboundProxy>, PluginFault> {
        let id = ProviderAccountId::new(account_id).map_err(|_| invalid())?;
        let expected = Revision::new(credential_revision).map_err(|_| invalid())?;
        let account = self
            .slot
            .upgrade()
            .map_err(map_admin_error)?
            .get_runtime(&id)
            .await
            .map_err(map_admin_error)?;
        if !account.enabled {
            return Err(denied());
        }
        if account.credential_revision != expected {
            return Err(PluginFault::new(
                ErrorCode::Conflict,
                "account credential revision has changed",
            ));
        }
        Ok(account.effective_outbound_proxy().cloned())
    }

    pub(super) async fn ensure_exclusive_account_lease(
        &self,
        call: &super::CallResources,
        account_id: &str,
    ) -> Result<(), PluginFault> {
        let _guard = call.exclusive_lease_lock.lock().await;
        if call.cancellation.is_cancelled() {
            return Err(denied());
        }
        {
            let state = call
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return Err(denied());
            }
            if state.exclusive_leases.contains_key(account_id) {
                return Ok(());
            }
        }
        let id = ProviderAccountId::new(account_id.to_owned()).map_err(|_| invalid())?;
        let remaining = call.timeout()?;
        let deadline = gateway_core::lifecycle::Deadline::from_timeout(
            std::time::SystemTime::now(),
            Some(remaining),
        )
        .unwrap_or_default();
        let outcome = self
            .slot
            .upgrade()
            .map_err(map_admin_error)?
            .acquire_exclusive_lease(&id, deadline, call.cancellation.clone())
            .await
            .map_err(map_admin_error)?;
        match outcome {
            gateway_admin::ports::plugin_accounts::PluginAccountLeaseResult::Acquired(guard) => {
                let rejected = {
                    let mut state = call
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if state.closed || call.cancellation.is_cancelled() {
                        Some(guard)
                    } else {
                        state.exclusive_leases.insert(account_id.to_owned(), guard);
                        None
                    }
                };
                if let Some(guard) = rejected {
                    let _ = guard.release().await;
                    return Err(denied());
                }
                Ok(())
            }
            gateway_admin::ports::plugin_accounts::PluginAccountLeaseResult::Busy => {
                let mut fault =
                    PluginFault::new(ErrorCode::Capacity, "账号当前存在在途请求，已延后探测");
                fault.details = Some(serde_json::json!({
                    "kind": "Capacity",
                    "reason": "account_busy",
                }));
                fault.send_state = gateway_plugin_sdk::SendState::NotSent;
                Err(fault)
            }
            gateway_admin::ports::plugin_accounts::PluginAccountLeaseResult::Unmanaged => Ok(()),
        }
    }

    pub(super) async fn report_auth_rejection(
        &self,
        account_id: &str,
        credential_revision: u64,
        url: &str,
        status: u16,
    ) {
        if status != 401 {
            return;
        }
        let Ok(id) = ProviderAccountId::new(account_id) else {
            return;
        };
        let Ok(expected) = Revision::new(credential_revision) else {
            return;
        };
        let Ok(access) = self.slot.upgrade() else {
            return;
        };
        if let Err(error) = access
            .report_auth_rejection(&id, expected, url, status)
            .await
        {
            tracing::warn!(
                account_id = %id,
                credential_revision,
                status,
                error = %error,
                "插件账号 HTTP 401 回写宿主失败"
            );
        }
    }

    pub(super) async fn call(
        &self,
        context: &CallContext,
        scope: &CallbackScope,
        method: &str,
        params: serde_json::Value,
        payload: &[u8],
    ) -> Result<RpcReply, PluginFault> {
        if params != serde_json::json!({}) {
            return Err(invalid());
        }
        let access = self.slot.upgrade().map_err(map_admin_error)?;
        match method {
            wire::AUTH_LIST => {
                let request: AuthListRequest = decode(payload)?;
                let limit = PageSize::new(request.limit).map_err(|_| invalid())?;
                let cursor = request
                    .cursor
                    .map(ProviderAccountId::new)
                    .transpose()
                    .map_err(|_| invalid())?;
                let provider_kind = request
                    .provider_id
                    .map(ProviderKind::new)
                    .transpose()
                    .map_err(|_| invalid())?;
                let page = access
                    .list(PluginAccountListQuery {
                        provider_kind,
                        cursor,
                        limit,
                    })
                    .await
                    .map_err(map_admin_error)?;
                encode(&AuthListResult {
                    accounts: page.accounts.iter().map(runtime_account).collect(),
                    next_cursor: page.next_cursor.map(|cursor| cursor.as_str().to_owned()),
                })
            }
            wire::AUTH_GET_RUNTIME => {
                let request: AuthGetRequest = decode(payload)?;
                let account_id =
                    ProviderAccountId::new(request.account_id).map_err(|_| invalid())?;
                let account = access
                    .get_runtime(&account_id)
                    .await
                    .map_err(map_admin_error)?;
                encode(&runtime_account(&account))
            }
            wire::AUTH_GET => {
                let request: AuthGetRequest = decode(payload)?;
                let account_id =
                    ProviderAccountId::new(request.account_id).map_err(|_| invalid())?;
                let credential = access
                    .get_credential(&account_id)
                    .await
                    .map_err(map_admin_error)?;
                let account = credential.account;
                encode(&AuthCredential {
                    account_id: account.id.clone(),
                    provider_id: account.provider_kind.as_str().to_owned(),
                    credential_revision: account.credential_revision.get(),
                    facts: credential_facts(account, credential.provider_material),
                })
            }
            wire::AUTH_SAVE => {
                let request: AuthSaveRequest = decode(payload)?;
                encode(&self.save(context, scope, request).await?)
            }
            _ => Err(PluginFault::new(
                ErrorCode::Unsupported,
                "account callback is unsupported",
            )),
        }
    }

    pub(super) async fn save(
        &self,
        context: &CallContext,
        scope: &CallbackScope,
        request: AuthSaveRequest,
    ) -> Result<AuthSaveResult, PluginFault> {
        let access = self.slot.upgrade().map_err(map_admin_error)?;
        let prepared = match request {
            AuthSaveRequest::Create { provider_id, facts } => {
                let provider = ProviderKind::new(provider_id).map_err(|_| invalid())?;
                PreparedPluginAccountSave::Create(Box::new(prepare_create(provider, facts)?))
            }
            AuthSaveRequest::Replace {
                account_id,
                credential_revision,
                facts,
            } => {
                let account_id = ProviderAccountId::new(account_id).map_err(|_| invalid())?;
                if scope.account_id() == Some(account_id.as_str())
                    && scope
                        .credential_revision()
                        .is_some_and(|bound| bound != credential_revision)
                {
                    return Err(denied());
                }
                let account = access
                    .get_runtime(&account_id)
                    .await
                    .map_err(map_admin_error)?;
                PreparedPluginAccountSave::Replace {
                    authentication_kind: facts.authentication_kind.clone(),
                    facts: Box::new(prepare_replace(
                        account.provider_kind,
                        account_id,
                        credential_revision,
                        facts,
                    )?),
                }
            }
        };
        let result = access
            .save(prepared, &mutation_context(context))
            .await
            .map_err(map_admin_error)?;
        Ok(AuthSaveResult {
            account_id: result.account_id.as_str().to_owned(),
            credential_revision: result.credential_revision.get(),
        })
    }
}

fn prepare_create(
    provider_kind: ProviderKind,
    facts: CredentialFacts,
) -> Result<PreparedCredentialCreate, PluginFault> {
    validate_facts(&facts)?;
    Ok(PreparedCredentialCreate {
        expected_credential_revision: None,
        preserve_catalog_etag: None,
        model_access: None,
        client_profile: None,
        outbound_proxy: None,
        account_id: ProviderAccountId::new(format!("acct_{}", uuid::Uuid::now_v7().simple()))
            .map_err(|_| invalid())?,
        provider_kind,
        name: facts.name,
        email: facts.email,
        upstream_user_id: facts.upstream_user_id,
        upstream_account_id: facts.upstream_account_id,
        plan_type: facts.plan_type,
        authentication_kind: facts.authentication_kind,
        provider_material: ProviderDocument::new(OpaqueProviderData::new(facts.material)),
        has_refresh_token: facts.has_refresh_token,
        access_token_expires_at: credential_timestamp(facts.access_token_expires_at_ms)
            .map_err(|_| invalid())?,
        next_refresh_at: credential_timestamp(facts.next_refresh_at_ms).map_err(|_| invalid())?,
        enabled: true,
        credential_state: CredentialState::Ready,
        credential_observed_at: Utc::now(),
    })
}

fn prepare_replace(
    provider_kind: ProviderKind,
    account_id: ProviderAccountId,
    credential_revision: u64,
    facts: CredentialFacts,
) -> Result<PreparedCredentialRotationFacts, PluginFault> {
    validate_facts(&facts)?;
    Ok(PreparedCredentialRotationFacts {
        account_id,
        provider_kind,
        expected_credential_revision: Revision::new(credential_revision).map_err(|_| invalid())?,
        replacement_identity: facts
            .upstream_user_id
            .clone()
            .map(|user| ProviderAccountIdentity::new(user, facts.upstream_account_id.clone())),
        name: facts.name,
        email: facts.email,
        plan_type: facts.plan_type,
        preserve_profile: false,
        preserve_catalog_etag: None,
        preserve_credential_state: false,
        preserve_access_token_expiry: false,
        provider_material: ProviderDocument::new(OpaqueProviderData::new(facts.material)),
        has_refresh_token: facts.has_refresh_token,
        access_token_expires_at: credential_timestamp(facts.access_token_expires_at_ms)
            .map_err(|_| invalid())?,
        next_refresh_at: credential_timestamp(facts.next_refresh_at_ms).map_err(|_| invalid())?,
    })
}

fn runtime_account(account: &gateway_admin::model::accounts::AccountRecord) -> AuthRuntimeAccount {
    AuthRuntimeAccount {
        account_id: account.id.clone(),
        provider_id: account.provider_kind.as_str().to_owned(),
        credential_revision: account.credential_revision.get(),
        name: account.name.clone(),
        email: account.email.clone(),
        upstream_user_id: account.upstream_user_id.clone(),
        upstream_account_id: account.upstream_account_id.clone(),
        plan_type: account.plan_type.clone(),
        authentication_kind: account.authentication_kind.clone(),
        enabled: account.enabled,
        credential_state: account.credential_state.as_str().to_owned(),
        has_refresh_token: account.has_refresh_token,
        access_token_expires_at_ms: account
            .access_token_expires_at
            .map(|value| value.timestamp_millis()),
        next_refresh_at_ms: account
            .next_refresh_at
            .map(|value| value.timestamp_millis()),
    }
}

fn credential_facts(
    account: gateway_admin::model::accounts::AccountRecord,
    material: ProviderDocument,
) -> CredentialFacts {
    CredentialFacts {
        name: account.name,
        authentication_kind: account.authentication_kind,
        material: material.into_provider_data().into_inner(),
        email: account.email,
        upstream_user_id: account.upstream_user_id,
        upstream_account_id: account.upstream_account_id,
        plan_type: account.plan_type,
        has_refresh_token: account.has_refresh_token,
        access_token_expires_at_ms: account
            .access_token_expires_at
            .map(|value| value.timestamp_millis()),
        next_refresh_at_ms: account
            .next_refresh_at
            .map(|value| value.timestamp_millis()),
    }
}

fn decode<T: serde::de::DeserializeOwned>(payload: &[u8]) -> Result<T, PluginFault> {
    serde_json::from_slice(payload).map_err(|_| invalid())
}

fn validate_facts(facts: &CredentialFacts) -> Result<(), PluginFault> {
    let valid_text = |value: &str, maximum: usize| {
        !value.trim().is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
    };
    if !valid_text(&facts.name, 200)
        || !valid_text(&facts.authentication_kind, 64)
        || [
            &facts.email,
            &facts.upstream_user_id,
            &facts.upstream_account_id,
            &facts.plan_type,
        ]
        .into_iter()
        .flatten()
        .any(|value| !valid_text(value, 1024))
        || facts.material.is_empty()
    {
        return Err(invalid());
    }
    Ok(())
}

fn credential_timestamp(value: Option<i64>) -> Result<Option<DateTime<Utc>>, PluginFault> {
    value
        .map(|value| DateTime::from_timestamp_millis(value).ok_or_else(invalid))
        .transpose()
}

fn denied() -> PluginFault {
    PluginFault::new(
        ErrorCode::PermissionDenied,
        "account callback is not authorized",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use async_trait::async_trait;
    use gateway_admin::{
        model::{
            AdminError, MutationContext,
            provider_credentials::{
                PluginAccountCredential, PluginAccountListQuery, PluginAccountPage,
                PluginAccountSaveResult, PreparedPluginAccountSave,
            },
        },
        ports::plugin_accounts::{PluginAccountAccess, PluginAccountLeaseResult},
    };
    use gateway_core::{
        account::ProviderAccountId,
        lifecycle::{CancellationToken, Deadline},
        provider_ports::{ProviderLeaseGuard, ProviderStoreError},
    };
    use gateway_plugin_sdk::{CallContext, ErrorCode, SendState, Stage, client::CallDeadline};

    use super::{PluginAccountPortSlot, PluginAccounts};
    use crate::callback::{CallResources, CallbackScope};

    struct TestGuard(Arc<AtomicUsize>);

    impl ProviderLeaseGuard for TestGuard {
        fn release(
            self: Box<Self>,
        ) -> futures::future::BoxFuture<'static, Result<(), ProviderStoreError>> {
            let releases = self.0;
            Box::pin(async move {
                releases.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    enum Mode {
        Acquire,
        Busy,
        Unmanaged,
    }

    struct StubAccess {
        mode: Mode,
        acquires: Arc<AtomicUsize>,
        releases: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl PluginAccountAccess for StubAccess {
        async fn list(
            &self,
            _query: PluginAccountListQuery,
        ) -> Result<PluginAccountPage, AdminError> {
            Err(AdminError::unavailable("unused"))
        }
        async fn get_runtime(
            &self,
            _account_id: &ProviderAccountId,
        ) -> Result<gateway_admin::model::accounts::AccountRecord, AdminError> {
            Err(AdminError::unavailable("unused"))
        }
        async fn get_credential(
            &self,
            _account_id: &ProviderAccountId,
        ) -> Result<PluginAccountCredential, AdminError> {
            Err(AdminError::unavailable("unused"))
        }
        async fn quota_history(
            &self,
            _account: &ProviderAccountId,
            _query: gateway_admin::model::quota_history::QuotaHistoryQuery,
        ) -> Result<gateway_admin::model::quota_history::QuotaHistoryPage, AdminError> {
            Err(AdminError::unavailable("unused"))
        }
        async fn save(
            &self,
            _command: PreparedPluginAccountSave,
            _context: &MutationContext,
        ) -> Result<PluginAccountSaveResult, AdminError> {
            Err(AdminError::unavailable("unused"))
        }
        async fn acquire_exclusive_lease(
            &self,
            _account_id: &ProviderAccountId,
            _deadline: Deadline,
            _cancellation: CancellationToken,
        ) -> Result<PluginAccountLeaseResult, AdminError> {
            self.acquires.fetch_add(1, Ordering::SeqCst);
            Ok(match self.mode {
                Mode::Acquire => PluginAccountLeaseResult::Acquired(Box::new(TestGuard(
                    Arc::clone(&self.releases),
                ))),
                Mode::Busy => PluginAccountLeaseResult::Busy,
                Mode::Unmanaged => PluginAccountLeaseResult::Unmanaged,
            })
        }
    }

    fn test_call() -> CallResources {
        let context = CallContext {
            request: None,
            call_id: 1,
            instance_id: "inst-1".into(),
            generation: 1,
            incarnation: "inc-1".into(),
            stage: Stage::Maintenance,
            timeout_ms: 30_000,
            resource_stream: false,
            resource_scope_id: "scope-1".into(),
            request_id: None,
            attempt_id: None,
            account_id: Some("acct_probe".into()),
            credential_revision: Some(1),
        };
        let scope = Arc::new(CallbackScope::for_call(&context));
        let deadline =
            CallDeadline::new(tokio::time::Instant::now() + std::time::Duration::from_secs(30));
        CallResources::new(&context, &deadline, scope, None)
    }

    #[tokio::test]
    async fn exclusive_account_lease_reuses_within_call_releases_on_close_and_maps_busy() {
        let acquires = Arc::new(AtomicUsize::new(0));
        let releases = Arc::new(AtomicUsize::new(0));
        let access: Arc<dyn PluginAccountAccess> = Arc::new(StubAccess {
            mode: Mode::Acquire,
            acquires: Arc::clone(&acquires),
            releases: Arc::clone(&releases),
        });
        let slot = Arc::new(PluginAccountPortSlot::new());
        slot.bind(&access).unwrap();
        let accounts = PluginAccounts::new(slot);
        let call = test_call();

        accounts
            .ensure_exclusive_account_lease(&call, "acct_probe")
            .await
            .unwrap();
        accounts
            .ensure_exclusive_account_lease(&call, "acct_probe")
            .await
            .unwrap();
        assert_eq!(acquires.load(Ordering::SeqCst), 1);
        assert_eq!(releases.load(Ordering::SeqCst), 0);

        call.close();
        tokio::task::yield_now().await;
        assert_eq!(releases.load(Ordering::SeqCst), 1);

        let busy_access: Arc<dyn PluginAccountAccess> = Arc::new(StubAccess {
            mode: Mode::Busy,
            acquires: Arc::new(AtomicUsize::new(0)),
            releases: Arc::new(AtomicUsize::new(0)),
        });
        let busy_slot = Arc::new(PluginAccountPortSlot::new());
        busy_slot.bind(&busy_access).unwrap();
        let err = PluginAccounts::new(busy_slot)
            .ensure_exclusive_account_lease(&test_call(), "acct_probe")
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Capacity);
        assert_eq!(err.send_state, SendState::NotSent);
        assert_eq!(
            err.details
                .as_ref()
                .and_then(|d| d.get("reason"))
                .and_then(serde_json::Value::as_str),
            Some("account_busy")
        );

        let unmanaged_access: Arc<dyn PluginAccountAccess> = Arc::new(StubAccess {
            mode: Mode::Unmanaged,
            acquires: Arc::new(AtomicUsize::new(0)),
            releases: Arc::new(AtomicUsize::new(0)),
        });
        let unmanaged_slot = Arc::new(PluginAccountPortSlot::new());
        unmanaged_slot.bind(&unmanaged_access).unwrap();
        PluginAccounts::new(unmanaged_slot)
            .ensure_exclusive_account_lease(&test_call(), "acct_probe")
            .await
            .unwrap();
    }
}
