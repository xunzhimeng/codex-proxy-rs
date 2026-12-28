//! OpenAI 账号模型目录的聚合、缓存与调度资格

mod client;
mod cookies;
mod daybreak;
mod refresh;

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use futures::{StreamExt, stream};
use gateway_core::account::AccountCatalogObservation;
use gateway_core::account::{
    CredentialRevision, CredentialState, OpaqueProviderData, ProviderAccount, ProviderAccountId,
};
use gateway_core::error::{StoreError, StoreErrorKind};
use gateway_core::provider_ports::{
    ProviderCatalogCacheKey, ProviderCatalogCachePort, ProviderCatalogScope,
    ProviderRuntimePolicyPort,
};
use gateway_core::routing::{ProviderCatalogGeneration, ProviderKind, UpstreamModelId};
use gateway_protocol::request::Daybreak;
use secrecy::ExposeSecret;
use thiserror::Error;
use tokio::sync::Notify;

use uuid::Uuid;

use self::cookies::CatalogWrite;
use super::repository::{CodexCredentialRepository, CredentialRepositoryError};
use crate::profile::CodexWireProfileState;
use crate::transport::{
    CodexBackendClient, CodexCatalogModel, CodexModelCatalogSnapshot, CodexRequestContext,
};

const MAX_RESPONSE_ETAG_BYTES: usize = 256;
const ACCOUNT_CATALOG_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const CATALOG_REFRESH_AFTER: Duration = Duration::from_hours(6);
const MAX_ACCOUNT_CATALOG_MODELS: usize = 2_048;
const MODEL_CATALOG_TIMEOUT: Duration = Duration::from_secs(15);

const CATALOG_FAILURE_BACKOFF_BASE: Duration = Duration::from_secs(60);
const CATALOG_FAILURE_BACKOFF_MAX: Duration = Duration::from_hours(1);
const REFRESH_CONCURRENCY: usize = 32;
// 同时到期或导入大量账号时也限制起始速率，避免静置账号整点同步波峰
const REFRESH_SPACING: Duration = Duration::from_millis(500);
// 同一出站代理出口串行执行并至少间隔 1s，避免多账号同秒并发锤同一 IP
const REFRESH_EGRESS_SPACING: Duration = Duration::from_secs(1);
// 小账号池直接在内存复核，避免为少数账号增加数据库联表
const MIN_CATALOG_PUSHDOWN: usize = 128;
const PUBLICATION_BATCH: usize = 128;

/// 同一套餐也可能按账号开放模型，换凭据或套餐后必须重新取证
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CodexCatalogScope {
    account_id: ProviderAccountId,
    revision: CredentialRevision,
    plan: Option<String>,
}

impl CodexCatalogScope {
    #[must_use]
    pub fn for_account(account: &ProviderAccount) -> Self {
        Self {
            account_id: account.id().clone(),
            revision: account.revision(),
            plan: account
                .plan_type()
                .map(str::trim)
                .filter(|plan| !plan.is_empty())
                .map(str::to_ascii_lowercase),
        }
    }

    /// Redis 作用域长度有上限，不直接拼接可变长度的账号与套餐文本
    pub fn cache_scope(&self) -> Result<ProviderCatalogScope, CodexCredentialCatalogError> {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(self.account_id.as_str());
        digest.update([0]);
        digest.update(self.plan.as_deref().unwrap_or_default());
        ProviderCatalogScope::new(format!(
            "account:{}:{}",
            hex::encode(digest.finalize()),
            self.revision.get()
        ))
        .map_err(|_| CodexCredentialCatalogError::Cache)
    }
}

type AccountDaybreakModels = BTreeMap<Daybreak, BTreeSet<String>>;

/// Redis TTL cache 中一条可重建的账号模型目录
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodexAccountCatalog {
    scope: ProviderCatalogScope,
    observed_at: DateTime<Utc>,
    models: Vec<String>,
    daybreak: AccountDaybreakModels,
}

impl CodexAccountCatalog {
    #[must_use]
    fn from_content(
        scope: ProviderCatalogScope,
        observed_at: DateTime<Utc>,
        content: &CatalogContent,
    ) -> Self {
        Self {
            scope,
            observed_at,
            models: content.ids.clone(),
            daybreak: content.daybreak.clone(),
        }
    }

    #[must_use]
    pub fn daybreak(&self, model: &str) -> Vec<Daybreak> {
        self.daybreak
            .iter()
            .filter_map(|(tier, ids)| ids.contains(model).then_some(*tier))
            .collect()
    }

    #[must_use]
    pub const fn scope(&self) -> &ProviderCatalogScope {
        &self.scope
    }

    #[must_use]
    pub const fn observed_at(&self) -> DateTime<Utc> {
        self.observed_at
    }

    #[must_use]
    pub fn models(&self) -> &[String] {
        &self.models
    }
}

pub(super) struct CatalogContent {
    daybreak: AccountDaybreakModels,
    generation_protocol: &'static str,
    models: Vec<CodexCatalogModel>,
    ids: Vec<String>,
    digest: [u8; 32],
}

impl CatalogContent {
    pub(super) fn model(&self, model: &UpstreamModelId) -> Option<&CodexCatalogModel> {
        self.models
            .iter()
            .find(|entry| entry.request_model() == model)
    }

    fn new(snapshot: CodexModelCatalogSnapshot) -> Self {
        use sha2::Digest;
        Self {
            daybreak: snapshot.daybreak,
            generation_protocol: snapshot.generation_protocol,
            digest: sha2::Sha256::digest(&snapshot.document).into(),
            ids: model_ids(&snapshot.models),
            models: snapshot.models,
        }
    }
}

struct AccountEntry {
    observed_at: SystemTime,
    content: Arc<CatalogContent>,
    etag: Option<String>,
    // 目录返回不同版本时，触发这次查询的标记只用于去重
    trigger: CatalogRefreshHints,
    // 响应只确认这份目录的刷新期限，正文观测时间仍用于并发发布和持久化
    etag_confirmed_at: std::sync::Mutex<Option<tokio::time::Instant>>,
}

impl AccountEntry {
    fn recognizes_etag(&self, etag: &str) -> bool {
        self.etag.as_deref() == Some(etag) || self.trigger.catalog.as_deref() == Some(etag)
    }

    fn needs_model_refresh(&self, model: &UpstreamModelId, etag: &str) -> bool {
        self.content
            .model(model)
            .is_some_and(|row| row.model_etag() != Some(etag))
            && self.trigger.models.get(model).is_none_or(|tag| tag != etag)
    }

    fn is_fresh(&self, now: SystemTime) -> bool {
        now.duration_since(self.observed_at)
            .is_ok_and(|age| age < CATALOG_REFRESH_AFTER)
            || self.etag_confirmed_at.lock().is_ok_and(|confirmed| {
                confirmed.is_some_and(|at| at.elapsed() < CATALOG_REFRESH_AFTER)
            })
    }
}

type CatalogSource = (Arc<CatalogContent>, Vec<ProviderAccountId>);

type Entries = BTreeMap<CodexCatalogScope, Arc<AccountEntry>>;

#[derive(Clone)]
pub struct CodexCredentialCatalogSnapshot {
    models: Arc<[CodexCatalogModel]>,
    entries: Entries,
    sources: Arc<[CatalogSource]>,
}

impl CodexCredentialCatalogSnapshot {
    fn new(entries: Entries) -> Self {
        let mut models: Vec<CodexCatalogModel> = Vec::new();
        let mut indices = BTreeMap::<&str, usize>::new();
        let mut sources = BTreeMap::<_, (Arc<CatalogContent>, Vec<ProviderAccountId>)>::new();
        for (scope, entry) in &entries {
            let (_, members) = sources
                .entry(entry.content.digest)
                .or_insert_with(|| (entry.content.clone(), Vec::new()));
            members.push(scope.account_id.clone());
            if members.len() > 1 {
                continue;
            }
            for model in &entry.content.models {
                match indices.entry(model.request_model().as_str()) {
                    Entry::Vacant(slot) => {
                        slot.insert(models.len());
                        models.push(model.clone());
                    }
                    Entry::Occupied(slot)
                        if model.document().protocol() == "codex"
                            && models[*slot.get()].document().protocol() != "codex" =>
                    {
                        models[*slot.get()] = model.clone()
                    }
                    _ => {}
                }
            }
        }
        Self {
            models: models.into(),
            entries,
            sources: sources.into_values().collect(),
        }
    }

    #[must_use]
    pub fn models(&self) -> &[CodexCatalogModel] {
        &self.models
    }

    pub(super) fn excludes(&self, account: &ProviderAccount, model: &str, now: SystemTime) -> bool {
        self.entries
            .get(&CodexCatalogScope::for_account(account))
            .is_some_and(|e| e.observed_at <= now && !e.content.ids.iter().any(|id| id == model))
    }

    pub fn account_models(&self, account: &ProviderAccount) -> Option<&[String]> {
        self.entries
            .get(&CodexCatalogScope::for_account(account))
            .map(|e| e.content.ids.as_slice())
    }

    pub(super) fn account_content(&self, account: &ProviderAccount) -> Option<Arc<CatalogContent>> {
        self.entries
            .get(&CodexCatalogScope::for_account(account))
            .map(|entry| entry.content.clone())
    }

    #[must_use]
    pub fn model_catalog_accounts(&self) -> BTreeMap<&str, BTreeSet<ProviderAccountId>> {
        let mut accounts = BTreeMap::<&str, BTreeSet<ProviderAccountId>>::new();
        for (scope, entry) in &self.entries {
            for model in &entry.content.ids {
                accounts
                    .entry(model.as_str())
                    .or_default()
                    .insert(scope.account_id.clone());
            }
        }
        accounts
    }
}

impl fmt::Debug for CodexCredentialCatalogSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CodexCredentialCatalogSnapshot")
            .field("model_count", &self.models.len())
            .field("scope_count", &self.entries.len())
            .finish()
    }
}

#[derive(Debug, Clone, Error)]
pub enum CodexCredentialCatalogError {
    #[error("Codex model catalog has no eligible account")]
    NoEligibleCredential,
    #[error(transparent)]
    Credential(#[from] CredentialRepositoryError),
    #[error("Codex model catalog upstream query failed: {detail}")]
    Upstream { detail: String, status: Option<u16> },
    #[error("Codex model catalog storage is unavailable")]
    Store(#[from] StoreError),
    #[error("Codex model catalog cache is unavailable")]
    Cache,
    #[error("Codex model catalog ETag is invalid")]
    InvalidEtag,
    #[error("Codex model catalog changed during refresh")]
    ConcurrentUpdate,
    #[error("Codex model catalog client profile is unavailable")]
    Profile(#[source] gateway_core::error::ErrorSource),
    #[error("Codex model catalog account client profile is invalid")]
    AccountProfile(#[source] gateway_core::error::ErrorSource),
}

impl CodexCredentialCatalogError {
    fn is_account_failure(&self) -> bool {
        matches!(
            self,
            Self::Upstream { .. }
                | Self::Credential(CredentialRepositoryError::InvalidCredentialData(_))
                | Self::AccountProfile(_)
        )
    }
}

#[derive(Clone, Default)]
struct CatalogRefreshHints {
    catalog: Option<String>,
    // 只登记当前目录已有的模型，每个模型保留最近一个待核对的版本
    models: BTreeMap<UpstreamModelId, String>,
}

impl CatalogRefreshHints {
    fn is_empty(&self) -> bool {
        self.catalog.is_none() && self.models.is_empty()
    }
}

#[derive(Default)]
struct AccountCatalogRefresh {
    hints: CatalogRefreshHints,
    retry: Option<CatalogRetry>,
}

struct CatalogRetry {
    at: tokio::time::Instant,
    delay: Duration,
}

#[derive(Clone, Copy)]
enum CatalogFetchMode {
    Discovery,
    Recovery,
}

struct ActiveScanInvalidations {
    base_revision: u64,
    latest_revision: u64,
    accounts: BTreeSet<ProviderAccountId>,
}

#[derive(Default)]
struct CatalogCacheState {
    restored: bool,
    revision: u64,
    generation: u64,
    snapshot: Option<Arc<CodexCredentialCatalogSnapshot>>,
    refreshes: BTreeMap<CodexCatalogScope, AccountCatalogRefresh>,
    pending_writes: BTreeMap<CodexCatalogScope, cookies::PendingWrites>,
    cookie_updates: BTreeMap<CodexCatalogScope, tokio::sync::watch::Receiver<()>>,
    // 仅记录当前进行中的 refresh_catalogs() 自身 401 触发的局部失效；
    // 任何外部失效仍破坏 revision 连续性并保持 ConcurrentUpdate 保护
    active_scan_invalidations: Option<ActiveScanInvalidations>,
}

impl CatalogCacheState {
    fn effective_scan_revision(
        &self,
        expected: u64,
    ) -> Option<(u64, Option<&BTreeSet<ProviderAccountId>>)> {
        if self.revision == expected {
            return Some((self.revision, None));
        }
        let active = self.active_scan_invalidations.as_ref()?;
        (active.base_revision == expected && active.latest_revision == self.revision)
            .then_some((self.revision, Some(&active.accounts)))
    }
}

#[derive(Clone)]
pub struct CodexCredentialCatalogService {
    repository: CodexCredentialRepository,
    profile: CodexWireProfileState,
    http: reqwest::Client,
    base_url: String,
    account_catalog_cache: Arc<dyn ProviderCatalogCachePort>,
    runtime_policy: Arc<dyn ProviderRuntimePolicyPort>,
    cache: Arc<RwLock<CatalogCacheState>>,
    refresh_notification: Arc<Notify>,
    retry_changed: Arc<Notify>,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    publication: Arc<std::sync::Mutex<()>>,
    oauth_refresh: Arc<OnceLock<Arc<crate::credential::refresh::CodexCredentialRefreshService>>>,
    infra_cookies: Arc<crate::credential::InfraCookiePool>,
    refresh_spacing: Duration,
    egress_spacing: Duration,
}

impl CodexCredentialCatalogService {
    pub fn new(
        repository: CodexCredentialRepository,
        profile: CodexWireProfileState,
        http: reqwest::Client,
        base_url: String,
        account_catalog_cache: Arc<dyn ProviderCatalogCachePort>,
        runtime_policy: Arc<dyn ProviderRuntimePolicyPort>,
    ) -> Self {
        Self {
            repository,
            profile,
            http,
            base_url,
            account_catalog_cache,
            runtime_policy,
            cache: Arc::new(RwLock::new(CatalogCacheState::default())),
            refresh_notification: Arc::new(Notify::new()),
            retry_changed: Arc::new(Notify::new()),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            publication: Default::default(),
            oauth_refresh: Arc::new(OnceLock::new()),
            infra_cookies: Arc::new(crate::credential::InfraCookiePool::default()),
            refresh_spacing: REFRESH_SPACING,
            egress_spacing: REFRESH_EGRESS_SPACING,
        }
    }

    pub(crate) fn with_infra_cookies(
        mut self,
        infra_cookies: Arc<crate::credential::InfraCookiePool>,
    ) -> Self {
        self.infra_cookies = infra_cookies;
        self
    }

    /// 覆盖跨出口目录刷新的起始间隔（供测试注入确定性节奏）
    #[doc(hidden)]
    #[must_use]
    pub fn with_refresh_spacing(mut self, spacing: Duration) -> Self {
        self.refresh_spacing = spacing;
        self
    }

    /// 覆盖同出站代理出口的目录刷新错峰间隔（供测试注入确定性节奏）
    #[doc(hidden)]
    #[must_use]
    pub fn with_egress_spacing(mut self, spacing: Duration) -> Self {
        self.egress_spacing = spacing;
        self
    }

    /// 绑定目录查询命中 HTTP 401 后的即时非阻塞 OAuth 刷新唤醒服务
    pub fn bind_oauth_refresh(
        &self,
        refresh: Arc<crate::credential::refresh::CodexCredentialRefreshService>,
    ) {
        let _ = self.oauth_refresh.set(refresh);
    }

    fn spawn_refresh_wakeup(
        &self,
        refresh: &Arc<crate::credential::refresh::CodexCredentialRefreshService>,
        account_id: ProviderAccountId,
        scan_revision: Option<u64>,
    ) {
        let source = crate::credential::refresh::ImmediateRefreshSource::CatalogRefresh;
        match scan_revision {
            Some(rev) => {
                refresh.spawn_immediate_refresh_for_catalog_scan(
                    account_id,
                    Arc::new(self.clone()),
                    rev,
                    source,
                );
            }
            None => {
                refresh.spawn_immediate_refresh(account_id, Some(Arc::new(self.clone())), source);
            }
        }
    }

    async fn handle_unauthorized(
        &self,
        scope: &CodexCatalogScope,
        observed_at: SystemTime,
        scan_revision: Option<u64>,
    ) {
        let Some(refresh) = self.oauth_refresh.get() else {
            return;
        };
        let account = match self.repository.store().get_account(&scope.account_id).await {
            Ok(Some(account)) => account,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(
                    account_id = %scope.account_id,
                    %error,
                    "OpenAI catalog 401 failed to reload account before refresh wake-up"
                );
                return;
            }
        };
        let source = crate::credential::refresh::ImmediateRefreshSource::CatalogRefresh;
        if account.provider().as_str() != "openai"
            || !matches!(
                account.authentication_kind(),
                crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH | crate::credential::SIWC
            )
            || !account.has_refresh_token()
            || account.revision() != scope.revision
            || !matches!(
                account.credential_state(),
                CredentialState::Ready | CredentialState::Unknown
            )
            || account
                .next_refresh_at()
                .is_some_and(|retry_at| retry_at > observed_at)
        {
            tracing::info!(
                account_id = %account.id(),
                credential_revision = account.revision().get(),
                expected_revision = scope.revision.get(),
                trigger_source = source.as_str(),
                credential_state = ?account.credential_state(),
                next_refresh_at = ?account.next_refresh_at().map(DateTime::<Utc>::from),
                scan_revision = ?scan_revision,
                "OpenAI catalog 401 refresh wake-up suppressed by credential state or backoff"
            );
            return;
        }
        match self
            .repository
            .store()
            .expire_access_token(&account, observed_at)
            .await
        {
            Ok(true) => {
                tracing::info!(
                    account_id = %account.id(),
                    credential_revision = account.revision().get(),
                    trigger_source = source.as_str(),
                    scan_revision = ?scan_revision,
                    "OpenAI catalog returned 401; expired access token for refresh wake-up"
                );
                self.spawn_refresh_wakeup(refresh, account.id().clone(), scan_revision);
            }
            Ok(false) => match self.repository.store().get_account(account.id()).await {
                Ok(Some(latest)) => {
                    let check_at = SystemTime::now().max(observed_at);
                    if latest.provider().as_str() == "openai"
                        && matches!(
                            latest.authentication_kind(),
                            crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH
                                | crate::credential::SIWC
                        )
                        && latest.has_refresh_token()
                        && latest.revision() == scope.revision
                        && matches!(
                            latest.credential_state(),
                            CredentialState::Ready | CredentialState::Unknown
                        )
                        && latest
                            .access_token_expires_at()
                            .is_some_and(|expires_at| expires_at <= check_at)
                        && !latest
                            .next_refresh_at()
                            .is_some_and(|retry_at| retry_at > check_at)
                    {
                        tracing::info!(
                            account_id = %latest.id(),
                            credential_revision = latest.revision().get(),
                            trigger_source = source.as_str(),
                            scan_revision = ?scan_revision,
                            "OpenAI catalog returned 401; access token already expired, waking immediate refresh"
                        );
                        self.spawn_refresh_wakeup(refresh, latest.id().clone(), scan_revision);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        account_id = %scope.account_id,
                        %error,
                        "OpenAI catalog 401 failed to reload account after idempotent access token expiry"
                    );
                }
            },
            Err(error) => {
                tracing::warn!(
                    account_id = %scope.account_id,
                    %error,
                    "OpenAI catalog 401 failed to expire access token before refresh wake-up"
                );
            }
        }
    }

    /// 每轮发现冻结一次全局画像，使目录的版本参数与请求头使用同一身份
    async fn discovery_client(&self) -> Result<CodexBackendClient, CodexCredentialCatalogError> {
        self.account_discovery_client(None).await
    }

    /// 为新建 OpenAI OAuth 账号快照当前全局客户端画像；passthrough/无效配置返回 None，不阻断建号
    pub(crate) async fn snapshot_new_account_client_profile(
        &self,
    ) -> Option<gateway_core::account::OpaqueProviderData> {
        let provider = gateway_core::routing::ProviderKind::new("openai").ok()?;
        let configured = match self.runtime_policy.load_request_profile(&provider).await {
            Ok(Some(doc)) => doc,
            Ok(None) => crate::profile::selection::ClientProfileSelection::default()
                .document()
                .ok()?,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "OpenAI new account client profile snapshot skipped; global policy unavailable"
                );
                return None;
            }
        };
        if let Err(error) = self
            .profile
            .resolve_account_pinned_profile(&configured, None)
        {
            tracing::info!(
                %error,
                "OpenAI new account client profile not auto-pinned (global profile is passthrough or incompatible)"
            );
            return None;
        }
        Some(configured)
    }

    pub(super) async fn account_discovery_client(
        &self,
        account_profile: Option<&gateway_core::account::OpaqueProviderData>,
    ) -> Result<CodexBackendClient, CodexCredentialCatalogError> {
        let profile = self
            .profile
            .resolve_account_request_profile(self.runtime_policy.as_ref(), account_profile)
            .await
            .map_err(|error| {
                if account_profile.is_some() {
                    CodexCredentialCatalogError::AccountProfile(error)
                } else {
                    CodexCredentialCatalogError::Profile(error)
                }
            })?;
        let client = CodexBackendClient::new(
            self.http.clone(),
            self.base_url.clone(),
            self.profile.clone(),
        );
        Ok(client.with_request_profile(profile))
    }

    #[must_use]
    pub fn catalog_generation(&self) -> ProviderCatalogGeneration {
        let cache = self
            .cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ProviderCatalogGeneration::new(cache.generation)
    }

    pub fn cached(
        &self,
    ) -> Result<Option<Arc<CodexCredentialCatalogSnapshot>>, CodexCredentialCatalogError> {
        Ok(self
            .cache
            .read()
            .map_err(|_| CodexCredentialCatalogError::Cache)?
            .snapshot
            .as_ref()
            .cloned())
    }

    /// 读取账号当前凭据对应的模型目录；不触发网络
    pub fn cached_account_models(
        &self,
        account: &ProviderAccount,
    ) -> Result<Option<Vec<String>>, CodexCredentialCatalogError> {
        let Some(snapshot) = self.cached()? else {
            return Ok(None);
        };
        Ok(snapshot.account_models(account).map(<[String]>::to_vec))
    }

    /// 大池中相同正文只传递一个摘要；存储只跳过有当前账号证据的来源
    pub(super) fn omissions(
        &self,
        model: &str,
        ids: &[ProviderAccountId],
        exempt: impl Fn(&ProviderAccountId) -> bool,
    ) -> Option<gateway_core::account::AccountCatalogOmissions> {
        if ids.len() < MIN_CATALOG_PUSHDOWN {
            return None;
        }
        let snapshot = self.cached().ok()??;
        let documents = snapshot
            .sources
            .iter()
            .filter(|(c, _)| !c.ids.iter().any(|id| id == model))
            .map(|(c, _)| c.digest)
            .collect::<Vec<_>>();
        if documents.is_empty() {
            return None;
        }
        Some(gateway_core::account::AccountCatalogOmissions {
            documents,
            exceptions: ids.iter().filter(|id| exempt(id)).cloned().collect(),
            as_of: SystemTime::now(),
        })
    }

    /// 优先读取账号目录缓存；缺失时只查询该账号
    pub async fn cached_or_refresh_account_catalog(
        &self,
        account: &ProviderAccount,
    ) -> Result<CodexAccountCatalog, CodexCredentialCatalogError> {
        if let Some(catalog) = self.read_account_catalog(account).await? {
            return Ok(catalog);
        }
        self.query_account_catalog(account.id(), CatalogFetchMode::Discovery)
            .await
    }

    /// 实时刷新指定账号的模型集合，包括管理员显式查询的停用账号
    pub async fn refresh_account_catalog(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<CodexAccountCatalog, CodexCredentialCatalogError> {
        self.query_account_catalog(account_id, CatalogFetchMode::Recovery)
            .await
    }

    async fn query_account_catalog(
        &self,
        account_id: &ProviderAccountId,
        mode: CatalogFetchMode,
    ) -> Result<CodexAccountCatalog, CodexCredentialCatalogError> {
        let account = self
            .repository
            .store()
            .get_account(account_id)
            .await
            .map_err(CredentialRepositoryError::from)?
            .filter(|account| account.provider().as_str() == "openai")
            .ok_or(CodexCredentialCatalogError::NoEligibleCredential)?;
        // 手动刷新直接读取账号，也须等当前 Cookie 版本发布后再写同一作用域
        self.snapshot_after_cookies(std::slice::from_ref(&account))
            .await?;
        let scope = CodexCatalogScope::for_account(&account);
        let client = self
            .account_discovery_client(account.client_profile())
            .await?;
        let revision = self.state_revision()?;
        let (catalog, write, entry) = self
            .fetch_observation(
                &client,
                &account,
                &scope,
                CatalogRefreshHints::default(),
                mode,
                None,
            )
            .await?;
        if eligible_catalog_account(&account, SystemTime::now())
            && let Err(error) = self.merge_observations(revision, vec![(write, entry)])
        {
            if !matches!(error, CodexCredentialCatalogError::ConcurrentUpdate) {
                return Err(error);
            }
            self.schedule_refresh();
        }
        Ok(catalog)
    }

    async fn fetch_observation<'a>(
        &'a self,
        client: &CodexBackendClient,
        account: &ProviderAccount,
        scope: &CodexCatalogScope,
        mut trigger: CatalogRefreshHints,
        mode: CatalogFetchMode,
        scan_revision: Option<u64>,
    ) -> Result<(CodexAccountCatalog, CatalogWrite<'a>, AccountEntry), CodexCredentialCatalogError>
    {
        let observed_at = SystemTime::now();
        let mut fetched = match self.fetch_account_models(client, account, mode).await {
            Ok(fetched) => fetched,
            Err(error) => {
                if matches!(
                    error,
                    CodexCredentialCatalogError::Upstream {
                        status: Some(401),
                        ..
                    }
                ) {
                    self.handle_unauthorized(scope, observed_at, scan_revision)
                        .await;
                }
                return Err(error);
            }
        };
        // 仅整份目录的提示可在上游省略 ETag 时作为目录版本
        let etag = fetched.etag.take().or_else(|| trigger.catalog.take());
        let observed = AccountCatalogObservation {
            account_id: account.id().clone(),
            revision: account.revision(),
            plan: account.plan_type().map(str::to_owned),
            observed_at,
            etag,
        };
        let write = CatalogWrite::begin(self, scope)?;
        if !self
            .repository
            .store()
            .save_account_catalog(&observed, &fetched.document)
            .await?
        {
            return Err(CodexCredentialCatalogError::ConcurrentUpdate);
        }
        let content = Arc::new(CatalogContent::new(fetched));
        // Redis 仅为管理端短期缓存，失败不能撤销已持久化的目录
        let catalog =
            CodexAccountCatalog::from_content(scope.cache_scope()?, observed_at.into(), &content);
        if let Err(error) = self.replace_account_catalog(&catalog).await {
            tracing::warn!(%error,"OpenAI account catalog cache write failed");
        }
        Ok((
            catalog,
            write,
            AccountEntry {
                observed_at,
                content,
                trigger,
                etag: observed.etag,
                etag_confirmed_at: Default::default(),
            },
        ))
    }
    /// 读取目标账号的原生目录条目；供管理端按账号导出目录文件使用
    ///
    /// 按账号直接请求上游，避免其他账号的同名模型替换目标账号的原生对象；
    /// 停用账号也不在常规快照候选中，仍允许管理员显式导出
    /// 返回顺序沿用上游目录顺序，条目内容保持上游原样，不做别名改写或字段裁剪
    pub async fn account_catalog_documents(
        &self,
        account: &ProviderAccount,
    ) -> Result<(Vec<CodexCatalogModel>, SystemTime), CodexCredentialCatalogError> {
        let client = self
            .account_discovery_client(account.client_profile())
            .await?;
        let fetched = self
            .fetch_account_models(&client, account, CatalogFetchMode::Discovery)
            .await?;
        if fetched.models.is_empty() {
            return Err(CodexCredentialCatalogError::NoEligibleCredential);
        }
        Ok((fetched.models, SystemTime::now()))
    }

    /// 读取当前账号的目录缓存，不触发上游请求
    pub async fn read_account_catalog(
        &self,
        account: &ProviderAccount,
    ) -> Result<Option<CodexAccountCatalog>, CodexCredentialCatalogError> {
        let scope = CodexCatalogScope::for_account(account);
        let key = scope.cache_scope()?;
        if let Some(snapshot) = self
            .snapshot_after_cookies(std::slice::from_ref(account))
            .await?
            && let Some(entry) = snapshot.entries.get(&scope)
        {
            return Ok(Some(CodexAccountCatalog::from_content(
                key,
                entry.observed_at.into(),
                &entry.content,
            )));
        }
        self.read_cached_catalog(&key).await
    }

    async fn replace_account_catalog(
        &self,
        catalog: &CodexAccountCatalog,
    ) -> Result<(), CodexCredentialCatalogError> {
        let key = self.account_catalog_key(catalog.scope())?;
        let document = encode_account_catalog(catalog);
        self.account_catalog_cache
            .replace(&key, &document, ACCOUNT_CATALOG_CACHE_TTL)
            .await
            .map_err(|_| CodexCredentialCatalogError::Cache)
    }

    async fn read_cached_catalog(
        &self,
        scope: &ProviderCatalogScope,
    ) -> Result<Option<CodexAccountCatalog>, CodexCredentialCatalogError> {
        let key = self.account_catalog_key(scope)?;
        self.account_catalog_cache
            .read(&key)
            .await
            .map_err(|_| CodexCredentialCatalogError::Cache)?
            .map(|document| decode_account_catalog(scope, document))
            .transpose()
    }

    fn account_catalog_key(
        &self,
        scope: &ProviderCatalogScope,
    ) -> Result<ProviderCatalogCacheKey, CodexCredentialCatalogError> {
        let provider_kind =
            ProviderKind::new("openai").map_err(|_| CodexCredentialCatalogError::Cache)?;
        Ok(ProviderCatalogCacheKey::new(provider_kind, scope.clone()))
    }

    async fn fetch_account_models(
        &self,
        client: &CodexBackendClient,
        account: &ProviderAccount,
        mode: CatalogFetchMode,
    ) -> Result<CodexModelCatalogSnapshot, CodexCredentialCatalogError> {
        let deadline = tokio::time::Instant::now() + MODEL_CATALOG_TIMEOUT;
        let credential =
            tokio::time::timeout_at(deadline, self.repository.load_runtime_credential(account))
                .await
                .map_err(|error| {
                    CredentialRepositoryError::Store(StoreError::caused_by(
                        StoreErrorKind::Unavailable,
                        error,
                    ))
                })??;
        let request_id = format!("catalog_{}", Uuid::now_v7().simple());
        let authorization = credential
            .authentication
            .authorization_header()
            .map_err(CredentialRepositoryError::from)?;
        let mut client = credential
            .authentication
            .model_client_for_account(client, account)
            .map_err(|error| CodexCredentialCatalogError::Upstream {
                detail: error.to_string(),
                status: None,
            })?;
        if let super::CodexRuntimeAuthentication::ApiKey(auth) = &credential.authentication
            && auth.configuration.protocol == super::ApiKeyProtocol::Messages
        {
            client = client.with_messages_api_base_url(&auth.configuration.base_url);
        }
        let target_url = crate::transport::endpoint_url(&self.base_url, "codex/models");
        let parsed_target = url::Url::parse(&target_url).ok();
        let persistent_cookie =
            crate::credential::replay_cookie_header(&credential.cookies, &target_url);
        let cookie_header = match parsed_target.as_ref() {
            Some(url) => match self.infra_cookies.merge_cookie_header(
                persistent_cookie.clone(),
                account,
                url,
            ) {
                Ok(merged) => merged,
                Err(error) => {
                    tracing::warn!(
                        account_id = %account.id(),
                        ?error,
                        "OpenAI catalog infra cookie merge rejected"
                    );
                    persistent_cookie
                }
            },
            None => persistent_cookie,
        };
        let installation_id =
            (!credential.installation_id.is_empty()).then_some(credential.installation_id.as_str());
        let mut context = CodexRequestContext::auxiliary(
            authorization.expose_secret(),
            account.upstream_account_id(),
            &request_id,
            installation_id,
        );
        context.cookie_header = cookie_header.as_ref().map(ExposeSecret::expose_secret);
        let fetch = client.fetch_models_with_context_and_cookies(context, None);
        let fetched =
            match mode {
                CatalogFetchMode::Discovery => tokio::time::timeout_at(deadline, fetch)
                    .await
                    .map_err(|_| CodexCredentialCatalogError::Upstream {
                        detail: "model catalog timed out".to_owned(),
                        status: None,
                    })?,
                CatalogFetchMode::Recovery => fetch.await,
            };
        match fetched {
            Ok((snapshot, set_cookie_headers)) => {
                if account.authentication_kind()
                    == crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH
                    && !set_cookie_headers.is_empty()
                    && let Some(origin) = parsed_target.as_ref()
                {
                    self.infra_cookies
                        .capture(account, origin, &set_cookie_headers);
                }
                Ok(snapshot)
            }
            Err(error) => {
                if let crate::transport::CodexClientError::Upstream { status, .. } = &error
                    && status.as_u16() == 401
                {
                    tracing::info!(
                        account_id = %account.id(),
                        credential_revision = account.revision().get(),
                        upstream_status = 401_u16,
                        upstream_code = ?upstream_error_code(&error),
                        "OpenAI catalog models request returned 401"
                    );
                }
                if account.authentication_kind()
                    == crate::credential::CODEX_AUTHENTICATION_KIND_OAUTH
                    && let crate::transport::CodexClientError::Upstream {
                        status,
                        set_cookie_headers,
                        diagnostics,
                        ..
                    } = &error
                    && !matches!(status.as_u16(), 401 | 403 | 404)
                    && !set_cookie_headers.is_empty()
                    && let Some(origin) = diagnostics
                        .response_origin
                        .as_ref()
                        .or(parsed_target.as_ref())
                {
                    self.infra_cookies
                        .capture(account, origin, set_cookie_headers);
                }
                Err(CodexCredentialCatalogError::Upstream {
                    status: match &error {
                        crate::transport::CodexClientError::Upstream { status, .. } => {
                            Some(status.as_u16())
                        }
                        _ => None,
                    },
                    detail: error.to_string(),
                })
            }
        }
    }
}

fn upstream_error_code(error: &crate::transport::CodexClientError) -> Option<String> {
    let crate::transport::CodexClientError::Upstream { body, .. } = error else {
        return None;
    };
    let value = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let code = value
        .pointer("/error/code")
        .or_else(|| value.pointer("/detail/code"))
        .or_else(|| value.pointer("/code"))
        .and_then(serde_json::Value::as_str)?
        .trim();
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(code.to_owned())
}

fn model_ids(models: &[CodexCatalogModel]) -> Vec<String> {
    models
        .iter()
        .map(|model| model.request_model().as_str().to_owned())
        .collect()
}

fn encode_account_catalog(catalog: &CodexAccountCatalog) -> OpaqueProviderData {
    let mut document = serde_json::Map::new();
    document.insert("version".to_owned(), serde_json::Value::from(1));
    document.insert(
        "scope".to_owned(),
        serde_json::Value::String(catalog.scope().as_str().to_owned()),
    );
    document.insert(
        "observedAt".to_owned(),
        serde_json::Value::String(catalog.observed_at().to_rfc3339()),
    );
    document.insert(
        "models".to_owned(),
        serde_json::Value::Array(
            catalog
                .models()
                .iter()
                .cloned()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    if !catalog.daybreak.is_empty() {
        document.insert("daybreak".to_owned(), serde_json::json!(catalog.daybreak));
    }
    OpaqueProviderData::new(document)
}

fn decode_account_catalog(
    scope: &ProviderCatalogScope,
    document: OpaqueProviderData,
) -> Result<CodexAccountCatalog, CodexCredentialCatalogError> {
    let mut fields = document.into_inner();
    if fields.remove("version").and_then(|value| value.as_u64()) != Some(1) {
        return Err(CodexCredentialCatalogError::Cache);
    }
    if fields
        .remove("scope")
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .as_deref()
        != Some(scope.as_str())
    {
        return Err(CodexCredentialCatalogError::Cache);
    }
    let observed_at = fields
        .remove("observedAt")
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .and_then(|value| DateTime::parse_from_rfc3339(&value).ok())
        .map(|value| value.with_timezone(&Utc))
        .ok_or(CodexCredentialCatalogError::Cache)?;
    let values = fields
        .remove("models")
        .and_then(|value| value.as_array().cloned())
        .filter(|models| !models.is_empty() && models.len() <= MAX_ACCOUNT_CATALOG_MODELS)
        .ok_or(CodexCredentialCatalogError::Cache)?;
    // 旧缓存只记录模型 ID，缺少档位时不推断任何资格
    let daybreak: AccountDaybreakModels = fields
        .remove("daybreak")
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| CodexCredentialCatalogError::Cache)?
        .unwrap_or_default();
    if !fields.is_empty() {
        return Err(CodexCredentialCatalogError::Cache);
    }
    let mut seen = BTreeSet::new();
    let mut models = Vec::with_capacity(values.len());
    for value in values {
        let value = value
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or(CodexCredentialCatalogError::Cache)?;
        let model = UpstreamModelId::new(value).map_err(|_| CodexCredentialCatalogError::Cache)?;
        if !seen.insert(model.as_str().to_owned()) {
            return Err(CodexCredentialCatalogError::Cache);
        }
        models.push(model.as_str().to_owned());
    }
    if daybreak.values().any(|ids| !ids.is_subset(&seen)) {
        return Err(CodexCredentialCatalogError::Cache);
    }
    Ok(CodexAccountCatalog {
        scope: scope.clone(),
        observed_at,
        models,
        daybreak,
    })
}

fn validate_response_etag(etag: &str) -> Result<(), CodexCredentialCatalogError> {
    if etag.is_empty() || etag.len() > MAX_RESPONSE_ETAG_BYTES || etag.chars().any(char::is_control)
    {
        return Err(CodexCredentialCatalogError::InvalidEtag);
    }
    Ok(())
}

fn eligible_catalog_account(account: &ProviderAccount, now: SystemTime) -> bool {
    account.enabled()
        && account
            .access_token_expires_at()
            .is_none_or(|expires_at| expires_at > now)
        && matches!(
            account.credential_state(),
            CredentialState::Unknown | CredentialState::Ready
        )
}
