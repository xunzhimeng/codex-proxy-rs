//! 账号目录的批量恢复、变更通知和限速刷新

use super::*;

// 账号清单在锁外读取；清理时保留扫描之后才完成的同账号版本交接
fn keep_scanned_scope<T>(
    scope: &CodexCatalogScope,
    scanned: &BTreeMap<CodexCatalogScope, T>,
) -> bool {
    scanned.contains_key(scope)
        || scanned.range(..scope).next_back().is_some_and(|(old, _)| {
            old.account_id == scope.account_id && old.revision < scope.revision
        })
}

fn has_newer_entry(scope: &CodexCatalogScope, entries: &Entries) -> bool {
    use std::ops::Bound::{Excluded, Unbounded};
    entries
        .range((Excluded(scope), Unbounded))
        .map(|(key, _)| key)
        .take_while(|key| key.account_id == scope.account_id)
        .any(|key| key.revision > scope.revision)
}

impl CodexCredentialCatalogService {
    /// 启动只恢复已成功落库、仍匹配账号身份的目录
    pub async fn restore(&self) -> Result<(), CodexCredentialCatalogError> {
        let revision = self.state_revision()?;
        let provider =
            ProviderKind::new("openai").map_err(|_| CodexCredentialCatalogError::Cache)?;
        let groups = self
            .repository
            .store()
            .load_account_catalogs(&provider)
            .await?;
        let mut entries = Entries::new();
        for group in groups {
            let decoded =
                match crate::transport::CodexModelCatalogSnapshot::restore(&group.document) {
                    Ok(decoded) => decoded,
                    Err(error) => {
                        tracing::warn!(%error,"OpenAI stored model catalog is invalid");
                        continue;
                    }
                };
            let content = Arc::new(CatalogContent::new(decoded));
            for a in group.accounts {
                let scope = CodexCatalogScope {
                    account_id: a.account_id,
                    revision: a.revision,
                    plan: a
                        .plan
                        .map(|p| p.trim().to_ascii_lowercase())
                        .filter(|p| !p.is_empty()),
                };
                entries.insert(
                    scope,
                    Arc::new(AccountEntry {
                        observed_at: a.observed_at,
                        content: content.clone(),
                        etag: a.etag,
                        trigger: CatalogRefreshHints::default(),
                        etag_confirmed_at: Default::default(),
                    }),
                );
            }
        }
        let _writer = self
            .publication
            .lock()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        self.publish(revision, entries)?;
        self.cache
            .write()
            .map_err(|_| CodexCredentialCatalogError::Cache)?
            .restored = true;
        Ok(())
    }

    pub(super) fn state_revision(&self) -> Result<u64, CodexCredentialCatalogError> {
        self.cache
            .read()
            .map(|c| c.revision)
            .map_err(|_| CodexCredentialCatalogError::Cache)
    }

    pub async fn invalidate_accounts(
        &self,
        accounts: &[ProviderAccountId],
    ) -> Result<(), CodexCredentialCatalogError> {
        self.invalidate_accounts_inner(accounts, None).await
    }

    pub(in crate::credential) async fn invalidate_accounts_for_scan(
        &self,
        accounts: &[ProviderAccountId],
        scan_revision: u64,
    ) -> Result<(), CodexCredentialCatalogError> {
        self.invalidate_accounts_inner(accounts, Some(scan_revision))
            .await
    }

    async fn invalidate_accounts_inner(
        &self,
        accounts: &[ProviderAccountId],
        origin_scan_revision: Option<u64>,
    ) -> Result<(), CodexCredentialCatalogError> {
        let ids = accounts.iter().collect::<BTreeSet<_>>();
        let current = self
            .repository
            .list_for_accounts(accounts)
            .await
            .inspect_err(|_| self.schedule_refresh())?;
        self.snapshot_after_cookies(&current).await?;
        let now = SystemTime::now();
        let active_by_id: BTreeMap<_, _> = current
            .iter()
            .filter(|a| eligible_catalog_account(a, now))
            .map(|a| (a.id(), a))
            .collect();
        // 账号被删除/禁用/失效或更换代理出口时立即清理内存基础设施 Cookie 桶
        for account_id in accounts {
            match active_by_id.get(account_id) {
                Some(account) => {
                    let egress = account
                        .outbound_proxy()
                        .and_then(crate::credential::proxy_cookie_egress_key);
                    self.infra_cookies.retain_egress(account_id, egress);
                }
                None => self.infra_cookies.clear_account(account_id),
            }
        }
        let current = active_by_id
            .into_values()
            .map(|a| (CodexCatalogScope::for_account(a), ()))
            .collect::<BTreeMap<_, _>>();
        let _writer = self
            .publication
            .lock()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        let revision = {
            let mut cache = self
                .cache
                .write()
                .map_err(|_| CodexCredentialCatalogError::Cache)?;
            let previous_revision = cache.revision;
            let next_revision = previous_revision.wrapping_add(1);
            cache.revision = next_revision;
            // 若该失效由当前进行中的 refresh_catalogs() 自身 401 唤醒，
            // 且此前未夹杂任何外部失效，则推进本轮连续版本记录并标记已失效账号
            if let Some(scan_rev) = origin_scan_revision
                && let Some(active) = cache.active_scan_invalidations.as_mut()
                && active.base_revision == scan_rev
                && active.latest_revision == previous_revision
            {
                active.latest_revision = next_revision;
                active.accounts.extend(accounts.iter().cloned());
            }
            cache.refreshes.retain(|scope, _| {
                !ids.contains(&scope.account_id) || keep_scanned_scope(scope, &current)
            });
            next_revision
        };
        if let Some(snapshot) = self.cached()? {
            let keep = |scope: &CodexCatalogScope| {
                !ids.contains(&scope.account_id) || keep_scanned_scope(scope, &current)
            };
            if snapshot.entries.keys().any(|s| !keep(s)) {
                let mut entries = snapshot.entries.clone();
                entries.retain(|s, _| keep(s));
                self.publish(revision, entries)?;
            }
        }
        self.schedule_refresh();
        Ok(())
    }

    pub fn observe_response_etag(
        &self,
        account: &ProviderAccount,
        etag: &str,
    ) -> Result<bool, CodexCredentialCatalogError> {
        validate_response_etag(etag)?;
        let scope = CodexCatalogScope::for_account(account);
        let mut state = self
            .cache
            .write()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        let pending = state.refreshes.get(&scope).map(|work| &work.hints);
        if pending.and_then(|hints| hints.catalog.as_deref()) == Some(etag) {
            return Ok(false);
        }
        if let Some(entry) = state.snapshot.as_ref().and_then(|s| s.entries.get(&scope))
            && entry.recognizes_etag(etag)
        {
            // 已收到变更时，迟到的旧标记不能覆盖待刷新版本
            if pending.is_none_or(CatalogRefreshHints::is_empty)
                && entry.etag.as_deref() == Some(etag)
            {
                *entry
                    .etag_confirmed_at
                    .lock()
                    .map_err(|_| CodexCredentialCatalogError::Cache)? =
                    Some(tokio::time::Instant::now());
                if state.refreshes.remove(&scope).is_some() {
                    self.retry_changed.notify_one();
                }
            }
            return Ok(false);
        }
        let work = state.refreshes.entry(scope).or_default();
        work.hints.catalog = Some(etag.to_owned());
        if work.retry.is_none() {
            self.schedule_refresh();
        }
        Ok(true)
    }

    /// 单模型版本只核对实际请求的账号和模型，匹配时不续期整份目录
    pub(crate) fn observe_model_etag(
        &self,
        account: &ProviderAccount,
        model: &UpstreamModelId,
        etag: &str,
    ) -> Result<bool, CodexCredentialCatalogError> {
        validate_response_etag(etag)?;
        let scope = CodexCatalogScope::for_account(account);
        let mut state = self
            .cache
            .write()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        let Some(entry) = state.snapshot.as_ref().and_then(|s| s.entries.get(&scope)) else {
            return Ok(false);
        };
        if !entry.needs_model_refresh(model, etag) {
            return Ok(false);
        }
        let work = state.refreshes.entry(scope).or_default();
        if work.hints.models.get(model).is_some_and(|tag| tag == etag) {
            return Ok(false);
        }
        work.hints.models.insert(model.clone(), etag.to_owned());
        if work.retry.is_none() {
            self.schedule_refresh();
        }
        Ok(true)
    }

    pub(crate) fn schedule_refresh(&self) {
        self.refresh_notification.notify_one();
    }

    pub async fn wait_for_refresh(&self) {
        loop {
            // 周期任务可能正在批量登记失败，等本轮结束再读取最早期限
            let deadline = {
                let _scan = self.refresh_lock.lock().await;
                self.cache
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refreshes
                    .values()
                    .filter_map(|work| work.retry.as_ref().map(|retry| retry.at))
                    .min()
            };
            let timer = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.refresh_notification.notified() => return,
                () = timer => return,
                () = self.retry_changed.notified() => {},
            }
        }
    }

    /// 只合并成功的账号；手动刷新和后台任务同时完成时，保留较新的观测
    pub(super) fn merge_observations(
        &self,
        revision: u64,
        batch: Vec<(CatalogWrite<'_>, AccountEntry)>,
    ) -> Result<(), CodexCredentialCatalogError> {
        let _writer = self
            .publication
            .lock()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        let (publish_revision, skip_accounts) = {
            let cache = self
                .cache
                .read()
                .map_err(|_| CodexCredentialCatalogError::Cache)?;
            let Some((publish_revision, skip)) = cache.effective_scan_revision(revision) else {
                return Err(CodexCredentialCatalogError::ConcurrentUpdate);
            };
            (publish_revision, skip.cloned())
        };
        let mut entries = self
            .cached()?
            .map(|snapshot| snapshot.entries.clone())
            .unwrap_or_default();
        let mut merged_any = false;
        for (write, entry) in batch {
            let scope = write.publication_scope()?;
            if skip_accounts
                .as_ref()
                .is_some_and(|ids| ids.contains(&scope.account_id))
            {
                continue;
            }
            if has_newer_entry(&scope, &entries) {
                continue;
            }
            if entries
                .get(&scope)
                .is_none_or(|old| old.observed_at < entry.observed_at)
            {
                entries.insert(scope, Arc::new(entry));
                merged_any = true;
            }
        }
        if !merged_any && skip_accounts.is_some() {
            return Ok(());
        }
        self.publish(publish_revision, entries)
    }

    fn publish(&self, revision: u64, entries: Entries) -> Result<(), CodexCredentialCatalogError> {
        let next =
            (!entries.is_empty()).then(|| Arc::new(CodexCredentialCatalogSnapshot::new(entries)));
        let old = self.cached()?;
        let changed = match (&old, &next) {
            (Some(a), Some(b)) => {
                a.entries.len() != b.entries.len()
                    || a.entries.iter().zip(&b.entries).any(|((sa, a), (sb, b))| {
                        sa != sb
                            || (!Arc::ptr_eq(&a.content, &b.content)
                                && a.content.digest != b.content.digest)
                    })
            }
            _ => old.is_some() != next.is_some(),
        };
        let mut cache = self
            .cache
            .write()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        if cache.revision != revision {
            return Err(CodexCredentialCatalogError::ConcurrentUpdate);
        }
        if let Some(snapshot) = &next {
            cache.refreshes.retain(|scope, work| {
                let Some(entry) = snapshot.entries.get(scope) else {
                    return true;
                };
                if old
                    .as_ref()
                    .and_then(|s| s.entries.get(scope))
                    .is_some_and(|previous| previous.observed_at >= entry.observed_at)
                {
                    return true;
                }
                // 只有该账号更新的观测能解除退避，期间到达的新 ETag 仍需对账
                if work
                    .hints
                    .catalog
                    .as_deref()
                    .is_some_and(|tag| entry.recognizes_etag(tag))
                {
                    work.hints.catalog = None;
                }
                work.hints
                    .models
                    .retain(|model, tag| entry.needs_model_refresh(model, tag));
                let pending = !work.hints.is_empty();
                if work.retry.take().is_some() {
                    self.retry_changed.notify_one();
                }
                if pending {
                    self.schedule_refresh();
                }
                pending
            });
        }
        cache.snapshot = next;
        if changed {
            cache.generation = cache.generation.wrapping_add(1);
        }
        Ok(())
    }

    /// 对到期账号限速探测，逐批发布成功结果并按账号安排重试
    pub async fn refresh_catalogs(&self) -> Result<(), CodexCredentialCatalogError> {
        let _writer = self.refresh_lock.lock().await;
        // 启动时数据库暂不可用，应先重试恢复，不能把整池误判为没有历史
        if !self
            .cache
            .read()
            .map_err(|_| CodexCredentialCatalogError::Cache)?
            .restored
        {
            self.restore().await?;
        }
        let revision = self.state_revision()?;
        let now = SystemTime::now();
        let accounts = self.repository.list_for_provider(false).await?;
        let previous = self.snapshot_after_cookies(&accounts).await?;
        let current: BTreeMap<_, _> = accounts
            .into_iter()
            .filter(|a| eligible_catalog_account(a, now))
            .map(|a| (CodexCatalogScope::for_account(&a), a))
            .collect();
        let mut entries = previous
            .as_ref()
            .map(|s| s.entries.clone())
            .unwrap_or_default();
        entries.retain(|scope, _| keep_scanned_scope(scope, &current));
        if previous
            .as_ref()
            .is_some_and(|s| s.entries.len() != entries.len())
        {
            let _writer = self
                .publication
                .lock()
                .map_err(|_| CodexCredentialCatalogError::Cache)?;
            let mut latest = self
                .cached()?
                .map(|s| s.entries.clone())
                .unwrap_or_default();
            latest.retain(|scope, _| keep_scanned_scope(scope, &current));
            self.publish(revision, latest)?;
        }
        let mut contents: BTreeMap<_, _> = entries
            .values()
            .map(|e| (e.content.digest, e.content.clone()))
            .collect();
        let due = {
            let mut cache = self
                .cache
                .write()
                .map_err(|_| CodexCredentialCatalogError::Cache)?;
            if cache.revision != revision {
                return Err(CodexCredentialCatalogError::ConcurrentUpdate);
            }
            cache
                .refreshes
                .retain(|scope, _| keep_scanned_scope(scope, &current));
            let instant = tokio::time::Instant::now();
            current
                .into_iter()
                .filter_map(|(scope, account)| {
                    if has_newer_entry(&scope, &entries) {
                        return None;
                    }
                    let work = cache.refreshes.get(&scope);
                    let mode = match work {
                        Some(AccountCatalogRefresh {
                            retry: Some(retry), ..
                        }) => (retry.at <= instant).then_some(CatalogFetchMode::Recovery)?,
                        None if entries.get(&scope).is_some_and(|entry| entry.is_fresh(now)) => {
                            return None;
                        }
                        _ => CatalogFetchMode::Discovery,
                    };
                    let hints = work.map(|work| work.hints.clone()).unwrap_or_default();
                    Some((scope, account, hints, mode))
                })
                .collect::<Vec<_>>()
        };
        if due.is_empty() {
            return Ok(());
        }
        let client = self.discovery_client().await?;
        struct ScanGuard<'a> {
            cache: &'a RwLock<CatalogCacheState>,
        }
        impl Drop for ScanGuard<'_> {
            fn drop(&mut self) {
                self.cache
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active_scan_invalidations = None;
            }
        }
        let _scan_guard = {
            let mut cache = self
                .cache
                .write()
                .map_err(|_| CodexCredentialCatalogError::Cache)?;
            if cache.revision != revision {
                return Err(CodexCredentialCatalogError::ConcurrentUpdate);
            }
            cache.active_scan_invalidations = Some(ActiveScanInvalidations {
                base_revision: revision,
                latest_revision: revision,
                accounts: BTreeSet::new(),
            });
            ScanGuard { cache: &self.cache }
        };
        // 按出站代理出口分桶：同一出口严格串行并保持 egress_spacing 间隔，
        // 不同出口并发受 REFRESH_CONCURRENCY 限制且起始时间受 REFRESH_SPACING 节流
        let mut lanes: BTreeMap<Option<(String, u16)>, Vec<_>> = BTreeMap::new();
        for item in due {
            let egress = item
                .1
                .outbound_proxy()
                .and_then(crate::credential::proxy_egress_key);
            lanes.entry(egress).or_default().push(item);
        }
        let mut pace = tokio::time::interval(self.refresh_spacing.max(Duration::from_millis(1)));
        pace.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let pace = Arc::new(tokio::sync::Mutex::new(pace));
        let egress_spacing = self.egress_spacing;
        let fetches = stream::iter(lanes.into_values())
            .map(|lane| {
                let client = &client;
                let pace = Arc::clone(&pace);
                stream::unfold((lane.into_iter(), false), move |(mut items, wait)| {
                    let pace = Arc::clone(&pace);
                    async move {
                        let (scope, account, hints, mode) = items.next()?;
                        if wait && !egress_spacing.is_zero() {
                            tokio::time::sleep(egress_spacing).await;
                        }
                        {
                            let mut clock = pace.lock().await;
                            clock.tick().await;
                        }
                        let result = if let Some(account_profile) = account.client_profile() {
                            match self.account_discovery_client(Some(account_profile)).await {
                                Ok(account_client) => {
                                    self.fetch_observation(
                                        &account_client,
                                        &account,
                                        &scope,
                                        hints,
                                        mode,
                                        Some(revision),
                                    )
                                    .await
                                }
                                Err(error) => Err(error),
                            }
                        } else {
                            self.fetch_observation(
                                client,
                                &account,
                                &scope,
                                hints,
                                mode,
                                Some(revision),
                            )
                            .await
                        };
                        Some(((scope, result), (items, true)))
                    }
                })
                .boxed()
            })
            .flatten_unordered(Some(REFRESH_CONCURRENCY));
        tokio::pin!(fetches);
        let mut batch = Vec::with_capacity(PUBLICATION_BATCH);
        let mut completed = 0_usize;
        let mut saw_revision_conflict = false;
        let mut cycle_error = None;
        while let Some((scope, result)) = fetches.next().await {
            match result {
                Ok((_, write, mut entry)) => {
                    entry.content = contents
                        .entry(entry.content.digest)
                        .or_insert_with(|| entry.content.clone())
                        .clone();
                    batch.push((write, entry));
                    completed += 1;
                    if completed == 1 || completed.is_multiple_of(PUBLICATION_BATCH) {
                        self.merge_observations(revision, std::mem::take(&mut batch))?;
                    }
                }
                Err(error)
                    if matches!(
                        error,
                        CodexCredentialCatalogError::Credential(
                            CredentialRepositoryError::RevisionConflict(_)
                        )
                    ) =>
                {
                    // 凭据在扫描期间被并发更新时跳过本轮并安排重扫，避免单账号冲突中止整轮刷新
                    // 同步登记退避，防止仅 quota_observed_at 推进导致紧循环唤醒
                    self.defer_account(revision, &scope, &entries, &error)?;
                    saw_revision_conflict = true;
                    tracing::info!(
                        account_id = %scope.account_id,
                        %error,
                        "OpenAI account catalog refresh skipped after credential revision conflict"
                    );
                }
                Err(error) if error.is_account_failure() => {
                    self.defer_account(revision, &scope, &entries, &error)?;
                }
                Err(error) => {
                    cycle_error = Some(error);
                }
            }
        }
        if !batch.is_empty() {
            self.merge_observations(revision, batch)?;
        }
        if saw_revision_conflict && cycle_error.is_none() {
            self.schedule_refresh();
        }
        cycle_error.map_or(Ok(()), Err)
    }

    fn defer_account(
        &self,
        revision: u64,
        scope: &CodexCatalogScope,
        previous: &Entries,
        error: &CodexCredentialCatalogError,
    ) -> Result<(), CodexCredentialCatalogError> {
        let mut cache = self
            .cache
            .write()
            .map_err(|_| CodexCredentialCatalogError::Cache)?;
        let Some((_, skip_accounts)) = cache.effective_scan_revision(revision) else {
            return Err(CodexCredentialCatalogError::ConcurrentUpdate);
        };
        if skip_accounts.is_some_and(|ids| ids.contains(&scope.account_id)) {
            return Ok(());
        }
        // 手动刷新可能在后台请求期间发布了新目录，迟到的失败不能恢复旧退避
        if cache
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| has_newer_entry(scope, &snapshot.entries))
        {
            return Ok(());
        }
        let latest = cache.snapshot.as_ref().and_then(|s| s.entries.get(scope));
        if latest.map(|e| e.observed_at) != previous.get(scope).map(|e| e.observed_at) {
            return Ok(());
        }
        // 普通响应也能在探测期间确认旧目录仍有效
        if !cache.refreshes.contains_key(scope)
            && latest.is_some_and(|entry| entry.is_fresh(SystemTime::now()))
        {
            return Ok(());
        }
        let work = cache.refreshes.entry(scope.clone()).or_default();
        let delay = work
            .retry
            .as_ref()
            .map_or(CATALOG_FAILURE_BACKOFF_BASE, |retry| {
                (retry.delay * 2).min(CATALOG_FAILURE_BACKOFF_MAX)
            });
        work.retry = Some(CatalogRetry {
            at: tokio::time::Instant::now() + delay,
            delay,
        });
        drop(cache);
        self.retry_changed.notify_one();
        tracing::warn!(account_id = %scope.account_id, retry_after_secs = delay.as_secs(), %error, "OpenAI account catalog refresh deferred");
        Ok(())
    }
}
