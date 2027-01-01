//! 请求级额度投影、首查与周期刷新排程

use super::recovery::QuotaResetHint;
use super::*;
use tokio::time::Instant as TokioInstant;

impl CodexCredentialQuotaService {
    /// 批量预热请求级额度投影；持久层或 Provider JSON 异常只退化为未知额度
    pub async fn prepare_scheduling(&self, accounts: &[ProviderAccount]) {
        if self.scheduling.hydration_targets(accounts).is_empty() {
            return;
        }
        let _hydration = self.scheduling.hydration.lock().await;
        let pending = self.scheduling.hydration_targets(accounts);
        if pending.is_empty() {
            return;
        }
        let account_ids = pending
            .iter()
            .map(|target| target.account.id().clone())
            .collect::<Vec<_>>();
        let Ok(observations) = self.store.get_quotas(&account_ids).await else {
            for target in &pending {
                self.scheduling
                    .mark_unknown_if_unchanged(target, QUOTA_HYDRATION_FAILURE_TTL);
            }
            return;
        };
        let observations = observations
            .into_iter()
            .map(|observation| (observation.account_id.clone(), observation))
            .collect::<BTreeMap<_, _>>();
        for target in pending {
            let snapshot = observations
                .get(target.account.id())
                .filter(|observation| observation.expected_revision == target.account.revision())
                .and_then(quota_snapshot_from_observation);
            if !snapshot
                .is_some_and(|snapshot| self.scheduling.observe_snapshot(&snapshot, Some(&target)))
            {
                self.scheduling
                    .mark_unknown_if_unchanged(&target, QUOTA_SCHEDULING_TTL);
            }
        }
    }

    #[must_use]
    pub fn scheduling_signals(&self, account: &ProviderAccount) -> Option<AccountQuotaSignals> {
        self.scheduling
            .read_entry(account, |entry| entry.signals.clone())
    }

    pub(crate) fn exhausted_reset_at(&self, account: &ProviderAccount) -> Option<SystemTime> {
        let state = account.quota();
        self.scheduling
            .read_entry(account, |entry| entry.reset_hint)
            .map_or_else(|| state.reset_at(), |hint| hint.for_state(state))
    }

    pub(crate) fn invalidate_scheduling(&self, account_ids: &[ProviderAccountId]) {
        self.scheduling.invalidate(account_ids);
    }
}

#[derive(Clone, Default)]
pub(super) struct CodexQuotaSchedulingProjection {
    state: Arc<RwLock<CodexQuotaProjectionState>>,
    hydration: Arc<Mutex<()>>,
}

#[derive(Default)]
struct CodexQuotaProjectionState {
    next_version: u64,
    entries: BTreeMap<ProviderAccountId, CodexQuotaSchedulingEntry>,
    last_periodic_refresh_at: BTreeMap<ProviderAccountId, CodexQuotaRefreshAttempt>,
    initial_refresh_not_before: BTreeMap<ProviderAccountId, Instant>,
    early_weekly_reset: Option<EarlyWeeklyResetWave>,
}

struct CodexQuotaRefreshAttempt {
    monotonic_at: TokioInstant,
    wall_at: SystemTime,
    early_reset_seq: u64,
}

#[derive(Debug, Clone, Copy)]
struct EarlyWeeklyResetWave {
    seq: u64,
    observed_at: SystemTime,
}

#[derive(Debug, Clone)]
struct CodexQuotaSchedulingEntry {
    version: u64,
    revision: CredentialRevision,
    expires_at: Instant,
    signals: Option<AccountQuotaSignals>,
    reset_hint: Option<QuotaResetHint>,
}

#[derive(Clone)]
struct CodexQuotaHydrationTarget {
    account: ProviderAccount,
    expected_version: Option<u64>,
}

impl CodexQuotaSchedulingProjection {
    fn invalidate(&self, account_ids: &[ProviderAccountId]) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for account_id in account_ids {
            state.entries.remove(account_id);
            state.last_periodic_refresh_at.remove(account_id);
            state.initial_refresh_not_before.remove(account_id);
        }
    }

    fn hydration_targets(&self, accounts: &[ProviderAccount]) -> Vec<CodexQuotaHydrationTarget> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        accounts
            .iter()
            .filter_map(|account| {
                let current = state.entries.get(account.id());
                current
                    .is_none_or(|entry| {
                        entry.revision != account.revision() || now >= entry.expires_at
                    })
                    .then(|| CodexQuotaHydrationTarget {
                        account: account.clone(),
                        expected_version: current.map(|entry| entry.version),
                    })
            })
            .collect()
    }

    pub(super) fn observe(&self, snapshot: &CodexAccountQuotaSnapshot) -> bool {
        self.observe_snapshot(snapshot, None)
    }

    pub(super) fn observe_early_weekly_reset(
        &self,
        previous: &CodexAccountQuotaSnapshot,
        current: &CodexAccountQuotaSnapshot,
    ) {
        if !detect_early_weekly_reset(previous, current) {
            return;
        }
        let wave_seq = {
            let mut state = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // 同一波全局重置中被唤醒跟进刷新的账号，其 previous.observed_at 早于首波观测时间，不再重复推进波次序号
            if state
                .early_weekly_reset
                .is_some_and(|wave| previous.observed_at() < wave.observed_at)
            {
                return;
            }
            let next_seq = state
                .early_weekly_reset
                .map_or(1, |wave| wave.seq.saturating_add(1));
            state.early_weekly_reset = Some(EarlyWeeklyResetWave {
                seq: next_seq,
                observed_at: current.observed_at(),
            });
            next_seq
        };
        tracing::info!(
            trigger_account_id = %current.account_id(),
            wave_seq,
            observed_at = ?current.observed_at(),
            "OpenAI early weekly quota reset detected; scheduling catch-up refresh for remaining used accounts"
        );
    }

    fn mark_unknown_if_unchanged(&self, target: &CodexQuotaHydrationTarget, ttl: Duration) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .entries
            .get(target.account.id())
            .map(|entry| entry.version)
            != target.expected_version
        {
            return;
        }
        insert_projection_entry(
            &mut state,
            target.account.id().clone(),
            target.account.revision(),
            ttl,
            None,
            None,
        );
    }

    fn observe_snapshot(
        &self,
        snapshot: &CodexAccountQuotaSnapshot,
        target: Option<&CodexQuotaHydrationTarget>,
    ) -> bool {
        let Some(remaining_ttl) = quota_projection_ttl(snapshot) else {
            return false;
        };
        let signals = scheduling_signals_from_snapshot(snapshot);
        let reset_hint = QuotaResetHint::from_snapshot(snapshot);
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(target) = target
            && state
                .entries
                .get(target.account.id())
                .map(|entry| entry.version)
                != target.expected_version
        {
            return true;
        }
        insert_projection_entry(
            &mut state,
            snapshot.account_id().clone(),
            snapshot.credential_revision(),
            remaining_ttl,
            signals,
            reset_hint,
        );
        true
    }

    fn read_entry<T>(
        &self,
        account: &ProviderAccount,
        read: impl FnOnce(&CodexQuotaSchedulingEntry) -> Option<T>,
    ) -> Option<T> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .entries
            .get(account.id())
            .filter(|entry| {
                entry.revision == account.revision() && Instant::now() < entry.expires_at
            })
            .and_then(read)
    }

    pub(super) fn reserve_periodic_refreshes(
        &self,
        accounts: Vec<ProviderAccount>,
        observed_snapshots: &BTreeMap<ProviderAccountId, CodexAccountQuotaSnapshot>,
        now: SystemTime,
    ) -> Vec<ProviderAccount> {
        let early_weekly_reset = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .early_weekly_reset;
        let current_wave_seq = early_weekly_reset.map_or(0, |wave| wave.seq);
        let candidates = accounts
            .into_iter()
            .filter_map(|account| {
                let snapshot = observed_snapshots.get(account.id());
                quota_refresh_candidate(account, snapshot, early_weekly_reset, now)
            })
            .collect::<Vec<_>>();
        let candidate_ids = candidates
            .iter()
            .map(|candidate| candidate.account.id().clone())
            .collect::<BTreeSet<_>>();
        let refreshed_at = TokioInstant::now();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .last_periodic_refresh_at
            .retain(|account_id, _| candidate_ids.contains(account_id));

        // 已耗尽账号到达 reset 后短周期复核，其余时间保留 30 分钟兜底；
        // 周额度保护暂停账号保留 2 小时低频复核，正常非零周用量静默账号保留 4 小时低频探针；
        // 一旦池内任意账号观测到上游提前周重置，其余尚未跟进的非零周用量账号在下一轮立即刷新一次
        let mut reserved = Vec::new();
        for candidate in candidates {
            if !periodic_quota_refresh_due(
                &state,
                &candidate.account,
                candidate.reset_at,
                candidate.interval_override,
                candidate.early_reset_seq,
                now,
                refreshed_at,
            ) {
                continue;
            }
            state.last_periodic_refresh_at.insert(
                candidate.account.id().clone(),
                CodexQuotaRefreshAttempt {
                    monotonic_at: refreshed_at,
                    wall_at: now,
                    early_reset_seq: candidate.early_reset_seq.unwrap_or(current_wave_seq),
                },
            );
            reserved.push(candidate.account);
        }
        reserved
    }

    /// 为尚无 quota 快照的账号分配随机首查时点，并返回本轮已到期的候选。
    ///
    /// `quota_observed_at` 为空代表首次异步观察尚未成功；不另建同步状态表。
    /// 首次进入候选的账号抽一次随机启动延迟记为到期时刻，避免新导入账号池
    /// 在 worker 唤醒边界形成批量 `/usage` 突发；到期时刻跨轮保留，零延迟
    /// （含随机源退化）时保持首轮即查的旧行为。单轮数量仍受
    /// `INITIAL_QUOTA_SYNC_BATCH` 上限约束。
    pub(super) fn reserve_initial_refreshes(
        &self,
        accounts: &[ProviderAccount],
        observed_ids: &BTreeSet<ProviderAccountId>,
        now: SystemTime,
        draw_start_delay: &dyn Fn() -> Duration,
    ) -> Vec<ProviderAccount> {
        let candidates = accounts
            .iter()
            .filter(|account| {
                !observed_ids.contains(account.id()) && eligible_initial_quota_sync(account, now)
            })
            .collect::<Vec<_>>();
        let candidate_ids = candidates
            .iter()
            .map(|account| account.id().clone())
            .collect::<BTreeSet<_>>();
        let monotonic_now = Instant::now();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // 已产生快照或离开候选集的账号不再保留首查状态。
        state
            .initial_refresh_not_before
            .retain(|account_id, _| candidate_ids.contains(account_id));
        candidates
            .into_iter()
            .filter(|account| {
                let due_at = state
                    .initial_refresh_not_before
                    .entry(account.id().clone())
                    .or_insert_with(|| monotonic_now + draw_start_delay());
                *due_at <= monotonic_now
            })
            .take(INITIAL_QUOTA_SYNC_BATCH)
            .cloned()
            .collect()
    }

    /// 首查尝试后仍无快照的账号重抽随机延迟，避免失败账号回到固定 30s 重试节奏。
    ///
    /// 重排同时随机化每轮的候选集合，避免持续失败时按账号顺序只重试同一批。
    pub(super) fn defer_failed_initial_refreshes(
        &self,
        account_ids: &BTreeSet<ProviderAccountId>,
        draw_start_delay: &dyn Fn() -> Duration,
    ) {
        if account_ids.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for account_id in account_ids {
            // 账号是否仍在首查路径由下一轮 reserve 按候选集剪枝，这里无需区分。
            state
                .initial_refresh_not_before
                .insert(account_id.clone(), now + draw_start_delay());
        }
    }
}

fn exhausted_future_weekly_window_reset(
    snapshot: &CodexAccountQuotaSnapshot,
    now: SystemTime,
) -> Option<SystemTime> {
    snapshot
        .windows()
        .iter()
        .filter(|window| {
            window.is_account_wide()
                && window.kind() == CodexQuotaWindowKind::Weekly
                && (window.limit_reached()
                    || window
                        .used_percent()
                        .is_some_and(|used| used.is_finite() && used >= 100.0))
        })
        .filter_map(CodexQuotaWindow::reset_at)
        .map(SystemTime::from)
        .filter(|reset| *reset > now)
        .min()
}

struct QuotaRefreshCandidate {
    account: ProviderAccount,
    reset_at: Option<SystemTime>,
    interval_override: Option<Duration>,
    early_reset_seq: Option<u64>,
}

fn snapshot_has_future_used_weekly_window(
    snapshot: &CodexAccountQuotaSnapshot,
    now: SystemTime,
) -> bool {
    snapshot.windows().iter().any(|window| {
        window.is_account_wide()
            && window.kind() == CodexQuotaWindowKind::Weekly
            && (window.limit_reached()
                || window
                    .used_percent()
                    .is_some_and(|used| used.is_finite() && used > 0.0))
            && window
                .reset_at()
                .is_some_and(|reset| SystemTime::from(reset) > now)
    })
}

fn detect_early_weekly_reset(
    previous: &CodexAccountQuotaSnapshot,
    current: &CodexAccountQuotaSnapshot,
) -> bool {
    let observed_at = current.observed_at();
    if observed_at <= previous.observed_at() {
        return false;
    }
    if let (Some(prev_plan), Some(curr_plan)) = (previous.plan_type(), current.plan_type())
        && !prev_plan.trim().eq_ignore_ascii_case(curr_plan.trim())
    {
        return false;
    }
    let Some(min_prev_reset) = observed_at.checked_add(EARLY_WEEKLY_RESET_MIN_REMAINING) else {
        return false;
    };
    current
        .windows()
        .iter()
        .filter(|window| window.is_account_wide() && window.kind() == CodexQuotaWindowKind::Weekly)
        .any(|curr_win| {
            let Some(prev_win) = previous.windows().iter().find(|candidate| {
                candidate.is_account_wide()
                    && candidate.kind() == CodexQuotaWindowKind::Weekly
                    && candidate.key() == curr_win.key()
            }) else {
                return false;
            };
            let raw_prev_used = prev_win.used_percent().unwrap_or(0.0);
            let prev_used = if prev_win.limit_reached() {
                raw_prev_used.max(100.0)
            } else {
                raw_prev_used
            };
            if !(prev_used.is_finite() && prev_used > 0.0) || curr_win.limit_reached() {
                return false;
            }
            let Some(prev_reset) = prev_win.reset_at().map(SystemTime::from) else {
                return false;
            };
            // 旧周窗口若已临近或到达原定 reset_at，属于单账号自然周期到期，不向全池广播
            if prev_reset <= min_prev_reset {
                return false;
            }
            let usage_cleared_early = curr_win.used_percent().is_some_and(|curr_used| {
                curr_used.is_finite()
                    && (curr_used <= 0.0
                        || curr_used + EARLY_WEEKLY_RESET_MIN_DROP_PERCENT <= prev_used)
            });
            let reset_shifted_early = curr_win
                .reset_at()
                .map(SystemTime::from)
                .zip(prev_reset.checked_add(EARLY_WEEKLY_RESET_MIN_SHIFT))
                .is_some_and(|(curr_reset, shifted_threshold)| curr_reset >= shifted_threshold);
            usage_cleared_early || reset_shifted_early
        })
}

fn quota_refresh_candidate(
    account: ProviderAccount,
    snapshot: Option<&CodexAccountQuotaSnapshot>,
    early_weekly_reset: Option<EarlyWeeklyResetWave>,
    now: SystemTime,
) -> Option<QuotaRefreshCandidate> {
    if !access_token_is_current(&account, now) {
        return None;
    }
    let early_reset_seq = snapshot.and_then(|snap| {
        early_weekly_reset.and_then(|wave| {
            ((account.enabled() || account.is_weekly_quota_auto_disabled())
                && account.credential_state() == CredentialState::Ready
                && snapshot_has_future_used_weekly_window(snap, now)
                && snap.observed_at() < wave.observed_at)
                .then_some(wave.seq)
        })
    });
    if account.quota().is_exhausted() {
        let state = account.quota();
        let reset_at = state.reset_at().or_else(|| {
            let at = SystemTime::from(snapshot?.denied_window(state)?.reset_at()?);
            (at > state.observed_at()?).then_some(at)
        });
        return Some(QuotaRefreshCandidate {
            account,
            reset_at,
            interval_override: None,
            early_reset_seq,
        });
    }
    // 正常账号首次进入周期候选也要等待宽限期，不能由“无刷新历史”绕过
    let snapshot = snapshot?;
    if account.is_weekly_quota_auto_disabled()
        && let Some(weekly_reset) = exhausted_future_weekly_window_reset(snapshot, now)
    {
        // 自动休眠期间（含开启点数续命仍维持 Allowed 的账号）保持 30 分钟低频复核，
        // 以便上游提前重置周额度后触发自动唤醒，同时保留更早窗口到期时的宽限期复核
        let target_reset = snapshot
            .earliest_used_window_reset()
            .map(SystemTime::from)
            .map_or(weekly_reset, |earliest| earliest.min(weekly_reset));
        return Some(QuotaRefreshCandidate {
            account,
            reset_at: Some(target_reset),
            interval_override: None,
            early_reset_seq,
        });
    }
    if account.quota_paused() {
        let reached_windows = snapshot
            .windows()
            .iter()
            .filter(|window| {
                window.is_account_wide()
                    && account
                        .quota_settings()
                        .reached(window.key(), window.used_percent())
            })
            .collect::<Vec<_>>();
        let has_weekly_paused = reached_windows
            .iter()
            .any(|window| window.kind() == CodexQuotaWindowKind::Weekly);
        let reset_at = reached_windows
            .iter()
            .filter_map(|window| window.reset_at())
            .map(SystemTime::from)
            .min();
        return match reset_at {
            Some(reset)
                if reset
                    .checked_add(QUOTA_RESET_GRACE)
                    .is_some_and(|due_at| due_at <= now) =>
            {
                Some(QuotaRefreshCandidate {
                    account,
                    reset_at: Some(reset),
                    interval_override: None,
                    early_reset_seq,
                })
            }
            Some(reset) if has_weekly_paused => {
                // 7 天周额度保护暂停（如 98%）期间，不死等 7 天后的旧 reset_at，
                // 观测满 2 小时后按 2 小时低频复核上游，或在其他账号已观测到提前周重置时立即跟进复核
                let observed_at = snapshot
                    .quota()
                    .observed_at()
                    .unwrap_or(snapshot.observed_at());
                let due_by_age = now
                    .duration_since(observed_at)
                    .is_ok_and(|age| age >= WEEKLY_PAUSED_EARLY_RESET_CHECK_INTERVAL);
                (early_reset_seq.is_some() || due_by_age).then_some(QuotaRefreshCandidate {
                    account,
                    reset_at: Some(reset),
                    interval_override: Some(WEEKLY_PAUSED_EARLY_RESET_CHECK_INTERVAL),
                    early_reset_seq,
                })
            }
            // 短周期（如 5h）暂停已知重置时刻时等到宽限期后再复核，除非其他账号已确认上游提前重置周额度
            Some(_) => early_reset_seq.map(|seq| QuotaRefreshCandidate {
                account,
                reset_at: None,
                interval_override: None,
                early_reset_seq: Some(seq),
            }),
            None => Some(QuotaRefreshCandidate {
                account,
                reset_at: None,
                interval_override: None,
                early_reset_seq,
            }),
        };
    }
    if let Some(reset_at) = snapshot
        .earliest_used_window_reset()
        .map(SystemTime::from)
        .filter(|reset| {
            reset
                .checked_add(QUOTA_RESET_GRACE)
                .is_some_and(|due_at| due_at <= now)
        })
    {
        return Some(QuotaRefreshCandidate {
            account,
            reset_at: Some(reset_at),
            interval_override: None,
            early_reset_seq,
        });
    }
    if early_reset_seq.is_some() {
        return Some(QuotaRefreshCandidate {
            account,
            reset_at: None,
            interval_override: None,
            early_reset_seq,
        });
    }
    if account.enabled()
        && account.credential_state() == CredentialState::Ready
        && snapshot_has_future_used_weekly_window(snapshot, now)
        && now
            .duration_since(snapshot.observed_at())
            .is_ok_and(|age| age >= ACTIVE_WEEKLY_EARLY_RESET_CHECK_INTERVAL)
    {
        return Some(QuotaRefreshCandidate {
            account,
            reset_at: None,
            interval_override: Some(ACTIVE_WEEKLY_EARLY_RESET_CHECK_INTERVAL),
            early_reset_seq: None,
        });
    }
    None
}

fn periodic_quota_refresh_due(
    state: &CodexQuotaProjectionState,
    account: &ProviderAccount,
    reset_at: Option<SystemTime>,
    interval_override: Option<Duration>,
    early_reset_seq: Option<u64>,
    now: SystemTime,
    monotonic_now: TokioInstant,
) -> bool {
    let mut interval = interval_override.unwrap_or(PERIODIC_QUOTA_REFRESH_RETRY_INTERVAL);
    let due_at = if account.quota().is_exhausted() {
        if let Some(since_reset) = reset_at.and_then(|reset| now.duration_since(reset).ok()) {
            // 上游边界附近可能仍返回旧额度，首次复核也保留传播余量
            if since_reset < EXHAUSTED_QUOTA_RESET_GRACE {
                return false;
            }
            interval = if since_reset < QUOTA_RESET_FAST_REFRESH_WINDOW {
                QUOTA_RESET_FAST_REFRESH_INTERVAL
            } else {
                QUOTA_RESET_REFRESH_RETRY_INTERVAL
            };
        }
        reset_at.and_then(|reset| reset.checked_add(EXHAUSTED_QUOTA_RESET_GRACE))
    } else {
        reset_at.and_then(|reset| reset.checked_add(QUOTA_RESET_GRACE))
    };
    let Some(last) = state.last_periodic_refresh_at.get(account.id()) else {
        return true;
    };
    monotonic_now.saturating_duration_since(last.monotonic_at) >= interval
        // 跨越 reset 宽限期或新一波上游提前周重置的首轮复核不受旧间隔阻挡，之后按对应间隔节流
        || due_at.is_some_and(|due_at| last.wall_at < due_at && due_at <= now)
        || early_reset_seq.is_some_and(|seq| last.early_reset_seq < seq)
}

fn insert_projection_entry(
    state: &mut CodexQuotaProjectionState,
    account_id: ProviderAccountId,
    revision: CredentialRevision,
    ttl: Duration,
    signals: Option<AccountQuotaSignals>,
    reset_hint: Option<QuotaResetHint>,
) {
    state.next_version = state.next_version.saturating_add(1);
    state.entries.insert(
        account_id,
        CodexQuotaSchedulingEntry {
            version: state.next_version,
            revision,
            expires_at: Instant::now() + ttl,
            signals,
            reset_hint,
        },
    );
}

fn eligible_initial_quota_sync(account: &ProviderAccount, now: SystemTime) -> bool {
    // 首次观察只兜底刚入库、尚无 quota 快照的账号
    // 已耗尽等运行时状态必须由
    // periodic 路径处理，才能保留同一账号的最小复核间隔
    account.credential_state() == CredentialState::Ready && access_token_is_current(account, now)
}
