//! 账号智能软休眠（24h 分套餐/单号多维封顶 + 组内高负载 1–2h 轮休）巡检编排
//!
//! 软休眠仅在路由阶段拦截新会话，所有老会话继续由原号接客；同组全部健康号均软休眠时选号自动兜底放行。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use gateway_core::account::rest::{
    AccountRestPolicy, AccountRestState, REST_REASON_CAP_1H_REQUESTS, REST_REASON_CAP_1H_USD,
    REST_REASON_CAP_24H_REQUESTS, REST_REASON_CAP_24H_SESSIONS, REST_REASON_CAP_24H_USD,
    REST_REASON_ROTATIONAL, is_cap_1h_rest_reason, is_cap_24h_rest_reason,
};

use crate::ports::store::{AccountRestReconcileRow, AccountRestStateUpdate};

use super::*;

/// 仅对管理员手动唤醒生效的封顶宽限期（分钟）；自动到期或轮休结束不享有此豁免
const MANUAL_RESUME_GRACE_MINUTES: i64 = 60;
/// 24h / 1h 封顶软休眠到期后必须回落至上限的 85% 以下才解锁，否则自动续期，防止周期性开闸接新客
const CAP_HYSTERESIS_RELEASE_PERCENT: u64 = 85;
const CAP_24H_HYSTERESIS_EXTEND_MIN_MINUTES: u32 = 60;
const CAP_24H_HYSTERESIS_EXTEND_MAX_MINUTES: u32 = 90;
const CAP_1H_HYSTERESIS_EXTEND_MIN_MINUTES: u32 = 20;
const CAP_1H_HYSTERESIS_EXTEND_MAX_MINUTES: u32 = 40;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AccountRestPlan {
    pub updates: Vec<AccountRestStateUpdate>,
    pub bump_revision: bool,
}

impl DefaultAccountsService {
    pub(super) async fn resume_account_rest_at(
        &self,
        account_id: &ProviderAccountId,
        now: DateTime<Utc>,
    ) -> Result<AccountDirectoryItem, AdminError> {
        let manual_grace_until = now + Duration::minutes(MANUAL_RESUME_GRACE_MINUTES);
        if let Some(revision) = self
            .accounts
            .clear_account_rest_state(account_id, now, manual_grace_until)
            .await
            .map_err(|error| map_store_error(error, "clear account rest state"))?
        {
            publish_committed(self.snapshot.as_ref(), revision).await?;
            tracing::info!(
                account_id = account_id.as_str(),
                manual_resume_grace_minutes = MANUAL_RESUME_GRACE_MINUTES,
                "管理员手动结束账号软休眠，已恢复接新会话"
            );
        }
        self.quota(account_id, false).await
    }

    pub(super) async fn reconcile_account_rest_policy_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(), AdminError> {
        let policy = self
            .settings
            .load_runtime_settings()
            .await
            .map_err(|error| map_store_error(error, "runtime settings"))?
            .values
            .account_rest_policy;

        let rows = self
            .accounts
            .load_account_rest_reconcile_rows(now, policy.effective_session_min_turns)
            .await
            .map_err(|error| map_store_error(error, "account rest reconcile rows"))?;
        if rows.is_empty() {
            return Ok(());
        }

        let allow_new_rotational = if policy.enabled && policy.rotational_rest.enabled {
            let interval =
                Duration::seconds(i64::from(policy.rotational_rest.check_interval_seconds));
            let mut last = self
                .last_rotational_rest_check_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.is_none_or(|prev| now.signed_duration_since(prev) >= interval) {
                *last = Some(now);
                true
            } else {
                false
            }
        } else {
            false
        };

        let plan = plan_account_rest_updates(&rows, &policy, now, allow_new_rotational);
        if plan.updates.is_empty() {
            return Ok(());
        }

        if let Some(revision) = self
            .accounts
            .apply_account_rest_updates(&plan.updates, plan.bump_revision)
            .await
            .map_err(|error| map_store_error(error, "apply account rest updates"))?
        {
            publish_committed(self.snapshot.as_ref(), revision).await?;
        }
        Ok(())
    }
}

/// 确定性抖动休息时长（分钟），避免同批次账号在同一秒同时唤醒
fn jittered_rest_minutes(account_id: &str, now: DateTime<Utc>, min_min: u32, max_min: u32) -> i64 {
    if max_min <= min_min {
        return i64::from(min_min);
    }
    let span = u64::from(max_min - min_min) + 1;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in account_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let hour_bucket = (now.timestamp().max(0) as u64) / 3600;
    hash ^= hour_bucket;
    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    i64::from(min_min) + (hash % span) as i64
}

fn meets_percent_threshold(value: u64, limit: u64, percent: u64) -> bool {
    limit > 0 && value.saturating_mul(100) >= limit.saturating_mul(percent)
}

fn cap_24h_reason_at_percent(
    row: &AccountRestReconcileRow,
    policy: &AccountRestPolicy,
    percent: u64,
) -> Option<&'static str> {
    let cap = policy.effective_cap_for(row.account_id.as_str(), row.plan_type.as_deref())?;
    if meets_percent_threshold(
        u64::from(row.effective_sessions_24h),
        u64::from(cap.effective_sessions),
        percent,
    ) {
        return Some(REST_REASON_CAP_24H_SESSIONS);
    }
    if meets_percent_threshold(
        u64::from(row.requests_24h),
        u64::from(cap.requests),
        percent,
    ) {
        return Some(REST_REASON_CAP_24H_REQUESTS);
    }
    let usd_limit_micros = u64::from(cap.usd).saturating_mul(1_000_000);
    if meets_percent_threshold(row.usd_24h_micros.max(0) as u64, usd_limit_micros, percent) {
        return Some(REST_REASON_CAP_24H_USD);
    }
    None
}

fn cap_1h_reason_at_percent(
    row: &AccountRestReconcileRow,
    policy: &AccountRestPolicy,
    percent: u64,
) -> Option<&'static str> {
    let cap = policy.effective_burst_cap_for(row.account_id.as_str(), row.plan_type.as_deref())?;
    if meets_percent_threshold(u64::from(row.requests_1h), u64::from(cap.requests), percent) {
        return Some(REST_REASON_CAP_1H_REQUESTS);
    }
    let usd_limit_micros = u64::from(cap.usd).saturating_mul(1_000_000);
    if meets_percent_threshold(row.usd_1h_micros.max(0) as u64, usd_limit_micros, percent) {
        return Some(REST_REASON_CAP_1H_USD);
    }
    None
}

fn rest_transition_changed(before: &AccountRestState, after: &AccountRestState) -> bool {
    before.rest_until != after.rest_until
        || before.rest_reason != after.rest_reason
        || before.rest_started_at != after.rest_started_at
}

pub(crate) fn plan_account_rest_updates(
    rows: &[AccountRestReconcileRow],
    policy: &AccountRestPolicy,
    now: DateTime<Utc>,
    allow_new_rotational: bool,
) -> AccountRestPlan {
    let mut next_states: Vec<AccountRestState> =
        rows.iter().map(|r| r.current_state.clone()).collect();

    // 1. 同步实时统计并处理到期/失效软休眠；24h 与 1h 封顶到期时按 85% 回滞水位线决定解锁还是续期
    for (idx, row) in rows.iter().enumerate() {
        let state = &mut next_states[idx];
        state.sessions_24h = row.effective_sessions_24h;
        state.requests_24h = row.requests_24h;
        state.usd_24h_micros = row.usd_24h_micros;
        state.requests_1h = row.requests_1h;
        state.usd_1h_micros = row.usd_1h_micros;
        if state
            .manual_resume_grace_until
            .is_some_and(|until| until <= now)
        {
            state.manual_resume_grace_until = None;
        }

        let force_clear = state.rest_until.is_some()
            && (!policy.enabled
                || !row.ready_healthy
                || policy.is_account_exempt(row.account_id.as_str()));
        if force_clear {
            let expired = state.rest_until.is_some_and(|until| until <= now);
            state.rest_until = None;
            state.rest_reason = None;
            state.rest_group_id = None;
            state.rest_started_at = None;
            if expired {
                state.last_rest_ended_at = Some(now);
            }
            continue;
        }

        let expired = state.rest_until.is_some_and(|until| until <= now);
        if !expired {
            continue;
        }

        let has_manual_grace = state
            .manual_resume_grace_until
            .is_some_and(|until| until > now);
        if !has_manual_grace && is_cap_24h_rest_reason(state.rest_reason.as_deref()) {
            if let Some(reason) =
                cap_24h_reason_at_percent(row, policy, CAP_HYSTERESIS_RELEASE_PERCENT)
            {
                let min_ext =
                    CAP_24H_HYSTERESIS_EXTEND_MIN_MINUTES.min(policy.cap_rest_max_minutes);
                let max_ext = CAP_24H_HYSTERESIS_EXTEND_MAX_MINUTES
                    .min(policy.cap_rest_max_minutes)
                    .max(min_ext);
                let mins = jittered_rest_minutes(row.account_id.as_str(), now, min_ext, max_ext);
                state.rest_started_at.get_or_insert(now);
                state.rest_until = Some(now + Duration::minutes(mins));
                state.rest_reason = Some(reason.to_owned());
                state.rest_group_id = None;
                tracing::info!(
                    account_id = row.account_id.as_str(),
                    reason,
                    sessions_24h = row.effective_sessions_24h,
                    requests_24h = row.requests_24h,
                    usd_24h = row.usd_24h_micros as f64 / 1_000_000.0,
                    extend_minutes = mins,
                    "账号 24h 负载尚未回落至 85% 回滞水位线以下，自动续期软休眠"
                );
                continue;
            }
        } else if !has_manual_grace && is_cap_1h_rest_reason(state.rest_reason.as_deref()) {
            if let Some(reason_24h) = cap_24h_reason_at_percent(row, policy, 100) {
                let mins = jittered_rest_minutes(
                    row.account_id.as_str(),
                    now,
                    policy.cap_rest_min_minutes,
                    policy.cap_rest_max_minutes,
                );
                state.rest_started_at.get_or_insert(now);
                state.rest_until = Some(now + Duration::minutes(mins));
                state.rest_reason = Some(reason_24h.to_owned());
                state.rest_group_id = None;
                tracing::info!(
                    account_id = row.account_id.as_str(),
                    reason = reason_24h,
                    rest_minutes = mins,
                    "账号 1h 突发休眠到期时已触达 24h 封顶，直接升级为 24h 软休眠"
                );
                continue;
            }
            if let Some(reason_1h) =
                cap_1h_reason_at_percent(row, policy, CAP_HYSTERESIS_RELEASE_PERCENT)
            {
                let min_ext =
                    CAP_1H_HYSTERESIS_EXTEND_MIN_MINUTES.min(policy.burst_rest_max_minutes);
                let max_ext = CAP_1H_HYSTERESIS_EXTEND_MAX_MINUTES
                    .min(policy.burst_rest_max_minutes)
                    .max(min_ext);
                let mins = jittered_rest_minutes(row.account_id.as_str(), now, min_ext, max_ext);
                state.rest_started_at.get_or_insert(now);
                state.rest_until = Some(now + Duration::minutes(mins));
                state.rest_reason = Some(reason_1h.to_owned());
                state.rest_group_id = None;
                tracing::info!(
                    account_id = row.account_id.as_str(),
                    reason = reason_1h,
                    requests_1h = row.requests_1h,
                    usd_1h = row.usd_1h_micros as f64 / 1_000_000.0,
                    extend_minutes = mins,
                    "账号 1h 突发负载尚未回落至 85% 回滞水位线以下，自动续期软休眠"
                );
                continue;
            }
        }

        state.rest_until = None;
        state.rest_reason = None;
        state.rest_group_id = None;
        state.rest_started_at = None;
        state.last_rest_ended_at = Some(now);
    }

    if !policy.enabled {
        return finalize_plan(rows, next_states);
    }

    // 2. 24h 多维封顶与 1h 突发软保护：仅管理员手动唤醒宽限期内豁免，轮休结束不豁免
    for (idx, row) in rows.iter().enumerate() {
        if !row.ready_healthy || next_states[idx].is_resting_at_utc(now) {
            continue;
        }
        if next_states[idx]
            .manual_resume_grace_until
            .is_some_and(|until| until > now)
        {
            continue;
        }
        if let Some(reason) = cap_24h_reason_at_percent(row, policy, 100) {
            let mins = jittered_rest_minutes(
                row.account_id.as_str(),
                now,
                policy.cap_rest_min_minutes,
                policy.cap_rest_max_minutes,
            );
            let state = &mut next_states[idx];
            state.rest_started_at = Some(now);
            state.rest_until = Some(now + Duration::minutes(mins));
            state.rest_reason = Some(reason.to_owned());
            state.rest_group_id = None;
            tracing::info!(
                account_id = row.account_id.as_str(),
                reason,
                sessions_24h = row.effective_sessions_24h,
                requests_24h = row.requests_24h,
                usd_24h = row.usd_24h_micros as f64 / 1_000_000.0,
                rest_minutes = mins,
                "账号触发 24h 软保护休眠（老会话继续接客，仅拦截新会话）"
            );
        } else if let Some(reason) = cap_1h_reason_at_percent(row, policy, 100) {
            let mins = jittered_rest_minutes(
                row.account_id.as_str(),
                now,
                policy.burst_rest_min_minutes,
                policy.burst_rest_max_minutes,
            );
            let state = &mut next_states[idx];
            state.rest_started_at = Some(now);
            state.rest_until = Some(now + Duration::minutes(mins));
            state.rest_reason = Some(reason.to_owned());
            state.rest_group_id = None;
            tracing::info!(
                account_id = row.account_id.as_str(),
                reason,
                requests_1h = row.requests_1h,
                usd_1h = row.usd_1h_micros as f64 / 1_000_000.0,
                rest_minutes = mins,
                "账号触发 1h 突发软保护休眠（老会话继续接客，仅拦截新会话）"
            );
        }
    }

    // 3. 组内高负载轮休（提前唤醒每轮执行；新轮休按 check_interval_seconds 节流）
    let rot = &policy.rotational_rest;
    if rot.enabled {
        let allowed_groups: Option<BTreeSet<&str>> = if rot.group_ids.is_empty() {
            None
        } else {
            Some(rot.group_ids.iter().map(String::as_str).collect())
        };

        // 所有启用非 ALL 分组的健康账号索引映射（用于跨组安全校验）
        let mut all_group_members: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (idx, row) in rows.iter().enumerate() {
            if !row.ready_healthy {
                continue;
            }
            for gid in &row.group_ids {
                all_group_members.entry(gid.as_str()).or_default().push(idx);
            }
        }

        let eligible_groups: Vec<&str> = all_group_members
            .keys()
            .copied()
            .filter(|gid| {
                allowed_groups
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(gid))
            })
            .collect();

        // 3a. 提前唤醒：若任一分组当前在线非休眠健康号 < min_active_accounts，优先唤醒最早到期的轮休号
        for &gid in &eligible_groups {
            let Some(members) = all_group_members.get(gid) else {
                continue;
            };
            let mut active_count = members
                .iter()
                .filter(|&&idx| !next_states[idx].is_resting_at_utc(now))
                .count() as u32;
            if active_count >= rot.min_active_accounts {
                continue;
            }
            let mut resting_rotational: Vec<usize> = members
                .iter()
                .copied()
                .filter(|&idx| {
                    next_states[idx].is_resting_at_utc(now)
                        && next_states[idx].rest_reason.as_deref() == Some(REST_REASON_ROTATIONAL)
                })
                .collect();
            resting_rotational.sort_by_key(|&idx| {
                (
                    next_states[idx].rest_until,
                    rows[idx].account_id.as_str().to_owned(),
                )
            });
            for idx in resting_rotational {
                if active_count >= rot.min_active_accounts {
                    break;
                }
                let state = &mut next_states[idx];
                state.rest_until = None;
                state.rest_reason = None;
                state.rest_group_id = None;
                state.rest_started_at = None;
                state.last_rest_ended_at = Some(now);
                active_count += 1;
                tracing::info!(
                    account_id = rows[idx].account_id.as_str(),
                    group_id = gid,
                    active_count,
                    min_active_accounts = rot.min_active_accounts,
                    "分组在线健康号不足，提前唤醒轮休账号"
                );
            }
        }

        // 3b. 新轮休选择：组内健康号 >= min_active_accounts + 1（默认 >= 3）时，按 4h 负载挑最高负载号软休眠 1–2h
        if allow_new_rotational {
            let min_work = Duration::minutes(i64::from(rot.min_work_minutes));
            for &gid in &eligible_groups {
                let Some(members) = all_group_members.get(gid) else {
                    continue;
                };
                let ready_healthy = members.len() as u32;
                if ready_healthy <= rot.min_active_accounts {
                    continue;
                }
                let max_resting = ((ready_healthy * u32::from(rot.max_resting_ratio_percent))
                    / 100)
                    .max(1)
                    .min(ready_healthy - rot.min_active_accounts);

                loop {
                    // 仅将组内轮休号计入轮休名额，避免已被 24h/1h 封顶休眠的账号剥夺其余健康号的轮休机会，
                    // 同时严格守住组内活跃健康号 > min_active_accounts 底线
                    let current_rotational_resting = members
                        .iter()
                        .filter(|&&idx| {
                            next_states[idx].is_resting_at_utc(now)
                                && next_states[idx].rest_reason.as_deref()
                                    == Some(REST_REASON_ROTATIONAL)
                        })
                        .count() as u32;
                    let current_active = members
                        .iter()
                        .filter(|&&idx| !next_states[idx].is_resting_at_utc(now))
                        .count() as u32;
                    if current_rotational_resting >= max_resting
                        || current_active <= rot.min_active_accounts
                    {
                        break;
                    }
                    let mut candidates: Vec<(u64, u32, usize)> = Vec::new();
                    for &idx in members {
                        let row = &rows[idx];
                        let state = &next_states[idx];
                        if state.is_resting_at_utc(now)
                            || policy.is_account_exempt(row.account_id.as_str())
                        {
                            continue;
                        }
                        if state
                            .last_rest_ended_at
                            .is_some_and(|ended| now.signed_duration_since(ended) < min_work)
                        {
                            continue;
                        }
                        // 近 4h 零流量的完全空闲号不参与轮休
                        if row.requests_4h == 0 && row.effective_sessions_4h == 0 {
                            continue;
                        }
                        // 跨组安全约束：该号所属的每一个启用非 ALL 分组在让出该号后，仍须保留 >= min_active_accounts 个在线健康号
                        let safe_across_all_groups = row.group_ids.iter().all(|member_gid| {
                            let active_in_group = all_group_members
                                .get(member_gid.as_str())
                                .map_or(0, |group_members| {
                                    group_members
                                        .iter()
                                        .filter(|&&m_idx| {
                                            !next_states[m_idx].is_resting_at_utc(now)
                                        })
                                        .count() as u32
                                });
                            active_in_group > rot.min_active_accounts
                        });
                        if !safe_across_all_groups {
                            continue;
                        }
                        let load_4h = u64::from(row.requests_4h).saturating_add(
                            u64::from(row.effective_sessions_4h).saturating_mul(40),
                        );
                        candidates.push((load_4h, row.requests_24h, idx));
                    }
                    candidates.sort_by(|a, b| {
                        b.0.cmp(&a.0)
                            .then_with(|| b.1.cmp(&a.1))
                            .then_with(|| rows[a.2].account_id.cmp(&rows[b.2].account_id))
                    });
                    let Some(&(_, _, winner_idx)) = candidates.first() else {
                        break;
                    };
                    let row = &rows[winner_idx];
                    let mins = jittered_rest_minutes(
                        row.account_id.as_str(),
                        now,
                        rot.rest_min_minutes,
                        rot.rest_max_minutes,
                    );
                    let state = &mut next_states[winner_idx];
                    state.rest_started_at = Some(now);
                    state.rest_until = Some(now + Duration::minutes(mins));
                    state.rest_reason = Some(REST_REASON_ROTATIONAL.to_owned());
                    state.rest_group_id = Some(gid.to_owned());
                    tracing::info!(
                        account_id = row.account_id.as_str(),
                        group_id = gid,
                        requests_4h = row.requests_4h,
                        sessions_4h = row.effective_sessions_4h,
                        rest_minutes = mins,
                        "账号进入组内高负载软轮休（老会话继续接客，仅拦截新会话）"
                    );
                }
            }
        }
    }

    finalize_plan(rows, next_states)
}

fn finalize_plan(
    rows: &[AccountRestReconcileRow],
    next_states: Vec<AccountRestState>,
) -> AccountRestPlan {
    let mut updates = Vec::new();
    let mut bump_revision = false;
    for (row, next) in rows.iter().zip(next_states) {
        if rest_transition_changed(&row.current_state, &next) {
            bump_revision = true;
            updates.push(AccountRestStateUpdate {
                account_id: row.account_id.clone(),
                state: next,
            });
        } else if row.current_state != next {
            updates.push(AccountRestStateUpdate {
                account_id: row.account_id.clone(),
                state: next,
            });
        }
    }
    AccountRestPlan {
        updates,
        bump_revision,
    }
}
