//! 账号智能软休眠（24h 分套餐/单号多维封顶 + 组内高负载 1–2h 轮休）巡检编排
//!
//! 软休眠仅在路由阶段拦截新会话，所有老会话继续由原号接客；同组全部健康号均软休眠时选号自动兜底放行。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use gateway_core::account::rest::{
    AccountRestPolicy, AccountRestState, REST_REASON_CAP_24H_REQUESTS,
    REST_REASON_CAP_24H_SESSIONS, REST_REASON_CAP_24H_USD, REST_REASON_ROTATIONAL,
};

use crate::ports::store::{AccountRestReconcileRow, AccountRestStateUpdate};

use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AccountRestPlan {
    pub updates: Vec<AccountRestStateUpdate>,
    pub bump_revision: bool,
}

impl DefaultAccountsService {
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

fn cap_breach_reason(
    row: &AccountRestReconcileRow,
    policy: &AccountRestPolicy,
) -> Option<&'static str> {
    let cap = policy.effective_cap_for(row.account_id.as_str(), row.plan_type.as_deref())?;
    if cap.effective_sessions > 0 && row.effective_sessions_24h >= cap.effective_sessions {
        return Some(REST_REASON_CAP_24H_SESSIONS);
    }
    if cap.requests > 0 && row.requests_24h >= cap.requests {
        return Some(REST_REASON_CAP_24H_REQUESTS);
    }
    if cap.usd > 0 && row.usd_24h_micros >= i64::from(cap.usd).saturating_mul(1_000_000) {
        return Some(REST_REASON_CAP_24H_USD);
    }
    None
}

fn rest_transition_changed(before: &AccountRestState, after: &AccountRestState) -> bool {
    before.rest_until != after.rest_until || before.rest_reason != after.rest_reason
}

pub(crate) fn plan_account_rest_updates(
    rows: &[AccountRestReconcileRow],
    policy: &AccountRestPolicy,
    now: DateTime<Utc>,
    allow_new_rotational: bool,
) -> AccountRestPlan {
    let mut next_states: Vec<AccountRestState> =
        rows.iter().map(|r| r.current_state.clone()).collect();

    // 1. 始终先清理已到期软休眠；若总开关关闭或账号不再健康/被豁免，立即解除软休眠防止孤儿休眠
    for (idx, row) in rows.iter().enumerate() {
        let state = &mut next_states[idx];
        state.sessions_24h = row.effective_sessions_24h;
        state.requests_24h = row.requests_24h;
        state.usd_24h_micros = row.usd_24h_micros;

        let expired = state.rest_until.is_some_and(|until| until <= now);
        let must_clear = expired
            || (state.rest_until.is_some()
                && (!policy.enabled
                    || !row.ready_healthy
                    || policy.is_account_exempt(row.account_id.as_str())));
        if must_clear {
            state.rest_until = None;
            state.rest_reason = None;
            state.rest_group_id = None;
            state.rest_started_at = None;
            if expired {
                state.last_rest_ended_at = Some(now);
            }
        }
    }

    if !policy.enabled {
        return finalize_plan(rows, next_states);
    }

    // 2. 24h 多维封顶软保护：任一维度（有效会话数 / 请求数 / USD）触线即进入 90–150m 软休眠
    for (idx, row) in rows.iter().enumerate() {
        if !row.ready_healthy || next_states[idx].is_resting_at_utc(now) {
            continue;
        }
        if let Some(reason) = cap_breach_reason(row, policy) {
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
                    let current_resting = members
                        .iter()
                        .filter(|&&idx| next_states[idx].is_resting_at_utc(now))
                        .count() as u32;
                    if current_resting >= max_resting {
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

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::account::rest::AccountRestOverride;

    #[expect(clippy::too_many_arguments, reason = "测试夹具构造单行软休眠统计")]
    fn make_row(
        id: &str,
        plan: &str,
        groups: &[&str],
        s24: u32,
        r24: u32,
        usd: i64,
        s4: u32,
        r4: u32,
    ) -> AccountRestReconcileRow {
        AccountRestReconcileRow {
            account_id: ProviderAccountId::new(id).expect("valid id"),
            plan_type: Some(plan.to_owned()),
            enabled: true,
            ready_healthy: true,
            group_ids: groups.iter().map(|g| (*g).to_owned()).collect(),
            current_state: AccountRestState::default(),
            effective_sessions_24h: s24,
            requests_24h: r24,
            usd_24h_micros: usd * 1_000_000,
            effective_sessions_4h: s4,
            requests_4h: r4,
        }
    }

    #[test]
    fn cap_24h_triggers_soft_rest_and_respects_account_exempt_override() {
        let now = Utc::now();
        let mut policy = AccountRestPolicy {
            enabled: true,
            ..Default::default()
        };
        policy.rotational_rest.enabled = false;
        policy.account_overrides.insert(
            "acct_00000000000000000000000000000002".to_owned(),
            AccountRestOverride {
                disabled: true,
                ..Default::default()
            },
        );
        let rows = vec![
            make_row(
                "acct_00000000000000000000000000000001",
                "self_serve_business_prolite",
                &["grp_00000000000000000000000000000001"],
                110,
                3000,
                800,
                20,
                500,
            ),
            make_row(
                "acct_00000000000000000000000000000002",
                "team",
                &["grp_00000000000000000000000000000001"],
                120,
                5000,
                900,
                30,
                800,
            ),
        ];
        let plan = plan_account_rest_updates(&rows, &policy, now, false);
        assert!(plan.bump_revision);
        let acct1 = plan
            .updates
            .iter()
            .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000001")
            .unwrap();
        assert_eq!(
            acct1.state.rest_reason.as_deref(),
            Some(REST_REASON_CAP_24H_SESSIONS)
        );
        assert!(acct1.state.is_resting_at_utc(now));

        let acct2 = plan
            .updates
            .iter()
            .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
            .unwrap();
        assert!(!acct2.state.is_resting_at_utc(now));
    }

    #[test]
    fn rotational_rest_triggers_on_3_accounts_skips_2_and_protects_cross_group_shared_account() {
        let now = Utc::now();
        let policy = AccountRestPolicy {
            enabled: true,
            ..Default::default()
        };
        // grp_big has 3 ready accounts: acct_shared (highest load), acct_b (2nd load), acct_c
        // grp_small has 2 ready accounts: acct_shared, acct_d -> min_active=2 forbids resting acct_shared!
        let grp_big = "grp_00000000000000000000000000000001";
        let grp_small = "grp_00000000000000000000000000000002";
        let rows = vec![
            make_row(
                "acct_00000000000000000000000000000001",
                "plus",
                &[grp_big, grp_small],
                15,
                400,
                20,
                10,
                300,
            ),
            make_row(
                "acct_00000000000000000000000000000002",
                "plus",
                &[grp_big],
                12,
                300,
                15,
                6,
                200,
            ),
            make_row(
                "acct_00000000000000000000000000000003",
                "plus",
                &[grp_big],
                5,
                100,
                5,
                2,
                50,
            ),
            make_row(
                "acct_00000000000000000000000000000004",
                "plus",
                &[grp_small],
                4,
                80,
                4,
                1,
                40,
            ),
        ];

        let plan = plan_account_rest_updates(&rows, &policy, now, true);
        assert!(plan.bump_revision);
        let resting: Vec<&str> = plan
            .updates
            .iter()
            .filter(|u| u.state.is_resting_at_utc(now))
            .map(|u| u.account_id.as_str())
            .collect();
        // acct_1 is protected because grp_small only has 2 healthy accounts, so acct_2 is chosen instead!
        assert_eq!(resting, vec!["acct_00000000000000000000000000000002"]);
        let rested = plan
            .updates
            .iter()
            .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000002")
            .unwrap();
        assert_eq!(
            rested.state.rest_reason.as_deref(),
            Some(REST_REASON_ROTATIONAL)
        );
        let mins = rested
            .state
            .rest_until
            .unwrap()
            .signed_duration_since(now)
            .num_minutes();
        assert!((60..=120).contains(&mins));
    }

    #[test]
    fn early_wake_resumes_rotational_rest_when_peer_drops() {
        let now = Utc::now();
        let policy = AccountRestPolicy {
            enabled: true,
            ..Default::default()
        };
        let grp = "grp_00000000000000000000000000000001";
        let mut resting_row = make_row(
            "acct_00000000000000000000000000000001",
            "plus",
            &[grp],
            10,
            200,
            10,
            5,
            100,
        );
        resting_row.current_state.rest_started_at = Some(now - Duration::minutes(20));
        resting_row.current_state.rest_until = Some(now + Duration::minutes(60));
        resting_row.current_state.rest_reason = Some(REST_REASON_ROTATIONAL.to_owned());
        resting_row.current_state.rest_group_id = Some(grp.to_owned());
        let active_row = make_row(
            "acct_00000000000000000000000000000002",
            "plus",
            &[grp],
            8,
            150,
            8,
            3,
            80,
        );
        // Only 1 active + 1 resting (< min_active_accounts = 2) -> must wake acct_1 immediately!
        let plan = plan_account_rest_updates(&[resting_row, active_row], &policy, now, false);
        assert!(plan.bump_revision);
        let woken = plan
            .updates
            .iter()
            .find(|u| u.account_id.as_str() == "acct_00000000000000000000000000000001")
            .unwrap();
        assert!(!woken.state.is_resting_at_utc(now));
        assert_eq!(woken.state.last_rest_ended_at, Some(now));
    }

    #[test]
    fn disabling_policy_clears_active_rest_states() {
        let now = Utc::now();
        let policy = AccountRestPolicy::default(); // enabled = false
        let mut row = make_row(
            "acct_00000000000000000000000000000001",
            "plus",
            &[],
            10,
            200,
            10,
            0,
            0,
        );
        row.current_state.rest_until = Some(now + Duration::minutes(40));
        row.current_state.rest_reason = Some(REST_REASON_ROTATIONAL.to_owned());

        let plan = plan_account_rest_updates(&[row], &policy, now, false);
        assert!(plan.bump_revision);
        assert!(!plan.updates[0].state.is_resting_at_utc(now));
    }
}
