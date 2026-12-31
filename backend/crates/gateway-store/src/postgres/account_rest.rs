//! 账号智能软休眠状态与 24h/4h 负载聚合的 PostgreSQL 读写

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use gateway_admin::{
    model::Revision as AdminRevision,
    ports::store::{
        AccountRestReconcileRow, AccountRestStateUpdate, AdminStoreError, AdminStoreErrorKind,
        AdminStoreResult,
    },
};
use gateway_core::account::{AccountRestSnapshot, AccountRestState, ProviderAccountId};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    Revision, StoreResult, admin_revision, admin_store_error,
    postgres::{bump_config_revision_in_transaction, finish_admin_transaction},
    postgres_unavailable,
};

const ENTITY: &str = "account rest state";

#[derive(sqlx::FromRow)]
struct RestStateRow {
    provider_account_id: String,
    rest_until: Option<DateTime<Utc>>,
    rest_reason: Option<String>,
    rest_group_id: Option<String>,
    rest_started_at: Option<DateTime<Utc>>,
    last_rest_ended_at: Option<DateTime<Utc>>,
    manual_resume_grace_until: Option<DateTime<Utc>>,
    breathing_grace_until: Option<DateTime<Utc>>,
    breathing_grace_kind: Option<String>,
    sessions_24h: i32,
    requests_24h: i32,
    usd_24h_micros: i64,
    requests_1h: i32,
    usd_1h_micros: i64,
}

impl From<RestStateRow> for (String, AccountRestState) {
    fn from(row: RestStateRow) -> Self {
        (
            row.provider_account_id,
            AccountRestState {
                rest_until: row.rest_until,
                rest_reason: row.rest_reason,
                rest_group_id: row.rest_group_id,
                rest_started_at: row.rest_started_at,
                last_rest_ended_at: row.last_rest_ended_at,
                manual_resume_grace_until: row.manual_resume_grace_until,
                breathing_grace_until: row.breathing_grace_until,
                breathing_grace_kind: row.breathing_grace_kind,
                sessions_24h: u32::try_from(row.sessions_24h.max(0)).unwrap_or(0),
                requests_24h: u32::try_from(row.requests_24h.max(0)).unwrap_or(0),
                usd_24h_micros: row.usd_24h_micros.max(0),
                requests_1h: u32::try_from(row.requests_1h.max(0)).unwrap_or(0),
                usd_1h_micros: row.usd_1h_micros.max(0),
            },
        )
    }
}

pub(super) async fn load_rest_states(
    tx: &mut Transaction<'_, Postgres>,
) -> StoreResult<AccountRestSnapshot> {
    let rows = sqlx::query_as::<_, RestStateRow>(
        "select provider_account_id, rest_until, rest_reason, rest_group_id,
                rest_started_at, last_rest_ended_at, manual_resume_grace_until,
                breathing_grace_until, breathing_grace_kind,
                sessions_24h, requests_24h, usd_24h_micros, requests_1h, usd_1h_micros
           from account_rest_states",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|source| postgres_unavailable("load account rest states", source))?;

    let mut states = BTreeMap::new();
    for row in rows {
        let (account_id, state) = row.into();
        if let Ok(id) = ProviderAccountId::new(account_id) {
            states.insert(id, state);
        }
    }
    Ok(AccountRestSnapshot::new(states))
}

pub(crate) async fn load_account_rest_states_pg(
    pool: &PgPool,
    account_ids: &[String],
) -> AdminStoreResult<BTreeMap<String, AccountRestState>> {
    if account_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = sqlx::query_as::<_, RestStateRow>(
        "select provider_account_id, rest_until, rest_reason, rest_group_id,
                rest_started_at, last_rest_ended_at, manual_resume_grace_until,
                breathing_grace_until, breathing_grace_kind,
                sessions_24h, requests_24h, usd_24h_micros, requests_1h, usd_1h_micros
           from account_rest_states
          where provider_account_id = any($1::text[])",
    )
    .bind(account_ids)
    .fetch_all(pool)
    .await
    .map_err(|source| {
        admin_store_error(
            ENTITY,
            postgres_unavailable("load account rest states", source),
        )
    })?;

    Ok(rows.into_iter().map(Into::into).collect())
}

#[derive(sqlx::FromRow)]
struct ReconcileSqlRow {
    id: String,
    plan_type: Option<String>,
    enabled: bool,
    credential_state: String,
    quota_access_state: String,
    quota_paused: bool,
    group_ids: Vec<String>,
    rest_until: Option<DateTime<Utc>>,
    rest_reason: Option<String>,
    rest_group_id: Option<String>,
    rest_started_at: Option<DateTime<Utc>>,
    last_rest_ended_at: Option<DateTime<Utc>>,
    manual_resume_grace_until: Option<DateTime<Utc>>,
    breathing_grace_until: Option<DateTime<Utc>>,
    breathing_grace_kind: Option<String>,
    stored_sessions_24h: i32,
    stored_requests_24h: i32,
    stored_usd_24h_micros: i64,
    stored_requests_1h: i32,
    stored_usd_1h_micros: i64,
    effective_sessions_24h: i64,
    requests_24h: i64,
    usd_24h_micros: i64,
    effective_sessions_4h: i64,
    requests_4h: i64,
    requests_1h: i64,
    usd_1h_micros: i64,
}

pub(crate) async fn load_account_rest_reconcile_rows_pg(
    pool: &PgPool,
    now: DateTime<Utc>,
    effective_session_min_turns: u32,
) -> AdminStoreResult<Vec<AccountRestReconcileRow>> {
    let min_turns = i64::from(effective_session_min_turns.max(1));
    let rows = sqlx::query_as::<_, ReconcileSqlRow>(
        "with recent as (
            select provider_account_ref as account_id,
                   started_at,
                   continuation_affinity_hash,
                   continuation_requested,
                   coalesce(cost_amount, 0) as cost_amount
              from model_requests
             where provider_account_ref is not null
               and started_at >= $1 - interval '24 hours'
         ),
         sess_24h as (
            select account_id,
                   continuation_affinity_hash,
                   count(*) as turns,
                   bool_or(continuation_requested) as has_cont
              from recent
             where continuation_affinity_hash is not null
             group by account_id, continuation_affinity_hash
         ),
         sess_4h as (
            select account_id,
                   continuation_affinity_hash,
                   count(*) as turns,
                   bool_or(continuation_requested) as has_cont
              from recent
             where continuation_affinity_hash is not null
               and started_at >= $1 - interval '4 hours'
             group by account_id, continuation_affinity_hash
         ),
         agg_req as (
            select account_id,
                   count(*)::bigint as requests_24h,
                   count(*) filter (where started_at >= $1 - interval '4 hours')::bigint as requests_4h,
                   count(*) filter (where started_at >= $1 - interval '1 hour')::bigint as requests_1h,
                   coalesce(round(sum(cost_amount) * 1000000)::bigint, 0) as usd_24h_micros,
                   coalesce(round(sum(cost_amount) filter (where started_at >= $1 - interval '1 hour') * 1000000)::bigint, 0) as usd_1h_micros
              from recent
             group by account_id
         ),
         agg_s24 as (
            select account_id,
                   count(*) filter (where turns >= $2 or has_cont)::bigint as effective_sessions_24h
              from sess_24h
             group by account_id
         ),
         agg_s4 as (
            select account_id,
                   count(*) filter (where turns >= $2 or has_cont)::bigint as effective_sessions_4h
              from sess_4h
             group by account_id
         )
         select a.id,
                a.plan_type,
                a.enabled,
                a.credential_state,
                a.quota_access_state,
                a.quota_paused,
                coalesce(
                    array(
                        select aga.account_group_id
                          from account_group_accounts aga
                          join account_groups g on g.id = aga.account_group_id
                         where aga.provider_account_id = a.id
                           and g.enabled = true
                           and upper(btrim(g.name)) <> 'ALL'
                         order by aga.account_group_id
                    ),
                    array[]::text[]
                ) as group_ids,
                rs.rest_until,
                rs.rest_reason,
                rs.rest_group_id,
                rs.rest_started_at,
                rs.last_rest_ended_at,
                rs.manual_resume_grace_until,
                rs.breathing_grace_until,
                rs.breathing_grace_kind,
                coalesce(rs.sessions_24h, 0) as stored_sessions_24h,
                coalesce(rs.requests_24h, 0) as stored_requests_24h,
                coalesce(rs.usd_24h_micros, 0) as stored_usd_24h_micros,
                coalesce(rs.requests_1h, 0) as stored_requests_1h,
                coalesce(rs.usd_1h_micros, 0) as stored_usd_1h_micros,
                coalesce(s24.effective_sessions_24h, 0)::bigint as effective_sessions_24h,
                coalesce(r.requests_24h, 0)::bigint as requests_24h,
                coalesce(r.usd_24h_micros, 0)::bigint as usd_24h_micros,
                coalesce(s4.effective_sessions_4h, 0)::bigint as effective_sessions_4h,
                coalesce(r.requests_4h, 0)::bigint as requests_4h,
                coalesce(r.requests_1h, 0)::bigint as requests_1h,
                coalesce(r.usd_1h_micros, 0)::bigint as usd_1h_micros
           from provider_accounts a
           left join account_rest_states rs on rs.provider_account_id = a.id
           left join agg_req r on r.account_id = a.id
           left join agg_s24 s24 on s24.account_id = a.id
           left join agg_s4 s4 on s4.account_id = a.id
          order by a.id",
    )
    .bind(now)
    .bind(min_turns)
    .fetch_all(pool)
    .await
    .map_err(|source| {
        admin_store_error(
            ENTITY,
            postgres_unavailable("load account rest reconcile rows", source),
        )
    })?;

    rows.into_iter()
        .map(|row| {
            let account_id = ProviderAccountId::new(row.id).map_err(|_| {
                AdminStoreError::new(
                    AdminStoreErrorKind::Invalid,
                    ENTITY,
                    "persisted provider account ID is invalid",
                )
            })?;
            let ready_healthy = row.enabled
                && row.credential_state == "ready"
                && row.quota_access_state == "allowed"
                && !row.quota_paused;
            Ok(AccountRestReconcileRow {
                account_id,
                plan_type: row.plan_type,
                enabled: row.enabled,
                ready_healthy,
                group_ids: row.group_ids,
                current_state: AccountRestState {
                    rest_until: row.rest_until,
                    rest_reason: row.rest_reason,
                    rest_group_id: row.rest_group_id,
                    rest_started_at: row.rest_started_at,
                    last_rest_ended_at: row.last_rest_ended_at,
                    manual_resume_grace_until: row.manual_resume_grace_until,
                    breathing_grace_until: row.breathing_grace_until,
                    breathing_grace_kind: row.breathing_grace_kind,
                    sessions_24h: u32::try_from(row.stored_sessions_24h.max(0)).unwrap_or(0),
                    requests_24h: u32::try_from(row.stored_requests_24h.max(0)).unwrap_or(0),
                    usd_24h_micros: row.stored_usd_24h_micros.max(0),
                    requests_1h: u32::try_from(row.stored_requests_1h.max(0)).unwrap_or(0),
                    usd_1h_micros: row.stored_usd_1h_micros.max(0),
                },
                effective_sessions_24h: u32::try_from(row.effective_sessions_24h.max(0))
                    .unwrap_or(u32::MAX),
                requests_24h: u32::try_from(row.requests_24h.max(0)).unwrap_or(u32::MAX),
                usd_24h_micros: row.usd_24h_micros.max(0),
                effective_sessions_4h: u32::try_from(row.effective_sessions_4h.max(0))
                    .unwrap_or(u32::MAX),
                requests_4h: u32::try_from(row.requests_4h.max(0)).unwrap_or(u32::MAX),
                requests_1h: u32::try_from(row.requests_1h.max(0)).unwrap_or(u32::MAX),
                usd_1h_micros: row.usd_1h_micros.max(0),
            })
        })
        .collect()
}

pub(crate) async fn apply_account_rest_updates_pg(
    pool: &PgPool,
    updates: &[AccountRestStateUpdate],
    bump_revision: bool,
) -> AdminStoreResult<Option<AdminRevision>> {
    if updates.is_empty() {
        return Ok(None);
    }
    let (transition_updates, stats_only_updates): (Vec<_>, Vec<_>) =
        updates.iter().partition(|u| u.transition_changed);

    let mut transaction = pool.begin().await.map_err(|source| {
        admin_store_error(
            ENTITY,
            postgres_unavailable("begin account rest updates", source),
        )
    })?;
    let result: StoreResult<Option<Revision>> = async {
        if bump_revision {
            sqlx::query_scalar::<_, i64>(
                "select config_revision from runtime_settings where id = 1 for update",
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|source| {
                postgres_unavailable("lock runtime settings for account rest updates", source)
            })?;
        }
        if !transition_updates.is_empty() {
            let account_ids: Vec<&str> = transition_updates
                .iter()
                .map(|u| u.account_id.as_str())
                .collect();
            let rest_untils: Vec<Option<DateTime<Utc>>> = transition_updates
                .iter()
                .map(|u| u.state.rest_until)
                .collect();
            let rest_reasons: Vec<Option<&str>> = transition_updates
                .iter()
                .map(|u| u.state.rest_reason.as_deref())
                .collect();
            let rest_group_ids: Vec<Option<&str>> = transition_updates
                .iter()
                .map(|u| u.state.rest_group_id.as_deref())
                .collect();
            let rest_started_ats: Vec<Option<DateTime<Utc>>> = transition_updates
                .iter()
                .map(|u| u.state.rest_started_at)
                .collect();
            let last_rest_ended_ats: Vec<Option<DateTime<Utc>>> = transition_updates
                .iter()
                .map(|u| u.state.last_rest_ended_at)
                .collect();
            let manual_resume_grace_untils: Vec<Option<DateTime<Utc>>> = transition_updates
                .iter()
                .map(|u| u.state.manual_resume_grace_until)
                .collect();
            let breathing_grace_untils: Vec<Option<DateTime<Utc>>> = transition_updates
                .iter()
                .map(|u| u.state.breathing_grace_until)
                .collect();
            let breathing_grace_kinds: Vec<Option<&str>> = transition_updates
                .iter()
                .map(|u| u.state.breathing_grace_kind.as_deref())
                .collect();
            let sessions_24h: Vec<i32> = transition_updates
                .iter()
                .map(|u| i32::try_from(u.state.sessions_24h).unwrap_or(i32::MAX))
                .collect();
            let requests_24h: Vec<i32> = transition_updates
                .iter()
                .map(|u| i32::try_from(u.state.requests_24h).unwrap_or(i32::MAX))
                .collect();
            let usd_24h_micros: Vec<i64> = transition_updates
                .iter()
                .map(|u| u.state.usd_24h_micros)
                .collect();
            let requests_1h: Vec<i32> = transition_updates
                .iter()
                .map(|u| i32::try_from(u.state.requests_1h).unwrap_or(i32::MAX))
                .collect();
            let usd_1h_micros: Vec<i64> = transition_updates
                .iter()
                .map(|u| u.state.usd_1h_micros)
                .collect();

            sqlx::query(
                "insert into account_rest_states (
                    provider_account_id, rest_until, rest_reason, rest_group_id,
                    rest_started_at, last_rest_ended_at, manual_resume_grace_until,
                    breathing_grace_until, breathing_grace_kind,
                    sessions_24h, requests_24h, usd_24h_micros,
                    requests_1h, usd_1h_micros, updated_at
                 )
                 select t.account_id, t.rest_until, t.rest_reason, t.rest_group_id,
                        t.rest_started_at, t.last_rest_ended_at, t.manual_resume_grace_until,
                        t.breathing_grace_until, t.breathing_grace_kind,
                        t.sessions_24h, t.requests_24h, t.usd_24h_micros,
                        t.requests_1h, t.usd_1h_micros, now()
                   from unnest(
                        $1::text[],
                        $2::timestamptz[],
                        $3::text[],
                        $4::text[],
                        $5::timestamptz[],
                        $6::timestamptz[],
                        $7::timestamptz[],
                        $8::timestamptz[],
                        $9::text[],
                        $10::int4[],
                        $11::int4[],
                        $12::int8[],
                        $13::int4[],
                        $14::int8[]
                   ) as t(
                        account_id, rest_until, rest_reason, rest_group_id,
                        rest_started_at, last_rest_ended_at, manual_resume_grace_until,
                        breathing_grace_until, breathing_grace_kind,
                        sessions_24h, requests_24h, usd_24h_micros,
                        requests_1h, usd_1h_micros
                   )
                   join provider_accounts a on a.id = t.account_id
                 on conflict (provider_account_id) do update
                    set rest_until = excluded.rest_until,
                        rest_reason = excluded.rest_reason,
                        rest_group_id = excluded.rest_group_id,
                        rest_started_at = excluded.rest_started_at,
                        last_rest_ended_at = excluded.last_rest_ended_at,
                        manual_resume_grace_until = excluded.manual_resume_grace_until,
                        breathing_grace_until = excluded.breathing_grace_until,
                        breathing_grace_kind = excluded.breathing_grace_kind,
                        sessions_24h = excluded.sessions_24h,
                        requests_24h = excluded.requests_24h,
                        usd_24h_micros = excluded.usd_24h_micros,
                        requests_1h = excluded.requests_1h,
                        usd_1h_micros = excluded.usd_1h_micros,
                        updated_at = now()",
            )
            .bind(&account_ids)
            .bind(&rest_untils)
            .bind(&rest_reasons)
            .bind(&rest_group_ids)
            .bind(&rest_started_ats)
            .bind(&last_rest_ended_ats)
            .bind(&manual_resume_grace_untils)
            .bind(&breathing_grace_untils)
            .bind(&breathing_grace_kinds)
            .bind(&sessions_24h)
            .bind(&requests_24h)
            .bind(&usd_24h_micros)
            .bind(&requests_1h)
            .bind(&usd_1h_micros)
            .execute(&mut *transaction)
            .await
            .map_err(|source| postgres_unavailable("upsert account rest states", source))?;
        }
        // 纯 60s 统计同步仅更新统计列，绝不覆盖并发手动唤醒写入的 rest_until / manual_resume_grace_until 等控制列
        if !stats_only_updates.is_empty() {
            let account_ids: Vec<&str> = stats_only_updates
                .iter()
                .map(|u| u.account_id.as_str())
                .collect();
            let sessions_24h: Vec<i32> = stats_only_updates
                .iter()
                .map(|u| i32::try_from(u.state.sessions_24h).unwrap_or(i32::MAX))
                .collect();
            let requests_24h: Vec<i32> = stats_only_updates
                .iter()
                .map(|u| i32::try_from(u.state.requests_24h).unwrap_or(i32::MAX))
                .collect();
            let usd_24h_micros: Vec<i64> = stats_only_updates
                .iter()
                .map(|u| u.state.usd_24h_micros)
                .collect();
            let requests_1h: Vec<i32> = stats_only_updates
                .iter()
                .map(|u| i32::try_from(u.state.requests_1h).unwrap_or(i32::MAX))
                .collect();
            let usd_1h_micros: Vec<i64> = stats_only_updates
                .iter()
                .map(|u| u.state.usd_1h_micros)
                .collect();

            sqlx::query(
                "insert into account_rest_states (
                    provider_account_id,
                    sessions_24h, requests_24h, usd_24h_micros,
                    requests_1h, usd_1h_micros, updated_at
                 )
                 select t.account_id,
                        t.sessions_24h, t.requests_24h, t.usd_24h_micros,
                        t.requests_1h, t.usd_1h_micros, now()
                   from unnest(
                        $1::text[],
                        $2::int4[],
                        $3::int4[],
                        $4::int8[],
                        $5::int4[],
                        $6::int8[]
                   ) as t(
                        account_id,
                        sessions_24h, requests_24h, usd_24h_micros,
                        requests_1h, usd_1h_micros
                   )
                   join provider_accounts a on a.id = t.account_id
                 on conflict (provider_account_id) do update
                    set sessions_24h = excluded.sessions_24h,
                        requests_24h = excluded.requests_24h,
                        usd_24h_micros = excluded.usd_24h_micros,
                        requests_1h = excluded.requests_1h,
                        usd_1h_micros = excluded.usd_1h_micros,
                        updated_at = now()",
            )
            .bind(&account_ids)
            .bind(&sessions_24h)
            .bind(&requests_24h)
            .bind(&usd_24h_micros)
            .bind(&requests_1h)
            .bind(&usd_1h_micros)
            .execute(&mut *transaction)
            .await
            .map_err(|source| postgres_unavailable("upsert account rest stats", source))?;
        }

        if bump_revision {
            let revision = bump_config_revision_in_transaction(&mut transaction).await?;
            Ok(Some(revision))
        } else {
            Ok(None)
        }
    }
    .await;

    finish_admin_transaction(transaction, result, "apply account rest updates")
        .await
        .map_err(|error| admin_store_error(ENTITY, error))?
        .map(admin_revision)
        .transpose()
}

pub(crate) async fn clear_account_rest_state_pg(
    pool: &PgPool,
    account_id: &ProviderAccountId,
    now: DateTime<Utc>,
    manual_resume_grace_until: DateTime<Utc>,
) -> AdminStoreResult<Option<AdminRevision>> {
    let mut transaction = pool.begin().await.map_err(|source| {
        admin_store_error(
            ENTITY,
            postgres_unavailable("begin clear account rest state", source),
        )
    })?;
    let result: StoreResult<Option<Revision>> = async {
        sqlx::query_scalar::<_, i64>(
            "select config_revision from runtime_settings where id = 1 for update",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(|source| {
            postgres_unavailable("lock runtime settings for clear account rest state", source)
        })?;

        let updated: Option<String> = sqlx::query_scalar(
            "update account_rest_states
                set rest_until = null,
                    rest_reason = null,
                    rest_group_id = null,
                    rest_started_at = null,
                    last_rest_ended_at = $2,
                    manual_resume_grace_until = $3,
                    breathing_grace_until = null,
                    breathing_grace_kind = null,
                    updated_at = now()
              where provider_account_id = $1
                and rest_until is not null
             returning provider_account_id",
        )
        .bind(account_id.as_str())
        .bind(now)
        .bind(manual_resume_grace_until)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(|source| postgres_unavailable("clear account rest state", source))?;

        if updated.is_some() {
            let revision = bump_config_revision_in_transaction(&mut transaction).await?;
            Ok(Some(revision))
        } else {
            Ok(None)
        }
    }
    .await;

    finish_admin_transaction(transaction, result, "clear account rest state")
        .await
        .map_err(|error| admin_store_error(ENTITY, error))?
        .map(admin_revision)
        .transpose()
}
