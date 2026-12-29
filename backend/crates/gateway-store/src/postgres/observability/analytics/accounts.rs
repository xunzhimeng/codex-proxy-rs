//! 账号用量复用汇总并补齐未投影源版本，保持同步查询的精确窗口口径

use super::query::{bucket_plan_from_dirty, complete_quarter_bounds, push_summary_buckets};
use super::*;
use gateway_admin::model::{
    account_groups::AccountGroupUsage,
    accounts::{
        AccountCost, AccountModelUsage, AccountUsage, AccountUsageWindowQuery,
        AccountUsageWindowResult,
    },
};

type AccountStates = BTreeMap<(String, String), MetricState>;
type BatchedWindowStates = BTreeMap<(i32, String), MetricState>;

struct QuotaWindowTarget {
    id: i32,
    account_id: String,
    range: ObservabilityRange,
}

type WindowSlice<'a> = (i32, &'a str, DateTime<Utc>, DateTime<Utc>);

#[derive(Clone, Copy)]
enum QuotaBoundary {
    Start,
    End,
}

fn push_quota_boundary(
    query: &mut QueryBuilder<Postgres>,
    range: ObservabilityRange,
    account_ids: &[String],
    boundary: QuotaBoundary,
) {
    query
        .push(" where mr.provider_account_ref=any(")
        .push_bind(account_ids)
        .push("::text[]) and mr.outcome <> 'running' and mr.completed_at is not null");
    match boundary {
        QuotaBoundary::Start => {
            query
                .push(" and mr.started_at < ")
                .push_bind(range.start)
                .push(" and mr.completed_at >= ")
                .push_bind(range.start)
                .push(" and mr.completed_at < ")
                .push_bind(range.end);
        }
        QuotaBoundary::End => {
            query
                .push(" and mr.started_at >= ")
                .push_bind(range.start)
                .push(" and mr.started_at < ")
                .push_bind(range.end)
                .push(" and mr.completed_at >= ")
                .push_bind(range.end);
        }
    }
}

impl AnalyticsSnapshot<'_> {
    pub(crate) async fn account_usage_states(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
    ) -> StoreResult<AccountStates> {
        self.account_states(range, account_ids, true).await
    }

    async fn account_states(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
        by_model: bool,
    ) -> StoreResult<AccountStates> {
        let native = self
            .native_account_states(range, account_ids, by_model)
            .await?;
        self.merge_account_contributions(range, account_ids, by_model, native)
            .await
    }

    async fn merge_account_contributions(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
        by_model: bool,
        native: AccountStates,
    ) -> StoreResult<AccountStates> {
        let mut states = BTreeMap::new();
        for (key, value) in native {
            states.insert(
                (
                    range.start,
                    serde_json::to_string(&key)
                        .map_err(|_| invalid("encode aggregate account key"))?,
                ),
                value,
            );
        }
        let filter = UsageRecordFilter::default();
        self.merge_contributions(
            super::contributions::ContributionQuery {
                range,
                filter: &filter,
                dimension: None,
                granularity: None,
                timezone: Default::default(),
                account_models: Some(by_model),
                selection: super::query::ReadSelection {
                    distributions: super::query::DistributionRead::None,
                    costs: true,
                    keys: Some(account_ids),
                    counters: None,
                    distribution_names: None,
                },
            },
            &mut states,
        )
        .await?;
        states
            .into_iter()
            .map(|((_, key), value)| {
                Ok((
                    serde_json::from_str(&key)
                        .map_err(|_| invalid("decode aggregate account key"))?,
                    value,
                ))
            })
            .collect()
    }

    async fn quota_window_states(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
    ) -> StoreResult<AccountStates> {
        let mut states = self.native_account_states(range, account_ids, true).await?;
        // 时间桶按请求开始时间构建，额度窗口只校正跨边界的已完成请求
        let incoming = self
            .quota_boundary_states(range, account_ids, QuotaBoundary::Start)
            .await?;
        merge_account_states(&mut states, incoming)?;
        let outgoing = self
            .quota_boundary_states(range, account_ids, QuotaBoundary::End)
            .await?;
        for ((account, model), previous) in outgoing {
            let state = states
                .get_mut(&(account.clone(), model.clone()))
                .ok_or_else(|| invalid("quota boundary state is missing"))?;
            let rebuild = incremental::subtract(state, &previous, &MetricState::default())?;
            if state.count("request_count") == 0 {
                *state = MetricState::default();
            } else if rebuild {
                // 极值和币种存在性不能相减，只重读发生撤销的账号模型
                let statement = format!(
                    "select max(mr.started_at) as last_used_at,array_agg(distinct mr.cost_currency) filter(where mr.cost_currency is not null and mr.cost_amount is not null) as currencies
                     from model_requests mr where mr.provider_account_ref=$1 and coalesce(mr.upstream_model_id,mr.requested_model_id,'')=$2
                     and mr.completed_at >= $3 and mr.completed_at < $4 and mr.recovered_at is null and {}",
                    completed_usage_fact_predicate("mr")
                );
                let row = sqlx::query(sqlx::AssertSqlSafe(statement))
                    .bind(&account)
                    .bind(&model)
                    .bind(range.start)
                    .bind(range.end)
                    .fetch_one(&mut *self.tx)
                    .await
                    .map_err(|error| postgres_unavailable("repair quota window extrema", error))?;
                state.last_used_at = get(&row, "last_used_at")?;
                let currencies =
                    get::<Option<Vec<String>>>(&row, "currencies")?.unwrap_or_default();
                state
                    .costs
                    .retain(|currency, _| currencies.contains(currency));
            }
        }
        states.retain(|_, state| state.count("request_count") > 0);
        self.merge_account_contributions(range, account_ids, true, states)
            .await
    }

    async fn quota_boundary_states(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
        boundary: QuotaBoundary,
    ) -> StoreResult<AccountStates> {
        let indexed = !self.status.building && self.projection_covers(range);
        let has_pending = if indexed {
            self.has_pending_requests().await?
        } else {
            false
        };
        let mut query = QueryBuilder::<Postgres>::new("");
        if indexed {
            // 完整投影用完成时间索引定位跨界 ID，再合并尚未投影的新版本
            // 源表只按 ID 回读，避免每个额度窗口重新扫描账号的全部历史
            // 待投影队列在保留期批量删除时可能积压大量无关或已删除 ID，在 UNION 分支内先按源表边界收窄
            query.push("with boundary_requests as (select mr.id from request_analytics_facts mr");
            push_quota_boundary(&mut query, range, account_ids, boundary);
            if has_pending {
                query.push(
                    " union select mr.id from model_requests mr join request_analytics_pending_requests p on p.request_id=mr.id",
                );
                push_quota_boundary(&mut query, range, account_ids, boundary);
            }
            query.push(") ");
        }
        query.push(usage_fact_aggregate_sql("model_requests", true));
        if indexed {
            query.push(" join boundary_requests b on b.id=mr.id");
        }
        push_quota_boundary(&mut query, range, account_ids, boundary);
        push_unrecovered_request_filter(&mut query, "mr");
        query.push(" group by mr.provider_account_ref,mr.cost_currency,coalesce(mr.upstream_model_id,mr.requested_model_id,'')");
        let rows = query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| postgres_unavailable("read quota completion boundaries", error))?;
        let mut states = BTreeMap::new();
        merge_account_rows(&mut states, rows)?;
        Ok(states)
    }

    async fn native_account_states(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
        by_model: bool,
    ) -> StoreResult<AccountStates> {
        if account_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        // 原同步接口在首次回填期间仍可查询；只有完整覆盖的区间才允许用汇总替代源事实
        if !self.projection_covers(range) {
            return self
                .account_fact_states("model_requests", range, account_ids, false, by_model)
                .await;
        }
        let retained_counter = if by_model {
            "request_count"
        } else {
            "completed_request_count"
        };
        let mut states = BTreeMap::new();
        // 排序与分组费用只需要账号总量，不额外展开模型维度
        let (collection, model) = if by_model {
            (
                "account_model",
                "coalesce(nullif(dimensions[4],''),dimensions[3])",
            )
        } else {
            ("account", "''::text")
        };
        let BucketPlan {
            hours,
            quarters,
            spans,
        } = self.bucket_plan(range, true).await?;
        for (table, buckets) in [
            ("request_analytics_1h", hours),
            ("request_analytics_15m", quarters),
        ] {
            if buckets.is_empty() {
                continue;
            }
            let mut query = QueryBuilder::<Postgres>::new(format!(
                "with selected as materialized (select dimensions[1] as account_id,{model} as model,outcome,counts,costs,last_used_at from {table} a where collection='{collection}' and schema_version="
            ));
            query
                .push_bind(SCHEMA_VERSION)
                .push(" and histogram_version=")
                .push_bind(HISTOGRAM_VERSION)
                .push(" and dimensions[1]=any(")
                .push_bind(account_ids)
                .push("::text[])");
            push_summary_buckets(&mut query, &buckets);
            let counters = usage_counter_names(by_model);
            let totals = counters
                .iter()
                .map(|name| format!("'{name}',{}", aggregate::summary_counter_sql(name, true)))
                .collect::<Vec<_>>()
                .join(",");
            // 每行一次展开指标，避免对可能位于 TOAST 的同一 JSON 反复解码
            query.push(format!(
                "), totals as (select account_id,model,jsonb_build_object({totals}) as counts,max(last_used_at) as last_used_at from selected cross join lateral jsonb_to_record(counts) as metric({}) group by account_id,model),
                currencies as (select account_id,model,c.key,sum(c.value::numeric)::text as amount from selected cross join lateral jsonb_each_text(costs) c where c.key not in ('standard_usd','no_cache_usd') group by account_id,model,c.key),
                costs as (select account_id,model,jsonb_object_agg(key,amount) as costs from currencies group by account_id,model)
                select totals.*,coalesce(costs.costs,'{{}}'::jsonb) as costs,'{{}}'::jsonb as distributions from totals left join costs using(account_id,model)",
                counters.iter().map(|name| format!("{name} numeric")).collect::<Vec<_>>().join(",")
            ));
            let rows = query
                .build()
                .fetch_all(&mut *self.tx)
                .await
                .map_err(|error| {
                    postgres_unavailable("aggregate account usage summaries", error)
                })?;
            merge_account_rows(&mut states, rows)?;
        }
        for (start, end) in spans {
            let boundary = self
                .account_fact_states(
                    "request_analytics_facts",
                    ObservabilityRange { start, end },
                    account_ids,
                    false,
                    by_model,
                )
                .await?;
            merge_account_states(&mut states, boundary)?;
        }
        if !self.has_pending_requests().await? {
            states.retain(|_, state| state.count(retained_counter) > 0);
            return Ok(states);
        }
        let old = self
            .account_fact_states(
                "request_analytics_facts",
                range,
                account_ids,
                true,
                by_model,
            )
            .await?;
        let current = self
            .account_fact_states("model_requests", range, account_ids, true, by_model)
            .await?;
        let mut repair = BTreeSet::new();
        for (key, previous) in old {
            let state = states.entry(key.clone()).or_default();
            for (name, count) in &previous.counts {
                let value = state.counts.entry(name.clone()).or_default();
                *value = value
                    .checked_sub(*count)
                    .ok_or_else(|| invalid("account usage pending counter underflow"))?;
            }
            for (currency, amount) in &previous.costs {
                let before = state
                    .costs
                    .get(currency)
                    .ok_or_else(|| invalid("account usage pending cost is missing"))?;
                let before = before
                    .parse::<gateway_core::metering::Decimal>()
                    .map_err(|_| invalid("invalid account cost"))?;
                let removed = amount
                    .parse::<gateway_core::metering::Decimal>()
                    .map_err(|_| invalid("invalid pending account cost"))?;
                let difference = before
                    .scaled()
                    .checked_sub(removed.scaled())
                    .ok_or_else(|| invalid("account usage pending cost underflow"))?;
                let value = gateway_core::metering::Decimal::from_scaled(difference)
                    .map_err(|_| invalid("invalid account cost difference"))?;
                state.costs.insert(currency.clone(), value.canonical());
            }
            // 失败终态没有用量极值，更新它们只需调整计数
            if previous.last_used_at().is_some() {
                repair.insert(key);
            }
        }
        merge_account_states(&mut states, current)?;
        // 撤销最大值不能用减法；只对发生源版本替换的账号模型做索引定位
        let completed = completed_usage_fact_predicate("mr");
        for (account, model) in repair {
            let state = states
                .get_mut(&(account.clone(), model.clone()))
                .ok_or_else(|| invalid("pending account state disappeared"))?;
            if state.count(retained_counter) == 0 {
                *state = MetricState::default();
                continue;
            }
            let statement = format!(
                "select started_at from model_requests mr where provider_account_ref=$1 and ($2::text is null or coalesce(upstream_model_id,requested_model_id,'')=$2) and started_at >= $3 and started_at < $4 and {completed} and mr.recovered_at is null order by started_at desc,id desc limit 1"
            );
            state.last_used_at = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                .bind(&account)
                .bind(by_model.then_some(&model))
                .bind(range.start)
                .bind(range.end)
                .fetch_optional(&mut *self.tx)
                .await
                .map_err(|error| postgres_unavailable("repair account latest usage", error))?;
            let zero_currencies = state
                .costs
                .iter()
                .filter(|(_, amount)| amount.as_str() == "0")
                .map(|(currency, _)| currency.clone())
                .collect::<Vec<_>>();
            for currency in zero_currencies {
                let statement = format!(
                    "select exists(select 1 from model_requests mr where provider_account_ref=$1 and ($2::text is null or coalesce(upstream_model_id,requested_model_id,'')=$2) and started_at >= $3 and started_at < $4 and {completed} and mr.recovered_at is null and cost_currency=$5 and cost_amount is not null)"
                );
                let exists: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                    .bind(&account)
                    .bind(by_model.then_some(&model))
                    .bind(range.start)
                    .bind(range.end)
                    .bind(&currency)
                    .fetch_one(&mut *self.tx)
                    .await
                    .map_err(|error| postgres_unavailable("repair account cost coverage", error))?;
                if !exists {
                    state.costs.remove(&currency);
                }
            }
        }
        states.retain(|_, state| state.count(retained_counter) > 0);
        Ok(states)
    }

    pub(super) async fn has_pending_requests(&mut self) -> StoreResult<bool> {
        if let Some(cached) = self.has_pending {
            return Ok(cached);
        }
        let exists = if self.status.oldest_pending_at.is_none() {
            false
        } else {
            sqlx::query_scalar("select exists(select 1 from request_analytics_pending_requests)")
                .fetch_one(&mut *self.tx)
                .await
                .map_err(|error| postgres_unavailable("check pending account usage", error))?
        };
        self.has_pending = Some(exists);
        Ok(exists)
    }

    pub(super) fn projection_covers(&self, range: ObservabilityRange) -> bool {
        self.status.schema_version == SCHEMA_VERSION as u32
            && self.status.histogram_version == HISTOGRAM_VERSION as u32
            && (!self.status.building
                || (self
                    .status
                    .coverage_start
                    .is_some_and(|start| range.start >= start)
                    && self.status.coverage_end.is_some()))
    }

    pub(crate) async fn account_request_counts(
        &mut self,
        range: ObservabilityRange,
        account_ids: &[String],
    ) -> StoreResult<BTreeMap<(String, i64), u64>> {
        if account_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut counts = BTreeMap::new();
        // 公开小时图采用 UTC 整点；非整刻内部窗口直接在源表按相对小时分组
        if !self.projection_covers(range)
            || range.start.timestamp().rem_euclid(900) != 0
            || range.start.timestamp_subsec_nanos() != 0
        {
            let rows = self
                .account_request_fact_counts(
                    "model_requests",
                    range,
                    range.start,
                    account_ids,
                    false,
                )
                .await?;
            merge_request_counts(&mut counts, rows, false)?;
            return Ok(counts);
        }
        let BucketPlan {
            hours,
            quarters,
            spans,
        } = self
            .bucket_plan(range, range.start.timestamp().rem_euclid(3600) == 0)
            .await?;
        for (table, buckets) in [
            ("request_analytics_1h", hours),
            ("request_analytics_15m", quarters),
        ] {
            if buckets.is_empty() {
                continue;
            }
            let mut query = QueryBuilder::<Postgres>::new(
                "select dimensions[1] as account_id,floor(extract(epoch from (bucket_start-",
            );
            query.push_bind(range.start).push("::timestamptz))/3600)::bigint as bucket_index,coalesce(sum((counts->>'completed_request_count')::bigint),0)::bigint as request_count from ")
                .push(table).push(" a where collection='account' and schema_version=").push_bind(SCHEMA_VERSION)
                .push(" and histogram_version=").push_bind(HISTOGRAM_VERSION).push(" and dimensions[1]=any(").push_bind(account_ids).push("::text[])");
            push_summary_buckets(&mut query, &buckets);
            query.push(" group by dimensions[1],bucket_index");
            let rows = query
                .build()
                .fetch_all(&mut *self.tx)
                .await
                .map_err(|error| {
                    postgres_unavailable("read account hourly request summaries", error)
                })?;
            merge_request_counts(&mut counts, rows, false)?;
        }
        for (start, end) in spans {
            let rows = self
                .account_request_fact_counts(
                    "request_analytics_facts",
                    ObservabilityRange { start, end },
                    range.start,
                    account_ids,
                    false,
                )
                .await?;
            merge_request_counts(&mut counts, rows, false)?;
        }
        if self.has_pending_requests().await? {
            let old = self
                .account_request_fact_counts(
                    "request_analytics_facts",
                    range,
                    range.start,
                    account_ids,
                    true,
                )
                .await?;
            merge_request_counts(&mut counts, old, true)?;
            let current = self
                .account_request_fact_counts(
                    "model_requests",
                    range,
                    range.start,
                    account_ids,
                    true,
                )
                .await?;
            merge_request_counts(&mut counts, current, false)?;
        }
        Ok(counts)
    }

    async fn account_request_fact_counts(
        &mut self,
        table: &'static str,
        range: ObservabilityRange,
        origin: DateTime<Utc>,
        account_ids: &[String],
        pending_only: bool,
    ) -> StoreResult<Vec<sqlx::postgres::PgRow>> {
        let mut query = QueryBuilder::<Postgres>::new(
            "select mr.provider_account_ref as account_id,floor(extract(epoch from (mr.started_at-",
        );
        query.push_bind(origin).push("::timestamptz))/3600)::bigint as bucket_index,count(*)::bigint as request_count from ").push(table).push(" mr");
        if pending_only {
            query.push(" join request_analytics_pending_requests p on p.request_id=mr.id");
        }
        query
            .push(" where mr.provider_account_ref=any(")
            .push_bind(account_ids)
            .push("::text[]) and mr.started_at >= ")
            .push_bind(range.start)
            .push(" and mr.started_at < ")
            .push_bind(range.end);
        push_completed_usage_fact_filter(&mut query, "mr");
        query.push(" group by mr.provider_account_ref,bucket_index");
        query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| {
                postgres_unavailable("aggregate account hourly request boundaries", error)
            })
    }

    async fn account_fact_states(
        &mut self,
        table: &'static str,
        range: ObservabilityRange,
        account_ids: &[String],
        pending_only: bool,
        by_model: bool,
    ) -> StoreResult<AccountStates> {
        let mut query = QueryBuilder::<Postgres>::new(usage_fact_aggregate_sql(table, by_model));
        if pending_only {
            query.push(
                " join request_analytics_pending_requests pending on pending.request_id=mr.id",
            );
        }
        query
            .push(" where mr.provider_account_ref=any(")
            .push_bind(account_ids)
            .push("::text[]) and mr.started_at >= ")
            .push_bind(range.start)
            .push(" and mr.started_at < ")
            .push_bind(range.end);
        if !by_model {
            push_completed_usage_fact_filter(&mut query, "mr");
        }
        push_unrecovered_request_filter(&mut query, "mr");
        query.push(" group by mr.provider_account_ref,mr.cost_currency");
        if by_model {
            query.push(",coalesce(mr.upstream_model_id,mr.requested_model_id,'')");
        }
        let rows = query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| postgres_unavailable("aggregate account usage facts", error))?;
        let mut states = BTreeMap::new();
        merge_account_rows(&mut states, rows)?;
        Ok(states)
    }

    async fn batched_quota_window_states(
        &mut self,
        targets: &[QuotaWindowTarget],
    ) -> StoreResult<BatchedWindowStates> {
        if targets.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut min_complete: Option<DateTime<Utc>> = None;
        let mut max_complete: Option<DateTime<Utc>> = None;
        for target in targets {
            let (complete_start, complete_end) = complete_quarter_bounds(target.range)?;
            if complete_start < complete_end {
                min_complete =
                    Some(min_complete.map_or(complete_start, |prev| prev.min(complete_start)));
                max_complete =
                    Some(max_complete.map_or(complete_end, |prev| prev.max(complete_end)));
            }
        }
        // 整批只查一次待重建桶，再在内存中为每个额度窗口切分互斥的小时、十五分钟与边际事实区间
        let dirty = if let (Some(start), Some(end)) = (min_complete, max_complete) {
            sqlx::query_scalar(
                "select bucket_start from request_analytics_pending_buckets where bucket_start >= $1 and bucket_start < $2 order by bucket_start",
            )
            .bind(start)
            .bind(end)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| postgres_unavailable("plan batched account usage spans", error))?
        } else {
            Vec::new()
        };
        let mut hour_slices = Vec::new();
        let mut quarter_slices = Vec::new();
        let mut span_slices = Vec::new();
        for target in targets {
            let BucketPlan {
                hours,
                quarters,
                spans,
            } = bucket_plan_from_dirty(target.range, true, &dirty)?;
            for bucket in hours {
                hour_slices.push((
                    target.id,
                    target.account_id.as_str(),
                    bucket.start,
                    bucket.end,
                ));
            }
            for bucket in quarters {
                quarter_slices.push((
                    target.id,
                    target.account_id.as_str(),
                    bucket.start,
                    bucket.end,
                ));
            }
            for (start, end) in spans {
                span_slices.push((target.id, target.account_id.as_str(), start, end));
            }
        }
        let mut states = BTreeMap::new();
        self.batched_rollup_states("request_analytics_1h", &hour_slices, &mut states)
            .await?;
        self.batched_rollup_states("request_analytics_15m", &quarter_slices, &mut states)
            .await?;
        if !span_slices.is_empty() {
            let edge = self
                .batched_fact_states("request_analytics_facts", &span_slices, false)
                .await?;
            merge_batched_states(&mut states, edge)?;
        }
        let full_slices: Vec<WindowSlice<'_>> = targets
            .iter()
            .map(|target| {
                (
                    target.id,
                    target.account_id.as_str(),
                    target.range.start,
                    target.range.end,
                )
            })
            .collect();
        let has_pending = self.has_pending_requests().await?;
        if has_pending {
            let old = self
                .batched_fact_states("request_analytics_facts", &full_slices, true)
                .await?;
            let current = self
                .batched_fact_states("model_requests", &full_slices, true)
                .await?;
            let mut repair = BTreeSet::new();
            for ((win_id, model), previous) in old {
                let state = states.entry((win_id, model.clone())).or_default();
                for (name, count) in &previous.counts {
                    let value = state.counts.entry(name.clone()).or_default();
                    *value = value
                        .checked_sub(*count)
                        .ok_or_else(|| invalid("account usage pending counter underflow"))?;
                }
                for (currency, amount) in &previous.costs {
                    let before = state
                        .costs
                        .get(currency)
                        .ok_or_else(|| invalid("account usage pending cost is missing"))?;
                    let before = before
                        .parse::<gateway_core::metering::Decimal>()
                        .map_err(|_| invalid("invalid account cost"))?;
                    let removed = amount
                        .parse::<gateway_core::metering::Decimal>()
                        .map_err(|_| invalid("invalid pending account cost"))?;
                    let difference = before
                        .scaled()
                        .checked_sub(removed.scaled())
                        .ok_or_else(|| invalid("account usage pending cost underflow"))?;
                    let value = gateway_core::metering::Decimal::from_scaled(difference)
                        .map_err(|_| invalid("invalid account cost difference"))?;
                    state.costs.insert(currency.clone(), value.canonical());
                }
                if previous.last_used_at().is_some() {
                    repair.insert((win_id, model));
                }
            }
            merge_batched_states(&mut states, current)?;
            let completed = completed_usage_fact_predicate("mr");
            for (win_id, model) in repair {
                let target = targets
                    .get(usize::try_from(win_id).unwrap_or(usize::MAX))
                    .ok_or_else(|| invalid("batched window target index out of range"))?;
                let state = states
                    .get_mut(&(win_id, model.clone()))
                    .ok_or_else(|| invalid("pending account state disappeared"))?;
                if state.count("request_count") == 0 {
                    *state = MetricState::default();
                    continue;
                }
                let statement = format!(
                    "select started_at from model_requests mr where provider_account_ref=$1 and coalesce(upstream_model_id,requested_model_id,'')=$2 and started_at >= $3 and started_at < $4 and {completed} and mr.recovered_at is null order by started_at desc,id desc limit 1"
                );
                state.last_used_at = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                    .bind(&target.account_id)
                    .bind(&model)
                    .bind(target.range.start)
                    .bind(target.range.end)
                    .fetch_optional(&mut *self.tx)
                    .await
                    .map_err(|error| postgres_unavailable("repair account latest usage", error))?;
                let zero_currencies = state
                    .costs
                    .iter()
                    .filter(|(_, amount)| amount.as_str() == "0")
                    .map(|(currency, _)| currency.clone())
                    .collect::<Vec<_>>();
                for currency in zero_currencies {
                    let statement = format!(
                        "select exists(select 1 from model_requests mr where provider_account_ref=$1 and coalesce(upstream_model_id,requested_model_id,'')=$2 and started_at >= $3 and started_at < $4 and {completed} and mr.recovered_at is null and cost_currency=$5 and cost_amount is not null)"
                    );
                    let exists: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                        .bind(&target.account_id)
                        .bind(&model)
                        .bind(target.range.start)
                        .bind(target.range.end)
                        .bind(&currency)
                        .fetch_one(&mut *self.tx)
                        .await
                        .map_err(|error| {
                            postgres_unavailable("repair account cost coverage", error)
                        })?;
                    if !exists {
                        state.costs.remove(&currency);
                    }
                }
            }
        }
        states.retain(|_, state| state.count("request_count") > 0);
        // 时间桶按请求开始时间构建，整批一次性校正所有额度窗口的跨界已完成请求
        let incoming = self
            .batched_quota_boundary_states(targets, QuotaBoundary::Start, has_pending)
            .await?;
        merge_batched_states(&mut states, incoming)?;
        let outgoing = self
            .batched_quota_boundary_states(targets, QuotaBoundary::End, has_pending)
            .await?;
        for ((win_id, model), previous) in outgoing {
            let target = targets
                .get(usize::try_from(win_id).unwrap_or(usize::MAX))
                .ok_or_else(|| invalid("batched window target index out of range"))?;
            let state = states
                .get_mut(&(win_id, model.clone()))
                .ok_or_else(|| invalid("quota boundary state is missing"))?;
            let rebuild = incremental::subtract(state, &previous, &MetricState::default())?;
            if state.count("request_count") == 0 {
                *state = MetricState::default();
            } else if rebuild {
                let statement = format!(
                    "select max(mr.started_at) as last_used_at,array_agg(distinct mr.cost_currency) filter(where mr.cost_currency is not null and mr.cost_amount is not null) as currencies
                     from model_requests mr where mr.provider_account_ref=$1 and coalesce(mr.upstream_model_id,mr.requested_model_id,'')=$2
                     and mr.completed_at >= $3 and mr.completed_at < $4 and mr.recovered_at is null and {}",
                    completed_usage_fact_predicate("mr")
                );
                let row = sqlx::query(sqlx::AssertSqlSafe(statement))
                    .bind(&target.account_id)
                    .bind(&model)
                    .bind(target.range.start)
                    .bind(target.range.end)
                    .fetch_one(&mut *self.tx)
                    .await
                    .map_err(|error| postgres_unavailable("repair quota window extrema", error))?;
                state.last_used_at = get(&row, "last_used_at")?;
                let currencies =
                    get::<Option<Vec<String>>>(&row, "currencies")?.unwrap_or_default();
                state
                    .costs
                    .retain(|currency, _| currencies.contains(currency));
            }
        }
        states.retain(|_, state| state.count("request_count") > 0);
        self.merge_batched_account_contributions(targets, &mut states)
            .await?;
        Ok(states)
    }

    async fn batched_rollup_states(
        &mut self,
        table: &'static str,
        slices: &[WindowSlice<'_>],
        states: &mut BatchedWindowStates,
    ) -> StoreResult<()> {
        if slices.is_empty() {
            return Ok(());
        }
        let mut win_ids = Vec::with_capacity(slices.len());
        let mut account_ids = Vec::with_capacity(slices.len());
        let mut starts = Vec::with_capacity(slices.len());
        let mut ends = Vec::with_capacity(slices.len());
        for &(win_id, account_id, start, end) in slices {
            win_ids.push(win_id);
            account_ids.push(account_id);
            starts.push(start);
            ends.push(end);
        }
        let counters = usage_counter_names(true);
        let totals = counters
            .iter()
            .map(|name| format!("'{name}',{}", aggregate::summary_counter_sql(name, true)))
            .collect::<Vec<_>>()
            .join(",");
        let record_cols = counters
            .iter()
            .map(|name| format!("{name} numeric"))
            .collect::<Vec<_>>()
            .join(",");
        let mut query = QueryBuilder::<Postgres>::new(
            "with targets(win_id,account_id,range_start,range_end) as (select * from unnest(",
        );
        query
            .push_bind(win_ids)
            .push("::int4[],")
            .push_bind(account_ids)
            .push("::text[],")
            .push_bind(starts)
            .push("::timestamptz[],")
            .push_bind(ends)
            .push(format!(
                "::timestamptz[])), selected as materialized (select t.win_id,a.dimensions[1] as account_id,coalesce(nullif(a.dimensions[4],''),a.dimensions[3]) as model,a.outcome,a.counts,a.costs,a.last_used_at from targets t join {table} a on a.collection='account_model' and a.schema_version="
            ))
            .push_bind(SCHEMA_VERSION)
            .push(" and a.histogram_version=")
            .push_bind(HISTOGRAM_VERSION)
            .push(" and a.dimensions[1]=t.account_id and a.bucket_start >= t.range_start and a.bucket_start < t.range_end), totals as (select win_id,account_id,model,jsonb_build_object(")
            .push(totals)
            .push(") as counts,max(last_used_at) as last_used_at from selected cross join lateral jsonb_to_record(counts) as metric(")
            .push(record_cols)
            .push(") group by win_id,account_id,model), currencies as (select win_id,account_id,model,c.key,sum(c.value::numeric)::text as amount from selected cross join lateral jsonb_each_text(costs) c where c.key not in ('standard_usd','no_cache_usd') group by win_id,account_id,model,c.key), costs as (select win_id,account_id,model,jsonb_object_agg(key,amount) as costs from currencies group by win_id,account_id,model) select totals.*,coalesce(costs.costs,'{}'::jsonb) as costs,'{}'::jsonb as distributions from totals left join costs using(win_id,account_id,model)");
        let rows = query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| {
                postgres_unavailable("aggregate batched account usage summaries", error)
            })?;
        merge_batched_rows(states, rows)
    }

    async fn batched_fact_states(
        &mut self,
        table: &'static str,
        slices: &[WindowSlice<'_>],
        pending_only: bool,
    ) -> StoreResult<BatchedWindowStates> {
        if slices.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut win_ids = Vec::with_capacity(slices.len());
        let mut account_ids = Vec::with_capacity(slices.len());
        let mut starts = Vec::with_capacity(slices.len());
        let mut ends = Vec::with_capacity(slices.len());
        for &(win_id, account_id, start, end) in slices {
            win_ids.push(win_id);
            account_ids.push(account_id);
            starts.push(start);
            ends.push(end);
        }
        let (model, counters, completed) = usage_fact_aggregate_parts(true);
        let mut query = QueryBuilder::<Postgres>::new(
            "with targets(win_id,account_id,range_start,range_end) as (select * from unnest(",
        );
        query
            .push_bind(win_ids)
            .push("::int4[],")
            .push_bind(account_ids)
            .push("::text[],")
            .push_bind(starts)
            .push("::timestamptz[],")
            .push_bind(ends)
            .push(format!(
                "::timestamptz[])) select t.win_id,mr.provider_account_ref as account_id,{model} as model,
                jsonb_build_object({counters}) as counts,case when mr.cost_currency is not null and sum(mr.cost_amount) filter(where is_completed_usage) is not null
                  then jsonb_build_object(mr.cost_currency,(sum(mr.cost_amount) filter(where is_completed_usage))::text) else '{{}}'::jsonb end as costs,
                '{{}}'::jsonb as distributions,max(mr.started_at) filter(where is_completed_usage) as last_used_at
                from targets t join (select mr.*,coalesce(({completed}),false) as is_completed_usage from {table} mr) mr
                  on mr.provider_account_ref=t.account_id and mr.started_at >= t.range_start and mr.started_at < t.range_end"
            ));
        if pending_only {
            query.push(
                " join request_analytics_pending_requests pending on pending.request_id=mr.id",
            );
        }
        query.push(" where true");
        push_unrecovered_request_filter(&mut query, "mr");
        query.push(
            " group by t.win_id,mr.provider_account_ref,mr.cost_currency,coalesce(mr.upstream_model_id,mr.requested_model_id,'')",
        );
        let rows = query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| {
                postgres_unavailable("aggregate batched account usage facts", error)
            })?;
        let mut states = BTreeMap::new();
        merge_batched_rows(&mut states, rows)?;
        Ok(states)
    }

    async fn batched_quota_boundary_states(
        &mut self,
        targets: &[QuotaWindowTarget],
        boundary: QuotaBoundary,
        has_pending: bool,
    ) -> StoreResult<BatchedWindowStates> {
        let mut win_ids = Vec::with_capacity(targets.len());
        let mut account_ids = Vec::with_capacity(targets.len());
        let mut starts = Vec::with_capacity(targets.len());
        let mut ends = Vec::with_capacity(targets.len());
        for target in targets {
            win_ids.push(target.id);
            account_ids.push(target.account_id.as_str());
            starts.push(target.range.start);
            ends.push(target.range.end);
        }
        let boundary_pred = match boundary {
            QuotaBoundary::Start => {
                "mr.started_at < t.range_start and mr.completed_at >= t.range_start and mr.completed_at < t.range_end"
            }
            QuotaBoundary::End => {
                "mr.started_at >= t.range_start and mr.started_at < t.range_end and mr.completed_at >= t.range_end"
            }
        };
        let indexed = !self.status.building;
        let (model, counters, completed) = usage_fact_aggregate_parts(true);
        let mut query = QueryBuilder::<Postgres>::new(
            "with targets(win_id,account_id,range_start,range_end) as (select * from unnest(",
        );
        query
            .push_bind(win_ids)
            .push("::int4[],")
            .push_bind(account_ids)
            .push("::text[],")
            .push_bind(starts)
            .push("::timestamptz[],")
            .push_bind(ends)
            .push("::timestamptz[]))");
        if indexed {
            // 整批跨界查询通过 (provider_account_ref, completed_at, started_at) 索引一次定位所有窗口的跨界 ID
            query.push(format!(
                ", boundary_requests as (select t.win_id,mr.id from targets t join request_analytics_facts mr on mr.provider_account_ref=t.account_id and mr.outcome <> 'running' and mr.completed_at is not null and {boundary_pred}"
            ));
            if has_pending {
                query.push(format!(
                    " union select t.win_id,mr.id from targets t join model_requests mr on mr.provider_account_ref=t.account_id and mr.outcome <> 'running' and mr.completed_at is not null and {boundary_pred} join request_analytics_pending_requests p on p.request_id=mr.id"
                ));
            }
            query.push(")");
        }
        query.push(format!(
            " select t.win_id,mr.provider_account_ref as account_id,{model} as model,
              jsonb_build_object({counters}) as counts,case when mr.cost_currency is not null and sum(mr.cost_amount) filter(where is_completed_usage) is not null
                then jsonb_build_object(mr.cost_currency,(sum(mr.cost_amount) filter(where is_completed_usage))::text) else '{{}}'::jsonb end as costs,
              '{{}}'::jsonb as distributions,max(mr.started_at) filter(where is_completed_usage) as last_used_at
              from "
        ));
        if indexed {
            query.push(format!(
                "boundary_requests b join (select mr.*,coalesce(({completed}),false) as is_completed_usage from model_requests mr) mr on mr.id=b.id join targets t on t.win_id=b.win_id where mr.provider_account_ref=t.account_id and mr.outcome <> 'running' and mr.completed_at is not null and {boundary_pred}"
            ));
        } else {
            query.push(format!(
                "targets t join (select mr.*,coalesce(({completed}),false) as is_completed_usage from model_requests mr) mr on mr.provider_account_ref=t.account_id and mr.outcome <> 'running' and mr.completed_at is not null and {boundary_pred} where true"
            ));
        }
        push_unrecovered_request_filter(&mut query, "mr");
        query.push(
            " group by t.win_id,mr.provider_account_ref,mr.cost_currency,coalesce(mr.upstream_model_id,mr.requested_model_id,'')",
        );
        let rows = query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| {
                postgres_unavailable("read batched quota completion boundaries", error)
            })?;
        let mut states = BTreeMap::new();
        merge_batched_rows(&mut states, rows)?;
        Ok(states)
    }

    async fn merge_batched_account_contributions(
        &mut self,
        targets: &[QuotaWindowTarget],
        states: &mut BatchedWindowStates,
    ) -> StoreResult<()> {
        let Some(min_start) = targets.iter().map(|target| target.range.start).min() else {
            return Ok(());
        };
        let Some(max_end) = targets.iter().map(|target| target.range.end).max() else {
            return Ok(());
        };
        // 无补录聚合贡献时直接跳过，避免对每页额度窗口重复扫描空集合
        let exists: bool = sqlx::query_scalar(
            "select exists(select 1 from request_analytics_1h where collection=$1 and bucket_start >= $2 and bucket_start < $3)",
        )
        .bind(AGGREGATE_COLLECTION)
        .bind(min_start)
        .bind(max_end)
        .fetch_one(&mut *self.tx)
        .await
        .map_err(|error| postgres_unavailable("check batched account aggregate contributions", error))?;
        if !exists {
            return Ok(());
        }
        let mut win_ids = Vec::with_capacity(targets.len());
        let mut account_ids = Vec::with_capacity(targets.len());
        let mut starts = Vec::with_capacity(targets.len());
        let mut ends = Vec::with_capacity(targets.len());
        for target in targets {
            win_ids.push(target.id);
            account_ids.push(target.account_id.as_str());
            starts.push(target.range.start);
            ends.push(target.range.end);
        }
        let mut query = QueryBuilder::<Postgres>::new(
            "with targets(win_id,account_id,range_start,range_end) as (select * from unnest(",
        );
        query
            .push_bind(win_ids)
            .push("::int4[],")
            .push_bind(account_ids)
            .push("::text[],")
            .push_bind(starts)
            .push("::timestamptz[],")
            .push_bind(ends)
            .push("::timestamptz[])), matching as materialized (select t.win_id,a.dimensions[2] as model,a.counts,a.costs from targets t join request_analytics_1h a on a.collection=")
            .push_bind(AGGREGATE_COLLECTION)
            .push(" and a.dimensions[3]=t.account_id and a.bucket_start >= t.range_start and a.bucket_start < t.range_end), entries as (select win_id,model,'count' as kind,c.key,c.value::numeric as value from matching cross join lateral jsonb_each_text(counts) c union all select win_id,model,'count','window_total_tokens',coalesce((counts->>'total_tokens')::numeric,coalesce((counts->>'input_tokens')::numeric,0)+coalesce((counts->>'output_tokens')::numeric,0)) from matching union all select win_id,model,'cost',c.key,c.value::numeric from matching cross join lateral jsonb_each_text(costs) c), totals as (select win_id,model,kind,key,sum(value)::text as value from entries group by win_id,model,kind,key) select win_id,model,jsonb_object_agg(key,value) filter(where kind='count') as counts,jsonb_object_agg(key,value) filter(where kind='cost') as costs from totals group by win_id,model");
        let rows = query
            .build()
            .fetch_all(&mut *self.tx)
            .await
            .map_err(|error| {
                postgres_unavailable("read batched account aggregate contributions", error)
            })?;
        for row in rows {
            let win_id: i32 = get(&row, "win_id")?;
            let model: String = get(&row, "model")?;
            let state = states.entry((win_id, model)).or_default();
            let counts =
                get::<Option<sqlx::types::Json<BTreeMap<String, String>>>>(&row, "counts")?
                    .map(|v| v.0)
                    .unwrap_or_default();
            for (name, value) in &counts {
                let delta = value
                    .parse::<i128>()
                    .map_err(|_| invalid("aggregate counter exceeds arithmetic range"))?;
                super::contributions::apply_count(state, name, delta)?;
                if metrics::TOKEN_METRICS.contains(&name.as_str()) {
                    state.increment(&format!("{name}_known_count"), 1)?;
                }
            }
            let costs = get::<Option<sqlx::types::Json<BTreeMap<String, String>>>>(&row, "costs")?
                .map(|v| v.0)
                .unwrap_or_default();
            for (currency, value) in costs {
                super::contributions::apply_cost(state, &currency, &value)?;
            }
        }
        Ok(())
    }
}

fn merge_request_counts(
    counts: &mut BTreeMap<(String, i64), u64>,
    rows: Vec<sqlx::postgres::PgRow>,
    subtract: bool,
) -> StoreResult<()> {
    for row in rows {
        let value = unsigned(&row, "request_count")?;
        let total = counts
            .entry((get(&row, "account_id")?, get(&row, "bucket_index")?))
            .or_default();
        *total = if subtract {
            total.checked_sub(value)
        } else {
            total.checked_add(value)
        }
        .ok_or_else(|| invalid("invalid account request count delta"))?;
    }
    Ok(())
}

fn merge_account_rows(
    states: &mut AccountStates,
    rows: Vec<sqlx::postgres::PgRow>,
) -> StoreResult<()> {
    for row in rows {
        states
            .entry((get(&row, "account_id")?, get(&row, "model")?))
            .or_default()
            .merge(&MetricState::decode(&row)?)?;
    }
    Ok(())
}

fn merge_batched_rows(
    states: &mut BatchedWindowStates,
    rows: Vec<sqlx::postgres::PgRow>,
) -> StoreResult<()> {
    for row in rows {
        states
            .entry((get(&row, "win_id")?, get(&row, "model")?))
            .or_default()
            .merge(&MetricState::decode(&row)?)?;
    }
    Ok(())
}

fn merge_batched_states(
    states: &mut BatchedWindowStates,
    incoming: BatchedWindowStates,
) -> StoreResult<()> {
    for (key, state) in incoming {
        states.entry(key).or_default().merge(&state)?;
    }
    Ok(())
}

fn merge_account_states(states: &mut AccountStates, incoming: AccountStates) -> StoreResult<()> {
    for (key, state) in incoming {
        states.entry(key).or_default().merge(&state)?;
    }
    Ok(())
}

fn usage_counter_names(by_model: bool) -> Vec<String> {
    let mut names = [
        "completed_request_count",
        "image_request_count",
        "image_request_failed_count",
        "window_total_tokens",
        "provider_reported_count",
        "calculated_count",
        "unavailable_count",
    ]
    .map(str::to_owned)
    .to_vec();
    if by_model {
        names.extend(
            [
                "request_count",
                "success_count",
                "failure_count",
                "cancelled_count",
                "incomplete_count",
                "caller_error_count",
            ]
            .map(str::to_owned),
        );
    }
    for name in super::metrics::TOKEN_METRICS {
        names.push(name.to_owned());
        names.push(format!("{name}_known_count"));
    }
    names
}

fn usage_fact_aggregate_parts(by_model: bool) -> (&'static str, String, String) {
    let model = if by_model {
        "coalesce(mr.upstream_model_id,mr.requested_model_id,'')"
    } else {
        "''::text"
    };
    let mut counters = vec![
        "'completed_request_count',count(*) filter(where is_completed_usage)".to_owned(),
        "'image_request_count',count(*) filter(where is_completed_usage and image_generation_succeeded is true)".to_owned(),
        "'image_request_failed_count',count(*) filter(where is_completed_usage and image_generation_succeeded is false)".to_owned(),
        "'window_total_tokens',coalesce(sum(coalesce(total_tokens,coalesce(input_tokens,0)+coalesce(output_tokens,0))) filter(where is_completed_usage),0)".to_owned(),
    ];
    if by_model {
        counters.push("'request_count',count(*)".to_owned());
        counters.push(format!(
            "'caller_error_count',{}",
            aggregate::CALLER_ERROR_COUNT_SQL
        ));
        for (outcome, name) in [
            ("succeeded", "success"),
            ("failed", "failure"),
            ("cancelled", "cancelled"),
            ("incomplete", "incomplete"),
        ] {
            counters.push(format!(
                "'{name}_count',count(*) filter(where outcome='{outcome}')"
            ));
        }
    }
    for name in super::metrics::TOKEN_METRICS {
        counters.push(format!(
            "'{name}',coalesce(sum({name}) filter(where is_completed_usage),0),'{name}_known_count',count({name}) filter(where is_completed_usage)"
        ));
    }
    for source in ["provider_reported", "calculated", "unavailable"] {
        counters.push(format!(
            "'{source}_count',count(*) filter(where is_completed_usage and cost_source='{source}')"
        ));
    }
    // 排序与分组费用已在 WHERE 限定完整交付，只在模型健康查询中按指标分别筛选
    let completed = if by_model {
        completed_usage_fact_predicate("mr")
    } else {
        "true".to_owned()
    };
    (model, counters.join(","), completed)
}

fn usage_fact_aggregate_sql(table: &str, by_model: bool) -> String {
    let (model, counters, completed) = usage_fact_aggregate_parts(by_model);
    format!("select mr.provider_account_ref as account_id,{model} as model,
         jsonb_build_object({counters}) as counts,case when mr.cost_currency is not null and sum(mr.cost_amount) filter(where is_completed_usage) is not null
           then jsonb_build_object(mr.cost_currency,(sum(mr.cost_amount) filter(where is_completed_usage))::text) else '{{}}'::jsonb end as costs,
         '{{}}'::jsonb as distributions,max(mr.started_at) filter(where is_completed_usage) as last_used_at
         from (select mr.*,coalesce(({completed}),false) as is_completed_usage from {table} mr) mr")
}

fn build_account_window_result(
    window: &AccountUsageWindowQuery,
    model_states: impl Iterator<Item = (String, MetricState)>,
) -> StoreResult<AccountUsageWindowResult> {
    let mut total = MetricState::default();
    let mut models = Vec::new();
    for (model, state) in model_states {
        if window
            .models
            .as_ref()
            .is_some_and(|ids| !ids.contains(&model))
        {
            continue;
        }
        total.merge(&state)?;
        if !model.is_empty() {
            models.push(AccountModelUsage {
                model,
                request_count: state.count("completed_request_count"),
                health: state.request_health(),
                input_tokens: state.optional_count("input_tokens"),
                output_tokens: state.optional_count("output_tokens"),
                cached_input_tokens: state.optional_count("cached_input_tokens"),
                cache_write_input_tokens: state.optional_count("cache_write_input_tokens"),
                reasoning_output_tokens: state.optional_count("reasoning_output_tokens"),
                image_input_tokens: state.optional_count("image_input_tokens"),
                image_output_tokens: state.optional_count("image_output_tokens"),
                total_tokens: Some(state.count("window_total_tokens")),
                image_request_count: state.count("image_request_count"),
                image_request_failed_count: state.count("image_request_failed_count"),
                cost_coverage: admin_cost_coverage(state.coverage()),
                costs: account_costs(&state)?,
                last_used_at: state.last_used_at(),
            });
        }
    }
    models.sort_by(|a, b| {
        b.request_count
            .cmp(&a.request_count)
            .then(a.model.cmp(&b.model))
    });
    Ok(AccountUsageWindowResult {
        account_id: window.account_id.clone(),
        key: window.key.clone(),
        usage: AccountUsage {
            account_id: window.account_id.clone(),
            request_count: total.count("completed_request_count"),
            success_count: total.count("completed_request_count"),
            input_tokens: total.optional_count("input_tokens"),
            output_tokens: total.optional_count("output_tokens"),
            cached_input_tokens: total.optional_count("cached_input_tokens"),
            cache_write_input_tokens: total.optional_count("cache_write_input_tokens"),
            reasoning_output_tokens: total.optional_count("reasoning_output_tokens"),
            image_input_tokens: total.optional_count("image_input_tokens"),
            image_output_tokens: total.optional_count("image_output_tokens"),
            total_tokens: Some(total.count("window_total_tokens")),
            image_request_count: total.count("image_request_count"),
            image_request_failed_count: total.count("image_request_failed_count"),
            cost_coverage: admin_cost_coverage(total.coverage()),
            costs: account_costs(&total)?,
            last_used_at: total.last_used_at(),
            request_buckets: Vec::new(),
            models,
        },
    })
}

pub(crate) async fn account_usage_windows(
    connection: &mut ObservabilityConnection,
    windows: &[AccountUsageWindowQuery],
) -> StoreResult<Vec<AccountUsageWindowResult>> {
    if windows.is_empty() {
        return Ok(Vec::new());
    }
    let mut snapshot = AnalyticsSnapshot::new_for_accounts(connection).await?;
    // 已覆盖投影的窗口跨账号跨区间一次批量查询，避免各账号独立 reset 时间导致 N 轮往返
    let mut projected_index = BTreeMap::<(String, DateTime<Utc>, DateTime<Utc>), i32>::new();
    let mut projected_targets = Vec::new();
    let mut unprojected_grouped =
        BTreeMap::<(DateTime<Utc>, DateTime<Utc>), BTreeSet<String>>::new();
    for window in windows {
        let range = ObservabilityRange {
            start: window.range.start,
            end: window.range.end,
        };
        if snapshot.projection_covers(range) {
            let key = (window.account_id.clone(), range.start, range.end);
            projected_index.entry(key).or_insert_with(|| {
                let id = i32::try_from(projected_targets.len()).unwrap_or(i32::MAX);
                projected_targets.push(QuotaWindowTarget {
                    id,
                    account_id: window.account_id.clone(),
                    range,
                });
                id
            });
        } else {
            unprojected_grouped
                .entry((range.start, range.end))
                .or_default()
                .insert(window.account_id.clone());
        }
    }
    let mut results = Vec::with_capacity(windows.len());
    if !projected_targets.is_empty() {
        let batched = snapshot
            .batched_quota_window_states(&projected_targets)
            .await?;
        let mut by_target = BTreeMap::<i32, Vec<(String, MetricState)>>::new();
        for ((win_id, model), state) in batched {
            by_target.entry(win_id).or_default().push((model, state));
        }
        for window in windows {
            let key = (
                window.account_id.clone(),
                window.range.start,
                window.range.end,
            );
            let Some(&win_id) = projected_index.get(&key) else {
                continue;
            };
            let iter = by_target
                .get(&win_id)
                .into_iter()
                .flatten()
                .map(|(model, state)| (model.clone(), state.clone()));
            results.push(build_account_window_result(window, iter)?);
        }
    }
    for ((start, end), accounts) in unprojected_grouped {
        let ids = accounts.into_iter().collect::<Vec<_>>();
        let states = snapshot
            .quota_window_states(ObservabilityRange { start, end }, &ids)
            .await?;
        for window in windows
            .iter()
            .filter(|window| window.range.start == start && window.range.end == end)
        {
            let iter = states
                .iter()
                .filter(|((account, _), _)| account == &window.account_id)
                .map(|((_, model), state)| (model.clone(), state.clone()));
            results.push(build_account_window_result(window, iter)?);
        }
    }
    snapshot.finish().await?;
    results.sort_by(|a, b| a.account_id.cmp(&b.account_id).then(a.key.cmp(&b.key)));
    Ok(results)
}

fn account_costs(state: &MetricState) -> StoreResult<Vec<AccountCost>> {
    Ok(state
        .costs()?
        .into_iter()
        .map(|cost| AccountCost {
            currency: cost.currency,
            amount: cost.amount,
        })
        .collect())
}

async fn retained_account_usage_range(
    snapshot: &mut AnalyticsSnapshot<'_>,
    now: DateTime<Utc>,
) -> StoreResult<ObservabilityRange> {
    // 只为实际存在的数据规划时间桶，超长保留期不展开空白历史或溢出日期
    let (days, earliest): (i64, DateTime<Utc>) = sqlx::query_as(
        "select usage_retention_days, least(
            (select started_at from model_requests order by started_at, id limit 1),
            (select started_at from request_analytics_facts order by started_at, id limit 1),
            (select bucket_start from request_analytics_1h where collection = 'usage_contribution' order by bucket_start limit 1),
            $1::timestamptz - interval '1 day'
         ) from runtime_settings where id = 1",
    )
    .bind(now)
    .fetch_one(&mut *snapshot.tx)
    .await
    .map_err(|error| postgres_unavailable("read retained account usage range", error))?;
    let days = u32::try_from(days).map_err(|_| invalid("invalid account usage retention"))?;
    let start = gateway_admin::model::retention::retention_cutoff(now, days)
        .unwrap_or(earliest)
        .max(earliest);
    ObservabilityRange::new(start, now)
}

pub(crate) async fn account_usage_sort_values(
    snapshot: &mut AnalyticsSnapshot<'_>,
    now: DateTime<Utc>,
    ids: &[String],
) -> StoreResult<(Vec<i64>, Vec<Option<DateTime<Utc>>>)> {
    if ids.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let range = retained_account_usage_range(snapshot, now).await?;
    let mut totals = BTreeMap::<String, MetricState>::new();
    for ((account, _), state) in snapshot.account_states(range, ids, false).await? {
        totals.entry(account).or_default().merge(&state)?;
    }
    let mut tokens = Vec::with_capacity(ids.len());
    let mut latest = Vec::with_capacity(ids.len());
    for id in ids {
        let state = totals.remove(id).unwrap_or_default();
        tokens.push(
            i64::try_from(state.count("window_total_tokens"))
                .map_err(|_| invalid("account usage sort token overflow"))?,
        );
        latest.push(state.last_used_at());
    }
    Ok((tokens, latest))
}

pub(crate) async fn account_group_usage(
    connection: &mut ObservabilityConnection,
    group_ids: &[String],
    timezone: gateway_core::time::DeploymentTimeZone,
) -> StoreResult<BTreeMap<String, AccountGroupUsage>> {
    if group_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut snapshot = AnalyticsSnapshot::new_for_accounts(connection).await?;
    let now = Utc::now();
    let retained = retained_account_usage_range(&mut snapshot, now).await?;
    let memberships:Vec<(String,String)>=sqlx::query_as("select account_group_id,provider_account_id from account_group_accounts where account_group_id=any($1::text[])").bind(group_ids).fetch_all(&mut *snapshot.tx).await.map_err(|error|postgres_unavailable("read group usage membership",error))?;
    let ids = memberships
        .iter()
        .map(|(_, account)| account.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let today = ObservabilityRange::new(
        timezone
            .day_start(now)
            .ok_or_else(|| invalid("invalid business date"))?
            .max(retained.start),
        now,
    )?;
    let retained_states = snapshot.account_states(retained, &ids, false).await?;
    let today_states = snapshot.account_states(today, &ids, false).await?;
    let mut results = BTreeMap::new();
    for group in group_ids {
        let mut usage = AccountGroupUsage {
            today_usd: "0".parse().map_err(|_| invalid("invalid zero cost"))?,
            retained_total_usd: "0".parse().map_err(|_| invalid("invalid zero cost"))?,
        };
        for (_, account) in memberships.iter().filter(|(id, _)| id == group) {
            for (states, total) in [
                (&retained_states, &mut usage.retained_total_usd),
                (&today_states, &mut usage.today_usd),
            ] {
                for ((id, _), state) in states {
                    if id == account
                        && let Some(amount) = state.costs.get("USD")
                    {
                        let amount = amount
                            .parse()
                            .map_err(|_| invalid("invalid group usage cost"))?;
                        *total = total
                            .checked_add(&amount)
                            .ok_or_else(|| invalid("group usage cost overflow"))?;
                    }
                }
            }
        }
        results.insert(group.clone(), usage);
    }
    snapshot.finish().await?;
    Ok(results)
}
