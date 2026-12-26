//! 7 天周额度耗尽自动休眠与重置前自动恢复的 PostgreSQL 原子读写

use gateway_admin::model::audit::MutationAuditOperation;

use super::*;

impl PgAdminAccountStore {
    pub(super) async fn list_weekly_quota_sleep_candidates_pg(
        &self,
        group_ids: &[AccountGroupId],
    ) -> AdminStoreResult<Vec<CoreProviderAccountId>> {
        if group_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = group_ids
            .iter()
            .map(AccountGroupId::as_str)
            .collect::<Vec<_>>();
        let rows: Vec<String> = sqlx::query_scalar(
            "select a.id
               from provider_accounts a
              where a.enabled
                and a.credential_state <> 'invalid'
                and a.provider_quota_json is not null
                and exists (
                  select 1
                    from account_group_accounts membership
                   where membership.provider_account_id = a.id
                     and membership.account_group_id = any($1::text[])
                )
              order by a.id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|source| {
            admin_store_error(
                ENTITY,
                postgres_unavailable("list weekly quota sleep candidates", source),
            )
        })?;
        rows.into_iter()
            .map(|id| {
                CoreProviderAccountId::new(id).map_err(|_| {
                    AdminStoreError::new(
                        AdminStoreErrorKind::Invalid,
                        ENTITY,
                        "persisted provider account ID is invalid",
                    )
                })
            })
            .collect()
    }

    pub(super) async fn auto_disable_weekly_quota_accounts_pg(
        &self,
        targets: &[(CoreProviderAccountId, DateTime<Utc>)],
        reason: &str,
        context: &MutationContext,
    ) -> AdminStoreResult<Option<AdminRevision>> {
        if targets.is_empty() {
            return Ok(None);
        }
        let account_ids = targets
            .iter()
            .map(|(id, _)| id.as_str().to_owned())
            .collect::<Vec<_>>();
        let resume_ats = targets
            .iter()
            .map(|(_, resume_at)| *resume_at)
            .collect::<Vec<_>>();
        let mut transaction = self.pool.begin().await.map_err(|source| {
            admin_store_error(
                ENTITY,
                postgres_unavailable("begin weekly quota auto-sleep", source),
            )
        })?;
        let result: StoreResult<Option<Revision>> = async {
            // 统一先锁 runtime_settings 再改账号，与管理事务保持同一锁顺序
            sqlx::query_scalar::<_, i64>(
                "select config_revision from runtime_settings where id = 1 for update",
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|source| {
                postgres_unavailable("lock runtime settings for auto-sleep", source)
            })?;
            let updated_ids: Vec<String> = sqlx::query_scalar(
                "update provider_accounts a
                    set enabled = false,
                        auto_disabled_reason = $3,
                        auto_resume_at = t.resume_at,
                        updated_at = greatest(now(), a.updated_at)
                   from unnest($1::text[], $2::timestamptz[]) as t(account_id, resume_at)
                  where a.id = t.account_id
                    and a.enabled = true
                    and a.credential_state <> 'invalid'
                 returning a.id",
            )
            .bind(&account_ids)
            .bind(&resume_ats)
            .bind(reason)
            .fetch_all(&mut *transaction)
            .await
            .map_err(|source| postgres_unavailable("auto-disable weekly quota accounts", source))?;
            if updated_ids.is_empty() {
                return Ok(None);
            }
            let revision = bump_config_revision_in_transaction(&mut transaction).await?;
            for id in &updated_ids {
                append_admin_audit_event_in_transaction(
                    &mut transaction,
                    mutation_audit(
                        context,
                        MutationAuditOperation::ProviderAccountWeeklyQuotaAutoSleep,
                        id,
                        vec![
                            "enabled".to_owned(),
                            "auto_disabled_reason".to_owned(),
                            "auto_resume_at".to_owned(),
                        ],
                    ),
                    revision,
                )
                .await?;
            }
            Ok(Some(revision))
        }
        .await;
        finish_admin_transaction(transaction, result, "auto-disable weekly quota accounts")
            .await
            .map_err(|error| admin_store_error(ENTITY, error))?
            .map(admin_revision)
            .transpose()
    }

    pub(super) async fn auto_resume_weekly_quota_accounts_pg(
        &self,
        now: DateTime<Utc>,
        reason: &str,
        context: &MutationContext,
    ) -> AdminStoreResult<Option<AdminRevision>> {
        // 走部分索引做只读快检，常规空闲轮询零写锁开销
        let has_due: bool = sqlx::query_scalar(
            "select exists(
               select 1
                 from provider_accounts
                where not enabled
                  and auto_disabled_reason is not null
                  and auto_resume_at is not null
                  and auto_resume_at <= $1
             )",
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(|source| {
            admin_store_error(
                ENTITY,
                postgres_unavailable("check due weekly quota auto-resume accounts", source),
            )
        })?;
        if !has_due {
            return Ok(None);
        }
        let mut transaction = self.pool.begin().await.map_err(|source| {
            admin_store_error(
                ENTITY,
                postgres_unavailable("begin weekly quota auto-resume", source),
            )
        })?;
        let result: StoreResult<Option<Revision>> = async {
            sqlx::query_scalar::<_, i64>(
                "select config_revision from runtime_settings where id = 1 for update",
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|source| {
                postgres_unavailable("lock runtime settings for auto-resume", source)
            })?;
            // 凭据已失效的账号绝不自动恢复，仅清理残留休眠标记防止反复命中索引
            sqlx::query(
                "update provider_accounts
                    set auto_disabled_reason = null,
                        auto_resume_at = null,
                        updated_at = greatest(now(), updated_at)
                  where not enabled
                    and auto_disabled_reason is not null
                    and auto_resume_at is not null
                    and auto_resume_at <= $1
                    and credential_state = 'invalid'",
            )
            .bind(now)
            .execute(&mut *transaction)
            .await
            .map_err(|source| {
                postgres_unavailable("clear invalid account auto-sleep markers", source)
            })?;
            let resumed_ids: Vec<String> = sqlx::query_scalar(
                "update provider_accounts
                    set enabled = true,
                        auto_disabled_reason = null,
                        auto_resume_at = null,
                        updated_at = greatest(now(), updated_at)
                  where not enabled
                    and auto_disabled_reason = $2
                    and auto_resume_at is not null
                    and auto_resume_at <= $1
                    and credential_state <> 'invalid'
                 returning id",
            )
            .bind(now)
            .bind(reason)
            .fetch_all(&mut *transaction)
            .await
            .map_err(|source| postgres_unavailable("auto-resume weekly quota accounts", source))?;
            if resumed_ids.is_empty() {
                return Ok(None);
            }
            let revision = bump_config_revision_in_transaction(&mut transaction).await?;
            for id in &resumed_ids {
                append_admin_audit_event_in_transaction(
                    &mut transaction,
                    mutation_audit(
                        context,
                        MutationAuditOperation::ProviderAccountWeeklyQuotaAutoResume,
                        id,
                        vec![
                            "enabled".to_owned(),
                            "auto_disabled_reason".to_owned(),
                            "auto_resume_at".to_owned(),
                        ],
                    ),
                    revision,
                )
                .await?;
            }
            Ok(Some(revision))
        }
        .await;
        finish_admin_transaction(transaction, result, "auto-resume weekly quota accounts")
            .await
            .map_err(|error| admin_store_error(ENTITY, error))?
            .map(admin_revision)
            .transpose()
    }

    pub(super) async fn list_weekly_quota_early_resume_candidates_pg(
        &self,
        now: DateTime<Utc>,
        reason: &str,
    ) -> AdminStoreResult<Vec<CoreProviderAccountId>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "select id
               from provider_accounts
              where not enabled
                and auto_disabled_reason = $2
                and auto_resume_at is not null
                and auto_resume_at > $1
                and credential_state <> 'invalid'
                and provider_quota_json is not null
              order by id",
        )
        .bind(now)
        .bind(reason)
        .fetch_all(&self.pool)
        .await
        .map_err(|source| {
            admin_store_error(
                ENTITY,
                postgres_unavailable("list weekly quota early-resume candidates", source),
            )
        })?;
        rows.into_iter()
            .map(|id| {
                CoreProviderAccountId::new(id).map_err(|_| {
                    AdminStoreError::new(
                        AdminStoreErrorKind::Invalid,
                        ENTITY,
                        "persisted provider account ID is invalid",
                    )
                })
            })
            .collect()
    }

    pub(super) async fn auto_resume_weekly_quota_accounts_by_ids_pg(
        &self,
        account_ids: &[CoreProviderAccountId],
        reason: &str,
        context: &MutationContext,
    ) -> AdminStoreResult<Option<AdminRevision>> {
        if account_ids.is_empty() {
            return Ok(None);
        }
        let ids = account_ids
            .iter()
            .map(CoreProviderAccountId::as_str)
            .collect::<Vec<_>>();
        let mut transaction = self.pool.begin().await.map_err(|source| {
            admin_store_error(
                ENTITY,
                postgres_unavailable("begin weekly quota early-resume", source),
            )
        })?;
        let result: StoreResult<Option<Revision>> = async {
            sqlx::query_scalar::<_, i64>(
                "select config_revision from runtime_settings where id = 1 for update",
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(|source| {
                postgres_unavailable("lock runtime settings for early-resume", source)
            })?;
            let resumed_ids: Vec<String> = sqlx::query_scalar(
                "update provider_accounts
                    set enabled = true,
                        auto_disabled_reason = null,
                        auto_resume_at = null,
                        updated_at = greatest(now(), updated_at)
                  where id = any($1::text[])
                    and not enabled
                    and auto_disabled_reason = $2
                    and credential_state <> 'invalid'
                 returning id",
            )
            .bind(&ids)
            .bind(reason)
            .fetch_all(&mut *transaction)
            .await
            .map_err(|source| {
                postgres_unavailable("auto-resume weekly quota accounts by ids", source)
            })?;
            if resumed_ids.is_empty() {
                return Ok(None);
            }
            let revision = bump_config_revision_in_transaction(&mut transaction).await?;
            for id in &resumed_ids {
                append_admin_audit_event_in_transaction(
                    &mut transaction,
                    mutation_audit(
                        context,
                        MutationAuditOperation::ProviderAccountWeeklyQuotaAutoResume,
                        id,
                        vec![
                            "enabled".to_owned(),
                            "auto_disabled_reason".to_owned(),
                            "auto_resume_at".to_owned(),
                        ],
                    ),
                    revision,
                )
                .await?;
            }
            Ok(Some(revision))
        }
        .await;
        finish_admin_transaction(
            transaction,
            result,
            "auto-resume weekly quota accounts by ids",
        )
        .await
        .map_err(|error| admin_store_error(ENTITY, error))?
        .map(admin_revision)
        .transpose()
    }
}
