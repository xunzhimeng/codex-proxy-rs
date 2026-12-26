//! 7 天周额度耗尽自动休眠与重置前自动恢复巡检编排

use chrono::{DateTime, Duration, Utc};
use gateway_core::routing::AccountGroupId;

use crate::model::{
    MutationActor, accounts::AUTO_DISABLED_REASON_WEEKLY_QUOTA,
    provider_credentials::AccountUsagePeriod,
};

use super::*;

impl DefaultAccountsService {
    pub(super) async fn reconcile_weekly_quota_auto_sleep_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(), AdminError> {
        let context = MutationContext {
            actor: MutationActor::System,
            request_id: "weekly-quota-auto-sleep".to_owned(),
        };
        // 自动恢复独立于总开关与分组白名单始终执行，避免关闭开关或移出分组后残留孤儿休眠账号
        if let Some(revision) = self
            .accounts
            .auto_resume_weekly_quota_accounts(now, AUTO_DISABLED_REASON_WEEKLY_QUOTA, &context)
            .await
            .map_err(|error| map_store_error(error, "weekly quota auto-resume"))?
        {
            publish_committed(self.snapshot.as_ref(), revision).await?;
        }

        // 上游可能提前全局重置周额度（如节日福利/系统重置）；检查尚未到 auto_resume_at 但本地快照已恢复的休眠账号
        let early_candidates = self
            .accounts
            .list_weekly_quota_early_resume_candidates(now, AUTO_DISABLED_REASON_WEEKLY_QUOTA)
            .await
            .map_err(|error| map_store_error(error, "weekly quota early-resume candidates"))?;
        if !early_candidates.is_empty() {
            let mut early_resume_ids = Vec::new();
            for account_id in early_candidates {
                let quota = match self.read_cached_quota_for_auto_resume(&account_id).await {
                    Ok(Some(quota)) => quota,
                    Ok(None) => continue,
                    Err(error) => {
                        tracing::warn!(
                            account_id = account_id.as_str(),
                            error_kind = error.kind().as_str(),
                            "周额度提前恢复读取本地额度快照失败"
                        );
                        continue;
                    }
                };
                if weekly_quota_recovered(&quota) {
                    early_resume_ids.push(account_id);
                }
            }
            if !early_resume_ids.is_empty()
                && let Some(revision) = self
                    .accounts
                    .auto_resume_weekly_quota_accounts_by_ids(
                        &early_resume_ids,
                        AUTO_DISABLED_REASON_WEEKLY_QUOTA,
                        &context,
                    )
                    .await
                    .map_err(|error| map_store_error(error, "weekly quota early-resume"))?
            {
                publish_committed(self.snapshot.as_ref(), revision).await?;
            }
        }

        let policy = self
            .settings
            .load_runtime_settings()
            .await
            .map_err(|error| map_store_error(error, "runtime settings"))?
            .values
            .weekly_quota_auto_sleep;
        if !policy.enabled || policy.group_ids.is_empty() {
            return Ok(());
        }
        let group_ids = policy
            .group_ids
            .iter()
            .filter_map(|id| AccountGroupId::new(id.clone()).ok())
            .collect::<Vec<_>>();
        if group_ids.is_empty() {
            return Ok(());
        }

        let candidates = self
            .accounts
            .list_weekly_quota_sleep_candidates(&group_ids)
            .await
            .map_err(|error| map_store_error(error, "weekly quota sleep candidates"))?;
        if candidates.is_empty() {
            return Ok(());
        }

        let mut sleep_targets = Vec::new();
        for account_id in candidates {
            let quota = match self.read_cached_quota_for_auto_sleep(&account_id).await {
                Ok(Some(quota)) => quota,
                Ok(None) => continue,
                Err(error) => {
                    tracing::warn!(
                        account_id = account_id.as_str(),
                        error_kind = error.kind().as_str(),
                        "周额度自动休眠读取本地额度快照失败"
                    );
                    continue;
                }
            };
            if let Some(resume_at) = weekly_quota_sleep_resume_at(&quota, now, policy.lead_minutes)
            {
                sleep_targets.push((account_id, resume_at));
            }
        }

        if sleep_targets.is_empty() {
            return Ok(());
        }
        if let Some(revision) = self
            .accounts
            .auto_disable_weekly_quota_accounts(
                &sleep_targets,
                AUTO_DISABLED_REASON_WEEKLY_QUOTA,
                &context,
            )
            .await
            .map_err(|error| map_store_error(error, "weekly quota auto-sleep"))?
        {
            publish_committed(self.snapshot.as_ref(), revision).await?;
        }
        Ok(())
    }

    async fn read_cached_quota_for_auto_sleep(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<Option<ProviderQuota>, AdminError> {
        let (stored, provider) = match self.provider_for_account(account_id).await {
            Ok(pair) => pair,
            Err(error) if error.kind() == crate::model::AdminErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if !stored.account.enabled
            || stored.account.credential_state == crate::model::accounts::CredentialState::Invalid
        {
            return Ok(None);
        }
        match provider
            .quota(ProviderQuotaRequest {
                account_id: account_id.clone(),
                refresh: false,
                rolling_usage: None,
            })
            .await
        {
            Ok(quota) => Ok(Some(quota)),
            Err(error)
                if error.kind() == crate::ports::provider::ProviderAdminErrorKind::Unsupported =>
            {
                Ok(None)
            }
            Err(error) => Err(map_provider_error(error, "weekly quota auto-sleep")),
        }
    }

    async fn read_cached_quota_for_auto_resume(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<Option<ProviderQuota>, AdminError> {
        let (stored, provider) = match self.provider_for_account(account_id).await {
            Ok(pair) => pair,
            Err(error) if error.kind() == crate::model::AdminErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if stored.account.enabled
            || stored.account.credential_state == crate::model::accounts::CredentialState::Invalid
            || stored.account.auto_disabled_reason.as_deref()
                != Some(AUTO_DISABLED_REASON_WEEKLY_QUOTA)
        {
            return Ok(None);
        }
        match provider
            .quota(ProviderQuotaRequest {
                account_id: account_id.clone(),
                refresh: false,
                rolling_usage: None,
            })
            .await
        {
            Ok(quota) => Ok(Some(quota)),
            Err(error)
                if error.kind() == crate::ports::provider::ProviderAdminErrorKind::Unsupported =>
            {
                Ok(None)
            }
            Err(error) => Err(map_provider_error(error, "weekly quota early-resume")),
        }
    }
}

/// 仅当存在整号 7 天周额度窗口且所有周额度窗口均已解除触顶并低于 100% 时，判定上游已提前重置
fn weekly_quota_recovered(quota: &ProviderQuota) -> bool {
    let mut saw_weekly = false;
    for (window, period) in quota.usage_windows() {
        if period != AccountUsagePeriod::Weekly {
            continue;
        }
        saw_weekly = true;
        let exhausted = window.limit_reached
            || !window
                .used_percent
                .is_some_and(|used| used.is_finite() && used < 100.0);
        if exhausted {
            return false;
        }
    }
    saw_weekly
}

/// 仅对整号 7 天周额度窗口生效：未过重置点、已 100% 耗尽或触顶，且当前早于 `reset_at - lead_minutes`
fn weekly_quota_sleep_resume_at(
    quota: &ProviderQuota,
    now: DateTime<Utc>,
    lead_minutes: u32,
) -> Option<DateTime<Utc>> {
    let lead = Duration::minutes(i64::from(lead_minutes));
    quota
        .usage_windows()
        .filter_map(|(window, period)| {
            if period != AccountUsagePeriod::Weekly {
                return None;
            }
            let reset_at = window.reset_at?;
            if reset_at <= now {
                return None;
            }
            let exhausted = window.limit_reached
                || window
                    .used_percent
                    .is_some_and(|used| used.is_finite() && used >= 100.0);
            if !exhausted {
                return None;
            }
            let resume_at = reset_at - lead;
            (now < resume_at).then_some(resume_at)
        })
        .max()
}
