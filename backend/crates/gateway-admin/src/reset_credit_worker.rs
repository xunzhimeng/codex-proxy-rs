//! 自动重置卡 Worker 的到期扫描、并发预算与取消，消费编排由账号用例负责

use crate::{
    model::AdminError,
    ports::store::{AccountStore, SettingsStore},
    use_case::accounts::AccountsService,
};
use chrono::Utc;
use futures::StreamExt as _;
use gateway_core::{
    account::ProviderAccountId,
    task::{
        ScheduledTask, WorkerContribution, WorkerCycleContext, WorkerId, WorkerKind,
        WorkerLeaseRequest, WorkerRegistration, WorkerRunnable, WorkerSchedule, WorkerTaskError,
    },
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

const WEEKLY_QUOTA_AUTO_SLEEP_INTERVAL: Duration = Duration::from_secs(60);
const REST_RECONCILE_ERROR_ALERT_THRESHOLD: u32 = 3;

pub(crate) struct ResetCreditAutomationTask {
    accounts: Arc<dyn AccountsService>,
    store: Arc<dyn AccountStore>,
    settings: Arc<dyn SettingsStore>,
    last_weekly_auto_sleep_at: Mutex<Option<Instant>>,
    rest_reconcile_consecutive_failures: AtomicU32,
}

impl ResetCreditAutomationTask {
    pub(crate) fn new(
        accounts: Arc<dyn AccountsService>,
        store: Arc<dyn AccountStore>,
        settings: Arc<dyn SettingsStore>,
    ) -> Self {
        Self {
            accounts,
            store,
            settings,
            last_weekly_auto_sleep_at: Mutex::new(None),
            rest_reconcile_consecutive_failures: AtomicU32::new(0),
        }
    }

    pub(crate) fn into_worker(self) -> Result<WorkerContribution, AdminError> {
        let id = WorkerId::try_new(WorkerKind::ResetCreditAutomation, "admin")
            .map_err(|_| AdminError::internal("重置卡 Worker ID 不合法"))?;
        let schedule = WorkerSchedule::try_new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(60),
            Duration::from_secs(90),
            Duration::from_secs(30),
        )
        .map_err(|_| AdminError::internal("重置卡 Worker 调度配置不合法"))?;
        let lease = WorkerLeaseRequest::try_new(id.clone(), Duration::from_secs(90))
            .map_err(|_| AdminError::internal("重置卡 Worker 租约配置不合法"))?;
        let registration = WorkerRegistration::try_new(
            id,
            WorkerRunnable::Scheduled {
                schedule,
                lease: Some(lease),
                task: Box::new(self),
            },
        )
        .map_err(|_| AdminError::internal("重置卡 Worker 注册失败"))?;
        Ok(WorkerContribution::Registration(registration))
    }
}

impl ScheduledTask for ResetCreditAutomationTask {
    fn run_cycle(
        &self,
        context: WorkerCycleContext,
    ) -> futures::future::BoxFuture<'_, Result<(), WorkerTaskError>> {
        Box::pin(async move {
            context
                .cancellation()
                .run_until_cancelled(self.run_due())
                .await
                .unwrap_or(Ok(()))
        })
    }
}

impl ResetCreditAutomationTask {
    fn should_run_weekly_auto_sleep(&self, now: Instant) -> bool {
        let mut last = self
            .last_weekly_auto_sleep_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|prev| {
            now.saturating_duration_since(prev) < WEEKLY_QUOTA_AUTO_SLEEP_INTERVAL
        }) {
            return false;
        }
        *last = Some(now);
        true
    }

    async fn run_due(&self) -> Result<(), WorkerTaskError> {
        if self.should_run_weekly_auto_sleep(Instant::now()) {
            let now = Utc::now();
            if let Err(error) = self.accounts.reconcile_weekly_quota_auto_sleep(now).await {
                tracing::warn!(error_kind = error.kind().as_str(), "周额度自动休眠巡检失败");
            }
            match self.accounts.reconcile_account_rest_policy(now).await {
                Ok(()) => {
                    self.rest_reconcile_consecutive_failures
                        .store(0, Ordering::Relaxed);
                }
                Err(error) => {
                    let failures = self
                        .rest_reconcile_consecutive_failures
                        .fetch_add(1, Ordering::Relaxed)
                        + 1;
                    if failures >= REST_RECONCILE_ERROR_ALERT_THRESHOLD {
                        tracing::error!(
                            error_kind = error.kind().as_str(),
                            consecutive_failures = failures,
                            "账号智能软休眠巡检连续失败，休眠/回滞保护可能已停滞"
                        );
                    } else {
                        tracing::warn!(
                            error_kind = error.kind().as_str(),
                            consecutive_failures = failures,
                            "账号智能软休眠巡检失败"
                        );
                    }
                }
            }
        }
        let settings = self
            .settings
            .load_runtime_settings()
            .await
            .map_err(|_| WorkerTaskError::safe("重置卡设置读取失败"))?;
        // 单轮有界，积压沿到期顺序继续；并发复用已有账号刷新配置
        let due = self
            .store
            .due_reset_credit_automations(Utc::now(), 100)
            .await
            .map_err(|_| WorkerTaskError::safe("重置卡计划读取失败"))?;
        let work = futures::stream::iter(due)
            .map(|account_id| async move {
                let id = ProviderAccountId::new(account_id.clone())
                    .map_err(|_| WorkerTaskError::safe("重置卡账号 ID 不合法"))?;
                if let Err(error) = self.accounts.reconcile_reset_credit_automation(id).await {
                    tracing::warn!(
                        account_id,
                        error_kind = error.kind().as_str(),
                        "自动重置卡任务失败"
                    );
                }
                Ok::<_, WorkerTaskError>(())
            })
            .buffer_unordered(settings.values.refresh_concurrency.max(1) as usize)
            .collect::<Vec<_>>();
        let _ = tokio::time::timeout(Duration::from_secs(30), work).await;
        Ok(())
    }
}
