//! 插件宿主访问账号权威所需的窄端口

use async_trait::async_trait;
use gateway_core::account::ProviderAccountId;

use crate::model::{
    AdminError, MutationContext,
    provider_credentials::{
        PluginAccountCredential, PluginAccountListQuery, PluginAccountPage,
        PluginAccountSaveResult, PreparedPluginAccountSave,
    },
};

/// 插件受管账号出站请求抢占独占空闲租约的结果
pub enum PluginAccountLeaseResult {
    Acquired(Box<dyn gateway_core::provider_ports::ProviderLeaseGuard>),
    Busy,
    /// 未绑定租约协调器（如 CLI 或无 Redis 测试环境）
    Unmanaged,
}

/// Runtime 只取得账号读写用例，不接触 Store、SQL 或完整管理服务集合
#[async_trait]
pub trait PluginAccountAccess: Send + Sync {
    async fn list(&self, query: PluginAccountListQuery) -> Result<PluginAccountPage, AdminError>;

    async fn get_runtime(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<crate::model::accounts::AccountRecord, AdminError>;

    async fn get_credential(
        &self,
        account_id: &ProviderAccountId,
    ) -> Result<PluginAccountCredential, AdminError>;

    /// 只读 Provider 已有额度观测；实现不得主动刷新上游或附加用量预测
    async fn get_quota(
        &self,
        _account_id: &ProviderAccountId,
    ) -> Result<crate::model::provider_credentials::ProviderQuota, AdminError> {
        Err(AdminError::unavailable("插件额度事实查询暂不可用"))
    }

    async fn quota_history(
        &self,
        account: &ProviderAccountId,
        query: crate::model::quota_history::QuotaHistoryQuery,
    ) -> Result<crate::model::quota_history::QuotaHistoryPage, AdminError>;

    /// 通过 Provider 原生管理路径刷新额度；不向插件暴露凭据或执行额度重置
    async fn refresh_quota(
        &self,
        _account_id: &ProviderAccountId,
    ) -> Result<crate::model::provider_credentials::ProviderQuota, AdminError> {
        Err(AdminError::unavailable("插件额度观测刷新暂不可用"))
    }

    /// 上报插件受管账号 HTTP 请求收到的认证拒绝（如 401）；
    /// 实现必须校验目标为权威上游端点且凭据版本匹配，不破坏原 HTTP 响应透传
    async fn report_auth_rejection(
        &self,
        _account_id: &ProviderAccountId,
        _expected_revision: crate::model::Revision,
        _url: &str,
        _status: u16,
    ) -> Result<bool, AdminError> {
        Ok(false)
    }

    async fn save(
        &self,
        command: PreparedPluginAccountSave,
        context: &MutationContext,
    ) -> Result<PluginAccountSaveResult, AdminError>;

    /// 原子抢占账号独占空闲租约，防止插件出站探测与在途业务请求并发重叠
    async fn acquire_exclusive_lease(
        &self,
        _account_id: &ProviderAccountId,
        _deadline: gateway_core::lifecycle::Deadline,
        _cancellation: gateway_core::lifecycle::CancellationToken,
    ) -> Result<PluginAccountLeaseResult, AdminError> {
        Ok(PluginAccountLeaseResult::Unmanaged)
    }
}
