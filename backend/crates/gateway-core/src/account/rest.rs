//! 账号智能软休眠策略（24h 分套餐/单号多维封顶 + 组内高负载 1–2h 轮换软休眠）
//!
//! 软休眠期间所有存量老会话（含已绑定会话与已验签 `turn_state` 归属账号）继续由原号接客，
//! 仅拦截新会话；若同组全部健康号均处于软休眠，选号阶段按当次候选池动态兜底放行，不导致 503。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::SystemTime};

use super::ProviderAccountId;

pub const REST_REASON_CAP_24H_SESSIONS: &str = "cap_24h_sessions";
pub const REST_REASON_CAP_24H_REQUESTS: &str = "cap_24h_requests";
pub const REST_REASON_CAP_24H_USD: &str = "cap_24h_usd";
pub const REST_REASON_CAP_1H_REQUESTS: &str = "cap_1h_requests";
pub const REST_REASON_CAP_1H_USD: &str = "cap_1h_usd";
pub const REST_REASON_ROTATIONAL: &str = "rotational_rest";
pub const BREATHING_GRACE_KIND_CAP_24H: &str = "cap_24h";
pub const BREATHING_GRACE_KIND_CAP_1H: &str = "cap_1h";

#[must_use]
pub fn is_cap_24h_rest_reason(reason: Option<&str>) -> bool {
    matches!(
        reason,
        Some(REST_REASON_CAP_24H_SESSIONS | REST_REASON_CAP_24H_REQUESTS | REST_REASON_CAP_24H_USD)
    )
}

#[must_use]
pub fn is_cap_1h_rest_reason(reason: Option<&str>) -> bool {
    matches!(
        reason,
        Some(REST_REASON_CAP_1H_REQUESTS | REST_REASON_CAP_1H_USD)
    )
}

const MAX_PLAN_CAPS: usize = 32;
const MAX_ACCOUNT_OVERRIDES: usize = 512;
const MAX_ROTATIONAL_GROUPS: usize = 128;

fn default_effective_session_min_turns() -> u32 {
    2
}

fn default_cap_rest_min_minutes() -> u32 {
    90
}

fn default_cap_rest_max_minutes() -> u32 {
    150
}

fn default_burst_rest_min_minutes() -> u32 {
    30
}

fn default_burst_rest_max_minutes() -> u32 {
    60
}

fn default_plan_caps_1h() -> BTreeMap<String, AccountRestBurstCap> {
    BTreeMap::from([
        (
            "plus".to_owned(),
            AccountRestBurstCap {
                requests: 180,
                usd: 25,
            },
        ),
        (
            "team".to_owned(),
            AccountRestBurstCap {
                requests: 300,
                usd: 50,
            },
        ),
        (
            "self_serve_business_prolite".to_owned(),
            AccountRestBurstCap {
                requests: 850,
                usd: 360,
            },
        ),
        (
            "pro".to_owned(),
            AccountRestBurstCap {
                requests: 1000,
                usd: 450,
            },
        ),
        (
            "pro500".to_owned(),
            AccountRestBurstCap {
                requests: 1800,
                usd: 800,
            },
        ),
    ])
}

fn default_plan_caps_24h() -> BTreeMap<String, AccountRestPlanCap> {
    BTreeMap::from([
        (
            "plus".to_owned(),
            AccountRestPlanCap {
                effective_sessions: 40,
                requests: 1200,
                usd: 150,
            },
        ),
        (
            "team".to_owned(),
            AccountRestPlanCap {
                effective_sessions: 60,
                requests: 2000,
                usd: 300,
            },
        ),
        (
            "self_serve_business_prolite".to_owned(),
            AccountRestPlanCap {
                effective_sessions: 105,
                requests: 4500,
                usd: 1500,
            },
        ),
        (
            "pro".to_owned(),
            AccountRestPlanCap {
                effective_sessions: 150,
                requests: 6000,
                usd: 2500,
            },
        ),
        (
            "pro500".to_owned(),
            AccountRestPlanCap {
                effective_sessions: 250,
                requests: 12000,
                usd: 5000,
            },
        ),
    ])
}

fn default_rotational_enabled() -> bool {
    true
}

fn default_check_interval_seconds() -> u32 {
    300
}

fn default_min_active_accounts() -> u32 {
    2
}

fn default_max_resting_ratio_percent() -> u8 {
    25
}

fn default_min_work_minutes() -> u32 {
    180
}

fn default_rotational_rest_min_minutes() -> u32 {
    60
}

fn default_rotational_rest_max_minutes() -> u32 {
    120
}

/// 单个套餐（`plan_type`）的 24h 多维软休眠上限；任一维度为 0 表示不限制该维度
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRestPlanCap {
    #[serde(default)]
    pub effective_sessions: u32,
    #[serde(default)]
    pub requests: u32,
    #[serde(default)]
    pub usd: u32,
}

impl AccountRestPlanCap {
    #[must_use]
    pub const fn is_unlimited(self) -> bool {
        self.effective_sessions == 0 && self.requests == 0 && self.usd == 0
    }
}

/// 单个套餐（`plan_type`）的 1h 突发软休眠上限；任一维度为 0 表示不限制该维度
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRestBurstCap {
    #[serde(default)]
    pub requests: u32,
    #[serde(default)]
    pub usd: u32,
}

impl AccountRestBurstCap {
    #[must_use]
    pub const fn is_unlimited(self) -> bool {
        self.requests == 0 && self.usd == 0
    }
}

/// 单账号覆盖配置；`disabled = true` 豁免 24h / 1h 封顶与组内轮休
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRestOverride {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub effective_sessions: Option<u32>,
    #[serde(default)]
    pub requests: Option<u32>,
    #[serde(default)]
    pub usd: Option<u32>,
    #[serde(default)]
    pub requests_1h: Option<u32>,
    #[serde(default)]
    pub usd_1h: Option<u32>,
}

/// 组内高负载账号 1–2h 轮换软休眠策略
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RotationalRestPolicy {
    #[serde(default = "default_rotational_enabled")]
    pub enabled: bool,
    #[serde(default = "default_check_interval_seconds")]
    pub check_interval_seconds: u32,
    /// 组内至少保留的在线健康账号数（默认 2，即组内 >=3 个健康号时即可让最高负载号轮休）
    #[serde(default = "default_min_active_accounts")]
    pub min_active_accounts: u32,
    /// 单组最多同时轮休比例（百分比，1..=50，默认 25%，至少 1 个且不突破 min_active_accounts）
    #[serde(default = "default_max_resting_ratio_percent")]
    pub max_resting_ratio_percent: u8,
    /// 上一次轮休结束后至少连续工作多少分钟才可再次被选中轮休
    #[serde(default = "default_min_work_minutes")]
    pub min_work_minutes: u32,
    #[serde(default = "default_rotational_rest_min_minutes")]
    pub rest_min_minutes: u32,
    #[serde(default = "default_rotational_rest_max_minutes")]
    pub rest_max_minutes: u32,
    /// 为空时应用于全部启用分组；非空时仅应用于白名单分组
    #[serde(default)]
    pub group_ids: Vec<String>,
}

impl Default for RotationalRestPolicy {
    fn default() -> Self {
        Self {
            enabled: default_rotational_enabled(),
            check_interval_seconds: default_check_interval_seconds(),
            min_active_accounts: default_min_active_accounts(),
            max_resting_ratio_percent: default_max_resting_ratio_percent(),
            min_work_minutes: default_min_work_minutes(),
            rest_min_minutes: default_rotational_rest_min_minutes(),
            rest_max_minutes: default_rotational_rest_max_minutes(),
            group_ids: Vec::new(),
        }
    }
}

/// 账号智能软休眠全局策略（持久化于 `runtime_settings.account_rest_policy_json`）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountRestPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_effective_session_min_turns")]
    pub effective_session_min_turns: u32,
    #[serde(default = "default_cap_rest_min_minutes")]
    pub cap_rest_min_minutes: u32,
    #[serde(default = "default_cap_rest_max_minutes")]
    pub cap_rest_max_minutes: u32,
    #[serde(default = "default_burst_rest_min_minutes")]
    pub burst_rest_min_minutes: u32,
    #[serde(default = "default_burst_rest_max_minutes")]
    pub burst_rest_max_minutes: u32,
    #[serde(default = "default_plan_caps_24h")]
    pub plan_caps_24h: BTreeMap<String, AccountRestPlanCap>,
    #[serde(default = "default_plan_caps_1h")]
    pub plan_caps_1h: BTreeMap<String, AccountRestBurstCap>,
    #[serde(default)]
    pub account_overrides: BTreeMap<String, AccountRestOverride>,
    #[serde(default)]
    pub rotational_rest: RotationalRestPolicy,
}

impl Default for AccountRestPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            effective_session_min_turns: default_effective_session_min_turns(),
            cap_rest_min_minutes: default_cap_rest_min_minutes(),
            cap_rest_max_minutes: default_cap_rest_max_minutes(),
            burst_rest_min_minutes: default_burst_rest_min_minutes(),
            burst_rest_max_minutes: default_burst_rest_max_minutes(),
            plan_caps_24h: default_plan_caps_24h(),
            plan_caps_1h: default_plan_caps_1h(),
            account_overrides: BTreeMap::new(),
            rotational_rest: RotationalRestPolicy::default(),
        }
    }
}

impl AccountRestPolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=10).contains(&self.effective_session_min_turns) {
            return Err("account_rest_policy.effective_session_min_turns");
        }
        if !(15..=1440).contains(&self.cap_rest_min_minutes)
            || !(15..=1440).contains(&self.cap_rest_max_minutes)
            || self.cap_rest_min_minutes > self.cap_rest_max_minutes
        {
            return Err("account_rest_policy.cap_rest_minutes");
        }
        if !(15..=720).contains(&self.burst_rest_min_minutes)
            || !(15..=720).contains(&self.burst_rest_max_minutes)
            || self.burst_rest_min_minutes > self.burst_rest_max_minutes
        {
            return Err("account_rest_policy.burst_rest_minutes");
        }
        if self.plan_caps_24h.len() > MAX_PLAN_CAPS {
            return Err("account_rest_policy.plan_caps_24h");
        }
        for plan_key in self.plan_caps_24h.keys() {
            let trimmed = plan_key.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err("account_rest_policy.plan_caps_24h");
            }
        }
        if self.plan_caps_1h.len() > MAX_PLAN_CAPS {
            return Err("account_rest_policy.plan_caps_1h");
        }
        for plan_key in self.plan_caps_1h.keys() {
            let trimmed = plan_key.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err("account_rest_policy.plan_caps_1h");
            }
        }
        if self.account_overrides.len() > MAX_ACCOUNT_OVERRIDES {
            return Err("account_rest_policy.account_overrides");
        }
        for account_id in self.account_overrides.keys() {
            if ProviderAccountId::new(account_id.clone()).is_err() {
                return Err("account_rest_policy.account_overrides");
            }
        }
        let rot = &self.rotational_rest;
        if !(60..=3600).contains(&rot.check_interval_seconds) {
            return Err("account_rest_policy.rotational_rest.check_interval_seconds");
        }
        if !(1..=100).contains(&rot.min_active_accounts) {
            return Err("account_rest_policy.rotational_rest.min_active_accounts");
        }
        if !(1..=50).contains(&rot.max_resting_ratio_percent) {
            return Err("account_rest_policy.rotational_rest.max_resting_ratio_percent");
        }
        if !(30..=1440).contains(&rot.min_work_minutes) {
            return Err("account_rest_policy.rotational_rest.min_work_minutes");
        }
        if !(15..=720).contains(&rot.rest_min_minutes)
            || !(15..=720).contains(&rot.rest_max_minutes)
            || rot.rest_min_minutes > rot.rest_max_minutes
        {
            return Err("account_rest_policy.rotational_rest.rest_minutes");
        }
        if rot.group_ids.len() > MAX_ROTATIONAL_GROUPS {
            return Err("account_rest_policy.rotational_rest.group_ids");
        }
        let mut seen = std::collections::BTreeSet::new();
        for group_id in &rot.group_ids {
            if super::scope::AccountGroupId::new(group_id.clone()).is_err()
                || !seen.insert(group_id.as_str())
            {
                return Err("account_rest_policy.rotational_rest.group_ids");
            }
        }
        Ok(())
    }

    /// 计算单个账号生效的 24h 封顶策略；返回 `None` 表示该账号被豁免
    #[must_use]
    pub fn effective_cap_for(
        &self,
        account_id: &str,
        plan_type: Option<&str>,
    ) -> Option<AccountRestPlanCap> {
        let override_cfg = self.account_overrides.get(account_id).copied();
        if override_cfg.is_some_and(|ov| ov.disabled) {
            return None;
        }
        let base = plan_type
            .map(|p| p.trim().to_ascii_lowercase())
            .and_then(|normalized| {
                self.plan_caps_24h
                    .iter()
                    .find(|(k, _)| k.trim().to_ascii_lowercase() == normalized)
                    .map(|(_, v)| *v)
            })
            .unwrap_or_default();
        let cap = match override_cfg {
            Some(ov) => AccountRestPlanCap {
                effective_sessions: ov.effective_sessions.unwrap_or(base.effective_sessions),
                requests: ov.requests.unwrap_or(base.requests),
                usd: ov.usd.unwrap_or(base.usd),
            },
            None => base,
        };
        (!cap.is_unlimited()).then_some(cap)
    }

    /// 计算单个账号生效的 1h 突发封顶策略；返回 `None` 表示该账号被豁免或未配置
    #[must_use]
    pub fn effective_burst_cap_for(
        &self,
        account_id: &str,
        plan_type: Option<&str>,
    ) -> Option<AccountRestBurstCap> {
        let override_cfg = self.account_overrides.get(account_id).copied();
        if override_cfg.is_some_and(|ov| ov.disabled) {
            return None;
        }
        let base = plan_type
            .map(|p| p.trim().to_ascii_lowercase())
            .and_then(|normalized| {
                self.plan_caps_1h
                    .iter()
                    .find(|(k, _)| k.trim().to_ascii_lowercase() == normalized)
                    .map(|(_, v)| *v)
            })
            .unwrap_or_default();
        let cap = match override_cfg {
            Some(ov) => AccountRestBurstCap {
                requests: ov.requests_1h.unwrap_or(base.requests),
                usd: ov.usd_1h.unwrap_or(base.usd),
            },
            None => base,
        };
        (!cap.is_unlimited()).then_some(cap)
    }

    #[must_use]
    pub fn is_account_exempt(&self, account_id: &str) -> bool {
        self.account_overrides
            .get(account_id)
            .is_some_and(|ov| ov.disabled)
    }
}

/// 单账号持久化软休眠与 24h / 1h 统计快照
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRestState {
    pub rest_until: Option<DateTime<Utc>>,
    pub rest_reason: Option<String>,
    pub rest_group_id: Option<String>,
    pub rest_started_at: Option<DateTime<Utc>>,
    pub last_rest_ended_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub manual_resume_grace_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub breathing_grace_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub breathing_grace_kind: Option<String>,
    pub sessions_24h: u32,
    pub requests_24h: u32,
    pub usd_24h_micros: i64,
    #[serde(default)]
    pub requests_1h: u32,
    #[serde(default)]
    pub usd_1h_micros: i64,
}

impl AccountRestState {
    #[must_use]
    pub fn is_resting_at(&self, now: SystemTime) -> bool {
        self.rest_until
            .is_some_and(|until| SystemTime::from(until) > now)
    }

    #[must_use]
    pub fn is_burst_resting_at(&self, now: SystemTime) -> bool {
        self.is_resting_at(now) && is_cap_1h_rest_reason(self.rest_reason.as_deref())
    }

    #[must_use]
    pub fn is_resting_at_utc(&self, now: DateTime<Utc>) -> bool {
        self.rest_until.is_some_and(|until| until > now)
    }
}

/// 冻结在 `RuntimeAccountDirectory` 中的全量软休眠状态表（O(1) 内存查询）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountRestSnapshot {
    pub states: BTreeMap<ProviderAccountId, AccountRestState>,
}

impl AccountRestSnapshot {
    #[must_use]
    pub fn new(states: BTreeMap<ProviderAccountId, AccountRestState>) -> Self {
        Self { states }
    }

    #[must_use]
    pub fn is_soft_resting(&self, id: &ProviderAccountId, now: SystemTime) -> bool {
        self.states
            .get(id)
            .is_some_and(|state| state.is_resting_at(now))
    }

    #[must_use]
    pub fn is_burst_soft_resting(&self, id: &ProviderAccountId, now: SystemTime) -> bool {
        self.states
            .get(id)
            .is_some_and(|state| state.is_burst_resting_at(now))
    }

    #[must_use]
    pub fn get(&self, id: &ProviderAccountId) -> Option<&AccountRestState> {
        self.states.get(id)
    }
}
