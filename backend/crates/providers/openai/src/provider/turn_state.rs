//! `x-codex-turn-state` 账号归属零信任校验缓存，阻断跨账号或未观测路由票据回放

use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateway_core::account::ProviderAccountId;
use lru::LruCache;
use sha2::{Digest, Sha256};

use crate::transport::CodexBackendTransport;

const TURN_STATE_OWNERSHIP_CAPACITY: usize = 32_768;
const TURN_STATE_OWNERSHIP_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const ROTATION_MONITOR_CAPACITY: usize = 4_096;
pub(super) const ROTATION_WINDOW: Duration = Duration::from_secs(30 * 60);
pub(super) const ROTATION_MAX_TICKET_AGE: Duration = Duration::from_secs(15 * 60);
const ROTATION_MAX_EVENTS_PER_ACCOUNT: usize = 16;
const ROTATION_MIN_DISTINCT_SESSIONS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TurnStateVerification {
    Absent,
    VerifiedSameAccount,
    ForeignAccount,
    Unverified,
}

impl TurnStateVerification {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::VerifiedSameAccount => "verified_same",
            Self::ForeignAccount => "foreign_account",
            Self::Unverified => "unverified_stripped",
        }
    }
}

#[derive(Clone)]
pub(super) struct CompletedTurnBaseline {
    pub(super) session_hash: [u8; 32],
    pub(super) upstream_model: String,
    pub(super) service_tier: Option<String>,
    pub(super) transport: CodexBackendTransport,
    pub(super) egress_hash: [u8; 32],
    pub(super) completed_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TurnStateObservationReport {
    pub(super) status: &'static str,
    pub(super) reason: Option<&'static str>,
    pub(super) transport: &'static str,
    pub(super) distinct_sessions: usize,
    pub(super) distinct_tokens: usize,
    pub(super) suspected: bool,
}

impl TurnStateObservationReport {
    pub(super) const fn skipped(transport: CodexBackendTransport, reason: &'static str) -> Self {
        Self {
            status: "skipped",
            reason: Some(reason),
            transport: transport_label(transport),
            distinct_sessions: 0,
            distinct_tokens: 0,
            suspected: false,
        }
    }
}

const fn transport_label(transport: CodexBackendTransport) -> &'static str {
    match transport {
        CodexBackendTransport::HttpSse => "http_sse",
        CodexBackendTransport::WebSocket => "websocket",
        CodexBackendTransport::HttpJson => "http_json",
    }
}

struct TurnStateOwnerEntry {
    account_id: ProviderAccountId,
    observed_at: Instant,
    completed_baseline: Option<CompletedTurnBaseline>,
}

struct RotationEvent {
    observed_at: Instant,
    session_hash: [u8; 32],
    incoming_hash: [u8; 32],
}

#[derive(Default)]
struct AccountRotationWindow {
    http_events: VecDeque<RotationEvent>,
    ws_events: VecDeque<RotationEvent>,
}

impl AccountRotationWindow {
    fn events_mut(
        &mut self,
        transport: CodexBackendTransport,
    ) -> Option<&mut VecDeque<RotationEvent>> {
        match transport {
            CodexBackendTransport::HttpSse => Some(&mut self.http_events),
            CodexBackendTransport::WebSocket => Some(&mut self.ws_events),
            CodexBackendTransport::HttpJson => None,
        }
    }
}

/// 进程内有界 `x-codex-turn-state` 归属与被动轮换观测缓存；仅存储 SHA-256 摘要，不落明文
#[derive(Clone)]
pub(crate) struct TurnStateOwnershipCache {
    inner: Arc<Mutex<LruCache<[u8; 32], TurnStateOwnerEntry>>>,
    rotation: Arc<Mutex<LruCache<ProviderAccountId, AccountRotationWindow>>>,
}

impl Default for TurnStateOwnershipCache {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(TURN_STATE_OWNERSHIP_CAPACITY).expect("positive capacity"),
            ))),
            rotation: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(ROTATION_MONITOR_CAPACITY).expect("positive capacity"),
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TurnStateOwnerHint {
    Absent,
    Verified(ProviderAccountId),
    Ambiguous,
    Unverified,
}

impl TurnStateOwnershipCache {
    /// 只读探测票据归属提示（不修改 LRU 顺序），供选号阶段区分“字段存在”与“已验签归属账号”
    pub(super) fn inspect(&self, tokens: &[String]) -> TurnStateOwnerHint {
        if tokens.is_empty() {
            return TurnStateOwnerHint::Absent;
        }
        let now = Instant::now();
        let cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut verified_owner: Option<ProviderAccountId> = None;
        for token in tokens {
            let hash = token_hash(token);
            let owner = cache
                .peek(&hash)
                .filter(|entry| {
                    now.saturating_duration_since(entry.observed_at) <= TURN_STATE_OWNERSHIP_TTL
                })
                .map(|entry| &entry.account_id);
            let Some(owner) = owner else {
                return TurnStateOwnerHint::Unverified;
            };
            match &verified_owner {
                None => verified_owner = Some(owner.clone()),
                Some(existing) if existing != owner => return TurnStateOwnerHint::Ambiguous,
                Some(_) => {}
            }
        }
        verified_owner.map_or(TurnStateOwnerHint::Unverified, TurnStateOwnerHint::Verified)
    }

    pub(super) fn record(&self, token: &str, account_id: &ProviderAccountId) {
        let token = token.trim();
        if token.is_empty() {
            return;
        }
        let now = Instant::now();
        let hash = token_hash(token);
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let preserved_baseline = cache
            .peek(&hash)
            .filter(|entry| {
                &entry.account_id == account_id
                    && now.saturating_duration_since(entry.observed_at) <= TURN_STATE_OWNERSHIP_TTL
            })
            .and_then(|entry| entry.completed_baseline.clone());
        cache.put(
            hash,
            TurnStateOwnerEntry {
                account_id: account_id.clone(),
                observed_at: now,
                completed_baseline: preserved_baseline,
            },
        );
    }

    pub(super) fn record_completed_baseline(
        &self,
        hash: [u8; 32],
        account_id: &ProviderAccountId,
        baseline: CompletedTurnBaseline,
    ) {
        let now = Instant::now();
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = cache.peek(&hash)
            && &existing.account_id != account_id
            && now.saturating_duration_since(existing.observed_at) <= TURN_STATE_OWNERSHIP_TTL
        {
            return;
        }
        cache.put(
            hash,
            TurnStateOwnerEntry {
                account_id: account_id.clone(),
                observed_at: now,
                completed_baseline: Some(baseline),
            },
        );
    }

    pub(super) fn lookup_completed_baseline(
        &self,
        hash: &[u8; 32],
        account_id: &ProviderAccountId,
        max_age: Duration,
    ) -> Option<CompletedTurnBaseline> {
        let now = Instant::now();
        let cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = cache.peek(hash)?;
        if &entry.account_id != account_id
            || now.saturating_duration_since(entry.observed_at) > TURN_STATE_OWNERSHIP_TTL
        {
            return None;
        }
        let baseline = entry.completed_baseline.as_ref()?;
        (now.saturating_duration_since(baseline.completed_at) <= max_age).then(|| baseline.clone())
    }

    /// 仅在完整成功的终态请求上推进被动换票滑动窗口（纯观测，不影响路由/停用）
    pub(super) fn observe_completed_turn(
        &self,
        account_id: &ProviderAccountId,
        transport: CodexBackendTransport,
        session_hash: [u8; 32],
        incoming_hash: [u8; 32],
        response_hash: Option<[u8; 32]>,
    ) -> TurnStateObservationReport {
        let Some(response_hash) = response_hash else {
            return TurnStateObservationReport {
                status: "omitted",
                reason: None,
                transport: transport_label(transport),
                distinct_sessions: 0,
                distinct_tokens: 0,
                suspected: false,
            };
        };
        let now = Instant::now();
        let mut monitor = self
            .rotation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if response_hash == incoming_hash {
            if let Some(window) = monitor.get_mut(account_id)
                && let Some(events) = window.events_mut(transport)
            {
                events.clear();
            }
            return TurnStateObservationReport {
                status: "unchanged",
                reason: None,
                transport: transport_label(transport),
                distinct_sessions: 0,
                distinct_tokens: 0,
                suspected: false,
            };
        }
        if monitor.peek(account_id).is_none() {
            monitor.put(account_id.clone(), AccountRotationWindow::default());
        }
        let window = monitor.get_mut(account_id).expect("inserted window");
        let Some(events) = window.events_mut(transport) else {
            return TurnStateObservationReport::skipped(transport, "unsupported_transport");
        };
        while events
            .front()
            .is_some_and(|event| now.saturating_duration_since(event.observed_at) > ROTATION_WINDOW)
        {
            events.pop_front();
        }
        // 按 incoming_hash 去重，防止同会话并发请求把单次合法轮换放大为多次命中。
        if !events
            .iter()
            .any(|event| event.incoming_hash == incoming_hash)
        {
            if events.len() >= ROTATION_MAX_EVENTS_PER_ACCOUNT {
                events.pop_front();
            }
            events.push_back(RotationEvent {
                observed_at: now,
                session_hash,
                incoming_hash,
            });
        }
        let distinct_sessions = events
            .iter()
            .map(|event| event.session_hash)
            .collect::<BTreeSet<_>>()
            .len();
        let distinct_tokens = events
            .iter()
            .map(|event| event.incoming_hash)
            .collect::<BTreeSet<_>>()
            .len();
        // 首期仅 HTTP SSE 参与疑似标记；WebSocket 仅独立计数观测。
        let suspected = transport == CodexBackendTransport::HttpSse
            && distinct_sessions >= ROTATION_MIN_DISTINCT_SESSIONS
            && distinct_tokens >= ROTATION_MIN_DISTINCT_SESSIONS;
        TurnStateObservationReport {
            status: "rotated",
            reason: None,
            transport: transport_label(transport),
            distinct_sessions,
            distinct_tokens,
            suspected,
        }
    }

    pub(super) fn record_headers(
        &self,
        headers: &[(String, Bytes)],
        account_id: &ProviderAccountId,
    ) {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("x-codex-turn-state")
                && let Ok(token) = std::str::from_utf8(value)
            {
                self.record(token, account_id);
            }
        }
    }

    pub(super) fn verify(
        &self,
        tokens: &[String],
        target_account: &ProviderAccountId,
    ) -> TurnStateVerification {
        if tokens.is_empty() {
            return TurnStateVerification::Absent;
        }
        let now = Instant::now();
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut has_unverified = false;
        for token in tokens {
            let hash = token_hash(token);
            let owner = match cache.get(&hash) {
                Some(entry)
                    if now.saturating_duration_since(entry.observed_at)
                        <= TURN_STATE_OWNERSHIP_TTL =>
                {
                    Some(entry.account_id.clone())
                }
                Some(_) => {
                    cache.pop(&hash);
                    None
                }
                None => None,
            };
            match owner {
                Some(owner) if &owner != target_account => {
                    return TurnStateVerification::ForeignAccount;
                }
                Some(_) => {}
                None => has_unverified = true,
            }
        }
        if has_unverified {
            TurnStateVerification::Unverified
        } else {
            TurnStateVerification::VerifiedSameAccount
        }
    }
}

pub(super) fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub(super) fn scoped_hash(domain: &str, parts: &[&str]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0]);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str) -> ProviderAccountId {
        ProviderAccountId::new(id).unwrap()
    }

    #[test]
    fn rotation_monitor_dedupes_tokens_requires_two_sessions_and_resets_on_unchanged() {
        let cache = TurnStateOwnershipCache::default();
        let acct = account("acct_rot_test");
        let s1 = scoped_hash("session", &["k", "s1"]);
        let s2 = scoped_hash("session", &["k", "s2"]);
        let t1 = token_hash("t1");
        let t2 = token_hash("t2");
        let t3 = token_hash("t3");

        // 并发请求复用同一个旧票 t1 时去重只计 1 个 token，不触发疑似
        let r1 =
            cache.observe_completed_turn(&acct, CodexBackendTransport::HttpSse, s1, t1, Some(t2));
        assert_eq!(r1.status, "rotated");
        assert_eq!(r1.distinct_sessions, 1);
        assert_eq!(r1.distinct_tokens, 1);
        assert!(!r1.suspected);

        let r_dup =
            cache.observe_completed_turn(&acct, CodexBackendTransport::HttpSse, s2, t1, Some(t2));
        assert_eq!(r_dup.distinct_tokens, 1);
        assert!(!r_dup.suspected);

        // 第二个不同会话 + 不同旧票 t2 发生换票 -> 触发疑似
        let r2 =
            cache.observe_completed_turn(&acct, CodexBackendTransport::HttpSse, s2, t2, Some(t3));
        assert_eq!(r2.status, "rotated");
        assert_eq!(r2.distinct_sessions, 2);
        assert_eq!(r2.distinct_tokens, 2);
        assert!(r2.suspected);

        // omitted 不清零也不误报
        let r_omitted =
            cache.observe_completed_turn(&acct, CodexBackendTransport::HttpSse, s2, t3, None);
        assert_eq!(r_omitted.status, "omitted");
        assert!(!r_omitted.suspected);

        // 未换票清零连击
        let r_same =
            cache.observe_completed_turn(&acct, CodexBackendTransport::HttpSse, s2, t3, Some(t3));
        assert_eq!(r_same.status, "unchanged");
        assert_eq!(r_same.distinct_sessions, 0);
        assert_eq!(r_same.distinct_tokens, 0);
        assert!(!r_same.suspected);

        // 清零后重新单次换票不会立即疑似
        let r_after = cache.observe_completed_turn(
            &acct,
            CodexBackendTransport::HttpSse,
            s1,
            token_hash("t4"),
            Some(token_hash("t5")),
        );
        assert_eq!(r_after.distinct_sessions, 1);
        assert!(!r_after.suspected);
    }

    #[test]
    fn websocket_observation_stays_isolated_and_never_suspects() {
        let cache = TurnStateOwnershipCache::default();
        let acct = account("acct_ws_obs");
        let s1 = scoped_hash("session", &["k", "ws1"]);
        let s2 = scoped_hash("session", &["k", "ws2"]);
        let r1 = cache.observe_completed_turn(
            &acct,
            CodexBackendTransport::WebSocket,
            s1,
            token_hash("wt1"),
            Some(token_hash("wt2")),
        );
        let r2 = cache.observe_completed_turn(
            &acct,
            CodexBackendTransport::WebSocket,
            s2,
            token_hash("wt2"),
            Some(token_hash("wt3")),
        );
        assert_eq!(r1.transport, "websocket");
        assert!(!r1.suspected);
        assert_eq!(r2.distinct_sessions, 2);
        assert!(!r2.suspected);
    }

    #[test]
    fn record_preserves_same_account_completed_baseline_and_respects_max_age() {
        let cache = TurnStateOwnershipCache::default();
        let acct_a = account("acct_base_a");
        let acct_b = account("acct_base_b");
        let h = token_hash("tok-base");
        let base = CompletedTurnBaseline {
            session_hash: scoped_hash("session", &["k", "s"]),
            upstream_model: "gpt-5.4".to_owned(),
            service_tier: None,
            transport: CodexBackendTransport::HttpSse,
            egress_hash: scoped_hash("egress", &["direct"]),
            completed_at: Instant::now(),
        };
        cache.record_completed_baseline(h, &acct_a, base);
        // 同账号提前 record 不擦除已完成基线
        cache.record("tok-base", &acct_a);
        assert!(
            cache
                .lookup_completed_baseline(&h, &acct_a, ROTATION_MAX_TICKET_AGE)
                .is_some()
        );
        assert!(
            cache
                .lookup_completed_baseline(&h, &acct_b, ROTATION_MAX_TICKET_AGE)
                .is_none()
        );
        assert!(
            cache
                .lookup_completed_baseline(&h, &acct_a, Duration::ZERO)
                .is_none()
        );
    }

    #[test]
    fn rotation_monitor_bounds_accounts_and_events() {
        let cache = TurnStateOwnershipCache::default();
        for i in 0..(ROTATION_MONITOR_CAPACITY + 16) {
            let acct = account(&format!("acct_cap_{i}"));
            let s = scoped_hash("session", &["k", &i.to_string()]);
            cache.observe_completed_turn(
                &acct,
                CodexBackendTransport::HttpSse,
                s,
                token_hash(&format!("in-{i}")),
                Some(token_hash(&format!("out-{i}"))),
            );
        }
        let hot = account("acct_cap_hot");
        for i in 0..(ROTATION_MAX_EVENTS_PER_ACCOUNT + 8) {
            let s = scoped_hash("session", &["k", &i.to_string()]);
            cache.observe_completed_turn(
                &hot,
                CodexBackendTransport::HttpSse,
                s,
                token_hash(&format!("h-in-{i}")),
                Some(token_hash(&format!("h-out-{i}"))),
            );
        }
        let guard = cache.rotation.lock().unwrap();
        assert!(guard.len() <= ROTATION_MONITOR_CAPACITY);
        assert!(guard.peek(&hot).unwrap().http_events.len() <= ROTATION_MAX_EVENTS_PER_ACCOUNT);
    }
}
