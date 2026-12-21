//! `x-codex-turn-state` 账号归属零信任校验缓存，阻断跨账号或未观测路由票据回放

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
const SESSION_STREAK_WINDOW: Duration = Duration::from_secs(10 * 60);
const SESSION_STREAK_CAPACITY: usize = 16;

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
    pub(super) session_streak: usize,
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
            session_streak: 0,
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

struct SessionRotationStreak {
    last_observed_at: Instant,
    count: usize,
}

#[derive(Default)]
struct TransportRotationWindow {
    events: VecDeque<RotationEvent>,
    streaks: BTreeMap<[u8; 32], SessionRotationStreak>,
}

#[derive(Default)]
struct AccountRotationWindow {
    http: TransportRotationWindow,
    ws: TransportRotationWindow,
}

impl AccountRotationWindow {
    fn transport_state_mut(
        &mut self,
        transport: CodexBackendTransport,
    ) -> Option<&mut TransportRotationWindow> {
        match transport {
            CodexBackendTransport::HttpSse => Some(&mut self.http),
            CodexBackendTransport::WebSocket => Some(&mut self.ws),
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
                session_streak: 0,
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
                && let Some(state) = window.transport_state_mut(transport)
            {
                state.events.clear();
                // 仅清除当前会话的连续换票计数，避免其他健康会话的 unchanged 掩盖单会话异常。
                state.streaks.remove(&session_hash);
            }
            return TurnStateObservationReport {
                status: "unchanged",
                reason: None,
                transport: transport_label(transport),
                distinct_sessions: 0,
                distinct_tokens: 0,
                session_streak: 0,
                suspected: false,
            };
        }
        if monitor.peek(account_id).is_none() {
            monitor.put(account_id.clone(), AccountRotationWindow::default());
        }
        let window = monitor.get_mut(account_id).expect("inserted window");
        let Some(state) = window.transport_state_mut(transport) else {
            return TurnStateObservationReport::skipped(transport, "unsupported_transport");
        };
        let events = &mut state.events;
        let streaks = &mut state.streaks;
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
        streaks.retain(|_, entry| {
            now.saturating_duration_since(entry.last_observed_at) <= SESSION_STREAK_WINDOW
        });
        let session_streak = if let Some(entry) = streaks.get_mut(&session_hash) {
            entry.count = entry.count.saturating_add(1);
            entry.last_observed_at = now;
            entry.count
        } else {
            if streaks.len() >= SESSION_STREAK_CAPACITY
                && let Some(oldest_key) = streaks
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_observed_at)
                    .map(|(key, _)| *key)
            {
                streaks.remove(&oldest_key);
            }
            streaks.insert(
                session_hash,
                SessionRotationStreak {
                    last_observed_at: now,
                    count: 1,
                },
            );
            1
        };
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
            session_streak,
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
