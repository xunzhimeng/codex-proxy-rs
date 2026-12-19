//! `x-codex-turn-state` 账号归属零信任校验缓存，阻断跨账号或未观测路由票据回放

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateway_core::account::ProviderAccountId;
use lru::LruCache;
use sha2::{Digest, Sha256};

const TURN_STATE_OWNERSHIP_CAPACITY: usize = 32_768;
const TURN_STATE_OWNERSHIP_TTL: Duration = Duration::from_secs(6 * 60 * 60);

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

struct TurnStateOwnerEntry {
    account_id: ProviderAccountId,
    observed_at: Instant,
}

/// 进程内有界 `x-codex-turn-state` 归属缓存；仅存储票据的 SHA-256 摘要，不落明文
#[derive(Clone)]
pub(crate) struct TurnStateOwnershipCache {
    inner: Arc<Mutex<LruCache<[u8; 32], TurnStateOwnerEntry>>>,
}

impl Default for TurnStateOwnershipCache {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LruCache::new(
                NonZeroUsize::new(TURN_STATE_OWNERSHIP_CAPACITY).expect("positive capacity"),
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
        let hash = token_hash(token);
        let mut cache = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.put(
            hash,
            TurnStateOwnerEntry {
                account_id: account_id.clone(),
                observed_at: Instant::now(),
            },
        );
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

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}
