//! 按 `(account_id, egress_key)` 严格隔离的有界内存基础设施 Cookie 池
//!
//! 仅保存易失 Cloudflare / OpenAI 负载均衡路由 Cookie，不落 PostgreSQL、
//! 不递增 `credential_revision` / `quota_warmup_revision`，严禁跨账号或跨代理共享。

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use cookie::Cookie;
use gateway_core::account::{ProviderAccount, ProviderAccountId};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use super::cookie::{
    CookieHeaderError, MAX_COOKIE_HEADER_BYTES, cookie_expiry, cookie_path_matches,
    default_cookie_path, domain_matches, normalize_domain, valid_cookie_name,
};
use super::proxy_egress_key;
use super::types::CODEX_AUTHENTICATION_KIND_OAUTH;

const MAX_INFRA_COOKIE_BUCKETS: usize = 4_096;
const MAX_INFRA_COOKIES_PER_BUCKET: usize = 16;
const MAX_INFRA_SET_COOKIE_BYTES: usize = 8 * 1024;
const DEFAULT_INFRA_COOKIE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_INFRA_COOKIE_TTL: Duration = Duration::from_hours(24);
const OFFICIAL_INFRA_DOMAINS: [&str; 2] = ["chatgpt.com", "openai.com"];

type EgressKey = Option<(String, u16)>;
type InfraBucketKey = (ProviderAccountId, EgressKey);
type CookieEntryKey = (String, String, String);

struct InfraCookieEntry {
    name: String,
    value: SecretString,
    domain: String,
    path: String,
    host_only: bool,
    secure: bool,
    expires_at: DateTime<Utc>,
}

struct InfraCookieState {
    buckets: lru::LruCache<InfraBucketKey, BTreeMap<CookieEntryKey, InfraCookieEntry>>,
    account_egress: HashMap<ProviderAccountId, EgressKey>,
}

impl Default for InfraCookieState {
    fn default() -> Self {
        Self {
            buckets: lru::LruCache::new(
                NonZeroUsize::new(MAX_INFRA_COOKIE_BUCKETS).expect("non-zero capacity"),
            ),
            account_egress: HashMap::new(),
        }
    }
}

/// 按 `(account_id, egress_key)` 隔离的内存基础设施 Cookie 池
pub(crate) struct InfraCookiePool {
    state: Mutex<InfraCookieState>,
}

impl Default for InfraCookiePool {
    fn default() -> Self {
        Self {
            state: Mutex::new(InfraCookieState::default()),
        }
    }
}

impl std::fmt::Debug for InfraCookiePool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .buckets
            .len();
        formatter
            .debug_struct("InfraCookiePool")
            .field("bucket_count", &len)
            .finish()
    }
}

impl InfraCookiePool {
    /// 捕获响应中的易失基础设施 `Set-Cookie`（纯内存、按账号与出口隔离）
    pub(crate) fn capture(
        &self,
        account: &ProviderAccount,
        response_origin: &Url,
        headers: &[String],
    ) {
        self.capture_at(account, response_origin, headers, Utc::now());
    }

    pub(crate) fn capture_at(
        &self,
        account: &ProviderAccount,
        response_origin: &Url,
        headers: &[String],
        now: DateTime<Utc>,
    ) {
        if headers.is_empty() || account.authentication_kind() != CODEX_AUTHENTICATION_KIND_OAUTH {
            return;
        }
        let Some(origin) = official_https_url(response_origin) else {
            return;
        };
        let Ok(origin_host) = origin.host_str().map(normalize_domain).transpose() else {
            return;
        };
        let Some(origin_host) = origin_host else {
            return;
        };
        let parsed = headers
            .iter()
            .filter_map(|raw| parse_infra_set_cookie(raw, &origin, &origin_host, now))
            .collect::<Vec<_>>();
        if parsed.is_empty() {
            return;
        }

        let egress_key = account.outbound_proxy().and_then(proxy_egress_key);
        let account_id = account.id().clone();
        let bucket_key = (account_id.clone(), egress_key.clone());

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evict_if_egress_changed(&mut state, &account_id, &egress_key);

        let mut bucket = state.buckets.pop(&bucket_key).unwrap_or_default();
        bucket.retain(|_, entry| entry.expires_at > now);

        for item in parsed {
            let key = (item.name, item.domain, item.path);
            match item.value {
                Some(value) => {
                    bucket.insert(
                        key.clone(),
                        InfraCookieEntry {
                            name: key.0,
                            value,
                            domain: key.1,
                            path: key.2,
                            host_only: item.host_only,
                            secure: item.secure,
                            expires_at: item.expires_at,
                        },
                    );
                }
                None => {
                    bucket.remove(&key);
                }
            }
        }
        while bucket.len() > MAX_INFRA_COOKIES_PER_BUCKET {
            let Some(earliest) = bucket
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            bucket.remove(&earliest);
        }
        if bucket.is_empty() {
            state.account_egress.remove(&account_id);
            return;
        }
        if let Some(((evicted_id, evicted_egress), _)) = state.buckets.push(bucket_key, bucket)
            && state.account_egress.get(&evicted_id) == Some(&evicted_egress)
        {
            state.account_egress.remove(&evicted_id);
        }
        state.account_egress.insert(account_id, egress_key);
    }

    /// 取出当前账号在当前出口与目标 URL 下可回放的内存基础设施 Cookie（名、值）
    pub(crate) fn cookie_pairs_for(
        &self,
        account: &ProviderAccount,
        target_url: &Url,
        now: DateTime<Utc>,
    ) -> Vec<(String, SecretString)> {
        if account.authentication_kind() != CODEX_AUTHENTICATION_KIND_OAUTH {
            return Vec::new();
        }
        let Some(target) = official_https_url(target_url) else {
            return Vec::new();
        };
        let Ok(Some(target_host)) = target.host_str().map(normalize_domain).transpose() else {
            return Vec::new();
        };
        let egress_key = account.outbound_proxy().and_then(proxy_egress_key);
        let account_id = account.id();
        let bucket_key = (account_id.clone(), egress_key.clone());

        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evict_if_egress_changed(&mut state, account_id, &egress_key);

        let Some(bucket) = state.buckets.get_mut(&bucket_key) else {
            return Vec::new();
        };
        bucket.retain(|_, entry| entry.expires_at > now);
        if bucket.is_empty() {
            state.buckets.pop(&bucket_key);
            state.account_egress.remove(account_id);
            return Vec::new();
        }
        let mut pairs = Vec::with_capacity(bucket.len());
        for entry in bucket.values() {
            if entry.secure && target.scheme() != "https" {
                continue;
            }
            if !cookie_path_matches(target.path(), &entry.path) {
                continue;
            }
            let host_ok = if entry.host_only {
                target_host == entry.domain
            } else {
                domain_matches(&target_host, &entry.domain)
            };
            if host_ok {
                pairs.push((entry.name.clone(), entry.value.clone()));
            }
        }
        pairs
    }

    /// 合并持久 Cookie 与当前 `(account_id, egress_key)` 内存基础设施 Cookie；
    /// 仅在存在同名基础设施 Cookie 时由内存最新值覆盖（不影响 `__cf_bm`/`oai-did`/`__Secure-*`）
    pub(crate) fn merge_cookie_header(
        &self,
        persistent: Option<SecretString>,
        account: &ProviderAccount,
        target_url: &Url,
    ) -> Result<Option<SecretString>, CookieHeaderError> {
        let infra = self.cookie_pairs_for(account, target_url, Utc::now());
        if infra.is_empty() {
            return Ok(persistent);
        }
        let mut header = String::new();
        if let Some(persistent) = persistent.as_ref() {
            for part in persistent.expose_secret().split(';') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let overridden = part.split_once('=').is_some_and(|(name, _)| {
                    let name = name.trim();
                    infra.iter().any(|(infra_name, _)| infra_name == name)
                });
                if overridden {
                    continue;
                }
                if !header.is_empty() {
                    header.push_str("; ");
                }
                header.push_str(part);
            }
        }
        for (name, value) in infra {
            let value = value.expose_secret();
            if !valid_cookie_name(&name)
                || value.is_empty()
                || value.chars().any(char::is_control)
                || value.contains(';')
            {
                return Err(CookieHeaderError::InvalidCookie);
            }
            if !header.is_empty() {
                header.push_str("; ");
            }
            header.push_str(&name);
            header.push('=');
            header.push_str(value);
            if header.len() > MAX_COOKIE_HEADER_BYTES {
                return Err(CookieHeaderError::TooLarge);
            }
        }
        Ok((!header.is_empty()).then(|| SecretString::from(header)))
    }

    /// 立即清空指定账号的内存基础设施 Cookie（Cloudflare 挑战/路径封锁/账号禁用或删除）
    pub(crate) fn clear_account(&self, account_id: &ProviderAccountId) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev_egress) = state.account_egress.remove(account_id) {
            state.buckets.pop(&(account_id.clone(), prev_egress));
        }
    }

    /// 若账号当前出口已与缓存记录不一致，立即清除旧出口的易失 Cookie 桶
    pub(crate) fn retain_egress(&self, account_id: &ProviderAccountId, current_egress: EgressKey) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evict_if_egress_changed(&mut state, account_id, &current_egress);
    }
}

fn evict_if_egress_changed(
    state: &mut InfraCookieState,
    account_id: &ProviderAccountId,
    current_egress: &EgressKey,
) {
    if state
        .account_egress
        .get(account_id)
        .is_some_and(|prev| prev != current_egress)
        && let Some(prev) = state.account_egress.remove(account_id)
    {
        state.buckets.pop(&(account_id.clone(), prev));
    }
}

pub(crate) fn is_infra_cookie_name(name: &str) -> bool {
    matches!(
        name,
        "__oailb"
            | "__cflb"
            | "__cfruid"
            | "__cfseq"
            | "__cfwaitingroom"
            | "cf_ob_info"
            | "cf_use_ob"
    ) || name.starts_with("cf_chl_")
}

fn is_official_infra_domain(domain: &str) -> bool {
    OFFICIAL_INFRA_DOMAINS
        .iter()
        .any(|allowed| domain_matches(domain, allowed))
}

fn official_https_url(raw: &Url) -> Option<Url> {
    let mut url = raw.clone();
    match url.scheme() {
        "https" => {}
        "wss" => {
            url.set_scheme("https").ok()?;
        }
        _ => return None,
    }
    let host = normalize_domain(url.host_str()?).ok()?;
    is_official_infra_domain(&host).then_some(url)
}

struct ParsedInfraCookie {
    name: String,
    value: Option<SecretString>,
    domain: String,
    path: String,
    host_only: bool,
    secure: bool,
    expires_at: DateTime<Utc>,
}

fn parse_infra_set_cookie(
    raw: &str,
    origin: &Url,
    origin_host: &str,
    now: DateTime<Utc>,
) -> Option<ParsedInfraCookie> {
    if raw.is_empty() || raw.len() > MAX_INFRA_SET_COOKIE_BYTES {
        return None;
    }
    let cookie = Cookie::parse(raw).ok()?;
    let name = cookie.name();
    if !is_infra_cookie_name(name) || !valid_cookie_name(name) {
        return None;
    }
    let path = cookie
        .path()
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| default_cookie_path(origin.path()));
    if path.is_empty() || path.len() > 1_024 || !path.starts_with('/') {
        return None;
    }
    let (domain, host_only) = match cookie.domain() {
        Some(domain_attr) => {
            let domain = normalize_domain(domain_attr).ok()?;
            if !is_official_infra_domain(&domain) || !domain_matches(origin_host, &domain) {
                return None;
            }
            (domain, false)
        }
        None => (origin_host.to_owned(), true),
    };
    let max_expires = now + TimeDelta::from_std(MAX_INFRA_COOKIE_TTL).ok()?;
    let default_expires = now + TimeDelta::from_std(DEFAULT_INFRA_COOKIE_TTL).ok()?;
    let explicit_expiry = cookie_expiry(&cookie, now)?;
    let (value, expires_at) = match explicit_expiry {
        Some(expires) if expires <= now => (None, expires),
        Some(expires) => {
            let value = cookie.value();
            if value.is_empty() || value.chars().any(char::is_control) || value.contains(';') {
                return None;
            }
            (
                Some(SecretString::from(value.to_owned())),
                expires.min(max_expires),
            )
        }
        None => {
            let value = cookie.value();
            if value.is_empty() || value.chars().any(char::is_control) || value.contains(';') {
                return None;
            }
            (Some(SecretString::from(value.to_owned())), default_expires)
        }
    };
    Some(ParsedInfraCookie {
        name: name.to_owned(),
        value,
        domain,
        path,
        host_only,
        secure: cookie.secure().unwrap_or(false),
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_core::account::{CredentialRevision, OutboundProxy, ProviderAccount};
    use gateway_core::routing::ProviderKind;

    fn test_account(id: &str, proxy: Option<&str>) -> ProviderAccount {
        let mut account = ProviderAccount::new(
            ProviderAccountId::new(id).unwrap(),
            ProviderKind::new("openai").unwrap(),
            id.to_owned(),
            None,
            CODEX_AUTHENTICATION_KIND_OAUTH.to_owned(),
            CredentialRevision::new(1).unwrap(),
            None,
        );
        if let Some(proxy) = proxy {
            account = account.with_outbound_proxy(Some(OutboundProxy::parse(proxy).unwrap()));
        }
        account
    }

    #[test]
    fn infra_cookie_pool_isolates_accounts_and_egresses_and_enforces_allowlist() {
        let pool = InfraCookiePool::default();
        let origin = Url::parse("https://chatgpt.com/backend-api/codex/responses").unwrap();
        let staging =
            Url::parse("https://chatgpt-staging.com/backend-api/codex/responses").unwrap();
        let http_origin = Url::parse("http://chatgpt.com/backend-api/codex/responses").unwrap();
        let acct_a_p1 = test_account("acct_a", Some("http://198.51.100.1:8080"));
        let acct_b_p1 = test_account("acct_b", Some("http://198.51.100.1:8080"));
        let acct_a_p2 = test_account("acct_a", Some("http://198.51.100.2:8080"));
        let now = Utc::now();

        pool.capture_at(
            &acct_a_p1,
            &origin,
            &[
                "__oailb=oa-1; Path=/; Secure".to_owned(),
                "__cflb=cf-1; Path=/; Secure".to_owned(),
                "__cfruid=ruid-1; Path=/; Secure".to_owned(),
                "cf_chl_2=chl-1; Path=/; Secure".to_owned(),
                // 不得收编会话/持久 Cookie
                "__Secure-next-auth.session-token=sess-drop; Path=/; Secure".to_owned(),
                "oai-did=did-drop; Path=/; Secure".to_owned(),
                "__cf_bm=bm-drop; Path=/; Secure".to_owned(),
            ],
            now,
        );
        // staging 与明文 HTTP 均不得接收
        pool.capture_at(
            &acct_b_p1,
            &staging,
            &["__oailb=stg; Path=/".to_owned()],
            now,
        );
        pool.capture_at(
            &acct_b_p1,
            &http_origin,
            &["__oailb=plain; Path=/".to_owned()],
            now,
        );

        let a_pairs = pool.cookie_pairs_for(&acct_a_p1, &origin, now);
        let a_names: Vec<_> = a_pairs.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(a_names, vec!["__cflb", "__cfruid", "__oailb", "cf_chl_2"]);

        // 同代理不同账号严格隔离
        assert!(pool.cookie_pairs_for(&acct_b_p1, &origin, now).is_empty());

        // 同账号切换代理立即隔离并清理旧出口桶
        assert!(pool.cookie_pairs_for(&acct_a_p2, &origin, now).is_empty());
        assert!(pool.cookie_pairs_for(&acct_a_p1, &origin, now).is_empty());

        // 过期与 clear_account
        pool.capture_at(
            &acct_a_p2,
            &origin,
            &["__oailb=oa-2; Path=/; Max-Age=60".to_owned()],
            now,
        );
        assert_eq!(pool.cookie_pairs_for(&acct_a_p2, &origin, now).len(), 1);
        assert!(
            pool.cookie_pairs_for(&acct_a_p2, &origin, now + TimeDelta::seconds(61))
                .is_empty()
        );
        pool.capture_at(
            &acct_a_p2,
            &origin,
            &["__oailb=oa-3; Path=/; Max-Age=600".to_owned()],
            now,
        );
        pool.clear_account(acct_a_p2.id());
        assert!(pool.cookie_pairs_for(&acct_a_p2, &origin, now).is_empty());
    }

    #[test]
    fn infra_cookie_pool_merges_with_persistent_and_respects_guardian_pin_override() {
        let pool = InfraCookiePool::default();
        let origin = Url::parse("https://chatgpt.com/backend-api/codex/responses").unwrap();
        let acct = test_account("acct_merge", Some("http://198.51.100.9:8080"));
        pool.capture(
            &acct,
            &origin,
            &[
                "__oailb=pool-oa; Path=/; Secure".to_owned(),
                "__cflb=pool-cf; Path=/; Secure".to_owned(),
            ],
        );
        let merged = pool
            .merge_cookie_header(
                Some(SecretString::from("__cf_bm=persist-bm; __oailb=stale-oa")),
                &acct,
                &origin,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            merged.expose_secret(),
            "__cf_bm=persist-bm; __cflb=pool-cf; __oailb=pool-oa"
        );

        // GuardianRouting 亲和快照仍以最高优先级覆盖 __oailb / __cflb
        let mut resp_headers = reqwest::header::HeaderMap::new();
        resp_headers.append(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("__oailb=guard-oa; Path=/"),
        );
        resp_headers.append(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("__cflb=guard-cf; Path=/"),
        );
        let affinity = crate::transport::routing_affinity::ChatGptRoutingAffinity::from_response(
            origin.as_str(),
            &resp_headers,
        )
        .unwrap();
        let mut outgoing = reqwest::header::HeaderMap::new();
        outgoing.insert(
            reqwest::header::COOKIE,
            reqwest::header::HeaderValue::from_str(merged.expose_secret()).unwrap(),
        );
        affinity.apply(origin.as_str(), &mut outgoing);
        let final_cookie = outgoing
            .get(reqwest::header::COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(final_cookie.contains("__cf_bm=persist-bm"));
        assert!(final_cookie.contains("__oailb=guard-oa"));
        assert!(final_cookie.contains("__cflb=guard-cf"));
        assert!(!final_cookie.contains("pool-oa"));
        assert!(!final_cookie.contains("pool-cf"));
    }
}
