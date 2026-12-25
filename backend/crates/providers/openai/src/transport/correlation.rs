//! 按 (Client Key, 账号安装身份) 隔离出站会话与缓存标识，换号后不复用原账号关联域

use std::ops::Range;

use bytes::Bytes;
use gateway_core::{account::ProviderAccountId, policy::ClientApiKeyId};
use gateway_protocol::openai::CodexGuardianRole;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::request::serialize_ascii_turn_metadata;
use crate::automatic_context::{locate_contexts, rewrite_git_context};

/// 模型会话按 `(Client Key, provider_account_id, installation_id)` 隔离，确保换号或更换安装种子时
/// 会话/线程/缓存标识彻底切换；仅在缺省部分维度时按剩余维度降级
#[derive(Clone, Copy)]
pub(super) enum CorrelationScope<'a> {
    ClientAccount {
        client_key: &'a ClientApiKeyId,
        provider_account_id: Option<&'a ProviderAccountId>,
        installation_id: &'a str,
    },
    ClientKeyAccount {
        client_key: &'a ClientApiKeyId,
        provider_account_id: &'a ProviderAccountId,
    },
    ClientKey(&'a ClientApiKeyId),
    AccountInstallation(&'a str),
}

impl<'a> CorrelationScope<'a> {
    pub(super) fn for_request(
        client_api_key_id: Option<&'a ClientApiKeyId>,
        provider_account_id: Option<&'a ProviderAccountId>,
        installation_id: Option<&'a str>,
    ) -> Option<Self> {
        let installation_id = installation_id.filter(|id| !id.is_empty());
        match (client_api_key_id, provider_account_id, installation_id) {
            (Some(client_key), provider_account_id, Some(installation_id)) => {
                Some(Self::ClientAccount {
                    client_key,
                    provider_account_id,
                    installation_id,
                })
            }
            (Some(client_key), Some(provider_account_id), None) => Some(Self::ClientKeyAccount {
                client_key,
                provider_account_id,
            }),
            (Some(client_key), None, None) => Some(Self::ClientKey(client_key)),
            (None, _, Some(installation_id)) => Some(Self::AccountInstallation(installation_id)),
            (None, _, None) => None,
        }
    }
}

/// 每个作用域派生的 UUIDv7 确定性回退偏移上限（1 小时，永不进入未来）
const MAX_UUIDV7_SCOPE_OFFSET_MS: u64 = 3_600_000;

// 轮次及父子轮次引用保留客户端原值，避免改变官方轮次身份与 UUIDv7 语义
const ID_FIELDS: &[&str] = &[
    "session_id",
    "thread_id",
    "window_id",
    "context_window_id",
    "parent_thread_id",
    "guardian_classifier_source_thread_id",
    "prediction_source_thread_id",
    "forked_from_thread_id",
    "conversation_id",
    "x-codex-window-id",
    "x-codex-parent-thread-id",
    "x-client-request-id",
    "codexWindowId",
    "parentThreadId",
];
const CONTEXT_ID_FIELDS: &[&str] = &["session_id", "thread_id"];
const METADATA_FIELDS: &[&str] = &["turnMetadata", "turn_metadata", "x-codex-turn-metadata"];
const CLIENT_SESSION_KEY: &str = "ws_request_header_oai_client_session";
// Live 的 x-session-id 与 voice-session-id 是业务会话引用，必须原样传递
const ID_HEADERS: &[&str] = &[
    "session-id",
    "thread-id",
    "x-codex-window-id",
    "x-codex-parent-thread-id",
    "x-client-request-id",
];
const WS_REQUEST_HEADER_ID_FIELDS: &[(&str, &str)] = &[
    ("ws_request_header_session-id", "session-id"),
    ("ws_request_header_thread-id", "thread-id"),
    ("ws_request_header_x-codex-window-id", "x-codex-window-id"),
    (
        "ws_request_header_x-codex-parent-thread-id",
        "x-codex-parent-thread-id",
    ),
    (
        "ws_request_header_x-client-request-id",
        "x-client-request-id",
    ),
];

fn update_scope_digest(digest: &mut Sha256, scope: CorrelationScope<'_>) {
    match scope {
        CorrelationScope::ClientAccount {
            client_key,
            provider_account_id,
            installation_id,
        } => {
            digest.update(b"codex-client-account-correlation-v1\0");
            for part in [
                Some(client_key.as_str()),
                provider_account_id.map(ProviderAccountId::as_str),
                Some(installation_id),
            ]
            .into_iter()
            .flatten()
            {
                digest.update((part.len() as u64).to_be_bytes());
                digest.update(part.as_bytes());
            }
        }
        CorrelationScope::ClientKeyAccount {
            client_key,
            provider_account_id,
        } => {
            digest.update(b"codex-client-key-account-correlation-v1\0");
            for part in [client_key.as_str(), provider_account_id.as_str()] {
                digest.update((part.len() as u64).to_be_bytes());
                digest.update(part.as_bytes());
            }
        }
        CorrelationScope::ClientKey(key) => {
            digest.update(b"codex-client-key-correlation-v1\0");
            digest.update(key.as_str().as_bytes());
        }
        CorrelationScope::AccountInstallation(installation_id) => {
            digest.update(b"codex-account-correlation-v1\0");
            digest.update(installation_id.as_bytes());
        }
    }
}

fn uuidv7_timestamp_offset_ms(scope: CorrelationScope<'_>) -> u64 {
    let mut digest = Sha256::new();
    digest.update(b"codex-uuidv7-ts-offset-v1\0");
    update_scope_digest(&mut digest, scope);
    let hash = digest.finalize();
    let raw = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    // 范围 1..=MAX_UUIDV7_SCOPE_OFFSET_MS：对大于偏移量的正常时间戳保留同作用域内的时间差与顺序
    // （小于偏移量时饱和到 0），降低跨账号与跨 Key 通过毫秒创建时间戳关联的概率
    (raw % MAX_UUIDV7_SCOPE_OFFSET_MS) + 1
}

fn scoped_id(scope: CorrelationScope<'_>, original: &str) -> String {
    let mut digest = Sha256::new();
    update_scope_digest(&mut digest, scope);
    digest.update(b"\0");
    digest.update(original.as_bytes());
    let hash = digest.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    if let Some(id) = uuid::Uuid::parse_str(original).ok().filter(|id| {
        id.get_version() == Some(uuid::Version::SortRand)
            && id.get_variant() == uuid::Variant::RFC4122
    }) {
        // 官方线程与会话使用 UUIDv7；对毫秒时间戳施加作用域级确定性回退偏移，
        // 避免跨账号或跨 Client Key 通过完全相同的毫秒时间戳关联到同一源会话
        let orig = id.as_bytes();
        let orig_ms = (u64::from(orig[0]) << 40)
            | (u64::from(orig[1]) << 32)
            | (u64::from(orig[2]) << 24)
            | (u64::from(orig[3]) << 16)
            | (u64::from(orig[4]) << 8)
            | u64::from(orig[5]);
        let mapped_ms = orig_ms.saturating_sub(uuidv7_timestamp_offset_ms(scope));
        bytes[0] = (mapped_ms >> 40) as u8;
        bytes[1] = (mapped_ms >> 32) as u8;
        bytes[2] = (mapped_ms >> 24) as u8;
        bytes[3] = (mapped_ms >> 16) as u8;
        bytes[4] = (mapped_ms >> 8) as u8;
        bytes[5] = mapped_ms as u8;
        bytes[6] = (bytes[6] & 0x0f) | 0x70;
    } else {
        // 自定义缓存键及非 v7 标识沿用稳定映射，不为它们补造创建时间
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
    }
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn scoped_field_id(scope: CorrelationScope<'_>, field: &str, original: &str) -> String {
    // context_window_id 是独立标识，仅官方复合窗口字段引用 thread_id
    if matches!(
        field,
        "window_id" | "x-codex-window-id" | "codexWindowId" | "windowId"
    ) && let Some((thread_id, number)) = original.split_once(':')
        && uuid::Uuid::parse_str(thread_id).is_ok()
        && number
            .parse::<u64>()
            .is_ok_and(|value| value.to_string() == number)
    {
        return format!("{}:{number}", scoped_id(scope, thread_id));
    }
    scoped_id(scope, original)
}

/// 按 (Client Key, 账号安装身份) 隔离 `ws_request_header_oai_client_session`：
/// JSON 对象形式重写 `client_session_id` 并按同作用域偏移回退 `client_session_start_ts`；
/// 不透明字符串按 `scoped_id` 确定性映射，避免多账号并发新会话共享客户端会话指纹
fn scoped_client_session(scope: CorrelationScope<'_>, original: &str) -> String {
    if let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(original) {
        let mut changed = false;
        if let Some(Value::String(id)) = object.get_mut("client_session_id")
            && !id.is_empty()
        {
            *id = scoped_id(scope, id);
            changed = true;
        }
        if let Some(Value::Number(ts)) = object.get_mut("client_session_start_ts")
            && let Some(raw_ms) = ts.as_u64()
        {
            *ts =
                serde_json::Number::from(raw_ms.saturating_sub(uuidv7_timestamp_offset_ms(scope)));
            changed = true;
        }
        if changed && let Some(encoded) = serialize_ascii_turn_metadata(&Value::Object(object)) {
            return encoded;
        }
    }
    scoped_id(scope, original)
}

fn map_correlation_fields(object: &mut Map<String, Value>, scope: CorrelationScope<'_>) -> usize {
    let mut changed = map_fields(object, scope, ID_FIELDS);
    for (key, header) in WS_REQUEST_HEADER_ID_FIELDS {
        if let Some(Value::String(value)) = object.get_mut(*key)
            && !value.is_empty()
        {
            *value = scoped_field_id(scope, header, value);
            changed += 1;
        }
    }
    if let Some(Value::String(value)) = object.get_mut(CLIENT_SESSION_KEY)
        && !value.is_empty()
    {
        *value = scoped_client_session(scope, value);
        changed += 1;
    }
    changed
}

/// Search 的 id 是会话关联键，仅替换该值的原始字节，保留其他字段、重复键和空白
pub(super) fn scope_search_body(
    body: bytes::Bytes,
    scope: Option<CorrelationScope<'_>>,
) -> bytes::Bytes {
    #[derive(serde::Deserialize)]
    struct SearchIdentity<'a> {
        #[serde(borrow)]
        id: Option<&'a serde_json::value::RawValue>,
    }
    let Some(scope) = scope else {
        return body;
    };
    let Ok(identity) = serde_json::from_slice::<SearchIdentity<'_>>(&body) else {
        return body;
    };
    let Some(raw) = identity.id.map(serde_json::value::RawValue::get) else {
        return body;
    };
    let Ok(original) = serde_json::from_str::<String>(raw) else {
        return body;
    };
    if original.is_empty() {
        return body;
    }
    replace_body_id(&body, raw, &original, scope)
}

pub(crate) fn scope_file_thread_range(
    body: &Bytes,
    range: Range<usize>,
    original: &str,
    key: &ClientApiKeyId,
    account: &ProviderAccountId,
    installation_id: &str,
) -> Bytes {
    let Some(scope) =
        CorrelationScope::for_request(Some(key), Some(account), Some(installation_id))
    else {
        return body.clone();
    };
    let replacement = format!("\"{}\"", scoped_id(scope, original));
    replace_body_range(body, range, &replacement)
}

fn replace_body_id(body: &[u8], raw: &str, original: &str, scope: CorrelationScope<'_>) -> Bytes {
    let replacement = format!("\"{}\"", scoped_id(scope, original));
    let offset = raw.as_ptr() as usize - body.as_ptr() as usize;
    replace_body_range(body, offset..(offset + raw.len()), &replacement)
}

// range 必须来自 body 内对应原始片段，按位置替换，避免误改内容相同的其他字段
pub(crate) fn replace_body_range(body: &[u8], range: Range<usize>, replacement: &str) -> Bytes {
    let mut scoped = Vec::with_capacity(body.len() - range.len() + replacement.len());
    scoped.extend_from_slice(&body[..range.start]);
    scoped.extend_from_slice(replacement.as_bytes());
    scoped.extend_from_slice(&body[range.end..]);
    scoped.into()
}

fn map_fields(
    object: &mut Map<String, Value>,
    scope: CorrelationScope<'_>,
    fields: &[&str],
) -> usize {
    let mut changed = 0;
    for key in fields {
        if let Some(Value::String(value)) = object.get_mut(*key)
            && !value.is_empty()
        {
            *value = scoped_field_id(scope, key, value);
            changed += 1;
        }
    }
    changed
}

pub(crate) fn scope_mcp_metadata(
    meta: &mut Map<String, Value>,
    key: &ClientApiKeyId,
    account: &ProviderAccountId,
    installation_id: &str,
) {
    let Some(scope) =
        CorrelationScope::for_request(Some(key), Some(account), Some(installation_id))
    else {
        return;
    };
    map_fields(meta, scope, &["threadId", "sessionId", "windowId"]);
    if let Some(turn) = meta.get_mut("x-codex-turn-metadata") {
        scope_metadata(turn, scope);
    }
}

fn scope_metadata(value: &mut Value, scope: CorrelationScope<'_>) {
    match value {
        Value::Object(object) => {
            map_correlation_fields(object, scope);
        }
        Value::String(raw) => {
            if let Ok(Value::Object(mut object)) = serde_json::from_str(raw)
                && map_correlation_fields(&mut object, scope) > 0
                && let Some(encoded) = serialize_ascii_turn_metadata(&Value::Object(object))
            {
                *raw = encoded;
            }
        }
        _ => {}
    }
}

pub(super) fn scope_headers(headers: &mut HeaderMap, scope: Option<CorrelationScope<'_>>) {
    let Some(scope) = scope else {
        return;
    };
    for name in ID_HEADERS {
        let values: Vec<_> = headers
            .get_all(*name)
            .iter()
            .map(|value| {
                value
                    .to_str()
                    .ok()
                    .filter(|value| !value.is_empty())
                    .and_then(|value| {
                        HeaderValue::from_str(&scoped_field_id(scope, name, value)).ok()
                    })
                    .unwrap_or_else(|| value.clone())
            })
            .collect();
        headers.remove(*name);
        for value in values {
            headers.append(*name, value);
        }
    }
    let values: Vec<_> = headers
        .get_all("x-codex-turn-metadata")
        .iter()
        .map(|value| {
            let Ok(raw) = value.to_str() else {
                return value.clone();
            };
            let mut metadata = Value::String(raw.to_owned());
            scope_metadata(&mut metadata, scope);
            metadata
                .as_str()
                .and_then(|raw| HeaderValue::from_str(raw).ok())
                .unwrap_or_else(|| value.clone())
        })
        .collect();
    headers.remove("x-codex-turn-metadata");
    for value in values {
        headers.append("x-codex-turn-metadata", value);
    }
}

fn internal_cache_key(
    metadata: &Value,
    role: Option<CodexGuardianRole>,
    cache: &str,
    scope: CorrelationScope<'_>,
) -> Option<String> {
    let (prefix, original) = cache.split_once(':')?;
    uuid::Uuid::parse_str(original).ok()?;
    let source = match (role, prefix) {
        (Some(CodexGuardianRole::Reviewer), "guardian") => {
            metadata.get("x-codex-parent-thread-id")?.as_str()? == original
        }
        (Some(CodexGuardianRole::Classifier), "guardian-v2") => {
            let turn: Value =
                serde_json::from_str(metadata.get("x-codex-turn-metadata")?.as_str()?).ok()?;
            turn.get("guardian_classifier_source_thread_id")?.as_str()? == original
        }
        (None, "memory_consolidation")
            if metadata.get("x-openai-subagent")?.as_str()? == "memory_consolidation" =>
        {
            metadata.get("x-codex-parent-thread-id")?.as_str()? == original
        }
        _ => return None,
    };
    source.then(|| format!("{prefix}:{}", scoped_id(scope, original)))
}

pub(super) fn scope_request(
    body: &mut Value,
    headers: &mut HeaderMap,
    scope: Option<CorrelationScope<'_>>,
    guardian: Option<CodexGuardianRole>,
) {
    scope_headers(headers, scope);
    let Some(scope) = scope else {
        return;
    };
    if let Some(object) = body.as_object_mut() {
        map_correlation_fields(object, scope);
        // 官方内部任务的复合缓存键引用来源线程；自定义键仍作为一个整体隔离
        if let Some(cache) =
            gateway_protocol::request::prompt_cache_key(object).filter(|v| !v.is_empty())
        {
            let mapped = object
                .get("client_metadata")
                .and_then(|metadata| internal_cache_key(metadata, guardian, cache, scope))
                .unwrap_or_else(|| scoped_id(scope, cache));
            object.insert("prompt_cache_key".into(), Value::from(mapped));
        }
        for key in METADATA_FIELDS {
            if let Some(value) = object.get_mut(*key) {
                scope_metadata(value, scope);
            }
        }
        if let Some(Value::Object(metadata)) = object.get_mut("client_metadata") {
            map_correlation_fields(metadata, scope);
            for key in METADATA_FIELDS {
                if let Some(value) = metadata.get_mut(*key) {
                    scope_metadata(value, scope);
                }
            }
        }
        if let Some(Value::Object(context)) = object.get_mut("context") {
            map_fields(context, scope, CONTEXT_ID_FIELDS);
        }
    }
    // 只处理官方自动 Git 上下文的关联字段，不扫描普通用户输入和工具输出
    let Ok(targets) = locate_contexts(body, true, || Ok(())) else {
        return;
    };
    for target in targets {
        let Some(Value::String(text)) = body.pointer_mut(&target.path) else {
            continue;
        };
        if text.len() > 1024 * 1024 || !target.is_complete(text) {
            continue;
        }
        let _ = rewrite_git_context(text, 1024 * 1024, |value| {
            Ok(value.as_object_mut().map_or(0, |object| {
                map_fields(object, scope, &["sessionId", "threadId"])
            }))
        });
    }
}
