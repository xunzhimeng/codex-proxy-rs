//! 进程内 Codex MP4 视频暂存与上游 Files 归属注册表

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gateway_core::account::ProviderAccountId;
use gateway_core::files::{FilesGatewayError, FilesGatewayErrorKind};
use gateway_core::policy::ClientApiKeyId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use super::{STAGED_VIDEO_FILE_ID_PREFIX, is_valid_staged_video_file_id};

/// 单个暂存 MP4 上限（32 MiB）
pub(crate) const MAX_STAGED_VIDEO_BYTES: usize = 32 * 1024 * 1024;
/// 单个客户端 API Key 暂存总量上限（64 MiB）
pub(crate) const MAX_STAGED_KEY_BYTES: usize = 64 * 1024 * 1024;
/// 全局进程内暂存总量上限（128 MiB）
pub(crate) const MAX_STAGED_GLOBAL_BYTES: usize = 128 * 1024 * 1024;
/// 全局进程内暂存条目数上限
pub(crate) const MAX_STAGED_FILES: usize = 1024;
/// 进程内同时运行的 Codex `video_read` 服务端桥接上限，防止高并发大帧缓冲打爆内存
pub const MAX_ACTIVE_VIDEO_BRIDGES: usize = 8;
/// 暂存视频默认生命周期（15 分钟）
pub(crate) const STAGED_FILE_TTL: Duration = Duration::from_secs(15 * 60);

/// 上游 API Key 文件归属缓存条目上限
const MAX_UPSTREAM_FILE_ENTRIES: usize = 4096;
/// 上游 API Key 文件归属缓存寿命（24 小时）
const UPSTREAM_FILE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// `multipart/form-data` 最大允许分段数，防止异常大量边界导致 CPU 消耗
const MAX_MULTIPART_PARTS: usize = 32;
/// 顶层 MP4 box 最大允许数量，防止 box bomb 消耗 CPU
const MAX_MP4_TOP_LEVEL_BOXES: usize = 4096;

const MP4_ALLOWED_BRANDS: &[&[u8; 4]] = &[
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41",
    b"mp42", b"avc1", b"hvc1", b"hev1", b"M4V ", b"dash",
];

/// 暂存视频公开元数据（不含字节载荷）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedVideoMeta {
    pub file_id: String,
    pub filename: String,
    pub bytes: usize,
    pub created_at: u64,
    pub expires_at: u64,
    pub purpose: String,
}

/// 进程内暂存视频的引用计数租约：桥接执行期间持续计入内存配额，Drop 后自动归还
pub struct StagedVideoLease {
    registry: Arc<OpenAiFilesRegistry>,
    file_id: String,
    pub meta: StagedVideoMeta,
    pub data: Bytes,
}

impl Drop for StagedVideoLease {
    fn drop(&mut self) {
        self.registry.release_staged_lease(&self.file_id);
    }
}

struct StagedVideoEntry {
    meta: StagedVideoMeta,
    owner: ClientApiKeyId,
    data: Bytes,
    expires_at: Instant,
    active_leases: usize,
    deleted: bool,
}

#[derive(Default)]
struct StagedVideoState {
    entries: HashMap<String, StagedVideoEntry>,
    total_bytes: usize,
}

struct UpstreamFileBinding {
    owner: ClientApiKeyId,
    account_id: ProviderAccountId,
    expires_at: Instant,
}

/// 进程内文件注册表：隔离 Codex 暂存视频与 API Key 上游文件归属，并约束在途桥接并发
pub struct OpenAiFilesRegistry {
    staged: Mutex<StagedVideoState>,
    upstream: Mutex<HashMap<String, UpstreamFileBinding>>,
    active_bridges: Arc<Semaphore>,
}

impl Default for OpenAiFilesRegistry {
    fn default() -> Self {
        Self {
            staged: Mutex::new(StagedVideoState::default()),
            upstream: Mutex::new(HashMap::new()),
            active_bridges: Arc::new(Semaphore::new(MAX_ACTIVE_VIDEO_BRIDGES)),
        }
    }
}

impl OpenAiFilesRegistry {
    fn sweep_staged(state: &mut StagedVideoState, now: Instant) {
        let mut removed_bytes = 0_usize;
        state.entries.retain(|_, entry| {
            let keep = entry.active_leases > 0 || (!entry.deleted && entry.expires_at > now);
            if !keep {
                removed_bytes = removed_bytes.saturating_add(entry.data.len());
            }
            keep
        });
        state.total_bytes = state.total_bytes.saturating_sub(removed_bytes);
    }

    fn sweep_upstream(entries: &mut HashMap<String, UpstreamFileBinding>, now: Instant) {
        entries.retain(|_, entry| entry.expires_at > now);
    }

    fn release_staged_lease(&self, file_id: &str) {
        let mut state = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let mut should_remove = false;
        if let Some(entry) = state.entries.get_mut(file_id) {
            entry.active_leases = entry.active_leases.saturating_sub(1);
            if entry.active_leases == 0 && (entry.deleted || entry.expires_at <= now) {
                should_remove = true;
            }
        }
        if should_remove && let Some(removed) = state.entries.remove(file_id) {
            state.total_bytes = state.total_bytes.saturating_sub(removed.data.len());
        }
    }

    /// 申请一个在途 Codex `video_read` 桥接槽位，超出并发上限时立即拒绝
    pub fn try_acquire_bridge_slot(&self) -> Result<OwnedSemaphorePermit, FilesGatewayError> {
        Arc::clone(&self.active_bridges)
            .try_acquire_owned()
            .map_err(|_| {
                FilesGatewayError::new(
                    FilesGatewayErrorKind::QuotaExceeded,
                    "Too many concurrent video_read bridge requests are active; please retry shortly.",
                )
            })
    }

    /// 暂存一个已校验的 MP4 视频并返回 OpenAI 兼容文件元数据
    pub fn stage_video(
        &self,
        owner: &ClientApiKeyId,
        filename: String,
        purpose: String,
        data: Bytes,
    ) -> Result<StagedVideoMeta, FilesGatewayError> {
        if data.is_empty() {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::InvalidRequest,
                "Uploaded video file must not be empty.",
            ));
        }
        if data.len() > MAX_STAGED_VIDEO_BYTES {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::PayloadTooLarge,
                "Uploaded video file exceeds the 32 MiB Codex staging limit.",
            ));
        }
        if !is_mp4_header(&data) {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::InvalidRequest,
                "Codex video staging only accepts valid MP4 files containing a video track.",
            ));
        }

        let mut state = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        Self::sweep_staged(&mut state, now);

        if state.entries.len() >= MAX_STAGED_FILES {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::QuotaExceeded,
                "The gateway staged video store is full.",
            ));
        }
        if state.total_bytes.saturating_add(data.len()) > MAX_STAGED_GLOBAL_BYTES {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::QuotaExceeded,
                "The gateway staged video memory budget has been exceeded.",
            ));
        }
        let owner_bytes = state
            .entries
            .values()
            .filter(|entry| &entry.owner == owner)
            .fold(0_usize, |acc, entry| acc.saturating_add(entry.data.len()));
        if owner_bytes.saturating_add(data.len()) > MAX_STAGED_KEY_BYTES {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::QuotaExceeded,
                "This API key has exceeded the 64 MiB staged video quota.",
            ));
        }

        let file_id = format!("{STAGED_VIDEO_FILE_ID_PREFIX}{}", Uuid::new_v4().simple());
        let created_at = unix_timestamp_secs();
        let expires_at_unix = created_at.saturating_add(STAGED_FILE_TTL.as_secs());
        let sanitized_name = sanitize_filename(&filename);
        let meta = StagedVideoMeta {
            file_id: file_id.clone(),
            filename: sanitized_name,
            bytes: data.len(),
            created_at,
            expires_at: expires_at_unix,
            purpose: if purpose.trim().is_empty() {
                "user_data".to_owned()
            } else {
                purpose.trim().to_owned()
            },
        };
        state.total_bytes = state.total_bytes.saturating_add(data.len());
        state.entries.insert(
            file_id,
            StagedVideoEntry {
                meta: meta.clone(),
                owner: owner.clone(),
                data,
                expires_at: now + STAGED_FILE_TTL,
                active_leases: 0,
                deleted: false,
            },
        );
        Ok(meta)
    }

    /// 读取暂存视频元数据并校验调用方 API Key 归属
    pub fn get_staged_meta(
        &self,
        file_id: &str,
        owner: &ClientApiKeyId,
    ) -> Result<StagedVideoMeta, FilesGatewayError> {
        if !is_valid_staged_video_file_id(file_id) {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::NotFound,
                "The staged video file was not found.",
            ));
        }
        let mut state = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        Self::sweep_staged(&mut state, now);
        let Some(entry) = state
            .entries
            .get(file_id)
            .filter(|entry| !entry.deleted && entry.expires_at > now)
        else {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::NotFound,
                "The staged video file was not found or has expired.",
            ));
        };
        if &entry.owner != owner {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::Forbidden,
                "This API key cannot access the requested file.",
            ));
        }
        Ok(entry.meta.clone())
    }

    /// 获取带引用计数租约的暂存视频字节与元数据；在租约释放前即使 DELETE 也不提前扣减内存配额
    pub fn acquire_staged_lease(
        self: &Arc<Self>,
        file_id: &str,
        owner: &ClientApiKeyId,
    ) -> Result<StagedVideoLease, FilesGatewayError> {
        if !is_valid_staged_video_file_id(file_id) {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::NotFound,
                "The staged video file was not found.",
            ));
        }
        let mut state = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        Self::sweep_staged(&mut state, now);
        let Some(entry) = state
            .entries
            .get_mut(file_id)
            .filter(|entry| !entry.deleted && entry.expires_at > now)
        else {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::NotFound,
                "The staged video file was not found or has expired.",
            ));
        };
        if &entry.owner != owner {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::Forbidden,
                "This API key cannot access the requested file.",
            ));
        }
        entry.active_leases = entry.active_leases.saturating_add(1);
        Ok(StagedVideoLease {
            registry: Arc::clone(self),
            file_id: file_id.to_owned(),
            meta: entry.meta.clone(),
            data: entry.data.clone(),
        })
    }

    /// 删除暂存视频；若仍有在途桥接持有租约，则标记为已删除并在最后一份租约释放时回收配额
    pub fn delete_staged(
        &self,
        file_id: &str,
        owner: &ClientApiKeyId,
    ) -> Result<(), FilesGatewayError> {
        if !is_valid_staged_video_file_id(file_id) {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::NotFound,
                "The staged video file was not found.",
            ));
        }
        let mut state = self
            .staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        Self::sweep_staged(&mut state, now);
        let Some(entry) = state
            .entries
            .get_mut(file_id)
            .filter(|entry| !entry.deleted && entry.expires_at > now)
        else {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::NotFound,
                "The staged video file was not found or has expired.",
            ));
        };
        if &entry.owner != owner {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::Forbidden,
                "This API key cannot delete the requested file.",
            ));
        }
        entry.deleted = true;
        if entry.active_leases == 0
            && let Some(removed) = state.entries.remove(file_id)
        {
            state.total_bytes = state.total_bytes.saturating_sub(removed.data.len());
        }
        Ok(())
    }

    /// 返回当前已占用的暂存字节数（含已删除但仍有在途租约的内存）
    #[must_use]
    pub fn staged_total_bytes(&self) -> usize {
        self.staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .total_bytes
    }

    /// 登记通过 API Key 上传的上游文件归属，供后续 retrieval/delete 与 Responses 钉号使用
    pub fn register_upstream_file(
        &self,
        file_id: String,
        owner: ClientApiKeyId,
        account_id: ProviderAccountId,
    ) {
        if file_id.is_empty() {
            return;
        }
        let mut entries = self
            .upstream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        Self::sweep_upstream(&mut entries, now);
        if entries.len() >= MAX_UPSTREAM_FILE_ENTRIES
            && let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest_key);
        }
        entries.insert(
            file_id,
            UpstreamFileBinding {
                owner,
                account_id,
                expires_at: now + UPSTREAM_FILE_TTL,
            },
        );
    }

    /// 查询上游文件绑定的账号；若文件归属其他客户端 API Key 则拒绝访问
    pub fn lookup_upstream_file(
        &self,
        file_id: &str,
        owner: &ClientApiKeyId,
    ) -> Result<Option<ProviderAccountId>, FilesGatewayError> {
        let mut entries = self
            .upstream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::sweep_upstream(&mut entries, Instant::now());
        let Some(entry) = entries.get(file_id) else {
            return Ok(None);
        };
        if &entry.owner != owner {
            return Err(FilesGatewayError::new(
                FilesGatewayErrorKind::Forbidden,
                "This API key cannot access the requested file.",
            ));
        }
        Ok(Some(entry.account_id.clone()))
    }

    /// 删除上游文件归属缓存
    pub fn remove_upstream_file(&self, file_id: &str) {
        let mut entries = self
            .upstream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.remove(file_id);
    }
}

/// 解析后的 `multipart/form-data` 文件上传载荷
#[derive(Debug, Clone)]
pub struct ParsedMultipartFile {
    pub purpose: String,
    pub filename: String,
    pub content_type: Option<String>,
    pub data: Bytes,
}

impl ParsedMultipartFile {
    #[must_use]
    pub fn is_video_upload(&self) -> bool {
        if is_mp4_header(&self.data) {
            return true;
        }
        if self
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("video/"))
        {
            return true;
        }
        let lower = self.filename.to_ascii_lowercase();
        lower.ends_with(".mp4") || lower.ends_with(".m4v") || lower.ends_with(".mov")
    }
}

/// 完整遍历 ISO BMFF 顶层与 `moov/trak/mdia/hdlr` box，确认载荷为包含视频轨的合法 MP4 容器
#[must_use]
pub fn is_mp4_header(data: &[u8]) -> bool {
    validate_mp4_container(data).is_ok()
}

struct Mp4Box<'a> {
    typ: [u8; 4],
    body: &'a [u8],
}

fn next_mp4_box(buf: &[u8]) -> Result<(Mp4Box<'_>, usize), &'static str> {
    if buf.len() < 8 {
        return Err("truncated box header");
    }
    let size32 = u64::from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]));
    let typ = [buf[4], buf[5], buf[6], buf[7]];
    if !typ.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err("invalid box type");
    }
    let (size, header_len) = match size32 {
        0 => (buf.len() as u64, 8_u64),
        1 => {
            if buf.len() < 16 {
                return Err("truncated extended box header");
            }
            let size64 = u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]);
            (size64, 16_u64)
        }
        other => (other, 8_u64),
    };
    if size < header_len || size > buf.len() as u64 {
        return Err("invalid or truncated box size");
    }
    let total = usize::try_from(size).map_err(|_| "box size overflow")?;
    let header = usize::try_from(header_len).map_err(|_| "header size overflow")?;
    Ok((
        Mp4Box {
            typ,
            body: &buf[header..total],
        },
        total,
    ))
}

fn walk_mp4_boxes<'a>(
    mut buf: &'a [u8],
    max_boxes: usize,
    mut visit: impl FnMut(Mp4Box<'a>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut count = 0_usize;
    while !buf.is_empty() {
        count += 1;
        if count > max_boxes {
            return Err("too many MP4 boxes");
        }
        let (mp4_box, consumed) = next_mp4_box(buf)?;
        visit(mp4_box)?;
        buf = &buf[consumed..];
    }
    Ok(())
}

fn validate_mp4_container(data: &[u8]) -> Result<(), &'static str> {
    let mut boxes = Vec::new();
    walk_mp4_boxes(data, MAX_MP4_TOP_LEVEL_BOXES, |mp4_box| {
        boxes.push(mp4_box);
        Ok(())
    })?;
    let Some(first) = boxes.first() else {
        return Err("missing ftyp box");
    };
    if &first.typ != b"ftyp" {
        return Err("missing ftyp box");
    }
    let ftyp = first.body;
    if ftyp.len() < 8 || !(ftyp.len() - 8).is_multiple_of(4) {
        return Err("invalid ftyp box");
    }
    let mut branded = MP4_ALLOWED_BRANDS.iter().any(|brand| &ftyp[0..4] == *brand);
    let mut compat_offset = 8_usize;
    while compat_offset + 4 <= ftyp.len() && !branded {
        let candidate = &ftyp[compat_offset..compat_offset + 4];
        branded = MP4_ALLOWED_BRANDS.iter().any(|brand| candidate == *brand);
        compat_offset += 4;
    }
    if !branded {
        return Err("unsupported MP4 brand");
    }

    let mut moov_body: Option<&[u8]> = None;
    let mut moov_count = 0_usize;
    let mut mdat_count = 0_usize;
    for mp4_box in boxes.iter().skip(1) {
        match &mp4_box.typ {
            b"ftyp" => return Err("duplicate ftyp box"),
            b"moov" => {
                moov_count += 1;
                moov_body = Some(mp4_box.body);
            }
            b"mdat" => mdat_count += 1,
            _ => {}
        }
    }
    if moov_count != 1 {
        return Err("expected exactly one moov box");
    }
    if mdat_count == 0 {
        return Err("missing mdat box");
    }

    let moov = moov_body.ok_or("missing moov box")?;
    let mut has_video_track = false;
    walk_mp4_boxes(moov, 256, |trak| {
        if &trak.typ != b"trak" {
            return Ok(());
        }
        walk_mp4_boxes(trak.body, 256, |mdia| {
            if &mdia.typ != b"mdia" {
                return Ok(());
            }
            walk_mp4_boxes(mdia.body, 256, |hdlr| {
                if &hdlr.typ == b"hdlr" && hdlr.body.len() >= 12 && &hdlr.body[8..12] == b"vide" {
                    has_video_track = true;
                }
                Ok(())
            })
        })
    })?;
    if !has_video_track {
        return Err("MP4 container does not contain a video track");
    }
    Ok(())
}

/// 解析 `/v1/files` 的 `multipart/form-data` 上传体（零额外依赖、二进制安全、带分段上限）
pub fn parse_multipart_file_upload(
    content_type: &str,
    body: &Bytes,
) -> Result<ParsedMultipartFile, FilesGatewayError> {
    let boundary = extract_multipart_boundary(content_type).ok_or_else(|| {
        FilesGatewayError::new(
            FilesGatewayErrorKind::InvalidRequest,
            "Files upload requires a multipart/form-data Content-Type with a boundary.",
        )
    })?;
    let delimiter = format!("--{boundary}");
    let delimiter_bytes = delimiter.as_bytes();
    let raw = body.as_ref();

    let mut positions = Vec::new();
    let mut cursor = 0_usize;
    while let Some(offset) = find_subslice(&raw[cursor..], delimiter_bytes) {
        let abs = cursor + offset;
        let after = abs + delimiter_bytes.len();
        let valid_prefix =
            abs == 0 || raw[abs - 1] == b'\n' || (abs >= 2 && &raw[abs - 2..abs] == b"\r\n");
        let valid_suffix = raw[after..].starts_with(b"\r\n")
            || raw[after..].starts_with(b"\n")
            || raw[after..].starts_with(b"--");
        if valid_prefix && valid_suffix {
            positions.push(abs);
            if raw[after..].starts_with(b"--") {
                break;
            }
            if positions.len() > MAX_MULTIPART_PARTS + 1 {
                return Err(FilesGatewayError::new(
                    FilesGatewayErrorKind::InvalidRequest,
                    "The multipart/form-data request contains too many parts.",
                ));
            }
        }
        cursor = after;
    }
    if positions.len() < 2 {
        return Err(FilesGatewayError::new(
            FilesGatewayErrorKind::InvalidRequest,
            "The multipart/form-data request body is malformed.",
        ));
    }

    let mut purpose = String::new();
    let mut file_part: Option<(String, Option<String>, Bytes)> = None;

    for pair in positions.windows(2) {
        let part_start = pair[0] + delimiter_bytes.len();
        let mut part_end = pair[1];
        if part_start >= raw.len() {
            break;
        }
        if raw[part_start..].starts_with(b"--") {
            break;
        }
        let header_start = if raw[part_start..].starts_with(b"\r\n") {
            part_start + 2
        } else if raw[part_start..].starts_with(b"\n") {
            part_start + 1
        } else {
            continue;
        };
        if part_end >= 2 && &raw[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end >= 1 && raw[part_end - 1] == b'\n' {
            part_end -= 1;
        }
        if header_start > part_end {
            continue;
        }
        let part_slice = &raw[header_start..part_end];
        let (headers_bytes, payload_offset) =
            if let Some(pos) = find_subslice(part_slice, b"\r\n\r\n") {
                (&part_slice[..pos], header_start + pos + 4)
            } else if let Some(pos) = find_subslice(part_slice, b"\n\n") {
                (&part_slice[..pos], header_start + pos + 2)
            } else {
                continue;
            };
        let Ok(headers_text) = std::str::from_utf8(headers_bytes) else {
            continue;
        };
        let mut field_name = None;
        let mut filename = None;
        let mut part_content_type = None;
        for line in headers_text.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-disposition") {
                field_name = extract_header_param(value, "name");
                filename = extract_header_param(value, "filename");
            } else if name.eq_ignore_ascii_case("content-type") {
                part_content_type = Some(value.to_owned());
            }
        }
        let payload = body.slice(payload_offset..part_end);
        match field_name.as_deref() {
            Some("purpose") => {
                if let Ok(value) = std::str::from_utf8(&payload) {
                    purpose = value.trim().to_owned();
                }
            }
            Some("file") => {
                file_part = Some((
                    filename.unwrap_or_else(|| "video.mp4".to_owned()),
                    part_content_type,
                    payload,
                ));
            }
            _ => {}
        }
    }

    let Some((filename, part_content_type, data)) = file_part else {
        return Err(FilesGatewayError::new(
            FilesGatewayErrorKind::InvalidRequest,
            "Files upload is missing the required 'file' form field.",
        ));
    };

    Ok(ParsedMultipartFile {
        purpose,
        filename,
        content_type: part_content_type,
        data,
    })
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let mut segments = content_type.split(';');
    let media_type = segments.next()?.trim();
    if !media_type.eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    for segment in segments {
        let Some((key, value)) = segment.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("boundary") {
            let trimmed = value.trim().trim_matches('"');
            if !trimmed.is_empty() && trimmed.len() <= 200 {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn extract_header_param(header_value: &str, target: &str) -> Option<String> {
    for segment in header_value.split(';').skip(1) {
        let Some((key, value)) = segment.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(target) {
            let trimmed = value.trim();
            if let Some(unquoted) = trimmed
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
            {
                return Some(unquoted.replace("\\\"", "\"").replace("\\\\", "\\"));
            }
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let n = needle.len();
    if n > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - n;
    let mut offset = 0_usize;
    while offset <= last_start {
        let rel = haystack[offset..=last_start]
            .iter()
            .position(|&byte| byte == first)?;
        let candidate = offset + rel;
        if &haystack[candidate..candidate + n] == needle {
            return Some(candidate);
        }
        offset = candidate + 1;
    }
    None
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("video.mp4").trim();
    let cleaned: String = base
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '"' && *ch != ';')
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "video.mp4".to_owned()
    } else {
        cleaned
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
