//! OpenAI Responses 原生 `video_read` 服务端/客户端模式与暂存文件编排

pub(crate) mod bridge;
pub(crate) mod gateway;
pub(crate) mod remote;
pub(crate) mod store;

use serde_json::{Map, Value};

pub use bridge::synthesize_responses_sse;
pub use gateway::CodexFilesGateway;
pub use remote::{
    CodexVideoRemote, MAX_TURN_AUDIO_BYTES, MAX_TURN_FRAME_BYTES, McpVideoSession,
    VideoRemoteError, VideoRemoteHttpFailure, VideoViewResult, validate_pcm16_wav_base64,
    validate_upload_url,
};
pub use store::{
    MAX_ACTIVE_VIDEO_BRIDGES, OpenAiFilesRegistry, ParsedMultipartFile, StagedVideoLease,
    StagedVideoMeta, is_mp4_header, parse_multipart_file_upload,
};

/// 网关进程内暂存 MP4 的文件 ID 前缀，严禁原样转发给任何上游
pub(crate) const STAGED_VIDEO_FILE_ID_PREFIX: &str = "file-cvx-";

/// 判断文件 ID 是否带有网关暂存前缀（含格式非法变体，用于阻断泄露到上游）
#[must_use]
pub(crate) fn has_staged_video_prefix(file_id: &str) -> bool {
    file_id.starts_with(STAGED_VIDEO_FILE_ID_PREFIX)
}

/// 校验严格的暂存视频文件 ID 形态（`file-cvx-<32-lowercase-hex>`）
#[must_use]
pub(crate) fn is_valid_staged_video_file_id(file_id: &str) -> bool {
    let Some(suffix) = file_id.strip_prefix(STAGED_VIDEO_FILE_ID_PREFIX) else {
        return false;
    };
    suffix.len() == 32
        && suffix
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Responses 请求的文件与服务端视频执行计划
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponsesVideoReadPlan {
    /// 不涉及服务端暂存视频或已登记文件归属（含纯客户端 `video_read(client)` 透传）
    None,
    /// 引用了非暂存 `file_id`，若已在网关文件表登记则钉住所属 API Key 账号
    NativeFiles { file_ids: Vec<String> },
    /// 引用了网关暂存 MP4（`file-cvx-*`），必须在 Codex OAuth 账号上执行服务端桥接
    StagedCodexBridge { file_id: String },
}

/// 识别 Responses 正文中的视频与文件引用，并完成暂存桥接前置校验
pub fn inspect_responses_video_read(
    body: &Map<String, Value>,
) -> Result<ResponsesVideoReadPlan, &'static str> {
    let mut staged_video_refs = Vec::new();
    let mut native_file_ids = Vec::new();
    let mut has_invalid_staged_usage = false;

    if let Some(input) = body.get("input").and_then(Value::as_array) {
        for item in input {
            let Some(item_obj) = item.as_object() else {
                continue;
            };
            let item_type = item_obj.get("type").and_then(Value::as_str);
            if matches!(item_type, Some("video_read_call" | "video_metadata_call"))
                && let Some(file_id) = item_obj
                    .get("file_id")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
            {
                if has_staged_video_prefix(file_id) {
                    has_invalid_staged_usage = true;
                } else {
                    push_unique(&mut native_file_ids, file_id);
                }
            }
            if let Some(content) = item_obj.get("content").and_then(Value::as_array) {
                let role = item_obj.get("role").and_then(Value::as_str);
                for part in content {
                    let Some(part_obj) = part.as_object() else {
                        continue;
                    };
                    let part_type = part_obj.get("type").and_then(Value::as_str);
                    match part_type {
                        Some("input_video_reference") => {
                            let execution = part_obj
                                .get("execution")
                                .and_then(Value::as_str)
                                .unwrap_or("server");
                            if let Some(file_id) = part_obj
                                .get("file_id")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                            {
                                if has_staged_video_prefix(file_id) {
                                    if execution != "server" || role != Some("user") {
                                        has_invalid_staged_usage = true;
                                    } else {
                                        staged_video_refs.push(file_id.to_owned());
                                    }
                                } else {
                                    push_unique(&mut native_file_ids, file_id);
                                }
                            }
                        }
                        Some("input_file") => {
                            if let Some(file_id) = part_obj
                                .get("file_id")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                            {
                                if has_staged_video_prefix(file_id) {
                                    has_invalid_staged_usage = true;
                                } else {
                                    push_unique(&mut native_file_ids, file_id);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if has_invalid_staged_usage {
        return Err(
            "Staged Codex video file IDs are only supported in user input_video_reference items with server execution.",
        );
    }

    if staged_video_refs.is_empty() {
        return Ok(if native_file_ids.is_empty() {
            ResponsesVideoReadPlan::None
        } else {
            ResponsesVideoReadPlan::NativeFiles {
                file_ids: native_file_ids,
            }
        });
    }

    if staged_video_refs.len() > 1 {
        return Err(
            "Staged Codex video_read supports at most one staged video reference per request.",
        );
    }
    let file_id = staged_video_refs.remove(0);
    if !is_valid_staged_video_file_id(&file_id) {
        return Err("The staged video file ID format is invalid.");
    }
    if !native_file_ids.is_empty() {
        return Err("Staged Codex video_read cannot be combined with upstream file IDs.");
    }
    if body
        .get("background")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err("Staged Codex video_read does not support background responses.");
    }
    if body
        .get("previous_response_id")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
        || body
            .get("conversation")
            .is_some_and(|value| !value.is_null())
    {
        return Err(
            "Staged Codex video_read requires inline input without previous_response_id or conversation.",
        );
    }
    if !has_server_video_read_tool(body) {
        return Err(
            "Staged Codex video_read requires a video_read tool configured with server execution.",
        );
    }
    if let Some(tool_choice) = body.get("tool_choice") {
        match tool_choice {
            Value::Null => {}
            Value::String(choice) if choice == "auto" || choice == "required" => {}
            Value::String(choice) if choice == "none" => {
                return Err("Staged Codex video_read cannot run when tool_choice is none.");
            }
            Value::Object(obj) if obj.get("type").and_then(Value::as_str) == Some("video_read") => {
            }
            _ => {
                return Err(
                    "Staged Codex video_read only supports auto, required, or video_read tool_choice.",
                );
            }
        }
    }

    Ok(ResponsesVideoReadPlan::StagedCodexBridge { file_id })
}

pub(crate) fn has_server_video_read_tool(body: &Map<String, Value>) -> bool {
    body.get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| tools.iter().any(is_server_video_read_tool))
}

pub(crate) fn is_server_video_read_tool(tool: &Value) -> bool {
    let Some(obj) = tool.as_object() else {
        return false;
    };
    if obj.get("type").and_then(Value::as_str) != Some("video_read") {
        return false;
    }
    obj.get("execution")
        .and_then(Value::as_str)
        .is_none_or(|execution| execution == "server")
}

fn push_unique(target: &mut Vec<String>, value: &str) {
    if !target.iter().any(|existing| existing == value) {
        target.push(value.to_owned());
    }
}
