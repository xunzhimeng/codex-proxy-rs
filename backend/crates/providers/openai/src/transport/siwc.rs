//! SIWC 的 Responses HTTP 与 WebSocket 共用无持久化的请求格式

use gateway_core::error::ProviderError;
use serde_json::{Map, Value};

fn part_is_input_audio(value: &Value) -> bool {
    value.get("type").and_then(Value::as_str) == Some("input_audio")
}

fn array_contains_input_audio(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(part_is_input_audio))
}

fn is_supported_content_part(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return true;
    };
    matches!(
        object.get("type").and_then(Value::as_str),
        Some(
            "input_text"
                | "output_text"
                | "text"
                | "refusal"
                | "summary_text"
                | "reasoning_text"
                | "input_image"
                | "image_url"
                | "input_file"
                | "file"
        )
    )
}

fn array_has_unsupported_content_part(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_array)
        .is_some_and(|parts| parts.iter().any(|part| !is_supported_content_part(part)))
}

fn is_supported_input_item(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return true;
    };
    match object.get("type").and_then(Value::as_str) {
        // 省略 type 的简写消息与隐式 item_reference
        None => {
            if object.get("role").and_then(Value::as_str).is_some() {
                !array_has_unsupported_content_part(object.get("content"))
            } else {
                object.get("id").and_then(Value::as_str).is_some()
            }
        }
        Some("message") => !array_has_unsupported_content_part(object.get("content")),
        Some("function_call_output" | "custom_tool_call_output") => {
            !array_has_unsupported_content_part(object.get("output"))
        }
        Some("additional_tools" | "tool_search_output") => {
            !tools_array_has_unsupported_tool(object.get("tools"))
        }
        // 对齐 OpenAI SIWC 订阅共享明确允许的输入项白名单（configuration_update 由 siwc::prepare 出站移除）
        Some(
            "item_reference"
            | "configuration_update"
            | "compaction_trigger"
            | "compaction"
            | "compaction_summary"
            | "context_compaction"
            | "reasoning"
            | "timing"
            | "turn_timing"
            | "timing_info"
            | "web_search_call"
            | "tool_search_call"
            | "function_call"
            | "custom_tool_call"
            | "programmatic_tool_call"
            | "programmatic_tool_call_output",
        ) => true,
        Some(_) => false,
    }
}

fn is_unsupported_hosted_tool(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    match object.get("type").and_then(Value::as_str) {
        Some(
            "image_generation"
            | "local_shell"
            | "shell"
            | "apply_patch"
            | "mcp"
            | "code_interpreter"
            | "file_search"
            | "computer_use_preview"
            | "computer",
        ) => true,
        Some("namespace" | "allowed_tools" | "additional_tools" | "tool_search_output") => {
            tools_array_has_unsupported_tool(object.get("tools"))
        }
        _ => false,
    }
}

fn tools_array_has_unsupported_tool(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_array)
        .is_some_and(|tools| tools.iter().any(is_unsupported_hosted_tool))
}

/// 检查 Responses 或 Chat Completions 正文是否包含上游 SIWC 不支持的音频输入片段
pub(crate) fn has_audio_input(body: &Map<String, Value>) -> bool {
    let responses_audio = body
        .get("input")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                part_is_input_audio(item)
                    || array_contains_input_audio(item.get("content"))
                    || array_contains_input_audio(item.get("output"))
            })
        });
    let chat_audio = body
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|messages| {
            messages
                .iter()
                .any(|message| array_contains_input_audio(message.get("content")))
        });
    responses_audio || chat_audio
}

/// 检查请求正文是否包含 OpenAI SIWC 不支持的输入项类型、内容模态或托管工具
pub(crate) fn has_unsupported_input(body: &Map<String, Value>) -> bool {
    if has_audio_input(body) || tools_array_has_unsupported_tool(body.get("tools")) {
        return true;
    }
    let responses_unsupported = body
        .get("input")
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| !is_supported_input_item(item)));
    let chat_unsupported = body
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|messages| {
            messages
                .iter()
                .any(|message| array_has_unsupported_content_part(message.get("content")))
        });
    responses_unsupported || chat_unsupported
}

/// 检查请求历史是否携带跨账号无法在 SIWC 上解密的 `encrypted_content`（如推理密文或 `cmp_*` compaction）
pub(crate) fn has_encrypted_history(body: &Map<String, Value>) -> bool {
    body.get("input")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("encrypted_content")
                    .and_then(Value::as_str)
                    .is_some_and(|content| !content.trim().is_empty())
            })
        })
}

fn has_conversation_or_prompt_reference(body: &Map<String, Value>) -> bool {
    ["conversation", "prompt"]
        .iter()
        .any(|key| body.get(*key).is_some_and(|v| !v.is_null()))
}

fn is_background_request(body: &Map<String, Value>) -> bool {
    body.get("background") == Some(&Value::Bool(true))
}

/// 检查请求是否包含 SIWC 校验将拒绝的顶层字段（非空 `conversation` / `prompt` 或 `background: true`）
pub(crate) fn has_rejected_request_options(body: &Map<String, Value>) -> bool {
    has_conversation_or_prompt_reference(body) || is_background_request(body)
}

/// 账号隔离会清除无归属的 conversation，须在此之前拒绝无法解析的引用
pub(crate) fn validate(body: &Map<String, Value>) -> Result<(), ProviderError> {
    if has_conversation_or_prompt_reference(body) {
        return Err(ProviderError::invalid_request(
            "Sign in with ChatGPT does not support conversation or prompt references.",
        ));
    }
    if is_background_request(body) {
        return Err(ProviderError::invalid_request(
            "Sign in with ChatGPT does not support background responses.",
        ));
    }
    if has_audio_input(body) {
        return Err(ProviderError::invalid_request(
            "Sign in with ChatGPT does not support audio input.",
        ));
    }
    Ok(())
}

pub(crate) fn prepare(body: &mut Map<String, Value>, reasoning_effort_override: Option<&Value>) {
    // 订阅共享拒绝 configuration_update，只接受请求级推理强度
    if let Some(Value::Array(input)) = body.get_mut("input") {
        input.retain(|item| {
            item.get("type").and_then(Value::as_str) != Some("configuration_update")
        });
    }
    if let Some(effort) = reasoning_effort_override {
        let reasoning = body.entry("reasoning").or_insert(Value::Null);
        if reasoning.is_null() || reasoning.is_object() {
            reasoning["effort"] = effort.clone();
        }
    }

    // 只收敛已知不支持的生成参数，工具等语义由上游明确接受或拒绝
    for key in [
        "background",
        "conversation",
        "prompt",
        "client_metadata",
        "max_tool_calls",
        "metadata",
        "moderation",
        "multi_agent",
        "safety_identifier",
        "top_logprobs",
        "top_p",
        "truncation",
        "user",
    ] {
        body.shift_remove(key);
    }
    if body.get("previous_response_id").is_some_and(Value::is_null) {
        body.shift_remove("previous_response_id");
    }
    body.insert("store".to_owned(), Value::Bool(false));
}

/// SIWC 达到输出上限后可以在原连接显式续接，其他不完整终态不能据此恢复
pub(super) fn output_limit_id(value: &Value) -> Option<&str> {
    if value.get("type")?.as_str()? != "response.incomplete"
        || value
            .pointer("/response/incomplete_details/reason")?
            .as_str()?
            != "max_output_tokens"
    {
        return None;
    }
    value
        .pointer("/response/id")?
        .as_str()
        .filter(|id| !id.is_empty())
}
