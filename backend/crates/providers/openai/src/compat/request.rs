//! 下游客户端模型请求正文的 Codex 协议兼容

use std::collections::HashSet;

use serde_json::{Map, Value, json};

/// 非官方客户端及跨客户端历史回填的兼容入口；调用方必须已选定 Codex/OAuth 上游
/// 只处理已验证被拒绝的字段，不根据客户端品牌推断整份历史是否合法
pub(super) fn normalize_non_codex_request_body(body: &mut Map<String, Value>) {
    normalize_codex_oauth_options(body);
    normalize_chat_style_tools_and_choice(body);
    super::search_tools::normalize_search_tool_aliases(body);
    normalize_replayed_input_items(body, true);
}

/// 选定 SIWC 上游后的非官方正文与历史清理（保留 SIWC 自身的 `max_output_tokens` 与选项收敛）
pub(crate) fn normalize_siwc_downstream_body(body: &mut Map<String, Value>) {
    for field in [
        "frequency_penalty",
        "presence_penalty",
        "chat_template_kwargs",
        "stop_sequences",
        "stop",
        "prompt_cache_options",
        "logprobs",
    ] {
        body.shift_remove(field);
    }
    if let Some(options) = body
        .get_mut("stream_options")
        .and_then(Value::as_object_mut)
    {
        options.shift_remove("include_usage");
    }
    normalize_chat_style_tools_and_choice(body);
    super::search_tools::normalize_search_tool_aliases(body);
    normalize_replayed_input_items(body, true);
}

fn normalize_replayed_input_items(body: &mut Map<String, Value>, drop_unencrypted_reasoning: bool) {
    let Some(input) = body.get_mut("input").and_then(Value::as_array_mut) else {
        return;
    };
    let referenced_ids: HashSet<String> = input
        .iter()
        .filter_map(Value::as_object)
        .filter(|item| is_item_reference(item))
        .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    if drop_unencrypted_reasoning {
        // `store=false` 下的多轮非 Codex 客户端回放未加密的 Turn-1 reasoning 条目
        // （带持久化 `id` 或缺少明文 content 数组）会被上游以 400 拒绝；保留被
        // `item_reference` 引用的条目以及不含 `id` 的纯明文历史
        input.retain(|item| {
            let Some(fields) = item.as_object() else {
                return true;
            };
            if fields.get("type").and_then(Value::as_str) != Some("reasoning") {
                return true;
            }
            if fields.contains_key("encrypted_content") {
                return true;
            }
            if fields
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| referenced_ids.contains(id))
            {
                return true;
            }
            let has_id = fields
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.trim().is_empty());
            let has_nonempty_content_array = fields
                .get("content")
                .and_then(Value::as_array)
                .is_some_and(|content| !content.is_empty());
            !has_id && has_nonempty_content_array
        });
    }
    for item in input {
        let Some(item) = item.as_object_mut() else {
            continue;
        };
        let kind = item.get("type").and_then(Value::as_str);
        match kind {
            Some("reasoning") => normalize_replayed_reasoning(item),
            Some("message") => {
                // Codex 要求消息 ID 以 msg 开头；引用可以出现在消息前后，收齐后才能省略可选 ID
                if generic_item_id(item).is_some_and(|id| !referenced_ids.contains(id))
                    && has_inline_text_content(item)
                {
                    item.shift_remove("id");
                }
            }
            None if !is_item_reference(item)
                && generic_item_id(item).is_some_and(|id| !referenced_ids.contains(id))
                && has_inline_text_content(item) =>
            {
                item.shift_remove("id");
            }
            _ => {}
        }
    }
}

/// 当 Codex OAuth 原生 Responses 请求包含 `reasoning` 对象时，补齐 `include` 中的
/// `reasoning.encrypted_content`，以便客户端在 `store=false` 下的后续轮次回传密文推理
pub(super) fn ensure_reasoning_encrypted_include(body: &mut Map<String, Value>) {
    const ENCRYPTED: &str = "reasoning.encrypted_content";
    if !body.get("reasoning").is_some_and(Value::is_object) {
        return;
    }
    let include = body
        .entry("include".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if include.is_null() {
        *include = Value::Array(Vec::new());
    }
    if let Some(array) = include.as_array_mut()
        && !array.iter().any(|item| item.as_str() == Some(ENCRYPTED))
    {
        array.push(Value::String(ENCRYPTED.to_owned()));
    }
}

/// 仅对已知拒绝缺失或空白 `instructions` 的旧版 `gpt-5*-codex*` / `codex-mini*` 模型补齐最小非空指令，
/// 现代 GPT-6.x 与 Responses Lite 请求保留原样
pub(super) fn default_legacy_codex_instructions(
    body: &mut Map<String, Value>,
    responses_lite: bool,
) {
    const LEGACY_CODEX_FALLBACK_INSTRUCTIONS: &str = "You are a helpful coding assistant.";
    if responses_lite {
        return;
    }
    let needs_default = match body.get("instructions") {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.trim().is_empty(),
        Some(_) => false,
    };
    if !needs_default {
        return;
    }
    let Some(model) = body.get("model").and_then(Value::as_str) else {
        return;
    };
    if is_legacy_codex_instructions_required_model(model) {
        body.insert(
            "instructions".to_owned(),
            Value::String(LEGACY_CODEX_FALLBACK_INSTRUCTIONS.to_owned()),
        );
    }
}

fn is_legacy_codex_instructions_required_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    lower.starts_with("codex-mini") || (lower.starts_with("gpt-5") && lower.contains("codex"))
}

fn normalize_chat_style_tools_and_choice(body: &mut Map<String, Value>) {
    if let Some(tools) = body.get_mut("tools").and_then(Value::as_array_mut) {
        for tool in tools {
            flatten_chat_style_tool(tool);
        }
    }
    if let Some(input) = body.get_mut("input").and_then(Value::as_array_mut) {
        for item in input {
            if matches!(
                item.get("type").and_then(Value::as_str),
                Some("additional_tools" | "tool_search_output")
            ) && let Some(tools) = item.get_mut("tools").and_then(Value::as_array_mut)
            {
                for tool in tools {
                    flatten_chat_style_tool(tool);
                }
            }
        }
    }
    if let Some(choice) = body.get_mut("tool_choice") {
        flatten_chat_style_tool_choice(choice);
    }
}

fn flatten_chat_style_tool(tool: &mut Value) {
    let Some(obj) = tool.as_object_mut() else {
        return;
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("function") => {
            if !obj.contains_key("name")
                && obj.get("function").is_some_and(Value::is_object)
                && let Some(Value::Object(nested)) = obj.shift_remove("function")
            {
                for (key, value) in nested {
                    if matches!(key.as_str(), "description" | "parameters") && value.is_null() {
                        continue;
                    }
                    obj.entry(key).or_insert(value);
                }
            }
        }
        Some("custom") => {
            if !obj.contains_key("name")
                && obj.get("custom").is_some_and(Value::is_object)
                && let Some(Value::Object(nested)) = obj.shift_remove("custom")
            {
                for (key, value) in nested {
                    if key == "description" && value.is_null() {
                        continue;
                    }
                    obj.entry(key).or_insert(value);
                }
            }
        }
        Some("namespace" | "allowed_tools" | "additional_tools" | "tool_search_output") => {
            if let Some(tools) = obj.get_mut("tools").and_then(Value::as_array_mut) {
                for tool in tools {
                    flatten_chat_style_tool(tool);
                }
            }
        }
        _ => {}
    }
}

fn flatten_chat_style_tool_choice(choice: &mut Value) {
    let Some(obj) = choice.as_object_mut() else {
        return;
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("function") => {
            if !obj.contains_key("name")
                && obj.get("function").is_some_and(Value::is_object)
                && let Some(Value::Object(nested)) = obj.shift_remove("function")
            {
                for (key, value) in nested {
                    obj.entry(key).or_insert(value);
                }
            }
        }
        Some("custom") => {
            if !obj.contains_key("name")
                && obj.get("custom").is_some_and(Value::is_object)
                && let Some(Value::Object(nested)) = obj.shift_remove("custom")
            {
                for (key, value) in nested {
                    obj.entry(key).or_insert(value);
                }
            }
        }
        Some("allowed_tools") => {
            if let Some(tools) = obj.get_mut("tools").and_then(Value::as_array_mut) {
                for tool in tools {
                    flatten_chat_style_tool_choice(tool);
                }
            }
        }
        _ => {}
    }
}

fn is_item_reference(item: &Map<String, Value>) -> bool {
    item.get("type")
        .is_some_and(|kind| kind == "item_reference")
        || (item.get("type").is_none_or(Value::is_null)
            && !item.contains_key("role")
            && !item.contains_key("content"))
}

/// 只为借用的输入保存出站改动，回退时按原顺序恢复，避免复制整段历史
#[derive(Default)]
pub(crate) struct OutboundInputEdits {
    removed: Vec<(usize, Value)>,
    rewritten: Vec<(usize, Value)>,
}

impl OutboundInputEdits {
    pub(crate) fn restore(self, input: &mut Vec<Value>) {
        for (index, item) in self.rewritten {
            input[index] = item;
        }
        if !self.removed.is_empty() {
            let mut kept = std::mem::take(input).into_iter();
            input.reserve(kept.len() + self.removed.len());
            for (index, item) in self.removed {
                input.extend(kept.by_ref().take(index - input.len()));
                input.push(item);
            }
            input.extend(kept);
        }
    }
}

fn has_encrypted_content(item: &Map<String, Value>) -> bool {
    item.get("encrypted_content")
        .and_then(Value::as_str)
        .is_some_and(|content| !content.trim().is_empty())
}

// 只在明确换号的出站请求中过滤旧推理，保留被引用项和其他类型的密文
fn remove_switched_reasoning(input: &mut Vec<Value>, mut edits: Option<&mut OutboundInputEdits>) {
    let references: HashSet<_> = input
        .iter()
        .filter_map(Value::as_object)
        .filter(|item| is_item_reference(item))
        .filter_map(|item| item.get("id")?.as_str().map(str::to_owned))
        .collect();
    let mut index = 0;
    input.retain_mut(|item| {
        let remove = item.as_object().is_some_and(|fields| {
            fields.get("type").is_some_and(|kind| kind == "reasoning")
                && has_encrypted_content(fields)
                && !fields
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| references.contains(id))
        });
        if remove && let Some(edits) = &mut edits {
            edits.removed.push((index, item.take()));
        }
        index += 1;
        !remove
    });
}

/// WS 在历史匹配之后调用，HTTP 回退从完整输入重新投影
pub(crate) fn normalize_codex_outbound_input(
    body: &mut Map<String, Value>,
    account_switched: bool,
    mut edits: Option<&mut OutboundInputEdits>,
) {
    const FIELD: &str = "prompt_cache_breakpoint";
    const PARTS: [&str; 2] = ["content", "output"];
    let Some(Value::Array(input)) = body.get_mut("input") else {
        return;
    };
    if account_switched {
        remove_switched_reasoning(input, edits.as_deref_mut());
    }
    // Copilot 等客户端的缓存断点会触发 Codex invalid_parameter
    // 只清理输入项和内容块的直属字段，待上游支持断点后移除此兼容
    for (index, item) in input.iter_mut().enumerate() {
        let Some(item) = item.as_object_mut() else {
            continue;
        };
        // 借用输入时仅为发生改写的项保留原值，独立副本可以直接修改
        if let Some(edits) = &mut edits {
            let mut parts = PARTS
                .into_iter()
                .filter_map(|key| item.get(key)?.as_array())
                .flatten();
            if !item.contains_key(FIELD) && !parts.any(|part| part.get(FIELD).is_some()) {
                continue;
            }
            edits.rewritten.push((index, Value::Object(item.clone())));
        }
        item.shift_remove(FIELD);
        for key in PARTS {
            if let Some(Value::Array(parts)) = item.get_mut(key) {
                for part in parts.iter_mut().filter_map(Value::as_object_mut) {
                    part.shift_remove(FIELD);
                }
            }
        }
    }
}

fn generic_item_id(item: &Map<String, Value>) -> Option<&str> {
    item.get("id")
        .and_then(Value::as_str)
        .filter(|id| id.starts_with("item_"))
}

fn has_inline_text_content(item: &Map<String, Value>) -> bool {
    matches!(
        item.get("role").and_then(Value::as_str),
        Some("user" | "assistant" | "developer" | "system")
    ) && !item.contains_key("encrypted_content")
        && match item.get("content") {
            Some(Value::String(text)) => !text.is_empty(),
            Some(Value::Array(parts)) => {
                !parts.is_empty()
                    && parts.iter().all(|part| {
                        matches!(
                            part.get("type").and_then(Value::as_str),
                            Some("input_text" | "output_text")
                        ) && part.get("text").is_some_and(Value::is_string)
                    })
            }
            _ => false,
        }
}

fn normalize_replayed_reasoning(item: &mut Map<String, Value>) {
    // SDK 输出项的 status 不属于 Codex reasoning 输入合同；其他项的 status 可能合法
    item.shift_remove("status");
    // Codex 只接受空 content 数组；仅在加密历史仍可回填时去掉冗余明文，
    // 没有加密内容的历史不自动丢弃，保留给上游明确拒绝
    if has_encrypted_content(item)
        && item
            .get("content")
            .and_then(Value::as_array)
            .is_some_and(|content| !content.is_empty())
    {
        item.shift_remove("content");
    }
}

fn normalize_codex_oauth_options(body: &mut Map<String, Value>) {
    // ChatGPT Codex OAuth 后端强制无持久化，覆盖客户端显式传入的 store=true/null
    body.insert("store".to_owned(), Value::Bool(false));
    // Codex OAuth 拒绝这些客户端选项，即使采样参数取默认值
    for field in [
        "top_p",
        "frequency_penalty",
        "presence_penalty",
        "chat_template_kwargs",
        "user",
        "metadata",
        "safety_identifier",
        "truncation",
        "stop_sequences",
        "stop",
        "prompt_cache_options",
        "max_tool_calls",
        "top_logprobs",
        "logprobs",
        "conversation",
    ] {
        body.shift_remove(field);
    }
    if body
        .get("background")
        .is_some_and(|value| value.is_boolean() || value.is_null())
    {
        body.shift_remove("background");
    }
    // Codex OAuth 不接受公开 API 的 auto/scale 档位，保留 default/priority/flex/ultrafast
    if body
        .get("service_tier")
        .and_then(Value::as_str)
        .is_some_and(|tier| matches!(tier.trim().to_ascii_lowercase().as_str(), "auto" | "scale"))
    {
        body.shift_remove("service_tier");
    }
    // Responses 自带用量；保留官方流式推理摘要等其他选项
    if let Some(options) = body
        .get_mut("stream_options")
        .and_then(Value::as_object_mut)
    {
        options.shift_remove("include_usage");
    }
}

/// 补齐 Codex 请求缺省字段并适配已确认不兼容的请求形状，不递归清洗业务正文
///
/// 兼容基准是 Codex Core/Desktop 的模型请求，不是公开 OpenAI Responses API
/// 未知字段继续透传，不能因官方请求结构中没有某个字段就将其列入过滤规则
pub(crate) fn normalize_codex_request_body(
    body: &mut Map<String, Value>,
    should_replace_none_with_low: impl FnOnce() -> bool,
) {
    // 非官方客户端可能在 Responses 顶层直接发送 Chat 风格的扁平 reasoning_effort
    if let Some(effort) = body.shift_remove("reasoning_effort")
        && !effort.is_null()
        && !effort.as_str().is_some_and(|value| value.trim().is_empty())
    {
        let reasoning = body
            .entry("reasoning".to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if reasoning.is_null() {
            *reasoning = Value::Object(Map::new());
        }
        if let Some(reasoning) = reasoning.as_object_mut()
            && reasoning.get("effort").is_none_or(Value::is_null)
        {
            reasoning.insert("effort".to_owned(), effort);
        }
    }
    // 整个请求共用所选账号的目录判断，首次遇到显式 none 才读取快照
    let replace_none = std::cell::LazyCell::new(should_replace_none_with_low);
    let normalize_effort = |fields: &mut Map<String, Value>| {
        if let Some(effort) = fields
            .get_mut("reasoning")
            .and_then(|reasoning| reasoning.get_mut("effort"))
            && effort.as_str() == Some("none")
            && *replace_none
        {
            *effort = Value::from("low");
        }
    };
    normalize_effort(body);
    // 官方 Core/Desktop 显式发送 store=false；仅为缺字段的下游请求补齐，保留显式值（OAuth 出站另行强制 false）
    body.entry("store").or_insert(Value::Bool(false));

    // 公开 Responses API 允许 `input` 为字符串（等价于一条 user 文本消息），
    // 而 Codex 后端只接受条目数组，否则返回 400 "Input must be a list"
    // 这里按官方 ResponseItem::Message 的形状展开；其他非数组类型不猜测语义，交给上游判定
    if let Some(Value::String(text)) = body.get_mut("input") {
        let text = std::mem::take(text);
        body.insert(
            "input".to_owned(),
            json!([{
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": text}],
            }]),
        );
    }

    // Codex 上游拒绝显式或简写 message 的 system role；沿用官方客户端的 developer
    // role 承载指令，只转换已确认的消息形状，保留内容与其他字段
    if let Some(input) = body.get_mut("input").and_then(Value::as_array_mut) {
        for item in input {
            let Some(item) = item.as_object_mut() else {
                continue;
            };
            match item.get("type").and_then(Value::as_str) {
                Some("configuration_update") => normalize_effort(item),
                Some("message") | None
                    if item.get("role").and_then(Value::as_str) == Some("system") =>
                {
                    item.insert("role".to_owned(), Value::String("developer".to_owned()));
                }
                _ => {}
            }
        }
    }
}

/// 选号后按上游能力过滤顶层参数，SIWC 的 HTTP 和 WS 都支持标准输出上限
pub(crate) fn normalize_responses_options(body: &mut Map<String, Value>, siwc: bool) {
    if !siwc {
        body.shift_remove("max_output_tokens");
    }
    for field in [
        "max_completion_tokens",
        "max_tokens",
        "temperature",
        "prompt_cache_retention",
    ] {
        body.shift_remove(field);
    }
}
