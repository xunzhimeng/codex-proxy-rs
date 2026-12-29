//! SIWC 在两种传输下保留用户消息、开发者指令和工具历史

#[path = "../../src/transport/siwc.rs"]
mod wire;

use gateway_protocol::openai::codex::reasoning_effort_override;
use serde_json::{Value, json};

fn prepare(request: &mut Value, previous: Option<&Value>) -> Option<Value> {
    let body = request.as_object_mut().unwrap();
    let update = reasoning_effort_override(body, previous).cloned();
    wire::prepare(body, update.as_ref());
    update
}

#[test]
fn siwc_applies_the_latest_effort_and_only_inherits_it_on_continuation() {
    let mut first = json!({
        "reasoning":{"effort":"low","summary":"auto","context":"all_turns"},
        "input":[
            {"type":"configuration_update","reasoning":{"effort":"medium"}},
            {"type":"message","role":"user","content":"hello"},
            {"type":"configuration_update","reasoning":{"effort":"high"}},
            {"type":"custom_tool_call_output","call_id":"call","output":"done"}
        ]
    });
    let update = prepare(&mut first, None);
    assert_eq!(
        first["reasoning"],
        json!({"effort":"high","summary":"auto","context":"all_turns"})
    );
    assert_eq!(
        first["input"],
        json!([
            {"type":"message","role":"user","content":"hello"},
            {"type":"custom_tool_call_output","call_id":"call","output":"done"}
        ])
    );

    for (previous, expected) in [(Some("resp_1"), "high"), (None, "low")] {
        let mut next = json!({
            "previous_response_id":previous,"reasoning":{"effort":"low"},
            "input":[{"type":"message","role":"user","content":"next"}]
        });
        prepare(&mut next, update.as_ref());
        assert_eq!(next["reasoning"]["effort"], expected);
    }
}

#[test]
fn siwc_preserves_effort_types_and_clears_empty_updates() {
    for effort in [json!("xhigh"), json!(64), Value::Null] {
        let mut request = json!({"previous_response_id":"resp_1","input":[
            {"type":"configuration_update","reasoning":{"effort":"medium"}},
            {"type":"configuration_update","reasoning":{"effort":effort}},
            {"type":"message","role":"user","content":"configuration_update"}
        ]});
        prepare(&mut request, Some(&json!("high")));
        assert_eq!(
            request["input"],
            json!([{"type":"message","role":"user","content":"configuration_update"}])
        );
        if effort.is_null() {
            assert!(request.get("reasoning").is_none());
        } else {
            assert_eq!(request["reasoning"], json!({"effort":effort}));
        }
    }
}

#[test]
fn siwc_preserves_ws_continuation_and_output_limit_without_codex_metadata() {
    let mut body = json!({
        "previous_response_id":"resp_id", "client_metadata":{"session":"private"},
        "store":true, "max_output_tokens":16, "metadata":{"key":"value"},
        "input":[{"role":"system","content":"Guide"},{"type":"function_call_output","call_id":"call","output":"ok"}],
    });
    let input = body["input"].clone();
    prepare(&mut body, None);
    assert_eq!(
        body,
        json!({"previous_response_id":"resp_id","store":false,"max_output_tokens":16,"input":input})
    );
    assert!(wire::validate(body.as_object().unwrap()).is_ok());
}

#[test]
fn siwc_only_resumes_output_limit_with_an_id() {
    for (kind, reason, id, expected) in [
        (
            "response.incomplete",
            "max_output_tokens",
            "resp_limit",
            Some("resp_limit"),
        ),
        ("response.incomplete", "max_output_tokens", "", None),
        (
            "response.incomplete",
            "content_filter",
            "resp_filtered",
            None,
        ),
        ("response.incomplete", "unknown", "resp_unknown", None),
        ("response.failed", "max_output_tokens", "resp_failure", None),
    ] {
        let event =
            json!({"type":kind,"response":{"id":id,"incomplete_details":{"reason":reason}}});
        assert_eq!(wire::output_limit_id(&event), expected);
    }
}

#[test]
fn siwc_input_allowlist_accepts_official_items_and_rejects_unsupported_items_and_modalities() {
    let supported = json!({
        "model": "gpt-6.3-astra",
        "input": [
            {"role": "system", "content": "be helpful"},
            {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": "look"},
                {"type": "input_image", "image_url": "data:image/png;base64,AA=="},
                {"type": "input_file", "file_id": "file_123"}
            ]},
            {"type": "item_reference", "id": "msg_1"},
            {"id": "msg_2"},
            {"type": "additional_tools", "role": "developer", "tools": []},
            {"type": "configuration_update", "reasoning": {"effort": "high"}},
            {"type": "compaction_trigger"},
            {"type": "compaction", "id": "cmp_1", "encrypted_content": "cipher"},
            {"type": "compaction_summary", "encrypted_content": "cipher"},
            {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "cipher"},
            {"type": "timing", "duration_ms": 12},
            {"type": "web_search_call", "id": "ws_1", "status": "completed"},
            {"type": "tool_search_call", "call_id": "ts_1", "arguments": "{}"},
            {"type": "tool_search_output", "call_id": "ts_1", "tools": []},
            {"type": "function_call", "call_id": "fc_1", "name": "echo", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "fc_1", "output": [
                {"type": "input_text", "text": "ok"}
            ]},
            {"type": "custom_tool_call", "call_id": "ct_1", "name": "patch", "input": ""},
            {"type": "custom_tool_call_output", "call_id": "ct_1", "output": "done"},
            {"type": "programmatic_tool_call", "call_id": "pt_1"},
            {"type": "programmatic_tool_call_output", "call_id": "pt_1", "output": "ok"}
        ]
    });
    assert!(!wire::has_unsupported_input(supported.as_object().unwrap()));

    for unsupported_item in [
        json!({"type": "agent_message", "id": "am_1", "content": [{"type": "output_text", "text": "hi"}]}),
        json!({"type": "local_shell_call", "call_id": "ls_1", "action": {"type": "exec", "command": ["ls"]}}),
        json!({"type": "shell_call", "call_id": "sh_1"}),
        json!({"type": "apply_patch_call", "call_id": "ap_1"}),
        json!({"type": "computer_call", "call_id": "cc_1"}),
        json!({"type": "mcp_call", "id": "mcp_1", "name": "lookup"}),
        json!({"type": "image_generation_call", "id": "ig_1"}),
        json!({"type": "code_interpreter_call", "id": "ci_1"}),
        json!({"type": "file_search_call", "id": "fs_1"}),
        json!({"type": "ghost_snapshot", "id": "gs_1"}),
        json!({"type": "message", "role": "user", "content": [{"type": "input_audio", "audio_url": "data:audio/wav;base64,AA=="}]}),
        json!({"role": "user", "content": [{"type": "input_video", "video_url": "https://example.com/a.mp4"}]}),
        json!({"type": "function_call_output", "call_id": "fc_1", "output": [{"type": "computer_screenshot"}]}),
    ] {
        let body = json!({"model": "gpt-6.3-astra", "input": [unsupported_item]});
        assert!(
            wire::has_unsupported_input(body.as_object().unwrap()),
            "expected unsupported SIWC input: {body}"
        );
    }

    let chat_video = json!({
        "model": "gpt-6.3-astra",
        "messages": [{"role": "user", "content": [{"type": "input_video", "video_url": "https://example.com/a.mp4"}]}]
    });
    assert!(wire::has_unsupported_input(chat_video.as_object().unwrap()));

    let supported_tools = json!({
        "model": "gpt-6.3-astra",
        "tools": [
            {"type": "function", "name": "echo", "parameters": {"type": "object"}},
            {"type": "custom", "name": "patch"},
            {"type": "web_search"},
            {"type": "web_search_preview"},
            {"type": "tool_search"}
        ],
        "input": [{"role": "user", "content": "hi"}]
    });
    assert!(!wire::has_unsupported_input(
        supported_tools.as_object().unwrap()
    ));

    for unsupported_tool in [
        "image_generation",
        "local_shell",
        "shell",
        "apply_patch",
        "mcp",
        "code_interpreter",
        "file_search",
        "computer_use_preview",
        "computer",
    ] {
        let top_level = json!({
            "model": "gpt-6.3-astra",
            "tools": [{"type": unsupported_tool}],
            "input": [{"role": "user", "content": "hi"}]
        });
        assert!(
            wire::has_unsupported_input(top_level.as_object().unwrap()),
            "expected top-level tool {unsupported_tool} rejected for SIWC"
        );
        let nested_additional = json!({
            "model": "gpt-6.3-astra",
            "input": [
                {"type": "additional_tools", "role": "developer", "tools": [{"type": unsupported_tool}]},
                {"role": "user", "content": "hi"}
            ]
        });
        assert!(
            wire::has_unsupported_input(nested_additional.as_object().unwrap()),
            "expected additional_tools tool {unsupported_tool} rejected for SIWC"
        );
    }
}

#[test]
fn siwc_detects_encrypted_history_for_reasoning_and_compaction_items() {
    let plain = json!({
        "model": "gpt-6.3-astra",
        "input": [
            {"type": "message", "role": "user", "content": "hi"},
            {"type": "reasoning", "summary": [], "encrypted_content": "   "}
        ]
    });
    assert!(!wire::has_encrypted_history(plain.as_object().unwrap()));

    for item in [
        json!({"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "WkhGcipher"}),
        json!({"type": "compaction", "id": "cmp_1", "encrypted_content": "WkhGcompaction"}),
        json!({"type": "compaction_summary", "encrypted_content": "WkhGsummary"}),
        json!({"type": "context_compaction", "encrypted_content": "WkhGctx"}),
    ] {
        let body = json!({"model": "gpt-6.3-astra", "input": [item]});
        assert!(
            wire::has_encrypted_history(body.as_object().unwrap()),
            "expected encrypted history detection for {body}"
        );
    }
}

#[test]
fn siwc_detects_rejected_request_options() {
    for allowed in [
        json!({"model": "gpt-6.3-astra", "input": [{"role": "user", "content": "hi"}]}),
        json!({"model": "gpt-6.3-astra", "conversation": null, "prompt": null, "background": false}),
        json!({"model": "gpt-6.3-astra", "background": null}),
    ] {
        assert!(
            !wire::has_rejected_request_options(allowed.as_object().unwrap()),
            "expected SIWC-compatible options: {allowed}"
        );
        assert!(wire::validate(allowed.as_object().unwrap()).is_ok());
    }

    for rejected in [
        json!({"model": "gpt-6.3-astra", "conversation": "conv_123"}),
        json!({"model": "gpt-6.3-astra", "prompt": {"id": "pmpt_123"}}),
        json!({"model": "gpt-6.3-astra", "background": true}),
    ] {
        assert!(
            wire::has_rejected_request_options(rejected.as_object().unwrap()),
            "expected SIWC-rejected options: {rejected}"
        );
        assert!(wire::validate(rejected.as_object().unwrap()).is_err());
    }
}
