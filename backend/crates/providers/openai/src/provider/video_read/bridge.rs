//! Codex OAuth 服务端 `video_read` 多轮桥接执行流（同时兼容流式 SSE 与非流式 JSON）

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::StreamExt;
use gateway_core::account::ProviderAccount;
use gateway_core::engine::AttemptContext;
use gateway_core::engine::provider::EventStream;
use gateway_core::error::{ClientVisibleUpstreamError, ProviderError, ProviderErrorKind};
use gateway_core::event::{ProviderEvent, ProviderResponseObservation};
use gateway_core::metering::{PricingOverrides, Usage};
use gateway_core::routing::UpstreamModelId;
use gateway_core::upstream::UpstreamSendState;
use gateway_protocol::openai::sse::{SseEventDecoder, encode_sse_event_with_metadata};
use reqwest::StatusCode;
use serde_json::{Map, Value, json};
use tokio::sync::OwnedSemaphorePermit;
use url::Url;
use uuid::Uuid;

use crate::billing::{OpenAiBillingUsage, openai_billing_breakdown_with_override};
use crate::credential::{
    CodexCredentialLease, CodexCredentialQuotaService, CodexCredentialSelector, CodexOAuthSecret,
    CredentialSelectionError,
};
use crate::provider::execution::{build_cookie_header, codex_request_context};
use crate::provider::failure::{
    CodexHandshakeAttemptError, OpenAiFailureContext, UpstreamErrorLogContext, apply_failure,
    log_client_upstream_error, map_client_error, provider_error,
};
use crate::provider::observation::{
    codex_response_observation, openai_response_timings, synchronize_passive_quota_headers,
};
use crate::provider::turn_state::TurnStateOwnershipCache;
use crate::transport::canonical::{CodexCanonicalDecoder, CodexCanonicalOutcome};
use crate::transport::protocol::responses::CodexResponsesRequest;
use crate::transport::{
    CodexAccountSelectionTelemetry, CodexBackendClient, CodexBackendTransport, CodexClientError,
    CodexResponseMetadata, CodexTransportMetrics, CodexUpstreamDiagnostics, CodexUpstreamSendPhase,
};

use super::is_server_video_read_tool;
use super::remote::{
    CodexVideoRemote, MAX_TURN_AUDIO_BYTES, MAX_TURN_FRAME_BYTES, McpVideoSession,
    VideoRemoteError, VideoRemoteHttpFailure,
};
use super::store::StagedVideoLease;

const MAX_INFERENCE_TURNS: usize = 5;
const SYNTHETIC_DEFAULT_TOOL_NAME: &str = "video_read";
const SYNTHETIC_FALLBACK_TOOL_NAME: &str = "__codex_video_read";

pub(crate) struct CodexVideoBridgeParams {
    pub(crate) client: CodexBackendClient,
    pub(crate) installation_id: String,
    pub(crate) response_origin: Url,
    pub(crate) request: CodexResponsesRequest,
    pub(crate) upstream_model: UpstreamModelId,
    pub(crate) staged_lease: StagedVideoLease,
    pub(crate) _bridge_permit: OwnedSemaphorePermit,
    pub(crate) context: AttemptContext,
    pub(crate) selector: Arc<CodexCredentialSelector>,
    pub(crate) quota: Arc<CodexCredentialQuotaService>,
    pub(crate) lease: Arc<CodexCredentialLease>,
    pub(crate) turn_state_owners: TurnStateOwnershipCache,
}

struct TurnOutcome {
    response: Value,
    diagnostics: CodexUpstreamDiagnostics,
    response_metadata: CodexResponseMetadata,
    transport_metrics: CodexTransportMetrics,
    rate_limit_headers: Vec<(String, String)>,
    set_cookie_headers: Vec<String>,
}

/// 执行 Codex OAuth 服务端 `video_read` 多轮桥接并产出标准 Responses `ProviderEvent` 流
pub(crate) fn run_codex_video_read_bridge(params: CodexVideoBridgeParams) -> EventStream {
    Box::pin(async_stream::try_stream! {
        let CodexVideoBridgeParams {
            client,
            installation_id,
            response_origin,
            request,
            upstream_model,
            staged_lease,
            _bridge_permit,
            context,
            selector,
            quota,
            lease,
            turn_state_owners,
        } = params;

        let mut active_account = lease.account().clone();
        let allows_account_state_mutation = lease.allows_account_state_mutation();
        let cyber_policy_scope = lease.cyber_policy_scope().cloned();
        let failure_context = OpenAiFailureContext {
            authentication: lease.authentication(),
            client: &client,
            image_endpoint: false,
            selector: &selector,
            quota: &quota,
            response_origin: &response_origin,
            cyber_policy_scope: cyber_policy_scope.as_ref(),
            admitted_session: lease.auth_guard_session(),
            session_affinity_ttl: context.account_selection_policy().session_affinity_ttl(),
            allows_account_state_mutation,
            upstream_model: Some(&upstream_model),
        };
        let cookie_header = selector
            .merge_outbound_cookie_header(
                &active_account,
                &response_origin,
                build_cookie_header(lease.cookies())?,
            )
            .map_err(|_| provider_error(ProviderErrorKind::Protocol, UpstreamSendState::NotSent))?;
        let authorization = lease
            .authentication()
            .authorization_header()
            .map_err(|_| provider_error(ProviderErrorKind::Unauthorized, UpstreamSendState::NotSent))?;
        let is_fedramp = lease
            .authentication()
            .oauth()
            .is_some_and(CodexOAuthSecret::has_fedramp_routing_claim);
        let profile = client.profile_state().snapshot();
        let remote = CodexVideoRemote::new(
            client.http_client().clone(),
            client.base_url().to_owned(),
            authorization.clone(),
            active_account.upstream_account_id().map(str::to_owned),
            cookie_header.clone(),
            profile.user_agent(),
            profile.originator.clone(),
            profile.codex_version.clone(),
            profile.residency.clone(),
            profile.account_routing_override.clone(),
            is_fedramp,
        );

        let cancellation = context.cancellation().clone();
        let deadline = context.deadline();

        let source_ref = match remote
            .upload_video(
                &staged_lease.data,
                upstream_model.as_str(),
                deadline,
                &cancellation,
            )
            .await
        {
            Ok(source_ref) => source_ref,
            Err(error) => {
                let (observation, mapped_err) = handle_video_remote_failure(
                    &failure_context,
                    &active_account,
                    error,
                    UpstreamSendState::NotSent,
                )
                .await;
                if let Some(observation) = observation {
                    yield ProviderEvent::observation(observation);
                }
                Err(mapped_err)?;
                return;
            }
        };

        let original_body = request.body().clone();
        let synthetic_tool_name = choose_synthetic_tool_name(&original_body);
        let has_other_tools = original_body
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|tools| tools.iter().any(|tool| !is_server_video_read_tool(tool)));

        let mut working_body = build_initial_bridge_body(
            &original_body,
            &staged_lease.meta.file_id,
            synthetic_tool_name,
            has_other_tools,
        );

        let mut mcp_session: Option<McpVideoSession> = None;
        let mut usage_totals: BTreeMap<String, u64> = BTreeMap::new();
        let mut synthetic_reads: Vec<Value> = Vec::new();
        let mut frame_bytes_used = 0_usize;
        let mut audio_bytes_used = 0_usize;
        let mut final_turn: Option<TurnOutcome> = None;
        let mut last_rate_limits: Vec<(String, String)> = Vec::new();
        let mut last_rate_limits_observed_at: Option<std::time::SystemTime> = None;

        let account_selection = CodexAccountSelectionTelemetry::new(
            lease.affinity_hit(),
            lease.escape_reason(),
            lease.account_switch(),
        );
        let trace = context.trace();

        for round in 0..MAX_INFERENCE_TURNS {
            if cancellation.is_cancelled() {
                if let Some(session) = mcp_session.as_ref() {
                    session.close().await;
                }
                if let Some(metering) = build_partial_metering_event(
                    &usage_totals,
                    upstream_model.as_str(),
                    request.service_tier(),
                    context.pricing(),
                ) {
                    yield metering;
                }
                Err(provider_error(ProviderErrorKind::Cancelled, UpstreamSendState::Sent))?;
                return;
            }
            if deadline.is_elapsed() {
                if let Some(session) = mcp_session.as_ref() {
                    session.close().await;
                }
                if let Some(metering) = build_partial_metering_event(
                    &usage_totals,
                    upstream_model.as_str(),
                    request.service_tier(),
                    context.pricing(),
                ) {
                    yield metering;
                }
                Err(provider_error(ProviderErrorKind::Timeout, UpstreamSendState::Sent))?;
                return;
            }

            let mut turn_request = request.clone();
            *turn_request.body_mut() = working_body.clone();
            turn_request.use_websocket = false;
            turn_request.responses_lite = None;
            turn_request.turn_state = None;

            let turn_result = execute_bridge_turn(
                &client,
                &mut turn_request,
                &active_account,
                &installation_id,
                &authorization,
                cookie_header.as_ref(),
                account_selection,
                &trace,
                &context,
                &turn_state_owners,
            )
            .await;

            let turn = match turn_result {
                Ok(turn) => turn,
                Err(error) => {
                    if let Some(session) = mcp_session.as_ref() {
                        session.close().await;
                    }
                    if let Some(metering) = build_partial_metering_event(
                        &usage_totals,
                        upstream_model.as_str(),
                        request.service_tier(),
                        context.pricing(),
                    ) {
                        yield metering;
                    }
                    match error {
                        CodexHandshakeAttemptError::Client(client_error) => {
                            if let CodexClientError::Upstream {
                                client_response: Some(client_response),
                                ..
                            } = &client_error
                            {
                                turn_state_owners.record_headers(
                                    client_response.client_headers(),
                                    active_account.id(),
                                );
                            }
                            log_client_upstream_error(
                                UpstreamErrorLogContext::new(&context, &active_account, None),
                                &client_error,
                            );
                            let mut failure = map_client_error(
                                client_error,
                                UpstreamSendState::Sent,
                                Some(&active_account),
                            );
                            if let Some(observation) = failure.observation.take() {
                                yield ProviderEvent::observation(observation);
                            }
                            apply_failure(&failure_context, &active_account, &failure).await;
                            Err(failure.error)?;
                            return;
                        }
                        CodexHandshakeAttemptError::Cancelled => {
                            Err(provider_error(ProviderErrorKind::Cancelled, UpstreamSendState::Sent))?;
                            return;
                        }
                        CodexHandshakeAttemptError::Timeout => {
                            Err(provider_error(ProviderErrorKind::Timeout, UpstreamSendState::Sent))?;
                            return;
                        }
                    }
                }
            };

            if allows_account_state_mutation {
                if !turn.set_cookie_headers.is_empty() {
                    let origin = turn
                        .diagnostics
                        .response_origin
                        .as_ref()
                        .unwrap_or(&response_origin);
                    selector.capture_infra_cookies(
                        &active_account,
                        origin,
                        &turn.set_cookie_headers,
                    );
                    match selector
                        .capture_response_cookies(
                            &active_account,
                            origin,
                            &turn.set_cookie_headers,
                        )
                        .await
                    {
                        Ok(outcome) => {
                            if let Some(revision) = outcome.credential_revision
                                && let Ok(current) =
                                    selector.current_account(active_account.id()).await
                                && current.revision().get() == revision
                            {
                                active_account = current;
                            }
                        }
                        Err(CredentialSelectionError::RevisionConflict(_)) => {}
                        Err(error) => {
                            tracing::warn!(
                                account_id = %active_account.id(),
                                error = %error,
                                "Failed to capture response cookies during video_read bridge"
                            );
                        }
                    }
                }
                if !turn.rate_limit_headers.is_empty() {
                    synchronize_passive_quota_headers(
                        &quota,
                        &active_account,
                        &turn.rate_limit_headers,
                        turn.diagnostics.headers_observed_at,
                        false,
                        true,
                    )
                    .await;
                }
            }
            if !turn.rate_limit_headers.is_empty() {
                last_rate_limits.clone_from(&turn.rate_limit_headers);
                last_rate_limits_observed_at = turn.diagnostics.headers_observed_at;
            }
            if let Some(usage) = turn.response.get("usage") {
                accumulate_usage_leaves("", usage, &mut usage_totals, 0);
            }

            let turn_status = turn.response.get("status").and_then(Value::as_str);
            let turn_has_error = turn
                .response
                .get("error")
                .is_some_and(|error| !error.is_null());
            if matches!(turn_status, Some("failed" | "cancelled")) || turn_has_error {
                if let Some(session) = mcp_session.as_ref() {
                    session.close().await;
                }
                if let Some(metering) = build_partial_metering_event(
                    &usage_totals,
                    upstream_model.as_str(),
                    request.service_tier(),
                    context.pricing(),
                ) {
                    yield metering;
                }
                Err(video_bridge_protocol_error(
                    "Upstream Codex video_read turn terminated with an error status.",
                ))?;
                return;
            }

            let output_items = turn
                .response
                .get("output")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let has_video_call = output_items.iter().any(|item| {
                item.get("type").and_then(Value::as_str) == Some("function_call")
                    && item.get("name").and_then(Value::as_str) == Some(synthetic_tool_name)
            });

            if !has_video_call {
                // 首轮无其他外部工具时若模型绕过 video_read 直接回答，fail-closed 阻断幻觉
                if round == 0 && !has_other_tools {
                    if let Some(session) = mcp_session.as_ref() {
                        session.close().await;
                    }
                    if let Some(metering) = build_partial_metering_event(
                        &usage_totals,
                        upstream_model.as_str(),
                        request.service_tier(),
                        context.pricing(),
                    ) {
                        yield metering;
                    }
                    Err(video_bridge_protocol_error(
                        "The model did not invoke video_read to inspect the uploaded video.",
                    ))?;
                    return;
                }
                final_turn = Some(turn);
                break;
            }

            if round + 1 >= MAX_INFERENCE_TURNS {
                if let Some(session) = mcp_session.as_ref() {
                    session.close().await;
                }
                if let Some(metering) = build_partial_metering_event(
                    &usage_totals,
                    upstream_model.as_str(),
                    request.service_tier(),
                    context.pricing(),
                ) {
                    yield metering;
                }
                Err(video_bridge_protocol_error(
                    "The model exceeded the maximum number of video_read inspection rounds.",
                ))?;
                return;
            }

            if mcp_session.is_none() {
                match remote.open_mcp_session(deadline, &cancellation).await {
                    Ok(session) => mcp_session = Some(session),
                    Err(error) => {
                        if let Some(metering) = build_partial_metering_event(
                            &usage_totals,
                            upstream_model.as_str(),
                            request.service_tier(),
                            context.pricing(),
                        ) {
                            yield metering;
                        }
                        let (observation, mapped_err) = handle_video_remote_failure(
                            &failure_context,
                            &active_account,
                            error,
                            UpstreamSendState::Sent,
                        )
                        .await;
                        if let Some(observation) = observation {
                            yield ProviderEvent::observation(observation);
                        }
                        Err(mapped_err)?;
                        return;
                    }
                }
            }

            let working_input = working_body
                .entry("input".to_owned())
                .or_insert_with(|| Value::Array(Vec::new()));
            let Some(input_array) = working_input.as_array_mut() else {
                if let Some(session) = mcp_session.as_ref() {
                    session.close().await;
                }
                if let Some(metering) = build_partial_metering_event(
                    &usage_totals,
                    upstream_model.as_str(),
                    request.service_tier(),
                    context.pricing(),
                ) {
                    yield metering;
                }
                Err(video_bridge_protocol_error("Video bridge input must be an array."))?;
                return;
            };

            // 回放当前轮输出（剥离上游 id；reasoning 仅保留含 encrypted_content 的项）
            for item in &output_items {
                if item.get("type").and_then(Value::as_str) == Some("reasoning")
                    && item
                        .get("encrypted_content")
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                {
                    continue;
                }
                let mut replayed = item.clone();
                if let Some(obj) = replayed.as_object_mut() {
                    obj.remove("id");
                }
                input_array.push(replayed);
            }

            let mut follow_up_media_parts: Vec<Value> = Vec::new();
            let remaining_reads = MAX_INFERENCE_TURNS.saturating_sub(2 + round);

            for item in &output_items {
                if item.get("type").and_then(Value::as_str) != Some("function_call") {
                    continue;
                }
                let Some(call_id) = item
                    .get("call_id")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                else {
                    continue;
                };
                if item.get("name").and_then(Value::as_str) != Some(synthetic_tool_name) {
                    input_array.push(json!({
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": "Video inspection is still in progress. Please invoke this tool again after video_read finishes.",
                    }));
                    continue;
                }

                let parsed_args = match parse_video_read_arguments(item) {
                    Ok(args) => args,
                    Err(message) => {
                        input_array.push(json!({
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": message,
                        }));
                        continue;
                    }
                };

                let remaining_frame_budget = MAX_TURN_FRAME_BYTES.saturating_sub(frame_bytes_used);
                let remaining_audio_budget = MAX_TURN_AUDIO_BYTES.saturating_sub(audio_bytes_used);
                if remaining_frame_budget == 0 {
                    if let Some(session) = mcp_session.as_ref() {
                        session.close().await;
                    }
                    if let Some(metering) = build_partial_metering_event(
                        &usage_totals,
                        upstream_model.as_str(),
                        request.service_tier(),
                        context.pricing(),
                    ) {
                        yield metering;
                    }
                    Err(video_bridge_protocol_error(
                        "Extracted video frames exceeded the request memory budget.",
                    ))?;
                    return;
                }

                let session = mcp_session
                    .as_mut()
                    .expect("MCP session initialized above");
                let view_result = session
                    .video_view(
                        &source_ref,
                        parsed_args.start,
                        parsed_args.end,
                        parsed_args.fps,
                        parsed_args.want_audio,
                        remaining_frame_budget,
                        remaining_audio_budget,
                        deadline,
                        &cancellation,
                    )
                    .await;

                match view_result {
                    Ok(view) => {
                        frame_bytes_used = frame_bytes_used.saturating_add(view.frame_bytes);
                        audio_bytes_used = audio_bytes_used.saturating_add(view.audio_bytes);

                        let mut read_item = json!({
                            "type": "video_read_call",
                            "id": format!("vrc_{call_id}"),
                            "call_id": call_id,
                            "status": "completed",
                            "execution": "server",
                            "start_seconds": parsed_args.start,
                            "end_seconds": parsed_args.end,
                            "modalities": if view.audio_url.is_some() {
                                json!(["frames", "audio"])
                            } else {
                                json!(["frames"])
                            },
                            "frames": { "fps": parsed_args.fps },
                        });
                        let mut output_msg = format!(
                            "{} frames follow in order for [{}, {}) seconds at {} fps. {} further reads available.",
                            view.frame_urls.len(),
                            parsed_args.start,
                            parsed_args.end,
                            parsed_args.fps,
                            remaining_reads,
                        );
                        for frame_url in view.frame_urls {
                            follow_up_media_parts.push(json!({
                                "type": "input_image",
                                "image_url": frame_url,
                            }));
                        }
                        if let Some(audio_url) = view.audio_url {
                            let audio_end = parsed_args.start + view.audio_duration_secs;
                            if let Some(obj) = read_item.as_object_mut() {
                                obj.insert(
                                    "audio".to_owned(),
                                    json!({
                                        "start_seconds": parsed_args.start,
                                        "end_seconds": audio_end,
                                    }),
                                );
                            }
                            output_msg.push_str(&format!(
                                " Original audio follows the frames for [{}, {}) seconds.",
                                parsed_args.start, audio_end
                            ));
                            follow_up_media_parts.push(json!({
                                "type": "input_audio",
                                "audio_url": audio_url,
                            }));
                        }
                        synthetic_reads.push(read_item);
                        input_array.push(json!({
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": output_msg,
                        }));
                    }
                    Err(VideoRemoteError::NoFrames) if !synthetic_reads.is_empty() => {
                        synthetic_reads.push(json!({
                            "type": "video_read_call",
                            "id": format!("vrc_{call_id}"),
                            "call_id": call_id,
                            "status": "completed",
                            "execution": "server",
                            "start_seconds": parsed_args.start,
                            "end_seconds": parsed_args.end,
                            "modalities": [],
                            "frames": { "fps": parsed_args.fps },
                        }));
                        input_array.push(json!({
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": format!(
                                "0 frames returned for [{}, {}) seconds at {} fps (end of video reached). {} further reads available.",
                                parsed_args.start, parsed_args.end, parsed_args.fps, remaining_reads
                            ),
                        }));
                    }
                    Err(error) => {
                        if let Some(session) = mcp_session.as_ref() {
                            session.close().await;
                        }
                        if let Some(metering) = build_partial_metering_event(
                            &usage_totals,
                            upstream_model.as_str(),
                            request.service_tier(),
                            context.pricing(),
                        ) {
                            yield metering;
                        }
                        let (observation, mapped_err) = handle_video_remote_failure(
                            &failure_context,
                            &active_account,
                            error,
                            UpstreamSendState::Sent,
                        )
                        .await;
                        if let Some(observation) = observation {
                            yield ProviderEvent::observation(observation);
                        }
                        Err(mapped_err)?;
                        return;
                    }
                }
            }

            if !follow_up_media_parts.is_empty() {
                input_array.push(json!({
                    "type": "message",
                    "role": "user",
                    "content": follow_up_media_parts,
                }));
            }

            if round + 2 >= MAX_INFERENCE_TURNS {
                if has_other_tools {
                    remove_synthetic_tool(&mut working_body, synthetic_tool_name);
                    working_body.insert("tool_choice".to_owned(), Value::String("auto".to_owned()));
                } else {
                    working_body.insert("tool_choice".to_owned(), Value::String("none".to_owned()));
                }
            } else {
                working_body.insert("tool_choice".to_owned(), Value::String("auto".to_owned()));
            }
        }

        if let Some(session) = mcp_session.as_ref() {
            session.close().await;
        }

        let Some(turn) = final_turn else {
            if let Some(metering) = build_partial_metering_event(
                &usage_totals,
                upstream_model.as_str(),
                request.service_tier(),
                context.pricing(),
            ) {
                yield metering;
            }
            Err(video_bridge_protocol_error(
                "The video_read bridge completed without a terminal model response.",
            ))?;
            return;
        };

        let mut final_response = turn.response;
        finalize_bridge_response(
            &mut final_response,
            &original_body,
            synthetic_reads,
            &usage_totals,
        );

        let mut metrics = turn.transport_metrics;
        metrics.first_event_ms = Some(
            i64::try_from(context.timing_started_at().elapsed().as_millis()).unwrap_or(i64::MAX),
        );
        if let Some(observation) = codex_response_observation(
            CodexBackendTransport::HttpSse,
            &turn.diagnostics,
            &turn.response_metadata,
            &metrics,
            None,
            openai_response_timings(&metrics, &turn.response_metadata),
        ) {
            yield ProviderEvent::observation(observation);
        }

        if allows_account_state_mutation {
            if !last_rate_limits.is_empty() {
                synchronize_passive_quota_headers(
                    &quota,
                    &active_account,
                    &last_rate_limits,
                    last_rate_limits_observed_at,
                    false,
                    true,
                )
                .await;
            }
            selector.record_lease_success(&lease, &active_account).await;
            selector
                .observe_cyber_policy_success(cyber_policy_scope.as_ref())
                .await;
        }

        let sse_bytes = synthesize_responses_sse(&final_response);
        let mut decoder = CodexCanonicalDecoder::new(upstream_model.as_str())
            .with_trace(trace)
            .with_pricing(
                context
                    .pricing()
                    .get("openai")
                    .and_then(|models| models.get(upstream_model.as_str()))
                    .cloned(),
            )
            .with_requested_service_tier(request.service_tier())
            .with_request_tool_pricing(upstream_model.as_str(), request.tools())
            .with_raw_sse_passthrough();

        let events = match decoder.push(&sse_bytes) {
            CodexCanonicalOutcome::Events(mut events) => {
                if let CodexCanonicalOutcome::Events(tail) = decoder.finish() {
                    events.extend(tail);
                }
                events
            }
            CodexCanonicalOutcome::Failed(_) => {
                Err(video_bridge_protocol_error(
                    "Failed to encode synthesized video_read response stream.",
                ))?;
                return;
            }
        };

        for event in events {
            yield event;
        }
    })
}

#[expect(clippy::too_many_arguments)]
async fn execute_bridge_turn(
    client: &CodexBackendClient,
    turn_request: &mut CodexResponsesRequest,
    active_account: &ProviderAccount,
    installation_id: &str,
    authorization: &secrecy::SecretString,
    cookie_header: Option<&secrecy::SecretString>,
    account_selection: CodexAccountSelectionTelemetry<'_>,
    trace: &gateway_core::diagnostics::TraceContext,
    context: &AttemptContext,
    turn_state_owners: &TurnStateOwnershipCache,
) -> Result<TurnOutcome, CodexHandshakeAttemptError> {
    let deadline = context.deadline();
    let cancellation = context.cancellation();
    if deadline.is_elapsed() {
        return Err(CodexHandshakeAttemptError::Timeout);
    }
    let req_ctx = codex_request_context(
        context,
        active_account,
        installation_id,
        authorization,
        cookie_header,
        account_selection,
    )
    .with_trace(trace)
    .with_response_control(context.response_control());

    let response = tokio::select! {
        biased;
        _ = cancellation.cancelled() => return Err(CodexHandshakeAttemptError::Cancelled),
        _ = deadline.wait() => return Err(CodexHandshakeAttemptError::Timeout),
        res = client.create_response_stream_http_sse(turn_request, req_ctx) => {
            res.map_err(CodexHandshakeAttemptError::Client)?
        }
    };

    if let Some(turn_state) = response.turn_state.as_deref() {
        turn_state_owners.record(turn_state, active_account.id());
    }
    turn_state_owners.record_headers(
        &response.response_metadata.client_headers,
        active_account.id(),
    );

    let diagnostics = response.diagnostics;
    let response_metadata = response.response_metadata;
    let transport_metrics = response.transport_metrics;
    let rate_limit_headers = response.rate_limit_headers;
    let set_cookie_headers = response.set_cookie_headers;
    let mut body = response.body;

    let mut decoder = SseEventDecoder::default();
    let mut completed_response: Option<Value> = None;
    let mut output_items: BTreeMap<u64, Value> = BTreeMap::new();

    loop {
        let next = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(CodexHandshakeAttemptError::Cancelled),
            _ = deadline.wait() => return Err(CodexHandshakeAttemptError::Timeout),
            chunk = body.next() => chunk,
        };
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(CodexHandshakeAttemptError::Client)?;
        let events = decoder.push(&chunk).map_err(|error| {
            CodexHandshakeAttemptError::Client(crate::transport::CodexClientError::InvalidSse(
                error,
            ))
        })?;
        for event in events {
            consume_turn_sse_event(&event.data, &mut completed_response, &mut output_items)?;
        }
    }
    let tail_events = decoder.finish().map_err(|error| {
        CodexHandshakeAttemptError::Client(crate::transport::CodexClientError::InvalidSse(error))
    })?;
    for event in tail_events {
        consume_turn_sse_event(&event.data, &mut completed_response, &mut output_items)?;
    }

    let mut final_obj = completed_response.ok_or_else(|| {
        CodexHandshakeAttemptError::Client(crate::transport::CodexClientError::Upstream {
            status: StatusCode::BAD_GATEWAY,
            body: "Upstream stream ended before response.completed.".to_owned(),
            client_response: None,
            retry_after_seconds: None,
            diagnostics: Box::new(diagnostics.clone()),
            set_cookie_headers: Vec::new(),
            rate_limit_headers: rate_limit_headers.clone(),
            transport: CodexBackendTransport::HttpSse,
            transport_metrics: Box::new(transport_metrics.clone()),
            send_phase: crate::transport::CodexUpstreamSendPhase::AfterPayload,
        })
    })?;

    if let Some(obj) = final_obj.as_object_mut() {
        let needs_items = obj
            .get("output")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_items && !output_items.is_empty() {
            obj.insert(
                "output".to_owned(),
                Value::Array(output_items.into_values().collect()),
            );
        }
    }

    Ok(TurnOutcome {
        response: final_obj,
        diagnostics,
        response_metadata,
        transport_metrics,
        rate_limit_headers,
        set_cookie_headers,
    })
}

fn consume_turn_sse_event(
    data: &str,
    completed_response: &mut Option<Value>,
    output_items: &mut BTreeMap<u64, Value>,
) -> Result<(), CodexHandshakeAttemptError> {
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(());
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(());
    };
    match value.get("type").and_then(Value::as_str) {
        Some("response.output_item.done") => {
            if let (Some(index), Some(item)) = (
                value.get("output_index").and_then(Value::as_u64),
                value.get("item").filter(|item| item.is_object()),
            ) {
                output_items.insert(index, item.clone());
            }
        }
        Some("response.completed" | "response.incomplete") => {
            if let Some(response) = value.get("response").filter(|res| res.is_object()) {
                *completed_response = Some(response.clone());
            }
        }
        Some("response.failed" | "error") => {
            let message = value
                .pointer("/response/error/message")
                .or_else(|| value.pointer("/error/message"))
                .and_then(Value::as_str)
                .unwrap_or("Upstream Codex video_read turn failed.");
            return Err(CodexHandshakeAttemptError::Client(
                crate::transport::CodexClientError::Upstream {
                    status: StatusCode::BAD_GATEWAY,
                    body: message.to_owned(),
                    client_response: None,
                    retry_after_seconds: None,
                    diagnostics: Box::default(),
                    set_cookie_headers: Vec::new(),
                    rate_limit_headers: Vec::new(),
                    transport: CodexBackendTransport::HttpSse,
                    transport_metrics: Box::default(),
                    send_phase: crate::transport::CodexUpstreamSendPhase::AfterPayload,
                },
            ));
        }
        _ => {}
    }
    Ok(())
}

struct ParsedVideoReadArgs {
    start: f64,
    end: f64,
    fps: f64,
    want_audio: bool,
}

fn parse_video_read_arguments(item: &Value) -> Result<ParsedVideoReadArgs, &'static str> {
    let raw_args = item
        .get("arguments")
        .and_then(Value::as_str)
        .ok_or("Missing arguments for video_read.")?;
    let parsed: Value =
        serde_json::from_str(raw_args).map_err(|_| "Invalid JSON arguments for video_read.")?;
    let start = parsed
        .get("start")
        .and_then(Value::as_f64)
        .ok_or("video_read requires numeric 'start'.")?;
    let end = parsed
        .get("end")
        .and_then(Value::as_f64)
        .ok_or("video_read requires numeric 'end'.")?;
    let fps = parsed.get("fps").and_then(Value::as_f64).unwrap_or(1.0);
    if !start.is_finite()
        || !end.is_finite()
        || !fps.is_finite()
        || start < 0.0
        || end <= start
        || end > 36_000.0
        || !(0.01..=60.0).contains(&fps)
    {
        return Err(
            "video_read arguments out of bounds (start >= 0, end > start, fps in 0.01..=60).",
        );
    }
    let estimated_frames = ((end - start) * fps - 1e-9).ceil();
    if estimated_frames > 12.0 {
        return Err(
            "Requested window and fps exceed the 12-frame per-call limit; lower fps or shorten the window.",
        );
    }
    let want_audio = (end - start) <= 30.0;
    Ok(ParsedVideoReadArgs {
        start,
        end,
        fps,
        want_audio,
    })
}

fn choose_synthetic_tool_name(body: &Map<String, Value>) -> &'static str {
    let has_collision = body
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| {
            tools.iter().any(|tool| {
                tool.get("type").and_then(Value::as_str) == Some("function")
                    && tool.get("name").and_then(Value::as_str) == Some(SYNTHETIC_DEFAULT_TOOL_NAME)
            })
        });
    if has_collision {
        SYNTHETIC_FALLBACK_TOOL_NAME
    } else {
        SYNTHETIC_DEFAULT_TOOL_NAME
    }
}

fn build_initial_bridge_body(
    original: &Map<String, Value>,
    staged_file_id: &str,
    synthetic_tool_name: &str,
    has_other_tools: bool,
) -> Map<String, Value> {
    let mut body = original.clone();
    body.insert("store".to_owned(), Value::Bool(false));
    body.insert("stream".to_owned(), Value::Bool(true));
    if body
        .get("instructions")
        .and_then(Value::as_str)
        .is_none_or(|value| value.trim().is_empty())
    {
        body.insert(
            "instructions".to_owned(),
            Value::String("You are a helpful assistant.".to_owned()),
        );
    }

    if let Some(input) = body.get_mut("input").and_then(Value::as_array_mut) {
        for item in input {
            let Some(content) = item.get_mut("content").and_then(Value::as_array_mut) else {
                continue;
            };
            for part in content {
                let is_staged = part.as_object().is_some_and(|obj| {
                    obj.get("type").and_then(Value::as_str) == Some("input_video_reference")
                        && obj.get("file_id").and_then(Value::as_str) == Some(staged_file_id)
                });
                if is_staged {
                    *part = json!({
                        "type": "input_text",
                        "text": format!(
                            "[Attached video: use {synthetic_tool_name} to inspect it before answering.]"
                        ),
                    });
                }
            }
        }
    }

    let synthetic_tool = json!({
        "type": "function",
        "name": synthetic_tool_name,
        "description": "Inspect the attached video in seconds [start,end), frames and original audio when available. Start at 0. At most 12 frames per call, 4 calls total. Use at most 30 seconds per call when audio is needed. Choose fps for the window. Shorter results may indicate the end.",
        "strict": true,
        "parameters": {
            "type": "object",
            "properties": {
                "start": { "type": "number" },
                "end": { "type": "number" },
                "fps": { "type": "number" }
            },
            "required": ["start", "end", "fps"],
            "additionalProperties": false
        }
    });

    let mut rewritten_tools = Vec::new();
    let mut inserted = false;
    if let Some(tools) = original.get("tools").and_then(Value::as_array) {
        for tool in tools {
            if is_server_video_read_tool(tool) {
                if !inserted {
                    rewritten_tools.push(synthetic_tool.clone());
                    inserted = true;
                }
            } else {
                rewritten_tools.push(tool.clone());
            }
        }
    }
    if !inserted {
        rewritten_tools.push(synthetic_tool);
    }
    body.insert("tools".to_owned(), Value::Array(rewritten_tools));
    body.insert("parallel_tool_calls".to_owned(), Value::Bool(false));

    let force_first_tool = !has_other_tools
        || original
            .get("tool_choice")
            .and_then(Value::as_object)
            .is_some_and(|obj| obj.get("type").and_then(Value::as_str) == Some("video_read"));
    if force_first_tool {
        body.insert(
            "tool_choice".to_owned(),
            json!({ "type": "function", "name": synthetic_tool_name }),
        );
    } else {
        body.insert("tool_choice".to_owned(), Value::String("auto".to_owned()));
    }

    ensure_reasoning_include(&mut body);
    body
}

fn remove_synthetic_tool(body: &mut Map<String, Value>, synthetic_tool_name: &str) {
    if let Some(tools) = body.get_mut("tools").and_then(Value::as_array_mut) {
        tools.retain(|tool| {
            !(tool.get("type").and_then(Value::as_str) == Some("function")
                && tool.get("name").and_then(Value::as_str) == Some(synthetic_tool_name))
        });
    }
}

fn ensure_reasoning_include(body: &mut Map<String, Value>) {
    const ENCRYPTED: &str = "reasoning.encrypted_content";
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

fn accumulate_usage_leaves(
    prefix: &str,
    value: &Value,
    totals: &mut BTreeMap<String, u64>,
    depth: usize,
) {
    if depth >= 8 {
        return;
    }
    let Some(obj) = value.as_object() else {
        return;
    };
    for (key, child) in obj {
        if key.is_empty() || key.contains('.') {
            continue;
        }
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if let Some(num) = child.as_u64() {
            let entry = totals.entry(path).or_insert(0);
            *entry = entry.saturating_add(num);
        } else if child.is_object() {
            accumulate_usage_leaves(&path, child, totals, depth + 1);
        }
    }
}

fn finalize_bridge_response(
    final_response: &mut Value,
    original_body: &Map<String, Value>,
    synthetic_reads: Vec<Value>,
    usage_totals: &BTreeMap<String, u64>,
) {
    let Some(obj) = final_response.as_object_mut() else {
        return;
    };
    if let Some(tools) = original_body.get("tools") {
        obj.insert("tools".to_owned(), tools.clone());
    }
    let parallel = original_body
        .get("parallel_tool_calls")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    obj.insert("parallel_tool_calls".to_owned(), Value::Bool(parallel));
    match original_body.get("tool_choice") {
        Some(choice) if !choice.is_null() => {
            obj.insert("tool_choice".to_owned(), choice.clone());
        }
        _ => {
            obj.insert("tool_choice".to_owned(), Value::String("auto".to_owned()));
        }
    }
    if !usage_totals.is_empty() {
        let mut usage = obj
            .get("usage")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (path, total) in usage_totals {
            set_nested_u64(&mut usage, path, *total);
        }
        obj.insert("usage".to_owned(), Value::Object(usage));
    }
    let existing_output = obj
        .get("output")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut merged_output = Vec::with_capacity(synthetic_reads.len() + existing_output.len());
    merged_output.extend(synthetic_reads);
    merged_output.extend(existing_output);
    obj.insert("output".to_owned(), Value::Array(merged_output));
}

fn set_nested_u64(target: &mut Map<String, Value>, path: &str, value: u64) {
    let mut segments = path.split('.');
    let Some(first) = segments.next() else {
        return;
    };
    let rest: Vec<&str> = segments.collect();
    if rest.is_empty() {
        target.insert(first.to_owned(), Value::from(value));
        return;
    }
    let entry = target
        .entry(first.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Some(child) = entry.as_object_mut() {
        set_nested_u64(child, &rest.join("."), value);
    }
}

/// 将最终完整 Response 对象合成为标准 OpenAI Responses SSE 帧序列
pub fn synthesize_responses_sse(final_response: &Value) -> Vec<u8> {
    let mut out = String::new();
    let mut seq = 0_u64;

    let mut skeleton = final_response.clone();
    if let Some(obj) = skeleton.as_object_mut() {
        obj.insert("status".to_owned(), Value::String("in_progress".to_owned()));
        obj.insert("output".to_owned(), Value::Array(Vec::new()));
        obj.insert("usage".to_owned(), Value::Null);
    }

    push_sse(
        &mut out,
        "response.created",
        &json!({
            "type": "response.created",
            "sequence_number": next_seq(&mut seq),
            "response": skeleton,
        }),
    );
    push_sse(
        &mut out,
        "response.in_progress",
        &json!({
            "type": "response.in_progress",
            "sequence_number": next_seq(&mut seq),
            "response": skeleton,
        }),
    );

    if let Some(items) = final_response.get("output").and_then(Value::as_array) {
        for (output_index, item) in items.iter().enumerate() {
            let item_type = item.get("type").and_then(Value::as_str);
            let mut added_item = item.clone();
            if let Some(obj) = added_item.as_object_mut() {
                match item_type {
                    Some("message") => {
                        obj.insert("status".to_owned(), Value::String("in_progress".to_owned()));
                        obj.insert("content".to_owned(), Value::Array(Vec::new()));
                    }
                    Some("function_call") => {
                        obj.insert("status".to_owned(), Value::String("in_progress".to_owned()));
                        obj.insert("arguments".to_owned(), Value::String(String::new()));
                    }
                    _ => {}
                }
            }
            push_sse(
                &mut out,
                "response.output_item.added",
                &json!({
                    "type": "response.output_item.added",
                    "sequence_number": next_seq(&mut seq),
                    "output_index": output_index,
                    "item": added_item,
                }),
            );

            match item_type {
                Some("message") => {
                    if let Some(parts) = item.get("content").and_then(Value::as_array) {
                        let item_id = item
                            .get("id")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("msg_{}", Uuid::new_v4().simple()));
                        for (content_index, part) in parts.iter().enumerate() {
                            match part.get("type").and_then(Value::as_str) {
                                Some("output_text") => {
                                    let text = part
                                        .get("text")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    push_sse(
                                        &mut out,
                                        "response.content_part.added",
                                        &json!({
                                            "type": "response.content_part.added",
                                            "sequence_number": next_seq(&mut seq),
                                            "item_id": item_id,
                                            "output_index": output_index,
                                            "content_index": content_index,
                                            "part": {
                                                "type": "output_text",
                                                "text": "",
                                                "annotations": [],
                                            },
                                        }),
                                    );
                                    if !text.is_empty() {
                                        push_sse(
                                            &mut out,
                                            "response.output_text.delta",
                                            &json!({
                                                "type": "response.output_text.delta",
                                                "sequence_number": next_seq(&mut seq),
                                                "item_id": item_id,
                                                "output_index": output_index,
                                                "content_index": content_index,
                                                "delta": text,
                                            }),
                                        );
                                    }
                                    push_sse(
                                        &mut out,
                                        "response.output_text.done",
                                        &json!({
                                            "type": "response.output_text.done",
                                            "sequence_number": next_seq(&mut seq),
                                            "item_id": item_id,
                                            "output_index": output_index,
                                            "content_index": content_index,
                                            "text": text,
                                        }),
                                    );
                                    push_sse(
                                        &mut out,
                                        "response.content_part.done",
                                        &json!({
                                            "type": "response.content_part.done",
                                            "sequence_number": next_seq(&mut seq),
                                            "item_id": item_id,
                                            "output_index": output_index,
                                            "content_index": content_index,
                                            "part": part,
                                        }),
                                    );
                                }
                                Some("refusal") => {
                                    let refusal = part
                                        .get("refusal")
                                        .and_then(Value::as_str)
                                        .unwrap_or_default();
                                    push_sse(
                                        &mut out,
                                        "response.content_part.added",
                                        &json!({
                                            "type": "response.content_part.added",
                                            "sequence_number": next_seq(&mut seq),
                                            "item_id": item_id,
                                            "output_index": output_index,
                                            "content_index": content_index,
                                            "part": {
                                                "type": "refusal",
                                                "refusal": "",
                                            },
                                        }),
                                    );
                                    if !refusal.is_empty() {
                                        push_sse(
                                            &mut out,
                                            "response.refusal.delta",
                                            &json!({
                                                "type": "response.refusal.delta",
                                                "sequence_number": next_seq(&mut seq),
                                                "item_id": item_id,
                                                "output_index": output_index,
                                                "content_index": content_index,
                                                "delta": refusal,
                                            }),
                                        );
                                    }
                                    push_sse(
                                        &mut out,
                                        "response.refusal.done",
                                        &json!({
                                            "type": "response.refusal.done",
                                            "sequence_number": next_seq(&mut seq),
                                            "item_id": item_id,
                                            "output_index": output_index,
                                            "content_index": content_index,
                                            "refusal": refusal,
                                        }),
                                    );
                                    push_sse(
                                        &mut out,
                                        "response.content_part.done",
                                        &json!({
                                            "type": "response.content_part.done",
                                            "sequence_number": next_seq(&mut seq),
                                            "item_id": item_id,
                                            "output_index": output_index,
                                            "content_index": content_index,
                                            "part": part,
                                        }),
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Some("function_call") => {
                    let item_id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("fc_{}", Uuid::new_v4().simple()));
                    let arguments = item
                        .get("arguments")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if !arguments.is_empty() {
                        push_sse(
                            &mut out,
                            "response.function_call_arguments.delta",
                            &json!({
                                "type": "response.function_call_arguments.delta",
                                "sequence_number": next_seq(&mut seq),
                                "item_id": item_id,
                                "output_index": output_index,
                                "delta": arguments,
                            }),
                        );
                    }
                    push_sse(
                        &mut out,
                        "response.function_call_arguments.done",
                        &json!({
                            "type": "response.function_call_arguments.done",
                            "sequence_number": next_seq(&mut seq),
                            "item_id": item_id,
                            "output_index": output_index,
                            "arguments": arguments,
                        }),
                    );
                }
                Some("reasoning") => {
                    if let Some(summaries) = item.get("summary").and_then(Value::as_array) {
                        let item_id = item
                            .get("id")
                            .and_then(Value::as_str)
                            .filter(|value| !value.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("rs_{}", Uuid::new_v4().simple()));
                        for (summary_index, part) in summaries.iter().enumerate() {
                            if part.get("type").and_then(Value::as_str) != Some("summary_text") {
                                continue;
                            }
                            let text = part.get("text").and_then(Value::as_str).unwrap_or_default();
                            push_sse(
                                &mut out,
                                "response.reasoning_summary_part.added",
                                &json!({
                                    "type": "response.reasoning_summary_part.added",
                                    "sequence_number": next_seq(&mut seq),
                                    "item_id": item_id,
                                    "output_index": output_index,
                                    "summary_index": summary_index,
                                    "part": { "type": "summary_text", "text": "" },
                                }),
                            );
                            if !text.is_empty() {
                                push_sse(
                                    &mut out,
                                    "response.reasoning_summary_text.delta",
                                    &json!({
                                        "type": "response.reasoning_summary_text.delta",
                                        "sequence_number": next_seq(&mut seq),
                                        "item_id": item_id,
                                        "output_index": output_index,
                                        "summary_index": summary_index,
                                        "delta": text,
                                    }),
                                );
                            }
                            push_sse(
                                &mut out,
                                "response.reasoning_summary_text.done",
                                &json!({
                                    "type": "response.reasoning_summary_text.done",
                                    "sequence_number": next_seq(&mut seq),
                                    "item_id": item_id,
                                    "output_index": output_index,
                                    "summary_index": summary_index,
                                    "text": text,
                                }),
                            );
                            push_sse(
                                &mut out,
                                "response.reasoning_summary_part.done",
                                &json!({
                                    "type": "response.reasoning_summary_part.done",
                                    "sequence_number": next_seq(&mut seq),
                                    "item_id": item_id,
                                    "output_index": output_index,
                                    "summary_index": summary_index,
                                    "part": part,
                                }),
                            );
                        }
                    }
                }
                _ => {}
            }

            push_sse(
                &mut out,
                "response.output_item.done",
                &json!({
                    "type": "response.output_item.done",
                    "sequence_number": next_seq(&mut seq),
                    "output_index": output_index,
                    "item": item,
                }),
            );
        }
    }

    let terminal_event =
        if final_response.get("status").and_then(Value::as_str) == Some("incomplete") {
            "response.incomplete"
        } else {
            "response.completed"
        };
    push_sse(
        &mut out,
        terminal_event,
        &json!({
            "type": terminal_event,
            "sequence_number": next_seq(&mut seq),
            "response": final_response,
        }),
    );

    out.into_bytes()
}

fn next_seq(seq: &mut u64) -> u64 {
    let current = *seq;
    *seq = seq.saturating_add(1);
    current
}

fn push_sse(out: &mut String, event: &str, payload: &Value) {
    out.push_str(&encode_sse_event_with_metadata(
        event,
        &payload.to_string(),
        None,
        None,
    ));
}

fn video_bridge_protocol_error(message: &'static str) -> ProviderError {
    provider_error(ProviderErrorKind::Protocol, UpstreamSendState::Sent)
        .with_client_visible_upstream_error(ClientVisibleUpstreamError::new(
            message,
            Some("video_read_bridge_failed".to_owned()),
            Some("server_error".to_owned()),
        ))
        .with_retry_prohibited()
}

fn build_partial_metering_event(
    usage_totals: &BTreeMap<String, u64>,
    upstream_model: &str,
    service_tier: Option<&str>,
    pricing: &PricingOverrides,
) -> Option<ProviderEvent> {
    if usage_totals.is_empty() {
        return None;
    }
    let mut usage = Usage::new();
    usage.input_tokens = usage_totals.get("input_tokens").copied();
    usage.output_tokens = usage_totals.get("output_tokens").copied();
    usage.cached_input_tokens = usage_totals
        .get("input_tokens_details.cached_tokens")
        .copied();
    usage.reasoning_output_tokens = usage_totals
        .get("output_tokens_details.reasoning_tokens")
        .copied();
    usage.total_tokens = usage_totals.get("total_tokens").copied().or_else(|| {
        match (usage.input_tokens, usage.output_tokens) {
            (Some(input), Some(output)) => input.checked_add(output),
            _ => None,
        }
    });
    if usage == Usage::default() {
        return None;
    }
    let model_override = pricing
        .get("openai")
        .and_then(|models| models.get(upstream_model));
    let cost = match (usage.input_tokens, usage.output_tokens) {
        (Some(input), Some(output)) => openai_billing_breakdown_with_override(
            upstream_model,
            OpenAiBillingUsage::new(input, output, usage.cached_input_tokens.unwrap_or(0), 0),
            service_tier,
            model_override,
        )
        .map(|breakdown| breakdown.calculated_cost()),
        _ => None,
    };
    Some(ProviderEvent::metering(usage, cost))
}

async fn handle_video_remote_failure(
    failure_context: &OpenAiFailureContext<'_>,
    active_account: &ProviderAccount,
    error: VideoRemoteError,
    send_state: UpstreamSendState,
) -> (Option<ProviderResponseObservation>, ProviderError) {
    match error {
        VideoRemoteError::PreUploadStatus(http) => {
            apply_remote_http_failure(
                failure_context,
                active_account,
                *http,
                UpstreamSendState::NotSent,
                false,
            )
            .await
        }
        VideoRemoteError::PostUploadStatus(http) => {
            apply_remote_http_failure(
                failure_context,
                active_account,
                *http,
                UpstreamSendState::Sent,
                true,
            )
            .await
        }
        other => (None, map_video_remote_error(other, send_state)),
    }
}

async fn apply_remote_http_failure(
    failure_context: &OpenAiFailureContext<'_>,
    active_account: &ProviderAccount,
    http: VideoRemoteHttpFailure,
    send_state: UpstreamSendState,
    prohibit_retry: bool,
) -> (Option<ProviderResponseObservation>, ProviderError) {
    tracing::warn!(
        account_id = %active_account.id(),
        status = http.status.as_u16(),
        detail_len = http.body.len(),
        prohibit_retry,
        "Codex video backend HTTP request failed"
    );
    let client_error = CodexClientError::Upstream {
        status: http.status,
        body: http.body,
        client_response: None,
        retry_after_seconds: http.retry_after_seconds,
        diagnostics: Box::new(http.diagnostics),
        set_cookie_headers: http.set_cookie_headers,
        rate_limit_headers: http.rate_limit_headers,
        transport: CodexBackendTransport::HttpJson,
        transport_metrics: Box::default(),
        send_phase: if prohibit_retry {
            CodexUpstreamSendPhase::AfterPayload
        } else {
            CodexUpstreamSendPhase::BeforePayload
        },
    };
    let mut failure = map_client_error(client_error, send_state, Some(active_account));
    apply_failure(failure_context, active_account, &failure).await;
    let observation = failure.observation.take();
    let error = if prohibit_retry {
        failure.error.with_retry_prohibited()
    } else {
        failure.error
    };
    (observation, error)
}

fn map_video_remote_error(error: VideoRemoteError, send_state: UpstreamSendState) -> ProviderError {
    match error {
        VideoRemoteError::Cancelled => provider_error(ProviderErrorKind::Cancelled, send_state),
        VideoRemoteError::Timeout => provider_error(ProviderErrorKind::Timeout, send_state),
        VideoRemoteError::PreUploadStatus(http) => {
            let kind = match http.status {
                StatusCode::UNAUTHORIZED => ProviderErrorKind::Unauthorized,
                StatusCode::FORBIDDEN => ProviderErrorKind::PermissionDenied,
                StatusCode::TOO_MANY_REQUESTS => ProviderErrorKind::RateLimited,
                _ => ProviderErrorKind::Unavailable,
            };
            provider_error(kind, UpstreamSendState::NotSent)
        }
        VideoRemoteError::PostUploadStatus(http) => {
            let kind = match http.status {
                StatusCode::UNAUTHORIZED => ProviderErrorKind::Unauthorized,
                StatusCode::FORBIDDEN => ProviderErrorKind::PermissionDenied,
                StatusCode::TOO_MANY_REQUESTS => ProviderErrorKind::RateLimited,
                _ => ProviderErrorKind::Unavailable,
            };
            provider_error(kind, UpstreamSendState::Sent).with_retry_prohibited()
        }
        VideoRemoteError::BlobStatus { status, body } => {
            tracing::warn!(
                status = status.as_u16(),
                detail_len = body.len(),
                "Azure Blob video upload failed"
            );
            provider_error(ProviderErrorKind::Unavailable, UpstreamSendState::Sent)
                .with_retry_prohibited()
        }
        VideoRemoteError::ToolError(detail) => {
            tracing::warn!(detail = %detail, "Codex MCP video_view tool returned an error");
            video_bridge_protocol_error(
                "Upstream Codex video understanding could not read the video.",
            )
        }
        VideoRemoteError::NoFrames => {
            video_bridge_protocol_error("No video frames could be extracted from the uploaded MP4.")
        }
        VideoRemoteError::BudgetExceeded(message) => {
            provider_error(ProviderErrorKind::InvalidRequest, send_state)
                .with_client_visible_upstream_error(ClientVisibleUpstreamError::new(
                    message,
                    Some("video_frame_budget_exceeded".to_owned()),
                    Some("invalid_request_error".to_owned()),
                ))
                .with_retry_prohibited()
        }
        VideoRemoteError::Protocol(detail) => {
            tracing::warn!(detail = %detail, "Codex video understanding protocol failure");
            video_bridge_protocol_error(
                "Upstream Codex video understanding returned an invalid response.",
            )
        }
        VideoRemoteError::Transport(detail) => {
            tracing::warn!(detail = %detail, "Codex video understanding transport failure");
            provider_error(ProviderErrorKind::Transport, send_state)
        }
    }
}
