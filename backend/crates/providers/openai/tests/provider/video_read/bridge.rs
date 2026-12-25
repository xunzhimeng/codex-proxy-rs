//! `video_read` 服务端桥接、客户端透传规划、暂存文件存储与上游 Files 网关回归测试

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use gateway_core::account::{
    AccountStateChange, CredentialCasOutcome, CredentialCasUpdate, CredentialRevision,
    LoadedCredential, NewProviderAccount, ProviderAccount, ProviderAccountId, ProviderAccountStore,
    ProviderAccountUpdate, ProviderRefreshQuery, QuotaAccessChange, QuotaObservation,
    QuotaObservationTouch, QuotaWriteOutcome,
};
use gateway_core::error::{StoreError, StoreErrorKind};
use gateway_core::event::GatewayEvent;
use gateway_core::files::{
    FileResourceRequest, FileUploadRequest, FilesBackendPreference, FilesGateway,
    FilesGatewayErrorKind,
};
use gateway_core::lifecycle::{CancellationToken, Deadline};
use gateway_core::policy::ClientApiKeyId;
use gateway_core::routing::{
    ClientRoutingScope, FrozenAccountScope, ProviderKind, RuntimeAccount, RuntimeAccountDirectory,
};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use provider_openai::credential::{
    ApiKeyCredentialData, ApiKeyProtocol, CODEX_AUTHENTICATION_KIND_OAUTH, CodexCredentialCodec,
    CodexCredentialData, CodexCredentialRepository, CodexOAuthCredentialData, ResponsesTransport,
};
use provider_openai::profile::{CodexWireProfile, CodexWireProfileState};
use provider_openai::transport::canonical::{CodexCanonicalDecoder, CodexCanonicalOutcome};
use provider_openai::transport::{CodexBackendClient, build_reqwest_client};
use provider_openai::{
    CodexFilesGateway, CodexVideoRemote, MAX_ACTIVE_VIDEO_BRIDGES, MAX_TURN_AUDIO_BYTES,
    MAX_TURN_FRAME_BYTES, OpenAiFilesRegistry, ResponsesVideoReadPlan, VideoRemoteError,
    inspect_responses_video_read, is_mp4_header, parse_multipart_file_upload,
    synthesize_responses_sse, validate_pcm16_wav_base64, validate_upload_url,
};

fn make_mp4_box(typ: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(typ);
    out.extend_from_slice(body);
    out
}

fn sample_mp4_bytes_with_handler(handler: &[u8; 4]) -> Bytes {
    let mut hdlr_body = vec![0_u8; 16];
    hdlr_body[8..12].copy_from_slice(handler);
    let hdlr = make_mp4_box(b"hdlr", &hdlr_body);
    let mdia = make_mp4_box(b"mdia", &hdlr);
    let trak = make_mp4_box(b"trak", &mdia);
    let moov = make_mp4_box(b"moov", &trak);
    let ftyp = make_mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isom");
    let mdat = make_mp4_box(b"mdat", b"12345678");

    let mut data = Vec::new();
    data.extend_from_slice(&ftyp);
    data.extend_from_slice(&moov);
    data.extend_from_slice(&mdat);
    Bytes::from(data)
}

fn sample_mp4_bytes() -> Bytes {
    sample_mp4_bytes_with_handler(b"vide")
}

fn sample_pcm16_wav_base64() -> String {
    // 16kHz mono 16-bit PCM WAV with 1600 samples (0.1 seconds).
    let sample_rate: u32 = 16_000;
    let channels: u16 = 1;
    let bits_per_sample: u16 = 16;
    let num_samples: usize = 1_600;
    let data_bytes = (num_samples * 2) as u32;
    let byte_rate = sample_rate * u32::from(channels) * u32::from(bits_per_sample / 8);
    let block_align = channels * (bits_per_sample / 8);
    let riff_size = 36 + data_bytes;

    let mut wav = Vec::with_capacity((44 + data_bytes) as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes());
    wav.extend_from_slice(&1_u16.to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&block_align.to_le_bytes());
    wav.extend_from_slice(&bits_per_sample.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..num_samples {
        let sample = ((i % 32) as i16) * 200;
        wav.extend_from_slice(&sample.to_le_bytes());
    }
    STANDARD.encode(wav)
}

fn multipart_video_payload(boundary: &str, filename: &str, data: &[u8]) -> Bytes {
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_data\r\n",
    );
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: video/mp4\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Bytes::from(body)
}

#[derive(Default)]
struct StubAccountStore {
    accounts: Mutex<
        BTreeMap<ProviderAccountId, (ProviderAccount, gateway_core::account::PlaintextCredential)>,
    >,
}

impl StubAccountStore {
    fn insert_oauth(&self, id: &str, access_token: &str) {
        let account_id = ProviderAccountId::new(id).unwrap();
        let account = ProviderAccount::new(
            account_id.clone(),
            ProviderKind::new("openai").unwrap(),
            id.to_owned(),
            None,
            CODEX_AUTHENTICATION_KIND_OAUTH.to_owned(),
            CredentialRevision::new(1).unwrap(),
            None,
        );
        let cred = CodexCredentialCodec::encode_complete(CodexCredentialData::OAuth(
            CodexOAuthCredentialData {
                transport: ResponsesTransport::Http,
                schema_version: gateway_admin::model::credential_file::CREDENTIAL_SCHEMA_VERSION,
                principal: None,
                installation_id: uuid::Uuid::new_v4().to_string(),
                access_token: access_token.to_owned(),
                pat_fedramp: false,
                refresh_token: None,
                id_token: None,
                client_id: None,
                scopes: None,
                cookies: Vec::new(),
            },
        ))
        .unwrap();
        self.accounts
            .lock()
            .unwrap()
            .insert(account_id, (account, cred));
    }

    fn insert_api_key(&self, id: &str, api_key: &str, base_url: &str) {
        let account_id = ProviderAccountId::new(id).unwrap();
        let account = ProviderAccount::new(
            account_id.clone(),
            ProviderKind::new("openai").unwrap(),
            id.to_owned(),
            None,
            "api_key".to_owned(),
            CredentialRevision::new(1).unwrap(),
            None,
        );
        let cred = CodexCredentialCodec::encode_complete(CodexCredentialData::ApiKey(
            ApiKeyCredentialData {
                schema_version: gateway_admin::model::credential_file::CREDENTIAL_SCHEMA_VERSION,
                installation_id: uuid::Uuid::new_v4().to_string(),
                api_key: api_key.to_owned(),
                base_url: base_url.to_owned(),
                protocol: ApiKeyProtocol::Responses,
                transport: ResponsesTransport::Http,
            },
        ))
        .unwrap();
        self.accounts
            .lock()
            .unwrap()
            .insert(account_id, (account, cred));
    }
}

#[async_trait]
impl ProviderAccountStore for StubAccountStore {
    async fn load_account_catalogs(
        &self,
        _: &ProviderKind,
    ) -> Result<Vec<gateway_core::account::StoredAccountCatalog>, StoreError> {
        Ok(Vec::new())
    }

    async fn save_account_catalog(
        &self,
        _: &gateway_core::account::AccountCatalogObservation,
        _: &[u8],
    ) -> Result<bool, StoreError> {
        Ok(false)
    }

    async fn create_account(&self, _: NewProviderAccount) -> Result<(), StoreError> {
        Ok(())
    }

    async fn get_account(
        &self,
        account: &ProviderAccountId,
    ) -> Result<Option<ProviderAccount>, StoreError> {
        Ok(self
            .accounts
            .lock()
            .unwrap()
            .get(account)
            .map(|(acc, _)| acc.clone()))
    }

    async fn list_accounts(&self) -> Result<Vec<ProviderAccount>, StoreError> {
        Ok(self
            .accounts
            .lock()
            .unwrap()
            .values()
            .map(|(acc, _)| acc.clone())
            .collect())
    }

    async fn list_for_provider(
        &self,
        provider: &ProviderKind,
        _include_disabled: bool,
    ) -> Result<Vec<ProviderAccount>, StoreError> {
        Ok(self
            .accounts
            .lock()
            .unwrap()
            .values()
            .filter(|(acc, _)| acc.provider() == provider)
            .map(|(acc, _)| acc.clone())
            .collect())
    }

    async fn list_for_provider_accounts(
        &self,
        provider: &ProviderKind,
        account_ids: &[ProviderAccountId],
    ) -> Result<Vec<ProviderAccount>, StoreError> {
        let guard = self.accounts.lock().unwrap();
        Ok(account_ids
            .iter()
            .filter_map(|id| guard.get(id))
            .filter(|(acc, _)| acc.provider() == provider && acc.enabled())
            .map(|(acc, _)| acc.clone())
            .collect())
    }

    async fn list_refresh_candidates(
        &self,
        _: ProviderRefreshQuery,
    ) -> Result<Vec<LoadedCredential>, StoreError> {
        Ok(Vec::new())
    }

    async fn load_credential(
        &self,
        account: &ProviderAccountId,
        expected_revision: CredentialRevision,
    ) -> Result<LoadedCredential, StoreError> {
        let guard = self.accounts.lock().unwrap();
        let (acc, cred) = guard
            .get(account)
            .ok_or_else(|| StoreError::new(StoreErrorKind::Unavailable))?;
        if acc.revision() != expected_revision {
            return Err(StoreError::new(StoreErrorKind::Conflict));
        }
        Ok(LoadedCredential {
            account: acc.clone(),
            credential: cred.clone(),
        })
    }

    async fn load_current_credential(
        &self,
        account: &ProviderAccountId,
    ) -> Result<LoadedCredential, StoreError> {
        let guard = self.accounts.lock().unwrap();
        let (acc, cred) = guard
            .get(account)
            .ok_or_else(|| StoreError::new(StoreErrorKind::Unavailable))?;
        Ok(LoadedCredential {
            account: acc.clone(),
            credential: cred.clone(),
        })
    }

    async fn compare_and_swap_credential(
        &self,
        _: CredentialCasUpdate,
    ) -> Result<CredentialCasOutcome, StoreError> {
        Ok(CredentialCasOutcome::Conflict)
    }

    async fn get_quotas(
        &self,
        _: &[ProviderAccountId],
    ) -> Result<Vec<QuotaObservation>, StoreError> {
        Ok(Vec::new())
    }

    async fn compare_and_swap_quota(
        &self,
        _: QuotaObservation,
    ) -> Result<QuotaWriteOutcome, StoreError> {
        Ok(QuotaWriteOutcome::Conflict)
    }

    async fn touch_quota_observation(
        &self,
        _: QuotaObservationTouch,
    ) -> Result<QuotaWriteOutcome, StoreError> {
        Ok(QuotaWriteOutcome::Conflict)
    }

    async fn apply_quota_access(
        &self,
        _: QuotaAccessChange,
    ) -> Result<QuotaWriteOutcome, StoreError> {
        Ok(QuotaWriteOutcome::Conflict)
    }

    async fn apply_state_change(&self, _: AccountStateChange) -> Result<(), StoreError> {
        Ok(())
    }

    async fn update_account(&self, _: ProviderAccountUpdate) -> Result<(), StoreError> {
        Ok(())
    }

    async fn set_enabled(&self, _: &ProviderAccountId, _: bool) -> Result<(), StoreError> {
        Ok(())
    }

    async fn delete_account(&self, _: &ProviderAccountId) -> Result<(), StoreError> {
        Ok(())
    }
}

fn scope_for_accounts(ids: &[&str]) -> FrozenAccountScope {
    let provider = ProviderKind::new("openai").unwrap();
    let dir = Arc::new(RuntimeAccountDirectory::new(BTreeMap::from_iter(
        ids.iter().map(|id| {
            (
                ProviderAccountId::new(*id).unwrap(),
                RuntimeAccount::new(provider.clone(), BTreeSet::new()),
            )
        }),
    )));
    FrozenAccountScope::new(dir, ClientRoutingScope::all_accounts())
}

#[test]
fn multipart_parser_and_staged_store_enforce_mp4_and_owner_isolation() {
    let mp4 = sample_mp4_bytes();
    assert!(is_mp4_header(&mp4));
    assert!(!is_mp4_header(b"not an mp4 file"));
    // Audio-only MP4 (handler "soun") must be rejected.
    assert!(!is_mp4_header(&sample_mp4_bytes_with_handler(b"soun")));
    // Missing moov box must be rejected.
    let mut no_moov = make_mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isom");
    no_moov.extend_from_slice(&make_mp4_box(b"mdat", b"12345678"));
    assert!(!is_mp4_header(&no_moov));

    let raw = multipart_video_payload("testboundary", "demo.mp4", &mp4);
    let parsed = parse_multipart_file_upload("multipart/form-data; boundary=testboundary", &raw)
        .expect("parse multipart");
    assert_eq!(parsed.purpose, "user_data");
    assert_eq!(parsed.filename, "demo.mp4");
    assert!(parsed.is_video_upload());
    assert_eq!(parsed.data, mp4);

    let registry = Arc::new(OpenAiFilesRegistry::default());
    let alice = ClientApiKeyId::new("key_alice").unwrap();
    let bob = ClientApiKeyId::new("key_bob").unwrap();

    let meta = registry
        .stage_video(
            &alice,
            "demo.mp4".to_owned(),
            "user_data".to_owned(),
            mp4.clone(),
        )
        .expect("stage mp4");
    assert!(meta.file_id.starts_with("file-cvx-"));
    assert_eq!(meta.bytes, mp4.len());

    let got = registry
        .get_staged_meta(&meta.file_id, &alice)
        .expect("owner metadata");
    assert_eq!(got.file_id, meta.file_id);

    let err = registry
        .get_staged_meta(&meta.file_id, &bob)
        .expect_err("other caller forbidden");
    assert_eq!(err.kind(), FilesGatewayErrorKind::Forbidden);

    // Ref-counted lease keeps staged bytes accounted even after DELETE until lease drops.
    let lease = registry
        .acquire_staged_lease(&meta.file_id, &alice)
        .expect("owner acquire lease");
    assert_eq!(lease.data, mp4);
    assert_eq!(registry.staged_total_bytes(), mp4.len());

    registry
        .delete_staged(&meta.file_id, &alice)
        .expect("owner delete");
    let missing = registry
        .get_staged_meta(&meta.file_id, &alice)
        .expect_err("deleted file missing");
    assert_eq!(missing.kind(), FilesGatewayErrorKind::NotFound);
    // Quota remains accounted while in-flight lease is held.
    assert_eq!(registry.staged_total_bytes(), mp4.len());
    drop(lease);
    assert_eq!(registry.staged_total_bytes(), 0);

    // Concurrency gate enforces MAX_ACTIVE_VIDEO_BRIDGES slots.
    let mut permits = Vec::new();
    for _ in 0..MAX_ACTIVE_VIDEO_BRIDGES {
        permits.push(registry.try_acquire_bridge_slot().expect("bridge slot"));
    }
    let saturated = registry
        .try_acquire_bridge_slot()
        .expect_err("bridge slots saturated");
    assert_eq!(saturated.kind(), FilesGatewayErrorKind::QuotaExceeded);
    drop(permits);
    assert!(registry.try_acquire_bridge_slot().is_ok());

    let bad = registry
        .stage_video(
            &alice,
            "fake.mp4".to_owned(),
            "user_data".to_owned(),
            Bytes::from_static(b"plain text"),
        )
        .expect_err("non-mp4 rejected");
    assert_eq!(bad.kind(), FilesGatewayErrorKind::InvalidRequest);
}

#[test]
fn inspect_responses_video_read_distinguishes_client_native_and_staged_modes() {
    let client_mode: Map<String, Value> = serde_json::from_value(json!({
        "model": "gpt-6.3-astra",
        "stream": true,
        "tools": [{ "type": "video_read", "execution": "client" }],
        "input": [{
            "role": "user",
            "content": [
                { "type": "input_text", "text": "Inspect clip" },
                { "type": "input_video_reference", "execution": "client", "video_id": "clip_1" }
            ]
        }]
    }))
    .unwrap();
    assert_eq!(
        inspect_responses_video_read(&client_mode).unwrap(),
        ResponsesVideoReadPlan::None
    );

    let native_server: Map<String, Value> = serde_json::from_value(json!({
        "model": "gpt-6.3-astra",
        "tools": [{ "type": "video_read", "execution": "server" }],
        "input": [{
            "role": "user",
            "content": [
                { "type": "input_video_reference", "execution": "server", "file_id": "file-upstream123" },
                { "type": "input_text", "text": "Inspect clip" }
            ]
        }]
    }))
    .unwrap();
    assert_eq!(
        inspect_responses_video_read(&native_server).unwrap(),
        ResponsesVideoReadPlan::NativeFiles {
            file_ids: vec!["file-upstream123".to_owned()]
        }
    );

    let staged_id = "file-cvx-0123456789abcdef0123456789abcdef";
    let staged_server: Map<String, Value> = serde_json::from_value(json!({
        "model": "gpt-5.4",
        "stream": true,
        "tool_choice": "auto",
        "tools": [
            { "type": "function", "name": "read_file", "parameters": { "type": "object" } },
            { "type": "video_read", "execution": "server" }
        ],
        "input": [
            { "role": "developer", "content": "Be brief." },
            {
                "role": "user",
                "content": [
                    { "type": "input_video_reference", "execution": "server", "file_id": staged_id },
                    { "type": "input_text", "text": "What happens?" }
                ]
            }
        ]
    }))
    .unwrap();
    assert_eq!(
        inspect_responses_video_read(&staged_server).unwrap(),
        ResponsesVideoReadPlan::StagedCodexBridge {
            file_id: staged_id.to_owned()
        }
    );

    // Staged file without server video_read tool must fail closed.
    let missing_tool: Map<String, Value> = serde_json::from_value(json!({
        "model": "gpt-5.4",
        "tools": [{ "type": "video_read", "execution": "client" }],
        "input": [{
            "role": "user",
            "content": [{ "type": "input_video_reference", "execution": "server", "file_id": staged_id }]
        }]
    }))
    .unwrap();
    assert!(inspect_responses_video_read(&missing_tool).is_err());

    // tool_choice: "none" must fail closed.
    let mut choice_none = staged_server;
    choice_none.insert("tool_choice".to_owned(), Value::String("none".to_owned()));
    assert!(inspect_responses_video_read(&choice_none).is_err());
}

#[test]
fn pcm16_wav_validation_and_sse_synthesis_round_trip() {
    let wav_b64 = sample_pcm16_wav_base64();
    let duration = validate_pcm16_wav_base64(&wav_b64, 10.0).expect("valid wav");
    assert!((duration - 0.1).abs() < 0.01);
    assert!(validate_pcm16_wav_base64(&STANDARD.encode(b"not-a-wav"), 10.0).is_err());

    let final_response = json!({
        "id": "resp_synth_1",
        "object": "response",
        "status": "completed",
        "model": "gpt-5.4",
        "output": [
            {
                "type": "video_read_call",
                "id": "vrc_call_1",
                "call_id": "call_1",
                "status": "completed",
                "execution": "server",
                "start_seconds": 0.0,
                "end_seconds": 2.0,
                "modalities": ["frames", "audio"],
                "frames": { "fps": 1.0 },
                "audio": { "start_seconds": 0.0, "end_seconds": 0.1 }
            },
            {
                "type": "message",
                "id": "msg_1",
                "role": "assistant",
                "status": "completed",
                "content": [{ "type": "output_text", "text": "Observed red ball." }]
            }
        ],
        "usage": { "input_tokens": 120, "output_tokens": 25, "total_tokens": 145 }
    });
    let sse = synthesize_responses_sse(&final_response);
    let mut decoder = CodexCanonicalDecoder::new("gpt-5.4").with_raw_sse_passthrough();
    let events = match decoder.push(&sse) {
        CodexCanonicalOutcome::Events(mut events) => {
            if let CodexCanonicalOutcome::Events(tail) = decoder.finish() {
                events.extend(tail);
            }
            events
        }
        CodexCanonicalOutcome::Failed(_) => panic!("synthesized SSE must decode cleanly"),
    };
    let mut saw_started = false;
    let mut saw_delta = false;
    let mut saw_usage = false;
    let mut saw_cost = false;
    let mut saw_completed = false;
    for event in &events {
        for fact in event.canonical_facts() {
            match fact {
                GatewayEvent::Started(_) => saw_started = true,
                GatewayEvent::TextDelta(delta) if delta.text == "Observed red ball." => {
                    saw_delta = true;
                }
                GatewayEvent::Usage(usage) if usage.total_tokens == Some(145) => saw_usage = true,
                GatewayEvent::CalculatedCost(_) => saw_cost = true,
                GatewayEvent::Completed(_) => saw_completed = true,
                _ => {}
            }
        }
    }
    assert!(saw_started && saw_delta && saw_usage && saw_cost && saw_completed);
}

#[tokio::test]
async fn codex_files_gateway_handles_oauth_staging_and_api_key_native_passthrough() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/files"))
        .and(header("authorization", "Bearer sk-upstream-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-native-42",
            "object": "file",
            "bytes": 36,
            "filename": "clip.mp4",
            "purpose": "user_data",
            "status": "processed"
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/files/file-native-42"))
        .and(header("authorization", "Bearer sk-upstream-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-native-42",
            "object": "file",
            "status": "processed"
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v1/files/file-native-42"))
        .and(header("authorization", "Bearer sk-upstream-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "file-native-42",
            "object": "file",
            "deleted": true
        })))
        .expect(1)
        .mount(&upstream)
        .await;

    let store = Arc::new(StubAccountStore::default());
    store.insert_oauth("acct_oauth", "oauth-tok");
    store.insert_api_key(
        "acct_apikey",
        "sk-upstream-key",
        &format!("{}/v1", upstream.uri()),
    );

    let registry = Arc::new(OpenAiFilesRegistry::default());
    let repo = CodexCredentialRepository::new(Arc::clone(&store) as Arc<dyn ProviderAccountStore>);
    let client = CodexBackendClient::new(
        build_reqwest_client().unwrap(),
        upstream.uri(),
        CodexWireProfileState::new(CodexWireProfile::default()),
    );
    let gateway = CodexFilesGateway::new(Arc::clone(&registry), repo, client);
    let alice = ClientApiKeyId::new("key_alice").unwrap();
    let bob = ClientApiKeyId::new("key_bob").unwrap();

    // 1. OAuth-only scope auto-stages MP4 in memory without hitting upstream.
    let oauth_scope = scope_for_accounts(&["acct_oauth"]);
    let upload_body = multipart_video_payload("b1", "clip.mp4", &sample_mp4_bytes());
    let staged_outcome = gateway
        .upload(FileUploadRequest {
            client_api_key_id: &alice,
            account_scope: &oauth_scope,
            content_type: "multipart/form-data; boundary=b1",
            body: upload_body.clone(),
            backend: FilesBackendPreference::Auto,
            protocol_headers: Vec::new(),
        })
        .await
        .expect("oauth auto staging");
    let staged_json: Value = serde_json::from_slice(&staged_outcome.body).unwrap();
    let staged_id = staged_json["id"].as_str().unwrap().to_owned();
    assert!(staged_id.starts_with("file-cvx-"));

    let staged_get = gateway
        .retrieve(FileResourceRequest {
            file_id: &staged_id,
            client_api_key_id: &alice,
            account_scope: &oauth_scope,
            protocol_headers: Vec::new(),
        })
        .await
        .expect("retrieve staged");
    assert_eq!(staged_get.status, 200);

    let staged_del = gateway
        .delete(FileResourceRequest {
            file_id: &staged_id,
            client_api_key_id: &alice,
            account_scope: &oauth_scope,
            protocol_headers: Vec::new(),
        })
        .await
        .expect("delete staged");
    assert_eq!(staged_del.status, 200);

    // 2. API Key scope forwards natively and binds owner to acct_apikey.
    let api_key_scope = scope_for_accounts(&["acct_apikey"]);
    let native_outcome = gateway
        .upload(FileUploadRequest {
            client_api_key_id: &alice,
            account_scope: &api_key_scope,
            content_type: "multipart/form-data; boundary=b1",
            body: upload_body,
            backend: FilesBackendPreference::Auto,
            protocol_headers: Vec::new(),
        })
        .await
        .expect("native api key upload");
    let native_json: Value = serde_json::from_slice(&native_outcome.body).unwrap();
    assert_eq!(native_json["id"], "file-native-42");

    // Foreign key is blocked from accessing Alice's upstream file.
    let foreign_err = gateway
        .retrieve(FileResourceRequest {
            file_id: "file-native-42",
            client_api_key_id: &bob,
            account_scope: &api_key_scope,
            protocol_headers: Vec::new(),
        })
        .await
        .expect_err("foreign retrieve rejected");
    assert_eq!(foreign_err.kind(), FilesGatewayErrorKind::Forbidden);

    // Unregistered upstream file ID fails closed (no cross-Key fallback to shared API Key account).
    let unknown_err = gateway
        .retrieve(FileResourceRequest {
            file_id: "file-never-registered",
            client_api_key_id: &bob,
            account_scope: &api_key_scope,
            protocol_headers: Vec::new(),
        })
        .await
        .expect_err("unregistered file rejected");
    assert_eq!(unknown_err.kind(), FilesGatewayErrorKind::NotFound);

    let owner_get = gateway
        .retrieve(FileResourceRequest {
            file_id: "file-native-42",
            client_api_key_id: &alice,
            account_scope: &api_key_scope,
            protocol_headers: Vec::new(),
        })
        .await
        .expect("owner retrieve");
    assert_eq!(owner_get.status, 200);

    let owner_del = gateway
        .delete(FileResourceRequest {
            file_id: "file-native-42",
            client_api_key_id: &alice,
            account_scope: &api_key_scope,
            protocol_headers: Vec::new(),
        })
        .await
        .expect("owner delete");
    assert_eq!(owner_del.status, 200);
    upstream.verify().await;
}

#[tokio::test]
async fn native_files_upstream_401_maps_to_upstream_auth_failed() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/files"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {
                "message": "Incorrect API key provided",
                "type": "invalid_request_error",
                "code": "invalid_api_key"
            }
        })))
        .expect(1)
        .mount(&upstream)
        .await;

    let store = Arc::new(StubAccountStore::default());
    store.insert_api_key(
        "acct_apikey_401",
        "sk-expired-upstream",
        &format!("{}/v1", upstream.uri()),
    );
    let gateway = CodexFilesGateway::new(
        Arc::new(OpenAiFilesRegistry::default()),
        CodexCredentialRepository::new(Arc::clone(&store) as Arc<dyn ProviderAccountStore>),
        CodexBackendClient::new(
            build_reqwest_client().unwrap(),
            upstream.uri(),
            CodexWireProfileState::new(CodexWireProfile::default()),
        ),
    );
    let alice = ClientApiKeyId::new("key_alice").unwrap();
    let api_key_scope = scope_for_accounts(&["acct_apikey_401"]);
    let err = gateway
        .upload(FileUploadRequest {
            client_api_key_id: &alice,
            account_scope: &api_key_scope,
            content_type: "multipart/form-data; boundary=b1",
            body: multipart_video_payload("b1", "clip.mp4", &sample_mp4_bytes()),
            backend: FilesBackendPreference::Native,
            protocol_headers: Vec::new(),
        })
        .await
        .expect_err("upstream 401 must fail");
    assert_eq!(err.kind(), FilesGatewayErrorKind::UpstreamAuthFailed);
    assert_eq!(err.status(), 502);
    assert!(err.body().is_none());
    upstream.verify().await;
}

#[tokio::test]
async fn codex_video_remote_upload_and_mcp_view_frames_audio_and_silent_fallback() {
    let server = MockServer::start().await;
    let blob_url = format!("{}/blob/video.mp4?sig=mock", server.uri());

    Mock::given(method("POST"))
        .and(path("/files"))
        .and(header("authorization", "Bearer oauth-secret"))
        .and(header("chatgpt-account-id", "acct_123"))
        .and(header("originator", "Codex Desktop"))
        .and(header("x-openai-internal-codex-residency", "us"))
        .and(header("x-openai-account-routing-override", "shard-a"))
        .and(header("x-openai-fedramp", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "file_id": "file_remote_99",
            "upload_url": blob_url,
            "upload_headers": {
                "x-custom": "ok",
                "authorization": "must-be-stripped"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/blob/video.mp4"))
        .and(header("x-ms-blob-type", "BlockBlob"))
        .and(header("x-custom", "ok"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/files/file_remote_99/uploaded"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "download_url": "https://files.oaiusercontent.com/video.mp4"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let wav_b64 = sample_pcm16_wav_base64();
    let mcp_call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&mcp_call_count);
    Mock::given(method("POST"))
        .and(path("/ps/mcp"))
        .and(header("x-openai-product-sku", "codex"))
        .and(header("originator", "Codex Desktop"))
        .and(header("user-agent", "codex-mcp-client/0.179.0"))
        .respond_with(move |req: &wiremock::Request| {
            // Ensure legacy/mismatched headers are never sent on /ps/mcp.
            assert!(!req.headers.contains_key("product-sku"));
            assert!(!req.headers.contains_key("version"));
            assert!(!req.headers.contains_key("x-codex-installation-id"));
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let id = body.get("id").cloned().unwrap_or(json!(0));
            match body["method"].as_str().unwrap_or_default() {
                "initialize" => {
                    assert!(!req.headers.contains_key("mcp-protocol-version"));
                    assert_eq!(body["id"], 0);
                    assert_eq!(body["params"]["protocolVersion"], "2025-06-18");
                    assert_eq!(body["params"]["clientInfo"]["name"], "codex-mcp-client");
                    assert_eq!(body["params"]["clientInfo"]["title"], "Codex");
                    assert_eq!(body["params"]["clientInfo"]["version"], "0.179.0");
                    assert_eq!(
                        body["params"]["capabilities"],
                        json!({"elicitation": {"form": {}, "url": {}}})
                    );
                    ResponseTemplate::new(200)
                        .insert_header("mcp-session-id", "mcp-sess-1")
                        .set_body_json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "protocolVersion": "2025-06-18" }
                        }))
                }
                "notifications/initialized" => {
                    assert_eq!(
                        req.headers
                            .get("mcp-protocol-version")
                            .and_then(|v| v.to_str().ok()),
                        Some("2025-06-18")
                    );
                    ResponseTemplate::new(202)
                }
                "tools/call" => {
                    let call_index = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let modalities = body["params"]["arguments"]["modalities"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>();
                    if call_index == 0 {
                        // First view returns frames + PCM16 WAV audio.
                        assert_eq!(modalities, vec!["frames", "audio"]);
                        ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": false,
                                "content": [
                                    { "type": "image", "mimeType": "image/jpeg", "data": "AAEC" },
                                    { "type": "audio", "mimeType": "audio/wav", "data": wav_b64 }
                                ]
                            }
                        }))
                    } else if modalities.contains(&"audio") {
                        // Second view simulates silent video where audio fails.
                        ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "isError": true, "content": [] }
                        }))
                    } else {
                        // Fallback retry with frames-only succeeds!
                        ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": false,
                                "content": [
                                    { "type": "image", "mimeType": "image/png", "data": "AwQF" }
                                ]
                            }
                        }))
                    }
                }
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/ps/mcp"))
        .and(header("mcp-session-id", "mcp-sess-1"))
        .and(header("x-openai-product-sku", "codex"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let remote = CodexVideoRemote::new(
        build_reqwest_client().unwrap(),
        server.uri(),
        SecretString::from("Bearer oauth-secret".to_owned()),
        Some("acct_123".to_owned()),
        None,
        "Codex Desktop/0.179.0 (Mac OS 15.7.1; arm64) unknown".to_owned(),
        "Codex Desktop".to_owned(),
        "0.179.0".to_owned(),
        Some("us".to_owned()),
        Some("shard-a".to_owned()),
        true,
    );
    let deadline =
        Deadline::from_timeout(SystemTime::now(), Some(Duration::from_secs(15))).unwrap();
    let cancel = CancellationToken::new();

    let source_ref = remote
        .upload_video(&sample_mp4_bytes(), "gpt-5.4", deadline, &cancel)
        .await
        .expect("upload video");
    assert_eq!(source_ref, "sediment://file_remote_99");

    // Verify /files used safe sanitized filename and omitted version/installation-id headers.
    let files_req = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|req| req.method == wiremock::http::Method::POST && req.url.path() == "/files")
        .expect("/files POST captured");
    assert!(!files_req.headers.contains_key("version"));
    assert!(!files_req.headers.contains_key("x-codex-installation-id"));
    let files_body: Value = serde_json::from_slice(&files_req.body).unwrap();
    assert_eq!(files_body["file_name"], "video.mp4");

    // Verify blob PUT stripped authorization header and set explicit content-length.
    let blob_req = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|req| req.method == wiremock::http::Method::PUT)
        .expect("blob PUT captured");
    assert!(!blob_req.headers.contains_key("authorization"));
    assert!(blob_req.headers.contains_key("content-length"));

    let mut session = remote
        .open_mcp_session(deadline, &cancel)
        .await
        .expect("open mcp session");
    let first = session
        .video_view(
            &source_ref,
            0.0,
            2.0,
            1.0,
            true,
            MAX_TURN_FRAME_BYTES,
            MAX_TURN_AUDIO_BYTES,
            deadline,
            &cancel,
        )
        .await
        .expect("frames+audio view");
    assert_eq!(first.frame_urls, vec!["data:image/jpeg;base64,AAEC"]);
    assert!(
        first
            .audio_url
            .as_deref()
            .is_some_and(|u| u.starts_with("data:audio/wav;base64,"))
    );

    // Second view triggers audio failure -> seamless frames-only fallback!
    let second = session
        .video_view(
            &source_ref,
            2.0,
            4.0,
            1.0,
            true,
            MAX_TURN_FRAME_BYTES,
            MAX_TURN_AUDIO_BYTES,
            deadline,
            &cancel,
        )
        .await
        .expect("frames-only fallback");
    assert_eq!(second.frame_urls, vec!["data:image/png;base64,AwQF"]);
    assert!(second.audio_url.is_none());

    session.close().await;
    server.verify().await;
}

#[tokio::test]
async fn mcp_video_view_does_not_double_hit_on_429_and_validates_upload_url_strictly() {
    assert!(
        validate_upload_url(
            "https://acct.blob.core.windows.net/container/video.mp4?sig=abc",
            "https://chatgpt.com/backend-api"
        )
        .is_ok()
    );
    assert!(
        validate_upload_url(
            "https://acct.blob.core.windows.net:8443/container/video.mp4",
            "https://chatgpt.com/backend-api"
        )
        .is_err()
    );
    assert!(
        validate_upload_url(
            "https://.blob.core.windows.net/container/video.mp4",
            "https://chatgpt.com/backend-api"
        )
        .is_err()
    );

    let server = MockServer::start().await;
    let tool_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tool_calls_clone = Arc::clone(&tool_calls);
    Mock::given(method("POST"))
        .and(path("/ps/mcp"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let id = body.get("id").cloned().unwrap_or(json!(0));
            match body["method"].as_str().unwrap_or_default() {
                "initialize" => ResponseTemplate::new(200)
                    .insert_header("mcp-session-id", "mcp-429-sess")
                    .set_body_json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "protocolVersion": "2025-06-18" }
                    })),
                "notifications/initialized" => ResponseTemplate::new(202),
                "tools/call" => {
                    tool_calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    ResponseTemplate::new(429)
                        .insert_header("retry-after", "30")
                        .set_body_string("rate limited")
                }
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(&server)
        .await;

    let remote = CodexVideoRemote::new(
        build_reqwest_client().unwrap(),
        server.uri(),
        SecretString::from("Bearer oauth-secret".to_owned()),
        Some("acct_123".to_owned()),
        None,
        "codex_cli_rs/0.179.0".to_owned(),
        "codex_cli_rs".to_owned(),
        "0.179.0".to_owned(),
        None,
        None,
        false,
    );
    let deadline =
        Deadline::from_timeout(SystemTime::now(), Some(Duration::from_secs(15))).unwrap();
    let cancel = CancellationToken::new();
    let mut session = remote
        .open_mcp_session(deadline, &cancel)
        .await
        .expect("init");
    let err = session
        .video_view(
            "sediment://file_1",
            0.0,
            4.0,
            1.0,
            true,
            MAX_TURN_FRAME_BYTES,
            MAX_TURN_AUDIO_BYTES,
            deadline,
            &cancel,
        )
        .await
        .expect_err("429 must propagate immediately");
    match err {
        VideoRemoteError::PostUploadStatus(http) => {
            assert_eq!(http.status, reqwest::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(http.retry_after_seconds, Some(30));
        }
        other => panic!("expected PostUploadStatus(429), got {other:?}"),
    }
    assert_eq!(
        tool_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "must not silently retry tools/call on HTTP 429"
    );
}

#[tokio::test]
async fn mcp_handshake_negotiates_version_handles_sse_elicitation_and_rejects_incompatible_protocol()
 {
    // 1. Negotiated protocol 2025-11-25 over SSE + interleaved elicitation/create sharing client id 1.
    let server = MockServer::start().await;
    let cancelled_elicitations = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let cancelled_clone = Arc::clone(&cancelled_elicitations);
    Mock::given(method("POST"))
        .and(path("/ps/mcp"))
        .and(header("user-agent", "codex-mcp-client/0.179.0"))
        .and(header("x-openai-product-sku", "codex"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            match body.get("method").and_then(Value::as_str) {
                Some("initialize") => {
                    assert!(!req.headers.contains_key("mcp-protocol-version"));
                    assert!(!req.headers.contains_key("mcp-session-id"));
                    assert_eq!(body["id"], 0);
                    assert_eq!(body["params"]["protocolVersion"], "2025-06-18");
                    assert_eq!(body["params"]["clientInfo"]["name"], "codex-mcp-client");
                    assert_eq!(body["params"]["clientInfo"]["title"], "Codex");
                    let init_sse = "data: {\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"upstream\",\"version\":\"1\"}}}\n\n";
                    ResponseTemplate::new(200)
                        .insert_header("mcp-session-id", "sess-neg-1")
                        .set_body_raw(init_sse, "text/event-stream")
                }
                Some("notifications/initialized") => {
                    assert_eq!(req.headers["mcp-session-id"], "sess-neg-1");
                    assert_eq!(req.headers["mcp-protocol-version"], "2025-11-25");
                    ResponseTemplate::new(202)
                }
                Some("tools/call") => {
                    assert_eq!(req.headers["mcp-session-id"], "sess-neg-1");
                    assert_eq!(req.headers["mcp-protocol-version"], "2025-11-25");
                    assert_eq!(body["id"], 1);
                    assert_eq!(body["params"]["name"], "video_understanding.video_view");
                    // Server-initiated elicitation intentionally reuses numeric id 1 to verify
                    // mcp::server_message distinguishes requests from replies and cancels it.
                    let sse = concat!(
                        "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
                        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"elicitation/create\",\"params\":{\"mode\":\"url\",\"message\":\"Confirm\",\"url\":\"https://example.test/confirm\",\"elicitationId\":\"confirm\"}}\n\n",
                        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":false,\"content\":[{\"type\":\"image\",\"mimeType\":\"image/jpeg\",\"data\":\"AAEC\"}]}}\n\n"
                    );
                    ResponseTemplate::new(200).set_body_raw(sse, "text/event-stream")
                }
                None if body.get("result") == Some(&json!({"action": "cancel"})) => {
                    assert_eq!(req.headers["mcp-session-id"], "sess-neg-1");
                    assert_eq!(req.headers["mcp-protocol-version"], "2025-11-25");
                    assert_eq!(body["id"], 1);
                    cancelled_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    ResponseTemplate::new(202)
                }
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/ps/mcp"))
        .and(header("mcp-session-id", "sess-neg-1"))
        .and(header("mcp-protocol-version", "2025-11-25"))
        .and(header("user-agent", "codex-mcp-client/0.179.0"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let remote = CodexVideoRemote::new(
        build_reqwest_client().unwrap(),
        server.uri(),
        SecretString::from("Bearer oauth-secret".to_owned()),
        Some("acct_123".to_owned()),
        None,
        "Codex Desktop/0.179.0".to_owned(),
        "Codex Desktop".to_owned(),
        "0.179.0".to_owned(),
        None,
        None,
        false,
    );
    let deadline =
        Deadline::from_timeout(SystemTime::now(), Some(Duration::from_secs(15))).unwrap();
    let cancel = CancellationToken::new();

    let mut session = remote
        .open_mcp_session(deadline, &cancel)
        .await
        .expect("negotiated 2025-11-25 session");
    let view = session
        .video_view(
            "sediment://file_neg",
            0.0,
            2.0,
            1.0,
            false,
            MAX_TURN_FRAME_BYTES,
            0,
            deadline,
            &cancel,
        )
        .await
        .expect("video_view succeeds after canceling elicitation");
    assert_eq!(view.frame_urls, vec!["data:image/jpeg;base64,AAEC"]);
    assert_eq!(
        cancelled_elicitations.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    session.close().await;
    server.verify().await;

    // 2. Incompatible handshake-less protocol version (2026-07-28) must fail closed and DELETE session.
    let incompatible = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/ps/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("mcp-session-id", "sess-unsupported")
                .set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": 0,
                    "result": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": {},
                        "serverInfo": {"name": "upstream", "version": "1"}
                    }
                })),
        )
        .expect(1)
        .mount(&incompatible)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/ps/mcp"))
        .and(header("mcp-session-id", "sess-unsupported"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&incompatible)
        .await;

    let remote_incompatible = CodexVideoRemote::new(
        build_reqwest_client().unwrap(),
        incompatible.uri(),
        SecretString::from("Bearer oauth-secret".to_owned()),
        Some("acct_123".to_owned()),
        None,
        "Codex Desktop/0.179.0".to_owned(),
        "Codex Desktop".to_owned(),
        "0.179.0".to_owned(),
        None,
        None,
        false,
    );
    let err = match remote_incompatible
        .open_mcp_session(deadline, &cancel)
        .await
    {
        Ok(_) => panic!("2026-07-28 must be rejected by rmcp handshake negotiation"),
        Err(err) => err,
    };
    assert!(
        matches!(err, VideoRemoteError::Protocol(_)),
        "expected Protocol error for 2026-07-28, got {err:?}"
    );
    // Only initialize + DELETE cleanup; notifications/initialized must not be sent.
    assert_eq!(incompatible.received_requests().await.unwrap().len(), 2);
    incompatible.verify().await;

    // 3. Unknown protocol version must fail closed rather than falling back to 2025-06-18.
    let unknown = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/ps/mcp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 0,
            "result": { "protocolVersion": "2025-01-01" }
        })))
        .expect(1)
        .mount(&unknown)
        .await;
    let remote_unknown = CodexVideoRemote::new(
        build_reqwest_client().unwrap(),
        unknown.uri(),
        SecretString::from("Bearer oauth-secret".to_owned()),
        None,
        None,
        "Codex Desktop/0.179.0".to_owned(),
        "Codex Desktop".to_owned(),
        "0.179.0".to_owned(),
        None,
        None,
        false,
    );
    let err = match remote_unknown.open_mcp_session(deadline, &cancel).await {
        Ok(_) => panic!("unknown protocolVersion must fail closed"),
        Err(err) => err,
    };
    assert!(matches!(err, VideoRemoteError::Protocol(_)));
    assert_eq!(unknown.received_requests().await.unwrap().len(), 1);
    unknown.verify().await;
}

#[tokio::test]
async fn mcp_session_recovers_after_404_with_fresh_rmcp_handshake() {
    let server = MockServer::start().await;
    let init_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let init_clone = Arc::clone(&init_count);
    Mock::given(method("POST"))
        .and(path("/ps/mcp"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap_or_default() {
                "initialize" => {
                    assert_eq!(body["id"], 0);
                    assert!(!req.headers.contains_key("mcp-session-id"));
                    assert!(!req.headers.contains_key("mcp-protocol-version"));
                    let attempt = init_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (sess, ver) = if attempt == 0 {
                        ("sess-old", "2025-06-18")
                    } else {
                        ("sess-new", "2025-11-25")
                    };
                    ResponseTemplate::new(200)
                        .insert_header("mcp-session-id", sess)
                        .set_body_json(json!({
                            "jsonrpc": "2.0",
                            "id": 0,
                            "result": { "protocolVersion": ver }
                        }))
                }
                "notifications/initialized" => ResponseTemplate::new(202),
                "tools/call" => {
                    if req
                        .headers
                        .get("mcp-session-id")
                        .and_then(|v| v.to_str().ok())
                        == Some("sess-old")
                    {
                        ResponseTemplate::new(404).set_body_string("session expired")
                    } else {
                        assert_eq!(req.headers["mcp-session-id"], "sess-new");
                        assert_eq!(req.headers["mcp-protocol-version"], "2025-11-25");
                        assert_eq!(body["id"], 1);
                        ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "isError": false,
                                "content": [
                                    { "type": "image", "mimeType": "image/jpeg", "data": "AAEC" }
                                ]
                            }
                        }))
                    }
                }
                _ => ResponseTemplate::new(400),
            }
        })
        .mount(&server)
        .await;

    let remote = CodexVideoRemote::new(
        build_reqwest_client().unwrap(),
        server.uri(),
        SecretString::from("Bearer oauth-secret".to_owned()),
        None,
        None,
        "Codex Desktop/0.179.0".to_owned(),
        "Codex Desktop".to_owned(),
        "0.179.0".to_owned(),
        None,
        None,
        false,
    );
    let deadline =
        Deadline::from_timeout(SystemTime::now(), Some(Duration::from_secs(15))).unwrap();
    let cancel = CancellationToken::new();
    let mut session = remote
        .open_mcp_session(deadline, &cancel)
        .await
        .expect("initial session");
    let view = session
        .video_view(
            "sediment://file_recover",
            0.0,
            2.0,
            1.0,
            false,
            MAX_TURN_FRAME_BYTES,
            0,
            deadline,
            &cancel,
        )
        .await
        .expect("recovered after 404");
    assert_eq!(view.frame_urls, vec!["data:image/jpeg;base64,AAEC"]);
    assert_eq!(init_count.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn files_gateway_strips_internal_client_tier_header() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/files"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "id": "file-strip-tier",
                    "object": "file",
                    "bytes": 12,
                    "filename": "clip.mp4",
                    "purpose": "user_data"
                })),
        )
        .expect(1)
        .mount(&upstream)
        .await;

    let store = Arc::new(StubAccountStore::default());
    store.insert_api_key(
        "acct_apikey_strip",
        "sk-upstream-key",
        &format!("{}/v1", upstream.uri()),
    );
    let registry = Arc::new(OpenAiFilesRegistry::default());
    let repo = CodexCredentialRepository::new(Arc::clone(&store) as Arc<dyn ProviderAccountStore>);
    let client = CodexBackendClient::new(
        build_reqwest_client().unwrap(),
        upstream.uri(),
        CodexWireProfileState::new(CodexWireProfile::default()),
    );
    let gateway = CodexFilesGateway::new(registry, repo, client);
    let scope = scope_for_accounts(&["acct_apikey_strip"]);
    let alice = ClientApiKeyId::new("key_alice").unwrap();
    let outcome = gateway
        .upload(FileUploadRequest {
            client_api_key_id: &alice,
            account_scope: &scope,
            content_type: "multipart/form-data; boundary=b1",
            body: multipart_video_payload("b1", "clip.mp4", &sample_mp4_bytes()),
            backend: FilesBackendPreference::Auto,
            protocol_headers: vec![gateway_core::operation::ProviderHttpHeader::new(
                "X-JX-Client-Tier",
                Bytes::from_static(b"auto"),
            )],
        })
        .await
        .expect("files upload succeeds");
    assert_eq!(outcome.status, 200);
    let received = upstream.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    assert!(
        received[0].headers.get("x-jx-client-tier").is_none(),
        "x-jx-client-tier must never leak on Files API outbound requests"
    );
}
