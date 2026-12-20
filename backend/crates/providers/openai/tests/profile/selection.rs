//! 验证客户端画像预设、版本模式与请求冻结行为

use gateway_core::account::OpaqueProviderData;
use provider_openai::profile::selection::{
    CliEntry, ClientKind, ClientPlatform, ClientProfileSelection, VersionMode,
};
use provider_openai::profile::{
    CodexBundledReleaseProfile, CodexWireProfile, CodexWireProfileState,
};
use serde_json::json;

#[test]
fn six_presets_resolve_available_client_identities() {
    let state = CodexWireProfileState::new(CodexWireProfile::default());
    assert_eq!(
        ClientProfileSelection::default().resolve(&state).unwrap(),
        state.snapshot(),
        "default requests and the default preset must use the same identity"
    );
    let options = state.selection_options().unwrap();
    let presets = options.expose_to_provider()["presets"].as_array().unwrap();
    assert_eq!(presets.len(), 6);
    assert!(
        presets
            .iter()
            .all(|preset| preset["automaticAvailable"] == true)
    );
    for preset in presets
        .iter()
        .filter(|preset| preset["configuration"]["client"] == "cli")
    {
        let selection: ClientProfileSelection =
            serde_json::from_value(preset["configuration"].clone()).unwrap();
        let profile = selection.resolve(&state).unwrap();
        if selection.platform == ClientPlatform::Macos {
            let version = &profile.codex_version;
            assert_eq!(
                profile.user_agent(),
                format!(
                    "codex-tui/{version} (Mac OS 27.2.1; arm64) Apple_Terminal/488.9 (codex-tui; {version})"
                )
            );
            assert_eq!(profile.originator, "codex-tui");
        } else {
            assert_eq!(profile.originator, "codex_cli_rs");
            assert!(profile.user_agent().ends_with("unknown"));
        }
        assert_eq!(profile.os_type, selection.platform.os_type());
        assert!(profile.desktop_version.is_empty());
        assert!(!profile.user_agent().contains("Desktop"));
        assert!(profile.verified_at > chrono::DateTime::UNIX_EPOCH);
    }
    for platform in [ClientPlatform::Linux, ClientPlatform::Windows] {
        for arch in ["arm64", "x86_64"] {
            let selection = ClientProfileSelection {
                platform,
                arch: Some(arch.into()),
                ..Default::default()
            };
            let profile = selection.resolve(&state).unwrap();
            assert_eq!(profile.os_type, platform.os_type());
            assert_eq!(profile.arch, arch);
            assert!(profile.desktop_version.starts_with("26."));
            assert!(profile.verified_at > chrono::DateTime::UNIX_EPOCH);
        }
    }
    let unsupported = ClientProfileSelection {
        arch: Some("x86_64".into()),
        ..Default::default()
    };
    assert!(
        unsupported.resolve(&state).is_err(),
        "macOS x86_64 cannot borrow the arm64 artifact"
    );
}

#[test]
fn fixed_and_frozen_profiles_survive_published_release_changes() {
    let state = CodexWireProfileState::new(super::wire_profile());
    let automatic = ClientProfileSelection::default();
    let frozen = automatic.resolve(&state).unwrap();
    let fixed = ClientProfileSelection {
        version_mode: VersionMode::Fixed,
        codex_version: Some("0.120.0".into()),
        desktop_version: Some("26.100.1".into()),
        desktop_build: Some("100".into()),
        platform: ClientPlatform::Windows,
        originator: Some("My Desktop".into()),
        ..Default::default()
    };
    let custom = fixed.resolve(&state).unwrap();
    state.update_bundled_release(&CodexBundledReleaseProfile {
        codex_version: "0.200.0".into(),
        desktop_version: "27.100.1".into(),
        desktop_build: "9000".into(),
        verified_at: chrono::Utc::now(),
    });
    assert_eq!(frozen.codex_version, "0.147.0-alpha.6.6");
    assert_eq!(automatic.resolve(&state).unwrap().codex_version, "0.200.0");
    assert_eq!(fixed.resolve(&state).unwrap(), custom);
    assert_eq!(custom.os_type, "Windows");
    let preview = state.preview_selection(&fixed.document().unwrap()).unwrap();
    assert_eq!(preview.expose_to_provider()["versionSource"], "custom");
    assert!(preview.expose_to_provider()["verifiedAt"].is_null());
}

#[test]
fn invalid_headers_and_mixed_version_modes_are_rejected() {
    let baseline = json!({"client":"cli", "platform":"linux", "versionMode":"latest"});
    for patch in [
        json!({"originator":"client\r\nx-injected: yes"}),
        json!({"terminal":"term; forged"}),
        json!({"osType":"Linux; forged"}),
        json!({"cliEntry":"unknown"}),
        json!({"client":"desktop", "cliEntry":"tui"}),
        json!({"arch":""}),
        json!({"codexVersion":"0.155.0"}),
        json!({"desktopVersion":"26.1.0"}),
        json!({"versionMode":"fixed"}),
        json!({"versionMode":"fixed", "codexVersion":"latest"}),
        json!({"client":"desktop", "versionMode":"fixed", "codexVersion":"0.153.4", "desktopVersion":"1.preview", "desktopBuild":"8109"}),
        json!({"client":"desktop", "versionMode":"fixed", "codexVersion":"0.153.4", "desktopVersion":"26.901.51231", "desktopBuild":"build"}),
        json!({"versionLag":0}),
        json!({"versionLag":11}),
        json!({"versionLag":-1}),
        json!({"versionLag":1.5}),
        json!({"versionMode":"fixed", "codexVersion":"0.120.0", "versionLag":1}),
        json!({"extraHeader":"secret"}),
    ] {
        let mut fields = baseline.as_object().unwrap().clone();
        fields.extend(patch.as_object().unwrap().clone());
        assert!(ClientProfileSelection::parse(&OpaqueProviderData::new(fields)).is_err());
    }
}

#[test]
fn version_lag_round_trips_and_falls_back_to_the_oldest_observed_release() {
    let state = CodexWireProfileState::new(super::wire_profile());
    let baseline = json!({"client":"cli", "platform":"linux", "versionMode":"latest"});
    let parse = |fields: serde_json::Map<String, serde_json::Value>| {
        ClientProfileSelection::parse(&OpaqueProviderData::new(fields)).unwrap()
    };
    let mut fields = baseline.as_object().unwrap().clone();
    fields.insert("versionLag".to_owned(), json!(null));
    assert_eq!(parse(fields).version_lag, None);

    let mut fields = baseline.as_object().unwrap().clone();
    fields.insert("versionLag".to_owned(), json!(10));
    let lagged = parse(fields);
    assert_eq!(lagged.version_lag, Some(10));
    // 观察历史只有启动种子时，最大档位回退到最旧已核验版本而不是失败。
    let latest = parse(baseline.as_object().unwrap().clone())
        .resolve(&state)
        .unwrap();
    assert_eq!(
        lagged.resolve(&state).unwrap().codex_version,
        latest.codex_version
    );

    let preview = state
        .preview_selection(&lagged.document().unwrap())
        .unwrap();
    assert_eq!(preview.expose_to_provider()["versionLag"], 10);
    assert_eq!(preview.expose_to_provider()["versionSource"], "official");
    let options = state.selection_options().unwrap();
    assert_eq!(options.expose_to_provider()["maxVersionLag"], 10);
    assert_eq!(
        options.expose_to_provider()["recognizedUserAgentPrefixes"],
        serde_json::json!([
            "Codex Desktop/",
            "codex-tui/",
            "codex_exec/",
            "codex_cli_rs/"
        ])
    );
}

#[test]
fn cli_entry_suffix_keeps_its_name_when_originator_is_overridden() {
    let state = CodexWireProfileState::new(super::wire_profile());
    let selection = ClientProfileSelection {
        client: ClientKind::Cli,
        platform: ClientPlatform::Linux,
        cli_entry: Some(CliEntry::Exec),
        originator: Some("my-agent".into()),
        os_type: Some("Alpine Linux".into()),
        os_version: Some("3.24.1".into()),
        version_mode: VersionMode::Fixed,
        codex_version: Some("0.157.0".into()),
        ..Default::default()
    };
    let profile = selection.resolve(&state).unwrap();
    assert_eq!(
        profile.user_agent(),
        "my-agent/0.157.0 (Alpine Linux 3.24.1; x86_64) unknown (codex_exec; 0.157.0)"
    );
    assert_eq!(profile.originator, "my-agent");
}

#[test]
fn account_pinned_profile_resolves_preserves_seed_and_rejects_disallowed_modes() {
    let state = CodexWireProfileState::new(super::wire_profile());
    let pinned = OpaqueProviderData::new(
        json!({
            "client": "cli",
            "platform": "linux",
            "versionMode": "fixed",
            "codexVersion": "0.179.0",
            "osType": "Ubuntu",
            "osVersion": "22.4.0",
            "arch": "x86_64",
            "terminal": "xterm-256color"
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let seed = "11111111-2222-3333-4444-555555555555";
    let resolved = state
        .resolve_account_pinned_profile(&pinned, Some(seed))
        .expect("pinned profile should resolve");
    assert_eq!(resolved.originator, "codex_cli_rs");
    assert_eq!(resolved.codex_version, "0.179.0");
    assert_eq!(resolved.os_type, "Ubuntu");
    assert_eq!(
        resolved.user_agent(),
        "codex_cli_rs/0.179.0 (Ubuntu 22.4.0; x86_64) xterm-256color"
    );
    assert_eq!(resolved.installation_seed.as_deref(), Some(seed));

    let empty_seed = state
        .resolve_account_pinned_profile(&pinned, Some(""))
        .expect("empty fallback seed is ignored");
    assert!(empty_seed.installation_seed.is_none());

    for rejected in [
        json!({"mode": "passthrough"}),
        json!({"inherit": {"installationSeed": seed}}),
        json!({
            "client": "cli",
            "platform": "linux",
            "versionMode": "latest",
            "installationSeed": seed
        }),
    ] {
        let doc = OpaqueProviderData::new(rejected.as_object().unwrap().clone());
        assert!(
            state.resolve_account_pinned_profile(&doc, None).is_err(),
            "disallowed account profile must fail: {rejected}"
        );
    }
}

#[tokio::test]
async fn account_request_profile_overrides_global_only_when_pinned() {
    let state = CodexWireProfileState::new(super::wire_profile());
    let global_windows = OpaqueProviderData::new(
        json!({
            "client": "desktop",
            "platform": "windows",
            "versionMode": "fixed",
            "codexVersion": "0.150.0",
            "desktopVersion": "26.1.0",
            "desktopBuild": "100"
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let policy = crate::support::RequestProfileRuntimePolicy(std::sync::Mutex::new(global_windows));

    let unpinned = state
        .resolve_account_request_profile(&policy, None)
        .await
        .expect("unpinned uses global profile");
    assert_eq!(unpinned.os_type, "Windows");
    assert_eq!(unpinned.codex_version, "0.150.0");

    let pinned_linux = OpaqueProviderData::new(
        json!({
            "client": "cli",
            "platform": "linux",
            "versionMode": "fixed",
            "codexVersion": "0.179.0",
            "osType": "Ubuntu",
            "osVersion": "22.4.0",
            "arch": "x86_64",
            "terminal": "xterm-256color"
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let pinned = state
        .resolve_account_request_profile(&policy, Some(&pinned_linux))
        .await
        .expect("pinned overrides global profile");
    assert_eq!(
        pinned.user_agent(),
        "codex_cli_rs/0.179.0 (Ubuntu 22.4.0; x86_64) xterm-256color"
    );
}
