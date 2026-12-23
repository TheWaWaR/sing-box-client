//! Full-stack backend Gate 1 E2E test:
//! `sbx-import` -> `sbx-store` -> `sbx-core::compile_profile` -> `sbx-daemon` -> `sbx-rpc` -> live `/usr/bin/sing-box`.

use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use sbx_core::{
    CompileOptions, DetourBinding, EntityId, GroupKind, GroupSpec, GroupsModule, IngressModule,
    Module, ModuleKind, ModulePayload, ModuleRef, NodeFilter, Profile, ProfileMode, Source,
    SourceKind, TargetConfig, compile_profile,
};
use sbx_daemon::{DaemonConfig, spawn_daemon};
use sbx_import::{build_snapshot, import_auto};
use sbx_proto::sbxd::StartInstanceRequest;
use sbx_rpc::{TargetClient, connect_target};
use sbx_store::{StorePaths, WorkspaceStore};
use serde_json::json;
use tempfile::TempDir;

#[tokio::test]
async fn full_pipeline_import_store_compile_daemon_live_sing_box() {
    let sing_box = Path::new("/usr/bin/sing-box");
    if !sing_box.exists() {
        eprintln!("skipping live E2E test: /usr/bin/sing-box not found");
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    let config_dir = tmp.path().join("config");
    let state_dir = tmp.path().join("state");
    let store = WorkspaceStore::open(StorePaths::new(&config_dir, &state_dir)).expect("open store");
    store.ensure_default_workspace().expect("seed defaults");

    // 1. Import URI list via `sbx-import` (including VLESS + Trojan + Shadowsocks)
    let raw_uris = "\
vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=hk.example.com#HK-01\n\
trojan://secretpass@198.51.100.2:443?sni=jp.example.com#JP-01\n\
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@198.51.100.3:8388#US-01\n";
    let imported = import_auto(raw_uris).expect("import URIs");
    assert_eq!(imported.outbounds.len(), 3);

    let src_id = EntityId::new("provider-a").unwrap();
    store
        .save_source(&Source {
            id: src_id.clone(),
            name: "Provider A".to_owned(),
            kind: SourceKind::Manual,
            enabled: true,
            notes: None,
        })
        .expect("save source");
    let snapshot = build_snapshot(src_id.clone(), 1_700_000_000_000, imported, None);
    assert!(!snapshot.content_hash.is_empty());
    store.save_snapshot(&snapshot).expect("save snapshot");

    // 2. Customize Ingress (ephemeral port 0) + Groups (regex filter + DetourBinding)
    let ingress_id = EntityId::new("mixed-ephemeral").unwrap();
    store
        .save_module(&Module {
            id: ingress_id.clone(),
            name: "Mixed Ephemeral".to_owned(),
            notes: None,
            payload: ModulePayload::Ingress(IngressModule {
                inbounds: vec![json!({
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 0
                })],
                system_proxy: None,
            }),
        })
        .expect("save ingress");

    let groups_id = EntityId::new("custom-groups").unwrap();
    store
        .save_module(&Module {
            id: groups_id.clone(),
            name: "Custom Groups".to_owned(),
            notes: None,
            payload: ModulePayload::Groups(GroupsModule {
                groups: vec![
                    GroupSpec {
                        tag: "proxy".to_owned(),
                        kind: GroupKind::Selector,
                        explicit_members: vec!["direct".to_owned()],
                        filters: vec![NodeFilter {
                            sources: vec![src_id.clone()],
                            outbound_types: vec![],
                            include_regex: Some("HK|JP".to_owned()),
                            exclude_regex: None,
                            include_endpoints: false,
                        }],
                        default: Some("provider-a/HK-01".to_owned()),
                        interrupt_exist_connections: Some(true),
                        url: None,
                        interval: None,
                        tolerance: None,
                        idle_timeout: None,
                        empty_fallback: Some("direct".to_owned()),
                    },
                ],
                detour_bindings: vec![DetourBinding {
                    id: "jp-via-hk".to_owned(),
                    target_sources: vec![src_id.clone()],
                    target_tags: vec![],
                    include_regex: Some("JP-01".to_owned()),
                    detour: "provider-a/HK-01".to_owned(),
                }],
                extra_outbounds: vec![json!({ "type": "direct", "tag": "direct" })],
                extra_endpoints: vec![],
            }),
        })
        .expect("save groups");

    let profile_id = EntityId::new("e2e-profile").unwrap();
    store
        .save_profile(&Profile {
            id: profile_id.clone(),
            name: "E2E Profile".to_owned(),
            notes: None,
            mode: ProfileMode::Composed {
                sources: vec![src_id.clone()],
                modules: vec![
                    ModuleRef {
                        kind: ModuleKind::Ingress,
                        id: ingress_id,
                    },
                    ModuleRef {
                        kind: ModuleKind::Groups,
                        id: groups_id,
                    },
                    ModuleRef {
                        kind: ModuleKind::Routing,
                        id: EntityId::new("default").unwrap(),
                    },
                    ModuleRef {
                        kind: ModuleKind::Dns,
                        id: EntityId::new("default").unwrap(),
                    },
                    ModuleRef {
                        kind: ModuleKind::Infra,
                        id: EntityId::new("default").unwrap(),
                    },
                ],
                inline_patch: None,
            },
        })
        .expect("save profile");

    // 3. Load compile inputs from store & compile deterministically
    let (profile, modules, snapshots) = store
        .load_compile_inputs(&profile_id)
        .expect("load compile inputs");
    let compiled = compile_profile(&sbx_core::CompileInput {
        profile: &profile,
        modules: &modules,
        snapshots: &snapshots,
        options: CompileOptions::default(),
    })
    .expect("compile profile");
    store.save_compiled(&compiled).expect("save compiled");

    // Verify DetourBinding injected on provider-a/JP-01
    let jp_outbound = compiled.json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("provider-a/JP-01"))
        .expect("provider-a/JP-01 present");
    assert_eq!(
        jp_outbound.get("detour").and_then(|d| d.as_str()),
        Some("provider-a/HK-01")
    );

    // 4. Start `sbxd` daemon on temp Unix socket & launch live sing-box instance
    let sock_path = tmp.path().join("sbxd.sock");
    let (shutdown_tx, daemon_handle) = spawn_daemon(
        DaemonConfig {
            socket_path: sock_path.clone(),
            state_dir: state_dir.clone(),
            managed_bins_dir: store.bins_dir(),
            privileged: false,
            extra_allowlisted_bins: vec![sing_box.to_path_buf()],
        }
        .into(),
    )
    .await
    .expect("spawn sbxd");

    let target = TargetConfig::Local {
        id: EntityId::new("local").unwrap(),
        name: "Local".to_owned(),
        socket_path: Some(sock_path.to_string_lossy().into_owned()),
    };

    let mut local_client = match connect_target(&target).await.expect("connect local target") {
        TargetClient::Local { daemon, .. } => daemon,
        TargetClient::Remote { .. } => panic!("expected local target"),
    };

    let start_resp = local_client
        .start_instance(StartInstanceRequest {
            profile_id: profile_id.as_str().to_owned(),
            compiled_json: compiled.canonical_json.clone(),
            compiled_hash: compiled.sha256.clone(),
            enable_system_proxy: false,
            system_proxy_host: String::new(),
            system_proxy_port: 0,
            bypass_domains: vec![],
        })
        .await
        .expect("start_instance rpc");
    assert!(start_resp.ok, "start failed: {}", start_resp.message);

    // 5. Reconnect Target -> verify live `StartedService` groups & select_outbound work!
    let (mut daemon_client, instance) = match connect_target(&target).await.expect("reconnect") {
        TargetClient::Local { daemon, instance } => (daemon, instance.expect("live instance api")),
        TargetClient::Remote { .. } => panic!("expected local target"),
    };
    let mut instance = instance;

    let ver = instance.get_version().await.expect("get_version");
    assert!(!ver.version.is_empty());

    let mut groups_stream = instance.subscribe_groups().await.expect("subscribe_groups");
    let first_groups = tokio::time::timeout(Duration::from_secs(5), groups_stream.next())
        .await
        .expect("groups timeout")
        .expect("groups item")
        .expect("groups ok");
    let proxy_group = first_groups
        .group
        .iter()
        .find(|g| g.tag == "proxy")
        .expect("proxy group visible in live sing-box");
    assert_eq!(proxy_group.selected, "provider-a/HK-01");
    assert!(proxy_group.items.iter().any(|i| i.tag == "provider-a/JP-01"));

    // Select another outbound via native gRPC StartedService
    instance
        .select_outbound("proxy", "provider-a/JP-01")
        .await
        .expect("select_outbound");
    let updated_groups = tokio::time::timeout(Duration::from_secs(5), groups_stream.next())
        .await
        .expect("updated groups timeout")
        .expect("updated groups item")
        .expect("updated groups ok");
    let proxy_group_after = updated_groups
        .group
        .iter()
        .find(|g| g.tag == "proxy")
        .expect("proxy group");
    assert_eq!(proxy_group_after.selected, "provider-a/JP-01");

    // 6. Clean stop & daemon shutdown
    let stop_resp = daemon_client.stop_instance().await.expect("stop_instance");
    assert!(stop_resp.ok);
    let _ = shutdown_tx.send(());
    daemon_handle
        .await
        .expect("daemon task join")
        .expect("daemon shutdown");
}
