use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use sbx_core::{
    AppSettings, ArrayPatchMode, ArrayPatchOp, CompileDiagnostic, CompileInput, CompileOptions,
    DiagnosticSeverity, DnsModule, EntityId, GroupKind, GroupSpec, GroupsModule,
    InfraModule, IngressModule, Module, ModuleKind, ModulePayload, ModuleRef, NodeFilter,
    OriginKind, PatchModule, Profile, ProfileMode, RoutingModule, Source, SourceKind, SourceMap,
    SourceOrigin, SourceSnapshot, SystemProxyIntent, TargetConfig, compile_profile,
};
use sbx_store::{StoreError, StorePaths, WorkspaceStore, strip_jsonc_comments};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn id(raw: &str) -> EntityId {
    EntityId::new(raw).expect("valid test entity id")
}

fn temp_store() -> (TempDir, WorkspaceStore) {
    let dir = TempDir::new().expect("create tempdir");
    let paths = StorePaths::new(dir.path().join("config"), dir.path().join("state"));
    let store = WorkspaceStore::open(paths).expect("open store");
    (dir, store)
}

// ---------------------------------------------------------------------------
// JSONC comment stripping
// ---------------------------------------------------------------------------

#[test]
fn jsonc_strips_line_and_block_comments_while_preserving_strings() {
    let raw = r#"// Leading comment
{
  // URL with double slashes and block comment syntax inside string:
  "url": "https://example.com/sub?x=1/*keep*/&y=//keep",
  "escaped": "quote \" // not a comment /* still in string */",
  "backslash_before_quote": "ends with \\" // real trailing comment
  , /* inline block comment */ "nested_looking": "a\"b\\\"", /* multi-line
  block comment
  with "quotes" and // slashes inside */
  "count": /*before*/42/*after*/,
  "empty_block": /**/ true,
  "slash_star_slash": /*/*/ false
} // trailing comment without newline"#;

    let stripped = strip_jsonc_comments(raw);
    let parsed: Value = serde_json::from_str(&stripped).expect("stripped JSONC must parse");

    assert_eq!(
        parsed["url"],
        "https://example.com/sub?x=1/*keep*/&y=//keep"
    );
    assert_eq!(
        parsed["escaped"],
        "quote \" // not a comment /* still in string */"
    );
    assert_eq!(parsed["backslash_before_quote"], "ends with \\");
    assert_eq!(parsed["nested_looking"], "a\"b\\\"");
    assert_eq!(parsed["count"], 42);
    assert_eq!(parsed["empty_block"], true);
    assert_eq!(parsed["slash_star_slash"], false);
}

#[test]
fn jsonc_handles_bom_and_crlf_and_preserves_error_line_numbers() {
    let raw = "\u{FEFF}{\r\n  // line 2 comment\r\n  /* line 3\r\n     line 4 */\r\n  \"bad\": tru\r\n}";
    let stripped = strip_jsonc_comments(raw);
    let err = serde_json::from_str::<Value>(&stripped).unwrap_err();
    assert_eq!(err.line(), 5);
}

#[test]
fn jsonc_rejects_unterminated_block_comments() {
    let raw = r#"{"ok": true} /* unterminated"#;
    let stripped = strip_jsonc_comments(raw);
    assert!(serde_json::from_str::<Value>(&stripped).is_err());

    let raw_slash_star_slash = r#"{"ok": /*/ true}"#;
    let stripped2 = strip_jsonc_comments(raw_slash_star_slash);
    assert!(serde_json::from_str::<Value>(&stripped2).is_err());
}

// ---------------------------------------------------------------------------
// Settings CRUD + JSONC config file reading
// ---------------------------------------------------------------------------

#[test]
fn settings_defaults_roundtrip_and_jsonc() {
    let (_tmp, store) = temp_store();

    // Missing settings.json returns default.
    assert_eq!(store.load_settings().unwrap(), AppSettings::default());

    let mut settings = AppSettings {
        active_profile_id: Some(id("work")),
        daemon_autostart: true,
        close_to_tray: false,
        ..Default::default()
    };
    settings.targets.push(TargetConfig::Remote {
        id: id("lab"),
        name: "Lab Box".to_owned(),
        url: "https://lab.example.com:8443".to_owned(),
        secret: "s3cr3t".to_owned(),
    });

    store.save_settings(&settings).unwrap();
    assert_eq!(store.load_settings().unwrap(), settings);

    // Hand-edited JSONC settings file parses cleanly.
    fs::write(
        store.settings_path(),
        r#"{
  // Comment in settings.json
  "active_profile_id": "commented",
  "daemon_autostart": true /* enabled */
}
"#,
    )
    .unwrap();
    let loaded = store.load_settings().unwrap();
    assert_eq!(loaded.active_profile_id, Some(id("commented")));
    assert!(loaded.daemon_autostart);
    assert!(loaded.close_to_tray);
}

// ---------------------------------------------------------------------------
// Sources CRUD
// ---------------------------------------------------------------------------

#[test]
fn sources_crud_sorted_and_jsonc() {
    let (_tmp, store) = temp_store();
    assert!(store.list_sources().unwrap().is_empty());

    let s_z = Source {
        id: id("zeta"),
        name: "Zeta".to_owned(),
        kind: SourceKind::RemoteJson {
            url: "https://example.com/zeta.json".to_owned(),
            http_client: None,
            update_interval_secs: Some(3600),
            use_proxy: false,
            user_agent: None,
        },
        enabled: true,
        notes: None,
    };
    let s_a = Source {
        id: id("alpha"),
        name: "Alpha".to_owned(),
        kind: SourceKind::RemoteUriList {
            url: "https://example.com/alpha.txt".to_owned(),
            update_interval_secs: None,
            use_proxy: false,
            user_agent: None,
        },
        enabled: false,
        notes: Some("backup".to_owned()),
    };
    let s_m = Source {
        id: id("manual-1"),
        name: "Manual".to_owned(),
        kind: SourceKind::Manual,
        enabled: true,
        notes: None,
    };

    store.save_source(&s_z).unwrap();
    store.save_source(&s_a).unwrap();
    store.save_source(&s_m).unwrap();

    // Non-JSON files and dotfiles in sources/ must be ignored.
    fs::write(store.sources_dir().join("README.txt"), "ignore me").unwrap();
    fs::write(store.sources_dir().join(".hidden.json"), "{invalid").unwrap();

    let listed = store.list_sources().unwrap();
    let listed_ids: Vec<&str> = listed.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(listed_ids, vec!["alpha", "manual-1", "zeta"]);
    assert_eq!(store.get_source(&id("alpha")).unwrap(), s_a);

    store.delete_source(&id("manual-1")).unwrap();
    assert!(matches!(
        store.get_source(&id("manual-1")),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.delete_source(&id("manual-1")),
        Err(StoreError::NotFound(_))
    ));
}

// ---------------------------------------------------------------------------
// All 6 Module kinds CRUD + raw editor helpers
// ---------------------------------------------------------------------------

#[test]
fn modules_all_six_kinds_crud_and_raw_editor() {
    let (_tmp, store) = temp_store();
    assert!(store.list_modules(None).unwrap().is_empty());

    let m_ingress = Module {
        id: id("m-ingress"),
        name: "Ingress".to_owned(),
        notes: None,
        payload: ModulePayload::Ingress(IngressModule {
            inbounds: vec![json!({"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890})],
            system_proxy: Some(SystemProxyIntent {
                enabled: false,
                host: "127.0.0.1".to_owned(),
                port: 7890,
                bypass_domains: vec!["localhost".to_owned()],
            }),
        }),
    };
    let m_groups = Module {
        id: id("shared-id"),
        name: "Groups".to_owned(),
        notes: None,
        payload: ModulePayload::Groups(GroupsModule {
            groups: vec![GroupSpec {
                tag: "auto".to_owned(),
                kind: GroupKind::UrlTest,
                explicit_members: vec![],
                filters: vec![NodeFilter::default()],
                default: None,
                interrupt_exist_connections: None,
                url: Some("https://www.gstatic.com/generate_204".to_owned()),
                interval: Some("3m".to_owned()),
                tolerance: Some(50),
                idle_timeout: None,
                empty_fallback: Some("direct".to_owned()),
            }],
            detour_bindings: vec![],
            extra_outbounds: vec![json!({"type": "direct", "tag": "direct"})],
            extra_endpoints: vec![],
        }),
    };
    let m_routing = Module {
        id: id("shared-id"),
        name: "Routing".to_owned(),
        notes: None,
        payload: ModulePayload::Routing(RoutingModule {
            rules: vec![json!({"action": "sniff"})],
            rule_set: vec![],
            final_outbound: Some("auto".to_owned()),
            options: Map::new(),
        }),
    };
    let m_dns = Module {
        id: id("m-dns"),
        name: "DNS".to_owned(),
        notes: None,
        payload: ModulePayload::Dns(DnsModule {
            servers: vec![json!({"type": "local", "tag": "dns-local"})],
            rules: vec![],
            final_server: Some("dns-local".to_owned()),
            options: Map::new(),
        }),
    };
    let m_infra = Module {
        id: id("m-infra"),
        name: "Infra".to_owned(),
        notes: None,
        payload: ModulePayload::Infra(InfraModule {
            log: Some(json!({"level": "warn"})),
            cache_file: Some(json!({"enabled": true})),
            ..Default::default()
        }),
    };
    let m_patch = Module {
        id: id("m-patch"),
        name: "Patch".to_owned(),
        notes: Some("custom tweak".to_owned()),
        payload: ModulePayload::Patch(PatchModule {
            merge: Some(json!({"log": {"timestamp": true}})),
            array_ops: vec![ArrayPatchOp {
                pointer: "/route/rules".to_owned(),
                mode: ArrayPatchMode::Prepend,
                items: vec![json!({"protocol": "dns", "action": "hijack-dns"})],
            }],
        }),
    };

    let all = [
        &m_patch, &m_infra, &m_dns, &m_routing, &m_groups, &m_ingress,
    ];
    for m in all {
        store.save_module(m).unwrap();
        assert!(store.module_path(m.kind(), &m.id).is_file());
        assert_eq!(store.get_module(m.kind(), &m.id).unwrap(), *m);
    }

    // Per-kind listing.
    assert_eq!(
        store.list_modules(Some(ModuleKind::Patch)).unwrap(),
        vec![m_patch.clone()]
    );

    // Cross-kind listing sorted deterministically by (id, kind).
    let listed = store.list_modules(None).unwrap();
    let keys: Vec<(&str, ModuleKind)> = listed.iter().map(|m| (m.id.as_str(), m.kind())).collect();
    assert_eq!(
        keys,
        vec![
            ("m-dns", ModuleKind::Dns),
            ("m-infra", ModuleKind::Infra),
            ("m-ingress", ModuleKind::Ingress),
            ("m-patch", ModuleKind::Patch),
            ("shared-id", ModuleKind::Groups),
            ("shared-id", ModuleKind::Routing),
        ]
    );

    // Raw module read/write preserves JSONC comments verbatim and validates id + kind.
    let commented_raw = r#"{
  // Keep this user comment!
  "id": "m-dns",
  "name": "Commented DNS",
  "kind": "dns",
  "data": {
    "servers": [
      { "type": "local", "tag": "dns-local" }
    ],
    "final_server": "dns-local"
  }
}
"#;
    let written = store
        .write_module_raw(ModuleKind::Dns, &id("m-dns"), commented_raw)
        .unwrap();
    assert_eq!(written.name, "Commented DNS");
    assert_eq!(
        store.read_module_raw(ModuleKind::Dns, &id("m-dns")).unwrap(),
        commented_raw
    );
    assert_eq!(
        store.get_module(ModuleKind::Dns, &id("m-dns")).unwrap().name,
        "Commented DNS"
    );

    // Invalid raw write must fail without clobbering the existing file.
    let wrong_id_raw = commented_raw.replace("\"m-dns\"", "\"wrong-id\"");
    assert!(matches!(
        store.write_module_raw(ModuleKind::Dns, &id("m-dns"), &wrong_id_raw),
        Err(StoreError::IdMismatch { .. })
    ));
    let wrong_kind_raw = r#"{
  "id": "m-dns",
  "name": "Wrong Kind",
  "kind": "routing",
  "data": {}
}"#;
    assert!(matches!(
        store.write_module_raw(ModuleKind::Dns, &id("m-dns"), wrong_kind_raw),
        Err(StoreError::KindMismatch {
            expected: ModuleKind::Dns,
            actual: ModuleKind::Routing,
            ..
        })
    ));
    // Malformed JSON raw write also fails without clobbering.
    assert!(matches!(
        store.write_module_raw(ModuleKind::Dns, &id("m-dns"), "{ not valid json"),
        Err(StoreError::Json { .. })
    ));
    assert_eq!(
        store.read_module_raw(ModuleKind::Dns, &id("m-dns")).unwrap(),
        commented_raw
    );

    // Delete module.
    store.delete_module(ModuleKind::Patch, &id("m-patch")).unwrap();
    assert!(matches!(
        store.get_module(ModuleKind::Patch, &id("m-patch")),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.read_module_raw(ModuleKind::Patch, &id("m-patch")),
        Err(StoreError::NotFound(_))
    ));
}

// ---------------------------------------------------------------------------
// Profiles, Snapshots, Compiled Configs & State Path Helpers
// ---------------------------------------------------------------------------

#[test]
fn profiles_snapshots_compiled_and_state_dirs() {
    let (_tmp, store) = temp_store();

    // State dir helpers point under state_dir, strictly separated from config_dir.
    assert_eq!(store.bins_dir(), store.state_dir().join("bins"));
    assert_eq!(store.logs_dir(), store.state_dir().join("logs"));
    assert_eq!(store.runtime_dir(), store.state_dir().join("runtime"));

    // Profiles CRUD.
    let p_b = Profile {
        id: id("work"),
        name: "Work".to_owned(),
        notes: None,
        mode: ProfileMode::Passthrough {
            config: json!({"log": {"level": "info"}}),
            overlay_modules: vec![],
        },
    };
    let p_a = Profile {
        id: id("home"),
        name: "Home".to_owned(),
        notes: Some("daily".to_owned()),
        mode: ProfileMode::Composed {
            sources: vec![id("s1")],
            modules: vec![],
            inline_patch: Some(PatchModule {
                merge: Some(json!({"log": {"level": "debug"}})),
                array_ops: vec![],
            }),
        },
    };
    store.save_profile(&p_b).unwrap();
    store.save_profile(&p_a).unwrap();
    let profiles = store.list_profiles().unwrap();
    assert_eq!(profiles, vec![p_a.clone(), p_b.clone()]);
    assert_eq!(store.get_profile(&id("home")).unwrap(), p_a);
    store.delete_profile(&id("work")).unwrap();
    assert!(matches!(
        store.get_profile(&id("work")),
        Err(StoreError::NotFound(_))
    ));

    // Snapshots CRUD.
    assert_eq!(store.get_snapshot(&id("s1")).unwrap(), None);
    let snap = SourceSnapshot {
        source_id: id("s1"),
        fetched_at_unix_ms: 1_700_000_000_000,
        outbounds: vec![json!({"type": "direct", "tag": "node-a"})],
        endpoints: vec![],
        etag: Some("\"etag-1\"".to_owned()),
        content_hash: "abc123".to_owned(),
        subscription_info: None,
    };
    store.save_snapshot(&snap).unwrap();
    assert_eq!(store.get_snapshot(&id("s1")).unwrap(), Some(snap));
    store.delete_snapshot(&id("s1")).unwrap();
    assert_eq!(store.get_snapshot(&id("s1")).unwrap(), None);
    // Idempotent delete on missing snapshot.
    store.delete_snapshot(&id("s1")).unwrap();

    // Compiled config CRUD.
    assert_eq!(store.load_compiled(&id("home")).unwrap(), None);
    let json_val = json!({
        "log": { "level": "info" },
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    });
    let passthrough_profile = Profile {
        id: id("home"),
        name: "Home".to_owned(),
        notes: None,
        mode: ProfileMode::Passthrough {
            config: json_val,
            overlay_modules: vec![],
        },
    };
    let mut compiled = compile_profile(&CompileInput {
        profile: &passthrough_profile,
        modules: &BTreeMap::new(),
        snapshots: &BTreeMap::new(),
        options: CompileOptions {
            inject_managed_api: false,
            ..Default::default()
        },
    })
    .unwrap();
    let canonical_json = compiled.canonical_json.clone();
    let mut source_map = SourceMap::default();
    source_map.record(
        "/outbounds/0",
        SourceOrigin {
            kind: OriginKind::Module,
            id: "groups/default".to_owned(),
            detail: Some("extra_outbounds".to_owned()),
        },
    );
    compiled.source_map = source_map;
    compiled.diagnostics = vec![CompileDiagnostic {
        severity: DiagnosticSeverity::Warning,
        message: "no sources attached".to_owned(),
        pointer: Some("/outbounds/1".to_owned()),
        origin: None,
    }];
    compiled.system_proxy_intent = Some(SystemProxyIntent {
        enabled: true,
        host: "127.0.0.1".to_owned(),
        port: 7890,
        bypass_domains: vec!["localhost".to_owned()],
    });
    compiled.has_tun = true;

    let out_path = store.save_compiled(&compiled).unwrap();
    assert_eq!(out_path, store.compiled_config_path(&id("home")));
    // Disk file is exact canonical_json ready for `sing-box -c`.
    assert_eq!(fs::read_to_string(&out_path).unwrap(), canonical_json);
    assert!(store.compiled_meta_path(&id("home")).is_file());
    // Full CompiledConfig round-trips losslessly.
    assert_eq!(
        store.load_compiled(&id("home")).unwrap(),
        Some(compiled)
    );

    // No leftover temp files in compiled dir.
    let compiled_entries: Vec<String> = fs::read_dir(store.compiled_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!compiled_entries.iter().any(|n| n.contains(".tmp.")));

    store.delete_compiled(&id("home")).unwrap();
    assert_eq!(store.load_compiled(&id("home")).unwrap(), None);
}

// ---------------------------------------------------------------------------
// IdMismatch and KindMismatch validation
// ---------------------------------------------------------------------------

#[test]
fn rejects_id_mismatch_and_kind_directory_mismatch() {
    let (_tmp, store) = temp_store();

    // Source ID mismatch.
    let bad_source_path = store.source_path(&id("expected-src"));
    fs::create_dir_all(bad_source_path.parent().unwrap()).unwrap();
    fs::write(
        &bad_source_path,
        r#"{"id":"actual-src","name":"Bad","kind":"manual"}"#,
    )
    .unwrap();
    assert!(matches!(
        &store.get_source(&id("expected-src")),
        Err(StoreError::IdMismatch { expected, actual, .. })
            if expected == "expected-src" && actual == "actual-src"
    ));
    assert!(matches!(
        &store.list_sources(),
        Err(StoreError::IdMismatch { expected, actual, .. })
            if expected == "expected-src" && actual == "actual-src"
    ));

    // Profile ID mismatch.
    let bad_profile_path = store.profile_path(&id("expected-prof"));
    fs::create_dir_all(bad_profile_path.parent().unwrap()).unwrap();
    fs::write(
        &bad_profile_path,
        r#"{"id":"other-prof","name":"Bad","mode":"composed"}"#,
    )
    .unwrap();
    assert!(matches!(
        store.get_profile(&id("expected-prof")),
        Err(StoreError::IdMismatch { .. })
    ));
    assert!(matches!(
        store.list_profiles(),
        Err(StoreError::IdMismatch { .. })
    ));

    // Module ID mismatch.
    let bad_mod_id_path = store.module_path(ModuleKind::Infra, &id("expected-mod"));
    fs::create_dir_all(bad_mod_id_path.parent().unwrap()).unwrap();
    fs::write(
        &bad_mod_id_path,
        r#"{"id":"other-mod","name":"Bad","kind":"infra","data":{}}"#,
    )
    .unwrap();
    assert!(matches!(
        store.get_module(ModuleKind::Infra, &id("expected-mod")),
        Err(StoreError::IdMismatch { .. })
    ));
    assert!(matches!(
        store.list_modules(Some(ModuleKind::Infra)),
        Err(StoreError::IdMismatch { .. })
    ));

    // Module kind-directory mismatch (routing JSON inside modules/dns/).
    let bad_mod_kind_path = store.module_path(ModuleKind::Dns, &id("wrong-dir"));
    fs::create_dir_all(bad_mod_kind_path.parent().unwrap()).unwrap();
    fs::write(
        &bad_mod_kind_path,
        r#"{"id":"wrong-dir","name":"Misplaced","kind":"routing","data":{}}"#,
    )
    .unwrap();
    assert!(matches!(
        store.get_module(ModuleKind::Dns, &id("wrong-dir")),
        Err(StoreError::KindMismatch {
            expected: ModuleKind::Dns,
            actual: ModuleKind::Routing,
            ..
        })
    ));
    assert!(matches!(
        store.list_modules(Some(ModuleKind::Dns)),
        Err(StoreError::KindMismatch {
            expected: ModuleKind::Dns,
            actual: ModuleKind::Routing,
            ..
        })
    ));

    // Snapshot ID mismatch.
    let bad_snap_path = store.snapshot_path(&id("expected-snap"));
    fs::create_dir_all(bad_snap_path.parent().unwrap()).unwrap();
    fs::write(
        &bad_snap_path,
        r#"{"source_id":"other-snap","fetched_at_unix_ms":1}"#,
    )
    .unwrap();
    assert!(matches!(
        store.get_snapshot(&id("expected-snap")),
        Err(StoreError::IdMismatch { .. })
    ));

    // Compiled metadata ID mismatch.
    let compiled_json_path = store.compiled_config_path(&id("expected-compiled"));
    let compiled_meta_path = store.compiled_meta_path(&id("expected-compiled"));
    fs::create_dir_all(compiled_json_path.parent().unwrap()).unwrap();
    fs::write(&compiled_json_path, r#"{"log":{"level":"info"}}"#).unwrap();
    fs::write(
        &compiled_meta_path,
        r#"{"profile_id":"other-compiled","sha256":"00","source_map":{"entries":{}},"diagnostics":[],"system_proxy_intent":null,"has_tun":false}"#,
    )
    .unwrap();
    assert!(matches!(
        store.load_compiled(&id("expected-compiled")),
        Err(StoreError::IdMismatch { .. })
    ));

    // Compiled config with missing meta file returns None cleanly.
    fs::remove_file(&compiled_meta_path).unwrap();
    assert_eq!(
        store.load_compiled(&id("expected-compiled")).unwrap(),
        None
    );
}

// ---------------------------------------------------------------------------
// ensure_default_workspace + idempotency + sing-box check validation
// ---------------------------------------------------------------------------

#[test]
fn ensure_default_workspace_seeds_valid_starter_and_is_idempotent() {
    let (_tmp, store) = temp_store();

    store.ensure_default_workspace().unwrap();

    // Verify expected files exist on disk.
    let mixed = store
        .get_module(ModuleKind::Ingress, &id("mixed-default"))
        .unwrap();
    let tun = store
        .get_module(ModuleKind::Ingress, &id("tun-default"))
        .unwrap();
    let groups = store
        .get_module(ModuleKind::Groups, &id("default"))
        .unwrap();
    let routing = store
        .get_module(ModuleKind::Routing, &id("default"))
        .unwrap();
    let dns = store.get_module(ModuleKind::Dns, &id("default")).unwrap();
    let infra = store
        .get_module(ModuleKind::Infra, &id("default"))
        .unwrap();
    let profile = store.get_profile(&id("default")).unwrap();
    let settings = store.load_settings().unwrap();

    assert_eq!(settings.active_profile_id, Some(id("default")));

    // Check mixed-default structure.
    let ModulePayload::Ingress(mixed_in) = &mixed.payload else {
        panic!("expected ingress payload");
    };
    assert_eq!(mixed_in.inbounds[0]["type"], "mixed");
    assert_eq!(mixed_in.inbounds[0]["listen"], "127.0.0.1");
    assert_eq!(mixed_in.inbounds[0]["listen_port"], 7890);
    let sp = mixed_in.system_proxy.as_ref().expect("system proxy intent");
    assert!(!sp.enabled);
    assert_eq!(sp.port, 7890);

    // Check tun-default structure.
    let ModulePayload::Ingress(tun_in) = &tun.payload else {
        panic!("expected ingress payload");
    };
    assert_eq!(tun_in.inbounds[0]["type"], "tun");
    assert_eq!(tun_in.inbounds[0]["address"], json!(["172.19.0.1/30"]));
    assert_eq!(tun_in.inbounds[0]["auto_route"], true);
    assert_eq!(tun_in.inbounds[0]["strict_route"], true);

    // Check groups/default structure.
    let ModulePayload::Groups(groups_data) = &groups.payload else {
        panic!("expected groups payload");
    };
    assert!(
        groups_data
            .extra_outbounds
            .iter()
            .any(|o| o["type"] == "direct" && o["tag"] == "direct")
    );
    assert_eq!(groups_data.groups[0].tag, "proxy");
    assert_eq!(groups_data.groups[0].kind, GroupKind::Selector);
    assert_eq!(
        groups_data.groups[0].empty_fallback.as_deref(),
        Some("direct")
    );

    // Check routing/default structure.
    let ModulePayload::Routing(routing_data) = &routing.payload else {
        panic!("expected routing payload");
    };
    assert_eq!(routing_data.final_outbound.as_deref(), Some("proxy"));
    assert!(routing_data.rules.iter().any(|r| r["action"] == "sniff"));
    assert!(
        routing_data
            .rules
            .iter()
            .any(|r| r["protocol"] == "dns" && r["action"] == "hijack-dns")
    );
    assert!(
        routing_data
            .rules
            .iter()
            .any(|r| r["ip_is_private"] == true && r["outbound"] == "direct")
    );

    // Check dns/default structure.
    let ModulePayload::Dns(dns_data) = &dns.payload else {
        panic!("expected dns payload");
    };
    assert!(dns_data.servers.iter().any(|s| s["type"] == "local"));
    assert!(dns_data.servers.iter().any(|s| s["type"] == "https"));

    // Check infra/default structure.
    let ModulePayload::Infra(infra_data) = &infra.payload else {
        panic!("expected infra payload");
    };
    assert_eq!(infra_data.log.as_ref().unwrap()["level"], "info");
    assert_eq!(infra_data.cache_file.as_ref().unwrap()["enabled"], true);

    // Check profile references.
    let ProfileMode::Composed { modules, .. } = &profile.mode else {
        panic!("expected composed profile");
    };
    assert!(modules.contains(&ModuleRef {
        kind: ModuleKind::Ingress,
        id: id("mixed-default"),
    }));
    assert!(modules.contains(&ModuleRef {
        kind: ModuleKind::Groups,
        id: id("default"),
    }));
    assert!(modules.contains(&ModuleRef {
        kind: ModuleKind::Routing,
        id: id("default"),
    }));
    assert!(modules.contains(&ModuleRef {
        kind: ModuleKind::Dns,
        id: id("default"),
    }));
    assert!(modules.contains(&ModuleRef {
        kind: ModuleKind::Infra,
        id: id("default"),
    }));

    // Idempotency: user edits survive repeated calls.
    let mut edited_infra = infra.clone();
    edited_infra.name = "User Edited Infra".to_owned();
    store.save_module(&edited_infra).unwrap();
    let mut edited_settings = settings.clone();
    edited_settings.daemon_autostart = true;
    store.save_settings(&edited_settings).unwrap();

    store.ensure_default_workspace().unwrap();
    assert_eq!(
        store
            .get_module(ModuleKind::Infra, &id("default"))
            .unwrap()
            .name,
        "User Edited Infra"
    );
    assert!(store.load_settings().unwrap().daemon_autostart);

    // Assemble starter modules into a sing-box JSON document and validate with real `sing-box check` if available.
    if let Ok(status) = Command::new("sing-box").arg("version").output()
        && status.status.success()
    {
        let mut route_obj = routing_data.options.clone();
        route_obj.insert("rules".to_owned(), Value::Array(routing_data.rules.clone()));
        if let Some(f) = &routing_data.final_outbound {
            route_obj.insert("final".to_owned(), Value::String(f.clone()));
        }
        let mut dns_obj = dns_data.options.clone();
        dns_obj.insert("servers".to_owned(), Value::Array(dns_data.servers.clone()));
        if let Some(f) = &dns_data.final_server {
            dns_obj.insert("final".to_owned(), Value::String(f.clone()));
        }
        let mut inbounds = mixed_in.inbounds.clone();
        inbounds.extend(tun_in.inbounds.clone());
        let mut outbounds = groups_data.extra_outbounds.clone();
        outbounds.push(json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["direct"]
        }));
        let assembled = json!({
            "log": infra_data.log,
            "dns": Value::Object(dns_obj),
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": Value::Object(route_obj),
            "experimental": {
                "cache_file": infra_data.cache_file
            }
        });
        let check_path = _tmp.path().join("starter-check.json");
        fs::write(&check_path, serde_json::to_string_pretty(&assembled).unwrap()).unwrap();
        let output = Command::new("sing-box")
            .args(["check", "-c"])
            .arg(&check_path)
            .output()
            .expect("run sing-box check");
        assert!(
            output.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// load_compile_inputs
// ---------------------------------------------------------------------------

#[test]
fn ensure_default_workspace_skips_when_any_profile_exists() {
    let (_tmp, store) = temp_store();
    let custom = Profile {
        id: id("custom"),
        name: "Custom".to_owned(),
        notes: None,
        mode: ProfileMode::Composed {
            sources: vec![],
            modules: vec![],
            inline_patch: None,
        },
    };
    store.save_profile(&custom).unwrap();

    store.ensure_default_workspace().unwrap();

    assert_eq!(store.list_profiles().unwrap(), vec![custom]);
    assert!(store.list_modules(None).unwrap().is_empty());
    assert!(!store.settings_path().exists());
}

#[test]
fn load_compile_inputs_composed_and_passthrough() {
    let (_tmp, store) = temp_store();
    store.ensure_default_workspace().unwrap();

    // Attach two registered sources to the default profile, only one of which has a cached snapshot.
    store
        .save_source(&Source {
            id: id("present-src"),
            name: "Present".to_owned(),
            kind: SourceKind::Manual,
            enabled: true,
            notes: None,
        })
        .unwrap();
    store
        .save_source(&Source {
            id: id("missing-src"),
            name: "Missing Snapshot".to_owned(),
            kind: SourceKind::Manual,
            enabled: true,
            notes: None,
        })
        .unwrap();

    let mut composed = store.get_profile(&id("default")).unwrap();
    let ProfileMode::Composed { sources, .. } = &mut composed.mode else {
        panic!("expected composed profile");
    };
    sources.push(id("present-src"));
    sources.push(id("missing-src"));
    store.save_profile(&composed).unwrap();

    let snap = SourceSnapshot {
        source_id: id("present-src"),
        fetched_at_unix_ms: 42,
        outbounds: vec![json!({"type": "direct", "tag": "n1"})],
        endpoints: vec![],
        etag: None,
        content_hash: "h1".to_owned(),
        subscription_info: None,
    };
    store.save_snapshot(&snap).unwrap();

    let (loaded_profile, modules, snapshots) = store.load_compile_inputs(&id("default")).unwrap();
    assert_eq!(loaded_profile, composed);
    assert_eq!(modules.len(), 5);
    assert!(modules.contains_key(&ModuleRef {
        kind: ModuleKind::Ingress,
        id: id("mixed-default"),
    }));
    assert!(modules.contains_key(&ModuleRef {
        kind: ModuleKind::Routing,
        id: id("default"),
    }));
    // Present snapshot included, missing snapshot cleanly omitted.
    assert_eq!(
        snapshots,
        BTreeMap::from([(id("present-src"), snap)])
    );

    // Passthrough profile with overlay_modules.
    let patch_mod = Module {
        id: id("overlay-1"),
        name: "Overlay".to_owned(),
        notes: None,
        payload: ModulePayload::Patch(PatchModule {
            merge: Some(json!({"log": {"level": "error"}})),
            array_ops: vec![],
        }),
    };
    store.save_module(&patch_mod).unwrap();

    let passthrough = Profile {
        id: id("raw-prof"),
        name: "Raw".to_owned(),
        notes: None,
        mode: ProfileMode::Passthrough {
            config: json!({"log": {"level": "info"}}),
            overlay_modules: vec![ModuleRef {
                kind: ModuleKind::Patch,
                id: id("overlay-1"),
            }],
        },
    };
    store.save_profile(&passthrough).unwrap();

    let (pt_profile, pt_modules, pt_snaps) = store.load_compile_inputs(&id("raw-prof")).unwrap();
    assert_eq!(pt_profile, passthrough);
    assert_eq!(pt_modules.len(), 1);
    assert_eq!(
        pt_modules.get(&ModuleRef {
            kind: ModuleKind::Patch,
            id: id("overlay-1"),
        }),
        Some(&patch_mod)
    );
    assert!(pt_snaps.is_empty());

    // Missing referenced module returns NotFound.
    let broken = Profile {
        id: id("broken"),
        name: "Broken".to_owned(),
        notes: None,
        mode: ProfileMode::Composed {
            sources: vec![],
            modules: vec![ModuleRef {
                kind: ModuleKind::Dns,
                id: id("does-not-exist"),
            }],
            inline_patch: None,
        },
    };
    store.save_profile(&broken).unwrap();
    assert!(matches!(
        store.load_compile_inputs(&id("broken")),
        Err(StoreError::NotFound(_))
    ));

    // Deleted / non-existent referenced source returns StoreError::NotFound (never swallowed as MissingSnapshot).
    let broken_src = Profile {
        id: id("broken-src"),
        name: "Broken Source".to_owned(),
        notes: None,
        mode: ProfileMode::Composed {
            sources: vec![id("deleted-source")],
            modules: vec![],
            inline_patch: None,
        },
    };
    store.save_profile(&broken_src).unwrap();
    assert!(matches!(
        store.load_compile_inputs(&id("broken-src")),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn starter_workspace_compiles_roundtrips_and_passes_sing_box_check() {
    let (_tmp, store) = temp_store();
    store.ensure_default_workspace().unwrap();

    let (profile, modules, snapshots) = store.load_compile_inputs(&id("default")).unwrap();
    let compiled = compile_profile(&CompileInput {
        profile: &profile,
        modules: &modules,
        snapshots: &snapshots,
        options: CompileOptions {
            inject_managed_api: false,
            ..Default::default()
        },
    })
    .expect("starter workspace must compile cleanly");

    let compiled_path = store.save_compiled(&compiled).unwrap();
    let reloaded = store
        .load_compiled(&id("default"))
        .unwrap()
        .expect("saved compiled config must load");
    assert_eq!(reloaded, compiled);

    if let Ok(ver) = Command::new("sing-box").arg("version").output()
        && ver.status.success()
    {
        let output = Command::new("sing-box")
            .args(["check", "-c"])
            .arg(&compiled_path)
            .output()
            .expect("run sing-box check");
        assert!(
            output.status.success(),
            "sing-box check failed on compiled starter profile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// Security & Lifecycle Regression Tests (Gate 1 Remediation)
// ---------------------------------------------------------------------------

#[test]
fn default_user_state_dir_matches_daemon_resolution_order() {
    let expected = dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .or_else(dirs::cache_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("sbx");
    assert_eq!(StorePaths::default_user().state_dir, expected);
}

#[test]
fn load_compiled_returns_none_on_sha256_mismatch() {
    let (_tmp, store) = temp_store();
    store.ensure_default_workspace().unwrap();

    let (profile, modules, snapshots) = store.load_compile_inputs(&id("default")).unwrap();
    let compiled = compile_profile(&CompileInput {
        profile: &profile,
        modules: &modules,
        snapshots: &snapshots,
        options: CompileOptions {
            inject_managed_api: false,
            ..Default::default()
        },
    })
    .unwrap();

    let json_path = store.save_compiled(&compiled).unwrap();
    let meta_path = store.compiled_meta_path(&id("default"));
    assert_eq!(
        store.load_compiled(&id("default")).unwrap(),
        Some(compiled.clone())
    );

    // Tamper with compiled JSON content while leaving meta intact -> mismatch detected.
    fs::write(&json_path, r#"{"log":{"level":"error"}}"#).unwrap();
    assert_eq!(store.load_compiled(&id("default")).unwrap(), None);

    // Restore original JSON, then tamper with meta.sha256 -> mismatch detected.
    fs::write(&json_path, &compiled.canonical_json).unwrap();
    let mut meta_val: Value =
        serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    meta_val["sha256"] = Value::String("0".repeat(64));
    fs::write(&meta_path, serde_json::to_string_pretty(&meta_val).unwrap()).unwrap();
    assert_eq!(store.load_compiled(&id("default")).unwrap(), None);
}

#[test]
fn delete_source_removes_orphaned_snapshot() {
    let (_tmp, store) = temp_store();
    let src = Source {
        id: id("sub-1"),
        name: "Sub 1".to_owned(),
        kind: SourceKind::Manual,
        enabled: true,
        notes: None,
    };
    let snap = SourceSnapshot {
        source_id: id("sub-1"),
        fetched_at_unix_ms: 123,
        outbounds: vec![json!({"type": "direct", "tag": "n1"})],
        endpoints: vec![],
        etag: None,
        content_hash: "hash-1".to_owned(),
        subscription_info: None,
    };
    store.save_source(&src).unwrap();
    store.save_snapshot(&snap).unwrap();
    assert_eq!(store.get_snapshot(&id("sub-1")).unwrap(), Some(snap));

    store.delete_source(&id("sub-1")).unwrap();
    assert!(matches!(
        store.get_source(&id("sub-1")),
        Err(StoreError::NotFound(_))
    ));
    assert_eq!(store.get_snapshot(&id("sub-1")).unwrap(), None);
}

#[test]
fn load_compile_inputs_skips_disabled_sources() {
    let (_tmp, store) = temp_store();
    store.ensure_default_workspace().unwrap();

    let enabled_src = Source {
        id: id("enabled-src"),
        name: "Enabled".to_owned(),
        kind: SourceKind::Manual,
        enabled: true,
        notes: None,
    };
    let disabled_src = Source {
        id: id("disabled-src"),
        name: "Disabled".to_owned(),
        kind: SourceKind::Manual,
        enabled: false,
        notes: None,
    };
    store.save_source(&enabled_src).unwrap();
    store.save_source(&disabled_src).unwrap();

    let enabled_snap = SourceSnapshot {
        source_id: id("enabled-src"),
        fetched_at_unix_ms: 100,
        outbounds: vec![json!({
            "type": "socks",
            "tag": "enabled-node",
            "server": "127.0.0.1",
            "server_port": 1080
        })],
        endpoints: vec![],
        etag: None,
        content_hash: "h-enabled".to_owned(),
        subscription_info: None,
    };
    let disabled_snap = SourceSnapshot {
        source_id: id("disabled-src"),
        fetched_at_unix_ms: 200,
        outbounds: vec![json!({
            "type": "socks",
            "tag": "disabled-node",
            "server": "127.0.0.1",
            "server_port": 1081
        })],
        endpoints: vec![],
        etag: None,
        content_hash: "h-disabled".to_owned(),
        subscription_info: None,
    };
    store.save_snapshot(&enabled_snap).unwrap();
    store.save_snapshot(&disabled_snap).unwrap();

    let mut profile = store.get_profile(&id("default")).unwrap();
    let ProfileMode::Composed { sources, .. } = &mut profile.mode else {
        panic!("expected composed profile");
    };
    sources.push(id("enabled-src"));
    sources.push(id("disabled-src"));
    store.save_profile(&profile).unwrap();

    // `load_disabled_sources` reports `disabled-src` on the saved on-disk profile.
    let persisted_profile = store.get_profile(&id("default")).unwrap();
    let disabled_set = store.load_disabled_sources(&persisted_profile).unwrap();
    assert!(disabled_set.contains(&id("disabled-src")));
    assert!(!disabled_set.contains(&id("enabled-src")));

    let (loaded_profile, modules, snapshots) = store.load_compile_inputs(&id("default")).unwrap();
    assert!(snapshots.contains_key(&id("enabled-src")));
    assert!(!snapshots.contains_key(&id("disabled-src")));
    assert_eq!(snapshots.get(&id("enabled-src")), Some(&enabled_snap));

    // End-to-end compilation via `load_compile_inputs` + `CompileOptions::default()` succeeds!
    let compiled = compile_profile(&CompileInput {
        profile: &loaded_profile,
        modules: &modules,
        snapshots: &snapshots,
        options: CompileOptions::default(),
    })
    .expect("compile_profile must succeed when a linked Source is disabled");

    let ob_tags: Vec<&str> = compiled.json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["tag"].as_str().unwrap())
        .collect();
    assert!(ob_tags.contains(&"enabled-src/enabled-node"));
    assert!(!ob_tags.contains(&"disabled-src/disabled-node"));

    // End-to-end compilation using raw persisted profile + `CompileOptions.disabled_sources` also succeeds identically!
    let compiled_via_opts = compile_profile(&CompileInput {
        profile: &persisted_profile,
        modules: &modules,
        snapshots: &snapshots,
        options: CompileOptions {
            disabled_sources: disabled_set,
            ..Default::default()
        },
    })
    .expect("compile_profile with disabled_sources must succeed");
    assert_eq!(compiled_via_opts.canonical_json, compiled.canonical_json);
}

#[test]
fn c9_referential_integrity_profile_cleanup_and_jsonc_trailing_commas() {
    let (_tmp, store) = temp_store();
    store.ensure_default_workspace().unwrap();

    // 1. JSONC trailing commas before `}` and `]` (including before comments) work across store files & raw modules.
    let trailing_comma_module = r#"{
  // Comment with trailing commas everywhere
  "id": "dns-tc",
  "name": "Trailing Comma DNS",
  "kind": "dns",
  "data": {
    "servers": [
      {
        "type": "local",
        "tag": "dns-local", // trailing comma before comment
      },
    ],
    "final_server": "dns-local",
  },
}
"#;
    let saved_mod = store
        .write_module_raw(ModuleKind::Dns, &id("dns-tc"), trailing_comma_module)
        .expect("write_module_raw must accept JSONC trailing commas");
    assert_eq!(saved_mod.name, "Trailing Comma DNS");
    assert_eq!(
        store.get_module(ModuleKind::Dns, &id("dns-tc")).unwrap(),
        saved_mod
    );

    // Invalid commas (`[,]`, `{,}`, `[1,,]`, `{"a":,}`) must still be rejected!
    for bad in ["[,]", "{,}", "[1,,]", r#"{"a":,}"#] {
        let stripped = strip_jsonc_comments(bad);
        assert!(
            serde_json::from_str::<Value>(&stripped).is_err(),
            "invalid JSON `{bad}` must remain invalid after strip_jsonc_comments"
        );
    }

    // 2. Referential integrity: `delete_source` and `delete_module` return `StoreError::InUse` when referenced.
    let src = Source {
        id: id("linked-src"),
        name: "Linked".to_owned(),
        kind: SourceKind::Manual,
        enabled: true,
        notes: None,
    };
    store.save_source(&src).unwrap();
    store
        .save_snapshot(&SourceSnapshot {
            source_id: id("linked-src"),
            fetched_at_unix_ms: 1,
            outbounds: vec![],
            endpoints: vec![],
            etag: None,
            content_hash: "h".to_owned(),
        subscription_info: None,
        })
        .unwrap();

    let mut default_prof = store.get_profile(&id("default")).unwrap();
    if let ProfileMode::Composed { sources, .. } = &mut default_prof.mode {
        sources.push(id("linked-src"));
    }
    store.save_profile(&default_prof).unwrap();

    let overlay_prof = Profile {
        id: id("pt-with-overlay"),
        name: "Passthrough With Overlay".to_owned(),
        notes: None,
        mode: ProfileMode::Passthrough {
            config: json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
            overlay_modules: vec![ModuleRef {
                kind: ModuleKind::Dns,
                id: id("dns-tc"),
            }],
        },
    };
    store.save_profile(&overlay_prof).unwrap();

    assert!(matches!(
        store.delete_source(&id("linked-src")),
        Err(StoreError::InUse { ref profiles, .. }) if profiles == &vec!["default".to_owned()]
    ));
    // Source and snapshot must still exist!
    assert!(store.get_source(&id("linked-src")).is_ok());
    assert!(store.get_snapshot(&id("linked-src")).unwrap().is_some());

    // Referenced by Composed profile (`default`)
    assert!(matches!(
        store.delete_module(ModuleKind::Ingress, &id("mixed-default")),
        Err(StoreError::InUse { ref profiles, .. }) if profiles == &vec!["default".to_owned()]
    ));
    // Referenced by Passthrough `overlay_modules` (`pt-with-overlay`)
    assert!(matches!(
        store.delete_module(ModuleKind::Dns, &id("dns-tc")),
        Err(StoreError::InUse { ref profiles, .. }) if profiles == &vec!["pt-with-overlay".to_owned()]
    ));
    // Unreferenced module (`ingress/tun-default`) can be deleted cleanly!
    store
        .delete_module(ModuleKind::Ingress, &id("tun-default"))
        .unwrap();

    // 3. `delete_profile` deletes `compiled/<id>.*` artifacts and clears matching `settings.active_profile_id`
    //    without touching sibling dotted profile artifacts!
    let sibling_prof = Profile {
        id: id("default.v2"),
        name: "Default V2".to_owned(),
        notes: None,
        mode: ProfileMode::Passthrough {
            config: json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
            overlay_modules: vec![],
        },
    };
    store.save_profile(&sibling_prof).unwrap();

    let (loaded_def, def_mods, def_snaps) = store.load_compile_inputs(&id("default")).unwrap();
    let compiled_def = compile_profile(&CompileInput {
        profile: &loaded_def,
        modules: &def_mods,
        snapshots: &def_snaps,
        options: CompileOptions::default(),
    })
    .unwrap();
    store.save_compiled(&compiled_def).unwrap();

    let compiled_sib = compile_profile(&CompileInput {
        profile: &sibling_prof,
        modules: &BTreeMap::new(),
        snapshots: &BTreeMap::new(),
        options: CompileOptions::default(),
    })
    .unwrap();
    store.save_compiled(&compiled_sib).unwrap();

    assert!(store.compiled_config_path(&id("default")).is_file());
    assert!(store.compiled_meta_path(&id("default")).is_file());
    assert_eq!(
        store.load_settings().unwrap().active_profile_id,
        Some(id("default"))
    );

    // Deleting non-active `pt-with-overlay` keeps `active_profile_id == Some("default")`
    // and frees `dns/dns-tc` to be deleted!
    store.delete_profile(&id("pt-with-overlay")).unwrap();
    assert_eq!(
        store.load_settings().unwrap().active_profile_id,
        Some(id("default"))
    );
    store.delete_module(ModuleKind::Dns, &id("dns-tc")).unwrap();

    // Deleting active `default` clears `active_profile_id`, deletes `compiled/default.{json,meta.json}`,
    // preserves `compiled/default.v2.{json,meta.json}`, and frees `linked-src`!
    store.delete_profile(&id("default")).unwrap();
    assert_eq!(store.load_settings().unwrap().active_profile_id, None);
    assert!(!store.compiled_config_path(&id("default")).exists());
    assert!(!store.compiled_meta_path(&id("default")).exists());
    assert_eq!(store.load_compiled(&id("default")).unwrap(), None);
    assert!(store.compiled_config_path(&id("default.v2")).is_file());
    assert!(store.compiled_meta_path(&id("default.v2")).is_file());

    store.delete_source(&id("linked-src")).unwrap();
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_module_file_across_read_write_list_and_delete() {
    use std::io::ErrorKind;
    use std::os::unix::fs::symlink;

    let (tmp, store) = temp_store();
    let outside_file = tmp.path().join("outside-secret.json");
    let outside_content = r#"{"id":"evil","name":"Outside","kind":"dns","data":{"servers":[]}}"#;
    fs::write(&outside_file, outside_content).unwrap();

    let dns_dir = store.modules_dir(ModuleKind::Dns);
    fs::create_dir_all(&dns_dir).unwrap();
    let link_path = store.module_path(ModuleKind::Dns, &id("evil"));
    symlink(&outside_file, &link_path).unwrap();

    assert!(matches!(
        store.get_module(ModuleKind::Dns, &id("evil")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.read_module_raw(ModuleKind::Dns, &id("evil")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.list_modules(Some(ModuleKind::Dns)),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.write_module_raw(ModuleKind::Dns, &id("evil"), outside_content),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));

    let evil_mod = Module {
        id: id("evil"),
        name: "Overwrite Attempt".to_owned(),
        notes: None,
        payload: ModulePayload::Dns(DnsModule {
            servers: vec![],
            rules: vec![],
            final_server: None,
            options: Map::new(),
        }),
    };
    assert!(matches!(
        store.save_module(&evil_mod),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.delete_module(ModuleKind::Dns, &id("evil")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));

    // Outside file must remain completely untouched.
    assert_eq!(fs::read_to_string(&outside_file).unwrap(), outside_content);
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_subdirectory_for_write_read_list_and_delete() {
    use std::io::ErrorKind;
    use std::os::unix::fs::symlink;

    let (tmp, store) = temp_store();
    let outside_dir = tmp.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    let victim_file = outside_dir.join("victim.json");
    let victim_raw = r#"{"id":"victim","name":"Victim","kind":"routing","data":{"rules":[]}}"#;
    fs::write(&victim_file, victim_raw).unwrap();

    // Symlink config/modules/routing -> outside_dir
    let modules_parent = store.config_dir().join("modules");
    fs::create_dir_all(&modules_parent).unwrap();
    symlink(&outside_dir, store.modules_dir(ModuleKind::Routing)).unwrap();

    let routing_mod = Module {
        id: id("victim"),
        name: "Injected".to_owned(),
        notes: None,
        payload: ModulePayload::Routing(RoutingModule {
            rules: vec![],
            rule_set: vec![],
            final_outbound: None,
            options: Map::new(),
        }),
    };

    assert!(matches!(
        store.save_module(&routing_mod),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.write_module_raw(ModuleKind::Routing, &id("victim"), victim_raw),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.delete_module(ModuleKind::Routing, &id("victim")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.get_module(ModuleKind::Routing, &id("victim")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.read_module_raw(ModuleKind::Routing, &id("victim")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.list_modules(Some(ModuleKind::Routing)),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));

    // Also reject symlinked state subdirectory (state/snapshots -> outside_dir).
    fs::create_dir_all(store.state_dir()).unwrap();
    symlink(&outside_dir, store.snapshots_dir()).unwrap();
    let snap = SourceSnapshot {
        source_id: id("victim"),
        fetched_at_unix_ms: 1,
        outbounds: vec![],
        endpoints: vec![],
        etag: None,
        content_hash: "h".to_owned(),
        subscription_info: None,
    };
    assert!(matches!(
        store.save_snapshot(&snap),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));
    assert!(matches!(
        store.delete_snapshot(&id("victim")),
        Err(StoreError::Io { ref source, .. }) if source.kind() == ErrorKind::PermissionDenied
    ));

    // Victim file outside the store must remain intact.
    assert_eq!(fs::read_to_string(&victim_file).unwrap(), victim_raw);
}

#[cfg(unix)]
#[test]
fn persisted_files_have_0600_and_created_dirs_have_0700_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, store) = temp_store();
    store.ensure_default_workspace().unwrap();

    let src = Source {
        id: id("priv-src"),
        name: "Private".to_owned(),
        kind: SourceKind::Manual,
        enabled: true,
        notes: None,
    };
    store.save_source(&src).unwrap();

    let snap = SourceSnapshot {
        source_id: id("priv-src"),
        fetched_at_unix_ms: 1,
        outbounds: vec![],
        endpoints: vec![],
        etag: None,
        content_hash: "h".to_owned(),
        subscription_info: None,
    };
    store.save_snapshot(&snap).unwrap();

    let (profile, modules, snapshots) = store.load_compile_inputs(&id("default")).unwrap();
    let compiled = compile_profile(&CompileInput {
        profile: &profile,
        modules: &modules,
        snapshots: &snapshots,
        options: CompileOptions {
            inject_managed_api: false,
            ..Default::default()
        },
    })
    .unwrap();
    store.save_compiled(&compiled).unwrap();

    let expected_files = [
        store.settings_path(),
        store.source_path(&id("priv-src")),
        store.module_path(ModuleKind::Ingress, &id("mixed-default")),
        store.profile_path(&id("default")),
        store.snapshot_path(&id("priv-src")),
        store.compiled_config_path(&id("default")),
        store.compiled_meta_path(&id("default")),
    ];
    for file_path in expected_files {
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected 0o600 on {}, got {:o}",
            file_path.display(),
            mode
        );
    }

    let expected_dirs = [
        store.config_dir().to_path_buf(),
        store.state_dir().to_path_buf(),
        store.sources_dir(),
        store.config_dir().join("modules"),
        store.modules_dir(ModuleKind::Ingress),
        store.profiles_dir(),
        store.snapshots_dir(),
        store.compiled_dir(),
    ];
    for dir_path in expected_dirs {
        let mode = fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o700,
            "expected 0o700 on {}, got {:o}",
            dir_path.display(),
            mode
        );
    }
}
