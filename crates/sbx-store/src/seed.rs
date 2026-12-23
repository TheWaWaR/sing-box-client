//! Starter sing-box >= 1.14 workspace seeding.

use sbx_core::{
    DnsModule, EntityId, GroupKind, GroupSpec, GroupsModule, InfraModule, IngressModule, Module,
    ModuleKind, ModulePayload, ModuleRef, NodeFilter, Profile, ProfileMode, RoutingModule,
    SystemProxyIntent,
};
use serde_json::{Map, Value, json};

use crate::{StoreError, WorkspaceStore};

fn entity_id(raw: &str) -> EntityId {
    EntityId::new(raw).expect("valid constant entity id")
}

pub(crate) fn ensure_default_workspace(store: &WorkspaceStore) -> Result<(), StoreError> {
    if !store.list_profiles()?.is_empty() {
        return Ok(());
    }

    let default_id = entity_id("default");
    let mixed_id = entity_id("mixed-default");
    let tun_id = entity_id("tun-default");

    let starter_modules = vec![
        Module {
            id: mixed_id.clone(),
            name: "Mixed Proxy (127.0.0.1:7890)".to_owned(),
            notes: Some("Local HTTP/SOCKS5 mixed inbound.".to_owned()),
            payload: ModulePayload::Ingress(IngressModule {
                inbounds: vec![json!({
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 7890
                })],
                system_proxy: Some(SystemProxyIntent {
                    enabled: false,
                    host: "127.0.0.1".to_owned(),
                    port: 7890,
                    bypass_domains: vec![
                        "localhost".to_owned(),
                        "127.0.0.0/8".to_owned(),
                        "::1".to_owned(),
                    ],
                }),
            }),
        },
        Module {
            id: tun_id,
            name: "TUN (Default)".to_owned(),
            notes: Some(
                "Native sing-box >= 1.14 TUN inbound (requires elevated daemon privileges)."
                    .to_owned(),
            ),
            payload: ModulePayload::Ingress(IngressModule {
                inbounds: vec![json!({
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30"],
                    "auto_route": true,
                    "strict_route": true
                })],
                system_proxy: None,
            }),
        },
        Module {
            id: default_id.clone(),
            name: "Default Groups".to_owned(),
            notes: Some(
                "Direct outbound and proxy selector matching all attached sources.".to_owned(),
            ),
            payload: ModulePayload::Groups(GroupsModule {
                groups: vec![GroupSpec {
                    tag: "proxy".to_owned(),
                    kind: GroupKind::Selector,
                    explicit_members: Vec::new(),
                    filters: vec![NodeFilter::default()],
                    default: None,
                    interrupt_exist_connections: Some(true),
                    url: None,
                    interval: None,
                    tolerance: None,
                    idle_timeout: None,
                    empty_fallback: Some("direct".to_owned()),
                }],
                detour_bindings: Vec::new(),
                extra_outbounds: vec![json!({
                    "type": "direct",
                    "tag": "direct"
                })],
                extra_endpoints: Vec::new(),
            }),
        },
        {
            let mut options = Map::new();
            options.insert(
                "default_domain_resolver".to_owned(),
                Value::String("dns-local".to_owned()),
            );
            Module {
                id: default_id.clone(),
                name: "Default Routing".to_owned(),
                notes: Some(
                    "Modern sing-box >= 1.14 rule actions with private IP direct bypass."
                        .to_owned(),
                ),
                payload: ModulePayload::Routing(RoutingModule {
                    rules: vec![
                        json!({ "action": "sniff" }),
                        json!({ "protocol": "dns", "action": "hijack-dns" }),
                        json!({ "ip_is_private": true, "outbound": "direct" }),
                    ],
                    rule_set: Vec::new(),
                    final_outbound: Some("proxy".to_owned()),
                    options,
                }),
            }
        },
        Module {
            id: default_id.clone(),
            name: "Default DNS".to_owned(),
            notes: Some("Modern sing-box >= 1.14 typed local and HTTPS DNS servers.".to_owned()),
            payload: ModulePayload::Dns(DnsModule {
                servers: vec![
                    json!({
                        "type": "local",
                        "tag": "dns-local"
                    }),
                    json!({
                        "type": "https",
                        "tag": "dns-remote",
                        "server": "1.1.1.1",
                        "server_port": 443,
                        "path": "/dns-query"
                    }),
                ],
                rules: Vec::new(),
                final_server: Some("dns-remote".to_owned()),
                options: Map::new(),
            }),
        },
        Module {
            id: default_id.clone(),
            name: "Default Infrastructure".to_owned(),
            notes: Some("Info-level logging and persistent cache file.".to_owned()),
            payload: ModulePayload::Infra(InfraModule {
                log: Some(json!({
                    "level": "info"
                })),
                ntp: None,
                certificate: None,
                certificate_providers: Vec::new(),
                http_clients: Vec::new(),
                network_namespaces: Vec::new(),
                cache_file: Some(json!({
                    "enabled": true
                })),
                services: Vec::new(),
                experimental_extra: Map::new(),
            }),
        },
    ];

    for module in &starter_modules {
        let path = store.module_path(module.kind(), &module.id);
        crate::atomic::validate_path_within_root(store.config_dir(), &path)?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                store.save_module(module)?;
            }
            Err(source) => {
                return Err(StoreError::Io { path, source });
            }
        }
    }

    let profile = Profile {
        id: default_id.clone(),
        name: "Default".to_owned(),
        notes: Some("Starter composed profile using local mixed ingress.".to_owned()),
        mode: ProfileMode::Composed {
            sources: Vec::new(),
            modules: vec![
                ModuleRef {
                    kind: ModuleKind::Ingress,
                    id: mixed_id,
                },
                ModuleRef {
                    kind: ModuleKind::Groups,
                    id: default_id.clone(),
                },
                ModuleRef {
                    kind: ModuleKind::Routing,
                    id: default_id.clone(),
                },
                ModuleRef {
                    kind: ModuleKind::Dns,
                    id: default_id.clone(),
                },
                ModuleRef {
                    kind: ModuleKind::Infra,
                    id: default_id.clone(),
                },
            ],
            inline_patch: None,
        },
    };
    store.save_profile(&profile)?;

    let mut settings = store.load_settings()?;
    settings.active_profile_id = Some(default_id);
    store.save_settings(&settings)?;

    Ok(())
}
