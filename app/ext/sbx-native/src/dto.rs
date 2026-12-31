//! Typed JS DTOs (`#[derive(JsObject)]`) and protobuf-to-JSON serialization helpers.

use nsh_core::prelude::*;
use sbx_proto::sbxd::{
    BinaryInfo, BinaryInstallProgress, BinaryList, DaemonInfo, InstanceState, InstanceStatus,
    PrivilegeMode, ServiceInstallStatus, SystemProxyState,
};
use sbx_proto::singbox::{
    ClashMode, ClashModeStatus, Connection, ConnectionEvent, ConnectionEventType, ConnectionEvents,
    Group, GroupItem, Groups, Log, LogLevel, NetworkQualityTestProgress, ProcessInfo, Status,
    StunTestProgress, TailscaleEndpointStatus, TailscalePeer, TailscaleStatusUpdate,
    TailscaleUserGroup, Version, VpnAuthChallenge, VpnAuthForm, VpnAuthFormChoice,
    VpnAuthFormField, VpnBrowserCallback, VpnBrowserCookies, VpnBrowserHeaders, VpnBrowserRequest,
    VpnEndpointStatus, VpnStatusUpdate, VpnTunnelInfo, vpn_auth_challenge, vpn_browser_request,
};
use serde_json::{Value, json};

/// Filesystem paths for the active `sbx` configuration and state workspace.
#[derive(Debug, Clone, JsObject)]
pub struct WorkspacePathsJs {
    /// Directory containing git-friendly JSON/JSONC configuration files.
    pub config_dir: String,
    /// Directory containing cached snapshots, compiled outputs, binaries, logs, and runtime state.
    pub state_dir: String,
    /// Path to `settings.json`.
    pub settings_path: String,
    /// Path to the `sources/` configuration directory.
    pub sources_dir: String,
    /// Path to the `profiles/` configuration directory.
    pub profiles_dir: String,
    /// Path to the `compiled/` state directory.
    pub compiled_dir: String,
    /// Path to the daemon-managed `bins/` directory.
    pub bins_dir: String,
    /// Path to the `logs/` state directory.
    pub logs_dir: String,
    /// Platform default IPC socket or named pipe path for user-mode `sbxd`.
    pub default_socket_path: String,
}

/// Summary returned after importing or refreshing nodes for a Source.
#[derive(Debug, Clone, JsObject)]
pub struct ImportResultJs {
    /// Target Source identifier.
    pub source_id: String,
    /// Detected source format (e.g. `sing-box-json`, `clash-yaml`, `uri-list`, `not-modified`).
    pub format: String,
    /// Number of imported sing-box outbounds.
    pub outbounds_count: u32,
    /// Number of imported sing-box endpoints.
    pub endpoints_count: u32,
    /// Non-fatal importer warnings.
    pub warnings: Vec<String>,
    /// Deterministic lowercase SHA-256 content digest of the snapshot.
    pub content_hash: String,
    /// Snapshot timestamp in Unix epoch milliseconds.
    pub fetched_at_unix_ms: i64,
    /// True when the remote server responded with HTTP 304 Not Modified via `ETag`.
    pub not_modified: bool,
    /// Optional JSON-serialized `SubscriptionUserInfo` parsed from response headers.
    pub subscription_info_json: Option<String>,
}

/// Result of compiling a Profile into a deterministic sing-box configuration.
#[derive(Debug, Clone, JsObject)]
pub struct CompileResultJs {
    /// Identifier of the compiled Profile.
    pub profile_id: String,
    /// Canonical pretty-printed sing-box configuration JSON.
    pub canonical_json: String,
    /// Previously compiled canonical JSON on disk, if any, for UI diffing.
    pub previous_json: Option<String>,
    /// Deterministic lowercase SHA-256 hex digest of `canonical_json`.
    pub sha256: String,
    /// JSON-serialized `SourceMap` mapping RFC 6901 JSON Pointers to originating entities.
    pub source_map_json: String,
    /// JSON-serialized array of `CompileDiagnostic` items.
    pub diagnostics_json: String,
    /// JSON-serialized `SystemProxyIntent` derived from Ingress modules, if any.
    pub system_proxy_intent_json: Option<String>,
    /// Whether the compiled configuration includes a TUN inbound.
    pub has_tun: bool,
    /// Path where the compiled configuration JSON was persisted.
    pub compiled_path: String,
}

/// Result of validating a compiled sing-box configuration against Tier 3 guardrails and `sing-box check`.
#[derive(Debug, Clone, JsObject)]
pub struct CheckResultJs {
    /// Whether all Tier 3 deprecation checks and `sing-box check` passed.
    pub ok: bool,
    /// Standard output from `sing-box check`.
    pub stdout: String,
    /// Standard error from `sing-box check`.
    pub stderr: String,
    /// Concise summary of validation errors, empty when `ok` is true.
    pub error_summary: String,
    /// JSON-serialized array of Tier 3 deprecated `SchemaIssue` objects.
    pub deprecated_issues_json: String,
    /// True when `DaemonService.CheckConfig` executed the check; false when a local fallback binary was used.
    pub used_daemon: bool,
    /// Probed `sing-box` version string when local binary probing was performed.
    pub binary_version: Option<String>,
}

/// Connection status for a Local (`sbxd`) or Remote (`sing-box` API) Target.
#[derive(Debug, Clone, JsObject)]
pub struct TargetStatusJs {
    /// Target identifier from workspace settings.
    pub target_id: String,
    /// Display name of the Target.
    pub target_name: String,
    /// Target kind: `"local"` or `"remote"`.
    pub target_kind: String,
    /// True when the transport connection succeeded.
    pub connected: bool,
    /// True when `DaemonService` (`sbxd`) is reachable on this Target.
    pub daemon_available: bool,
    /// True when a live `sing-box` `StartedService` API is reachable on this Target.
    pub instance_available: bool,
    /// Socket or named pipe path for a Local Target.
    pub socket_path: Option<String>,
    /// Endpoint URL for a Remote Target.
    pub remote_url: Option<String>,
    /// Additional human-readable connection or status note.
    pub detail: Option<String>,
}

/// Result of a daemon lifecycle mutation (`startProfile`, `reloadProfile`, `stopInstance`).
#[derive(Debug, Clone, JsObject)]
pub struct ActionResultJs {
    /// Whether the daemon accepted and completed the requested lifecycle action.
    pub ok: bool,
    /// Human-readable status or error message.
    pub message: String,
    /// JSON-serialized `InstanceState` returned by the daemon, if present.
    pub state_json: Option<String>,
}

// ---------------------------------------------------------------------------
// Protobuf -> JSON conversion helpers
// ---------------------------------------------------------------------------

pub(crate) fn privilege_mode_str(mode: i32) -> &'static str {
    match PrivilegeMode::try_from(mode).unwrap_or(PrivilegeMode::Unspecified) {
        PrivilegeMode::User => "user",
        PrivilegeMode::System => "system",
        PrivilegeMode::Unspecified => "unspecified",
    }
}

pub(crate) fn instance_status_str(status: i32) -> &'static str {
    match InstanceStatus::try_from(status).unwrap_or(InstanceStatus::Unspecified) {
        InstanceStatus::Stopped => "stopped",
        InstanceStatus::Starting => "starting",
        InstanceStatus::Running => "running",
        InstanceStatus::Reloading => "reloading",
        InstanceStatus::Failed => "failed",
        InstanceStatus::Unspecified => "unspecified",
    }
}

pub(crate) fn binary_info_to_value(b: &BinaryInfo) -> Value {
    json!({
        "path": b.path,
        "version": b.version,
        "tags": b.tags,
        "allowlisted": b.allowlisted,
        "managed": b.managed,
        "active": b.active,
        "versionSupported": b.version_supported,
    })
}

pub(crate) fn binary_list_to_value(list: &BinaryList) -> Value {
    Value::Array(list.binaries.iter().map(binary_info_to_value).collect())
}

pub(crate) fn binary_install_progress_to_value(p: &BinaryInstallProgress) -> Value {
    json!({
        "stage": p.stage,
        "downloadedBytes": p.downloaded_bytes,
        "totalBytes": p.total_bytes,
        "done": p.done,
        "error": p.error,
        "installed": p.installed.as_ref().map(binary_info_to_value),
    })
}

pub(crate) fn daemon_info_to_value(info: &DaemonInfo) -> Value {
    json!({
        "daemonVersion": info.daemon_version,
        "privilegeMode": privilege_mode_str(info.privilege_mode),
        "os": info.os,
        "arch": info.arch,
        "socketPath": info.socket_path,
        "activeBinary": info.active_binary.as_ref().map(binary_info_to_value),
    })
}

pub(crate) fn instance_state_to_value(state: &InstanceState) -> Value {
    json!({
        "status": instance_status_str(state.status),
        "profileId": state.profile_id,
        "compiledHash": state.compiled_hash,
        "pid": state.pid,
        "startedAtUnixMs": state.started_at_unix_ms,
        "tunActive": state.tun_active,
        "systemProxyEnabled": state.system_proxy_enabled,
        "lastError": state.last_error,
        "rolledBack": state.rolled_back,
    })
}

pub(crate) fn system_proxy_state_to_value(state: &SystemProxyState) -> Value {
    json!({
        "supported": state.supported,
        "enabled": state.enabled,
        "host": state.host,
        "port": state.port,
        "bypassDomains": state.bypass_domains,
        "backend": state.backend,
    })
}

pub(crate) fn service_install_status_to_value(status: &ServiceInstallStatus) -> Value {
    json!({
        "supported": status.supported,
        "installed": status.installed,
        "running": status.running,
        "backend": status.backend,
        "detail": status.detail,
    })
}

pub(crate) fn version_to_value(v: &Version) -> Value {
    json!({
        "version": v.version,
        "apiVersion": v.api_version,
    })
}

pub(crate) fn clash_mode_status_to_value(s: &ClashModeStatus) -> Value {
    json!({
        "modeList": s.mode_list,
        "currentMode": s.current_mode,
    })
}

pub(crate) fn clash_mode_to_value(m: &ClashMode) -> Value {
    json!({
        "mode": m.mode,
    })
}

pub(crate) fn status_to_value(s: &Status) -> Value {
    json!({
        "memory": s.memory,
        "goroutines": s.goroutines,
        "connectionsIn": s.connections_in,
        "connectionsOut": s.connections_out,
        "trafficAvailable": s.traffic_available,
        "uplink": s.uplink,
        "downlink": s.downlink,
        "uplinkTotal": s.uplink_total,
        "downlinkTotal": s.downlink_total,
    })
}

fn group_item_to_value(item: &GroupItem) -> Value {
    json!({
        "tag": item.tag,
        "type": item.r#type,
        "urlTestTime": item.url_test_time,
        "urlTestDelay": item.url_test_delay,
    })
}

fn group_to_value(g: &Group) -> Value {
    json!({
        "tag": g.tag,
        "type": g.r#type,
        "selectable": g.selectable,
        "selected": g.selected,
        "isExpand": g.is_expand,
        "items": g.items.iter().map(group_item_to_value).collect::<Vec<_>>(),
    })
}

pub(crate) fn groups_to_value(groups: &Groups) -> Value {
    json!({
        "groups": groups.group.iter().map(group_to_value).collect::<Vec<_>>(),
    })
}

fn log_level_str(level: i32) -> &'static str {
    match LogLevel::try_from(level).unwrap_or(LogLevel::Info) {
        LogLevel::Panic => "panic",
        LogLevel::Fatal => "fatal",
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
        LogLevel::Trace => "trace",
    }
}

pub(crate) fn log_to_value(log: &Log) -> Value {
    json!({
        "reset": log.reset,
        "defaultLevel": log.default_level.map(log_level_str),
        "messages": log.messages.iter().map(|m| json!({
            "level": log_level_str(m.level),
            "message": m.message,
        })).collect::<Vec<_>>(),
    })
}

fn process_info_to_value(p: &ProcessInfo) -> Value {
    json!({
        "processId": p.process_id,
        "userId": p.user_id,
        "userName": p.user_name,
        "processPath": p.process_path,
        "packageNames": p.package_names,
    })
}

fn connection_to_value(c: &Connection) -> Value {
    json!({
        "id": c.id,
        "inbound": c.inbound,
        "inboundType": c.inbound_type,
        "ipVersion": c.ip_version,
        "network": c.network,
        "source": c.source,
        "destination": c.destination,
        "domain": c.domain,
        "protocol": c.protocol,
        "user": c.user,
        "fromOutbound": c.from_outbound,
        "createdAt": c.created_at,
        "closedAt": c.closed_at,
        "uplink": c.uplink,
        "downlink": c.downlink,
        "uplinkTotal": c.uplink_total,
        "downlinkTotal": c.downlink_total,
        "rule": c.rule,
        "outbound": c.outbound,
        "outboundType": c.outbound_type,
        "chainList": c.chain_list,
        "processInfo": c.process_info.as_ref().map(process_info_to_value),
    })
}

fn connection_event_type_str(t: i32) -> &'static str {
    match ConnectionEventType::try_from(t).unwrap_or(ConnectionEventType::ConnectionEventUpdate) {
        ConnectionEventType::ConnectionEventNew => "new",
        ConnectionEventType::ConnectionEventUpdate => "update",
        ConnectionEventType::ConnectionEventClosed => "closed",
    }
}

fn connection_event_to_value(e: &ConnectionEvent) -> Value {
    json!({
        "type": connection_event_type_str(e.r#type),
        "id": e.id,
        "connection": e.connection.as_ref().map(connection_to_value),
        "uplinkDelta": e.uplink_delta,
        "downlinkDelta": e.downlink_delta,
        "closedAt": e.closed_at,
    })
}

pub(crate) fn connection_events_to_value(ev: &ConnectionEvents) -> Value {
    json!({
        "reset": ev.reset,
        "events": ev.events.iter().map(connection_event_to_value).collect::<Vec<_>>(),
    })
}

pub(crate) fn stun_phase_str(phase: i32) -> &'static str {
    // Matches sing-box `common/stun/stun.go`:
    // PhaseBinding=0, PhaseNATMapping=1, PhaseNATFiltering=2, PhaseDone=3.
    match phase {
        0 => "binding",
        1 => "nat_mapping",
        2 => "nat_filtering",
        3 => "done",
        _ => "unknown",
    }
}

pub(crate) fn stun_nat_mapping_str(mapping: i32) -> &'static str {
    // Matches sing-box `common/stun/stun.go`:
    // 0=Unknown, 1=reserved, 2=EndpointIndependent, 3=AddressDependent, 4=AddressAndPortDependent.
    match mapping {
        2 => "Endpoint Independent",
        3 => "Address Dependent",
        4 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

pub(crate) fn stun_nat_filtering_str(filtering: i32) -> &'static str {
    // Matches sing-box `common/stun/stun.go`:
    // 0=Unknown, 1=EndpointIndependent, 2=AddressDependent, 3=AddressAndPortDependent.
    match filtering {
        1 => "Endpoint Independent",
        2 => "Address Dependent",
        3 => "Address and Port Dependent",
        _ => "Unknown",
    }
}

pub(crate) fn network_quality_phase_str(phase: i32) -> &'static str {
    // Matches sing-box `common/networkquality/networkquality.go`:
    // PhaseIdle=0, PhaseDownload=1, PhaseUpload=2, PhaseDone=3.
    match phase {
        0 => "idle",
        1 => "download",
        2 => "upload",
        3 => "done",
        _ => "unknown",
    }
}

pub(crate) fn stun_progress_to_value(p: &StunTestProgress) -> Value {
    json!({
        "phase": stun_phase_str(p.phase),
        "externalAddr": p.external_addr,
        "latencyMs": p.latency_ms,
        "natMapping": stun_nat_mapping_str(p.nat_mapping),
        "natFiltering": stun_nat_filtering_str(p.nat_filtering),
        "isFinal": p.is_final,
        "error": p.error,
        "natTypeSupported": p.nat_type_supported,
    })
}

pub(crate) fn network_quality_progress_to_value(p: &NetworkQualityTestProgress) -> Value {
    json!({
        "phase": network_quality_phase_str(p.phase),
        "downloadCapacity": p.download_capacity,
        "uploadCapacity": p.upload_capacity,
        "downloadRpm": p.download_rpm,
        "uploadRpm": p.upload_rpm,
        "idleLatencyMs": p.idle_latency_ms,
        "elapsedMs": p.elapsed_ms,
        "isFinal": p.is_final,
        "error": p.error,
        "downloadCapacityAccuracy": p.download_capacity_accuracy,
        "uploadCapacityAccuracy": p.upload_capacity_accuracy,
        "downloadRpmAccuracy": p.download_rpm_accuracy,
        "uploadRpmAccuracy": p.upload_rpm_accuracy,
    })
}

fn tailscale_peer_to_value(p: &TailscalePeer) -> Value {
    json!({
        "hostName": p.host_name,
        "dnsName": p.dns_name,
        "os": p.os,
        "tailscaleIps": p.tailscale_i_ps,
        "online": p.online,
        "exitNode": p.exit_node,
        "exitNodeOption": p.exit_node_option,
        "active": p.active,
        "rxBytes": p.rx_bytes,
        "txBytes": p.tx_bytes,
        "keyExpiry": p.key_expiry,
        "stableId": p.stable_id,
        "expired": p.expired,
        "sshHostKeys": p.ssh_host_keys,
        "shareeNode": p.sharee_node,
        "lastSeen": p.last_seen,
        "canReceiveFiles": p.can_receive_files,
    })
}

fn tailscale_user_group_to_value(g: &TailscaleUserGroup) -> Value {
    json!({
        "userId": g.user_id,
        "loginName": g.login_name,
        "displayName": g.display_name,
        "profilePicUrl": g.profile_pic_url,
        "peers": g.peers.iter().map(tailscale_peer_to_value).collect::<Vec<_>>(),
    })
}

fn tailscale_endpoint_to_value(e: &TailscaleEndpointStatus) -> Value {
    json!({
        "endpointTag": e.endpoint_tag,
        "backendState": e.backend_state,
        "stateText": e.state_text,
        "authUrl": e.auth_url,
        "networkName": e.network_name,
        "magicDnsSuffix": e.magic_dns_suffix,
        "self": e.self_.as_ref().map(tailscale_peer_to_value),
        "userGroups": e.user_groups.iter().map(tailscale_user_group_to_value).collect::<Vec<_>>(),
        "exitNode": e.exit_node.as_ref().map(tailscale_peer_to_value),
        "keyAuth": e.key_auth,
        "canShareFiles": e.can_share_files,
        "waitingFileCount": e.waiting_file_count,
        "receivingFileCount": e.receiving_file_count,
        "unreadFileCount": e.unread_file_count,
        "certDomains": e.cert_domains,
    })
}

pub(crate) fn tailscale_status_to_value(update: &TailscaleStatusUpdate) -> Value {
    json!({
        "endpoints": update.endpoints.iter().map(tailscale_endpoint_to_value).collect::<Vec<_>>(),
    })
}

fn vpn_tunnel_info_to_value(t: &VpnTunnelInfo) -> Value {
    json!({
        "server": t.server,
        "transport": t.transport,
        "network": t.network,
        "flavor": t.flavor,
        "cipher": t.cipher,
        "authMethod": t.auth_method,
        "localAddress": t.local_address,
        "remoteAddress": t.remote_address,
        "ipv4": t.ipv4,
        "ipv6": t.ipv6,
        "dns": t.dns,
        "mtu": t.mtu,
        "connectedSince": t.connected_since,
    })
}

fn vpn_auth_choice_to_value(c: &VpnAuthFormChoice) -> Value {
    json!({
        "value": c.value,
        "label": c.label,
    })
}

fn vpn_auth_field_to_value(f: &VpnAuthFormField) -> Value {
    json!({
        "submissionKey": f.submission_key,
        "name": f.name,
        "label": f.label,
        "kind": f.kind,
        "value": f.value,
        "options": f.options.iter().map(vpn_auth_choice_to_value).collect::<Vec<_>>(),
    })
}

fn vpn_auth_form_to_value(f: &VpnAuthForm) -> Value {
    json!({
        "fields": f.fields.iter().map(vpn_auth_field_to_value).collect::<Vec<_>>(),
    })
}

fn vpn_browser_request_to_value(b: &VpnBrowserRequest) -> Value {
    let mode = match &b.mode {
        Some(vpn_browser_request::Mode::Callback(VpnBrowserCallback { prefixes })) => {
            json!({ "kind": "callback", "prefixes": prefixes })
        }
        Some(vpn_browser_request::Mode::Cookies(VpnBrowserCookies {
            final_url,
            names,
            early_names,
        })) => json!({
            "kind": "cookies",
            "finalUrl": final_url,
            "names": names,
            "earlyNames": early_names,
        }),
        Some(vpn_browser_request::Mode::Headers(VpnBrowserHeaders {
            required,
            alternatives,
        })) => json!({
            "kind": "headers",
            "required": required,
            "alternatives": alternatives,
        }),
        None => Value::Null,
    };
    json!({
        "url": b.url,
        "storageId": b.storage_id,
        "mode": mode,
    })
}

fn vpn_auth_challenge_to_value(c: &VpnAuthChallenge) -> Value {
    let (kind, auth_url, challenge) = match &c.challenge {
        Some(vpn_auth_challenge::Challenge::Form(form)) => (
            Value::String("form".to_owned()),
            Value::Null,
            json!({ "kind": "form", "form": vpn_auth_form_to_value(form) }),
        ),
        Some(vpn_auth_challenge::Challenge::Browser(browser)) => (
            Value::String("browser".to_owned()),
            if browser.url.is_empty() {
                Value::Null
            } else {
                Value::String(browser.url.clone())
            },
            json!({ "kind": "browser", "browser": vpn_browser_request_to_value(browser) }),
        ),
        Some(vpn_auth_challenge::Challenge::OpenUrl(url)) => (
            Value::String("openUrl".to_owned()),
            if url.is_empty() {
                Value::Null
            } else {
                Value::String(url.clone())
            },
            json!({ "kind": "openUrl", "url": url }),
        ),
        None => (Value::Null, Value::Null, Value::Null),
    };
    json!({
        "id": c.id,
        "kind": kind,
        "authUrl": auth_url,
        "banner": c.banner,
        "message": c.message,
        "error": c.error,
        "deadline": c.deadline,
        "username": c.username,
        "challenge": challenge,
    })
}

fn vpn_endpoint_to_value(e: &VpnEndpointStatus) -> Value {
    json!({
        "endpointTag": e.endpoint_tag,
        "endpointType": e.endpoint_type,
        "protocolName": e.protocol_name,
        "state": e.state,
        "stateText": e.state_text,
        "error": e.error,
        "lastError": e.last_error,
        "tunnelInfo": e.tunnel_info.as_ref().map(vpn_tunnel_info_to_value),
        "authChallenge": e.auth_challenge.as_ref().map(vpn_auth_challenge_to_value),
    })
}

pub(crate) fn vpn_status_to_value(update: &VpnStatusUpdate) -> Value {
    json!({
        "endpoints": update.endpoints.iter().map(vpn_endpoint_to_value).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_and_network_quality_enums_map_to_readable_strings() {
        let stun = StunTestProgress {
            phase: 2,
            external_addr: "203.0.113.1:54321".to_owned(),
            latency_ms: 42,
            nat_mapping: 2,
            nat_filtering: 3,
            is_final: true,
            error: String::new(),
            nat_type_supported: true,
        };
        let stun_val = stun_progress_to_value(&stun);
        assert_eq!(stun_val["phase"], "nat_filtering");
        assert_eq!(stun_val["natMapping"], "Endpoint Independent");
        assert_eq!(stun_val["natFiltering"], "Address and Port Dependent");

        // Reserved NATMapping=1 and out-of-range values map safely to Unknown/unknown.
        assert_eq!(stun_nat_mapping_str(0), "Unknown");
        assert_eq!(stun_nat_mapping_str(1), "Unknown");
        assert_eq!(stun_nat_mapping_str(3), "Address Dependent");
        assert_eq!(stun_nat_mapping_str(4), "Address and Port Dependent");
        assert_eq!(stun_nat_filtering_str(0), "Unknown");
        assert_eq!(stun_nat_filtering_str(1), "Endpoint Independent");
        assert_eq!(stun_nat_filtering_str(2), "Address Dependent");
        assert_eq!(stun_phase_str(0), "binding");
        assert_eq!(stun_phase_str(1), "nat_mapping");
        assert_eq!(stun_phase_str(3), "done");
        assert_eq!(stun_phase_str(99), "unknown");

        let nq = NetworkQualityTestProgress {
            phase: 1,
            download_capacity: 100_000_000,
            upload_capacity: 50_000_000,
            download_rpm: 800,
            upload_rpm: 600,
            idle_latency_ms: 12,
            elapsed_ms: 3500,
            is_final: false,
            error: String::new(),
            download_capacity_accuracy: 2,
            upload_capacity_accuracy: 1,
            download_rpm_accuracy: 2,
            upload_rpm_accuracy: 1,
        };
        let nq_val = network_quality_progress_to_value(&nq);
        assert_eq!(nq_val["phase"], "download");
        assert_eq!(network_quality_phase_str(0), "idle");
        assert_eq!(network_quality_phase_str(2), "upload");
        assert_eq!(network_quality_phase_str(3), "done");
        assert_eq!(network_quality_phase_str(-1), "unknown");
    }

    #[test]
    fn vpn_auth_challenge_maps_open_url_browser_and_error_fields() {
        let open_url_ep = VpnEndpointStatus {
            endpoint_tag: "corp-oc".to_owned(),
            endpoint_type: "openconnect".to_owned(),
            protocol_name: "OpenConnect".to_owned(),
            state: "authenticating".to_owned(),
            state_text: "Waiting for SSO".to_owned(),
            error: String::new(),
            last_error: "token expired".to_owned(),
            tunnel_info: None,
            auth_challenge: Some(VpnAuthChallenge {
                id: "ch-open".to_owned(),
                banner: "Corp VPN".to_owned(),
                message: "Complete login in browser".to_owned(),
                error: "SSO session required".to_owned(),
                deadline: 12345,
                username: "alice".to_owned(),
                challenge: Some(vpn_auth_challenge::Challenge::OpenUrl(
                    "https://sso.corp.example/start".to_owned(),
                )),
            }),
        };
        let open_val = vpn_endpoint_to_value(&open_url_ep);
        assert_eq!(open_val["authChallenge"]["kind"], "openUrl");
        assert_eq!(
            open_val["authChallenge"]["authUrl"],
            "https://sso.corp.example/start"
        );
        assert_eq!(
            open_val["authChallenge"]["challenge"]["url"],
            "https://sso.corp.example/start"
        );
        assert_eq!(open_val["authChallenge"]["error"], "SSO session required");

        let browser_ep = VpnEndpointStatus {
            auth_challenge: Some(VpnAuthChallenge {
                id: "ch-browser".to_owned(),
                banner: String::new(),
                message: "Sign in with SAML".to_owned(),
                error: String::new(),
                deadline: 0,
                username: String::new(),
                challenge: Some(vpn_auth_challenge::Challenge::Browser(VpnBrowserRequest {
                    url: "https://idp.corp.example/saml".to_owned(),
                    storage_id: "corp".to_owned(),
                    mode: Some(vpn_browser_request::Mode::Callback(VpnBrowserCallback {
                        prefixes: vec!["http://127.0.0.1:8085/cb".to_owned()],
                    })),
                })),
            }),
            ..open_url_ep
        };
        let browser_val = vpn_endpoint_to_value(&browser_ep);
        assert_eq!(browser_val["authChallenge"]["kind"], "browser");
        assert_eq!(
            browser_val["authChallenge"]["authUrl"],
            "https://idp.corp.example/saml"
        );
        assert_eq!(
            browser_val["authChallenge"]["challenge"]["browser"]["url"],
            "https://idp.corp.example/saml"
        );
    }
}
