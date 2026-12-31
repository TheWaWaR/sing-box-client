//! Clash / Mihomo YAML subscription importer producing native sing-box >= 1.14
//! `outbounds` and `endpoints` (no Tier 3 deprecated fields).
//!
//! Only the top-level `proxies` sequence is extracted; Clash-specific `rules`, `dns`,
//! `proxy-groups`, and `tun` sections are intentionally ignored so `sbx` Modules remain
//! the single source of truth (ADR-0001).

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use serde_yaml_ng::{Mapping as YamlMap, Value as YamlValue};

use crate::{ImportError, ImportedNodes, Importer, MAX_NODES, MAX_RAW_BYTES};

/// Imports Clash / Mihomo YAML configurations (`proxies:` list) into native sing-box >= 1.14 nodes.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClashYamlImporter;

impl Importer for ClashYamlImporter {
    fn id(&self) -> &'static str {
        "clash-yaml"
    }

    fn can_import(&self, raw: &str) -> bool {
        if raw.len() > MAX_RAW_BYTES {
            return false;
        }
        let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
        if cleaned.is_empty() {
            return false;
        }
        // Fast probe: must mention `proxies:` (YAML) or `"proxies"` (JSON-formatted Clash)
        if !cleaned.contains("proxies") {
            return false;
        }
        parse_clash_root(cleaned).is_ok_and(|opt| opt.is_some())
    }

    fn import_nodes(&self, raw: &str) -> Result<ImportedNodes, ImportError> {
        if raw.len() > MAX_RAW_BYTES {
            return Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            });
        }
        let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
        if cleaned.is_empty() {
            return Err(ImportError::EmptyPayload);
        }
        let Some(root) = parse_clash_root(cleaned)? else {
            return Err(ImportError::UnsupportedFormat);
        };
        import_from_root(&root)
    }

    fn try_import(&self, raw: &str) -> Option<Result<ImportedNodes, ImportError>> {
        if raw.len() > MAX_RAW_BYTES {
            return Some(Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            }));
        }
        let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
        if cleaned.is_empty() || !cleaned.contains("proxies") {
            return None;
        }
        match parse_clash_root(cleaned) {
            Ok(Some(root)) => Some(import_from_root(&root)),
            Ok(None) => None,
            Err(_) => None,
        }
    }
}

fn parse_clash_root(raw: &str) -> Result<Option<YamlMap>, ImportError> {
    let doc: YamlValue = match serde_yaml_ng::from_str(raw) {
        Ok(val) => val,
        Err(err) => {
            return Err(ImportError::InvalidYaml(err.to_string()));
        }
    };
    let YamlValue::Mapping(map) = doc else {
        return Ok(None);
    };
    let has_proxies = map_get(&map, "proxies").is_some();
    if !has_proxies {
        return Ok(None);
    }
    Ok(Some(map))
}

enum ParsedClashNode {
    Outbound(Map<String, Value>),
    Endpoint(Map<String, Value>),
}

fn import_from_root(root: &YamlMap) -> Result<ImportedNodes, ImportError> {
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut warnings = Vec::new();
    let mut used_tags = HashSet::new();

    if let Some(YamlValue::Mapping(providers)) = map_get(root, "proxy-providers")
        && !providers.is_empty()
    {
        warnings.push(format!(
            "ignored {} Clash `proxy-providers` entry(s); add each provider URL as its own sbx Source instead",
            providers.len()
        ));
    }

    let Some(proxies_val) = map_get(root, "proxies") else {
        return Err(ImportError::UnsupportedFormat);
    };
    let proxies = match proxies_val {
        YamlValue::Sequence(seq) => seq,
        YamlValue::Null => {
            return Ok(ImportedNodes {
                outbounds,
                endpoints,
                warnings,
            });
        }
        _ => return Err(ImportError::UnsupportedFormat),
    };

    for (idx, item) in proxies.iter().enumerate() {
        let Some(proxy) = item.as_mapping() else {
            warnings.push(format!("skipped non-object entry at proxies[{idx}]"));
            continue;
        };

        let Some(raw_type) = get_str(proxy, &["type"]) else {
            warnings.push(format!("skipped proxies[{idx}]: missing `type`"));
            continue;
        };
        let ptype = raw_type.to_ascii_lowercase();
        let display_name = get_str(proxy, &["name"])
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{ptype}-{}", idx + 1));

        if let Some(dialer) = get_str(proxy, &["dialer-proxy"]) {
            warnings.push(format!(
                "node `{display_name}` sets Clash `dialer-proxy: {dialer}` which is not imported; configure a Detour Binding in a Groups Module instead"
            ));
        }

        let parsed = match ptype.as_str() {
            "ss" | "shadowsocks" => parse_ss(proxy, &display_name, &mut warnings),
            "vmess" => parse_vmess(proxy, &display_name, &mut warnings),
            "vless" => parse_vless(proxy, &display_name, &mut warnings),
            "trojan" => parse_trojan(proxy, &display_name, &mut warnings),
            "hysteria2" | "hy2" => parse_hysteria2(proxy, &display_name, &mut warnings),
            "tuic" => parse_tuic(proxy, &display_name, &mut warnings),
            "anytls" => parse_anytls(proxy, &display_name, &mut warnings),
            "wireguard" | "wg" => parse_wireguard(proxy, &display_name, &mut warnings),
            "socks5" | "socks" => parse_socks(proxy, &display_name, &mut warnings),
            "http" => parse_http(proxy, &display_name, &mut warnings),
            other => {
                warnings.push(format!(
                    "skipped unsupported Clash proxy type `{other}` on node `{display_name}`"
                ));
                continue;
            }
        };

        match parsed {
            Ok(ParsedClashNode::Outbound(mut obj)) => {
                apply_common_dial_fields(proxy, &mut obj);
                ensure_unique_tag(&mut obj, &mut used_tags, &mut warnings);
                outbounds.push(Value::Object(obj));
            }
            Ok(ParsedClashNode::Endpoint(mut obj)) => {
                ensure_unique_tag(&mut obj, &mut used_tags, &mut warnings);
                endpoints.push(Value::Object(obj));
            }
            Err(reason) => {
                warnings.push(format!("skipped node `{display_name}`: {reason}"));
            }
        }

        let total = outbounds.len() + endpoints.len();
        if total > MAX_NODES {
            return Err(ImportError::TooManyNodes {
                count: total,
                limit: MAX_NODES,
            });
        }
    }

    Ok(ImportedNodes {
        outbounds,
        endpoints,
        warnings,
    })
}

fn ensure_unique_tag(
    obj: &mut Map<String, Value>,
    used: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) {
    let original = obj
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("node")
        .trim()
        .to_owned();
    let base = if original.is_empty() {
        "node".to_owned()
    } else {
        original
    };
    if used.insert(base.clone()) {
        obj.insert("tag".into(), Value::String(base));
        return;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used.insert(candidate.clone()) {
            warnings.push(format!(
                "duplicate node tag `{base}` renamed to `{candidate}`"
            ));
            obj.insert("tag".into(), Value::String(candidate));
            return;
        }
        suffix += 1;
    }
}

// ---------------------------------------------------------------------------
// Protocol translators
// ---------------------------------------------------------------------------

fn parse_ss(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;
    let method = req_str(proxy, &["cipher", "method"])?;
    let password = get_str(proxy, &["password"]).unwrap_or("");

    let mut obj = Map::new();
    obj.insert("type".into(), json!("shadowsocks"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("method".into(), json!(method));
    obj.insert("password".into(), json!(password));

    if get_bool(proxy, &["udp"]) == Some(false) {
        obj.insert("network".into(), json!("tcp"));
    }
    if get_bool(proxy, &["udp-over-tcp", "uot"]) == Some(true) {
        obj.insert("udp_over_tcp".into(), json!(true));
    }

    if let Some(plugin) = get_str(proxy, &["plugin"]) {
        let plugin_opts = map_get(proxy, "plugin-opts").and_then(YamlValue::as_mapping);
        match plugin.to_ascii_lowercase().as_str() {
            "obfs" | "obfs-local" => {
                obj.insert("plugin".into(), json!("obfs-local"));
                if let Some(opts) = plugin_opts {
                    let mut parts = Vec::new();
                    if let Some(mode) = get_str(opts, &["mode"]) {
                        parts.push(format!("obfs={mode}"));
                    }
                    if let Some(host) = get_str(opts, &["host"]) {
                        parts.push(format!("obfs-host={host}"));
                    }
                    if !parts.is_empty() {
                        obj.insert("plugin_opts".into(), json!(parts.join(";")));
                    }
                }
            }
            "v2ray-plugin" => {
                obj.insert("plugin".into(), json!("v2ray-plugin"));
                if let Some(opts) = plugin_opts {
                    let mut parts = Vec::new();
                    if let Some(mode) = get_str(opts, &["mode"]) {
                        parts.push(format!("mode={mode}"));
                    }
                    if get_bool(opts, &["tls"]) == Some(true) {
                        parts.push("tls".to_owned());
                    }
                    if let Some(host) = get_str(opts, &["host"]) {
                        parts.push(format!("host={host}"));
                    }
                    if let Some(path) = get_str(opts, &["path"]) {
                        parts.push(format!("path={path}"));
                    }
                    if get_bool(opts, &["skip-cert-verify"]) == Some(true) {
                        parts.push("insecure".to_owned());
                    }
                    if let Some(mux) = get_bool(opts, &["mux"]) {
                        parts.push(format!("mux={}", if mux { 1 } else { 0 }));
                    }
                    if !parts.is_empty() {
                        obj.insert("plugin_opts".into(), json!(parts.join(";")));
                    }
                }
            }
            other => {
                warnings.push(format!(
                    "node `{name}` uses Shadowsocks plugin `{other}` which is not directly mapped to sing-box"
                ));
            }
        }
    }

    if let Some(mux) = build_multiplex(proxy) {
        obj.insert("multiplex".into(), Value::Object(mux));
    }

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_vmess(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;
    let uuid = req_str(proxy, &["uuid"])?;
    let security = get_str(proxy, &["cipher"]).unwrap_or("auto");
    let alter_id = get_u32(proxy, &["alterId", "alter_id"]).unwrap_or(0);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("vmess"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid));
    obj.insert("security".into(), json!(security));
    if alter_id > 0 {
        obj.insert("alter_id".into(), json!(alter_id));
    }
    if get_bool(proxy, &["global-padding"]) == Some(true) {
        obj.insert("global_padding".into(), json!(true));
    }
    if get_bool(proxy, &["authenticated-length"]) == Some(true) {
        obj.insert("authenticated_length".into(), json!(true));
    }
    if let Some(pe) = get_str(proxy, &["packet-encoding"]) {
        obj.insert("packet_encoding".into(), json!(pe));
    }

    if get_bool(proxy, &["tls"]) == Some(true) {
        let tls = build_tls(proxy, true, false, warnings)?;
        obj.insert("tls".into(), Value::Object(tls));
    }
    if let Some(transport) = build_transport(proxy, name, warnings)? {
        obj.insert("transport".into(), Value::Object(transport));
    }
    if let Some(mux) = build_multiplex(proxy) {
        obj.insert("multiplex".into(), Value::Object(mux));
    }

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_vless(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;
    let uuid = req_str(proxy, &["uuid"])?;

    let mut obj = Map::new();
    obj.insert("type".into(), json!("vless"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid));

    if let Some(flow) = get_str(proxy, &["flow"]) {
        obj.insert("flow".into(), json!(flow));
    }
    if let Some(pe) = get_str(proxy, &["packet-encoding"]) {
        obj.insert("packet_encoding".into(), json!(pe));
    }

    let has_reality = map_get(proxy, "reality-opts")
        .and_then(YamlValue::as_mapping)
        .is_some();
    let tls_enabled = get_bool(proxy, &["tls"]).unwrap_or(false) || has_reality;
    if tls_enabled {
        let tls = build_tls(proxy, true, has_reality, warnings)?;
        obj.insert("tls".into(), Value::Object(tls));
    }

    if let Some(transport) = build_transport(proxy, name, warnings)? {
        obj.insert("transport".into(), Value::Object(transport));
    }
    if let Some(mux) = build_multiplex(proxy) {
        obj.insert("multiplex".into(), Value::Object(mux));
    }

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_trojan(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;
    let password = req_str(proxy, &["password"])?;

    let mut obj = Map::new();
    obj.insert("type".into(), json!("trojan"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("password".into(), json!(password));

    let has_reality = map_get(proxy, "reality-opts")
        .and_then(YamlValue::as_mapping)
        .is_some();
    let tls = build_tls(proxy, true, has_reality, warnings)?;
    obj.insert("tls".into(), Value::Object(tls));

    if let Some(transport) = build_transport(proxy, name, warnings)? {
        obj.insert("transport".into(), Value::Object(transport));
    }
    if let Some(mux) = build_multiplex(proxy) {
        obj.insert("multiplex".into(), Value::Object(mux));
    }

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_hysteria2(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = get_port(proxy)?;
    let ports_raw = get_str_or_num(proxy, &["ports"]);
    let server_ports = match ports_raw.as_deref() {
        Some(raw) => parse_singbox_port_ranges(raw)?,
        None => Vec::new(),
    };
    if port.is_none() && server_ports.is_empty() {
        return Err("hysteria2 node missing `port` or `ports`".to_owned());
    }
    let password = get_str(proxy, &["password"]).unwrap_or("");

    let mut obj = Map::new();
    obj.insert("type".into(), json!("hysteria2"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    if let Some(p) = port {
        obj.insert("server_port".into(), json!(p));
    }
    if !server_ports.is_empty() {
        obj.insert("server_ports".into(), json!(server_ports));
    }
    if !password.is_empty() {
        obj.insert("password".into(), json!(password));
    }

    if let Some(up_mbps) = parse_clash_bandwidth_mbps(proxy, &["up", "up-mbps", "up_mbps"]) {
        obj.insert("up_mbps".into(), json!(up_mbps));
    }
    if let Some(down_mbps) = parse_clash_bandwidth_mbps(proxy, &["down", "down-mbps", "down_mbps"])
    {
        obj.insert("down_mbps".into(), json!(down_mbps));
    }

    if let Some(obfs_type) = get_str(proxy, &["obfs"])
        && !obfs_type.eq_ignore_ascii_case("none")
    {
        let mut obfs = Map::new();
        obfs.insert("type".into(), json!(obfs_type));
        if let Some(obfs_pw) = get_str(proxy, &["obfs-password", "obfs_password"]) {
            obfs.insert("password".into(), json!(obfs_pw));
        }
        obj.insert("obfs".into(), Value::Object(obfs));
    }

    let mut tls = build_tls(proxy, true, false, warnings)?;
    if let Some(fp) = get_str(proxy, &["fingerprint"]) {
        if let Ok(pin) = normalize_sha256_pin(fp) {
            tls.insert("certificate_sha256".into(), json!([pin]));
        } else {
            warnings.push(format!(
                "node `{name}` has non-SHA256 `fingerprint` value `{fp}`; ignored"
            ));
        }
    }
    obj.insert("tls".into(), Value::Object(tls));

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_tuic(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;
    let uuid = req_str(proxy, &["uuid"])?;
    let password = get_str(proxy, &["password"]).unwrap_or("");

    let mut obj = Map::new();
    obj.insert("type".into(), json!("tuic"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid));
    if !password.is_empty() {
        obj.insert("password".into(), json!(password));
    }
    if let Some(cc) = get_str(proxy, &["congestion-controller", "congestion_control"]) {
        obj.insert("congestion_control".into(), json!(cc));
    }
    if get_bool(proxy, &["udp-over-stream"]) == Some(true) {
        obj.insert("udp_over_stream".into(), json!(true));
    } else if let Some(mode) = get_str(proxy, &["udp-relay-mode", "udp_relay_mode"]) {
        obj.insert("udp_relay_mode".into(), json!(mode));
    }
    if get_bool(proxy, &["reduce-rtt", "zero-rtt-handshake"]) == Some(true) {
        obj.insert("zero_rtt_handshake".into(), json!(true));
    }
    if let Some(hb_ms) = get_u32(proxy, &["heartbeat-interval"])
        && hb_ms > 0
    {
        if hb_ms % 1000 == 0 {
            obj.insert("heartbeat".into(), json!(format!("{}s", hb_ms / 1000)));
        } else {
            obj.insert("heartbeat".into(), json!(format!("{hb_ms}ms")));
        }
    }

    let mut tls = build_tls(proxy, true, false, warnings)?;
    if get_bool(proxy, &["disable-sni"]) == Some(true) {
        tls.insert("disable_sni".into(), json!(true));
    }
    obj.insert("tls".into(), Value::Object(tls));

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_anytls(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;
    let password = req_str(proxy, &["password"])?;

    let mut obj = Map::new();
    obj.insert("type".into(), json!("anytls"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("password".into(), json!(password));

    if let Some(interval) = get_u32(proxy, &["idle-session-check-interval"])
        && interval > 0
    {
        obj.insert(
            "idle_session_check_interval".into(),
            json!(format!("{interval}s")),
        );
    }
    if let Some(timeout) = get_u32(proxy, &["idle-session-timeout"])
        && timeout > 0
    {
        obj.insert("idle_session_timeout".into(), json!(format!("{timeout}s")));
    }
    if let Some(min_idle) = get_u32(proxy, &["min-idle-session"]) {
        obj.insert("min_idle_session".into(), json!(min_idle));
    }

    let tls = build_tls(proxy, true, false, warnings)?;
    obj.insert("tls".into(), Value::Object(tls));

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_wireguard(
    proxy: &YamlMap,
    name: &str,
    _warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let private_key = req_str(proxy, &["private-key", "private_key"])?;

    let mut addresses = Vec::new();
    if let Some(ip4) = get_str(proxy, &["ip", "ipv4"]) {
        addresses.push(normalize_cidr(ip4));
    }
    if let Some(ip6) = get_str(proxy, &["ipv6"]) {
        addresses.push(normalize_cidr(ip6));
    }
    if addresses.is_empty() {
        return Err("wireguard node missing `ip`/`ipv6` address".to_owned());
    }

    let mut peers = Vec::new();
    if let Some(YamlValue::Sequence(peer_seq)) = map_get(proxy, "peers") {
        for peer_val in peer_seq {
            let Some(peer_map) = peer_val.as_mapping() else {
                continue;
            };
            peers.push(parse_wg_peer(peer_map)?);
        }
    }
    if peers.is_empty() {
        peers.push(parse_wg_peer(proxy)?);
    }

    let mut obj = Map::new();
    obj.insert("type".into(), json!("wireguard"));
    obj.insert("tag".into(), json!(name));
    obj.insert("address".into(), json!(addresses));
    obj.insert("private_key".into(), json!(private_key));
    obj.insert("peers".into(), Value::Array(peers));
    if let Some(mtu) = get_u32(proxy, &["mtu"])
        && mtu > 0
    {
        obj.insert("mtu".into(), json!(mtu));
    }

    Ok(ParsedClashNode::Endpoint(obj))
}

fn parse_wg_peer(map: &YamlMap) -> Result<Value, String> {
    let server = req_server(map)?;
    let port = req_port(map)?;
    let public_key = req_str(map, &["public-key", "public_key"])?;

    let mut peer = Map::new();
    peer.insert("address".into(), json!(server));
    peer.insert("port".into(), json!(port));
    peer.insert("public_key".into(), json!(public_key));

    if let Some(psk) = get_str(map, &["pre-shared-key", "preshared-key", "pre_shared_key"]) {
        peer.insert("pre_shared_key".into(), json!(psk));
    }

    let allowed = get_str_list(map, &["allowed-ips", "allowed_ips"]);
    if !allowed.is_empty() {
        peer.insert("allowed_ips".into(), json!(allowed));
    } else {
        peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
    }

    if let Some(res_val) = map_get(map, "reserved") {
        if let Some(arr) = res_val.as_sequence() {
            let bytes: Vec<u8> = arr
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            if bytes.len() == 3 {
                peer.insert("reserved".into(), json!(bytes));
            }
        } else if let Some(s) = res_val.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                peer.insert("reserved".into(), json!(trimmed));
            }
        }
    }

    Ok(Value::Object(peer))
}

fn parse_socks(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;

    let mut obj = Map::new();
    obj.insert("type".into(), json!("socks"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("version".into(), json!("5"));
    if let Some(user) = get_str(proxy, &["username"]) {
        obj.insert("username".into(), json!(user));
    }
    if let Some(pass) = get_str(proxy, &["password"]) {
        obj.insert("password".into(), json!(pass));
    }
    if get_bool(proxy, &["udp"]) == Some(false) {
        obj.insert("network".into(), json!("tcp"));
    }
    if get_bool(proxy, &["tls"]) == Some(true) {
        warnings.push(format!(
            "node `{name}` sets `tls: true` on socks5 which sing-box socks outbound does not support; TLS ignored"
        ));
    }

    Ok(ParsedClashNode::Outbound(obj))
}

fn parse_http(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<ParsedClashNode, String> {
    let server = req_server(proxy)?;
    let port = req_port(proxy)?;

    let mut obj = Map::new();
    obj.insert("type".into(), json!("http"));
    obj.insert("tag".into(), json!(name));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    if let Some(user) = get_str(proxy, &["username"]) {
        obj.insert("username".into(), json!(user));
    }
    if let Some(pass) = get_str(proxy, &["password"]) {
        obj.insert("password".into(), json!(pass));
    }
    if let Some(headers) = map_get(proxy, "headers").and_then(YamlValue::as_mapping) {
        let mut hmap = Map::new();
        for (k, v) in headers {
            if let (Some(ks), Some(vs)) = (k.as_str(), yaml_scalar_to_string(v)) {
                hmap.insert(ks.to_owned(), Value::String(vs));
            }
        }
        if !hmap.is_empty() {
            obj.insert("headers".into(), Value::Object(hmap));
        }
    }
    if get_bool(proxy, &["tls"]) == Some(true) {
        let tls = build_tls(proxy, true, false, warnings)?;
        obj.insert("tls".into(), Value::Object(tls));
    }

    Ok(ParsedClashNode::Outbound(obj))
}

// ---------------------------------------------------------------------------
// Shared TLS, Transport, Multiplex & Dial helpers
// ---------------------------------------------------------------------------

fn apply_common_dial_fields(proxy: &YamlMap, obj: &mut Map<String, Value>) {
    if get_bool(proxy, &["tfo"]) == Some(true) {
        obj.insert("tcp_fast_open".into(), json!(true));
    }
    if get_bool(proxy, &["mptcp"]) == Some(true) {
        obj.insert("tcp_multi_path".into(), json!(true));
    }
}

fn build_tls(
    proxy: &YamlMap,
    enabled: bool,
    reality: bool,
    _warnings: &mut Vec<String>,
) -> Result<Map<String, Value>, String> {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(enabled));

    if let Some(sni) = get_str(proxy, &["servername", "sni"]) {
        tls.insert("server_name".into(), json!(sni));
    }
    if get_bool(proxy, &["skip-cert-verify", "skip_cert_verify"]) == Some(true) {
        tls.insert("insecure".into(), json!(true));
    }
    let alpn = get_str_list(proxy, &["alpn"]);
    if !alpn.is_empty() {
        tls.insert("alpn".into(), json!(alpn));
    }

    if let Some(fp) = get_str(proxy, &["client-fingerprint", "client_fingerprint"]) {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp
            }),
        );
    } else if reality {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": "chrome"
            }),
        );
    }

    if reality {
        let reality_map = map_get(proxy, "reality-opts")
            .and_then(YamlValue::as_mapping)
            .ok_or_else(|| "missing `reality-opts` mapping".to_owned())?;
        let public_key = req_str(reality_map, &["public-key", "public_key"])?;
        let mut r = Map::new();
        r.insert("enabled".into(), json!(true));
        r.insert("public_key".into(), json!(public_key));
        if let Some(sid) = get_str(reality_map, &["short-id", "short_id"]) {
            r.insert("short_id".into(), json!(sid));
        }
        tls.insert("reality".into(), Value::Object(r));
    }

    Ok(tls)
}

fn build_transport(
    proxy: &YamlMap,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<Map<String, Value>>, String> {
    let Some(network) = get_str(proxy, &["network"]) else {
        return Ok(None);
    };
    let net_lower = network.to_ascii_lowercase();
    match net_lower.as_str() {
        "tcp" | "raw" | "none" => Ok(None),
        "ws" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("ws"));
            if let Some(ws_opts) = map_get(proxy, "ws-opts").and_then(YamlValue::as_mapping) {
                if let Some(raw_path) = get_str(ws_opts, &["path"]) {
                    let (clean_path, ed) = split_ws_early_data(raw_path);
                    tr.insert("path".into(), json!(clean_path));
                    if let Some(ed_val) = ed {
                        tr.insert("max_early_data".into(), json!(ed_val));
                        tr.insert(
                            "early_data_header_name".into(),
                            json!("Sec-WebSocket-Protocol"),
                        );
                    }
                }
                if let Some(headers) = map_get(ws_opts, "headers").and_then(YamlValue::as_mapping) {
                    let mut hmap = Map::new();
                    for (k, v) in headers {
                        if let (Some(ks), Some(vs)) = (k.as_str(), yaml_scalar_to_string(v)) {
                            hmap.insert(ks.to_owned(), Value::String(vs));
                        }
                    }
                    if !hmap.is_empty() {
                        tr.insert("headers".into(), Value::Object(hmap));
                    }
                }
                if let Some(max_ed) = get_u32(ws_opts, &["max-early-data", "max_early_data"])
                    && max_ed > 0
                {
                    tr.insert("max_early_data".into(), json!(max_ed));
                }
                if let Some(hdr) =
                    get_str(ws_opts, &["early-data-header-name", "early_data_header_name"])
                {
                    tr.insert("early_data_header_name".into(), json!(hdr));
                }
                if get_bool(ws_opts, &["v2ray-http-upgrade"]) == Some(true) {
                    tr.insert("type".into(), json!("httpupgrade"));
                    tr.remove("max_early_data");
                    tr.remove("early_data_header_name");
                }
            }
            Ok(Some(tr))
        }
        "httpupgrade" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("httpupgrade"));
            let opts = map_get(proxy, "ws-opts")
                .or_else(|| map_get(proxy, "httpupgrade-opts"))
                .and_then(YamlValue::as_mapping);
            if let Some(opts) = opts {
                if let Some(path) = get_str(opts, &["path"]) {
                    tr.insert("path".into(), json!(path));
                }
                if let Some(host) = get_str(opts, &["host"]) {
                    tr.insert("host".into(), json!(host));
                } else if let Some(headers) =
                    map_get(opts, "headers").and_then(YamlValue::as_mapping)
                {
                    let mut hmap = Map::new();
                    for (k, v) in headers {
                        if let (Some(ks), Some(vs)) = (k.as_str(), yaml_scalar_to_string(v)) {
                            if ks.eq_ignore_ascii_case("host") {
                                tr.insert("host".into(), Value::String(vs));
                            } else {
                                hmap.insert(ks.to_owned(), Value::String(vs));
                            }
                        }
                    }
                    if !hmap.is_empty() {
                        tr.insert("headers".into(), Value::Object(hmap));
                    }
                }
            }
            Ok(Some(tr))
        }
        "grpc" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("grpc"));
            if let Some(grpc_opts) = map_get(proxy, "grpc-opts").and_then(YamlValue::as_mapping)
                && let Some(svc) = get_str(grpc_opts, &["grpc-service-name", "service_name"])
            {
                tr.insert("service_name".into(), json!(svc));
            }
            Ok(Some(tr))
        }
        "h2" | "http" => {
            let mut tr = Map::new();
            tr.insert("type".into(), json!("http"));
            let opts = map_get(proxy, "h2-opts")
                .or_else(|| map_get(proxy, "http-opts"))
                .and_then(YamlValue::as_mapping);
            if let Some(opts) = opts {
                let hosts = get_str_list(opts, &["host"]);
                if !hosts.is_empty() {
                    tr.insert("host".into(), json!(hosts));
                }
                let paths = get_str_list(opts, &["path"]);
                if let Some(first_path) = paths.first() {
                    tr.insert("path".into(), json!(first_path));
                }
                if let Some(method) = get_str(opts, &["method"]) {
                    tr.insert("method".into(), json!(method));
                }
                if let Some(headers) = map_get(opts, "headers").and_then(YamlValue::as_mapping) {
                    let mut hmap = Map::new();
                    for (k, v) in headers {
                        if let Some(ks) = k.as_str() {
                            if let Some(vs) = yaml_scalar_to_string(v) {
                                hmap.insert(ks.to_owned(), Value::String(vs));
                            } else if let Some(seq) = v.as_sequence()
                                && let Some(first) = seq.first().and_then(yaml_scalar_to_string)
                            {
                                hmap.insert(ks.to_owned(), Value::String(first));
                            }
                        }
                    }
                    if !hmap.is_empty() {
                        tr.insert("headers".into(), Value::Object(hmap));
                    }
                }
            }
            Ok(Some(tr))
        }
        other => {
            warnings.push(format!(
                "node `{name}` uses unsupported Clash transport network `{other}`; transport omitted"
            ));
            Ok(None)
        }
    }
}

fn build_multiplex(proxy: &YamlMap) -> Option<Map<String, Value>> {
    let smux = map_get(proxy, "smux").and_then(YamlValue::as_mapping)?;
    if get_bool(smux, &["enabled"]) != Some(true) {
        return None;
    }
    let mut mux = Map::new();
    mux.insert("enabled".into(), json!(true));
    if let Some(proto) = get_str(smux, &["protocol"]) {
        mux.insert("protocol".into(), json!(proto));
    }
    if let Some(n) = get_u32(smux, &["max-connections", "max_connections"]) {
        mux.insert("max_connections".into(), json!(n));
    }
    if let Some(n) = get_u32(smux, &["min-streams", "min_streams"]) {
        mux.insert("min_streams".into(), json!(n));
    }
    if let Some(n) = get_u32(smux, &["max-streams", "max_streams"]) {
        mux.insert("max_streams".into(), json!(n));
    }
    if let Some(padding) = get_bool(smux, &["padding"]) {
        mux.insert("padding".into(), json!(padding));
    }
    if let Some(brutal) = map_get(smux, "brutal-opts").and_then(YamlValue::as_mapping)
        && get_bool(brutal, &["enabled"]) == Some(true)
    {
        let mut b = Map::new();
        b.insert("enabled".into(), json!(true));
        if let Some(up) = get_u32(brutal, &["up"]) {
            b.insert("up_mbps".into(), json!(up));
        }
        if let Some(down) = get_u32(brutal, &["down"]) {
            b.insert("down_mbps".into(), json!(down));
        }
        mux.insert("brutal".into(), Value::Object(b));
    }
    Some(mux)
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn map_get<'a>(map: &'a YamlMap, key: &str) -> Option<&'a YamlValue> {
    map.get(YamlValue::String(key.to_owned()))
}

fn get_str<'a>(map: &'a YamlMap, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = map_get(map, key)
            && let Some(s) = val.as_str()
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn get_str_or_num(map: &YamlMap, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = map_get(map, key)
            && let Some(s) = yaml_scalar_to_string(val)
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn yaml_scalar_to_string(val: &YamlValue) -> Option<String> {
    match val {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn get_str_list(map: &YamlMap, keys: &[&str]) -> Vec<String> {
    for key in keys {
        if let Some(val) = map_get(map, key) {
            if let Some(seq) = val.as_sequence() {
                return seq
                    .iter()
                    .filter_map(yaml_scalar_to_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(s) = val.as_str() {
                let items: Vec<String> = s
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if !items.is_empty() {
                    return items;
                }
            }
        }
    }
    Vec::new()
}

fn get_bool(map: &YamlMap, keys: &[&str]) -> Option<bool> {
    for key in keys {
        if let Some(val) = map_get(map, key) {
            if let Some(b) = val.as_bool() {
                return Some(b);
            }
            if let Some(s) = val.as_str() {
                let lower = s.trim().to_ascii_lowercase();
                if matches!(lower.as_str(), "true" | "1" | "yes") {
                    return Some(true);
                }
                if matches!(lower.as_str(), "false" | "0" | "no") {
                    return Some(false);
                }
            }
        }
    }
    None
}

fn get_u32(map: &YamlMap, keys: &[&str]) -> Option<u32> {
    for key in keys {
        if let Some(val) = map_get(map, key) {
            if let Some(n) = val.as_u64().and_then(|n| u32::try_from(n).ok()) {
                return Some(n);
            }
            if let Some(s) = val.as_str()
                && let Ok(n) = s.trim().parse::<u32>()
            {
                return Some(n);
            }
        }
    }
    None
}

fn get_port(map: &YamlMap) -> Result<Option<u16>, String> {
    let Some(val) = map_get(map, "port") else {
        return Ok(None);
    };
    let port_num = if let Some(n) = val.as_u64() {
        u16::try_from(n).map_err(|_| format!("invalid port `{n}`"))?
    } else if let Some(s) = val.as_str() {
        s.trim()
            .parse::<u16>()
            .map_err(|_| format!("invalid port `{s}`"))?
    } else {
        return Err("port must be an integer".to_owned());
    };
    if port_num == 0 {
        return Err("port must be non-zero".to_owned());
    }
    Ok(Some(port_num))
}

fn req_port(map: &YamlMap) -> Result<u16, String> {
    get_port(map)?.ok_or_else(|| "missing `port`".to_owned())
}

fn req_server(map: &YamlMap) -> Result<&str, String> {
    req_str(map, &["server"])
}

fn req_str<'a>(map: &'a YamlMap, keys: &[&str]) -> Result<&'a str, String> {
    get_str(map, keys).ok_or_else(|| format!("missing `{}`", keys[0]))
}

fn parse_clash_bandwidth_mbps(map: &YamlMap, keys: &[&str]) -> Option<u32> {
    let raw = get_str_or_num(map, keys)?;
    let trimmed = raw.trim();
    if let Ok(n) = trimmed.parse::<u32>() {
        return (n > 0).then_some(n);
    }
    let lower = trimmed.to_ascii_lowercase();
    let num_end = lower
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(lower.len());
    let num: f64 = lower[..num_end].trim().parse().ok()?;
    let unit = lower[num_end..].trim();
    let mbps = match unit {
        "" | "mbps" | "m" | "mb/s" => num,
        "gbps" | "g" | "gb/s" => num * 1000.0,
        "kbps" | "k" | "kb/s" => (num / 1000.0).ceil(),
        _ => return None,
    };
    if mbps.is_finite() && mbps >= 1.0 && mbps <= u32::MAX as f64 {
        Some(mbps.round() as u32)
    } else {
        None
    }
}

fn parse_singbox_port_ranges(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = token.split_once('-').or_else(|| token.split_once(':')) {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range `{token}`"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range `{token}`"))?;
            if start == 0 || end == 0 {
                return Err(format!("invalid port range `{token}`: port must be non-zero"));
            }
            if start > end {
                return Err(format!("inverted port range `{token}`"));
            }
            out.push(format!("{start}:{end}"));
        } else {
            let port: u16 = token
                .parse()
                .map_err(|_| format!("invalid port `{token}`"))?;
            if port == 0 {
                return Err(format!("invalid port `{token}`: port must be non-zero"));
            }
            out.push(format!("{port}:{port}"));
        }
    }
    Ok(out)
}

fn normalize_sha256_pin(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let stripped = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .or_else(|| s.strip_prefix("sha256/"))
        .or_else(|| s.strip_prefix("SHA256/"))
        .unwrap_or(s)
        .trim();

    let hex_candidate: String = stripped.chars().filter(|&c| c != ':').collect();
    if hex_candidate.len() == 64 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex_candidate[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid hex in SHA256 pin".to_owned())?;
        }
        return Ok(STANDARD.encode(bytes));
    }

    let decoded = STANDARD
        .decode(stripped)
        .or_else(|_| STANDARD_NO_PAD.decode(stripped))
        .or_else(|_| URL_SAFE.decode(stripped))
        .or_else(|_| URL_SAFE_NO_PAD.decode(stripped))
        .ok();
    if let Some(bytes) = decoded
        && bytes.len() == 32
    {
        return Ok(STANDARD.encode(bytes));
    }

    Err("not a 32-byte SHA-256 digest".to_owned())
}

fn normalize_cidr(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.contains('/') {
        trimmed.to_owned()
    } else if trimmed.contains(':') {
        format!("{trimmed}/128")
    } else {
        format!("{trimmed}/32")
    }
}

fn split_ws_early_data(raw_path: &str) -> (String, Option<u32>) {
    let Some((base, query)) = raw_path.split_once('?') else {
        return (raw_path.to_owned(), None);
    };
    let mut ed: Option<u32> = None;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "ed"
            && let Ok(n) = v.parse::<u32>()
            && n > 0
        {
            ed = Some(n);
            continue;
        }
        if !pair.is_empty() {
            kept.push(pair);
        }
    }
    if kept.is_empty() {
        (base.to_owned(), ed)
    } else {
        (format!("{base}?{}", kept.join("&")), ed)
    }
}
