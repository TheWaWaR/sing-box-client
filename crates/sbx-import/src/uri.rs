//! Proxy URI list and base64 subscription importer producing native sing-box >= 1.14
//! outbounds and endpoints (no Tier 3 deprecated fields).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};
use url::Url;

use crate::{
    ImportError, ImportedNodes, Importer, MAX_DECODED_BYTES, MAX_NODES, MAX_RAW_BYTES, MAX_URI_LEN,
};

const SUPPORTED_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "ss://",
    "trojan://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "anytls://",
    "wg://",
    "wireguard://",
    "socks://",
    "socks5://",
    "socks4://",
    "socks4a://",
    "http://",
    "https://",
];

/// Imports newline-separated proxy URIs or base64/URL-safe-base64 encoded URI lists.
#[derive(Debug, Default, Clone, Copy)]
pub struct UriListImporter;

impl Importer for UriListImporter {
    fn id(&self) -> &'static str {
        "uri-list"
    }

    fn can_import(&self, raw: &str) -> bool {
        if raw.len() > MAX_RAW_BYTES {
            return false;
        }
        matches!(resolve_uri_lines(raw), Ok(Some(_)))
    }

    fn import_nodes(&self, raw: &str) -> Result<ImportedNodes, ImportError> {
        if raw.len() > MAX_RAW_BYTES {
            return Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            });
        }
        let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
        if trimmed.is_empty() {
            return Err(ImportError::EmptyPayload);
        }

        let text = match resolve_uri_lines(trimmed)? {
            Some(decoded) => decoded,
            None => return Err(ImportError::UnsupportedFormat),
        };

        import_resolved_lines(&text)
    }

    fn try_import(&self, raw: &str) -> Option<Result<ImportedNodes, ImportError>> {
        if raw.len() > MAX_RAW_BYTES {
            return Some(Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            }));
        }
        match resolve_uri_lines(raw) {
            Ok(Some(text)) => Some(import_resolved_lines(&text)),
            Ok(None) => None,
            Err(err) => Some(Err(err)),
        }
    }
}

fn import_resolved_lines(text: &str) -> Result<ImportedNodes, ImportError> {
    if text.len() > MAX_DECODED_BYTES {
        return Err(ImportError::PayloadTooLarge {
            size: text.len(),
            limit: MAX_DECODED_BYTES,
        });
    }

    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut warnings = Vec::new();
    let mut used_tags: HashSet<String> = HashSet::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_URI_LEN {
            return Err(ImportError::UriTooLong {
                len: line.len(),
                limit: MAX_URI_LEN,
            });
        }
        match parse_uri(line) {
            Ok(ParsedNode::Outbound(mut obj)) => {
                if outbounds.len() + endpoints.len() >= MAX_NODES {
                    return Err(ImportError::TooManyNodes {
                        count: outbounds.len() + endpoints.len() + 1,
                        limit: MAX_NODES,
                    });
                }
                ensure_unique_tag(&mut obj, &mut used_tags, &mut warnings);
                outbounds.push(Value::Object(obj));
            }
            Ok(ParsedNode::Endpoint(mut obj)) => {
                if outbounds.len() + endpoints.len() >= MAX_NODES {
                    return Err(ImportError::TooManyNodes {
                        count: outbounds.len() + endpoints.len() + 1,
                        limit: MAX_NODES,
                    });
                }
                ensure_unique_tag(&mut obj, &mut used_tags, &mut warnings);
                endpoints.push(Value::Object(obj));
            }
            Err(err) => {
                warnings.push(format!("line {}: {err}", line_no + 1));
            }
        }
    }

    if outbounds.is_empty() && endpoints.is_empty() {
        return Err(ImportError::EmptyPayload);
    }

    Ok(ImportedNodes {
        outbounds,
        endpoints,
        warnings,
    })
}

enum ParsedNode {
    Outbound(Map<String, Value>),
    Endpoint(Map<String, Value>),
}

/// Checks whether `raw` contains recognized URI lines directly or after bounded base64/base64url decoding.
fn resolve_uri_lines(raw: &str) -> Result<Option<Cow<'_, str>>, ImportError> {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if contains_supported_scheme_line(trimmed) {
        return Ok(Some(Cow::Borrowed(trimmed)));
    }

    // Try bounded base64 / URL-safe-base64 decoding (common subscription payload).
    if let Some(bytes) = decode_base64_bounded(trimmed, MAX_DECODED_BYTES)?
        && let Ok(decoded) = String::from_utf8(bytes)
        && contains_supported_scheme_line(&decoded)
    {
        return Ok(Some(Cow::Owned(decoded)));
    }

    Ok(None)
}

fn contains_supported_scheme_line(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        SUPPORTED_SCHEMES.iter().any(|prefix| {
            trimmed
                .as_bytes()
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        })
    })
}

fn ensure_unique_tag(
    obj: &mut Map<String, Value>,
    used: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) {
    let base = obj
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("node")
        .to_owned();
    if used.insert(base.clone()) {
        return;
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used.insert(candidate.clone()) {
            warnings.push(format!(
                "duplicate node tag `{base}`, renamed to `{candidate}`"
            ));
            obj.insert("tag".to_owned(), Value::String(candidate));
            return;
        }
        suffix += 1;
    }
}

/// Parses a single proxy URI into a native sing-box outbound or endpoint object.
fn parse_uri(uri: &str) -> Result<ParsedNode, ImportError> {
    let Some((scheme_raw, _)) = uri.split_once("://") else {
        return Err(invalid_uri(uri, "missing `://` scheme separator"));
    };
    let scheme = scheme_raw.to_ascii_lowercase();

    match scheme.as_str() {
        "vless" => parse_vless(uri).map(ParsedNode::Outbound),
        "vmess" => parse_vmess(uri).map(ParsedNode::Outbound),
        "ss" => parse_shadowsocks(uri).map(ParsedNode::Outbound),
        "trojan" => parse_trojan(uri).map(ParsedNode::Outbound),
        "hysteria2" | "hy2" => parse_hysteria2(uri).map(ParsedNode::Outbound),
        "tuic" => parse_tuic(uri).map(ParsedNode::Outbound),
        "anytls" => parse_anytls(uri).map(ParsedNode::Outbound),
        "wg" | "wireguard" => parse_wireguard(uri).map(ParsedNode::Endpoint),
        "socks" | "socks5" => parse_socks(uri, "5").map(ParsedNode::Outbound),
        "socks4" => parse_socks(uri, "4").map(ParsedNode::Outbound),
        "socks4a" => parse_socks(uri, "4a").map(ParsedNode::Outbound),
        "http" => parse_http(uri, false).map(ParsedNode::Outbound),
        "https" => parse_http(uri, true).map(ParsedNode::Outbound),
        _ => Err(invalid_uri(uri, format!("unsupported scheme `{scheme}`"))),
    }
}

// ---------------------------------------------------------------------------
// VLESS
// ---------------------------------------------------------------------------

fn parse_vless(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let parsed = parse_url(uri)?;
    let uuid = pct_decode(parsed.username());
    if uuid.is_empty() {
        return Err(invalid_uri(uri, "vless URI missing uuid"));
    }
    let server = extract_host(&parsed, uri)?;
    let port = extract_nonzero_port(parsed.port(), uri, "vless URI missing port")?;
    let params = parse_raw_query(parsed.query());
    let tag = extract_tag(&parsed, "vless", &server, port);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("vless"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid));

    if let Some(flow) = non_empty_param(&params, &["flow"]) {
        obj.insert("flow".into(), json!(flow));
    }
    if let Some(pe) = non_empty_param(&params, &["packetEncoding", "packet_encoding"]) {
        obj.insert("packet_encoding".into(), json!(pe));
    }

    let security = non_empty_param(&params, &["security"])
        .unwrap_or("none")
        .to_ascii_lowercase();
    match security.as_str() {
        "tls" | "xtls" => {
            let mut tls = build_tls(&params, true, false, uri)?;
            apply_host_sni_fallback(&mut tls, &params);
            obj.insert("tls".into(), Value::Object(tls));
        }
        "reality" => {
            let tls = build_tls(&params, true, true, uri)?;
            obj.insert("tls".into(), Value::Object(tls));
        }
        "none" | "" => {}
        other => {
            return Err(invalid_uri(
                uri,
                format!("unsupported vless security `{other}`"),
            ));
        }
    }

    let net_type = non_empty_param(&params, &["type"]).unwrap_or("tcp");
    let host = non_empty_param(&params, &["host"]);
    let path = non_empty_param(&params, &["path"]);
    let service_name = non_empty_param(&params, &["serviceName", "service_name"]);
    if let Some(transport) = build_transport(net_type, host, path, service_name, uri)? {
        obj.insert("transport".into(), Value::Object(transport));
    }

    Ok(obj)
}

// ---------------------------------------------------------------------------
// VMess (v2rayN base64 JSON)
// ---------------------------------------------------------------------------

fn parse_vmess(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let payload = uri
        .split_once("://")
        .map(|(_, rest)| rest.trim())
        .unwrap_or("");
    // Strip any accidental trailing fragment after base64 payload.
    let (b64_part, frag_tag) = match payload.split_once('#') {
        Some((b, f)) => (b.trim(), Some(pct_decode(f))),
        None => (payload, None),
    };

    let bytes = decode_base64_lenient(b64_part)
        .ok_or_else(|| invalid_uri(uri, "invalid base64 payload in vmess URI"))?;
    let json_val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| invalid_uri(uri, format!("invalid vmess JSON: {e}")))?;
    let Some(src) = json_val.as_object() else {
        return Err(invalid_uri(uri, "vmess payload must be a JSON object"));
    };

    let server = json_str(src, "add")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_uri(uri, "vmess payload missing `add`"))?;
    let port = json_u16(src, "port")
        .filter(|&p| p != 0)
        .ok_or_else(|| invalid_uri(uri, "vmess payload missing or invalid `port`"))?;
    let uuid = json_str(src, "id")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_uri(uri, "vmess payload missing `id`"))?;

    let ps = json_str(src, "ps").filter(|s| !s.trim().is_empty());
    let tag = ps
        .or_else(|| frag_tag.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| format!("vmess-{server}:{port}"));

    let security = json_str(src, "scy")
        .or_else(|| json_str(src, "security"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_owned());

    let mut obj = Map::new();
    obj.insert("type".into(), json!("vmess"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid));
    obj.insert("security".into(), json!(security));

    if let Some(aid) = json_u32(src, "aid") {
        obj.insert("alter_id".into(), json!(aid));
    }
    if let Some(pe) = json_str(src, "packet_encoding").filter(|s| !s.is_empty()) {
        obj.insert("packet_encoding".into(), json!(pe));
    }

    let tls_flag = json_str(src, "tls").unwrap_or_default().to_ascii_lowercase();
    if tls_flag == "tls" || parse_bool(&tls_flag) {
        let mut tls = Map::new();
        tls.insert("enabled".into(), json!(true));
        if let Some(sni) = json_str(src, "sni")
            .filter(|s| !s.is_empty())
            .or_else(|| json_str(src, "host").filter(|s| !s.is_empty()))
        {
            tls.insert("server_name".into(), json!(sni));
        }
        if let Some(alpn) = json_str(src, "alpn").filter(|s| !s.is_empty()) {
            let list = split_csv(&alpn);
            if !list.is_empty() {
                tls.insert("alpn".into(), json!(list));
            }
        }
        if let Some(fp) = json_str(src, "fp").filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")) {
            tls.insert(
                "utls".into(),
                json!({ "enabled": true, "fingerprint": fp }),
            );
        }
        let insecure = json_bool(src, "allowInsecure")
            || json_bool(src, "insecure")
            || json_bool(src, "skip-cert-verify");
        if insecure {
            tls.insert("insecure".into(), json!(true));
        }
        obj.insert("tls".into(), Value::Object(tls));
    }

    let net = json_str(src, "net").unwrap_or_else(|| "tcp".to_owned());
    let header_type = json_str(src, "type").unwrap_or_default();
    let host = json_str(src, "host").filter(|s| !s.is_empty());
    let path = json_str(src, "path").filter(|s| !s.is_empty());

    let effective_net = if net.eq_ignore_ascii_case("tcp") && header_type.eq_ignore_ascii_case("http") {
        "http"
    } else {
        net.as_str()
    };
    let service_name = if effective_net.eq_ignore_ascii_case("grpc") {
        json_str(src, "serviceName")
            .filter(|s| !s.is_empty())
            .or_else(|| path.clone())
    } else {
        None
    };

    if let Some(transport) = build_transport(
        effective_net,
        host.as_deref(),
        path.as_deref(),
        service_name.as_deref(),
        uri,
    )? {
        obj.insert("transport".into(), Value::Object(transport));
    }

    Ok(obj)
}

// ---------------------------------------------------------------------------
// Shadowsocks (SIP002 & legacy full-base64)
// ---------------------------------------------------------------------------

fn parse_shadowsocks(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let rest = uri
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| invalid_uri(uri, "invalid ss URI"))?;

    let (without_frag, raw_frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };

    let (main_part, query_part) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };

    let (method, password, server, port, extra_query) = if let Some((userinfo_raw, host_path)) =
        main_part.rsplit_once('@')
    {
        // SIP002: userinfo@host:port[/]
        let host_port = host_path.trim_end_matches('/');
        let (server, port) = parse_host_port(host_port, uri)?;
        let (method, password) = decode_ss_userinfo(userinfo_raw, uri)?;
        (method, password, server, port, None)
    } else {
        // Legacy full-base64: ss://base64(method:password@host:port[/?plugin=...])
        let decoded_bytes = decode_base64_lenient(main_part.trim_end_matches('/'))
            .ok_or_else(|| invalid_uri(uri, "invalid legacy base64 ss URI"))?;
        let decoded = String::from_utf8(decoded_bytes)
            .map_err(|_| invalid_uri(uri, "legacy ss base64 payload is not valid UTF-8"))?;
        let (decoded_main, decoded_query) = match decoded.split_once('?') {
            Some((a, b)) => (a, Some(b.to_owned())),
            None => (decoded.as_str(), None),
        };
        let (cred, host_path) = decoded_main
            .rsplit_once('@')
            .ok_or_else(|| invalid_uri(uri, "decoded legacy ss payload missing `@`"))?;
        let (method, password) = cred
            .split_once(':')
            .ok_or_else(|| invalid_uri(uri, "decoded legacy ss payload missing `method:password`"))?;
        let (server, port) = parse_host_port(host_path.trim_end_matches('/'), uri)?;
        (
            method.to_owned(),
            password.to_owned(),
            server,
            port,
            decoded_query,
        )
    };

    if method.is_empty() {
        return Err(invalid_uri(uri, "shadowsocks URI missing encryption method"));
    }

    let tag = raw_frag
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("shadowsocks-{server}:{port}"));

    let mut obj = Map::new();
    obj.insert("type".into(), json!("shadowsocks"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("method".into(), json!(method));
    obj.insert("password".into(), json!(password));

    let effective_query = query_part.or(extra_query.as_deref());
    let params = parse_raw_query(effective_query);
    if let Some(plugin_raw) = non_empty_param(&params, &["plugin"]) {
        let (plugin, opts) = match plugin_raw.split_once(';') {
            Some((p, o)) => (p.trim(), Some(o.trim())),
            None => (plugin_raw.trim(), None),
        };
        if !plugin.is_empty() {
            let normalized_plugin = match plugin.to_ascii_lowercase().as_str() {
                "obfs-local" | "simple-obfs" | "simple-obfs-local" => "obfs-local",
                "v2ray-plugin" => "v2ray-plugin",
                _ => {
                    return Err(invalid_uri(
                        uri,
                        format!("unsupported shadowsocks plugin `{plugin}`"),
                    ));
                }
            };
            obj.insert("plugin".into(), json!(normalized_plugin));
            if let Some(opts) = opts.filter(|o| !o.is_empty()) {
                obj.insert("plugin_opts".into(), json!(opts));
            }
        }
    }

    Ok(obj)
}

fn decode_ss_userinfo(raw: &str, uri: &str) -> Result<(String, String), ImportError> {
    let decoded_pct = pct_decode(raw);
    if let Some((method, password)) = decoded_pct.split_once(':') {
        return Ok((method.to_owned(), password.to_owned()));
    }
    let bytes = decode_base64_lenient(&decoded_pct)
        .or_else(|| decode_base64_lenient(raw))
        .ok_or_else(|| invalid_uri(uri, "invalid base64 userinfo in ss URI"))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| invalid_uri(uri, "ss userinfo is not valid UTF-8"))?;
    let (method, password) = text
        .split_once(':')
        .ok_or_else(|| invalid_uri(uri, "ss userinfo missing `method:password`"))?;
    Ok((method.to_owned(), password.to_owned()))
}

// ---------------------------------------------------------------------------
// Trojan
// ---------------------------------------------------------------------------

fn parse_trojan(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let parsed = parse_url(uri)?;
    let password = extract_full_userinfo(&parsed);
    if password.is_empty() {
        return Err(invalid_uri(uri, "trojan URI missing password"));
    }
    let server = extract_host(&parsed, uri)?;
    let port = extract_nonzero_port(parsed.port(), uri, "trojan URI missing port")?;
    let params = parse_raw_query(parsed.query());
    let tag = extract_tag(&parsed, "trojan", &server, port);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("trojan"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("password".into(), json!(password));

    let security = non_empty_param(&params, &["security"])
        .unwrap_or("tls")
        .to_ascii_lowercase();
    if security != "none" {
        let is_reality = security == "reality";
        let mut tls = build_tls(&params, true, is_reality, uri)?;
        if !is_reality {
            apply_host_sni_fallback(&mut tls, &params);
        }
        obj.insert("tls".into(), Value::Object(tls));
    }

    let net_type = non_empty_param(&params, &["type"]).unwrap_or("tcp");
    let host = non_empty_param(&params, &["host"]);
    let path = non_empty_param(&params, &["path"]);
    let service_name = non_empty_param(&params, &["serviceName", "service_name"]);
    if let Some(transport) = build_transport(net_type, host, path, service_name, uri)? {
        obj.insert("transport".into(), Value::Object(transport));
    }

    Ok(obj)
}

// ---------------------------------------------------------------------------
// Hysteria2 (hysteria2:// & hy2://)
// ---------------------------------------------------------------------------

fn parse_hysteria2(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let parsed = parse_url(uri)?;
    let password = extract_full_userinfo(&parsed);
    let server = extract_host(&parsed, uri)?;
    if parsed.port() == Some(0) {
        return Err(invalid_uri(uri, "port must be non-zero"));
    }
    let explicit_port = parsed.port();
    let params = parse_raw_query(parsed.query());
    let server_ports = match non_empty_param(&params, &["mport", "ports"]) {
        Some(mport) => parse_singbox_port_ranges(mport, uri)?,
        None => Vec::new(),
    };
    let tag = extract_tag(&parsed, "hysteria2", &server, explicit_port.unwrap_or(443));

    let mut obj = Map::new();
    obj.insert("type".into(), json!("hysteria2"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    if let Some(port) = explicit_port {
        obj.insert("server_port".into(), json!(port));
    } else if server_ports.is_empty() {
        obj.insert("server_port".into(), json!(443));
    }
    if !password.is_empty() {
        obj.insert("password".into(), json!(password));
    }

    if !server_ports.is_empty() {
        obj.insert("server_ports".into(), json!(server_ports));
    }

    if let Some(obfs_type) = non_empty_param(&params, &["obfs"])
        && !obfs_type.eq_ignore_ascii_case("none")
    {
        let mut obfs = Map::new();
        obfs.insert("type".into(), json!(obfs_type));
        if let Some(obfs_pw) = non_empty_param(&params, &["obfs-password", "obfs_password"]) {
            obfs.insert("password".into(), json!(obfs_pw));
        }
        obj.insert("obfs".into(), Value::Object(obfs));
    }

    if let Some(up) = non_empty_param(&params, &["upmbps", "up_mbps"]).and_then(|s| s.parse::<u32>().ok()) {
        obj.insert("up_mbps".into(), json!(up));
    }
    if let Some(down) = non_empty_param(&params, &["downmbps", "down_mbps"]).and_then(|s| s.parse::<u32>().ok()) {
        obj.insert("down_mbps".into(), json!(down));
    }

    let mut tls = build_tls(&params, true, false, uri)?;
    if let Some(pin) = non_empty_param(&params, &["pinSHA256", "pin_sha256", "certificate_sha256"]) {
        let normalized = normalize_sha256_pin(pin, uri)?;
        tls.insert("certificate_sha256".into(), json!([normalized]));
    }
    if let Some(pubkey_pin) =
        non_empty_param(&params, &["pinPubKeySHA256", "certificate_public_key_sha256"])
    {
        let normalized = normalize_sha256_pin(pubkey_pin, uri)?;
        tls.insert("certificate_public_key_sha256".into(), json!([normalized]));
    }
    obj.insert("tls".into(), Value::Object(tls));

    Ok(obj)
}

fn parse_singbox_port_ranges(raw: &str, uri: &str) -> Result<Vec<String>, ImportError> {
    let mut out = Vec::new();
    for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = token.split_once('-').or_else(|| token.split_once(':')) {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| invalid_uri(uri, format!("invalid port range `{token}`")))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| invalid_uri(uri, format!("invalid port range `{token}`")))?;
            if start == 0 || end == 0 {
                return Err(invalid_uri(uri, format!("invalid port range `{token}`: port must be non-zero")));
            }
            if start > end {
                return Err(invalid_uri(uri, format!("inverted port range `{token}`")));
            }
            out.push(format!("{start}:{end}"));
        } else {
            let port: u16 = token
                .parse()
                .map_err(|_| invalid_uri(uri, format!("invalid port `{token}`")))?;
            if port == 0 {
                return Err(invalid_uri(uri, format!("invalid port `{token}`: port must be non-zero")));
            }
            out.push(format!("{port}:{port}"));
        }
    }
    Ok(out)
}

fn normalize_sha256_pin(raw: &str, uri: &str) -> Result<String, ImportError> {
    let s = raw.trim();
    let stripped = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .or_else(|| s.strip_prefix("sha256/"))
        .or_else(|| s.strip_prefix("SHA256/"))
        .unwrap_or(s)
        .trim();

    // Check hex (with or without `:` separators): 32 bytes = 64 hex digits.
    let hex_candidate: String = stripped.chars().filter(|&c| c != ':').collect();
    if hex_candidate.len() == 64 && hex_candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = [0u8; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&hex_candidate[i * 2..i * 2 + 2], 16)
                .map_err(|_| invalid_uri(uri, "invalid hex in pinSHA256"))?;
        }
        return Ok(STANDARD.encode(bytes));
    }

    // Otherwise check base64 decoding to 32 bytes.
    if let Some(decoded) = decode_base64_lenient(stripped)
        && decoded.len() == 32
    {
        return Ok(STANDARD.encode(decoded));
    }

    Err(invalid_uri(
        uri,
        format!("pinSHA256 `{raw}` must be 32-byte hex or base64 SHA-256 digest"),
    ))
}

// ---------------------------------------------------------------------------
// TUIC
// ---------------------------------------------------------------------------

fn parse_tuic(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let parsed = parse_url(uri)?;
    let raw_user = pct_decode(parsed.username());
    let raw_pass = parsed.password().map(pct_decode).unwrap_or_default();
    let (uuid, password) = if raw_pass.is_empty() {
        match raw_user.split_once(':') {
            Some((u, p)) => (u.to_owned(), p.to_owned()),
            None => (raw_user, String::new()),
        }
    } else {
        (raw_user, raw_pass)
    };
    if uuid.is_empty() {
        return Err(invalid_uri(uri, "tuic URI missing uuid"));
    }
    let server = extract_host(&parsed, uri)?;
    let port = extract_nonzero_port(parsed.port(), uri, "tuic URI missing port")?;
    let params = parse_raw_query(parsed.query());
    let tag = extract_tag(&parsed, "tuic", &server, port);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("tuic"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("uuid".into(), json!(uuid));
    if !password.is_empty() {
        obj.insert("password".into(), json!(password));
    }
    if let Some(cc) = non_empty_param(&params, &["congestion_control", "congestionControl"]) {
        obj.insert("congestion_control".into(), json!(cc));
    }
    let udp_over_stream = bool_param(&params, &["udp_over_stream", "udpOverStream"]);
    if udp_over_stream {
        obj.insert("udp_over_stream".into(), json!(true));
    } else if let Some(mode) = non_empty_param(&params, &["udp_relay_mode", "udpRelayMode"]) {
        obj.insert("udp_relay_mode".into(), json!(mode));
    }
    if bool_param(&params, &["reduce_rtt", "zero_rtt_handshake"]) {
        obj.insert("zero_rtt_handshake".into(), json!(true));
    }

    let mut tls = build_tls(&params, true, false, uri)?;
    if bool_param(&params, &["disable_sni", "disableSni"]) {
        tls.insert("disable_sni".into(), json!(true));
    }
    obj.insert("tls".into(), Value::Object(tls));

    Ok(obj)
}

// ---------------------------------------------------------------------------
// AnyTLS
// ---------------------------------------------------------------------------

fn parse_anytls(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let parsed = parse_url(uri)?;
    let password = extract_full_userinfo(&parsed);
    if password.is_empty() {
        return Err(invalid_uri(uri, "anytls URI missing password"));
    }
    let server = extract_host(&parsed, uri)?;
    let port = extract_nonzero_port_or_default(parsed.port(), 443, uri)?;
    let params = parse_raw_query(parsed.query());
    let tag = extract_tag(&parsed, "anytls", &server, port);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("anytls"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("password".into(), json!(password));

    let tls = build_tls(&params, true, false, uri)?;
    obj.insert("tls".into(), Value::Object(tls));

    Ok(obj)
}

// ---------------------------------------------------------------------------
// WireGuard Endpoint (wg:// & wireguard://) -> sing-box >= 1.14 `endpoints`
// ---------------------------------------------------------------------------

fn parse_wireguard(uri: &str) -> Result<Map<String, Value>, ImportError> {
    let rest = uri
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| invalid_uri(uri, "invalid wireguard URI"))?;

    let (without_frag, raw_frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (authority_part, query_part) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };

    // WireGuard base64 private keys may contain unescaped `/` and `+`, so split on `@` directly.
    let (userinfo_raw, host_path) = match authority_part.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority_part),
    };
    let (server, port) = parse_host_port(host_path.trim_end_matches('/'), uri)?;
    let params = parse_raw_query(query_part);

    let private_key = userinfo_raw
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            non_empty_param(&params, &["privatekey", "private_key", "secretkey"])
                .map(str::to_owned)
        })
        .ok_or_else(|| invalid_uri(uri, "wireguard URI missing private key"))?;

    let public_key = non_empty_param(&params, &["publickey", "public_key", "peer_public_key"])
        .ok_or_else(|| invalid_uri(uri, "wireguard URI missing `publickey`"))?;

    let tag = raw_frag
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("wireguard-{server}:{port}"));

    let mut endpoint = Map::new();
    endpoint.insert("type".into(), json!("wireguard"));
    endpoint.insert("tag".into(), json!(tag));
    endpoint.insert("private_key".into(), json!(private_key));

    let addr_raw = non_empty_param(
        &params,
        &[
            "address",
            "ip",
            "local_address",
            "local-address",
            "localAddress",
        ],
    )
    .ok_or_else(|| invalid_uri(uri, "wireguard URI missing local tunnel `address`"))?;
    let addresses: Vec<String> = split_csv(addr_raw)
        .into_iter()
        .map(normalize_cidr)
        .collect();
    if addresses.is_empty() {
        return Err(invalid_uri(
            uri,
            "wireguard URI has empty local tunnel `address`",
        ));
    }
    endpoint.insert("address".into(), json!(addresses));

    if let Some(mtu_str) = non_empty_param(&params, &["mtu"]) {
        let mtu: u32 = mtu_str
            .parse()
            .map_err(|_| invalid_uri(uri, format!("invalid wireguard mtu `{mtu_str}`")))?;
        endpoint.insert("mtu".into(), json!(mtu));
    }

    let mut peer = Map::new();
    peer.insert("address".into(), json!(server));
    peer.insert("port".into(), json!(port));
    peer.insert("public_key".into(), json!(public_key));

    if let Some(psk) = non_empty_param(&params, &["presharedkey", "pre_shared_key", "psk"]) {
        peer.insert("pre_shared_key".into(), json!(psk));
    }

    let allowed_ips = match non_empty_param(&params, &["allowed_ips", "allowedips"]) {
        Some(raw) => {
            let list = split_csv(raw);
            if list.is_empty() {
                vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]
            } else {
                list
            }
        }
        None => vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
    };
    peer.insert("allowed_ips".into(), json!(allowed_ips));

    if let Some(reserved_raw) = non_empty_param(&params, &["reserved"]) {
        peer.insert("reserved".into(), parse_wg_reserved(reserved_raw, uri)?);
    }

    endpoint.insert("peers".into(), Value::Array(vec![Value::Object(peer)]));

    Ok(endpoint)
}

fn normalize_cidr(addr: String) -> String {
    if addr.contains('/') {
        return addr;
    }
    if addr.parse::<Ipv4Addr>().is_ok() {
        return format!("{addr}/32");
    }
    if addr.parse::<Ipv6Addr>().is_ok() {
        return format!("{addr}/128");
    }
    addr
}

fn parse_wg_reserved(raw: &str, uri: &str) -> Result<Value, ImportError> {
    if raw.contains(',') {
        let mut bytes = Vec::new();
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let b: u8 = part
                .parse()
                .map_err(|_| invalid_uri(uri, format!("invalid wireguard reserved byte `{part}`")))?;
            bytes.push(b);
        }
        if bytes.len() != 3 {
            return Err(invalid_uri(
                uri,
                format!("wireguard reserved must have 3 bytes, got {}", bytes.len()),
            ));
        }
        return Ok(json!(bytes));
    }

    // Base64-encoded 3-byte reserved value.
    if let Some(decoded) = decode_base64_lenient(raw)
        && decoded.len() == 3
    {
        return Ok(json!(decoded));
    }

    Err(invalid_uri(
        uri,
        format!("invalid wireguard reserved value `{raw}`"),
    ))
}

// ---------------------------------------------------------------------------
// SOCKS & HTTP / HTTPS
// ---------------------------------------------------------------------------

fn parse_socks(uri: &str, version: &str) -> Result<Map<String, Value>, ImportError> {
    let rest = uri
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| invalid_uri(uri, "invalid socks URI"))?;

    let (without_frag, raw_frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (authority_part, _query_part) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };

    // Split on `@` BEFORE `Url::parse` so standard-base64 userinfo containing `/`
    // (e.g. `socks://YWI/OmM=@1.2.3.4:1080`) is not misread as a path separator.
    let (userinfo_raw, host_path) = match authority_part.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority_part),
    };

    let host_port = host_path.split_once('/').map_or(host_path, |(hp, _)| hp);
    let parsed_host = Url::parse(&format!("socks://{host_port}"))
        .map_err(|e| invalid_uri(uri, e.to_string()))?;
    let server = extract_host(&parsed_host, uri)?;
    let port = extract_nonzero_port(parsed_host.port(), uri, "socks URI missing port")?;

    let tag = raw_frag
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("socks-{server}:{port}"));

    let mut obj = Map::new();
    obj.insert("type".into(), json!("socks"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));
    obj.insert("version".into(), json!(version));

    if let Some(userinfo) = userinfo_raw.filter(|u| !u.is_empty()) {
        if let Some((u_raw, p_raw)) = userinfo.split_once(':') {
            let user = pct_decode(u_raw);
            let pass = pct_decode(p_raw);
            if !user.is_empty() {
                obj.insert("username".into(), json!(user));
            }
            if !pass.is_empty() {
                obj.insert("password".into(), json!(pass));
            }
        } else {
            let decoded_pct = pct_decode(userinfo);
            // Support base64-encoded `user:pass` in `socks://<b64>@host:port` (v2rayN/Shadowrocket).
            if let Some(bytes) =
                decode_base64_lenient(userinfo).or_else(|| decode_base64_lenient(&decoded_pct))
                && let Ok(text) = String::from_utf8(bytes)
                && let Some((u, p)) = text.split_once(':')
            {
                if !u.is_empty() {
                    obj.insert("username".into(), json!(u));
                }
                if !p.is_empty() {
                    obj.insert("password".into(), json!(p));
                }
                return Ok(obj);
            }
            if !decoded_pct.is_empty() {
                obj.insert("username".into(), json!(decoded_pct));
            }
        }
    }

    Ok(obj)
}

fn parse_http(uri: &str, is_https: bool) -> Result<Map<String, Value>, ImportError> {
    let parsed = parse_url(uri)?;
    if !matches!(parsed.path(), "" | "/") {
        return Err(invalid_uri(
            uri,
            "http/https proxy URI must not contain a non-root path",
        ));
    }
    let user = pct_decode(parsed.username());
    let pass = parsed.password().map(pct_decode).filter(|p| !p.is_empty());
    let has_credentials = !user.is_empty() || pass.is_some();
    if !uri_has_explicit_port(uri) && !has_credentials {
        return Err(invalid_uri(
            uri,
            "http/https proxy URI requires an explicit `:port` or username/password credentials",
        ));
    }
    let server = extract_host(&parsed, uri)?;
    let port = extract_nonzero_port_or_default(parsed.port(), if is_https { 443 } else { 80 }, uri)?;
    let params = parse_raw_query(parsed.query());
    let tag = extract_tag(&parsed, "http", &server, port);

    let mut obj = Map::new();
    obj.insert("type".into(), json!("http"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(server));
    obj.insert("server_port".into(), json!(port));

    if !user.is_empty() {
        obj.insert("username".into(), json!(user));
    }
    if let Some(pass) = pass {
        obj.insert("password".into(), json!(pass));
    }

    let enable_tls = is_https
        || bool_param(&params, &["tls"])
        || non_empty_param(&params, &["security"])
            .is_some_and(|s| s.eq_ignore_ascii_case("tls"));
    if enable_tls {
        let tls = build_tls(&params, true, false, uri)?;
        obj.insert("tls".into(), Value::Object(tls));
    }

    Ok(obj)
}

fn uri_has_explicit_port(uri: &str) -> bool {
    let Some((_, rest)) = uri.split_once("://") else {
        return false;
    };
    let authority_and_path = rest.split(['?', '#']).next().unwrap_or(rest);
    let authority = authority_and_path
        .split_once('/')
        .map_or(authority_and_path, |(a, _)| a);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp);
    if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .is_some_and(|(_, tail)| tail.starts_with(':') && tail.len() > 1)
    } else {
        host_port
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
    }
}

// ---------------------------------------------------------------------------
// Shared TLS, Transport & Parsing Helpers
// ---------------------------------------------------------------------------

fn build_tls(
    params: &HashMap<String, String>,
    enabled: bool,
    reality: bool,
    uri: &str,
) -> Result<Map<String, Value>, ImportError> {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(enabled));

    if let Some(sni) = non_empty_param(params, &["sni", "peer"]) {
        tls.insert("server_name".into(), json!(sni));
    }
    if bool_param(params, &["allowInsecure", "allow_insecure", "insecure"]) {
        tls.insert("insecure".into(), json!(true));
    }
    if let Some(alpn) = non_empty_param(params, &["alpn"]) {
        let list = split_csv(alpn);
        if !list.is_empty() {
            tls.insert("alpn".into(), json!(list));
        }
    }

    let fp = non_empty_param(params, &["fp", "fingerprint"])
        .filter(|s| !s.eq_ignore_ascii_case("none"));

    if reality {
        let pbk_raw = non_empty_param(params, &["pbk", "publicKey", "public_key"])
            .ok_or_else(|| invalid_uri(uri, "reality TLS missing `pbk` public key"))?;
        // sing-box decodes Reality public_key using RawURLEncoding (unpadded base64url).
        let pbk = match decode_base64_lenient(pbk_raw) {
            Some(bytes) if bytes.len() == 32 => URL_SAFE_NO_PAD.encode(bytes),
            _ => pbk_raw.trim_end_matches('=').to_owned(),
        };
        let mut reality_obj = Map::new();
        reality_obj.insert("enabled".into(), json!(true));
        reality_obj.insert("public_key".into(), json!(pbk));
        if let Some(sid) = non_empty_param(params, &["sid", "shortId", "short_id"]) {
            reality_obj.insert("short_id".into(), json!(sid));
        }
        tls.insert("reality".into(), Value::Object(reality_obj));
        // sing-box requires uTLS for Reality; default to "chrome" if fp is omitted.
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp.unwrap_or("chrome"),
            }),
        );
    } else if let Some(fp) = fp {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp,
            }),
        );
    }

    Ok(tls)
}

fn apply_host_sni_fallback(tls: &mut Map<String, Value>, params: &HashMap<String, String>) {
    if !tls.contains_key("server_name")
        && let Some(host_raw) = non_empty_param(params, &["host"])
        && let Some(first_host) = split_csv(host_raw).into_iter().next()
    {
        tls.insert("server_name".into(), json!(first_host));
    }
}

fn build_transport(
    net_type: &str,
    host: Option<&str>,
    path: Option<&str>,
    service_name: Option<&str>,
    uri: &str,
) -> Result<Option<Map<String, Value>>, ImportError> {
    match net_type.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" | "none" => Ok(None),
        "quic" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("quic"));
            Ok(Some(t))
        }
        "ws" | "websocket" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("ws"));
            if let Some(raw_path) = path {
                let (clean_path, ed) = split_ws_early_data(raw_path);
                if !clean_path.is_empty() {
                    t.insert("path".into(), json!(clean_path));
                }
                if let Some(max_ed) = ed {
                    t.insert("max_early_data".into(), json!(max_ed));
                    t.insert("early_data_header_name".into(), json!("Sec-WebSocket-Protocol"));
                }
            }
            if let Some(h) = host.filter(|h| !h.is_empty()) {
                t.insert("headers".into(), json!({ "Host": h }));
            }
            Ok(Some(t))
        }
        "grpc" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("grpc"));
            let svc = service_name
                .or(path)
                .map(|s| s.trim_start_matches('/'))
                .filter(|s| !s.is_empty());
            if let Some(svc) = svc {
                t.insert("service_name".into(), json!(svc));
            }
            Ok(Some(t))
        }
        "http" | "h2" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("http"));
            if let Some(h) = host {
                let hosts = split_csv(h);
                if !hosts.is_empty() {
                    t.insert("host".into(), json!(hosts));
                }
            }
            if let Some(p) = path.filter(|p| !p.is_empty()) {
                t.insert("path".into(), json!(p));
            }
            Ok(Some(t))
        }
        "httpupgrade" => {
            let mut t = Map::new();
            t.insert("type".into(), json!("httpupgrade"));
            if let Some(h) = host.filter(|h| !h.is_empty()) {
                t.insert("host".into(), json!(h));
            }
            if let Some(p) = path.filter(|p| !p.is_empty()) {
                t.insert("path".into(), json!(p));
            }
            Ok(Some(t))
        }
        other => Err(invalid_uri(
            uri,
            format!("unsupported transport `{other}`"),
        )),
    }
}

/// Extracts `?ed=<N>` early data parameter commonly embedded in V2Ray WS paths while
/// preserving all other query parameters.
fn split_ws_early_data(raw_path: &str) -> (Cow<'_, str>, Option<u32>) {
    let Some((base, query)) = raw_path.split_once('?') else {
        return (Cow::Borrowed(raw_path), None);
    };

    let mut ed: Option<u32> = None;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "ed"
            && let Ok(n) = v.parse::<u32>()
        {
            ed = Some(n);
            continue;
        }
        if !pair.is_empty() {
            kept.push(pair);
        }
    }

    if ed.is_none() {
        return (Cow::Borrowed(raw_path), None);
    }

    if kept.is_empty() {
        (Cow::Borrowed(base), ed)
    } else {
        (Cow::Owned(format!("{base}?{}", kept.join("&"))), ed)
    }
}

fn parse_url(uri: &str) -> Result<Url, ImportError> {
    Url::parse(uri).map_err(|e| invalid_uri(uri, e.to_string()))
}

fn extract_nonzero_port(
    port: Option<u16>,
    uri: &str,
    missing_msg: &str,
) -> Result<u16, ImportError> {
    match port {
        Some(0) => Err(invalid_uri(uri, "port must be non-zero")),
        Some(p) => Ok(p),
        None => Err(invalid_uri(uri, missing_msg)),
    }
}

fn extract_nonzero_port_or_default(
    port: Option<u16>,
    default: u16,
    uri: &str,
) -> Result<u16, ImportError> {
    match port {
        Some(0) => Err(invalid_uri(uri, "port must be non-zero")),
        Some(p) => Ok(p),
        None => Ok(default),
    }
}

fn extract_host(parsed: &Url, uri: &str) -> Result<String, ImportError> {
    let host = parsed
        .host_str()
        .ok_or_else(|| invalid_uri(uri, "missing host"))?;
    let clean = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if clean.is_empty() {
        return Err(invalid_uri(uri, "empty host"));
    }
    Ok(clean.to_owned())
}

fn extract_full_userinfo(parsed: &Url) -> String {
    let user = pct_decode(parsed.username());
    match parsed.password() {
        Some(pass) => format!("{user}:{}", pct_decode(pass)),
        None => user,
    }
}

fn extract_tag(parsed: &Url, node_type: &str, server: &str, port: u16) -> String {
    parsed
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{node_type}-{server}:{port}"))
}

/// Parses raw URL query string without converting `+` to spaces (preserving base64 keys/hashes).
fn parse_raw_query(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (pct_decode(k), pct_decode(v)),
            None => (pct_decode(pair), String::new()),
        };
        if !k.is_empty() {
            map.insert(k, v);
        }
    }
    map
}

fn non_empty_param<'a>(params: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = params.get(*key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn bool_param(params: &HashMap<String, String>, keys: &[&str]) -> bool {
    non_empty_param(params, keys).is_some_and(parse_bool)
}

fn parse_bool(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_host_port(host_port: &str, uri: &str) -> Result<(String, u16), ImportError> {
    let s = host_port.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| invalid_uri(uri, format!("invalid IPv6 host:port `{s}`")))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| invalid_uri(uri, format!("invalid port `{port_part}`")))?;
        if port == 0 {
            return Err(invalid_uri(uri, "port must be non-zero"));
        }
        if host.is_empty() {
            return Err(invalid_uri(uri, "empty IPv6 host"));
        }
        return Ok((host.to_owned(), port));
    }

    let (host, port_part) = s
        .rsplit_once(':')
        .ok_or_else(|| invalid_uri(uri, format!("missing port in `{s}`")))?;
    if host.contains(':') {
        return Err(invalid_uri(uri, "unbracketed IPv6 host"));
    }
    let port: u16 = port_part
        .parse()
        .map_err(|_| invalid_uri(uri, format!("invalid port `{port_part}`")))?;
    if port == 0 {
        return Err(invalid_uri(uri, "port must be non-zero"));
    }
    if host.is_empty() {
        return Err(invalid_uri(uri, "empty host"));
    }
    Ok((host.to_owned(), port))
}

fn pct_decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn decode_base64_bounded(raw: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, ImportError> {
    let mut non_ws = 0usize;
    let mut trailing_eq = 0usize;
    let mut valid_alphabet = true;
    for &b in raw.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            trailing_eq += 1;
            non_ws += 1;
            continue;
        }
        if trailing_eq > 0 {
            valid_alphabet = false;
            break;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')) {
            valid_alphabet = false;
            break;
        }
        non_ws += 1;
    }
    if non_ws == 0 || !valid_alphabet {
        return Ok(None);
    }

    let unpadded_len = non_ws - trailing_eq;
    let estimated = (unpadded_len / 4) * 3
        + match unpadded_len % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    if estimated > max_bytes {
        return Err(ImportError::PayloadTooLarge {
            size: estimated,
            limit: max_bytes,
        });
    }

    let decoded = decode_base64_lenient(raw);
    if let Some(bytes) = &decoded
        && bytes.len() > max_bytes
    {
        return Err(ImportError::PayloadTooLarge {
            size: bytes.len(),
            limit: max_bytes,
        });
    }
    Ok(decoded)
}

fn decode_base64_lenient(raw: &str) -> Option<Vec<u8>> {
    let compact: Vec<u8> = raw
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return None;
    }
    let unpadded = compact
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(&[][..], |idx| &compact[..=idx]);
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(unpadded))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(unpadded))
        .ok()
}

fn json_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn json_u16(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn json_u32(obj: &Map<String, Value>, key: &str) -> Option<u32> {
    match obj.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn json_bool(obj: &Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => parse_bool(s),
        Some(Value::Number(n)) => n.as_u64().is_some_and(|v| v != 0),
        _ => false,
    }
}

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "password",
    "pass",
    "passwd",
    "pwd",
    "obfs-password",
    "obfs_password",
    "privatekey",
    "private_key",
    "secretkey",
    "secret_key",
    "secret",
    "pbk",
    "publickey",
    "public_key",
    "psk",
    "presharedkey",
    "pre_shared_key",
    "id",
    "uuid",
    "token",
    "auth",
    "key",
];

fn redact_uri(uri: &str) -> String {
    const MAX_REDACTED_LEN: usize = 256;

    let Some((scheme, rest)) = uri.split_once("://") else {
        let stripped = uri.rsplit_once('@').map_or(uri, |(_, after)| after);
        return truncate_utf8(stripped, MAX_REDACTED_LEN);
    };

    let (without_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (authority_path, query) = match without_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (without_frag, None),
    };

    let scheme_lower = scheme.to_ascii_lowercase();
    let mut out = String::with_capacity(uri.len().min(MAX_REDACTED_LEN + 16));
    out.push_str(scheme);
    out.push_str("://");

    if scheme_lower == "vmess" || (scheme_lower == "ss" && !authority_path.contains('@')) {
        out.push_str("<redacted>");
    } else if let Some((_, after_at)) = authority_path.rsplit_once('@') {
        out.push_str("<redacted>@");
        out.push_str(after_at);
    } else {
        out.push_str(authority_path);
    }

    if let Some(q) = query {
        out.push('?');
        for (idx, pair) in q.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, _)) = pair.split_once('=') {
                let key_lower = k.to_ascii_lowercase();
                if SENSITIVE_QUERY_KEYS.contains(&key_lower.as_str()) {
                    out.push_str(k);
                    out.push_str("=<redacted>");
                } else {
                    out.push_str(pair);
                }
            } else {
                out.push_str(pair);
            }
        }
    }

    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }

    truncate_utf8(&out, MAX_REDACTED_LEN)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&s[..end]);
    out.push_str("...");
    out
}

fn invalid_uri(uri: &str, reason: impl Into<String>) -> ImportError {
    ImportError::InvalidUri {
        uri: redact_uri(uri),
        reason: reason.into(),
    }
}
