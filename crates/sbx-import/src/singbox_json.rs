//! Native sing-box >= 1.14 JSON / JSONC importer.

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::jsonc::strip_jsonc;
use crate::{ImportError, ImportedNodes, Importer, MAX_NODES, MAX_RAW_BYTES};

/// Explicit pure-proxy outbound protocol allowlist accepted from untrusted JSON sources.
/// Explicitly excludes `tor` (host binary execution), structural groups (`direct`, `selector`,
/// `urltest`), and deprecated Tier 3 legacy outbounds (`block`, `dns`, `wireguard`).
const ALLOWED_PROXY_OUTBOUND_TYPES: &[&str] = &[
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "shadowtls",
    "mieru",
    "naive",
    "anytls",
    "socks",
    "http",
    "ssh",
];

/// Structural outbound types not imported as proxy nodes.
const STRUCTURAL_OUTBOUND_TYPES: &[&str] = &["direct", "selector", "urltest"];

/// Tier 3 deprecated / legacy outbound types rejected with explicit warnings.
const LEGACY_OUTBOUND_TYPES: &[&str] = &["block", "dns", "wireguard"];

/// Client endpoint types accepted from top-level `endpoints`.
const CLIENT_ENDPOINT_TYPES: &[&str] = &[
    "wireguard",
    "tailscale",
    "openconnect",
    "openvpn-client",
    "ikev2-client",
    "sstp-client",
    "masque-client",
];

/// Imports proxy `outbounds` and client `endpoints` from native sing-box JSON/JSONC
/// (either a full sing-box configuration object or a bare JSON array of outbound objects).
#[derive(Debug, Default, Clone, Copy)]
pub struct SingBoxJsonImporter;

impl Importer for SingBoxJsonImporter {
    fn id(&self) -> &'static str {
        "singbox-json"
    }

    fn can_import(&self, raw: &str) -> bool {
        if raw.len() > MAX_RAW_BYTES || !starts_like_jsonc(raw) {
            return false;
        }
        let cleaned = strip_jsonc(raw);
        let trimmed = cleaned.trim();
        if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            return false;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        matches_singbox_shape(&value)
    }

    fn import_nodes(&self, raw: &str) -> Result<ImportedNodes, ImportError> {
        if raw.len() > MAX_RAW_BYTES {
            return Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            });
        }
        let cleaned = strip_jsonc(raw);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            return Err(ImportError::EmptyPayload);
        }

        let parsed: Value = serde_json::from_str(trimmed)?;
        extract_from_value(parsed)
    }

    fn try_import(&self, raw: &str) -> Option<Result<ImportedNodes, ImportError>> {
        if raw.len() > MAX_RAW_BYTES {
            return Some(Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            }));
        }
        if !starts_like_jsonc(raw) {
            return None;
        }
        let cleaned = strip_jsonc(raw);
        let trimmed = cleaned.trim();
        if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            return None;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
            return None;
        };
        if !matches_singbox_shape(&parsed) {
            return None;
        }
        Some(extract_from_value(parsed))
    }
}

fn starts_like_jsonc(raw: &str) -> bool {
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim_start();
    matches!(trimmed.as_bytes().first(), Some(b'{' | b'[' | b'/'))
}

fn matches_singbox_shape(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            matches!(map.get("outbounds"), Some(Value::Array(_)))
                || matches!(map.get("endpoints"), Some(Value::Array(_)))
        }
        Value::Array(items) => {
            items.is_empty()
                || items.iter().any(|item| {
                    item.as_object()
                        .and_then(|o| o.get("type"))
                        .and_then(Value::as_str)
                        .is_some()
                })
        }
        _ => false,
    }
}

fn extract_from_value(parsed: Value) -> Result<ImportedNodes, ImportError> {
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut warnings = Vec::new();
    let mut excluded_tags = HashSet::new();

    match parsed {
        Value::Object(mut root) => {
            let has_outbounds = root.contains_key("outbounds");
            let has_endpoints = root.contains_key("endpoints");
            if !has_outbounds && !has_endpoints {
                return Err(ImportError::UnsupportedFormat);
            }

            if let Some(raw_outbounds) = root.remove("outbounds") {
                match raw_outbounds {
                    Value::Array(items) => {
                        extract_outbounds(
                            items,
                            &mut outbounds,
                            endpoints.len(),
                            &mut excluded_tags,
                            &mut warnings,
                        )?;
                    }
                    _ => {
                        warnings.push("top-level `outbounds` is not an array; ignored".to_owned());
                    }
                }
            }

            if let Some(raw_endpoints) = root.remove("endpoints") {
                match raw_endpoints {
                    Value::Array(items) => {
                        extract_endpoints(
                            items,
                            &mut endpoints,
                            outbounds.len(),
                            &mut excluded_tags,
                            &mut warnings,
                        )?;
                    }
                    _ => {
                        warnings.push("top-level `endpoints` is not an array; ignored".to_owned());
                    }
                }
            }
        }
        Value::Array(items) => {
            extract_outbounds(
                items,
                &mut outbounds,
                0,
                &mut excluded_tags,
                &mut warnings,
            )?;
        }
        _ => return Err(ImportError::UnsupportedFormat),
    }

    strip_dangling_detours(&mut outbounds, &mut endpoints, &excluded_tags, &mut warnings);

    if outbounds.is_empty() && endpoints.is_empty() {
        return Err(ImportError::EmptyPayload);
    }

    Ok(ImportedNodes {
        outbounds,
        endpoints,
        warnings,
    })
}

fn extract_outbounds(
    items: Vec<Value>,
    out: &mut Vec<Value>,
    existing_other: usize,
    excluded_tags: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<(), ImportError> {
    for (idx, item) in items.into_iter().enumerate() {
        let Value::Object(mut obj) = item else {
            warnings.push(format!("outbounds[{idx}]: expected JSON object, skipped"));
            continue;
        };

        let Some(node_type) = obj.get("type").and_then(Value::as_str).map(str::to_owned) else {
            warnings.push(format!("outbounds[{idx}]: missing string `type`, skipped"));
            continue;
        };

        let raw_tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        if !ALLOWED_PROXY_OUTBOUND_TYPES.contains(&node_type.as_str()) {
            if !raw_tag.trim().is_empty() {
                excluded_tags.insert(raw_tag.clone());
            }
            if STRUCTURAL_OUTBOUND_TYPES.contains(&node_type.as_str()) {
                warnings.push(format!(
                    "skipped structural outbound `{}` (type `{node_type}`)",
                    display_tag(&raw_tag, idx)
                ));
            } else if LEGACY_OUTBOUND_TYPES.contains(&node_type.as_str()) {
                let hint = if node_type == "wireguard" {
                    " (deprecated in sing-box >= 1.14; use top-level `endpoints` instead)"
                } else {
                    " (deprecated legacy outbound in sing-box >= 1.14)"
                };
                warnings.push(format!(
                    "skipped legacy outbound `{}` (type `{node_type}`){hint}",
                    display_tag(&raw_tag, idx)
                ));
            } else if node_type.eq_ignore_ascii_case("tor") {
                warnings.push(format!(
                    "skipped disallowed outbound `{}` (type `{node_type}` is prohibited in imported sources)",
                    display_tag(&raw_tag, idx)
                ));
            } else {
                warnings.push(format!(
                    "skipped unsupported outbound `{}` (type `{node_type}` is not in pure-proxy allowlist)",
                    display_tag(&raw_tag, idx)
                ));
            }
            continue;
        }

        if out.len() + existing_other >= MAX_NODES {
            return Err(ImportError::TooManyNodes {
                count: out.len() + existing_other + 1,
                limit: MAX_NODES,
            });
        }

        let effective_tag = if raw_tag.trim().is_empty() {
            let fallback = fallback_tag(&node_type, &obj, idx);
            warnings.push(format!(
                "outbounds[{idx}] (type `{node_type}`): missing `tag`, assigned `{fallback}`"
            ));
            obj.insert("tag".to_owned(), Value::String(fallback.clone()));
            fallback
        } else {
            raw_tag
        };

        sanitize_imported_node_fields("outbound", &effective_tag, &mut obj, warnings);

        out.push(Value::Object(obj));
    }
    Ok(())
}

fn extract_endpoints(
    items: Vec<Value>,
    out: &mut Vec<Value>,
    existing_other: usize,
    excluded_tags: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<(), ImportError> {
    for (idx, item) in items.into_iter().enumerate() {
        let Value::Object(mut obj) = item else {
            warnings.push(format!("endpoints[{idx}]: expected JSON object, skipped"));
            continue;
        };

        let Some(ep_type) = obj.get("type").and_then(Value::as_str).map(str::to_owned) else {
            warnings.push(format!("endpoints[{idx}]: missing string `type`, skipped"));
            continue;
        };

        let raw_tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        if !CLIENT_ENDPOINT_TYPES.contains(&ep_type.as_str()) {
            if !raw_tag.trim().is_empty() {
                excluded_tags.insert(raw_tag.clone());
            }
            warnings.push(format!(
                "skipped non-client endpoint `{}` (type `{ep_type}`)",
                display_tag(&raw_tag, idx)
            ));
            continue;
        }

        if out.len() + existing_other >= MAX_NODES {
            return Err(ImportError::TooManyNodes {
                count: out.len() + existing_other + 1,
                limit: MAX_NODES,
            });
        }

        let effective_tag = if raw_tag.trim().is_empty() {
            let fallback = fallback_tag(&ep_type, &obj, idx);
            warnings.push(format!(
                "endpoints[{idx}] (type `{ep_type}`): missing `tag`, assigned `{fallback}`"
            ));
            obj.insert("tag".to_owned(), Value::String(fallback.clone()));
            fallback
        } else {
            raw_tag
        };

        sanitize_imported_node_fields("endpoint", &effective_tag, &mut obj, warnings);

        out.push(Value::Object(obj));
    }
    Ok(())
}

fn sanitize_imported_node_fields(
    kind_label: &str,
    node_tag: &str,
    obj: &mut Map<String, Value>,
    warnings: &mut Vec<String>,
) {
    if let Some(removed) = obj.remove("domain_strategy")
        && !removed.is_null()
    {
        warnings.push(format!(
            "stripped deprecated `domain_strategy` on {kind_label} `{node_tag}`"
        ));
    }
    strip_dangerous_fields_recursive(kind_label, node_tag, obj, "", warnings);
}

fn is_dangerous_import_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "executable_path" | "extra_args" | "wrapper_path" | "system" | "system_interface"
    ) || lower.ends_with("_path")
        || lower.ends_with("_directory")
}

fn strip_dangerous_fields_recursive(
    kind_label: &str,
    node_tag: &str,
    map: &mut Map<String, Value>,
    prefix: &str,
    warnings: &mut Vec<String>,
) {
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let field_path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if is_dangerous_import_key(&key) {
            let removed = map.remove(&key);
            if removed.as_ref().is_some_and(|v| !v.is_null()) {
                warnings.push(format!(
                    "stripped unsafe host/filesystem field `{field_path}` on {kind_label} `{node_tag}`"
                ));
            }
            continue;
        }
        if let Some(val) = map.get_mut(&key) {
            strip_dangerous_in_value(kind_label, node_tag, val, &field_path, warnings);
        }
        // Clean up empty openconnect wrapper containers (`csd`, `hip`, `tncc`) after stripping `wrapper_path`.
        if matches!(key.to_ascii_lowercase().as_str(), "csd" | "hip" | "tncc")
            && map
                .get(&key)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty)
        {
            map.remove(&key);
        }
    }
}

fn strip_dangerous_in_value(
    kind_label: &str,
    node_tag: &str,
    val: &mut Value,
    prefix: &str,
    warnings: &mut Vec<String>,
) {
    match val {
        Value::Object(child_map) => {
            strip_dangerous_fields_recursive(kind_label, node_tag, child_map, prefix, warnings);
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let item_path = format!("{prefix}[{idx}]");
                strip_dangerous_in_value(kind_label, node_tag, item, &item_path, warnings);
            }
        }
        _ => {}
    }
}

fn strip_dangling_detours(
    outbounds: &mut [Value],
    endpoints: &mut [Value],
    excluded_tags: &HashSet<String>,
    warnings: &mut Vec<String>,
) {
    let mut kept_tags = HashSet::with_capacity(outbounds.len() + endpoints.len());
    for node in outbounds.iter().chain(endpoints.iter()) {
        if let Some(tag) = node
            .as_object()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            kept_tags.insert(tag.to_owned());
        }
    }

    for (kind_label, nodes) in [("outbound", outbounds), ("endpoint", endpoints)] {
        for node in nodes.iter_mut() {
            let Some(obj) = node.as_object_mut() else {
                continue;
            };
            let node_tag = obj
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("<untagged>")
                .to_owned();
            let Some(detour_val) = obj.get("detour") else {
                continue;
            };
            let should_strip = match detour_val.as_str() {
                Some(target) => {
                    let trimmed = target.trim();
                    trimmed.is_empty()
                        || excluded_tags.contains(trimmed)
                        || !kept_tags.contains(trimmed)
                }
                None => true,
            };
            if should_strip {
                let removed = obj.remove("detour").unwrap();
                if !removed.is_null() {
                    let target_desc = removed.as_str().unwrap_or("<non-string>");
                    let reason = if excluded_tags.contains(target_desc)
                        || matches!(target_desc, "direct" | "block" | "dns")
                    {
                        "points to excluded non-proxy node"
                    } else {
                        "target not found in imported proxy nodes"
                    };
                    warnings.push(format!(
                        "stripped dangling `detour` (`{target_desc}`) on {kind_label} `{node_tag}` ({reason})"
                    ));
                }
            }
        }
    }
}

fn display_tag(tag: &str, idx: usize) -> String {
    if tag.trim().is_empty() {
        format!("#{idx}")
    } else {
        tag.to_owned()
    }
}

fn fallback_tag(node_type: &str, obj: &serde_json::Map<String, Value>, idx: usize) -> String {
    if let (Some(server), Some(port)) = (
        obj.get("server").and_then(Value::as_str).filter(|s| !s.is_empty()),
        obj.get("server_port").and_then(Value::as_u64),
    ) {
        return format!("{node_type}-{server}:{port}");
    }
    format!("{node_type}-{idx}")
}
