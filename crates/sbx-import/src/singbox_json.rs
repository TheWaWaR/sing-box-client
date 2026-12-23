//! Native sing-box >= 1.14 JSON / JSONC importer.

use serde_json::Value;

use crate::jsonc::strip_jsonc;
use crate::{ImportError, ImportedNodes, Importer, MAX_NODES, MAX_RAW_BYTES};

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
                        extract_outbounds(items, &mut outbounds, endpoints.len(), &mut warnings)?;
                    }
                    _ => {
                        warnings.push("top-level `outbounds` is not an array; ignored".to_owned());
                    }
                }
            }

            if let Some(raw_endpoints) = root.remove("endpoints") {
                match raw_endpoints {
                    Value::Array(items) => {
                        extract_endpoints(items, &mut endpoints, outbounds.len(), &mut warnings)?;
                    }
                    _ => {
                        warnings.push("top-level `endpoints` is not an array; ignored".to_owned());
                    }
                }
            }
        }
        Value::Array(items) => {
            extract_outbounds(items, &mut outbounds, 0, &mut warnings)?;
        }
        _ => return Err(ImportError::UnsupportedFormat),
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

fn extract_outbounds(
    items: Vec<Value>,
    out: &mut Vec<Value>,
    existing_other: usize,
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

        if STRUCTURAL_OUTBOUND_TYPES.contains(&node_type.as_str()) {
            warnings.push(format!(
                "skipped structural outbound `{}` (type `{node_type}`)",
                display_tag(&raw_tag, idx)
            ));
            continue;
        }

        if LEGACY_OUTBOUND_TYPES.contains(&node_type.as_str()) {
            let hint = if node_type == "wireguard" {
                " (deprecated in sing-box >= 1.14; use top-level `endpoints` instead)"
            } else {
                " (deprecated legacy outbound in sing-box >= 1.14)"
            };
            warnings.push(format!(
                "skipped legacy outbound `{}` (type `{node_type}`){hint}",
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

        if raw_tag.trim().is_empty() {
            let fallback = fallback_tag(&node_type, &obj, idx);
            warnings.push(format!(
                "outbounds[{idx}] (type `{node_type}`): missing `tag`, assigned `{fallback}`"
            ));
            obj.insert("tag".to_owned(), Value::String(fallback));
        }

        out.push(Value::Object(obj));
    }
    Ok(())
}

fn extract_endpoints(
    items: Vec<Value>,
    out: &mut Vec<Value>,
    existing_other: usize,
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

        if raw_tag.trim().is_empty() {
            let fallback = fallback_tag(&ep_type, &obj, idx);
            warnings.push(format!(
                "endpoints[{idx}] (type `{ep_type}`): missing `tag`, assigned `{fallback}`"
            ));
            obj.insert("tag".to_owned(), Value::String(fallback));
        }

        out.push(Value::Object(obj));
    }
    Ok(())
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
