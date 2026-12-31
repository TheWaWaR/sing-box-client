//! Pluggable `Importer` boundary for translating external source formats into native
//! sing-box >= 1.14 outbounds/endpoints or `Passthrough` Profiles (ADR-0001).

mod clash_yaml;
mod hash;
mod jsonc;
mod singbox_json;
mod uri;

use sbx_core::{EntityId, Profile, ProfileMode, SourceSnapshot, SubscriptionUserInfo};
use serde_json::Value;
use thiserror::Error;

pub use clash_yaml::ClashYamlImporter;
pub use hash::canonical_content_hash;
pub use jsonc::strip_jsonc;
pub use singbox_json::SingBoxJsonImporter;
pub use uri::UriListImporter;

/// Maximum accepted raw import payload size in bytes (16 MiB).
pub const MAX_RAW_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted decoded payload size in bytes (16 MiB).
pub const MAX_DECODED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted imported nodes (outbounds + endpoints) per payload.
pub const MAX_NODES: usize = 10_000;
/// Maximum accepted length of a single URI line in bytes (16 KiB).
pub const MAX_URI_LEN: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("unsupported format")]
    UnsupportedFormat,
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid YAML: {0}")]
    InvalidYaml(String),
    #[error("invalid URI `{uri}`: {reason}")]
    InvalidUri { uri: String, reason: String },
    #[error("empty import payload")]
    EmptyPayload,
    #[error("import payload too large: {size} bytes exceeds limit of {limit} bytes")]
    PayloadTooLarge { size: usize, limit: usize },
    #[error("too many imported nodes: {count} exceeds limit of {limit}")]
    TooManyNodes { count: usize, limit: usize },
    #[error("URI length {len} bytes exceeds limit of {limit} bytes")]
    UriTooLong { len: usize, limit: usize },
    #[error("unsafe host execution field rejected at `{pointer}`: {reason}")]
    UnsafeConfig { pointer: String, reason: String },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportedNodes {
    pub outbounds: Vec<Value>,
    pub endpoints: Vec<Value>,
    pub warnings: Vec<String>,
}

/// Format boundary trait for pluggable importers (Q7:C).
pub trait Importer: Send + Sync {
    fn id(&self) -> &'static str;
    fn can_import(&self, raw: &str) -> bool;
    fn import_nodes(&self, raw: &str) -> Result<ImportedNodes, ImportError>;

    /// Single-pass probe and import. Returns `None` if this importer does not recognize `raw`.
    fn try_import(&self, raw: &str) -> Option<Result<ImportedNodes, ImportError>> {
        if self.can_import(raw) {
            Some(self.import_nodes(raw))
        } else {
            None
        }
    }
}

/// Ordered registry of pluggable format importers.
pub struct ImporterRegistry {
    importers: Vec<Box<dyn Importer>>,
}

impl ImporterRegistry {
    /// Creates an empty registry with no importers registered.
    pub fn new() -> Self {
        Self {
            importers: Vec::new(),
        }
    }

    /// Creates a registry populated with the built-in importers
    /// (`SingBoxJsonImporter`, `ClashYamlImporter`, `UriListImporter`).
    pub fn with_builtins() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(SingBoxJsonImporter));
        reg.register(Box::new(ClashYamlImporter));
        reg.register(Box::new(UriListImporter));
        reg
    }

    /// Appends a pluggable importer to the registry.
    pub fn register(&mut self, importer: Box<dyn Importer>) {
        self.importers.push(importer);
    }

    /// Returns registered importers in evaluation order.
    pub fn importers(&self) -> &[Box<dyn Importer>] {
        &self.importers
    }

    /// Tries registered importers in order using single-pass `try_import`.
    pub fn import_auto(&self, raw: &str) -> Result<ImportedNodes, ImportError> {
        if raw.len() > MAX_RAW_BYTES {
            return Err(ImportError::PayloadTooLarge {
                size: raw.len(),
                limit: MAX_RAW_BYTES,
            });
        }
        if raw.strip_prefix('\u{feff}').unwrap_or(raw).trim().is_empty() {
            return Err(ImportError::EmptyPayload);
        }
        for importer in &self.importers {
            if let Some(result) = importer.try_import(raw) {
                return result;
            }
        }
        Err(ImportError::UnsupportedFormat)
    }
}

impl Default for ImporterRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

/// Imports nodes from raw text using built-in importers (native sing-box JSON, URI list, base64 URI list).
pub fn import_auto(raw: &str) -> Result<ImportedNodes, ImportError> {
    ImporterRegistry::default().import_auto(raw)
}

/// Wraps an entire native sing-box JSON/JSONC document into a `Passthrough` Profile.
pub fn import_passthrough_profile(
    id: EntityId,
    name: String,
    raw_json: &str,
) -> Result<Profile, ImportError> {
    if raw_json.len() > MAX_RAW_BYTES {
        return Err(ImportError::PayloadTooLarge {
            size: raw_json.len(),
            limit: MAX_RAW_BYTES,
        });
    }
    let cleaned = strip_jsonc(raw_json);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Err(ImportError::EmptyPayload);
    }
    let config: Value = serde_json::from_str(trimmed)?;
    if !config.is_object() {
        return Err(ImportError::UnsupportedFormat);
    }
    validate_passthrough_no_host_exec(&config)?;
    Ok(Profile {
        id,
        name,
        notes: None,
        mode: ProfileMode::Passthrough {
            config,
            overlay_modules: Vec::new(),
        },
    })
}

fn validate_passthrough_no_host_exec(doc: &Value) -> Result<(), ImportError> {
    if let Some(outbounds) = doc.get("outbounds").and_then(Value::as_array) {
        for (idx, ob) in outbounds.iter().enumerate() {
            if ob
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("tor"))
            {
                return Err(ImportError::UnsafeConfig {
                    pointer: format!("/outbounds/{idx}/type"),
                    reason: "outbound type `tor` is disallowed because it can spawn local binaries"
                        .to_owned(),
                });
            }
        }
    }
    check_host_exec_fields_recursive(doc, "")
}

fn check_host_exec_fields_recursive(value: &Value, pointer: &str) -> Result<(), ImportError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let escaped = k.replace('~', "~0").replace('/', "~1");
                let child_ptr = format!("{pointer}/{escaped}");
                if !v.is_null()
                    && matches!(
                        k.to_ascii_lowercase().as_str(),
                        "executable_path" | "extra_args" | "wrapper_path"
                    )
                {
                    return Err(ImportError::UnsafeConfig {
                        pointer: child_ptr,
                        reason: format!(
                            "host command execution field `{k}` is disallowed in imported configurations"
                        ),
                    });
                }
                check_host_exec_fields_recursive(v, &child_ptr)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                check_host_exec_fields_recursive(item, &format!("{pointer}/{idx}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Parses a `Subscription-Userinfo` header value such as:
/// `upload=1073741824; download=2147483648; total=107374182400; expire=1798761600`.
pub fn parse_subscription_userinfo(header_value: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    for segment in header_value.split(';') {
        let Some((raw_key, raw_val)) = segment.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "upload" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.upload_bytes = Some(n);
                }
            }
            "download" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.download_bytes = Some(n);
                }
            }
            "total" => {
                if let Ok(n) = val.parse::<u64>() {
                    info.total_bytes = Some(n);
                }
            }
            "expire" => {
                if let Ok(n) = val.parse::<i64>()
                    && n > 0
                {
                    info.expire_unix_secs = Some(n);
                }
            }
            _ => {}
        }
    }
    if info.is_empty() { None } else { Some(info) }
}

/// Builds a `SourceSnapshot` from imported nodes with a deterministic lowercase SHA-256 `content_hash`.
pub fn build_snapshot(
    source_id: EntityId,
    fetched_at_unix_ms: i64,
    nodes: ImportedNodes,
    etag: Option<String>,
) -> SourceSnapshot {
    build_snapshot_with_metadata(source_id, fetched_at_unix_ms, nodes, etag, None)
}

/// Builds a `SourceSnapshot` including optional subscription traffic/expiration metadata.
pub fn build_snapshot_with_metadata(
    source_id: EntityId,
    fetched_at_unix_ms: i64,
    nodes: ImportedNodes,
    etag: Option<String>,
    subscription_info: Option<SubscriptionUserInfo>,
) -> SourceSnapshot {
    let content_hash = canonical_content_hash(&nodes.outbounds, &nodes.endpoints);
    SourceSnapshot {
        source_id,
        fetched_at_unix_ms,
        outbounds: nodes.outbounds,
        endpoints: nodes.endpoints,
        etag,
        content_hash,
        subscription_info,
    }
}
