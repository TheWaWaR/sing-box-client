//! Pluggable `Importer` boundary for translating external source formats into native
//! sing-box >= 1.14 outbounds/endpoints or `Passthrough` Profiles (ADR-0001).

use sbx_core::{EntityId, Profile, SourceSnapshot};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("unsupported format")]
    UnsupportedFormat,
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid URI `{uri}`: {reason}")]
    InvalidUri { uri: String, reason: String },
    #[error("empty import payload")]
    EmptyPayload,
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
}

/// Imports nodes from raw text using built-in importers (native sing-box JSON, URI list, base64 URI list).
pub fn import_auto(_raw: &str) -> Result<ImportedNodes, ImportError> {
    todo!("implemented in Wave 1C")
}

/// Wraps an entire native sing-box JSON document into a `Passthrough` Profile.
pub fn import_passthrough_profile(
    _id: EntityId,
    _name: String,
    _raw_json: &str,
) -> Result<Profile, ImportError> {
    todo!("implemented in Wave 1C")
}

/// Builds a `SourceSnapshot` from imported nodes.
pub fn build_snapshot(
    source_id: EntityId,
    fetched_at_unix_ms: i64,
    nodes: ImportedNodes,
    etag: Option<String>,
) -> SourceSnapshot {
    SourceSnapshot {
        source_id,
        fetched_at_unix_ms,
        outbounds: nodes.outbounds,
        endpoints: nodes.endpoints,
        etag,
        content_hash: String::new(),
    }
}
