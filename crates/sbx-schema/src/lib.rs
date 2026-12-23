//! sing-box >= 1.14 schema validation, version floor checks, and deprecated (Tier 3) guardrails.

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Minimum supported sing-box version baseline (ADR-0001).
pub const MIN_SING_BOX_VERSION: (u64, u64, u64) = (1, 14, 0);

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("invalid JSON schema: {0}")]
    InvalidSchema(String),
    #[error("failed to parse sing-box version `{0}`")]
    InvalidVersion(String),
    #[error("failed to run sing-box schema: {0}")]
    Command(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaIssue {
    pub pointer: String,
    pub message: String,
    pub deprecated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSingBoxVersion {
    pub raw: String,
    pub semver: String,
    pub supported: bool,
    pub tags: Vec<String>,
}

/// Parses `sing-box version` stdout and checks whether version >= 1.14.0.
pub fn parse_sing_box_version(output: &str) -> Result<ParsedSingBoxVersion, SchemaError> {
    let first = output
        .lines()
        .find(|l| l.trim_start().starts_with("sing-box version"))
        .ok_or_else(|| SchemaError::InvalidVersion(output.trim().to_owned()))?;
    let raw = first
        .trim()
        .strip_prefix("sing-box version")
        .unwrap_or("")
        .trim()
        .to_owned();
    let parsed = Version::parse(&raw).map_err(|_| SchemaError::InvalidVersion(raw.clone()))?;
    let min = Version::new(
        MIN_SING_BOX_VERSION.0,
        MIN_SING_BOX_VERSION.1,
        MIN_SING_BOX_VERSION.2,
    );
    // Treat pre-releases of >= 1.14 (like 1.15.0-alpha.9) as supported; pre-releases of 1.14.0-alpha are below 1.14.0.
    let supported = (parsed.major, parsed.minor, parsed.patch) > (min.major, min.minor, min.patch)
        || parsed >= min;

    let tags = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("Tags:"))
        .map(|s| {
            s.split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Ok(ParsedSingBoxVersion {
        raw,
        semver: parsed.to_string(),
        supported,
        tags,
    })
}

/// Wrapper around a compiled Draft 2020-12 JSON Schema emitted by `sing-box schema`.
pub struct SingBoxSchemaValidator {
    validator: jsonschema::Validator,
}

impl SingBoxSchemaValidator {
    pub fn from_schema_value(schema: &Value) -> Result<Self, SchemaError> {
        let validator = jsonschema::validator_for(schema)
            .map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;
        Ok(Self { validator })
    }

    pub fn validate(&self, instance: &Value) -> Vec<SchemaIssue> {
        self.validator
            .iter_errors(instance)
            .map(|e| SchemaIssue {
                pointer: e.instance_path.to_string(),
                message: e.to_string(),
                deprecated: false,
            })
            .collect()
    }
}

/// Rejects Tier 3 pre-1.14 deprecated sing-box fields/types (ADR-0001).
/// Implemented in Wave 1.
pub fn check_tier3_deprecated(_config: &Value) -> Vec<SchemaIssue> {
    Vec::new()
}
