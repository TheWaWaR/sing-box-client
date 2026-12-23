use std::collections::BTreeMap;

use thiserror::Error;

use crate::model::{CompiledConfig, EntityId, Module, ModuleRef, Profile, SourceSnapshot};

#[derive(Debug, Error)]
pub enum CompileError {
    #[error("missing module `{kind:?}/{id}` referenced by profile")]
    MissingModule {
        kind: crate::model::ModuleKind,
        id: EntityId,
    },
    #[error("missing snapshot for source `{0}`")]
    MissingSnapshot(EntityId),
    #[error("invalid regex `{pattern}`: {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("detour binding cycle detected: {0}")]
    DetourCycle(String),
    #[error("invalid patch pointer `{pointer}`: {reason}")]
    InvalidPatchPointer { pointer: String, reason: String },
    #[error("passthrough profile config must be a JSON object")]
    InvalidPassthroughConfig,
    #[error("tier 3 deprecated sing-box configuration rejected: {0}")]
    DeprecatedConfig(String),
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub inject_managed_api: bool,
    pub managed_api_tag: String,
    pub managed_api_listen: String,
    pub managed_api_port: u16,
    pub managed_api_secret: String,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            inject_managed_api: true,
            managed_api_tag: "sbx-managed-api".to_owned(),
            managed_api_listen: "127.0.0.1".to_owned(),
            managed_api_port: 0,
            managed_api_secret: String::new(),
        }
    }
}

pub struct CompileInput<'a> {
    pub profile: &'a Profile,
    pub modules: &'a BTreeMap<ModuleRef, Module>,
    pub snapshots: &'a BTreeMap<EntityId, SourceSnapshot>,
    pub options: CompileOptions,
}

/// Deterministic Profile -> CompiledConfig compiler (implemented in Wave 1).
pub fn compile_profile(_input: &CompileInput<'_>) -> Result<CompiledConfig, CompileError> {
    todo!("implemented in Wave 1A")
}
