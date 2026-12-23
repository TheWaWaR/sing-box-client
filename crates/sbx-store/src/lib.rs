//! Git-friendly JSON/JSONC configuration tree + separated state/cache store (Q15:A).

use std::path::{Path, PathBuf};

use sbx_core::{
    AppSettings, CompiledConfig, EntityId, Module, ModuleKind, Profile, Source, SourceSnapshot,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON parse error at {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("id mismatch in file {path}: expected `{expected}`, found `{actual}`")]
    IdMismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },
}

#[derive(Debug, Clone)]
pub struct StorePaths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl StorePaths {
    pub fn default_user() -> Self {
        let config_dir = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("sbx");
        let state_dir = dirs::data_local_dir()
            .or_else(dirs::cache_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("sbx");
        Self {
            config_dir,
            state_dir,
        }
    }

    pub fn new(config_dir: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            state_dir: state_dir.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkspaceStore {
    paths: StorePaths,
}

impl WorkspaceStore {
    pub fn open(paths: StorePaths) -> Result<Self, StoreError> {
        Ok(Self { paths })
    }

    pub fn paths(&self) -> &StorePaths {
        &self.paths
    }

    pub fn config_dir(&self) -> &Path {
        &self.paths.config_dir
    }

    pub fn state_dir(&self) -> &Path {
        &self.paths.state_dir
    }

    pub fn load_settings(&self) -> Result<AppSettings, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn save_settings(&self, _settings: &AppSettings) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }

    pub fn list_sources(&self) -> Result<Vec<Source>, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn get_source(&self, _id: &EntityId) -> Result<Source, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn save_source(&self, _source: &Source) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn delete_source(&self, _id: &EntityId) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }

    pub fn list_modules(&self, _kind: Option<ModuleKind>) -> Result<Vec<Module>, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn get_module(&self, _kind: ModuleKind, _id: &EntityId) -> Result<Module, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn save_module(&self, _module: &Module) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn delete_module(&self, _kind: ModuleKind, _id: &EntityId) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }

    pub fn list_profiles(&self) -> Result<Vec<Profile>, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn get_profile(&self, _id: &EntityId) -> Result<Profile, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn save_profile(&self, _profile: &Profile) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn delete_profile(&self, _id: &EntityId) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }

    pub fn get_snapshot(&self, _source_id: &EntityId) -> Result<Option<SourceSnapshot>, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn save_snapshot(&self, _snapshot: &SourceSnapshot) -> Result<(), StoreError> {
        todo!("implemented in Wave 1B")
    }

    pub fn save_compiled(&self, _compiled: &CompiledConfig) -> Result<PathBuf, StoreError> {
        todo!("implemented in Wave 1B")
    }
    pub fn load_compiled(
        &self,
        _profile_id: &EntityId,
    ) -> Result<Option<CompiledConfig>, StoreError> {
        todo!("implemented in Wave 1B")
    }
}
