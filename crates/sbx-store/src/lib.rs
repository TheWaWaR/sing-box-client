//! Git-friendly JSON/JSONC configuration tree + separated state/cache store (Q15:A).

mod atomic;
mod jsonc;
mod seed;
mod sha256;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sbx_core::{
    AppSettings, CompileDiagnostic, CompiledConfig, EntityId, Module, ModuleKind, ModuleRef,
    Profile, ProfileMode, Source, SourceMap, SourceSnapshot, SystemProxyIntent,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

pub use crate::jsonc::strip_jsonc_comments;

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
    #[error(
        "module kind mismatch in file {path}: expected `{}`, found `{}`",
        expected.dir_name(),
        actual.dir_name()
    )]
    KindMismatch {
        path: PathBuf,
        expected: ModuleKind,
        actual: ModuleKind,
    },
    #[error("{entity} is still referenced by profile(s): {}", profiles.join(", "))]
    InUse {
        entity: String,
        profiles: Vec<String>,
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
        let state_dir = dirs::state_dir()
            .or_else(dirs::data_local_dir)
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompiledMeta {
    profile_id: EntityId,
    sha256: String,
    source_map: SourceMap,
    diagnostics: Vec<CompileDiagnostic>,
    system_proxy_intent: Option<SystemProxyIntent>,
    has_tun: bool,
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

    // -----------------------------------------------------------------------
    // Path helpers
    // -----------------------------------------------------------------------

    pub fn settings_path(&self) -> PathBuf {
        self.paths.config_dir.join("settings.json")
    }

    pub fn sources_dir(&self) -> PathBuf {
        self.paths.config_dir.join("sources")
    }

    pub fn source_path(&self, id: &EntityId) -> PathBuf {
        self.sources_dir().join(format!("{}.json", id.as_str()))
    }

    pub fn modules_dir(&self, kind: ModuleKind) -> PathBuf {
        self.paths
            .config_dir
            .join("modules")
            .join(kind.dir_name())
    }

    pub fn module_path(&self, kind: ModuleKind, id: &EntityId) -> PathBuf {
        self.modules_dir(kind)
            .join(format!("{}.json", id.as_str()))
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.paths.config_dir.join("profiles")
    }

    pub fn profile_path(&self, id: &EntityId) -> PathBuf {
        self.profiles_dir().join(format!("{}.json", id.as_str()))
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.paths.state_dir.join("snapshots")
    }

    pub fn snapshot_path(&self, source_id: &EntityId) -> PathBuf {
        self.snapshots_dir()
            .join(format!("{}.json", source_id.as_str()))
    }

    pub fn compiled_dir(&self) -> PathBuf {
        self.paths.state_dir.join("compiled")
    }

    pub fn compiled_config_path(&self, profile_id: &EntityId) -> PathBuf {
        self.compiled_dir()
            .join(format!("{}.json", profile_id.as_str()))
    }

    pub fn compiled_meta_path(&self, profile_id: &EntityId) -> PathBuf {
        self.compiled_dir()
            .join(format!("{}.meta.json", profile_id.as_str()))
    }

    pub fn bins_dir(&self) -> PathBuf {
        self.paths.state_dir.join("bins")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.paths.state_dir.join("logs")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.paths.state_dir.join("runtime")
    }

    // -----------------------------------------------------------------------
    // Settings
    // -----------------------------------------------------------------------

    pub fn load_settings(&self) -> Result<AppSettings, StoreError> {
        let path = self.settings_path();
        match read_optional_jsonc(self.config_dir(), &path)? {
            Some(settings) => Ok(settings),
            None => Ok(AppSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        let path = self.settings_path();
        write_pretty_json(self.config_dir(), &path, settings)
    }

    // -----------------------------------------------------------------------
    // Sources
    // -----------------------------------------------------------------------

    pub fn list_sources(&self) -> Result<Vec<Source>, StoreError> {
        let mut sources = Vec::new();
        for (path, stem) in list_json_entries(self.config_dir(), &self.sources_dir())? {
            let source: Source = read_jsonc(self.config_dir(), &path)?;
            check_id_match(&path, &stem, source.id.as_str())?;
            sources.push(source);
        }
        sources.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(sources)
    }

    pub fn get_source(&self, id: &EntityId) -> Result<Source, StoreError> {
        let path = self.source_path(id);
        let source: Source = read_optional_jsonc(self.config_dir(), &path)?
            .ok_or_else(|| StoreError::NotFound(format!("source `{id}`")))?;
        check_id_match(&path, id.as_str(), source.id.as_str())?;
        Ok(source)
    }

    pub fn save_source(&self, source: &Source) -> Result<(), StoreError> {
        let path = self.source_path(&source.id);
        write_pretty_json(self.config_dir(), &path, source)
    }

    pub fn delete_source(&self, id: &EntityId) -> Result<(), StoreError> {
        let path = self.source_path(id);
        atomic::validate_path_within_root(self.config_dir(), &path)?;
        let referencing = self.profiles_referencing_source(id)?;
        if !referencing.is_empty() {
            return Err(StoreError::InUse {
                entity: format!("source `{id}`"),
                profiles: referencing,
            });
        }
        remove_required_file(self.config_dir(), &path, || format!("source `{id}`"))?;
        let _ = self.delete_snapshot(id);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Modules
    // -----------------------------------------------------------------------

    pub fn list_modules(&self, kind: Option<ModuleKind>) -> Result<Vec<Module>, StoreError> {
        let kinds: &[ModuleKind] = match &kind {
            Some(k) => std::slice::from_ref(k),
            None => &ModuleKind::ALL,
        };

        let mut modules = Vec::new();
        for &k in kinds {
            for (path, stem) in list_json_entries(self.config_dir(), &self.modules_dir(k))? {
                let module: Module = read_jsonc(self.config_dir(), &path)?;
                check_id_match(&path, &stem, module.id.as_str())?;
                check_kind_match(&path, k, module.kind())?;
                modules.push(module);
            }
        }
        modules.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.kind().cmp(&b.kind())));
        Ok(modules)
    }

    pub fn get_module(&self, kind: ModuleKind, id: &EntityId) -> Result<Module, StoreError> {
        let path = self.module_path(kind, id);
        let module: Module = read_optional_jsonc(self.config_dir(), &path)?.ok_or_else(|| {
            StoreError::NotFound(format!("module `{}/{id}`", kind.dir_name()))
        })?;
        check_id_match(&path, id.as_str(), module.id.as_str())?;
        check_kind_match(&path, kind, module.kind())?;
        Ok(module)
    }

    pub fn save_module(&self, module: &Module) -> Result<(), StoreError> {
        let path = self.module_path(module.kind(), &module.id);
        write_pretty_json(self.config_dir(), &path, module)
    }

    pub fn delete_module(&self, kind: ModuleKind, id: &EntityId) -> Result<(), StoreError> {
        let path = self.module_path(kind, id);
        atomic::validate_path_within_root(self.config_dir(), &path)?;
        let target_ref = ModuleRef {
            kind,
            id: id.clone(),
        };
        let referencing = self.profiles_referencing_module(&target_ref)?;
        if !referencing.is_empty() {
            return Err(StoreError::InUse {
                entity: format!("module `{}/{id}`", kind.dir_name()),
                profiles: referencing,
            });
        }
        remove_required_file(self.config_dir(), &path, || {
            format!("module `{}/{id}`", kind.dir_name())
        })
    }

    /// Reads the raw JSON/JSONC source text of a module verbatim (preserving comments and formatting)
    /// for `$EDITOR` or raw JSON editor workflows.
    pub fn read_module_raw(&self, kind: ModuleKind, id: &EntityId) -> Result<String, StoreError> {
        let path = self.module_path(kind, id);
        atomic::validate_path_within_root(self.config_dir(), &path)?;
        match fs::read_to_string(&path) {
            Ok(raw) => Ok(raw),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Err(StoreError::NotFound(
                format!("module `{}/{id}`", kind.dir_name()),
            )),
            Err(source) => Err(StoreError::Io { path, source }),
        }
    }

    /// Parses and validates raw JSON/JSONC module text (checking both `id` and `kind`) before
    /// atomically persisting the raw text verbatim so user comments and formatting are preserved.
    pub fn write_module_raw(
        &self,
        kind: ModuleKind,
        id: &EntityId,
        raw: &str,
    ) -> Result<Module, StoreError> {
        let path = self.module_path(kind, id);
        atomic::validate_path_within_root(self.config_dir(), &path)?;
        let stripped = strip_jsonc_comments(raw);
        let module: Module = serde_json::from_str(&stripped).map_err(|source| StoreError::Json {
            path: path.clone(),
            source,
        })?;
        check_id_match(&path, id.as_str(), module.id.as_str())?;
        check_kind_match(&path, kind, module.kind())?;
        atomic::atomic_write(self.config_dir(), &path, raw.as_bytes())?;
        Ok(module)
    }

    // -----------------------------------------------------------------------
    // Profiles
    // -----------------------------------------------------------------------

    pub fn list_profiles(&self) -> Result<Vec<Profile>, StoreError> {
        let mut profiles = Vec::new();
        for (path, stem) in list_json_entries(self.config_dir(), &self.profiles_dir())? {
            let profile: Profile = read_jsonc(self.config_dir(), &path)?;
            check_id_match(&path, &stem, profile.id.as_str())?;
            profiles.push(profile);
        }
        profiles.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(profiles)
    }

    pub fn get_profile(&self, id: &EntityId) -> Result<Profile, StoreError> {
        let path = self.profile_path(id);
        let profile: Profile = read_optional_jsonc(self.config_dir(), &path)?
            .ok_or_else(|| StoreError::NotFound(format!("profile `{id}`")))?;
        check_id_match(&path, id.as_str(), profile.id.as_str())?;
        Ok(profile)
    }

    pub fn save_profile(&self, profile: &Profile) -> Result<(), StoreError> {
        let path = self.profile_path(&profile.id);
        write_pretty_json(self.config_dir(), &path, profile)
    }

    pub fn delete_profile(&self, id: &EntityId) -> Result<(), StoreError> {
        let path = self.profile_path(id);
        remove_required_file(self.config_dir(), &path, || format!("profile `{id}`"))?;
        self.delete_compiled(id)?;
        let settings_path = self.settings_path();
        if let Some(mut settings) =
            read_optional_jsonc::<AppSettings>(self.config_dir(), &settings_path)?
            && settings.active_profile_id.as_ref() == Some(id)
        {
            settings.active_profile_id = None;
            self.save_settings(&settings)?;
        }
        Ok(())
    }

    fn profiles_referencing_source(&self, source_id: &EntityId) -> Result<Vec<String>, StoreError> {
        let mut refs = Vec::new();
        for profile in self.list_profiles()? {
            if let ProfileMode::Composed { sources, .. } = &profile.mode
                && sources.contains(source_id)
            {
                refs.push(profile.id.as_str().to_owned());
            }
        }
        Ok(refs)
    }

    fn profiles_referencing_module(&self, target: &ModuleRef) -> Result<Vec<String>, StoreError> {
        let mut refs = Vec::new();
        for profile in self.list_profiles()? {
            let referenced = match &profile.mode {
                ProfileMode::Composed { modules, .. } => modules.contains(target),
                ProfileMode::Passthrough {
                    overlay_modules, ..
                } => overlay_modules.contains(target),
            };
            if referenced {
                refs.push(profile.id.as_str().to_owned());
            }
        }
        Ok(refs)
    }

    // -----------------------------------------------------------------------
    // Source Snapshots (state_dir)
    // -----------------------------------------------------------------------

    pub fn get_snapshot(
        &self,
        source_id: &EntityId,
    ) -> Result<Option<SourceSnapshot>, StoreError> {
        let path = self.snapshot_path(source_id);
        let Some(snapshot) = read_optional_json::<SourceSnapshot>(self.state_dir(), &path)? else {
            return Ok(None);
        };
        check_id_match(&path, source_id.as_str(), snapshot.source_id.as_str())?;
        Ok(Some(snapshot))
    }

    pub fn save_snapshot(&self, snapshot: &SourceSnapshot) -> Result<(), StoreError> {
        let path = self.snapshot_path(&snapshot.source_id);
        write_pretty_json(self.state_dir(), &path, snapshot)
    }

    pub fn delete_snapshot(&self, source_id: &EntityId) -> Result<(), StoreError> {
        let path = self.snapshot_path(source_id);
        remove_optional_file(self.state_dir(), &path)
    }

    // -----------------------------------------------------------------------
    // Compiled Configs (state_dir)
    // -----------------------------------------------------------------------

    pub fn save_compiled(&self, compiled: &CompiledConfig) -> Result<PathBuf, StoreError> {
        let json_path = self.compiled_config_path(&compiled.profile_id);
        let meta_path = self.compiled_meta_path(&compiled.profile_id);

        atomic::atomic_write(
            self.state_dir(),
            &json_path,
            compiled.canonical_json.as_bytes(),
        )?;

        let meta = CompiledMeta {
            profile_id: compiled.profile_id.clone(),
            sha256: compiled.sha256.clone(),
            source_map: compiled.source_map.clone(),
            diagnostics: compiled.diagnostics.clone(),
            system_proxy_intent: compiled.system_proxy_intent.clone(),
            has_tun: compiled.has_tun,
        };
        write_pretty_json(self.state_dir(), &meta_path, &meta)?;

        Ok(json_path)
    }

    pub fn load_compiled(
        &self,
        profile_id: &EntityId,
    ) -> Result<Option<CompiledConfig>, StoreError> {
        let json_path = self.compiled_config_path(profile_id);
        let meta_path = self.compiled_meta_path(profile_id);

        atomic::validate_path_within_root(self.state_dir(), &json_path)?;
        atomic::validate_path_within_root(self.state_dir(), &meta_path)?;

        let canonical_json = match fs::read_to_string(&json_path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(StoreError::Io {
                    path: json_path,
                    source,
                });
            }
        };

        let Some(meta) = read_optional_json::<CompiledMeta>(self.state_dir(), &meta_path)? else {
            return Ok(None);
        };
        check_id_match(&meta_path, profile_id.as_str(), meta.profile_id.as_str())?;

        if sha256::sha256_hex(canonical_json.as_bytes()) != meta.sha256 {
            return Ok(None);
        }

        let json: serde_json::Value =
            serde_json::from_str(&canonical_json).map_err(|source| StoreError::Json {
                path: json_path,
                source,
            })?;

        Ok(Some(CompiledConfig {
            profile_id: meta.profile_id,
            json,
            canonical_json,
            sha256: meta.sha256,
            source_map: meta.source_map,
            diagnostics: meta.diagnostics,
            system_proxy_intent: meta.system_proxy_intent,
            has_tun: meta.has_tun,
        }))
    }

    pub fn delete_compiled(&self, profile_id: &EntityId) -> Result<(), StoreError> {
        remove_optional_file(self.state_dir(), &self.compiled_config_path(profile_id))?;
        remove_optional_file(self.state_dir(), &self.compiled_meta_path(profile_id))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Higher-level workspace helpers
    // -----------------------------------------------------------------------

    /// Returns the set of disabled (`enabled == false`) Source IDs referenced by `profile`.
    ///
    /// Propagates [`StoreError::NotFound`] if any referenced Source does not exist in the store.
    pub fn load_disabled_sources(
        &self,
        profile: &Profile,
    ) -> Result<BTreeSet<EntityId>, StoreError> {
        let mut disabled = BTreeSet::new();
        if let ProfileMode::Composed { sources, .. } = &profile.mode {
            let mut seen = BTreeSet::new();
            for source_id in sources {
                if !seen.insert(source_id) {
                    continue;
                }
                let source = self.get_source(source_id)?;
                if !source.enabled {
                    disabled.insert(source_id.clone());
                }
            }
        }
        Ok(disabled)
    }

    /// Loads the target profile, every module referenced by it (`Composed.modules` or
    /// `Passthrough.overlay_modules`), and all present snapshots for its enabled sources.
    ///
    /// Disabled sources (`enabled == false`) are filtered out of the returned in-memory
    /// `Profile`'s `Composed.sources` (and their snapshots omitted) so downstream
    /// `compile_profile` calls skip them cleanly. Deleted/non-existent sources fail with
    /// [`StoreError::NotFound`] rather than being misreported as missing snapshots.
    #[allow(clippy::type_complexity)]
    pub fn load_compile_inputs(
        &self,
        profile_id: &EntityId,
    ) -> Result<
        (
            Profile,
            BTreeMap<ModuleRef, Module>,
            BTreeMap<EntityId, SourceSnapshot>,
        ),
        StoreError,
    > {
        let mut profile = self.get_profile(profile_id)?;
        let mut modules = BTreeMap::new();
        let mut snapshots = BTreeMap::new();

        match &mut profile.mode {
            ProfileMode::Composed {
                sources,
                modules: module_refs,
                ..
            } => {
                for mref in module_refs.iter() {
                    if !modules.contains_key(mref) {
                        let module = self.get_module(mref.kind, &mref.id)?;
                        modules.insert(mref.clone(), module);
                    }
                }
                let mut seen_sources = BTreeSet::new();
                let mut disabled_sources = BTreeSet::new();
                for source_id in sources.iter() {
                    if !seen_sources.insert(source_id.clone()) {
                        continue;
                    }
                    let source = self.get_source(source_id)?;
                    if !source.enabled {
                        disabled_sources.insert(source_id.clone());
                        continue;
                    }
                    if let Some(snapshot) = self.get_snapshot(source_id)? {
                        snapshots.insert(source_id.clone(), snapshot);
                    }
                }
                if !disabled_sources.is_empty() {
                    sources.retain(|s| !disabled_sources.contains(s));
                }
            }
            ProfileMode::Passthrough {
                overlay_modules, ..
            } => {
                for mref in overlay_modules.iter() {
                    if !modules.contains_key(mref) {
                        let module = self.get_module(mref.kind, &mref.id)?;
                        modules.insert(mref.clone(), module);
                    }
                }
            }
        }

        Ok((profile, modules, snapshots))
    }

    /// Seeds a valid sing-box >= 1.14 starter workspace when no profiles exist yet.
    /// Idempotent: returns immediately without modifying existing files once any profile exists.
    pub fn ensure_default_workspace(&self) -> Result<(), StoreError> {
        seed::ensure_default_workspace(self)
    }
}

// ---------------------------------------------------------------------------
// Internal I/O & validation helpers
// ---------------------------------------------------------------------------

fn check_id_match(path: &Path, expected: &str, actual: &str) -> Result<(), StoreError> {
    if actual != expected {
        return Err(StoreError::IdMismatch {
            path: path.to_path_buf(),
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        });
    }
    Ok(())
}

fn check_kind_match(
    path: &Path,
    expected: ModuleKind,
    actual: ModuleKind,
) -> Result<(), StoreError> {
    if actual != expected {
        return Err(StoreError::KindMismatch {
            path: path.to_path_buf(),
            expected,
            actual,
        });
    }
    Ok(())
}

fn read_jsonc<T: DeserializeOwned>(root: &Path, path: &Path) -> Result<T, StoreError> {
    atomic::validate_path_within_root(root, path)?;
    let raw = fs::read_to_string(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let stripped = strip_jsonc_comments(&raw);
    serde_json::from_str(&stripped).map_err(|source| StoreError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn read_optional_jsonc<T: DeserializeOwned>(
    root: &Path,
    path: &Path,
) -> Result<Option<T>, StoreError> {
    atomic::validate_path_within_root(root, path)?;
    match fs::read_to_string(path) {
        Ok(raw) => {
            let stripped = strip_jsonc_comments(&raw);
            let value = serde_json::from_str(&stripped).map_err(|source| StoreError::Json {
                path: path.to_path_buf(),
                source,
            })?;
            Ok(Some(value))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn read_optional_json<T: DeserializeOwned>(
    root: &Path,
    path: &Path,
) -> Result<Option<T>, StoreError> {
    atomic::validate_path_within_root(root, path)?;
    match fs::read_to_string(path) {
        Ok(raw) => {
            let value = serde_json::from_str(&raw).map_err(|source| StoreError::Json {
                path: path.to_path_buf(),
                source,
            })?;
            Ok(Some(value))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn write_pretty_json<T: Serialize>(
    root: &Path,
    path: &Path,
    value: &T,
) -> Result<(), StoreError> {
    let mut text = serde_json::to_string_pretty(value).map_err(|source| StoreError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    text.push('\n');
    atomic::atomic_write(root, path, text.as_bytes())
}

fn remove_required_file(
    root: &Path,
    path: &Path,
    not_found_label: impl FnOnce() -> String,
) -> Result<(), StoreError> {
    atomic::validate_path_within_root(root, path)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Err(StoreError::NotFound(not_found_label()))
        }
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn remove_optional_file(root: &Path, path: &Path) -> Result<(), StoreError> {
    atomic::validate_path_within_root(root, path)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn list_json_entries(root: &Path, dir: &Path) -> Result<Vec<(PathBuf, String)>, StoreError> {
    atomic::validate_path_within_root(root, dir)?;
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(StoreError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };

    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| StoreError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if file_name.starts_with('.') {
            continue;
        }
        let Some(stem) = file_name.strip_suffix(".json").map(str::to_owned) else {
            continue;
        };
        let meta = fs::symlink_metadata(&path).map_err(|source| StoreError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(atomic::symlink_rejected(&path));
        }
        if !meta.is_file() {
            continue;
        }
        entries.push((path, stem));
    }
    Ok(entries)
}
