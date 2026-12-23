//! Shared async state, workspace operations, remote fetch, editor workflow,
//! config checking, and daemon/instance connection management.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::{IsTerminal, Write};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use sbx_core::{
    AppSettings, CompileInput, CompileOptions, EntityId, Module, ModuleKind, Profile, Source,
    SourceKind, SourceMap, TargetConfig, attribute_error, compile_profile,
};
use sbx_daemon::{DaemonConfig, DaemonLaunchOptions, spawn_daemon};
use sbx_import::{
    ImporterRegistry, MAX_RAW_BYTES, build_snapshot, import_auto, import_passthrough_profile,
};
use sbx_proto::sbxd::StartInstanceRequest;
use sbx_proto::singbox::{
    VpnAuthFormResponse, VpnAuthResponseSubmission, VpnBrowserCookie, VpnBrowserHeader,
    VpnBrowserResult, vpn_auth_response_submission,
};
use sbx_rpc::{DaemonClient, InstanceClient, TargetClient, connect_target, default_socket_path};
use sbx_schema::{check_tier3_deprecated, probe_sing_box_binary};
use sbx_store::{StorePaths, WorkspaceStore, strip_jsonc_comments};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock, oneshot};

use crate::dto::{
    ActionResultJs, CheckResultJs, CompileResultJs, ImportResultJs, TargetStatusJs,
    WorkspacePathsJs, instance_state_to_value,
};

const REMOTE_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const CHECK_CONFIG_TIMEOUT: Duration = Duration::from_secs(15);
const EMBEDDED_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(3500);
const MAX_HTTP_REDIRECTS: usize = 5;

#[cfg(unix)]
const SING_BOX_EXE_NAME: &str = "sing-box";
#[cfg(windows)]
const SING_BOX_EXE_NAME: &str = "sing-box.exe";

#[derive(Debug)]
pub(crate) enum DaemonClientError {
    RemoteTarget,
    NoTarget,
}

impl fmt::Display for DaemonClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteTarget => {
                f.write_str("active target is a remote sing-box API (no local sbxd daemon)")
            }
            Self::NoTarget => {
                f.write_str("no target connected; call ensureLocalDaemon or connectTarget first")
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum InstanceClientError {
    NoTarget,
    Rpc(sbx_rpc::RpcError),
}

impl fmt::Display for InstanceClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTarget => {
                f.write_str("no target connected; call ensureLocalDaemon or connectTarget first")
            }
            Self::Rpc(err) => write!(f, "sing-box instance API unavailable: {err}"),
        }
    }
}

struct EmbeddedDaemon {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    runtime_handle: Option<tokio::runtime::Handle>,
}

impl EmbeddedDaemon {
    fn is_finished(&self) -> bool {
        self.join_handle.as_ref().is_none_or(|h| h.is_finished())
    }

    async fn shutdown_async(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut handle) = self.join_handle.take() {
            if tokio::time::timeout(EMBEDDED_SHUTDOWN_TIMEOUT, &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }

    fn shutdown_sync(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let Some(mut handle) = self.join_handle.take() else {
            return;
        };
        let rt = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.take());
        if let Some(rt) = rt {
            rt.spawn(async move {
                if tokio::time::timeout(EMBEDDED_SHUTDOWN_TIMEOUT, &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                }
            });
        } else {
            handle.abort();
        }
    }
}

pub(crate) struct ClientState {
    pub(crate) store: WorkspaceStore,
    pub(crate) custom_state_dir: bool,
    pub(crate) active_target: AsyncRwLock<Option<TargetClient>>,
    embedded_daemon: AsyncMutex<Option<EmbeddedDaemon>>,
    subscriptions: Mutex<Vec<tokio::task::AbortHandle>>,
    disposed: AtomicBool,
    target_generation: AtomicU64,
    target_notify: Notify,
}

impl ClientState {
    pub(crate) fn open(
        config_dir: Option<String>,
        state_dir: Option<String>,
    ) -> Result<Self, String> {
        let default_paths = StorePaths::default_user();
        let cfg = config_dir
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or(default_paths.config_dir);
        let custom_state_dir = state_dir.as_deref().is_some_and(|s| !s.trim().is_empty());
        let st = state_dir
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or(default_paths.state_dir);

        let store = WorkspaceStore::open(StorePaths::new(cfg, st)).map_err(|e| e.to_string())?;
        store
            .ensure_default_workspace()
            .map_err(|e| e.to_string())?;

        Ok(Self {
            store,
            custom_state_dir,
            active_target: AsyncRwLock::new(None),
            embedded_daemon: AsyncMutex::new(None),
            subscriptions: Mutex::new(Vec::new()),
            disposed: AtomicBool::new(false),
            target_generation: AtomicU64::new(0),
            target_notify: Notify::new(),
        })
    }

    pub(crate) fn is_disposed(&self) -> bool {
        self.disposed.load(Ordering::SeqCst)
    }

    pub(crate) fn target_generation(&self) -> u64 {
        self.target_generation.load(Ordering::SeqCst)
    }

    pub(crate) fn bump_target_generation(&self) -> u64 {
        let next = self.target_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.target_notify.notify_waiters();
        next
    }

    pub(crate) fn target_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.target_notify.notified()
    }

    pub(crate) fn register_subscription(&self, handle: tokio::task::AbortHandle) {
        if self.is_disposed() {
            handle.abort();
            return;
        }
        if let Ok(mut list) = self.subscriptions.lock() {
            if self.is_disposed() {
                handle.abort();
                return;
            }
            list.retain(|h| !h.is_finished());
            list.push(handle);
        }
    }

    pub(crate) fn shutdown(&self) {
        self.disposed.store(true, Ordering::SeqCst);
        self.target_notify.notify_waiters();
        if let Ok(mut list) = self.subscriptions.lock() {
            for handle in list.drain(..) {
                handle.abort();
            }
        }
        if let Ok(mut guard) = self.embedded_daemon.try_lock() {
            if let Some(daemon) = guard.take() {
                daemon.shutdown_sync();
            }
        }
    }

    pub(crate) fn default_local_socket_path(&self) -> PathBuf {
        if self.custom_state_dir {
            #[cfg(unix)]
            {
                return self.store.runtime_dir().join("sbxd.sock");
            }
            #[cfg(windows)]
            {
                return derive_windows_custom_pipe_path(self.store.state_dir());
            }
        }
        default_socket_path()
    }

    fn ensure_private_runtime_dir(&self) -> Result<PathBuf, String> {
        ensure_private_subdir(self.store.state_dir(), &self.store.runtime_dir())
    }

    fn secrets_dir(&self) -> PathBuf {
        self.store.state_dir().join("secrets")
    }

    fn target_secrets_path(&self) -> PathBuf {
        self.secrets_dir().join("targets.json")
    }

    fn load_target_secrets(&self) -> Result<BTreeMap<String, String>, String> {
        let secrets_dir = self.secrets_dir();
        let secrets_path = self.target_secrets_path();

        match std::fs::symlink_metadata(&secrets_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "refusing secrets directory `{}`: symlink or non-directory",
                        secrets_dir.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(format!(
                    "failed to stat secrets directory `{}`: {err}",
                    secrets_dir.display()
                ));
            }
        }

        match std::fs::symlink_metadata(&secrets_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(format!(
                        "refusing target secrets file `{}`: symlink or non-file",
                        secrets_path.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => {
                return Err(format!(
                    "failed to stat target secrets file `{}`: {err}",
                    secrets_path.display()
                ));
            }
        }

        let raw = std::fs::read_to_string(&secrets_path).map_err(|e| {
            format!(
                "failed to read target secrets file `{}`: {e}",
                secrets_path.display()
            )
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            format!(
                "invalid target secrets JSON in `{}`: {e}",
                secrets_path.display()
            )
        })
    }

    fn save_target_secrets(&self, secrets: &BTreeMap<String, String>) -> Result<(), String> {
        let secrets_path = self.target_secrets_path();
        if secrets.is_empty() && std::fs::symlink_metadata(&secrets_path).is_err() {
            return Ok(());
        }
        let secrets_dir = ensure_private_subdir(self.store.state_dir(), &self.secrets_dir())?;
        let mut bytes = serde_json::to_vec_pretty(secrets).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        write_private_file_atomic(&secrets_dir, &secrets_path, &bytes)
    }

    pub(crate) fn workspace_paths(&self) -> WorkspacePathsJs {
        let paths = self.store.paths();
        WorkspacePathsJs {
            config_dir: paths.config_dir.display().to_string(),
            state_dir: paths.state_dir.display().to_string(),
            settings_path: self.store.settings_path().display().to_string(),
            sources_dir: self.store.sources_dir().display().to_string(),
            profiles_dir: self.store.profiles_dir().display().to_string(),
            compiled_dir: self.store.compiled_dir().display().to_string(),
            bins_dir: self.store.bins_dir().display().to_string(),
            logs_dir: self.store.logs_dir().display().to_string(),
            default_socket_path: self.default_local_socket_path().display().to_string(),
        }
    }

    // -----------------------------------------------------------------------
    // Sync store & compiler helpers
    // -----------------------------------------------------------------------

    pub(crate) fn load_settings_json(&self) -> Result<String, String> {
        let mut settings = self.store.load_settings().map_err(|e| e.to_string())?;
        // Never expose plaintext remote target secrets to the QuickJS heap.
        for target in &mut settings.targets {
            if let TargetConfig::Remote { secret, .. } = target {
                secret.clear();
            }
        }
        serde_json::to_string(&settings).map_err(|e| e.to_string())
    }

    pub(crate) fn save_settings_json(&self, settings_json: &str) -> Result<(), String> {
        let stripped = strip_jsonc_comments(settings_json);
        let mut settings: AppSettings =
            serde_json::from_str(&stripped).map_err(|e| format!("invalid settings JSON: {e}"))?;

        for target in &settings.targets {
            if let TargetConfig::Local {
                socket_path: Some(raw_socket),
                ..
            } = target
            {
                let trimmed = raw_socket.trim();
                if !trimmed.is_empty() {
                    validate_local_socket_path(trimmed)?;
                }
            }
        }

        let mut stored_secrets = self.load_target_secrets()?;
        // Preserve any legacy plaintext secrets from settings.json on first migration when
        // the caller sends an empty secret string for an existing remote target.
        let legacy_secrets: HashMap<String, String> = self
            .store
            .load_settings()
            .ok()
            .map(|prev| {
                prev.targets
                    .into_iter()
                    .filter_map(|t| match t {
                        TargetConfig::Remote { id, secret, .. } if !secret.is_empty() => {
                            Some((id.as_str().to_owned(), secret))
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut active_remote_ids = HashSet::new();
        for target in &mut settings.targets {
            if let TargetConfig::Remote { id, secret, .. } = target {
                let id_str = id.as_str().to_owned();
                active_remote_ids.insert(id_str.clone());
                if !secret.is_empty() {
                    stored_secrets.insert(id_str, std::mem::take(secret));
                } else if !stored_secrets.contains_key(&id_str) {
                    if let Some(legacy) = legacy_secrets.get(&id_str) {
                        stored_secrets.insert(id_str, legacy.clone());
                    }
                }
            }
        }
        stored_secrets.retain(|id, _| active_remote_ids.contains(id));

        self.save_target_secrets(&stored_secrets)?;
        self.store
            .save_settings(&settings)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn list_sources_json(&self) -> Result<String, String> {
        let sources = self.store.list_sources().map_err(|e| e.to_string())?;
        let mut items = Vec::with_capacity(sources.len());
        for source in sources {
            let summary = match self.store.get_snapshot(&source.id) {
                Ok(Some(snap)) => json!({
                    "fetchedAtUnixMs": snap.fetched_at_unix_ms,
                    "outboundsCount": snap.outbounds.len(),
                    "endpointsCount": snap.endpoints.len(),
                    "etag": snap.etag,
                    "contentHash": snap.content_hash,
                }),
                Ok(None) | Err(_) => Value::Null,
            };
            items.push(json!({
                "source": source,
                "snapshotSummary": summary,
            }));
        }
        serde_json::to_string(&items).map_err(|e| e.to_string())
    }

    pub(crate) fn save_source_json(&self, source_json: &str) -> Result<String, String> {
        let stripped = strip_jsonc_comments(source_json);
        let source: Source =
            serde_json::from_str(&stripped).map_err(|e| format!("invalid source JSON: {e}"))?;
        self.store.save_source(&source).map_err(|e| e.to_string())?;
        serde_json::to_string(&source).map_err(|e| e.to_string())
    }

    pub(crate) fn delete_source(&self, source_id: &str) -> Result<(), String> {
        let id = parse_entity_id(source_id)?;
        self.store.delete_source(&id).map_err(|e| e.to_string())
    }

    pub(crate) fn get_snapshot_json(&self, source_id: &str) -> Result<Option<String>, String> {
        let id = parse_entity_id(source_id)?;
        let snapshot = self.store.get_snapshot(&id).map_err(|e| e.to_string())?;
        snapshot
            .map(|s| serde_json::to_string(&s).map_err(|e| e.to_string()))
            .transpose()
    }

    pub(crate) fn import_nodes_to_source(
        &self,
        source_id: &str,
        raw: &str,
    ) -> Result<ImportResultJs, String> {
        let id = parse_entity_id(source_id)?;
        let _ = self.store.get_source(&id).map_err(|e| e.to_string())?;
        let (format, imported) = import_auto_with_format(raw)?;
        let warnings = imported.warnings.clone();
        let outbounds_count = imported.outbounds.len() as u32;
        let endpoints_count = imported.endpoints.len() as u32;
        let now = now_unix_ms();
        let snapshot = build_snapshot(id.clone(), now, imported, None);
        let content_hash = snapshot.content_hash.clone();
        self.store
            .save_snapshot(&snapshot)
            .map_err(|e| e.to_string())?;

        Ok(ImportResultJs {
            source_id: id.as_str().to_owned(),
            format,
            outbounds_count,
            endpoints_count,
            warnings,
            content_hash,
            fetched_at_unix_ms: now,
        })
    }

    pub(crate) fn import_passthrough_profile(
        &self,
        id: &str,
        name: &str,
        raw_json: &str,
    ) -> Result<String, String> {
        let entity_id = parse_entity_id(id)?;
        let profile = import_passthrough_profile(entity_id, name.to_owned(), raw_json)
            .map_err(|e| e.to_string())?;
        self.store
            .save_profile(&profile)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&profile).map_err(|e| e.to_string())
    }

    pub(crate) fn list_modules_json(&self, kind: Option<&str>) -> Result<String, String> {
        let parsed_kind = kind
            .filter(|s| !s.trim().is_empty())
            .map(parse_module_kind)
            .transpose()?;
        let modules = self
            .store
            .list_modules(parsed_kind)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&modules).map_err(|e| e.to_string())
    }

    pub(crate) fn get_module_json(&self, kind: &str, id: &str) -> Result<String, String> {
        let k = parse_module_kind(kind)?;
        let eid = parse_entity_id(id)?;
        let module = self.store.get_module(k, &eid).map_err(|e| e.to_string())?;
        serde_json::to_string(&module).map_err(|e| e.to_string())
    }

    pub(crate) fn save_module_json(&self, module_json: &str) -> Result<String, String> {
        let stripped = strip_jsonc_comments(module_json);
        let module: Module =
            serde_json::from_str(&stripped).map_err(|e| format!("invalid module JSON: {e}"))?;
        self.store.save_module(&module).map_err(|e| e.to_string())?;
        serde_json::to_string(&module).map_err(|e| e.to_string())
    }

    pub(crate) fn delete_module(&self, kind: &str, id: &str) -> Result<(), String> {
        let k = parse_module_kind(kind)?;
        let eid = parse_entity_id(id)?;
        self.store
            .delete_module(k, &eid)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn read_module_raw(&self, kind: &str, id: &str) -> Result<String, String> {
        let k = parse_module_kind(kind)?;
        let eid = parse_entity_id(id)?;
        self.store
            .read_module_raw(k, &eid)
            .map_err(|e| e.to_string())
    }

    pub(crate) fn write_module_raw(
        &self,
        kind: &str,
        id: &str,
        raw_jsonc: &str,
    ) -> Result<String, String> {
        let k = parse_module_kind(kind)?;
        let eid = parse_entity_id(id)?;
        let module = self
            .store
            .write_module_raw(k, &eid, raw_jsonc)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&module).map_err(|e| e.to_string())
    }

    pub(crate) fn list_profiles_json(&self) -> Result<String, String> {
        let profiles = self.store.list_profiles().map_err(|e| e.to_string())?;
        serde_json::to_string(&profiles).map_err(|e| e.to_string())
    }

    pub(crate) fn get_profile_json(&self, id: &str) -> Result<String, String> {
        let eid = parse_entity_id(id)?;
        let profile = self.store.get_profile(&eid).map_err(|e| e.to_string())?;
        serde_json::to_string(&profile).map_err(|e| e.to_string())
    }

    pub(crate) fn save_profile_json(&self, profile_json: &str) -> Result<String, String> {
        let stripped = strip_jsonc_comments(profile_json);
        let profile: Profile =
            serde_json::from_str(&stripped).map_err(|e| format!("invalid profile JSON: {e}"))?;
        self.store
            .save_profile(&profile)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&profile).map_err(|e| e.to_string())
    }

    pub(crate) fn delete_profile(&self, id: &str) -> Result<(), String> {
        let eid = parse_entity_id(id)?;
        self.store.delete_profile(&eid).map_err(|e| e.to_string())
    }

    pub(crate) fn compile_profile_by_id(&self, profile_id: &str) -> Result<CompileResultJs, String> {
        let eid = parse_entity_id(profile_id)?;
        let previous_json = self
            .store
            .load_compiled(&eid)
            .ok()
            .flatten()
            .map(|prev| prev.canonical_json);

        let (profile, modules, snapshots) = self
            .store
            .load_compile_inputs(&eid)
            .map_err(|e| e.to_string())?;

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: CompileOptions::default(),
        })
        .map_err(|e| e.to_string())?;

        let compiled_path = self
            .store
            .save_compiled(&compiled)
            .map_err(|e| e.to_string())?;

        let source_map_json =
            serde_json::to_string(&compiled.source_map).map_err(|e| e.to_string())?;
        let diagnostics_json =
            serde_json::to_string(&compiled.diagnostics).map_err(|e| e.to_string())?;
        let system_proxy_intent_json = compiled
            .system_proxy_intent
            .as_ref()
            .map(|intent| serde_json::to_string(intent).map_err(|e| e.to_string()))
            .transpose()?;

        Ok(CompileResultJs {
            profile_id: compiled.profile_id.as_str().to_owned(),
            canonical_json: compiled.canonical_json,
            previous_json,
            sha256: compiled.sha256,
            source_map_json,
            diagnostics_json,
            system_proxy_intent_json,
            has_tun: compiled.has_tun,
            compiled_path: compiled_path.display().to_string(),
        })
    }

    pub(crate) fn attribute_error_json(
        source_map_json: &str,
        error_text: &str,
    ) -> Result<Option<String>, String> {
        let map: SourceMap = serde_json::from_str(source_map_json)
            .map_err(|e| format!("invalid sourceMap JSON: {e}"))?;
        attribute_error(&map, error_text)
            .map(|origin| serde_json::to_string(origin).map_err(|e| e.to_string()))
            .transpose()
    }

    // -----------------------------------------------------------------------
    // Async network, editor, check, daemon & RPC operations
    // -----------------------------------------------------------------------

    pub(crate) async fn fetch_remote_source(&self, source_id: &str) -> Result<ImportResultJs, String> {
        let id = parse_entity_id(source_id)?;
        let source = self.store.get_source(&id).map_err(|e| e.to_string())?;
        let url = match &source.kind {
            SourceKind::RemoteJson { url, .. } | SourceKind::RemoteUriList { url, .. } => {
                url.trim().to_owned()
            }
            SourceKind::Manual => {
                return Err(format!("source `{id}` is manual and has no remote URL"));
            }
        };

        let redacted_url = redact_url_for_error(&url);
        let parsed_url =
            reqwest::Url::parse(&url).map_err(|e| format!("invalid URL `{redacted_url}`: {e}"))?;
        if !matches!(parsed_url.scheme(), "http" | "https") {
            return Err(format!(
                "unsupported source URL scheme `{}` (only http and https are allowed)",
                parsed_url.scheme()
            ));
        }

        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            match validate_redirect_target(attempt.url(), attempt.previous()) {
                Ok(()) => attempt.follow(),
                Err(reason) => attempt.error(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            }
        });

        let client = reqwest::Client::builder()
            .timeout(REMOTE_FETCH_TIMEOUT)
            .connect_timeout(Duration::from_secs(15))
            .redirect(redirect_policy)
            .user_agent(concat!("sbx/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("failed to build HTTP client: {}", e.without_url()))?;

        let response = client.get(parsed_url).send().await.map_err(|e| {
            format!(
                "HTTP request to `{redacted_url}` failed: {}",
                e.without_url()
            )
        })?;

        let status = response.status();
        if !status.is_success() {
            return Err(format!(
                "remote source `{redacted_url}` returned HTTP {status}"
            ));
        }

        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_owned());

        if let Some(len) = response.content_length() {
            if len > MAX_RAW_BYTES as u64 {
                return Err(format!(
                    "remote source payload ({len} bytes) exceeds 16 MiB limit"
                ));
            }
        }

        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk
                .map_err(|e| format!("failed reading remote response: {}", e.without_url()))?;
            if body.len().saturating_add(chunk.len()) > MAX_RAW_BYTES {
                return Err("remote source payload exceeds 16 MiB limit".to_owned());
            }
            body.extend_from_slice(&chunk);
        }

        let raw = String::from_utf8(body)
            .map_err(|e| format!("remote source payload is not valid UTF-8: {e}"))?;

        let (format, imported) = import_auto_with_format(&raw)?;
        let warnings = imported.warnings.clone();
        let outbounds_count = imported.outbounds.len() as u32;
        let endpoints_count = imported.endpoints.len() as u32;
        let now = now_unix_ms();
        let snapshot = build_snapshot(id.clone(), now, imported, etag);
        let content_hash = snapshot.content_hash.clone();

        self.store
            .save_snapshot(&snapshot)
            .map_err(|e| e.to_string())?;

        Ok(ImportResultJs {
            source_id: id.as_str().to_owned(),
            format,
            outbounds_count,
            endpoints_count,
            warnings,
            content_hash,
            fetched_at_unix_ms: now,
        })
    }

    pub(crate) async fn open_module_in_editor(&self, kind: &str, id: &str) -> Result<String, String> {
        let k = parse_module_kind(kind)?;
        let eid = parse_entity_id(id)?;
        let original = self
            .store
            .read_module_raw(k, &eid)
            .map_err(|e| e.to_string())?;

        let editor_cmd = resolve_editor_command()?;
        let (program, args) = split_command_line(&editor_cmd)?;

        let runtime_dir = self.ensure_private_runtime_dir()?;
        let dir_prefix = format!("sbx-edit-{}-{}-", k.dir_name(), eid.as_str());
        let mut dir_builder = tempfile::Builder::new();
        dir_builder.prefix(&dir_prefix);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dir_builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let temp_dir = dir_builder
            .tempdir_in(&runtime_dir)
            .map_err(|e| format!("failed to create temporary editor directory: {e}"))?;
        let temp_path = temp_dir
            .path()
            .join(format!("{}-{}.jsonc", k.dir_name(), eid.as_str()));
        write_private_new_file(&temp_path, original.as_bytes())
            .map_err(|e| format!("failed to write temporary editor file: {e}"))?;

        let status = tokio::process::Command::new(&program)
            .args(&args)
            .arg(&temp_path)
            .status()
            .await
            .map_err(|e| format!("failed to launch editor `{program}`: {e}"))?;

        if !status.success() {
            return Err(format!("editor `{program}` exited with status {status}"));
        }

        let meta = tokio::fs::symlink_metadata(&temp_path)
            .await
            .map_err(|e| format!("failed to inspect edited module file: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(
                "refusing to read edited module file: path was replaced with a symlink".to_owned(),
            );
        }
        if !meta.file_type().is_file() {
            return Err(
                "refusing to read edited module file: path is not a regular file".to_owned(),
            );
        }
        if meta.len() > MAX_RAW_BYTES as u64 {
            return Err(format!(
                "edited module file ({} bytes) exceeds 16 MiB limit",
                meta.len()
            ));
        }

        let updated = tokio::fs::read_to_string(&temp_path)
            .await
            .map_err(|e| format!("failed to read edited module file: {e}"))?;

        let module = match self.store.write_module_raw(k, &eid, &updated) {
            Ok(module) => module,
            Err(err) => {
                let recovery_path = runtime_dir.join(format!(
                    "editor-recovery-{}-{}.jsonc",
                    k.dir_name(),
                    eid.as_str()
                ));
                return match write_private_file_atomic(
                    &runtime_dir,
                    &recovery_path,
                    updated.as_bytes(),
                ) {
                    Ok(()) => Err(format!(
                        "{err} (edited draft saved to `{}`)",
                        recovery_path.display()
                    )),
                    Err(save_err) => {
                        Err(format!("{err} (failed to save recovery draft: {save_err})"))
                    }
                };
            }
        };
        serde_json::to_string(&module).map_err(|e| e.to_string())
    }

    pub(crate) async fn check_config(&self, compiled_json: &str) -> Result<CheckResultJs, String> {
        let parsed: Value = serde_json::from_str(compiled_json)
            .map_err(|e| format!("invalid compiled config JSON: {e}"))?;
        let deprecated = check_tier3_deprecated(&parsed);
        let deprecated_issues_json =
            serde_json::to_string(&deprecated).map_err(|e| e.to_string())?;

        if !deprecated.is_empty() {
            let summary = deprecated
                .iter()
                .map(|i| format!("{}: {}", i.pointer, i.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Ok(CheckResultJs {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: summary,
                deprecated_issues_json,
                used_daemon: false,
                binary_version: None,
            });
        }

        // Prefer connected local Daemon CheckConfig RPC when available.
        if let Ok(mut daemon) = self.daemon_client().await {
            if let Ok(resp) = daemon.check_config(compiled_json).await {
                return Ok(CheckResultJs {
                    ok: resp.ok,
                    stdout: resp.stdout,
                    stderr: resp.stderr,
                    error_summary: resp.error_summary,
                    deprecated_issues_json,
                    used_daemon: true,
                    binary_version: None,
                });
            }
        }

        // Local fallback: probe candidate binaries sequentially and select the first supported (>= 1.14.0).
        let candidates = self.find_local_sing_box_binaries();
        if candidates.is_empty() {
            return Ok(CheckResultJs {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary:
                    "no connected daemon and no local `sing-box` (>= 1.14.0) binary found in settings, managed bins, or PATH"
                        .to_owned(),
                deprecated_issues_json,
                used_daemon: false,
                binary_version: None,
            });
        }

        let mut chosen: Option<(PathBuf, sbx_schema::ParsedSingBoxVersion)> = None;
        let mut first_unsupported: Option<(PathBuf, String)> = None;
        let mut first_probe_error: Option<String> = None;

        for candidate in candidates {
            let probe_path = candidate.clone();
            let probed = tokio::task::spawn_blocking(move || probe_sing_box_binary(&probe_path))
                .await
                .map_err(|e| format!("binary probe task failed: {e}"))?;
            match probed {
                Ok(info) if info.supported => {
                    chosen = Some((candidate, info));
                    break;
                }
                Ok(info) => {
                    if first_unsupported.is_none() {
                        first_unsupported = Some((candidate, info.semver));
                    }
                }
                Err(err) => {
                    if first_probe_error.is_none() {
                        first_probe_error = Some(err.to_string());
                    }
                }
            }
        }

        let Some((binary_path, version_info)) = chosen else {
            if let Some((path, semver)) = first_unsupported {
                return Ok(CheckResultJs {
                    ok: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    error_summary: format!(
                        "sing-box binary `{}` is version {} (requires >= 1.14.0)",
                        path.display(),
                        semver
                    ),
                    deprecated_issues_json,
                    used_daemon: false,
                    binary_version: Some(semver),
                });
            }
            return Ok(CheckResultJs {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!(
                    "no supported local `sing-box` (>= 1.14.0) binary found{}",
                    first_probe_error
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                ),
                deprecated_issues_json,
                used_daemon: false,
                binary_version: None,
            });
        };

        let runtime_dir = self.ensure_private_runtime_dir()?;
        let mut temp_builder = tempfile::Builder::new();
        temp_builder.prefix("sbx-check-").suffix(".json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp_builder.permissions(std::fs::Permissions::from_mode(0o600));
        }
        let mut temp = temp_builder
            .tempfile_in(&runtime_dir)
            .map_err(|e| format!("failed to create temp config file: {e}"))?;
        temp.write_all(compiled_json.as_bytes())
            .map_err(|e| format!("failed to write temp config file: {e}"))?;
        temp.flush()
            .map_err(|e| format!("failed to flush temp config file: {e}"))?;
        let temp_path = temp.into_temp_path();

        let child = tokio::process::Command::new(&binary_path)
            .arg("check")
            .arg("-c")
            .arg(&temp_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("failed to execute `{}` check: {e}", binary_path.display()))?;

        let output = tokio::time::timeout(CHECK_CONFIG_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| {
                format!(
                    "`{}` check timed out after {}s",
                    binary_path.display(),
                    CHECK_CONFIG_TIMEOUT.as_secs()
                )
            })?
            .map_err(|e| format!("failed to wait for `{}` check: {e}", binary_path.display()))?;

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let ok = output.status.success();
        let error_summary = if ok {
            String::new()
        } else {
            let trimmed = stderr.trim();
            if !trimmed.is_empty() {
                trimmed.to_owned()
            } else {
                format!("sing-box check exited with {}", output.status)
            }
        };

        Ok(CheckResultJs {
            ok,
            stdout,
            stderr,
            error_summary,
            deprecated_issues_json,
            used_daemon: false,
            binary_version: Some(version_info.semver),
        })
    }

    fn find_local_sing_box_binaries(&self) -> Vec<PathBuf> {
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();
        let mut push_valid = |path: PathBuf, require_absolute: bool| {
            if let Some(canon) = validate_sing_box_binary_candidate(&path, require_absolute)
                && seen.insert(canon.clone())
            {
                candidates.push(canon);
            }
        };

        if let Ok(settings) = self.store.load_settings() {
            if let Some(p) = settings
                .sing_box_binary_path
                .filter(|s| !s.trim().is_empty())
            {
                push_valid(PathBuf::from(p.trim()), true);
            }
        }

        // Check managed bins directory for any sing-box executable.
        if let Ok(entries) = std::fs::read_dir(self.store.bins_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Ok(meta) = std::fs::symlink_metadata(&path) {
                    if meta.file_type().is_symlink() {
                        continue;
                    }
                    if meta.file_type().is_file() {
                        push_valid(path, false);
                    } else if meta.file_type().is_dir() {
                        let nested = path.join(SING_BOX_EXE_NAME);
                        if std::fs::symlink_metadata(&nested)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                        {
                            push_valid(nested, false);
                        }
                    }
                }
            }
        }

        #[cfg(unix)]
        {
            push_valid(PathBuf::from("/usr/bin/sing-box"), true);
            push_valid(PathBuf::from("/usr/local/bin/sing-box"), true);
            push_valid(PathBuf::from("/opt/homebrew/bin/sing-box"), true);
        }

        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                push_valid(dir.join(SING_BOX_EXE_NAME), false);
            }
        }

        candidates
    }

    pub(crate) async fn ensure_local_daemon(&self) -> Result<TargetStatusJs, String> {
        if self.is_disposed() {
            return Err("client has been disposed".to_owned());
        }

        let settings = self.store.load_settings().map_err(|e| e.to_string())?;
        let local_target = select_local_target(&settings, self.default_local_socket_path());
        let (target_id, target_name, socket_path) = match &local_target {
            TargetConfig::Local {
                id,
                name,
                socket_path,
            } => {
                let path = match socket_path.as_deref().map(str::trim) {
                    Some(raw) if !raw.is_empty() => validate_local_socket_path(raw)?,
                    _ => self.default_local_socket_path(),
                };
                (id.as_str().to_owned(), name.clone(), path)
            }
            TargetConfig::Remote { .. } => unreachable!(),
        };

        // First try connecting to an existing daemon at socket_path.
        // Fail closed immediately on PermissionDenied (never fall through to spawn).
        match DaemonClient::connect_socket(&socket_path).await {
            Ok(mut daemon) => {
                let prev_to_shutdown = {
                    let mut embedded_guard = self.embedded_daemon.lock().await;
                    match embedded_guard.as_ref() {
                        Some(existing)
                            if existing.socket_path != socket_path || existing.is_finished() =>
                        {
                            embedded_guard.take()
                        }
                        _ => None,
                    }
                };
                if let Some(prev) = prev_to_shutdown {
                    prev.shutdown_async().await;
                }

                let instance = daemon.connect_instance().await.ok();
                let instance_available = instance.is_some();
                *self.active_target.write().await = Some(TargetClient::Local { daemon, instance });
                self.bump_target_generation();

                return Ok(TargetStatusJs {
                    target_id,
                    target_name,
                    target_kind: "local".to_owned(),
                    connected: true,
                    daemon_available: true,
                    instance_available,
                    socket_path: Some(socket_path.display().to_string()),
                    remote_url: None,
                    detail: Some("connected to existing local daemon".to_owned()),
                });
            }
            Err(err) if is_permission_denied_rpc_error(&err) => {
                return Err(format!(
                    "refusing local daemon socket `{}`: permission denied ({err})",
                    socket_path.display()
                ));
            }
            Err(_) => {}
        }

        // Otherwise spawn an embedded user-mode sbxd in background.
        let mut embedded_guard = self.embedded_daemon.lock().await;
        if self.is_disposed() {
            return Err("client has been disposed".to_owned());
        }

        let need_spawn = match embedded_guard.as_ref() {
            Some(existing) => existing.socket_path != socket_path || existing.is_finished(),
            None => true,
        };

        if need_spawn {
            if let Some(prev) = embedded_guard.take() {
                prev.shutdown_async().await;
            }
            if socket_path.parent() == Some(self.store.runtime_dir().as_path()) {
                let _ = self.ensure_private_runtime_dir()?;
            }

            let validated_bin = settings
                .sing_box_binary_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|raw| validate_sing_box_binary_candidate(Path::new(raw), true));

            let extra_bins = validated_bin.clone().into_iter().collect();
            let options = DaemonLaunchOptions {
                config: DaemonConfig {
                    socket_path: socket_path.clone(),
                    state_dir: self.store.state_dir().to_path_buf(),
                    managed_bins_dir: self.store.bins_dir(),
                    privileged: false,
                    extra_allowlisted_bins: extra_bins,
                },
                owner_uid: None,
                initial_sing_box: validated_bin,
            };

            let (shutdown_tx, handle) = spawn_daemon(options)
                .await
                .map_err(|e| format!("failed to spawn embedded user-mode sbxd: {e}"))?;
            let spawned = EmbeddedDaemon {
                socket_path: socket_path.clone(),
                shutdown_tx: Some(shutdown_tx),
                join_handle: Some(handle),
                runtime_handle: tokio::runtime::Handle::try_current().ok(),
            };

            if self.is_disposed() {
                drop(embedded_guard);
                spawned.shutdown_async().await;
                return Err("client was disposed during embedded daemon startup".to_owned());
            }

            *embedded_guard = Some(spawned);
        }
        drop(embedded_guard);

        // Close the race window where `shutdown()` set `disposed` while `embedded_guard` was held.
        if self.is_disposed() {
            let orphaned = self.embedded_daemon.lock().await.take();
            if let Some(daemon) = orphaned {
                daemon.shutdown_async().await;
            }
            return Err("client was disposed during embedded daemon startup".to_owned());
        }

        let mut daemon = DaemonClient::connect_socket(&socket_path)
            .await
            .map_err(|e| format!("failed to connect to embedded sbxd: {e}"))?;
        let instance = daemon.connect_instance().await.ok();
        let instance_available = instance.is_some();

        *self.active_target.write().await = Some(TargetClient::Local { daemon, instance });
        self.bump_target_generation();

        Ok(TargetStatusJs {
            target_id,
            target_name,
            target_kind: "local".to_owned(),
            connected: true,
            daemon_available: true,
            instance_available,
            socket_path: Some(socket_path.display().to_string()),
            remote_url: None,
            detail: Some("started embedded user-mode sbxd".to_owned()),
        })
    }

    pub(crate) fn resolve_target_for_connect(
        &self,
        target_id: &str,
    ) -> Result<TargetConfig, String> {
        let eid = parse_entity_id(target_id)?;
        let settings = self.store.load_settings().map_err(|e| e.to_string())?;
        let mut target = settings
            .targets
            .into_iter()
            .find(|t| t.id() == &eid)
            .ok_or_else(|| format!("target `{eid}` not found in settings"))?;

        match &mut target {
            TargetConfig::Local { socket_path, .. } => {
                if let Some(raw) = socket_path.as_deref().map(str::trim)
                    && !raw.is_empty()
                {
                    let validated = validate_local_socket_path(raw)?;
                    *socket_path = Some(validated.display().to_string());
                } else if self.custom_state_dir {
                    *socket_path = Some(self.default_local_socket_path().display().to_string());
                }
            }
            TargetConfig::Remote { id, secret, .. } => {
                // Hydrate secret from 0o600 state_dir/secrets/targets.json, falling back to any
                // legacy secret stored directly in settings.json.
                let stored_secrets = self.load_target_secrets()?;
                if let Some(stored) = stored_secrets.get(id.as_str())
                    && !stored.is_empty()
                {
                    *secret = stored.clone();
                }
            }
        }

        Ok(target)
    }

    pub(crate) async fn connect_target_by_id(
        &self,
        target_id: &str,
    ) -> Result<TargetStatusJs, String> {
        let target = self.resolve_target_for_connect(target_id)?;
        let client = connect_target(&target).await.map_err(|e| e.to_string())?;
        let status = target_status_from(&target, &client, self.default_local_socket_path());

        *self.active_target.write().await = Some(client);
        self.bump_target_generation();
        Ok(status)
    }

    pub(crate) async fn daemon_client_typed(&self) -> Result<DaemonClient, DaemonClientError> {
        let guard = self.active_target.read().await;
        match guard.as_ref() {
            Some(TargetClient::Local { daemon, .. }) => Ok(daemon.clone()),
            Some(TargetClient::Remote { .. }) => Err(DaemonClientError::RemoteTarget),
            None => Err(DaemonClientError::NoTarget),
        }
    }

    pub(crate) async fn daemon_client(&self) -> Result<DaemonClient, String> {
        self.daemon_client_typed().await.map_err(|e| e.to_string())
    }

    pub(crate) async fn instance_client_rpc(&self) -> Result<InstanceClient, InstanceClientError> {
        // Fast path: check cached instance client and snapshot generation before releasing lock.
        let (mut daemon, snapshot_gen) = {
            let guard = self.active_target.read().await;
            let current_gen = self.target_generation();
            match guard.as_ref() {
                Some(TargetClient::Remote { instance }) => return Ok(instance.clone()),
                Some(TargetClient::Local {
                    instance: Some(instance),
                    ..
                }) => return Ok(instance.clone()),
                Some(TargetClient::Local {
                    daemon,
                    instance: None,
                }) => (daemon.clone(), current_gen),
                None => return Err(InstanceClientError::NoTarget),
            }
        };

        // Slow path for Local target: ask daemon for live API endpoint and cache only if
        // target generation has not changed while the RPC was in flight.
        let instance = daemon
            .connect_instance()
            .await
            .map_err(InstanceClientError::Rpc)?;

        let mut guard = self.active_target.write().await;
        if self.target_generation() == snapshot_gen {
            if let Some(TargetClient::Local {
                instance: cached, ..
            }) = guard.as_mut()
            {
                *cached = Some(instance.clone());
            }
        }
        Ok(instance)
    }

    pub(crate) async fn instance_client(&self) -> Result<InstanceClient, String> {
        self.instance_client_rpc().await.map_err(|e| e.to_string())
    }

    pub(crate) async fn refresh_local_instance_cache(&self) {
        let (mut daemon, snapshot_gen) = {
            let mut guard = self.active_target.write().await;
            match guard.as_mut() {
                Some(TargetClient::Local { daemon, instance }) => {
                    *instance = None;
                    let next_gen = self.target_generation.fetch_add(1, Ordering::SeqCst) + 1;
                    (daemon.clone(), next_gen)
                }
                _ => return,
            }
        };
        let fresh = daemon.connect_instance().await.ok();
        let mut guard = self.active_target.write().await;
        if self.target_generation() == snapshot_gen {
            if let Some(TargetClient::Local { instance, .. }) = guard.as_mut() {
                *instance = fresh;
                self.bump_target_generation();
            }
        }
    }

    pub(crate) async fn clear_local_instance_cache(&self) {
        let mut guard = self.active_target.write().await;
        if let Some(TargetClient::Local { instance, .. }) = guard.as_mut() {
            *instance = None;
        }
        self.bump_target_generation();
    }

    pub(crate) async fn clear_local_instance_cache_if_gen(&self, expected_gen: u64) {
        let mut guard = self.active_target.write().await;
        if self.target_generation() != expected_gen {
            return;
        }
        if let Some(TargetClient::Local { instance, .. }) = guard.as_mut() {
            if instance.take().is_some() {
                self.bump_target_generation();
            }
        }
    }

    pub(crate) async fn start_or_reload_profile(
        &self,
        profile_id: &str,
        enable_system_proxy: bool,
        reload: bool,
    ) -> Result<ActionResultJs, String> {
        let compiled = self.compile_profile_by_id(profile_id)?;
        let req = build_start_instance_request(compiled, enable_system_proxy)?;

        let mut daemon = self.daemon_client().await?;
        let resp = if reload {
            daemon.reload_instance(req).await
        } else {
            daemon.start_instance(req).await
        }
        .map_err(|e| e.to_string())?;

        if resp.ok || resp.state.as_ref().is_some_and(|s| s.rolled_back) {
            self.refresh_local_instance_cache().await;
        } else {
            self.clear_local_instance_cache().await;
        }

        let state_json = resp
            .state
            .as_ref()
            .map(|s| serde_json::to_string(&instance_state_to_value(s)).map_err(|e| e.to_string()))
            .transpose()?;

        Ok(ActionResultJs {
            ok: resp.ok,
            message: resp.message,
            state_json,
        })
    }

    pub(crate) async fn stop_instance(&self) -> Result<ActionResultJs, String> {
        let mut daemon = self.daemon_client().await?;
        let resp = daemon.stop_instance().await.map_err(|e| e.to_string())?;
        self.clear_local_instance_cache().await;
        let state_json = resp
            .state
            .as_ref()
            .map(|s| serde_json::to_string(&instance_state_to_value(s)).map_err(|e| e.to_string()))
            .transpose()?;
        Ok(ActionResultJs {
            ok: resp.ok,
            message: resp.message,
            state_json,
        })
    }
}

fn build_start_instance_request(
    compiled: CompileResultJs,
    enable_system_proxy: bool,
) -> Result<StartInstanceRequest, String> {
    let intent: Option<sbx_core::SystemProxyIntent> = compiled
        .system_proxy_intent_json
        .as_deref()
        .map(|raw| serde_json::from_str(raw).map_err(|e| e.to_string()))
        .transpose()?;
    let effective_enable = enable_system_proxy || intent.as_ref().is_some_and(|i| i.enabled);
    let (host, port, bypass_domains) = if effective_enable {
        match intent {
            Some(intent) => (intent.host, u32::from(intent.port), intent.bypass_domains),
            None => ("127.0.0.1".to_owned(), 7890, Vec::new()),
        }
    } else {
        (String::new(), 0, Vec::new())
    };

    Ok(StartInstanceRequest {
        profile_id: compiled.profile_id,
        compiled_json: compiled.canonical_json,
        compiled_hash: compiled.sha256,
        enable_system_proxy: effective_enable,
        system_proxy_host: host,
        system_proxy_port: port,
        bypass_domains,
    })
}

pub(crate) fn parse_vpn_auth_submission(
    endpoint_tag: String,
    challenge_id: String,
    values_json: &str,
) -> Result<VpnAuthResponseSubmission, String> {
    let val: Value = serde_json::from_str(values_json)
        .map_err(|e| format!("invalid VPN auth values JSON: {e}"))?;

    // Check if caller passed a browser auth result object `{ browser: { finalUrl, cookies, headers } }`
    // or `{ finalUrl: ... }`.
    if let Some(browser_obj) = val
        .get("browser")
        .and_then(Value::as_object)
        .or_else(|| val.get("finalUrl").and(val.as_object()))
    {
        let final_url = browser_obj
            .get("finalUrl")
            .or_else(|| browser_obj.get("final_url"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let cookies = browser_obj
            .get("cookies")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let name = item.get("name")?.as_str()?.to_owned();
                        let value = item.get("value")?.as_str()?.to_owned();
                        Some(VpnBrowserCookie { name, value })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let headers = browser_obj
            .get("headers")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let name = item.get("name")?.as_str()?.to_owned();
                        let values = item
                            .get("values")?
                            .as_array()?
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect();
                        Some(VpnBrowserHeader { name, values })
                    })
                    .collect()
            })
            .unwrap_or_default();

        return Ok(VpnAuthResponseSubmission {
            endpoint_tag,
            challenge_id,
            response: Some(vpn_auth_response_submission::Response::Browser(
                VpnBrowserResult {
                    final_url,
                    cookies,
                    headers,
                },
            )),
        });
    }

    // Default: form submission (accepts either `{ "values": { k: v } }` or flat `{ k: v }`).
    let map_obj = val
        .get("values")
        .and_then(Value::as_object)
        .or_else(|| val.as_object())
        .ok_or_else(|| "VPN auth values JSON must be an object".to_owned())?;

    let mut values = HashMap::with_capacity(map_obj.len());
    for (k, v) in map_obj {
        let s = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        values.insert(k.clone(), s);
    }

    Ok(VpnAuthResponseSubmission {
        endpoint_tag,
        challenge_id,
        response: Some(vpn_auth_response_submission::Response::Form(
            VpnAuthFormResponse { values },
        )),
    })
}

pub(crate) fn parse_entity_id(raw: &str) -> Result<EntityId, String> {
    EntityId::new(raw.trim()).map_err(|e| e.to_string())
}

pub(crate) fn parse_module_kind(raw: &str) -> Result<ModuleKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ingress" => Ok(ModuleKind::Ingress),
        "groups" => Ok(ModuleKind::Groups),
        "routing" => Ok(ModuleKind::Routing),
        "dns" => Ok(ModuleKind::Dns),
        "infra" => Ok(ModuleKind::Infra),
        "patch" => Ok(ModuleKind::Patch),
        other => Err(format!(
            "unknown module kind `{other}` (expected one of: ingress, groups, routing, dns, infra, patch)"
        )),
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn select_local_target(settings: &AppSettings, fallback_socket: PathBuf) -> TargetConfig {
    if let Some(active_id) = &settings.active_target_id {
        if let Some(t) = settings
            .targets
            .iter()
            .find(|t| t.id() == active_id && matches!(t, TargetConfig::Local { .. }))
        {
            return t.clone();
        }
    }
    if let Some(t) = settings
        .targets
        .iter()
        .find(|t| matches!(t, TargetConfig::Local { .. }))
    {
        return t.clone();
    }
    TargetConfig::Local {
        id: EntityId::new("local").expect("valid constant id"),
        name: "Local Daemon".to_owned(),
        socket_path: Some(fallback_socket.display().to_string()),
    }
}

fn target_status_from(
    target: &TargetConfig,
    client: &TargetClient,
    default_socket: PathBuf,
) -> TargetStatusJs {
    match (target, client) {
        (
            TargetConfig::Local {
                id,
                name,
                socket_path,
            },
            TargetClient::Local { instance, .. },
        ) => TargetStatusJs {
            target_id: id.as_str().to_owned(),
            target_name: name.clone(),
            target_kind: "local".to_owned(),
            connected: true,
            daemon_available: true,
            instance_available: instance.is_some(),
            socket_path: Some(
                socket_path
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(Path::new)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| default_socket.display().to_string()),
            ),
            remote_url: None,
            detail: None,
        },
        (TargetConfig::Remote { id, name, url, .. }, TargetClient::Remote { .. }) => {
            TargetStatusJs {
                target_id: id.as_str().to_owned(),
                target_name: name.clone(),
                target_kind: "remote".to_owned(),
                connected: true,
                daemon_available: false,
                instance_available: true,
                socket_path: None,
                remote_url: Some(url.clone()),
                detail: None,
            }
        }
        _ => unreachable!(),
    }
}

fn ensure_private_subdir(root: &Path, dir: &Path) -> Result<PathBuf, String> {
    let rel = dir.strip_prefix(root).map_err(|_| {
        format!(
            "private directory `{}` escapes state root `{}`",
            dir.display(),
            root.display()
        )
    })?;

    if std::fs::symlink_metadata(root).is_err() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(root)
            .map_err(|e| format!("failed to create state root `{}`: {e}", root.display()))?;
    }
    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|e| format!("failed to stat state root `{}`: {e}", root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(format!(
            "refusing state root `{}`: symlink or non-directory",
            root.display()
        ));
    }

    let mut current = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(format!(
                "invalid relative component in private directory `{}`",
                dir.display()
            ));
        };
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(format!(
                        "refusing private directory `{}`: symlink or non-directory",
                        current.display()
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(&current).map_err(|e| {
                    format!(
                        "failed to create private directory `{}`: {e}",
                        current.display()
                    )
                })?;
            }
            Err(err) => {
                return Err(format!(
                    "failed to stat private directory `{}`: {err}",
                    current.display()
                ));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| {
                    format!(
                        "failed to set 0700 permissions on `{}`: {e}",
                        current.display()
                    )
                },
            )?;
        }
    }

    Ok(dir.to_path_buf())
}

fn write_private_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create `{}`: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync `{}`: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to set 0600 permissions on `{}`: {e}", path.display()))?;
    }
    Ok(())
}

fn write_private_file_atomic(dir: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing to overwrite `{}`: symlink or non-file",
                target.display()
            ));
        }
    }

    let mut temp_builder = tempfile::Builder::new();
    temp_builder.prefix(".sbx-private-").suffix(".tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp_builder.permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut temp = temp_builder
        .tempfile_in(dir)
        .map_err(|e| format!("failed to create temporary file in `{}`: {e}", dir.display()))?;
    temp.write_all(bytes)
        .map_err(|e| format!("failed to write temporary file: {e}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("failed to sync temporary file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to enforce 0600 permissions: {e}"))?;
    }
    temp.persist(target)
        .map_err(|e| format!("failed to persist `{}`: {}", target.display(), e.error))?;
    Ok(())
}

fn has_sing_box_basename(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.file_name().and_then(|n| n.to_str()) == Some(SING_BOX_EXE_NAME)
    }
    #[cfg(windows)]
    {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(SING_BOX_EXE_NAME))
    }
}

fn validate_sing_box_binary_candidate(path: &Path, require_absolute: bool) -> Option<PathBuf> {
    if require_absolute && !path.is_absolute() {
        return None;
    }
    if !has_sing_box_basename(path) {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    if !has_sing_box_basename(&canonical) {
        return None;
    }
    let meta = std::fs::symlink_metadata(&canonical).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return None;
        }
        if mode & 0o022 != 0 {
            return None;
        }
    }
    Some(canonical)
}

fn is_permission_denied_rpc_error(err: &sbx_rpc::RpcError) -> bool {
    if let sbx_rpc::RpcError::Status(status) = err
        && status.code() == tonic::Code::PermissionDenied
    {
        return true;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::PermissionDenied
        {
            return true;
        }
        cur = e.source();
    }
    false
}

#[cfg(any(windows, test))]
fn derive_windows_custom_pipe_path(state_dir: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(state_dir.to_string_lossy().as_bytes());
    let mut hex16 = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex16, "{byte:02x}");
    }
    PathBuf::from(format!(r"\\.\pipe\sbxd-custom-{hex16}"))
}

#[cfg(any(windows, test))]
fn validate_windows_pipe_path(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("local socket path must not contain NUL bytes".to_owned());
    }
    let Some(pipe_name) = raw.strip_prefix(r"\\.\pipe\") else {
        return Err(format!(
            "invalid Windows named pipe path `{raw}`: must start with `\\\\.\\pipe\\`"
        ));
    };
    if pipe_name.is_empty()
        || pipe_name.contains("..")
        || pipe_name.contains('/')
        || pipe_name.contains('\\')
    {
        return Err(format!("invalid Windows named pipe name in `{raw}`"));
    }
    Ok(PathBuf::from(raw))
}

#[cfg(any(not(windows), test))]
fn validate_unix_socket_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("local socket path must not be empty".to_owned());
    }
    if raw.contains('\0') {
        return Err("local socket path must not contain NUL bytes".to_owned());
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(format!(
            "invalid Unix socket path `{raw}`: must be an absolute path"
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "invalid Unix socket path `{raw}`: must not contain `..`"
            ));
        }
    }
    Ok(path)
}

fn validate_local_socket_path(raw: &str) -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        validate_windows_pipe_path(raw)
    }
    #[cfg(not(windows))]
    {
        validate_unix_socket_path(raw)
    }
}

fn redact_url_for_error(raw: &str) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(raw) {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    let without_qf = raw.split(['?', '#']).next().unwrap_or(raw);
    if let Some(scheme_end) = without_qf.find("://") {
        let prefix = &without_qf[..scheme_end + 3];
        let rest = &without_qf[scheme_end + 3..];
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let path = &rest[authority_end..];
        if let Some(at_pos) = authority.rfind('@') {
            let host = &authority[at_pos + 1..];
            return format!("{prefix}{host}{path}");
        }
    }
    without_qf.to_owned()
}

fn is_disallowed_redirect_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_redirect_ip(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn validate_redirect_target(
    next: &reqwest::Url,
    previous: &[reqwest::Url],
) -> Result<(), String> {
    if previous.len() >= MAX_HTTP_REDIRECTS {
        return Err(format!(
            "too many HTTP redirects (maximum {MAX_HTTP_REDIRECTS})"
        ));
    }
    if !matches!(next.scheme(), "http" | "https") {
        return Err(format!(
            "refusing redirect to unsupported scheme `{}`",
            next.scheme()
        ));
    }
    if previous.last().is_some_and(|p| p.scheme() == "https") && next.scheme() == "http" {
        return Err("refusing insecure redirect downgrade from https to http".to_owned());
    }
    let Some(host_str) = next.host_str() else {
        return Err("refusing redirect without host".to_owned());
    };
    let trimmed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_disallowed_redirect_ip(ip) {
            return Err("refusing redirect to restricted IP address".to_owned());
        }
        return Ok(());
    }
    let lowered = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if lowered == "localhost" || lowered.ends_with(".localhost") {
        return Err("refusing redirect to localhost".to_owned());
    }
    Ok(())
}

fn resolve_editor_command() -> Result<String, String> {
    resolve_editor_command_with(
        std::env::var("VISUAL").ok().as_deref(),
        std::env::var("EDITOR").ok().as_deref(),
        std::io::stdin().is_terminal(),
    )
}

fn resolve_editor_command_with(
    visual: Option<&str>,
    editor: Option<&str>,
    stdin_is_tty: bool,
) -> Result<String, String> {
    for val in [visual, editor].into_iter().flatten() {
        if !val.trim().is_empty() {
            return Ok(val.to_owned());
        }
    }
    #[cfg(windows)]
    {
        let _ = stdin_is_tty;
        Ok("notepad".to_owned())
    }
    #[cfg(not(windows))]
    {
        if !stdin_is_tty {
            return Err(
                "no `$VISUAL` or `$EDITOR` is configured and stdin is not a TTY; \
                 set `$VISUAL` or `$EDITOR` (for example `code --wait`) or use the built-in Raw JSONC editor"
                    .to_owned(),
            );
        }
        Ok("vi".to_owned())
    }
}

fn split_command_line(raw: &str) -> Result<(String, Vec<String>), String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), ch) if ch == q => {
                quote = None;
            }
            (Some(_), ch) => current.push(ch),
            (None, '"' | '\'') => {
                quote = Some(c);
            }
            #[cfg(not(windows))]
            (None, '\\') => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            (None, ch) if ch.is_whitespace() => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            (None, ch) => current.push(ch),
        }
    }
    if quote.is_some() {
        return Err(format!("unterminated quote in editor command `{raw}`"));
    }
    if !current.is_empty() {
        parts.push(current);
    }
    let mut iter = parts.into_iter();
    let program = iter
        .next()
        .ok_or_else(|| "editor command is empty".to_owned())?;
    Ok((program, iter.collect()))
}

fn import_auto_with_format(raw: &str) -> Result<(String, sbx_import::ImportedNodes), String> {
    if raw.len() > MAX_RAW_BYTES {
        return Err(format!(
            "import payload too large: {} bytes exceeds limit of {} bytes",
            raw.len(),
            MAX_RAW_BYTES
        ));
    }
    if raw.strip_prefix('\u{feff}').unwrap_or(raw).trim().is_empty() {
        return Err("empty import payload".to_owned());
    }
    let registry = ImporterRegistry::with_builtins();
    for importer in registry.importers() {
        if let Some(res) = importer.try_import(raw) {
            return res
                .map(|nodes| (importer.id().to_owned(), nodes))
                .map_err(|e| e.to_string());
        }
    }
    import_auto(raw)
        .map(|nodes| ("auto".to_owned(), nodes))
        .map_err(|e| e.to_string())
}

pub(crate) type SharedState = Arc<ClientState>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_seeds_default_workspace_and_compiles_with_diff_history() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let profiles: Vec<Profile> =
            serde_json::from_str(&client.list_profiles_json().expect("list profiles"))
                .expect("parse profiles");
        assert!(profiles.iter().any(|p| p.id.as_str() == "default"));

        let first = client.compile_profile_by_id("default").expect("first compile");
        assert!(first.previous_json.is_none());
        assert!(!first.sha256.is_empty());

        let second = client.compile_profile_by_id("default").expect("second compile");
        assert_eq!(second.previous_json.as_deref(), Some(first.canonical_json.as_str()));
        assert_eq!(second.sha256, first.sha256);

        let origin = ClientState::attribute_error_json(&second.source_map_json, "inbounds[0]")
            .expect("attribute error");
        assert!(origin.is_some());
    }

    #[test]
    fn import_nodes_to_source_and_list_sources_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let saved = client
            .save_source_json(r#"{"id":"manual-nodes","name":"Manual","kind":"manual","enabled":true}"#)
            .expect("save source");
        assert!(saved.contains("manual-nodes"));

        let raw = r#"{"outbounds":[{"type":"socks","tag":"s1","server":"127.0.0.1","server_port":1080}]}"#;
        let imported = client
            .import_nodes_to_source("manual-nodes", raw)
            .expect("import nodes");
        assert_eq!(imported.outbounds_count, 1);
        assert_eq!(imported.endpoints_count, 0);

        let listed: Value =
            serde_json::from_str(&client.list_sources_json().expect("list sources"))
                .expect("parse list");
        let arr = listed.as_array().expect("array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["snapshotSummary"]["outboundsCount"], 1);
    }

    #[tokio::test]
    async fn check_config_rejects_tier3_deprecated_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let legacy = r#"{"outbounds":[{"type":"block","tag":"block"}]}"#;
        let res = client.check_config(legacy).await.expect("check config");
        assert!(!res.ok);
        assert!(!res.error_summary.is_empty());
        let issues: Vec<Value> =
            serde_json::from_str(&res.deprecated_issues_json).expect("parse issues");
        assert!(!issues.is_empty());
    }

    #[tokio::test]
    async fn ensure_local_daemon_spawns_and_serves_rpc_then_shuts_down() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let status = client
            .ensure_local_daemon()
            .await
            .expect("ensure local daemon");
        assert!(status.connected);
        assert!(status.daemon_available);
        assert_eq!(status.target_kind, "local");

        let mut daemon = client.daemon_client().await.expect("daemon client");
        let info = daemon.get_daemon_info().await.expect("daemon info");
        assert!(!info.daemon_version.is_empty());

        let inst = daemon.get_instance_state().await.expect("instance state");
        assert_eq!(
            crate::dto::instance_status_str(inst.status),
            "stopped"
        );

        client.shutdown();
    }

    #[test]
    fn parse_vpn_auth_supports_form_and_browser_payloads() {
        let form = parse_vpn_auth_submission(
            "vpn-1".to_owned(),
            "ch-1".to_owned(),
            r#"{"username":"alice","otp":"123456"}"#,
        )
        .expect("parse form");
        match form.response {
            Some(vpn_auth_response_submission::Response::Form(f)) => {
                assert_eq!(f.values.get("username").map(String::as_str), Some("alice"));
                assert_eq!(f.values.get("otp").map(String::as_str), Some("123456"));
            }
            other => panic!("expected form response, got {other:?}"),
        }

        let browser = parse_vpn_auth_submission(
            "vpn-1".to_owned(),
            "ch-2".to_owned(),
            r#"{"browser":{"finalUrl":"https://vpn.example/cb","cookies":[{"name":"sid","value":"abc"}]}}"#,
        )
        .expect("parse browser");
        match browser.response {
            Some(vpn_auth_response_submission::Response::Browser(b)) => {
                assert_eq!(b.final_url, "https://vpn.example/cb");
                assert_eq!(b.cookies.len(), 1);
            }
            other => panic!("expected browser response, got {other:?}"),
        }
    }

    #[test]
    fn remote_target_secrets_are_isolated_from_settings_and_hydrated_on_connect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let mut settings = client.store.load_settings().expect("load settings");
        settings.targets.push(TargetConfig::Remote {
            id: EntityId::new("edge-1").expect("valid id"),
            name: "Edge Router".to_owned(),
            url: "https://edge.example:9090".to_owned(),
            secret: "super-secret-token".to_owned(),
        });
        let raw_settings = serde_json::to_string(&settings).expect("serialize");
        client
            .save_settings_json(&raw_settings)
            .expect("save settings with remote target");

        // 1. Git-tracked config_dir/settings.json must NOT contain the plaintext secret.
        let disk_settings_raw =
            std::fs::read_to_string(client.store.settings_path()).expect("read settings.json");
        assert!(
            !disk_settings_raw.contains("super-secret-token"),
            "plaintext secret leaked into settings.json"
        );

        // 2. state_dir/secrets/targets.json must store the secret with 0o600 permissions.
        let secrets_path = client.target_secrets_path();
        assert!(secrets_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&secrets_path)
                .expect("stat secrets file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 3. load_settings_json() must keep secret blank for TSX / QuickJS heap.
        let loaded_for_ui: AppSettings =
            serde_json::from_str(&client.load_settings_json().expect("load for UI"))
                .expect("parse settings");
        let ui_remote = loaded_for_ui
            .targets
            .iter()
            .find(|t| t.id().as_str() == "edge-1")
            .expect("remote target present");
        match ui_remote {
            TargetConfig::Remote { secret, .. } => assert!(secret.is_empty()),
            _ => panic!("expected remote target"),
        }

        // 4. Re-saving settings with blank secret preserves the stored secret.
        let ui_json = serde_json::to_string(&loaded_for_ui).expect("serialize ui settings");
        client
            .save_settings_json(&ui_json)
            .expect("resave settings with blank secret");

        // 5. resolve_target_for_connect hydrates the secret right before RPC connect.
        let resolved = client
            .resolve_target_for_connect("edge-1")
            .expect("resolve target for connect");
        match resolved {
            TargetConfig::Remote { secret, .. } => assert_eq!(secret, "super-secret-token"),
            _ => panic!("expected remote target"),
        }

        // 6. Deleting the remote target prunes its secret from state_dir/secrets/targets.json.
        let mut pruned = loaded_for_ui;
        pruned.targets.retain(|t| t.id().as_str() != "edge-1");
        client
            .save_settings_json(&serde_json::to_string(&pruned).expect("serialize pruned"))
            .expect("save pruned settings");
        let remaining = client.load_target_secrets().expect("load remaining secrets");
        assert!(!remaining.contains_key("edge-1"));
    }

    #[test]
    fn split_command_line_redact_url_and_validate_socket_path() {
        let (prog, args) =
            split_command_line(r#"code --wait "my arg" 'another arg'"#).expect("split cmd");
        assert_eq!(prog, "code");
        assert_eq!(args, vec!["--wait", "my arg", "another arg"]);
        assert!(split_command_line(r#"code "unterminated"#).is_err());

        // Non-TTY fallback without VISUAL/EDITOR returns a helpful error on Unix.
        #[cfg(not(windows))]
        {
            let err = resolve_editor_command_with(None, None, false).unwrap_err();
            assert!(err.contains("VISUAL") && err.contains("EDITOR"));
            assert_eq!(
                resolve_editor_command_with(None, None, true).expect("tty fallback"),
                "vi"
            );
        }

        // URL redaction strips userinfo, query, and fragment on valid and malformed URLs.
        assert_eq!(
            redact_url_for_error("https://alice:s3cr3t@sub.example.com/feed?token=abc#sec"),
            "https://sub.example.com/feed"
        );
        assert_eq!(
            redact_url_for_error("https://user:pass@bad host/feed?token=abc#sec"),
            "https://bad host/feed"
        );

        // Redirect policy rejects downgrade, too many hops, loopback, link-local, and localhost.
        let https_prev = vec![reqwest::Url::parse("https://sub.example.com/1").unwrap()];
        assert!(
            validate_redirect_target(
                &reqwest::Url::parse("http://sub.example.com/2").unwrap(),
                &https_prev
            )
            .is_err()
        );
        assert!(
            validate_redirect_target(
                &reqwest::Url::parse("https://127.0.0.1/secret").unwrap(),
                &https_prev
            )
            .is_err()
        );
        assert!(
            validate_redirect_target(
                &reqwest::Url::parse("https://169.254.169.254/latest/meta-data").unwrap(),
                &https_prev
            )
            .is_err()
        );
        assert!(
            validate_redirect_target(
                &reqwest::Url::parse("https://[::1]/secret").unwrap(),
                &https_prev
            )
            .is_err()
        );
        assert!(
            validate_redirect_target(
                &reqwest::Url::parse("https://localhost/secret").unwrap(),
                &https_prev
            )
            .is_err()
        );
        assert!(
            validate_redirect_target(
                &reqwest::Url::parse("https://cdn.example.com/feed").unwrap(),
                &https_prev
            )
            .is_ok()
        );

        // Windows pipe validation rejects UNC paths and traversal, accepts local pipes.
        assert!(validate_windows_pipe_path(r"\\evil\pipe\sbxd").is_err());
        assert!(validate_windows_pipe_path(r"\\.\pipe\..\evil").is_err());
        assert!(validate_windows_pipe_path(r"\\.\pipe\").is_err());
        assert!(validate_windows_pipe_path(r"\\.\pipe\sbxd-user-alice").is_ok());

        let derived = derive_windows_custom_pipe_path(Path::new(r"C:\Users\alice\sbx-state"));
        let derived_str = derived.to_string_lossy();
        assert!(derived_str.starts_with(r"\\.\pipe\sbxd-custom-"));
        assert_eq!(
            derived_str.strip_prefix(r"\\.\pipe\sbxd-custom-").unwrap().len(),
            16
        );
        assert!(validate_windows_pipe_path(&derived_str).is_ok());

        // Unix socket validation rejects relative paths, `..`, and NUL bytes.
        assert!(validate_unix_socket_path("relative/sbxd.sock").is_err());
        assert!(validate_unix_socket_path("/run/user/1000/../sbxd.sock").is_err());
        assert!(validate_unix_socket_path("/run/user/1000/sbxd\0.sock").is_err());
        assert!(validate_unix_socket_path("/run/user/1000/sbxd.sock").is_ok());
    }

    #[test]
    fn start_instance_request_honors_system_proxy_intent() {
        let base_compiled = |intent_json: Option<&str>| CompileResultJs {
            profile_id: "default".to_owned(),
            canonical_json: "{}".to_owned(),
            previous_json: None,
            sha256: "abc".to_owned(),
            source_map_json: "{}".to_owned(),
            diagnostics_json: "[]".to_owned(),
            system_proxy_intent_json: intent_json.map(str::to_owned),
            has_tun: false,
            compiled_path: "/tmp/default.json".to_owned(),
        };

        // Intent enabled=true forces system proxy on even when explicit flag is false.
        let intent_enabled = r#"{"enabled":true,"host":"127.0.0.1","port":10808,"bypass_domains":["localhost","*.local"]}"#;
        let req = build_start_instance_request(base_compiled(Some(intent_enabled)), false)
            .expect("build request with intent enabled");
        assert!(req.enable_system_proxy);
        assert_eq!(req.system_proxy_host, "127.0.0.1");
        assert_eq!(req.system_proxy_port, 10808);
        assert_eq!(req.bypass_domains, vec!["localhost", "*.local"]);

        // Intent enabled=false and explicit flag=false keeps system proxy disabled.
        let intent_disabled = r#"{"enabled":false,"host":"127.0.0.1","port":10808,"bypass_domains":["localhost"]}"#;
        let req = build_start_instance_request(base_compiled(Some(intent_disabled)), false)
            .expect("build request with intent disabled");
        assert!(!req.enable_system_proxy);
        assert!(req.system_proxy_host.is_empty());
        assert_eq!(req.system_proxy_port, 0);
        assert!(req.bypass_domains.is_empty());

        // Explicit flag=true with intent enabled=false uses the intent's host/port/bypass.
        let req = build_start_instance_request(base_compiled(Some(intent_disabled)), true)
            .expect("build request with explicit flag and intent");
        assert!(req.enable_system_proxy);
        assert_eq!(req.system_proxy_host, "127.0.0.1");
        assert_eq!(req.system_proxy_port, 10808);
        assert_eq!(req.bypass_domains, vec!["localhost"]);
    }

    #[cfg(unix)]
    #[test]
    fn validate_sing_box_binary_candidate_enforces_basename_and_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");

        // Valid 0o755 sing-box file passes.
        let good = dir.path().join("sing-box");
        std::fs::write(&good, b"#!/bin/sh\n").expect("write good");
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(validate_sing_box_binary_candidate(&good, true).is_some());

        // Relative path rejected when require_absolute is true.
        assert!(validate_sing_box_binary_candidate(Path::new("sing-box"), true).is_none());

        // Wrong basename rejected.
        let wrong_name = dir.path().join("other-bin");
        std::fs::write(&wrong_name, b"#!/bin/sh\n").expect("write wrong_name");
        std::fs::set_permissions(&wrong_name, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        assert!(validate_sing_box_binary_candidate(&wrong_name, true).is_none());

        // Symlink named sing-box pointing to wrong basename rejected.
        let escape_dir = dir.path().join("escape");
        std::fs::create_dir(&escape_dir).expect("mkdir");
        let escape_link = escape_dir.join("sing-box");
        symlink(&wrong_name, &escape_link).expect("symlink");
        assert!(validate_sing_box_binary_candidate(&escape_link, true).is_none());

        // World/group-writable binary rejected.
        let writable_dir = dir.path().join("writable");
        std::fs::create_dir(&writable_dir).expect("mkdir");
        let writable = writable_dir.join("sing-box");
        std::fs::write(&writable, b"#!/bin/sh\n").expect("write writable");
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        assert!(validate_sing_box_binary_candidate(&writable, true).is_none());

        // Non-executable binary rejected.
        let non_exec_dir = dir.path().join("nonexec");
        std::fs::create_dir(&non_exec_dir).expect("mkdir");
        let non_exec = non_exec_dir.join("sing-box");
        std::fs::write(&non_exec, b"data").expect("write non_exec");
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(validate_sing_box_binary_candidate(&non_exec, true).is_none());
    }
}
