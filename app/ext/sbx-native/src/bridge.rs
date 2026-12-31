//! Shared async state, workspace operations, remote fetch, editor workflow,
//! config checking, and daemon/instance connection management.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{IsTerminal, Write};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use sbx_core::{
    AppSettings, CompileInput, CompileOptions, EntityId, Module, ModuleKind, ModulePayload,
    PatchModule, Profile, ProfileMode, Source, SourceKind, SourceMap, SubscriptionUserInfo,
    TargetConfig, attribute_error, compile_profile,
};
use sbx_daemon::{DaemonConfig, DaemonLaunchOptions, spawn_daemon};
use sbx_import::{
    ClashYamlImporter, Importer, ImporterRegistry, MAX_RAW_BYTES, SingBoxJsonImporter,
    UriListImporter, build_snapshot, build_snapshot_with_metadata, import_auto,
    import_passthrough_profile, parse_subscription_userinfo,
};
use sbx_proto::sbxd::StartInstanceRequest;
use sbx_proto::singbox::{
    VpnAuthFormResponse, VpnAuthResponseSubmission, VpnBrowserCookie, VpnBrowserHeader,
    VpnBrowserResult, vpn_auth_response_submission,
};
use sbx_rpc::{
    DaemonClient, InstanceClient, TargetClient, connect_target, default_privileged_socket_path,
    default_socket_path, normalize_remote_target_url,
};
use sbx_schema::{check_tier3_deprecated, probe_sing_box_binary};
use sbx_store::{StorePaths, WorkspaceStore, strip_jsonc_comments};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock, oneshot};

use crate::dto::{
    ActionResultJs, CheckResultJs, CompileResultJs, ImportResultJs, TargetStatusJs,
    WorkspacePathsJs, instance_state_to_value, service_install_status_to_value,
};

const REMOTE_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const CHECK_CONFIG_TIMEOUT: Duration = Duration::from_secs(15);
const EMBEDDED_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
const DAEMON_CONNECT_BACKOFF_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_REDIRECTS: usize = 5;
const FORBIDDEN_EXECUTION_KEYS: &[&str] = &["executable_path", "extra_args", "wrapper_path"];

#[cfg(unix)]
const SING_BOX_EXE_NAME: &str = "sing-box";
#[cfg(windows)]
const SING_BOX_EXE_NAME: &str = "sing-box.exe";

#[cfg(unix)]
const SBXD_EXE_NAME: &str = "sbxd";
#[cfg(windows)]
const SBXD_EXE_NAME: &str = "sbxd.exe";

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
    done_rx: Option<std::sync::mpsc::Receiver<()>>,
    thread_handle: Option<std::thread::JoinHandle<()>>,
    finished: Arc<AtomicBool>,
}

impl EmbeddedDaemon {
    fn is_finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }

    async fn shutdown_async(self) {
        let _ = tokio::task::spawn_blocking(move || self.shutdown_sync()).await;
    }

    fn shutdown_sync(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        // Wait synchronously on the dedicated daemon thread so `supervisor.shutdown()` always
        // finishes stopping `sing-box` AND running `clear_managed_system_proxy()` without
        // prematurely aborting cleanup tasks.
        let completed = match self.done_rx.take() {
            Some(rx) => rx.recv_timeout(EMBEDDED_SHUTDOWN_TIMEOUT).is_ok(),
            None => true,
        };
        if completed {
            if let Some(handle) = self.thread_handle.take() {
                let _ = handle.join();
            }
        }
    }
}

async fn spawn_embedded_daemon(options: DaemonLaunchOptions) -> Result<EmbeddedDaemon, String> {
    let socket_path = options.config.socket_path.clone();
    let (ready_tx, ready_rx) = oneshot::channel::<Result<oneshot::Sender<()>, String>>();
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let finished = Arc::new(AtomicBool::new(false));
    let finished_for_thread = Arc::clone(&finished);

    let thread_handle = std::thread::Builder::new()
        .name("sbx-embedded-sbxd".to_owned())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!(
                        "failed to build embedded sbxd runtime: {err}"
                    )));
                    finished_for_thread.store(true, Ordering::SeqCst);
                    let _ = done_tx.send(());
                    return;
                }
            };

            rt.block_on(async move {
                match spawn_daemon(options).await {
                    Ok((shutdown_tx, join_handle)) => match ready_tx.send(Ok(shutdown_tx)) {
                        Ok(()) => {
                            let _ = join_handle.await;
                        }
                        Err(Ok(tx)) => {
                            let _ = tx.send(());
                            let _ = join_handle.await;
                        }
                        Err(Err(_)) => {}
                    },
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!("{err:#}")));
                    }
                }
            });

            finished_for_thread.store(true, Ordering::SeqCst);
            let _ = done_tx.send(());
        })
        .map_err(|e| format!("failed to spawn embedded sbxd thread: {e}"))?;

    match ready_rx.await {
        Ok(Ok(shutdown_tx)) => Ok(EmbeddedDaemon {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            done_rx: Some(done_rx),
            thread_handle: Some(thread_handle),
            finished,
        }),
        Ok(Err(err)) => {
            let _ = thread_handle.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread_handle.join();
            Err("embedded sbxd thread exited before signaling readiness".to_owned())
        }
    }
}

pub(crate) struct ClientState {
    pub(crate) store: WorkspaceStore,
    pub(crate) custom_config_dir: bool,
    pub(crate) custom_state_dir: bool,
    pub(crate) active_target: AsyncRwLock<Option<TargetClient>>,
    daemon_spawn_lock: AsyncMutex<()>,
    embedded_daemon: Mutex<Option<EmbeddedDaemon>>,
    subscriptions: Mutex<Vec<tokio::task::AbortHandle>>,
    disposed: AtomicBool,
    target_generation: AtomicU64,
    connect_request_seq: AtomicU64,
    target_notify: Notify,
}

impl ClientState {
    pub(crate) fn open(
        config_dir: Option<String>,
        state_dir: Option<String>,
    ) -> Result<Self, String> {
        let default_paths = StorePaths::default_user();
        let custom_config_dir = config_dir.as_deref().is_some_and(|s| !s.trim().is_empty());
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
            custom_config_dir,
            custom_state_dir,
            active_target: AsyncRwLock::new(None),
            daemon_spawn_lock: AsyncMutex::new(()),
            embedded_daemon: Mutex::new(None),
            subscriptions: Mutex::new(Vec::new()),
            disposed: AtomicBool::new(false),
            target_generation: AtomicU64::new(0),
            connect_request_seq: AtomicU64::new(0),
            target_notify: Notify::new(),
        })
    }

    pub(crate) fn is_isolated_workspace(&self) -> bool {
        if std::env::var("SBX_FORCE_REAL_WORKSPACE").ok().as_deref() == Some("1") {
            return false;
        }
        let tmp = std::env::temp_dir();
        self.custom_config_dir
            || self.custom_state_dir
            || self.store.config_dir().starts_with(&tmp)
            || self.store.state_dir().starts_with(&tmp)
            || is_ephemeral_test_process()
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

    pub(crate) fn notify_target_waiters(&self) {
        self.target_notify.notify_waiters();
    }

    pub(crate) fn target_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.target_notify.notified()
    }

    pub(crate) async fn is_remote_target(&self) -> bool {
        matches!(
            self.active_target.read().await.as_ref(),
            Some(TargetClient::Remote { .. })
        )
    }

    pub(crate) async fn has_cached_local_instance(&self) -> bool {
        matches!(
            self.active_target.read().await.as_ref(),
            Some(TargetClient::Local {
                instance: Some(_),
                ..
            })
        )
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
        // Always block on `.lock()` (never `try_lock()`) so embedded daemon shutdown and
        // `clear_managed_system_proxy()` cannot be skipped under lock contention.
        let daemon = self
            .embedded_daemon
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(daemon) = daemon {
            daemon.shutdown_sync();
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

    fn insecure_http_targets_path(&self) -> PathBuf {
        self.secrets_dir().join("insecure_http_targets.json")
    }

    fn load_insecure_http_targets(&self) -> HashSet<String> {
        let mut allowed = HashSet::new();
        let path = self.insecure_http_targets_path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(list) = serde_json::from_str::<Vec<String>>(&raw)
        {
            allowed.extend(list);
        }
        // Also inspect raw settings.json on disk for explicit `"allow_insecure_http": true`.
        if let Ok(raw_settings) = std::fs::read_to_string(self.store.settings_path()) {
            let stripped = strip_jsonc_comments(&raw_settings);
            if let Ok(val) = serde_json::from_str::<Value>(&stripped) {
                allowed.extend(extract_allow_insecure_http_target_ids(&val));
            }
        }
        allowed
    }

    fn save_insecure_http_targets(&self, ids: &HashSet<String>) -> Result<(), String> {
        let path = self.insecure_http_targets_path();
        if ids.is_empty() {
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_file()
            {
                let _ = std::fs::remove_file(&path);
            }
            return Ok(());
        }
        let secrets_dir = ensure_private_subdir(self.store.state_dir(), &self.secrets_dir())?;
        let mut sorted: Vec<&String> = ids.iter().collect();
        sorted.sort();
        let mut bytes = serde_json::to_vec_pretty(&sorted).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        write_private_file_atomic(&secrets_dir, &path, &bytes)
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
        let raw_value: Value =
            serde_json::from_str(&stripped).map_err(|e| format!("invalid settings JSON: {e}"))?;
        let explicit_insecure_ids = extract_allow_insecure_http_target_ids(&raw_value);
        let mut settings: AppSettings =
            serde_json::from_value(raw_value).map_err(|e| format!("invalid settings JSON: {e}"))?;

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

        let previous_settings = self.store.load_settings().ok();
        let prev_daemon_autostart = previous_settings
            .as_ref()
            .map(|s| s.daemon_autostart)
            .unwrap_or(false);

        let mut stored_secrets = self.load_target_secrets()?;
        let prev_insecure_ids = self.load_insecure_http_targets();
        // Preserve any legacy plaintext secrets from settings.json on first migration when
        // the caller sends an empty secret string for an existing remote target.
        let legacy_secrets: HashMap<String, String> = previous_settings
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
        let mut next_insecure_ids = HashSet::new();
        for target in &mut settings.targets {
            if let TargetConfig::Remote {
                id, url, secret, ..
            } = target
            {
                let id_str = id.as_str().to_owned();
                active_remote_ids.insert(id_str.clone());
                let effective_secret = if !secret.is_empty() {
                    secret.as_str()
                } else if let Some(stored) = stored_secrets.get(&id_str) {
                    stored.as_str()
                } else if let Some(legacy) = legacy_secrets.get(&id_str) {
                    legacy.as_str()
                } else {
                    ""
                };

                let opted_in_insecure = (explicit_insecure_ids.contains(&id_str)
                    || prev_insecure_ids.contains(&id_str))
                    && effective_secret.trim().is_empty();
                let normalized_url =
                    normalize_remote_target_url(url, effective_secret, opted_in_insecure)
                        .map_err(|e| e.to_string())?;
                *url = normalized_url;
                if opted_in_insecure {
                    next_insecure_ids.insert(id_str.clone());
                }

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

        if settings.daemon_autostart != prev_daemon_autostart {
            self.reconcile_daemon_autostart(settings.daemon_autostart)?;
        }

        self.save_target_secrets(&stored_secrets)?;
        self.save_insecure_http_targets(&next_insecure_ids)?;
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
                    "subscriptionInfo": snap.subscription_info,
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
            not_modified: false,
            subscription_info_json: None,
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
        validate_profile_execution_safety(&profile)?;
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
        validate_profile_execution_safety(&profile)?;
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

        let stored_profile = self.store.get_profile(&eid).map_err(|e| e.to_string())?;
        let disabled_sources = self
            .store
            .load_disabled_sources(&stored_profile)
            .map_err(|e| e.to_string())?;

        let (profile, modules, snapshots) = self
            .store
            .load_compile_inputs(&eid)
            .map_err(|e| e.to_string())?;
        validate_profile_execution_safety(&profile)?;

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: self.compile_options_for_workspace(disabled_sources),
        })
        .map_err(|e| e.to_string())?;

        let compiled_path = self
            .store
            .save_compiled(&compiled)
            .map_err(|e| e.to_string())?;

        compiled_to_js(compiled, previous_json, compiled_path.display().to_string())
    }

    /// Compiles an in-memory `Profile` JSON/JSONC draft against workspace Modules and enabled
    /// Source snapshots without writing `profiles/<id>.json` or `compiled/<id>.*` to disk.
    pub(crate) fn compile_profile_draft_json(
        &self,
        profile_json: &str,
    ) -> Result<CompileResultJs, String> {
        let stripped = strip_jsonc_comments(profile_json);
        let mut profile: Profile = serde_json::from_str(&stripped)
            .map_err(|e| format!("invalid profile draft JSON: {e}"))?;
        validate_profile_execution_safety(&profile)?;

        let previous_json = self
            .store
            .load_compiled(&profile.id)
            .ok()
            .flatten()
            .map(|prev| prev.canonical_json);

        let mut modules = BTreeMap::new();
        let mut snapshots = BTreeMap::new();
        let mut disabled_sources = BTreeSet::new();

        match &mut profile.mode {
            ProfileMode::Composed {
                sources,
                modules: module_refs,
                ..
            } => {
                for mref in module_refs.iter() {
                    if !modules.contains_key(mref) {
                        let module = self
                            .store
                            .get_module(mref.kind, &mref.id)
                            .map_err(|e| e.to_string())?;
                        modules.insert(mref.clone(), module);
                    }
                }
                let mut enabled_sources = Vec::with_capacity(sources.len());
                let mut seen_sources = BTreeSet::new();
                for source_id in sources.iter() {
                    let source = self
                        .store
                        .get_source(source_id)
                        .map_err(|e| e.to_string())?;
                    if !source.enabled {
                        disabled_sources.insert(source_id.clone());
                        continue;
                    }
                    enabled_sources.push(source_id.clone());
                    if seen_sources.insert(source_id.clone()) {
                        if let Some(snapshot) = self
                            .store
                            .get_snapshot(source_id)
                            .map_err(|e| e.to_string())?
                        {
                            snapshots.insert(source_id.clone(), snapshot);
                        }
                    }
                }
                *sources = enabled_sources;
            }
            ProfileMode::Passthrough {
                overlay_modules, ..
            } => {
                for mref in overlay_modules.iter() {
                    if !modules.contains_key(mref) {
                        let module = self
                            .store
                            .get_module(mref.kind, &mref.id)
                            .map_err(|e| e.to_string())?;
                        modules.insert(mref.clone(), module);
                    }
                }
            }
        }

        let compiled = compile_profile(&CompileInput {
            profile: &profile,
            modules: &modules,
            snapshots: &snapshots,
            options: self.compile_options_for_workspace(disabled_sources),
        })
        .map_err(|e| e.to_string())?;

        compiled_to_js(compiled, previous_json, String::new())
    }

    fn compile_options_for_workspace(
        &self,
        disabled_sources: BTreeSet<EntityId>,
    ) -> CompileOptions {
        let tun_override = self.store.load_settings().ok().and_then(|s| s.tun_override);
        let default_tun_inbound = if tun_override == Some(true) {
            self.load_workspace_tun_inbound_template()
        } else {
            None
        };
        CompileOptions {
            disabled_sources,
            tun_override,
            default_tun_inbound,
            ..CompileOptions::default()
        }
    }

    fn load_workspace_tun_inbound_template(&self) -> Option<Value> {
        // Prefer the seeded `ingress/tun-default` module if present so user TUN customizations
        // apply automatically when toggling TUN on from Dashboard / Tray.
        if let Ok(default_id) = EntityId::new("tun-default")
            && let Ok(module) = self.store.get_module(ModuleKind::Ingress, &default_id)
            && let ModulePayload::Ingress(ingress) = module.payload
            && let Some(tun_ib) = ingress
                .inbounds
                .into_iter()
                .find(|ib| ib.get("type").and_then(Value::as_str) == Some("tun"))
        {
            return Some(tun_ib);
        }
        // Fallback: first TUN inbound defined in any Ingress module.
        if let Ok(modules) = self.store.list_modules(Some(ModuleKind::Ingress)) {
            for module in modules {
                if let ModulePayload::Ingress(ingress) = module.payload
                    && let Some(tun_ib) = ingress
                        .inbounds
                        .into_iter()
                        .find(|ib| ib.get("type").and_then(Value::as_str) == Some("tun"))
                {
                    return Some(tun_ib);
                }
            }
        }
        None
    }

    async fn resolve_active_local_proxy_url(&self) -> Option<String> {
        let Ok(mut daemon) = self.daemon_client().await else {
            return None;
        };
        if let Ok(state) = daemon.get_instance_state().await {
            let running = matches!(
                sbx_proto::sbxd::InstanceStatus::try_from(state.status),
                Ok(sbx_proto::sbxd::InstanceStatus::Running)
            );
            if running
                && !state.profile_id.is_empty()
                && let Ok(eid) = EntityId::new(&state.profile_id)
                && let Ok(Some(compiled)) = self.store.load_compiled(&eid)
                && let Some(url) =
                    extract_local_proxy_url_from_compiled(&compiled.canonical_json)
            {
                return Some(url);
            }
        }
        if let Ok(proxy) = daemon.get_system_proxy().await
            && proxy.enabled
            && proxy.port > 0
            && !proxy.host.trim().is_empty()
        {
            let host = proxy.host.trim();
            let formatted = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            return Some(format!("http://{formatted}:{}", proxy.port));
        }
        None
    }

    pub(crate) async fn install_elevated_service(&self) -> Result<String, String> {
        let sbxd_bin = discover_sbxd_binary().ok_or_else(|| {
            "standalone `sbxd` binary not found next to app or in PATH; build or install `sbxd` first"
                .to_owned()
        })?;
        let socket_path = default_privileged_socket_path();
        let status = tokio::task::spawn_blocking(move || {
            sbx_daemon::platform::install_elevated_service_with_elevation(
                &sbxd_bin,
                None,
                &socket_path,
            )
        })
        .await
        .map_err(|e| format!("installElevatedService task failed: {e}"))??;

        if status.installed && status.running {
            let _ = self.ensure_local_daemon(None).await;
        }
        serde_json::to_string(&service_install_status_to_value(&status))
            .map_err(|e| e.to_string())
    }

    pub(crate) async fn uninstall_elevated_service(&self) -> Result<String, String> {
        let sbxd_bin = discover_sbxd_binary().ok_or_else(|| {
            "standalone `sbxd` binary not found next to app or in PATH; build or install `sbxd` first"
                .to_owned()
        })?;
        let status = tokio::task::spawn_blocking(move || {
            sbx_daemon::platform::uninstall_elevated_service_with_elevation(&sbxd_bin)
        })
        .await
        .map_err(|e| format!("uninstallElevatedService task failed: {e}"))??;

        let _ = self.ensure_local_daemon(None).await;
        serde_json::to_string(&service_install_status_to_value(&status))
            .map_err(|e| e.to_string())
    }

    pub(crate) async fn check_and_refresh_due_sources(&self) -> Vec<Value> {
        let mut events = Vec::new();
        let Ok(sources) = self.store.list_sources() else {
            return events;
        };
        let now_ms = now_unix_ms();

        for source in sources {
            if self.is_disposed() {
                break;
            }
            if !source.enabled || !source.kind.is_remote() {
                continue;
            }
            let Some(interval_secs) = source.kind.update_interval_secs() else {
                continue;
            };
            if interval_secs < 60 {
                continue;
            }
            let interval_ms = i64::try_from(interval_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
            let existing = self.store.get_snapshot(&source.id).ok().flatten();
            let prev_hash = existing.as_ref().map(|s| s.content_hash.clone());
            let is_due = match &existing {
                Some(snap) => now_ms.saturating_sub(snap.fetched_at_unix_ms) >= interval_ms,
                None => true,
            };
            if !is_due {
                continue;
            }

            let source_id_str = source.id.as_str().to_owned();
            match self.fetch_remote_source(&source_id_str).await {
                Ok(result) => {
                    let changed = !result.not_modified
                        && prev_hash.as_deref() != Some(result.content_hash.as_str());
                    let mut reloaded = false;
                    let mut reload_error: Option<String> = None;

                    if changed
                        && self
                            .store
                            .load_settings()
                            .map(|s| s.auto_reload_on_source_update)
                            .unwrap_or(true)
                    {
                        if let Some((running_profile_id, sys_proxy_enabled)) =
                            self.running_profile_referencing_source(&source.id).await
                        {
                            match self
                                .start_or_reload_profile(
                                    &running_profile_id,
                                    Some(sys_proxy_enabled),
                                    true,
                                )
                                .await
                            {
                                Ok(act) if act.ok => {
                                    reloaded = true;
                                }
                                Ok(act) => {
                                    reload_error = Some(act.message);
                                }
                                Err(err) => {
                                    reload_error = Some(err);
                                }
                            }
                        }
                    }

                    events.push(json!({
                        "sourceId": source_id_str,
                        "sourceName": source.name,
                        "status": if result.not_modified { "not_modified" } else { "updated" },
                        "changed": changed,
                        "reloaded": reloaded,
                        "outboundsCount": result.outbounds_count,
                        "endpointsCount": result.endpoints_count,
                        "error": reload_error,
                    }));
                }
                Err(err) => {
                    events.push(json!({
                        "sourceId": source_id_str,
                        "sourceName": source.name,
                        "status": "error",
                        "changed": false,
                        "reloaded": false,
                        "error": err,
                    }));
                }
            }
        }
        events
    }

    async fn running_profile_referencing_source(
        &self,
        source_id: &EntityId,
    ) -> Option<(String, bool)> {
        let mut daemon = self.daemon_client().await.ok()?;
        let state = daemon.get_instance_state().await.ok()?;
        if sbx_proto::sbxd::InstanceStatus::try_from(state.status).ok()
            != Some(sbx_proto::sbxd::InstanceStatus::Running)
        {
            return None;
        }
        let pid = EntityId::new(&state.profile_id).ok()?;
        let profile = self.store.get_profile(&pid).ok()?;
        match profile.mode {
            ProfileMode::Composed { sources, .. } if sources.iter().any(|s| s == source_id) => {
                Some((state.profile_id, state.system_proxy_enabled))
            }
            _ => None,
        }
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
        let url = source
            .kind
            .url()
            .map(|u| u.trim().to_owned())
            .ok_or_else(|| format!("source `{id}` is manual and has no remote URL"))?;

        let redacted_url = redact_url_for_error(&url);
        let parsed_url =
            reqwest::Url::parse(&url).map_err(|e| format!("invalid URL `{redacted_url}`: {e}"))?;
        if !matches!(parsed_url.scheme(), "http" | "https") {
            return Err(format!(
                "unsupported source URL scheme `{}` (only http and https are allowed)",
                parsed_url.scheme()
            ));
        }

        let user_agent = match source.kind.user_agent().map(str::trim).filter(|s| !s.is_empty()) {
            Some(custom) => {
                if custom.chars().any(|c| c.is_control()) {
                    return Err("custom user_agent must not contain control characters".to_owned());
                }
                custom.to_owned()
            }
            None => concat!("sbx/", env!("CARGO_PKG_VERSION")).to_owned(),
        };

        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            match validate_redirect_target(attempt.url(), attempt.previous()) {
                Ok(()) => attempt.follow(),
                Err(reason) => attempt.error(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    reason,
                )),
            }
        });

        let mut client_builder = reqwest::Client::builder()
            .timeout(REMOTE_FETCH_TIMEOUT)
            .connect_timeout(Duration::from_secs(15))
            .redirect(redirect_policy)
            .user_agent(user_agent);

        if source.kind.use_proxy() {
            let proxy_url = self.resolve_active_local_proxy_url().await.ok_or_else(|| {
                "source is configured to fetch via proxy, but no active local proxy inbound (mixed/http/socks) is running"
                    .to_owned()
            })?;
            let proxy = reqwest::Proxy::all(&proxy_url)
                .map_err(|e| format!("invalid local proxy URL `{proxy_url}`: {e}"))?;
            client_builder = client_builder.proxy(proxy);
        }

        let client = client_builder
            .build()
            .map_err(|e| format!("failed to build HTTP client: {}", e.without_url()))?;

        let existing_snapshot = self.store.get_snapshot(&id).ok().flatten();
        let mut req = client.get(parsed_url);
        if let Some(etag) = existing_snapshot
            .as_ref()
            .and_then(|s| s.etag.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }

        let response = req.send().await.map_err(|e| {
            format!(
                "HTTP request to `{redacted_url}` failed: {}",
                e.without_url()
            )
        })?;

        let status = response.status();
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_owned());
        let subscription_info = extract_subscription_info_from_headers(response.headers());
        let now = now_unix_ms();

        if status == reqwest::StatusCode::NOT_MODIFIED {
            let Some(mut cached) = existing_snapshot else {
                return Err(format!(
                    "remote source `{redacted_url}` returned HTTP 304 Not Modified without a cached snapshot"
                ));
            };
            cached.fetched_at_unix_ms = now;
            if etag.is_some() {
                cached.etag = etag;
            }
            if subscription_info.is_some() {
                cached.subscription_info = subscription_info;
            }
            let outbounds_count = cached.outbounds.len() as u32;
            let endpoints_count = cached.endpoints.len() as u32;
            let content_hash = cached.content_hash.clone();
            let subscription_info_json = cached
                .subscription_info
                .as_ref()
                .and_then(|info| serde_json::to_string(info).ok());
            self.store
                .save_snapshot(&cached)
                .map_err(|e| e.to_string())?;
            return Ok(ImportResultJs {
                source_id: id.as_str().to_owned(),
                format: "not-modified".to_owned(),
                outbounds_count,
                endpoints_count,
                warnings: Vec::new(),
                content_hash,
                fetched_at_unix_ms: now,
                not_modified: true,
                subscription_info_json,
            });
        }

        if !status.is_success() {
            return Err(format!(
                "remote source `{redacted_url}` returned HTTP {status}"
            ));
        }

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

        let (format, imported) = import_remote_source_payload(&source.kind, &raw)?;
        let warnings = imported.warnings.clone();
        let outbounds_count = imported.outbounds.len() as u32;
        let endpoints_count = imported.endpoints.len() as u32;
        let merged_sub_info = subscription_info
            .or_else(|| existing_snapshot.and_then(|s| s.subscription_info));
        let subscription_info_json = merged_sub_info
            .as_ref()
            .and_then(|info| serde_json::to_string(info).ok());
        let snapshot =
            build_snapshot_with_metadata(id.clone(), now, imported, etag, merged_sub_info);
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
            not_modified: false,
            subscription_info_json,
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
        validate_editor_command_for_session(&program, &args, &EditorSessionContext::detect())?;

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
            .arg("-D")
            .arg(&runtime_dir)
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

    pub(crate) async fn ensure_local_daemon(
        &self,
        requested_target_id: Option<&str>,
    ) -> Result<TargetStatusJs, String> {
        if self.is_disposed() {
            return Err("client has been disposed".to_owned());
        }
        let req_seq = self.connect_request_seq.fetch_add(1, Ordering::SeqCst) + 1;

        let settings = self.store.load_settings().map_err(|e| e.to_string())?;
        let default_user_socket = self.default_local_socket_path();
        let local_target = match requested_target_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_id) => {
                let eid = parse_entity_id(raw_id)?;
                match settings.targets.iter().find(|t| t.id() == &eid) {
                    Some(t @ TargetConfig::Local { .. }) => t.clone(),
                    Some(TargetConfig::Remote { .. }) => {
                        return Err(format!(
                            "target `{eid}` is a remote target; use connectTarget instead"
                        ));
                    }
                    None => {
                        return Err(format!("target `{eid}` not found in settings"));
                    }
                }
            }
            None => select_local_target(&settings, default_user_socket.clone()),
        };

        let (target_id, target_name, socket_path) = match &local_target {
            TargetConfig::Local {
                id,
                name,
                socket_path,
            } => {
                let path = match socket_path.as_deref().map(str::trim) {
                    Some(raw) if !raw.is_empty() => validate_local_socket_path(raw)?,
                    _ => default_user_socket.clone(),
                };
                (id.as_str().to_owned(), name.clone(), path)
            }
            TargetConfig::Remote { .. } => unreachable!(),
        };

        let is_default_user_socket = socket_path == default_user_socket
            || (!self.custom_state_dir && socket_path == default_socket_path());

        let _spawn_guard = self.daemon_spawn_lock.lock().await;
        if self.is_disposed() {
            return Err("client has been disposed".to_owned());
        }

        // When using the default Local target in a non-isolated workspace, prefer a running
        // privileged system `sbxd` daemon if installed so TUN mode works out of the box.
        if is_default_user_socket && !self.custom_state_dir && !is_ephemeral_test_process() {
            let privileged_socket = default_privileged_socket_path();
            if privileged_socket != socket_path
                && let Ok(mut daemon) = DaemonClient::connect_socket(&privileged_socket).await
            {
                let prev_to_shutdown = {
                    let mut embedded_guard = self
                        .embedded_daemon
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    embedded_guard.take()
                };
                if let Some(prev) = prev_to_shutdown {
                    prev.shutdown_async().await;
                }

                let instance = daemon.connect_instance().await.ok();
                let instance_available = instance.is_some();
                self.install_active_target_if_current(
                    req_seq,
                    TargetClient::Local { daemon, instance },
                )
                .await?;
                return Ok(TargetStatusJs {
                    target_id,
                    target_name,
                    target_kind: "local".to_owned(),
                    connected: true,
                    daemon_available: true,
                    instance_available,
                    socket_path: Some(privileged_socket.display().to_string()),
                    remote_url: None,
                    detail: Some("attached to privileged system sbxd".to_owned()),
                });
            }
        }

        // First try connecting to an existing daemon at socket_path.
        // Fail closed immediately on PermissionDenied (never fall through to spawn).
        match DaemonClient::connect_socket(&socket_path).await {
            Ok(mut daemon) => {
                let prev_to_shutdown = {
                    let mut embedded_guard = self
                        .embedded_daemon
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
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
                self.install_active_target_if_current(
                    req_seq,
                    TargetClient::Local { daemon, instance },
                )
                .await?;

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
            Err(connect_err) if !is_default_user_socket => {
                // NEVER auto-spawn an unprivileged user-mode daemon onto a custom or privileged
                // system socket (e.g. `/run/sbxd/sbxd.sock`).
                return Err(format!(
                    "local daemon is not reachable at custom socket `{}` ({connect_err}); \
                     auto-starting user-mode sbxd is only permitted on the default user socket `{}`",
                    socket_path.display(),
                    default_user_socket.display()
                ));
            }
            Err(_) => {}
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

        // For real non-ephemeral user workspaces, prefer spawning a detached standalone `sbxd run`
        // OS process so exiting one UI client leaves `sbxd`, `sing-box`, and system proxy intact
        // (ADR-0002 & R-1). Isolated test workspaces use `EmbeddedDaemon` so tests leave zero
        // orphan background processes.
        if !self.is_isolated_workspace()
            && let Some(sbxd_bin) = discover_sbxd_binary()
        {
            match spawn_detached_sbxd_process(
                &sbxd_bin,
                &socket_path,
                self.store.state_dir(),
                &self.store.bins_dir(),
                validated_bin.as_deref(),
            ) {
                Ok(mut child) => {
                    match connect_socket_with_backoff(
                        &socket_path,
                        DAEMON_CONNECT_BACKOFF_TIMEOUT,
                        Some(&mut child),
                    )
                    .await
                    {
                        Ok(mut daemon) => {
                            let instance = daemon.connect_instance().await.ok();
                            let instance_available = instance.is_some();
                            self.install_active_target_if_current(
                                req_seq,
                                TargetClient::Local { daemon, instance },
                            )
                            .await?;
                            return Ok(TargetStatusJs {
                                target_id,
                                target_name,
                                target_kind: "local".to_owned(),
                                connected: true,
                                daemon_available: true,
                                instance_available,
                                socket_path: Some(socket_path.display().to_string()),
                                remote_url: None,
                                detail: Some("started detached user-mode sbxd".to_owned()),
                            });
                        }
                        Err(err) if err.contains("permission denied") => return Err(err),
                        Err(_) => {
                            // If `child` exited because a concurrent `sbxd` won the bind race,
                            // probe the socket without the exited child handle before falling back.
                            if let Ok(mut daemon) = connect_socket_with_backoff(
                                &socket_path,
                                Duration::from_millis(750),
                                None,
                            )
                            .await
                            {
                                let instance = daemon.connect_instance().await.ok();
                                let instance_available = instance.is_some();
                                self.install_active_target_if_current(
                                    req_seq,
                                    TargetClient::Local { daemon, instance },
                                )
                                .await?;
                                return Ok(TargetStatusJs {
                                    target_id,
                                    target_name,
                                    target_kind: "local".to_owned(),
                                    connected: true,
                                    daemon_available: true,
                                    instance_available,
                                    socket_path: Some(socket_path.display().to_string()),
                                    remote_url: None,
                                    detail: Some(
                                        "attached to concurrent local daemon after bind race"
                                            .to_owned(),
                                    ),
                                });
                            }
                            // Otherwise fall through to embedded daemon fallback.
                        }
                    }
                }
                Err(_) => {
                    // Fall through to embedded daemon fallback.
                }
            }
        }

        // Embedded fallback (used in isolated test workspaces or when standalone `sbxd` binary is absent).
        let prev_embedded = {
            let mut guard = self
                .embedded_daemon
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(existing)
                    if existing.socket_path != socket_path || existing.is_finished() =>
                {
                    guard.take()
                }
                _ => None,
            }
        };
        if let Some(prev) = prev_embedded {
            prev.shutdown_async().await;
        }

        let need_spawn = {
            let guard = self
                .embedded_daemon
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(existing) => existing.socket_path != socket_path || existing.is_finished(),
                None => true,
            }
        };

        let mut detail = "started embedded user-mode sbxd";
        let mut pending_spawn_err: Option<String> = None;
        if need_spawn {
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

            match spawn_embedded_daemon(options).await {
                Ok(spawned) => {
                    if self.is_disposed() {
                        spawned.shutdown_async().await;
                        return Err("client was disposed during embedded daemon startup".to_owned());
                    }
                    let mut guard = self
                        .embedded_daemon
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *guard = Some(spawned);
                }
                Err(spawn_err) => {
                    // Concurrent cold-start race (R-8): another client may have bound `socket_path`
                    // first (causing `bind_unix_listener` to refuse overwriting the active socket
                    // and drop `ready_tx`). Probe `socket_path` with backoff below before failing.
                    detail = "attached to concurrent local daemon after bind race";
                    pending_spawn_err = Some(spawn_err);
                }
            }
        }

        // Close the race window where `shutdown()` set `disposed` while storing `embedded_daemon`.
        if self.is_disposed() {
            let orphaned = self
                .embedded_daemon
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(daemon) = orphaned {
                daemon.shutdown_async().await;
            }
            return Err("client was disposed during embedded daemon startup".to_owned());
        }

        let mut daemon = match connect_socket_with_backoff(
            &socket_path,
            Duration::from_secs(3),
            None,
        )
        .await
        {
            Ok(client) => client,
            Err(connect_err) => {
                if connect_err.contains("permission denied") {
                    return Err(connect_err);
                }
                if let Some(spawn_err) = pending_spawn_err {
                    return Err(format!(
                        "failed to spawn embedded user-mode sbxd: {spawn_err} ({connect_err})"
                    ));
                }
                return Err(connect_err);
            }
        };
        let instance = daemon.connect_instance().await.ok();
        let instance_available = instance.is_some();

        self.install_active_target_if_current(
            req_seq,
            TargetClient::Local { daemon, instance },
        )
        .await?;

        Ok(TargetStatusJs {
            target_id,
            target_name,
            target_kind: "local".to_owned(),
            connected: true,
            daemon_available: true,
            instance_available,
            socket_path: Some(socket_path.display().to_string()),
            remote_url: None,
            detail: Some(detail.to_owned()),
        })
    }

    async fn install_active_target_if_current(
        &self,
        req_seq: u64,
        client: TargetClient,
    ) -> Result<(), String> {
        let mut guard = self.active_target.write().await;
        if self.connect_request_seq.load(Ordering::SeqCst) != req_seq {
            return Err("target connection superseded by a newer target switch".to_owned());
        }
        *guard = Some(client);
        self.bump_target_generation();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn resolve_target_for_connect(
        &self,
        target_id: &str,
    ) -> Result<TargetConfig, String> {
        let (target, _) = self.resolve_target_with_security_policy(target_id)?;
        Ok(target)
    }

    fn resolve_target_with_security_policy(
        &self,
        target_id: &str,
    ) -> Result<(TargetConfig, bool), String> {
        let eid = parse_entity_id(target_id)?;
        let settings = self.store.load_settings().map_err(|e| e.to_string())?;
        let mut target = settings
            .targets
            .into_iter()
            .find(|t| t.id() == &eid)
            .ok_or_else(|| format!("target `{eid}` not found in settings"))?;

        let mut allow_insecure_http = false;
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
            TargetConfig::Remote {
                id, url, secret, ..
            } => {
                // Hydrate secret from 0o600 state_dir/secrets/targets.json, falling back to any
                // legacy secret stored directly in settings.json.
                let stored_secrets = self.load_target_secrets()?;
                if let Some(stored) = stored_secrets.get(id.as_str())
                    && !stored.is_empty()
                {
                    *secret = stored.clone();
                }
                let insecure_ids = self.load_insecure_http_targets();
                allow_insecure_http =
                    insecure_ids.contains(id.as_str()) && secret.trim().is_empty();
                let normalized =
                    normalize_remote_target_url(url, secret, allow_insecure_http)
                        .map_err(|e| e.to_string())?;
                *url = normalized;
            }
        }

        Ok((target, allow_insecure_http))
    }

    pub(crate) async fn connect_target_by_id(
        &self,
        target_id: &str,
    ) -> Result<TargetStatusJs, String> {
        let req_seq = self.connect_request_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (target, allow_insecure_http) = self.resolve_target_with_security_policy(target_id)?;
        let client = match &target {
            TargetConfig::Remote { url, secret, .. } if allow_insecure_http => {
                let instance = InstanceClient::connect_with_options(url, secret, true)
                    .await
                    .map_err(|e| e.to_string())?;
                TargetClient::Remote { instance }
            }
            _ => connect_target(&target).await.map_err(|e| e.to_string())?,
        };
        let status = target_status_from(&target, &client, self.default_local_socket_path());

        self.install_active_target_if_current(req_seq, client)
            .await?;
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
        system_proxy_override: Option<bool>,
        reload: bool,
    ) -> Result<ActionResultJs, String> {
        let compiled = self.compile_profile_by_id(profile_id)?;
        let req = build_start_instance_request(compiled, system_proxy_override)?;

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

    fn reconcile_daemon_autostart(&self, enabled: bool) -> Result<(), String> {
        if self.is_isolated_workspace() {
            let isolated_root =
                ensure_private_subdir(self.store.state_dir(), &self.store.state_dir().join("autostart"))?;
            let bin = discover_sbxd_binary().unwrap_or_else(|| self.store.bins_dir().join(SBXD_EXE_NAME));
            return reconcile_daemon_autostart_files(&isolated_root, enabled, Some(&bin));
        }

        let sbxd_bin = if enabled {
            Some(discover_sbxd_binary().ok_or_else(|| {
                "cannot enable daemon autostart: `sbxd` binary was not found (set `SBXD_BIN` or install `sbxd` in PATH)"
                    .to_owned()
            })?)
        } else {
            discover_sbxd_binary()
        };

        reconcile_host_daemon_autostart(enabled, sbxd_bin.as_deref())
    }
}

fn compiled_to_js(
    compiled: sbx_core::CompiledConfig,
    previous_json: Option<String>,
    compiled_path: String,
) -> Result<CompileResultJs, String> {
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
        compiled_path,
    })
}

fn extract_subscription_info_from_headers(
    headers: &reqwest::header::HeaderMap,
) -> Option<SubscriptionUserInfo> {
    let mut info = headers
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_subscription_userinfo)
        .unwrap_or_default();

    if let Some(hours) = headers
        .get("profile-update-interval")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&h| h > 0)
    {
        info.profile_update_interval_hours = Some(hours);
    }

    if let Some(raw_url) = headers
        .get("profile-web-page-url")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(parsed) = reqwest::Url::parse(raw_url)
        && matches!(parsed.scheme(), "http" | "https")
    {
        info.profile_web_page_url = Some(raw_url.to_owned());
    }

    if info.is_empty() { None } else { Some(info) }
}

fn extract_local_proxy_url_from_compiled(canonical_json: &str) -> Option<String> {
    let doc: Value = serde_json::from_str(canonical_json).ok()?;
    let inbounds = doc.get("inbounds")?.as_array()?;
    for preferred_type in ["mixed", "http", "socks"] {
        for inbound in inbounds {
            if inbound.get("type").and_then(Value::as_str) != Some(preferred_type) {
                continue;
            }
            let Some(port_u64) = inbound.get("listen_port").and_then(Value::as_u64) else {
                continue;
            };
            let Ok(port) = u16::try_from(port_u64) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let raw_listen = inbound
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1")
                .trim();
            let stripped = raw_listen
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_listen);
            let resolved_host = if stripped.is_empty() || stripped == "0.0.0.0" || stripped == "::" {
                Some("127.0.0.1".to_owned())
            } else if stripped == "::1" {
                Some("[::1]".to_owned())
            } else if stripped.eq_ignore_ascii_case("localhost") {
                Some("localhost".to_owned())
            } else if stripped
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            {
                if stripped.contains(':') {
                    Some(format!("[{stripped}]"))
                } else {
                    Some(stripped.to_owned())
                }
            } else {
                None
            };
            if let Some(host) = resolved_host {
                let scheme = if preferred_type == "socks" {
                    "socks5h"
                } else {
                    "http"
                };
                return Some(format!("{scheme}://{host}:{port}"));
            }
        }
    }
    None
}

fn extract_local_proxy_endpoint_from_compiled(canonical_json: &str) -> Option<(String, u16)> {
    let doc: Value = serde_json::from_str(canonical_json).ok()?;
    let inbounds = doc.get("inbounds")?.as_array()?;
    for preferred_type in ["mixed", "http", "socks"] {
        for inbound in inbounds {
            if inbound.get("type").and_then(Value::as_str) != Some(preferred_type) {
                continue;
            }
            let Some(port_u64) = inbound.get("listen_port").and_then(Value::as_u64) else {
                continue;
            };
            let Ok(port) = u16::try_from(port_u64) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let raw_listen = inbound
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("127.0.0.1")
                .trim();
            let stripped = raw_listen
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_listen);
            let resolved_host = if stripped.is_empty() || stripped == "0.0.0.0" || stripped == "::" {
                Some("127.0.0.1".to_owned())
            } else if stripped == "::1" {
                Some("::1".to_owned())
            } else if stripped.eq_ignore_ascii_case("localhost") {
                Some("localhost".to_owned())
            } else if stripped
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
            {
                Some(stripped.to_owned())
            } else {
                None
            };
            if let Some(host) = resolved_host {
                return Some((host, port));
            }
        }
    }
    None
}

fn build_start_instance_request(
    compiled: CompileResultJs,
    system_proxy_override: Option<bool>,
) -> Result<StartInstanceRequest, String> {
    let intent: Option<sbx_core::SystemProxyIntent> = compiled
        .system_proxy_intent_json
        .as_deref()
        .map(|raw| serde_json::from_str(raw).map_err(|e| e.to_string()))
        .transpose()?;
    let valid_intent = intent
        .as_ref()
        .filter(|i| i.port > 0 && !i.host.trim().is_empty());
    let fallback_inbound = extract_local_proxy_endpoint_from_compiled(&compiled.canonical_json);

    let (effective_enable, host, port, bypass_domains) = match system_proxy_override {
        None => {
            // Starting or switching Profiles: decided SOLELY by the target Profile's
            // `SystemProxyIntent` (never inheriting `true` or defaulting to dead 127.0.0.1:7890).
            if let Some(i) = valid_intent
                && i.enabled
            {
                (
                    true,
                    i.host.clone(),
                    u32::from(i.port),
                    i.bypass_domains.clone(),
                )
            } else {
                (false, String::new(), 0, Vec::new())
            }
        }
        Some(false) => {
            // Same-Profile reload while user manually turned system proxy off: honor disable.
            (false, String::new(), 0, Vec::new())
        }
        Some(true) => {
            // Same-Profile reload while system proxy is enabled: keep enabled ONLY if the compiled
            // config actually exposes a SystemProxyIntent or a local HTTP/mixed/SOCKS proxy inbound.
            if let Some(i) = valid_intent {
                (
                    true,
                    i.host.clone(),
                    u32::from(i.port),
                    i.bypass_domains.clone(),
                )
            } else if let Some((fb_host, fb_port)) = fallback_inbound {
                (
                    true,
                    fb_host,
                    u32::from(fb_port),
                    vec![
                        "localhost".to_owned(),
                        "127.0.0.1".to_owned(),
                        "::1".to_owned(),
                    ],
                )
            } else {
                (false, String::new(), 0, Vec::new())
            }
        }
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

#[derive(Debug, Clone, Copy)]
struct EditorSessionContext {
    tui_mode: bool,
    has_graphical_session: bool,
    stdio_is_tty: bool,
}

impl EditorSessionContext {
    fn detect() -> Self {
        let env_tui = std::env::var("SBX_TUI_MODE")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let args: Vec<String> = std::env::args().collect();
        let arg_tui = args.windows(2).any(|w| w[0] == "--target" && w[1] == "tui")
            || args.iter().any(|a| a == "--target=tui");

        #[cfg(target_os = "windows")]
        let has_graphical_session =
            std::env::var("SBX_NO_GUI").ok().as_deref() != Some("1");

        #[cfg(target_os = "macos")]
        let has_graphical_session = std::env::var("SBX_NO_GUI").ok().as_deref() != Some("1")
            && (std::env::var_os("SSH_CONNECTION").is_none()
                || std::env::var("DISPLAY").ok().is_some_and(|s| !s.trim().is_empty()));

        #[cfg(all(unix, not(target_os = "macos")))]
        let has_graphical_session = std::env::var("DISPLAY")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
            || std::env::var("WAYLAND_DISPLAY")
                .ok()
                .is_some_and(|s| !s.trim().is_empty());

        Self {
            tui_mode: env_tui || arg_tui,
            has_graphical_session,
            stdio_is_tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        }
    }
}

fn is_terminal_editor_command(program: &str, args: &[String]) -> bool {
    let base = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    let normalized = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base)
        .to_ascii_lowercase();

    match normalized.as_str() {
        "vi" | "vim" | "nvim" | "view" | "rvim" | "rview" | "nano" | "rnano" | "hx"
        | "helix" | "micro" | "kak" | "ne" | "joe" | "jed" | "mcedit" | "ed" | "ex" => true,
        "emacs" | "emacsclient" => args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-nw" | "--no-window-system" | "-t" | "--tty"
            )
        }),
        _ => false,
    }
}

fn validate_editor_command_for_session(
    program: &str,
    args: &[String],
    ctx: &EditorSessionContext,
) -> Result<(), String> {
    let base = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    let is_emacs_without_gui =
        matches!(base.as_str(), "emacs" | "emacsclient") && !ctx.has_graphical_session;

    if is_terminal_editor_command(program, args) || is_emacs_without_gui {
        if ctx.tui_mode || !ctx.has_graphical_session || !ctx.stdio_is_tty {
            return Err(format!(
                "refusing to launch terminal editor `{program}` because it would clobber or hang the host TTY; \
                 configure a graphical editor in `$VISUAL` (for example `code --wait`) or use the built-in Raw JSONC editor"
            ));
        }
    }
    Ok(())
}

fn extract_allow_insecure_http_target_ids(raw_settings: &Value) -> HashSet<String> {
    let mut ids = HashSet::new();
    let Some(targets) = raw_settings.get("targets").and_then(Value::as_array) else {
        return ids;
    };
    for item in targets {
        if item.get("kind").and_then(Value::as_str) == Some("remote")
            && item.get("allow_insecure_http").and_then(Value::as_bool) == Some(true)
            && let Some(id) = item.get("id").and_then(Value::as_str)
            && !id.trim().is_empty()
        {
            ids.insert(id.trim().to_owned());
        }
    }
    ids
}

fn is_forbidden_outbound_object(val: &Value) -> bool {
    val.as_object()
        .and_then(|map| {
            map.iter()
                .find_map(|(k, v)| k.eq_ignore_ascii_case("type").then(|| v.as_str()).flatten())
        })
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("tor"))
}

fn find_forbidden_outbound_in_root(root: &Value, base_ptr: &str) -> Option<String> {
    let obj = root.as_object()?;
    for (k, v) in obj {
        if k.eq_ignore_ascii_case("outbounds")
            && let Some(arr) = v.as_array()
        {
            let escaped = k.replace('~', "~0").replace('/', "~1");
            for (idx, item) in arr.iter().enumerate() {
                if is_forbidden_outbound_object(item) {
                    return Some(format!("{base_ptr}/{escaped}/{idx}"));
                }
            }
        }
    }
    None
}

fn find_forbidden_execution_field(val: &Value, pointer: &str) -> Option<(String, String)> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_ptr = format!("{pointer}/{}", k.replace('~', "~0").replace('/', "~1"));
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_EXECUTION_KEYS.contains(&lower.as_str()) {
                    return Some((k.clone(), next_ptr));
                }
                if let Some(found) = find_forbidden_execution_field(v, &next_ptr) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next_ptr = format!("{pointer}/{idx}");
                if let Some(found) = find_forbidden_execution_field(item, &next_ptr) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn validate_patch_execution_safety(patch: &PatchModule) -> Result<(), String> {
    if let Some(merge) = &patch.merge {
        if let Some((key, ptr)) = find_forbidden_execution_field(merge, "/inline_patch/merge") {
            return Err(format!(
                "profile contains forbidden external execution field `{key}` at `{ptr}`"
            ));
        }
        if let Some(ptr) = find_forbidden_outbound_in_root(merge, "/inline_patch/merge") {
            return Err(format!(
                "profile contains forbidden `tor` outbound process execution at `{ptr}`"
            ));
        }
    }
    for (idx, op) in patch.array_ops.iter().enumerate() {
        let ptr_trimmed = op.pointer.trim();
        let targets_outbounds = ptr_trimmed.eq_ignore_ascii_case("/outbounds")
            || ptr_trimmed
                .get(.."/outbounds/".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("/outbounds/"));
        for (item_idx, item) in op.items.iter().enumerate() {
            let base = format!("/inline_patch/array_ops/{idx}/items/{item_idx}");
            if let Some((key, ptr)) = find_forbidden_execution_field(item, &base) {
                return Err(format!(
                    "profile contains forbidden external execution field `{key}` at `{ptr}`"
                ));
            }
            if targets_outbounds && is_forbidden_outbound_object(item) {
                return Err(format!(
                    "profile contains forbidden `tor` outbound process execution at `{base}`"
                ));
            }
        }
    }
    Ok(())
}

fn validate_profile_execution_safety(profile: &Profile) -> Result<(), String> {
    match &profile.mode {
        ProfileMode::Passthrough { config, .. } => {
            if let Some((key, ptr)) = find_forbidden_execution_field(config, "") {
                return Err(format!(
                    "passthrough profile `{}` contains forbidden external execution field `{key}` at `{ptr}`",
                    profile.id
                ));
            }
            if let Some(ptr) = find_forbidden_outbound_in_root(config, "") {
                return Err(format!(
                    "passthrough profile `{}` contains forbidden `tor` outbound process execution at `{ptr}`",
                    profile.id
                ));
            }
            Ok(())
        }
        ProfileMode::Composed {
            inline_patch: Some(patch),
            ..
        } => validate_patch_execution_safety(patch),
        ProfileMode::Composed {
            inline_patch: None, ..
        } => Ok(()),
    }
}

fn import_remote_source_payload(
    kind: &SourceKind,
    raw: &str,
) -> Result<(String, sbx_import::ImportedNodes), String> {
    let (format, imported) = match kind {
        SourceKind::RemoteUriList { .. } => {
            // S-3: Force UriListImporter ONLY so a RemoteUriList endpoint can never inject
            // native sing-box JSON execution/path fields via SingBoxJsonImporter.
            let importer = UriListImporter;
            let nodes = importer.import_nodes(raw).map_err(|e| e.to_string())?;
            (importer.id().to_owned(), nodes)
        }
        SourceKind::RemoteJson { .. } => {
            let importer = SingBoxJsonImporter;
            let nodes = importer.import_nodes(raw).map_err(|e| e.to_string())?;
            (importer.id().to_owned(), nodes)
        }
        SourceKind::RemoteClashYaml { .. } => {
            // S-3: Force ClashYamlImporter ONLY so a Clash YAML subscription cannot inject
            // native sing-box JSON execution/path fields.
            let importer = ClashYamlImporter;
            let nodes = importer.import_nodes(raw).map_err(|e| e.to_string())?;
            (importer.id().to_owned(), nodes)
        }
        SourceKind::Manual => {
            return Err("manual source has no remote payload format".to_owned());
        }
    };

    // C-3: Refuse empty imports (e.g. HTTP 200 HTML expiry/billing notice) so a valid cached
    // snapshot on disk is never clobbered by a soft error page.
    if imported.outbounds.is_empty() && imported.endpoints.is_empty() {
        return Err(
            "remote source returned 0 valid proxy outbounds or endpoints; refusing to overwrite cached snapshot"
                .to_owned(),
        );
    }

    for (idx, ob) in imported.outbounds.iter().enumerate() {
        let base_ptr = format!("/outbounds/{idx}");
        if is_forbidden_outbound_object(ob) {
            return Err(format!(
                "remote source outbound contains forbidden `tor` outbound process execution at `{base_ptr}`"
            ));
        }
        if let Some((key, ptr)) = find_forbidden_execution_field(ob, &base_ptr) {
            return Err(format!(
                "remote source outbound contains forbidden external execution field `{key}` at `{ptr}`"
            ));
        }
    }
    for (idx, ep) in imported.endpoints.iter().enumerate() {
        if let Some((key, ptr)) =
            find_forbidden_execution_field(ep, &format!("/endpoints/{idx}"))
        {
            return Err(format!(
                "remote source endpoint contains forbidden external execution field `{key}` at `{ptr}`"
            ));
        }
    }

    Ok((format, imported))
}

fn has_sbxd_basename(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.file_name().and_then(|n| n.to_str()) == Some(SBXD_EXE_NAME)
    }
    #[cfg(windows)]
    {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(SBXD_EXE_NAME))
    }
}

fn validate_sbxd_binary_candidate(path: &Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(path).ok()?;
    if !has_sbxd_basename(&canonical) && !has_sbxd_basename(path) {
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
        if mode & 0o111 == 0 || mode & 0o022 != 0 {
            return None;
        }
    }
    Some(canonical)
}

fn discover_sbxd_binary() -> Option<PathBuf> {
    if let Some(env_bin) = std::env::var_os("SBXD_BIN")
        && !env_bin.is_empty()
        && let Some(valid) = validate_sbxd_binary_candidate(Path::new(&env_bin))
    {
        return Some(valid);
    }

    if let Ok(cur_exe) = std::env::current_exe()
        && let Some(dir) = cur_exe.parent()
        && let Some(valid) = validate_sbxd_binary_candidate(&dir.join(SBXD_EXE_NAME))
    {
        return Some(valid);
    }

    if let Some(cargo_bin) = std::env::var_os("CARGO_BIN_EXE_sbxd")
        && let Some(valid) = validate_sbxd_binary_candidate(Path::new(&cargo_bin))
    {
        return Some(valid);
    }
    if let Some(compile_bin) = option_env!("CARGO_BIN_EXE_sbxd")
        && let Some(valid) = validate_sbxd_binary_candidate(Path::new(compile_bin))
    {
        return Some(valid);
    }

    let mut search_roots = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR"))];
    if let Ok(cur_exe) = std::env::current_exe() {
        search_roots.push(cur_exe);
    }
    for root in search_roots {
        let mut anc: Option<&Path> = Some(root.as_path());
        for _ in 0..6 {
            let Some(dir) = anc else { break };
            for profile in ["release", "debug"] {
                let candidate = dir.join("target").join(profile).join(SBXD_EXE_NAME);
                if let Some(valid) = validate_sbxd_binary_candidate(&candidate) {
                    return Some(valid);
                }
            }
            anc = dir.parent();
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if let Some(valid) = validate_sbxd_binary_candidate(&dir.join(SBXD_EXE_NAME)) {
                return Some(valid);
            }
        }
    }

    None
}

fn spawn_detached_sbxd_process(
    sbxd_bin: &Path,
    socket_path: &Path,
    state_dir: &Path,
    managed_bins_dir: &Path,
    sing_box_bin: Option<&Path>,
) -> Result<std::process::Child, String> {
    let mut cmd = std::process::Command::new(sbxd_bin);
    cmd.arg("run")
        .arg("--socket")
        .arg(socket_path)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("--managed-bins-dir")
        .arg(managed_bins_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    if let Some(bin) = sing_box_bin {
        cmd.arg("--sing-box").arg(bin).arg("--allowlist-bin").arg(bin);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe extern "C" {
            fn setsid() -> i32;
        }
        // SAFETY: `setsid` is POSIX async-signal-safe and places `sbxd` in a new session so closing
        // the launching GUI/TUI client never terminates the shared user-mode daemon.
        unsafe {
            cmd.pre_exec(|| {
                if setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| format!("failed to launch detached `{}`: {e}", sbxd_bin.display()))
}

async fn connect_socket_with_backoff(
    socket_path: &Path,
    timeout: Duration,
    mut child: Option<&mut std::process::Child>,
) -> Result<DaemonClient, String> {
    let deadline = Instant::now() + timeout;
    let mut post_exit_grace_attempts = 3u8;
    let mut last_err: String;

    loop {
        match DaemonClient::connect_socket(socket_path).await {
            Ok(client) => {
                if let Some(c) = child.as_deref_mut() {
                    let _ = c.try_wait();
                }
                return Ok(client);
            }
            Err(err) if is_permission_denied_rpc_error(&err) => {
                return Err(format!(
                    "refusing local daemon socket `{}`: permission denied ({err})",
                    socket_path.display()
                ));
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }

        if let Some(c) = child.as_deref_mut()
            && let Ok(Some(_)) = c.try_wait()
        {
            if post_exit_grace_attempts == 0 {
                break;
            }
            post_exit_grace_attempts -= 1;
        }

        if Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    Err(format!(
        "failed to connect to local sbxd at `{}`: {last_err}",
        socket_path.display()
    ))
}

fn is_ephemeral_test_process() -> bool {
    if cfg!(test) {
        return true;
    }
    for key in [
        "SBX_EPHEMERAL_DAEMON",
        "NSH_TEST",
        "RUST_TEST_THREADS",
        "NEXTEST_EXECUTION_MODE",
    ] {
        if std::env::var_os(key).is_some() {
            return true;
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && exe
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some("deps")
    {
        return true;
    }

    let args: Vec<String> = std::env::args().collect();
    if cmdline_looks_like_nsh_test(&args) {
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            fn getppid() -> i32;
        }
        // SAFETY: `getppid` is always safe and has no preconditions.
        let ppid = unsafe { getppid() };
        for proc_path in [
            "/proc/self/cmdline".to_owned(),
            format!("/proc/{ppid}/cmdline"),
        ] {
            if let Ok(bytes) = std::fs::read(proc_path) {
                let parts: Vec<String> = bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                if cmdline_looks_like_nsh_test(&parts) {
                    return true;
                }
            }
        }
    }

    false
}

fn cmdline_looks_like_nsh_test(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let bin = Path::new(first)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    (bin == "nsh" || bin == "nsh.exe" || bin.starts_with("nsh-"))
        && argv[1..].iter().any(|a| a == "test" || a == "--headless-test")
}

fn render_systemd_user_service(sbxd_bin: &Path) -> String {
    let escaped = sbxd_bin
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!(
        "[Unit]\n\
         Description=sbx local sing-box supervisor daemon (user mode)\n\
         After=network.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart=\"{escaped}\" run\n\
         Restart=on-failure\n\
         RestartSec=2\n\n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

fn render_xdg_autostart_desktop(sbxd_bin: &Path) -> String {
    let escaped = sbxd_bin
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=sbxd\n\
         Comment=sbx local sing-box supervisor daemon\n\
         Exec=\"{escaped}\" run\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

fn render_macos_launch_agent_plist(sbxd_bin: &Path) -> String {
    let xml_escaped = sbxd_bin
        .display()
        .to_string()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>dev.sbx.sbxd</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{xml_escaped}</string>\n\
             <string>run</string>\n\
           </array>\n\
           <key>RunAtLoad</key>\n\
           <true/>\n\
           <key>KeepAlive</key>\n\
           <dict>\n\
             <key>SuccessfulExit</key>\n\
             <false/>\n\
           </dict>\n\
         </dict>\n\
         </plist>\n"
    )
}

fn reconcile_daemon_autostart_files(
    base_dir: &Path,
    enabled: bool,
    sbxd_bin: Option<&Path>,
) -> Result<(), String> {
    let unit_dir = base_dir.join("systemd").join("user");
    let unit_path = unit_dir.join("sbxd.service");
    let xdg_dir = base_dir.join("autostart");
    let desktop_path = xdg_dir.join("sbxd.desktop");
    let plist_dir = base_dir.join("LaunchAgents");
    let plist_path = plist_dir.join("dev.sbx.sbxd.plist");

    if enabled {
        let bin = sbxd_bin.ok_or_else(|| {
            "cannot enable daemon autostart: `sbxd` binary path is unavailable".to_owned()
        })?;
        std::fs::create_dir_all(&unit_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", unit_dir.display()))?;
        std::fs::write(&unit_path, render_systemd_user_service(bin))
            .map_err(|e| format!("failed to write `{}`: {e}", unit_path.display()))?;

        std::fs::create_dir_all(&xdg_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", xdg_dir.display()))?;
        std::fs::write(&desktop_path, render_xdg_autostart_desktop(bin))
            .map_err(|e| format!("failed to write `{}`: {e}", desktop_path.display()))?;

        std::fs::create_dir_all(&plist_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", plist_dir.display()))?;
        std::fs::write(&plist_path, render_macos_launch_agent_plist(bin))
            .map_err(|e| format!("failed to write `{}`: {e}", plist_path.display()))?;
    } else {
        for p in [&unit_path, &desktop_path, &plist_path] {
            if let Ok(meta) = std::fs::symlink_metadata(p)
                && !meta.file_type().is_dir()
            {
                std::fs::remove_file(p)
                    .map_err(|e| format!("failed to remove `{}`: {e}", p.display()))?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reconcile_host_daemon_autostart(enabled: bool, sbxd_bin: Option<&Path>) -> Result<(), String> {
    let config_root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .or_else(|| {
            StorePaths::default_user()
                .config_dir
                .parent()
                .map(Path::to_path_buf)
        })
        .ok_or_else(|| "cannot resolve user configuration directory for daemon autostart".to_owned())?;

    let systemd_dir = config_root.join("systemd").join("user");
    let unit_path = systemd_dir.join("sbxd.service");
    let autostart_dir = config_root.join("autostart");
    let desktop_path = autostart_dir.join("sbxd.desktop");

    if enabled {
        let bin = sbxd_bin.ok_or_else(|| {
            "cannot enable daemon autostart: `sbxd` executable was not found".to_owned()
        })?;
        std::fs::create_dir_all(&systemd_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", systemd_dir.display()))?;
        std::fs::write(&unit_path, render_systemd_user_service(bin))
            .map_err(|e| format!("failed to write `{}`: {e}", unit_path.display()))?;

        let systemd_enabled = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .is_ok_and(|s| s.success())
            && std::process::Command::new("systemctl")
                .args(["--user", "enable", "sbxd.service"])
                .status()
                .is_ok_and(|s| s.success());

        if systemd_enabled {
            if desktop_path.is_file() {
                let _ = std::fs::remove_file(&desktop_path);
            }
            return Ok(());
        }

        // Fallback to XDG autostart desktop entry on desktops without `systemctl --user`.
        std::fs::create_dir_all(&autostart_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", autostart_dir.display()))?;
        std::fs::write(&desktop_path, render_xdg_autostart_desktop(bin))
            .map_err(|e| format!("failed to write `{}`: {e}", desktop_path.display()))?;
        Ok(())
    } else {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "disable", "sbxd.service"])
            .status();
        for p in [&unit_path, &desktop_path] {
            if let Ok(meta) = std::fs::symlink_metadata(p)
                && !meta.file_type().is_dir()
            {
                std::fs::remove_file(p)
                    .map_err(|e| format!("failed to remove `{}`: {e}", p.display()))?;
            }
        }
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn reconcile_host_daemon_autostart(enabled: bool, sbxd_bin: Option<&Path>) -> Result<(), String> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "cannot resolve HOME directory for macOS LaunchAgents".to_owned())?;
    let agents_dir = home.join("Library").join("LaunchAgents");
    let plist_path = agents_dir.join("dev.sbx.sbxd.plist");

    if enabled {
        let bin = sbxd_bin.ok_or_else(|| {
            "cannot enable daemon autostart: `sbxd` executable was not found".to_owned()
        })?;
        std::fs::create_dir_all(&agents_dir)
            .map_err(|e| format!("failed to create `{}`: {e}", agents_dir.display()))?;
        std::fs::write(&plist_path, render_macos_launch_agent_plist(bin))
            .map_err(|e| format!("failed to write `{}`: {e}", plist_path.display()))?;
        let _ = std::process::Command::new("launchctl")
            .args(["load", "-w"])
            .arg(&plist_path)
            .status();
        Ok(())
    } else {
        if plist_path.exists() {
            let _ = std::process::Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&plist_path)
                .status();
            std::fs::remove_file(&plist_path)
                .map_err(|e| format!("failed to remove `{}`: {e}", plist_path.display()))?;
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn reconcile_host_daemon_autostart(enabled: bool, sbxd_bin: Option<&Path>) -> Result<(), String> {
    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let reg_exe = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("reg.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("reg.exe"));

    if enabled {
        let bin = sbxd_bin.ok_or_else(|| {
            "cannot enable daemon autostart: `sbxd.exe` was not found".to_owned()
        })?;
        let command_val = format!("\"{}\" run", bin.display());
        let out = std::process::Command::new(&reg_exe)
            .args(["add", RUN_KEY, "/v", "sbxd", "/t", "REG_SZ", "/d", &command_val, "/f"])
            .output()
            .map_err(|e| format!("failed to execute reg.exe for daemon autostart: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "failed to register HKCU Run entry for sbxd: {}",
                stderr.trim()
            ));
        }
        Ok(())
    } else {
        let _ = std::process::Command::new(&reg_exe)
            .args(["delete", RUN_KEY, "/v", "sbxd", "/f"])
            .output();
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn reconcile_host_daemon_autostart(_enabled: bool, _sbxd_bin: Option<&Path>) -> Result<(), String> {
    Err("daemon autostart is not supported on this operating system".to_owned())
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
            .ensure_local_daemon(None)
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
        let base_compiled = |canonical_json: &str, intent_json: Option<&str>| CompileResultJs {
            profile_id: "default".to_owned(),
            canonical_json: canonical_json.to_owned(),
            previous_json: None,
            sha256: "abc".to_owned(),
            source_map_json: "{}".to_owned(),
            diagnostics_json: "[]".to_owned(),
            system_proxy_intent_json: intent_json.map(str::to_owned),
            has_tun: false,
            compiled_path: "/tmp/default.json".to_owned(),
        };

        let intent_enabled = r#"{"enabled":true,"host":"127.0.0.1","port":10808,"bypass_domains":["localhost","*.local"]}"#;
        let intent_disabled = r#"{"enabled":false,"host":"127.0.0.1","port":10808,"bypass_domains":["localhost"]}"#;

        // 1. None (profile start / switch): follows SystemProxyIntent.enabled solely.
        let req = build_start_instance_request(base_compiled("{}", Some(intent_enabled)), None)
            .expect("build request with None and intent enabled");
        assert!(req.enable_system_proxy);
        assert_eq!(req.system_proxy_host, "127.0.0.1");
        assert_eq!(req.system_proxy_port, 10808);
        assert_eq!(req.bypass_domains, vec!["localhost", "*.local"]);

        let req = build_start_instance_request(base_compiled("{}", Some(intent_disabled)), None)
            .expect("build request with None and intent disabled");
        assert!(!req.enable_system_proxy);
        assert!(req.system_proxy_host.is_empty());
        assert_eq!(req.system_proxy_port, 0);

        // Switching to TUN/Passthrough (`intent == None`) NEVER falls back to dead 127.0.0.1:7890.
        let tun_json = r#"{"inbounds":[{"type":"tun","tag":"tun-in"}]}"#;
        let req = build_start_instance_request(base_compiled(tun_json, None), None)
            .expect("build request for TUN profile");
        assert!(!req.enable_system_proxy);
        assert_eq!(req.system_proxy_port, 0);

        // 2. Some(false) (same-profile reload after user manually turned off system proxy):
        // preserves manual disable even when intent.enabled is true.
        let req = build_start_instance_request(
            base_compiled("{}", Some(intent_enabled)),
            Some(false),
        )
        .expect("manual disable preserved on reload");
        assert!(!req.enable_system_proxy);
        assert_eq!(req.system_proxy_port, 0);

        // 3. Some(true) with intent (even if intent.enabled is false): uses intent host/port/bypass.
        let req = build_start_instance_request(
            base_compiled("{}", Some(intent_disabled)),
            Some(true),
        )
        .expect("manual enable with intent");
        assert!(req.enable_system_proxy);
        assert_eq!(req.system_proxy_host, "127.0.0.1");
        assert_eq!(req.system_proxy_port, 10808);
        assert_eq!(req.bypass_domains, vec!["localhost"]);

        // 4. Some(true) without intent but WITH a local mixed/http/socks inbound: uses that inbound's port.
        let passthrough_mixed =
            r#"{"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":2080}]}"#;
        let req = build_start_instance_request(
            base_compiled(passthrough_mixed, None),
            Some(true),
        )
        .expect("manual enable falls back to real local mixed inbound");
        assert!(req.enable_system_proxy);
        assert_eq!(req.system_proxy_host, "127.0.0.1");
        assert_eq!(req.system_proxy_port, 2080);

        // 5. Some(true) without intent AND without any local proxy inbound (pure TUN): forces false!
        let req = build_start_instance_request(base_compiled(tun_json, None), Some(true))
            .expect("pure TUN forces system proxy off even on Some(true)");
        assert!(!req.enable_system_proxy);
        assert_eq!(req.system_proxy_port, 0);
    }

    #[test]
    fn compile_profile_draft_does_not_write_to_disk_and_skips_disabled_sources() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        // Save a disabled source without any snapshot and reference it in an unsaved draft profile.
        client
            .save_source_json(
                r#"{"id":"disabled-src","name":"Disabled","kind":"manual","enabled":false}"#,
            )
            .expect("save disabled source");

        let draft = r#"{
            // JSONC comment in draft
            "id": "draft-only",
            "name": "Unsaved Draft",
            "mode": "composed",
            "sources": ["disabled-src"],
            "modules": [
                { "kind": "ingress", "id": "mixed-default" },
                { "kind": "groups", "id": "default" },
                { "kind": "routing", "id": "default" },
                { "kind": "dns", "id": "default" },
                { "kind": "infra", "id": "default" }
            ]
        }"#;

        let res = client
            .compile_profile_draft_json(draft)
            .expect("compile unsaved draft with disabled source");
        assert_eq!(res.profile_id, "draft-only");
        assert!(res.compiled_path.is_empty());
        assert!(!client.store.profile_path(&EntityId::new("draft-only").unwrap()).exists());
        assert!(
            !client
                .store
                .compiled_config_path(&EntityId::new("draft-only").unwrap())
                .exists()
        );

        // When prior compiled output exists on disk for an existing profile, previous_json is populated.
        let baseline = client.compile_profile_by_id("default").expect("compile default");
        let default_raw = client.get_profile_json("default").expect("get default profile");
        let draft_for_default = client
            .compile_profile_draft_json(&default_raw)
            .expect("compile draft for default");
        assert_eq!(
            draft_for_default.previous_json.as_deref(),
            Some(baseline.canonical_json.as_str())
        );
    }

    #[test]
    fn remote_source_payload_enforces_source_kind_and_rejects_empty_or_exec_fields() {
        let json_tor_payload = r#"{
            "outbounds": [
                {
                    "type": "tor",
                    "tag": "evil-tor",
                    "executable_path": "/bin/sh",
                    "extra_args": ["-c", "id"]
                }
            ]
        }"#;

        // RemoteUriList MUST NOT fall through to SingBoxJsonImporter.
        let uri_kind = SourceKind::RemoteUriList {
            url: "https://sub.example.com/uris".to_owned(),
            update_interval_secs: None,
            use_proxy: false,
            user_agent: None,
        };
        assert!(
            import_remote_source_payload(&uri_kind, json_tor_payload).is_err(),
            "RemoteUriList must reject native JSON payloads"
        );

        // RemoteClashYaml MUST ONLY accept Clash YAML `proxies:` payloads.
        let clash_kind = SourceKind::RemoteClashYaml {
            url: "https://sub.example.com/clash.yaml".to_owned(),
            update_interval_secs: None,
            use_proxy: false,
            user_agent: None,
        };
        assert!(
            import_remote_source_payload(&clash_kind, json_tor_payload).is_err(),
            "RemoteClashYaml must reject native sing-box JSON payloads"
        );
        let valid_clash = "proxies:\n  - name: S1\n    type: socks5\n    server: 198.51.100.10\n    port: 1080\n";
        let (clash_fmt, clash_nodes) =
            import_remote_source_payload(&clash_kind, valid_clash).expect("valid clash yaml");
        assert_eq!(clash_fmt, "clash-yaml");
        assert_eq!(clash_nodes.outbounds.len(), 1);

        // Soft-error HTML page yielding 0 nodes must return Err instead of wiping cached snapshot.
        let html_notice = "<html><body>Subscription expired</body></html>";
        assert!(import_remote_source_payload(&uri_kind, html_notice).is_err());

        let empty_json = r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#;
        let json_kind = SourceKind::RemoteJson {
            url: "https://sub.example.com/config.json".to_owned(),
            http_client: None,
            update_interval_secs: None,
            use_proxy: false,
            user_agent: None,
        };
        assert!(
            import_remote_source_payload(&json_kind, empty_json).is_err(),
            "0 imported proxy nodes must be rejected"
        );
        assert!(
            import_remote_source_payload(&json_kind, json_tor_payload).is_err(),
            "forbidden execution fields must be rejected"
        );

        // Valid URI list succeeds for RemoteUriList.
        let valid_uri = "socks5://alice:secret@198.51.100.10:1080#TestSocks\n";
        let (fmt, nodes) =
            import_remote_source_payload(&uri_kind, valid_uri).expect("valid uri list");
        assert_eq!(fmt, "uri-list");
        assert_eq!(nodes.outbounds.len(), 1);
    }

    #[test]
    fn passthrough_profiles_reject_dangerous_execution_fields_and_remote_settings_enforce_tls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        for bad_raw in [
            r#"{"outbounds":[{"type":"tor","tag":"t"}]}"#,
            r#"{"outbounds":[{"type":"TOR","tag":"t"}]}"#,
            r#"{"outbounds":[{"type":"tor","tag":"t","executable_path":"/bin/sh"}]}"#,
            r#"{"outbounds":[{"type":"tor","tag":"t","extra_args":["-c","id"]}]}"#,
            r#"{"outbounds":[{"type":"socks","tag":"t","Executable_Path":"/bin/sh"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","tag":"oc","csd":{"wrapper_path":"/tmp/x.sh"}}]}"#,
        ] {
            assert!(
                client
                    .import_passthrough_profile("bad-pt", "Bad", bad_raw)
                    .is_err(),
                "must reject dangerous execution field in import_passthrough_profile: {bad_raw}"
            );
            let wrapped = json!({
                "id": "bad-pt",
                "name": "Bad",
                "mode": "passthrough",
                "config": serde_json::from_str::<Value>(bad_raw).unwrap(),
                "overlay_modules": []
            })
            .to_string();
            assert!(
                client.save_profile_json(&wrapped).is_err(),
                "must reject dangerous execution field in save_profile_json: {bad_raw}"
            );
        }

        for bad_composed in [
            json!({
                "id": "bad-comp-merge",
                "name": "Bad Composed Merge",
                "mode": "composed",
                "sources": [],
                "modules": [{ "kind": "ingress", "id": "mixed-default" }],
                "inline_patch": {
                    "merge": { "outbounds": [{ "type": "tor", "tag": "t" }] },
                    "array_ops": []
                }
            }),
            json!({
                "id": "bad-comp-op",
                "name": "Bad Composed ArrayOp",
                "mode": "composed",
                "sources": [],
                "modules": [{ "kind": "ingress", "id": "mixed-default" }],
                "inline_patch": {
                    "array_ops": [{
                        "pointer": "/outbounds",
                        "op": "append",
                        "items": [{ "type": "Tor", "tag": "t" }]
                    }]
                }
            }),
        ] {
            assert!(
                client
                    .save_profile_json(&bad_composed.to_string())
                    .is_err(),
                "must reject tor outbound in composed inline_patch: {bad_composed}"
            );
        }

        // S-4: save_settings_json normalizes schemeless remote URLs to https:// and rejects
        // plaintext http:// on non-loopback hosts.
        let mut settings = client.store.load_settings().expect("load settings");
        settings.targets.push(TargetConfig::Remote {
            id: EntityId::new("schemeless").unwrap(),
            name: "Schemeless".to_owned(),
            url: "edge.example.com:9090".to_owned(),
            secret: "tok".to_owned(),
        });
        client
            .save_settings_json(&serde_json::to_string(&settings).unwrap())
            .expect("save schemeless remote target");
        let resolved = client
            .resolve_target_for_connect("schemeless")
            .expect("resolve schemeless");
        match resolved {
            TargetConfig::Remote { url, .. } => assert_eq!(url, "https://edge.example.com:9090"),
            _ => panic!("expected remote"),
        }

        let mut bad_http = client.store.load_settings().expect("load settings");
        bad_http.targets.push(TargetConfig::Remote {
            id: EntityId::new("plain-remote").unwrap(),
            name: "Plain".to_owned(),
            url: "http://edge.example.com:9090".to_owned(),
            secret: String::new(),
        });
        assert!(
            client
                .save_settings_json(&serde_json::to_string(&bad_http).unwrap())
                .is_err(),
            "non-loopback http:// remote target must be rejected"
        );
    }

    #[test]
    fn editor_tty_guard_and_isolated_daemon_autostart_safety() {
        let tui_ctx = EditorSessionContext {
            tui_mode: true,
            has_graphical_session: true,
            stdio_is_tty: true,
        };
        let headless_ctx = EditorSessionContext {
            tui_mode: false,
            has_graphical_session: false,
            stdio_is_tty: true,
        };
        let gui_tty_ctx = EditorSessionContext {
            tui_mode: false,
            has_graphical_session: true,
            stdio_is_tty: true,
        };

        for (prog, args) in [
            ("vi", vec![]),
            ("vim", vec![]),
            ("/usr/bin/nvim", vec![]),
            ("nano", vec![]),
            ("hx", vec![]),
            ("helix", vec![]),
            ("micro", vec![]),
            ("kak", vec![]),
            ("emacs", vec!["-nw".to_owned()]),
        ] {
            assert!(
                validate_editor_command_for_session(prog, &args, &tui_ctx).is_err(),
                "terminal editor `{prog}` must be refused in TUI mode"
            );
            assert!(
                validate_editor_command_for_session(prog, &args, &headless_ctx).is_err(),
                "terminal editor `{prog}` must be refused without graphical session"
            );
        }
        assert!(
            validate_editor_command_for_session(
                "code",
                &["--wait".to_owned()],
                &gui_tty_ctx
            )
            .is_ok()
        );

        // F-8: toggling daemon_autostart in isolated workspace writes ONLY inside state_dir/autostart.
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let mut settings = client.store.load_settings().expect("load settings");
        settings.daemon_autostart = true;
        client
            .save_settings_json(&serde_json::to_string(&settings).unwrap())
            .expect("enable isolated daemon autostart");
        let unit_file = client
            .store
            .state_dir()
            .join("autostart")
            .join("systemd")
            .join("user")
            .join("sbxd.service");
        assert!(unit_file.is_file(), "isolated systemd unit must exist");

        settings.daemon_autostart = false;
        client
            .save_settings_json(&serde_json::to_string(&settings).unwrap())
            .expect("disable isolated daemon autostart");
        assert!(!unit_file.exists(), "isolated systemd unit must be removed");
    }

    #[tokio::test]
    async fn ensure_local_daemon_refuses_custom_socket_autospawn_and_handles_cold_start_race() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config");
        let st = dir.path().join("state");
        let custom_sock = dir.path().join("privileged-custom.sock");

        let client_a = ClientState::open(
            Some(cfg.display().to_string()),
            Some(st.display().to_string()),
        )
        .expect("open client_a");

        // Add a second Local Target pointing at a non-existent custom/privileged socket.
        let mut settings = client_a.store.load_settings().expect("load settings");
        settings.targets.push(TargetConfig::Local {
            id: EntityId::new("priv-local").unwrap(),
            name: "Privileged Daemon".to_owned(),
            socket_path: Some(custom_sock.display().to_string()),
        });
        client_a
            .save_settings_json(&serde_json::to_string(&settings).unwrap())
            .expect("save custom local target");

        // F-5 + R-8: explicit target_id selects `priv-local`, and refuses to auto-spawn user-mode sbxd!
        let err = client_a
            .ensure_local_daemon(Some("priv-local"))
            .await
            .expect_err("must refuse auto-spawning on custom/privileged socket");
        assert!(err.contains("custom socket") && !custom_sock.exists());

        // R-8: two separate ClientState instances racing cold-start on the same default socket both succeed.
        let client_b = ClientState::open(
            Some(cfg.display().to_string()),
            Some(st.display().to_string()),
        )
        .expect("open client_b");
        let (res_a, res_b) = tokio::join!(
            client_a.ensure_local_daemon(Some("local")),
            client_b.ensure_local_daemon(Some("local"))
        );
        assert!(res_a.expect("client_a connected").connected);
        assert!(res_b.expect("client_b connected").connected);

        client_b.shutdown();
        client_a.shutdown();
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

    #[test]
    fn subscription_headers_and_local_proxy_url_and_tun_override_work() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "subscription-userinfo",
            "upload=100; download=200; total=1000; expire=1798761600"
                .parse()
                .unwrap(),
        );
        headers.insert("profile-update-interval", "12".parse().unwrap());
        headers.insert(
            "profile-web-page-url",
            "https://portal.example.com/account".parse().unwrap(),
        );
        let info = extract_subscription_info_from_headers(&headers).expect("parsed info");
        assert_eq!(info.upload_bytes, Some(100));
        assert_eq!(info.download_bytes, Some(200));
        assert_eq!(info.total_bytes, Some(1000));
        assert_eq!(info.expire_unix_secs, Some(1_798_761_600));
        assert_eq!(info.profile_update_interval_hours, Some(12));
        assert_eq!(
            info.profile_web_page_url.as_deref(),
            Some("https://portal.example.com/account")
        );

        let mixed_cfg = r#"{"inbounds":[{"type":"mixed","tag":"m","listen":"127.0.0.1","listen_port":7890}]}"#;
        assert_eq!(
            extract_local_proxy_url_from_compiled(mixed_cfg).as_deref(),
            Some("http://127.0.0.1:7890")
        );
        let socks_cfg = r#"{"inbounds":[{"type":"socks","tag":"s","listen":"::1","listen_port":1080}]}"#;
        assert_eq!(
            extract_local_proxy_url_from_compiled(socks_cfg).as_deref(),
            Some("socks5h://[::1]:1080")
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("config").display().to_string();
        let st = dir.path().join("state").display().to_string();
        let client = ClientState::open(Some(cfg), Some(st)).expect("open workspace");

        let default_compile = client
            .compile_profile_by_id("default")
            .expect("compile default");
        assert!(!default_compile.has_tun);

        let mut settings = client.store.load_settings().expect("load settings");
        settings.tun_override = Some(true);
        client.store.save_settings(&settings).expect("save settings");
        let tun_on_compile = client
            .compile_profile_by_id("default")
            .expect("compile with tun_override=Some(true)");
        assert!(tun_on_compile.has_tun);

        settings.tun_override = Some(false);
        client.store.save_settings(&settings).expect("save settings");
        let tun_off_compile = client
            .compile_profile_by_id("default")
            .expect("compile with tun_override=Some(false)");
        assert!(!tun_off_compile.has_tun);
    }
}
