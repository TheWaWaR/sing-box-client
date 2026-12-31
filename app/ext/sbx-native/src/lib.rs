//! Native NSH (`nshm`) bridge exposing `sbx` domain logic, workspace storage,
//! configuration compilation, schema checking, and daemon/instance gRPC controls to TSX.

mod bridge;
mod dto;
mod streams;

use std::sync::Arc;

use futures_util::StreamExt;
use nsh_core::prelude::*;
use sbx_proto::sbxd::SetSystemProxyRequest;
use sbx_proto::singbox::NetworkQualityTestRequest;
use tokio::sync::mpsc;

use crate::bridge::{ClientState, SharedState, parse_vpn_auth_submission};
pub use crate::dto::{
    ActionResultJs, CheckResultJs, CompileResultJs, ImportResultJs, TargetStatusJs,
    WorkspacePathsJs,
};
use crate::dto::{
    binary_info_to_value, binary_install_progress_to_value, binary_list_to_value,
    clash_mode_status_to_value, daemon_info_to_value, instance_state_to_value,
    network_quality_progress_to_value, service_install_status_to_value, stun_progress_to_value,
    system_proxy_state_to_value, version_to_value,
};

/// Aborts an in-flight background progress task if the outer async call is dropped early.
struct TaskAbortGuard(tokio::task::AbortHandle);

impl Drop for TaskAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Registers the `sbx-native` module exports for TSX (`import { SbxClient } from "sbx-native"`).
#[native_module("sbx-native")]
fn native(registry: &mut Registry) {
    registry.class::<SbxClient>();
}

/// Primary stateful client bridging TSX UI screens to `sbx` workspace storage,
/// deterministic compilation, local `sbxd` daemon supervision, and live `sing-box` gRPC APIs.
#[class]
pub struct SbxClient {
    state: SharedState,
}

impl Drop for SbxClient {
    fn drop(&mut self) {
        self.state.shutdown();
    }
}

#[class]
impl SbxClient {
    /// Opens an `sbx` workspace at the given optional config and state directories
    /// (falling back to platform user defaults) and seeds a starter workspace if empty.
    pub fn new(config_dir: Option<String>, state_dir: Option<String>) -> Result<Self, String> {
        let state = ClientState::open(config_dir, state_dir)?;
        Ok(Self {
            state: Arc::new(state),
        })
    }

    // -----------------------------------------------------------------------
    // Workspace & Settings
    // -----------------------------------------------------------------------

    /// Returns the resolved filesystem paths for configuration, state, compiled outputs, and IPC.
    pub fn get_workspace_paths(&self) -> WorkspacePathsJs {
        self.state.workspace_paths()
    }

    /// Loads workspace `AppSettings` as a JSON string.
    pub fn load_settings(&self) -> Result<String, String> {
        self.state.load_settings_json()
    }

    /// Validates and atomically persists workspace `AppSettings` from a JSON/JSONC string.
    pub fn save_settings(&self, settings_json: String) -> Result<(), String> {
        self.state.save_settings_json(&settings_json)
    }

    // -----------------------------------------------------------------------
    // Sources
    // -----------------------------------------------------------------------

    /// Lists all configured Sources paired with their cached snapshot summary as a JSON array
    /// of `{ source, snapshotSummary }` objects.
    pub fn list_sources(&self) -> Result<String, String> {
        self.state.list_sources_json()
    }

    /// Validates and saves a Source from JSON, returning the persisted Source JSON.
    pub fn save_source(&self, source_json: String) -> Result<String, String> {
        self.state.save_source_json(&source_json)
    }

    /// Deletes a Source and its cached snapshot by identifier.
    pub fn delete_source(&self, source_id: String) -> Result<(), String> {
        self.state.delete_source(&source_id)
    }

    /// Loads the cached `SourceSnapshot` for a Source as a JSON string, or `null` if none exists.
    pub fn get_snapshot(&self, source_id: String) -> Result<Option<String>, String> {
        self.state.get_snapshot_json(&source_id)
    }

    /// Imports raw nodes (native sing-box JSON, URI list, or base64 URI list) into a Source snapshot.
    pub fn import_nodes_to_source(
        &self,
        source_id: String,
        raw: String,
    ) -> Result<ImportResultJs, String> {
        self.state.import_nodes_to_source(&source_id, &raw)
    }

    /// Fetches a remote HTTP/HTTPS Source (30s timeout, 16 MiB cap), parses nodes via built-in
    /// importers, and persists the refreshed snapshot.
    pub async fn fetch_remote_source(
        this: Instance<SbxClient>,
        source_id: String,
    ) -> Result<ImportResultJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.fetch_remote_source(&source_id).await })
            .await
            .map_err(|e| format!("fetch task failed: {e}"))?
    }

    /// Imports a full native sing-box JSON/JSONC document as a `Passthrough` Profile and persists it.
    pub fn import_passthrough_profile(
        &self,
        id: String,
        name: String,
        raw_json: String,
    ) -> Result<String, String> {
        self.state.import_passthrough_profile(&id, &name, &raw_json)
    }

    // -----------------------------------------------------------------------
    // Modules
    // -----------------------------------------------------------------------

    /// Lists Modules as a JSON array, optionally filtered to a single `ModuleKind`
    /// (`"ingress"`, `"groups"`, `"routing"`, `"dns"`, `"infra"`, or `"patch"`).
    pub fn list_modules(&self, kind: Option<String>) -> Result<String, String> {
        self.state.list_modules_json(kind.as_deref())
    }

    /// Loads a single Module by kind and identifier as a JSON string.
    pub fn get_module(&self, kind: String, id: String) -> Result<String, String> {
        self.state.get_module_json(&kind, &id)
    }

    /// Validates and persists a Module from JSON, returning the saved Module JSON.
    pub fn save_module(&self, module_json: String) -> Result<String, String> {
        self.state.save_module_json(&module_json)
    }

    /// Deletes a Module by kind and identifier.
    pub fn delete_module(&self, kind: String, id: String) -> Result<(), String> {
        self.state.delete_module(&kind, &id)
    }

    /// Reads the raw JSON/JSONC text of a Module verbatim, preserving user comments and formatting.
    pub fn read_module_raw(&self, kind: String, id: String) -> Result<String, String> {
        self.state.read_module_raw(&kind, &id)
    }

    /// Validates and atomically persists raw JSON/JSONC text for a Module, returning the parsed Module JSON.
    pub fn write_module_raw(
        &self,
        kind: String,
        id: String,
        raw_jsonc: String,
    ) -> Result<String, String> {
        self.state.write_module_raw(&kind, &id, &raw_jsonc)
    }

    /// Opens a Module's raw JSONC in `$VISUAL` or `$EDITOR` via a temporary file, then validates
    /// and saves the edited content on exit, returning the updated Module JSON.
    pub async fn open_module_in_editor(
        this: Instance<SbxClient>,
        kind: String,
        id: String,
    ) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.open_module_in_editor(&kind, &id).await })
            .await
            .map_err(|e| format!("editor task failed: {e}"))?
    }

    // -----------------------------------------------------------------------
    // Profiles & Compile
    // -----------------------------------------------------------------------

    /// Lists all configured Profiles as a JSON array.
    pub fn list_profiles(&self) -> Result<String, String> {
        self.state.list_profiles_json()
    }

    /// Loads a single Profile by identifier as a JSON string.
    pub fn get_profile(&self, id: String) -> Result<String, String> {
        self.state.get_profile_json(&id)
    }

    /// Validates and persists a Profile from JSON, returning the saved Profile JSON.
    pub fn save_profile(&self, profile_json: String) -> Result<String, String> {
        self.state.save_profile_json(&profile_json)
    }

    /// Deletes a Profile by identifier.
    pub fn delete_profile(&self, id: String) -> Result<(), String> {
        self.state.delete_profile(&id)
    }

    /// Deterministically compiles a Profile to canonical sing-box JSON, persists the compiled
    /// artifacts, and includes any prior compiled JSON for diffing.
    pub fn compile_profile(&self, profile_id: String) -> Result<CompileResultJs, String> {
        self.state.compile_profile_by_id(&profile_id)
    }

    /// Deterministically compiles an in-memory `Profile` JSON/JSONC draft against saved workspace
    /// Modules and enabled Source snapshots without writing `profiles/<id>.json` or
    /// `compiled/<id>.*` to disk (still loading prior `compiled/<id>.json` if present for diffing).
    pub fn compile_profile_draft(&self, profile_json: String) -> Result<CompileResultJs, String> {
        self.state.compile_profile_draft_json(&profile_json)
    }

    /// Validates a compiled sing-box JSON config against Tier 3 deprecated field rules and
    /// `sing-box check` (preferring a connected local daemon, falling back to a local binary).
    pub async fn check_config(
        this: Instance<SbxClient>,
        compiled_json: String,
    ) -> Result<CheckResultJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.check_config(&compiled_json).await })
            .await
            .map_err(|e| format!("checkConfig task failed: {e}"))?
    }

    /// Attributes a sing-box check or schema error message back to its originating Source, Module,
    /// or Profile using a serialized `SourceMap`, returning a `SourceOrigin` JSON string or `null`.
    pub fn attribute_error(
        &self,
        source_map_json: String,
        error_text: String,
    ) -> Result<Option<String>, String> {
        ClientState::attribute_error_json(&source_map_json, &error_text)
    }

    // -----------------------------------------------------------------------
    // Daemon & Targets
    // -----------------------------------------------------------------------

    /// Connects to the configured local `sbxd` daemon socket (optionally targeting a specific
    /// Local Target `target_id`), auto-starting a user-mode `sbxd` only on the default user socket.
    pub async fn ensure_local_daemon(
        this: Instance<SbxClient>,
        target_id: Option<String>,
    ) -> Result<TargetStatusJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.ensure_local_daemon(target_id.as_deref()).await })
            .await
            .map_err(|e| format!("ensureLocalDaemon task failed: {e}"))?
    }

    /// Connects to a configured Local (`sbxd`) or Remote (`sing-box` API) Target by identifier.
    pub async fn connect_target(
        this: Instance<SbxClient>,
        target_id: String,
    ) -> Result<TargetStatusJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.connect_target_by_id(&target_id).await })
            .await
            .map_err(|e| format!("connectTarget task failed: {e}"))?
    }

    /// Queries the connected local `sbxd` daemon identity, privilege mode, and active binary as JSON.
    pub async fn get_daemon_info(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let info = daemon.get_daemon_info().await.map_err(|e| e.to_string())?;
            serde_json::to_string(&daemon_info_to_value(&info)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("getDaemonInfo task failed: {e}"))?
    }

    /// Queries the current managed `sing-box` instance runtime state from `sbxd` as JSON.
    pub async fn get_instance_state(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let st = daemon
                .get_instance_state()
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&instance_state_to_value(&st)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("getInstanceState task failed: {e}"))?
    }

    /// Compiles and starts a Profile on the connected local `sbxd` daemon.
    ///
    /// When `enable_system_proxy` is `None`, system proxy activation is determined solely from
    /// the Profile's compiled `SystemProxyIntent`.
    pub async fn start_profile(
        this: Instance<SbxClient>,
        profile_id: String,
        enable_system_proxy: Option<bool>,
    ) -> Result<ActionResultJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            state
                .start_or_reload_profile(&profile_id, enable_system_proxy, false)
                .await
        })
        .await
        .map_err(|e| format!("startProfile task failed: {e}"))?
    }

    /// Compiles and reloads a Profile on the connected local `sbxd` daemon with rollback safety.
    ///
    /// Pass `Some(current_enabled)` when reloading the currently running Profile to preserve a
    /// user's runtime manual toggle, or `None` when switching to a different Profile.
    pub async fn reload_profile(
        this: Instance<SbxClient>,
        profile_id: String,
        enable_system_proxy: Option<bool>,
    ) -> Result<ActionResultJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            state
                .start_or_reload_profile(&profile_id, enable_system_proxy, true)
                .await
        })
        .await
        .map_err(|e| format!("reloadProfile task failed: {e}"))?
    }

    /// Stops the running `sing-box` instance on the connected local `sbxd` daemon.
    pub async fn stop_instance(this: Instance<SbxClient>) -> Result<ActionResultJs, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.stop_instance().await })
            .await
            .map_err(|e| format!("stopInstance task failed: {e}"))?
    }

    /// Applies OS system proxy settings through the connected local `sbxd` daemon and returns the
    /// resulting `SystemProxyState` as JSON.
    pub async fn set_system_proxy(
        this: Instance<SbxClient>,
        enabled: bool,
        host: String,
        port: u16,
        bypass_domains: Vec<String>,
    ) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let resp = daemon
                .set_system_proxy(SetSystemProxyRequest {
                    enabled,
                    host,
                    port: u32::from(port),
                    bypass_domains,
                })
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&system_proxy_state_to_value(&resp)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("setSystemProxy task failed: {e}"))?
    }

    /// Queries the current OS system proxy state from the connected local `sbxd` daemon as JSON.
    pub async fn get_system_proxy(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let resp = daemon.get_system_proxy().await.map_err(|e| e.to_string())?;
            serde_json::to_string(&system_proxy_state_to_value(&resp)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("getSystemProxy task failed: {e}"))?
    }

    /// Queries OS elevated service (systemd / LaunchDaemon / Windows SCM) installation status as JSON.
    pub async fn get_service_install_status(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let resp = daemon
                .get_service_install_status()
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&service_install_status_to_value(&resp))
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("getServiceInstallStatus task failed: {e}"))?
    }

    /// Installs and starts the elevated system `sbxd` daemon (prompting for OS privilege elevation)
    /// and returns the resulting `ServiceInstallStatus` JSON.
    pub async fn install_elevated_service(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.install_elevated_service().await })
            .await
            .map_err(|e| format!("installElevatedService task failed: {e}"))?
    }

    /// Stops and removes the elevated system `sbxd` daemon (prompting for OS privilege elevation)
    /// and returns the resulting `ServiceInstallStatus` JSON.
    pub async fn uninstall_elevated_service(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move { state.uninstall_elevated_service().await })
            .await
            .map_err(|e| format!("uninstallElevatedService task failed: {e}"))?
    }

    /// Lists allowlisted and managed `sing-box` binaries discovered by `sbxd` as a JSON array.
    pub async fn list_binaries(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let list = daemon.list_binaries().await.map_err(|e| e.to_string())?;
            serde_json::to_string(&binary_list_to_value(&list)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("listBinaries task failed: {e}"))?
    }

    /// Selects an allowlisted `sing-box` binary path in `sbxd` and returns its `BinaryInfo` JSON.
    pub async fn select_binary(
        this: Instance<SbxClient>,
        path: String,
    ) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut daemon = state.daemon_client().await?;
            let info = daemon
                .select_binary(path)
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&binary_info_to_value(&info)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("selectBinary task failed: {e}"))?
    }

    /// Downloads, verifies, and installs a `sing-box` release binary through `sbxd`, reporting
    /// streaming progress JSON via `on_progress` and resolving to the final progress JSON.
    pub async fn install_binary(
        this: Instance<SbxClient>,
        version: String,
        #[args(progressJson)] on_progress: Callback<String>,
    ) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        let state_for_reg = Arc::clone(&state);
        let (tx, mut rx) = mpsc::channel::<String>(32);

        let handle = background(async move {
            if state.is_disposed() {
                return Err("client has been disposed".to_owned());
            }
            let mut daemon = state.daemon_client().await?;
            let mut stream = daemon
                .install_binary(version)
                .await
                .map_err(|e| e.to_string())?;
            let mut last_json = String::new();
            while let Some(item) = stream.next().await {
                if state.is_disposed() {
                    return Err("client has been disposed".to_owned());
                }
                let progress = item.map_err(|e| e.to_string())?;
                let json = serde_json::to_string(&binary_install_progress_to_value(&progress))
                    .map_err(|e| e.to_string())?;
                last_json = json.clone();
                if tx.send(json).await.is_err() {
                    break;
                }
                if !progress.error.is_empty() {
                    return Err(progress.error);
                }
            }
            Ok::<String, String>(last_json)
        });
        let abort_handle = handle.abort_handle();
        state_for_reg.register_subscription(abort_handle.clone());
        let _abort_guard = TaskAbortGuard(abort_handle);

        while let Some(msg) = rx.recv().await {
            on_progress.post(msg);
        }

        handle
            .await
            .map_err(|e| format!("installBinary task failed: {e}"))?
    }

    // -----------------------------------------------------------------------
    // Live StartedService Controls
    // -----------------------------------------------------------------------

    /// Queries the running `sing-box` instance version and API version as JSON.
    pub async fn get_instance_version(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            let ver = instance.get_version().await.map_err(|e| e.to_string())?;
            serde_json::to_string(&version_to_value(&ver)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("getInstanceVersion task failed: {e}"))?
    }

    /// Queries available Clash modes and the active Clash mode from the running `sing-box` instance as JSON.
    pub async fn get_clash_mode_status(this: Instance<SbxClient>) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            let status = instance
                .get_clash_mode_status()
                .await
                .map_err(|e| e.to_string())?;
            serde_json::to_string(&clash_mode_status_to_value(&status)).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("getClashModeStatus task failed: {e}"))?
    }

    /// Switches the active Clash mode on the running `sing-box` instance.
    pub async fn set_clash_mode(
        this: Instance<SbxClient>,
        mode: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .set_clash_mode(mode)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("setClashMode task failed: {e}"))?
    }

    /// Selects an outbound member within a selector group on the running `sing-box` instance.
    pub async fn select_outbound(
        this: Instance<SbxClient>,
        group_tag: String,
        outbound_tag: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .select_outbound(group_tag, outbound_tag)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("selectOutbound task failed: {e}"))?
    }

    /// Triggers an on-demand URL latency test for an outbound or group tag.
    pub async fn url_test(
        this: Instance<SbxClient>,
        outbound_tag: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .url_test(outbound_tag)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("urlTest task failed: {e}"))?
    }

    /// Updates the expanded/collapsed state of an outbound group on the running `sing-box` instance.
    pub async fn set_group_expand(
        this: Instance<SbxClient>,
        group_tag: String,
        is_expand: bool,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .set_group_expand(group_tag, is_expand)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("setGroupExpand task failed: {e}"))?
    }

    /// Closes a single active connection by its identifier on the running `sing-box` instance.
    pub async fn close_connection(this: Instance<SbxClient>, id: String) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .close_connection(id)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("closeConnection task failed: {e}"))?
    }

    /// Closes all active connections on the running `sing-box` instance.
    pub async fn close_all_connections(this: Instance<SbxClient>) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .close_all_connections()
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("closeAllConnections task failed: {e}"))?
    }

    /// Clears the in-memory log buffer on the running `sing-box` instance.
    pub async fn clear_logs(this: Instance<SbxClient>) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance.clear_logs().await.map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("clearLogs task failed: {e}"))?
    }

    /// Runs a STUN NAT diagnostic test through the specified outbound, emitting progress JSON
    /// updates via `on_progress` and resolving to the final progress JSON.
    pub async fn run_stun_test(
        this: Instance<SbxClient>,
        server: String,
        outbound_tag: String,
        #[args(progressJson)] on_progress: Callback<String>,
    ) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        let state_for_reg = Arc::clone(&state);
        let (tx, mut rx) = mpsc::channel::<String>(32);

        let handle = background(async move {
            if state.is_disposed() {
                return Err("client has been disposed".to_owned());
            }
            let mut instance = state.instance_client().await?;
            let mut stream = instance
                .start_stun_test(server, outbound_tag)
                .await
                .map_err(|e| e.to_string())?;
            let mut last_json = String::new();
            while let Some(item) = stream.next().await {
                if state.is_disposed() {
                    return Err("client has been disposed".to_owned());
                }
                let progress = item.map_err(|e| e.to_string())?;
                let json = serde_json::to_string(&stun_progress_to_value(&progress))
                    .map_err(|e| e.to_string())?;
                last_json = json.clone();
                if tx.send(json).await.is_err() {
                    break;
                }
                if !progress.error.is_empty() {
                    return Err(progress.error);
                }
            }
            Ok::<String, String>(last_json)
        });
        let abort_handle = handle.abort_handle();
        state_for_reg.register_subscription(abort_handle.clone());
        let _abort_guard = TaskAbortGuard(abort_handle);

        while let Some(msg) = rx.recv().await {
            on_progress.post(msg);
        }

        handle
            .await
            .map_err(|e| format!("runStunTest task failed: {e}"))?
    }

    /// Runs an Apple-style Network Quality responsiveness/throughput test through the specified
    /// outbound, emitting progress JSON via `on_progress` and resolving to the final progress JSON.
    pub async fn run_network_quality_test(
        this: Instance<SbxClient>,
        config_url: String,
        outbound_tag: String,
        http3: bool,
        #[args(progressJson)] on_progress: Callback<String>,
    ) -> Result<String, String> {
        let state = this.with(|c| Arc::clone(&c.state));
        let state_for_reg = Arc::clone(&state);
        let (tx, mut rx) = mpsc::channel::<String>(32);

        let handle = background(async move {
            if state.is_disposed() {
                return Err("client has been disposed".to_owned());
            }
            let mut instance = state.instance_client().await?;
            let mut stream = instance
                .start_network_quality_test(NetworkQualityTestRequest {
                    config_url,
                    outbound_tag,
                    serial: false,
                    max_runtime_seconds: 20,
                    http3,
                })
                .await
                .map_err(|e| e.to_string())?;
            let mut last_json = String::new();
            while let Some(item) = stream.next().await {
                if state.is_disposed() {
                    return Err("client has been disposed".to_owned());
                }
                let progress = item.map_err(|e| e.to_string())?;
                let json = serde_json::to_string(&network_quality_progress_to_value(&progress))
                    .map_err(|e| e.to_string())?;
                last_json = json.clone();
                if tx.send(json).await.is_err() {
                    break;
                }
                if !progress.error.is_empty() {
                    return Err(progress.error);
                }
            }
            Ok::<String, String>(last_json)
        });
        let abort_handle = handle.abort_handle();
        state_for_reg.register_subscription(abort_handle.clone());
        let _abort_guard = TaskAbortGuard(abort_handle);

        while let Some(msg) = rx.recv().await {
            on_progress.post(msg);
        }

        handle
            .await
            .map_err(|e| format!("runNetworkQualityTest task failed: {e}"))?
    }

    /// Sets or clears (`stable_id = ""`) the Tailscale exit node for a Tailscale endpoint tag.
    pub async fn tailscale_set_exit_node(
        this: Instance<SbxClient>,
        endpoint_tag: String,
        stable_id: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .set_tailscale_exit_node(endpoint_tag, stable_id)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("tailscaleSetExitNode task failed: {e}"))?
    }

    /// Logs out a Tailscale endpoint on the running `sing-box` instance.
    pub async fn tailscale_logout(
        this: Instance<SbxClient>,
        endpoint_tag: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .tailscale_logout(endpoint_tag)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("tailscaleLogout task failed: {e}"))?
    }

    /// Triggers re-authentication for a Tailscale endpoint on the running `sing-box` instance.
    pub async fn tailscale_reauthenticate(
        this: Instance<SbxClient>,
        endpoint_tag: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .tailscale_reauthenticate(endpoint_tag)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("tailscaleReauthenticate task failed: {e}"))?
    }

    /// Submits a VPN authentication challenge response (form key/value map or browser result JSON)
    /// to the running `sing-box` instance.
    pub async fn submit_vpn_auth(
        this: Instance<SbxClient>,
        endpoint_tag: String,
        challenge_id: String,
        values_json: String,
    ) -> Result<(), String> {
        let state = this.with(|c| Arc::clone(&c.state));
        let submission = parse_vpn_auth_submission(endpoint_tag, challenge_id, &values_json)?;
        background(async move {
            let mut instance = state.instance_client().await?;
            instance
                .submit_vpn_auth_response(submission)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("submitVpnAuth task failed: {e}"))?
    }

    // -----------------------------------------------------------------------
    // Live Event Subscriptions
    // -----------------------------------------------------------------------

    /// Subscribes to live JSON event updates (`"state"`, `"status"`, `"groups"`, `"connections"`,
    /// `"logs"`, `"clash_mode"`, `"tailscale"`, or `"vpn"`). Returns a stop function that aborts
    /// the background stream; also stops automatically when the owning component or client is disposed.
    pub fn on(
        this: Instance<SbxClient>,
        event: String,
        #[args(payloadJson)] listener: Callback<String>,
        cx: CallCx<'_>,
    ) -> Stop {
        let state = this.with(|c| Arc::clone(&c.state));
        streams::subscribe(state, event, listener, cx)
    }
}
