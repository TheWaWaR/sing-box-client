//! `sing-box` child-process supervisor with ephemeral loopback API injection,
//! pre-flight `sing-box check`, health probing, atomic rollback, and exit watching.

use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, TcpListener};
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use sbx_proto::sbxd::{
    ApiEndpoint, CheckConfigResponse, InstanceActionResponse, InstanceState, InstanceStatus,
    SetSystemProxyRequest, StartInstanceRequest, SystemProxyState,
};
use sbx_rpc::InstanceClient;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, oneshot, watch};

use crate::binaries::BinaryManager;
use crate::platform::PlatformOps;

const MANAGED_API_TAG: &str = "sbx-managed-api";
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const HEALTH_PROBE_INTERVAL: Duration = Duration::from_millis(100);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const STDERR_RING_LIMIT: usize = 64;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[derive(Debug, Clone)]
struct PreparedConfig {
    json_text: String,
    api_url: String,
    api_secret: String,
    tun_active: bool,
}

#[derive(Debug, Clone)]
struct GoodConfig {
    request: StartInstanceRequest,
    compiled_hash: String,
    binary_path: PathBuf,
}

struct RunningHandle {
    generation: u64,
    stop_tx: Option<oneshot::Sender<()>>,
    done_rx: oneshot::Receiver<()>,
}

struct SpawnedChild {
    child: Child,
    pid: u32,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
}

pub struct Supervisor {
    state_dir: PathBuf,
    binaries: Arc<BinaryManager>,
    platform: Arc<dyn PlatformOps>,
    op_lock: Mutex<()>,
    state_tx: watch::Sender<InstanceState>,
    api_endpoint: StdMutex<ApiEndpoint>,
    last_good: Mutex<Option<GoodConfig>>,
    running: Mutex<Option<RunningHandle>>,
    proxy_managed_by_daemon: StdMutex<bool>,
    generation_seq: AtomicU64,
}

impl Supervisor {
    pub fn new(
        state_dir: PathBuf,
        binaries: Arc<BinaryManager>,
        platform: Arc<dyn PlatformOps>,
    ) -> Arc<Self> {
        let initial = InstanceState {
            status: InstanceStatus::Stopped as i32,
            profile_id: String::new(),
            compiled_hash: String::new(),
            pid: 0,
            started_at_unix_ms: 0,
            tun_active: false,
            system_proxy_enabled: false,
            last_error: String::new(),
            rolled_back: false,
        };
        let (state_tx, _rx) = watch::channel(initial);
        Arc::new(Self {
            state_dir,
            binaries,
            platform,
            op_lock: Mutex::new(()),
            state_tx,
            api_endpoint: StdMutex::new(ApiEndpoint {
                available: false,
                url: String::new(),
                secret: String::new(),
            }),
            last_good: Mutex::new(None),
            running: Mutex::new(None),
            proxy_managed_by_daemon: StdMutex::new(false),
            generation_seq: AtomicU64::new(0),
        })
    }

    pub fn current_state(&self) -> InstanceState {
        self.state_tx.borrow().clone()
    }

    pub fn subscribe_state(&self) -> watch::Receiver<InstanceState> {
        self.state_tx.subscribe()
    }

    pub fn api_endpoint(&self) -> ApiEndpoint {
        self.api_endpoint
            .lock()
            .map(|g| g.clone())
            .unwrap_or(ApiEndpoint {
                available: false,
                url: String::new(),
                secret: String::new(),
            })
    }

    pub fn set_system_proxy_flag(&self, enabled: bool) {
        let mut next = self.current_state();
        if next.system_proxy_enabled != enabled {
            next.system_proxy_enabled = enabled;
            let _ = self.state_tx.send_replace(next);
        }
    }

    /// Configures OS system proxy under `op_lock`, recording daemon ownership so
    /// `stop_instance()` / crash / shutdown automatically clears it.
    pub async fn set_system_proxy(
        &self,
        req: SetSystemProxyRequest,
    ) -> Result<SystemProxyState, String> {
        let _guard = self.op_lock.lock().await;
        let platform = Arc::clone(&self.platform);
        let state = tokio::task::spawn_blocking(move || platform.set_system_proxy(&req))
            .await
            .map_err(|e| format!("system proxy task failed: {e}"))??;
        if let Ok(mut g) = self.proxy_managed_by_daemon.lock() {
            *g = state.enabled;
        }
        self.set_system_proxy_flag(state.enabled);
        Ok(state)
    }

    fn publish_state(&self, state: InstanceState) {
        let _ = self.state_tx.send_replace(state);
    }

    fn set_api_endpoint(&self, endpoint: ApiEndpoint) {
        if let Ok(mut guard) = self.api_endpoint.lock() {
            *guard = endpoint;
        }
    }

    fn clear_api_endpoint(&self) {
        self.set_api_endpoint(ApiEndpoint {
            available: false,
            url: String::new(),
            secret: String::new(),
        });
    }

    fn runtime_dir(&self) -> PathBuf {
        self.state_dir.join("runtime")
    }

    fn active_config_path(&self) -> PathBuf {
        self.runtime_dir().join("active.json")
    }

    fn remove_active_config_file(&self) {
        let active_path = self.active_config_path();
        if let Ok(meta) = std::fs::symlink_metadata(&active_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = std::fs::remove_file(&active_path);
        }
    }

    /// Runs `<active_binary> check` on `compiled_json` without affecting any running instance.
    pub async fn check_config(&self, compiled_json: &str) -> CheckConfigResponse {
        if self.binaries.privileged()
            && let Err(err) = sanitize_privileged_config(compiled_json)
        {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: err,
            };
        }

        let Some(binary) = self.binaries.active_binary_path() else {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: "no active allowlisted sing-box binary configured".to_owned(),
            };
        };

        if !self.binaries.is_allowlisted(&binary) {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!(
                    "active sing-box binary `{}` is not allowlisted",
                    binary.display()
                ),
            };
        }

        let runtime_dir = self.runtime_dir();
        if let Err(err) = ensure_secure_runtime_dir(&runtime_dir, self.binaries.privileged()) {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!("failed to prepare runtime dir: {err}"),
            };
        }

        run_sing_box_check(&binary, &runtime_dir, compiled_json).await
    }

    /// Starts a `sing-box` instance after injecting an ephemeral loopback API and running pre-flight `check`.
    pub async fn start_instance(
        self: &Arc<Self>,
        req: StartInstanceRequest,
    ) -> InstanceActionResponse {
        let _guard = self.op_lock.lock().await;
        self.start_or_reload_locked(req, false).await
    }

    /// Reloads a running `sing-box` instance with pre-flight `check` and automatic rollback on startup failure.
    pub async fn reload_instance(
        self: &Arc<Self>,
        req: StartInstanceRequest,
    ) -> InstanceActionResponse {
        let _guard = self.op_lock.lock().await;
        self.start_or_reload_locked(req, true).await
    }

    /// Stops any running instance, clears managed system proxy, removes `active.json`,
    /// clears `last_good`, and resets runtime state to `STOPPED`.
    pub async fn stop_instance(self: &Arc<Self>) -> InstanceActionResponse {
        let _guard = self.op_lock.lock().await;
        self.stop_running_child().await;
        *self.last_good.lock().await = None;
        self.clear_managed_system_proxy().await;
        self.clear_api_endpoint();
        self.remove_active_config_file();

        let state = InstanceState {
            status: InstanceStatus::Stopped as i32,
            profile_id: String::new(),
            compiled_hash: String::new(),
            pid: 0,
            started_at_unix_ms: 0,
            tun_active: false,
            system_proxy_enabled: false,
            last_error: String::new(),
            rolled_back: false,
        };
        self.publish_state(state.clone());

        InstanceActionResponse {
            ok: true,
            message: "instance stopped".to_owned(),
            state: Some(state),
        }
    }

    /// Called on daemon shutdown (`SIGINT` / `SIGTERM`).
    pub async fn shutdown(self: &Arc<Self>) {
        let _ = self.stop_instance().await;
        self.remove_active_config_file();
    }

    async fn start_or_reload_locked(
        self: &Arc<Self>,
        req: StartInstanceRequest,
        is_reload: bool,
    ) -> InstanceActionResponse {
        if self.binaries.privileged()
            && let Err(err) = sanitize_privileged_config(&req.compiled_json)
        {
            let state = self.current_state();
            return InstanceActionResponse {
                ok: false,
                message: err,
                state: Some(state),
            };
        }

        let Some(binary) = self.binaries.active_binary_path() else {
            let state = self.current_state();
            return InstanceActionResponse {
                ok: false,
                message: "no active allowlisted sing-box binary configured".to_owned(),
                state: Some(state),
            };
        };

        if !self.binaries.is_allowlisted(&binary) {
            let state = self.current_state();
            return InstanceActionResponse {
                ok: false,
                message: format!(
                    "active sing-box binary `{}` is not allowlisted",
                    binary.display()
                ),
                state: Some(state),
            };
        }

        let runtime_dir = self.runtime_dir();
        if let Err(err) = ensure_secure_runtime_dir(&runtime_dir, self.binaries.privileged()) {
            let state = self.current_state();
            return InstanceActionResponse {
                ok: false,
                message: format!("failed to prepare runtime directory: {err}"),
                state: Some(state),
            };
        }

        // 1. Prepare candidate JSON with placeholder `listen_port: 0` for pre-flight check
        // BEFORE stopping any running instance or allocating the real ephemeral port/secret.
        let check_prepared = match inject_managed_api_with(
            &req.compiled_json,
            0,
            "sbx-preflight-placeholder-secret",
        ) {
            Ok(p) => p,
            Err(err) => {
                let state = self.current_state();
                return InstanceActionResponse {
                    ok: false,
                    message: format!("failed to prepare config: {err}"),
                    state: Some(state),
                };
            }
        };

        // 2. Pre-flight `<binary> check -c <candidate>` BEFORE stopping any live instance.
        let check = run_sing_box_check(&binary, &runtime_dir, &check_prepared.json_text).await;
        if !check.ok {
            let state = self.current_state();
            let msg = if check.error_summary.is_empty() {
                "sing-box check failed".to_owned()
            } else {
                format!("sing-box check failed: {}", check.error_summary)
            };
            return InstanceActionResponse {
                ok: false,
                message: msg,
                state: Some(state),
            };
        }

        let compiled_hash = if req.compiled_hash.trim().is_empty() {
            sha256_hex(&req.compiled_json)
        } else {
            req.compiled_hash.clone()
        };

        let previous_good = self.last_good.lock().await.clone();

        // 3. Transition to STARTING / RELOADING and gracefully stop the previous child FIRST.
        let mut transitional = self.current_state();
        transitional.status = if is_reload {
            InstanceStatus::Reloading as i32
        } else {
            InstanceStatus::Starting as i32
        };
        transitional.rolled_back = false;
        self.publish_state(transitional);

        self.stop_running_child().await;
        self.clear_api_endpoint();

        // 4. ONLY AFTER stopping the old child: allocate ephemeral port + random 32-byte secret,
        // re-verify binary allowlist, write `active.json` (0o600), and spawn + probe.
        let spawn_result = match inject_managed_api(&req.compiled_json) {
            Ok(prepared) => self
                .write_spawn_and_probe(&binary, &prepared)
                .await
                .map(|spawned| (spawned, prepared)),
            Err(err) => Err(format!("failed to prepare runtime config: {err}")),
        };

        match spawn_result {
            Ok((spawned, prepared)) => {
                let state = self
                    .finalize_running_instance(
                        spawned,
                        &req,
                        &compiled_hash,
                        &prepared,
                        String::new(),
                        false,
                    )
                    .await;
                *self.last_good.lock().await = Some(GoodConfig {
                    request: req,
                    compiled_hash,
                    binary_path: binary,
                });
                InstanceActionResponse {
                    ok: true,
                    message: if is_reload {
                        "instance reloaded".to_owned()
                    } else {
                        "instance started".to_owned()
                    },
                    state: Some(state),
                }
            }
            Err(failure_cause) => {
                // 5. Atomic rollback if ReloadInstance failed and a last-known-good config exists.
                if is_reload
                    && let Some(prev) = previous_good
                {
                    tracing::warn!(
                        error = %failure_cause,
                        profile_id = %prev.request.profile_id,
                        "reload failed during startup/probe; rolling back to last known good config"
                    );
                    let rollback_prep = if self.binaries.privileged() {
                        sanitize_privileged_config(&prev.request.compiled_json)
                            .and_then(|()| inject_managed_api(&prev.request.compiled_json))
                    } else {
                        inject_managed_api(&prev.request.compiled_json)
                    };
                    match rollback_prep {
                        Ok(prev_prepared) => {
                            match self
                                .write_spawn_and_probe(&prev.binary_path, &prev_prepared)
                                .await
                            {
                                Ok(rolled_spawned) => {
                                    let state = self
                                        .finalize_running_instance(
                                            rolled_spawned,
                                            &prev.request,
                                            &prev.compiled_hash,
                                            &prev_prepared,
                                            failure_cause.clone(),
                                            true,
                                        )
                                        .await;
                                    return InstanceActionResponse {
                                        ok: false,
                                        message: format!(
                                            "reload failed ({failure_cause}); rolled back to previous instance"
                                        ),
                                        state: Some(state),
                                    };
                                }
                                Err(rb_err) => {
                                    *self.last_good.lock().await = None;
                                    self.clear_managed_system_proxy().await;
                                    self.clear_api_endpoint();
                                    self.remove_active_config_file();
                                    let combined = format!(
                                        "reload failed ({failure_cause}); rollback also failed ({rb_err})"
                                    );
                                    let state = failed_state(&req.profile_id, &compiled_hash, combined.clone());
                                    self.publish_state(state.clone());
                                    return InstanceActionResponse {
                                        ok: false,
                                        message: combined,
                                        state: Some(state),
                                    };
                                }
                            }
                        }
                        Err(prep_err) => {
                            *self.last_good.lock().await = None;
                            self.clear_managed_system_proxy().await;
                            self.clear_api_endpoint();
                            self.remove_active_config_file();
                            let combined = format!(
                                "reload failed ({failure_cause}); rollback prepare failed ({prep_err})"
                            );
                            let state = failed_state(&req.profile_id, &compiled_hash, combined.clone());
                            self.publish_state(state.clone());
                            return InstanceActionResponse {
                                ok: false,
                                message: combined,
                                state: Some(state),
                            };
                        }
                    }
                }

                *self.last_good.lock().await = None;
                self.clear_managed_system_proxy().await;
                self.clear_api_endpoint();
                self.remove_active_config_file();
                let state = failed_state(&req.profile_id, &compiled_hash, failure_cause.clone());
                self.publish_state(state.clone());
                InstanceActionResponse {
                    ok: false,
                    message: failure_cause,
                    state: Some(state),
                }
            }
        }
    }

    async fn write_spawn_and_probe(
        &self,
        binary: &Path,
        prepared: &PreparedConfig,
    ) -> Result<SpawnedChild, String> {
        if !self.binaries.is_allowlisted(binary) {
            return Err(format!(
                "refusing to execute unallowlisted sing-box binary `{}`",
                binary.display()
            ));
        }

        let working_dir = self.runtime_dir();
        ensure_secure_runtime_dir(&working_dir, self.binaries.privileged())?;

        let active_path = self.active_config_path();
        write_secret_file(&active_path, &prepared.json_text)
            .map_err(|e| format!("failed to write active config `{}`: {e}", active_path.display()))?;

        spawn_and_probe(
            binary,
            &active_path,
            &working_dir,
            &prepared.api_url,
            &prepared.api_secret,
        )
        .await
    }

    async fn finalize_running_instance(
        self: &Arc<Self>,
        spawned: SpawnedChild,
        req: &StartInstanceRequest,
        compiled_hash: &str,
        prepared: &PreparedConfig,
        last_error: String,
        rolled_back: bool,
    ) -> InstanceState {
        let pid = spawned.pid;
        let started_at_unix_ms = now_unix_ms();

        self.set_api_endpoint(ApiEndpoint {
            available: true,
            url: prepared.api_url.clone(),
            secret: prepared.api_secret.clone(),
        });

        let system_proxy_enabled = self.apply_instance_system_proxy(req).await;

        let generation = self.generation_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = oneshot::channel::<()>();

        // Store RunningHandle and publish RUNNING *before* spawning the exit watcher
        // so an immediate child exit cannot race ahead of publication.
        *self.running.lock().await = Some(RunningHandle {
            generation,
            stop_tx: Some(stop_tx),
            done_rx,
        });

        let state = InstanceState {
            status: InstanceStatus::Running as i32,
            profile_id: req.profile_id.clone(),
            compiled_hash: compiled_hash.to_owned(),
            pid,
            started_at_unix_ms,
            tun_active: prepared.tun_active,
            system_proxy_enabled,
            last_error,
            rolled_back,
        };
        self.publish_state(state.clone());

        let sup = Arc::clone(self);
        let stderr_tail = Arc::clone(&spawned.stderr_tail);
        let mut child = spawned.child;

        tokio::spawn(async move {
            let unexpected_exit = tokio::select! {
                res = child.wait() => Some(res),
                _ = &mut stop_rx => {
                    graceful_kill_child(&mut child).await;
                    None
                }
            };
            let _ = done_tx.send(());
            if let Some(status_res) = unexpected_exit {
                sup.handle_unexpected_exit(generation, status_res, stderr_tail)
                    .await;
            }
        });

        state
    }

    async fn stop_running_child(&self) {
        let handle = self.running.lock().await.take();
        if let Some(mut h) = handle {
            if let Some(tx) = h.stop_tx.take() {
                let _ = tx.send(());
            }
            let _ = h.done_rx.await;
        }
    }

    async fn handle_unexpected_exit(
        &self,
        generation: u64,
        status_res: std::io::Result<ExitStatus>,
        stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    ) {
        let _op = self.op_lock.lock().await;

        // Only mutate state if this generation is still the active running handle.
        let mut running_guard = self.running.lock().await;
        if running_guard.as_ref().map(|h| h.generation) != Some(generation) {
            return;
        }
        *running_guard = None;
        drop(running_guard);

        *self.last_good.lock().await = None;
        self.clear_api_endpoint();
        self.clear_managed_system_proxy().await;
        self.remove_active_config_file();

        let tail = format_stderr_tail(&stderr_tail);
        let exit_desc = match status_res {
            Ok(status) => format!("sing-box exited unexpectedly with {status}"),
            Err(err) => format!("sing-box wait error: {err}"),
        };
        let last_error = if tail.is_empty() {
            exit_desc
        } else {
            format!("{exit_desc}: {tail}")
        };

        let mut next = self.current_state();
        next.status = InstanceStatus::Failed as i32;
        next.pid = 0;
        next.tun_active = false;
        next.system_proxy_enabled = false;
        next.last_error = last_error;
        self.publish_state(next);
    }

    async fn apply_instance_system_proxy(&self, req: &StartInstanceRequest) -> bool {
        if req.enable_system_proxy {
            let platform = Arc::clone(&self.platform);
            let proxy_req = SetSystemProxyRequest {
                enabled: true,
                host: req.system_proxy_host.clone(),
                port: req.system_proxy_port,
                bypass_domains: req.bypass_domains.clone(),
            };
            let res = tokio::task::spawn_blocking(move || platform.set_system_proxy(&proxy_req))
                .await
                .ok()
                .and_then(|r| r.ok());
            if let Some(state) = res {
                if let Ok(mut g) = self.proxy_managed_by_daemon.lock() {
                    *g = state.enabled;
                }
                return state.enabled;
            }
            false
        } else {
            self.clear_managed_system_proxy().await;
            false
        }
    }

    async fn clear_managed_system_proxy(&self) {
        let was_managed = self
            .proxy_managed_by_daemon
            .lock()
            .map(|mut g| {
                let prev = *g;
                *g = false;
                prev
            })
            .unwrap_or(false);
        if was_managed {
            let platform = Arc::clone(&self.platform);
            let disable_req = SetSystemProxyRequest {
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
            };
            let _ = tokio::task::spawn_blocking(move || platform.set_system_proxy(&disable_req))
                .await;
        }
    }
}

fn failed_state(profile_id: &str, compiled_hash: &str, last_error: String) -> InstanceState {
    InstanceState {
        status: InstanceStatus::Failed as i32,
        profile_id: profile_id.to_owned(),
        compiled_hash: compiled_hash.to_owned(),
        pid: 0,
        started_at_unix_ms: 0,
        tun_active: false,
        system_proxy_enabled: false,
        last_error,
        rolled_back: false,
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn pick_ephemeral_loopback_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind ephemeral loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to read ephemeral local address: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn generate_bearer_secret() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Sanitizes a compiled `sing-box` config before running under privileged mode.
///
/// Rejects:
/// - absolute paths or `..` traversal in `log.output`, `experimental.cache_file.path`,
///   `route.rule_set[*].path`, and any `*.certificate_path` / `*.key_path` field at any depth;
/// - any user-defined `services[type=api]` listener whose `listen` is missing or non-loopback.
pub fn sanitize_privileged_config(compiled_json: &str) -> Result<(), String> {
    let root: Value = serde_json::from_str(compiled_json)
        .map_err(|e| format!("compiled config is not valid JSON: {e}"))?;
    let Some(obj) = root.as_object() else {
        return Err("compiled config root must be a JSON object".to_owned());
    };

    if let Some(log_output) = obj
        .get("log")
        .and_then(Value::as_object)
        .and_then(|l| l.get("output"))
        .and_then(Value::as_str)
    {
        validate_privileged_relative_path("log.output", log_output)?;
    }

    if let Some(cache_path) = obj
        .get("experimental")
        .and_then(Value::as_object)
        .and_then(|e| e.get("cache_file"))
        .and_then(Value::as_object)
        .and_then(|c| c.get("path"))
        .and_then(Value::as_str)
    {
        validate_privileged_relative_path("experimental.cache_file.path", cache_path)?;
    }

    if let Some(rule_sets) = obj
        .get("route")
        .and_then(Value::as_object)
        .and_then(|r| r.get("rule_set"))
        .and_then(Value::as_array)
    {
        for (idx, rs) in rule_sets.iter().enumerate() {
            if let Some(p) = rs.get("path").and_then(Value::as_str) {
                validate_privileged_relative_path(&format!("route.rule_set[{idx}].path"), p)?;
            }
        }
    }

    // Recursively inspect every object for `certificate_path` and `key_path`.
    validate_recursive_cert_key_paths(&root, "$")?;

    // Reject user-defined non-loopback `services[type=api]` listeners.
    if let Some(services) = obj.get("services").and_then(Value::as_array) {
        for (idx, svc) in services.iter().enumerate() {
            if svc.get("type").and_then(Value::as_str) == Some("api") {
                let listen = svc.get("listen").and_then(Value::as_str).unwrap_or("");
                let parsed_ip = listen.trim().parse::<IpAddr>().ok();
                if !parsed_ip.is_some_and(|ip| ip.is_loopback()) {
                    return Err(format!(
                        "privileged mode rejects non-loopback services[{idx}] (type=api) listen `{listen}`"
                    ));
                }
            }
        }
    }

    Ok(())
}

fn validate_privileged_relative_path(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.contains('\0') {
        return Err(format!(
            "privileged mode rejects NUL byte in `{field}`"
        ));
    }
    let is_windows_abs = raw.as_bytes().len() >= 2
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':';
    if raw.starts_with('/')
        || raw.starts_with('\\')
        || is_windows_abs
        || Path::new(raw).is_absolute()
    {
        return Err(format!(
            "privileged mode rejects absolute path `{raw}` in `{field}`"
        ));
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..")
        || Path::new(raw).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(format!(
            "privileged mode rejects parent-traversal path `{raw}` in `{field}`"
        ));
    }
    Ok(())
}

fn validate_recursive_cert_key_paths(val: &Value, path_prefix: &str) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_path = format!("{path_prefix}.{k}");
                if k == "certificate_path" || k == "key_path" {
                    if let Some(s) = v.as_str() {
                        validate_privileged_relative_path(&next_path, s)?;
                    } else if let Some(arr) = v.as_array() {
                        for (i, item) in arr.iter().enumerate() {
                            if let Some(s) = item.as_str() {
                                validate_privileged_relative_path(
                                    &format!("{next_path}[{i}]"),
                                    s,
                                )?;
                            }
                        }
                    }
                } else {
                    validate_recursive_cert_key_paths(v, &next_path)?;
                }
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                validate_recursive_cert_key_paths(item, &format!("{path_prefix}[{i}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn ensure_secure_runtime_dir(runtime_dir: &Path, privileged: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        if std::fs::symlink_metadata(runtime_dir).is_err() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(runtime_dir)
                .map_err(|e| format!("failed to create runtime dir `{}`: {e}", runtime_dir.display()))?;
        }
        let meta = std::fs::symlink_metadata(runtime_dir)
            .map_err(|e| format!("failed to stat runtime dir `{}`: {e}", runtime_dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing runtime dir `{}`: must be a real directory (not a symlink)",
                runtime_dir.display()
            ));
        }
        if privileged && meta.uid() != 0 {
            return Err(format!(
                "refusing privileged runtime dir `{}`: owned by uid {} (must be root uid 0)",
                runtime_dir.display(),
                meta.uid()
            ));
        }
        std::fs::set_permissions(runtime_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to set 0o700 on runtime dir `{}`: {e}", runtime_dir.display()))?;
        let recheck = std::fs::symlink_metadata(runtime_dir)
            .map_err(|e| format!("failed to re-stat runtime dir `{}`: {e}", runtime_dir.display()))?;
        if recheck.file_type().is_symlink() || (recheck.permissions().mode() & 0o077) != 0 {
            return Err(format!(
                "runtime dir `{}` permissions are not restricted to 0o700",
                runtime_dir.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = privileged;
        std::fs::create_dir_all(runtime_dir)
            .map_err(|e| format!("failed to create runtime dir `{}`: {e}", runtime_dir.display()))?;
        let meta = std::fs::symlink_metadata(runtime_dir)
            .map_err(|e| format!("failed to stat runtime dir `{}`: {e}", runtime_dir.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing runtime dir `{}`: must be a real directory (not a symlink)",
                runtime_dir.display()
            ));
        }
        Ok(())
    }
}

/// Injects or replaces the managed `services[type=api]` entry with an ephemeral loopback port and 256-bit secret.
fn inject_managed_api(compiled_json: &str) -> Result<PreparedConfig, String> {
    let port = pick_ephemeral_loopback_port()?;
    let secret = generate_bearer_secret();
    inject_managed_api_with(compiled_json, port, &secret)
}

fn inject_managed_api_with(
    compiled_json: &str,
    port: u16,
    secret: &str,
) -> Result<PreparedConfig, String> {
    let mut root: Value = serde_json::from_str(compiled_json)
        .map_err(|e| format!("compiled config is not valid JSON: {e}"))?;
    let Some(obj) = root.as_object_mut() else {
        return Err("compiled config root must be a JSON object".to_owned());
    };

    let tun_active = obj
        .get("inbounds")
        .and_then(Value::as_array)
        .map(|inbounds| {
            inbounds
                .iter()
                .any(|ib| ib.get("type").and_then(Value::as_str) == Some("tun"))
        })
        .unwrap_or(false);

    let managed_service = json!({
        "type": "api",
        "tag": MANAGED_API_TAG,
        "listen": "127.0.0.1",
        "listen_port": port,
        "secret": secret,
    });

    match obj.get_mut("services") {
        Some(Value::Array(services)) => {
            services.retain(|s| s.get("tag").and_then(Value::as_str) != Some(MANAGED_API_TAG));
            services.push(managed_service);
        }
        Some(Value::Null) | None => {
            obj.insert("services".to_owned(), Value::Array(vec![managed_service]));
        }
        Some(_) => {
            return Err("top-level `services` field must be a JSON array".to_owned());
        }
    }

    let json_text = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed to serialize candidate config JSON: {e}"))?;

    Ok(PreparedConfig {
        json_text,
        api_url: format!("http://127.0.0.1:{port}"),
        api_secret: secret.to_owned(),
        tun_active,
    })
}

fn write_secret_file(path: &Path, content: &str) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".sbx-cfg-")
        .suffix(".json")
        .tempfile_in(parent)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }

    tmp.as_file_mut().write_all(content.as_bytes())?;
    tmp.as_file_mut().flush()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

async fn run_sing_box_check(
    binary: &Path,
    runtime_dir: &Path,
    config_json: &str,
) -> CheckConfigResponse {
    let mut tmp = match tempfile::Builder::new()
        .prefix(".sbx-check-")
        .suffix(".json")
        .tempfile_in(runtime_dir)
    {
        Ok(t) => t,
        Err(err) => {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!("failed to create temp check file: {err}"),
            };
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = tmp
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
        {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!("failed to set temp check file permissions: {err}"),
            };
        }
    }

    if let Err(err) = tmp
        .as_file_mut()
        .write_all(config_json.as_bytes())
        .and_then(|()| tmp.as_file_mut().flush())
    {
        return CheckConfigResponse {
            ok: false,
            stdout: String::new(),
            stderr: String::new(),
            error_summary: format!("failed to write temp check file: {err}"),
        };
    }

    let output = match Command::new(binary)
        .arg("check")
        .arg("-c")
        .arg(tmp.path())
        .stdin(Stdio::null())
        .output()
        .await
    {
        Ok(o) => o,
        Err(err) => {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!("failed to invoke `{}` check: {err}", binary.display()),
            };
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let ok = output.status.success();
    let error_summary = if ok {
        String::new()
    } else {
        summarize_error(&stderr, &stdout, output.status)
    };

    CheckConfigResponse {
        ok,
        stdout,
        stderr,
        error_summary,
    }
}

fn summarize_error(stderr: &str, stdout: &str, status: ExitStatus) -> String {
    let source = if !stderr.trim().is_empty() {
        stderr
    } else {
        stdout
    };
    let lines: Vec<&str> = source
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if let Some(fatal) = lines
        .iter()
        .rev()
        .find(|l| l.contains("FATAL") || l.contains("ERROR") || l.contains("error"))
    {
        (*fatal).to_owned()
    } else if let Some(last) = lines.last() {
        (*last).to_owned()
    } else {
        format!("exited with {status}")
    }
}

async fn spawn_and_probe(
    binary: &Path,
    active_config_path: &Path,
    working_dir: &Path,
    api_url: &str,
    api_secret: &str,
) -> Result<SpawnedChild, String> {
    let mut child = Command::new(binary)
        .arg("run")
        .arg("-c")
        .arg(active_config_path)
        .arg("-D")
        .arg(working_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to spawn `{}`: {e}", binary.display()))?;

    let pid = child.id().unwrap_or(0);
    let stderr_tail = Arc::new(StdMutex::new(VecDeque::<String>::with_capacity(
        STDERR_RING_LIMIT,
    )));

    if let Some(stdout) = child.stdout.take() {
        let buf = Arc::clone(&stderr_tail);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                push_ring(&buf, line);
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let buf = Arc::clone(&stderr_tail);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                push_ring(&buf, line);
            }
        });
    }

    let deadline = Instant::now() + HEALTH_PROBE_TIMEOUT;

    loop {
        if let Ok(Some(exit_status)) = child.try_wait() {
            // Allow pipe reader tasks a brief moment to capture final stderr lines.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let tail = format_stderr_tail(&stderr_tail);
            return Err(if tail.is_empty() {
                format!("sing-box exited early during startup with {exit_status}")
            } else {
                format!("sing-box exited early ({exit_status}): {tail}")
            });
        }

        let last_probe_err = match InstanceClient::connect(api_url, api_secret).await {
            Ok(mut client) => match client.get_version().await {
                Ok(_) => {
                    return Ok(SpawnedChild {
                        child,
                        pid,
                        stderr_tail,
                    });
                }
                Err(err) => err.to_string(),
            },
            Err(err) => err.to_string(),
        };

        if Instant::now() >= deadline {
            graceful_kill_child(&mut child).await;
            let tail = format_stderr_tail(&stderr_tail);
            return Err(if tail.is_empty() {
                format!(
                    "timed out waiting for sing-box API health probe ({last_probe_err})"
                )
            } else {
                format!(
                    "timed out waiting for sing-box API health probe ({last_probe_err}); stderr: {tail}"
                )
            });
        }

        tokio::time::sleep(HEALTH_PROBE_INTERVAL).await;
    }
}

fn push_ring(ring: &Arc<StdMutex<VecDeque<String>>>, line: String) {
    if let Ok(mut guard) = ring.lock() {
        if guard.len() >= STDERR_RING_LIMIT {
            guard.pop_front();
        }
        guard.push_back(line);
    }
}

fn format_stderr_tail(ring: &Arc<StdMutex<VecDeque<String>>>) -> String {
    let Ok(guard) = ring.lock() else {
        return String::new();
    };
    let tail: Vec<&str> = guard
        .iter()
        .rev()
        .take(8)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    tail.join(" | ")
}

async fn graceful_kill_child(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            // SAFETY: sending POSIX SIGTERM (15) to our own live child PID.
            unsafe {
                let _ = kill(pid as i32, 15);
            }
            if tokio::time::timeout(GRACEFUL_STOP_TIMEOUT, child.wait())
                .await
                .is_ok()
            {
                return;
            }
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    #[cfg(not(unix))]
    {
        let _ = GRACEFUL_STOP_TIMEOUT;
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbx_proto::sbxd::ServiceInstallStatus;

    struct MockPlatform {
        state: StdMutex<SystemProxyState>,
        calls: StdMutex<Vec<bool>>,
    }

    impl MockPlatform {
        fn new() -> Self {
            Self {
                state: StdMutex::new(SystemProxyState {
                    supported: true,
                    enabled: false,
                    host: String::new(),
                    port: 0,
                    bypass_domains: Vec::new(),
                    backend: "mock".to_owned(),
                }),
                calls: StdMutex::new(Vec::new()),
            }
        }
    }

    impl PlatformOps for MockPlatform {
        fn get_system_proxy(&self) -> SystemProxyState {
            self.state.lock().unwrap().clone()
        }

        fn set_system_proxy(
            &self,
            req: &SetSystemProxyRequest,
        ) -> Result<SystemProxyState, String> {
            self.calls.lock().unwrap().push(req.enabled);
            let mut st = self.state.lock().unwrap();
            st.enabled = req.enabled;
            if req.enabled {
                st.host = req.host.clone();
                st.port = req.port;
                st.bypass_domains = req.bypass_domains.clone();
            }
            Ok(st.clone())
        }

        fn get_service_install_status(&self) -> ServiceInstallStatus {
            ServiceInstallStatus {
                supported: false,
                installed: false,
                running: false,
                backend: "mock".to_owned(),
                detail: String::new(),
            }
        }
    }

    #[test]
    fn privileged_config_sanitizer_rejects_unsafe_paths_and_non_loopback_api() {
        let bad_log = json!({
            "log": { "output": "/etc/passwd" }
        })
        .to_string();
        assert!(
            sanitize_privileged_config(&bad_log).is_err(),
            "/etc/passwd in log.output must be rejected"
        );

        let bad_log_traversal = json!({
            "log": { "output": "../../etc/cron.d/pwn" }
        })
        .to_string();
        assert!(sanitize_privileged_config(&bad_log_traversal).is_err());

        let bad_cache = json!({
            "experimental": { "cache_file": { "path": "/tmp/cache.db" } }
        })
        .to_string();
        assert!(sanitize_privileged_config(&bad_cache).is_err());

        let bad_ruleset = json!({
            "route": {
                "rule_set": [
                    { "type": "local", "tag": "geo", "path": "../evil.srs" }
                ]
            }
        })
        .to_string();
        assert!(sanitize_privileged_config(&bad_ruleset).is_err());

        let bad_cert = json!({
            "inbounds": [
                {
                    "type": "mixed",
                    "tls": { "certificate_path": "/etc/ssl/cert.pem" }
                }
            ]
        })
        .to_string();
        assert!(sanitize_privileged_config(&bad_cert).is_err());

        let bad_key = json!({
            "outbounds": [
                {
                    "type": "direct",
                    "tls": { "key_path": "../../etc/shadow" }
                }
            ]
        })
        .to_string();
        assert!(sanitize_privileged_config(&bad_key).is_err());

        for bad_api in [
            json!({ "services": [{ "type": "api", "listen": "0.0.0.0", "listen_port": 9090 }] }),
            json!({ "services": [{ "type": "api", "listen": "::", "listen_port": 9090 }] }),
            json!({ "services": [{ "type": "api", "listen": "192.168.1.10", "listen_port": 9090 }] }),
            json!({ "services": [{ "type": "api", "listen_port": 9090 }] }),
        ] {
            assert!(
                sanitize_privileged_config(&bad_api.to_string()).is_err(),
                "non-loopback api must be rejected: {bad_api}"
            );
        }

        let valid_priv = json!({
            "log": { "level": "info", "output": "logs/sing-box.log" },
            "experimental": { "cache_file": { "enabled": true, "path": "cache.db" } },
            "route": {
                "rule_set": [
                    { "type": "local", "tag": "geo", "path": "rules/geo.srs" }
                ]
            },
            "inbounds": [
                {
                    "type": "mixed",
                    "tls": {
                        "certificate_path": "certs/cert.pem",
                        "key_path": "certs/key.pem"
                    }
                }
            ],
            "services": [
                { "type": "api", "listen": "127.0.0.1", "listen_port": 9090 },
                { "type": "api", "listen": "::1", "listen_port": 9091 }
            ]
        })
        .to_string();
        assert!(
            sanitize_privileged_config(&valid_priv).is_ok(),
            "safe relative paths and loopback api should pass"
        );
    }

    #[tokio::test]
    async fn set_system_proxy_is_cleared_automatically_on_stop_instance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let binaries = Arc::new(
            BinaryManager::new(
                dir.path().join("state"),
                dir.path().join("bins"),
                false,
                Vec::new(),
                None,
            )
            .expect("binary manager"),
        );
        let mock_platform = Arc::new(MockPlatform::new());
        let supervisor = Supervisor::new(
            dir.path().join("state"),
            binaries,
            mock_platform.clone(),
        );

        let proxy_state = supervisor
            .set_system_proxy(SetSystemProxyRequest {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 7890,
                bypass_domains: vec!["localhost".to_owned()],
            })
            .await
            .expect("set_system_proxy");
        assert!(proxy_state.enabled);
        assert!(supervisor.current_state().system_proxy_enabled);
        assert!(mock_platform.get_system_proxy().enabled);

        let stop_resp = supervisor.stop_instance().await;
        assert!(stop_resp.ok);
        assert!(!supervisor.current_state().system_proxy_enabled);
        assert!(
            !mock_platform.get_system_proxy().enabled,
            "system proxy enabled via SetSystemProxy must be cleared on stop_instance"
        );
        assert_eq!(*mock_platform.calls.lock().unwrap(), vec![true, false]);
    }
}
