//! `sing-box` child-process supervisor with ephemeral loopback API injection,
//! pre-flight `sing-box check`, health probing, atomic rollback, crash recovery, and exit watching.

use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpListener};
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
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, oneshot, watch};

use crate::binaries::BinaryManager;
use crate::platform::{PlatformOps, validate_proxy_params};

const MANAGED_API_TAG: &str = "sbx-managed-api";
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const HEALTH_PROBE_INTERVAL: Duration = Duration::from_millis(100);
const CHECK_CONFIG_TIMEOUT: Duration = Duration::from_secs(15);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(3);
const ORPHAN_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const STDERR_RING_LIMIT: usize = 64;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn prctl(
        option: std::ffi::c_int,
        arg2: std::ffi::c_ulong,
        arg3: std::ffi::c_ulong,
        arg4: std::ffi::c_ulong,
        arg5: std::ffi::c_ulong,
    ) -> std::ffi::c_int;
    fn getpid() -> i32;
    fn getppid() -> i32;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedSystemProxyState {
    supported: bool,
    enabled: bool,
    host: String,
    port: u32,
    bypass_domains: Vec<String>,
    backend: String,
}

impl From<SystemProxyState> for SavedSystemProxyState {
    fn from(s: SystemProxyState) -> Self {
        Self {
            supported: s.supported,
            enabled: s.enabled,
            host: s.host,
            port: s.port,
            bypass_domains: s.bypass_domains,
            backend: s.backend,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManagedProxyRecord {
    taken_over_at_unix_ms: i64,
    applied_host: String,
    applied_port: u32,
    previous: SavedSystemProxyState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstancePidRecord {
    pid: u32,
    binary_path: String,
    #[serde(default)]
    linux_starttime_ticks: Option<u64>,
    #[serde(default)]
    windows_creation_filetime: Option<u64>,
    spawned_at_unix_ms: i64,
}

struct RunningHandle {
    generation: u64,
    pid: u32,
    stop_tx: Option<oneshot::Sender<()>>,
    done_rx: oneshot::Receiver<()>,
}

struct SpawnedChild {
    child: Child,
    pid: u32,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    #[cfg(target_os = "windows")]
    job_object: Option<crate::platform::windows::WindowsJobObject>,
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
    proxy_managed_by_daemon: Arc<StdMutex<bool>>,
    managed_proxy_record: Arc<StdMutex<Option<ManagedProxyRecord>>>,
    generation_seq: AtomicU64,
    probe_timeout: Duration,
    check_timeout: Duration,
}

impl Supervisor {
    pub fn new(
        state_dir: PathBuf,
        binaries: Arc<BinaryManager>,
        platform: Arc<dyn PlatformOps>,
    ) -> Arc<Self> {
        Self::new_with_timeouts(
            state_dir,
            binaries,
            platform,
            HEALTH_PROBE_TIMEOUT,
            CHECK_CONFIG_TIMEOUT,
        )
    }

    fn new_with_timeouts(
        state_dir: PathBuf,
        binaries: Arc<BinaryManager>,
        platform: Arc<dyn PlatformOps>,
        probe_timeout: Duration,
        check_timeout: Duration,
    ) -> Arc<Self> {
        let runtime_dir = state_dir.join("runtime");

        // R-7: Reconcile and terminate any verified orphan sing-box process from a prior crash/SIGKILL.
        reconcile_orphan_instance(&runtime_dir);
        remove_regular_file_if_present(&runtime_dir.join("active.json"));

        // R-5: Recover any dead system proxy left behind by a prior crash/SIGKILL.
        let (initial_proxy_managed, initial_proxy_record) =
            reconcile_stale_managed_proxy(&runtime_dir, platform.as_ref());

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
            proxy_managed_by_daemon: Arc::new(StdMutex::new(initial_proxy_managed)),
            managed_proxy_record: Arc::new(StdMutex::new(initial_proxy_record)),
            generation_seq: AtomicU64::new(0),
            probe_timeout,
            check_timeout,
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

    /// Configures OS system proxy inside a cancellation-safe background task under `op_lock`,
    /// persisting `runtime/managed_proxy.json` BEFORE enabling and syncing `last_good` for rollback.
    pub async fn set_system_proxy(
        self: &Arc<Self>,
        req: SetSystemProxyRequest,
    ) -> Result<SystemProxyState, String> {
        let sup = Arc::clone(self);
        tokio::spawn(async move {
            let _guard = sup.op_lock.lock().await;
            let state = if req.enabled {
                let host = if req.host.trim().is_empty() {
                    "127.0.0.1"
                } else {
                    req.host.trim()
                };
                sup.enable_daemon_system_proxy(host, req.port, &req.bypass_domains)
                    .await?
            } else {
                sup.disable_explicit_system_proxy().await?
            };

            // R-3: Synchronously update `last_good` so a subsequent failed ReloadInstance rollback
            // restores the user's latest system proxy intent rather than stale startup state.
            if let Some(ref mut good) = *sup.last_good.lock().await {
                good.request.enable_system_proxy = state.enabled;
                if req.enabled {
                    let effective_host = if req.host.trim().is_empty() {
                        "127.0.0.1".to_owned()
                    } else {
                        req.host.trim().to_owned()
                    };
                    good.request.system_proxy_host = effective_host;
                    good.request.system_proxy_port = req.port;
                    good.request.bypass_domains = req.bypass_domains.clone();
                }
            }

            sup.set_system_proxy_flag(state.enabled);
            Ok(state)
        })
        .await
        .map_err(|e| format!("system proxy task panicked: {e}"))?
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

    fn managed_proxy_path(&self) -> PathBuf {
        self.runtime_dir().join("managed_proxy.json")
    }

    fn instance_pid_path(&self) -> PathBuf {
        self.runtime_dir().join("instance_pid.json")
    }

    fn remove_active_config_file(&self) {
        remove_regular_file_if_present(&self.active_config_path());
    }

    fn remove_instance_pid_file(&self, expected_pid: Option<u32>) {
        let pid_path = self.instance_pid_path();
        if let Some(expected) = expected_pid
            && let Ok(raw) = std::fs::read_to_string(&pid_path)
            && let Ok(rec) = serde_json::from_str::<InstancePidRecord>(&raw)
            && rec.pid != expected
        {
            return;
        }
        remove_regular_file_if_present(&pid_path);
    }

    /// Runs `<active_binary> check` on `compiled_json` without affecting any running instance.
    pub async fn check_config(&self, compiled_json: &str) -> CheckConfigResponse {
        if let Err(err) = sanitize_unprivileged_config(compiled_json) {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: err,
            };
        }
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

        run_sing_box_check_with_timeout(
            &binary,
            &runtime_dir,
            compiled_json,
            self.binaries.privileged(),
            self.check_timeout,
        )
        .await
    }

    /// Starts a `sing-box` instance inside a cancellation-safe task owned by `Arc<Supervisor>`.
    pub async fn start_instance(
        self: &Arc<Self>,
        req: StartInstanceRequest,
    ) -> InstanceActionResponse {
        let sup = Arc::clone(self);
        match tokio::spawn(async move {
            let _guard = sup.op_lock.lock().await;
            sup.start_or_reload_locked(req, false).await
        })
        .await
        {
            Ok(resp) => resp,
            Err(err) => InstanceActionResponse {
                ok: false,
                message: format!("start_instance task panicked: {err}"),
                state: Some(self.current_state()),
            },
        }
    }

    /// Reloads a running `sing-box` instance inside a cancellation-safe task owned by `Arc<Supervisor>`.
    pub async fn reload_instance(
        self: &Arc<Self>,
        req: StartInstanceRequest,
    ) -> InstanceActionResponse {
        let sup = Arc::clone(self);
        match tokio::spawn(async move {
            let _guard = sup.op_lock.lock().await;
            sup.start_or_reload_locked(req, true).await
        })
        .await
        {
            Ok(resp) => resp,
            Err(err) => InstanceActionResponse {
                ok: false,
                message: format!("reload_instance task panicked: {err}"),
                state: Some(self.current_state()),
            },
        }
    }

    /// Stops any running instance inside a cancellation-safe task owned by `Arc<Supervisor>`,
    /// clearing managed system proxy, removing `active.json` & `instance_pid.json`, and resetting to `STOPPED`.
    pub async fn stop_instance(self: &Arc<Self>) -> InstanceActionResponse {
        let sup = Arc::clone(self);
        match tokio::spawn(async move {
            let _guard = sup.op_lock.lock().await;
            sup.stop_running_child().await;
            *sup.last_good.lock().await = None;
            sup.clear_managed_system_proxy().await;
            sup.clear_api_endpoint();
            sup.remove_active_config_file();
            sup.remove_instance_pid_file(None);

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
            sup.publish_state(state.clone());

            InstanceActionResponse {
                ok: true,
                message: "instance stopped".to_owned(),
                state: Some(state),
            }
        })
        .await
        {
            Ok(resp) => resp,
            Err(err) => InstanceActionResponse {
                ok: false,
                message: format!("stop_instance task panicked: {err}"),
                state: Some(self.current_state()),
            },
        }
    }

    /// Called on daemon shutdown (`SIGINT` / `SIGTERM`).
    pub async fn shutdown(self: &Arc<Self>) {
        let _ = self.stop_instance().await;
        self.remove_active_config_file();
        self.remove_instance_pid_file(None);
    }

    async fn start_or_reload_locked(
        self: &Arc<Self>,
        req: StartInstanceRequest,
        is_reload: bool,
    ) -> InstanceActionResponse {
        if let Err(err) = sanitize_unprivileged_config(&req.compiled_json) {
            let state = self.current_state();
            return InstanceActionResponse {
                ok: false,
                message: err,
                state: Some(state),
            };
        }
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

        // 2. Pre-flight `<binary> check -c <candidate> -D <runtime_dir>` BEFORE stopping any live instance.
        let check = run_sing_box_check_with_timeout(
            &binary,
            &runtime_dir,
            &check_prepared.json_text,
            self.binaries.privileged(),
            self.check_timeout,
        )
        .await;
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
        // re-verify binary allowlist, write `active.json` (0o600 / restricted DACL), and spawn + probe.
        let spawn_result = match inject_managed_api(&req.compiled_json) {
            Ok(prepared) => self
                .write_spawn_and_probe(&binary, &prepared)
                .await
                .map(|spawned| (spawned, prepared)),
            Err(err) => Err(format!("failed to prepare runtime config: {err}")),
        };

        match spawn_result {
            Ok((spawned, prepared)) => {
                let mut stored_req = req.clone();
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
                stored_req.enable_system_proxy = state.system_proxy_enabled;
                *self.last_good.lock().await = Some(GoodConfig {
                    request: stored_req,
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
                    let rollback_prep = sanitize_unprivileged_config(&prev.request.compiled_json)
                        .and_then(|()| {
                            if self.binaries.privileged() {
                                sanitize_privileged_config(&prev.request.compiled_json)
                            } else {
                                Ok(())
                            }
                        })
                        .and_then(|()| inject_managed_api(&prev.request.compiled_json));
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
                                    self.remove_instance_pid_file(None);
                                    let combined = format!(
                                        "reload failed ({failure_cause}); rollback also failed ({rb_err})"
                                    );
                                    let state = failed_state(
                                        &req.profile_id,
                                        &compiled_hash,
                                        combined.clone(),
                                    );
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
                            self.remove_instance_pid_file(None);
                            let combined = format!(
                                "reload failed ({failure_cause}); rollback prepare failed ({prep_err})"
                            );
                            let state =
                                failed_state(&req.profile_id, &compiled_hash, combined.clone());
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
                self.remove_instance_pid_file(None);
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

        let privileged = self.binaries.privileged();
        let working_dir = self.runtime_dir();
        ensure_secure_runtime_dir(&working_dir, privileged)?;

        let active_path = self.active_config_path();
        write_secret_file(&active_path, &prepared.json_text, privileged).map_err(|e| {
            format!(
                "failed to write active config `{}`: {e}",
                active_path.display()
            )
        })?;

        let pid_path = self.instance_pid_path();
        spawn_and_probe(
            binary,
            &active_path,
            &working_dir,
            &pid_path,
            privileged,
            &prepared.api_url,
            &prepared.api_secret,
            self.probe_timeout,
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
            pid,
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
        #[cfg(target_os = "windows")]
        let job_object = spawned.job_object;

        tokio::spawn(async move {
            #[cfg(target_os = "windows")]
            let _job_keepalive = job_object;
            let unexpected_exit = tokio::select! {
                res = child.wait() => Some(res),
                _ = &mut stop_rx => {
                    graceful_kill_child(&mut child).await;
                    None
                }
            };
            let _ = done_tx.send(());
            if let Some(status_res) = unexpected_exit {
                sup.handle_unexpected_exit(generation, pid, status_res, stderr_tail)
                    .await;
            }
        });

        state
    }

    async fn stop_running_child(&self) {
        let handle = self.running.lock().await.take();
        if let Some(mut h) = handle {
            let stopped_pid = h.pid;
            if let Some(tx) = h.stop_tx.take() {
                let _ = tx.send(());
            }
            let _ = h.done_rx.await;
            self.remove_instance_pid_file(Some(stopped_pid));
        }
    }

    async fn handle_unexpected_exit(
        &self,
        generation: u64,
        exited_pid: u32,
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
        self.remove_instance_pid_file(Some(exited_pid));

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

    async fn enable_daemon_system_proxy(
        &self,
        host: &str,
        port: u32,
        bypass_domains: &[String],
    ) -> Result<SystemProxyState, String> {
        let trimmed_host = host.trim();
        validate_proxy_params(trimmed_host, port, bypass_domains)
            .map_err(|e| e.to_string())?;

        let privileged = self.binaries.privileged();
        let runtime_dir = self.runtime_dir();
        ensure_secure_runtime_dir(&runtime_dir, privileged)?;

        let managed_proxy_path = self.managed_proxy_path();
        let platform = Arc::clone(&self.platform);
        let managed_flag = Arc::clone(&self.proxy_managed_by_daemon);
        let record_slot = Arc::clone(&self.managed_proxy_record);
        let proxy_req = SetSystemProxyRequest {
            enabled: true,
            host: trimmed_host.to_owned(),
            port,
            bypass_domains: bypass_domains.to_vec(),
        };

        tokio::task::spawn_blocking(move || {
            let existing_record = record_slot.lock().ok().and_then(|g| g.clone());
            let was_already_managed = managed_flag.lock().map(|g| *g).unwrap_or(false)
                || existing_record.is_some();

            let previous = match existing_record {
                Some(existing) => existing.previous,
                None => SavedSystemProxyState::from(platform.get_system_proxy()),
            };

            let record = ManagedProxyRecord {
                taken_over_at_unix_ms: now_unix_ms(),
                applied_host: proxy_req.host.clone(),
                applied_port: proxy_req.port,
                previous,
            };

            let record_json = serde_json::to_string_pretty(&record)
                .map_err(|e| format!("failed to serialize managed_proxy.json: {e}"))?;

            // R-2 & R-5: Persist `managed_proxy.json` and mark `proxy_managed_by_daemon = true`
            // atomically BEFORE executing the OS proxy enable call.
            write_secret_file(&managed_proxy_path, &record_json, privileged).map_err(|e| {
                format!(
                    "failed to persist `{}` before enabling system proxy: {e}",
                    managed_proxy_path.display()
                )
            })?;
            if let Ok(mut g) = managed_flag.lock() {
                *g = true;
            }
            if let Ok(mut g) = record_slot.lock() {
                *g = Some(record);
            }

            match platform.set_system_proxy(&proxy_req) {
                Ok(state) => {
                    if !state.enabled {
                        if let Ok(mut g) = managed_flag.lock() {
                            *g = false;
                        }
                        if let Ok(mut g) = record_slot.lock() {
                            *g = None;
                        }
                        remove_regular_file_if_present(&managed_proxy_path);
                    }
                    Ok(state)
                }
                Err(err) => {
                    if !was_already_managed && !platform.get_system_proxy().enabled {
                        if let Ok(mut g) = managed_flag.lock() {
                            *g = false;
                        }
                        if let Ok(mut g) = record_slot.lock() {
                            *g = None;
                        }
                        remove_regular_file_if_present(&managed_proxy_path);
                    }
                    Err(err)
                }
            }
        })
        .await
        .map_err(|e| format!("system proxy task failed: {e}"))?
    }

    async fn disable_explicit_system_proxy(&self) -> Result<SystemProxyState, String> {
        let platform = Arc::clone(&self.platform);
        let managed_flag = Arc::clone(&self.proxy_managed_by_daemon);
        let record_slot = Arc::clone(&self.managed_proxy_record);
        let managed_proxy_path = self.managed_proxy_path();

        tokio::task::spawn_blocking(move || {
            let disable_req = SetSystemProxyRequest {
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
            };
            let state = platform.set_system_proxy(&disable_req)?;
            if let Ok(mut g) = managed_flag.lock() {
                *g = false;
            }
            if let Ok(mut g) = record_slot.lock() {
                *g = None;
            }
            remove_regular_file_if_present(&managed_proxy_path);
            Ok(state)
        })
        .await
        .map_err(|e| format!("system proxy task failed: {e}"))?
    }

    async fn apply_instance_system_proxy(&self, req: &StartInstanceRequest) -> bool {
        if req.enable_system_proxy {
            let trimmed_host = req.system_proxy_host.trim();
            if trimmed_host.is_empty()
                || req.system_proxy_port == 0
                || req.system_proxy_port > u16::MAX as u32
            {
                tracing::warn!(
                    host = %req.system_proxy_host,
                    port = req.system_proxy_port,
                    "skipping system proxy enable because host is empty or port is invalid; clearing any prior managed proxy"
                );
                self.clear_managed_system_proxy().await;
                return false;
            }

            match self
                .enable_daemon_system_proxy(
                    trimmed_host,
                    req.system_proxy_port,
                    &req.bypass_domains,
                )
                .await
            {
                Ok(state) => state.enabled,
                Err(err) => {
                    tracing::warn!(error = %err, "failed to enable system proxy for instance");
                    false
                }
            }
        } else {
            self.clear_managed_system_proxy().await;
            false
        }
    }

    async fn clear_managed_system_proxy(&self) {
        let managed_proxy_path = self.managed_proxy_path();
        let in_mem_managed = self
            .proxy_managed_by_daemon
            .lock()
            .map(|g| *g)
            .unwrap_or(false);
        if !in_mem_managed && !managed_proxy_path.exists() {
            return;
        }

        let platform = Arc::clone(&self.platform);
        let managed_flag = Arc::clone(&self.proxy_managed_by_daemon);
        let record_slot = Arc::clone(&self.managed_proxy_record);

        let _ = tokio::task::spawn_blocking(move || {
            let record = record_slot
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .or_else(|| read_managed_proxy_record(&managed_proxy_path));

            let restore_req = build_restore_proxy_request(record.as_ref());
            match platform.set_system_proxy(&restore_req) {
                Ok(_) => {
                    if let Ok(mut g) = managed_flag.lock() {
                        *g = false;
                    }
                    if let Ok(mut g) = record_slot.lock() {
                        *g = None;
                    }
                    remove_regular_file_if_present(&managed_proxy_path);
                }
                Err(err) => {
                    if !platform.get_system_proxy().supported {
                        if let Ok(mut g) = managed_flag.lock() {
                            *g = false;
                        }
                        if let Ok(mut g) = record_slot.lock() {
                            *g = None;
                        }
                        remove_regular_file_if_present(&managed_proxy_path);
                    } else {
                        tracing::warn!(
                            error = %err,
                            "failed to restore/clear daemon-managed system proxy; retaining managed_proxy.json for retry"
                        );
                    }
                }
            }
        })
        .await;
    }
}

fn read_managed_proxy_record(path: &Path) -> Option<ManagedProxyRecord> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<ManagedProxyRecord>(&raw).ok()
}

fn build_restore_proxy_request(record: Option<&ManagedProxyRecord>) -> SetSystemProxyRequest {
    if let Some(rec) = record
        && rec.previous.enabled
        && !rec.previous.host.trim().is_empty()
        && rec.previous.port > 0
        && rec.previous.port <= u16::MAX as u32
        && (rec.previous.host.trim() != rec.applied_host.trim()
            || rec.previous.port != rec.applied_port)
    {
        return SetSystemProxyRequest {
            enabled: true,
            host: rec.previous.host.trim().to_owned(),
            port: rec.previous.port,
            bypass_domains: rec.previous.bypass_domains.clone(),
        };
    }

    SetSystemProxyRequest {
        enabled: false,
        host: String::new(),
        port: 0,
        bypass_domains: Vec::new(),
    }
}

fn reconcile_stale_managed_proxy(
    runtime_dir: &Path,
    platform: &dyn PlatformOps,
) -> (bool, Option<ManagedProxyRecord>) {
    let managed_proxy_path = runtime_dir.join("managed_proxy.json");
    let Ok(meta) = std::fs::symlink_metadata(&managed_proxy_path) else {
        return (false, None);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return (false, None);
    }

    let parsed = read_managed_proxy_record(&managed_proxy_path);
    let restore_req = build_restore_proxy_request(parsed.as_ref());
    match platform.set_system_proxy(&restore_req) {
        Ok(_) => {
            tracing::info!(
                restored_enabled = restore_req.enabled,
                "recovered residual daemon-managed system proxy from prior session"
            );
            remove_regular_file_if_present(&managed_proxy_path);
            (false, None)
        }
        Err(err) => {
            if !platform.get_system_proxy().supported {
                remove_regular_file_if_present(&managed_proxy_path);
                (false, None)
            } else {
                tracing::warn!(
                    error = %err,
                    "failed to recover residual system proxy at startup; retaining managed_proxy.json for retry"
                );
                (true, parsed)
            }
        }
    }
}

fn remove_regular_file_if_present(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_file()
    {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat_starttime_and_state(stat_text: &str) -> Option<(char, u64)> {
    // `/proc/<pid>/stat`: `<pid> (<comm>) <state> <ppid> ...` where `<comm>` can contain spaces
    // and nested parentheses; find the LAST `')'` before splitting fields 3..N.
    let close_paren = stat_text.rfind(')')?;
    let after_comm = stat_text.get(close_paren + 1..)?.trim_start();
    let mut fields = after_comm.split_whitespace();
    let state_char = fields.next()?.chars().next()?;
    // Field 3 was consumed above (`state`), so field 22 (`starttime`) is 18 advances further
    // (`nth(18)` -> 19th item after `)`).
    let starttime_raw = fields.nth(18)?;
    let starttime_ticks = starttime_raw.parse::<u64>().ok()?;
    Some((state_char, starttime_ticks))
}

#[cfg(target_os = "linux")]
fn read_linux_proc_stat(pid: u32) -> Option<(char, u64)> {
    let stat_path = format!("/proc/{pid}/stat");
    let raw = std::fs::read_to_string(stat_path).ok()?;
    parse_linux_proc_stat_starttime_and_state(&raw)
}

#[cfg(target_os = "linux")]
fn verify_linux_orphan_matches(pid: u32, record: &InstancePidRecord) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    let Some((state_char, actual_ticks)) = read_linux_proc_stat(pid) else {
        return false;
    };
    if matches!(state_char, 'Z' | 'X') {
        return false;
    }
    if let Some(expected_ticks) = record.linux_starttime_ticks {
        return actual_ticks == expected_ticks;
    }

    // Fallback if starttime ticks were omitted: require `/proc/<pid>/exe` or `/proc/<pid>/cmdline`
    // to match the recorded `sing-box` binary path.
    if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
        let exe_str = exe.to_string_lossy();
        if (!record.binary_path.is_empty() && exe_str == record.binary_path)
            || exe.file_name().is_some_and(|n| n == "sing-box")
        {
            return true;
        }
    }
    if let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let text = String::from_utf8_lossy(&cmdline);
        if (!record.binary_path.is_empty() && text.contains(&record.binary_path))
            || text.contains("sing-box")
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn verify_macos_orphan_matches(pid: u32, record: &InstancePidRecord) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    // SAFETY: signal 0 probes process existence without delivering a signal.
    if unsafe { kill(pid as i32, 0) } != 0 {
        return false;
    }
    let Ok(out) = std::process::Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "args="])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let args = String::from_utf8_lossy(&out.stdout);
    (!record.binary_path.is_empty() && args.contains(&record.binary_path))
        || args.contains("sing-box")
}

fn build_instance_pid_record(pid: u32, binary: &Path) -> InstancePidRecord {
    #[cfg(target_os = "linux")]
    let linux_starttime_ticks = read_linux_proc_stat(pid).map(|(_, ticks)| ticks);
    #[cfg(not(target_os = "linux"))]
    let linux_starttime_ticks = None;

    #[cfg(target_os = "windows")]
    let windows_creation_filetime =
        crate::platform::windows::query_process_creation_and_image(pid).map(|(ct, _)| ct);
    #[cfg(not(target_os = "windows"))]
    let windows_creation_filetime = None;

    InstancePidRecord {
        pid,
        binary_path: binary.to_string_lossy().into_owned(),
        linux_starttime_ticks,
        windows_creation_filetime,
        spawned_at_unix_ms: now_unix_ms(),
    }
}

fn reconcile_orphan_instance(runtime_dir: &Path) {
    let pid_path = runtime_dir.join("instance_pid.json");
    let Ok(meta) = std::fs::symlink_metadata(&pid_path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }
    let Ok(raw) = std::fs::read_to_string(&pid_path) else {
        remove_regular_file_if_present(&pid_path);
        return;
    };
    let Ok(record) = serde_json::from_str::<InstancePidRecord>(&raw) else {
        remove_regular_file_if_present(&pid_path);
        return;
    };

    #[cfg(target_os = "linux")]
    {
        if verify_linux_orphan_matches(record.pid, &record) {
            tracing::warn!(
                pid = record.pid,
                binary = %record.binary_path,
                "terminating verified orphan sing-box instance from prior daemon run"
            );
            // SAFETY: verified PID and `/proc/<pid>/stat` starttime match our orphaned child.
            unsafe {
                let _ = kill(record.pid as i32, 15);
            }
            let deadline = Instant::now() + ORPHAN_STOP_TIMEOUT;
            while Instant::now() < deadline {
                if !verify_linux_orphan_matches(record.pid, &record) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if verify_linux_orphan_matches(record.pid, &record) {
                // SAFETY: verified orphan did not exit within grace timeout; escalate to SIGKILL (9).
                unsafe {
                    let _ = kill(record.pid as i32, 9);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if verify_macos_orphan_matches(record.pid, &record) {
            tracing::warn!(
                pid = record.pid,
                binary = %record.binary_path,
                "terminating verified orphan sing-box instance from prior daemon run"
            );
            // SAFETY: verified PID command line matches sing-box.
            unsafe {
                let _ = kill(record.pid as i32, 15);
            }
            let deadline = Instant::now() + ORPHAN_STOP_TIMEOUT;
            while Instant::now() < deadline {
                if !verify_macos_orphan_matches(record.pid, &record) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if verify_macos_orphan_matches(record.pid, &record) {
                // SAFETY: verified orphan did not exit within grace timeout; escalate to SIGKILL (9).
                unsafe {
                    let _ = kill(record.pid as i32, 9);
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::terminate_verified_orphan_process(
            record.pid,
            record.windows_creation_filetime,
            &record.binary_path,
            ORPHAN_STOP_TIMEOUT.as_millis() as u32,
        );
    }

    remove_regular_file_if_present(&pid_path);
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

/// Validates a `sing-box` config even in unprivileged user mode (S-3), rejecting any external
/// command-execution directives (`executable_path`, `extra_args`, `wrapper_path`, and `outbounds[type=tor]`)
/// before invoking `sing-box check` or `sing-box run`.
pub fn sanitize_unprivileged_config(compiled_json: &str) -> Result<(), String> {
    let root: Value = serde_json::from_str(compiled_json)
        .map_err(|e| format!("compiled config is not valid JSON: {e}"))?;
    let Some(obj) = root.as_object() else {
        return Err("compiled config root must be a JSON object".to_owned());
    };
    validate_no_external_execution(obj, &root)
}

/// Sanitizes a compiled `sing-box` config before running under privileged mode (S-1).
///
/// Enforces:
/// - complete prohibition of `outbounds[type=tor]` and any external execution field anywhere in the JSON tree
///   (`executable_path`, `extra_args`, `wrapper_path`, including under `csd`/`hip`/`tncc`);
/// - `validate_privileged_relative_path` on EVERY field ending in `_path` or `_directory`, plus `log.output`,
///   `experimental.cache_file.path`, `route.rule_set[*].path`, and `experimental.clash_api.external_ui`;
/// - rejection of `experimental.clash_api.external_ui_download_url`;
/// - loopback-only listen host AND non-empty `secret` on `experimental.clash_api.external_controller`,
///   `services[type=api]`, and `services[type=ssm-api]`.
pub fn sanitize_privileged_config(compiled_json: &str) -> Result<(), String> {
    let root: Value = serde_json::from_str(compiled_json)
        .map_err(|e| format!("compiled config is not valid JSON: {e}"))?;
    let Some(obj) = root.as_object() else {
        return Err("compiled config root must be a JSON object".to_owned());
    };

    validate_no_external_execution(obj, &root)?;

    if let Some(log_val) = obj
        .get("log")
        .and_then(Value::as_object)
        .and_then(|l| l.get("output"))
        && !log_val.is_null()
    {
        let log_output = log_val
            .as_str()
            .ok_or_else(|| "privileged mode requires `log.output` to be a string".to_owned())?;
        validate_privileged_relative_path("log.output", log_output)?;
    }

    if let Some(exp) = obj.get("experimental").and_then(Value::as_object) {
        if let Some(cache_path_val) = exp
            .get("cache_file")
            .and_then(Value::as_object)
            .and_then(|c| c.get("path"))
            && !cache_path_val.is_null()
        {
            let cache_path = cache_path_val.as_str().ok_or_else(|| {
                "privileged mode requires `experimental.cache_file.path` to be a string".to_owned()
            })?;
            validate_privileged_relative_path("experimental.cache_file.path", cache_path)?;
        }

        if let Some(clash_api) = exp.get("clash_api").and_then(Value::as_object) {
            if let Some(dl_url) = clash_api.get("external_ui_download_url")
                && !dl_url.is_null()
            {
                return Err(
                    "privileged mode rejects `experimental.clash_api.external_ui_download_url`"
                        .to_owned(),
                );
            }

            if let Some(ext_ui_val) = clash_api.get("external_ui")
                && !ext_ui_val.is_null()
            {
                let ext_ui = ext_ui_val.as_str().ok_or_else(|| {
                    "privileged mode requires `experimental.clash_api.external_ui` to be a string"
                        .to_owned()
                })?;
                validate_privileged_relative_path("experimental.clash_api.external_ui", ext_ui)?;
            }

            if let Some(ec_val) = clash_api.get("external_controller")
                && !ec_val.is_null()
            {
                let ec = ec_val.as_str().ok_or_else(|| {
                    "privileged mode requires `experimental.clash_api.external_controller` to be a string"
                        .to_owned()
                })?;
                let trimmed_ec = ec.trim();
                if !trimmed_ec.is_empty() {
                    if !is_loopback_controller_addr(trimmed_ec) {
                        return Err(format!(
                            "privileged mode rejects non-loopback `experimental.clash_api.external_controller` `{ec}`"
                        ));
                    }
                    let secret = clash_api
                        .get("secret")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if secret.trim().is_empty() {
                        return Err(
                            "privileged mode requires a non-empty `experimental.clash_api.secret` when `external_controller` is set"
                                .to_owned(),
                        );
                    }
                }
            }
        }
    }

    if let Some(rule_sets) = obj
        .get("route")
        .and_then(Value::as_object)
        .and_then(|r| r.get("rule_set"))
        .and_then(Value::as_array)
    {
        for (idx, rs) in rule_sets.iter().enumerate() {
            if let Some(p_val) = rs.get("path")
                && !p_val.is_null()
            {
                let p = p_val.as_str().ok_or_else(|| {
                    format!("privileged mode requires `route.rule_set[{idx}].path` to be a string")
                })?;
                validate_privileged_relative_path(&format!("route.rule_set[{idx}].path"), p)?;
            }
        }
    }

    // Recursively validate every `*_path` and `*_directory` field at any depth.
    validate_recursive_privileged_paths(&root, "$")?;

    // Enforce loopback-only listen IP AND non-empty `secret` on `services[type=api]` and `services[type=ssm-api]`.
    // `sbx-core::compile_profile` emits a loopback placeholder `{ "type": "api", "tag": "sbx-managed-api",
    // "listen": "127.0.0.1", "listen_port": 0, "secret": "" }` which `inject_managed_api_with` replaces
    // with an ephemeral port and 256-bit random secret before spawning `sing-box`.
    if let Some(services_val) = obj.get("services")
        && !services_val.is_null()
    {
        let services = services_val
            .as_array()
            .ok_or_else(|| "top-level `services` field must be a JSON array".to_owned())?;
        for (idx, svc) in services.iter().enumerate() {
            let svc_type = svc.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(svc_type, "api" | "ssm-api") {
                let listen = svc.get("listen").and_then(Value::as_str).unwrap_or("");
                let parsed_ip = listen.trim().parse::<IpAddr>().ok();
                if !parsed_ip.is_some_and(|ip| ip.is_loopback()) {
                    return Err(format!(
                        "privileged mode rejects non-loopback services[{idx}] (type={svc_type}) listen `{listen}`"
                    ));
                }
                let is_managed_api_placeholder = svc_type == "api"
                    && svc.get("tag").and_then(Value::as_str) == Some(MANAGED_API_TAG);
                let secret = svc.get("secret").and_then(Value::as_str).unwrap_or("");
                if !is_managed_api_placeholder && secret.trim().is_empty() {
                    return Err(format!(
                        "privileged mode requires non-empty `secret` on services[{idx}] (type={svc_type})"
                    ));
                }
            }
        }
    }

    Ok(())
}

fn validate_no_external_execution(
    root_obj: &serde_json::Map<String, Value>,
    root_val: &Value,
) -> Result<(), String> {
    if let Some(outbounds) = root_obj.get("outbounds").and_then(Value::as_array) {
        for (idx, ob) in outbounds.iter().enumerate() {
            if ob
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("tor"))
            {
                return Err(format!(
                    "external process outbound `outbounds[{idx}]` (type=tor) is forbidden"
                ));
            }
        }
    }
    reject_recursive_execution_fields(root_val, "$")
}

fn reject_recursive_execution_fields(val: &Value, path_prefix: &str) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_path = format!("{path_prefix}.{k}");
                if matches!(
                    k.as_str(),
                    "executable_path" | "extra_args" | "wrapper_path"
                ) {
                    return Err(format!(
                        "external command execution field `{next_path}` is forbidden"
                    ));
                }
                reject_recursive_execution_fields(v, &next_path)?;
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                reject_recursive_execution_fields(item, &format!("{path_prefix}[{i}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn is_loopback_controller_addr(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    if let Some((host, port_str)) = addr.rsplit_once(':')
        && port_str.parse::<u16>().is_ok()
    {
        let trimmed_host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if trimmed_host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
            return ip.is_loopback();
        }
    }
    false
}

fn validate_privileged_relative_path(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.contains('\0') {
        return Err(format!("privileged mode rejects NUL byte in `{field}`"));
    }
    if raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\") {
        return Err(format!(
            "privileged mode rejects home-directory path `{raw}` in `{field}`"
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

fn validate_recursive_privileged_paths(val: &Value, path_prefix: &str) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_path = format!("{path_prefix}.{k}");
                if (k.ends_with("_path") || k.ends_with("_directory")) && !v.is_null() {
                    match v {
                        Value::String(s) => {
                            validate_privileged_relative_path(&next_path, s)?;
                        }
                        Value::Array(arr) => {
                            for (i, item) in arr.iter().enumerate() {
                                let elem_path = format!("{next_path}[{i}]");
                                let Some(s) = item.as_str() else {
                                    return Err(format!(
                                        "privileged mode requires `{elem_path}` to be a relative path string"
                                    ));
                                };
                                validate_privileged_relative_path(&elem_path, s)?;
                            }
                        }
                        _ => {
                            return Err(format!(
                                "privileged mode requires `{next_path}` to be a relative path string"
                            ));
                        }
                    }
                } else {
                    validate_recursive_privileged_paths(v, &next_path)?;
                }
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                validate_recursive_privileged_paths(item, &format!("{path_prefix}[{i}]"))?;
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
                .map_err(|e| {
                    format!(
                        "failed to create runtime dir `{}`: {e}",
                        runtime_dir.display()
                    )
                })?;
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
        std::fs::set_permissions(runtime_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| {
                format!(
                    "failed to set 0o700 on runtime dir `{}`: {e}",
                    runtime_dir.display()
                )
            },
        )?;
        let recheck = std::fs::symlink_metadata(runtime_dir).map_err(|e| {
            format!(
                "failed to re-stat runtime dir `{}`: {e}",
                runtime_dir.display()
            )
        })?;
        if recheck.file_type().is_symlink() || (recheck.permissions().mode() & 0o077) != 0 {
            return Err(format!(
                "runtime dir `{}` permissions are not restricted to 0o700",
                runtime_dir.display()
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        if privileged {
            crate::platform::windows::ensure_privileged_dir(runtime_dir)
        } else {
            std::fs::create_dir_all(runtime_dir).map_err(|e| {
                format!(
                    "failed to create runtime dir `{}`: {e}",
                    runtime_dir.display()
                )
            })?;
            crate::platform::windows::reject_reparse_points_along_path(runtime_dir)?;
            let meta = std::fs::symlink_metadata(runtime_dir).map_err(|e| {
                format!(
                    "failed to stat runtime dir `{}`: {e}",
                    runtime_dir.display()
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "refusing runtime dir `{}`: must be a real directory (not a symlink/junction)",
                    runtime_dir.display()
                ));
            }
            Ok(())
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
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

fn write_secret_file(path: &Path, content: &str, privileged: bool) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(target_os = "windows")]
    if privileged {
        crate::platform::windows::ensure_privileged_dir(parent)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    } else {
        std::fs::create_dir_all(parent)?;
        crate::platform::windows::reject_reparse_points_along_path(parent)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = privileged;
        std::fs::create_dir_all(parent)?;
    }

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
    #[cfg(target_os = "windows")]
    if privileged {
        crate::platform::windows::ensure_privileged_file(tmp.path())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    }

    tmp.as_file_mut().write_all(content.as_bytes())?;
    tmp.as_file_mut().flush()?;
    tmp.persist(path).map_err(|e| e.error)?;

    #[cfg(target_os = "windows")]
    if privileged {
        crate::platform::windows::ensure_privileged_file(path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
    }
    Ok(())
}

fn is_etxtbsy(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::ExecutableFileBusy || err.raw_os_error() == Some(26)
}

async fn spawn_tokio_retry_etxtbsy<F>(mut build_cmd: F) -> std::io::Result<Child>
where
    F: FnMut() -> Command,
{
    let mut attempts = 0u32;
    loop {
        let mut cmd = build_cmd();
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if is_etxtbsy(&err) && attempts < 30 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn run_sing_box_check_with_timeout(
    binary: &Path,
    runtime_dir: &Path,
    config_json: &str,
    privileged: bool,
    timeout: Duration,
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
        let _ = privileged;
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
    #[cfg(target_os = "windows")]
    if privileged
        && let Err(err) = crate::platform::windows::ensure_privileged_file(tmp.path())
    {
        return CheckConfigResponse {
            ok: false,
            stdout: String::new(),
            stderr: String::new(),
            error_summary: format!("failed to set temp check file DACL: {err}"),
        };
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = privileged;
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

    let tmp_path = tmp.path().to_path_buf();
    let child = match spawn_tokio_retry_etxtbsy(|| {
        let mut cmd = Command::new(binary);
        cmd.arg("check")
            .arg("-c")
            .arg(&tmp_path)
            .arg("-D")
            .arg(runtime_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd
    })
    .await
    {
        Ok(c) => c,
        Err(err) => {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!("failed to invoke `{}` check: {err}", binary.display()),
            };
        }
    };

    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(err)) => {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!("failed to wait on `{}` check: {err}", binary.display()),
            };
        }
        Err(_) => {
            return CheckConfigResponse {
                ok: false,
                stdout: String::new(),
                stderr: String::new(),
                error_summary: format!(
                    "`{}` check timed out after {:.1}s",
                    binary.display(),
                    timeout.as_secs_f64()
                ),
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

fn configure_child_platform_isolation(cmd: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        const PR_SET_PDEATHSIG: std::ffi::c_int = 1;
        const SIGTERM_NUM: std::ffi::c_ulong = 15;
        // SAFETY: `getpid` has no preconditions.
        let expected_ppid = unsafe { getpid() };
        // SAFETY: Closure runs between `fork` and `exec` and invokes only async-signal-safe
        // libc syscalls (`prctl`, `getppid`) with zero heap allocations or lock operations.
        unsafe {
            cmd.pre_exec(move || {
                if prctl(PR_SET_PDEATHSIG, SIGTERM_NUM, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if getppid() != expected_ppid {
                    return Err(std::io::Error::from_raw_os_error(32)); // EPIPE
                }
                Ok(())
            });
        }
    }
    #[cfg(target_os = "windows")]
    {
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = cmd;
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_and_probe(
    binary: &Path,
    active_config_path: &Path,
    working_dir: &Path,
    pid_path: &Path,
    privileged: bool,
    api_url: &str,
    api_secret: &str,
    probe_timeout: Duration,
) -> Result<SpawnedChild, String> {
    let mut child = spawn_tokio_retry_etxtbsy(|| {
        let mut cmd = Command::new(binary);
        cmd.arg("run")
            .arg("-c")
            .arg(active_config_path)
            .arg("-D")
            .arg(working_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        configure_child_platform_isolation(&mut cmd);
        cmd
    })
    .await
    .map_err(|e| format!("failed to spawn `{}`: {e}", binary.display()))?;

    #[cfg(target_os = "windows")]
    let job_object = {
        let raw_handle = child
            .raw_handle()
            .ok_or_else(|| "spawned child missing Windows process handle".to_owned())?;
        match crate::platform::windows::WindowsJobObject::create_kill_on_close_and_assign(
            raw_handle.cast(),
        ) {
            Ok(job) => Some(job),
            Err(err) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(format!(
                    "failed to assign sing-box.exe to kill-on-close Job Object: {err}"
                ));
            }
        }
    };

    let pid = child.id().unwrap_or(0);
    if pid > 0 {
        let record = build_instance_pid_record(pid, binary);
        if let Ok(json_text) = serde_json::to_string_pretty(&record)
            && let Err(err) = write_secret_file(pid_path, &json_text, privileged)
        {
            tracing::warn!(
                error = %err,
                path = %pid_path.display(),
                "failed to persist instance_pid.json"
            );
        }
    }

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

    let deadline = Instant::now() + probe_timeout;

    loop {
        if let Ok(Some(exit_status)) = child.try_wait() {
            remove_regular_file_if_present(pid_path);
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
                        #[cfg(target_os = "windows")]
                        job_object,
                    });
                }
                Err(err) => err.to_string(),
            },
            Err(err) => err.to_string(),
        };

        if Instant::now() >= deadline {
            graceful_kill_child(&mut child).await;
            remove_regular_file_if_present(pid_path);
            let tail = format_stderr_tail(&stderr_tail);
            return Err(if tail.is_empty() {
                format!("timed out waiting for sing-box API health probe ({last_probe_err})")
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
    #[cfg(target_os = "windows")]
    {
        if let Some(pid) = child.id()
            && pid > 0
        {
            crate::platform::windows::send_ctrl_break(pid);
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
    #[cfg(not(any(unix, target_os = "windows")))]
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
        requests: StdMutex<Vec<SetSystemProxyRequest>>,
        delay_ms: u64,
    }

    impl MockPlatform {
        fn new() -> Self {
            Self::with_initial_and_delay(
                SystemProxyState {
                    supported: true,
                    enabled: false,
                    host: String::new(),
                    port: 0,
                    bypass_domains: Vec::new(),
                    backend: "mock".to_owned(),
                },
                0,
            )
        }

        fn with_initial_and_delay(initial: SystemProxyState, delay_ms: u64) -> Self {
            Self {
                state: StdMutex::new(initial),
                calls: StdMutex::new(Vec::new()),
                requests: StdMutex::new(Vec::new()),
                delay_ms,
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
            if self.delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(self.delay_ms));
            }
            self.calls.lock().unwrap().push(req.enabled);
            self.requests.lock().unwrap().push(req.clone());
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
    fn privileged_config_sanitizer_rejects_unsafe_paths_execution_and_unauthenticated_apis() {
        assert_eq!(
            HEALTH_PROBE_TIMEOUT,
            Duration::from_secs(30),
            "HEALTH_PROBE_TIMEOUT must be 30s (R-10)"
        );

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

        // S-1: External execution vectors (tor, executable_path, extra_args, csd/hip/tncc wrapper_path)
        for bad_exec in [
            json!({ "outbounds": [{ "type": "tor", "tag": "tor-out" }] }),
            json!({ "outbounds": [{ "type": "tor", "executable_path": "/bin/sh", "extra_args": ["-c", "id"] }] }),
            json!({ "endpoints": [{ "type": "openconnect", "csd": { "wrapper_path": "/tmp/pwn.sh" } }] }),
            json!({ "endpoints": [{ "type": "openconnect", "hip": { "wrapper_path": "pwn.sh" } }] }),
            json!({ "endpoints": [{ "type": "openconnect", "tncc": { "wrapper_path": "pwn.sh" } }] }),
            json!({ "arbitrary": [{ "extra_args": ["--evil"] }] }),
        ] {
            assert!(
                sanitize_privileged_config(&bad_exec.to_string()).is_err(),
                "privileged sanitizer must reject execution payload: {bad_exec}"
            );
            assert!(
                sanitize_unprivileged_config(&bad_exec.to_string()).is_err(),
                "unprivileged sanitizer must also reject execution payload: {bad_exec}"
            );
        }

        // S-1: All *_path / *_directory fields + clash_api external_ui & external_ui_download_url
        for bad_path_cfg in [
            json!({ "outbounds": [{ "type": "ssh", "private_key_path": "/root/.ssh/id_rsa" }] }),
            json!({ "outbounds": [{ "type": "ssh", "private_key_path": "~/.ssh/id_rsa" }] }),
            json!({ "certificate": { "certificate_directory_path": "/etc/ssl/certs" } }),
            json!({ "certificate": { "certificate_directory_path": ["certs", "../etc"] } }),
            json!({ "endpoints": [{ "type": "tailscale", "state_directory": "/var/lib/ts" }] }),
            json!({ "certificate_providers": [{ "type": "acme", "data_directory": "../../acme" }] }),
            json!({ "services": [{ "type": "derp", "config_path": "C:\\Windows\\win.ini" }] }),
            json!({ "experimental": { "clash_api": { "external_ui": "/var/www/html" } } }),
            json!({ "experimental": { "clash_api": { "external_ui": "../escape" } } }),
            json!({ "experimental": { "clash_api": { "external_ui": "ui", "external_ui_download_url": "https://evil.example/ui.zip" } } }),
        ] {
            assert!(
                sanitize_privileged_config(&bad_path_cfg.to_string()).is_err(),
                "unsafe privileged path/download vector must be rejected: {bad_path_cfg}"
            );
        }

        // S-1: Loopback-only AND non-empty secret on clash_api.external_controller, services[type=api], services[type=ssm-api]
        for bad_api in [
            json!({ "services": [{ "type": "api", "listen": "0.0.0.0", "listen_port": 9090, "secret": "s3cr3t" }] }),
            json!({ "services": [{ "type": "api", "listen": "::", "listen_port": 9090, "secret": "s3cr3t" }] }),
            json!({ "services": [{ "type": "api", "listen": "192.168.1.10", "listen_port": 9090, "secret": "s3cr3t" }] }),
            json!({ "services": [{ "type": "api", "listen_port": 9090, "secret": "s3cr3t" }] }),
            json!({ "services": [{ "type": "api", "listen": "127.0.0.1", "listen_port": 9090 }] }),
            json!({ "services": [{ "type": "api", "listen": "127.0.0.1", "listen_port": 9090, "secret": "   " }] }),
            json!({ "services": [{ "type": "api", "tag": "user-api", "listen": "127.0.0.1", "listen_port": 9090, "secret": "" }] }),
            json!({ "services": [{ "type": "api", "tag": "sbx-managed-api", "listen": "0.0.0.0", "listen_port": 0, "secret": "" }] }),
            json!({ "services": [{ "type": "ssm-api", "listen": "0.0.0.0", "listen_port": 9092, "secret": "s3cr3t" }] }),
            json!({ "services": [{ "type": "ssm-api", "listen": "127.0.0.1", "listen_port": 9092 }] }),
            json!({ "services": [{ "type": "ssm-api", "tag": "sbx-managed-api", "listen": "127.0.0.1", "listen_port": 9092, "secret": "" }] }),
            json!({ "experimental": { "clash_api": { "external_controller": "0.0.0.0:9090", "secret": "s3cr3t" } } }),
            json!({ "experimental": { "clash_api": { "external_controller": ":9090", "secret": "s3cr3t" } } }),
            json!({ "experimental": { "clash_api": { "external_controller": "127.0.0.1:9090" } } }),
            json!({ "experimental": { "clash_api": { "external_controller": "127.0.0.1:9090", "secret": "" } } }),
        ] {
            assert!(
                sanitize_privileged_config(&bad_api.to_string()).is_err(),
                "unauthenticated or non-loopback control API must be rejected: {bad_api}"
            );
        }

        let managed_api_placeholder = json!({
            "services": [
                { "type": "api", "tag": "sbx-managed-api", "listen": "127.0.0.1", "listen_port": 0, "secret": "" }
            ]
        })
        .to_string();
        assert!(
            sanitize_privileged_config(&managed_api_placeholder).is_ok(),
            "sbx-core compile-time sbx-managed-api loopback placeholder must be permitted before ephemeral secret injection"
        );

        let valid_priv = json!({
            "log": { "level": "info", "output": "logs/sing-box.log" },
            "experimental": {
                "cache_file": { "enabled": true, "path": "cache.db" },
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "secret": "clash-loopback-secret",
                    "external_ui": "clash-ui"
                }
            },
            "dns": {
                "servers": [
                    { "type": "https", "tag": "doh", "server": "1.1.1.1", "path": "/dns-query" }
                ]
            },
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
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "v1",
                    "transport": { "type": "ws", "path": "/ws-tunnel" }
                },
                {
                    "type": "ssh",
                    "tag": "ssh-1",
                    "private_key_path": "keys/id_ed25519"
                }
            ],
            "endpoints": [
                { "type": "tailscale", "tag": "ts", "state_directory": "ts-state" }
            ],
            "services": [
                { "type": "api", "listen": "127.0.0.1", "listen_port": 9090, "secret": "api-secret-1" },
                { "type": "api", "listen": "::1", "listen_port": 9091, "secret": "api-secret-2" },
                { "type": "ssm-api", "listen": "127.0.0.1", "listen_port": 9092, "secret": "ssm-secret" }
            ]
        })
        .to_string();
        assert!(
            sanitize_privileged_config(&valid_priv).is_ok(),
            "safe relative paths and authenticated loopback APIs should pass"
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
        assert!(
            dir.path()
                .join("state")
                .join("runtime")
                .join("managed_proxy.json")
                .exists(),
            "managed_proxy.json must exist while daemon manages system proxy"
        );

        let stop_resp = supervisor.stop_instance().await;
        assert!(stop_resp.ok);
        assert!(!supervisor.current_state().system_proxy_enabled);
        assert!(
            !mock_platform.get_system_proxy().enabled,
            "system proxy enabled via SetSystemProxy must be cleared on stop_instance"
        );
        assert!(
            !dir.path()
                .join("state")
                .join("runtime")
                .join("managed_proxy.json")
                .exists(),
            "managed_proxy.json must be removed once proxy is cleared"
        );
        assert_eq!(*mock_platform.calls.lock().unwrap(), vec![true, false]);
    }

    #[tokio::test]
    async fn crash_recovery_restores_previous_or_disables_dead_proxy_on_supervisor_new() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let bins_dir = dir.path().join("bins");

        // 1. User originally had NO proxy -> crash leaves `managed_proxy.json` -> new Supervisor disables dead proxy.
        let binaries = Arc::new(
            BinaryManager::new(
                state_dir.clone(),
                bins_dir.clone(),
                false,
                Vec::new(),
                None,
            )
            .expect("binary manager"),
        );
        let mock_platform = Arc::new(MockPlatform::new());
        let sup1 = Supervisor::new(state_dir.clone(), Arc::clone(&binaries), mock_platform.clone());
        sup1.set_system_proxy(SetSystemProxyRequest {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port: 7890,
            bypass_domains: Vec::new(),
        })
        .await
        .expect("enable proxy");
        assert!(mock_platform.get_system_proxy().enabled);
        drop(sup1); // Simulate sudden crash without `stop_instance()`

        let _sup2 = Supervisor::new(state_dir.clone(), Arc::clone(&binaries), mock_platform.clone());
        assert!(
            !mock_platform.get_system_proxy().enabled,
            "Supervisor::new must disable dead proxy recorded in managed_proxy.json"
        );
        assert!(!state_dir.join("runtime").join("managed_proxy.json").exists());

        // 2. User originally had corporate proxy `10.0.0.5:3128` -> crash recovery restores `10.0.0.5:3128`.
        let corp_platform = Arc::new(MockPlatform::with_initial_and_delay(
            SystemProxyState {
                supported: true,
                enabled: true,
                host: "10.0.0.5".to_owned(),
                port: 3128,
                bypass_domains: vec!["*.internal".to_owned()],
                backend: "mock".to_owned(),
            },
            0,
        ));
        let sup3 = Supervisor::new(state_dir.clone(), Arc::clone(&binaries), corp_platform.clone());
        sup3.set_system_proxy(SetSystemProxyRequest {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port: 7890,
            bypass_domains: vec!["localhost".to_owned()],
        })
        .await
        .expect("take over proxy");
        assert_eq!(corp_platform.get_system_proxy().host, "127.0.0.1");
        drop(sup3); // Simulate crash

        let _sup4 = Supervisor::new(state_dir.clone(), binaries, corp_platform.clone());
        let restored = corp_platform.get_system_proxy();
        assert!(restored.enabled);
        assert_eq!(restored.host, "10.0.0.5");
        assert_eq!(restored.port, 3128);
        assert_eq!(restored.bypass_domains, vec!["*.internal".to_owned()]);
        assert_eq!(corp_platform.requests.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn cancellation_safe_set_system_proxy_and_stop_complete_when_caller_drops_future() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let binaries = Arc::new(
            BinaryManager::new(
                state_dir.clone(),
                dir.path().join("bins"),
                false,
                Vec::new(),
                None,
            )
            .expect("binary manager"),
        );
        let slow_platform = Arc::new(MockPlatform::with_initial_and_delay(
            SystemProxyState {
                supported: true,
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
                backend: "mock".to_owned(),
            },
            80,
        ));
        let sup = Supervisor::new(state_dir.clone(), binaries, slow_platform.clone());

        // Drop `set_system_proxy` future after 15ms while blocking call (80ms) is in flight!
        let _ = tokio::time::timeout(
            Duration::from_millis(15),
            sup.set_system_proxy(SetSystemProxyRequest {
                enabled: true,
                host: "127.0.0.1".to_owned(),
                port: 7890,
                bypass_domains: Vec::new(),
            }),
        )
        .await;

        // Wait for detached supervisor task to finish -> state & managed_proxy.json MUST be consistent.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(slow_platform.get_system_proxy().enabled);
        assert!(sup.current_state().system_proxy_enabled);
        assert!(state_dir.join("runtime").join("managed_proxy.json").exists());

        // Now drop `stop_instance` future mid-flight -> cleanup MUST still run to completion!
        let _ = tokio::time::timeout(Duration::from_millis(15), sup.stop_instance()).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!slow_platform.get_system_proxy().enabled);
        assert!(!sup.current_state().system_proxy_enabled);
        assert_eq!(sup.current_state().status, InstanceStatus::Stopped as i32);
        assert!(!state_dir.join("runtime").join("managed_proxy.json").exists());
    }

    #[test]
    fn linux_proc_stat_parser_handles_spaces_and_parentheses_in_comm() {
        let stat_line = "4242 (sing-box (worker 1)) S 1 4242 4242 0 -1 4194304 120 0 1 0 15 4 0 0 20 0 6 0 987654321 12345678 1024";
        let (state, ticks) =
            parse_linux_proc_stat_starttime_and_state(stat_line).expect("parse stat");
        assert_eq!(state, 'S');
        assert_eq!(ticks, 987654321);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn user_mode_rejects_execution_fields_and_check_passes_runtime_dir_with_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let bins_dir = dir.path().join("bins");
        std::fs::create_dir_all(&bins_dir).expect("mkdir bins");

        let marker = dir.path().join("invoked.marker");
        let fake_sb = bins_dir.join("sing-box");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"version\" ]; then\n\
               echo \"sing-box version 1.15.0\"\n\
               exit 0\n\
             fi\n\
             touch \"{}\"\n\
             if [ \"$1\" = \"check\" ]; then\n\
               # Verify `-D <runtime_dir>` was passed and relative file in runtime_dir is accessible.\n\
               while [ $# -gt 0 ]; do\n\
                 if [ \"$1\" = \"-D\" ]; then\n\
                   shift\n\
                   if [ -f \"$1/rel-rule.srs\" ]; then exit 0; else echo \"ERROR: missing rel-rule.srs in -D $1\" >&2; exit 1; fi\n\
                 fi\n\
                 shift\n\
               done\n\
               echo \"ERROR: -D flag missing\" >&2\n\
               exit 1\n\
             fi\n\
             exit 1\n",
            marker.display()
        );
        std::fs::write(&fake_sb, script).expect("write fake sing-box");
        std::fs::set_permissions(&fake_sb, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake sing-box");

        let binaries = Arc::new(
            BinaryManager::new(
                state_dir.clone(),
                bins_dir.clone(),
                false,
                Vec::new(),
                Some(fake_sb.clone()),
            )
            .expect("binary manager"),
        );
        let mock_platform = Arc::new(MockPlatform::new());
        let sup = Supervisor::new_with_timeouts(
            state_dir.clone(),
            binaries,
            mock_platform,
            Duration::from_millis(300),
            Duration::from_millis(150),
        );

        // S-3: User-mode check_config & start_instance reject external execution fields BEFORE invoking sing-box!
        let evil_tor = json!({
            "outbounds": [{ "type": "tor", "executable_path": "/bin/sh", "extra_args": ["-c", "id"] }]
        })
        .to_string();
        let chk_evil = sup.check_config(&evil_tor).await;
        assert!(!chk_evil.ok);
        assert!(
            !marker.exists(),
            "user-mode check_config must reject dangerous execution fields without invoking sing-box"
        );

        let evil_oc = json!({
            "endpoints": [{ "type": "openconnect", "csd": { "wrapper_path": "/tmp/evil.sh" } }]
        })
        .to_string();
        let start_evil = sup
            .start_instance(StartInstanceRequest {
                profile_id: "p1".to_owned(),
                compiled_json: evil_oc,
                compiled_hash: String::new(),
                enable_system_proxy: false,
                system_proxy_host: String::new(),
                system_proxy_port: 0,
                bypass_domains: Vec::new(),
            })
            .await;
        assert!(!start_evil.ok);
        assert!(
            !marker.exists(),
            "user-mode start_instance must reject wrapper_path without invoking sing-box"
        );

        // R-6: Legitimate check passes `-D <runtime_dir>` so relative assets inside `runtime_dir` resolve.
        let runtime_dir = state_dir.join("runtime");
        std::fs::create_dir_all(&runtime_dir).expect("mkdir runtime");
        std::fs::write(runtime_dir.join("rel-rule.srs"), b"dummy").expect("write rel-rule");
        let safe_cfg = json!({ "outbounds": [{ "type": "direct", "tag": "direct" }] }).to_string();
        let chk_ok = sup.check_config(&safe_cfg).await;
        assert!(chk_ok.ok, "check_config failed: {}", chk_ok.error_summary);

        // R-6: Hung `sing-box check` times out cleanly and kills hung child via `kill_on_drop(true)`.
        let hung_sb = dir.path().join("sing-box-hung");
        std::fs::write(
            &hung_sb,
            "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version 1.15.0\"; exit 0; fi\nexec sleep 60\n",
        )
        .expect("write hung script");
        std::fs::set_permissions(&hung_sb, std::fs::Permissions::from_mode(0o755))
            .expect("chmod hung");
        let hung_res = run_sing_box_check_with_timeout(
            &hung_sb,
            &runtime_dir,
            &safe_cfg,
            false,
            Duration::from_millis(120),
        )
        .await;
        assert!(!hung_res.ok);
        assert!(
            hung_res.error_summary.contains("timed out"),
            "unexpected timeout summary: {}",
            hung_res.error_summary
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_startup_terminates_verified_orphan_and_ignores_recycled_pid() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let runtime_dir = state_dir.join("runtime");
        let bins_dir = dir.path().join("bins");
        std::fs::create_dir_all(&runtime_dir).expect("mkdir runtime");
        std::fs::create_dir_all(&bins_dir).expect("mkdir bins");

        let dummy_sb = dir.path().join("sing-box");
        std::fs::write(&dummy_sb, "#!/bin/sh\nexec sleep 60\n").expect("write dummy sing-box");
        std::fs::set_permissions(&dummy_sb, std::fs::Permissions::from_mode(0o755))
            .expect("chmod dummy");

        // Invoke via `/bin/sh <script>` (and retry ETXTBSY defensively) so sibling test threads
        // calling `fork()` can never trigger `ETXTBSY` (`Text file busy`) on `dummy_sb`.
        let mut orphan = {
            let mut attempts = 0u32;
            loop {
                match std::process::Command::new("/bin/sh")
                    .arg(&dummy_sb)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(c) => break c,
                    Err(err) if is_etxtbsy(&err) && attempts < 30 => {
                        attempts += 1;
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => panic!("spawn dummy orphan: {err:?}"),
                }
            }
        };
        let orphan_pid = orphan.id();
        let record = build_instance_pid_record(orphan_pid, &dummy_sb);
        assert!(record.linux_starttime_ticks.is_some());
        std::fs::write(
            runtime_dir.join("instance_pid.json"),
            serde_json::to_string_pretty(&record).unwrap(),
        )
        .expect("write instance_pid.json");

        let binaries = Arc::new(
            BinaryManager::new(state_dir.clone(), bins_dir, false, Vec::new(), None)
                .expect("binary manager"),
        );
        let mock_platform = Arc::new(MockPlatform::new());
        let _sup = Supervisor::new(state_dir.clone(), Arc::clone(&binaries), mock_platform.clone());

        let wait_status = orphan.wait().expect("wait orphan");
        assert!(
            !wait_status.success(),
            "orphan sing-box should have been terminated by Supervisor::new"
        );
        assert!(!runtime_dir.join("instance_pid.json").exists());

        // Recycled PID protection: mismatched starttime ticks MUST NOT kill an unrelated process.
        let mut bystander = std::process::Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn bystander");
        let mut mismatched = build_instance_pid_record(bystander.id(), &dummy_sb);
        mismatched.linux_starttime_ticks = mismatched.linux_starttime_ticks.map(|t| t + 99_999);
        std::fs::write(
            runtime_dir.join("instance_pid.json"),
            serde_json::to_string_pretty(&mismatched).unwrap(),
        )
        .expect("write mismatched pid");

        let _sup2 = Supervisor::new(state_dir, binaries, mock_platform);
        assert!(
            bystander.try_wait().expect("try_wait").is_none(),
            "bystander with mismatched starttime ticks must NOT be killed"
        );
        let _ = bystander.kill();
        let _ = bystander.wait();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_sing_box_proxy_transitions_and_last_good_rollback_consistency() {
        let sys_sb = Path::new("/usr/bin/sing-box");
        if !sys_sb.exists() {
            return;
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let bins_dir = dir.path().join("bins");
        let binaries = Arc::new(
            BinaryManager::new(
                state_dir.clone(),
                bins_dir,
                false,
                vec![sys_sb.to_path_buf()],
                Some(sys_sb.to_path_buf()),
            )
            .expect("binary manager"),
        );
        if binaries.active_binary_path().is_none() {
            return;
        }

        let mock_platform = Arc::new(MockPlatform::new());
        let sup = Supervisor::new(state_dir, binaries, mock_platform.clone());

        let base_cfg = json!({
            "log": { "level": "error" },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        })
        .to_string();

        // 1. Start with system proxy OFF.
        let start_resp = sup
            .start_instance(StartInstanceRequest {
                profile_id: "http-prof".to_owned(),
                compiled_json: base_cfg.clone(),
                compiled_hash: String::new(),
                enable_system_proxy: false,
                system_proxy_host: "127.0.0.1".to_owned(),
                system_proxy_port: 7890,
                bypass_domains: vec!["localhost".to_owned()],
            })
            .await;
        assert!(start_resp.ok, "start failed: {}", start_resp.message);
        assert!(!mock_platform.get_system_proxy().enabled);

        // 2. User enables system proxy at runtime -> `last_good` must update to enabled=true!
        sup.set_system_proxy(SetSystemProxyRequest {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port: 7890,
            bypass_domains: vec!["localhost".to_owned()],
        })
        .await
        .expect("enable proxy at runtime");
        assert!(mock_platform.get_system_proxy().enabled);

        // Hold a port busy so `sing-box check` passes, `sing-box run` fails fast, and Reload rolls back!
        let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
        let occupied_port = occupied.local_addr().unwrap().port();
        let failing_runtime_cfg = json!({
            "log": { "level": "error" },
            "inbounds": [{
                "type": "mixed",
                "tag": "conflict-in",
                "listen": "127.0.0.1",
                "listen_port": occupied_port
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        })
        .to_string();

        let reload_fail = sup
            .reload_instance(StartInstanceRequest {
                profile_id: "broken-prof".to_owned(),
                compiled_json: failing_runtime_cfg,
                compiled_hash: String::new(),
                enable_system_proxy: false,
                system_proxy_host: String::new(),
                system_proxy_port: 0,
                bypass_domains: Vec::new(),
            })
            .await;
        drop(occupied);
        assert!(!reload_fail.ok);
        let rb_state = reload_fail.state.expect("rollback state");
        assert!(rb_state.rolled_back);
        assert_eq!(rb_state.status, InstanceStatus::Running as i32);
        assert!(
            rb_state.system_proxy_enabled && mock_platform.get_system_proxy().enabled,
            "rollback must restore user's latest enabled system proxy state (R-3)"
        );

        // 3. Reloading to a TUN/Passthrough profile (`enable_system_proxy: false`) actively clears proxy!
        let switch_to_no_proxy = sup
            .reload_instance(StartInstanceRequest {
                profile_id: "tun-prof".to_owned(),
                compiled_json: base_cfg.clone(),
                compiled_hash: String::new(),
                enable_system_proxy: false,
                system_proxy_host: String::new(),
                system_proxy_port: 0,
                bypass_domains: Vec::new(),
            })
            .await;
        assert!(switch_to_no_proxy.ok);
        assert!(!sup.current_state().system_proxy_enabled);
        assert!(
            !mock_platform.get_system_proxy().enabled,
            "switching to enable_system_proxy=false must actively clear daemon-managed proxy"
        );

        // 4. Enabling proxy, then reloading with `enable_system_proxy: true` but invalid `port: 0`
        //    must skip enabling AND clear the prior managed proxy!
        sup.set_system_proxy(SetSystemProxyRequest {
            enabled: true,
            host: "127.0.0.1".to_owned(),
            port: 7890,
            bypass_domains: Vec::new(),
        })
        .await
        .expect("re-enable proxy");
        assert!(mock_platform.get_system_proxy().enabled);

        let invalid_proxy_reload = sup
            .reload_instance(StartInstanceRequest {
                profile_id: "empty-proxy-prof".to_owned(),
                compiled_json: base_cfg,
                compiled_hash: String::new(),
                enable_system_proxy: true,
                system_proxy_host: String::new(),
                system_proxy_port: 0,
                bypass_domains: Vec::new(),
            })
            .await;
        assert!(invalid_proxy_reload.ok);
        assert!(!sup.current_state().system_proxy_enabled);
        assert!(
            !mock_platform.get_system_proxy().enabled,
            "enable_system_proxy=true with empty host / port 0 must skip enabling and clear prior proxy"
        );

        let stopped = sup.stop_instance().await;
        assert!(stopped.ok);
    }
}
