//! `sbxd`: privileged/unprivileged local Rust Daemon for `sbx` (ADR-0002).

pub mod binaries;
pub mod peer_auth;
pub mod platform;
pub mod server;
pub mod supervisor;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use sbx_proto::sbxd::daemon_service_server::DaemonServiceServer;
use tokio::sync::oneshot;
use tonic::transport::Server;

use crate::binaries::BinaryManager;
use crate::peer_auth::{PeerAuthPolicy, cleanup_socket};
use crate::platform::create_platform_ops_with_options;
use crate::server::DaemonServiceImpl;
use crate::supervisor::Supervisor;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub managed_bins_dir: PathBuf,
    pub privileged: bool,
    pub extra_allowlisted_bins: Vec<PathBuf>,
}

/// Extended launch options preserving `DaemonConfig` as the base contract.
#[derive(Debug, Clone)]
pub struct DaemonLaunchOptions {
    pub config: DaemonConfig,
    /// Owner UID authorized to connect in privileged mode (in addition to root UID 0).
    pub owner_uid: Option<u32>,
    /// Optional explicit initial `sing-box` binary path.
    pub initial_sing_box: Option<PathBuf>,
}

impl From<DaemonConfig> for DaemonLaunchOptions {
    fn from(config: DaemonConfig) -> Self {
        Self {
            config,
            owner_uid: None,
            initial_sing_box: None,
        }
    }
}

/// Default user-mode daemon state directory, aligned with `sbx-store`.
pub fn default_state_dir() -> PathBuf {
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .or_else(dirs::cache_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("sbx")
}

/// Default privileged system-service daemon state directory (never `/tmp/sbx`).
pub fn default_privileged_state_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/sbxd")
    }
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("sbxd")
    }
}

/// Default directory for daemon-managed `sing-box` binaries.
pub fn default_managed_bins_dir(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join("bins")
}

/// Runs `sbxd` until `SIGINT` / `SIGTERM` is received.
pub async fn run_daemon(config: DaemonConfig) -> anyhow::Result<()> {
    run_daemon_with_options(DaemonLaunchOptions::from(config), shutdown_signal()).await
}

/// Runs `sbxd` with extended launch options and a caller-supplied shutdown future.
pub async fn run_daemon_with_options<F>(
    options: DaemonLaunchOptions,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (ready_tx, _ready_rx) = oneshot::channel();
    run_daemon_internal(options, shutdown, Some(ready_tx)).await
}

/// Spawns `sbxd` on the current Tokio runtime and awaits until the listener is bound and accepting.
/// Returns a shutdown trigger and the background server `JoinHandle`.
pub async fn spawn_daemon(
    options: DaemonLaunchOptions,
) -> anyhow::Result<(oneshot::Sender<()>, tokio::task::JoinHandle<anyhow::Result<()>>)> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let (ready_tx, ready_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        run_daemon_internal(
            options,
            async move {
                let _ = shutdown_rx.await;
            },
            Some(ready_tx),
        )
        .await
    });

    ready_rx
        .await
        .context("daemon exited before listener became ready")?;
    Ok((shutdown_tx, handle))
}

async fn run_daemon_internal<F>(
    options: DaemonLaunchOptions,
    shutdown: F,
    ready_tx: Option<oneshot::Sender<()>>,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let cfg = &options.config;
    #[cfg(target_os = "windows")]
    if cfg.privileged {
        platform::windows::ensure_privileged_dir(&cfg.state_dir)
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "failed to harden privileged state dir `{}`",
                    cfg.state_dir.display()
                )
            })?;
        platform::windows::ensure_privileged_dir(&cfg.managed_bins_dir)
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "failed to harden privileged managed bins dir `{}`",
                    cfg.managed_bins_dir.display()
                )
            })?;
    } else {
        std::fs::create_dir_all(&cfg.state_dir)
            .with_context(|| format!("failed to create state dir `{}`", cfg.state_dir.display()))?;
        std::fs::create_dir_all(&cfg.managed_bins_dir).with_context(|| {
            format!(
                "failed to create managed bins dir `{}`",
                cfg.managed_bins_dir.display()
            )
        })?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::fs::create_dir_all(&cfg.state_dir)
            .with_context(|| format!("failed to create state dir `{}`", cfg.state_dir.display()))?;
        std::fs::create_dir_all(&cfg.managed_bins_dir).with_context(|| {
            format!(
                "failed to create managed bins dir `{}`",
                cfg.managed_bins_dir.display()
            )
        })?;
    }

    let binaries = Arc::new(BinaryManager::new(
        cfg.state_dir.clone(),
        cfg.managed_bins_dir.clone(),
        cfg.privileged,
        cfg.extra_allowlisted_bins.clone(),
        options.initial_sing_box.clone(),
    )?);

    let (shutdown_watch_tx, shutdown_watch_rx) = tokio::sync::watch::channel(false);
    let shutdown_with_broadcast = async move {
        shutdown.await;
        let _ = shutdown_watch_tx.send(true);
    };

    let platform = create_platform_ops_with_options(cfg.privileged, options.owner_uid);
    let supervisor = Supervisor::new(
        cfg.state_dir.clone(),
        Arc::clone(&binaries),
        Arc::clone(&platform),
    );
    let service = DaemonServiceImpl::new(
        cfg.socket_path.clone(),
        cfg.privileged,
        Arc::clone(&binaries),
        Arc::clone(&supervisor),
        Arc::clone(&platform),
        shutdown_watch_rx,
    );

    let policy = build_peer_auth_policy(cfg.privileged, options.owner_uid);
    let socket_path = cfg.socket_path.clone();

    #[cfg(unix)]
    let serve_result = {
        let peer_platform = Arc::clone(&platform);
        let incoming = peer_auth::bind_unix_listener(&socket_path, policy)
            .with_context(|| {
                format!("failed to bind Unix socket `{}`", socket_path.display())
            })?
            .with_peer_uid_observer(Arc::new(move |uid| peer_platform.record_peer_uid(uid)));
        tracing::info!(
            socket = %socket_path.display(),
            privileged = cfg.privileged,
            ?policy,
            "sbxd listening on Unix Domain Socket"
        );
        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }
        Server::builder()
            .add_service(DaemonServiceServer::new(service))
            .serve_with_incoming_shutdown(incoming, shutdown_with_broadcast)
            .await
    };

    #[cfg(windows)]
    let serve_result = {
        let incoming = peer_auth::windows_named_pipe_incoming(&socket_path, policy)
            .with_context(|| {
                format!(
                    "failed to bind Windows Named Pipe `{}`",
                    socket_path.display()
                )
            })?;
        tracing::info!(
            pipe = %socket_path.display(),
            privileged = cfg.privileged,
            ?policy,
            "sbxd listening on Windows Named Pipe"
        );
        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }
        Server::builder()
            .add_service(DaemonServiceServer::new(service))
            .serve_with_incoming_shutdown(incoming, shutdown_with_broadcast)
            .await
    };

    tracing::info!("sbxd shutting down; stopping managed instance and cleaning up");
    supervisor.shutdown().await;
    cleanup_socket(&socket_path);

    serve_result.context("gRPC server exited with error")?;
    Ok(())
}

fn build_peer_auth_policy(privileged: bool, owner_uid: Option<u32>) -> PeerAuthPolicy {
    if privileged {
        PeerAuthPolicy::Privileged { owner_uid }
    } else {
        #[cfg(unix)]
        let expected_uid = owner_uid.unwrap_or_else(peer_auth::current_euid);
        #[cfg(not(unix))]
        let expected_uid = owner_uid.unwrap_or(0);
        PeerAuthPolicy::User { expected_uid }
    }
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("received SIGINT");
            }
            _ = sigterm.recv() => {
                tracing::info!("received SIGTERM");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("received Ctrl+C");
    }
}
