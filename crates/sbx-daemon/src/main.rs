//! `sbxd` CLI entrypoint.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use sbx_daemon::{
    DaemonConfig, DaemonLaunchOptions, default_managed_bins_dir, default_privileged_state_dir,
    default_state_dir, run_daemon_with_options, shutdown_signal,
};
use sbx_rpc::default_socket_path;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "sbxd", version, about = "sbx local sing-box supervisor daemon")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the sbxd daemon process.
    Run {
        /// Path to the Unix Domain Socket (or Windows Named Pipe).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// Directory for daemon state and runtime configuration.
        #[arg(long)]
        state_dir: Option<PathBuf>,

        /// Directory for daemon-managed sing-box binaries.
        #[arg(long)]
        managed_bins_dir: Option<PathBuf>,

        /// Enable privileged system-service mode (strict binary allowlist & owner/root peer auth).
        #[arg(long, default_value_t = false)]
        privileged: bool,

        /// Authorized local desktop owner UID (used in privileged mode in addition to root UID 0).
        #[arg(long)]
        owner_uid: Option<u32>,

        /// Explicit sing-box binary path to activate at startup.
        #[arg(long = "sing-box")]
        sing_box: Option<PathBuf>,

        /// Additional allowlisted sing-box binary paths (may be repeated).
        #[arg(long = "allowlist-bin")]
        allowlist_bins: Vec<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Run {
            socket,
            state_dir,
            managed_bins_dir,
            privileged,
            owner_uid,
            sing_box,
            allowlist_bins,
        } => {
            let socket_path = socket.unwrap_or_else(default_socket_path);
            let state_dir = state_dir.unwrap_or_else(|| {
                if privileged {
                    default_privileged_state_dir()
                } else {
                    default_state_dir()
                }
            });
            let managed_bins_dir =
                managed_bins_dir.unwrap_or_else(|| default_managed_bins_dir(&state_dir));

            let options = DaemonLaunchOptions {
                config: DaemonConfig {
                    socket_path,
                    state_dir,
                    managed_bins_dir,
                    privileged,
                    extra_allowlisted_bins: allowlist_bins,
                },
                owner_uid,
                initial_sing_box: sing_box,
            };

            run_daemon_with_options(options, shutdown_signal()).await
        }
    }
}
