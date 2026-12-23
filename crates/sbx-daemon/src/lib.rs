//! `sbxd`: privileged/unprivileged local Rust Daemon for `sbx` (ADR-0002).

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub managed_bins_dir: PathBuf,
    pub privileged: bool,
    pub extra_allowlisted_bins: Vec<PathBuf>,
}

pub async fn run_daemon(_config: DaemonConfig) -> anyhow::Result<()> {
    todo!("implemented in Wave 1D")
}
