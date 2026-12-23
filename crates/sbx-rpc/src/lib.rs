//! Unified gRPC client for `Local` (`sbxd` over UDS/Named Pipe) and `Remote` (`sing-box` `services[type=api]`) Targets.

use std::path::PathBuf;

use sbx_core::TargetConfig;
use sbx_proto::sbxd::daemon_service_client::DaemonServiceClient;
use sbx_proto::singbox::started_service_client::StartedServiceClient;
use thiserror::Error;
use tonic::transport::Channel;

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    #[error("gRPC status: {0}")]
    Status(#[from] tonic::Status),
    #[error("invalid endpoint URI `{0}`")]
    InvalidUri(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("instance API is not currently available")]
    ApiUnavailable,
}

/// Default platform socket / named pipe path for user-mode `sbxd`.
pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
            return PathBuf::from(runtime).join("sbxd.sock");
        }
        std::env::temp_dir().join(format!("sbxd-{}.sock", std::process::id()))
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"\\.\pipe\sbxd-user")
    }
}

pub struct DaemonClient {
    pub inner: DaemonServiceClient<Channel>,
}

pub struct InstanceClient {
    pub inner: StartedServiceClient<Channel>,
    pub secret: String,
}

pub enum TargetClient {
    Local {
        daemon: DaemonClient,
        instance: Option<InstanceClient>,
    },
    Remote {
        instance: InstanceClient,
    },
}

pub async fn connect_target(_target: &TargetConfig) -> Result<TargetClient, RpcError> {
    todo!("implemented in Wave 1D")
}
