//! Unified gRPC client for `Local` (`sbxd` over UDS/Named Pipe) and `Remote` (`sing-box` `services[type=api]`) Targets.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use sbx_core::TargetConfig;
use sbx_proto::sbxd::{
    ApiEndpoint, BinaryInfo, BinaryInstallProgress, BinaryList, CheckConfigRequest,
    CheckConfigResponse, DaemonInfo, InstallBinaryRequest, InstanceActionResponse, InstanceState,
    SelectBinaryRequest, ServiceInstallStatus, SetSystemProxyRequest, StartInstanceRequest,
    SystemProxyState, daemon_service_client::DaemonServiceClient,
};
use sbx_proto::singbox::{
    ClashMode, ClashModeStatus, CloseConnectionRequest, ConnectionEvents, Groups, Log,
    NetworkQualityTestProgress, NetworkQualityTestRequest, OutboundList, SelectOutboundRequest,
    SetTailscaleExitNodeRequest, StartedAt, Status, StunTestProgress, StunTestRequest,
    SubscribeConnectionsRequest, SubscribeStatusRequest, TailscaleLogoutRequest,
    TailscaleReauthenticateRequest, TailscaleStatusUpdate, UrlTestRequest, Version,
    VpnAuthResponseSubmission, VpnStatusUpdate, started_service_client::StartedServiceClient,
};
use thiserror::Error;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use tonic::{Request, Streaming};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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

#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe to invoke and has no preconditions.
    unsafe { geteuid() }
}

#[cfg(unix)]
fn unix_default_socket_path(xdg_runtime_dir: Option<&str>, uid: u32) -> PathBuf {
    if let Some(runtime) = xdg_runtime_dir
        && !runtime.is_empty()
    {
        return PathBuf::from(runtime).join("sbxd.sock");
    }
    std::env::temp_dir()
        .join(format!("sbx-{uid}"))
        .join("sbxd.sock")
}

#[cfg(any(windows, test))]
fn sanitize_pipe_username(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "default".to_owned()
    } else {
        cleaned
    }
}

/// Default platform socket / named pipe path for user-mode `sbxd`.
pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        let runtime = std::env::var("XDG_RUNTIME_DIR").ok();
        unix_default_socket_path(runtime.as_deref(), current_euid())
    }
    #[cfg(windows)]
    {
        let username = std::env::var("USERNAME").ok();
        let sanitized = sanitize_pipe_username(username.as_deref());
        PathBuf::from(format!(r"\\.\pipe\sbxd-user-{sanitized}"))
    }
}

#[derive(Debug, Clone)]
pub struct DaemonClient {
    pub inner: DaemonServiceClient<Channel>,
}

impl DaemonClient {
    /// Connects to a local `sbxd` daemon over a Unix Domain Socket (Linux/macOS) or Named Pipe (Windows).
    pub async fn connect_socket(path: &Path) -> Result<Self, RpcError> {
        let endpoint = Endpoint::try_from("http://[::]:50051")
            .map_err(|e| RpcError::InvalidUri(e.to_string()))?
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT);

        #[cfg(unix)]
        let channel = {
            let path = path.to_path_buf();
            endpoint
                .connect_with_connector(tower::service_fn(move |_: Uri| {
                    let path = path.clone();
                    async move {
                        let stream = tokio::net::UnixStream::connect(&path).await?;
                        let cred = stream.peer_cred()?;
                        let peer_uid = cred.uid();
                        let my_uid = current_euid();
                        if peer_uid != 0 && peer_uid != my_uid {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                format!(
                                    "refusing daemon socket `{}`: server peer uid {peer_uid} is neither root (0) nor current euid {my_uid}",
                                    path.display()
                                ),
                            ));
                        }
                        Ok::<_, std::io::Error>(TokioIo::new(stream))
                    }
                }))
                .await?
        };

        #[cfg(windows)]
        let channel = {
            let path = path.to_path_buf();
            endpoint
                .connect_with_connector(tower::service_fn(move |_: Uri| {
                    let path = path.clone();
                    async move {
                        const ERROR_PIPE_BUSY: i32 = 231;
                        let mut attempts = 0u32;
                        loop {
                            match tokio::net::windows::named_pipe::ClientOptions::new().open(&path)
                            {
                                Ok(client) => return Ok::<_, std::io::Error>(TokioIo::new(client)),
                                Err(err)
                                    if err.raw_os_error() == Some(ERROR_PIPE_BUSY)
                                        && attempts < 40 =>
                                {
                                    attempts += 1;
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    }
                }))
                .await?
        };

        Ok(Self {
            inner: DaemonServiceClient::new(channel),
        })
    }

    pub async fn get_daemon_info(&mut self) -> Result<DaemonInfo, RpcError> {
        Ok(self.inner.get_daemon_info(()).await?.into_inner())
    }

    pub async fn get_instance_state(&mut self) -> Result<InstanceState, RpcError> {
        Ok(self.inner.get_instance_state(()).await?.into_inner())
    }

    pub async fn subscribe_instance_state(&mut self) -> Result<Streaming<InstanceState>, RpcError> {
        Ok(self.inner.subscribe_instance_state(()).await?.into_inner())
    }

    pub async fn get_api_endpoint(&mut self) -> Result<ApiEndpoint, RpcError> {
        Ok(self.inner.get_api_endpoint(()).await?.into_inner())
    }

    pub async fn start_instance(
        &mut self,
        req: StartInstanceRequest,
    ) -> Result<InstanceActionResponse, RpcError> {
        Ok(self.inner.start_instance(req).await?.into_inner())
    }

    pub async fn reload_instance(
        &mut self,
        req: StartInstanceRequest,
    ) -> Result<InstanceActionResponse, RpcError> {
        Ok(self.inner.reload_instance(req).await?.into_inner())
    }

    pub async fn stop_instance(&mut self) -> Result<InstanceActionResponse, RpcError> {
        Ok(self.inner.stop_instance(()).await?.into_inner())
    }

    pub async fn check_config(
        &mut self,
        compiled_json: impl Into<String>,
    ) -> Result<CheckConfigResponse, RpcError> {
        let req = CheckConfigRequest {
            compiled_json: compiled_json.into(),
        };
        Ok(self.inner.check_config(req).await?.into_inner())
    }

    pub async fn get_system_proxy(&mut self) -> Result<SystemProxyState, RpcError> {
        Ok(self.inner.get_system_proxy(()).await?.into_inner())
    }

    pub async fn set_system_proxy(
        &mut self,
        req: SetSystemProxyRequest,
    ) -> Result<SystemProxyState, RpcError> {
        Ok(self.inner.set_system_proxy(req).await?.into_inner())
    }

    pub async fn get_service_install_status(&mut self) -> Result<ServiceInstallStatus, RpcError> {
        Ok(self.inner.get_service_install_status(()).await?.into_inner())
    }

    pub async fn list_binaries(&mut self) -> Result<BinaryList, RpcError> {
        Ok(self.inner.list_binaries(()).await?.into_inner())
    }

    pub async fn select_binary(
        &mut self,
        path: impl Into<String>,
    ) -> Result<BinaryInfo, RpcError> {
        let req = SelectBinaryRequest { path: path.into() };
        Ok(self.inner.select_binary(req).await?.into_inner())
    }

    pub async fn install_binary(
        &mut self,
        version: impl Into<String>,
    ) -> Result<Streaming<BinaryInstallProgress>, RpcError> {
        let req = InstallBinaryRequest {
            version: version.into(),
        };
        Ok(self.inner.install_binary(req).await?.into_inner())
    }

    /// Queries the daemon for the managed `sing-box` API endpoint and connects an `InstanceClient`.
    pub async fn connect_instance(&mut self) -> Result<InstanceClient, RpcError> {
        let endpoint = self.get_api_endpoint().await?;
        if !endpoint.available || endpoint.url.is_empty() {
            return Err(RpcError::ApiUnavailable);
        }
        InstanceClient::connect(&endpoint.url, &endpoint.secret).await
    }
}

#[derive(Debug, Clone)]
pub struct InstanceClient {
    pub inner: StartedServiceClient<Channel>,
    pub secret: String,
}

impl InstanceClient {
    /// Connects to a `sing-box` >= 1.14 `services[type=api]` (`StartedService`) endpoint.
    pub async fn connect(url: &str, secret: &str) -> Result<Self, RpcError> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(RpcError::InvalidUri(url.to_owned()));
        }
        let normalized = if trimmed.contains("://") {
            trimmed.to_owned()
        } else {
            format!("http://{trimmed}")
        };

        let uri: Uri = normalized
            .parse()
            .map_err(|_| RpcError::InvalidUri(url.to_owned()))?;
        let is_https = uri.scheme_str() == Some("https");
        if uri.authority().is_none()
            || !matches!(uri.scheme_str(), Some("http") | Some("https"))
        {
            return Err(RpcError::InvalidUri(url.to_owned()));
        }

        // Validate secret eagerly if provided so invalid header characters fail fast.
        if !secret.is_empty() {
            let header = format!("Bearer {secret}");
            MetadataValue::try_from(header.as_str())
                .map_err(|_| RpcError::InvalidUri("invalid authorization secret".to_owned()))?;
        }

        let mut endpoint = Endpoint::from_shared(normalized)
            .map_err(|e| RpcError::InvalidUri(e.to_string()))?
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT);

        if is_https {
            endpoint = endpoint.tls_config(ClientTlsConfig::new().with_webpki_roots())?;
        }

        let channel = endpoint.connect().await?;
        Ok(Self {
            inner: StartedServiceClient::new(channel),
            secret: secret.to_owned(),
        })
    }

    /// Attaches `authorization: Bearer <secret>` metadata when `self.secret` is non-empty.
    pub fn authorized_request<T>(&self, message: T) -> Result<Request<T>, RpcError> {
        let mut req = Request::new(message);
        if !self.secret.is_empty() {
            let header = format!("Bearer {}", self.secret);
            let value = MetadataValue::try_from(header.as_str())
                .map_err(|_| RpcError::InvalidUri("invalid authorization secret".to_owned()))?;
            req.metadata_mut().insert("authorization", value);
        }
        Ok(req)
    }

    pub async fn get_version(&mut self) -> Result<Version, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.get_version(req).await?.into_inner())
    }

    pub async fn get_started_at(&mut self) -> Result<StartedAt, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.get_started_at(req).await?.into_inner())
    }

    pub async fn subscribe_status(&mut self, interval: i64) -> Result<Streaming<Status>, RpcError> {
        let req = self.authorized_request(SubscribeStatusRequest { interval })?;
        Ok(self.inner.subscribe_status(req).await?.into_inner())
    }

    pub async fn subscribe_log(&mut self) -> Result<Streaming<Log>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_log(req).await?.into_inner())
    }

    pub async fn clear_logs(&mut self) -> Result<(), RpcError> {
        let req = self.authorized_request(())?;
        self.inner.clear_logs(req).await?;
        Ok(())
    }

    pub async fn subscribe_groups(&mut self) -> Result<Streaming<Groups>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_groups(req).await?.into_inner())
    }

    pub async fn select_outbound(
        &mut self,
        group_tag: impl Into<String>,
        outbound_tag: impl Into<String>,
    ) -> Result<(), RpcError> {
        let req = self.authorized_request(SelectOutboundRequest {
            group_tag: group_tag.into(),
            outbound_tag: outbound_tag.into(),
        })?;
        self.inner.select_outbound(req).await?;
        Ok(())
    }

    pub async fn url_test(&mut self, outbound_tag: impl Into<String>) -> Result<(), RpcError> {
        let req = self.authorized_request(UrlTestRequest {
            outbound_tag: outbound_tag.into(),
        })?;
        self.inner.url_test(req).await?;
        Ok(())
    }

    pub async fn get_clash_mode_status(&mut self) -> Result<ClashModeStatus, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.get_clash_mode_status(req).await?.into_inner())
    }

    pub async fn subscribe_clash_mode(&mut self) -> Result<Streaming<ClashMode>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_clash_mode(req).await?.into_inner())
    }

    pub async fn set_clash_mode(&mut self, mode: impl Into<String>) -> Result<(), RpcError> {
        let req = self.authorized_request(ClashMode { mode: mode.into() })?;
        self.inner.set_clash_mode(req).await?;
        Ok(())
    }

    pub async fn subscribe_connections(
        &mut self,
        interval: i64,
    ) -> Result<Streaming<ConnectionEvents>, RpcError> {
        let req = self.authorized_request(SubscribeConnectionsRequest { interval })?;
        Ok(self.inner.subscribe_connections(req).await?.into_inner())
    }

    pub async fn close_connection(&mut self, id: impl Into<String>) -> Result<(), RpcError> {
        let req = self.authorized_request(CloseConnectionRequest { id: id.into() })?;
        self.inner.close_connection(req).await?;
        Ok(())
    }

    pub async fn close_all_connections(&mut self) -> Result<(), RpcError> {
        let req = self.authorized_request(())?;
        self.inner.close_all_connections(req).await?;
        Ok(())
    }

    pub async fn subscribe_outbounds(&mut self) -> Result<Streaming<OutboundList>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_outbounds(req).await?.into_inner())
    }

    pub async fn start_stun_test(
        &mut self,
        server: impl Into<String>,
        outbound_tag: impl Into<String>,
    ) -> Result<Streaming<StunTestProgress>, RpcError> {
        let req = self.authorized_request(StunTestRequest {
            server: server.into(),
            outbound_tag: outbound_tag.into(),
        })?;
        Ok(self.inner.start_stun_test(req).await?.into_inner())
    }

    pub async fn start_network_quality_test(
        &mut self,
        request: NetworkQualityTestRequest,
    ) -> Result<Streaming<NetworkQualityTestProgress>, RpcError> {
        let req = self.authorized_request(request)?;
        Ok(self.inner.start_network_quality_test(req).await?.into_inner())
    }

    pub async fn subscribe_tailscale_status(
        &mut self,
    ) -> Result<Streaming<TailscaleStatusUpdate>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_tailscale_status(req).await?.into_inner())
    }

    pub async fn set_tailscale_exit_node(
        &mut self,
        endpoint_tag: impl Into<String>,
        stable_id: impl Into<String>,
    ) -> Result<(), RpcError> {
        let req = self.authorized_request(SetTailscaleExitNodeRequest {
            endpoint_tag: endpoint_tag.into(),
            stable_id: stable_id.into(),
        })?;
        self.inner.set_tailscale_exit_node(req).await?;
        Ok(())
    }

    pub async fn tailscale_logout(
        &mut self,
        endpoint_tag: impl Into<String>,
    ) -> Result<(), RpcError> {
        let req = self.authorized_request(TailscaleLogoutRequest {
            endpoint_tag: endpoint_tag.into(),
        })?;
        self.inner.tailscale_logout(req).await?;
        Ok(())
    }

    pub async fn tailscale_reauthenticate(
        &mut self,
        endpoint_tag: impl Into<String>,
    ) -> Result<(), RpcError> {
        let req = self.authorized_request(TailscaleReauthenticateRequest {
            endpoint_tag: endpoint_tag.into(),
        })?;
        self.inner.tailscale_reauthenticate(req).await?;
        Ok(())
    }

    pub async fn subscribe_vpn_status(
        &mut self,
    ) -> Result<Streaming<VpnStatusUpdate>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_vpn_status(req).await?.into_inner())
    }

    pub async fn submit_vpn_auth_response(
        &mut self,
        submission: VpnAuthResponseSubmission,
    ) -> Result<(), RpcError> {
        let req = self.authorized_request(submission)?;
        self.inner.submit_vpn_auth_response(req).await?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum TargetClient {
    Local {
        daemon: DaemonClient,
        instance: Option<InstanceClient>,
    },
    Remote {
        instance: InstanceClient,
    },
}

/// Connects to either a `Local` (`sbxd`) or `Remote` (`sing-box` API) Target.
pub async fn connect_target(target: &TargetConfig) -> Result<TargetClient, RpcError> {
    match target {
        TargetConfig::Local { socket_path, .. } => {
            let path = socket_path
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(default_socket_path);
            let mut daemon = DaemonClient::connect_socket(&path).await?;
            let instance = match daemon.get_api_endpoint().await {
                Ok(ep) if ep.available && !ep.url.is_empty() => {
                    match InstanceClient::connect(&ep.url, &ep.secret).await {
                        Ok(client) => Some(client),
                        Err(err) => {
                            tracing::debug!(error = %err, "local daemon reported API endpoint, but instance connection failed");
                            None
                        }
                    }
                }
                Ok(_) => None,
                Err(err) => {
                    tracing::debug!(error = %err, "failed to query local daemon API endpoint");
                    None
                }
            };
            Ok(TargetClient::Local { daemon, instance })
        }
        TargetConfig::Remote { url, secret, .. } => {
            let instance = InstanceClient::connect(url, secret).await?;
            Ok(TargetClient::Remote { instance })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn instance_client_rejects_empty_and_bad_uri() {
        assert!(matches!(
            InstanceClient::connect("", "sec").await,
            Err(RpcError::InvalidUri(_))
        ));
        assert!(matches!(
            InstanceClient::connect("ftp://127.0.0.1:9090", "sec").await,
            Err(RpcError::InvalidUri(_))
        ));
        assert!(matches!(
            InstanceClient::connect("http://127.0.0.1:9090", "bad\nsecret").await,
            Err(RpcError::InvalidUri(_))
        ));
    }

    #[tokio::test]
    async fn authorized_request_attaches_bearer_header() {
        let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let client = InstanceClient {
            inner: StartedServiceClient::new(channel.clone()),
            secret: "my-secret-token".to_owned(),
        };
        let req = client.authorized_request(()).expect("valid header");
        assert_eq!(
            req.metadata().get("authorization").and_then(|v| v.to_str().ok()),
            Some("Bearer my-secret-token")
        );

        let no_secret = InstanceClient {
            inner: StartedServiceClient::new(channel),
            secret: String::new(),
        };
        let req2 = no_secret.authorized_request(()).expect("valid empty");
        assert!(req2.metadata().get("authorization").is_none());
    }

    #[test]
    fn default_socket_path_is_deterministic_without_pid() {
        let p1 = default_socket_path();
        let p2 = default_socket_path();
        assert_eq!(p1, p2, "default_socket_path must be deterministic across calls");
        let rendered = p1.to_string_lossy();
        let pid_sock = format!("sbxd-{}.sock", std::process::id());
        assert!(
            !rendered.contains(&pid_sock),
            "default_socket_path must never embed process ID: {rendered}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_default_socket_path_scopes_by_uid_when_xdg_unset() {
        let with_xdg = unix_default_socket_path(Some("/run/user/1000"), 1000);
        assert_eq!(with_xdg, PathBuf::from("/run/user/1000/sbxd.sock"));

        let without_xdg = unix_default_socket_path(None, 1042);
        assert_eq!(
            without_xdg,
            std::env::temp_dir().join("sbx-1042").join("sbxd.sock")
        );

        let empty_xdg = unix_default_socket_path(Some(""), 1042);
        assert_eq!(empty_xdg, without_xdg);
    }

    #[test]
    fn sanitize_pipe_username_strips_unsafe_chars() {
        assert_eq!(sanitize_pipe_username(Some("Alice_01")), "Alice_01");
        assert_eq!(
            sanitize_pipe_username(Some(r"DOMAIN\user name/..")),
            "DOMAINusername.."
        );
        assert_eq!(sanitize_pipe_username(Some("///")), "default");
        assert_eq!(sanitize_pipe_username(None), "default");
    }
}
