//! `tonic` gRPC implementation of `sbxd.DaemonService`.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use sbx_proto::sbxd::{
    ApiEndpoint, BinaryInfo, BinaryInstallProgress, BinaryList, CheckConfigRequest,
    CheckConfigResponse, DaemonInfo, InstallBinaryRequest, InstanceActionResponse, InstanceState,
    PrivilegeMode, SelectBinaryRequest, ServiceInstallStatus, SetSystemProxyRequest,
    StartInstanceRequest, SystemProxyState, daemon_service_server::DaemonService,
};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::binaries::BinaryManager;
use crate::platform::PlatformOps;
use crate::supervisor::Supervisor;

pub struct DaemonServiceImpl {
    socket_path: PathBuf,
    privileged: bool,
    binaries: Arc<BinaryManager>,
    supervisor: Arc<Supervisor>,
    platform: Arc<dyn PlatformOps>,
    shutdown_rx: watch::Receiver<bool>,
}

impl DaemonServiceImpl {
    pub fn new(
        socket_path: PathBuf,
        privileged: bool,
        binaries: Arc<BinaryManager>,
        supervisor: Arc<Supervisor>,
        platform: Arc<dyn PlatformOps>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            socket_path,
            privileged,
            binaries,
            supervisor,
            platform,
            shutdown_rx,
        }
    }

    fn capture_peer_context<T>(&self, request: &Request<T>) {
        #[cfg(unix)]
        if let Some(info) = request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()
            && let Some(cred) = &info.peer_cred
            && cred.uid() > 0
        {
            self.platform.record_peer_uid(cred.uid());
        }
        #[cfg(windows)]
        if let Some(info) = request
            .extensions()
            .get::<crate::peer_auth::WindowsPipeConnectInfo>()
            && let Some(sid) = info.client_sid.as_deref()
        {
            self.platform.record_peer_sid(sid);
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = request;
        }
    }
}

#[tonic::async_trait]
impl DaemonService for DaemonServiceImpl {
    type SubscribeInstanceStateStream =
        Pin<Box<dyn Stream<Item = Result<InstanceState, Status>> + Send + 'static>>;
    type InstallBinaryStream =
        Pin<Box<dyn Stream<Item = Result<BinaryInstallProgress, Status>> + Send + 'static>>;

    async fn get_daemon_info(&self, request: Request<()>) -> Result<Response<DaemonInfo>, Status> {
        self.capture_peer_context(&request);
        let privilege_mode = if self.privileged {
            PrivilegeMode::System as i32
        } else {
            PrivilegeMode::User as i32
        };

        Ok(Response::new(DaemonInfo {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            privilege_mode,
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            socket_path: self.socket_path.to_string_lossy().into_owned(),
            active_binary: self.binaries.active_binary(),
        }))
    }

    async fn get_instance_state(
        &self,
        _request: Request<()>,
    ) -> Result<Response<InstanceState>, Status> {
        Ok(Response::new(self.supervisor.current_state()))
    }

    async fn subscribe_instance_state(
        &self,
        request: Request<()>,
    ) -> Result<Response<Self::SubscribeInstanceStateStream>, Status> {
        self.capture_peer_context(&request);
        let mut state_rx = self.supervisor.subscribe_state();
        let mut shutdown_rx = self.shutdown_rx.clone();

        let stream = async_stream::stream! {
            if *shutdown_rx.borrow() {
                return;
            }
            let initial = state_rx.borrow_and_update().clone();
            yield Ok(initial);
            loop {
                let next_state = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    changed = state_rx.changed() => {
                        match changed {
                            Ok(()) => state_rx.borrow().clone(),
                            Err(_) => break,
                        }
                    }
                };
                yield Ok(next_state);
            }
        };
        Ok(Response::new(Box::pin(stream)))
    }

    async fn get_api_endpoint(
        &self,
        _request: Request<()>,
    ) -> Result<Response<ApiEndpoint>, Status> {
        Ok(Response::new(self.supervisor.api_endpoint()))
    }

    async fn start_instance(
        &self,
        request: Request<StartInstanceRequest>,
    ) -> Result<Response<InstanceActionResponse>, Status> {
        self.capture_peer_context(&request);
        let resp = self.supervisor.start_instance(request.into_inner()).await;
        Ok(Response::new(resp))
    }

    async fn reload_instance(
        &self,
        request: Request<StartInstanceRequest>,
    ) -> Result<Response<InstanceActionResponse>, Status> {
        self.capture_peer_context(&request);
        let resp = self.supervisor.reload_instance(request.into_inner()).await;
        Ok(Response::new(resp))
    }

    async fn stop_instance(
        &self,
        request: Request<()>,
    ) -> Result<Response<InstanceActionResponse>, Status> {
        self.capture_peer_context(&request);
        let resp = self.supervisor.stop_instance().await;
        Ok(Response::new(resp))
    }

    async fn check_config(
        &self,
        request: Request<CheckConfigRequest>,
    ) -> Result<Response<CheckConfigResponse>, Status> {
        let req = request.into_inner();
        let resp = self.supervisor.check_config(&req.compiled_json).await;
        Ok(Response::new(resp))
    }

    async fn get_system_proxy(
        &self,
        request: Request<()>,
    ) -> Result<Response<SystemProxyState>, Status> {
        self.capture_peer_context(&request);
        let platform = Arc::clone(&self.platform);
        let state = tokio::task::spawn_blocking(move || platform.get_system_proxy())
            .await
            .map_err(|e| Status::internal(format!("system proxy task failed: {e}")))?;
        Ok(Response::new(state))
    }

    async fn set_system_proxy(
        &self,
        request: Request<SetSystemProxyRequest>,
    ) -> Result<Response<SystemProxyState>, Status> {
        self.capture_peer_context(&request);
        let req = request.into_inner();
        let state = self
            .supervisor
            .set_system_proxy(req)
            .await
            .map_err(Status::failed_precondition)?;
        Ok(Response::new(state))
    }

    async fn get_service_install_status(
        &self,
        _request: Request<()>,
    ) -> Result<Response<ServiceInstallStatus>, Status> {
        let platform = Arc::clone(&self.platform);
        let status = tokio::task::spawn_blocking(move || platform.get_service_install_status())
            .await
            .map_err(|e| Status::internal(format!("service status task failed: {e}")))?;
        Ok(Response::new(status))
    }

    async fn list_binaries(
        &self,
        _request: Request<()>,
    ) -> Result<Response<BinaryList>, Status> {
        let binaries = Arc::clone(&self.binaries);
        let list = tokio::task::spawn_blocking(move || binaries.list_binaries())
            .await
            .map_err(|e| Status::internal(format!("list_binaries task failed: {e}")))?;
        Ok(Response::new(BinaryList { binaries: list }))
    }

    async fn select_binary(
        &self,
        request: Request<SelectBinaryRequest>,
    ) -> Result<Response<BinaryInfo>, Status> {
        let path = PathBuf::from(request.into_inner().path);
        let binaries = Arc::clone(&self.binaries);
        let info = tokio::task::spawn_blocking(move || binaries.select_binary(&path))
            .await
            .map_err(|e| Status::internal(format!("select_binary task failed: {e}")))?
            .map_err(Status::from)?;
        Ok(Response::new(info))
    }

    async fn install_binary(
        &self,
        request: Request<InstallBinaryRequest>,
    ) -> Result<Response<Self::InstallBinaryStream>, Status> {
        let version = request.into_inner().version;
        let binaries = Arc::clone(&self.binaries);
        let shutdown_rx = self.shutdown_rx.clone();
        let (tx, rx) = mpsc::channel(16);

        tokio::spawn(async move {
            binaries
                .install_binary_with_shutdown(version, tx, shutdown_rx)
                .await;
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}
