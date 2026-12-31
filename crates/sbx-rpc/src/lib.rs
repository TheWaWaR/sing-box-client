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
    ServiceStatus, SetGroupExpandRequest, SetTailscaleExitNodeRequest, StartedAt, Status,
    StunTestProgress, StunTestRequest, SubscribeConnectionsRequest, SubscribeStatusRequest,
    TailscaleLogoutRequest, TailscaleReauthenticateRequest, TailscaleStatusUpdate, UrlTestRequest,
    Version, VpnAuthResponseSubmission, VpnStatusUpdate,
    started_service_client::StartedServiceClient,
};
use thiserror::Error;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use tonic::{Request, Streaming};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REMOTE_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const REMOTE_HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const REMOTE_HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(any(target_os = "windows", test))]
const WINDOWS_SYSTEM_SID: &str = "S-1-5-18";
#[cfg(any(target_os = "windows", test))]
const WINDOWS_ADMINISTRATORS_SID: &str = "S-1-5-32-544";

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

/// Default platform socket / named pipe path for the privileged system-service `sbxd` (TUN mode).
pub fn default_privileged_socket_path() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/run/sbxd/sbxd.sock")
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/var/run/sbxd.sock")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"\\.\pipe\sbxd-system")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        PathBuf::from("/var/run/sbxd.sock")
    }
}

/// Returns `true` when `host` is one of the allowed loopback hosts (`127.0.0.1`, `::1`, `[::1]`, `localhost`).
pub fn is_loopback_remote_host(host: &str) -> bool {
    let stripped = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    stripped == "127.0.0.1" || stripped == "::1" || stripped.eq_ignore_ascii_case("localhost")
}

/// Normalizes and validates a `sing-box` `StartedService` endpoint URL:
/// - Schemeless `host:port` defaults to `https://host:port`.
/// - Plaintext `http://` is rejected for non-loopback hosts unless `allow_insecure_http` is
///   explicitly `true` AND no credentials (`secret` or URL userinfo) are present.
pub fn normalize_remote_target_url(
    url: &str,
    secret: &str,
    allow_insecure_http: bool,
) -> Result<String, RpcError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(RpcError::InvalidUri(url.to_owned()));
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };

    let uri: Uri = normalized
        .parse()
        .map_err(|_| RpcError::InvalidUri(url.to_owned()))?;
    let Some(authority) = uri.authority() else {
        return Err(RpcError::InvalidUri(url.to_owned()));
    };
    if !matches!(uri.scheme_str(), Some("http") | Some("https")) {
        return Err(RpcError::InvalidUri(url.to_owned()));
    }
    let Some(host) = uri.host() else {
        return Err(RpcError::InvalidUri(url.to_owned()));
    };

    let has_userinfo = authority.as_str().contains('@');
    if uri.scheme_str() == Some("http") && !is_loopback_remote_host(host) {
        if !allow_insecure_http || !secret.trim().is_empty() || has_userinfo {
            return Err(RpcError::InvalidUri(format!(
                "plaintext http:// is rejected for non-loopback remote host `{host}`; use https:// or a loopback host (127.0.0.1, ::1, localhost)"
            )));
        }
    }

    Ok(normalized)
}

#[cfg(any(target_os = "windows", test))]
fn is_authorized_windows_pipe_server_sid(
    server_user_sid: &str,
    server_owner_sid: Option<&str>,
    current_user_sid: &str,
) -> bool {
    if server_user_sid.is_empty() || current_user_sid.is_empty() {
        return false;
    }
    server_user_sid.eq_ignore_ascii_case(current_user_sid)
        || server_user_sid.eq_ignore_ascii_case(WINDOWS_SYSTEM_SID)
        || server_user_sid.eq_ignore_ascii_case(WINDOWS_ADMINISTRATORS_SID)
        || server_owner_sid
            .is_some_and(|owner| owner.eq_ignore_ascii_case(WINDOWS_ADMINISTRATORS_SID))
}

#[cfg(target_os = "windows")]
mod windows_pipe_auth {
    use super::{
        WINDOWS_ADMINISTRATORS_SID, WINDOWS_SYSTEM_SID, is_authorized_windows_pipe_server_sid,
    };
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use tokio::net::windows::named_pipe::NamedPipeClient;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_OWNER_CLASS: u32 = 4;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const SE_KERNEL_OBJECT: u32 = 6;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUserInfo {
        user: SidAndAttributes,
    }

    #[repr(C)]
    struct TokenOwnerInfo {
        owner: *mut c_void,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetNamedPipeServerProcessId(pipe: *mut c_void, server_process_id: *mut u32) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(object: *mut c_void) -> i32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            ppdacl: *mut *mut c_void,
            ppsacl: *mut *mut c_void,
            ppsecurity_descriptor: *mut *mut c_void,
        ) -> u32;
    }

    struct OwnedHandle(*mut c_void);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 kernel handle opened by `OpenProcess`/`OpenProcessToken`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    struct LocalAllocGuard(*mut c_void);

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by Win32 (`ConvertSidToStringSidW` or `GetSecurityInfo`).
                unsafe {
                    let _ = LocalFree(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn sid_ptr_to_string(sid: *mut c_void) -> io::Result<String> {
        if sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "encountered null SID pointer",
            ));
        }
        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` points to a valid SID in a live buffer; `wide_ptr` is freed via `LocalFree`.
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) };
        if ok == 0 || wide_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalAllocGuard(wide_ptr.cast());
        let mut len = 0usize;
        // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
        unsafe {
            while *wide_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            Ok(String::from_utf16_lossy(slice))
        }
    }

    fn query_token_info_bytes(token: *mut c_void, info_class: u32) -> io::Result<Vec<u8>> {
        let mut needed: u32 = 0;
        // SAFETY: First pass queries required buffer length for `info_class`.
        let first_ok =
            unsafe { GetTokenInformation(token, info_class, std::ptr::null_mut(), 0, &mut needed) };
        if first_ok == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) || needed == 0 {
                return Err(err);
            }
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is sized to `needed` bytes as reported by `GetTokenInformation`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                info_class,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    fn query_process_token_sids(process_handle: *mut c_void) -> io::Result<(String, Option<String>)> {
        let mut raw_token: *mut c_void = std::ptr::null_mut();
        // SAFETY: `process_handle` is a valid process handle or `GetCurrentProcess()`.
        let ok = unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut raw_token) };
        if ok == 0 || raw_token.is_null() {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(raw_token);

        let user_buf = query_token_info_bytes(token.0, TOKEN_USER_CLASS)?;
        if user_buf.len() < std::mem::size_of::<TokenUserInfo>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TokenUser buffer smaller than expected",
            ));
        }
        // SAFETY: `user_buf` was populated by `GetTokenInformation(TokenUser)` and remains alive.
        let user_sid = unsafe {
            let info = &*(user_buf.as_ptr().cast::<TokenUserInfo>());
            sid_ptr_to_string(info.user.sid)?
        };

        let owner_sid = query_token_info_bytes(token.0, TOKEN_OWNER_CLASS)
            .ok()
            .and_then(|owner_buf| {
                if owner_buf.len() < std::mem::size_of::<TokenOwnerInfo>() {
                    return None;
                }
                // SAFETY: `owner_buf` was populated by `GetTokenInformation(TokenOwner)` and remains alive.
                unsafe {
                    let info = &*(owner_buf.as_ptr().cast::<TokenOwnerInfo>());
                    sid_ptr_to_string(info.owner).ok()
                }
            });

        Ok((user_sid, owner_sid))
    }

    fn query_pipe_kernel_owner_sid(pipe_handle: *mut c_void) -> io::Result<String> {
        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        // SAFETY: Queries the kernel object owner SID on the opened named pipe handle.
        let code = unsafe {
            GetSecurityInfo(
                pipe_handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _sd_guard = LocalAllocGuard(sd);
        sid_ptr_to_string(owner_sid)
    }

    pub(super) fn verify_named_pipe_server(
        client: &NamedPipeClient,
        path: &Path,
    ) -> io::Result<()> {
        // SAFETY: `GetCurrentProcess` returns a constant pseudo-handle requiring no close.
        let current_proc = unsafe { GetCurrentProcess() };
        let (current_user_sid, _) = query_process_token_sids(current_proc).map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("failed to query current user SID: {e}"),
            )
        })?;

        let pipe_handle = client.as_raw_handle();
        let mut server_pid: u32 = 0;
        // SAFETY: `pipe_handle` is a live `NamedPipeClient` handle.
        let ok = unsafe { GetNamedPipeServerProcessId(pipe_handle, &mut server_pid) };
        if ok == 0 || server_pid == 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing named pipe `{}`: GetNamedPipeServerProcessId failed ({err})",
                    path.display()
                ),
            ));
        }

        // SAFETY: Opening server process with minimal `PROCESS_QUERY_LIMITED_INFORMATION` rights.
        let raw_proc =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) };
        let token_sids = if raw_proc.is_null() {
            Err(io::Error::last_os_error())
        } else {
            let proc_handle = OwnedHandle(raw_proc);
            query_process_token_sids(proc_handle.0)
        };

        match token_sids {
            Ok((server_user_sid, server_owner_sid)) => {
                if !is_authorized_windows_pipe_server_sid(
                    &server_user_sid,
                    server_owner_sid.as_deref(),
                    &current_user_sid,
                ) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing named pipe `{}`: server PID {server_pid} SID `{server_user_sid}` is not current user `{current_user_sid}`, SYSTEM ({WINDOWS_SYSTEM_SID}), or Administrators ({WINDOWS_ADMINISTRATORS_SID})",
                            path.display()
                        ),
                    ));
                }
                Ok(())
            }
            Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                // Standard users cannot open a Session 0 `NT AUTHORITY\SYSTEM` process token with
                // `TOKEN_QUERY`; verify via kernel pipe object security descriptor that the pipe
                // creator/owner SID is `SYSTEM` or `Administrators` (failing closed otherwise).
                let pipe_owner = query_pipe_kernel_owner_sid(pipe_handle).map_err(|sec_err| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing named pipe `{}`: unable to verify server PID {server_pid} token ({err}) or pipe owner SID ({sec_err})",
                            path.display()
                        ),
                    )
                })?;
                if !pipe_owner.eq_ignore_ascii_case(WINDOWS_SYSTEM_SID)
                    && !pipe_owner.eq_ignore_ascii_case(WINDOWS_ADMINISTRATORS_SID)
                    && !pipe_owner.eq_ignore_ascii_case(&current_user_sid)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing named pipe `{}`: pipe owner SID `{pipe_owner}` is not current user `{current_user_sid}`, SYSTEM, or Administrators",
                            path.display()
                        ),
                    ));
                }
                Ok(())
            }
            Err(err) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing named pipe `{}`: failed to inspect server PID {server_pid} token ({err})",
                    path.display()
                ),
            )),
        }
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

        #[cfg(target_os = "windows")]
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
                                Ok(client) => {
                                    windows_pipe_auth::verify_named_pipe_server(&client, &path)?;
                                    return Ok::<_, std::io::Error>(TokioIo::new(client));
                                }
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
    ///
    /// Schemeless `host:port` defaults to `https://host:port`. Non-loopback plaintext `http://`
    /// is rejected unless explicitly opted in with no credentials via [`Self::connect_with_options`].
    pub async fn connect(url: &str, secret: &str) -> Result<Self, RpcError> {
        Self::connect_with_options(url, secret, false).await
    }

    /// Connects to a Remote `sing-box` `StartedService` Target enforcing TLS on non-loopback hosts.
    pub async fn connect_remote(url: &str, secret: &str) -> Result<Self, RpcError> {
        Self::connect_with_options(url, secret, false).await
    }

    /// Connects to a `sing-box` `StartedService` endpoint, allowing plaintext `http://` on
    /// non-loopback hosts only when `allow_insecure_http` is `true` and no credentials are used.
    pub async fn connect_with_options(
        url: &str,
        secret: &str,
        allow_insecure_http: bool,
    ) -> Result<Self, RpcError> {
        let normalized = normalize_remote_target_url(url, secret, allow_insecure_http)?;
        let uri: Uri = normalized
            .parse()
            .map_err(|_| RpcError::InvalidUri(url.to_owned()))?;
        let is_https = uri.scheme_str() == Some("https");

        // Validate secret eagerly if provided so invalid header characters fail fast.
        if !secret.is_empty() {
            let header = format!("Bearer {secret}");
            MetadataValue::try_from(header.as_str())
                .map_err(|_| RpcError::InvalidUri("invalid authorization secret".to_owned()))?;
        }

        let mut endpoint = Endpoint::from_shared(normalized)
            .map_err(|e| RpcError::InvalidUri(e.to_string()))?
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .tcp_keepalive(Some(REMOTE_TCP_KEEPALIVE))
            .http2_keep_alive_interval(REMOTE_HTTP2_KEEPALIVE_INTERVAL)
            .keep_alive_timeout(REMOTE_HTTP2_KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true);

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

    pub async fn subscribe_service_status(
        &mut self,
    ) -> Result<Streaming<ServiceStatus>, RpcError> {
        let req = self.authorized_request(())?;
        Ok(self.inner.subscribe_service_status(req).await?.into_inner())
    }

    pub async fn set_group_expand(
        &mut self,
        group_tag: impl Into<String>,
        is_expand: bool,
    ) -> Result<(), RpcError> {
        let req = self.authorized_request(SetGroupExpandRequest {
            group_tag: group_tag.into(),
            is_expand,
        })?;
        self.inner.set_group_expand(req).await?;
        Ok(())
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
            let instance = InstanceClient::connect_remote(url, secret).await?;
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

    #[tokio::test]
    async fn remote_url_defaults_schemeless_to_https_and_enforces_tls_on_non_loopback() {
        // Schemeless host:port defaults to https://
        assert_eq!(
            normalize_remote_target_url("edge.example.com:9090", "token", false)
                .expect("schemeless defaults to https"),
            "https://edge.example.com:9090"
        );
        assert_eq!(
            normalize_remote_target_url("127.0.0.1:9090", "", false)
                .expect("schemeless loopback defaults to https"),
            "https://127.0.0.1:9090"
        );

        // Explicit http:// allowed on loopback hosts (127.0.0.1, ::1, [::1], localhost)
        for loopback in [
            "http://127.0.0.1:9090",
            "http://[::1]:9090",
            "http://localhost:9090",
            "http://LOCALHOST:9090",
        ] {
            assert_eq!(
                normalize_remote_target_url(loopback, "sec", false)
                    .expect("loopback http allowed"),
                loopback
            );
        }

        // Plaintext http:// rejected for non-loopback hosts with or without secret by default
        assert!(matches!(
            normalize_remote_target_url("http://edge.example.com:9090", "sec", false),
            Err(RpcError::InvalidUri(_))
        ));
        assert!(matches!(
            normalize_remote_target_url("http://edge.example.com:9090", "", false),
            Err(RpcError::InvalidUri(_))
        ));
        assert!(matches!(
            InstanceClient::connect_remote("http://203.0.113.10:9090", "").await,
            Err(RpcError::InvalidUri(_))
        ));

        // Explicit opt-in allows plaintext http:// ONLY when no secret or userinfo credentials exist
        assert_eq!(
            normalize_remote_target_url("http://203.0.113.10:9090", "", true)
                .expect("explicit opt-in without credentials"),
            "http://203.0.113.10:9090"
        );
        assert!(matches!(
            normalize_remote_target_url("http://203.0.113.10:9090", "secret", true),
            Err(RpcError::InvalidUri(_))
        ));
        assert!(matches!(
            normalize_remote_target_url("http://alice:pass@203.0.113.10:9090", "", true),
            Err(RpcError::InvalidUri(_))
        ));
    }

    #[test]
    fn windows_pipe_server_sid_policy_accepts_only_user_system_or_admin() {
        let alice = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let bob = "S-1-5-21-3623811015-3361044348-30300820-1014";

        // Same user SID allowed
        assert!(is_authorized_windows_pipe_server_sid(alice, None, alice));
        // NT AUTHORITY\SYSTEM allowed
        assert!(is_authorized_windows_pipe_server_sid("S-1-5-18", None, alice));
        // BUILTIN\Administrators as TokenUser or elevated TokenOwner allowed
        assert!(is_authorized_windows_pipe_server_sid("S-1-5-32-544", None, alice));
        assert!(is_authorized_windows_pipe_server_sid(
            bob,
            Some("S-1-5-32-544"),
            alice
        ));
        // Different non-elevated local user rejected (pipe squatting defense)
        assert!(!is_authorized_windows_pipe_server_sid(bob, Some(bob), alice));
        assert!(!is_authorized_windows_pipe_server_sid(bob, None, alice));
        assert!(!is_authorized_windows_pipe_server_sid("", None, alice));
    }
}
