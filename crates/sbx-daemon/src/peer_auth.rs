//! OS peer-credential verification for local IPC (`SO_PEERCRED` / `LOCAL_PEERCRED` on Unix, Named Pipe ACL on Windows).

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuthPolicy {
    /// User mode: permit only peers with effective UID equal to `expected_uid`.
    User { expected_uid: u32 },
    /// Privileged/system mode: permit only `owner_uid` (if configured) or root (`0`).
    Privileged { owner_uid: Option<u32> },
}

impl PeerAuthPolicy {
    pub fn is_uid_allowed(&self, peer_uid: u32) -> bool {
        match *self {
            Self::User { expected_uid } => peer_uid == expected_uid,
            Self::Privileged { owner_uid } => {
                peer_uid == 0 || owner_uid.is_some_and(|owner| peer_uid == owner)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedPeer {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_pipe_sddl(
    policy: PeerAuthPolicy,
    owner_sid: Option<&str>,
) -> std::io::Result<String> {
    match policy {
        PeerAuthPolicy::User { .. } => Ok("D:P(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)".to_owned()),
        PeerAuthPolicy::Privileged { .. } => {
            let mut sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_owned();
            if let Some(sid) = owner_sid {
                if !is_valid_windows_sid(sid) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid Windows owner SID `{sid}`"),
                    ));
                }
                sddl.push_str(&format!("(A;;GA;;;{sid})"));
            }
            Ok(sddl)
        }
    }
}

#[cfg(any(windows, test))]
fn is_valid_windows_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 128
        && rest
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(unix)]
mod unix_impl {
    use super::{PeerAuthPolicy, VerifiedPeer};
    use futures_core::Stream;
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::net::{UnixListener, UnixStream};

    unsafe extern "C" {
        fn geteuid() -> u32;
        fn lchown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
    }

    pub fn current_euid() -> u32 {
        // SAFETY: `geteuid` is always safe to invoke and has no preconditions.
        unsafe { geteuid() }
    }

    fn verify_root_owned_ancestors(dir: &Path) -> io::Result<()> {
        let abs = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(dir)
        };

        // Check every lexical prefix so no non-root symlink can redirect resolution.
        let mut prefix = PathBuf::new();
        for comp in abs.components() {
            prefix.push(comp);
            if let Ok(meta) = std::fs::symlink_metadata(&prefix)
                && meta.file_type().is_symlink()
                && meta.uid() != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing privileged socket directory: non-root symlink `{}`",
                        prefix.display()
                    ),
                ));
            }
        }

        let canonical = std::fs::canonicalize(&abs)?;
        let mut cur: Option<&Path> = Some(&canonical);
        while let Some(p) = cur {
            let meta = std::fs::symlink_metadata(p)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing privileged socket ancestor `{}`: not a real directory",
                        p.display()
                    ),
                ));
            }
            if meta.uid() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing privileged socket ancestor `{}`: owned by uid {} (must be root uid 0)",
                        p.display(),
                        meta.uid()
                    ),
                ));
            }
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing privileged socket ancestor `{}`: group/world-writable mode {:o}",
                        p.display(),
                        meta.permissions().mode() & 0o777
                    ),
                ));
            }
            cur = p.parent();
        }
        Ok(())
    }

    fn prepare_privileged_parent(parent: &Path) -> io::Result<()> {
        let abs = if parent.is_absolute() {
            parent.to_path_buf()
        } else {
            std::env::current_dir()?.join(parent)
        };

        if std::fs::symlink_metadata(&abs).is_err() {
            // Validate nearest existing ancestor before creating missing subdirectories.
            let mut probe = abs.as_path();
            while let Some(anc) = probe.parent() {
                if std::fs::symlink_metadata(anc).is_ok() {
                    verify_root_owned_ancestors(anc)?;
                    break;
                }
                probe = anc;
            }
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(&abs)?;
        }

        verify_root_owned_ancestors(&abs)
    }

    fn prepare_user_parent(parent: &Path) -> io::Result<()> {
        let tmp_dir = std::env::temp_dir();
        let is_private_dir = (parent != tmp_dir && parent.starts_with(&tmp_dir))
            || parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("sbx"));

        if std::fs::symlink_metadata(parent).is_err() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }

        if is_private_dir {
            let meta = std::fs::symlink_metadata(parent)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing user socket parent `{}`: symlink or non-directory",
                        parent.display()
                    ),
                ));
            }
            if meta.uid() != current_euid() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing user socket parent `{}`: owned by uid {}, expected {}",
                        parent.display(),
                        meta.uid(),
                        current_euid()
                    ),
                ));
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    fn ensure_socket_not_symlink(path: &Path) -> io::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to change permissions/ownership on non-socket or symlink `{}`",
                    path.display()
                ),
            ));
        }
        Ok(())
    }

    /// Verifies the peer credentials on an accepted Unix Domain Socket stream.
    pub fn verify_unix_peer(
        stream: &UnixStream,
        policy: PeerAuthPolicy,
    ) -> Result<VerifiedPeer, String> {
        let cred = stream
            .peer_cred()
            .map_err(|e| format!("failed to read peer credentials: {e}"))?;
        let uid = cred.uid();
        if !policy.is_uid_allowed(uid) {
            return Err(format!(
                "peer uid {uid} is not permitted by policy {policy:?}"
            ));
        }
        Ok(VerifiedPeer {
            uid,
            gid: cred.gid(),
            pid: cred.pid(),
        })
    }

    /// Incoming stream for `tonic::transport::Server` that enforces OS peer credential checks
    /// before handing any socket to tonic/HTTP2.
    pub struct PeerAuthUnixIncoming {
        listener: UnixListener,
        policy: PeerAuthPolicy,
        on_peer_uid: Option<std::sync::Arc<dyn Fn(u32) + Send + Sync>>,
    }

    impl PeerAuthUnixIncoming {
        pub fn new(listener: UnixListener, policy: PeerAuthPolicy) -> Self {
            Self {
                listener,
                policy,
                on_peer_uid: None,
            }
        }

        pub fn with_peer_uid_observer(
            mut self,
            observer: std::sync::Arc<dyn Fn(u32) + Send + Sync>,
        ) -> Self {
            self.on_peer_uid = Some(observer);
            self
        }

        pub fn policy(&self) -> PeerAuthPolicy {
            self.policy
        }
    }

    impl Stream for PeerAuthUnixIncoming {
        type Item = io::Result<UnixStream>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.get_mut();
            loop {
                match this.listener.poll_accept(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(err))),
                    Poll::Ready(Ok((stream, _addr))) => {
                        match verify_unix_peer(&stream, this.policy) {
                            Ok(peer) => {
                                if peer.uid > 0
                                    && let Some(ref obs) = this.on_peer_uid
                                {
                                    obs(peer.uid);
                                }
                                tracing::debug!(
                                    uid = peer.uid,
                                    gid = peer.gid,
                                    pid = ?peer.pid,
                                    "accepted authenticated unix peer"
                                );
                                return Poll::Ready(Some(Ok(stream)));
                            }
                            Err(reason) => {
                                tracing::warn!(%reason, "rejected unauthorized unix peer before RPC dispatch");
                                drop(stream);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Safely binds a Unix Domain Socket with stale-socket detection and restricted permissions.
    ///
    /// Existing regular files or symlinks at `path` immediately fail with `AlreadyExists` without
    /// ever calling `connect` or `remove_file`. Stale sockets are removed only after verifying
    /// `symlink_metadata` is a real Unix socket and probing fails with `ConnectionRefused` / `NotFound`.
    pub fn bind_unix_listener(
        path: &Path,
        policy: PeerAuthPolicy,
    ) -> io::Result<PeerAuthUnixIncoming> {
        // Inspect existing path BEFORE touching anything: refuse regular files and symlinks immediately.
        match std::fs::symlink_metadata(path) {
            Ok(meta) => {
                let ft = meta.file_type();
                if ft.is_symlink() || !ft.is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to bind over existing non-socket or symlink path `{}`",
                            path.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            match policy {
                PeerAuthPolicy::Privileged { .. } => prepare_privileged_parent(parent)?,
                PeerAuthPolicy::User { .. } => prepare_user_parent(parent)?,
            }
        }

        // Handle stale vs active Unix socket if it exists.
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            let ft = meta.file_type();
            if ft.is_symlink() || !ft.is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to remove existing non-socket or symlink path `{}`",
                        path.display()
                    ),
                ));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "socket `{}` is already in use by an active daemon",
                            path.display()
                        ),
                    ));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    let recheck = std::fs::symlink_metadata(path)?;
                    if recheck.file_type().is_symlink() || !recheck.file_type().is_socket() {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "refusing to remove existing non-socket or symlink path `{}`",
                                path.display()
                            ),
                        ));
                    }
                    tracing::info!(path = %path.display(), "removing stale daemon socket");
                    std::fs::remove_file(path)?;
                }
                Err(err) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!(
                            "refusing to remove existing path `{}`: {err}",
                            path.display()
                        ),
                    ));
                }
            }
        }

        let listener = UnixListener::bind(path)?;

        let apply_perms = (|| -> io::Result<()> {
            ensure_socket_not_symlink(path)?;

            match policy {
                PeerAuthPolicy::User { .. } | PeerAuthPolicy::Privileged { owner_uid: None } => {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
                PeerAuthPolicy::Privileged {
                    owner_uid: Some(owner_uid),
                } => {
                    if owner_uid != 0 {
                        if current_euid() != 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "cannot assign privileged socket ownership to uid {owner_uid} without root privileges"
                                ),
                            ));
                        }
                        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "socket path contains interior NUL byte",
                            )
                        })?;
                        // SAFETY: valid NUL-terminated path; `lchown` never follows symlinks;
                        // gid u32::MAX (-1) leaves group unchanged.
                        let rc = unsafe { lchown(cpath.as_ptr(), owner_uid, u32::MAX) };
                        if rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                        ensure_socket_not_symlink(path)?;
                    }
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
            }
            Ok(())
        })();

        if let Err(err) = apply_perms {
            drop(listener);
            if ensure_socket_not_symlink(path).is_ok() {
                let _ = std::fs::remove_file(path);
            }
            return Err(err);
        }

        Ok(PeerAuthUnixIncoming::new(listener, policy))
    }
}

#[cfg(unix)]
pub use unix_impl::{PeerAuthUnixIncoming, bind_unix_listener, current_euid, verify_unix_peer};

#[cfg(windows)]
mod windows_impl {
    use super::PeerAuthPolicy;
    use futures_core::Stream;
    use std::ffi::OsString;
    use std::io;
    use std::path::Path;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tonic::transport::server::Connected;

    use std::os::windows::io::AsRawHandle;

    #[derive(Debug, Clone, Default)]
    pub struct WindowsPipeConnectInfo {
        pub client_sid: Option<String>,
    }

    /// Wrapper around `NamedPipeServer` implementing `tonic::transport::server::Connected`.
    pub struct AuthenticatedNamedPipe {
        inner: NamedPipeServer,
        connect_info: WindowsPipeConnectInfo,
    }

    impl Connected for AuthenticatedNamedPipe {
        type ConnectInfo = WindowsPipeConnectInfo;

        fn connect_info(&self) -> Self::ConnectInfo {
            self.connect_info.clone()
        }
    }

    impl AsyncRead for AuthenticatedNamedPipe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for AuthenticatedNamedPipe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut std::ffi::c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut std::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    struct OwnedSecurityDescriptor {
        ptr: *mut std::ffi::c_void,
    }

    impl OwnedSecurityDescriptor {
        fn from_sddl(sddl: &str) -> io::Result<Self> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `wide` is NUL-terminated UTF-16, `sd` receives an allocated security descriptor
            // freed via `LocalFree` in `Drop`.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { ptr: sd })
        }
    }

    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    let _ = LocalFree(self.ptr);
                }
                self.ptr = std::ptr::null_mut();
            }
        }
    }

    fn create_pipe_instance(
        pipe_name: &OsString,
        first: bool,
        policy: PeerAuthPolicy,
    ) -> io::Result<NamedPipeServer> {
        let sddl = super::build_windows_pipe_sddl(policy, None)?;
        let sd = OwnedSecurityDescriptor::from_sddl(&sddl)?;
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.ptr,
            b_inherit_handle: 0,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first)
            .reject_remote_clients(true);
        // SAFETY: `sa` is a valid `SECURITY_ATTRIBUTES` struct whose security descriptor `sd`
        // remains alive for the duration of `create_with_security_attributes_raw`.
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SecurityAttributes).cast(),
            )
        }
    }

    /// Creates an async stream of accepted Windows Named Pipe connections enforcing local-only SDDL ACLs.
    pub fn windows_named_pipe_incoming(
        path: &Path,
        policy: PeerAuthPolicy,
    ) -> io::Result<impl Stream<Item = io::Result<AuthenticatedNamedPipe>> + Send + 'static> {
        let pipe_name = path.as_os_str().to_os_string();
        let first_server = create_pipe_instance(&pipe_name, true, policy)?;
        Ok(async_stream::try_stream! {
            let mut server = first_server;
            loop {
                server.connect().await?;
                let connected = server;
                let client_sid = crate::platform::windows::query_named_pipe_client_sid(
                    connected.as_raw_handle().cast(),
                );
                server = create_pipe_instance(&pipe_name, false, policy)?;
                yield AuthenticatedNamedPipe {
                    inner: connected,
                    connect_info: WindowsPipeConnectInfo { client_sid },
                };
            }
        })
    }
}

#[cfg(windows)]
pub use windows_impl::{
    AuthenticatedNamedPipe, WindowsPipeConnectInfo, windows_named_pipe_incoming,
};

/// Removes a stale socket file during clean shutdown (no-op on Windows named pipes).
pub fn cleanup_socket(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
        {
            let _ = std::fs::remove_file(path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixStream;

    #[test]
    fn policy_checks_uids_strictly() {
        let user = PeerAuthPolicy::User { expected_uid: 1000 };
        assert!(user.is_uid_allowed(1000));
        assert!(!user.is_uid_allowed(0));
        assert!(!user.is_uid_allowed(1001));

        let priv_with_owner = PeerAuthPolicy::Privileged {
            owner_uid: Some(1000),
        };
        assert!(priv_with_owner.is_uid_allowed(0));
        assert!(priv_with_owner.is_uid_allowed(1000));
        assert!(!priv_with_owner.is_uid_allowed(1001));

        let priv_root_only = PeerAuthPolicy::Privileged { owner_uid: None };
        assert!(priv_root_only.is_uid_allowed(0));
        assert!(!priv_root_only.is_uid_allowed(1000));
    }

    #[tokio::test]
    async fn unix_peer_auth_accepts_owner_and_rejects_mismatch_before_yield() {
        let dir = tempfile::tempdir().expect("tempdir");
        let my_uid = current_euid();

        // 1. Authorized user policy accepts current euid and sets 0o600 permissions.
        let allowed_sock = dir.path().join("allowed.sock");
        let mut incoming = bind_unix_listener(
            &allowed_sock,
            PeerAuthPolicy::User {
                expected_uid: my_uid,
            },
        )
        .expect("bind allowed");

        let mode = std::fs::metadata(&allowed_sock)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let connect_fut = UnixStream::connect(&allowed_sock);
        let accept_fut = incoming.next();
        let (client_res, server_res) = tokio::join!(connect_fut, accept_fut);
        let _client = client_res.expect("client connect");
        let server = server_res.expect("stream item").expect("accepted");
        let verified = verify_unix_peer(
            &server,
            PeerAuthPolicy::User {
                expected_uid: my_uid,
            },
        )
        .expect("verified");
        assert_eq!(verified.uid, my_uid);

        // 2. Unauthorized policy (expecting a different UID) drops peer BEFORE yielding!
        let denied_sock = dir.path().join("denied.sock");
        let other_uid = my_uid.wrapping_add(1).max(1);
        let mut denied_incoming = bind_unix_listener(
            &denied_sock,
            PeerAuthPolicy::User {
                expected_uid: other_uid,
            },
        )
        .expect("bind denied");

        let accept_task = tokio::spawn(async move { denied_incoming.next().await });
        let mut client = UnixStream::connect(&denied_sock).await.expect("tcp/uds connect");

        // Peer should be dropped immediately -> client read returns EOF (0 bytes).
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("read should not hang")
            .expect("read eof");
        assert_eq!(n, 0, "unauthorized peer must be closed immediately");
        assert!(
            !accept_task.is_finished(),
            "denied peer must never be yielded to tonic"
        );
        accept_task.abort();
    }

    #[tokio::test]
    async fn bind_refuses_active_socket_and_cleans_stale_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("sbxd.sock");
        let policy = PeerAuthPolicy::User {
            expected_uid: current_euid(),
        };

        let active = bind_unix_listener(&sock, policy).expect("first bind");
        let err = bind_unix_listener(&sock, policy)
            .err()
            .expect("second bind on active socket must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        // Drop active listener -> socket file remains stale on disk -> rebind succeeds.
        // Brief retry handles parallel test threads transiently holding CLOEXEC fds between fork/exec.
        drop(active);
        assert!(sock.exists());
        let mut rebound = None;
        for _ in 0..20 {
            match bind_unix_listener(&sock, policy) {
                Ok(listener) => {
                    rebound = Some(listener);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(e) => panic!("unexpected error replacing stale socket: {e}"),
            }
        }
        assert!(rebound.is_some(), "stale socket should be replaced");
    }

    #[test]
    fn bind_refuses_to_delete_existing_regular_file_or_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = PeerAuthPolicy::User {
            expected_uid: current_euid(),
        };

        // 1. Existing regular file MUST NOT be deleted or connected to.
        let regular_file = dir.path().join("important.dat");
        std::fs::write(&regular_file, b"do-not-delete").expect("write regular file");
        let err = bind_unix_listener(&regular_file, policy)
            .err()
            .expect("bind on regular file must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&regular_file).expect("file must remain intact"),
            b"do-not-delete"
        );

        // 2. Existing symlink (even dangling or pointing to a file) MUST NOT be deleted or followed.
        let target_file = dir.path().join("target.dat");
        std::fs::write(&target_file, b"keep-me").expect("write target");
        let symlink_path = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&target_file, &symlink_path).expect("create symlink");
        let err2 = bind_unix_listener(&symlink_path, policy)
            .err()
            .expect("bind on symlink must fail");
        assert_eq!(err2.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(
            std::fs::symlink_metadata(&symlink_path)
                .expect("symlink must still exist")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read(&target_file).expect("target must remain intact"),
            b"keep-me"
        );
    }

    #[test]
    fn privileged_bind_rejects_non_root_or_world_writable_parent() {
        if current_euid() == 0 {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("priv.sock");
        let err = bind_unix_listener(&sock, PeerAuthPolicy::Privileged { owner_uid: None })
            .err()
            .expect("non-root parent must be rejected in privileged mode");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn user_mode_sets_0700_on_sbx_parent_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sbx_sub = dir.path().join("sbx-user-dir");
        let sock = sbx_sub.join("sbxd.sock");
        let _listener = bind_unix_listener(
            &sock,
            PeerAuthPolicy::User {
                expected_uid: current_euid(),
            },
        )
        .expect("bind user socket");
        let dir_mode = std::fs::symlink_metadata(&sbx_sub)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::symlink_metadata(&sock)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);
    }

    #[test]
    fn windows_pipe_sddl_matches_policy() {
        assert_eq!(
            build_windows_pipe_sddl(PeerAuthPolicy::User { expected_uid: 1000 }, None).unwrap(),
            "D:P(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)"
        );
        assert_eq!(
            build_windows_pipe_sddl(PeerAuthPolicy::Privileged { owner_uid: None }, None).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert_eq!(
            build_windows_pipe_sddl(
                PeerAuthPolicy::Privileged { owner_uid: None },
                Some("S-1-5-21-3623811015-3361044348-30300820-1013")
            )
            .unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-3623811015-3361044348-30300820-1013)"
        );
        assert!(
            build_windows_pipe_sddl(
                PeerAuthPolicy::Privileged { owner_uid: None },
                Some("S-1-5)(A;;GA;;;WD")
            )
            .is_err()
        );
    }
}
