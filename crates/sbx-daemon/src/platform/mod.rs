//! Cross-platform OS integrations for system proxy and elevated daemon service status.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};
use thiserror::Error;

pub mod linux;
pub mod macos;
pub mod windows;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformError {
    #[error("invalid proxy host `{0}`")]
    InvalidHost(String),
    #[error("invalid proxy port `{0}` (must be 1..=65535)")]
    InvalidPort(u32),
    #[error("invalid bypass domain `{0}`")]
    InvalidBypassDomain(String),
    #[error("invalid template path for `{field}`: {reason}")]
    InvalidTemplatePath { field: &'static str, reason: &'static str },
}

impl From<PlatformError> for String {
    fn from(err: PlatformError) -> Self {
        err.to_string()
    }
}

/// Strictly validates proxy host, port, and bypass domain list before passing to OS tools.
pub fn validate_proxy_params(
    host: &str,
    port: u32,
    bypass_domains: &[String],
) -> Result<u16, PlatformError> {
    if port == 0 || port > u16::MAX as u32 {
        return Err(PlatformError::InvalidPort(port));
    }

    if !is_valid_proxy_host(host) {
        return Err(PlatformError::InvalidHost(host.to_owned()));
    }

    for domain in bypass_domains {
        if !is_valid_bypass_domain(domain) {
            return Err(PlatformError::InvalidBypassDomain(domain.clone()));
        }
    }

    Ok(port as u16)
}

fn is_valid_proxy_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') {
        return false;
    }
    if host.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, ';' | '=' | '\'' | '"' | '\\' | '/' | '<' | '>' | '`')
    }) {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    // Strict RFC 1123 hostname: dot-separated labels of 1..=63 ASCII [A-Za-z0-9-],
    // neither starting nor ending with `-`.
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_valid_bypass_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 255 || domain.starts_with('-') {
        return false;
    }
    if domain.eq_ignore_ascii_case("Empty") {
        return false;
    }
    #[cfg(target_os = "windows")]
    if domain == "<local>" {
        return true;
    }
    domain.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'*' | b':' | b'/' | b'_' | b'-')
    })
}

pub(crate) fn validate_template_path(field: &'static str, path: &str) -> Result<(), PlatformError> {
    if path.is_empty() {
        return Err(PlatformError::InvalidTemplatePath {
            field,
            reason: "path must not be empty",
        });
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(PlatformError::InvalidTemplatePath {
            field,
            reason: "path must not contain control characters or newlines",
        });
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn resolve_system_bin(fixed_paths: &[&str], fallback: &str) -> PathBuf {
    for candidate in fixed_paths {
        let p = Path::new(candidate);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    PathBuf::from(fallback)
}

pub trait PlatformOps: Send + Sync {
    fn get_system_proxy(&self) -> SystemProxyState;
    fn set_system_proxy(&self, req: &SetSystemProxyRequest) -> Result<SystemProxyState, String>;
    fn get_service_install_status(&self) -> ServiceInstallStatus;

    /// Records an authenticated non-root Unix peer UID observed over local IPC so privileged
    /// daemons without an explicit `--owner-uid` still target the desktop user's proxy session.
    fn record_peer_uid(&self, _uid: u32) {}

    /// Records an authenticated Windows Named Pipe client SID observed over local IPC so Session 0
    /// privileged daemons target `HKEY_USERS\<SID>\...` instead of `LocalSystem` `HKCU`.
    fn record_peer_sid(&self, _sid: &str) {}
}

/// Returns the platform-specific implementation for the current OS (unprivileged default).
pub fn create_platform_ops() -> Arc<dyn PlatformOps> {
    create_platform_ops_with_options(false, None)
}

/// Returns the platform-specific implementation configured with daemon privilege & owner context.
pub fn create_platform_ops_with_options(
    privileged: bool,
    owner_uid: Option<u32>,
) -> Arc<dyn PlatformOps> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux::LinuxPlatformOps::new(privileged, owner_uid))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (privileged, owner_uid);
        Arc::new(macos::MacOsPlatformOps)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = owner_uid;
        Arc::new(windows::WindowsPlatformOps::new(privileged))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (privileged, owner_uid);
        Arc::new(UnsupportedPlatformOps)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
struct UnsupportedPlatformOps;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl PlatformOps for UnsupportedPlatformOps {
    fn get_system_proxy(&self) -> SystemProxyState {
        SystemProxyState {
            supported: false,
            enabled: false,
            host: String::new(),
            port: 0,
            bypass_domains: Vec::new(),
            backend: "unsupported".to_owned(),
        }
    }

    fn set_system_proxy(&self, _req: &SetSystemProxyRequest) -> Result<SystemProxyState, String> {
        Err("system proxy is not supported on this platform".to_owned())
    }

    fn get_service_install_status(&self) -> ServiceInstallStatus {
        ServiceInstallStatus {
            supported: false,
            installed: false,
            running: false,
            backend: "unsupported".to_owned(),
            detail: "elevated service is not supported on this platform".to_owned(),
        }
    }
}

/// Safely single-quotes an argument for POSIX `/bin/sh` (`'foo'\''bar'`).
pub(crate) fn posix_shell_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Installs and starts the elevated system `sbxd` daemon directly (requires root/Administrator).
pub fn install_elevated_service_direct(
    sbxd_bin: &std::path::Path,
    owner_uid: Option<u32>,
    socket_path: &std::path::Path,
) -> Result<ServiceInstallStatus, String> {
    #[cfg(target_os = "linux")]
    {
        linux::install_service_direct(sbxd_bin, owner_uid, socket_path)
    }
    #[cfg(target_os = "macos")]
    {
        macos::install_service_direct(sbxd_bin, owner_uid, socket_path)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = owner_uid;
        windows::install_service_direct(sbxd_bin, socket_path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (sbxd_bin, owner_uid, socket_path);
        Err("elevated service installation is not supported on this OS".to_owned())
    }
}

/// Stops and removes the elevated system `sbxd` daemon directly (requires root/Administrator).
pub fn uninstall_elevated_service_direct() -> Result<ServiceInstallStatus, String> {
    #[cfg(target_os = "linux")]
    {
        linux::uninstall_service_direct()
    }
    #[cfg(target_os = "macos")]
    {
        macos::uninstall_service_direct()
    }
    #[cfg(target_os = "windows")]
    {
        windows::uninstall_service_direct()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err("elevated service uninstallation is not supported on this OS".to_owned())
    }
}

/// Installs and starts the elevated system `sbxd` daemon, prompting for OS privilege elevation
/// (`pkexec` on Linux, Administrator dialog on macOS, UAC `RunAs` on Windows) when needed.
pub fn install_elevated_service_with_elevation(
    sbxd_bin: &std::path::Path,
    owner_uid: Option<u32>,
    socket_path: &std::path::Path,
) -> Result<ServiceInstallStatus, String> {
    #[cfg(target_os = "linux")]
    {
        linux::install_service_with_elevation(sbxd_bin, owner_uid, socket_path)
    }
    #[cfg(target_os = "macos")]
    {
        macos::install_service_with_elevation(sbxd_bin, owner_uid, socket_path)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = owner_uid;
        windows::install_service_with_elevation(sbxd_bin, socket_path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (sbxd_bin, owner_uid, socket_path);
        Err("elevated service installation is not supported on this OS".to_owned())
    }
}

/// Stops and removes the elevated system `sbxd` daemon, prompting for OS privilege elevation
/// when needed.
pub fn uninstall_elevated_service_with_elevation(
    sbxd_bin: &std::path::Path,
) -> Result<ServiceInstallStatus, String> {
    #[cfg(target_os = "linux")]
    {
        linux::uninstall_service_with_elevation(sbxd_bin)
    }
    #[cfg(target_os = "macos")]
    {
        macos::uninstall_service_with_elevation(sbxd_bin)
    }
    #[cfg(target_os = "windows")]
    {
        windows::uninstall_service_with_elevation(sbxd_bin)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = sbxd_bin;
        Err("elevated service uninstallation is not supported on this OS".to_owned())
    }
}

/// Default loopback bypass domains merged into OS system proxy bypass lists.
pub(crate) fn default_bypass_domains(extra: &[String]) -> Vec<String> {
    let mut domains = vec![
        "localhost".to_owned(),
        "127.0.0.0/8".to_owned(),
        "::1".to_owned(),
    ];
    for d in extra {
        let trimmed = d.trim();
        if !trimmed.is_empty() && !domains.iter().any(|existing| existing == trimmed) {
            domains.push(trimmed.to_owned());
        }
    }
    domains
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_proxy_params_accepts_valid_inputs() {
        assert_eq!(
            validate_proxy_params(
                "127.0.0.1",
                7890,
                &[
                    "localhost".to_owned(),
                    "127.0.0.0/8".to_owned(),
                    "::1".to_owned(),
                    "*.example.com".to_owned(),
                    "10.0.0.0/8".to_owned(),
                ]
            ),
            Ok(7890)
        );
        assert_eq!(validate_proxy_params("::1", 1, &[]), Ok(1));
        assert_eq!(
            validate_proxy_params("proxy-1.local.example", 65535, &[]),
            Ok(65535)
        );
    }

    #[test]
    fn validate_proxy_params_rejects_flag_injection_escapes_bad_ports_and_empty() {
        // Invalid ports
        assert!(matches!(
            validate_proxy_params("127.0.0.1", 0, &[]),
            Err(PlatformError::InvalidPort(0))
        ));
        assert!(matches!(
            validate_proxy_params("127.0.0.1", 65536, &[]),
            Err(PlatformError::InvalidPort(65536))
        ));
        assert!(matches!(
            validate_proxy_params("127.0.0.1", u32::MAX, &[]),
            Err(PlatformError::InvalidPort(u32::MAX))
        ));

        // Host injection / bad chars
        for bad_host in [
            "",
            "-flag",
            "--setwebproxy",
            "127.0.0.1;evil",
            "host=evil",
            "host'quote",
            "host\"quote",
            "host space",
            "host\nline",
            "host\\slash",
            "-leading.example.com",
            "trailing-.example.com",
            ".leadingdot.com",
        ] {
            assert!(
                matches!(
                    validate_proxy_params(bad_host, 7890, &[]),
                    Err(PlatformError::InvalidHost(_))
                ),
                "host `{bad_host}` must be rejected"
            );
        }

        // Bypass domain injection, GVariant escapes, and "Empty"
        for bad_bypass in [
            "",
            "-flag",
            "--bypass",
            "Empty",
            "empty",
            "EMPTY",
            "foo\\'bar",
            "foo\\bar",
            "foo'bar",
            "a;b",
            "a=b",
            "a b",
            "a\nb",
        ] {
            assert!(
                matches!(
                    validate_proxy_params("127.0.0.1", 7890, &[bad_bypass.to_owned()]),
                    Err(PlatformError::InvalidBypassDomain(_))
                ),
                "bypass domain `{bad_bypass}` must be rejected"
            );
        }
    }

    #[test]
    fn gsettings_str_list_escapes_backslash_and_single_quote() {
        let formatted = linux::format_gsettings_str_list(&[
            "localhost".to_owned(),
            r"a\'b".to_owned(),
            r"c\d".to_owned(),
        ]);
        assert_eq!(formatted, r"['localhost', 'a\\\'b', 'c\\d']");
    }

    #[test]
    fn systemd_unit_template_omits_dac_override_sets_state_dir_and_rejects_control_chars() {
        let unit = linux::systemd_unit_template("/usr/bin/sbxd", 1000, "/run/sbxd/sbxd.sock")
            .expect("valid template");
        assert!(
            !unit.contains("CAP_DAC_OVERRIDE"),
            "systemd unit must not grant CAP_DAC_OVERRIDE"
        );
        assert!(
            unit.contains("--state-dir /var/lib/sbxd"),
            "systemd unit must pass --state-dir /var/lib/sbxd"
        );
        assert!(linux::systemd_unit_template("/usr/bin/sbxd\nExecStart=/evil", 1000, "/run/sbxd.sock").is_err());
        assert!(linux::systemd_unit_template("/usr/bin/sbxd", 1000, "/run/sbxd.sock\r\nUser=root").is_err());
    }

    #[test]
    fn launchd_plist_template_rejects_control_chars_and_xml_escapes() {
        let plist = macos::launchd_plist_template(
            "/usr/local/bin/sbxd&<1>",
            501,
            "/var/run/sbxd\"'.sock",
        )
        .expect("valid plist");
        assert!(plist.contains("/usr/local/bin/sbxd&amp;&lt;1&gt;"));
        assert!(plist.contains("/var/run/sbxd&quot;&apos;.sock"));
        assert!(macos::launchd_plist_template("/usr/local/bin/sbxd\n", 501, "/var/run/sbxd.sock").is_err());
    }

    #[test]
    fn systemd_unit_includes_runtime_directory_and_windows_binpath_rejects_control_chars() {
        let unit = linux::systemd_unit_template("/usr/bin/sbxd", 1000, "/run/sbxd/sbxd.sock")
            .expect("valid template");
        assert!(unit.contains("RuntimeDirectory=sbxd"));
        assert!(unit.contains("RuntimeDirectoryMode=0755"));

        let binpath = windows::windows_service_binpath(
            r"C:\Program Files\sbx\sbxd.exe",
            r"C:\ProgramData\sbxd",
            r"\\.\pipe\sbxd-system",
        )
        .expect("valid windows binpath");
        assert!(binpath.contains("--privileged"));
        assert!(binpath.contains(r"\\.\pipe\sbxd-system"));
        assert!(
            windows::windows_service_binpath(
                "C:\\sbxd.exe\n",
                r"C:\ProgramData\sbxd",
                r"\\.\pipe\sbxd-system"
            )
            .is_err()
        );
        assert_eq!(posix_shell_quote("a'b c"), "'a'\\''b c'");
    }
}
