//! Linux platform integration: GNOME (`gsettings`) / KDE (`kwriteconfig6`/`5` + D-Bus) system proxy,
//! desktop-user UID/session targeting in `--privileged` mode, and `systemd` elevated service templates.

#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};

use super::{PlatformError, PlatformOps, validate_template_path};

#[cfg(target_os = "linux")]
use std::process::Command;

#[derive(Debug, Clone)]
pub struct LinuxPlatformOps {
    privileged: bool,
    configured_owner_uid: Option<u32>,
    last_peer_uid: Arc<AtomicU32>,
}

impl Default for LinuxPlatformOps {
    fn default() -> Self {
        Self::new(false, None)
    }
}

impl LinuxPlatformOps {
    pub fn new(privileged: bool, configured_owner_uid: Option<u32>) -> Self {
        Self {
            privileged,
            configured_owner_uid: configured_owner_uid.filter(|&u| u > 0),
            last_peer_uid: Arc::new(AtomicU32::new(0)),
        }
    }

    pub fn effective_target_uid(&self) -> Option<u32> {
        self.configured_owner_uid
            .filter(|&u| u > 0)
            .or_else(|| {
                let peer = self.last_peer_uid.load(Ordering::SeqCst);
                (peer > 0).then_some(peer)
            })
            .or_else(|| {
                std::env::var("SUDO_UID")
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .filter(|&u| u > 0)
            })
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxDesktopUser {
    pub uid: u32,
    pub gid: u32,
    pub home_dir: PathBuf,
    pub xdg_runtime_dir: PathBuf,
    pub dbus_session_bus_address: String,
}

#[cfg(any(target_os = "linux", test))]
impl LinuxDesktopUser {
    pub(crate) fn from_uid_gid_home(uid: u32, gid: u32, home_dir: PathBuf) -> Result<Self, String> {
        let home_str = home_dir.to_string_lossy();
        if uid == 0 {
            return Err("desktop user target UID must be non-root (> 0)".to_owned());
        }
        if home_str.is_empty() || !home_dir.is_absolute() || home_str.chars().any(char::is_control)
        {
            return Err(format!(
                "invalid home directory `{}` for uid {uid}",
                home_dir.display()
            ));
        }
        let xdg_runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
        let dbus_session_bus_address = format!("unix:path=/run/user/{uid}/bus");
        Ok(Self {
            uid,
            gid,
            home_dir,
            xdg_runtime_dir,
            dbus_session_bus_address,
        })
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_etc_passwd_for_uid(passwd_contents: &str, target_uid: u32) -> Option<(u32, PathBuf)> {
    for line in passwd_contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let _name = fields.next()?;
        let _passwd = fields.next()?;
        let uid: u32 = fields.next()?.parse().ok()?;
        if uid != target_uid {
            continue;
        }
        let gid: u32 = fields.next()?.parse().ok()?;
        let _gecos = fields.next()?;
        let dir = fields.next()?;
        if !dir.is_empty() {
            return Some((gid, PathBuf::from(dir)));
        }
    }
    None
}

#[cfg(target_os = "linux")]
mod linux_user_ffi {
    use super::{LinuxDesktopUser, parse_etc_passwd_for_uid};
    use std::ffi::{CStr, c_char};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    #[repr(C)]
    #[allow(dead_code)]
    struct Passwd {
        pw_name: *mut c_char,
        pw_passwd: *mut c_char,
        pw_uid: u32,
        pw_gid: u32,
        pw_gecos: *mut c_char,
        pw_dir: *mut c_char,
        pw_shell: *mut c_char,
    }

    unsafe extern "C" {
        fn geteuid() -> u32;
        fn getpwuid_r(
            uid: u32,
            pwd: *mut Passwd,
            buf: *mut c_char,
            buflen: usize,
            result: *mut *mut Passwd,
        ) -> i32;
    }

    pub(crate) fn current_euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { geteuid() }
    }

    pub(crate) fn resolve_desktop_user(uid: u32) -> Result<LinuxDesktopUser, String> {
        let mut buf = vec![0u8; 4096];
        loop {
            let mut pwd = Passwd {
                pw_name: std::ptr::null_mut(),
                pw_passwd: std::ptr::null_mut(),
                pw_uid: 0,
                pw_gid: 0,
                pw_gecos: std::ptr::null_mut(),
                pw_dir: std::ptr::null_mut(),
                pw_shell: std::ptr::null_mut(),
            };
            let mut result: *mut Passwd = std::ptr::null_mut();
            // SAFETY: `pwd`, `buf`, and `result` are valid writable stack/heap buffers outliving the call.
            let rc = unsafe {
                getpwuid_r(
                    uid,
                    &mut pwd,
                    buf.as_mut_ptr().cast::<c_char>(),
                    buf.len(),
                    &mut result,
                )
            };
            const ERANGE: i32 = 34;
            if rc == ERANGE && buf.len() < 1024 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
                // SAFETY: `pwd.pw_dir` points into `buf` as a NUL-terminated string populated by `getpwuid_r`.
                let c_dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
                let home = PathBuf::from(std::ffi::OsStr::from_bytes(c_dir.to_bytes()));
                if !home.as_os_str().is_empty() {
                    return LinuxDesktopUser::from_uid_gid_home(uid, pwd.pw_gid, home);
                }
            }
            break;
        }

        if let Ok(passwd_text) = std::fs::read_to_string("/etc/passwd")
            && let Some((gid, home)) = parse_etc_passwd_for_uid(&passwd_text, uid)
        {
            return LinuxDesktopUser::from_uid_gid_home(uid, gid, home);
        }

        Err(format!(
            "failed to resolve passwd entry and home directory for desktop uid {uid}"
        ))
    }
}

fn escape_systemd_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Generates a `systemd` unit template for running `sbxd` as an elevated system service (TUN mode).
pub fn systemd_unit_template(
    sbxd_path: &str,
    owner_uid: u32,
    socket_path: &str,
) -> Result<String, PlatformError> {
    validate_template_path("sbxd_path", sbxd_path)?;
    validate_template_path("socket_path", socket_path)?;

    let escaped_bin = escape_systemd_arg(sbxd_path);
    let escaped_sock = escape_systemd_arg(socket_path);

    Ok(format!(
        r#"[Unit]
Description=sbx sing-box local privileged daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=sbxd
RuntimeDirectoryMode=0755
ExecStart={escaped_bin} run --privileged --owner-uid {owner_uid} --state-dir /var/lib/sbxd --socket {escaped_sock}
Restart=on-failure
RestartSec=2
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"#
    ))
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn geteuid() -> u32;
}

#[cfg(target_os = "linux")]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe to call.
    unsafe { geteuid() }
}

#[cfg(target_os = "linux")]
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/sbxd.service";

#[cfg(target_os = "linux")]
const POLKIT_POLICY_PATH: &str = "/usr/share/polkit-1/actions/io.sbx.sbxd.policy";

#[cfg(target_os = "linux")]
pub(crate) fn install_service_direct(
    sbxd_bin: &Path,
    owner_uid: Option<u32>,
    socket_path: &Path,
) -> Result<ServiceInstallStatus, String> {
    if current_euid() != 0 {
        return Err("installing systemd service requires root privileges".to_owned());
    }
    let uid = owner_uid
        .filter(|&u| u > 0)
        .or_else(|| {
            std::env::var("SUDO_UID")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&u| u > 0)
        })
        .or_else(|| {
            std::env::var("PKEXEC_UID")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&u| u > 0)
        })
        .ok_or_else(|| "cannot determine non-root desktop owner UID; pass --owner-uid".to_owned())?;

    let bin_str = sbxd_bin
        .to_str()
        .ok_or_else(|| "sbxd binary path is not valid UTF-8".to_owned())?;
    let sock_str = socket_path
        .to_str()
        .ok_or_else(|| "socket path is not valid UTF-8".to_owned())?;

    let unit = systemd_unit_template(bin_str, uid, sock_str).map_err(String::from)?;
    std::fs::write(SYSTEMD_UNIT_PATH, unit)
        .map_err(|e| format!("failed to write {SYSTEMD_UNIT_PATH}: {e}"))?;
    if let Some(polkit_dir) = Path::new(POLKIT_POLICY_PATH).parent()
        && polkit_dir.exists()
    {
        let _ = std::fs::write(POLKIT_POLICY_PATH, polkit_policy_template());
    }

    let sc = systemctl_bin();
    let reload = Command::new(&sc)
        .arg("daemon-reload")
        .output()
        .map_err(|e| format!("failed to run systemctl daemon-reload: {e}"))?;
    if !reload.status.success() {
        return Err(format!(
            "systemctl daemon-reload failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        ));
    }

    let enable = Command::new(&sc)
        .args(["enable", "--now", "sbxd.service"])
        .output()
        .map_err(|e| format!("failed to run systemctl enable --now sbxd.service: {e}"))?;
    if !enable.status.success() {
        return Err(format!(
            "systemctl enable --now sbxd.service failed: {}",
            String::from_utf8_lossy(&enable.stderr).trim()
        ));
    }

    Ok(LinuxPlatformOps::default().get_service_install_status())
}

#[cfg(target_os = "linux")]
pub(crate) fn uninstall_service_direct() -> Result<ServiceInstallStatus, String> {
    if current_euid() != 0 {
        return Err("uninstalling systemd service requires root privileges".to_owned());
    }
    let sc = systemctl_bin();
    let _ = Command::new(&sc)
        .args(["disable", "--now", "sbxd.service"])
        .output();
    if Path::new(SYSTEMD_UNIT_PATH).exists() {
        std::fs::remove_file(SYSTEMD_UNIT_PATH)
            .map_err(|e| format!("failed to remove {SYSTEMD_UNIT_PATH}: {e}"))?;
    }
    if Path::new(POLKIT_POLICY_PATH).exists() {
        let _ = std::fs::remove_file(POLKIT_POLICY_PATH);
    }
    let _ = Command::new(&sc).arg("daemon-reload").output();
    let _ = std::fs::remove_file("/run/sbxd/sbxd.sock");

    Ok(LinuxPlatformOps::default().get_service_install_status())
}

#[cfg(target_os = "linux")]
pub(crate) fn install_service_with_elevation(
    sbxd_bin: &Path,
    owner_uid: Option<u32>,
    socket_path: &Path,
) -> Result<ServiceInstallStatus, String> {
    let uid = owner_uid.unwrap_or_else(current_euid);
    if current_euid() == 0 {
        return install_service_direct(sbxd_bin, Some(uid), socket_path);
    }
    let pkexec = super::resolve_system_bin(&["/usr/bin/pkexec", "/bin/pkexec"], "pkexec");
    let out = Command::new(&pkexec)
        .arg(sbxd_bin)
        .args(["service", "install", "--owner-uid"])
        .arg(uid.to_string())
        .arg("--sbxd-bin")
        .arg(sbxd_bin)
        .arg("--socket")
        .arg(socket_path)
        .output()
        .map_err(|e| format!("failed to invoke pkexec: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "elevated service install failed ({}): {detail}",
            out.status
        ));
    }
    Ok(LinuxPlatformOps::default().get_service_install_status())
}

#[cfg(target_os = "linux")]
pub(crate) fn uninstall_service_with_elevation(
    sbxd_bin: &Path,
) -> Result<ServiceInstallStatus, String> {
    if current_euid() == 0 {
        return uninstall_service_direct();
    }
    let pkexec = super::resolve_system_bin(&["/usr/bin/pkexec", "/bin/pkexec"], "pkexec");
    let out = Command::new(&pkexec)
        .arg(sbxd_bin)
        .args(["service", "uninstall"])
        .output()
        .map_err(|e| format!("failed to invoke pkexec: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "elevated service uninstall failed ({}): {detail}",
            out.status
        ));
    }
    Ok(LinuxPlatformOps::default().get_service_install_status())
}

/// Generates a PolicyKit policy template authorizing local active desktop users to control `sbxd.service`.
pub fn polkit_policy_template() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="io.sbx.sbxd.manage-service">
    <description>Manage the sbx privileged daemon service</description>
    <message>Authentication is required to manage the sbx privileged daemon</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>
</policyconfig>
"#
    .to_owned()
}

/// Builds the ordered key/value sequence for enabling KDE `kioslaverc` proxy settings.
///
/// Proxy server addresses and bypass domains MUST be written BEFORE `ProxyType=1`
/// so KDE applications never observe an enabled proxy with empty/stale endpoints.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_kde_enable_kv_sequence(
    host: &str,
    port: u16,
    bypass_domains: &[String],
) -> Vec<(&'static str, String)> {
    let http_val = format!("http://{host}:{port}");
    let socks_val = format!("socks://{host}:{port}");
    let bypass = super::default_bypass_domains(bypass_domains).join(",");
    vec![
        ("httpProxy", http_val.clone()),
        ("httpsProxy", http_val),
        ("socksProxy", socks_val),
        ("NoProxyFor", bypass),
        ("ProxyType", "1".to_owned()),
    ]
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DesktopCommandPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub envs: Vec<(String, String)>,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn plan_desktop_command(
    bin: &Path,
    args: &[&str],
    target_user: Option<&LinuxDesktopUser>,
) -> DesktopCommandPlan {
    let mut envs = Vec::new();
    let (uid, gid) = match target_user {
        Some(user) => {
            envs.push(("HOME".to_owned(), user.home_dir.to_string_lossy().into_owned()));
            envs.push((
                "XDG_CONFIG_HOME".to_owned(),
                user.home_dir.join(".config").to_string_lossy().into_owned(),
            ));
            envs.push((
                "XDG_RUNTIME_DIR".to_owned(),
                user.xdg_runtime_dir.to_string_lossy().into_owned(),
            ));
            envs.push((
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                user.dbus_session_bus_address.clone(),
            ));
            (Some(user.uid), Some(user.gid))
        }
        None => (None, None),
    };
    DesktopCommandPlan {
        program: bin.to_path_buf(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        uid,
        gid,
        envs,
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxProxyBackend {
    Gnome,
    Kde6,
    Kde5,
    None,
}

#[cfg(target_os = "linux")]
fn command_exists(fixed_paths: &[&str], bin: &str) -> bool {
    if fixed_paths.iter().any(|p| Path::new(p).is_file()) {
        return true;
    }
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(bin).is_file()))
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn gsettings_bin() -> PathBuf {
    super::resolve_system_bin(&["/usr/bin/gsettings", "/bin/gsettings"], "gsettings")
}

#[cfg(target_os = "linux")]
fn systemctl_bin() -> PathBuf {
    super::resolve_system_bin(&["/usr/bin/systemctl", "/bin/systemctl"], "systemctl")
}

#[cfg(target_os = "linux")]
fn kwriteconfig_bin(kde6: bool) -> PathBuf {
    if kde6 {
        super::resolve_system_bin(&["/usr/bin/kwriteconfig6"], "kwriteconfig6")
    } else {
        super::resolve_system_bin(&["/usr/bin/kwriteconfig5"], "kwriteconfig5")
    }
}

#[cfg(target_os = "linux")]
fn kreadconfig_bin(kde6: bool) -> PathBuf {
    if kde6 {
        super::resolve_system_bin(&["/usr/bin/kreadconfig6"], "kreadconfig6")
    } else {
        super::resolve_system_bin(&["/usr/bin/kreadconfig5"], "kreadconfig5")
    }
}

#[cfg(target_os = "linux")]
fn infer_user_runtime_desktop_hint(user: &LinuxDesktopUser) -> Option<&'static str> {
    let entries = std::fs::read_dir(&user.xdg_runtime_dir).ok()?;
    let mut saw_gnome = false;
    let mut saw_kde = false;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.contains("gnome-shell") {
            saw_gnome = true;
        } else if name.starts_with("plasma")
            || name.starts_with("kwin")
            || name.starts_with("kded")
            || name.starts_with("klauncher")
        {
            saw_kde = true;
        }
    }
    if saw_gnome {
        Some("gnome")
    } else if saw_kde {
        Some("kde")
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn build_command(bin: &Path, args: &[&str], target_user: Option<&LinuxDesktopUser>) -> Command {
    use std::os::unix::process::CommandExt;

    let plan = plan_desktop_command(bin, args, target_user);
    let mut cmd = Command::new(&plan.program);
    cmd.args(&plan.args);
    if let Some(uid) = plan.uid {
        cmd.uid(uid);
    }
    if let Some(gid) = plan.gid {
        cmd.gid(gid);
    }
    for (k, v) in &plan.envs {
        cmd.env(k, v);
    }
    cmd
}

#[cfg(target_os = "linux")]
fn run_stdout(
    bin: &Path,
    args: &[&str],
    target_user: Option<&LinuxDesktopUser>,
) -> Result<String, String> {
    let output = build_command(bin, args, target_user)
        .output()
        .map_err(|e| format!("failed to run `{}`: {e}", bin.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`{}` exited with {}: {}",
            bin.display(),
            output.status,
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[cfg(target_os = "linux")]
fn detect_proxy_backend(target_user: Option<&LinuxDesktopUser>) -> LinuxProxyBackend {
    let desktop = if let Some(user) = target_user {
        infer_user_runtime_desktop_hint(user)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                std::env::var("XDG_CURRENT_DESKTOP")
                    .unwrap_or_default()
                    .to_ascii_lowercase()
            })
    } else {
        std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_lowercase()
    };

    let has_gsettings = command_exists(&["/usr/bin/gsettings", "/bin/gsettings"], "gsettings");
    let has_kde6 = command_exists(&["/usr/bin/kwriteconfig6"], "kwriteconfig6");
    let has_kde5 = command_exists(&["/usr/bin/kwriteconfig5"], "kwriteconfig5");

    if desktop.contains("kde") || desktop.contains("plasma") {
        if has_kde6 {
            return LinuxProxyBackend::Kde6;
        }
        if has_kde5 {
            return LinuxProxyBackend::Kde5;
        }
    }

    if (desktop.contains("gnome")
        || desktop.contains("ubuntu")
        || desktop.contains("cinnamon")
        || desktop.contains("mate"))
        && has_gsettings
    {
        return LinuxProxyBackend::Gnome;
    }

    let has_dbus_bus = match target_user {
        Some(user) => user.xdg_runtime_dir.join("bus").exists(),
        None => std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some(),
    };

    if has_gsettings && has_dbus_bus {
        // Verify `org.gnome.system.proxy` schema is actually queryable before choosing GNOME
        // when XDG_CURRENT_DESKTOP was unavailable (e.g. systemd service).
        if target_user.is_none()
            || run_stdout(
                &gsettings_bin(),
                &["get", "org.gnome.system.proxy", "mode"],
                target_user,
            )
            .is_ok()
        {
            return LinuxProxyBackend::Gnome;
        }
    }
    if has_kde6 {
        return LinuxProxyBackend::Kde6;
    }
    if has_kde5 {
        return LinuxProxyBackend::Kde5;
    }
    LinuxProxyBackend::None
}

#[cfg(target_os = "linux")]
fn strip_gsettings_quotes(s: &str) -> String {
    s.trim().trim_matches('\'').to_owned()
}

#[cfg(target_os = "linux")]
fn parse_gsettings_str_list(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('\'').trim_matches('"').to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn format_gsettings_str_list(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect();
    format!("[{}]", quoted.join(", "))
}

#[cfg(target_os = "linux")]
fn gnome_get_proxy(target_user: Option<&LinuxDesktopUser>) -> SystemProxyState {
    let gs = gsettings_bin();
    let mode = run_stdout(
        &gs,
        &["get", "org.gnome.system.proxy", "mode"],
        target_user,
    )
    .map(|s| strip_gsettings_quotes(&s))
    .unwrap_or_default();
    let enabled = mode == "manual";
    let host = run_stdout(
        &gs,
        &["get", "org.gnome.system.proxy.http", "host"],
        target_user,
    )
    .map(|s| strip_gsettings_quotes(&s))
    .unwrap_or_default();
    let port = run_stdout(
        &gs,
        &["get", "org.gnome.system.proxy.http", "port"],
        target_user,
    )
    .ok()
    .and_then(|s| s.trim().parse::<u32>().ok())
    .unwrap_or(0);
    let bypass_domains = run_stdout(
        &gs,
        &["get", "org.gnome.system.proxy", "ignore-hosts"],
        target_user,
    )
    .map(|s| parse_gsettings_str_list(&s))
    .unwrap_or_default();

    SystemProxyState {
        supported: true,
        enabled,
        host,
        port,
        bypass_domains,
        backend: "gnome-gsettings".to_owned(),
    }
}

#[cfg(target_os = "linux")]
fn gnome_set_proxy(
    req: &SetSystemProxyRequest,
    target_user: Option<&LinuxDesktopUser>,
) -> Result<SystemProxyState, String> {
    let gs = gsettings_bin();
    if req.enabled {
        let host = if req.host.is_empty() {
            "127.0.0.1"
        } else {
            req.host.as_str()
        };
        let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
        let port_str = port.to_string();
        let bypass = super::default_bypass_domains(&req.bypass_domains);
        let bypass_arg = format_gsettings_str_list(&bypass);

        for schema in [
            "org.gnome.system.proxy.http",
            "org.gnome.system.proxy.https",
            "org.gnome.system.proxy.socks",
        ] {
            run_stdout(&gs, &["set", schema, "host", host], target_user)?;
            run_stdout(&gs, &["set", schema, "port", &port_str], target_user)?;
        }
        run_stdout(
            &gs,
            &["set", "org.gnome.system.proxy", "ignore-hosts", &bypass_arg],
            target_user,
        )?;
        run_stdout(
            &gs,
            &["set", "org.gnome.system.proxy", "mode", "manual"],
            target_user,
        )?;
    } else {
        run_stdout(
            &gs,
            &["set", "org.gnome.system.proxy", "mode", "none"],
            target_user,
        )?;
    }
    Ok(gnome_get_proxy(target_user))
}

#[cfg(target_os = "linux")]
fn kde_get_proxy(kde6: bool, target_user: Option<&LinuxDesktopUser>) -> SystemProxyState {
    let reader = kreadconfig_bin(kde6);
    let backend = if kde6 {
        "kde-kwriteconfig6"
    } else {
        "kde-kwriteconfig5"
    };

    let proxy_type = run_stdout(
        &reader,
        &[
            "--file",
            "kioslaverc",
            "--group",
            "Proxy Settings",
            "--key",
            "ProxyType",
        ],
        target_user,
    )
    .unwrap_or_default();
    let enabled = proxy_type.trim() == "1";

    let raw_http = run_stdout(
        &reader,
        &[
            "--file",
            "kioslaverc",
            "--group",
            "Proxy Settings",
            "--key",
            "httpProxy",
        ],
        target_user,
    )
    .unwrap_or_default();
    let (host, port) = parse_kde_proxy_value(&raw_http);

    let bypass_raw = run_stdout(
        &reader,
        &[
            "--file",
            "kioslaverc",
            "--group",
            "Proxy Settings",
            "--key",
            "NoProxyFor",
        ],
        target_user,
    )
    .unwrap_or_default();
    let bypass_domains = bypass_raw
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    SystemProxyState {
        supported: true,
        enabled,
        host,
        port,
        bypass_domains,
        backend: backend.to_owned(),
    }
}

#[cfg(target_os = "linux")]
fn parse_kde_proxy_value(raw: &str) -> (String, u32) {
    let cleaned = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_start_matches("socks://");
    if let Some((h, p)) = cleaned.rsplit_once(':')
        && let Ok(port) = p.parse::<u32>()
    {
        return (h.to_owned(), port);
    }
    if let Some((h, p)) = cleaned.split_once(' ')
        && let Ok(port) = p.trim().parse::<u32>()
    {
        return (h.to_owned(), port);
    }
    (String::new(), 0)
}

#[cfg(target_os = "linux")]
fn kde_set_proxy(
    kde6: bool,
    req: &SetSystemProxyRequest,
    target_user: Option<&LinuxDesktopUser>,
) -> Result<SystemProxyState, String> {
    let writer = kwriteconfig_bin(kde6);
    if req.enabled {
        let host = if req.host.is_empty() {
            "127.0.0.1"
        } else {
            req.host.as_str()
        };
        let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;

        for (key, val) in build_kde_enable_kv_sequence(host, port, &req.bypass_domains) {
            run_stdout(
                &writer,
                &[
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    key,
                    "--",
                    val.as_str(),
                ],
                target_user,
            )?;
        }
    } else {
        run_stdout(
            &writer,
            &[
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                "ProxyType",
                "--",
                "0",
            ],
            target_user,
        )?;
    }

    if command_exists(&["/usr/bin/dbus-send", "/bin/dbus-send"], "dbus-send") {
        let dbus_bin =
            super::resolve_system_bin(&["/usr/bin/dbus-send", "/bin/dbus-send"], "dbus-send");
        let _ = build_command(
            &dbus_bin,
            &[
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ],
            target_user,
        )
        .status();
    }

    Ok(kde_get_proxy(kde6, target_user))
}

#[cfg(target_os = "linux")]
impl LinuxPlatformOps {
    fn resolve_execution_target(&self) -> Result<Option<LinuxDesktopUser>, String> {
        if linux_user_ffi::current_euid() != 0 {
            return Ok(None);
        }
        if let Some(uid) = self.effective_target_uid() {
            return linux_user_ffi::resolve_desktop_user(uid).map(Some);
        }
        if self.privileged {
            return Err(
                "cannot access desktop user system proxy in privileged root mode without a target non-root user UID"
                    .to_owned(),
            );
        }
        Ok(None)
    }
}

impl PlatformOps for LinuxPlatformOps {
    fn record_peer_uid(&self, uid: u32) {
        if uid > 0 {
            self.last_peer_uid.store(uid, Ordering::SeqCst);
        }
    }

    fn get_system_proxy(&self) -> SystemProxyState {
        #[cfg(target_os = "linux")]
        {
            let target_user = match self.resolve_execution_target() {
                Ok(user) => user,
                Err(_) => {
                    return SystemProxyState {
                        supported: false,
                        enabled: false,
                        host: String::new(),
                        port: 0,
                        bypass_domains: Vec::new(),
                        backend: "privileged-no-target-user".to_owned(),
                    };
                }
            };
            match detect_proxy_backend(target_user.as_ref()) {
                LinuxProxyBackend::Gnome => gnome_get_proxy(target_user.as_ref()),
                LinuxProxyBackend::Kde6 => kde_get_proxy(true, target_user.as_ref()),
                LinuxProxyBackend::Kde5 => kde_get_proxy(false, target_user.as_ref()),
                LinuxProxyBackend::None => SystemProxyState {
                    supported: false,
                    enabled: false,
                    host: String::new(),
                    port: 0,
                    bypass_domains: Vec::new(),
                    backend: "none".to_owned(),
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self.privileged, self.effective_target_uid());
            SystemProxyState {
                supported: false,
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
                backend: "linux-only".to_owned(),
            }
        }
    }

    fn set_system_proxy(&self, req: &SetSystemProxyRequest) -> Result<SystemProxyState, String> {
        #[cfg(target_os = "linux")]
        {
            if req.enabled {
                let host = if req.host.is_empty() {
                    "127.0.0.1"
                } else {
                    req.host.as_str()
                };
                super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
            }
            let target_user = self.resolve_execution_target()?;
            match detect_proxy_backend(target_user.as_ref()) {
                LinuxProxyBackend::Gnome => gnome_set_proxy(req, target_user.as_ref()),
                LinuxProxyBackend::Kde6 => kde_set_proxy(true, req, target_user.as_ref()),
                LinuxProxyBackend::Kde5 => kde_set_proxy(false, req, target_user.as_ref()),
                LinuxProxyBackend::None => Err(
                    "no supported desktop proxy backend (gsettings/kwriteconfig6/kwriteconfig5) detected"
                        .to_owned(),
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req;
            Err("LinuxPlatformOps is only available on Linux".to_owned())
        }
    }

    fn get_service_install_status(&self) -> ServiceInstallStatus {
        #[cfg(target_os = "linux")]
        {
            if !command_exists(&["/usr/bin/systemctl", "/bin/systemctl"], "systemctl") {
                return ServiceInstallStatus {
                    supported: false,
                    installed: false,
                    running: false,
                    backend: "systemd".to_owned(),
                    detail: "systemctl not found".to_owned(),
                };
            }
            let sc = systemctl_bin();
            let enabled_out = Command::new(&sc)
                .args(["is-enabled", "--", "sbxd.service"])
                .output();
            let active_out = Command::new(&sc)
                .args(["is-active", "--", "sbxd.service"])
                .output();

            let enabled_text = enabled_out
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default();
            let active_text = active_out
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .unwrap_or_default();

            let installed = matches!(
                enabled_text.as_str(),
                "enabled" | "disabled" | "static" | "enabled-runtime"
            ) || Path::new("/etc/systemd/system/sbxd.service").exists();
            let running = active_text == "active";

            ServiceInstallStatus {
                supported: true,
                installed,
                running,
                backend: "systemd".to_owned(),
                detail: format!(
                    "enabled={}, active={}",
                    if enabled_text.is_empty() {
                        "not-found"
                    } else {
                        &enabled_text
                    },
                    if active_text.is_empty() {
                        "inactive"
                    } else {
                        &active_text
                    }
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            ServiceInstallStatus {
                supported: false,
                installed: false,
                running: false,
                backend: "systemd".to_owned(),
                detail: "not on linux".to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kde_enable_sequence_writes_endpoints_and_bypass_before_enabling_proxy_type() {
        let seq = build_kde_enable_kv_sequence(
            "127.0.0.1",
            7890,
            &["*.corp.example".to_owned()],
        );
        let keys: Vec<&str> = seq.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec![
                "httpProxy",
                "httpsProxy",
                "socksProxy",
                "NoProxyFor",
                "ProxyType",
            ],
            "ProxyType=1 MUST be written last so KDE never sees ProxyType=1 with empty/stale addresses"
        );
        assert_eq!(seq.last().unwrap().1, "1");
    }

    #[test]
    fn linux_desktop_user_plan_switches_uid_gid_and_session_bus_envs() {
        let sample_passwd = "\
root:x:0:0:root:/root:/bin/bash\n\
alice:x:1000:1001:Alice:/home/alice:/bin/zsh\n";
        let (gid, home) =
            parse_etc_passwd_for_uid(sample_passwd, 1000).expect("alice uid 1000");
        assert_eq!(gid, 1001);
        assert_eq!(home, PathBuf::from("/home/alice"));

        let user = LinuxDesktopUser::from_uid_gid_home(1000, gid, home).expect("desktop user");
        let plan = plan_desktop_command(
            Path::new("/usr/bin/gsettings"),
            &["set", "org.gnome.system.proxy", "mode", "manual"],
            Some(&user),
        );
        assert_eq!(plan.uid, Some(1000));
        assert_eq!(plan.gid, Some(1001));
        assert!(
            plan.envs
                .contains(&("HOME".to_owned(), "/home/alice".to_owned()))
        );
        assert!(
            plan.envs
                .contains(&("XDG_CONFIG_HOME".to_owned(), "/home/alice/.config".to_owned()))
        );
        assert!(
            plan.envs
                .contains(&("XDG_RUNTIME_DIR".to_owned(), "/run/user/1000".to_owned()))
        );
        assert!(plan.envs.contains(&(
            "DBUS_SESSION_BUS_ADDRESS".to_owned(),
            "unix:path=/run/user/1000/bus".to_owned()
        )));

        // Configured owner_uid takes precedence; dynamic peer UID fills in when unset.
        let ops_dynamic = LinuxPlatformOps::new(true, None);
        ops_dynamic.record_peer_uid(0);
        ops_dynamic.record_peer_uid(1042);
        assert_eq!(ops_dynamic.effective_target_uid(), Some(1042));

        let ops_explicit = LinuxPlatformOps::new(true, Some(1000));
        ops_explicit.record_peer_uid(1042);
        assert_eq!(ops_explicit.effective_target_uid(), Some(1000));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_getpwuid_r_resolves_current_non_root_user() {
        let uid = linux_user_ffi::current_euid();
        if uid == 0 {
            return;
        }
        let resolved =
            linux_user_ffi::resolve_desktop_user(uid).expect("resolve current desktop uid");
        assert_eq!(resolved.uid, uid);
        assert!(resolved.home_dir.is_absolute());
        assert_eq!(
            resolved.dbus_session_bus_address,
            format!("unix:path=/run/user/{uid}/bus")
        );
    }
}
