//! Linux platform integration: GNOME (`gsettings`) / KDE (`kwriteconfig6`/`5` + D-Bus) system proxy,
//! and `systemd` elevated service status + unit/polkit templates.

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};

use super::{PlatformError, PlatformOps, validate_template_path};

#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;

#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPlatformOps;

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
fn gsettings_bin() -> std::path::PathBuf {
    super::resolve_system_bin(&["/usr/bin/gsettings", "/bin/gsettings"], "gsettings")
}

#[cfg(target_os = "linux")]
fn systemctl_bin() -> std::path::PathBuf {
    super::resolve_system_bin(&["/usr/bin/systemctl", "/bin/systemctl"], "systemctl")
}

#[cfg(target_os = "linux")]
fn kwriteconfig_bin(kde6: bool) -> std::path::PathBuf {
    if kde6 {
        super::resolve_system_bin(&["/usr/bin/kwriteconfig6"], "kwriteconfig6")
    } else {
        super::resolve_system_bin(&["/usr/bin/kwriteconfig5"], "kwriteconfig5")
    }
}

#[cfg(target_os = "linux")]
fn kreadconfig_bin(kde6: bool) -> std::path::PathBuf {
    if kde6 {
        super::resolve_system_bin(&["/usr/bin/kreadconfig6"], "kreadconfig6")
    } else {
        super::resolve_system_bin(&["/usr/bin/kreadconfig5"], "kreadconfig5")
    }
}

#[cfg(target_os = "linux")]
fn detect_proxy_backend() -> LinuxProxyBackend {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();

    if desktop.contains("kde") || desktop.contains("plasma") {
        if command_exists(&["/usr/bin/kwriteconfig6"], "kwriteconfig6") {
            return LinuxProxyBackend::Kde6;
        }
        if command_exists(&["/usr/bin/kwriteconfig5"], "kwriteconfig5") {
            return LinuxProxyBackend::Kde5;
        }
    }

    if (desktop.contains("gnome")
        || desktop.contains("ubuntu")
        || desktop.contains("cinnamon")
        || desktop.contains("mate"))
        && command_exists(&["/usr/bin/gsettings", "/bin/gsettings"], "gsettings")
    {
        return LinuxProxyBackend::Gnome;
    }

    // Fallback probe if XDG_CURRENT_DESKTOP is unset or custom.
    if command_exists(&["/usr/bin/gsettings", "/bin/gsettings"], "gsettings")
        && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
    {
        return LinuxProxyBackend::Gnome;
    }
    if command_exists(&["/usr/bin/kwriteconfig6"], "kwriteconfig6") {
        return LinuxProxyBackend::Kde6;
    }
    if command_exists(&["/usr/bin/kwriteconfig5"], "kwriteconfig5") {
        return LinuxProxyBackend::Kde5;
    }
    LinuxProxyBackend::None
}

#[cfg(target_os = "linux")]
fn run_stdout(bin: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(bin)
        .args(args)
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
fn gnome_get_proxy() -> SystemProxyState {
    let gs = gsettings_bin();
    let mode = run_stdout(&gs, &["get", "org.gnome.system.proxy", "mode"])
        .map(|s| strip_gsettings_quotes(&s))
        .unwrap_or_default();
    let enabled = mode == "manual";
    let host = run_stdout(&gs, &["get", "org.gnome.system.proxy.http", "host"])
        .map(|s| strip_gsettings_quotes(&s))
        .unwrap_or_default();
    let port = run_stdout(&gs, &["get", "org.gnome.system.proxy.http", "port"])
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let bypass_domains = run_stdout(
        &gs,
        &["get", "org.gnome.system.proxy", "ignore-hosts"],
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
fn gnome_set_proxy(req: &SetSystemProxyRequest) -> Result<SystemProxyState, String> {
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
            run_stdout(&gs, &["set", schema, "host", host])?;
            run_stdout(&gs, &["set", schema, "port", &port_str])?;
        }
        run_stdout(
            &gs,
            &["set", "org.gnome.system.proxy", "ignore-hosts", &bypass_arg],
        )?;
        run_stdout(&gs, &["set", "org.gnome.system.proxy", "mode", "manual"])?;
    } else {
        run_stdout(&gs, &["set", "org.gnome.system.proxy", "mode", "none"])?;
    }
    Ok(gnome_get_proxy())
}

#[cfg(target_os = "linux")]
fn kde_get_proxy(kde6: bool) -> SystemProxyState {
    let reader = kreadconfig_bin(kde6);
    let backend = if kde6 { "kde-kwriteconfig6" } else { "kde-kwriteconfig5" };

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
fn kde_set_proxy(kde6: bool, req: &SetSystemProxyRequest) -> Result<SystemProxyState, String> {
    let writer = kwriteconfig_bin(kde6);
    if req.enabled {
        let host = if req.host.is_empty() {
            "127.0.0.1"
        } else {
            req.host.as_str()
        };
        let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
        let http_val = format!("http://{host}:{port}");
        let socks_val = format!("socks://{host}:{port}");
        let bypass = super::default_bypass_domains(&req.bypass_domains).join(",");

        for (key, val) in [
            ("ProxyType", "1"),
            ("httpProxy", http_val.as_str()),
            ("httpsProxy", http_val.as_str()),
            ("socksProxy", socks_val.as_str()),
            ("NoProxyFor", bypass.as_str()),
        ] {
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
                    val,
                ],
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
        )?;
    }

    if command_exists(&["/usr/bin/dbus-send", "/bin/dbus-send"], "dbus-send") {
        let dbus_bin = super::resolve_system_bin(&["/usr/bin/dbus-send", "/bin/dbus-send"], "dbus-send");
        let _ = Command::new(dbus_bin)
            .args([
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ])
            .status();
    }

    Ok(kde_get_proxy(kde6))
}

impl PlatformOps for LinuxPlatformOps {
    fn get_system_proxy(&self) -> SystemProxyState {
        #[cfg(target_os = "linux")]
        {
            match detect_proxy_backend() {
                LinuxProxyBackend::Gnome => gnome_get_proxy(),
                LinuxProxyBackend::Kde6 => kde_get_proxy(true),
                LinuxProxyBackend::Kde5 => kde_get_proxy(false),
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
            match detect_proxy_backend() {
                LinuxProxyBackend::Gnome => gnome_set_proxy(req),
                LinuxProxyBackend::Kde6 => kde_set_proxy(true, req),
                LinuxProxyBackend::Kde5 => kde_set_proxy(false, req),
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
            ) || std::path::Path::new("/etc/systemd/system/sbxd.service").exists();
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
