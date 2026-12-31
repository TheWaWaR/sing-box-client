//! macOS platform integration: `networksetup` system proxy and `launchctl` LaunchDaemon status/template.

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};

use super::{PlatformError, PlatformOps, validate_template_path};

#[cfg(target_os = "macos")]
use std::process::Command;

#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsPlatformOps;

#[cfg(any(target_os = "macos", test))]
const MACOS_PROXY_GETTERS: [&str; 3] = [
    "-getwebproxy",
    "-getsecurewebproxy",
    "-getsocksfirewallproxy",
];

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Generates a macOS LaunchDaemon plist template for running `sbxd` as an elevated service (TUN/`utun`).
pub fn launchd_plist_template(
    sbxd_path: &str,
    owner_uid: u32,
    socket_path: &str,
) -> Result<String, PlatformError> {
    validate_template_path("sbxd_path", sbxd_path)?;
    validate_template_path("socket_path", socket_path)?;

    let escaped_bin = xml_escape(sbxd_path);
    let escaped_sock = xml_escape(socket_path);

    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.sbx.sbxd</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_bin}</string>
        <string>run</string>
        <string>--privileged</string>
        <string>--owner-uid</string>
        <string>{owner_uid}</string>
        <string>--state-dir</string>
        <string>/var/lib/sbxd</string>
        <string>--socket</string>
        <string>{escaped_sock}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"#
    ))
}

#[cfg(target_os = "macos")]
const LAUNCHD_PLIST_PATH: &str = "/Library/LaunchDaemons/io.sbx.sbxd.plist";

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn geteuid() -> u32;
}

#[cfg(target_os = "macos")]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe to call.
    unsafe { geteuid() }
}

#[cfg(target_os = "macos")]
pub(crate) fn install_service_direct(
    sbxd_bin: &std::path::Path,
    owner_uid: Option<u32>,
    socket_path: &std::path::Path,
) -> Result<ServiceInstallStatus, String> {
    if current_euid() != 0 {
        return Err("installing LaunchDaemon requires administrator privileges".to_owned());
    }
    let uid = owner_uid
        .filter(|&u| u > 0)
        .or_else(|| {
            std::env::var("SUDO_UID")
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

    let plist = launchd_plist_template(bin_str, uid, sock_str).map_err(String::from)?;
    std::fs::write(LAUNCHD_PLIST_PATH, plist)
        .map_err(|e| format!("failed to write {LAUNCHD_PLIST_PATH}: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            LAUNCHD_PLIST_PATH,
            std::fs::Permissions::from_mode(0o644),
        );
    }

    let lc = launchctl_bin();
    let _ = Command::new(&lc)
        .args(["bootout", "system", LAUNCHD_PLIST_PATH])
        .output();
    let bootstrap = Command::new(&lc)
        .args(["bootstrap", "system", LAUNCHD_PLIST_PATH])
        .output()
        .map_err(|e| format!("failed to run launchctl bootstrap: {e}"))?;
    if !bootstrap.status.success() {
        return Err(format!(
            "launchctl bootstrap failed: {}",
            String::from_utf8_lossy(&bootstrap.stderr).trim()
        ));
    }
    let _ = Command::new(&lc)
        .args(["kickstart", "-k", "system/io.sbx.sbxd"])
        .output();

    Ok(MacOsPlatformOps.get_service_install_status())
}

#[cfg(target_os = "macos")]
pub(crate) fn uninstall_service_direct() -> Result<ServiceInstallStatus, String> {
    if current_euid() != 0 {
        return Err("uninstalling LaunchDaemon requires administrator privileges".to_owned());
    }
    let lc = launchctl_bin();
    let _ = Command::new(&lc)
        .args(["bootout", "system", LAUNCHD_PLIST_PATH])
        .output();
    if std::path::Path::new(LAUNCHD_PLIST_PATH).exists() {
        std::fs::remove_file(LAUNCHD_PLIST_PATH)
            .map_err(|e| format!("failed to remove {LAUNCHD_PLIST_PATH}: {e}"))?;
    }
    let _ = std::fs::remove_file("/var/run/sbxd.sock");
    Ok(MacOsPlatformOps.get_service_install_status())
}

#[cfg(target_os = "macos")]
fn run_macos_admin_shell_command(shell_cmd: &str) -> Result<(), String> {
    let escaped_for_applescript = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "do shell script \"{escaped_for_applescript}\" with administrator privileges"
    );
    let osascript = super::resolve_system_bin(&["/usr/bin/osascript"], "osascript");
    let out = Command::new(&osascript)
        .args(["-e", &script])
        .output()
        .map_err(|e| format!("failed to invoke osascript: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if stderr.is_empty() {
            format!("administrator authorization failed ({})", out.status)
        } else {
            stderr
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn install_service_with_elevation(
    sbxd_bin: &std::path::Path,
    owner_uid: Option<u32>,
    socket_path: &std::path::Path,
) -> Result<ServiceInstallStatus, String> {
    let uid = owner_uid.unwrap_or_else(current_euid);
    if current_euid() == 0 {
        return install_service_direct(sbxd_bin, Some(uid), socket_path);
    }
    let bin_str = sbxd_bin
        .to_str()
        .ok_or_else(|| "sbxd binary path is not valid UTF-8".to_owned())?;
    let sock_str = socket_path
        .to_str()
        .ok_or_else(|| "socket path is not valid UTF-8".to_owned())?;
    validate_template_path("sbxd_path", bin_str).map_err(String::from)?;
    validate_template_path("socket_path", sock_str).map_err(String::from)?;

    let cmd = format!(
        "{} service install --owner-uid {} --sbxd-bin {} --socket {}",
        super::posix_shell_quote(bin_str),
        uid,
        super::posix_shell_quote(bin_str),
        super::posix_shell_quote(sock_str),
    );
    run_macos_admin_shell_command(&cmd)?;
    Ok(MacOsPlatformOps.get_service_install_status())
}

#[cfg(target_os = "macos")]
pub(crate) fn uninstall_service_with_elevation(
    sbxd_bin: &std::path::Path,
) -> Result<ServiceInstallStatus, String> {
    if current_euid() == 0 {
        return uninstall_service_direct();
    }
    let bin_str = sbxd_bin
        .to_str()
        .ok_or_else(|| "sbxd binary path is not valid UTF-8".to_owned())?;
    validate_template_path("sbxd_path", bin_str).map_err(String::from)?;

    let cmd = format!("{} service uninstall", super::posix_shell_quote(bin_str));
    run_macos_admin_shell_command(&cmd)?;
    Ok(MacOsPlatformOps.get_service_install_status())
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_networksetup_proxy_output(out: &str) -> (bool, String, u32) {
    let mut enabled = false;
    let mut host = String::new();
    let mut port = 0u32;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("Enabled:") {
            enabled = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = line.strip_prefix("Server:") {
            host = v.trim().to_owned();
        } else if let Some(v) = line.strip_prefix("Port:") {
            port = v.trim().parse().unwrap_or(0);
        }
    }
    (enabled, host, port)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_get_proxy_with<F>(services: &[String], mut runner: F) -> SystemProxyState
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    for svc in services {
        for getter in MACOS_PROXY_GETTERS {
            if let Ok(out) = runner(&[getter, svc.as_str()]) {
                let (enabled, host, port) = parse_networksetup_proxy_output(&out);
                if enabled {
                    let bypass_domains = runner(&["-getproxybypassdomains", svc.as_str()])
                        .map(|b| {
                            b.lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty() && !l.starts_with("There aren't any"))
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    return SystemProxyState {
                        supported: true,
                        enabled: true,
                        host,
                        port,
                        bypass_domains,
                        backend: "macos-networksetup".to_owned(),
                    };
                }
            }
        }
    }

    SystemProxyState {
        supported: true,
        enabled: false,
        host: String::new(),
        port: 0,
        bypass_domains: Vec::new(),
        backend: "macos-networksetup".to_owned(),
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn macos_set_proxy_with<F>(
    services: &[String],
    req: &SetSystemProxyRequest,
    mut runner: F,
) -> Result<SystemProxyState, String>
where
    F: FnMut(&[&str]) -> Result<String, String>,
{
    let validated = if req.enabled {
        let host = if req.host.is_empty() {
            "127.0.0.1"
        } else {
            req.host.as_str()
        };
        let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
        Some((
            host,
            port.to_string(),
            super::default_bypass_domains(&req.bypass_domains),
        ))
    } else {
        None
    };

    for svc in services {
        if let Some((host, ref port_str, ref bypass)) = validated {
            let mut bypass_args = vec!["-setproxybypassdomains", svc.as_str()];
            for d in bypass {
                bypass_args.push(d.as_str());
            }
            let _ = runner(&bypass_args);
            runner(&["-setwebproxy", svc, host, port_str])?;
            runner(&["-setsecurewebproxy", svc, host, port_str])?;
            runner(&["-setsocksfirewallproxy", svc, host, port_str])?;
        } else {
            let _ = runner(&["-setwebproxystate", svc, "off"]);
            let _ = runner(&["-setsecurewebproxystate", svc, "off"]);
            let _ = runner(&["-setsocksfirewallproxystate", svc, "off"]);
        }
    }

    Ok(macos_get_proxy_with(services, runner))
}

#[cfg(target_os = "macos")]
fn networksetup_bin() -> std::path::PathBuf {
    super::resolve_system_bin(&["/usr/sbin/networksetup"], "networksetup")
}

#[cfg(target_os = "macos")]
fn launchctl_bin() -> std::path::PathBuf {
    super::resolve_system_bin(&["/bin/launchctl"], "launchctl")
}

#[cfg(target_os = "macos")]
fn active_network_services() -> Result<Vec<String>, String> {
    let out = Command::new(networksetup_bin())
        .arg("-listallnetworkservices")
        .output()
        .map_err(|e| format!("failed to run networksetup: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let services = stdout
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('*'))
        .map(ToOwned::to_owned)
        .collect();
    Ok(services)
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> Result<String, String> {
    let out = Command::new(networksetup_bin())
        .args(args)
        .output()
        .map_err(|e| format!("failed to run networksetup: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

impl PlatformOps for MacOsPlatformOps {
    fn get_system_proxy(&self) -> SystemProxyState {
        #[cfg(target_os = "macos")]
        {
            let Ok(services) = active_network_services() else {
                return SystemProxyState {
                    supported: false,
                    enabled: false,
                    host: String::new(),
                    port: 0,
                    bypass_domains: Vec::new(),
                    backend: "macos-networksetup".to_owned(),
                };
            };
            macos_get_proxy_with(&services, run_networksetup)
        }
        #[cfg(not(target_os = "macos"))]
        {
            SystemProxyState {
                supported: false,
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
                backend: "macos-only".to_owned(),
            }
        }
    }

    fn set_system_proxy(&self, req: &SetSystemProxyRequest) -> Result<SystemProxyState, String> {
        #[cfg(target_os = "macos")]
        {
            let services = active_network_services()?;
            macos_set_proxy_with(&services, req, run_networksetup)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = req;
            Err("MacOsPlatformOps is only available on macOS".to_owned())
        }
    }

    fn get_service_install_status(&self) -> ServiceInstallStatus {
        #[cfg(target_os = "macos")]
        {
            let plist_path = std::path::Path::new("/Library/LaunchDaemons/io.sbx.sbxd.plist");
            let installed = plist_path.exists();
            let running = Command::new(launchctl_bin())
                .args(["print", "system/io.sbx.sbxd"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);

            ServiceInstallStatus {
                supported: true,
                installed,
                running,
                backend: "launchd".to_owned(),
                detail: if running {
                    "system/io.sbx.sbxd active".to_owned()
                } else if installed {
                    "plist installed, service not loaded".to_owned()
                } else {
                    "not installed".to_owned()
                },
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            ServiceInstallStatus {
                supported: false,
                installed: false,
                running: false,
                backend: "launchd".to_owned(),
                detail: "not on macOS".to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_proxy_detects_residual_https_or_socks_and_clears_all_three() {
        let services = vec!["Wi-Fi".to_owned()];

        // HTTP proxy disabled, but SOCKS proxy still enabled -> must detect enabled: true!
        let detected = macos_get_proxy_with(&services, |args| match args {
            ["-getwebproxy", "Wi-Fi"] => Ok("Enabled: No\nServer:\nPort: 0\n".to_owned()),
            ["-getsecurewebproxy", "Wi-Fi"] => Ok("Enabled: No\nServer:\nPort: 0\n".to_owned()),
            ["-getsocksfirewallproxy", "Wi-Fi"] => {
                Ok("Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\n".to_owned())
            }
            ["-getproxybypassdomains", "Wi-Fi"] => Ok("localhost\n127.0.0.0/8\n".to_owned()),
            other => panic!("unexpected networksetup args: {other:?}"),
        });
        assert!(detected.enabled);
        assert_eq!(detected.host, "127.0.0.1");
        assert_eq!(detected.port, 7890);
        assert_eq!(detected.bypass_domains, vec!["localhost", "127.0.0.0/8"]);

        // HTTPS-only residual proxy also detected.
        let https_detected = macos_get_proxy_with(&services, |args| match args {
            ["-getwebproxy", "Wi-Fi"] => Ok("Enabled: No\nServer:\nPort: 0\n".to_owned()),
            ["-getsecurewebproxy", "Wi-Fi"] => {
                Ok("Enabled: Yes\nServer: 127.0.0.1\nPort: 7891\n".to_owned())
            }
            ["-getproxybypassdomains", "Wi-Fi"] => {
                Ok("There aren't any bypass domains set on Wi-Fi.\n".to_owned())
            }
            other => panic!("unexpected networksetup args: {other:?}"),
        });
        assert!(https_detected.enabled);
        assert_eq!(https_detected.port, 7891);
        assert!(https_detected.bypass_domains.is_empty());

        // Disabling clears web, secureweb, AND socks before re-querying all three.
        let mut recorded: Vec<Vec<String>> = Vec::new();
        let cleared = macos_set_proxy_with(
            &services,
            &SetSystemProxyRequest {
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
            },
            |args| {
                recorded.push(args.iter().map(|s| (*s).to_owned()).collect());
                Ok("Enabled: No\nServer:\nPort: 0\n".to_owned())
            },
        )
        .expect("clear macos proxy");
        assert!(!cleared.enabled);
        assert!(recorded.contains(&vec![
            "-setwebproxystate".to_owned(),
            "Wi-Fi".to_owned(),
            "off".to_owned()
        ]));
        assert!(recorded.contains(&vec![
            "-setsecurewebproxystate".to_owned(),
            "Wi-Fi".to_owned(),
            "off".to_owned()
        ]));
        assert!(recorded.contains(&vec![
            "-setsocksfirewallproxystate".to_owned(),
            "Wi-Fi".to_owned(),
            "off".to_owned()
        ]));
    }
}
