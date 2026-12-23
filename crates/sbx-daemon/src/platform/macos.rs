//! macOS platform integration: `networksetup` system proxy and `launchctl` LaunchDaemon status/template.

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};

use super::{PlatformError, PlatformOps, validate_template_path};

#[cfg(target_os = "macos")]
use std::process::Command;

#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsPlatformOps;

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

            for svc in services {
                if let Ok(out) = run_networksetup(&["-getwebproxy", &svc]) {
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
                    if enabled {
                        let bypass_domains = run_networksetup(&["-getproxybypassdomains", &svc])
                            .map(|b| {
                                b.lines()
                                    .map(str::trim)
                                    .filter(|l| {
                                        !l.is_empty() && !l.starts_with("There aren't any")
                                    })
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

            SystemProxyState {
                supported: true,
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
                backend: "macos-networksetup".to_owned(),
            }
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
            let validated = if req.enabled {
                let host = if req.host.is_empty() {
                    "127.0.0.1"
                } else {
                    req.host.as_str()
                };
                let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
                Some((host, port.to_string(), super::default_bypass_domains(&req.bypass_domains)))
            } else {
                None
            };

            let services = active_network_services()?;

            for svc in &services {
                if let Some((host, ref port_str, ref bypass)) = validated {
                    run_networksetup(&["-setwebproxy", svc, host, port_str])?;
                    run_networksetup(&["-setsecurewebproxy", svc, host, port_str])?;
                    run_networksetup(&["-setsocksfirewallproxy", svc, host, port_str])?;
                    let mut bypass_args = vec!["-setproxybypassdomains", svc.as_str()];
                    for d in bypass {
                        bypass_args.push(d.as_str());
                    }
                    let _ = run_networksetup(&bypass_args);
                } else {
                    let _ = run_networksetup(&["-setwebproxystate", svc, "off"]);
                    let _ = run_networksetup(&["-setsecurewebproxystate", svc, "off"]);
                    let _ = run_networksetup(&["-setsocksfirewallproxystate", svc, "off"]);
                }
            }
            Ok(self.get_system_proxy())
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
