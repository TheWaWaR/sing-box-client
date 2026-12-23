//! Windows platform integration: WinINet registry system proxy (`reg`) and Windows SCM (`sc query sbxd`).

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};

use super::PlatformOps;

#[cfg(target_os = "windows")]
use std::process::Command;

#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsPlatformOps;

#[cfg(target_os = "windows")]
const INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(target_os = "windows")]
fn reg_bin() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = std::path::PathBuf::from(root)
            .join("System32")
            .join("reg.exe");
        if p.is_file() {
            return p;
        }
    }
    super::resolve_system_bin(&[r"C:\Windows\System32\reg.exe"], "reg.exe")
}

#[cfg(target_os = "windows")]
fn sc_bin() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = std::path::PathBuf::from(root)
            .join("System32")
            .join("sc.exe");
        if p.is_file() {
            return p;
        }
    }
    super::resolve_system_bin(&[r"C:\Windows\System32\sc.exe"], "sc.exe")
}

#[cfg(target_os = "windows")]
mod wininet_ffi {
    use std::ffi::c_void;

    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            hinternet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    pub fn notify_proxy_changed() {
        // SAFETY: Passing NULL handle and NULL/0 buffer is the documented WinINet API
        // for broadcasting global proxy settings changes to active applications.
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
    }
}

#[cfg(target_os = "windows")]
fn reg_query_value(name: &str) -> Option<String> {
    let out = Command::new(reg_bin())
        .args(["query", INTERNET_SETTINGS_KEY, "/v", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(name) {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 3 {
                return Some(parts[2..].join(" "));
            }
        }
    }
    None
}

impl PlatformOps for WindowsPlatformOps {
    fn get_system_proxy(&self) -> SystemProxyState {
        #[cfg(target_os = "windows")]
        {
            let enabled = reg_query_value("ProxyEnable")
                .map(|v| v == "0x1" || v == "1")
                .unwrap_or(false);
            let server = reg_query_value("ProxyServer").unwrap_or_default();
            let (host, port) = server
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u32>().ok().map(|port| (h.to_owned(), port)))
                .unwrap_or_default();
            let bypass_domains = reg_query_value("ProxyOverride")
                .map(|v| {
                    v.split(';')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            SystemProxyState {
                supported: true,
                enabled,
                host,
                port,
                bypass_domains,
                backend: "windows-wininet-reg".to_owned(),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            SystemProxyState {
                supported: false,
                enabled: false,
                host: String::new(),
                port: 0,
                bypass_domains: Vec::new(),
                backend: "windows-only".to_owned(),
            }
        }
    }

    fn set_system_proxy(&self, req: &SetSystemProxyRequest) -> Result<SystemProxyState, String> {
        #[cfg(target_os = "windows")]
        {
            let reg = reg_bin();
            if req.enabled {
                let host = if req.host.is_empty() {
                    "127.0.0.1"
                } else {
                    req.host.as_str()
                };
                let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
                let server = format!("{host}:{port}");
                let mut bypass = super::default_bypass_domains(&req.bypass_domains);
                if !bypass.iter().any(|s| s == "<local>") {
                    bypass.push("<local>".to_owned());
                }
                let bypass_str = bypass.join(";");

                for args in [
                    vec![
                        "add",
                        INTERNET_SETTINGS_KEY,
                        "/v",
                        "ProxyEnable",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "1",
                        "/f",
                    ],
                    vec![
                        "add",
                        INTERNET_SETTINGS_KEY,
                        "/v",
                        "ProxyServer",
                        "/t",
                        "REG_SZ",
                        "/d",
                        &server,
                        "/f",
                    ],
                    vec![
                        "add",
                        INTERNET_SETTINGS_KEY,
                        "/v",
                        "ProxyOverride",
                        "/t",
                        "REG_SZ",
                        "/d",
                        &bypass_str,
                        "/f",
                    ],
                ] {
                    let out = Command::new(&reg)
                        .args(&args)
                        .output()
                        .map_err(|e| format!("failed to run reg: {e}"))?;
                    if !out.status.success() {
                        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
                    }
                }
            } else {
                let out = Command::new(&reg)
                    .args([
                        "add",
                        INTERNET_SETTINGS_KEY,
                        "/v",
                        "ProxyEnable",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "0",
                        "/f",
                    ])
                    .output()
                    .map_err(|e| format!("failed to run reg: {e}"))?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
                }
            }
            wininet_ffi::notify_proxy_changed();
            Ok(self.get_system_proxy())
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = req;
            Err("WindowsPlatformOps is only available on Windows".to_owned())
        }
    }

    fn get_service_install_status(&self) -> ServiceInstallStatus {
        #[cfg(target_os = "windows")]
        {
            let out = Command::new(sc_bin()).args(["query", "sbxd"]).output();
            match out {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let installed = output.status.success();
                    let running = installed && stdout.contains("RUNNING");
                    ServiceInstallStatus {
                        supported: true,
                        installed,
                        running,
                        backend: "windows-scm".to_owned(),
                        detail: stdout.trim().to_owned(),
                    }
                }
                Err(err) => ServiceInstallStatus {
                    supported: false,
                    installed: false,
                    running: false,
                    backend: "windows-scm".to_owned(),
                    detail: format!("failed to invoke sc: {err}"),
                },
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            ServiceInstallStatus {
                supported: false,
                installed: false,
                running: false,
                backend: "windows-scm".to_owned(),
                detail: "not on Windows".to_owned(),
            }
        }
    }
}
