//! Windows platform integration: WinINet registry system proxy (`reg`, Session 0 `HKEY_USERS\<SID>` aware),
//! privileged NTFS DACL hardening & reparse-point / ancestor verification (S-2),
//! Job Object + `CTRL_BREAK_EVENT` child lifecycle helpers (R-7), and Windows SCM (`sc query sbxd`).

use std::sync::{Arc, Mutex as StdMutex};

use sbx_proto::sbxd::{ServiceInstallStatus, SetSystemProxyRequest, SystemProxyState};

use super::PlatformOps;

#[cfg(target_os = "windows")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(any(target_os = "windows", test))]
pub(crate) const PRIVILEGED_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

#[cfg(any(target_os = "windows", test))]
pub(crate) const PRIVILEGED_FILE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

#[cfg(any(target_os = "windows", test))]
const HKCU_INTERNET_SETTINGS_KEY: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[cfg(any(target_os = "windows", test))]
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

#[derive(Debug, Clone)]
pub struct WindowsPlatformOps {
    privileged: bool,
    last_peer_sid: Arc<StdMutex<Option<String>>>,
}

impl Default for WindowsPlatformOps {
    fn default() -> Self {
        Self::new(false)
    }
}

impl WindowsPlatformOps {
    pub fn new(privileged: bool) -> Self {
        Self {
            privileged,
            last_peer_sid: Arc::new(StdMutex::new(None)),
        }
    }

    #[cfg(any(target_os = "windows", test))]
    pub(crate) fn recorded_peer_sid(&self) -> Option<String> {
        self.last_peer_sid.lock().ok().and_then(|g| g.clone())
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_valid_windows_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 128
        && rest
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_interactive_user_sid(sid: &str) -> bool {
    is_valid_windows_sid(sid)
        && !matches!(
            sid,
            "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "S-1-5-32-544" | "S-1-5-32-545"
        )
        && !sid.starts_with("S-1-5-80-")
        && !sid.starts_with("S-1-5-90-")
        && !sid.starts_with("S-1-5-96-")
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_strict_admin_system_sid(sid: &str) -> bool {
    sid.eq_ignore_ascii_case("SY")
        || sid.eq_ignore_ascii_case("S-1-5-18")
        || sid.eq_ignore_ascii_case("BA")
        || sid.eq_ignore_ascii_case("S-1-5-32-544")
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_trusted_windows_owner_sid(sid: &str) -> bool {
    is_strict_admin_system_sid(sid) || sid.eq_ignore_ascii_case(TRUSTED_INSTALLER_SID)
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn internet_settings_key_for_target(
    privileged_or_system: bool,
    target_sid: Option<&str>,
) -> Result<String, String> {
    if privileged_or_system {
        let sid = target_sid.ok_or_else(|| {
            "cannot resolve interactive desktop user SID for HKEY_USERS Internet Settings in privileged/SYSTEM mode"
                .to_owned()
        })?;
        if !is_interactive_user_sid(sid) {
            return Err(format!(
                "refusing non-interactive Windows SID `{sid}` for desktop system proxy"
            ));
        }
        Ok(format!(
            r"HKEY_USERS\{sid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        ))
    } else {
        Ok(HKCU_INTERNET_SETTINGS_KEY.to_owned())
    }
}

/// Builds the ordered `reg.exe` argument vectors to enable Windows WinINet proxy settings.
///
/// `ProxyServer` and `ProxyOverride` MUST be written BEFORE `ProxyEnable=1` so WinINet
/// applications never observe an enabled proxy with empty/stale server settings.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn build_windows_reg_enable_commands(
    reg_key: &str,
    host: &str,
    port: u16,
    bypass_domains: &[String],
) -> Vec<Vec<String>> {
    let server = format!("{host}:{port}");
    let mut bypass = super::default_bypass_domains(bypass_domains);
    if !bypass.iter().any(|s| s == "<local>") {
        bypass.push("<local>".to_owned());
    }
    let bypass_str = bypass.join(";");

    vec![
        vec![
            "add".to_owned(),
            reg_key.to_owned(),
            "/v".to_owned(),
            "ProxyServer".to_owned(),
            "/t".to_owned(),
            "REG_SZ".to_owned(),
            "/d".to_owned(),
            server,
            "/f".to_owned(),
        ],
        vec![
            "add".to_owned(),
            reg_key.to_owned(),
            "/v".to_owned(),
            "ProxyOverride".to_owned(),
            "/t".to_owned(),
            "REG_SZ".to_owned(),
            "/d".to_owned(),
            bypass_str,
            "/f".to_owned(),
        ],
        vec![
            "add".to_owned(),
            reg_key.to_owned(),
            "/v".to_owned(),
            "ProxyEnable".to_owned(),
            "/t".to_owned(),
            "REG_DWORD".to_owned(),
            "/d".to_owned(),
            "1".to_owned(),
            "/f".to_owned(),
        ],
    ]
}

#[cfg(any(target_os = "windows", test))]
fn ace_rights_grant_dangerous_access(rights_raw: &str, forbid_add_child: bool) -> bool {
    let trimmed = rights_raw.trim();
    if trimmed.is_empty() {
        return true;
    }

    // Hex bitmask form (e.g. "0x1200a9" or "0x1301bf").
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let Ok(mask) = u32::from_str_radix(hex, 16) else {
            return true;
        };
        const ALWAYS_FORBIDDEN_MASK: u32 = 0x0010 // FILE_WRITE_EA
            | 0x0040 // FILE_DELETE_CHILD
            | 0x0100 // FILE_WRITE_ATTRIBUTES
            | 0x0001_0000 // DELETE
            | 0x0004_0000 // WRITE_DAC
            | 0x0008_0000 // WRITE_OWNER
            | 0x1000_0000 // GENERIC_ALL
            | 0x4000_0000; // GENERIC_WRITE
        const ADD_OR_WRITE_DATA_MASK: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
            | 0x0004; // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        if (mask & ALWAYS_FORBIDDEN_MASK) != 0 {
            return true;
        }
        if forbid_add_child && (mask & ADD_OR_WRITE_DATA_MASK) != 0 {
            return true;
        }
        return false;
    }

    // SDDL two-letter right tokens concatenated without separators (e.g. "GA", "GRGX", "FA", "LCWD").
    let upper = trimmed.to_ascii_uppercase();
    if upper.len() % 2 != 0 {
        return true;
    }
    for chunk in upper.as_bytes().chunks_exact(2) {
        let tok = std::str::from_utf8(chunk).unwrap_or("");
        match tok {
            // Read / execute / synchronize / read-control only:
            "GR" | "GX" | "FR" | "FX" | "RC" | "LO" | "RP" => {}
            // Create file / create subdir tokens (allowed ONLY on OS root containers like C:\ and C:\ProgramData when !forbid_add_child):
            "CC" | "LC" | "AP" if !forbid_add_child => {}
            // Everything else (GA, GW, FA, FW, SD, WD, WO, DC, WP, SW, WE, WA, etc.) is dangerous write/modify/delete/ACL control:
            _ => return true,
        }
    }
    false
}

/// Evaluates an SDDL DACL string (`D:<flags>(ace1)(ace2)...`) for Windows privileged binary/directory safety.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_windows_dacl_sddl_safe(
    dacl_sddl: &str,
    require_protected_admin_only: bool,
    forbid_add_child: bool,
) -> bool {
    let trimmed = dacl_sddl.trim();
    let Some(rest) = trimmed.strip_prefix("D:") else {
        return false;
    };
    if rest.is_empty() || rest.starts_with("NO_ACCESS_CONTROL") {
        return false;
    }
    let Some(first_paren) = rest.find('(') else {
        return false;
    };
    let dacl_flags = &rest[..first_paren];
    if require_protected_admin_only && !dacl_flags.contains('P') {
        return false;
    }

    let mut cursor = &rest[first_paren..];
    let mut saw_allow_ace = false;

    while !cursor.is_empty() {
        if !cursor.starts_with('(') {
            return false;
        }
        let Some(end_paren) = cursor.find(')') else {
            return false;
        };
        let ace = &cursor[1..end_paren];
        cursor = &cursor[end_paren + 1..];

        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() != 6 {
            return false;
        }
        let ace_type = parts[0].trim();
        let ace_flags = parts[1].trim().to_ascii_uppercase();
        let rights = parts[2].trim();
        let trustee = parts[5].trim();

        if ace_type.eq_ignore_ascii_case("A") || ace_type.to_ascii_uppercase().starts_with('A') {
            saw_allow_ace = true;
            if require_protected_admin_only {
                if !is_strict_admin_system_sid(trustee) {
                    return false;
                }
                continue;
            }

            let is_inherit_only = ace_flags.as_bytes().chunks(2).any(|c| c == b"IO");
            if is_inherit_only
                && (trustee.eq_ignore_ascii_case("CO")
                    || trustee.eq_ignore_ascii_case("S-1-3-0")
                    || is_trusted_windows_owner_sid(trustee))
            {
                continue;
            }

            if !is_trusted_windows_owner_sid(trustee)
                && ace_rights_grant_dangerous_access(rights, forbid_add_child)
            {
                return false;
            }
        }
    }

    saw_allow_ace
}

#[cfg(target_os = "windows")]
fn reg_bin() -> PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(root).join("System32").join("reg.exe");
        if p.is_file() {
            return p;
        }
    }
    super::resolve_system_bin(&[r"C:\Windows\System32\reg.exe"], "reg.exe")
}

#[cfg(target_os = "windows")]
fn sc_bin() -> PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = PathBuf::from(root).join("System32").join("sc.exe");
        if p.is_file() {
            return p;
        }
    }
    super::resolve_system_bin(&[r"C:\Windows\System32\sc.exe"], "sc.exe")
}

#[cfg(target_os = "windows")]
mod win32_ffi {
    use super::{
        PRIVILEGED_DIR_SDDL, PRIVILEGED_FILE_SDDL, is_interactive_user_sid,
        is_strict_admin_system_sid, is_trusted_windows_owner_sid, is_windows_dacl_sddl_safe,
    };
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const INVALID_HANDLE_VALUE: isize = -1;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const CTRL_BREAK_EVENT: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            hinternet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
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
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
        fn WTSGetActiveConsoleSessionId() -> u32;
        fn CreateJobObjectW(
            lp_job_attributes: *mut c_void,
            lp_name: *const u16,
        ) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_info_class: u32,
            lp_job_object_info: *const c_void,
            cb_job_object_info_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn GenerateConsoleCtrlEvent(dw_ctrl_event: u32, dw_process_group_id: u32) -> i32;
        fn GetProcessTimes(
            h_process: *mut c_void,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    }

    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSQueryUserToken(session_id: u32, ph_token: *mut *mut c_void) -> i32;
    }

    struct OwnedHandle(*mut c_void);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && (self.0 as isize) != INVALID_HANDLE_VALUE {
                // SAFETY: valid owned Win32 HANDLE.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocGuard(*mut c_void);

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by Win32 LocalAlloc-backed security APIs.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: caller guarantees `ptr` is a NUL-terminated UTF-16 buffer.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            std::ffi::OsString::from_wide(slice)
                .to_string_lossy()
                .into_owned()
        }
    }

    pub fn notify_proxy_changed() {
        // SAFETY: Passing NULL handle and NULL/0 buffer broadcasts global WinINet proxy changes.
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

    fn token_to_sid_string(token: *mut c_void) -> Option<String> {
        let mut needed: u32 = 0;
        // SAFETY: first call probes required buffer size.
        unsafe {
            let _ = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 || needed > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` has exact `needed` capacity for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return None;
        }
        let tu = buf.as_ptr().cast::<TokenUser>();
        // SAFETY: `tu` points to initialized `TokenUser` inside `buf`.
        let sid_ptr = unsafe { (*tu).user.sid };
        if sid_ptr.is_null() {
            return None;
        }
        let mut str_sid: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid_ptr` is a valid PSID; `str_sid` is freed via `LocalAllocGuard`.
        let conv_ok = unsafe { ConvertSidToStringSidW(sid_ptr, &mut str_sid) };
        if conv_ok == 0 || str_sid.is_null() {
            return None;
        }
        let _guard = LocalAllocGuard(str_sid.cast());
        // SAFETY: `str_sid` is NUL-terminated UTF-16 from `ConvertSidToStringSidW`.
        Some(unsafe { wide_ptr_to_string(str_sid) })
    }

    pub fn current_process_sid() -> Option<String> {
        let mut token: *mut c_void = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess` pseudo-handle is always valid.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let token_guard = OwnedHandle(token);
        token_to_sid_string(token_guard.0)
    }

    pub fn process_id_to_sid(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: opening process with limited query rights only.
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_h.is_null() {
            return None;
        }
        let proc_guard = OwnedHandle(proc_h);
        let mut token: *mut c_void = std::ptr::null_mut();
        // SAFETY: `proc_guard.0` is a valid process handle.
        let ok = unsafe { OpenProcessToken(proc_guard.0, TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let token_guard = OwnedHandle(token);
        token_to_sid_string(token_guard.0)
    }

    pub fn query_named_pipe_client_sid(pipe_handle: *mut c_void) -> Option<String> {
        if pipe_handle.is_null() || (pipe_handle as isize) == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut client_pid: u32 = 0;
        // SAFETY: querying client PID on connected server named pipe handle.
        let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) };
        if ok == 0 || client_pid == 0 {
            return None;
        }
        process_id_to_sid(client_pid)
    }

    pub fn query_active_console_user_sid() -> Option<String> {
        // SAFETY: `WTSGetActiveConsoleSessionId` has no preconditions.
        let session_id = unsafe { WTSGetActiveConsoleSessionId() };
        if session_id == 0xFFFF_FFFF {
            return None;
        }
        let mut token: *mut c_void = std::ptr::null_mut();
        // SAFETY: querying primary token of active console session (succeeds under LocalSystem).
        let ok = unsafe { WTSQueryUserToken(session_id, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let token_guard = OwnedHandle(token);
        token_to_sid_string(token_guard.0).filter(|sid| is_interactive_user_sid(sid))
    }

    fn open_no_reparse(path: &Path, desired_access: u32) -> Result<(OwnedHandle, ByHandleFileInformation), String> {
        let wide = to_wide_nul(path);
        // SAFETY: opening with `FILE_FLAG_OPEN_REPARSE_POINT` prevents following junctions or symlinks.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_ALL,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || (handle as isize) == INVALID_HANDLE_VALUE {
            return Err(format!(
                "failed to open `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let guard = OwnedHandle(handle);
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `guard.0` is a valid file/directory handle.
        let ok = unsafe { GetFileInformationByHandle(guard.0, &mut info) };
        if ok == 0 {
            return Err(format!(
                "failed to query handle attributes for `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "refusing reparse point (junction/symlink) at `{}`",
                path.display()
            ));
        }
        Ok((guard, info))
    }

    fn query_handle_owner_and_dacl_sddl(handle: *mut c_void, path: &Path) -> Result<(String, String), String> {
        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut dacl_ptr: *mut c_void = std::ptr::null_mut();
        let mut sd_ptr: *mut c_void = std::ptr::null_mut();

        // SAFETY: querying owner + DACL security descriptor on open handle.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                &mut dacl_ptr,
                std::ptr::null_mut(),
                &mut sd_ptr,
            )
        };
        if status != 0 || sd_ptr.is_null() || owner_sid.is_null() {
            return Err(format!(
                "GetSecurityInfo failed on `{}` with Win32 error {status}",
                path.display()
            ));
        }
        let _sd_guard = LocalAllocGuard(sd_ptr);
        if dacl_ptr.is_null() {
            return Err(format!("refusing null DACL on `{}`", path.display()));
        }

        let mut owner_str_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `owner_sid` is valid within `sd_ptr`.
        let ok_owner = unsafe { ConvertSidToStringSidW(owner_sid, &mut owner_str_ptr) };
        if ok_owner == 0 || owner_str_ptr.is_null() {
            return Err(format!(
                "ConvertSidToStringSidW failed on `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let _owner_guard = LocalAllocGuard(owner_str_ptr.cast());
        // SAFETY: NUL-terminated UTF-16 from `ConvertSidToStringSidW`.
        let owner_str = unsafe { wide_ptr_to_string(owner_str_ptr) };

        let mut sddl_str_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sd_ptr` is a valid security descriptor containing DACL info.
        let ok_sddl = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_str_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok_sddl == 0 || sddl_str_ptr.is_null() {
            return Err(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed on `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let _sddl_guard = LocalAllocGuard(sddl_str_ptr.cast());
        // SAFETY: NUL-terminated UTF-16 from `ConvertSecurityDescriptorToStringSecurityDescriptorW`.
        let dacl_sddl = unsafe { wide_ptr_to_string(sddl_str_ptr) };

        Ok((owner_str, dacl_sddl))
    }

    fn apply_protected_sddl_to_handle(handle: *mut c_void, sddl: &str, path: &Path) -> Result<(), String> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: `wide_sddl` is NUL-terminated UTF-16.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            return Err(format!(
                "failed to parse SDDL `{sddl}` for `{}`: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let _sd_guard = LocalAllocGuard(sd_ptr);

        let mut dacl_present: i32 = 0;
        let mut dacl_ptr: *mut c_void = std::ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;
        // SAFETY: extracting DACL pointer from `sd_ptr`.
        let ok_dacl = unsafe {
            GetSecurityDescriptorDacl(
                sd_ptr,
                &mut dacl_present,
                &mut dacl_ptr,
                &mut dacl_defaulted,
            )
        };
        if ok_dacl == 0 || dacl_present == 0 || dacl_ptr.is_null() {
            return Err(format!(
                "failed to extract DACL from SDDL `{sddl}` for `{}`",
                path.display()
            ));
        }

        // SAFETY: applying protected DACL directly on verified non-reparse `handle`.
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl_ptr,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(format!(
                "SetSecurityInfo failed on `{}` with Win32 error {status}",
                path.display()
            ));
        }
        Ok(())
    }

    pub fn reject_reparse_points_along_path(path: &Path) -> Result<(), String> {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("failed to resolve current_dir: {e}"))?
                .join(path)
        };

        let mut prefix = PathBuf::new();
        for comp in abs.components() {
            prefix.push(comp);
            if let Ok(meta) = std::fs::symlink_metadata(&prefix) {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(format!(
                        "refusing reparse point (junction/symlink) in path `{}`",
                        prefix.display()
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn ensure_privileged_dir(dir: &Path) -> Result<(), String> {
        reject_reparse_points_along_path(dir)?;

        // Verify nearest existing ancestor before creating any missing subdirectories.
        let abs = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("failed to resolve current_dir: {e}"))?
                .join(dir)
        };
        let mut probe = abs.as_path();
        while !probe.exists() {
            let Some(parent) = probe.parent() else {
                break;
            };
            probe = parent;
        }
        if probe.exists() {
            let (anc_handle, _) = open_no_reparse(probe, READ_CONTROL)?;
            let (anc_owner, _) = query_handle_owner_and_dacl_sddl(anc_handle.0, probe)?;
            if !is_trusted_windows_owner_sid(&anc_owner) {
                return Err(format!(
                    "refusing privileged directory `{}`: ancestor `{}` is owned by untrusted SID `{anc_owner}`",
                    dir.display(),
                    probe.display()
                ));
            }
        }

        std::fs::create_dir_all(&abs)
            .map_err(|e| format!("failed to create privileged dir `{}`: {e}", abs.display()))?;
        reject_reparse_points_along_path(&abs)?;

        let (handle, info) = open_no_reparse(&abs, READ_CONTROL | WRITE_DAC)?;
        if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(format!(
                "refusing privileged dir `{}`: not a directory",
                abs.display()
            ));
        }

        let (owner_sid, _) = query_handle_owner_and_dacl_sddl(handle.0, &abs)?;
        if !is_strict_admin_system_sid(&owner_sid) {
            return Err(format!(
                "refusing privileged dir `{}`: owned by `{owner_sid}` (must be SYSTEM or Administrators)",
                abs.display()
            ));
        }

        apply_protected_sddl_to_handle(handle.0, PRIVILEGED_DIR_SDDL, &abs)?;

        let (recheck_owner, recheck_dacl) = query_handle_owner_and_dacl_sddl(handle.0, &abs)?;
        if !is_strict_admin_system_sid(&recheck_owner)
            || !is_windows_dacl_sddl_safe(&recheck_dacl, true, true)
        {
            return Err(format!(
                "privileged dir `{}` failed post-hardening DACL verification (`{recheck_dacl}`)",
                abs.display()
            ));
        }
        Ok(())
    }

    pub fn ensure_privileged_file(file: &Path) -> Result<(), String> {
        reject_reparse_points_along_path(file)?;
        let (handle, info) = open_no_reparse(file, READ_CONTROL | WRITE_DAC)?;
        if (info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(format!(
                "refusing privileged file `{}`: path is a directory",
                file.display()
            ));
        }
        let (owner_sid, _) = query_handle_owner_and_dacl_sddl(handle.0, file)?;
        if !is_strict_admin_system_sid(&owner_sid) {
            return Err(format!(
                "refusing privileged file `{}`: owned by `{owner_sid}` (must be SYSTEM or Administrators)",
                file.display()
            ));
        }
        apply_protected_sddl_to_handle(handle.0, PRIVILEGED_FILE_SDDL, file)?;
        let (recheck_owner, recheck_dacl) = query_handle_owner_and_dacl_sddl(handle.0, file)?;
        if !is_strict_admin_system_sid(&recheck_owner)
            || !is_windows_dacl_sddl_safe(&recheck_dacl, true, true)
        {
            return Err(format!(
                "privileged file `{}` failed post-hardening DACL verification (`{recheck_dacl}`)",
                file.display()
            ));
        }
        Ok(())
    }

    pub fn windows_is_admin_owned_and_safe(raw_path: &Path, canonical: &Path) -> bool {
        if !canonical.is_absolute() {
            return false;
        }
        if reject_reparse_points_along_path(raw_path).is_err()
            || reject_reparse_points_along_path(canonical).is_err()
        {
            return false;
        }

        let program_data_canon = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .canonicalize()
            .ok();

        let mut cur: Option<&Path> = Some(canonical);
        while let Some(p) = cur {
            let Ok((handle, _)) = open_no_reparse(p, READ_CONTROL) else {
                return false;
            };
            let Ok((owner_sid, dacl_sddl)) = query_handle_owner_and_dacl_sddl(handle.0, p) else {
                return false;
            };
            if !is_trusted_windows_owner_sid(&owner_sid) {
                return false;
            }
            let is_drive_root = p.parent().is_none();
            let is_program_data_root = program_data_canon
                .as_deref()
                .is_some_and(|pd| pd == p);
            let forbid_add_child = !is_drive_root && !is_program_data_root;
            if !is_windows_dacl_sddl_safe(&dacl_sddl, false, forbid_add_child) {
                return false;
            }
            cur = p.parent();
        }
        true
    }

    pub struct WindowsJobObject(*mut c_void);

    // SAFETY: Win32 Job Object HANDLE is thread-safe across threads.
    unsafe impl Send for WindowsJobObject {}
    // SAFETY: Win32 Job Object HANDLE is only closed on `Drop`.
    unsafe impl Sync for WindowsJobObject {}

    impl Drop for WindowsJobObject {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CreateJobObjectW`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    impl WindowsJobObject {
        pub fn create_kill_on_close_and_assign(process_handle: *mut c_void) -> Result<Self, String> {
            if process_handle.is_null() || (process_handle as isize) == INVALID_HANDLE_VALUE {
                return Err("invalid child process handle for Windows Job Object".to_owned());
            }
            // SAFETY: creating anonymous Job Object.
            let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if job.is_null() {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let guard = Self(job);
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `info` matches `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` layout and size.
            let set_ok = unsafe {
                SetInformationJobObject(
                    guard.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if set_ok == 0 {
                return Err(format!(
                    "SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) failed: {}",
                    io::Error::last_os_error()
                ));
            }

            // SAFETY: assigning child process handle to Job Object.
            let assign_ok = unsafe { AssignProcessToJobObject(guard.0, process_handle) };
            if assign_ok == 0 {
                return Err(format!(
                    "AssignProcessToJobObject failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(guard)
        }
    }

    pub fn send_ctrl_break(process_group_id: u32) {
        if process_group_id > 0 {
            // SAFETY: targeting isolated child process group (`CREATE_NEW_PROCESS_GROUP`).
            unsafe {
                let _ = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, process_group_id);
            }
        }
    }

    fn filetime_to_u64(ft: FileTime) -> u64 {
        ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64)
    }

    fn query_handle_creation_and_image(proc_handle: *mut c_void) -> Option<(u64, String)> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: querying process timestamps on valid handle.
        if unsafe {
            GetProcessTimes(
                proc_handle,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` is a writable UTF-16 buffer of `len` code units.
        if unsafe { QueryFullProcessImageNameW(proc_handle, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            return None;
        }
        let image = std::ffi::OsString::from_wide(&buf[..len as usize])
            .to_string_lossy()
            .into_owned();
        Some((filetime_to_u64(creation), image))
    }

    pub fn query_process_creation_and_image(pid: u32) -> Option<(u64, String)> {
        if pid <= 4 || pid == std::process::id() {
            return None;
        }
        // SAFETY: opening process with limited query rights.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let guard = OwnedHandle(handle);
        query_handle_creation_and_image(guard.0)
    }

    pub fn terminate_verified_orphan_process(
        pid: u32,
        expected_creation_filetime: Option<u64>,
        expected_binary_path: &str,
        graceful_timeout_ms: u32,
    ) {
        if pid <= 4 || pid == std::process::id() {
            return;
        }
        // SAFETY: opening candidate orphan process to verify identity before termination.
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | 0x0010_0000, // SYNCHRONIZE
                0,
                pid,
            )
        };
        if handle.is_null() {
            return;
        }
        let guard = OwnedHandle(handle);
        let Some((actual_creation, actual_image)) = query_handle_creation_and_image(guard.0) else {
            return;
        };

        if let Some(expected_ct) = expected_creation_filetime
            && expected_ct != actual_creation
        {
            return;
        }
        let image_lower = actual_image.to_ascii_lowercase();
        let expected_lower = expected_binary_path.to_ascii_lowercase();
        if !image_lower.ends_with("sing-box.exe")
            && (expected_lower.is_empty() || image_lower != expected_lower)
        {
            return;
        }

        send_ctrl_break(pid);
        // SAFETY: waiting on verified orphan process handle.
        let waited = unsafe { WaitForSingleObject(guard.0, graceful_timeout_ms) };
        if waited != WAIT_OBJECT_0 {
            // SAFETY: fallback termination of verified orphan `sing-box.exe`.
            unsafe {
                let _ = TerminateProcess(guard.0, 1);
                let _ = WaitForSingleObject(guard.0, 1000);
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) use win32_ffi::{
    WindowsJobObject, ensure_privileged_dir, ensure_privileged_file,
    query_named_pipe_client_sid, query_process_creation_and_image,
    reject_reparse_points_along_path, send_ctrl_break, terminate_verified_orphan_process,
    windows_is_admin_owned_and_safe,
};

#[cfg(target_os = "windows")]
fn find_loaded_hku_user_sid() -> Option<String> {
    let out = Command::new(reg_bin())
        .args(["query", "HKEY_USERS"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(sid) = trimmed
            .strip_prefix(r"HKEY_USERS\")
            .or_else(|| trimmed.strip_prefix(r"HKU\"))
        else {
            continue;
        };
        if sid.contains('\\') || sid.ends_with("_Classes") {
            continue;
        }
        if is_interactive_user_sid(sid) {
            return Some(sid.to_owned());
        }
    }
    None
}

#[cfg(target_os = "windows")]
impl WindowsPlatformOps {
    fn resolve_internet_settings_key(&self) -> Result<String, String> {
        let current_sid = win32_ffi::current_process_sid();
        let running_as_system = current_sid.as_deref() == Some("S-1-5-18");
        if !self.privileged && !running_as_system {
            return internet_settings_key_for_target(false, None);
        }

        let target_sid = self
            .recorded_peer_sid()
            .filter(|s| is_interactive_user_sid(s))
            .or_else(win32_ffi::query_active_console_user_sid)
            .or_else(find_loaded_hku_user_sid)
            .or_else(|| current_sid.filter(|s| is_interactive_user_sid(s)));

        internet_settings_key_for_target(true, target_sid.as_deref())
    }
}

#[cfg(target_os = "windows")]
fn reg_query_value(reg_key: &str, name: &str) -> Option<String> {
    let out = Command::new(reg_bin())
        .args(["query", reg_key, "/v", name])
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

/// Builds a validated Windows SCM `binPath=` string for running `sbxd` as a privileged service.
pub fn windows_service_binpath(
    sbxd_path: &str,
    state_dir: &str,
    socket_path: &str,
) -> Result<String, super::PlatformError> {
    super::validate_template_path("sbxd_path", sbxd_path)?;
    super::validate_template_path("state_dir", state_dir)?;
    super::validate_template_path("socket_path", socket_path)?;
    if sbxd_path.contains('"') || state_dir.contains('"') || socket_path.contains('"') {
        return Err(super::PlatformError::InvalidTemplatePath {
            field: "service_path",
            reason: "must not contain double quotes",
        });
    }
    Ok(format!(
        "\"{sbxd_path}\" run --privileged --state-dir \"{state_dir}\" --socket \"{socket_path}\""
    ))
}

#[cfg(target_os = "windows")]
pub(crate) fn install_service_direct(
    sbxd_bin: &Path,
    socket_path: &Path,
) -> Result<ServiceInstallStatus, String> {
    let bin_str = sbxd_bin
        .to_str()
        .ok_or_else(|| "sbxd binary path is not valid UTF-8".to_owned())?;
    let sock_str = socket_path
        .to_str()
        .ok_or_else(|| "socket path is not valid UTF-8".to_owned())?;
    let state_dir = crate::default_privileged_state_dir();
    let state_str = state_dir
        .to_str()
        .ok_or_else(|| "privileged state dir is not valid UTF-8".to_owned())?;
    let binpath = windows_service_binpath(bin_str, state_str, sock_str).map_err(String::from)?;

    let sc = sc_bin();
    let _ = Command::new(&sc).args(["stop", "sbxd"]).output();
    let _ = Command::new(&sc).args(["delete", "sbxd"]).output();

    let create = Command::new(&sc)
        .args([
            "create",
            "sbxd",
            &format!("binPath= {binpath}"),
            "start= auto",
            "DisplayName= sbx sing-box local daemon",
        ])
        .output()
        .map_err(|e| format!("failed to run sc create: {e}"))?;
    if !create.status.success() {
        return Err(format!(
            "sc create sbxd failed: {}",
            String::from_utf8_lossy(&create.stdout).trim()
        ));
    }
    let start = Command::new(&sc)
        .args(["start", "sbxd"])
        .output()
        .map_err(|e| format!("failed to run sc start: {e}"))?;
    if !start.status.success() {
        return Err(format!(
            "sc start sbxd failed: {}",
            String::from_utf8_lossy(&start.stdout).trim()
        ));
    }
    Ok(WindowsPlatformOps::new(false).get_service_install_status())
}

#[cfg(target_os = "windows")]
pub(crate) fn uninstall_service_direct() -> Result<ServiceInstallStatus, String> {
    let sc = sc_bin();
    let _ = Command::new(&sc).args(["stop", "sbxd"]).output();
    let del = Command::new(&sc)
        .args(["delete", "sbxd"])
        .output()
        .map_err(|e| format!("failed to run sc delete: {e}"))?;
    if !del.status.success() {
        let out = String::from_utf8_lossy(&del.stdout).trim().to_owned();
        if !out.contains("1060") {
            return Err(format!("sc delete sbxd failed: {out}"));
        }
    }
    Ok(WindowsPlatformOps::new(false).get_service_install_status())
}

#[cfg(target_os = "windows")]
fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[cfg(target_os = "windows")]
pub(crate) fn install_service_with_elevation(
    sbxd_bin: &Path,
    socket_path: &Path,
) -> Result<ServiceInstallStatus, String> {
    let bin_str = sbxd_bin
        .to_str()
        .ok_or_else(|| "sbxd binary path is not valid UTF-8".to_owned())?;
    let sock_str = socket_path
        .to_str()
        .ok_or_else(|| "socket path is not valid UTF-8".to_owned())?;
    super::validate_template_path("sbxd_path", bin_str).map_err(String::from)?;
    super::validate_template_path("socket_path", sock_str).map_err(String::from)?;

    let ps = super::resolve_system_bin(
        &[r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"],
        "powershell.exe",
    );
    let script = format!(
        "$p = Start-Process -FilePath {} -ArgumentList @('service','install','--sbxd-bin',{},'--socket',{}) -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
        ps_single_quote(bin_str),
        ps_single_quote(bin_str),
        ps_single_quote(sock_str),
    );
    let out = Command::new(&ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("failed to invoke PowerShell UAC elevation: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "elevated service install failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(WindowsPlatformOps::new(false).get_service_install_status())
}

#[cfg(target_os = "windows")]
pub(crate) fn uninstall_service_with_elevation(
    sbxd_bin: &Path,
) -> Result<ServiceInstallStatus, String> {
    let bin_str = sbxd_bin
        .to_str()
        .ok_or_else(|| "sbxd binary path is not valid UTF-8".to_owned())?;
    super::validate_template_path("sbxd_path", bin_str).map_err(String::from)?;

    let ps = super::resolve_system_bin(
        &[r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"],
        "powershell.exe",
    );
    let script = format!(
        "$p = Start-Process -FilePath {} -ArgumentList @('service','uninstall') -Verb RunAs -Wait -PassThru; exit $p.ExitCode",
        ps_single_quote(bin_str),
    );
    let out = Command::new(&ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("failed to invoke PowerShell UAC elevation: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "elevated service uninstall failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(WindowsPlatformOps::new(false).get_service_install_status())
}

impl PlatformOps for WindowsPlatformOps {
    fn record_peer_sid(&self, sid: &str) {
        #[cfg(any(target_os = "windows", test))]
        if is_interactive_user_sid(sid)
            && let Ok(mut guard) = self.last_peer_sid.lock()
        {
            *guard = Some(sid.to_owned());
        }
        #[cfg(not(any(target_os = "windows", test)))]
        {
            let _ = (self.privileged, &self.last_peer_sid, sid);
        }
    }

    fn get_system_proxy(&self) -> SystemProxyState {
        #[cfg(target_os = "windows")]
        {
            let Ok(reg_key) = self.resolve_internet_settings_key() else {
                return SystemProxyState {
                    supported: false,
                    enabled: false,
                    host: String::new(),
                    port: 0,
                    bypass_domains: Vec::new(),
                    backend: "windows-privileged-no-target-user".to_owned(),
                };
            };
            let enabled = reg_query_value(&reg_key, "ProxyEnable")
                .map(|v| v == "0x1" || v == "1")
                .unwrap_or(false);
            let server = reg_query_value(&reg_key, "ProxyServer").unwrap_or_default();
            let (host, port) = server
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u32>().ok().map(|port| (h.to_owned(), port)))
                .unwrap_or_default();
            let bypass_domains = reg_query_value(&reg_key, "ProxyOverride")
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
            let _ = (self.privileged, &self.last_peer_sid);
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
            let reg_key = self.resolve_internet_settings_key()?;
            let reg = reg_bin();
            if req.enabled {
                let host = if req.host.is_empty() {
                    "127.0.0.1"
                } else {
                    req.host.as_str()
                };
                let port = super::validate_proxy_params(host, req.port, &req.bypass_domains)?;
                for args in
                    build_windows_reg_enable_commands(&reg_key, host, port, &req.bypass_domains)
                {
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
                        &reg_key,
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
            win32_ffi::notify_proxy_changed();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_privileged_proxy_targets_hku_user_sid_and_writes_proxy_enable_last() {
        let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let ops = WindowsPlatformOps::new(true);
        ops.record_peer_sid("S-1-5-18"); // SYSTEM must be ignored
        assert_eq!(ops.recorded_peer_sid(), None);
        ops.record_peer_sid(user_sid);
        assert_eq!(ops.recorded_peer_sid().as_deref(), Some(user_sid));

        let key = internet_settings_key_for_target(true, ops.recorded_peer_sid().as_deref())
            .expect("hku key");
        assert_eq!(
            key,
            r"HKEY_USERS\S-1-5-21-3623811015-3361044348-30300820-1013\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        );
        assert!(
            internet_settings_key_for_target(true, None).is_err(),
            "Session 0 privileged mode without target SID must never fall back to HKCU/.DEFAULT"
        );
        assert!(internet_settings_key_for_target(true, Some("S-1-5-18")).is_err());
        assert_eq!(
            internet_settings_key_for_target(false, None).unwrap(),
            HKCU_INTERNET_SETTINGS_KEY
        );

        let cmds = build_windows_reg_enable_commands(&key, "127.0.0.1", 7890, &[]);
        assert_eq!(cmds.len(), 3);
        assert!(cmds[0].contains(&"ProxyServer".to_owned()));
        assert!(cmds[1].contains(&"ProxyOverride".to_owned()));
        assert!(
            cmds[2].contains(&"ProxyEnable".to_owned()) && cmds[2].contains(&"1".to_owned()),
            "ProxyEnable=1 MUST be written last"
        );
    }

    #[test]
    fn windows_dacl_sddl_verifier_enforces_protected_admin_dacl_and_ancestor_safety() {
        // Hardened sbxd directory/file SDDLs pass strict protected admin-only check.
        assert!(is_windows_dacl_sddl_safe(PRIVILEGED_DIR_SDDL, true, true));
        assert!(is_windows_dacl_sddl_safe(PRIVILEGED_FILE_SDDL, true, true));
        assert!(is_trusted_windows_owner_sid("S-1-5-18"));
        assert!(is_trusted_windows_owner_sid("S-1-5-32-544"));
        assert!(!is_trusted_windows_owner_sid(
            "S-1-5-21-3623811015-3361044348-30300820-1013"
        ));

        // Unprotected DACL (missing `P`) fails `require_protected_admin_only`.
        assert!(!is_windows_dacl_sddl_safe(
            "D:(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
            true,
            true
        ));

        // Inherited ProgramData ACL on unhardened `C:\ProgramData\sbxd` (granting Users 0x1200af / LCWD)
        // MUST be rejected on non-root directory (`forbid_add_child = true`)!
        let unhardened_programdata_child =
            "D:AI(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200af;;;BU)";
        assert!(!is_windows_dacl_sddl_safe(
            unhardened_programdata_child,
            false,
            true
        ));

        // The OS `%ProgramData%` container itself (where `BU` has create-child 0x0006 without FILE_DELETE_CHILD 0x40,
        // and `CO` is inherit-only `IO`) is permitted as an outer OS container (`forbid_add_child = false`).
        assert!(is_windows_dacl_sddl_safe(
            unhardened_programdata_child,
            false,
            false
        ));

        // Standard `C:\Program Files` ACL (TrustedInstaller + SY + BA full, BU read+execute 0x1200a9 only) passes!
        let program_files_sddl = format!(
            "D:PAI(A;;FA;;;{TRUSTED_INSTALLER_SID})(A;OICIIO;GA;;;{TRUSTED_INSTALLER_SID})(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)"
        );
        assert!(is_windows_dacl_sddl_safe(&program_files_sddl, false, true));

        // Any directory granting `BUILTIN\Users` (`BU`) or `Everyone` (`WD`) modify/write/delete_child is rejected everywhere!
        for dangerous in [
            "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;WD)",
            "D:P(A;OICI;GA;;;SY)(A;OICI;0x1301bf;;;BU)",
            "D:P(A;OICI;GA;;;SY)(A;OICI;DC;;;BU)",
            "D:NO_ACCESS_CONTROL",
        ] {
            assert!(
                !is_windows_dacl_sddl_safe(dangerous, false, false),
                "dangerous SDDL `{dangerous}` must be rejected"
            );
        }
    }
}
