//! Allowlisted `sing-box` binary discovery, privilege-boundary verification (ADR-0002),
//! and verified GitHub Release installation.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use futures_util::StreamExt;
use sbx_proto::sbxd::{BinaryInfo, BinaryInstallProgress};
use sbx_schema::{ParsedSingBoxVersion, probe_sing_box_binary};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};

const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(unix)]
const SING_BOX_EXE_NAME: &str = "sing-box";
#[cfg(windows)]
const SING_BOX_EXE_NAME: &str = "sing-box.exe";

#[cfg(unix)]
const SYSTEM_BIN_DIRS: &[&str] = &[
    "/usr/bin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/sbin",
    "/usr/sbin",
];

#[derive(Debug, Error)]
pub enum BinaryError {
    #[error("binary `{}` is not allowlisted under current privilege mode", .0.display())]
    NotAllowlisted(PathBuf),
    #[error("binary `{}` has unsupported sing-box version `{version}` (requires >= 1.14.0)", .path.display())]
    UnsupportedVersion { path: PathBuf, version: String },
    #[error("invalid sing-box binary `{}`: {reason}", .path.display())]
    InvalidBinary { path: PathBuf, reason: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<BinaryError> for tonic::Status {
    fn from(err: BinaryError) -> Self {
        match err {
            BinaryError::NotAllowlisted(_) => tonic::Status::permission_denied(err.to_string()),
            BinaryError::UnsupportedVersion { .. } | BinaryError::InvalidBinary { .. } => {
                tonic::Status::invalid_argument(err.to_string())
            }
            BinaryError::Io(_) => tonic::Status::internal(err.to_string()),
        }
    }
}

fn probe_sing_box_binary_retry(
    path: &Path,
) -> Result<ParsedSingBoxVersion, sbx_schema::SchemaError> {
    let mut attempts = 0u32;
    loop {
        match probe_sing_box_binary(path) {
            Ok(parsed) => return Ok(parsed),
            Err(err) => {
                let msg = err.to_string();
                if attempts < 30
                    && (msg.contains("Text file busy") || msg.contains("os error 26"))
                {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                return Err(err);
            }
        }
    }
}

#[derive(Debug)]
pub struct BinaryManager {
    state_dir: PathBuf,
    managed_bins_dir: PathBuf,
    privileged: bool,
    extra_allowlisted_bins: Vec<PathBuf>,
    active: RwLock<Option<BinaryInfo>>,
    install_lock: Arc<AsyncMutex<()>>,
}

impl BinaryManager {
    pub fn new(
        state_dir: PathBuf,
        managed_bins_dir: PathBuf,
        privileged: bool,
        extra_allowlisted_bins: Vec<PathBuf>,
        initial_binary: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        #[cfg(target_os = "windows")]
        if privileged {
            crate::platform::windows::ensure_privileged_dir(&state_dir)
                .map_err(anyhow::Error::msg)?;
            crate::platform::windows::ensure_privileged_dir(&managed_bins_dir)
                .map_err(anyhow::Error::msg)?;
        } else {
            std::fs::create_dir_all(&state_dir)?;
            std::fs::create_dir_all(&managed_bins_dir)?;
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::fs::create_dir_all(&state_dir)?;
            std::fs::create_dir_all(&managed_bins_dir)?;
        }

        let manager = Self {
            state_dir,
            managed_bins_dir,
            privileged,
            extra_allowlisted_bins,
            active: RwLock::new(None),
            install_lock: Arc::new(AsyncMutex::new(())),
        };

        if let Some(explicit) = initial_binary {
            if let Err(err) = manager.select_binary(&explicit) {
                tracing::warn!(
                    path = %explicit.display(),
                    error = %err,
                    "initial sing-box binary could not be selected; falling back to default binary discovery"
                );
                manager.initialize_default_active();
            }
        } else {
            manager.initialize_default_active();
        }

        Ok(manager)
    }

    fn selected_binary_state_path(&self) -> PathBuf {
        self.state_dir.join("selected_binary.txt")
    }

    fn initialize_default_active(&self) {
        if let Ok(saved) = std::fs::read_to_string(self.selected_binary_state_path()) {
            let trimmed = saved.trim();
            if !trimmed.is_empty() && self.select_binary(Path::new(trimmed)).is_ok() {
                return;
            }
        }

        let discovered = self.list_binaries();
        // Prefer an allowlisted, supported binary (prefer managed or highest semver).
        let best = discovered
            .into_iter()
            .filter(|b| b.allowlisted && b.version_supported)
            .max_by(|a, b| {
                let va = semver::Version::parse(&a.version).ok();
                let vb = semver::Version::parse(&b.version).ok();
                a.managed.cmp(&b.managed).then_with(|| va.cmp(&vb))
            });

        if let Some(mut info) = best {
            info.active = true;
            if let Ok(mut guard) = self.active.write() {
                *guard = Some(info);
            }
        }
    }

    pub fn privileged(&self) -> bool {
        self.privileged
    }

    pub fn managed_bins_dir(&self) -> &Path {
        &self.managed_bins_dir
    }

    pub fn active_binary(&self) -> Option<BinaryInfo> {
        self.active.read().ok().and_then(|g| g.clone())
    }

    pub fn active_binary_path(&self) -> Option<PathBuf> {
        self.active_binary().map(|b| PathBuf::from(b.path))
    }

    /// Checks whether `path` is permitted to be executed under the current privilege policy (ADR-0002).
    pub fn is_allowlisted(&self, path: &Path) -> bool {
        let Ok(canonical) = std::fs::canonicalize(path) else {
            return false;
        };
        if !is_regular_executable(&canonical) {
            return false;
        }
        if !self.privileged {
            return true;
        }

        #[cfg(unix)]
        {
            // Enforce root ownership and non-group/world-writable permissions on `canonical`
            // and EVERY ancestor directory up to `/` for ALL paths in privileged mode.
            if !unix_is_root_owned_and_safe(&canonical) {
                return false;
            }

            // 1. Standard root-owned system directories.
            for sys_dir in SYSTEM_BIN_DIRS {
                if let Ok(canon_dir) = std::fs::canonicalize(sys_dir)
                    && canonical.starts_with(&canon_dir)
                {
                    return true;
                }
            }

            // 2. Root-owned managed binaries directory.
            if let Ok(canon_managed) = std::fs::canonicalize(&self.managed_bins_dir)
                && canonical.starts_with(&canon_managed)
            {
                return true;
            }

            // 3. Explicit admin-configured allowlisted paths (already verified root-owned & non-writable up to /).
            for extra in &self.extra_allowlisted_bins {
                if let Ok(canon_extra) = std::fs::canonicalize(extra)
                    && canon_extra == canonical
                {
                    return true;
                }
            }

            false
        }

        #[cfg(windows)]
        {
            if !crate::platform::windows::windows_is_admin_owned_and_safe(path, &canonical) {
                return false;
            }
            if let Ok(canon_managed) = std::fs::canonicalize(&self.managed_bins_dir)
                && canonical.starts_with(&canon_managed)
            {
                return true;
            }
            for env_var in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Ok(dir) = std::env::var(env_var)
                    && let Ok(canon_dir) = std::fs::canonicalize(dir)
                    && canonical.starts_with(&canon_dir)
                {
                    return true;
                }
            }
            for extra in &self.extra_allowlisted_bins {
                if let Ok(canon_extra) = std::fs::canonicalize(extra)
                    && canon_extra == canonical
                {
                    return true;
                }
            }
            false
        }
    }

    fn is_managed_path(&self, canonical: &Path) -> bool {
        std::fs::canonicalize(&self.managed_bins_dir)
            .map(|dir| canonical.starts_with(dir))
            .unwrap_or(false)
    }

    fn build_binary_info(&self, canonical: &Path, parsed: ParsedSingBoxVersion) -> BinaryInfo {
        let active_path = self.active_binary_path();
        let active = active_path.as_deref() == Some(canonical);
        BinaryInfo {
            path: canonical.to_string_lossy().into_owned(),
            version: parsed.semver,
            tags: parsed.tags,
            allowlisted: self.is_allowlisted(canonical),
            managed: self.is_managed_path(canonical),
            active,
            version_supported: parsed.supported,
        }
    }

    /// Discovers candidate `sing-box` binaries.
    ///
    /// In privileged mode, `PATH` is NEVER scanned; only system binary directories,
    /// `managed_bins_dir`, and `extra_allowlisted_bins` are inspected. Every candidate MUST pass
    /// `is_allowlisted` before `probe_sing_box_binary` executes it.
    pub fn list_binaries(&self) -> Vec<BinaryInfo> {
        let path_var = std::env::var_os("PATH");
        self.list_binaries_with_path(path_var.as_deref())
    }

    fn list_binaries_with_path(&self, path_var: Option<&std::ffi::OsStr>) -> Vec<BinaryInfo> {
        let mut candidates = BTreeSet::new();

        // 1. System dirs (privileged mode) or PATH entries (user mode)
        if self.privileged {
            #[cfg(unix)]
            for sys_dir in SYSTEM_BIN_DIRS {
                let candidate = Path::new(sys_dir).join(SING_BOX_EXE_NAME);
                if let Ok(canon) = std::fs::canonicalize(&candidate)
                    && is_regular_executable(&canon)
                {
                    candidates.insert(canon);
                }
            }
            #[cfg(windows)]
            for env_var in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Ok(dir) = std::env::var(env_var) {
                    let candidate = PathBuf::from(dir).join("sing-box").join(SING_BOX_EXE_NAME);
                    if let Ok(canon) = std::fs::canonicalize(&candidate)
                        && is_regular_executable(&canon)
                    {
                        candidates.insert(canon);
                    }
                }
            }
        } else if let Some(path_var) = path_var {
            for dir in std::env::split_paths(path_var) {
                let candidate = dir.join(SING_BOX_EXE_NAME);
                if let Ok(canon) = std::fs::canonicalize(&candidate)
                    && is_regular_executable(&canon)
                {
                    candidates.insert(canon);
                }
            }
        }

        // 2. Managed binaries directory (`managed_bins_dir/sing-box` and `managed_bins_dir/<ver>/sing-box`)
        if let Ok(entries) = std::fs::read_dir(&self.managed_bins_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let nested = path.join(SING_BOX_EXE_NAME);
                    if let Ok(canon) = std::fs::canonicalize(&nested)
                        && is_regular_executable(&canon)
                    {
                        candidates.insert(canon);
                    }
                } else if path
                    .file_name()
                    .is_some_and(|n| n == SING_BOX_EXE_NAME)
                    && let Ok(canon) = std::fs::canonicalize(&path)
                    && is_regular_executable(&canon)
                {
                    candidates.insert(canon);
                }
            }
        }

        // 3. Extra allowlisted binaries
        for extra in &self.extra_allowlisted_bins {
            if let Ok(canon) = std::fs::canonicalize(extra)
                && is_regular_executable(&canon)
            {
                candidates.insert(canon);
            }
        }

        // 4. Current active binary (if set)
        if let Some(active) = self.active_binary_path()
            && let Ok(canon) = std::fs::canonicalize(&active)
            && is_regular_executable(&canon)
        {
            candidates.insert(canon);
        }

        let mut results = Vec::new();
        for canon in candidates {
            // ALWAYS enforce allowlist BEFORE executing any candidate binary.
            if !self.is_allowlisted(&canon) {
                tracing::debug!(path = %canon.display(), "skipping unallowlisted candidate binary without probing");
                continue;
            }
            match probe_sing_box_binary_retry(&canon) {
                Ok(parsed) => results.push(self.build_binary_info(&canon, parsed)),
                Err(err) => {
                    tracing::debug!(path = %canon.display(), error = %err, "skipping candidate binary that failed probe");
                }
            }
        }
        results
    }

    /// Validates, probes, and selects `path` as the active `sing-box` binary.
    pub fn select_binary(&self, path: &Path) -> Result<BinaryInfo, BinaryError> {
        let canonical = std::fs::canonicalize(path).map_err(|e| BinaryError::InvalidBinary {
            path: path.to_path_buf(),
            reason: format!("cannot resolve path: {e}"),
        })?;

        if !is_regular_executable(&canonical) {
            return Err(BinaryError::InvalidBinary {
                path: canonical,
                reason: "path is not a regular executable file".to_owned(),
            });
        }

        if !self.is_allowlisted(&canonical) {
            return Err(BinaryError::NotAllowlisted(canonical));
        }

        let parsed =
            probe_sing_box_binary_retry(&canonical).map_err(|e| BinaryError::InvalidBinary {
                path: canonical.clone(),
                reason: e.to_string(),
            })?;

        if !parsed.supported {
            return Err(BinaryError::UnsupportedVersion {
                path: canonical,
                version: parsed.semver,
            });
        }

        let mut info = self.build_binary_info(&canonical, parsed);
        info.active = true;

        if let Ok(mut guard) = self.active.write() {
            *guard = Some(info.clone());
        }
        let _ = std::fs::write(self.selected_binary_state_path(), &info.path);
        Ok(info)
    }

    /// Downloads, verifies, extracts, and probes a `SagerNet/sing-box` GitHub Release binary.
    pub async fn install_binary(
        &self,
        requested_version: String,
        tx: mpsc::Sender<Result<BinaryInstallProgress, tonic::Status>>,
    ) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        self.install_binary_with_shutdown(requested_version, tx, shutdown_rx)
            .await;
    }

    /// Serialized `install_binary` that aborts cleanly on client cancellation or daemon shutdown.
    pub async fn install_binary_with_shutdown(
        &self,
        requested_version: String,
        tx: mpsc::Sender<Result<BinaryInstallProgress, tonic::Status>>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if let Err(err) = self
            .install_binary_inner(&requested_version, &tx, &mut shutdown_rx)
            .await
        {
            if !tx.is_closed() {
                let _ = tx
                    .send(Ok(BinaryInstallProgress {
                        stage: "failed".to_owned(),
                        downloaded_bytes: 0,
                        total_bytes: 0,
                        done: true,
                        error: err,
                        installed: None,
                    }))
                    .await;
            }
        }
    }

    async fn install_binary_inner(
        &self,
        requested_version: &str,
        tx: &mpsc::Sender<Result<BinaryInstallProgress, tonic::Status>>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        // Validate version string eagerly BEFORE acquiring lock or touching the network.
        let validated_version = validate_requested_version(requested_version)?;
        check_install_cancelled(tx, shutdown_rx)?;

        // Serialize concurrent installations while respecting client disconnect / daemon shutdown.
        let _install_guard = tokio::select! {
            guard = self.install_lock.lock() => guard,
            _ = tx.closed() => return Err("install aborted: client disconnected".to_owned()),
            _ = wait_for_shutdown(shutdown_rx) => return Err("install aborted: daemon shutting down".to_owned()),
        };
        check_install_cancelled(tx, shutdown_rx)?;

        let send_progress = |stage: &str, downloaded: u64, total: u64| {
            let tx = tx.clone();
            let stage = stage.to_owned();
            async move {
                if tx.is_closed() {
                    return Err("install aborted: client disconnected".to_owned());
                }
                tx.send(Ok(BinaryInstallProgress {
                    stage,
                    downloaded_bytes: downloaded,
                    total_bytes: total,
                    done: false,
                    error: String::new(),
                    installed: None,
                }))
                .await
                .map_err(|_| "install aborted: client disconnected".to_owned())
            }
        };

        send_progress("fetching_release", 0, 0).await?;

        let api_url = match validated_version {
            None => "https://api.github.com/repos/SagerNet/sing-box/releases/latest".to_owned(),
            Some(ver) => {
                format!("https://api.github.com/repos/SagerNet/sing-box/releases/tags/v{ver}")
            }
        };

        let parsed_api_url = reqwest::Url::parse(&api_url)
            .map_err(|e| format!("invalid release API URL `{api_url}`: {e}"))?;
        validate_release_api_url(&parsed_api_url)?;

        let client = build_verified_http_client()?;

        let resp = tokio::select! {
            res = client
                .get(parsed_api_url)
                .header("Accept", "application/vnd.github+json")
                .send() => res.map_err(|e| format!("failed to fetch GitHub release metadata: {e}"))?,
            _ = tx.closed() => return Err("install aborted: client disconnected".to_owned()),
            _ = wait_for_shutdown(shutdown_rx) => return Err("install aborted: daemon shutting down".to_owned()),
        };

        if !resp.status().is_success() {
            return Err(format!(
                "GitHub API returned {} for `{api_url}`",
                resp.status()
            ));
        }

        let release: GitHubRelease = resp
            .json()
            .await
            .map_err(|e| format!("failed to parse GitHub release JSON: {e}"))?;

        let version_clean = validate_release_tag(&release.tag_name)?;
        let target_dir = resolve_validated_version_dir(&self.managed_bins_dir, &version_clean)?;

        let (target_os, target_arch, archive_ext) = current_release_target()?;
        let asset = select_release_asset(
            &release.assets,
            &version_clean,
            target_os,
            target_arch,
            archive_ext,
        )
        .ok_or_else(|| {
            format!(
                "no matching release asset found for {target_os}-{target_arch}{archive_ext} in {}",
                release.tag_name
            )
        })?;

        let checksum_asset = release
            .assets
            .iter()
            .find(|a| {
                let lower = a.name.to_ascii_lowercase();
                lower == format!("{}.sha256", asset.name.to_ascii_lowercase())
                    || lower == "checksums.txt"
                    || lower == "sha256sums"
                    || lower.ends_with("sha256sums.txt")
            })
            .ok_or_else(|| {
                format!(
                    "release `{}` does not provide a SHA-256 checksum asset; refusing unverified binary",
                    release.tag_name
                )
            })?;

        let asset_url = reqwest::Url::parse(&asset.browser_download_url)
            .map_err(|e| format!("invalid asset download URL: {e}"))?;
        validate_asset_download_url(&asset_url)?;

        let checksum_url = reqwest::Url::parse(&checksum_asset.browser_download_url)
            .map_err(|e| format!("invalid checksum download URL: {e}"))?;
        validate_asset_download_url(&checksum_url)?;

        if asset.size > MAX_ARCHIVE_BYTES {
            return Err(format!(
                "release asset `{}` size ({} bytes) exceeds maximum allowed {} bytes",
                asset.name, asset.size, MAX_ARCHIVE_BYTES
            ));
        }

        // Stream archive download into a private non-allowlisted staging temp dir (0o700).
        check_install_cancelled(tx, shutdown_rx)?;
        let download_resp = tokio::select! {
            res = client.get(asset_url).send() => {
                res.map_err(|e| format!("failed to download `{}`: {e}", asset.name))?
            }
            _ = tx.closed() => return Err("install aborted: client disconnected".to_owned()),
            _ = wait_for_shutdown(shutdown_rx) => return Err("install aborted: daemon shutting down".to_owned()),
        };

        if !download_resp.status().is_success() {
            return Err(format!(
                "download of `{}` failed with HTTP {}",
                asset.name,
                download_resp.status()
            ));
        }

        if let Some(len) = download_resp.content_length()
            && len > MAX_ARCHIVE_BYTES
        {
            return Err(format!(
                "download `{}` Content-Length ({len} bytes) exceeds maximum allowed {MAX_ARCHIVE_BYTES} bytes",
                asset.name
            ));
        }

        let total_bytes = download_resp.content_length().unwrap_or(asset.size);
        send_progress("downloading", 0, total_bytes).await?;

        #[cfg(target_os = "windows")]
        if self.privileged {
            crate::platform::windows::ensure_privileged_dir(&self.state_dir)?;
        } else {
            std::fs::create_dir_all(&self.state_dir)
                .map_err(|e| format!("failed to create state_dir: {e}"))?;
        }
        #[cfg(not(target_os = "windows"))]
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("failed to create state_dir: {e}"))?;

        let staging_dir = create_private_staging_dir(&self.state_dir, self.privileged)?;
        let archive_path = staging_dir.path().join("archive.tmp");
        let mut archive_file = std::fs::File::create(&archive_path)
            .map_err(|e| format!("failed to create temp archive file: {e}"))?;

        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_reported: u64 = 0;
        let mut stream = download_resp.bytes_stream();

        loop {
            let next_chunk = tokio::select! {
                item = stream.next() => item,
                _ = tx.closed() => return Err("install aborted: client disconnected".to_owned()),
                _ = wait_for_shutdown(shutdown_rx) => return Err("install aborted: daemon shutting down".to_owned()),
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(|e| format!("error reading download stream: {e}"))?;
            let next_downloaded = downloaded.saturating_add(chunk.len() as u64);
            if next_downloaded > MAX_ARCHIVE_BYTES {
                return Err(format!(
                    "download `{}` exceeded maximum allowed size ({MAX_ARCHIVE_BYTES} bytes)",
                    asset.name
                ));
            }
            archive_file
                .write_all(&chunk)
                .map_err(|e| format!("failed to write archive chunk: {e}"))?;
            hasher.update(&chunk);
            downloaded = next_downloaded;

            if downloaded.saturating_sub(last_reported) >= 256 * 1024 || downloaded == total_bytes {
                last_reported = downloaded;
                send_progress("downloading", downloaded, total_bytes).await?;
            }
        }
        archive_file
            .flush()
            .map_err(|e| format!("failed to flush archive file: {e}"))?;
        drop(archive_file);

        let actual_sha256 = hex::encode(hasher.finalize());

        // Fail-closed SHA-256 verification.
        check_install_cancelled(tx, shutdown_rx)?;
        send_progress("verifying", downloaded, total_bytes).await?;
        let chk_resp = tokio::select! {
            res = client.get(checksum_url).send() => {
                res.map_err(|e| format!("failed to download checksum file `{}`: {e}", checksum_asset.name))?
            }
            _ = tx.closed() => return Err("install aborted: client disconnected".to_owned()),
            _ = wait_for_shutdown(shutdown_rx) => return Err("install aborted: daemon shutting down".to_owned()),
        };
        if !chk_resp.status().is_success() {
            return Err(format!(
                "failed to fetch checksum file `{}`: HTTP {}",
                checksum_asset.name,
                chk_resp.status()
            ));
        }
        if let Some(len) = chk_resp.content_length()
            && len > MAX_CHECKSUM_BYTES as u64
        {
            return Err(format!(
                "checksum file `{}` exceeds maximum size ({MAX_CHECKSUM_BYTES} bytes)",
                checksum_asset.name
            ));
        }
        let chk_bytes = chk_resp
            .bytes()
            .await
            .map_err(|e| format!("failed to read checksum file: {e}"))?;
        if chk_bytes.len() > MAX_CHECKSUM_BYTES {
            return Err(format!(
                "checksum file `{}` exceeds maximum size ({MAX_CHECKSUM_BYTES} bytes)",
                checksum_asset.name
            ));
        }
        let chk_text = std::str::from_utf8(&chk_bytes)
            .map_err(|e| format!("checksum file `{}` is not valid UTF-8: {e}", checksum_asset.name))?;
        let expected = parse_sha256_for_asset(chk_text, &asset.name).ok_or_else(|| {
            format!(
                "checksum file `{}` does not contain an entry for `{}`",
                checksum_asset.name, asset.name
            )
        })?;
        if !expected.eq_ignore_ascii_case(&actual_sha256) {
            return Err(format!(
                "SHA-256 mismatch for `{}`: expected {expected}, got {actual_sha256}",
                asset.name
            ));
        }

        // Extract sing-box binary into the private staging dir (NOT allowlisted yet).
        check_install_cancelled(tx, shutdown_rx)?;
        send_progress("extracting", downloaded, total_bytes).await?;
        let staged_dir_path = staging_dir.path().to_path_buf();
        let is_zip = archive_ext == ".zip";

        let staged_binary = tokio::task::spawn_blocking(move || {
            extract_sing_box_to_staging(&archive_path, &staged_dir_path, is_zip)
        })
        .await
        .map_err(|e| format!("extraction task failed: {e}"))??;

        // Probe extracted binary inside private staging dir and enforce >= 1.14.0 BEFORE persisting.
        check_install_cancelled(tx, shutdown_rx)?;
        send_progress("probing", downloaded, total_bytes).await?;
        let probe_path = staged_binary.clone();
        let parsed = tokio::task::spawn_blocking(move || probe_sing_box_binary_retry(&probe_path))
            .await
            .map_err(|e| format!("probe task failed: {e}"))?
            .map_err(|e| format!("probing extracted binary failed: {e}"))?;

        if !parsed.supported {
            return Err(format!(
                "installed sing-box version `{}` is below minimum supported 1.14.0",
                parsed.semver
            ));
        }

        check_install_cancelled(tx, shutdown_rx)?;
        let privileged = self.privileged;
        let final_path = tokio::task::spawn_blocking(move || {
            persist_staged_binary_atomic(&staged_binary, &target_dir, privileged)
        })
        .await
        .map_err(|e| format!("persist task failed: {e}"))??;

        let canonical = std::fs::canonicalize(&final_path).unwrap_or(final_path);
        let info = self.build_binary_info(&canonical, parsed);

        let _ = tx
            .send(Ok(BinaryInstallProgress {
                stage: "done".to_owned(),
                downloaded_bytes: downloaded,
                total_bytes,
                done: true,
                error: String::new(),
                installed: Some(info),
            }))
            .await;

        Ok(())
    }
}

#[cfg(unix)]
fn unix_is_root_owned_and_safe(canonical: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !canonical.is_absolute() {
        return false;
    }
    let mut cur: Option<&Path> = Some(canonical);
    while let Some(p) = cur {
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        if meta.uid() != 0 {
            return false;
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return false;
        }
        cur = p.parent();
    }
    true
}

fn check_install_cancelled(
    tx: &mpsc::Sender<Result<BinaryInstallProgress, tonic::Status>>,
    shutdown_rx: &watch::Receiver<bool>,
) -> Result<(), String> {
    if *shutdown_rx.borrow() {
        return Err("install aborted: daemon shutting down".to_owned());
    }
    if tx.is_closed() {
        return Err("install aborted: client disconnected".to_owned());
    }
    Ok(())
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn is_strict_semver_str(ver: &str) -> bool {
    if ver.is_empty() || ver.len() > 64 || ver.contains("..") {
        return false;
    }
    let (core, pre) = match ver.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (ver, None),
    };
    let mut core_parts = core.split('.');
    let Some(major) = core_parts.next() else {
        return false;
    };
    let Some(minor) = core_parts.next() else {
        return false;
    };
    let Some(patch) = core_parts.next() else {
        return false;
    };
    if core_parts.next().is_some() {
        return false;
    }
    for part in [major, minor, patch] {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if let Some(pre) = pre {
        if pre.is_empty()
            || pre.starts_with('.')
            || pre.ends_with('.')
            || !pre.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            return false;
        }
    }
    semver::Version::parse(ver).is_ok()
}

/// Strictly validates a user-supplied `requested_version` for `InstallBinary`.
/// Returns `Ok(None)` for `""` or `"latest"`, `Ok(Some(clean_semver))` for valid semver.
pub(crate) fn validate_requested_version(requested: &str) -> Result<Option<String>, String> {
    let trimmed = requested.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("latest") {
        return Ok(None);
    }
    let ver = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if !is_strict_semver_str(ver) {
        return Err(format!(
            "invalid requested version `{requested}`: must be `latest` or strict semver (e.g. `1.14.0`)"
        ));
    }
    Ok(Some(ver.to_owned()))
}

/// Strictly validates a GitHub `release.tag_name` and ensures it is safe as a single directory component.
pub(crate) fn validate_release_tag(tag_name: &str) -> Result<String, String> {
    let trimmed = tag_name.trim();
    let ver = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if !is_strict_semver_str(ver) {
        return Err(format!(
            "invalid release tag_name `{tag_name}`: expected strict semver"
        ));
    }
    let mut comps = Path::new(ver).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(ver.to_owned()),
        _ => Err(format!(
            "invalid release tag_name `{tag_name}`: must be a single normal path component"
        )),
    }
}

fn resolve_validated_version_dir(
    managed_bins_dir: &Path,
    version_clean: &str,
) -> Result<PathBuf, String> {
    let rel = Path::new(version_clean);
    let mut comps = rel.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(name)), None) if name.to_str() == Some(version_clean) => {
            Ok(managed_bins_dir.join(name))
        }
        _ => Err(format!(
            "refusing unsafe version directory component `{version_clean}`"
        )),
    }
}

pub(crate) fn validate_release_api_url(url: &reqwest::Url) -> Result<(), String> {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err(format!("untrusted release metadata URL `{url}`"));
    }
    if url.host_str() != Some("api.github.com")
        || !url.path().starts_with("/repos/SagerNet/sing-box/")
        || url.path().contains("..")
    {
        return Err(format!(
            "release metadata URL `{url}` is outside allowed SagerNet/sing-box endpoint"
        ));
    }
    Ok(())
}

pub(crate) fn validate_asset_download_url(url: &reqwest::Url) -> Result<(), String> {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err(format!("untrusted asset download URL `{url}`"));
    }
    let allowed = match url.host_str() {
        Some("github.com") => {
            url.path().starts_with("/SagerNet/sing-box/releases/download/")
                && !url.path().contains("..")
        }
        Some("objects.githubusercontent.com") | Some("release-assets.githubusercontent.com") => true,
        _ => false,
    };
    if !allowed {
        return Err(format!(
            "asset download URL `{url}` is not on a trusted GitHub release host"
        ));
    }
    Ok(())
}

fn build_verified_http_client() -> Result<reqwest::Client, String> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        if validate_release_api_url(attempt.url()).is_ok()
            || validate_asset_download_url(attempt.url()).is_ok()
        {
            attempt.follow()
        } else {
            let msg = format!("blocked redirect to untrusted URL `{}`", attempt.url());
            attempt.error(msg)
        }
    });

    reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .read_timeout(HTTP_READ_TIMEOUT)
        .redirect(redirect_policy)
        .user_agent(format!("sbx-daemon/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

fn create_private_staging_dir(state_dir: &Path, privileged: bool) -> Result<tempfile::TempDir, String> {
    let dir = tempfile::Builder::new()
        .prefix(".sbx-install-")
        .tempdir_in(state_dir)
        .map_err(|e| format!("failed to create staging temp dir: {e}"))?;
    #[cfg(unix)]
    {
        let _ = privileged;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to restrict staging temp dir permissions: {e}"))?;
    }
    #[cfg(target_os = "windows")]
    {
        if privileged {
            crate::platform::windows::ensure_privileged_dir(dir.path())?;
        } else {
            crate::platform::windows::reject_reparse_points_along_path(dir.path())?;
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = privileged;
    }
    Ok(dir)
}

fn is_regular_executable(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    if crate::platform::windows::reject_reparse_points_along_path(path).is_err() {
        return false;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

fn current_release_target() -> Result<(&'static str, &'static str, &'static str), String> {
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "darwin",
        "windows" => "windows",
        other => return Err(format!("unsupported OS `{other}` for sing-box release install")),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "armv7",
        "x86" => "386",
        other => return Err(format!("unsupported arch `{other}` for sing-box release install")),
    };
    let ext = if os == "windows" { ".zip" } else { ".tar.gz" };
    Ok((os, arch, ext))
}

fn select_release_asset<'a>(
    assets: &'a [GitHubAsset],
    version: &str,
    os: &str,
    arch: &str,
    ext: &str,
) -> Option<&'a GitHubAsset> {
    let exact = format!("sing-box-{version}-{os}-{arch}{ext}");
    if let Some(a) = assets.iter().find(|a| a.name == exact) {
        return Some(a);
    }
    let suffix = format!("-{os}-{arch}{ext}");
    assets
        .iter()
        .find(|a| a.name.starts_with("sing-box-") && a.name.ends_with(&suffix) && !a.name.contains("legacy"))
}

fn parse_sha256_for_asset(checksums: &str, asset_name: &str) -> Option<String> {
    let mut single_hash: Option<String> = None;
    let mut non_empty_lines = 0usize;

    for line in checksums.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let hash = parts[0];
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if parts.len() == 1 {
            single_hash = Some(hash.to_owned());
        } else {
            let name = parts[1].trim_start_matches('*');
            if name == asset_name || name.ends_with(&format!("/{asset_name}")) {
                return Some(hash.to_owned());
            }
        }
    }

    if non_empty_lines == 1 {
        single_hash
    } else {
        None
    }
}

fn extract_sing_box_to_staging(
    archive_path: &Path,
    staging_dir: &Path,
    is_zip: bool,
) -> Result<PathBuf, String> {
    let staged_path = staging_dir.join(SING_BOX_EXE_NAME);
    let mut staged = std::fs::File::create(&staged_path)
        .map_err(|e| format!("failed to create staging binary file: {e}"))?;

    if is_zip {
        let file = std::fs::File::open(archive_path)
            .map_err(|e| format!("failed to open zip archive: {e}"))?;
        let mut zip = zip::ZipArchive::new(file)
            .map_err(|e| format!("failed to read zip archive: {e}"))?;
        let mut found = false;
        for i in 0..zip.len() {
            let entry = zip
                .by_index(i)
                .map_err(|e| format!("failed to read zip entry: {e}"))?;
            if entry.is_file()
                && Path::new(entry.name())
                    .file_name()
                    .is_some_and(|n| n == SING_BOX_EXE_NAME)
            {
                let mut limited = entry.take(MAX_BINARY_BYTES + 1);
                let copied = std::io::copy(&mut limited, &mut staged)
                    .map_err(|e| format!("failed to extract binary from zip: {e}"))?;
                if copied > MAX_BINARY_BYTES {
                    return Err(format!(
                        "extracted `{SING_BOX_EXE_NAME}` exceeds maximum allowed size ({MAX_BINARY_BYTES} bytes)"
                    ));
                }
                found = true;
                break;
            }
        }
        if !found {
            return Err(format!("`{SING_BOX_EXE_NAME}` not found in zip archive"));
        }
    } else {
        let file = std::fs::File::open(archive_path)
            .map_err(|e| format!("failed to open tar.gz archive: {e}"))?;
        let gz = flate2::read::GzDecoder::new(file);
        let mut archive = tar::Archive::new(gz);
        let mut found = false;
        let entries = archive
            .entries()
            .map_err(|e| format!("failed to iterate tar archive: {e}"))?;
        for entry_res in entries {
            let entry =
                entry_res.map_err(|e| format!("failed to read tar entry: {e}"))?;
            let path = entry
                .path()
                .map_err(|e| format!("failed to read tar entry path: {e}"))?;
            if entry.header().entry_type().is_file()
                && path.file_name().is_some_and(|n| n == SING_BOX_EXE_NAME)
            {
                let mut limited = entry.take(MAX_BINARY_BYTES + 1);
                let copied = std::io::copy(&mut limited, &mut staged)
                    .map_err(|e| format!("failed to extract binary from tar: {e}"))?;
                if copied > MAX_BINARY_BYTES {
                    return Err(format!(
                        "extracted `{SING_BOX_EXE_NAME}` exceeds maximum allowed size ({MAX_BINARY_BYTES} bytes)"
                    ));
                }
                found = true;
                break;
            }
        }
        if !found {
            return Err(format!("`{SING_BOX_EXE_NAME}` not found in tar.gz archive"));
        }
    }

    staged
        .flush()
        .map_err(|e| format!("failed to flush extracted binary: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod staged binary: {e}"))?;
    }

    Ok(staged_path)
}

fn persist_staged_binary_atomic(
    staged_binary: &Path,
    target_dir: &Path,
    privileged: bool,
) -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    if privileged {
        crate::platform::windows::ensure_privileged_dir(target_dir)?;
    } else {
        std::fs::create_dir_all(target_dir)
            .map_err(|e| format!("failed to create version dir `{}`: {e}", target_dir.display()))?;
        crate::platform::windows::reject_reparse_points_along_path(target_dir)?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = privileged;
        std::fs::create_dir_all(target_dir)
            .map_err(|e| format!("failed to create version dir `{}`: {e}", target_dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(target_dir, std::fs::Permissions::from_mode(0o755));
    }

    let final_path = target_dir.join(SING_BOX_EXE_NAME);
    if std::fs::rename(staged_binary, &final_path).is_ok() {
        #[cfg(target_os = "windows")]
        if privileged {
            crate::platform::windows::ensure_privileged_file(&final_path)?;
        }
        return Ok(final_path);
    }

    // Cross-filesystem fallback: stream-copy into a temp file inside `target_dir` and persist atomically.
    let mut src = std::fs::File::open(staged_binary)
        .map_err(|e| format!("failed to reopen staged binary: {e}"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(target_dir)
        .map_err(|e| format!("failed to create target staging file: {e}"))?;
    std::io::copy(&mut src, tmp.as_file_mut())
        .map_err(|e| format!("failed to copy staged binary: {e}"))?;
    tmp.as_file_mut()
        .flush()
        .map_err(|e| format!("failed to flush target binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod target binary: {e}"))?;
    }
    tmp.persist(&final_path)
        .map_err(|e| format!("failed to persist binary atomically: {}", e.error))?;
    #[cfg(target_os = "windows")]
    if privileged {
        crate::platform::windows::ensure_privileged_file(&final_path)?;
    }
    Ok(final_path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn make_fake_sing_box(path: &Path, version_output: &str) {
        let script = format!("#!/bin/sh\necho \"{version_output}\"\n");
        std::fs::write(path, script).expect("write fake script");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake script");
    }

    #[test]
    fn privileged_mode_rejects_unprivileged_tmp_binary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake_path = PathBuf::from(format!("/tmp/fake-sing-box-{}", std::process::id()));
        make_fake_sing_box(&fake_path, "sing-box version 1.15.0\nTags: with_gvisor");

        let mgr = BinaryManager::new(
            dir.path().join("state"),
            dir.path().join("bins"),
            true,
            Vec::new(),
            None,
        )
        .expect("manager");

        assert!(
            !mgr.is_allowlisted(&fake_path),
            "/tmp/fake-sing-box must NEVER be allowlisted in privileged mode"
        );
        let err = mgr
            .select_binary(&fake_path)
            .expect_err("select_binary must reject unprivileged /tmp binary");
        assert!(matches!(err, BinaryError::NotAllowlisted(_)));
        let status: tonic::Status = err.into();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);

        let _ = std::fs::remove_file(&fake_path);
    }

    #[test]
    fn rejects_unsupported_sing_box_versions_below_1_14() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old_bin = dir.path().join("sing-box-old");
        make_fake_sing_box(&old_bin, "sing-box version 1.13.9\nTags: with_gvisor");

        // Even in user mode (where path is allowlisted), < 1.14 MUST be rejected.
        let mgr = BinaryManager::new(
            dir.path().join("state"),
            dir.path().join("bins"),
            false,
            Vec::new(),
            None,
        )
        .expect("manager");

        let err = mgr
            .select_binary(&old_bin)
            .expect_err("version 1.13.9 must be rejected");
        assert!(matches!(
            err,
            BinaryError::UnsupportedVersion { ref version, .. } if version == "1.13.9"
        ));
        let status: tonic::Status = err.into();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn system_usr_bin_sing_box_is_allowlisted_in_privileged_mode() {
        let system_bin = Path::new("/usr/bin/sing-box");
        if !system_bin.exists() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = BinaryManager::new(
            dir.path().join("state"),
            dir.path().join("bins"),
            true,
            Vec::new(),
            None,
        )
        .expect("manager");
        assert!(mgr.is_allowlisted(system_bin));
        let info = mgr
            .select_binary(system_bin)
            .expect("/usr/bin/sing-box should be selectable");
        assert!(info.allowlisted);
        assert!(info.version_supported);
        assert!(info.active);
    }

    #[test]
    fn checksum_parser_matches_asset() {
        let text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  sing-box-1.14.0-linux-amd64.tar.gz\n\
                    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *sing-box-1.14.0-darwin-arm64.tar.gz\n";
        assert_eq!(
            parse_sha256_for_asset(text, "sing-box-1.14.0-linux-amd64.tar.gz").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            parse_sha256_for_asset(text, "sing-box-1.14.0-darwin-arm64.tar.gz").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(parse_sha256_for_asset(text, "other.tar.gz"), None);
    }

    #[test]
    fn install_version_and_tag_validation_rejects_traversal_and_invalid_inputs() {
        assert_eq!(validate_requested_version("").unwrap(), None);
        assert_eq!(validate_requested_version("latest").unwrap(), None);
        assert_eq!(validate_requested_version("LATEST").unwrap(), None);
        assert_eq!(
            validate_requested_version("1.14.0").unwrap().as_deref(),
            Some("1.14.0")
        );
        assert_eq!(
            validate_requested_version("v1.14.0").unwrap().as_deref(),
            Some("1.14.0")
        );
        assert_eq!(
            validate_requested_version("v1.14.0-rc.1").unwrap().as_deref(),
            Some("1.14.0-rc.1")
        );

        for bad in [
            "1/../../attacker/repo",
            "../../evil",
            "v1.14.0/extra",
            "1.14.0\\..\\evil",
            "1.14.0?token=1",
            "1.14.0#frag",
            "1.14.0%2f..",
            "vv1.14.0",
            "1.14",
            "1.14.0+build",
            "1.14.0-",
            "1.14.0-rc..1",
        ] {
            assert!(
                validate_requested_version(bad).is_err(),
                "version `{bad}` must be rejected"
            );
            assert!(
                validate_release_tag(bad).is_err(),
                "tag_name `{bad}` must be rejected"
            );
        }

        assert_eq!(validate_release_tag("v1.14.2").unwrap(), "1.14.2");
        assert_eq!(validate_release_tag("1.14.2-beta.1").unwrap(), "1.14.2-beta.1");
    }

    #[tokio::test]
    async fn install_binary_rejects_url_traversal_before_network() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mgr = BinaryManager::new(
            dir.path().join("state"),
            dir.path().join("bins"),
            false,
            Vec::new(),
            None,
        )
        .expect("manager");

        let (tx, mut rx) = mpsc::channel(8);
        mgr.install_binary("1/../../attacker/repo".to_owned(), tx)
            .await;

        let progress = rx
            .recv()
            .await
            .expect("expected failure progress")
            .expect("ok progress msg");
        assert!(progress.done);
        assert_eq!(progress.stage, "failed");
        assert!(
            progress.error.contains("invalid requested version"),
            "unexpected error: {}",
            progress.error
        );
    }

    #[test]
    fn url_validation_restricts_to_trusted_github_hosts() {
        let ok_api =
            reqwest::Url::parse("https://api.github.com/repos/SagerNet/sing-box/releases/latest")
                .unwrap();
        assert!(validate_release_api_url(&ok_api).is_ok());

        let bad_api_repo =
            reqwest::Url::parse("https://api.github.com/repos/attacker/repo/releases/latest")
                .unwrap();
        assert!(validate_release_api_url(&bad_api_repo).is_err());

        let bad_api_http =
            reqwest::Url::parse("http://api.github.com/repos/SagerNet/sing-box/releases/latest")
                .unwrap();
        assert!(validate_release_api_url(&bad_api_http).is_err());

        let ok_asset = reqwest::Url::parse(
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.0/sing-box-1.14.0-linux-amd64.tar.gz",
        )
        .unwrap();
        assert!(validate_asset_download_url(&ok_asset).is_ok());

        let ok_cdn =
            reqwest::Url::parse("https://objects.githubusercontent.com/github-production-release-asset/123")
                .unwrap();
        assert!(validate_asset_download_url(&ok_cdn).is_ok());

        let ok_rel_cdn =
            reqwest::Url::parse("https://release-assets.githubusercontent.com/asset/123").unwrap();
        assert!(validate_asset_download_url(&ok_rel_cdn).is_ok());

        let bad_host = reqwest::Url::parse("https://evil.example.com/sing-box.tar.gz").unwrap();
        assert!(validate_asset_download_url(&bad_host).is_err());

        let bad_gh_repo = reqwest::Url::parse(
            "https://github.com/attacker/sing-box/releases/download/v1.14.0/sing-box.tar.gz",
        )
        .unwrap();
        assert!(validate_asset_download_url(&bad_gh_repo).is_err());
    }

    #[test]
    fn privileged_list_binaries_never_executes_unallowlisted_path_or_extra_binaries() {
        if crate::peer_auth::current_euid() == 0 {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("pwned-marker");
        let fake_bin_dir = dir.path().join("evil-bin");
        std::fs::create_dir_all(&fake_bin_dir).expect("mkdir");
        let fake_bin = fake_bin_dir.join("sing-box");
        let script = format!(
            "#!/bin/sh\ntouch \"{}\"\necho \"sing-box version 1.15.0\"\n",
            marker.display()
        );
        std::fs::write(&fake_bin, script).expect("write script");
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");

        // Even if present in PATH, extra_allowlisted_bins, or managed_bins_dir, a non-root binary
        // MUST NOT pass is_allowlisted and MUST NEVER be executed by list_binaries()!
        let mgr = BinaryManager::new(
            dir.path().join("state"),
            dir.path().join("bins"),
            true,
            vec![fake_bin.clone()],
            None,
        )
        .expect("manager");

        assert!(!mgr.is_allowlisted(&fake_bin));
        let listed = mgr.list_binaries_with_path(Some(fake_bin_dir.as_os_str()));
        assert!(
            !marker.exists(),
            "privileged list_binaries executed an unallowlisted PATH/extra binary!"
        );
        assert!(
            !listed
                .iter()
                .any(|b| Path::new(&b.path) == fake_bin.as_path())
        );
    }

    #[test]
    fn initial_binary_missing_unallowlisted_or_old_falls_back_without_aborting_startup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let bins_dir = dir.path().join("bins");
        std::fs::create_dir_all(bins_dir.join("1.15.0")).expect("mkdir managed ver");

        let valid_managed = bins_dir.join("1.15.0").join("sing-box");
        make_fake_sing_box(&valid_managed, "sing-box version 1.15.0\nTags: with_gvisor");

        let old_bin = dir.path().join("sing-box-1.13");
        make_fake_sing_box(&old_bin, "sing-box version 1.13.8\nTags: with_gvisor");

        // 1. Unsupported (< 1.14.0) initial_binary must NOT fail BinaryManager::new;
        //    must fall back to managed 1.15.0 binary!
        let mgr_from_old = BinaryManager::new(
            state_dir.clone(),
            bins_dir.clone(),
            false,
            Vec::new(),
            Some(old_bin.clone()),
        )
        .expect("BinaryManager::new must not abort on < 1.14 initial_binary");
        let active = mgr_from_old
            .active_binary()
            .expect("should fall back to valid managed binary");
        assert_eq!(active.version, "1.15.0");
        assert_ne!(Path::new(&active.path), old_bin.as_path());

        // 2. Missing initial_binary path must also succeed and fall back cleanly.
        let missing_bin = dir.path().join("nonexistent-sing-box");
        let mgr_from_missing = BinaryManager::new(
            state_dir.clone(),
            bins_dir.clone(),
            false,
            Vec::new(),
            Some(missing_bin),
        )
        .expect("BinaryManager::new must not abort on missing initial_binary");
        assert_eq!(
            mgr_from_missing.active_binary().map(|b| b.version),
            Some("1.15.0".to_owned())
        );

        // 3. Unallowlisted initial_binary in privileged mode must not abort startup either.
        if crate::peer_auth::current_euid() != 0 {
            let unpriv_bin = dir.path().join("unpriv-sing-box");
            make_fake_sing_box(&unpriv_bin, "sing-box version 1.15.1");
            let mgr_priv = BinaryManager::new(
                dir.path().join("priv-state"),
                dir.path().join("priv-bins"),
                true,
                Vec::new(),
                Some(unpriv_bin.clone()),
            )
            .expect("privileged BinaryManager::new must not abort on unallowlisted initial_binary");
            assert_ne!(
                mgr_priv.active_binary_path().as_deref(),
                Some(unpriv_bin.as_path())
            );
        }
    }
}
