//! Atomic file persistence and symlink-safe path validation under store roots.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::StoreError;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn symlink_rejected(path: &Path) -> StoreError {
    StoreError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to traverse or operate on symlink inside store",
        ),
    }
}

fn create_dir_private(path: &Path, recursive: bool) -> Result<(), StoreError> {
    let mut builder = DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn relative_normal_components(root: &Path, target: &Path) -> Result<Vec<std::ffi::OsString>, StoreError> {
    let rel = target.strip_prefix(root).map_err(|_| StoreError::Io {
        path: target.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path escapes store root `{}`", root.display()),
        ),
    })?;

    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_os_string()),
            _ => {
                return Err(StoreError::Io {
                    path: target.to_path_buf(),
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "store path must not contain relative or root components",
                    ),
                });
            }
        }
    }
    Ok(parts)
}

/// Validates that `target` lies inside `root` without traversing any symlinks.
///
/// Rejects `root`, any existing intermediate directory beneath `root`, or `target` itself
/// when `symlink_metadata` reports a symlink, and verifies that the canonicalized deepest
/// existing directory along `target` stays beneath the canonicalized `root`.
pub(crate) fn validate_path_within_root(root: &Path, target: &Path) -> Result<(), StoreError> {
    let parts = relative_normal_components(root, target)?;

    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(StoreError::Io {
                path: root.to_path_buf(),
                source,
            });
        }
    };

    if root_meta.file_type().is_symlink() {
        return Err(symlink_rejected(root));
    }
    if !root_meta.is_dir() {
        return Err(StoreError::Io {
            path: root.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "store root is not a directory"),
        });
    }

    let canonical_root = fs::canonicalize(root).map_err(|source| StoreError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    let mut current = root.to_path_buf();
    let mut deepest_existing_dir = root.to_path_buf();

    for part in parts {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_rejected(&current));
                }
                if meta.is_dir() {
                    deepest_existing_dir = current.clone();
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(source) => {
                return Err(StoreError::Io {
                    path: current,
                    source,
                });
            }
        }
    }

    let canonical_dir =
        fs::canonicalize(&deepest_existing_dir).map_err(|source| StoreError::Io {
            path: deepest_existing_dir.clone(),
            source,
        })?;
    if !canonical_dir.starts_with(&canonical_root) {
        return Err(StoreError::Io {
            path: deepest_existing_dir,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "resolved directory escapes store root",
            ),
        });
    }

    Ok(())
}

/// Ensures `root` and all intermediate parent directories for `target` exist with private
/// (`0o700` on Unix) permissions, rejecting symlinks anywhere along the path and verifying
/// the canonicalized parent directory stays beneath the canonicalized `root`.
fn ensure_safe_parent_dir(root: &Path, target: &Path) -> Result<PathBuf, StoreError> {
    let parts = relative_normal_components(root, target)?;
    if parts.is_empty() {
        return Err(StoreError::Io {
            path: target.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "target file path must be inside store root",
            ),
        });
    }

    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_rejected(root));
            }
            if !meta.is_dir() {
                return Err(StoreError::Io {
                    path: root.to_path_buf(),
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "store root is not a directory",
                    ),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            create_dir_private(root, true)?;
            let meta = fs::symlink_metadata(root).map_err(|source| StoreError::Io {
                path: root.to_path_buf(),
                source,
            })?;
            if meta.file_type().is_symlink() {
                return Err(symlink_rejected(root));
            }
        }
        Err(source) => {
            return Err(StoreError::Io {
                path: root.to_path_buf(),
                source,
            });
        }
    }

    let canonical_root = fs::canonicalize(root).map_err(|source| StoreError::Io {
        path: root.to_path_buf(),
        source,
    })?;

    let mut parent = root.to_path_buf();
    for dir_part in &parts[..parts.len() - 1] {
        parent.push(dir_part);
        match fs::symlink_metadata(&parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_rejected(&parent));
                }
                if !meta.is_dir() {
                    return Err(StoreError::Io {
                        path: parent.clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "store parent path is not a directory",
                        ),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match create_dir_private(&parent, false) {
                    Ok(()) => {}
                    Err(StoreError::Io { source, .. })
                        if source.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err),
                }
                let meta = fs::symlink_metadata(&parent).map_err(|source| StoreError::Io {
                    path: parent.clone(),
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    return Err(symlink_rejected(&parent));
                }
                if !meta.is_dir() {
                    return Err(StoreError::Io {
                        path: parent.clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "store parent path is not a directory",
                        ),
                    });
                }
            }
            Err(source) => {
                return Err(StoreError::Io {
                    path: parent,
                    source,
                });
            }
        }
    }

    let canonical_parent = fs::canonicalize(&parent).map_err(|source| StoreError::Io {
        path: parent.clone(),
        source,
    })?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(StoreError::Io {
            path: parent,
            source: io::Error::new(
                io::ErrorKind::PermissionDenied,
                "resolved parent directory escapes store root",
            ),
        });
    }

    reject_symlink_if_exists(target)?;
    Ok(parent)
}

fn reject_symlink_if_exists(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(symlink_rejected(path)),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Atomically writes `bytes` to `path` beneath `root` by creating parent directories lazily
/// with private permissions (`0o700` on Unix), writing to a unique `0o600` temporary file
/// in the same directory, calling `sync_all()`, and renaming into place.
pub(crate) fn atomic_write(root: &Path, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = ensure_safe_parent_dir(root, path)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();

    let (mut file, tmp_path) = loop {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate: PathBuf = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (file, candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    };

    let write_result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    if let Err(err) = reject_symlink_if_exists(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    Ok(())
}
