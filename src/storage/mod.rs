pub mod credentials;
pub mod sessions;

use crate::error::AppError;
use crate::paths::create_private_dir;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;

/// Acquire a cross-platform exclusive OS file lock using stdlib `File::lock()`.
pub fn acquire_exclusive_lock(lock_path: &Path) -> Result<File, AppError> {
    if let Some(parent) = lock_path.parent() {
        create_private_dir(parent)
            .map_err(|e| AppError::server(format!("Failed to create lock directory: {e}"), None))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| {
            AppError::server(
                format!("Failed to open lock file `{}`: {e}", lock_path.display()),
                None,
            )
        })?;
    file.lock()
        .map_err(|e| AppError::server(format!("Failed to acquire file lock: {e}"), None))?;
    Ok(file)
}

/// Atomically write bytes via same-directory tempfile + sync_all + persist.
/// When `restricted` is true, enforces owner-only permissions (Unix `0600` pre-write;
/// Windows current-user-only DACL via `icacls`).
pub fn atomic_write_bytes(target: &Path, data: &[u8], restricted: bool) -> Result<(), AppError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if restricted {
        create_private_dir(parent).map_err(|e| {
            AppError::server(
                format!(
                    "Failed to create parent directory `{}`: {e}",
                    parent.display()
                ),
                None,
            )
        })?;
    } else {
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::server(
                format!(
                    "Failed to create parent directory `{}`: {e}",
                    parent.display()
                ),
                None,
            )
        })?;
    }

    let mut tmp = NamedTempFile::new_in(parent).map_err(|e| {
        AppError::server(
            format!(
                "Failed to create temporary file in `{}`: {e}",
                parent.display()
            ),
            None,
        )
    })?;

    if restricted {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            tmp.as_file().set_permissions(perms).map_err(|e| {
                AppError::server(format!("Failed to set 0600 permissions: {e}"), None)
            })?;
        }
        #[cfg(windows)]
        {
            crate::paths::restrict_windows_acl(tmp.path(), false).map_err(|e| {
                AppError::server(
                    format!(
                        "Failed to restrict Windows ACL on `{}`: {e}",
                        tmp.path().display()
                    ),
                    None,
                )
            })?;
        }
    }

    tmp.write_all(data)
        .map_err(|e| AppError::server(format!("Failed to write temporary file: {e}"), None))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AppError::server(format!("Failed to sync temporary file: {e}"), None))?;
    tmp.persist(target).map_err(|e| {
        AppError::server(
            format!(
                "Failed to atomically persist `{}`: {}",
                target.display(),
                e.error
            ),
            None,
        )
    })?;

    #[cfg(windows)]
    if restricted {
        crate::paths::restrict_windows_acl(target, false).map_err(|e| {
            AppError::server(
                format!(
                    "Failed to restrict Windows ACL on `{}`: {e}",
                    target.display()
                ),
                None,
            )
        })?;
    }

    Ok(())
}
