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
            restrict_windows_file_acl(tmp.path())?;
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
        restrict_windows_file_acl(target)?;
    }

    Ok(())
}

#[cfg(windows)]
fn restrict_windows_file_acl(path: &Path) -> Result<(), AppError> {
    use std::process::Command;

    let whoami = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| {
            AppError::server(
                format!("Failed to resolve current Windows user SID for ACL restriction: {e}"),
                None,
            )
        })?;
    if !whoami.status.success() {
        return Err(AppError::server(
            "Failed to query current Windows user SID via `whoami /user`.",
            None,
        ));
    }
    let line = String::from_utf8_lossy(&whoami.stdout);
    let sid = line
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| s.starts_with("S-1-"))
        .ok_or_else(|| {
            AppError::server(
                "Could not parse current Windows user SID for ACL restriction.",
                None,
            )
        })?;

    let grant = format!("*{sid}:(F)");
    let status = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .map_err(|e| {
            AppError::server(
                format!(
                    "Failed to run `icacls` to restrict ACL on `{}`: {e}",
                    path.display()
                ),
                None,
            )
        })?;
    if !status.status.success() {
        let stderr = String::from_utf8_lossy(&status.stderr);
        return Err(AppError::server(
            format!(
                "Failed to restrict Windows ACL on `{}`: {}",
                path.display(),
                stderr.trim()
            ),
            None,
        ));
    }
    Ok(())
}
