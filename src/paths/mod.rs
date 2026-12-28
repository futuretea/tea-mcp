mod windows;
mod windows_stdio;

use directories::ProjectDirs;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub use windows::{
    build_windows_owner_only_sddl, decode_icacls_save_bytes, parse_whoami_csv_sid,
    resolve_windows_system32_exe, verify_windows_dacl_sddl,
};
#[cfg(windows)]
pub use windows::{restrict_windows_acl, windows_current_user_sid};
pub use windows_stdio::clear_stdio_inherit_flags;

/// Sensitive `TEA_MCP_*` environment variables that must never be implicitly
/// inherited by detached bridge daemons or third-party `stdio` MCP subprocesses.
pub const SENSITIVE_TEA_MCP_ENV_VARS: &[&str] = &[
    "TEA_MCP_STORE_PASSPHRASE",
    "TEA_MCP_STORE_KEY_FILE",
    "TEA_MCP_PROXY_BEARER_TOKEN",
    "TEA_MCP_CLIENT_SECRET",
    "TEA_MCP_BEARER_TOKEN",
];

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub home: PathBuf,
}

impl AppPaths {
    pub fn resolve(override_home: Option<PathBuf>) -> Self {
        let home = override_home
            .or_else(|| {
                std::env::var_os("TEA_MCP_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(|| {
                ProjectDirs::from("dev", "futuretea", "tea-mcp")
                    .map(|dirs| dirs.data_local_dir().to_path_buf())
            })
            .unwrap_or_else(|| PathBuf::from(".tea-mcp"));
        Self { home }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        for dir in [
            self.home.as_path(),
            self.bridges_dir().as_path(),
            self.logs_dir().as_path(),
            self.locks_dir().as_path(),
        ] {
            create_private_dir(dir)?;
        }
        Ok(())
    }

    pub fn sessions_file(&self) -> PathBuf {
        self.home.join("sessions.json")
    }

    pub fn sessions_lock_file(&self) -> PathBuf {
        self.home.join("sessions.lock")
    }

    pub fn profiles_file(&self) -> PathBuf {
        self.home.join("profiles.json")
    }

    pub fn profiles_lock_file(&self) -> PathBuf {
        self.home.join("profiles.lock")
    }

    pub fn registries_file(&self) -> PathBuf {
        self.home.join("registries.json")
    }

    pub fn registries_lock_file(&self) -> PathBuf {
        self.home.join("registries.lock")
    }

    pub fn providers_file(&self) -> PathBuf {
        self.home.join("credential-providers.json")
    }

    pub fn providers_lock_file(&self) -> PathBuf {
        self.home.join("credential-providers.lock")
    }

    pub fn encrypted_credentials_file(&self) -> PathBuf {
        self.home.join("credentials.enc")
    }

    pub fn encrypted_credentials_lock_file(&self) -> PathBuf {
        self.home.join("credentials.enc.lock")
    }

    pub fn keychain_vault_file(&self) -> PathBuf {
        self.home.join("keychain-vault.enc")
    }

    pub fn keychain_vault_lock_file(&self) -> PathBuf {
        self.home.join("keychain-vault.enc.lock")
    }

    pub fn bridges_dir(&self) -> PathBuf {
        self.home.join("bridges")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.home.join("logs")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.home.join("locks")
    }

    pub fn refresh_lock_file(&self, profile_key: &str) -> PathBuf {
        self.locks_dir()
            .join(format!("refresh-{}.lock", short_hash(profile_key)))
    }

    pub fn session_log_file(&self, session_name: &str) -> PathBuf {
        self.logs_dir()
            .join(format!("{}.log", short_hash(session_name)))
    }

    pub fn bridge_lock_file(&self, session_name: &str, instance_id: &str) -> PathBuf {
        self.bridges_dir().join(format!(
            "{}.{}.lock",
            short_hash(session_name),
            short_hash(instance_id)
        ))
    }

    pub fn ipc_endpoint(&self, session_name: &str, instance_id: &str) -> std::io::Result<String> {
        let h = short_hash(&format!("{session_name}:{instance_id}"));
        #[cfg(windows)]
        {
            Ok(format!(r"\\.\pipe\tea-mcp-{h}"))
        }
        #[cfg(not(windows))]
        {
            let candidate = self.bridges_dir().join(format!("{h}.sock"));
            if candidate.to_string_lossy().len() <= 96 {
                create_private_dir(&self.bridges_dir())?;
                Ok(candidate.to_string_lossy().into_owned())
            } else {
                let fallback_dir = self.private_unix_socket_fallback_dir()?;
                Ok(fallback_dir
                    .join(format!("{h}.sock"))
                    .to_string_lossy()
                    .into_owned())
            }
        }
    }

    #[cfg(not(windows))]
    fn private_unix_socket_fallback_dir(&self) -> std::io::Result<PathBuf> {
        // Prefer XDG_RUNTIME_DIR when available; otherwise use a per-user 0700 subdir under temp_dir.
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            let dir = PathBuf::from(xdg).join("tea-mcp");
            if dir.to_string_lossy().len() <= 72 && create_private_dir(&dir).is_ok() {
                return Ok(dir);
            }
        }
        let uid = current_euid()?;
        let dir = std::env::temp_dir().join(format!("tm-{uid}"));
        create_private_dir(&dir)?;
        Ok(dir)
    }
}

/// Ensure a non-private user-specified output directory exists (e.g., `--out` targets).
pub fn ensure_dir_exists(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn current_euid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    static EUID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    if let Some(&uid) = EUID.get() {
        return Ok(uid);
    }
    let probe = tempfile::NamedTempFile::new()?;
    let uid = probe.as_file().metadata()?.uid();
    let _ = EUID.set(uid);
    Ok(uid)
}

#[cfg(unix)]
fn ensure_unix_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if let Ok(existing) = std::fs::symlink_metadata(dir)
        && (existing.file_type().is_symlink() || !existing.is_dir())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Refusing non-directory or symlink path `{}`", dir.display()),
        ));
    }
    std::fs::create_dir_all(dir)?;
    let expected_uid = current_euid()?;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Refusing non-directory or symlink path `{}`", dir.display()),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Refusing directory `{}` owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                expected_uid
            ),
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let refreshed = std::fs::symlink_metadata(dir)?;
    if refreshed.file_type().is_symlink()
        || !refreshed.is_dir()
        || refreshed.uid() != expected_uid
        || (refreshed.mode() & 0o077) != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Failed to enforce owner-only 0700 permissions on `{}`",
                dir.display()
            ),
        ));
    }
    Ok(())
}

pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        ensure_unix_private_dir(dir)
    }
    #[cfg(windows)]
    {
        windows::ensure_windows_private_dir(dir)
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        std::fs::create_dir_all(dir)
    }
}

pub fn short_hash(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn unix_dirs_are_0700_and_long_home_socket_uses_private_subdir() {
        let dir = TempDir::new().unwrap();
        let nested = dir
            .path()
            .join("very-long-directory-name-segment-one")
            .join("very-long-directory-name-segment-two")
            .join("very-long-directory-name-segment-three");
        let paths = AppPaths::resolve(Some(nested));
        paths.ensure_dirs().unwrap();
        for d in [
            paths.home.as_path(),
            paths.bridges_dir().as_path(),
            paths.logs_dir().as_path(),
            paths.locks_dir().as_path(),
        ] {
            let mode = std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "dir {} must be 0700", d.display());
        }
        let ep = paths.ipc_endpoint("demo", "inst-1").unwrap();
        let ep_parent = Path::new(&ep).parent().unwrap();
        assert_ne!(
            ep_parent,
            std::env::temp_dir().as_path(),
            "socket must not be placed directly in world-writable temp_dir"
        );
        let parent_mode = std::fs::metadata(ep_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700);
    }

    #[test]
    fn create_private_dir_rejects_symlinks_and_files_fail_closed() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("real-target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("symlink-dir");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = create_private_dir(&link).expect_err("symlink directory must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        let regular_file = dir.path().join("plain-file");
        std::fs::write(&regular_file, b"hi").unwrap();
        let err = create_private_dir(&regular_file).expect_err("regular file must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
