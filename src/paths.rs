use directories::ProjectDirs;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Sensitive `TEA_MCP_*` environment variables that must never be implicitly
/// inherited by detached bridge daemons or third-party `stdio` MCP subprocesses.
pub const SENSITIVE_TEA_MCP_ENV_VARS: &[&str] = &[
    "TEA_MCP_STORE_PASSPHRASE",
    "TEA_MCP_STORE_KEY_FILE",
    "TEA_MCP_PROXY_BEARER_TOKEN",
    "TEA_MCP_CLIENT_SECRET",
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

    pub fn encrypted_credentials_file(&self) -> PathBuf {
        self.home.join("credentials.enc")
    }

    pub fn encrypted_credentials_lock_file(&self) -> PathBuf {
        self.home.join("credentials.enc.lock")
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

pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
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
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let is_reparse_or_non_dir = |m: &std::fs::Metadata| {
            m.file_type().is_symlink()
                || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || !m.is_dir()
        };
        if let Ok(existing) = std::fs::symlink_metadata(dir)
            && is_reparse_or_non_dir(&existing)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Refusing symlink, junction, or non-directory path `{}`",
                    dir.display()
                ),
            ));
        }
        std::fs::create_dir_all(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        if is_reparse_or_non_dir(&meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Refusing symlink, junction, or non-directory path `{}`",
                    dir.display()
                ),
            ));
        }
        restrict_windows_acl(dir, true)?;
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// Resolve a trusted Windows System32 executable path (`%SystemRoot%\System32\<name>`),
/// preventing executable hijacking from the current binary's directory or PATH.
pub fn resolve_windows_system32_exe(system_root: Option<&std::ffi::OsStr>, name: &str) -> PathBuf {
    let root = system_root
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(name)
}

/// Parse and strictly validate a Windows user SID (`S-1-<digits>-<digits>...`)
/// from `whoami /user /fo csv /nh` output.
pub fn parse_whoami_csv_sid(stdout: &str) -> Option<String> {
    let candidate = stdout
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"'))?;
    let rest = candidate.strip_prefix("S-1-")?;
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(candidate.to_string())
    } else {
        None
    }
}

/// Build an explicit protected owner-only SDDL for Windows Named Pipes.
pub fn build_windows_owner_only_sddl(sid: &str) -> String {
    format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)")
}

/// Decode UTF-16LE (with or without BOM — Windows `icacls /save` writes BOM-less UTF-16LE)
/// or UTF-8 bytes produced by `icacls /save`.
pub fn decode_icacls_save_bytes(raw: &[u8]) -> Option<String> {
    let has_bom = raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE;
    let body = if has_bom { &raw[2..] } else { raw };
    if has_bom || body.contains(&0) {
        if !body.len().is_multiple_of(2) {
            return None;
        }
        let u16s: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u16s).ok()
    } else {
        std::str::from_utf8(body).ok().map(str::to_string)
    }
}

/// Verify that an SDDL string from `icacls /save /L` grants Allow ACEs ONLY to `owner_sid`
/// and standard Windows system/owner principals (no Everyone, Users, or foreign users).
pub fn verify_windows_dacl_sddl(save_text: &str, owner_sid: &str) -> Result<(), String> {
    let sddl_line = save_text
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("D:"))
        .ok_or_else(|| "icacls /save output missing DACL SDDL line".to_string())?;
    let after_d = &sddl_line[2..];
    let dacl_part = after_d.split("S:").next().unwrap_or(after_d);
    let mut saw_owner_allow = false;
    let mut rest = dacl_part;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let close = after_open
            .find(')')
            .ok_or_else(|| "malformed ACE in DACL SDDL".to_string())?;
        let ace = &after_open[..close];
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() != 6 {
            return Err(format!("unexpected ACE field count in `{ace}`"));
        }
        let ace_type = fields[0];
        let trustee = fields[5];
        if matches!(ace_type, "A" | "OA") {
            let is_owner = trustee == owner_sid
                || (owner_sid.ends_with("-500") && trustee == "LA")
                || (owner_sid == "S-1-5-18" && trustee == "SY");
            let allowed = is_owner
                || matches!(
                    trustee,
                    "SY" | "S-1-5-18" | "BA" | "S-1-5-32-544" | "OW" | "CO"
                );
            if !allowed {
                return Err(format!(
                    "unexpected Allow ACE for non-owner principal `{trustee}`"
                ));
            }
            if is_owner {
                saw_owner_allow = true;
            }
        }
        rest = &after_open[close + 1..];
    }
    if !saw_owner_allow {
        return Err(format!("DACL missing Allow ACE for owner `{owner_sid}`"));
    }
    Ok(())
}

#[cfg(windows)]
pub fn windows_current_user_sid() -> std::io::Result<String> {
    use std::process::Command;
    static SID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.clone());
    }
    let whoami_exe =
        resolve_windows_system32_exe(std::env::var_os("SystemRoot").as_deref(), "whoami.exe");
    let out = Command::new(&whoami_exe)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Failed to query current Windows user SID via System32\\whoami.exe",
        ));
    }
    let sid = parse_whoami_csv_sid(&String::from_utf8_lossy(&out.stdout)).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Could not parse current Windows user SID for ACL restriction",
        )
    })?;
    let _ = SID.set(sid.clone());
    Ok(sid)
}

#[cfg(windows)]
pub fn restrict_windows_acl(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::process::Command;
    let sid = windows_current_user_sid()?;
    let grant = if is_dir {
        format!("*{sid}:(OI)(CI)(F)")
    } else {
        format!("*{sid}:(F)")
    };
    let icacls_exe =
        resolve_windows_system32_exe(std::env::var_os("SystemRoot").as_deref(), "icacls.exe");
    let out = Command::new(&icacls_exe)
        .arg(path)
        .args([
            "/inheritance:r",
            "/grant:r",
            &grant,
            "/remove:g",
            "*S-1-1-0",
            "/remove:g",
            "*S-1-5-11",
            "/remove:g",
            "*S-1-5-32-545",
            "/L",
        ])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "System32\\icacls.exe failed for `{}`: {detail}",
                path.display()
            ),
        ));
    }
    // Verify the resulting DACL contains no lingering explicit Allow ACEs for foreign principals.
    let tmp_dir = tempfile::TempDir::new()?;
    let sddl_file = tmp_dir.path().join("acl.sddl");
    let save_out = Command::new(&icacls_exe)
        .arg(path)
        .arg("/save")
        .arg(&sddl_file)
        .arg("/L")
        .output()?;
    if !save_out.status.success() {
        let stderr = String::from_utf8_lossy(&save_out.stderr);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            String::from_utf8_lossy(&save_out.stdout).trim().to_string()
        };
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "System32\\icacls.exe /save verification failed for `{}`: {detail}",
                path.display()
            ),
        ));
    }
    let raw = std::fs::read(&sddl_file)?;
    let decoded = decode_icacls_save_bytes(&raw).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Could not decode icacls /save output for `{}`",
                path.display()
            ),
        )
    })?;
    verify_windows_dacl_sddl(&decoded, &sid).map_err(|reason| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Windows ACL verification failed for `{}`: {reason}",
                path.display()
            ),
        )
    })?;
    Ok(())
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

#[cfg(test)]
mod windows_acl_helper_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn windows_acl_helpers_resolve_system32_parse_sid_and_build_sddl() {
        let exe = resolve_windows_system32_exe(Some(OsStr::new(r"D:\WinDir")), "icacls.exe");
        assert_eq!(
            exe,
            PathBuf::from(r"D:\WinDir")
                .join("System32")
                .join("icacls.exe")
        );
        let fallback = resolve_windows_system32_exe(None, "whoami.exe");
        assert_eq!(
            fallback,
            PathBuf::from(r"C:\Windows")
                .join("System32")
                .join("whoami.exe")
        );
        let empty = resolve_windows_system32_exe(Some(OsStr::new("")), "whoami.exe");
        assert_eq!(empty, fallback);

        let sid = parse_whoami_csv_sid("\"HOST\\alice\",\"S-1-5-21-100-200-300-1001\"\r\n")
            .expect("valid SID");
        assert_eq!(sid, "S-1-5-21-100-200-300-1001");
        assert!(parse_whoami_csv_sid("invalid-output").is_none());
        assert!(parse_whoami_csv_sid("\"HOST\\alice\",\"S-1-\"").is_none());
        assert!(parse_whoami_csv_sid("\"HOST\\alice\",\"S-1-5-21)(A;;GA;;;WD)\"").is_none());

        assert_eq!(
            build_windows_owner_only_sddl(&sid),
            "D:P(A;;GA;;;S-1-5-21-100-200-300-1001)(A;;GA;;;SY)"
        );

        // Verify both BOM-less (actual Windows `icacls /save` format) and BOM-prefixed UTF-16LE
        let ok_text = format!("tea-mcp\r\nD:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)\r\n");
        let mut utf16_bomless = Vec::new();
        for unit in ok_text.encode_utf16() {
            utf16_bomless.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded_bomless = decode_icacls_save_bytes(&utf16_bomless).expect("bomless utf16le");
        assert!(verify_windows_dacl_sddl(&decoded_bomless, &sid).is_ok());

        let mut utf16_with_bom = vec![0xFFu8, 0xFEu8];
        utf16_with_bom.extend_from_slice(&utf16_bomless);
        let decoded = decode_icacls_save_bytes(&utf16_with_bom).expect("utf16le with bom");
        assert!(verify_windows_dacl_sddl(&decoded, &sid).is_ok());

        // Built-in Administrator (-500 -> LA) and LocalSystem (S-1-5-18 -> SY) SDDL aliases
        let admin_sid = "S-1-5-21-100-200-300-500";
        assert!(verify_windows_dacl_sddl("tea-mcp\r\nD:P(A;OICI;FA;;;LA)\r\n", admin_sid).is_ok());
        assert!(verify_windows_dacl_sddl("tea-mcp\r\nD:P(A;OICI;FA;;;SY)\r\n", "S-1-5-18").is_ok());

        let bad_foreign =
            format!("tea-mcp\r\nD:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;S-1-5-21-100-200-300-9999)\r\n");
        assert!(verify_windows_dacl_sddl(&bad_foreign, &sid).is_err());

        let bad_everyone = format!("tea-mcp\r\nD:P(A;OICI;FA;;;{sid})(A;;GR;;;WD)\r\n");
        assert!(verify_windows_dacl_sddl(&bad_everyone, &sid).is_err());
    }
}
