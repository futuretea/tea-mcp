#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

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
        if matches!(fields[0], "A" | "OA") {
            let trustee = fields[5];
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
pub(super) fn ensure_windows_private_dir(dir: &Path) -> std::io::Result<()> {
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
    restrict_windows_acl(dir, true)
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
fn format_icacls_failure(out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

#[cfg(windows)]
fn verify_saved_windows_dacl(icacls_exe: &Path, path: &Path, sid: &str) -> std::io::Result<()> {
    use std::process::Command;
    let tmp_dir = tempfile::TempDir::new()?;
    let sddl_file = tmp_dir.path().join("acl.sddl");
    let save_out = Command::new(icacls_exe)
        .arg(path)
        .arg("/save")
        .arg(&sddl_file)
        .arg("/L")
        .output()?;
    if !save_out.status.success() {
        let detail = format_icacls_failure(&save_out);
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
    verify_windows_dacl_sddl(&decoded, sid).map_err(|reason| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "Windows ACL verification failed for `{}`: {reason}",
                path.display()
            ),
        )
    })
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
        let detail = format_icacls_failure(&out);
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "System32\\icacls.exe failed for `{}`: {detail}",
                path.display()
            ),
        ));
    }
    verify_saved_windows_dacl(&icacls_exe, path, &sid)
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
