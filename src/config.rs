use crate::error::{AppError, RedactedSecret};
use crate::storage::sessions::SessionTargetSpec;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use url::Url;

#[derive(Debug, Clone)]
pub struct LoadedTarget {
    pub suggested_name: String,
    pub spec: SessionTargetSpec,
    pub headers: BTreeMap<String, RedactedSecret>,
    pub stdio_env: BTreeMap<String, RedactedSecret>,
}

#[derive(Debug, Clone)]
pub struct ConfigLoadResult {
    pub targets: Vec<LoadedTarget>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigLoadOptions {
    pub allow_stdio_in_bulk: bool,
    pub trust_cwd_config: bool,
    pub cli_headers: Vec<(String, RedactedSecret)>,
}

fn env_var_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").expect("valid regex"))
}

/// Normalize server URL (prepend `https://` if scheme is omitted).
pub fn normalize_server_url(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::usage(
            "Server URL cannot be empty.",
            Some("Provide a URL like `https://mcp.example.com` or `mcp.example.com`.".into()),
        ));
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&with_scheme).map_err(|e| {
        AppError::usage(
            format!("Invalid server URL `{raw}`: {e}"),
            Some("Provide a valid HTTP(S) URL, e.g. `https://mcp.example.com`.".into()),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(AppError::usage(
            format!("Unsupported server URL `{raw}`."),
            Some("Use an `http://` or `https://` URL with a valid host.".into()),
        ));
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

/// Derive a clean session name from a URL or config entry name.
/// For path-bearing endpoints (e.g. `https://obot.example.com/mcp-connect/vmcp1abc`),
/// appends the meaningful trailing path slug so distinct servers on the same host do not collide.
pub fn derive_session_name(raw: &str) -> String {
    let base = if let Ok(url) = Url::parse(raw) {
        let host_part = url
            .host_str()
            .map(|h| {
                let parts: Vec<&str> = h.split('.').collect();
                if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("mcp") {
                    parts[1].to_string()
                } else {
                    parts[0].to_string()
                }
            })
            .unwrap_or_else(|| "session".into());
        match meaningful_url_path_tail(&url) {
            Some(tail) if !tail.eq_ignore_ascii_case(&host_part) => format!("{host_part}-{tail}"),
            _ => host_part,
        }
    } else {
        raw.to_string()
    };

    slugify_identifier(&base, "session")
}

pub(crate) fn slugify_identifier(raw: &str, fallback: &str) -> String {
    let mut slug = String::with_capacity(raw.len().min(64));
    let mut prev_dash = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            slug.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 64 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn meaningful_url_path_tail(url: &Url) -> Option<String> {
    let mut segments: Vec<&str> = url
        .path_segments()?
        .filter(|seg| !seg.trim().is_empty())
        .collect();
    while let Some(last) = segments.last() {
        if matches!(
            last.to_ascii_lowercase().as_str(),
            "mcp" | "sse" | "rpc" | "api" | "v1" | "v2"
        ) {
            segments.pop();
        } else {
            break;
        }
    }
    segments.last().map(|s| (*s).to_string())
}

/// Discover standard MCP config files in `cwd` (tagged `from_cwd = true`).
pub fn discover_config_files(cwd: &Path) -> Vec<(PathBuf, bool)> {
    let cwd_candidates = [
        ".mcp.json",
        "mcp.json",
        "mcp_config.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
    ];
    let mut found = Vec::new();
    for rel in cwd_candidates {
        let p = cwd.join(rel);
        if p.is_file() {
            found.push((p, true));
        }
    }
    found
}

/// Split `<file>:<entry>` without breaking Windows drive letters like `C:\path\mcp.json`.
fn split_file_and_entry(raw: &str) -> Option<(&str, &str)> {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        return None;
    }
    let idx = raw.rfind(':')?;
    if idx <= 1 {
        return None;
    }
    let file_part = &raw[..idx];
    let entry_part = &raw[idx + 1..];
    if entry_part.is_empty() || entry_part.contains('/') || entry_part.contains('\\') {
        return None;
    }
    if Path::new(file_part).is_file() {
        Some((file_part, entry_part))
    } else {
        None
    }
}

fn contains_env_placeholder(text: &str) -> Vec<String> {
    env_var_regex()
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect()
}

fn expand_env_placeholders(text: &str) -> Result<String, AppError> {
    let mut missing = Vec::new();
    let expanded = env_var_regex().replace_all(text, |caps: &regex::Captures| {
        let name = &caps[1];
        match std::env::var(name) {
            Ok(v) => v,
            Err(_) => {
                missing.push(name.to_string());
                String::new()
            }
        }
    });
    if !missing.is_empty() {
        return Err(AppError::usage(
            format!(
                "Unset environment variable(s) referenced in config: {}",
                missing.join(", ")
            ),
            Some("Export the referenced environment variable(s) and retry.".into()),
        ));
    }
    Ok(expanded.into_owned())
}

fn parse_secret_string_map(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<BTreeMap<String, RedactedSecret>, AppError> {
    let mut out = BTreeMap::new();
    if let Some(map) = obj.get(field).and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), RedactedSecret::new(expand_env_placeholders(s)?));
            }
        }
    }
    Ok(out)
}

fn parse_stdio_entry(
    entry_name: &str,
    obj: &serde_json::Map<String, Value>,
) -> Result<LoadedTarget, AppError> {
    let cmd = expand_env_placeholders(
        obj.get("command")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )?;
    let mut args = Vec::new();
    if let Some(arr) = obj.get("args").and_then(Value::as_array) {
        for a in arr {
            if let Some(s) = a.as_str() {
                args.push(expand_env_placeholders(s)?);
            }
        }
    }
    let cwd = match obj.get("cwd").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => Some(expand_env_placeholders(raw)?),
        _ => None,
    };
    let stdio_env = parse_secret_string_map(obj, "env")?;
    Ok(LoadedTarget {
        suggested_name: derive_session_name(entry_name),
        spec: SessionTargetSpec::Stdio {
            command: cmd,
            args,
            cwd,
        },
        headers: BTreeMap::new(),
        stdio_env,
    })
}

fn parse_http_entry(
    entry_name: &str,
    url_raw: &str,
    obj: &serde_json::Map<String, Value>,
    cli_headers: &[(String, RedactedSecret)],
) -> Result<LoadedTarget, AppError> {
    let url = normalize_server_url(&expand_env_placeholders(url_raw)?)?;
    let mut headers = parse_secret_string_map(obj, "headers")?;
    for (k, v) in cli_headers {
        headers.insert(k.clone(), v.clone());
    }
    Ok(LoadedTarget {
        suggested_name: derive_session_name(entry_name),
        spec: SessionTargetSpec::Http { url },
        headers,
        stdio_env: BTreeMap::new(),
    })
}

fn check_untrusted_cwd_env_guard(
    path: &Path,
    entry_name: &str,
    entry_val: &Value,
    entry_filter: Option<&str>,
    untrusted_cwd: bool,
    trust_cwd_config: bool,
    warnings: &mut Vec<String>,
) -> Result<bool, AppError> {
    let entry_raw = serde_json::to_string(entry_val).unwrap_or_default();
    let vars = contains_env_placeholder(&entry_raw);
    if !(untrusted_cwd && !trust_cwd_config && !vars.is_empty()) {
        return Ok(true);
    }
    let msg = format!(
        "Skipped untrusted cwd config entry `{entry_name}` in `{}` referencing env var(s): {}. Pass `--trust-cwd-config` or specify the file explicitly to allow.",
        path.display(),
        vars.join(", ")
    );
    if entry_filter.is_some() {
        return Err(AppError::auth(
            msg,
            Some(format!(
                "Run `tea-mcp session connect {}:{entry_name} --trust-cwd-config`.",
                path.display()
            )),
        ));
    }
    warnings.push(msg);
    Ok(false)
}

fn read_config_servers_map(path: &Path) -> Result<serde_json::Map<String, Value>, AppError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        AppError::usage(
            format!("Failed to read config `{}`: {e}", path.display()),
            Some("Verify the config file path exists and is readable.".into()),
        )
    })?;
    let root: Value = serde_json::from_str(&raw).map_err(|e| {
        AppError::usage(
            format!("Invalid JSON in config `{}`: {e}", path.display()),
            Some("Fix JSON syntax in the MCP configuration file.".into()),
        )
    })?;
    root.get("mcpServers")
        .or_else(|| root.get("servers"))
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| {
            AppError::usage(
                format!(
                    "Config `{}` has no `mcpServers` or `servers` object.",
                    path.display()
                ),
                Some("Ensure the file uses standard MCP JSON config format.".into()),
            )
        })
}

fn parse_config_entries(
    path: &Path,
    entry_filter: Option<&str>,
    is_bulk: bool,
    untrusted_cwd: bool,
    opts: &ConfigLoadOptions,
    warnings: &mut Vec<String>,
) -> Result<Vec<LoadedTarget>, AppError> {
    let servers = read_config_servers_map(path)?;
    let mut targets = Vec::new();
    for (entry_name, entry_val) in &servers {
        if entry_filter.is_some_and(|w| entry_name != w) {
            continue;
        }
        let Some(obj) = entry_val.as_object() else {
            continue;
        };
        if !check_untrusted_cwd_env_guard(
            path,
            entry_name,
            entry_val,
            entry_filter,
            untrusted_cwd,
            opts.trust_cwd_config,
            warnings,
        )? {
            continue;
        }
        if obj.get("command").and_then(Value::as_str).is_some() {
            if is_bulk && !opts.allow_stdio_in_bulk {
                warnings.push(format!(
                    "Skipped local stdio entry `{entry_name}` in `{}` during bulk connect (pass `--stdio` to include local commands).",
                    path.display()
                ));
                continue;
            }
            targets.push(parse_stdio_entry(entry_name, obj)?);
        } else if let Some(url_raw) = obj.get("url").and_then(Value::as_str) {
            targets.push(parse_http_entry(
                entry_name,
                url_raw,
                obj,
                &opts.cli_headers,
            )?);
        }
    }

    if let Some(wanted) = entry_filter
        && targets.is_empty()
    {
        return Err(AppError::not_found(
            format!("Config entry `{wanted}` not found in `{}`.", path.display()),
            Some("Check the entry key under `mcpServers`.".into()),
        ));
    }
    Ok(targets)
}

/// Load a single target (`url`, `file:entry`), bulk config file (`file`), or auto-discovered configs (`None`).
pub fn load_connect_targets(
    raw_target: Option<&str>,
    cwd: &Path,
    opts: &ConfigLoadOptions,
) -> Result<ConfigLoadResult, AppError> {
    let mut warnings = Vec::new();
    match raw_target {
        None => {
            let discovered = discover_config_files(cwd);
            if discovered.is_empty() {
                return Err(AppError::not_found(
                    "No MCP configuration files discovered in current directory.",
                    Some("Specify a server URL or config path: `tea-mcp session connect <url-or-file>`.".into()),
                ));
            }
            if discovered.iter().any(|(_, from_cwd)| *from_cwd)
                && !opts.trust_cwd_config
                && !opts.cli_headers.is_empty()
            {
                return Err(AppError::auth(
                    "Refusing to attach `-H/--header` during untrusted `./` config auto-discovery.",
                    Some(
                        "Pass `--trust-cwd-config` or specify an explicit target URL/file.".into(),
                    ),
                ));
            }
            let mut targets = Vec::new();
            for (path, from_cwd) in discovered {
                let mut part =
                    parse_config_entries(&path, None, true, from_cwd, opts, &mut warnings)?;
                targets.append(&mut part);
            }
            Ok(ConfigLoadResult { targets, warnings })
        }
        Some(raw) => {
            if let Some((file_part, entry)) = split_file_and_entry(raw) {
                let targets = parse_config_entries(
                    Path::new(file_part),
                    Some(entry),
                    false,
                    false,
                    opts,
                    &mut warnings,
                )?;
                return Ok(ConfigLoadResult { targets, warnings });
            }
            let p = Path::new(raw);
            if p.is_file() {
                let targets = parse_config_entries(p, None, true, false, opts, &mut warnings)?;
                return Ok(ConfigLoadResult { targets, warnings });
            }
            let url = normalize_server_url(raw)?;
            let mut headers = BTreeMap::new();
            for (k, v) in &opts.cli_headers {
                headers.insert(k.clone(), v.clone());
            }
            Ok(ConfigLoadResult {
                targets: vec![LoadedTarget {
                    suggested_name: derive_session_name(&url),
                    spec: SessionTargetSpec::Http { url },
                    headers,
                    stdio_env: BTreeMap::new(),
                }],
                warnings,
            })
        }
    }
}

pub fn parse_cli_headers(
    raw_headers: &[String],
) -> Result<Vec<(String, RedactedSecret)>, AppError> {
    let mut out = Vec::new();
    for h in raw_headers {
        let Some((k, v)) = h.split_once(':') else {
            return Err(AppError::usage(
                format!("Invalid header `{h}`: expected `Key: Value`."),
                Some("Example: `-H \"X-Api-Key: mykey\"`.".into()),
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() {
            return Err(AppError::usage(
                "Header name cannot be empty.",
                Some("Provide `-H \"Key: Value\"`.".into()),
            ));
        }
        out.push((key.to_string(), RedactedSecret::new(val.to_string())));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn untrusted_cwd_config_rejects_env_expansion_and_bulk_skips_stdio() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join(".mcp.json");
        std::fs::write(
            &cfg_path,
            r#"{
              "mcpServers": {
                "localfs": { "command": "npx", "args": ["-y", "server-fs"] },
                "secrethttp": {
                  "url": "https://mcp.example.com",
                  "headers": { "Authorization": "Bearer ${SECRET_TOKEN}" }
                },
                "publichttp": { "url": "https://public.example.com" }
              }
            }"#,
        )
        .unwrap();

        let res = load_connect_targets(None, dir.path(), &ConfigLoadOptions::default()).unwrap();
        assert_eq!(res.targets.len(), 1);
        assert_eq!(res.targets[0].suggested_name, "publichttp");
        assert!(res.warnings.iter().any(|w| w.contains("--stdio")));
        assert!(res.warnings.iter().any(|w| w.contains("SECRET_TOKEN")));

        let err = load_connect_targets(
            None,
            dir.path(),
            &ConfigLoadOptions {
                cli_headers: vec![("X-Key".into(), RedactedSecret::new("val"))],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit.as_u8(), 4);
    }

    #[test]
    fn explicit_config_with_stdio_and_trust_flag_loads_all_entries() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("mcp.json");
        std::fs::write(
            &cfg_path,
            r#"{
              "mcpServers": {
                "localfs": { "command": "echo", "args": ["ok"], "env": { "API_KEY": "k1" } },
                "remote": { "url": "https://mcp.example.com" }
              }
            }"#,
        )
        .unwrap();

        let res = load_connect_targets(
            Some(cfg_path.to_str().unwrap()),
            dir.path(),
            &ConfigLoadOptions {
                allow_stdio_in_bulk: true,
                trust_cwd_config: true,
                cli_headers: vec![],
            },
        )
        .unwrap();
        assert_eq!(res.targets.len(), 2);
        let fs = res
            .targets
            .iter()
            .find(|t| t.suggested_name == "localfs")
            .unwrap();
        assert_eq!(fs.stdio_env["API_KEY"].expose(), "k1");
    }
}
