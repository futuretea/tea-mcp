use crate::cli::{AuthAction, Cli, CliCredentialStore, Command, ResourceAction, SessionAction};
use crate::error::{AppError, RedactedSecret};
use serde_json::{Map, Value};
use std::io::IsTerminal;
use std::net::IpAddr;
use std::path::PathBuf;

/// Mutually exclusive payload input for tool call / prompt get.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolArgsInput {
    KeyValuePairs(Map<String, Value>),
    JsonPayload(Map<String, Value>),
}

impl ToolArgsInput {
    pub fn into_map(self) -> Map<String, Value> {
        match self {
            Self::KeyValuePairs(m) | Self::JsonPayload(m) => m,
        }
    }
}

/// Strictly constrained credential store choice (plaintext backend is unrepresentable).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum CredentialStoreChoice {
    Keychain,
    EncryptedFile(EncryptedKeySource),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum EncryptedKeySource {
    Passphrase(RedactedSecret),
    KeyFile(PathBuf),
}

/// Strictly constrained session selector (no disk-persisted sticky default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSelector {
    Explicit(String),
    AutoSingle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyBindSpec {
    pub host: String,
    pub port: u16,
    pub is_loopback: bool,
    pub is_wildcard: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PromptGate {
    pub stdin_tty: bool,
    pub stdout_tty: bool,
    pub no_prompt: bool,
    pub ci: bool,
}

impl PromptGate {
    pub fn detect(no_prompt: bool) -> Self {
        let ci = std::env::var("CI")
            .map(|v| {
                let l = v.trim().to_ascii_lowercase();
                l == "1" || l == "true" || l == "yes"
            })
            .unwrap_or(false);
        Self {
            stdin_tty: std::io::stdin().is_terminal(),
            stdout_tty: std::io::stdout().is_terminal(),
            no_prompt,
            ci,
        }
    }

    pub fn allow_interactive(&self) -> bool {
        self.stdin_tty && self.stdout_tty && !self.no_prompt && !self.ci
    }

    pub fn allow_mediated_interactive(&self, mediated: bool) -> bool {
        self.allow_interactive() || (mediated && !self.no_prompt && !self.ci)
    }
}

fn validate_auth_login_flags(args: &crate::cli::AuthLoginArgs) -> Result<(), AppError> {
    if args.client_secret_stdin && args.client_key.is_some() {
        return Err(AppError::usage(
            "`--client-secret-stdin` and `--client-key` are mutually exclusive.",
            Some(
                "Choose either client_secret (`--client-secret-stdin`) or private_key_jwt (`--client-key`)."
                    .into(),
            ),
        ));
    }
    if args.client_secret_stdin && args.redirect_url_stdin {
        return Err(AppError::usage(
            "`--client-secret-stdin` and `--redirect-url-stdin` cannot both read from stdin.",
            Some("Pass the client secret via `TEA_MCP_CLIENT_SECRET` when using `--redirect-url-stdin`.".into()),
        ));
    }
    Ok(())
}

pub fn validate_global_flags(cli: &Cli) -> Result<(), AppError> {
    if cli.fields.is_some() && !cli.json {
        return Err(AppError::usage(
            "`--fields` requires `--json`.",
            Some("Pass `--json --fields <f1,f2>` to project structured output.".into()),
        ));
    }

    if let Some(cmd) = &cli.command {
        match cmd {
            Command::Session {
                action: SessionAction::Connect(args),
            } => {
                if args.profile.is_some() && args.no_profile {
                    return Err(AppError::usage(
                        "`--profile` and `--no-profile` are mutually exclusive.",
                        Some("Use either `--profile <name>` or `--no-profile`.".into()),
                    ));
                }
            }
            Command::Auth {
                action: AuthAction::Login(args),
            } => validate_auth_login_flags(args)?,
            Command::Resource {
                action: ResourceAction::Read { output, raw, .. },
            } if cli.json && (output.is_some() || *raw) => {
                return Err(AppError::usage(
                    "`--json` cannot be combined with `-o/--output` or `--raw` on `resource read`.",
                    Some(
                        "Use `--json` alone for structured output, or `-o`/`--raw` for raw bytes."
                            .into(),
                    ),
                ));
            }
            _ => {}
        }
    }

    Ok(())
}

fn parse_json_input_payload(
    raw_input: &str,
    stdin_text: Option<&str>,
) -> Result<Map<String, Value>, AppError> {
    let payload = if raw_input == "-" {
        stdin_text
            .ok_or_else(|| {
                AppError::usage(
                    "`--input -` requires JSON object input on stdin.",
                    Some("Pipe a JSON object to stdin, e.g. `echo '{\"k\":\"v\"}' | tea-mcp tool call ... --input -`.".into()),
                )
            })?
            .to_string()
    } else if let Some(path) = raw_input.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|e| {
            AppError::usage(
                format!("Failed to read `--input` file `{path}`: {e}"),
                Some("Verify the file path exists and contains a valid JSON object.".into()),
            )
        })?
    } else {
        raw_input.to_string()
    };

    let val: Value = serde_json::from_str(&payload).map_err(|e| {
        AppError::usage(
            format!("Invalid JSON for `--input`: {e}"),
            Some("Provide a valid JSON object, e.g. `{\"query\":\"mcp\"}`.".into()),
        )
    })?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(AppError::usage(
            "`--input` must be a JSON object.",
            Some("Wrap arguments in `{ ... }`.".into()),
        )),
    }
}

fn parse_positional_tool_arg(
    token: &str,
    stdin_text: Option<&str>,
) -> Result<(String, Value), AppError> {
    if let Some((k, v)) = token.split_once(":=") {
        if k.is_empty() {
            return Err(AppError::usage(
                format!("Empty argument key in `{token}`."),
                Some("Use `key:=value` syntax, e.g. `query:=rust`.".into()),
            ));
        }
        let val = if v == "-" {
            let s = stdin_text.ok_or_else(|| {
                AppError::usage(
                    format!("`{k}:=-` requires input on stdin."),
                    Some("Pipe content to stdin or provide an inline value.".into()),
                )
            })?;
            Value::String(s.to_string())
        } else {
            serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.to_string()))
        };
        return Ok((k.to_string(), val));
    }
    if let Some((k, file_path)) = token.split_once("=@") {
        if k.is_empty() || file_path.is_empty() {
            return Err(AppError::usage(
                format!("Invalid file argument `{token}`."),
                Some("Use `key=@path/to/file`.".into()),
            ));
        }
        let content = std::fs::read_to_string(file_path).map_err(|e| {
            AppError::usage(
                format!("Failed to read file `{file_path}` for key `{k}`: {e}"),
                Some("Check that the file exists and is readable.".into()),
            )
        })?;
        return Ok((k.to_string(), Value::String(content)));
    }
    Err(AppError::usage(
        format!("Invalid argument `{token}`: expected `key:=value` or `key=@file`."),
        Some("Example: `tea-mcp tool call -s demo search query:=rust limit:=5`.".into()),
    ))
}

pub fn parse_tool_args(
    positional: &[String],
    input: Option<&str>,
    stdin_text: Option<&str>,
) -> Result<ToolArgsInput, AppError> {
    if !positional.is_empty() && input.is_some() {
        return Err(AppError::usage(
            "Positional `key:=value` arguments and `--input` are mutually exclusive.",
            Some("Pass either `key:=value` pairs OR `--input <json|@file|->`, not both.".into()),
        ));
    }
    if let Some(raw_input) = input {
        return Ok(ToolArgsInput::JsonPayload(parse_json_input_payload(
            raw_input, stdin_text,
        )?));
    }
    let mut map = Map::new();
    for token in positional {
        let (k, v) = parse_positional_tool_arg(token, stdin_text)?;
        map.insert(k, v);
    }
    Ok(ToolArgsInput::KeyValuePairs(map))
}

pub fn resolve_session_name(
    selector: &SessionSelector,
    live_sessions: &[String],
) -> Result<String, AppError> {
    match selector {
        SessionSelector::Explicit(name) => Ok(name.clone()),
        SessionSelector::AutoSingle => match live_sessions {
            [] => Err(AppError::not_found(
                "No active sessions found.",
                Some("Connect first: `tea-mcp session connect <server-url-or-config>`.".into()),
            )),
            [only] => Ok(only.clone()),
            many => {
                let list = many.join(", ");
                Err(AppError::usage(
                    format!("Multiple active sessions ({list}); specify one with `-s/--session`."),
                    Some(format!(
                        "Example: `tea-mcp -s {} <command>` or set `TEA_MCP_SESSION={}`.",
                        many[0], many[0]
                    )),
                ))
            }
        },
    }
}

/// Strip optional surrounding IPv6 brackets (`[::1]` -> `::1`).
pub fn strip_host_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// Format a host and port in RFC 3986 / socket-address form, bracketing IPv6 literals.
pub fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_host_brackets(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub fn parse_proxy_bind(raw: &str) -> Result<ProxyBindSpec, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::usage(
            "Empty `--proxy` address.",
            Some("Specify `<port>` or `<host>:<port>`, e.g. `--proxy 8787` or `--proxy 127.0.0.1:8787`.".into()),
        ));
    }

    let (host, port_str) = if let Ok(port) = trimmed.parse::<u16>() {
        ("127.0.0.1".to_string(), port.to_string())
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return Err(AppError::usage(
                format!("Invalid IPv6 `--proxy` address `{raw}`."),
                Some("Use `[::1]:8787` format.".into()),
            ));
        };
        (h.to_string(), p.to_string())
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        let h = if h.is_empty() { "127.0.0.1" } else { h };
        (h.to_string(), p.to_string())
    } else {
        return Err(AppError::usage(
            format!("Invalid `--proxy` address `{raw}`."),
            Some("Specify `<port>` or `<host>:<port>`, e.g. `--proxy 8787`.".into()),
        ));
    };

    let port: u16 = port_str.parse().map_err(|_| {
        AppError::usage(
            format!("Invalid port `{port_str}` in `--proxy {raw}`."),
            Some("Port must be a number between 1 and 65535.".into()),
        )
    })?;
    if port == 0 {
        return Err(AppError::usage(
            "Proxy port must be between 1 and 65535.",
            Some("Specify a non-zero port, e.g. `--proxy 8787`.".into()),
        ));
    }

    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    let is_wildcard = host
        .parse::<IpAddr>()
        .map(|ip| ip.is_unspecified())
        .unwrap_or(false);

    Ok(ProxyBindSpec {
        host,
        port,
        is_loopback,
        is_wildcard,
    })
}

pub fn resolve_credential_store_choice(
    choice: Option<CliCredentialStore>,
    passphrase: Option<String>,
    key_file: Option<PathBuf>,
) -> Result<CredentialStoreChoice, AppError> {
    match choice.unwrap_or(CliCredentialStore::Keychain) {
        CliCredentialStore::Keychain => Ok(CredentialStoreChoice::Keychain),
        CliCredentialStore::EncryptedFile => {
            if let Some(p) = passphrase.filter(|s| !s.is_empty()) {
                Ok(CredentialStoreChoice::EncryptedFile(
                    EncryptedKeySource::Passphrase(RedactedSecret::new(p)),
                ))
            } else if let Some(path) = key_file {
                Ok(CredentialStoreChoice::EncryptedFile(
                    EncryptedKeySource::KeyFile(path),
                ))
            } else {
                Err(AppError::auth(
                    "`--credential-store encrypted-file` requires `TEA_MCP_STORE_PASSPHRASE` or `TEA_MCP_STORE_KEY_FILE`.",
                    Some("Set `TEA_MCP_STORE_PASSPHRASE` or `TEA_MCP_STORE_KEY_FILE=/path/to/key` and retry.".into()),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::json;

    #[test]
    fn rejects_fields_flag_without_json() {
        let cli = Cli::try_parse_from(["tea-mcp", "session", "list", "--fields", "name"]).unwrap();
        let err = validate_global_flags(&cli).unwrap_err();
        assert_eq!(err.exit.as_u8(), 1);
        assert!(err.message.contains("--fields"));
    }

    #[test]
    fn rejects_mutually_exclusive_key_values_and_input() {
        let err = parse_tool_args(&["query:=rust".into()], Some(r#"{"query":"rust"}"#), None)
            .unwrap_err();
        assert_eq!(err.exit.as_u8(), 1);
    }

    #[test]
    fn parses_typed_key_value_pairs_and_stdin_json_input() {
        let parsed = parse_tool_args(
            &[
                "query:=web crawler".into(),
                "limit:=10".into(),
                "ok:=true".into(),
            ],
            None,
            None,
        )
        .unwrap();
        let ToolArgsInput::KeyValuePairs(map) = parsed else {
            panic!("expected key-value pairs");
        };
        assert_eq!(map["query"], json!("web crawler"));
        assert_eq!(map["limit"], json!(10));
        assert_eq!(map["ok"], json!(true));

        let from_stdin = parse_tool_args(&[], Some("-"), Some(r#"{"id":"123"}"#)).unwrap();
        let ToolArgsInput::JsonPayload(smap) = from_stdin else {
            panic!("expected json payload");
        };
        assert_eq!(smap["id"], json!("123"));
    }

    #[test]
    fn resolves_single_session_and_rejects_ambiguous_multi_session() {
        let one = resolve_session_name(&SessionSelector::AutoSingle, &["alpha".into()]).unwrap();
        assert_eq!(one, "alpha");

        let err = resolve_session_name(
            &SessionSelector::AutoSingle,
            &["alpha".into(), "beta".into()],
        )
        .unwrap_err();
        assert_eq!(err.exit.as_u8(), 1);
        assert!(err.message.contains("alpha"));
        assert!(err.message.contains("beta"));
    }

    #[test]
    fn prompt_gate_allows_interactive_and_disables_on_any_blocking_condition() {
        let interactive = PromptGate {
            stdin_tty: true,
            stdout_tty: true,
            no_prompt: false,
            ci: false,
        };
        assert!(interactive.allow_interactive());

        for (label, gate) in [
            (
                "ci",
                PromptGate {
                    ci: true,
                    ..interactive
                },
            ),
            (
                "no_prompt",
                PromptGate {
                    no_prompt: true,
                    ..interactive
                },
            ),
            (
                "non_tty_stdin",
                PromptGate {
                    stdin_tty: false,
                    ..interactive
                },
            ),
            (
                "non_tty_stdout",
                PromptGate {
                    stdout_tty: false,
                    ..interactive
                },
            ),
        ] {
            assert!(
                !gate.allow_interactive(),
                "expected PromptGate to block interactive prompt when `{label}`"
            );
        }
    }

    #[test]
    fn parses_proxy_bind_defaults_loopback_ipv6_and_detects_wildcard() {
        let default_host = parse_proxy_bind("8787").unwrap();
        assert_eq!(default_host.host, "127.0.0.1");
        assert_eq!(default_host.port, 8787);
        assert!(default_host.is_loopback);
        assert!(!default_host.is_wildcard);
        assert_eq!(
            format_host_port(&default_host.host, default_host.port),
            "127.0.0.1:8787"
        );

        let ipv6 = parse_proxy_bind("[::1]:8787").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 8787);
        assert!(ipv6.is_loopback);
        assert!(!ipv6.is_wildcard);
        assert_eq!(format_host_port(&ipv6.host, ipv6.port), "[::1]:8787");
        assert_eq!(format_host_port("[::1]", 8787), "[::1]:8787");

        let wildcard = parse_proxy_bind("0.0.0.0:8787").unwrap();
        assert_eq!(wildcard.host, "0.0.0.0");
        assert!(!wildcard.is_loopback);
        assert!(wildcard.is_wildcard);
    }
}
