use crate::cli::{
    AuthAction, AuthGrant, AuthLoginArgs, Cli, Command, RegistryAction, ResourceAction,
    SessionAction, SessionConnectArgs,
};
use crate::error::AppError;

fn has_oauth_only_flags(args: &AuthLoginArgs) -> bool {
    let explicit_client_id = args
        .client_id
        .as_deref()
        .is_some_and(|cid| std::env::var("TEA_MCP_CLIENT_ID").ok().as_deref() != Some(cid));
    [
        args.client_secret_stdin,
        args.client_key.is_some(),
        args.redirect_url_stdin,
        args.progress_jsonl,
        explicit_client_id,
        args.token_endpoint.is_some(),
        args.scope.is_some(),
        args.client_metadata_url.is_some(),
        args.callback_port.is_some(),
        args.no_open,
    ]
    .into_iter()
    .any(|flag| flag)
}

fn has_exec_disallowed_flags(args: &AuthLoginArgs) -> bool {
    let explicit_client_id = args
        .client_id
        .as_deref()
        .is_some_and(|cid| std::env::var("TEA_MCP_CLIENT_ID").ok().as_deref() != Some(cid));
    [
        args.token_stdin,
        args.client_secret_stdin,
        args.client_key.is_some(),
        args.redirect_url_stdin,
        explicit_client_id,
        args.token_endpoint.is_some(),
        args.client_metadata_url.is_some(),
        args.callback_port.is_some(),
    ]
    .into_iter()
    .any(|flag| flag)
}

fn validate_auth_login_flags(args: &AuthLoginArgs) -> Result<(), AppError> {
    if args.provider.is_some() && args.grant != AuthGrant::Exec {
        return Err(AppError::usage(
            "`--provider` requires `--grant exec`.",
            Some("Pass `--grant exec --provider <name>` when authenticating with an external credential provider.".into()),
        ));
    }
    if args.token_stdin && args.grant != AuthGrant::Bearer {
        return Err(AppError::usage(
            "`--token-stdin` requires `--grant bearer`.",
            Some(
                "Pass `printf '%s' \"$TOKEN\" | tea-mcp auth login <url> --token-stdin --grant bearer`."
                    .into(),
            ),
        ));
    }
    if args.grant == AuthGrant::Exec {
        if args
            .provider
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            return Err(AppError::usage(
                "`--grant exec` requires `--provider <name>`.",
                Some("Register a provider with `tea-mcp auth provider add <name> --command <bin>` first.".into()),
            ));
        }
        if has_exec_disallowed_flags(args) {
            return Err(AppError::usage(
                "`--grant exec` cannot be combined with OAuth/bearer-only flags (`--token-stdin`, `--client-id`, `--client-secret-stdin`, `--client-key`, `--token-endpoint`, `--callback-port`, `--redirect-url-stdin`, `--client-metadata-url`).",
                Some("Use `tea-mcp auth login <url> --grant exec --provider <name> [--scope <scopes>] [--progress-jsonl] [--no-open]`.".into()),
            ));
        }
        return Ok(());
    }
    if args.grant == AuthGrant::Bearer {
        if has_oauth_only_flags(args) {
            return Err(AppError::usage(
                "`--grant bearer` cannot be combined with OAuth-specific flags (`--client-id`, `--client-secret-stdin`, `--client-key`, `--scope`, `--token-endpoint`, `--callback-port`, `--progress-jsonl`, `--redirect-url-stdin`, `--no-open`, `--client-metadata-url`).",
                Some(
                    "Use `tea-mcp auth login <url> --token-stdin --grant bearer` (or set `TEA_MCP_BEARER_TOKEN`)."
                        .into(),
                ),
            ));
        }
        return Ok(());
    }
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
            Some(
                "Pass the client secret via `TEA_MCP_CLIENT_SECRET` when using `--redirect-url-stdin`."
                    .into(),
            ),
        ));
    }
    Ok(())
}

fn validate_session_connect_flags(args: &SessionConnectArgs) -> Result<(), AppError> {
    if args.profile.is_some() && args.no_profile {
        return Err(AppError::usage(
            "`--profile` and `--no-profile` are mutually exclusive.",
            Some("Use either `--profile <name>` or `--no-profile`.".into()),
        ));
    }
    let Some(reg) = &args.registry else {
        return Ok(());
    };
    if reg.trim().is_empty() {
        return Err(AppError::usage(
            "`--registry` cannot be empty.",
            Some("Pass a configured registry name or URL, e.g. `--registry obot`.".into()),
        ));
    }
    let target = args.target.as_deref().map(str::trim).unwrap_or("");
    if target.is_empty() {
        return Err(AppError::usage(
            "`--registry` requires a server name argument.",
            Some(
                "Example: `tea-mcp session connect --registry obot com.example.obot/vmcp1abc`."
                    .into(),
            ),
        ));
    }
    if target.starts_with("registry:") {
        return Err(AppError::usage(
            "Cannot combine `--registry` with a `registry:<alias>/<server>` target.",
            Some(
                "Use either `--registry <name-or-url> <server>` or `registry:<alias>/<server>`."
                    .into(),
            ),
        ));
    }
    if args.stdio || args.trust_cwd_config {
        return Err(AppError::usage(
            "`--registry` cannot be combined with `--stdio` or `--trust-cwd-config`.",
            None,
        ));
    }
    Ok(())
}

fn validate_registry_flags(action: &RegistryAction) -> Result<(), AppError> {
    match action {
        RegistryAction::Search(args) => {
            if args.profile.is_some() && args.no_profile {
                return Err(AppError::usage(
                    "`--profile` and `--no-profile` are mutually exclusive.",
                    Some("Use either `--profile <name>` or `--no-profile`.".into()),
                ));
            }
            if args.limit == 0 {
                return Err(AppError::usage(
                    "`--limit` must be at least 1.",
                    Some("Pass `--limit 50` or omit `--limit` to use the default.".into()),
                ));
            }
        }
        RegistryAction::Show(args) if args.profile.is_some() && args.no_profile => {
            return Err(AppError::usage(
                "`--profile` and `--no-profile` are mutually exclusive.",
                Some("Use either `--profile <name>` or `--no-profile`.".into()),
            ));
        }
        _ => {}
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
            } => validate_session_connect_flags(args)?,
            Command::Auth {
                action: AuthAction::Login(args),
            } => validate_auth_login_flags(args)?,
            Command::Registry { action } => validate_registry_flags(action)?,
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
