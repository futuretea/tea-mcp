use std::collections::HashMap;

use serde_json::{Value, json};

use crate::auth::resolve_profile_target;
use crate::bridge::client::{send_session_request, spawn_bridge_with_status};
use crate::bridge::protocol::{BridgeBootstrapFrame, IpcMethod};
use crate::cli::SessionConnectArgs;
use crate::cli::args::{format_host_port, parse_proxy_bind};
use crate::config::{ConfigLoadOptions, LoadedTarget, load_connect_targets, parse_cli_headers};
use crate::error::{AppError, RedactedSecret};
use crate::storage::credentials::{
    CredentialBackend, SessionSecretBundle, build_credential_backend, session_slot,
};
use crate::storage::sessions::{ProfilesRegistry, SessionRecord, SessionStore, SessionTargetSpec};

use super::registry::{parse_registry_ref, resolve_registry_connect_target};
use super::session::{format_proxy_url, format_target};
use super::{CommandContext, read_secret_from_stdin};

const CONNECT_FIELDS: &[&str] = &[
    "name",
    "status",
    "transport",
    "target",
    "protocolVersion",
    "serverInfo",
    "capabilities",
    "profile",
    "proxyUrl",
    "toolCount",
];

fn resolve_proxy_options(
    args: &SessionConnectArgs,
) -> Result<(Option<String>, Option<RedactedSecret>), AppError> {
    let Some(raw_proxy) = &args.proxy else {
        if args.proxy_bearer_token_stdin {
            return Err(AppError::usage(
                "`--proxy-bearer-token-stdin` requires `--proxy`.",
                Some("Pass `--proxy <port>` or `--proxy <host>:<port>` alongside `--proxy-bearer-token-stdin`.".into()),
            ));
        }
        return Ok((None, None));
    };

    let spec = parse_proxy_bind(raw_proxy)?;
    let proxy_token = if args.proxy_bearer_token_stdin {
        let tok = read_secret_from_stdin("--proxy-bearer-token-stdin")?;
        if tok.expose().trim().is_empty() {
            return Err(AppError::auth(
                "Proxy bearer token from `--proxy-bearer-token-stdin` cannot be blank or whitespace-only.",
                Some("Provide a non-empty bearer token on stdin.".into()),
            ));
        }
        Some(tok)
    } else {
        match std::env::var("TEA_MCP_PROXY_BEARER_TOKEN") {
            Ok(v) if v.trim().is_empty() => {
                return Err(AppError::auth(
                    "Proxy bearer token in `TEA_MCP_PROXY_BEARER_TOKEN` cannot be empty or whitespace-only.",
                    Some("Set a non-empty `TEA_MCP_PROXY_BEARER_TOKEN` or unset it for loopback-only proxy.".into()),
                ));
            }
            Ok(v) => Some(RedactedSecret::new(v)),
            Err(_) => None,
        }
    };

    if !spec.is_loopback && proxy_token.is_none() {
        return Err(AppError::auth(
            format!(
                "Refusing to bind `--proxy {raw_proxy}` on non-loopback interface without bearer token."
            ),
            Some(
                "Pass `--proxy-bearer-token-stdin` or set `TEA_MCP_PROXY_BEARER_TOKEN`, or bind to `127.0.0.1`."
                    .into(),
            ),
        ));
    }
    Ok((Some(format_host_port(&spec.host, spec.port)), proxy_token))
}

fn validate_loaded_targets(
    targets: &[LoadedTarget],
    warnings: &[String],
    args: &SessionConnectArgs,
    normalized_proxy: Option<&str>,
) -> Result<(), AppError> {
    if targets.is_empty() {
        let untrusted_blocked = warnings.iter().any(|w| w.contains("untrusted cwd config"));
        if untrusted_blocked {
            return Err(AppError::auth(
                "Refused untrusted cwd config entry referencing host environment variables.",
                Some(
                    "Pass `--trust-cwd-config` or specify the config file path explicitly.".into(),
                ),
            ));
        }
        return Err(AppError::usage(
            "No connectable MCP server targets found.",
            Some("Specify a server URL or pass `--stdio` for bulk stdio entries.".into()),
        ));
    }
    if targets.len() > 1 && args.name.is_some() {
        return Err(AppError::usage(
            "`--name` cannot be used when connecting multiple targets at once.",
            Some("Select a single entry with `<config.json>:<entry>` or omit `--name`.".into()),
        ));
    }
    if targets.len() > 1 && normalized_proxy.is_some() {
        return Err(AppError::usage(
            "`--proxy` cannot be used when connecting multiple targets at once.",
            Some("Connect a single target when enabling `--proxy`.".into()),
        ));
    }
    Ok(())
}

fn resolve_target_profile(
    args: &SessionConnectArgs,
    target: &LoadedTarget,
    profiles: &ProfilesRegistry,
    inherited_profile: Option<&str>,
) -> (Option<String>, Option<String>) {
    if args.no_profile {
        return (None, None);
    }
    let SessionTargetSpec::Http { url } = &target.spec else {
        return (None, None);
    };
    let has_auth_header = target
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("authorization"));
    if let Some(p) = &args.profile {
        return (Some(p.clone()), Some(url.clone()));
    }
    if has_auth_header {
        return (None, None);
    }
    let candidate = inherited_profile.unwrap_or("default");
    if resolve_profile_target(url, candidate, profiles)
        .ok()
        .flatten()
        .is_some()
    {
        (Some(candidate.to_string()), Some(url.clone()))
    } else {
        (None, None)
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_single_target(
    ctx: &CommandContext,
    args: &SessionConnectArgs,
    target: LoadedTarget,
    profiles: &ProfilesRegistry,
    normalized_proxy: Option<&str>,
    proxy_token: Option<&RedactedSecret>,
    effective_insecure: bool,
    inherited_profile: Option<&str>,
    cred_backend: &mut Option<Box<dyn CredentialBackend>>,
) -> Result<Value, AppError> {
    let session_name = args
        .name
        .clone()
        .unwrap_or_else(|| target.suggested_name.clone());
    let (resolved_profile, profile_server_url) =
        resolve_target_profile(args, &target, profiles, inherited_profile);

    let secret_bundle = SessionSecretBundle {
        headers: target.headers.clone(),
        stdio_env: target.stdio_env.clone(),
        proxy_bearer_token: proxy_token.cloned(),
    };
    let wrote_secret = !secret_bundle.is_empty();
    if wrote_secret {
        let backend = cred_backend
            .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice));
        let encoded = serde_json::to_string(&secret_bundle).map_err(|e| {
            AppError::server(format!("Failed to encode session secrets: {e}"), None)
        })?;
        backend.set_secret(&session_slot(&session_name), &RedactedSecret::new(encoded))?;
    }

    let headers_map: HashMap<String, RedactedSecret> = target.headers.into_iter().collect();
    let env_map: HashMap<String, RedactedSecret> = target.stdio_env.into_iter().collect();
    let frame = BridgeBootstrapFrame {
        session_name: session_name.clone(),
        instance_id: uuid::Uuid::new_v4().to_string(),
        state_dir: ctx.paths.home.clone(),
        target: target.spec,
        headers: headers_map,
        env: env_map,
        profile: resolved_profile,
        profile_server_url,
        credential_provider: None,
        insecure: effective_insecure,
        timeout_secs: ctx.timeout.as_secs().max(1),
        proxy_bind: normalized_proxy.map(str::to_string),
        proxy_bearer_token: proxy_token.cloned(),
        subscriptions: vec![],
        credential_store_choice: Some(ctx.store_choice.clone()),
        config_fingerprint: None,
    };

    let (rec, _, status) =
        match spawn_bridge_with_status(&ctx.paths, &frame, ctx.timeout, None).await {
            Ok(ready) => ready,
            Err(err) => {
                if wrote_secret {
                    let backend = cred_backend.get_or_insert_with(|| {
                        build_credential_backend(ctx.paths.clone(), &ctx.store_choice)
                    });
                    let _ = backend.delete_secret(&session_slot(&session_name));
                }
                return Err(err);
            }
        };
    Ok(collect_connected_summary(ctx, &rec, &status).await)
}

async fn collect_connected_summary(
    ctx: &CommandContext,
    rec: &SessionRecord,
    status: &Value,
) -> Value {
    let (transport, target_display) = format_target(&rec.target);
    let proxy_url = rec.proxy_bind.as_deref().map(format_proxy_url);
    let server_info = &status["serverInfo"];
    let mut summary = json!({
        "name": rec.name,
        "status": "live",
        "transport": transport,
        "target": target_display,
        "protocolVersion": rec.protocol_version,
        "serverInfo": server_info,
        "capabilities": server_info["capabilities"],
        "profile": rec.profile,
        "proxyUrl": proxy_url,
    });
    if ctx
        .output
        .fields
        .as_deref()
        .is_none_or(|fields| fields.is_empty() || fields.iter().any(|field| field == "toolCount"))
    {
        let count = send_session_request(
            &ctx.paths,
            &rec.name,
            true,
            IpcMethod::ListTools,
            ctx.timeout,
            Some(&ctx.store_choice),
        )
        .await
        .ok()
        .and_then(|r| r.data.as_array().map(Vec::len))
        .unwrap_or(0);
        summary["toolCount"] = Value::from(count);
    }
    summary
}

async fn resolve_connect_targets(
    ctx: &CommandContext,
    args: &SessionConnectArgs,
    cli_headers: Vec<(String, RedactedSecret)>,
    normalized_proxy: Option<&str>,
) -> Result<(Vec<LoadedTarget>, bool, Option<String>), AppError> {
    if let Some(raw_registry) = &args.registry {
        let server_name = args.target.as_deref().unwrap_or("").trim();
        let resolved = resolve_registry_connect_target(
            ctx,
            raw_registry,
            server_name,
            false,
            args.profile.as_deref(),
            args.no_profile,
            &cli_headers,
        )
        .await?;
        return Ok((
            vec![resolved.target],
            resolved.effective_insecure,
            resolved.inherited_profile,
        ));
    }
    if let Some((alias, server_name)) = args.target.as_deref().and_then(parse_registry_ref) {
        if args.stdio || args.trust_cwd_config {
            return Err(AppError::usage(
                "`registry:<alias>/<server>` targets cannot be combined with `--stdio` or `--trust-cwd-config`.",
                None,
            ));
        }
        let resolved = resolve_registry_connect_target(
            ctx,
            alias,
            server_name,
            true,
            args.profile.as_deref(),
            args.no_profile,
            &cli_headers,
        )
        .await?;
        return Ok((
            vec![resolved.target],
            resolved.effective_insecure,
            resolved.inherited_profile,
        ));
    }
    let cwd = std::env::current_dir()
        .map_err(|e| AppError::server(format!("Failed to read cwd: {e}"), None))?;
    let loaded = load_connect_targets(
        args.target.as_deref(),
        &cwd,
        &ConfigLoadOptions {
            allow_stdio_in_bulk: args.stdio,
            trust_cwd_config: args.trust_cwd_config,
            cli_headers,
        },
    )?;
    ctx.emit_notices(&loaded.warnings);
    validate_loaded_targets(&loaded.targets, &loaded.warnings, args, normalized_proxy)?;
    Ok((loaded.targets, ctx.insecure, None))
}

pub(super) async fn run_connect(
    ctx: &CommandContext,
    args: SessionConnectArgs,
) -> Result<(), AppError> {
    if ctx.insecure {
        eprintln!(
            "WARNING: TLS certificate verification is disabled (`--insecure`). Do not use in production."
        );
    }
    let cli_headers = parse_cli_headers(&args.headers)?;
    let (normalized_proxy, proxy_token) = resolve_proxy_options(&args)?;
    let (targets, effective_insecure, inherited_profile) =
        resolve_connect_targets(ctx, &args, cli_headers, normalized_proxy.as_deref()).await?;

    let store = SessionStore::new(ctx.paths.clone());
    let profiles = store.load_profiles()?;
    let mut cred_backend: Option<Box<dyn CredentialBackend>> = None;
    let mut results = Vec::new();
    for target in targets {
        results.push(
            connect_single_target(
                ctx,
                &args,
                target,
                &profiles,
                normalized_proxy.as_deref(),
                proxy_token.as_ref(),
                effective_insecure,
                inherited_profile.as_deref(),
                &mut cred_backend,
            )
            .await?,
        );
    }

    if ctx.output.json {
        if results.len() == 1 {
            ctx.emit_json(results.remove(0), CONNECT_FIELDS)?;
        } else {
            ctx.emit_json(Value::Array(results), CONNECT_FIELDS)?;
        }
    } else {
        for item in &results {
            let name = item["name"].as_str().unwrap_or("");
            let proto = item["protocolVersion"].as_str().unwrap_or("unknown");
            let count = item["toolCount"].as_u64().unwrap_or(0);
            println!("Connected session `{name}` [live] (protocol {proto}, {count} tools)");
            if let Some(p) = item["proxyUrl"].as_str() {
                println!("  Proxy: {p}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_proxy_options_brackets_ipv6_loopback() {
        let args = SessionConnectArgs {
            target: None,
            name: None,
            headers: vec![],
            profile: None,
            no_profile: false,
            stdio: false,
            trust_cwd_config: false,
            registry: None,
            proxy: Some("[::1]:8787".into()),
            proxy_bearer_token_stdin: false,
        };
        let (normalized, _) = resolve_proxy_options(&args).expect("IPv6 loopback proxy must parse");
        assert_eq!(normalized.as_deref(), Some("[::1]:8787"));
    }
}
