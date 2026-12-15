use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::auth::canonical_profile_key;
use crate::bridge::client::{send_session_request, spawn_bridge_detached};
use crate::bridge::protocol::{BridgeBootstrapFrame, IpcMethod};
use crate::cli::args::parse_proxy_bind;
use crate::cli::{SessionAction, SessionConnectArgs};
use crate::config::{ConfigLoadOptions, load_connect_targets, parse_cli_headers};
use crate::error::{AppError, RedactedSecret};
use crate::output::format_timestamp;
use crate::storage::credentials::{SessionSecretBundle, build_credential_backend, session_slot};
use crate::storage::sessions::{
    SessionRecord, SessionStatus, SessionStore, SessionTargetSpec, is_bridge_alive,
};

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

const LIST_FIELDS: &[&str] = &[
    "name",
    "status",
    "transport",
    "target",
    "protocolVersion",
    "profile",
    "proxyUrl",
    "lastSeenAt",
];

pub async fn run(ctx: &CommandContext, action: SessionAction) -> Result<(), AppError> {
    match action {
        SessionAction::Connect(args) => run_connect(ctx, args).await,
        SessionAction::List => run_list(ctx),
        SessionAction::Show { name } => run_show(ctx, name).await,
        SessionAction::Ping { name } => run_ping(ctx, name).await,
        SessionAction::Logs(args) => super::session_logs::run_logs(ctx, args).await,
        SessionAction::LogLevel { level, name } => run_log_level(ctx, level, name).await,
        SessionAction::Restart { name } => run_restart(ctx, name).await,
        SessionAction::Close { name, all, yes } => run_close(ctx, name, all, yes).await,
    }
}

async fn run_connect(ctx: &CommandContext, args: SessionConnectArgs) -> Result<(), AppError> {
    if ctx.insecure {
        eprintln!(
            "WARNING: TLS certificate verification is disabled (`--insecure`). Do not use in production."
        );
    }
    let cli_headers = parse_cli_headers(&args.headers)?;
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
        std::env::var("TEA_MCP_PROXY_BEARER_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(RedactedSecret::new)
    };

    let normalized_proxy = if let Some(raw_proxy) = &args.proxy {
        let spec = parse_proxy_bind(raw_proxy)?;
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
        Some(format!("{}:{}", spec.host, spec.port))
    } else {
        None
    };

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

    if loaded.targets.is_empty() {
        let untrusted_blocked = loaded
            .warnings
            .iter()
            .any(|w| w.contains("untrusted cwd config"));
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
    if loaded.targets.len() > 1 && args.name.is_some() {
        return Err(AppError::usage(
            "`--name` cannot be used when connecting multiple targets at once.",
            Some("Select a single entry with `<config.json>:<entry>` or omit `--name`.".into()),
        ));
    }
    if loaded.targets.len() > 1 && normalized_proxy.is_some() {
        return Err(AppError::usage(
            "`--proxy` cannot be used when connecting multiple targets at once.",
            Some("Connect a single target when enabling `--proxy`.".into()),
        ));
    }

    let store = SessionStore::new(ctx.paths.clone());
    let profiles = store.load_profiles()?;
    let mut results = Vec::new();

    for target in loaded.targets {
        let session_name = args
            .name
            .clone()
            .unwrap_or_else(|| target.suggested_name.clone());

        let (resolved_profile, profile_server_url) = if args.no_profile {
            (None, None)
        } else if let SessionTargetSpec::Http { url } = &target.spec {
            if let Some(p) = &args.profile {
                (Some(p.clone()), Some(url.clone()))
            } else if let Ok(key) = canonical_profile_key(url, "default")
                && profiles.profiles.contains_key(&key)
            {
                (Some("default".to_string()), Some(url.clone()))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let secret_bundle = SessionSecretBundle {
            headers: target.headers.clone(),
            stdio_env: target.stdio_env.clone(),
            proxy_bearer_token: proxy_token.clone(),
        };
        let wrote_secret = !secret_bundle.is_empty();
        if wrote_secret {
            let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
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
            target: target.spec.clone(),
            headers: headers_map,
            env: env_map,
            profile: resolved_profile,
            profile_server_url,
            insecure: ctx.insecure,
            timeout_secs: ctx.timeout.as_secs().max(5),
            proxy_bind: normalized_proxy.clone(),
            proxy_bearer_token: proxy_token.clone(),
            subscriptions: vec![],
            credential_store_choice: Some(ctx.store_choice.clone()),
        };

        let (rec, _pid) = match spawn_bridge_detached(&ctx.paths, &frame, ctx.timeout).await {
            Ok(pair) => pair,
            Err(err) => {
                if wrote_secret {
                    let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
                    let _ = backend.delete_secret(&session_slot(&session_name));
                }
                return Err(err);
            }
        };
        let status_res = send_session_request(
            &ctx.paths,
            &rec.name,
            true,
            IpcMethod::Status,
            ctx.timeout,
            Some(&ctx.store_choice),
        )
        .await
        .ok();
        let tools_count = send_session_request(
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

        let (transport, target_display) = format_target(&rec.target);
        let proxy_url = rec.proxy_bind.as_ref().map(|b| format!("http://{b}/mcp"));
        let server_info = status_res
            .as_ref()
            .and_then(|r| r.data.get("serverInfo").cloned())
            .unwrap_or(Value::Null);
        let capabilities = server_info
            .get("capabilities")
            .cloned()
            .unwrap_or(Value::Null);

        results.push(json!({
            "name": rec.name,
            "status": "live",
            "transport": transport,
            "target": target_display,
            "protocolVersion": rec.protocol_version,
            "serverInfo": server_info,
            "capabilities": capabilities,
            "profile": rec.profile,
            "proxyUrl": proxy_url,
            "toolCount": tools_count,
        }));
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

fn run_list(ctx: &CommandContext) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let reg = store.load_sessions()?;
    let mut rows = Vec::new();
    for rec in reg.sessions.values() {
        let status = effective_status(rec);
        let (transport, target) = format_target(&rec.target);
        let proxy_url = rec.proxy_bind.as_ref().map(|b| format!("http://{b}/mcp"));
        rows.push(json!({
            "name": rec.name,
            "status": status,
            "transport": transport,
            "target": target,
            "protocolVersion": rec.protocol_version,
            "profile": rec.profile,
            "proxyUrl": proxy_url,
            "lastSeenAt": format_timestamp(rec.last_seen_at, ctx.output.is_tty),
        }));
    }

    if ctx.output.json {
        ctx.emit_json(Value::Array(rows), LIST_FIELDS)?;
    } else if rows.is_empty() {
        println!("No sessions. Connect one with `tea-mcp session connect <target>`.");
    } else {
        for r in &rows {
            println!(
                "{} [{}] {} ({}) {}",
                r["name"].as_str().unwrap_or(""),
                r["status"].as_str().unwrap_or(""),
                r["target"].as_str().unwrap_or(""),
                r["protocolVersion"].as_str().unwrap_or("unknown"),
                r["lastSeenAt"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

async fn run_show(ctx: &CommandContext, name: Option<String>) -> Result<(), AppError> {
    let session = ctx.resolve_session(name.as_deref())?;
    let store = SessionStore::new(ctx.paths.clone());
    let rec = store
        .load_sessions()?
        .sessions
        .get(&session)
        .cloned()
        .ok_or_else(|| AppError::not_found(format!("Session `{session}` not found."), None))?;

    let live_info = send_session_request(
        &ctx.paths,
        &session,
        true,
        IpcMethod::Status,
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await;
    let server_info = match &live_info {
        Ok(res) => {
            ctx.emit_notices(&res.stderr_notices);
            res.data.get("serverInfo").cloned().unwrap_or(Value::Null)
        }
        Err(_) => Value::Null,
    };

    let (transport, target) = format_target(&rec.target);
    let proxy_url = rec.proxy_bind.as_ref().map(|b| format!("http://{b}/mcp"));
    let data = json!({
        "name": rec.name,
        "status": effective_status(&rec),
        "transport": transport,
        "target": target,
        "protocolVersion": rec.protocol_version,
        "serverInfo": server_info,
        "capabilities": server_info.get("capabilities").cloned().unwrap_or(Value::Null),
        "profile": rec.profile,
        "proxyUrl": proxy_url,
        "subscriptions": rec.subscriptions,
        "lastSeenAt": format_timestamp(rec.last_seen_at, ctx.output.is_tty),
    });

    if ctx.output.json {
        ctx.emit_json(
            data,
            &[
                "name",
                "status",
                "transport",
                "target",
                "protocolVersion",
                "serverInfo",
                "capabilities",
                "profile",
                "proxyUrl",
                "subscriptions",
                "lastSeenAt",
            ],
        )?;
    } else {
        println!(
            "Session: {} [{}]\nTarget:  {} ({})\nProto:   {}",
            data["name"].as_str().unwrap_or(""),
            data["status"].as_str().unwrap_or(""),
            data["target"].as_str().unwrap_or(""),
            data["transport"].as_str().unwrap_or(""),
            data["protocolVersion"].as_str().unwrap_or("unknown"),
        );
        if let Some(p) = data["proxyUrl"].as_str() {
            println!("Proxy:   {p}");
        }
    }
    Ok(())
}

async fn run_ping(ctx: &CommandContext, name: Option<String>) -> Result<(), AppError> {
    let session = ctx.resolve_session(name.as_deref())?;
    let res = send_session_request(
        &ctx.paths,
        &session,
        true,
        IpcMethod::Ping,
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(res.data, &["session", "protocolVersion", "rttMs"])?;
    } else {
        println!(
            "Session `{}` OK ({} ms, protocol {})",
            session,
            res.data["rttMs"].as_u64().unwrap_or(0),
            res.data["protocolVersion"].as_str().unwrap_or("unknown"),
        );
    }
    Ok(())
}

async fn run_log_level(
    ctx: &CommandContext,
    level: String,
    name: Option<String>,
) -> Result<(), AppError> {
    let session = ctx.resolve_session(name.as_deref())?;
    let res = send_session_request(
        &ctx.paths,
        &session,
        true,
        IpcMethod::SetLogLevel {
            level: level.clone(),
        },
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(res.data, &["level"])?;
    } else {
        println!("Set log level for `{session}` to `{level}`.");
    }
    Ok(())
}

async fn run_restart(ctx: &CommandContext, name: Option<String>) -> Result<(), AppError> {
    let session = ctx.resolve_session(name.as_deref())?;
    let _ = send_session_request(
        &ctx.paths,
        &session,
        false,
        IpcMethod::Shutdown,
        Duration::from_secs(3),
        Some(&ctx.store_choice),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Trigger clean respawn with idempotent Status
    let res = send_session_request(
        &ctx.paths,
        &session,
        true,
        IpcMethod::Status,
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(
            res.data,
            &[
                "session",
                "instanceId",
                "protocolVersion",
                "serverInfo",
                "proxyBind",
            ],
        )?;
    } else {
        println!("Restarted session `{session}` [live].");
    }
    Ok(())
}

async fn run_close(
    ctx: &CommandContext,
    name: Option<String>,
    all: bool,
    yes: bool,
) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let targets: Vec<String> = if all {
        if !yes {
            if !ctx.prompt_gate.allow_interactive() {
                return Err(AppError::usage(
                    "`session close --all` requires confirmation in non-interactive mode.",
                    Some("Re-run with `--yes` to close all sessions.".into()),
                ));
            }
            eprint!("Close all sessions? [y/N]: ");
            let _ = io::stderr().flush();
            let mut answer = String::new();
            let _ = io::stdin().read_line(&mut answer);
            if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                return Err(AppError::cancelled("Aborted closing sessions."));
            }
        }
        store.load_sessions()?.sessions.keys().cloned().collect()
    } else {
        vec![ctx.resolve_session(name.as_deref())?]
    };

    let mut closed = Vec::new();
    for s in targets {
        let had_secrets = store
            .load_sessions()?
            .sessions
            .get(&s)
            .is_some_and(|r| r.has_session_secrets);
        let _ = send_session_request(
            &ctx.paths,
            &s,
            false,
            IpcMethod::Shutdown,
            Duration::from_secs(3),
            Some(&ctx.store_choice),
        )
        .await;
        if had_secrets {
            let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
            if let Err(err) = backend.delete_secret(&session_slot(&s)) {
                eprintln!(
                    "WARNING: Failed to remove stored secrets for session `{s}`: {}",
                    err.message
                );
            }
        }
        store.update_sessions(|reg| {
            reg.sessions.remove(&s);
            Ok(())
        })?;
        closed.push(s);
    }

    if ctx.output.json {
        ctx.emit_json(json!({ "closed": closed }), &["closed"])?;
    } else {
        println!("Closed {} session(s).", closed.len());
    }
    Ok(())
}

pub fn effective_status(rec: &SessionRecord) -> &'static str {
    if rec.status == SessionStatus::Closed {
        return "closed";
    }
    if is_bridge_alive(Path::new(&rec.bridge_lock_path)) {
        "live"
    } else {
        "crashed"
    }
}

pub fn format_target(spec: &SessionTargetSpec) -> (&'static str, String) {
    match spec {
        SessionTargetSpec::Http { url } => ("http", url.clone()),
        SessionTargetSpec::Stdio { command, args } => {
            if args.is_empty() {
                ("stdio", command.clone())
            } else {
                ("stdio", format!("{command} {}", args.join(" ")))
            }
        }
    }
}
