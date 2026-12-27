use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::IpcMethod;
use crate::cli::SessionAction;
use crate::cli::args::{format_host_port, parse_proxy_bind};
use crate::error::AppError;
use crate::output::format_timestamp;
use crate::storage::credentials::{CredentialBackend, build_credential_backend, session_slot};
use crate::storage::sessions::{
    SessionRecord, SessionStatus, SessionStore, SessionTargetSpec, is_bridge_alive,
};

use super::CommandContext;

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
        SessionAction::Connect(args) => super::session_connect::run_connect(ctx, args).await,
        SessionAction::Ensure(args) => super::session_ensure::run_ensure(ctx, args).await,
        SessionAction::Attach(args) => super::session_attach::run_attach(ctx, args).await,
        SessionAction::List => run_list(ctx),
        SessionAction::Show { name } => run_show(ctx, name).await,
        SessionAction::Ping { name } => run_ping(ctx, name).await,
        SessionAction::Logs(args) => super::session_logs::run_logs(ctx, args).await,
        SessionAction::LogLevel { level, name } => run_log_level(ctx, level, name).await,
        SessionAction::Restart { name } => run_restart(ctx, name).await,
        SessionAction::Close { name, all, yes } => run_close(ctx, name, all, yes).await,
    }
}

fn run_list(ctx: &CommandContext) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let reg = store.load_sessions()?;
    let mut rows = Vec::new();
    for rec in reg.sessions.values() {
        let status = effective_status(rec);
        let (transport, target) = format_target(&rec.target);
        let proxy_url = rec.proxy_bind.as_deref().map(format_proxy_url);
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
    let mut rec = store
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
            if let Ok(latest) = store.load_sessions()
                && let Some(updated) = latest.sessions.get(&session)
            {
                rec = updated.clone();
            }
            res.data.get("serverInfo").cloned().unwrap_or(Value::Null)
        }
        Err(_) => Value::Null,
    };

    let (transport, target) = format_target(&rec.target);
    let proxy_url = rec.proxy_bind.as_deref().map(format_proxy_url);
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

pub(super) async fn wait_for_bridge_exit(lock_path: &Path, max_wait: Duration) {
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        if !is_bridge_alive(lock_path) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_restart(ctx: &CommandContext, name: Option<String>) -> Result<(), AppError> {
    let session = ctx.resolve_session(name.as_deref())?;
    let store = SessionStore::new(ctx.paths.clone());
    let lock_path = store
        .load_sessions()?
        .sessions
        .get(&session)
        .map(|r| r.bridge_lock_path.clone());
    let _ = send_session_request(
        &ctx.paths,
        &session,
        false,
        IpcMethod::Shutdown,
        Duration::from_secs(3),
        Some(&ctx.store_choice),
    )
    .await;
    if let Some(path) = lock_path {
        wait_for_bridge_exit(Path::new(&path), Duration::from_secs(3)).await;
    }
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
            ctx.confirm_interactive(
                "Close all sessions? [y/N]: ",
                "`session close --all` requires confirmation in non-interactive mode.",
                "Re-run with `--yes` to close all sessions.",
                "Aborted closing sessions.",
            )?;
        }
        store.load_sessions()?.sessions.keys().cloned().collect()
    } else {
        vec![ctx.resolve_session(name.as_deref())?]
    };

    let mut cred_backend: Option<Box<dyn CredentialBackend>> = None;
    let mut closed = Vec::new();
    for s in targets {
        let existing = store.load_sessions()?.sessions.get(&s).cloned();
        let had_secrets = existing.as_ref().is_some_and(|r| r.has_session_secrets);
        let _ = send_session_request(
            &ctx.paths,
            &s,
            false,
            IpcMethod::Shutdown,
            Duration::from_secs(3),
            Some(&ctx.store_choice),
        )
        .await;
        if let Some(rec) = existing.as_ref() {
            wait_for_bridge_exit(Path::new(&rec.bridge_lock_path), Duration::from_secs(2)).await;
        }
        if had_secrets {
            let backend = cred_backend.get_or_insert_with(|| {
                build_credential_backend(ctx.paths.clone(), &ctx.store_choice)
            });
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

pub fn format_proxy_url(bind: &str) -> String {
    if let Ok(spec) = parse_proxy_bind(bind) {
        format!("http://{}/mcp", format_host_port(&spec.host, spec.port))
    } else {
        format!("http://{bind}/mcp")
    }
}

pub fn format_target(spec: &SessionTargetSpec) -> (&'static str, String) {
    match spec {
        SessionTargetSpec::Http { url } => ("http", url.clone()),
        SessionTargetSpec::Stdio { command, args, .. } => {
            if args.is_empty() {
                ("stdio", command.clone())
            } else {
                ("stdio", format!("{command} {}", args.join(" ")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::format_proxy_url;

    #[test]
    fn format_proxy_url_brackets_ipv6_hosts() {
        assert_eq!(
            format_proxy_url("127.0.0.1:8787"),
            "http://127.0.0.1:8787/mcp"
        );
        assert_eq!(format_proxy_url("[::1]:8787"), "http://[::1]:8787/mcp");
        assert_eq!(format_proxy_url("::1:8787"), "http://[::1]:8787/mcp");
    }
}
