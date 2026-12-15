use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use serde_json::json;

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::IpcMethod;
use crate::cli::CleanArgs;
use crate::error::AppError;
use crate::storage::credentials::{auth_slot, build_credential_backend, session_slot};
use crate::storage::sessions::{SessionRecord, SessionStore, is_bridge_alive};

use super::CommandContext;

const CLEAN_FIELDS: &[&str] = &[
    "dryRun",
    "removedBridges",
    "removedSessions",
    "removedProfiles",
    "removedLogs",
];

fn confirm_destructive_clean(ctx: &CommandContext, args: &CleanArgs) -> Result<(), AppError> {
    if args.dry_run || args.yes {
        return Ok(());
    }
    if !ctx.prompt_gate.allow_interactive() {
        return Err(AppError::usage(
            "Destructive `clean` requires confirmation in non-interactive mode.",
            Some("Preview with `--dry-run` or re-run with `--yes`.".into()),
        ));
    }
    eprint!("Proceed with destructive cleanup? [y/N]: ");
    let _ = io::stderr().flush();
    let mut ans = String::new();
    let _ = io::stdin().read_line(&mut ans);
    if !matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(AppError::cancelled("Aborted clean."));
    }
    Ok(())
}

async fn shutdown_and_clean_session(
    ctx: &CommandContext,
    rec: &SessionRecord,
    removed_bridges: &mut Vec<String>,
) {
    let _ = send_session_request(
        &ctx.paths,
        &rec.name,
        false,
        IpcMethod::Shutdown,
        Duration::from_secs(2),
        Some(&ctx.store_choice),
    )
    .await;
    let lock_path = Path::new(&rec.bridge_lock_path);
    for _ in 0..20 {
        if !is_bridge_alive(lock_path) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if rec.has_session_secrets {
        let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
        if let Err(err) = backend.delete_secret(&session_slot(&rec.name)) {
            eprintln!(
                "WARNING: Failed to remove stored secrets for session `{}`: {}",
                rec.name, err.message
            );
        }
    }
    #[cfg(not(windows))]
    {
        let ep = Path::new(&rec.ipc_endpoint);
        if ep.exists() && !ep.starts_with(ctx.paths.bridges_dir()) {
            removed_bridges.push(rec.ipc_endpoint.clone());
            let _ = std::fs::remove_file(ep);
        }
    }
    #[cfg(windows)]
    let _ = removed_bridges;
}

async fn clean_sessions_step(
    ctx: &CommandContext,
    store: &SessionStore,
    sessions: &BTreeMap<String, SessionRecord>,
    dry_run: bool,
    removed_sessions: &mut Vec<String>,
    removed_bridges: &mut Vec<String>,
) -> Result<(), AppError> {
    // MUST shut down Bridges BEFORE deleting socket files!
    for rec in sessions.values() {
        removed_sessions.push(rec.name.clone());
        if !dry_run {
            shutdown_and_clean_session(ctx, rec, removed_bridges).await;
        }
    }
    if !dry_run {
        store.update_sessions(|reg| {
            reg.sessions.clear();
            Ok(())
        })?;
    }
    Ok(())
}

fn collect_live_artifacts(
    ctx: &CommandContext,
    sessions: &BTreeMap<String, SessionRecord>,
    clean_sessions: bool,
) -> (HashSet<String>, HashSet<String>) {
    let mut live_bridges = HashSet::new();
    let mut live_logs = HashSet::new();
    if clean_sessions {
        return (live_bridges, live_logs);
    }
    for rec in sessions.values() {
        if is_bridge_alive(Path::new(&rec.bridge_lock_path)) {
            live_bridges.insert(rec.bridge_lock_path.clone());
            live_bridges.insert(rec.ipc_endpoint.clone());
            if let Ok(canon) = std::fs::canonicalize(&rec.bridge_lock_path) {
                live_bridges.insert(canon.to_string_lossy().into_owned());
            }
            if let Ok(canon) = std::fs::canonicalize(&rec.ipc_endpoint) {
                live_bridges.insert(canon.to_string_lossy().into_owned());
            }
            live_logs.insert(
                ctx.paths
                    .session_log_file(&rec.name)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    (live_bridges, live_logs)
}

fn clean_bridge_files(
    ctx: &CommandContext,
    live_artifacts: &HashSet<String>,
    clean_sessions: bool,
    dry_run: bool,
    removed_bridges: &mut Vec<String>,
) {
    let Ok(entries) = std::fs::read_dir(ctx.paths.bridges_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let p_str = p.to_string_lossy().into_owned();
        let p_canon = std::fs::canonicalize(&p)
            .ok()
            .map(|c| c.to_string_lossy().into_owned());
        let is_live = live_artifacts.contains(&p_str)
            || p_canon
                .as_deref()
                .is_some_and(|c| live_artifacts.contains(c));
        if clean_sessions || (!is_live && !is_bridge_alive(&p)) {
            removed_bridges.push(p_str);
            if !dry_run {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

fn clean_log_files(
    ctx: &CommandContext,
    live_logs: &HashSet<String>,
    clean_logs: bool,
    dry_run: bool,
) -> Vec<String> {
    let mut removed = Vec::new();
    let Ok(entries) = std::fs::read_dir(ctx.paths.logs_dir()) else {
        return removed;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let p_str = p.to_string_lossy().into_owned();
        if clean_logs || !live_logs.contains(&p_str) {
            removed.push(p_str);
            if !dry_run {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    removed
}

fn clean_auth_profiles(
    ctx: &CommandContext,
    store: &SessionStore,
    profile_keys: impl Iterator<Item = String>,
    dry_run: bool,
) -> Result<Vec<String>, AppError> {
    let mut removed = Vec::new();
    for key in profile_keys {
        removed.push(key.clone());
        if !dry_run {
            let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
            if let Err(err) = backend.delete_secret(&auth_slot(&key)) {
                eprintln!(
                    "WARNING: Failed to remove stored credentials for profile `{key}`: {}",
                    err.message
                );
            }
        }
    }
    if !dry_run {
        store.update_profiles(|reg| {
            reg.profiles.clear();
            Ok(())
        })?;
    }
    Ok(removed)
}

pub async fn run_clean(ctx: &CommandContext, args: CleanArgs) -> Result<(), AppError> {
    let clean_sessions = args.all || args.sessions;
    let clean_auth = args.all || args.auth;
    let clean_logs = args.all || args.logs;
    if clean_sessions || clean_auth || clean_logs {
        confirm_destructive_clean(ctx, &args)?;
    }

    let store = SessionStore::new(ctx.paths.clone());
    let sessions_reg = store.load_sessions()?;
    let profiles_reg = store.load_profiles()?;

    let mut removed_bridges = Vec::new();
    let mut removed_sessions = Vec::new();
    if clean_sessions {
        clean_sessions_step(
            ctx,
            &store,
            &sessions_reg.sessions,
            args.dry_run,
            &mut removed_sessions,
            &mut removed_bridges,
        )
        .await?;
    }

    let (live_bridges, live_logs) =
        collect_live_artifacts(ctx, &sessions_reg.sessions, clean_sessions);
    clean_bridge_files(
        ctx,
        &live_bridges,
        clean_sessions,
        args.dry_run,
        &mut removed_bridges,
    );
    let removed_logs = clean_log_files(ctx, &live_logs, clean_logs, args.dry_run);
    let removed_profiles = if clean_auth {
        clean_auth_profiles(
            ctx,
            &store,
            profiles_reg.profiles.keys().cloned(),
            args.dry_run,
        )?
    } else {
        Vec::new()
    };

    let summary = json!({
        "dryRun": args.dry_run,
        "removedBridges": removed_bridges,
        "removedSessions": removed_sessions,
        "removedProfiles": removed_profiles,
        "removedLogs": removed_logs,
    });
    if ctx.output.json {
        ctx.emit_json(summary, CLEAN_FIELDS)?;
    } else {
        let verb = if args.dry_run {
            "Would remove"
        } else {
            "Removed"
        };
        println!(
            "{verb}: {} bridge file(s), {} session(s), {} auth profile(s), {} log file(s).",
            removed_bridges.len(),
            removed_sessions.len(),
            removed_profiles.len(),
            removed_logs.len()
        );
    }
    Ok(())
}
