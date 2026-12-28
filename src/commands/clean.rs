use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Duration;

use serde_json::json;

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::IpcMethod;
use crate::cli::CleanArgs;
use crate::cli::args::CredentialStoreChoice;
use crate::error::AppError;
use crate::storage::credentials::{
    CredentialBackend, auth_slot, build_credential_backend, remove_keychain_vault, session_slot,
};
use crate::storage::providers::ProviderStore;
use crate::storage::registries::RegistryStore;
use crate::storage::sessions::{SessionRecord, SessionStore, is_bridge_alive};

use super::CommandContext;
use super::session::wait_for_bridge_exit;

const CLEAN_FIELDS: &[&str] = &[
    "dryRun",
    "removedBridges",
    "removedSessions",
    "removedProfiles",
    "removedLogs",
    "removedRegistries",
    "removedProviders",
];

fn confirm_destructive_clean(ctx: &CommandContext, args: &CleanArgs) -> Result<(), AppError> {
    if args.dry_run || args.yes {
        return Ok(());
    }
    ctx.confirm_interactive(
        "Proceed with destructive cleanup? [y/N]: ",
        "Destructive `clean` requires confirmation in non-interactive mode.",
        "Preview with `--dry-run` or re-run with `--yes`.",
        "Aborted clean.",
    )
}

async fn shutdown_and_clean_session(
    ctx: &CommandContext,
    rec: &SessionRecord,
    removed_bridges: &mut Vec<String>,
    cred_backend: &mut Option<Box<dyn CredentialBackend>>,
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
    wait_for_bridge_exit(Path::new(&rec.bridge_lock_path), Duration::from_secs(2)).await;
    if rec.has_session_secrets {
        let backend = cred_backend
            .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice));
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
    cred_backend: &mut Option<Box<dyn CredentialBackend>>,
) -> Result<(), AppError> {
    // MUST shut down Bridges BEFORE deleting socket files!
    for rec in sessions.values() {
        removed_sessions.push(rec.name.clone());
        if !dry_run {
            shutdown_and_clean_session(ctx, rec, removed_bridges, cred_backend).await;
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
    cred_backend: &mut Option<Box<dyn CredentialBackend>>,
) -> Result<Vec<String>, AppError> {
    let mut removed = Vec::new();
    for key in profile_keys {
        removed.push(key.clone());
        if !dry_run {
            let backend = cred_backend.get_or_insert_with(|| {
                build_credential_backend(ctx.paths.clone(), &ctx.store_choice)
            });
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

fn clean_registries(ctx: &CommandContext, dry_run: bool) -> Result<Vec<String>, AppError> {
    let store = RegistryStore::new(ctx.paths.clone());
    match store.load() {
        Ok(cfg) => {
            let removed: Vec<String> = cfg.registries.keys().cloned().collect();
            if !dry_run && !removed.is_empty() {
                store.reset()?;
            }
            Ok(removed)
        }
        Err(_) if ctx.paths.registries_file().exists() => {
            if !dry_run {
                store.reset()?;
            }
            Ok(vec!["<corrupted registries.json>".to_string()])
        }
        Err(err) => Err(err),
    }
}

fn clean_providers(ctx: &CommandContext, dry_run: bool) -> Result<Vec<String>, AppError> {
    let store = ProviderStore::new(ctx.paths.clone());
    match store.load() {
        Ok(cfg) => {
            let removed: Vec<String> = cfg.providers.keys().cloned().collect();
            if !dry_run && !removed.is_empty() {
                store.reset()?;
            }
            Ok(removed)
        }
        Err(_) if ctx.paths.providers_file().exists() => {
            if !dry_run {
                store.reset()?;
            }
            Ok(vec!["<corrupted credential-providers.json>".to_string()])
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_clean_summary(
    ctx: &CommandContext,
    dry_run: bool,
    removed_bridges: Vec<String>,
    removed_sessions: Vec<String>,
    removed_profiles: Vec<String>,
    removed_logs: Vec<String>,
    removed_registries: Vec<String>,
    removed_providers: Vec<String>,
) -> Result<(), AppError> {
    let summary = json!({
        "dryRun": dry_run,
        "removedBridges": removed_bridges,
        "removedSessions": removed_sessions,
        "removedProfiles": removed_profiles,
        "removedLogs": removed_logs,
        "removedRegistries": removed_registries,
        "removedProviders": removed_providers,
    });
    if ctx.output.json {
        ctx.emit_json(summary, CLEAN_FIELDS)?;
    } else {
        let verb = if dry_run { "Would remove" } else { "Removed" };
        println!(
            "{verb}: {} bridge file(s), {} session(s), {} auth profile(s), {} log file(s), {} registry source(s), {} credential provider(s).",
            summary["removedBridges"].as_array().map_or(0, Vec::len),
            summary["removedSessions"].as_array().map_or(0, Vec::len),
            summary["removedProfiles"].as_array().map_or(0, Vec::len),
            summary["removedLogs"].as_array().map_or(0, Vec::len),
            summary["removedRegistries"].as_array().map_or(0, Vec::len),
            summary["removedProviders"].as_array().map_or(0, Vec::len),
        );
    }
    Ok(())
}

fn clean_optional_config_stores(
    ctx: &CommandContext,
    args: &CleanArgs,
    clean_sessions: bool,
    clean_auth: bool,
) -> Result<(Vec<String>, Vec<String>), AppError> {
    if clean_sessions
        && clean_auth
        && !args.dry_run
        && matches!(ctx.store_choice, CredentialStoreChoice::Keychain)
    {
        // Recover cleanly under lock if an orphaned keychain-vault.enc remains after the OS keychain master key was removed.
        remove_keychain_vault(&ctx.paths)?;
    }
    let removed_registries = if args.registries {
        clean_registries(ctx, args.dry_run)?
    } else {
        Vec::new()
    };
    let removed_providers = if args.providers {
        clean_providers(ctx, args.dry_run)?
    } else {
        Vec::new()
    };
    Ok((removed_registries, removed_providers))
}

pub async fn run_clean(ctx: &CommandContext, args: CleanArgs) -> Result<(), AppError> {
    let clean_sessions = args.all || args.sessions;
    let clean_auth = args.all || args.auth;
    let clean_logs = args.all || args.logs;
    if clean_sessions || clean_auth || clean_logs || args.registries || args.providers {
        confirm_destructive_clean(ctx, &args)?;
    }

    let store = SessionStore::new(ctx.paths.clone());
    let sessions_reg = store.load_sessions()?;
    let profiles_reg = store.load_profiles()?;

    let mut cred_backend: Option<Box<dyn CredentialBackend>> = None;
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
            &mut cred_backend,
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
            &mut cred_backend,
        )?
    } else {
        Vec::new()
    };
    let (removed_registries, removed_providers) =
        clean_optional_config_stores(ctx, &args, clean_sessions, clean_auth)?;

    emit_clean_summary(
        ctx,
        args.dry_run,
        removed_bridges,
        removed_sessions,
        removed_profiles,
        removed_logs,
        removed_registries,
        removed_providers,
    )
}
