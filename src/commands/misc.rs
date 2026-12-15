use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use clap::CommandFactory;
use clap_complete::Shell;
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::IpcMethod;
use crate::cli::{CleanArgs, Cli, GrepArgs};
use crate::error::{AppError, ExitStatus};
use crate::output::format_timestamp;
use crate::storage::credentials::{auth_slot, build_credential_backend, session_slot};
use crate::storage::sessions::{SessionStatus, SessionStore, is_bridge_alive};

use super::CommandContext;
use super::auth::profile_to_json;
use super::session::{effective_status, format_target};

const GREP_FIELDS: &[&str] = &["session", "tools", "instructions", "resources", "prompts"];
const CLEAN_FIELDS: &[&str] = &[
    "dryRun",
    "removedBridges",
    "removedSessions",
    "removedProfiles",
    "removedLogs",
];

pub fn run_overview(ctx: &CommandContext) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let sessions_reg = store.load_sessions()?;
    let profiles_reg = store.load_profiles()?;

    let sessions: Vec<Value> = sessions_reg
        .sessions
        .values()
        .map(|rec| {
            let (transport, target) = format_target(&rec.target);
            json!({
                "name": rec.name,
                "status": effective_status(rec),
                "transport": transport,
                "target": target,
                "protocolVersion": rec.protocol_version,
                "lastSeenAt": format_timestamp(rec.last_seen_at, ctx.output.is_tty),
            })
        })
        .collect();
    let auth: Vec<Value> = profiles_reg
        .profiles
        .values()
        .map(|m| profile_to_json(m, ctx.output.is_tty))
        .collect();

    if ctx.output.json {
        ctx.emit_json(
            json!({ "sessions": sessions, "auth": auth }),
            &["sessions", "auth"],
        )?;
    } else {
        println!("Sessions ({}):", sessions.len());
        if sessions.is_empty() {
            println!("  (none)  Run `tea-mcp session connect <target>`");
        } else {
            for s in &sessions {
                println!(
                    "  {} [{}] {}",
                    s["name"].as_str().unwrap_or(""),
                    s["status"].as_str().unwrap_or(""),
                    s["target"].as_str().unwrap_or("")
                );
            }
        }
        println!("Auth profiles ({}):", auth.len());
        if auth.is_empty() {
            println!("  (none)");
        } else {
            for a in &auth {
                println!(
                    "  {} ({})",
                    a["serverUrl"].as_str().unwrap_or(""),
                    a["profile"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(())
}

pub async fn run_grep(ctx: &CommandContext, args: GrepArgs) -> Result<ExitCode, AppError> {
    let matcher = build_matcher(&args.pattern, args.regex, args.case_sensitive)?;
    let any_filter = args.tools || args.instructions || args.resources || args.prompts;
    let search_tools = !any_filter || args.tools;
    let search_instructions = !any_filter || args.instructions;
    let search_resources = !any_filter || args.resources;
    let search_prompts = !any_filter || args.prompts;

    let store = SessionStore::new(ctx.paths.clone());
    let reg = store.load_sessions()?;
    let target_sessions: Vec<String> = if let Some(s) = &ctx.session_flag {
        vec![s.clone()]
    } else {
        reg.sessions
            .values()
            .filter(|r| r.status != SessionStatus::Closed)
            .map(|r| r.name.clone())
            .collect()
    };

    let mut join_set = JoinSet::new();
    for s in target_sessions {
        let paths = ctx.paths.clone();
        let timeout = ctx.timeout;
        let store_choice = ctx.store_choice.clone();
        let m = matcher.clone();
        join_set.spawn(async move {
            let mut matched_tools = Vec::new();
            let mut matched_instructions = Vec::new();
            let mut matched_resources = Vec::new();
            let mut matched_prompts = Vec::new();

            if search_tools
                && let Ok(res) = send_session_request(
                    &paths,
                    &s,
                    true,
                    IpcMethod::ListTools,
                    timeout,
                    Some(&store_choice),
                )
                .await
            {
                for t in res.data.as_array().cloned().unwrap_or_default() {
                    let hay = format!(
                        "{} {}",
                        t["name"].as_str().unwrap_or(""),
                        t["description"].as_str().unwrap_or("")
                    );
                    if m.is_match(&hay) {
                        matched_tools.push(json!({
                            "name": t["name"],
                            "description": t["description"],
                        }));
                    }
                }
            }

            if search_instructions
                && let Ok(res) = send_session_request(
                    &paths,
                    &s,
                    true,
                    IpcMethod::Status,
                    timeout,
                    Some(&store_choice),
                )
                .await
                && let Some(inst) = res
                    .data
                    .get("serverInfo")
                    .and_then(|v| v.get("instructions"))
                    .and_then(|v| v.as_str())
                && m.is_match(inst)
            {
                matched_instructions.push(Value::String(inst.to_string()));
            }

            if search_resources
                && let Ok(res) = send_session_request(
                    &paths,
                    &s,
                    true,
                    IpcMethod::ListResources,
                    timeout,
                    Some(&store_choice),
                )
                .await
            {
                for r in res.data.as_array().cloned().unwrap_or_default() {
                    let hay = format!(
                        "{} {} {}",
                        r["uri"].as_str().unwrap_or(""),
                        r["name"].as_str().unwrap_or(""),
                        r["description"].as_str().unwrap_or("")
                    );
                    if m.is_match(&hay) {
                        matched_resources.push(r);
                    }
                }
            }

            if search_prompts
                && let Ok(res) = send_session_request(
                    &paths,
                    &s,
                    true,
                    IpcMethod::ListPrompts,
                    timeout,
                    Some(&store_choice),
                )
                .await
            {
                for p in res.data.as_array().cloned().unwrap_or_default() {
                    let hay = format!(
                        "{} {}",
                        p["name"].as_str().unwrap_or(""),
                        p["description"].as_str().unwrap_or("")
                    );
                    if m.is_match(&hay) {
                        matched_prompts.push(p);
                    }
                }
            }

            let count = matched_tools.len()
                + matched_instructions.len()
                + matched_resources.len()
                + matched_prompts.len();
            if count > 0 {
                Some(json!({
                    "session": s,
                    "tools": matched_tools,
                    "instructions": matched_instructions,
                    "resources": matched_resources,
                    "prompts": matched_prompts,
                }))
            } else {
                None
            }
        });
    }

    let mut matches = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok(Some(item)) = joined {
            matches.push(item);
        }
    }
    matches.sort_by(|a, b| a["session"].as_str().cmp(&b["session"].as_str()));
    if let Some(limit) = args.max_results {
        matches.truncate(limit);
    }

    if matches.is_empty() {
        if ctx.output.json {
            ctx.emit_json(Value::Array(vec![]), GREP_FIELDS)?;
        }
        return Ok(ExitCode::from(ExitStatus::NotFound.as_u8()));
    }

    if ctx.output.json {
        ctx.emit_json(Value::Array(matches), GREP_FIELDS)?;
    } else {
        for m in &matches {
            let s = m["session"].as_str().unwrap_or("");
            for t in m["tools"].as_array().cloned().unwrap_or_default() {
                println!(
                    "[{s}] tool: {} - {}",
                    t["name"].as_str().unwrap_or(""),
                    t["description"].as_str().unwrap_or("")
                );
            }
            for i in m["instructions"].as_array().cloned().unwrap_or_default() {
                if let Some(txt) = i.as_str() {
                    println!("[{s}] instructions: {txt}");
                }
            }
            for r in m["resources"].as_array().cloned().unwrap_or_default() {
                println!("[{s}] resource: {}", r["uri"].as_str().unwrap_or(""));
            }
            for p in m["prompts"].as_array().cloned().unwrap_or_default() {
                println!("[{s}] prompt: {}", p["name"].as_str().unwrap_or(""));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_clean(ctx: &CommandContext, args: CleanArgs) -> Result<(), AppError> {
    let clean_sessions = args.all || args.sessions;
    let clean_auth = args.all || args.auth;
    let clean_logs = args.all || args.logs;
    let destructive = clean_sessions || clean_auth || clean_logs;

    if destructive && !args.dry_run && !args.yes {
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
    }

    let store = SessionStore::new(ctx.paths.clone());
    let sessions_reg = store.load_sessions()?;
    let profiles_reg = store.load_profiles()?;

    let mut removed_bridges = Vec::new();
    let mut removed_sessions = Vec::new();
    let mut removed_profiles = Vec::new();
    let mut removed_logs = Vec::new();

    // 1. Sessions (--sessions / --all): MUST shut down Bridges BEFORE deleting socket files!
    if clean_sessions {
        for rec in sessions_reg.sessions.values() {
            removed_sessions.push(rec.name.clone());
            if !args.dry_run {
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
            }
        }
        if !args.dry_run {
            store.update_sessions(|reg| {
                reg.sessions.clear();
                Ok(())
            })?;
        }
    }

    // Identify remaining live session artifacts (BOTH .lock AND .sock endpoints!)
    let remaining_sessions = if clean_sessions && !args.dry_run {
        Default::default()
    } else {
        sessions_reg.sessions.clone()
    };
    let mut live_bridge_artifacts = std::collections::HashSet::new();
    let mut live_log_files = std::collections::HashSet::new();
    for rec in remaining_sessions.values() {
        if !clean_sessions && is_bridge_alive(Path::new(&rec.bridge_lock_path)) {
            live_bridge_artifacts.insert(rec.bridge_lock_path.clone());
            live_bridge_artifacts.insert(rec.ipc_endpoint.clone());
            if let Ok(canon) = std::fs::canonicalize(&rec.bridge_lock_path) {
                live_bridge_artifacts.insert(canon.to_string_lossy().into_owned());
            }
            if let Ok(canon) = std::fs::canonicalize(&rec.ipc_endpoint) {
                live_bridge_artifacts.insert(canon.to_string_lossy().into_owned());
            }
            live_log_files.insert(
                ctx.paths
                    .session_log_file(&rec.name)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }

    // 2. Stale bridge lock/socket artifacts
    if let Ok(entries) = std::fs::read_dir(ctx.paths.bridges_dir()) {
        for entry in entries.flatten() {
            let p = entry.path();
            let p_str = p.to_string_lossy().into_owned();
            let p_canon = std::fs::canonicalize(&p)
                .ok()
                .map(|c| c.to_string_lossy().into_owned());
            let is_live_artifact = live_bridge_artifacts.contains(&p_str)
                || p_canon
                    .as_deref()
                    .is_some_and(|c| live_bridge_artifacts.contains(c));
            if clean_sessions || (!is_live_artifact && !is_bridge_alive(&p)) {
                removed_bridges.push(p_str);
                if !args.dry_run {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }

    // 3. Orphaned logs (default safe mode) OR all logs (--logs / --all)
    if let Ok(entries) = std::fs::read_dir(ctx.paths.logs_dir()) {
        for entry in entries.flatten() {
            let p = entry.path();
            let p_str = p.to_string_lossy().into_owned();
            if clean_logs || !live_log_files.contains(&p_str) {
                removed_logs.push(p_str);
                if !args.dry_run {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }

    // 4. Auth profiles (--auth / --all)
    if clean_auth {
        for meta in profiles_reg.profiles.values() {
            removed_profiles.push(meta.key.clone());
            if !args.dry_run {
                let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
                if let Err(err) = backend.delete_secret(&auth_slot(&meta.key)) {
                    eprintln!(
                        "WARNING: Failed to remove stored credentials for profile `{}`: {}",
                        meta.key, err.message
                    );
                }
            }
        }
        if !args.dry_run {
            store.update_profiles(|reg| {
                reg.profiles.clear();
                Ok(())
            })?;
        }
    }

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

pub fn run_completion(shell: Shell) {
    let mut cmd = Cli::command();
    clap_complete::generate(shell, &mut cmd, "tea-mcp", &mut io::stdout());
}

pub fn run_help(skill: bool, command: &[String]) -> Result<(), AppError> {
    if skill {
        print_skill_guide();
        return Ok(());
    }
    let mut cmd = Cli::command();
    let mut target = &mut cmd;
    for part in command {
        if let Some(sub) = target.find_subcommand_mut(part) {
            target = sub;
        } else {
            return Err(AppError::usage(
                format!("Unknown command `{part}`."),
                Some("Run `tea-mcp --help` to see available commands.".into()),
            ));
        }
    }
    target
        .print_long_help()
        .map_err(|e| AppError::server(format!("Failed to print help: {e}"), None))?;
    println!();
    Ok(())
}

pub fn print_skill_guide() {
    println!(
        "\
# tea-mcp Agent Guide
1. Discover live sessions:       tea-mcp --json
2. Search tools across sessions: tea-mcp grep \"<query>\" --json --fields session,tools
3. Inspect a tool schema:        tea-mcp tool get -s <session> <tool> --json --fields name,inputSchema
4. Call a tool (typed args):     tea-mcp tool call -s <session> <tool> key:=value --json
   Or raw JSON input:            tea-mcp tool call -s <session> <tool> --input '{{\"key\":\"val\"}}' --json
5. Non-idempotent rule:          On exit code 3 (disconnect/timeout) during `tool call`, NEVER blindly retry;
                                 inspect `tea-mcp session logs <session>` first.
6. Headless credentials:         Set TEA_MCP_CREDENTIAL_STORE=encrypted-file and TEA_MCP_STORE_PASSPHRASE.
7. Exit codes:                   0=ok 1=usage 2=server/tool 3=network 4=auth 5=not-found 130=cancelled"
    );
}

fn build_matcher(pattern: &str, use_regex: bool, case_sensitive: bool) -> Result<Regex, AppError> {
    let pat = if use_regex {
        pattern.to_string()
    } else {
        regex::escape(pattern)
    };
    RegexBuilder::new(&pat)
        .case_insensitive(!case_sensitive)
        .build()
        .map_err(|e| AppError::usage(format!("Invalid grep pattern `{pattern}`: {e}"), None))
}
