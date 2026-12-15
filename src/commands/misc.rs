use std::io;
use std::process::ExitCode;
use std::time::Duration;

use clap::CommandFactory;
use clap_complete::Shell;
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::IpcMethod;
use crate::cli::args::CredentialStoreChoice;
use crate::cli::{Cli, GrepArgs};
use crate::error::{AppError, ExitStatus};
use crate::output::format_timestamp;
use crate::paths::AppPaths;
use crate::storage::sessions::{SessionStatus, SessionStore};

use super::CommandContext;
use super::auth::profile_to_json;
use super::session::{effective_status, format_target};

const GREP_FIELDS: &[&str] = &["session", "tools", "instructions", "resources", "prompts"];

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

#[derive(Clone, Copy)]
struct GrepScope {
    tools: bool,
    instructions: bool,
    resources: bool,
    prompts: bool,
}

async fn grep_list_items<F>(
    paths: &AppPaths,
    session: &str,
    method: IpcMethod,
    timeout: Duration,
    store_choice: &CredentialStoreChoice,
    matcher: &Regex,
    extract: F,
) -> Vec<Value>
where
    F: Fn(&Value) -> (String, Value),
{
    let Ok(res) =
        send_session_request(paths, session, true, method, timeout, Some(store_choice)).await
    else {
        return Vec::new();
    };
    res.data
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|item| {
            let (hay, mapped) = extract(&item);
            matcher.is_match(&hay).then_some(mapped)
        })
        .collect()
}

async fn grep_instructions(
    paths: &AppPaths,
    session: &str,
    timeout: Duration,
    store_choice: &CredentialStoreChoice,
    matcher: &Regex,
) -> Vec<Value> {
    let Ok(res) = send_session_request(
        paths,
        session,
        true,
        IpcMethod::Status,
        timeout,
        Some(store_choice),
    )
    .await
    else {
        return Vec::new();
    };
    res.data
        .get("serverInfo")
        .and_then(|v| v.get("instructions"))
        .and_then(|v| v.as_str())
        .filter(|inst| matcher.is_match(inst))
        .map(|inst| vec![Value::String(inst.to_string())])
        .unwrap_or_default()
}

fn extract_tool_match(t: &Value) -> (String, Value) {
    let hay = format!(
        "{} {}",
        t["name"].as_str().unwrap_or(""),
        t["description"].as_str().unwrap_or("")
    );
    (
        hay,
        json!({ "name": t["name"], "description": t["description"] }),
    )
}

fn extract_resource_match(r: &Value) -> (String, Value) {
    let hay = format!(
        "{} {} {}",
        r["uri"].as_str().unwrap_or(""),
        r["name"].as_str().unwrap_or(""),
        r["description"].as_str().unwrap_or("")
    );
    (hay, r.clone())
}

fn extract_prompt_match(p: &Value) -> (String, Value) {
    let hay = format!(
        "{} {}",
        p["name"].as_str().unwrap_or(""),
        p["description"].as_str().unwrap_or("")
    );
    (hay, p.clone())
}

async fn grep_single_session(
    paths: AppPaths,
    session: String,
    timeout: Duration,
    store_choice: CredentialStoreChoice,
    matcher: Regex,
    scope: GrepScope,
) -> Option<Value> {
    let matched_tools = if scope.tools {
        grep_list_items(
            &paths,
            &session,
            IpcMethod::ListTools,
            timeout,
            &store_choice,
            &matcher,
            extract_tool_match,
        )
        .await
    } else {
        Vec::new()
    };
    let matched_instructions = if scope.instructions {
        grep_instructions(&paths, &session, timeout, &store_choice, &matcher).await
    } else {
        Vec::new()
    };
    let matched_resources = if scope.resources {
        grep_list_items(
            &paths,
            &session,
            IpcMethod::ListResources,
            timeout,
            &store_choice,
            &matcher,
            extract_resource_match,
        )
        .await
    } else {
        Vec::new()
    };
    let matched_prompts = if scope.prompts {
        grep_list_items(
            &paths,
            &session,
            IpcMethod::ListPrompts,
            timeout,
            &store_choice,
            &matcher,
            extract_prompt_match,
        )
        .await
    } else {
        Vec::new()
    };

    let count = matched_tools.len()
        + matched_instructions.len()
        + matched_resources.len()
        + matched_prompts.len();
    (count > 0).then(|| {
        json!({
            "session": session,
            "tools": matched_tools,
            "instructions": matched_instructions,
            "resources": matched_resources,
            "prompts": matched_prompts,
        })
    })
}

fn render_grep_human(matches: &[Value]) {
    for m in matches {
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

fn resolve_grep_sessions(ctx: &CommandContext) -> Result<Vec<String>, AppError> {
    if let Some(s) = &ctx.session_flag {
        return Ok(vec![s.clone()]);
    }
    let store = SessionStore::new(ctx.paths.clone());
    let reg = store.load_sessions()?;
    Ok(reg
        .sessions
        .values()
        .filter(|r| r.status != SessionStatus::Closed)
        .map(|r| r.name.clone())
        .collect())
}

pub async fn run_grep(ctx: &CommandContext, args: GrepArgs) -> Result<ExitCode, AppError> {
    let matcher = build_matcher(&args.pattern, args.regex, args.case_sensitive)?;
    let any_filter = args.tools || args.instructions || args.resources || args.prompts;
    let scope = GrepScope {
        tools: !any_filter || args.tools,
        instructions: !any_filter || args.instructions,
        resources: !any_filter || args.resources,
        prompts: !any_filter || args.prompts,
    };

    let mut join_set = JoinSet::new();
    for s in resolve_grep_sessions(ctx)? {
        join_set.spawn(grep_single_session(
            ctx.paths.clone(),
            s,
            ctx.timeout,
            ctx.store_choice.clone(),
            matcher.clone(),
            scope,
        ));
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
        render_grep_human(&matches);
    }
    Ok(ExitCode::SUCCESS)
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
