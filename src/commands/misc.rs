use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::CommandFactory;
use clap_complete::Shell;
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::bridge::client::{Catalog, CatalogReader, catalog_io_budget};
use crate::cli::args::CredentialStoreChoice;
use crate::cli::{Cli, GrepArgs};
use crate::error::{AppError, ExitStatus};
use crate::output::format_timestamp;
use crate::paths::AppPaths;
use crate::storage::registries::RegistryStore;
use crate::storage::sessions::{SessionRecord, SessionStatus, SessionStore};

use super::CommandContext;
use super::auth::profile_to_json;
use super::registry::record_to_json;
use super::session::{effective_status, format_target};

const GREP_FIELDS: &[&str] = &["session", "tools", "instructions", "resources", "prompts"];

pub fn run_overview(ctx: &CommandContext) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let sessions_reg = store.load_sessions()?;
    let profiles_reg = store.load_profiles()?;
    let registries_cfg = RegistryStore::new(ctx.paths.clone()).load()?;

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
    let registries: Vec<Value> = registries_cfg
        .registries
        .values()
        .map(|r| record_to_json(r, ctx.output.is_tty))
        .collect();

    if ctx.output.json {
        ctx.emit_json(
            json!({ "sessions": sessions, "auth": auth, "registries": registries }),
            &["sessions", "auth", "registries"],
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
        println!("Registries ({}):", registries.len());
        if registries.is_empty() {
            println!("  (none)");
        } else {
            for r in &registries {
                println!(
                    "  {} -> {}",
                    r["name"].as_str().unwrap_or(""),
                    r["baseUrl"].as_str().unwrap_or("")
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

impl GrepScope {
    fn from_args(args: &GrepArgs) -> Self {
        let all = !(args.tools || args.instructions || args.resources || args.prompts);
        Self {
            tools: all || args.tools,
            instructions: all || args.instructions,
            resources: all || args.resources,
            prompts: all || args.prompts,
        }
    }
}

async fn grep_catalog(
    reader: &CatalogReader<'_>,
    catalog: Catalog,
    enabled: bool,
    matcher: &Regex,
) -> Vec<Value> {
    if !enabled {
        return Vec::new();
    }
    let Some(data) = reader.read(catalog).await else {
        return Vec::new();
    };
    if matches!(catalog, Catalog::Instructions) {
        return data["serverInfo"]["instructions"]
            .as_str()
            .filter(|text| matcher.is_match(text))
            .map(|text| vec![Value::String(text.to_owned())])
            .unwrap_or_default();
    }
    let Value::Array(mut items) = data else {
        return Vec::new();
    };

    // Keep the spaces between fields: a regex can match across field boundaries.
    let mut text = String::new();
    items.retain_mut(|item| {
        text.clear();
        if matches!(catalog, Catalog::Resources) {
            text.push_str(item["uri"].as_str().unwrap_or_default());
            text.push(' ');
        }
        text.push_str(item["name"].as_str().unwrap_or_default());
        text.push(' ');
        text.push_str(item["description"].as_str().unwrap_or_default());
        if !matcher.is_match(&text) {
            return false;
        }
        if matches!(catalog, Catalog::Tools) {
            *item = json!({ "name": item["name"], "description": item["description"] });
        }
        true
    });
    // Sparse matches stay in memory until all sessions have finished searching.
    items.shrink_to_fit();
    items
}

async fn grep_single_session(
    paths: AppPaths,
    session: SessionRecord,
    timeout: Duration,
    store_choice: CredentialStoreChoice,
    matcher: Regex,
    scope: GrepScope,
    budget: Arc<Semaphore>,
) -> Option<Value> {
    let reader = CatalogReader::new(&paths, &session, timeout, &store_choice, &budget);
    let (matched_tools, matched_instructions, matched_resources, matched_prompts) = tokio::join!(
        grep_catalog(&reader, Catalog::Tools, scope.tools, &matcher),
        grep_catalog(&reader, Catalog::Instructions, scope.instructions, &matcher),
        grep_catalog(&reader, Catalog::Resources, scope.resources, &matcher),
        grep_catalog(&reader, Catalog::Prompts, scope.prompts, &matcher),
    );

    let count = matched_tools.len()
        + matched_instructions.len()
        + matched_resources.len()
        + matched_prompts.len();
    (count > 0).then(|| {
        [
            ("session", Value::String(session.name)),
            ("tools", Value::Array(matched_tools)),
            ("instructions", Value::Array(matched_instructions)),
            ("resources", Value::Array(matched_resources)),
            ("prompts", Value::Array(matched_prompts)),
        ]
        .into_iter()
        .collect()
    })
}

fn render_grep_human(matches: &[Value]) {
    for m in matches {
        let s = m["session"].as_str().unwrap_or("");
        for t in m["tools"].as_array().into_iter().flatten() {
            println!(
                "[{s}] tool: {} - {}",
                t["name"].as_str().unwrap_or(""),
                t["description"].as_str().unwrap_or("")
            );
        }
        for i in m["instructions"].as_array().into_iter().flatten() {
            if let Some(txt) = i.as_str() {
                println!("[{s}] instructions: {txt}");
            }
        }
        for r in m["resources"].as_array().into_iter().flatten() {
            println!("[{s}] resource: {}", r["uri"].as_str().unwrap_or(""));
        }
        for p in m["prompts"].as_array().into_iter().flatten() {
            println!("[{s}] prompt: {}", p["name"].as_str().unwrap_or(""));
        }
    }
}

fn resolve_grep_sessions(ctx: &CommandContext) -> Result<Vec<SessionRecord>, AppError> {
    let registry = SessionStore::new(ctx.paths.clone()).load_sessions();
    if let Some(name) = &ctx.session_flag {
        // As with other per-session failures, an unavailable explicit target yields no matches.
        return Ok(registry
            .ok()
            .and_then(|mut reg| reg.sessions.remove(name))
            .into_iter()
            .collect());
    }
    Ok(registry?
        .sessions
        .into_values()
        .filter(|r| r.status != SessionStatus::Closed)
        .collect())
}

pub async fn run_grep(ctx: &CommandContext, args: GrepArgs) -> Result<ExitCode, AppError> {
    let matcher = build_matcher(&args.pattern, args.regex, args.case_sensitive)?;
    let scope = GrepScope::from_args(&args);
    let budget = Arc::new(catalog_io_budget());
    let mut join_set = JoinSet::new();
    for session in resolve_grep_sessions(ctx)? {
        join_set.spawn(grep_single_session(
            ctx.paths.clone(),
            session,
            ctx.timeout,
            ctx.store_choice.clone(),
            matcher.clone(),
            scope,
            Arc::clone(&budget),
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
2. Discover from MCP registries: tea-mcp registry search \"<query>\" --json
   Connect a discovered server:  tea-mcp session connect registry:<alias>/<server> --json
3. Search tools across sessions: tea-mcp grep \"<query>\" --json --fields session,tools
4. Inspect a tool schema:        tea-mcp tool get -s <session> <tool> --json --fields name,inputSchema
5. Call a tool (typed args):     tea-mcp tool call -s <session> <tool> key:=value --json
   Or raw JSON input:            tea-mcp tool call -s <session> <tool> --input '{{\"key\":\"val\"}}' --json
6. Non-idempotent rule:          On exit code 3 (disconnect/timeout) during `tool call`, NEVER blindly retry;
                                 inspect `tea-mcp session logs <session>` first.
7. Headless credentials:         Set TEA_MCP_CREDENTIAL_STORE=encrypted-file and TEA_MCP_STORE_PASSPHRASE.
   API key / bearer token login: printf '%s' \"$TOKEN\" | tea-mcp auth login <origin> --grant bearer --token-stdin
8. Exit codes:                   0=ok 1=usage 2=server/tool 3=network 4=auth 5=not-found 130=cancelled"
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
