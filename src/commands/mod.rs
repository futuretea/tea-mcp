pub mod auth;
mod auth_provider;
pub mod clean;
pub mod misc;
pub mod prompt;
pub mod registry;
mod registry_search;
pub mod resource;
pub mod session;
mod session_attach;
mod session_connect;
mod session_ensure;
pub mod session_logs;
pub mod tool;

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use rmcp::model::{ArgumentInfo, CompleteRequestParams, Reference};
use serde_json::Value;

use crate::bridge::client::send_session_request;
use crate::bridge::daemon::run_bridge_from_stdin;
use crate::bridge::protocol::IpcMethod;
use crate::cli::args::{
    CredentialStoreChoice, PromptGate, SessionSelector, resolve_credential_store_choice,
    resolve_session_name, validate_global_flags,
};
use crate::cli::{Cli, CliColorMode, Command};
use crate::error::{AppError, RedactedSecret};
use crate::output::{ColorMode, OutputConfig, project_json_fields};
use crate::paths::AppPaths;
use crate::storage::sessions::{SessionStatus, SessionStore};

pub struct CommandContext {
    pub paths: AppPaths,
    pub output: OutputConfig,
    pub timeout: Duration,
    pub insecure: bool,
    pub prompt_gate: PromptGate,
    pub store_choice: CredentialStoreChoice,
    pub session_flag: Option<String>,
    pub verbose: bool,
}

impl CommandContext {
    pub fn from_cli(cli: &Cli) -> Result<Self, AppError> {
        validate_global_flags(cli)?;
        let paths = AppPaths::resolve(None);
        let color = match cli.color {
            CliColorMode::Auto => ColorMode::Auto,
            CliColorMode::Always => ColorMode::Always,
            CliColorMode::Never => ColorMode::Never,
        };
        let output = OutputConfig {
            json: cli.json,
            fields: cli.fields.clone(),
            max_chars: cli.max_chars,
            color,
            is_tty: std::io::stdout().is_terminal(),
            no_color_env: std::env::var_os("NO_COLOR").is_some(),
        };
        let passphrase = std::env::var("TEA_MCP_STORE_PASSPHRASE").ok();
        let key_file = std::env::var_os("TEA_MCP_STORE_KEY_FILE")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from);
        let store_choice =
            resolve_credential_store_choice(cli.credential_store, passphrase, key_file)?;

        Ok(Self {
            paths,
            output,
            timeout: Duration::from_secs(cli.timeout.max(1)),
            insecure: cli.insecure,
            prompt_gate: PromptGate::detect(cli.no_prompt),
            store_choice,
            session_flag: cli.session.clone(),
            verbose: cli.verbose,
        })
    }

    pub fn resolve_session(&self, positional: Option<&str>) -> Result<String, AppError> {
        let selector = match positional.or(self.session_flag.as_deref()) {
            Some(name) => SessionSelector::Explicit(name.to_string()),
            None => SessionSelector::AutoSingle,
        };
        let store = SessionStore::new(self.paths.clone());
        let reg = store.load_sessions()?;
        let active: Vec<String> = reg
            .sessions
            .values()
            .filter(|r| r.status != SessionStatus::Closed)
            .map(|r| r.name.clone())
            .collect();
        resolve_session_name(&selector, &active)
    }

    pub fn emit_json(&self, value: Value, allowed_fields: &[&str]) -> Result<(), AppError> {
        let projected = project_json_fields(value, self.output.fields.as_deref(), allowed_fields)?;
        let text = serde_json::to_string(&projected)
            .map_err(|e| AppError::server(format!("Failed to serialize JSON output: {e}"), None))?;
        println!("{text}");
        Ok(())
    }

    pub fn emit_notices(&self, notices: &[String]) {
        for notice in notices {
            eprintln!("{notice}");
        }
    }

    pub fn confirm_interactive(
        &self,
        prompt: &str,
        non_interactive_msg: &str,
        non_interactive_hint: &str,
        cancelled_msg: &str,
    ) -> Result<(), AppError> {
        if !self.prompt_gate.allow_interactive() {
            return Err(AppError::usage(
                non_interactive_msg,
                Some(non_interactive_hint.into()),
            ));
        }
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        let mut answer = String::new();
        let _ = io::stdin().read_line(&mut answer);
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(AppError::cancelled(cancelled_msg));
        }
        Ok(())
    }
}

pub fn read_secret_from_stdin(flag_name: &str) -> Result<RedactedSecret, AppError> {
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf).map_err(|e| {
        AppError::usage(
            format!("Failed to read secret from stdin for `{flag_name}`: {e}"),
            None,
        )
    })?;
    let trimmed = buf.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Err(AppError::usage(
            format!("Empty secret provided on stdin for `{flag_name}`."),
            Some(format!(
                "Pipe a non-empty value into stdin when using `{flag_name}`."
            )),
        ));
    }
    Ok(RedactedSecret::new(trimmed.to_string()))
}

fn read_stdin_for_args(input: Option<&str>, args: &[String]) -> Result<Option<String>, AppError> {
    let dash_args = args.iter().filter(|a| a.ends_with(":=-")).count();
    if dash_args > 1 {
        return Err(AppError::usage(
            "Only one `key:=-` argument may read from stdin.",
            Some("Use `--input -` with a JSON object to supply multiple fields from stdin.".into()),
        ));
    }
    if input != Some("-") && dash_args == 0 {
        return Ok(None);
    }
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| AppError::usage(format!("Failed to read stdin input: {e}"), None))?;
    Ok(Some(buf))
}

async fn run_complete_request(
    ctx: &CommandContext,
    session: &str,
    reference: Reference,
    args: &[String],
) -> Result<(), AppError> {
    let (arg_name, arg_val) = parse_completion_arg(args)?;
    let params = CompleteRequestParams::new(reference, ArgumentInfo::new(arg_name, arg_val));
    let res = send_session_request(
        &ctx.paths,
        session,
        true,
        IpcMethod::Complete { params },
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(res.data, &["completion", "_meta"])?;
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&res.data).unwrap_or_default()
        );
    }
    Ok(())
}

fn parse_completion_arg(args: &[String]) -> Result<(String, String), AppError> {
    let first = args.first().ok_or_else(|| {
        AppError::usage(
            "Completion requires `<arg-name>:=<prefix>` argument.",
            Some("Example: `tea-mcp prompt complete greet name:=al`.".into()),
        )
    })?;
    let (k, v) = first
        .split_once(":=")
        .or_else(|| first.split_once('='))
        .ok_or_else(|| {
            AppError::usage(
                format!("Invalid completion argument `{first}`."),
                Some("Use `<name>:=<value>` syntax.".into()),
            )
        })?;
    Ok((k.trim().to_string(), v.to_string()))
}

pub async fn dispatch(cli: Cli) -> Result<ExitCode, AppError> {
    if let Some(Command::Bridge { session, state_dir }) = cli.command {
        run_bridge_from_stdin(&session, state_dir).await?;
        return Ok(ExitCode::SUCCESS);
    }

    if cli.skill_alias {
        misc::print_skill_guide();
        return Ok(ExitCode::SUCCESS);
    }

    let ctx = CommandContext::from_cli(&cli)?;
    match cli.command {
        None => {
            misc::run_overview(&ctx)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Session { action }) => {
            session::run(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Auth { action }) => {
            auth::run(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Registry { action }) => {
            registry::run(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Tool { action }) => tool::run(&ctx, action).await,
        Some(Command::Resource { action }) => {
            resource::run(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Prompt { action }) => {
            prompt::run(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Grep(args)) => misc::run_grep(&ctx, args).await,
        Some(Command::Clean(args)) => {
            clean::run_clean(&ctx, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Completion { shell }) => {
            misc::run_completion(shell);
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Help { skill, command }) => {
            misc::run_help(skill, &command)?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Bridge { .. }) => unreachable!(),
    }
}
