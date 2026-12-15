pub mod auth;
pub mod clean;
pub mod mcp_ops;
pub mod misc;
pub mod session;
mod session_connect;
pub mod session_logs;

use std::io::{IsTerminal, Read};
use std::process::ExitCode;
use std::time::Duration;

use serde_json::Value;

use crate::bridge::daemon::run_bridge_from_stdin;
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
        Some(Command::Tool { action }) => mcp_ops::run_tool(&ctx, action).await,
        Some(Command::Resource { action }) => {
            mcp_ops::run_resource(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Prompt { action }) => {
            mcp_ops::run_prompt(&ctx, action).await?;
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
