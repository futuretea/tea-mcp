use std::process::ExitCode;

use clap::Parser;
use tea_mcp::cli::{AuthAction, Cli, Command, RegistryAction, SessionAction};
use tea_mcp::commands::dispatch;
use tea_mcp::error::AppError;

fn run(cli: Cli) -> Result<ExitCode, AppError> {
    // Only routes that need neither Tokio I/O nor timers can skip the runtime.
    let local = match &cli.command {
        Some(Command::Bridge { .. }) => false,
        _ if cli.skill_alias => true,
        None | Some(Command::Help { .. } | Command::Completion { .. }) => true,
        Some(Command::Session {
            action: SessionAction::List,
        }) => true,
        Some(Command::Session {
            action: SessionAction::Logs(args),
        }) => !args.follow,
        Some(Command::Auth {
            action: AuthAction::List | AuthAction::Status { .. } | AuthAction::Provider { .. },
        }) => true,
        Some(Command::Registry {
            action: RegistryAction::Add(_) | RegistryAction::List | RegistryAction::Remove { .. },
        }) => true,
        Some(Command::Clean(args)) => args.dry_run || !(args.sessions || args.all),
        _ => false,
    };
    if local {
        return futures_executor::block_on(dispatch(cli));
    }
    let runtime = tokio::runtime::Runtime::new()
        .map_err(|e| AppError::server(format!("Failed to start async runtime: {e}"), None))?;
    runtime.block_on(dispatch(cli))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind;
            match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = e.print();
                    return ExitCode::SUCCESS;
                }
                _ => {
                    let json_hint = std::env::args_os().any(|a| a == "--json")
                        || std::env::var("TEA_MCP_JSON").is_ok_and(|v| {
                            matches!(
                                v.trim().to_ascii_lowercase().as_str(),
                                "1" | "true" | "t" | "yes" | "y" | "on"
                            )
                        });
                    let app_err = AppError::usage(e.to_string().trim().to_string(), None);
                    eprintln!("{}", app_err.render_stderr(json_hint, &[]));
                    return ExitCode::from(app_err.exit.as_u8());
                }
            }
        }
    };

    let json_mode = cli.json;
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", err.render_stderr(json_mode, &[]));
            ExitCode::from(err.exit.as_u8())
        }
    }
}
