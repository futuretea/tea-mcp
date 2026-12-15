use std::process::ExitCode;

use clap::Parser;
use tea_mcp::cli::Cli;
use tea_mcp::commands::dispatch;
use tea_mcp::error::AppError;

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    let json_hint = raw_args.iter().any(|a| a == "--json")
        || std::env::var("TEA_MCP_JSON")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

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
                    let app_err = AppError::usage(e.to_string().trim().to_string(), None);
                    eprintln!("{}", app_err.render_stderr(json_hint, &[]));
                    return ExitCode::from(app_err.exit.as_u8());
                }
            }
        }
    };

    let json_mode = cli.json;
    match dispatch(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", err.render_stderr(json_mode, &[]));
            ExitCode::from(err.exit.as_u8())
        }
    }
}
