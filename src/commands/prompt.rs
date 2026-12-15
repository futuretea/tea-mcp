use rmcp::model::Reference;
use serde_json::{Map, Value};

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::IpcMethod;
use crate::cli::PromptAction;
use crate::cli::args::parse_tool_args;
use crate::error::AppError;
use crate::output::truncate_human;

use super::{CommandContext, read_stdin_for_args, run_complete_request};

const PROMPT_FIELDS: &[&str] = &["name", "description", "arguments"];

pub async fn run(ctx: &CommandContext, action: PromptAction) -> Result<(), AppError> {
    let session = ctx.resolve_session(None)?;
    match action {
        PromptAction::List => run_prompt_list(ctx, &session).await,
        PromptAction::Get { name, args, input } => {
            run_prompt_get(ctx, &session, name, args, input).await
        }
        PromptAction::Complete { name, args } => {
            run_complete_request(ctx, &session, Reference::for_prompt(name), &args).await
        }
    }
}

async fn run_prompt_list(ctx: &CommandContext, session: &str) -> Result<(), AppError> {
    let res = send_session_request(
        &ctx.paths,
        session,
        true,
        IpcMethod::ListPrompts,
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(res.data, PROMPT_FIELDS)?;
    } else {
        for p in res.data.as_array().cloned().unwrap_or_default() {
            println!(
                "{} - {}",
                p["name"].as_str().unwrap_or(""),
                p["description"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

async fn run_prompt_get(
    ctx: &CommandContext,
    session: &str,
    name: String,
    args: Vec<String>,
    input: Option<String>,
) -> Result<(), AppError> {
    let stdin_buf = read_stdin_for_args(input.as_deref(), &args)?;
    let parsed = parse_tool_args(&args, input.as_deref(), stdin_buf.as_deref())?;
    let arg_map = stringify_prompt_args(parsed.into_map());
    let res = send_session_request(
        &ctx.paths,
        session,
        true,
        IpcMethod::GetPrompt {
            name,
            arguments: if arg_map.is_empty() {
                None
            } else {
                Some(arg_map)
            },
        },
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(res.data, &["description", "messages", "_meta"])?;
    } else {
        let text = serde_json::to_string_pretty(&res.data).unwrap_or_default();
        println!("{}", truncate_human(&text, &ctx.output));
    }
    Ok(())
}

fn stringify_prompt_args(map: Map<String, Value>) -> Map<String, Value> {
    map.into_iter()
        .map(|(k, v)| {
            let s = match v {
                Value::String(s) => s,
                other => other.to_string(),
            };
            (k, Value::String(s))
        })
        .collect()
}
