use std::path::Path;
use std::process::ExitCode;

use serde_json::Value;

use crate::bridge::client::{lookup_tool, send_session_request};
use crate::bridge::protocol::IpcMethod;
use crate::cli::args::parse_tool_args;
use crate::cli::{SchemaMode, ToolAction};
use crate::error::{AppError, ExitStatus};
use crate::mcp::schema::{validate_tool_arguments, validate_tool_schema_compat};
use crate::output::truncate_human;

use super::{CommandContext, read_stdin_for_args};

const TOOL_FIELDS: &[&str] = &[
    "name",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];
const CALL_FIELDS: &[&str] = &["content", "structuredContent", "isError", "_meta"];

pub async fn run(ctx: &CommandContext, action: ToolAction) -> Result<ExitCode, AppError> {
    let session = ctx.resolve_session(None)?;
    match action {
        ToolAction::List { full } => run_tool_list(ctx, &session, full).await,
        ToolAction::Get {
            name,
            schema,
            schema_mode,
        } => run_tool_get(ctx, &session, name, schema, schema_mode).await,
        ToolAction::Call {
            name,
            args,
            input,
            schema,
            schema_mode,
        } => run_tool_call(ctx, &session, name, args, input, schema, schema_mode).await,
    }
}

async fn run_tool_list(
    ctx: &CommandContext,
    session: &str,
    full: bool,
) -> Result<ExitCode, AppError> {
    let res = send_session_request(
        &ctx.paths,
        session,
        true,
        IpcMethod::ListTools,
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);
    if ctx.output.json {
        ctx.emit_json(res.data, TOOL_FIELDS)?;
    } else {
        for t in res.data.as_array().into_iter().flatten() {
            let name = t["name"].as_str().unwrap_or("");
            let desc = t["description"].as_str().unwrap_or("");
            let line = if full {
                format!(
                    "{name} - {desc}\n  schema: {}",
                    serde_json::to_string(&t["inputSchema"]).unwrap_or_default()
                )
            } else {
                format!("{name} - {desc}")
            };
            println!("{}", truncate_human(&line, &ctx.output));
        }
    }
    Ok(ExitCode::SUCCESS)
}

// A bridge started before the upgrade can still return the entire catalog.
fn select_tool(data: Value, name: &str) -> Option<Value> {
    let Value::Array(tools) = data else {
        return None;
    };
    tools
        .into_iter()
        .find(|tool| tool["name"].as_str() == Some(name))
}

async fn run_tool_get(
    ctx: &CommandContext,
    session: &str,
    name: String,
    schema: Option<std::path::PathBuf>,
    schema_mode: SchemaMode,
) -> Result<ExitCode, AppError> {
    let res = lookup_tool(&ctx.paths, session, &name, ctx.timeout, &ctx.store_choice).await?;
    ctx.emit_notices(&res.stderr_notices);
    let tool = select_tool(res.data, &name).ok_or_else(|| {
        AppError::not_found(
            format!("Tool `{name}` not found in session `{session}`."),
            Some(format!(
                "List available tools with `tea-mcp tool list -s {session}`."
            )),
        )
    })?;

    if let Some(schema_path) = schema {
        let expected = read_json_file(&schema_path)?;
        validate_tool_schema_compat(&name, &expected, &tool, schema_mode)?;
    }
    if ctx.output.json {
        ctx.emit_json(tool, TOOL_FIELDS)?;
    } else {
        let rendered = serde_json::to_string_pretty(&tool).unwrap_or_default();
        println!("{}", truncate_human(&rendered, &ctx.output));
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_tool_call(
    ctx: &CommandContext,
    session: &str,
    name: String,
    args: Vec<String>,
    input: Option<String>,
    schema: Option<std::path::PathBuf>,
    schema_mode: SchemaMode,
) -> Result<ExitCode, AppError> {
    let stdin_buf = read_stdin_for_args(input.as_deref(), &args)?;
    let parsed = parse_tool_args(&args, input.as_deref(), stdin_buf.as_deref())?;
    let arg_map = parsed.into_map();

    if let Some(schema_path) = schema
        && schema_mode != SchemaMode::Ignore
    {
        let expected = read_json_file(&schema_path)?;
        validate_tool_arguments(
            &name,
            &expected,
            &Value::Object(arg_map.clone()),
            schema_mode,
        )?;
    }

    // G-NON-IDEMPOTENT-NO-REPLAY: tool call MUST always pass idempotent = false
    let res = send_session_request(
        &ctx.paths,
        session,
        false,
        IpcMethod::CallTool {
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

    let is_tool_err = res.data["isError"].as_bool().unwrap_or(false);
    if ctx.output.json {
        ctx.emit_json(res.data, CALL_FIELDS)?;
    } else {
        render_tool_call_human(&res.data, ctx);
    }
    if is_tool_err {
        Ok(ExitCode::from(ExitStatus::Server.as_u8()))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn read_json_file(path: &Path) -> Result<Value, AppError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        AppError::usage(
            format!("Failed to read schema file `{}`: {e}", path.display()),
            None,
        )
    })?;
    serde_json::from_str(&raw).map_err(|e| {
        AppError::usage(
            format!("Invalid JSON in schema file `{}`: {e}", path.display()),
            None,
        )
    })
}

fn render_tool_call_human(val: &Value, ctx: &CommandContext) {
    if let Some(arr) = val.get("content").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(txt) = item.get("text").and_then(|v| v.as_str()) {
                println!("{}", truncate_human(txt, &ctx.output));
            } else {
                let s = serde_json::to_string(item).unwrap_or_default();
                println!("{}", truncate_human(&s, &ctx.output));
            }
        }
    } else {
        let s = serde_json::to_string_pretty(val).unwrap_or_default();
        println!("{}", truncate_human(&s, &ctx.output));
    }
}

#[test]
fn old_bridge_catalog_selects_the_first_exact_match() {
    let data = serde_json::json!([
        {"name": "Search"},
        {"name": "search", "description": "first"},
        {"name": "search", "description": "second"}
    ]);
    assert_eq!(select_tool(data, "search").unwrap()["description"], "first");
}
