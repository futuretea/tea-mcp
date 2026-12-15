use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use rmcp::model::{ArgumentInfo, CompleteRequestParams, ReadResourceResult, Reference};
use serde_json::{Map, Value, json};

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::{IpcMethod, extract_resource_bytes};
use crate::cli::args::parse_tool_args;
use crate::cli::{PromptAction, ResourceAction, SchemaMode, ToolAction};
use crate::error::{AppError, ExitStatus};
use crate::mcp::schema::{validate_tool_arguments, validate_tool_schema_compat};
use crate::output::truncate_human;
use crate::storage::atomic_write_bytes;

use super::CommandContext;

const TOOL_FIELDS: &[&str] = &[
    "name",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];
const CALL_FIELDS: &[&str] = &["content", "structuredContent", "isError", "_meta"];
const RESOURCE_FIELDS: &[&str] = &["uri", "name", "description", "mimeType", "size"];
const TEMPLATE_FIELDS: &[&str] = &["uriTemplate", "name", "description", "mimeType"];
const PROMPT_FIELDS: &[&str] = &["name", "description", "arguments"];

pub async fn run_tool(ctx: &CommandContext, action: ToolAction) -> Result<ExitCode, AppError> {
    let session = ctx.resolve_session(None)?;
    match action {
        ToolAction::List { full } => {
            let res = send_session_request(
                &ctx.paths,
                &session,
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
                let items = res.data.as_array().cloned().unwrap_or_default();
                for t in &items {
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
        ToolAction::Get {
            name,
            schema,
            schema_mode,
        } => {
            let res = send_session_request(
                &ctx.paths,
                &session,
                true,
                IpcMethod::ListTools,
                ctx.timeout,
                Some(&ctx.store_choice),
            )
            .await?;
            ctx.emit_notices(&res.stderr_notices);
            let tool = res
                .data
                .as_array()
                .and_then(|arr| {
                    arr.iter()
                        .find(|t| t["name"].as_str() == Some(name.as_str()))
                })
                .cloned()
                .ok_or_else(|| {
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
        ToolAction::Call {
            name,
            args,
            input,
            schema,
            schema_mode,
        } => {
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
                &session,
                false,
                IpcMethod::CallTool {
                    name: name.clone(),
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
    }
}

pub async fn run_resource(ctx: &CommandContext, action: ResourceAction) -> Result<(), AppError> {
    let session = ctx.resolve_session(None)?;
    match action {
        ResourceAction::List => {
            let res = send_session_request(
                &ctx.paths,
                &session,
                true,
                IpcMethod::ListResources,
                ctx.timeout,
                Some(&ctx.store_choice),
            )
            .await?;
            ctx.emit_notices(&res.stderr_notices);
            if ctx.output.json {
                ctx.emit_json(res.data, RESOURCE_FIELDS)?;
            } else {
                for r in res.data.as_array().cloned().unwrap_or_default() {
                    println!(
                        "{} ({})",
                        r["uri"].as_str().unwrap_or(""),
                        r["name"].as_str().unwrap_or("")
                    );
                }
            }
        }
        ResourceAction::Templates => {
            let res = send_session_request(
                &ctx.paths,
                &session,
                true,
                IpcMethod::ListResourceTemplates,
                ctx.timeout,
                Some(&ctx.store_choice),
            )
            .await?;
            ctx.emit_notices(&res.stderr_notices);
            if ctx.output.json {
                ctx.emit_json(res.data, TEMPLATE_FIELDS)?;
            } else {
                for t in res.data.as_array().cloned().unwrap_or_default() {
                    println!(
                        "{} ({})",
                        t["uriTemplate"].as_str().unwrap_or(""),
                        t["name"].as_str().unwrap_or("")
                    );
                }
            }
        }
        ResourceAction::Read { uri, output, raw } => {
            let res = send_session_request(
                &ctx.paths,
                &session,
                true,
                IpcMethod::ReadResource { uri: uri.clone() },
                ctx.timeout,
                Some(&ctx.store_choice),
            )
            .await?;
            ctx.emit_notices(&res.stderr_notices);

            if let Some(out_path) = output {
                let parsed: ReadResourceResult =
                    serde_json::from_value(res.data.clone()).map_err(|e| {
                        AppError::server(format!("Invalid resource response: {e}"), None)
                    })?;
                let bytes = extract_resource_bytes(&parsed);
                atomic_write_bytes(&out_path, &bytes, false)?;
                if ctx.output.json {
                    ctx.emit_json(
                        json!({ "uri": uri, "output": out_path, "bytes": bytes.len() }),
                        &["uri", "output", "bytes"],
                    )?;
                } else {
                    println!("Wrote {} byte(s) to {}", bytes.len(), out_path.display());
                }
            } else if raw {
                let parsed: ReadResourceResult = serde_json::from_value(res.data).map_err(|e| {
                    AppError::server(format!("Invalid resource response: {e}"), None)
                })?;
                let bytes = extract_resource_bytes(&parsed);
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&bytes).map_err(|e| {
                    AppError::server(format!("Failed to write raw bytes: {e}"), None)
                })?;
                stdout.flush().ok();
            } else if ctx.output.json {
                ctx.emit_json(res.data, &["contents", "_meta"])?;
            } else {
                let parsed: ReadResourceResult = serde_json::from_value(res.data).map_err(|e| {
                    AppError::server(format!("Invalid resource response: {e}"), None)
                })?;
                let text = String::from_utf8_lossy(&extract_resource_bytes(&parsed)).into_owned();
                println!("{}", truncate_human(&text, &ctx.output));
            }
        }
        ResourceAction::Complete { uri_template, args } => {
            let (arg_name, arg_val) = parse_completion_arg(&args)?;
            let params = CompleteRequestParams::new(
                Reference::for_resource(uri_template),
                ArgumentInfo::new(arg_name, arg_val),
            );
            let res = send_session_request(
                &ctx.paths,
                &session,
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
        }
        ResourceAction::Subscribe { uri, file } => {
            let abs = absolutize_path(&file)?;
            if let Some(parent) = abs.parent()
                && !parent.exists()
            {
                return Err(AppError::usage(
                    format!(
                        "Parent directory `{}` does not exist for subscription target `{}`.",
                        parent.display(),
                        file.display()
                    ),
                    Some("Create the parent directory first.".into()),
                ));
            }
            let res = send_session_request(
                &ctx.paths,
                &session,
                false,
                IpcMethod::SubscribeResource {
                    uri: uri.clone(),
                    abs_path: abs.to_string_lossy().into_owned(),
                },
                ctx.timeout,
                Some(&ctx.store_choice),
            )
            .await?;
            ctx.emit_notices(&res.stderr_notices);
            if ctx.output.json {
                ctx.emit_json(res.data, &["uri", "file", "bytes"])?;
            } else {
                println!(
                    "Subscribed `{uri}` -> {} ({} bytes synced)",
                    abs.display(),
                    res.data["bytes"].as_u64().unwrap_or(0)
                );
            }
        }
        ResourceAction::Unsubscribe { uri } => {
            let res = send_session_request(
                &ctx.paths,
                &session,
                false,
                IpcMethod::UnsubscribeResource { uri: uri.clone() },
                ctx.timeout,
                Some(&ctx.store_choice),
            )
            .await?;
            ctx.emit_notices(&res.stderr_notices);
            if ctx.output.json {
                ctx.emit_json(res.data, &["uri", "unsubscribed"])?;
            } else {
                println!("Unsubscribed `{uri}`.");
            }
        }
    }
    Ok(())
}

pub async fn run_prompt(ctx: &CommandContext, action: PromptAction) -> Result<(), AppError> {
    let session = ctx.resolve_session(None)?;
    match action {
        PromptAction::List => {
            let res = send_session_request(
                &ctx.paths,
                &session,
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
        }
        PromptAction::Get { name, args, input } => {
            let stdin_buf = read_stdin_for_args(input.as_deref(), &args)?;
            let parsed = parse_tool_args(&args, input.as_deref(), stdin_buf.as_deref())?;
            let arg_map = stringify_prompt_args(parsed.into_map());
            let res = send_session_request(
                &ctx.paths,
                &session,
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
        }
        PromptAction::Complete { name, args } => {
            let (arg_name, arg_val) = parse_completion_arg(&args)?;
            let params = CompleteRequestParams::new(
                Reference::for_prompt(name),
                ArgumentInfo::new(arg_name, arg_val),
            );
            let res = send_session_request(
                &ctx.paths,
                &session,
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
        }
    }
    Ok(())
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

fn absolutize_path(path: &Path) -> Result<std::path::PathBuf, AppError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| AppError::server(format!("Failed to resolve cwd: {e}"), None))?;
        Ok(cwd.join(path))
    }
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
