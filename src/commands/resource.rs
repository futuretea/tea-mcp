use std::io::Write;
use std::path::Path;

use rmcp::model::{ReadResourceResult, Reference};
use serde_json::json;

use crate::bridge::client::send_session_request;
use crate::bridge::protocol::{IpcMethod, extract_resource_bytes};
use crate::cli::ResourceAction;
use crate::error::AppError;
use crate::output::truncate_human;
use crate::storage::atomic_write_bytes;

use super::{CommandContext, run_complete_request};

const RESOURCE_FIELDS: &[&str] = &["uri", "name", "description", "mimeType", "size"];
const TEMPLATE_FIELDS: &[&str] = &["uriTemplate", "name", "description", "mimeType"];

pub async fn run(ctx: &CommandContext, action: ResourceAction) -> Result<(), AppError> {
    let session = ctx.resolve_session(None)?;
    match action {
        ResourceAction::List => run_resource_list(ctx, &session).await,
        ResourceAction::Templates => run_resource_templates(ctx, &session).await,
        ResourceAction::Read { uri, output, raw } => {
            run_resource_read(ctx, &session, uri, output, raw).await
        }
        ResourceAction::Complete { uri_template, args } => {
            run_complete_request(ctx, &session, Reference::for_resource(uri_template), &args).await
        }
        ResourceAction::Subscribe { uri, file } => {
            run_resource_subscribe(ctx, &session, uri, file).await
        }
        ResourceAction::Unsubscribe { uri } => run_resource_unsubscribe(ctx, &session, uri).await,
    }
}

async fn run_resource_list(ctx: &CommandContext, session: &str) -> Result<(), AppError> {
    let res = send_session_request(
        &ctx.paths,
        session,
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
    Ok(())
}

async fn run_resource_templates(ctx: &CommandContext, session: &str) -> Result<(), AppError> {
    let res = send_session_request(
        &ctx.paths,
        session,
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
    Ok(())
}

async fn run_resource_read(
    ctx: &CommandContext,
    session: &str,
    uri: String,
    output: Option<std::path::PathBuf>,
    raw: bool,
) -> Result<(), AppError> {
    let res = send_session_request(
        &ctx.paths,
        session,
        true,
        IpcMethod::ReadResource { uri: uri.clone() },
        ctx.timeout,
        Some(&ctx.store_choice),
    )
    .await?;
    ctx.emit_notices(&res.stderr_notices);

    if let Some(out_path) = output {
        let parsed: ReadResourceResult = serde_json::from_value(res.data.clone())
            .map_err(|e| AppError::server(format!("Invalid resource response: {e}"), None))?;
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
        let parsed: ReadResourceResult = serde_json::from_value(res.data)
            .map_err(|e| AppError::server(format!("Invalid resource response: {e}"), None))?;
        let bytes = extract_resource_bytes(&parsed);
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(&bytes)
            .map_err(|e| AppError::server(format!("Failed to write raw bytes: {e}"), None))?;
        stdout.flush().ok();
    } else if ctx.output.json {
        ctx.emit_json(res.data, &["contents", "_meta"])?;
    } else {
        let parsed: ReadResourceResult = serde_json::from_value(res.data)
            .map_err(|e| AppError::server(format!("Invalid resource response: {e}"), None))?;
        let text = String::from_utf8_lossy(&extract_resource_bytes(&parsed)).into_owned();
        println!("{}", truncate_human(&text, &ctx.output));
    }
    Ok(())
}

async fn run_resource_subscribe(
    ctx: &CommandContext,
    session: &str,
    uri: String,
    file: std::path::PathBuf,
) -> Result<(), AppError> {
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
        session,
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
    Ok(())
}

async fn run_resource_unsubscribe(
    ctx: &CommandContext,
    session: &str,
    uri: String,
) -> Result<(), AppError> {
    let res = send_session_request(
        &ctx.paths,
        session,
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
    Ok(())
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
