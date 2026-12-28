use chrono::Utc;
use serde_json::{Value, json};

use crate::cli::{AuthProviderAction, AuthProviderAddArgs};
use crate::error::AppError;
use crate::output::format_timestamp;
use crate::storage::providers::{
    CredentialProviderRecord, ProviderStore, parse_provider_config_json, parse_provider_env_pairs,
    validate_provider_command, validate_provider_name, validate_provider_timeouts,
};

use super::CommandContext;

const PROVIDER_FIELDS: &[&str] = &[
    "name",
    "command",
    "args",
    "env",
    "config",
    "timeoutSecs",
    "loginTimeoutSecs",
    "createdAt",
    "updatedAt",
];

pub fn run(ctx: &CommandContext, action: AuthProviderAction) -> Result<(), AppError> {
    match action {
        AuthProviderAction::Add(args) => run_add(ctx, args),
        AuthProviderAction::List => run_list(ctx),
        AuthProviderAction::Show { name } => run_show(ctx, name),
        AuthProviderAction::Remove { name } => run_remove(ctx, name),
    }
}

pub fn provider_to_json(rec: &CredentialProviderRecord, is_tty: bool) -> Value {
    json!({
        "name": rec.name,
        "command": rec.command,
        "args": rec.args,
        "env": rec.env,
        "config": rec.config,
        "timeoutSecs": rec.timeout_secs,
        "loginTimeoutSecs": rec.login_timeout_secs,
        "createdAt": format_timestamp(rec.created_at, is_tty),
        "updatedAt": format_timestamp(rec.updated_at, is_tty),
    })
}

fn run_add(ctx: &CommandContext, args: AuthProviderAddArgs) -> Result<(), AppError> {
    let name = validate_provider_name(&args.name)?;
    let command = validate_provider_command(&args.command)?;
    let env = parse_provider_env_pairs(&args.env)?;
    let config = parse_provider_config_json(args.config_json.as_deref())?;
    let (timeout_secs, login_timeout_secs) =
        validate_provider_timeouts(args.timeout_secs, args.login_timeout_secs)?;

    let now = Utc::now();
    let store = ProviderStore::new(ctx.paths.clone());
    let saved = store.update(|cfg| {
        let created_at = cfg
            .providers
            .get(&name)
            .map(|p| p.created_at)
            .unwrap_or(now);
        let rec = CredentialProviderRecord {
            name: name.clone(),
            command,
            args: args.args.clone(),
            env,
            config,
            timeout_secs,
            login_timeout_secs,
            created_at,
            updated_at: now,
        };
        cfg.providers.insert(name.clone(), rec.clone());
        Ok(rec)
    })?;

    if ctx.output.json {
        ctx.emit_json(provider_to_json(&saved, ctx.output.is_tty), PROVIDER_FIELDS)?;
    } else {
        println!(
            "Saved credential provider `{}` -> {}",
            saved.name, saved.command
        );
    }
    Ok(())
}

fn run_list(ctx: &CommandContext) -> Result<(), AppError> {
    let cfg = ProviderStore::new(ctx.paths.clone()).load()?;
    let rows: Vec<Value> = cfg
        .providers
        .values()
        .map(|p| provider_to_json(p, ctx.output.is_tty))
        .collect();
    if ctx.output.json {
        ctx.emit_json(Value::Array(rows), PROVIDER_FIELDS)?;
    } else if rows.is_empty() {
        println!(
            "No credential providers configured. Add one with `tea-mcp auth provider add <name> --command <bin>`."
        );
    } else {
        for p in cfg.providers.values() {
            println!(
                "{} -> {} (timeout={}s, loginTimeout={}s)",
                p.name, p.command, p.timeout_secs, p.login_timeout_secs
            );
        }
    }
    Ok(())
}

fn run_show(ctx: &CommandContext, name: String) -> Result<(), AppError> {
    let trimmed = name.trim();
    let rec = ProviderStore::new(ctx.paths.clone())
        .get(trimmed)?
        .ok_or_else(|| {
            AppError::not_found(
                format!("Credential provider `{trimmed}` not found."),
                Some("List configured providers with `tea-mcp auth provider list`.".into()),
            )
        })?;
    if ctx.output.json {
        ctx.emit_json(provider_to_json(&rec, ctx.output.is_tty), PROVIDER_FIELDS)?;
    } else {
        println!("Name:          {}", rec.name);
        println!("Command:       {}", rec.command);
        if !rec.args.is_empty() {
            println!("Args:          {}", rec.args.join(" "));
        }
        println!("Timeout:       {}s", rec.timeout_secs);
        println!("Login Timeout: {}s", rec.login_timeout_secs);
        if !rec.config.is_empty() {
            println!(
                "Config:        {}",
                serde_json::to_string(&rec.config).unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn run_remove(ctx: &CommandContext, name: String) -> Result<(), AppError> {
    let trimmed = name.trim();
    let removed = ProviderStore::new(ctx.paths.clone())
        .update(|cfg| Ok(cfg.providers.remove(trimmed).is_some()))?;
    if !removed {
        return Err(AppError::not_found(
            format!("Credential provider `{trimmed}` not found."),
            Some("List configured providers with `tea-mcp auth provider list`.".into()),
        ));
    }
    if ctx.output.json {
        ctx.emit_json(
            json!({ "name": trimmed, "removed": true }),
            &["name", "removed"],
        )?;
    } else {
        println!("Removed credential provider `{trimmed}`.");
    }
    Ok(())
}
