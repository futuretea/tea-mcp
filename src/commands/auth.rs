use std::sync::Arc;

use crate::auth::{
    AuthLoginSecrets, GRANT_EXEC, canonical_profile_key, run_auth_login, run_exec_logout,
};
use crate::cli::{AuthAction, AuthGrant, AuthLoginArgs};
use crate::error::{AppError, RedactedSecret};
use crate::output::format_timestamp;
use crate::storage::credentials::{CredentialBackend, auth_slot, build_credential_backend};
use crate::storage::sessions::{AuthProfileMeta, SessionStore};
use serde_json::{Value, json};

use super::{CommandContext, read_secret_from_stdin};

const AUTH_FIELDS: &[&str] = &[
    "profile",
    "serverUrl",
    "issuer",
    "grant",
    "provider",
    "account",
    "scopes",
    "expiresAt",
    "storeBackend",
];

pub async fn run(ctx: &CommandContext, action: AuthAction) -> Result<(), AppError> {
    match action {
        AuthAction::Login(args) => run_login(ctx, *args).await,
        AuthAction::List => run_list(ctx),
        AuthAction::Status { server, profile } => run_status(ctx, server, profile),
        AuthAction::Provider { action } => super::auth_provider::run(ctx, action),
        AuthAction::Logout { server, profile } => run_logout(ctx, server, profile).await,
    }
}

async fn run_login(ctx: &CommandContext, args: AuthLoginArgs) -> Result<(), AppError> {
    if ctx.insecure {
        eprintln!(
            "WARNING: TLS certificate verification is disabled (`--insecure`). Do not use in production."
        );
    }
    let client_secret = if args.client_secret_stdin {
        Some(read_secret_from_stdin("--client-secret-stdin")?)
    } else {
        std::env::var("TEA_MCP_CLIENT_SECRET")
            .ok()
            .filter(|v| !v.is_empty())
            .map(RedactedSecret::new)
    };
    let bearer_token = if args.grant == AuthGrant::Bearer {
        if args.token_stdin {
            Some(read_secret_from_stdin("--token-stdin")?)
        } else {
            std::env::var("TEA_MCP_BEARER_TOKEN")
                .ok()
                .filter(|v| !v.is_empty())
                .map(RedactedSecret::new)
        }
    } else {
        None
    };

    let backend: Arc<dyn CredentialBackend> = Arc::from(build_credential_backend(
        ctx.paths.clone(),
        &ctx.store_choice,
    ));
    let store = SessionStore::new(ctx.paths.clone());

    let meta = run_auth_login(
        &args,
        &ctx.paths,
        &ctx.store_choice,
        backend,
        &store,
        ctx.prompt_gate,
        AuthLoginSecrets {
            client_secret,
            bearer_token,
        },
        ctx.insecure,
    )
    .await?;

    let payload = profile_to_json(&meta, ctx.output.is_tty);
    if ctx.output.json {
        ctx.emit_json(payload, AUTH_FIELDS)?;
    } else {
        println!(
            "Authenticated `{}` (profile `{}`, grant `{}`, store `{}`)",
            meta.server_url, meta.profile, meta.grant, meta.store_backend
        );
    }
    Ok(())
}

fn run_list(ctx: &CommandContext) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let reg = store.load_profiles()?;
    let rows: Vec<Value> = reg
        .profiles
        .values()
        .map(|m| profile_to_json(m, ctx.output.is_tty))
        .collect();

    if ctx.output.json {
        ctx.emit_json(Value::Array(rows), AUTH_FIELDS)?;
    } else if rows.is_empty() {
        println!("No auth profiles. Authenticate with `tea-mcp auth login <server-url>`.");
    } else {
        for m in reg.profiles.values() {
            let exp = m
                .expires_at
                .map(|t| format_timestamp(t, ctx.output.is_tty))
                .unwrap_or_else(|| "unknown".into());
            println!(
                "{} (profile `{}`) [{}] expires={} store={}",
                m.server_url, m.profile, m.grant, exp, m.store_backend
            );
        }
    }
    Ok(())
}

fn run_status(
    ctx: &CommandContext,
    server: Option<String>,
    profile: String,
) -> Result<(), AppError> {
    let store = SessionStore::new(ctx.paths.clone());
    let reg = store.load_profiles()?;
    let meta = if let Some(srv) = server {
        let key = canonical_profile_key(&srv, &profile)?;
        reg.profiles.get(&key).cloned().ok_or_else(|| {
            AppError::not_found(
                format!("Auth profile `{profile}` for `{srv}` not found."),
                Some(format!(
                    "Run `tea-mcp auth login {srv} --profile {profile}`."
                )),
            )
        })?
    } else if reg.profiles.len() == 1 {
        reg.profiles.values().next().cloned().unwrap()
    } else {
        return Err(AppError::usage(
            "Specify `<server-url>` when inspecting auth status with zero or multiple profiles.",
            Some("List profiles with `tea-mcp auth list`.".into()),
        ));
    };

    let payload = profile_to_json(&meta, ctx.output.is_tty);
    if ctx.output.json {
        ctx.emit_json(payload, AUTH_FIELDS)?;
    } else {
        println!(
            "Profile: {} ({})\nGrant:   {}\nStore:   {}\nExpires: {}",
            meta.profile,
            meta.server_url,
            meta.grant,
            meta.store_backend,
            meta.expires_at
                .map(|t| format_timestamp(t, ctx.output.is_tty))
                .unwrap_or_else(|| "unknown".into()),
        );
    }
    Ok(())
}

async fn run_logout(ctx: &CommandContext, server: String, profile: String) -> Result<(), AppError> {
    let key = canonical_profile_key(&server, &profile)?;
    let store = SessionStore::new(ctx.paths.clone());
    let existing = store.load_profiles()?.profiles.get(&key).cloned();

    let skip_vault_delete = existing
        .as_ref()
        .is_some_and(|m| m.grant == GRANT_EXEC && m.store_backend.starts_with("exec:"));
    if !skip_vault_delete {
        let backend = build_credential_backend(ctx.paths.clone(), &ctx.store_choice);
        backend.delete_secret(&auth_slot(&key))?;
    }
    let removed = store.update_profiles(|reg| Ok(reg.profiles.remove(&key).is_some()))?;

    if let Some(meta) = &existing
        && meta.grant == GRANT_EXEC
        && let Some(provider_name) = &meta.provider
        && let Err(err) = run_exec_logout(
            &ctx.paths,
            provider_name,
            &meta.server_url,
            &meta.profile,
            ctx.insecure,
        )
        .await
    {
        eprintln!(
            "WARNING: External credential provider `{provider_name}` logout reported an error: {}",
            err.message
        );
    }

    if ctx.output.json {
        ctx.emit_json(
            json!({ "profile": profile, "serverUrl": server, "removed": removed }),
            &["profile", "serverUrl", "removed"],
        )?;
    } else if removed {
        println!("Logged out `{server}` (profile `{profile}`).");
    } else {
        println!("No stored profile `{profile}` for `{server}`.");
    }
    Ok(())
}

pub fn profile_to_json(m: &AuthProfileMeta, is_tty: bool) -> Value {
    json!({
        "profile": m.profile,
        "serverUrl": m.server_url,
        "issuer": m.issuer,
        "grant": m.grant,
        "provider": m.provider,
        "account": m.account,
        "scopes": m.scopes,
        "expiresAt": m.expires_at.map(|t| format_timestamp(t, is_tty)),
        "storeBackend": m.store_backend,
    })
}
