use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::auth::{
    ResolvedProfileTarget, load_registered_provider, map_http_needs_auth, resolve_profile_target,
};
use crate::bridge::client::{send_session_request, spawn_bridge_with_status};
use crate::bridge::protocol::{BridgeBootstrapFrame, IpcMethod};
use crate::cli::SessionEnsureArgs;
use crate::config::normalize_server_url;
use crate::error::{AppError, RedactedSecret};
use crate::output::format_timestamp;
use crate::storage::credentials::{
    CredentialBackend, SessionSecretBundle, build_credential_backend, session_slot,
};
use crate::storage::sessions::{SessionStatus, SessionStore, SessionTargetSpec, is_bridge_alive};

use super::CommandContext;

const ENSURE_FIELDS: &[&str] = &[
    "name",
    "status",
    "protocolVersion",
    "profile",
    "authGrant",
    "authProvider",
    "authServerUrl",
    "authOriginFallback",
    "authExpiresAt",
    "metadata",
];

fn build_ensure_payload(
    name: &str,
    status: &str,
    protocol_version: Option<&str>,
    profile: Option<&str>,
    resolved_target: Option<&ResolvedProfileTarget>,
    requested_provider: Option<&str>,
    metadata: Value,
) -> Value {
    let auth_provider = resolved_target
        .and_then(|t| t.provider.as_deref())
        .or(requested_provider);
    json!({
        "name": name,
        "status": status,
        "protocolVersion": protocol_version,
        "profile": profile,
        "authGrant": resolved_target.map(|t| t.grant.as_str()).or_else(|| requested_provider.map(|_| "exec")),
        "authProvider": auth_provider,
        "authServerUrl": resolved_target.map(|t| t.server_url.as_str()),
        "authOriginFallback": resolved_target.is_some_and(|t| t.from_origin_fallback),
        "authExpiresAt": resolved_target.and_then(|t| t.expires_at).map(|t| format_timestamp(t, false)),
        "metadata": metadata,
    })
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionEnsureRequest {
    name: String,
    target: SessionTargetSpec,
    #[serde(default)]
    headers: BTreeMap<String, RedactedSecret>,
    #[serde(default)]
    env: BTreeMap<String, RedactedSecret>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    credential_provider: Option<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    insecure: Option<bool>,
    #[serde(default = "default_true")]
    auto_oauth: bool,
}

fn compute_config_fingerprint(
    target: &SessionTargetSpec,
    headers: &BTreeMap<String, RedactedSecret>,
    env: &BTreeMap<String, RedactedSecret>,
    resolved_profile: Option<&ResolvedProfileTarget>,
    credential_provider: Option<&str>,
    insecure: bool,
) -> String {
    let mut hasher = Sha256::new();
    let target_json = serde_json::to_string(target).unwrap_or_default();
    hasher.update(b"target:");
    hasher.update(target_json.as_bytes());
    hasher.update(b"\nprofile:");
    if let Some(p) = resolved_profile {
        hasher.update(p.key.as_bytes());
        hasher.update(b"|");
        hasher.update(p.grant.as_bytes());
        if let Some(provider) = &p.provider {
            hasher.update(b"|");
            hasher.update(provider.as_bytes());
        }
        hasher.update(b"|");
        hasher.update(
            p.updated_at
                .timestamp_nanos_opt()
                .unwrap_or(0)
                .to_le_bytes(),
        );
    }
    hasher.update(b"\nprovider:");
    if let Some(provider) = credential_provider {
        hasher.update(provider.as_bytes());
    }
    hasher.update(b"\ninsecure:");
    hasher.update(if insecure { b"1" } else { b"0" });
    for (k, v) in headers {
        hasher.update(b"\nh:");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(Sha256::digest(v.expose().as_bytes()));
    }
    for (k, v) in env {
        hasher.update(b"\ne:");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(Sha256::digest(v.expose().as_bytes()));
    }
    hex::encode(hasher.finalize())
}

fn normalize_target(target: SessionTargetSpec) -> Result<SessionTargetSpec, AppError> {
    match target {
        SessionTargetSpec::Http { url } => Ok(SessionTargetSpec::Http {
            url: normalize_server_url(&url)?,
        }),
        SessionTargetSpec::Stdio { command, args, cwd } => {
            if command.trim().is_empty() {
                return Err(AppError::usage(
                    "Stdio target requires a non-empty `command`.",
                    None,
                ));
            }
            let normalized_cwd = cwd.and_then(|c| {
                let trimmed = c.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            });
            Ok(SessionTargetSpec::Stdio {
                command,
                args,
                cwd: normalized_cwd,
            })
        }
    }
}

fn read_ensure_request(args: &SessionEnsureArgs) -> Result<SessionEnsureRequest, AppError> {
    if !args.from_stdin {
        return Err(AppError::usage(
            "`session ensure` requires `--from-stdin` so headers and env secrets stay off argv.",
            Some("Pipe a JSON SessionEnsureRequest object to `tea-mcp session ensure --from-stdin --json`.".into()),
        ));
    }
    let mut raw = String::new();
    std::io::stdin().read_to_string(&mut raw).map_err(|e| {
        AppError::usage(
            format!("Failed to read ensure payload from stdin: {e}"),
            None,
        )
    })?;
    let req: SessionEnsureRequest = serde_json::from_str(raw.trim()).map_err(|e| {
        AppError::usage(
            format!(
                "Invalid JSON payload for `session ensure --from-stdin` at line {}, column {}.",
                e.line(),
                e.column()
            ),
            None,
        )
    })?;
    if req.name.trim().is_empty() {
        return Err(AppError::usage("`name` must be non-empty.", None));
    }
    Ok(req)
}

fn map_needs_auth_if_applicable(
    err: AppError,
    target: &SessionTargetSpec,
    profile_name: &str,
    provider_name: Option<&str>,
    auto_oauth: bool,
    has_auth_header: bool,
) -> AppError {
    if !auto_oauth || has_auth_header {
        return err;
    }
    let SessionTargetSpec::Http { url } = target else {
        return err;
    };
    map_http_needs_auth(err, url, profile_name, provider_name)
}

async fn try_reuse_live_session(
    ctx: &CommandContext,
    store: &SessionStore,
    name: &str,
    fingerprint: &str,
    resolved_target: Option<&ResolvedProfileTarget>,
    requested_provider: Option<&str>,
    timeout: Duration,
) -> Option<Value> {
    let reg = store.load_sessions().ok()?;
    let rec = reg.sessions.get(name)?;
    if rec.status == SessionStatus::Closed
        || rec.config_fingerprint.as_deref() != Some(fingerprint)
        || !is_bridge_alive(Path::new(&rec.bridge_lock_path))
    {
        return None;
    }
    // Use `idempotent = false` so a dead bridge falls through to cold spawn instead of
    // auto-respawning and reporting `"status": "reused"`.
    let meta = send_session_request(
        &ctx.paths,
        name,
        false,
        IpcMethod::ServerMetadata,
        timeout,
        Some(&ctx.store_choice),
    )
    .await
    .ok()?;
    Some(build_ensure_payload(
        &rec.name,
        "reused",
        rec.protocol_version.as_deref(),
        rec.profile.as_deref(),
        resolved_target,
        requested_provider,
        meta.data,
    ))
}

struct EnsureBridgePlan {
    name: String,
    target: SessionTargetSpec,
    headers: BTreeMap<String, RedactedSecret>,
    env: BTreeMap<String, RedactedSecret>,
    auth: ResolvedEnsureAuth,
    requested_profile_name: String,
    auto_oauth: bool,
    has_auth_header: bool,
    insecure: bool,
    timeout: Duration,
    fingerprint: String,
    prior_had_secrets: bool,
}

struct SecretWriteGuard {
    wrote_new: bool,
    prior_secret: Option<RedactedSecret>,
}

fn prepare_ensure_secrets(
    ctx: &CommandContext,
    name: &str,
    headers: &BTreeMap<String, RedactedSecret>,
    env: &BTreeMap<String, RedactedSecret>,
    prior_had_secrets: bool,
    cred_backend: &mut Option<Box<dyn CredentialBackend>>,
) -> Result<SecretWriteGuard, AppError> {
    let slot = session_slot(name);
    let prior_secret = if prior_had_secrets {
        cred_backend
            .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice))
            .get_secret(&slot)
            .ok()
            .flatten()
    } else {
        None
    };
    let bundle = SessionSecretBundle {
        headers: headers.clone(),
        stdio_env: env.clone(),
        proxy_bearer_token: None,
    };
    if bundle.is_empty() {
        return Ok(SecretWriteGuard {
            wrote_new: false,
            prior_secret,
        });
    }
    let backend = cred_backend
        .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice));
    let encoded = serde_json::to_string(&bundle)
        .map_err(|e| AppError::server(format!("Failed to encode session secrets: {e}"), None))?;
    backend.set_secret(&slot, &RedactedSecret::new(encoded))?;
    Ok(SecretWriteGuard {
        wrote_new: true,
        prior_secret,
    })
}

fn rollback_ensure_secrets(
    ctx: &CommandContext,
    name: &str,
    guard: &SecretWriteGuard,
    cred_backend: &mut Option<Box<dyn CredentialBackend>>,
) {
    if !guard.wrote_new {
        return;
    }
    let backend = cred_backend
        .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice));
    let slot = session_slot(name);
    if let Some(prev) = &guard.prior_secret {
        let _ = backend.set_secret(&slot, prev);
    } else {
        let _ = backend.delete_secret(&slot);
    }
}

fn build_ensure_bootstrap_frame(
    ctx: &CommandContext,
    plan: &EnsureBridgePlan,
) -> BridgeBootstrapFrame {
    BridgeBootstrapFrame {
        session_name: plan.name.clone(),
        instance_id: uuid::Uuid::new_v4().to_string(),
        state_dir: ctx.paths.home.clone(),
        target: plan.target.clone(),
        headers: plan.headers.clone().into_iter().collect::<HashMap<_, _>>(),
        env: plan.env.clone().into_iter().collect::<HashMap<_, _>>(),
        profile: plan.auth.resolved_profile.clone(),
        profile_server_url: plan.auth.profile_server_url.clone(),
        credential_provider: plan.auth.credential_provider.clone(),
        insecure: plan.insecure,
        timeout_secs: plan.timeout.as_secs().max(1),
        proxy_bind: None,
        proxy_bearer_token: None,
        subscriptions: vec![],
        credential_store_choice: Some(ctx.store_choice.clone()),
        config_fingerprint: Some(plan.fingerprint.clone()),
    }
}

async fn spawn_ensured_bridge(
    ctx: &CommandContext,
    plan: EnsureBridgePlan,
) -> Result<Value, AppError> {
    let mut cred_backend: Option<Box<dyn CredentialBackend>> = None;
    let secret_guard = prepare_ensure_secrets(
        ctx,
        &plan.name,
        &plan.headers,
        &plan.env,
        plan.prior_had_secrets,
        &mut cred_backend,
    )?;
    let frame = build_ensure_bootstrap_frame(ctx, &plan);
    let effective_provider = plan
        .auth
        .resolved_target
        .as_ref()
        .and_then(|t| t.provider.as_deref())
        .or(plan.auth.credential_provider.as_deref());
    let (rec, _, _) = match spawn_bridge_with_status(&ctx.paths, &frame, plan.timeout, None).await {
        Ok(ready) => ready,
        Err(err) => {
            rollback_ensure_secrets(ctx, &plan.name, &secret_guard, &mut cred_backend);
            return Err(map_needs_auth_if_applicable(
                err,
                &plan.target,
                &plan.requested_profile_name,
                effective_provider,
                plan.auto_oauth,
                plan.has_auth_header,
            ));
        }
    };

    if !secret_guard.wrote_new && plan.prior_had_secrets {
        let backend = cred_backend
            .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice));
        let _ = backend.delete_secret(&session_slot(&plan.name));
    }

    let meta = send_session_request(
        &ctx.paths,
        &rec.name,
        true,
        IpcMethod::ServerMetadata,
        plan.timeout,
        Some(&ctx.store_choice),
    )
    .await?
    .data;

    let latest_auth_target = refresh_ensure_auth_target(&ctx.paths, &plan.auth);

    Ok(build_ensure_payload(
        &rec.name,
        "connected",
        rec.protocol_version.as_deref(),
        rec.profile.as_deref(),
        latest_auth_target.as_ref(),
        plan.auth.credential_provider.as_deref(),
        meta,
    ))
}

fn refresh_ensure_auth_target(
    paths: &crate::paths::AppPaths,
    auth: &ResolvedEnsureAuth,
) -> Option<ResolvedProfileTarget> {
    // Re-read profiles.json after bridge startup so cold connects reflect any OAuth refresh
    // or exec-provider cache write that happened during handshake, while preserving bound
    // credential_provider isolation (never falling back to an unrelated bearer profile).
    match (&auth.profile_server_url, &auth.resolved_profile) {
        (Some(url), Some(profile)) => SessionStore::new(paths.clone())
            .load_profiles()
            .ok()
            .and_then(|profiles| {
                resolve_profile_target(url, profile, &profiles)
                    .ok()
                    .flatten()
            })
            .filter(|t| match auth.credential_provider.as_deref() {
                Some(provider_name) => {
                    t.grant == crate::auth::GRANT_EXEC
                        && t.provider.as_deref() == Some(provider_name)
                }
                None => true,
            })
            .or_else(|| auth.resolved_target.clone()),
        _ => auth.resolved_target.clone(),
    }
}

struct ResolvedEnsureAuth {
    resolved_profile: Option<String>,
    profile_server_url: Option<String>,
    credential_provider: Option<String>,
    resolved_target: Option<ResolvedProfileTarget>,
}

fn resolve_ensure_auth_target(
    ctx: &CommandContext,
    store: &SessionStore,
    target: &SessionTargetSpec,
    profile_name: &str,
    requested_provider: Option<&str>,
    has_auth_header: bool,
    auto_oauth: bool,
) -> Result<ResolvedEnsureAuth, AppError> {
    let profiles = store.load_profiles()?;
    let trimmed_provider = requested_provider.map(str::trim).filter(|s| !s.is_empty());
    let validated_provider = match (target, trimmed_provider) {
        (SessionTargetSpec::Http { .. }, Some(provider_name)) if !has_auth_header && auto_oauth => {
            load_registered_provider(&ctx.paths, provider_name)?;
            Some(provider_name.to_string())
        }
        _ => None,
    };
    let raw_resolved = match target {
        SessionTargetSpec::Http { url } if !has_auth_header && auto_oauth => {
            resolve_profile_target(url, profile_name, &profiles)?
        }
        _ => None,
    };
    let resolved_target = match (&validated_provider, raw_resolved) {
        (Some(provider_name), Some(t))
            if t.grant == crate::auth::GRANT_EXEC
                && t.provider.as_deref() == Some(provider_name.as_str()) =>
        {
            Some(t)
        }
        (Some(_), _) => None,
        (None, other) => other,
    };
    let (resolved_profile, profile_server_url) =
        match (target, &resolved_target, &validated_provider) {
            (SessionTargetSpec::Http { url }, Some(_), _)
            | (SessionTargetSpec::Http { url }, None, Some(_)) => {
                (Some(profile_name.to_string()), Some(url.clone()))
            }
            _ => (None, None),
        };
    Ok(ResolvedEnsureAuth {
        resolved_profile,
        profile_server_url,
        credential_provider: validated_provider,
        resolved_target,
    })
}

fn emit_ensure_output(ctx: &CommandContext, payload: Value) -> Result<(), AppError> {
    if ctx.output.json {
        return ctx.emit_json(payload, ENSURE_FIELDS);
    }
    println!(
        "Session `{}` [{}] (protocol {})",
        payload["name"].as_str().unwrap_or(""),
        payload["status"].as_str().unwrap_or(""),
        payload["protocolVersion"].as_str().unwrap_or("unknown"),
    );
    Ok(())
}

pub(super) async fn run_ensure(
    ctx: &CommandContext,
    args: SessionEnsureArgs,
) -> Result<(), AppError> {
    let req = read_ensure_request(&args)?;
    let target = normalize_target(req.target)?;
    let insecure = req.insecure.unwrap_or(ctx.insecure);
    let timeout = req
        .timeout_secs
        .map(|s| Duration::from_secs(s.max(1)))
        .unwrap_or(ctx.timeout);
    let has_auth_header = req
        .headers
        .keys()
        .any(|k| k.eq_ignore_ascii_case("authorization"));
    let requested_profile_name = req.profile.unwrap_or_else(|| "default".to_string());
    let store = SessionStore::new(ctx.paths.clone());
    let auth = resolve_ensure_auth_target(
        ctx,
        &store,
        &target,
        &requested_profile_name,
        req.credential_provider.as_deref(),
        has_auth_header,
        req.auto_oauth,
    )?;
    let fingerprint = compute_config_fingerprint(
        &target,
        &req.headers,
        &req.env,
        auth.resolved_target.as_ref(),
        auth.credential_provider.as_deref(),
        insecure,
    );
    if let Some(reused) = try_reuse_live_session(
        ctx,
        &store,
        &req.name,
        &fingerprint,
        auth.resolved_target.as_ref(),
        auth.credential_provider.as_deref(),
        timeout,
    )
    .await
    {
        return emit_ensure_output(ctx, reused);
    }
    let prior_had_secrets = store
        .load_sessions()
        .ok()
        .and_then(|reg| reg.sessions.get(&req.name).map(|r| r.has_session_secrets))
        .unwrap_or(false);
    let payload = spawn_ensured_bridge(
        ctx,
        EnsureBridgePlan {
            name: req.name,
            target,
            headers: req.headers,
            env: req.env,
            auth,
            requested_profile_name,
            auto_oauth: req.auto_oauth,
            has_auth_header,
            insecure,
            timeout,
            fingerprint,
            prior_had_secrets,
        },
    )
    .await?;
    emit_ensure_output(ctx, payload)
}
