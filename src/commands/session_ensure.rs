use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::auth::{ResolvedProfileTarget, is_local_credential_store_error, resolve_profile_target};
use crate::bridge::client::{send_session_request, spawn_bridge_with_status};
use crate::bridge::protocol::{BridgeBootstrapFrame, IpcMethod};
use crate::cli::SessionEnsureArgs;
use crate::config::normalize_server_url;
use crate::error::{AppError, ExitStatus, RedactedSecret};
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
    "authServerUrl",
    "authOriginFallback",
    "metadata",
];

fn build_ensure_payload(
    name: &str,
    status: &str,
    protocol_version: Option<&str>,
    profile: Option<&str>,
    resolved_target: Option<&ResolvedProfileTarget>,
    metadata: Value,
) -> Value {
    json!({
        "name": name,
        "status": status,
        "protocolVersion": protocol_version,
        "profile": profile,
        "authGrant": resolved_target.map(|t| t.grant.as_str()),
        "authServerUrl": resolved_target.map(|t| t.server_url.as_str()),
        "authOriginFallback": resolved_target.is_some_and(|t| t.from_origin_fallback),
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
        hasher.update(b"|");
        hasher.update(
            p.updated_at
                .timestamp_nanos_opt()
                .unwrap_or(0)
                .to_le_bytes(),
        );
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
    auto_oauth: bool,
    has_auth_header: bool,
) -> AppError {
    if !auto_oauth || has_auth_header || err.exit != ExitStatus::Auth {
        return err;
    }
    let SessionTargetSpec::Http { url } = target else {
        return err;
    };
    let lower = err.message.to_ascii_lowercase();
    if is_local_credential_store_error(&lower) {
        return err;
    }
    let is_auth_challenge = [
        "401",
        "unauthorized",
        "www-authenticate",
        "authrequired",
        "auth required",
        "mcp authentication failed",
        "no stored",
        "requires oauth",
        "authentication required",
        "invalid_token",
        "invalid_grant",
        "token expired",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if is_auth_challenge {
        let bearer_target = url::Url::parse(url)
            .ok()
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_else(|| url.to_string());
        let profile_flag = if profile_name == "default" {
            String::new()
        } else {
            format!(" --profile {profile_name}")
        };
        AppError {
            exit: ExitStatus::Auth,
            category: "needs_auth".into(),
            message: format!(
                "MCP server `{url}` requires authentication for profile `{profile_name}`."
            ),
            retryable: false,
            hint: Some(format!(
                "Run `tea-mcp auth login {url}{profile_flag}` (OAuth 2.1) or `printf '%s' \"$TOKEN\" | tea-mcp auth login {bearer_target}{profile_flag} --token-stdin --grant bearer` (API key)."
            )),
        }
    } else {
        err
    }
}

async fn try_reuse_live_session(
    ctx: &CommandContext,
    store: &SessionStore,
    name: &str,
    fingerprint: &str,
    resolved_target: Option<&ResolvedProfileTarget>,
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
        meta.data,
    ))
}

struct EnsureBridgePlan {
    name: String,
    target: SessionTargetSpec,
    headers: BTreeMap<String, RedactedSecret>,
    env: BTreeMap<String, RedactedSecret>,
    resolved_profile: Option<String>,
    profile_server_url: Option<String>,
    resolved_target: Option<ResolvedProfileTarget>,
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
        let backend = cred_backend
            .get_or_insert_with(|| build_credential_backend(ctx.paths.clone(), &ctx.store_choice));
        backend.get_secret(&slot).ok().flatten()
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

    let frame = BridgeBootstrapFrame {
        session_name: plan.name.clone(),
        instance_id: uuid::Uuid::new_v4().to_string(),
        state_dir: ctx.paths.home.clone(),
        target: plan.target.clone(),
        headers: plan.headers.into_iter().collect::<HashMap<_, _>>(),
        env: plan.env.into_iter().collect::<HashMap<_, _>>(),
        profile: plan.resolved_profile,
        profile_server_url: plan.profile_server_url,
        insecure: plan.insecure,
        timeout_secs: plan.timeout.as_secs().max(5),
        proxy_bind: None,
        proxy_bearer_token: None,
        subscriptions: vec![],
        credential_store_choice: Some(ctx.store_choice.clone()),
        config_fingerprint: Some(plan.fingerprint),
    };

    let (rec, _, _) = match spawn_bridge_with_status(&ctx.paths, &frame, plan.timeout, None).await {
        Ok(ready) => ready,
        Err(err) => {
            rollback_ensure_secrets(ctx, &plan.name, &secret_guard, &mut cred_backend);
            return Err(map_needs_auth_if_applicable(
                err,
                &plan.target,
                &plan.requested_profile_name,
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

    Ok(build_ensure_payload(
        &rec.name,
        "connected",
        rec.protocol_version.as_deref(),
        rec.profile.as_deref(),
        plan.resolved_target.as_ref(),
        meta,
    ))
}

struct ResolvedEnsureAuth {
    resolved_profile: Option<String>,
    profile_server_url: Option<String>,
    resolved_target: Option<ResolvedProfileTarget>,
}

fn resolve_ensure_auth_target(
    store: &SessionStore,
    target: &SessionTargetSpec,
    profile_name: &str,
    has_auth_header: bool,
    auto_oauth: bool,
) -> Result<ResolvedEnsureAuth, AppError> {
    let profiles = store.load_profiles()?;
    let resolved_target = match target {
        SessionTargetSpec::Http { url } if !has_auth_header && auto_oauth => {
            resolve_profile_target(url, profile_name, &profiles)?
        }
        _ => None,
    };
    let (resolved_profile, profile_server_url) = match (target, &resolved_target) {
        (SessionTargetSpec::Http { url }, Some(_)) => {
            (Some(profile_name.to_string()), Some(url.clone()))
        }
        _ => (None, None),
    };
    Ok(ResolvedEnsureAuth {
        resolved_profile,
        profile_server_url,
        resolved_target,
    })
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
        &store,
        &target,
        &requested_profile_name,
        has_auth_header,
        req.auto_oauth,
    )?;

    let fingerprint = compute_config_fingerprint(
        &target,
        &req.headers,
        &req.env,
        auth.resolved_target.as_ref(),
        insecure,
    );

    if let Some(reused) = try_reuse_live_session(
        ctx,
        &store,
        &req.name,
        &fingerprint,
        auth.resolved_target.as_ref(),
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
            resolved_profile: auth.resolved_profile,
            profile_server_url: auth.profile_server_url,
            resolved_target: auth.resolved_target,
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

fn emit_ensure_output(ctx: &CommandContext, payload: Value) -> Result<(), AppError> {
    if ctx.output.json {
        ctx.emit_json(payload, ENSURE_FIELDS)
    } else {
        println!(
            "Session `{}` [{}] (protocol {})",
            payload["name"].as_str().unwrap_or(""),
            payload["status"].as_str().unwrap_or(""),
            payload["protocolVersion"].as_str().unwrap_or("unknown"),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_auth_hint_supports_oauth_and_bearer_without_false_redaction() {
        let target = SessionTargetSpec::Http {
            url: "https://obot.example.com/mcp-connect/vmcp1abc".into(),
        };
        let mapped = map_needs_auth_if_applicable(
            AppError::auth("401 Unauthorized", None),
            &target,
            "default",
            true,
            false,
        );
        assert_eq!(mapped.category, "needs_auth");
        let rendered = mapped.render_stderr(true, &[]);
        assert!(rendered.contains("auth login https://obot.example.com/mcp-connect/vmcp1abc"));
        assert!(
            rendered.contains("auth login https://obot.example.com --token-stdin --grant bearer")
        );
        assert!(!rendered.contains("[REDACTED]"));
    }
}
