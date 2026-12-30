use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

use crate::auth::{
    ExecCredentialRuntime, ResolvedRuntimeAuth, build_runtime_auth, canonical_profile_key,
    load_registered_provider, resolve_profile_target,
};
use crate::cli::args::CredentialStoreChoice;
use crate::error::AppError;
use crate::mcp::{
    McpConnectOptions, McpConnectOutcome, McpNotification, connect_rmcp_with_handshake_timeout,
};
use crate::paths::AppPaths;
use crate::storage::credentials::{CredentialBackend, build_credential_backend};
use crate::storage::sessions::{SessionStore, SessionTargetSpec};

pub(crate) use super::diagnostics::log_startup_failure;
use super::diagnostics::log_startup_phase;
use super::protocol::{BridgeBootstrapFrame, append_redacted_log};
use super::state::{prepare_transport_target, snapshot_secrets};

pub(crate) struct BootstrappedBridge {
    pub(crate) frame: BridgeBootstrapFrame,
    pub(crate) outcome: McpConnectOutcome,
    pub(crate) notify_rx: mpsc::Receiver<McpNotification>,
    pub(crate) shared_secrets: Arc<StdRwLock<Vec<String>>>,
    pub(crate) log_path: PathBuf,
    pub(crate) started_at: Instant,
}

fn compute_child_startup_budget(timeout_secs: u64) -> Duration {
    let total = Duration::from_secs(timeout_secs.max(1));
    if total >= Duration::from_secs(2) {
        total.saturating_sub(Duration::from_millis(500))
    } else {
        total
    }
}

async fn read_bootstrap_frame_from_stdin(
    session_name: &str,
) -> Result<BridgeBootstrapFrame, AppError> {
    let mut raw = String::new();
    let mut reader = BufReader::new(tokio::io::stdin());
    reader.read_line(&mut raw).await.map_err(|e| {
        AppError::server(
            format!("Failed to read bridge bootstrap frame from stdin: {e}"),
            None,
        )
    })?;
    let frame: BridgeBootstrapFrame = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::usage(format!("Invalid bridge bootstrap JSON frame: {e}"), None))?;
    if frame.session_name != session_name {
        return Err(AppError::usage(
            format!(
                "Bridge session mismatch: arg `{session_name}` != frame `{}`",
                frame.session_name
            ),
            None,
        ));
    }
    Ok(frame)
}

async fn build_runtime_auth_for_frame(
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    shared_secrets: Arc<StdRwLock<Vec<String>>>,
) -> Result<Option<ResolvedRuntimeAuth>, AppError> {
    if frame.profile.is_none() && frame.credential_provider.is_none() {
        return Ok(None);
    }
    let profile = frame.profile.as_deref().unwrap_or("default");
    let server_url = match (&frame.profile_server_url, &frame.target) {
        (Some(u), _) => u.clone(),
        (None, SessionTargetSpec::Http { url }) => url.clone(),
        (None, SessionTargetSpec::Stdio { .. }) => return Ok(None),
    };
    let choice = frame
        .credential_store_choice
        .clone()
        .unwrap_or(CredentialStoreChoice::Keychain);
    let backend: Arc<dyn CredentialBackend> =
        Arc::from(build_credential_backend(paths.clone(), &choice));
    if let Some(provider_name) = &frame.credential_provider {
        let profiles = SessionStore::new(paths.clone()).load_profiles()?;
        let matched = resolve_profile_target(&server_url, profile, &profiles)?;
        let matches_stored_exec = matched.as_ref().is_some_and(|m| {
            m.grant == crate::auth::GRANT_EXEC
                && m.provider.as_deref() == Some(provider_name.as_str())
        });
        if !matches_stored_exec {
            let provider = load_registered_provider(paths, provider_name)?;
            let profile_key = canonical_profile_key(&server_url, profile)?;
            let runtime = Arc::new(ExecCredentialRuntime::new(
                paths.clone(),
                backend,
                provider,
                profile_key,
                server_url,
                profile.to_string(),
                vec![],
                frame.insecure,
                false,
                Some(shared_secrets),
            ));
            return Ok(Some(ResolvedRuntimeAuth::Exec(runtime)));
        }
    }
    if let Some(resolved) = build_runtime_auth(
        &server_url,
        profile,
        paths,
        Arc::clone(&backend),
        frame.insecure,
        Some(Arc::clone(&shared_secrets)),
    )
    .await?
    {
        return Ok(Some(resolved));
    }
    Err(AppError::auth(
        format!("No stored credentials for profile `{profile}`."),
        Some(format!(
            "Run `tea-mcp auth login {server_url} --profile {profile}` first."
        )),
    ))
}

async fn resolve_auth_with_budget(
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    shared_secrets: &Arc<StdRwLock<Vec<String>>>,
    log_path: &Path,
    started_at: Instant,
    deadline: Instant,
) -> Result<Option<ResolvedRuntimeAuth>, AppError> {
    let snap = snapshot_secrets(shared_secrets);
    log_startup_phase(
        log_path,
        &frame.instance_id,
        "auth_init",
        started_at,
        frame.profile.as_deref().unwrap_or("none"),
        &snap,
    );
    let remaining = deadline.saturating_duration_since(Instant::now());
    let res = tokio::time::timeout(
        remaining,
        build_runtime_auth_for_frame(paths, frame, Arc::clone(shared_secrets)),
    )
    .await;
    match res {
        Ok(Ok(auth)) => Ok(auth),
        Ok(Err(err)) => {
            let snap = snapshot_secrets(shared_secrets);
            log_startup_failure(
                log_path,
                &frame.instance_id,
                "auth_init",
                started_at,
                &err,
                &snap,
            );
            Err(err)
        }
        Err(_) => {
            let err = AppError::network(
                "auth_init_timeout",
                format!(
                    "Timed out initializing auth for session `{}` after {:.1}s.",
                    frame.session_name,
                    started_at.elapsed().as_secs_f64()
                ),
                false,
                Some(format!(
                    "Check OAuth metadata/provider responsiveness or inspect `tea-mcp session logs {}`.",
                    frame.session_name
                )),
            );
            let snap = snapshot_secrets(shared_secrets);
            log_startup_failure(
                log_path,
                &frame.instance_id,
                "auth_init",
                started_at,
                &err,
                &snap,
            );
            Err(err)
        }
    }
}

async fn connect_upstream_with_budget(
    frame: &BridgeBootstrapFrame,
    runtime_auth: Option<ResolvedRuntimeAuth>,
    shared_secrets: &Arc<StdRwLock<Vec<String>>>,
    log_path: &Path,
    started_at: Instant,
    deadline: Instant,
) -> Result<(McpConnectOutcome, mpsc::Receiver<McpNotification>), AppError> {
    let (target, auth_manager, exec_auth) =
        prepare_transport_target(frame, runtime_auth, shared_secrets);
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        let err = AppError::network(
            "connect_timeout",
            format!(
                "Startup timeout budget exhausted before connecting upstream for session `{}`.",
                frame.session_name
            ),
            false,
            Some(format!(
                "Increase `--timeout` or inspect `tea-mcp session logs {}`.",
                frame.session_name
            )),
        );
        let snap = snapshot_secrets(shared_secrets);
        log_startup_failure(
            log_path,
            &frame.instance_id,
            "upstream_connect",
            started_at,
            &err,
            &snap,
        );
        return Err(err);
    }
    let snap = snapshot_secrets(shared_secrets);
    log_startup_phase(
        log_path,
        &frame.instance_id,
        "upstream_connect",
        started_at,
        &format!("remaining_ms={}", remaining.as_millis()),
        &snap,
    );
    let (notify_tx, notify_rx) = mpsc::channel(256);
    let rpc_timeout = Duration::from_secs(frame.timeout_secs.max(1));
    let outcome = connect_rmcp_with_handshake_timeout(
        McpConnectOptions {
            target,
            timeout: rpc_timeout,
            insecure: frame.insecure,
            auth_manager,
            exec_auth,
            profile_hint: frame.profile.clone(),
            shared_secrets: Some(Arc::clone(shared_secrets)),
        },
        remaining,
        notify_tx,
    )
    .await
    .inspect_err(|err| {
        let snap = snapshot_secrets(shared_secrets);
        log_startup_failure(
            log_path,
            &frame.instance_id,
            "upstream_connect",
            started_at,
            err,
            &snap,
        );
    })?;
    Ok((outcome, notify_rx))
}

pub(crate) async fn bootstrap_bridge_from_stdin(
    session_name: &str,
    state_dir: PathBuf,
) -> Result<BootstrappedBridge, AppError> {
    let started_at = Instant::now();
    let frame = read_bootstrap_frame_from_stdin(session_name).await?;
    let paths = AppPaths::resolve(Some(state_dir));
    paths
        .ensure_dirs()
        .map_err(|e| AppError::server(format!("Failed to prepare state dir: {e}"), None))?;
    let shared_secrets = Arc::new(StdRwLock::new(frame.collect_secrets()));
    let log_path = paths.session_log_file(&frame.session_name);
    let deadline = started_at + compute_child_startup_budget(frame.timeout_secs);
    let target_kind = match &frame.target {
        SessionTargetSpec::Http { .. } => "http",
        SessionTargetSpec::Stdio { .. } => "stdio",
    };
    let snap = snapshot_secrets(&shared_secrets);
    log_startup_phase(
        &log_path,
        &frame.instance_id,
        "bootstrap_received",
        started_at,
        &format!("target={target_kind} timeout_secs={}", frame.timeout_secs),
        &snap,
    );

    let runtime_auth = resolve_auth_with_budget(
        &paths,
        &frame,
        &shared_secrets,
        &log_path,
        started_at,
        deadline,
    )
    .await?;
    let (outcome, notify_rx) = connect_upstream_with_budget(
        &frame,
        runtime_auth,
        &shared_secrets,
        &log_path,
        started_at,
        deadline,
    )
    .await?;

    let snap = snapshot_secrets(&shared_secrets);
    for warning in &outcome.warnings {
        append_redacted_log(&log_path, "warn", warning, &snap);
    }
    log_startup_phase(
        &log_path,
        &frame.instance_id,
        "ipc_bind",
        started_at,
        &format!("protocol={}", outcome.client.protocol_version()),
        &snap,
    );
    Ok(BootstrappedBridge {
        frame,
        outcome,
        notify_rx,
        shared_secrets,
        log_path,
        started_at,
    })
}
