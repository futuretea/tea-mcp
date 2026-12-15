use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use chrono::Utc;
use interprocess::local_socket::ListenerOptions;
use interprocess::local_socket::tokio::prelude::*;
use rmcp::transport::auth::AuthorizationManager;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{RwLock, broadcast, mpsc, oneshot};

use crate::auth::build_runtime_auth_manager;
use crate::cli::args::CredentialStoreChoice;
use crate::error::AppError;
use crate::mcp::{
    McpConnectOptions, McpNotification, McpTransportTarget, McpUpstream, connect_rmcp,
};
use crate::paths::AppPaths;
use crate::proxy::server::{ProxyConfig, start_proxy_server};
use crate::storage::credentials::{CredentialBackend, build_credential_backend};
use crate::storage::sessions::{
    ResourceSubscriptionRecord, SessionRecord, SessionStatus, SessionStore, SessionTargetSpec,
    acquire_bridge_liveness_lock,
};

use super::dispatch::{handle_ipc_connection, sync_resource_to_file};
use super::protocol::{BridgeBootstrapFrame, append_redacted_log, to_socket_name};

#[derive(Clone)]
pub(crate) struct BridgeState {
    pub(crate) frame: Arc<BridgeBootstrapFrame>,
    pub(crate) upstream: Arc<dyn McpUpstream>,
    pub(crate) store: SessionStore,
    pub(crate) subscriptions: Arc<RwLock<Vec<ResourceSubscriptionRecord>>>,
    pub(crate) secrets: Arc<StdRwLock<Vec<String>>>,
    pub(crate) log_path: PathBuf,
    pub(crate) shutdown_tx: mpsc::Sender<()>,
}

fn snapshot_secrets(secrets: &StdRwLock<Vec<String>>) -> Vec<String> {
    secrets.read().map(|g| g.clone()).unwrap_or_default()
}

pub async fn run_bridge_from_stdin(session_name: &str, state_dir: PathBuf) -> Result<(), AppError> {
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

    let paths = AppPaths::resolve(Some(state_dir));
    paths
        .ensure_dirs()
        .map_err(|e| AppError::server(format!("Failed to prepare state dir: {e}"), None))?;
    let shared_secrets = Arc::new(StdRwLock::new(frame.collect_secrets()));
    let log_path = paths.session_log_file(&frame.session_name);

    let auth_manager = build_auth_manager(&paths, &frame, Arc::clone(&shared_secrets)).await?;
    let target = match &frame.target {
        SessionTargetSpec::Http { url } => McpTransportTarget::Http {
            url: url.clone(),
            headers: frame.headers.clone(),
        },
        SessionTargetSpec::Stdio { command, args } => McpTransportTarget::Stdio {
            command: command.clone(),
            args: args.clone(),
            env: frame.env.clone(),
        },
    };
    let (notify_tx, notify_rx) = mpsc::channel(256);
    let outcome = connect_rmcp(
        McpConnectOptions {
            target,
            timeout: Duration::from_secs(frame.timeout_secs.max(1)),
            insecure: frame.insecure,
            auth_manager,
            profile_hint: frame.profile.clone(),
            shared_secrets: Some(Arc::clone(&shared_secrets)),
        },
        notify_tx,
    )
    .await?;

    let snap = snapshot_secrets(&shared_secrets);
    for warning in &outcome.warnings {
        append_redacted_log(&log_path, "warn", warning, &snap);
    }

    run_bridge_with_upstream_and_secrets(
        frame,
        outcome.client,
        notify_rx,
        shared_secrets,
        Duration::from_secs(30),
        None,
    )
    .await
}

async fn build_auth_manager(
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    shared_secrets: Arc<StdRwLock<Vec<String>>>,
) -> Result<Option<AuthorizationManager>, AppError> {
    let Some(profile) = &frame.profile else {
        return Ok(None);
    };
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
    let mgr = build_runtime_auth_manager(
        &server_url,
        profile,
        paths,
        backend,
        frame.insecure,
        Some(shared_secrets),
    )
    .await?;
    let Some(manager) = mgr else {
        return Err(AppError::auth(
            format!("No stored OAuth credentials for profile `{profile}`."),
            Some(format!(
                "Run `tea-mcp auth login {server_url} --profile {profile}` first."
            )),
        ));
    };
    Ok(Some(manager))
}

pub async fn run_bridge_with_upstream(
    frame: BridgeBootstrapFrame,
    upstream: Arc<dyn McpUpstream>,
    notify_rx: mpsc::Receiver<McpNotification>,
    keepalive_interval: Duration,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<(), AppError> {
    let shared_secrets = Arc::new(StdRwLock::new(frame.collect_secrets()));
    run_bridge_with_upstream_and_secrets(
        frame,
        upstream,
        notify_rx,
        shared_secrets,
        keepalive_interval,
        ready_tx,
    )
    .await
}

pub async fn run_bridge_with_upstream_and_secrets(
    frame: BridgeBootstrapFrame,
    upstream: Arc<dyn McpUpstream>,
    mut notify_rx: mpsc::Receiver<McpNotification>,
    secrets: Arc<StdRwLock<Vec<String>>>,
    keepalive_interval: Duration,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<(), AppError> {
    let paths = AppPaths::resolve(Some(frame.state_dir.clone()));
    paths
        .ensure_dirs()
        .map_err(|e| AppError::server(format!("Failed to create bridge directories: {e}"), None))?;
    let lock_path = paths.bridge_lock_file(&frame.session_name, &frame.instance_id);
    let _liveness_lock = acquire_bridge_liveness_lock(&lock_path)?;

    let ipc_endpoint = paths
        .ipc_endpoint(&frame.session_name, &frame.instance_id)
        .map_err(|e| {
            AppError::server(
                format!("Failed to prepare private IPC endpoint directory: {e}"),
                None,
            )
        })?;
    #[cfg(not(windows))]
    {
        if let Some(parent) = Path::new(&ipc_endpoint).parent() {
            crate::paths::create_private_dir(parent).map_err(|e| {
                AppError::server(
                    format!(
                        "Failed to verify private IPC parent directory `{}`: {e}",
                        parent.display()
                    ),
                    None,
                )
            })?;
        }
        let _ = std::fs::remove_file(&ipc_endpoint);
    }
    let socket_name = to_socket_name(&ipc_endpoint).map_err(|e| {
        AppError::server(format!("Invalid IPC endpoint `{ipc_endpoint}`: {e}"), None)
    })?;
    let opts = ListenerOptions::new().name(socket_name);
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    let opts = {
        use interprocess::os::unix::local_socket::ListenerOptionsExt;
        opts.mode(0o600)
    };
    #[cfg(windows)]
    let opts = {
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        use interprocess::os::windows::security_descriptor::SecurityDescriptor;
        let sid = crate::paths::windows_current_user_sid().map_err(|e| {
            AppError::server(
                format!("Failed to resolve current Windows user SID for Named Pipe ACL: {e}"),
                None,
            )
        })?;
        let sddl = crate::paths::build_windows_owner_only_sddl(&sid);
        let wide = widestring::U16CString::from_str(&sddl)
            .map_err(|e| AppError::server(format!("Invalid Windows SDDL string: {e}"), None))?;
        let sd = SecurityDescriptor::deserialize(&wide).map_err(|e| {
            AppError::server(
                format!("Failed to build Windows Named Pipe security descriptor: {e}"),
                None,
            )
        })?;
        opts.security_descriptor(sd)
    };
    let listener = opts.create_tokio().map_err(|e| {
        AppError::server(
            format!("Failed to bind IPC listener `{ipc_endpoint}`: {e}"),
            None,
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ipc_endpoint, std::fs::Permissions::from_mode(0o600)).map_err(
            |e| {
                let _ = std::fs::remove_file(&ipc_endpoint);
                AppError::server(
                    format!(
                        "Failed to enforce 0600 permissions on IPC socket `{ipc_endpoint}`: {e}"
                    ),
                    None,
                )
            },
        )?;
    }

    let store = SessionStore::new(paths.clone());
    let log_path = paths.session_log_file(&frame.session_name);
    let now = Utc::now();
    let mut header_names: Vec<String> = frame.headers.keys().cloned().collect();
    header_names.sort();
    let mut env_names: Vec<String> = frame.env.keys().cloned().collect();
    env_names.sort();

    let (proxy_notif_tx, _) = broadcast::channel::<McpNotification>(128);
    let mut proxy_handle = if let Some(bind) = &frame.proxy_bind {
        let handle = match start_proxy_server(
            ProxyConfig {
                bind: bind.clone(),
                bearer_token: frame.proxy_bearer_token.clone(),
                upstream_secrets: Arc::clone(&secrets),
            },
            Arc::clone(&upstream),
            proxy_notif_tx.clone(),
        )
        .await
        {
            Ok(h) => h,
            Err(err) => {
                #[cfg(not(windows))]
                {
                    let _ = std::fs::remove_file(&ipc_endpoint);
                }
                return Err(err);
            }
        };
        let snap = snapshot_secrets(&secrets);
        append_redacted_log(
            &log_path,
            "info",
            &format!("Local proxy listening on http://{}/mcp", handle.addr),
            &snap,
        );
        Some(handle)
    } else {
        None
    };

    let record = SessionRecord {
        name: frame.session_name.clone(),
        target: frame.target.clone(),
        profile: frame.profile.clone(),
        header_names,
        env_names,
        has_session_secrets: frame.has_secrets(),
        proxy_bind: frame.proxy_bind.clone(),
        proxy_auth_required: frame.proxy_bearer_token.is_some(),
        insecure: frame.insecure,
        subscriptions: frame.subscriptions.clone(),
        instance_id: frame.instance_id.clone(),
        bridge_pid: Some(std::process::id()),
        ipc_endpoint: ipc_endpoint.clone(),
        bridge_lock_path: lock_path.to_string_lossy().into_owned(),
        protocol_version: Some(upstream.protocol_version()),
        status: SessionStatus::Live,
        created_at: now,
        last_seen_at: now,
    };
    if let Err(err) = store.update_sessions(|reg| {
        let created = reg
            .sessions
            .get(&frame.session_name)
            .map(|r| r.created_at)
            .unwrap_or(now);
        let mut next = record.clone();
        next.created_at = created;
        reg.sessions.insert(frame.session_name.clone(), next);
        Ok(())
    }) {
        if let Some(proxy) = proxy_handle.take() {
            proxy.shutdown();
        }
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(&ipc_endpoint);
        }
        return Err(err);
    }

    for sub in &frame.subscriptions {
        if let Err(err) = upstream.subscribe_resource(&sub.uri).await {
            let snap = snapshot_secrets(&secrets);
            append_redacted_log(
                &log_path,
                "warn",
                &format!(
                    "Failed to restore subscription `{}`: {}",
                    sub.uri, err.message
                ),
                &snap,
            );
            continue;
        }
        let snap = snapshot_secrets(&secrets);
        sync_resource_to_file(
            &upstream,
            &sub.uri,
            Path::new(&sub.abs_path),
            &log_path,
            &snap,
        )
        .await;
    }

    let snap = snapshot_secrets(&secrets);
    append_redacted_log(
        &log_path,
        "info",
        &format!(
            "Bridge started for session `{}` (instance {}, protocol {})",
            frame.session_name,
            frame.instance_id,
            upstream.protocol_version()
        ),
        &snap,
    );

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(4);
    let subscriptions = Arc::new(RwLock::new(frame.subscriptions.clone()));
    let state = BridgeState {
        frame: Arc::new(frame),
        upstream: Arc::clone(&upstream),
        store: store.clone(),
        subscriptions: Arc::clone(&subscriptions),
        secrets: Arc::clone(&secrets),
        log_path: log_path.clone(),
        shutdown_tx,
    };

    let notif_state = state.clone();
    let notif_broadcast = proxy_notif_tx;
    let notif_task = tokio::spawn(async move {
        while let Some(notif) = notify_rx.recv().await {
            let _ = notif_broadcast.send(notif.clone());
            let snap = snapshot_secrets(&notif_state.secrets);
            match notif {
                McpNotification::ResourceUpdated { uri } => {
                    let targets: Vec<String> = notif_state
                        .subscriptions
                        .read()
                        .await
                        .iter()
                        .filter(|s| s.uri == uri)
                        .map(|s| s.abs_path.clone())
                        .collect();
                    for path in targets {
                        sync_resource_to_file(
                            &notif_state.upstream,
                            &uri,
                            Path::new(&path),
                            &notif_state.log_path,
                            &snap,
                        )
                        .await;
                    }
                }
                McpNotification::LogMessage {
                    level,
                    logger,
                    data,
                } => {
                    let prefix = logger.map(|l| format!("[{l}] ")).unwrap_or_default();
                    let text = match data {
                        Value::String(s) => format!("{prefix}{s}"),
                        other => format!("{prefix}{other}"),
                    };
                    append_redacted_log(&notif_state.log_path, &level, &text, &snap);
                }
                McpNotification::ToolsListChanged => {
                    append_redacted_log(
                        &notif_state.log_path,
                        "info",
                        "Server notified tools/list_changed",
                        &snap,
                    );
                }
                McpNotification::ResourcesListChanged => {
                    append_redacted_log(
                        &notif_state.log_path,
                        "info",
                        "Server notified resources/list_changed",
                        &snap,
                    );
                }
                McpNotification::PromptsListChanged => {
                    append_redacted_log(
                        &notif_state.log_path,
                        "info",
                        "Server notified prompts/list_changed",
                        &snap,
                    );
                }
            }
        }
    });

    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let mut ticker = tokio::time::interval(keepalive_interval);
    ticker.tick().await;
    let mut should_close_upstream = true;

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        let st = state.clone();
                        tokio::spawn(async move {
                            handle_ipc_connection(stream, st).await;
                        });
                    }
                    Err(e) => {
                        let snap = snapshot_secrets(&secrets);
                        append_redacted_log(&log_path, "error", &format!("IPC accept error: {e}"), &snap);
                    }
                }
            }
            _ = shutdown_rx.recv() => {
                let snap = snapshot_secrets(&secrets);
                append_redacted_log(&log_path, "info", "Bridge shutting down on IPC request", &snap);
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                let snap = snapshot_secrets(&secrets);
                append_redacted_log(&log_path, "info", "Bridge received interrupt signal", &snap);
                break;
            }
            _ = ticker.tick() => {
                let still_owner = store
                    .load_sessions()
                    .ok()
                    .and_then(|reg| reg.sessions.get(&state.frame.session_name).cloned())
                    .is_some_and(|rec| rec.instance_id == state.frame.instance_id);
                if !still_owner {
                    let snap = snapshot_secrets(&secrets);
                    append_redacted_log(
                        &log_path,
                        "info",
                        "Session superseded by newer Bridge instance; exiting without closing upstream",
                        &snap,
                    );
                    should_close_upstream = false;
                    break;
                }
                if let Err(err) = upstream.ping().await {
                    let snap = snapshot_secrets(&secrets);
                    append_redacted_log(
                        &log_path,
                        "warn",
                        &format!("Keepalive ping failed: {}", err.message),
                        &snap,
                    );
                } else {
                    let _ = store.update_sessions(|reg| {
                        if let Some(rec) = reg.sessions.get_mut(&state.frame.session_name)
                            && rec.instance_id == state.frame.instance_id
                        {
                            rec.last_seen_at = Utc::now();
                            rec.status = SessionStatus::Live;
                        }
                        Ok(())
                    });
                }
            }
        }
    }

    notif_task.abort();
    if let Some(handle) = proxy_handle.take() {
        handle.shutdown();
    }
    if should_close_upstream {
        let _ = upstream.close().await;
    }
    #[cfg(not(windows))]
    {
        let _ = std::fs::remove_file(&ipc_endpoint);
    }
    Ok(())
}
