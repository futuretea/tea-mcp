use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock as StdRwLock};

use serde_json::Value;
use tokio::sync::{RwLock, broadcast, mpsc};

use crate::auth::{ExecCredentialRuntime, ResolvedRuntimeAuth};
use crate::error::{RedactedSecret, register_secret_in_sink};
use crate::mcp::{McpNotification, McpTransportTarget, McpUpstream};
use crate::storage::atomic_write_bytes;
use crate::storage::sessions::{ResourceSubscriptionRecord, SessionStore, SessionTargetSpec};

use super::protocol::{BridgeBootstrapFrame, append_redacted_log, extract_resource_bytes};

#[derive(Clone)]
pub(crate) struct BridgeState {
    pub(crate) frame: Arc<BridgeBootstrapFrame>,
    pub(crate) upstream: Arc<dyn McpUpstream>,
    pub(crate) store: SessionStore,
    pub(crate) subscriptions: Arc<RwLock<Vec<ResourceSubscriptionRecord>>>,
    pub(crate) secrets: Arc<StdRwLock<Vec<String>>>,
    pub(crate) log_path: PathBuf,
    pub(crate) shutdown_tx: mpsc::Sender<()>,
    pub(crate) events_tx: broadcast::Sender<McpNotification>,
}

pub(crate) fn snapshot_secrets(secrets: &StdRwLock<Vec<String>>) -> Vec<String> {
    secrets.read().map(|g| g.clone()).unwrap_or_default()
}

pub(crate) fn prepare_transport_target(
    frame: &BridgeBootstrapFrame,
    runtime_auth: Option<ResolvedRuntimeAuth>,
    shared_secrets: &Arc<StdRwLock<Vec<String>>>,
) -> (
    McpTransportTarget,
    Option<rmcp::transport::auth::AuthorizationManager>,
    Option<Arc<ExecCredentialRuntime>>,
) {
    let (auth_manager, bearer_token, exec_auth) = match runtime_auth {
        Some(ResolvedRuntimeAuth::OAuth(mgr)) => (Some(*mgr), None, None),
        Some(ResolvedRuntimeAuth::Bearer(tok)) => {
            register_secret_in_sink(shared_secrets, tok.expose());
            (None, Some(tok), None)
        }
        Some(ResolvedRuntimeAuth::Exec(exec_rt)) => (None, None, Some(exec_rt)),
        None => (None, None, None),
    };
    let target = match &frame.target {
        SessionTargetSpec::Http { url } => {
            let mut headers = frame.headers.clone();
            if let Some(tok) = bearer_token
                && !headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("authorization"))
            {
                headers.insert(
                    "Authorization".to_string(),
                    RedactedSecret::new(format!("Bearer {}", tok.expose())),
                );
            }
            McpTransportTarget::Http {
                url: url.clone(),
                headers,
            }
        }
        SessionTargetSpec::Stdio { command, args, cwd } => McpTransportTarget::Stdio {
            command: command.clone(),
            args: args.clone(),
            cwd: cwd.clone(),
            env: frame.env.clone(),
        },
    };
    (target, auth_manager, exec_auth)
}

pub(crate) async fn sync_resource_to_file(
    upstream: &Arc<dyn McpUpstream>,
    uri: &str,
    abs_path: &Path,
    log_path: &Path,
    secrets: &[String],
) {
    match upstream.read_resource(uri).await {
        Ok(res) => {
            let bytes = extract_resource_bytes(&res);
            if let Err(err) = atomic_write_bytes(abs_path, &bytes, false) {
                append_redacted_log(
                    log_path,
                    "error",
                    &format!(
                        "Failed to write subscribed resource `{uri}` to `{}`: {}",
                        abs_path.display(),
                        err.message
                    ),
                    secrets,
                );
            }
        }
        Err(err) => {
            append_redacted_log(
                log_path,
                "error",
                &format!(
                    "Failed to read subscribed resource `{uri}`: {}",
                    err.message
                ),
                secrets,
            );
        }
    }
}

pub(crate) fn spawn_notification_loop(
    mut notify_rx: mpsc::Receiver<McpNotification>,
    state: BridgeState,
    proxy_notif_tx: broadcast::Sender<McpNotification>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(notif) = notify_rx.recv().await {
            if !matches!(notif, McpNotification::LogMessage { .. }) {
                let _ = proxy_notif_tx.send(notif.clone());
            }
            handle_upstream_notification(&state, notif).await;
        }
    })
}

async fn handle_upstream_notification(state: &BridgeState, notif: McpNotification) {
    let snap = snapshot_secrets(&state.secrets);
    match notif {
        McpNotification::ResourceUpdated { uri } => {
            let targets: Vec<String> = state
                .subscriptions
                .read()
                .await
                .iter()
                .filter(|s| s.uri == uri)
                .map(|s| s.abs_path.clone())
                .collect();
            for path in targets {
                sync_resource_to_file(
                    &state.upstream,
                    &uri,
                    Path::new(&path),
                    &state.log_path,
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
            append_redacted_log(&state.log_path, &level, &text, &snap);
        }
        McpNotification::ToolsListChanged => {
            append_redacted_log(
                &state.log_path,
                "info",
                "Server notified tools/list_changed",
                &snap,
            );
        }
        McpNotification::ResourcesListChanged => {
            append_redacted_log(
                &state.log_path,
                "info",
                "Server notified resources/list_changed",
                &snap,
            );
        }
        McpNotification::PromptsListChanged => {
            append_redacted_log(
                &state.log_path,
                "info",
                "Server notified prompts/list_changed",
                &snap,
            );
        }
    }
}
