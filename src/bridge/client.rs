use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use interprocess::local_socket::tokio::Stream;
use interprocess::local_socket::tokio::prelude::*;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{OnceCell, Semaphore};

use crate::cli::args::CredentialStoreChoice;
use crate::error::{AppError, ExitStatus, redact_text};
use crate::paths::AppPaths;
use crate::storage::credentials::{SessionSecretBundle, build_credential_backend, session_slot};
use crate::storage::sessions::{SessionRecord, SessionStatus, SessionStore, is_bridge_alive};

use super::protocol::{BridgeBootstrapFrame, IpcMethod, IpcRequest, IpcResponse, to_socket_name};

#[derive(Debug, Clone)]
pub struct BridgeCallResult {
    pub data: Value,
    pub stderr_notices: Vec<String>,
}

pub async fn spawn_bridge_detached(
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    wait_timeout: Duration,
) -> Result<(SessionRecord, u32), AppError> {
    spawn_bridge_detached_with_bin(paths, frame, wait_timeout, None).await
}

pub async fn spawn_bridge_detached_with_bin(
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    wait_timeout: Duration,
    bin_override: Option<&Path>,
) -> Result<(SessionRecord, u32), AppError> {
    let (record, pid, _) =
        spawn_bridge_with_status(paths, frame, wait_timeout, bin_override).await?;
    Ok((record, pid))
}

pub(crate) async fn spawn_bridge_with_status(
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    wait_timeout: Duration,
    bin_override: Option<&Path>,
) -> Result<(SessionRecord, u32, Value), AppError> {
    let exe = match bin_override {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().map_err(|e| {
            AppError::server(format!("Failed to locate current executable: {e}"), None)
        })?,
    };
    paths
        .ensure_dirs()
        .map_err(|e| AppError::server(format!("Failed to ensure state dirs: {e}"), None))?;

    let mut cmd = Command::new(&exe);
    for var in crate::paths::SENSITIVE_TEA_MCP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.args([
        "__bridge",
        "--session",
        &frame.session_name,
        "--state-dir",
        &paths.home.to_string_lossy(),
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        crate::paths::clear_stdio_inherit_flags();
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::server(format!("Failed to spawn bridge process: {e}"), None))?;
    let pid = child.id().unwrap_or(0);
    write_bootstrap_frame(&mut child, frame).await?;
    wait_for_bridge_ready(&mut child, paths, frame, pid, wait_timeout).await
}

async fn write_bootstrap_frame(
    child: &mut tokio::process::Child,
    frame: &BridgeBootstrapFrame,
) -> Result<(), AppError> {
    // Send bootstrap frame strictly via stdin pipe (never argv) and close stdin immediately.
    let mut payload = serde_json::to_string(frame)
        .map_err(|e| AppError::server(format!("Failed to encode bridge frame: {e}"), None))?;
    payload.push('\n');
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes()).await.map_err(|e| {
            AppError::server(
                format!("Failed to write bootstrap frame to bridge: {e}"),
                None,
            )
        })?;
        stdin.flush().await.ok();
        drop(stdin);
    }
    Ok(())
}

async fn bridge_premature_exit_error(
    child: &mut tokio::process::Child,
    status: std::process::ExitStatus,
    frame: &BridgeBootstrapFrame,
    secrets: &[String],
) -> AppError {
    let mut err_buf = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut err_buf).await;
    }
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let safe = redact_text(err_buf.trim(), &secret_refs);
    let exit = match status.code().unwrap_or(2) {
        1 => ExitStatus::Usage,
        3 => ExitStatus::Network,
        4 => ExitStatus::Auth,
        5 => ExitStatus::NotFound,
        _ => ExitStatus::Server,
    };
    AppError {
        exit,
        category: "bridge_startup".into(),
        message: if safe.is_empty() {
            format!("Bridge exited prematurely with status {status}.")
        } else {
            safe
        },
        retryable: false,
        hint: Some(format!(
            "Inspect logs with `tea-mcp session logs {}`.",
            frame.session_name
        )),
    }
}

async fn wait_for_bridge_ready(
    child: &mut tokio::process::Child,
    paths: &AppPaths,
    frame: &BridgeBootstrapFrame,
    pid: u32,
    wait_timeout: Duration,
) -> Result<(SessionRecord, u32, Value), AppError> {
    let store = SessionStore::new(paths.clone());
    let deadline = Instant::now() + wait_timeout;
    let secrets = frame.collect_secrets();

    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(bridge_premature_exit_error(child, status, frame, &secrets).await);
        }
        if let Ok(reg) = store.load_sessions()
            && let Some(rec) = reg.sessions.get(&frame.session_name)
            && rec.instance_id == frame.instance_id
            && rec.status == SessionStatus::Live
            && let Ok(status) = send_raw_ipc(
                &rec.ipc_endpoint,
                true,
                IpcMethod::Status,
                Duration::from_secs(2),
            )
            .await
        {
            return Ok((rec.clone(), pid, status));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = child.kill().await;
    Err(AppError::network(
        "bridge_timeout",
        format!(
            "Timed out waiting for Bridge of session `{}` to become ready.",
            frame.session_name
        ),
        false,
        Some(format!(
            "Check server connectivity or inspect `tea-mcp session logs {}`.",
            frame.session_name
        )),
    ))
}

pub async fn send_session_request(
    paths: &AppPaths,
    session_name: &str,
    idempotent: bool,
    method: IpcMethod,
    timeout: Duration,
    store_choice: Option<&CredentialStoreChoice>,
) -> Result<BridgeCallResult, AppError> {
    send_session_request_with_bin(
        paths,
        session_name,
        idempotent,
        method,
        timeout,
        store_choice,
        None,
    )
    .await
}

pub async fn send_session_request_with_bin(
    paths: &AppPaths,
    session_name: &str,
    idempotent: bool,
    method: IpcMethod,
    timeout: Duration,
    store_choice: Option<&CredentialStoreChoice>,
    bin_override: Option<&Path>,
) -> Result<BridgeCallResult, AppError> {
    let store = SessionStore::new(paths.clone());
    let reg = store.load_sessions()?;
    let mut rec = reg.sessions.get(session_name).cloned().ok_or_else(|| {
        AppError::not_found(
            format!("Session `{session_name}` not found."),
            Some("List active sessions with `tea-mcp session list`.".into()),
        )
    })?;

    let mut notices = Vec::new();
    let alive = is_bridge_alive(Path::new(&rec.bridge_lock_path));
    if !alive {
        if !idempotent {
            return Err(AppError::network(
                "bridge_down",
                format!(
                    "Bridge for session `{session_name}` is not running; refusing automatic replay of non-idempotent request."
                ),
                false,
                Some(format!(
                    "Restart the session with `tea-mcp session restart {session_name}` or inspect `tea-mcp session logs {session_name}`."
                )),
            ));
        }
        rec = respawn_bridge(paths, &rec, timeout, store_choice, bin_override).await?;
        notices.push(format!(
            "Recovered crashed bridge for session `{session_name}` (new instance {}).",
            &rec.instance_id[..8.min(rec.instance_id.len())]
        ));
    }

    match send_raw_ipc(&rec.ipc_endpoint, idempotent, method.clone(), timeout).await {
        Ok(data) => Ok(BridgeCallResult {
            data,
            stderr_notices: notices,
        }),
        Err(IpcCallFailure::PreSendConnect(_)) if idempotent && notices.is_empty() => {
            rec = respawn_bridge(paths, &rec, timeout, store_choice, bin_override).await?;
            notices.push(format!(
                "Recovered unreachable bridge for session `{session_name}` (new instance {}).",
                &rec.instance_id[..8.min(rec.instance_id.len())]
            ));
            let data = send_raw_ipc(&rec.ipc_endpoint, idempotent, method, timeout)
                .await
                .map_err(|f| f.into_app_error(session_name, idempotent))?;
            Ok(BridgeCallResult {
                data,
                stderr_notices: notices,
            })
        }
        Err(failure) => Err(failure.into_app_error(session_name, idempotent)),
    }
}

// Recovery needs more descriptors than a single IPC read (child pipes and readiness).
const RECOVERY_SLOTS: u32 = 4;

pub(crate) fn catalog_io_budget() -> Semaphore {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, getrlimit};

        // Leave half the limit for the runtime, inherited files and liveness probes.
        if let Some(limit) = getrlimit(Resource::Nofile).current {
            let slots = usize::try_from(limit / 2).unwrap_or(usize::MAX);
            return Semaphore::new(slots.clamp(RECOVERY_SLOTS as usize, Semaphore::MAX_PERMITS));
        }
    }
    Semaphore::new(Semaphore::MAX_PERMITS)
}

#[derive(Clone, Copy)]
pub(crate) enum Catalog {
    Tools,
    Instructions,
    Resources,
    Prompts,
}

/// One best-effort search against a single session, never shared across commands.
pub(crate) struct CatalogReader<'a> {
    paths: &'a AppPaths,
    record: &'a SessionRecord,
    timeout: Duration,
    store_choice: &'a CredentialStoreChoice,
    alive: bool,
    budget: &'a Semaphore,
    recovery: OnceCell<Option<String>>,
}

impl<'a> CatalogReader<'a> {
    pub(crate) fn new(
        paths: &'a AppPaths,
        record: &'a SessionRecord,
        timeout: Duration,
        store_choice: &'a CredentialStoreChoice,
        budget: &'a Semaphore,
    ) -> Self {
        Self {
            paths,
            record,
            timeout,
            store_choice,
            alive: is_bridge_alive(Path::new(&record.bridge_lock_path)),
            budget,
            recovery: OnceCell::new(),
        }
    }

    pub(crate) async fn read(&self, catalog: Catalog) -> Option<Value> {
        let method = match catalog {
            Catalog::Tools => IpcMethod::ListTools,
            Catalog::Instructions => IpcMethod::Status,
            Catalog::Resources => IpcMethod::ListResources,
            Catalog::Prompts => IpcMethod::ListPrompts,
        };
        if self.alive {
            let _slot = self.budget.acquire().await.ok()?;
            match send_raw_ipc(
                &self.record.ipc_endpoint,
                true,
                method.clone(),
                self.timeout,
            )
            .await
            {
                Err(IpcCallFailure::PreSendConnect(_)) => {}
                result => return result.ok(),
            }
        }
        // Share both success and failure. Never retry a request after sending it.
        let endpoint = self
            .recovery
            .get_or_init(|| self.recover())
            .await
            .as_ref()?;
        let _slot = self.budget.acquire().await.ok()?;
        send_raw_ipc(endpoint, true, method, self.timeout)
            .await
            .ok()
    }

    async fn recover(&self) -> Option<String> {
        // No read permit is held while waiting for recovery, even on pre-send failure.
        let _slots = self.budget.acquire_many(RECOVERY_SLOTS).await.ok()?;
        // A close or replacement may have happened since the search began.
        let mut registry = SessionStore::new(self.paths.clone()).load_sessions().ok()?;
        let current = registry.sessions.remove(&self.record.name)?;
        if current.status == SessionStatus::Closed {
            return None;
        }
        if current.instance_id != self.record.instance_id
            && is_bridge_alive(Path::new(&current.bridge_lock_path))
        {
            return Some(current.ipc_endpoint);
        }
        respawn_bridge(
            self.paths,
            &current,
            self.timeout,
            Some(self.store_choice),
            None,
        )
        .await
        .ok()
        .map(|rec| rec.ipc_endpoint)
    }
}

async fn respawn_bridge(
    paths: &AppPaths,
    rec: &SessionRecord,
    timeout: Duration,
    store_choice: Option<&CredentialStoreChoice>,
    bin_override: Option<&Path>,
) -> Result<SessionRecord, AppError> {
    let mut headers = HashMap::new();
    let mut env = HashMap::new();
    let mut proxy_bearer_token = None;

    if rec.has_session_secrets {
        let effective_choice = store_choice
            .cloned()
            .unwrap_or(CredentialStoreChoice::Keychain);
        let backend = build_credential_backend(paths.clone(), &effective_choice);
        let raw = backend.get_secret(&session_slot(&rec.name))?.ok_or_else(|| {
            AppError::auth(
                format!(
                    "Session `{}` requires stored secrets (`session:{}`) to recover, but none were found.",
                    rec.name, rec.name
                ),
                Some(format!(
                    "Reconnect the session with `tea-mcp session connect ... --name {}`.",
                    rec.name
                )),
            )
        })?;
        let bundle: SessionSecretBundle = serde_json::from_str(raw.expose()).map_err(|e| {
            AppError::auth(
                format!("Corrupted session secret payload for `{}`: {e}", rec.name),
                Some("Reconnect the session to refresh stored secrets.".into()),
            )
        })?;
        headers.extend(bundle.headers);
        env.extend(bundle.stdio_env);
        proxy_bearer_token = bundle.proxy_bearer_token;
    }

    let frame = BridgeBootstrapFrame {
        session_name: rec.name.clone(),
        instance_id: uuid::Uuid::new_v4().to_string(),
        state_dir: paths.home.clone(),
        target: rec.target.clone(),
        headers,
        env,
        profile: rec.profile.clone(),
        profile_server_url: match &rec.target {
            crate::storage::sessions::SessionTargetSpec::Http { url } => Some(url.clone()),
            _ => None,
        },
        insecure: rec.insecure,
        timeout_secs: timeout.as_secs().max(5),
        proxy_bind: rec.proxy_bind.clone(),
        proxy_bearer_token,
        subscriptions: rec.subscriptions.clone(),
        credential_store_choice: store_choice.cloned(),
    };
    let (new_rec, _pid) = spawn_bridge_detached_with_bin(
        paths,
        &frame,
        timeout.max(Duration::from_secs(10)),
        bin_override,
    )
    .await?;
    Ok(new_rec)
}

enum IpcCallFailure {
    PreSendConnect(AppError),
    PostSend(AppError),
}

impl IpcCallFailure {
    fn into_app_error(self, session_name: &str, idempotent: bool) -> AppError {
        let mut err = match self {
            Self::PreSendConnect(e) | Self::PostSend(e) => e,
        };
        if !idempotent {
            err.retryable = false;
            if err.hint.is_none() {
                err.hint = Some(format!(
                    "Non-idempotent call was NOT replayed. Inspect `tea-mcp session logs {session_name}`."
                ));
            }
        }
        err
    }
}

async fn connect_ipc_stream(endpoint: &str, timeout: Duration) -> Result<Stream, IpcCallFailure> {
    let name = to_socket_name(endpoint).map_err(|e| {
        IpcCallFailure::PreSendConnect(AppError::network(
            "ipc_name",
            format!("Invalid IPC endpoint `{endpoint}`: {e}"),
            false,
            None,
        ))
    })?;
    tokio::time::timeout(timeout, Stream::connect(name))
        .await
        .map_err(|_| {
            IpcCallFailure::PreSendConnect(AppError::network(
                "ipc_connect_timeout",
                "Timed out connecting to local Bridge IPC.",
                false,
                None,
            ))
        })?
        .map_err(|e| {
            IpcCallFailure::PreSendConnect(AppError::network(
                "ipc_connect",
                format!("Failed to connect to local Bridge IPC: {e}"),
                false,
                None,
            ))
        })
}

fn decode_ipc_response(resp_line: &str) -> Result<Value, IpcCallFailure> {
    let resp: IpcResponse = serde_json::from_str(resp_line.trim()).map_err(|e| {
        IpcCallFailure::PostSend(AppError::server(
            format!("Malformed IPC response from Bridge: {e}"),
            None,
        ))
    })?;
    if resp.ok {
        Ok(resp.data.unwrap_or(Value::Null))
    } else {
        let err = resp
            .error
            .map(super::protocol::IpcError::into_app_error)
            .unwrap_or_else(|| AppError::server("Unknown Bridge error", None));
        Err(IpcCallFailure::PostSend(err))
    }
}

async fn send_raw_ipc(
    endpoint: &str,
    idempotent: bool,
    method: IpcMethod,
    timeout: Duration,
) -> Result<Value, IpcCallFailure> {
    let stream = connect_ipc_stream(endpoint, timeout).await?;
    let req = IpcRequest {
        id: uuid::Uuid::new_v4().to_string(),
        idempotent,
        payload: method,
    };
    let mut encoded = serde_json::to_string(&req).map_err(|e| {
        IpcCallFailure::PreSendConnect(AppError::server(
            format!("Failed to encode IPC request: {e}"),
            None,
        ))
    })?;
    encoded.push('\n');

    let (read_half, mut write_half) = tokio::io::split(stream);
    write_half
        .write_all(encoded.as_bytes())
        .await
        .map_err(|e| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_write",
                format!("IPC write failed: {e}"),
                false,
                None,
            ))
        })?;
    write_half.flush().await.ok();

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    let n = tokio::time::timeout(timeout, reader.read_line(&mut resp_line))
        .await
        .map_err(|_| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_timeout",
                "Bridge IPC request timed out waiting for response.",
                false,
                None,
            ))
        })?
        .map_err(|e| {
            IpcCallFailure::PostSend(AppError::network(
                "ipc_read",
                format!("Bridge IPC connection dropped while awaiting response: {e}"),
                false,
                None,
            ))
        })?;
    if n == 0 {
        return Err(IpcCallFailure::PostSend(AppError::network(
            "ipc_eof",
            "Bridge closed IPC connection before sending a response.",
            false,
            None,
        )));
    }
    decode_ipc_response(&resp_line)
}
