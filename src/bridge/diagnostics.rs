use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::process::ChildStderr;

use crate::error::{AppError, redact_text};

use super::protocol::{BridgeLogEntry, append_redacted_log};

const MAX_STDERR_BYTES: usize = 16 * 1024;
const MAX_DIAGNOSTIC_STDERR_CHARS: usize = 400;

pub(crate) fn short_instance_id(instance_id: &str) -> &str {
    let end = instance_id
        .char_indices()
        .nth(8)
        .map(|(i, _)| i)
        .unwrap_or(instance_id.len());
    &instance_id[..end]
}

pub(crate) fn log_startup_phase(
    log_path: &Path,
    instance_id: &str,
    phase: &str,
    started_at: Instant,
    detail: &str,
    secrets: &[String],
) {
    let short = short_instance_id(instance_id);
    let elapsed_ms = started_at.elapsed().as_millis();
    let msg = if detail.is_empty() {
        format!("startup phase={phase} instance={short} elapsed_ms={elapsed_ms}")
    } else {
        format!("startup phase={phase} instance={short} elapsed_ms={elapsed_ms} {detail}")
    };
    append_redacted_log(log_path, "info", &msg, secrets);
}

pub(crate) fn log_startup_failure(
    log_path: &Path,
    instance_id: &str,
    phase: &str,
    started_at: Instant,
    err: &AppError,
    secrets: &[String],
) {
    let short = short_instance_id(instance_id);
    let elapsed_ms = started_at.elapsed().as_millis();
    let msg = format!(
        "startup_failed phase={phase} instance={short} elapsed_ms={elapsed_ms} category={} {}",
        err.category, err.message
    );
    append_redacted_log(log_path, "error", &msg, secrets);
}

pub(crate) fn read_last_startup_phase(log_path: &Path, instance_id: &str) -> Option<String> {
    let content = std::fs::read_to_string(log_path).ok()?;
    let needle = format!("instance={}", short_instance_id(instance_id));
    for line in content.lines().rev() {
        let Ok(entry) = serde_json::from_str::<BridgeLogEntry>(line) else {
            continue;
        };
        if !entry.message.contains(&needle) {
            continue;
        }
        if let Some(rest) = entry
            .message
            .strip_prefix("startup phase=")
            .or_else(|| entry.message.strip_prefix("startup_failed phase="))
        {
            let phase = rest.split_whitespace().next().unwrap_or(rest);
            if !phase.is_empty() {
                return Some(phase.to_string());
            }
        }
    }
    None
}

/// Captures bounded child stderr diagnostics during bridge startup.
/// - On Unix (`PollEvented`), continuously drains stderr asynchronously so the
///   child never deadlocks on a full pipe, and `stop()` aborts the reader task
///   synchronously to close the FD immediately once the detached bridge is live.
/// - On Windows, `tokio::process::ChildStderr` executes synchronous `ReadFile`
///   on Tokio's `BlockingPool`, which would block `Runtime::drop` indefinitely
///   while a detached bridge stays alive. Instead, Windows keeps the handle idle
///   while live, closes it immediately on `stop()`, and reads bounded diagnostics
///   on a plain OS thread only after the child has exited or been killed.
#[cfg(unix)]
pub(crate) struct StderrDrain {
    buf: Arc<tokio::sync::Mutex<Vec<u8>>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(unix)]
impl StderrDrain {
    pub(crate) fn spawn(stderr: Option<ChildStderr>) -> Self {
        use tokio::io::AsyncReadExt;

        let buf = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let task = stderr.map(|mut pipe| {
            let shared = Arc::clone(&buf);
            tokio::spawn(async move {
                let mut chunk = [0u8; 2048];
                while let Ok(n) = pipe.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let mut guard = shared.lock().await;
                    guard.extend_from_slice(&chunk[..n]);
                    if guard.len() > MAX_STDERR_BYTES {
                        let drop_len = guard.len() - MAX_STDERR_BYTES;
                        guard.drain(..drop_len);
                    }
                }
            })
        });
        Self { buf, task }
    }

    pub(crate) async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub(crate) async fn finish_and_read(mut self, max_wait: Duration) -> String {
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(max_wait, &mut task).await.is_err()
        {
            task.abort();
            let _ = task.await;
        }
        let guard = self.buf.lock().await;
        String::from_utf8_lossy(&guard).trim().to_string()
    }

    pub(crate) async fn snapshot_and_abort(mut self) -> String {
        if let Some(mut task) = self.task.take()
            && tokio::time::timeout(Duration::from_millis(100), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        let guard = self.buf.lock().await;
        String::from_utf8_lossy(&guard).trim().to_string()
    }
}

#[cfg(unix)]
impl Drop for StderrDrain {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(windows)]
pub(crate) struct StderrDrain {
    stderr: Option<ChildStderr>,
}

#[cfg(windows)]
impl StderrDrain {
    pub(crate) fn spawn(stderr: Option<ChildStderr>) -> Self {
        Self { stderr }
    }

    pub(crate) async fn stop(mut self) {
        drop(self.stderr.take());
    }

    async fn read_bounded_post_exit(mut self, max_wait: Duration) -> String {
        use std::io::Read;

        let Some(pipe) = self.stderr.take() else {
            return String::new();
        };
        let Ok(handle) = pipe.into_owned_handle() else {
            return String::new();
        };
        let mut file = std::fs::File::from(handle);
        let buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let shared = Arc::clone(&buf);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        // Plain OS thread (not Tokio BlockingPool) so Runtime::drop never blocks if a grandchild holds stderr.
        let _ = std::thread::Builder::new()
            .name("tea-mcp-stderr-read".to_string())
            .spawn(move || {
                let mut chunk = [0u8; 2048];
                while let Ok(n) = file.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = shared.lock() {
                        guard.extend_from_slice(&chunk[..n]);
                        if guard.len() > MAX_STDERR_BYTES {
                            let drop_len = guard.len() - MAX_STDERR_BYTES;
                            guard.drain(..drop_len);
                        }
                    }
                }
                let _ = done_tx.send(());
            });
        let _ = tokio::time::timeout(max_wait, done_rx).await;
        buf.lock()
            .map(|g| String::from_utf8_lossy(&g).trim().to_string())
            .unwrap_or_default()
    }

    pub(crate) async fn finish_and_read(self, max_wait: Duration) -> String {
        self.read_bounded_post_exit(max_wait).await
    }

    pub(crate) async fn snapshot_and_abort(self) -> String {
        self.read_bounded_post_exit(Duration::from_millis(150))
            .await
    }
}

fn truncate_diagnostic(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    let count = single_line.chars().count();
    if count <= max_chars {
        return single_line;
    }
    let tail: String = single_line
        .chars()
        .skip(count.saturating_sub(max_chars))
        .collect();
    format!("...{tail}")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_bridge_timeout_error(
    session_name: &str,
    instance_id: &str,
    wait_timeout: Duration,
    log_path: &Path,
    saw_live_record: bool,
    last_ipc_err: Option<&str>,
    stderr_tail: &str,
    secrets: &[String],
) -> AppError {
    let secret_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let last_phase = read_last_startup_phase(log_path, instance_id);
    let mut details: Vec<String> = Vec::new();
    if saw_live_record {
        details.push("session marked live, IPC status probe did not succeed".to_string());
        if let Some(ipc_err) = last_ipc_err {
            let safe_ipc = redact_text(ipc_err, &secret_refs);
            details.push(format!(
                "last IPC error: {}",
                truncate_diagnostic(&safe_ipc, 200)
            ));
        }
    } else if let Some(phase) = last_phase {
        details.push(format!("last phase: {phase}"));
    } else {
        details.push("bridge did not log any startup phase before deadline".to_string());
    }

    let safe_stderr = redact_text(stderr_tail, &secret_refs);
    if !safe_stderr.is_empty() {
        details.push(format!(
            "stderr: {}",
            truncate_diagnostic(&safe_stderr, MAX_DIAGNOSTIC_STDERR_CHARS)
        ));
    }

    let secs = wait_timeout.as_secs_f64();
    let message = format!(
        "Timed out after {secs:.1}s waiting for Bridge of session `{session_name}` to become ready ({}).",
        details.join("; ")
    );
    AppError::network(
        "bridge_timeout",
        message,
        false,
        Some(format!(
            "Check server connectivity or inspect `tea-mcp session logs {session_name}`."
        )),
    )
}
