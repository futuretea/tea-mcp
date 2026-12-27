use std::sync::Arc;

use axum::Router;
use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use serde::Deserialize;
use tokio::sync::{Mutex, oneshot};
use url::Url;

use crate::cli::AuthLoginArgs;
use crate::cli::args::{format_host_port, strip_host_brackets};
use crate::error::AppError;

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[derive(Debug, Deserialize)]
pub(super) struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

type CallbackSender = Arc<Mutex<Option<oneshot::Sender<CallbackQuery>>>>;

async fn oauth_callback_handler(
    Query(q): Query<CallbackQuery>,
    State(tx): State<CallbackSender>,
) -> Html<&'static str> {
    if let Some(sender) = tx.lock().await.take() {
        let _ = sender.send(q);
    }
    Html(
        "<html><body><h2>tea-mcp authentication received.</h2><p>You may close this tab.</p></body></html>",
    )
}

pub(super) fn parse_redirect_url_query(raw: &str) -> Result<CallbackQuery, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::cancelled("OAuth login cancelled by user."));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        AppError::auth(
            format!("Invalid pasted OAuth redirect URL: {e}"),
            Some(
                "Paste the full `http://127.0.0.1:.../callback?code=...&state=...` URL from your browser."
                    .into(),
            ),
        )
    })?;
    let mut query = CallbackQuery {
        code: None,
        state: None,
        iss: None,
        error: None,
        error_description: None,
    };
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => query.code = Some(v.into_owned()),
            "state" => query.state = Some(v.into_owned()),
            "iss" => query.iss = Some(v.into_owned()),
            "error" => query.error = Some(v.into_owned()),
            "error_description" => query.error_description = Some(v.into_owned()),
            _ => {}
        }
    }
    Ok(query)
}

fn spawn_stdin_redirect_reader() -> oneshot::Receiver<Option<String>> {
    // Use a detached OS thread outside Tokio's blocking pool so Tokio runtime shutdown
    // does not deadlock if the browser loopback callback wins while stdin remains open.
    let (tx, rx) = oneshot::channel();
    let _ = std::thread::Builder::new()
        .name("tea-mcp-oauth-stdin".into())
        .spawn(move || {
            use std::io::BufRead;
            let mut line = String::new();
            let stdin = std::io::stdin();
            let result = match stdin.lock().read_line(&mut line) {
                Ok(0) | Err(_) => None,
                Ok(_) => Some(line),
            };
            let _ = tx.send(result);
        });
    rx
}

pub(super) async fn bind_oauth_callback_listener(
    args: &AuthLoginArgs,
) -> Result<(tokio::net::TcpListener, String), AppError> {
    if !is_loopback_host(&args.callback_host) {
        return Err(AppError::usage(
            format!(
                "`--callback-host {}` must be a loopback address (127.0.0.1, ::1, or localhost).",
                args.callback_host
            ),
            Some("Use `--callback-host 127.0.0.1` (default) per RFC 8252 §7.3.".into()),
        ));
    }
    let bind_host = strip_host_brackets(&args.callback_host);
    let port = args.callback_port.unwrap_or(0);
    let listener = tokio::net::TcpListener::bind((bind_host, port))
        .await
        .map_err(|e| {
            AppError::network(
                "callback_bind",
                format!("Failed to bind OAuth callback listener: {e}"),
                false,
                Some("Try a different `--callback-port`.".into()),
            )
        })?;
    let bound_port = listener
        .local_addr()
        .map_err(|e| AppError::server(format!("local_addr failed: {e}"), None))?
        .port();
    let redirect_uri = format!(
        "http://{}/callback",
        format_host_port(bind_host, bound_port)
    );
    Ok((listener, redirect_uri))
}

pub(super) async fn await_oauth_callback(
    listener: tokio::net::TcpListener,
    accept_redirect_stdin: bool,
) -> Result<CallbackQuery, AppError> {
    let (tx, rx) = oneshot::channel();
    let state: CallbackSender = Arc::new(Mutex::new(Some(tx)));
    let router = Router::new()
        .route("/callback", get(oauth_callback_handler))
        .with_state(state);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let cb = if accept_redirect_stdin {
        let stdin_rx = spawn_stdin_redirect_reader();
        tokio::select! {
            res = rx => res.map_err(|_| AppError::cancelled("OAuth callback channel closed."))?,
            pasted = stdin_rx => {
                server_handle.abort();
                match pasted.ok().flatten() {
                    Some(line) => parse_redirect_url_query(&line)?,
                    None => return Err(AppError::cancelled("OAuth login cancelled (stdin closed).")),
                }
            }
            _ = tokio::signal::ctrl_c() => {
                server_handle.abort();
                return Err(AppError::cancelled("OAuth login cancelled by user."));
            }
        }
    } else {
        tokio::select! {
            res = rx => res.map_err(|_| AppError::cancelled("OAuth callback channel closed."))?,
            _ = tokio::signal::ctrl_c() => {
                server_handle.abort();
                return Err(AppError::cancelled("OAuth login cancelled by user."));
            }
        }
    };
    server_handle.abort();
    Ok(cb)
}
