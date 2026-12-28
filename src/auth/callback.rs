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
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        })
        .unwrap_or(false)
}

fn is_disallowed_auth_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "metadata" | "metadata.google.internal" | "metadata.azure.internal" | "instance-data"
    )
}

fn is_disallowed_auth_ip(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = trimmed.parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_link_local() || a == 0 || (a == 169 && b == 254)
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unspecified()
                || (segs[0] & 0xffc0) == 0xfe80
                || segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    let [a, b, _, _] = v4.octets();
                    v4.is_link_local() || a == 0 || (a == 169 && b == 254)
                })
        }
    }
}

pub fn validate_authorization_url(raw: &str, allow_loopback_http: bool) -> Result<Url, AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::auth(
            "Authorization URL contains disallowed control characters.",
            None,
        ));
    }
    let parsed = Url::parse(raw.trim()).map_err(|e| {
        AppError::auth(
            format!("Authorization server returned malformed authorization URL: {e}"),
            None,
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::auth(
            "Refusing authorization URL with embedded credentials.",
            None,
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(AppError::auth(
            "Authorization URL is missing a hostname.",
            None,
        ));
    };
    if is_disallowed_auth_hostname(host) || is_disallowed_auth_ip(host) {
        return Err(AppError::auth(
            format!("Refusing authorization URL targeting disallowed host `{host}`."),
            None,
        ));
    }
    let loopback = is_loopback_host(host);
    if loopback && !allow_loopback_http {
        return Err(AppError::auth(
            format!("Refusing loopback authorization URL `{host}` for a remote target."),
            None,
        ));
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && loopback => Ok(parsed),
        other => Err(AppError::auth(
            format!("Refusing to open OAuth authorization URL with disallowed scheme `{other}`."),
            Some(
                "Authorization endpoints must use `https://` (or loopback `http://` in local dev)."
                    .into(),
            ),
        )),
    }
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
