mod net;
mod obot;
mod protocol;
mod scopes;

use std::io::Read;

use protocol::{
    API_VERSION, Action, CredentialRequest, CredentialResponse, MAX_STDIN_BYTES, REQUEST_KIND,
    write_response,
};

fn read_stdin_request() -> Result<CredentialRequest, String> {
    let mut raw = Vec::new();
    let mut reader = std::io::stdin().take((MAX_STDIN_BYTES + 1) as u64);
    reader
        .read_to_end(&mut raw)
        .map_err(|e| format!("Failed reading request from stdin: {e}"))?;
    if raw.len() > MAX_STDIN_BYTES {
        return Err(format!(
            "Request exceeds maximum size ({MAX_STDIN_BYTES} bytes)."
        ));
    }
    let req: CredentialRequest =
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid CredentialRequest JSON: {e}"))?;
    if req.api_version != API_VERSION {
        return Err(format!(
            "Unsupported apiVersion `{}` (expected `{API_VERSION}`).",
            req.api_version
        ));
    }
    if req.kind != REQUEST_KIND {
        return Err(format!(
            "Unsupported kind `{}` (expected `{REQUEST_KIND}`).",
            req.kind
        ));
    }
    Ok(req)
}

fn maybe_handle_cli_meta_flags() -> bool {
    let mut args = std::env::args_os().skip(1);
    let Some(first) = args.next() else {
        return false;
    };
    if args.next().is_some() {
        return false;
    }
    match first.to_str() {
        Some("--version" | "-V") => {
            println!("tea-mcp-cred-obot {}", env!("CARGO_PKG_VERSION"));
            true
        }
        Some("--help" | "-h") => {
            println!(
                "tea-mcp-cred-obot {} — Standalone Obot device-code credential provider plugin ({API_VERSION})\n\n\
                 Usage:\n  \
                   tea-mcp auth provider add obot --command tea-mcp-cred-obot\n  \
                   tea-mcp registry add obot https://obot.example.com --provider obot\n  \
                   tea-mcp auth login https://obot.example.com/v0.1/servers --grant exec --provider obot\n\n\
                 When invoked without flags, reads a `{API_VERSION}` CredentialRequest JSON from stdin\n\
                 and writes a CredentialResponse JSON to stdout.",
                env!("CARGO_PKG_VERSION")
            );
            true
        }
        _ => false,
    }
}

#[tokio::main]
async fn main() {
    if maybe_handle_cli_meta_flags() {
        return;
    }
    let req = match read_stdin_request() {
        Ok(r) => r,
        Err(msg) => {
            let _ = write_response(&CredentialResponse::error(msg, None));
            std::process::exit(1);
        }
    };

    let response = match req.action {
        Action::Login => obot::handle_login(&req.spec).await,
        Action::Get | Action::Status => obot::handle_get_or_status(&req.spec).await,
        Action::Logout => CredentialResponse::logged_out(false),
    };

    let is_error = response.status.state == "error";
    if let Err(err) = write_response(&response) {
        eprintln!("tea-mcp-cred-obot: {err}");
        std::process::exit(1);
    }
    if is_error {
        std::process::exit(1);
    }
}
