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

#[tokio::main]
async fn main() {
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
