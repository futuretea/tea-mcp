# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately using [GitHub Security Advisories](https://github.com/futuretea/tea-mcp/security/advisories/new). Include:

- Affected version / commit and OS platform
- Reproduction steps or proof of concept
- Expected security boundary and observed impact

We will acknowledge reports and coordinate a fix before public disclosure.

## Security Design Guarantees

- **Zero silent plaintext credential fallback**: `tea-mcp` defaults to the OS keychain and fails closed (exit code `4`) when unavailable. Headless environments must explicitly opt into `--credential-store encrypted-file` (`Argon2id` + `ChaCha20-Poly1305`).
- **Secret containment**: Sensitive `TEA_MCP_*` environment variables are stripped from detached bridge daemons and third-party `stdio` MCP subprocesses; session secrets are handed off over `stdin` rather than command-line arguments.
- **Credential-isolated `--proxy`**: Upstream OAuth tokens and `-H` headers are never forwarded to local proxy clients and are redacted from proxy responses and error messages; non-loopback binds require a non-blank bearer token.
- **Untrusted workspace protection**: Auto-discovered `.mcp.json` files block `${VAR}` environment expansion and `-H` headers by default, and bulk imports skip `stdio` commands unless `--stdio` is explicitly passed.
