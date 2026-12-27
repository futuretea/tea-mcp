# Architecture & Primitive Contract

This file defines the current normative architecture boundaries, security primitives, and system invariants of `tea-mcp`. Update it in the same change whenever module boundaries, single-entry primitives, or invariants change.

## Module Boundaries & Dependency Direction

`tea-mcp` enforces a strict 5-layer unidirectional architecture (mechanically verified by `tea-guard.yaml` `graph.layer_stacks: core-architecture` and file-level `graph.no_cycles`). Upward imports and file-level cycles are forbidden.

```mermaid
flowchart TD
    commands["commands (src/commands/**)<br/>CLI subcommand handlers &amp; output formatting"]
    bridge["bridge (src/bridge/**)<br/>Detached daemon, IPC protocol, client auto-respawn"]
    protocol["protocol (src/mcp/**, src/auth/**, src/proxy/**)<br/>rmcp client, OAuth 2.1, local credential-isolated proxy"]
    storage["storage (src/storage/**, src/config.rs)<br/>Atomic state/session files, encrypted vault, config loader"]
    foundation["foundation (src/error.rs, src/output.rs, src/paths/**, src/cli/**)<br/>Exit codes, redaction, private paths/ACLs, CLI args &amp; PromptGate"]

    commands --> bridge
    commands --> protocol
    commands --> storage
    commands --> foundation
    bridge --> protocol
    bridge --> storage
    bridge --> foundation
    protocol --> storage
    protocol --> foundation
    storage --> foundation
```

- Entrypoints `src/main.rs` and `src/lib.rs` wire top-level modules only and contain no business logic.
- `src/bridge/state.rs` holds shared bridge runtime state (`BridgeState`, secret snapshots, notification loop) so `daemon.rs` and `dispatch.rs` stay acyclic.

## Existing Primitives & Single Gates

All code in `src/` must route through these single-entry primitives rather than calling underlying OS, storage, or protocol APIs directly.

| Primitive | Single Entry Path | Invariant Enforced | Forbidden Bypass / Automated Guard |
| --- | --- | --- | --- |
| `private-dirs` | `src/paths/mod.rs` (`create_private_dir`, `ensure_dir_exists`), `src/paths/windows.rs` | State, bridge, log, and lock dirs enforce Unix `0o700` + UID + anti-symlink checks and Windows anti-junction (`FILE_ATTRIBUTE_REPARSE_POINT`) + `System32\icacls.exe /save /L` DACL verification. | Direct `std::fs::create_dir_all` anywhere outside `src/paths/**` (`tea-guard.yaml`: `primitives: private-dirs`). |
| `keyring-access` | `src/storage/credentials.rs` (`CredentialBackend`, `build_credential_backend`) | OS Keychain default stores a single 256-bit random master key (`vault-master-key-v1`, cached per backend instance and reused per command/bridge) protecting a local `0600`/owner-ACL ChaCha20-Poly1305 vault (`keychain-vault.enc`, `version == 1 && kdf == "keychain-raw-256"`), failing closed (exit `4`) with zero files created in `TEA_MCP_HOME` when OS Keychain is unavailable or when `keychain-vault.enc` exists without its master key, and rejecting symlinks/non-regular vault files; explicit `encrypted-file` uses `credentials.enc` with Argon2id + ChaCha20-Poly1305 (`version == 1 && kdf == "argon2id"`). Zero silent plaintext fallback (H1). | Direct `keyring` imports outside `src/storage/credentials.rs` (`primitives: keyring-access`); any `insecure[-_]file` store (`pattern: safety/no-plaintext-credential-store`). |
| `atomic-state-write` | `src/storage/mod.rs` (`acquire_exclusive_lock`, `atomic_write_bytes`) | Cross-platform `File::lock()` serialization and same-directory temp + `sync_all` + atomic `persist`; when `restricted = true`, enforces pre-write Unix `0o600` or Windows `System32\icacls.exe` owner-only ACLs. | Ad-hoc non-atomic writes or unlocked mutations to `sessions.json`, `profiles.json`, `credentials.enc`, or `keychain-vault.enc`. |
| `prompt-gate` | `src/cli/args.rs` (`PromptGate::allow_interactive`, `PromptGate::allow_mediated_interactive`) | Single TTY / `--no-prompt` / `CI` confirmation gate governing interactive OAuth login (direct and TUI-mediated), `clean`, and `session close --all`. | Direct `is_terminal()` or `CI` env checks scattered in command handlers for interactive prompts/confirmations. |
| `secret-redaction` | `src/error.rs` (`RedactedSecret`, `redact_text`), `src/mcp/connect.rs` (`push_secret_variants`, `push_header_secret_variants`, `push_env_secret_variants`) | Redacts known secret literals (`>= 6` chars, excluding universally non-secret standard HTTP headers and OS runtime env keys), OAuth tokens, and `Authorization`/`Bearer`/`X-Api-Key` headers unconditionally across CLI stderr, bridge JSONL logs, child stderr, OAuth errors, bridge IPC responses, and proxy responses. | Printing raw secret values, formatting secret structs with plaintext `Debug`/`Display`, or bypassing the shared `Arc<RwLock<Vec<String>>>` sink. |
| `subprocess-env-scrub` | `src/paths/mod.rs` (`SENSITIVE_TEA_MCP_ENV_VARS`) | Strips `TEA_MCP_STORE_PASSPHRASE`, `TEA_MCP_STORE_KEY_FILE`, `TEA_MCP_PROXY_BEARER_TOKEN`, and `TEA_MCP_CLIENT_SECRET` before spawning detached `__bridge` (`src/bridge/client.rs`) and `stdio` MCP children (`src/mcp/connect.rs`). | Spawning child processes without `.env_remove` for `SENSITIVE_TEA_MCP_ENV_VARS`. |
| `windows-stdio-non-inherit` | `src/paths/windows_stdio.rs` (`clear_stdio_inherit_flags`) | Clears `HANDLE_FLAG_INHERIT` on process `stdin`/`stdout`/`stderr` via `windows-sys::Win32::Foundation::SetHandleInformation` before spawning detached `__bridge` (`src/bridge/client.rs`), preventing callers capturing CLI pipes on Windows from hanging on EOF. | Spawning detached background processes on Windows without clearing stdio inheritance flags, or calling Win32 handle FFI outside `src/paths/windows_stdio.rs`. |
| `oauth-url-and-ssrf` | `src/auth/mod.rs` (`validate_authorization_url`, `new_auth_manager`), `src/auth/callback.rs` (`is_loopback_host`, `bind_oauth_callback_listener`) | Allows only `https://` (or loopback `http://` for local servers) before `open::that()`; allows private/intranet addresses (RFC 1918, CGNAT, IPv6 ULA) via `AuthorizationManager::new_allowing_private_addresses` while preserving `rmcp` SSRF protection against loopback (for non-loopback servers) and link-local/IMDS/reserved addresses; restricts `--callback-host` to loopback. | Calling `open::that` on unvalidated URLs or bypassing `rmcp` loopback/link-local/IMDS SSRF filtering via an unfiltered client outside explicit `--insecure`. |
| `proxy-isolation` | `src/proxy/server.rs` (`start_proxy_server`), `src/proxy/redact.rs` (`redact_json_value`) | Defaults to `127.0.0.1`, requires non-blank bearer token (constant-time SHA-256) for non-loopback binds, isolates upstream credentials, and fails closed on recursive payload redaction across both proxy HTTP responses and bridge IPC responses while preserving `"type"`/`"role"` discriminators. | Forwarding upstream headers/tokens to proxy or attached IPC clients, accepting whitespace-only proxy tokens, or `.unwrap_or(unredacted)` fallback on redaction failure. |
| `untrusted-cwd-config` | `src/config.rs` (`discover_config_files`, `load_connect_targets`) | Blocks `${VAR}` expansion and `-H` headers in auto-discovered CWD config files (e.g., `.mcp.json`) unless explicitly trusted; skips `stdio` entries in bulk config imports unless `--stdio` is passed. | Expanding env vars from untrusted CWD configs or launching bulk `stdio` servers without `--stdio`. |
| `zero-unsafe` | All of `src/` except `src/paths/windows_stdio.rs` | Zero `unsafe` code in production source (including Rust 2024 `unsafe extern` and `#[unsafe(...)]`), with a single audited exemption for `SetHandleInformation` in `src/paths/windows_stdio.rs`. | Any `unsafe` syntax in `src/**` outside `src/paths/windows_stdio.rs` (`tea-guard.yaml`: `pattern: safety/no-unsafe`). |

## Key System Invariants

- **Tool lookup**: `tool get` uses the idempotent `list_tools` IPC request with an optional top-level `tool_name`. A supporting bridge returns an empty or singleton array; clients still select the first exact match from a full array returned by older bridges. The rmcp lookup stops at the first match, propagates errors up to that point, and retains the SDK page cap and one timeout for the entire walk. Unfiltered listings still read the full catalog.
- **Non-idempotent calls never replay**: `tool call` always sends `idempotent = false` (`src/commands/tool.rs`) and HTTP transport disables `reinit_on_expired_session` (`src/mcp/connect.rs`); disconnect or timeout returns exit `3` with `retryable: false`.
- **Pure stdout / structured stderr**: In `--json` mode, stdout emits only projected JSON data (never warnings, prompts, or banners) and stays empty on `AppError` failures; errors render exclusively to stderr (`src/output.rs`, `src/error.rs`). Only two non-zero exits intentionally emit structured JSON to stdout: `tool call --json` with remote `isError: true` (exit `2`) and zero-match `grep --json` (`[]`, exit `5`).
- **Stdin-only bridge secret handoff**: Detached `__bridge` receives headers, stdio env, credential store choice, and proxy token strictly over its `stdin` `BridgeBootstrapFrame` (`src/bridge/client.rs`, `src/bridge/daemon.rs`), never via `argv` or env vars.
- **OAuth concurrent refresh CAS safety & in-memory caching**: `ProfileCredentialStore` caches fresh tokens in process memory to avoid hitting the credential backend on every HTTP request and 30s bridge keepalive ping, while bypassing or invalidating cache near expiry, on `acquire_refresh_guard`, and on `on_refresh_token_rejected`; per-profile file locks serialize token refresh and `on_refresh_token_rejected` deletes stored tokens only if the stored refresh token still matches the rejected one (`src/auth/store.rs`).
- **Stale bridge self-exit**: If a session is superseded by a newer `instance_id` in `sessions.json`, the older bridge exits on its keepalive tick without closing the remote MCP session (`src/bridge/daemon.rs`).
- **Fail-closed IPC & startup ordering**: `--proxy` binds before `sessions.json` records `SessionStatus::Live`, and Unix sockets / Windows Named Pipes enforce owner-only permissions (`0o600` / protected SDDL) before accepting IPC traffic (`src/bridge/daemon.rs`).
- **Idempotent session ensure & zero-port stdio attach**: `tea-mcp session ensure --from-stdin --json` (`src/commands/session_ensure.rs`) reads target/headers/env strictly from stdin (never argv), computes a non-reversible SHA-256 `config_fingerprint` (persisted on `SessionRecord` without secrets), reuses a live matching bridge without reconnecting, supports optional `SessionTargetSpec::Stdio { cwd }`, and returns exit `4` (`category = "needs_auth"`) when HTTP OAuth sign-in is required; `tea-mcp session attach <session> --stdio` (`src/bridge/stdio_attach.rs`, `src/commands/session_attach.rs`) exposes a live bridge as a standard MCP stdio JSON-RPC 2.0 server over owner-only IPC (`ServerMetadata`, `SubscribeEvents`, and non-idempotent `CallTool`), exiting cleanly on stdin EOF while leaving the detached bridge alive.
- **Mediated TUI OAuth progress**: `tea-mcp auth login --progress-jsonl --redirect-url-stdin` (`src/auth/mod.rs`) emits authorization URL JSONL events on stderr, races loopback HTTP callbacks against a pasted redirect URL on stdin, and stays gated by `PromptGate::allow_mediated_interactive` (`--no-prompt` and `CI` still fail closed).
