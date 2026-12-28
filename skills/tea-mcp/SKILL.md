---
name: tea-mcp
description: "Operate Model Context Protocol (MCP) servers via the tea-mcp CLI: connect persistent sessions, progressively discover and call tools, read or subscribe to resources, render prompts, manage OAuth 2.1 profiles, and expose credential-isolated local proxies. Use whenever inspecting, debugging, or calling MCP servers from the shell."
---

# tea-mcp

> **Inside Tea**: Configured MCP servers in `<TEA_HOME>/mcp.json` or `.pi/mcp.json` are already available natively inside Tea sessions via `codemode`, `tool_search`, or `direct` `mcp__*` tools—backed by the **same** persistent `tea-mcp` bridges and OS Keychain credentials. Manage servers with `tea mcp add/remove/list/login/logout` or `/mcp`. Load this skill (via `/skill:tea-mcp`) when invoking `tea-mcp` directly from the shell for ad-hoc URLs, bridge debugging (`session logs`/`ping`/`restart`), resource subscriptions, or `--proxy` sandboxes.

Use `tea-mcp` to interact with remote Streamable HTTP or local `stdio` MCP servers deterministically from the shell without dumping full tool catalogs into context.

## Core Rules

1. **Assume installed; skip routine preflight checks**: When a session is already known, run the target command directly. **MUST NOT** run `--version`, `session list`, `session show`, or `session ping` before every query—only inspect installation or session health on `command not found`, first connection, environment changes, or command failure. If `tea-mcp` is missing, stop and offer official installation options instead of installing without approval:
   - Homebrew: `brew install futuretea/tap/tea-mcp`
   - npm / pnpm (prebuilt binaries, zero `postinstall`): `npx @futuretea/tea-mcp` or `npm install -g @futuretea/tea-mcp`
   - GitHub Releases: download the platform archive and verify `SHA256SUMS.txt` from `https://github.com/futuretea/tea-mcp/releases`
   - Cargo: `cargo install --git https://github.com/futuretea/tea-mcp`
   Use `tea-mcp <cmd> --help` or `tea-mcp help --skill` for exact CLI syntax.
2. **Discover progressively with pure structured output**: **SHOULD** follow `tea-mcp --json` → (if no matching session, `tea-mcp registry search "<query>" --json` → `session connect`) → `grep --json --fields session,tools` → `tool get --json --fields name,inputSchema` → `tool call --json`. Avoid `tool list --full` on large servers when `grep` narrows the target first, and never bulk-connect an entire registry upfront. **MUST** pass `--json` when consuming output programmatically: stdout is pure JSON while warnings, notices, and structured errors go exclusively to stderr. Never parse human-formatted output or truncate JSON with `head -c`; when `tool call --json` returns `structuredContent`, prefer it without duplicating `content` as a second source of truth.
3. **Never blindly retry `tool call` on exit `3`; confirm mutating calls**: `tool call` intentionally disables auto-replay (`idempotent = false`). On exit code `3` (disconnect or timeout), **MUST NOT** re-run the call immediately—inspect `tea-mcp session logs <session>` and verify remote side effects first. Idempotent read commands (`list`, `get`, `read`, `grep`, `ping`) auto-respawn crashed bridges safely. Before calling any tool that creates, modifies, deletes, or deploys remote state, **MUST** inspect its schema, confirm arguments, and obtain user approval; after calling, check `isError` (when `isError: true`, `tool call --json` still prints JSON to stdout and exits `2`).
4. **Target sessions explicitly**: Pass `-s <session>` (or set `TEA_MCP_SESSION`) on session-scoped commands whenever more than one session is active. Omitting `-s` auto-selects only when exactly one active session exists (exits `5` if none exist, `1` if multiple exist); `grep` omits `-s` to search all active sessions.
5. **Keep secrets off argv and expect fail-closed storage**: Never echo tokens, client secrets, `Authorization` headers, or raw OAuth responses in logs or final replies. Pass secrets via stdin or env (`--token-stdin`, `--client-secret-stdin`, `--proxy-bearer-token-stdin`, `TEA_MCP_BEARER_TOKEN`, `TEA_MCP_CLIENT_SECRET`, `TEA_MCP_PROXY_BEARER_TOKEN`, `TEA_MCP_STORE_PASSPHRASE`, `TEA_MCP_STORE_KEY_FILE`). On headless hosts without an OS Keychain, `tea-mcp` exits `4` instead of writing plaintext—opt in explicitly with `TEA_MCP_CREDENTIAL_STORE=encrypted-file`. OAuth profiles are isolated by `origin+path#profile`; bearer API keys stored at an origin root (`https://obot.example.com`) are reused only for same-origin subpaths and never sent cross-origin. Distinct accounts **SHOULD** use explicit `--profile` names.
6. **Respect trust, exposure, and cleanup gates**: Auto-discovered CWD configs (e.g., `./.mcp.json`) block `${VAR}` expansion and `-H` headers unless `--trust-cwd-config` or an explicit config path is given; bulk imports skip `stdio` unless `--stdio` is passed. Before starting `--proxy`, check port occupancy and pick a free port rather than killing existing listeners; non-loopback binds require user confirmation and a bearer token (otherwise exit `4`). **MUST NOT** close a user's long-lived sessions automatically—only clean up temporary sessions created for the current task. Preview destructive cleanups (`clean --sessions/--auth/--logs/--all`) with `--dry-run` and get user confirmation before passing `--yes`; before `session close --all --yes`, inspect scope with `session list --json` and get approval.

## Workflows

### 1. Progressive Discovery (Registry + Live Sessions) & Tool Call

```bash
# Inspect active sessions, auth profiles, and configured registries
tea-mcp --json

# Optional: register an external credential provider (kubectl-style exec plugin) and bind a private registry
tea-mcp auth provider add obot --command tea-mcp-cred-obot --json
tea-mcp registry add obot https://obot.example.com --provider obot --json
tea-mcp auth login https://obot.example.com/v0.1/servers --grant exec --provider obot
tea-mcp registry search "github" --json
tea-mcp registry show registry:obot/com.example.obot/vmcp1abc --json
tea-mcp session connect registry:obot/com.example.obot/vmcp1abc --json

# Or query a registry URL directly without saving it
tea-mcp registry search "github" --registry https://obot.example.com --json

# Search matching tools/resources/prompts across all live sessions
tea-mcp grep "search" --json --fields session,tools

# Fetch only the target tool's schema
tea-mcp tool get -s demo search-docs --json --fields name,inputSchema

# Call the tool with typed args or raw JSON object
tea-mcp tool call -s demo search-docs query:=rust limit:=5 --json
tea-mcp tool call -s demo search-docs --input '{"query":"rust","limit":5}' --json
```

Argument parsing rules (`tool call` and `prompt get`):
- `key:=value` parses `value` as JSON first (`5` → number, `true` → bool) and falls back to string (`rust` → `"rust"`). To pass a number/boolean literal as a string, JSON-quote it (`id:='"123"'`) or use `--input '{"id":"123"}'`.
- `key=@path/to/file` reads file content as a string; `key:=-` reads stdin as a string (at most one `key:=-` per call).
- `--input <json|@file|->` takes a JSON object and is mutually exclusive with positional `key:=value` / `key=@file`.
- On `tool call` (and `tool get`), add `--schema <file.json> --schema-mode strict|compatible|ignore` to validate against a local schema file.

### 2. Sessions & Diagnostics

Prefer connecting to an explicit URL or single config entry (`<file>:<entry>`); only connect a whole config file when bulk import is requested (confirm trusted commands before adding `--stdio`):

```bash
# Connect to a Streamable HTTP server or explicit config entry
tea-mcp session connect https://mcp.example.com --name demo --json
tea-mcp session connect ./mcp.json:filesystem --name fs --json

# Health, metadata, and redacted JSONL bridge logs (only when diagnosing or connecting)
tea-mcp session list --json
tea-mcp session show demo --json
tea-mcp session ping demo --json
tea-mcp session logs demo -n 50 --since 10m
tea-mcp session restart demo
tea-mcp session close demo
```

Recovery order: `session show` / `session ping` → `session logs` → `session restart` → reconnect → approved cleanup.
- `401` / expired token: check `auth status`, re-run `auth login` for the same URL and `--profile`, then `session restart` (at most one re-login attempt per URL+profile in a turn; if it still fails, stop and report).
- Protocol mismatch or expired stateful session: run `session restart`; `session log-level` applies only to legacy `<= 2025-11-25` servers.
- TLS certificate errors: verify host certificates first; only pass `--insecure` temporarily after explicit user confirmation of the risk.
- Summarize logs using redacted timestamps, error categories, host, and next step instead of pasting raw logs.

### 3. Resources & Prompts

```bash
tea-mcp resource list -s demo --json
tea-mcp resource templates -s demo --json
tea-mcp resource read -s demo file:///readme.txt --raw
tea-mcp resource read -s demo file:///readme.txt -o ./readme.txt

# One-shot registration: CLI exits 0 and the background bridge syncs updates atomically
tea-mcp resource subscribe -s demo file:///readme.txt ./readme.txt
tea-mcp resource unsubscribe -s demo file:///readme.txt

tea-mcp prompt list -s demo --json
tea-mcp prompt get -s demo summarize text=@./notes.md --json
tea-mcp prompt complete -s demo summarize topic:=ru --json
```

### 4. OAuth 2.1 & Credential-Isolated Proxy

```bash
# Interactive browser PKCE login (requires TTY; blocked in CI / --no-prompt)
tea-mcp auth login https://mcp.example.com --profile default

# Headless M2M login with explicit encrypted-file vault
export TEA_MCP_CREDENTIAL_STORE=encrypted-file
export TEA_MCP_STORE_PASSPHRASE="<passphrase>"
printf '%s' "$CLIENT_SECRET" | tea-mcp auth login https://mcp.example.com \
  --profile bot --grant client-credentials --client-id bot --client-secret-stdin
tea-mcp auth status https://mcp.example.com --profile bot --json

# External Credential Provider plugins (`tea-mcp.credential/v1`, e.g. device-code login)
tea-mcp auth provider add obot --command tea-mcp-cred-obot --json
tea-mcp auth provider list --json
tea-mcp auth provider show obot --json
tea-mcp auth login https://obot.example.com/v0.1/servers --grant exec --provider obot
tea-mcp auth provider remove obot --json

# Static bearer / API key login (origin-root key reuses safely across same-origin registry & vMCP paths)
printf '%s' "$OBOT_API_KEY" | tea-mcp auth login https://obot.example.com \
  --grant bearer --token-stdin --json

# Local sandbox proxy (defaults to 127.0.0.1; non-loopback requires bearer token)
# Check port occupancy first; hand off only the local URL, session name, token env var name, and close command
printf '%s' "$LOCAL_TOKEN" | tea-mcp session connect https://mcp.example.com \
  --name proxy-demo --proxy 127.0.0.1:8787 --proxy-bearer-token-stdin --json
```

Before running `tea-mcp auth logout`, warn that sessions sharing that profile will be affected.

## Exit Codes & Recovery

| Code | Meaning | Action |
|------|---------|--------|
| `0` | Success | Consume stdout |
| `1` | Usage / flag conflict / schema / ambiguous session / missing `--yes` | Fix flags, pass `-s <name>`, or run `tea-mcp <cmd> --help` |
| `2` | Remote MCP error or tool `isError: true` | Inspect stderr error or JSON stdout (`tool call --json`) |
| `3` | Network / TLS / Bridge disconnect or timeout | Safe to retry reads; for `tool call`, check `session logs` first—do **not** blindly retry |
| `4` | Auth / missing keychain / untrusted config / unauthenticated non-loopback proxy | Run `auth login`, set `TEA_MCP_CREDENTIAL_STORE=encrypted-file`, or add required opt-in flag |
| `5` | Session, tool, auth profile, config, or `grep` match not found (`grep --json` emits `[]`) | Broaden query or connect session |
| `130` | Cancelled (`SIGINT`) | Stop current operation |

## Anti-Patterns

| Avoid | Do Instead |
|-------|------------|
| Passing both `key:=value` and `--input` | Use either positional pairs or `--input <json\|@file\|->` |
| Passing `--fields` without `--json` | Combine `--json --fields f1,f2` |
| Passing `--json` with `-o` or `--raw` on `resource read` | Omit `--json` when writing raw bytes or saving to a file |
| Passing `id:=123` when the schema requires a string | Pass `id:='"123"'` or `--input '{"id":"123"}'` |
| Treating `grep` exit code `5` as a connection failure | Exit `5` with `[]` means no match—broaden the query or run `tool list` |
| Retrying a failed `tool call` after exit code `3` | Run `tea-mcp session logs <session>` and verify remote state before deciding |
| Killing an existing process on `--proxy` port conflict | Pick a free port or ask the user before terminating any listener |
| Running `tea-mcp clean --all` or `session close --all` without preview | Preview with `--dry-run` / `session list --json` and get approval before passing `--yes` |
