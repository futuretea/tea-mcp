---
name: tea-mcp
description: "Operate Model Context Protocol (MCP) servers via the tea-mcp CLI: connect persistent sessions, progressively discover and call tools, read or subscribe to resources, render prompts, manage OAuth 2.1 profiles, and expose credential-isolated local proxies. Use whenever inspecting, debugging, or calling MCP servers from the shell."
---

# tea-mcp

Use `tea-mcp` to interact with remote Streamable HTTP or local `stdio` MCP servers deterministically from the shell without dumping full tool catalogs into context.

## Core Rules

1. **Discover progressively**: **SHOULD** follow `tea-mcp --json` → `grep` → `tool get` → `tool call`. Avoid `tool list --full` on large servers when `grep --json --fields session,tools` narrows the target first.
2. **Use structured output for parsing**: **MUST** pass `--json` (optionally `--fields <f1,f2>`) when consuming output programmatically. Stdout is pure JSON; warnings, notices, and structured errors go exclusively to stderr.
3. **Never blindly retry `tool call` on exit `3`**: `tool call` intentionally disables auto-replay (`idempotent = false`). On exit code `3` (disconnect or timeout), **MUST NOT** re-run the call immediately—inspect `tea-mcp session logs <session>` and verify remote side effects first. Idempotent read commands (`list`, `get`, `read`, `grep`, `ping`) auto-respawn crashed bridges safely.
4. **Target sessions explicitly**: Pass `-s <session>` (or set `TEA_MCP_SESSION`) on session-scoped commands whenever more than one session is active. Omitting `-s` auto-selects only when exactly one active session exists (exits `5` if none exist, `1` if multiple exist); `grep` omits `-s` to search all active sessions.
5. **Keep secrets off argv and expect fail-closed storage**: Pass secrets via stdin or env (`--client-secret-stdin`, `--proxy-bearer-token-stdin`, `TEA_MCP_STORE_PASSPHRASE`, `TEA_MCP_STORE_KEY_FILE`). On headless hosts without an OS Keychain, `tea-mcp` exits `4` instead of writing plaintext—opt in explicitly with `TEA_MCP_CREDENTIAL_STORE=encrypted-file`.
6. **Respect trust and confirmation gates**: Auto-discovered CWD configs (e.g., `./.mcp.json`) block `${VAR}` expansion and `-H` headers unless `--trust-cwd-config` or an explicit config path is given; bulk imports skip `stdio` unless `--stdio` is passed. Preview destructive cleanups with `tea-mcp clean --all --dry-run` before passing `--yes`.

## Workflows

### 1. Progressive Tool Discovery & Call

```bash
# Inspect active sessions and auth profiles
tea-mcp --json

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

```bash
# Connect to a Streamable HTTP server or explicit config file (use file:entry for a single entry)
tea-mcp session connect https://mcp.example.com --name demo
tea-mcp session connect ./mcp.json --stdio

# Health, metadata, and redacted JSONL bridge logs
tea-mcp session list --json
tea-mcp session show demo --json
tea-mcp session ping demo --json
tea-mcp session logs demo -n 50 --since 10m
tea-mcp session restart demo
tea-mcp session close demo
```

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
  --grant client-credentials --client-id bot --client-secret-stdin

# Local sandbox proxy (defaults to 127.0.0.1; non-loopback requires bearer token)
printf '%s' "$LOCAL_TOKEN" | tea-mcp session connect https://mcp.example.com \
  --name demo --proxy 8787 --proxy-bearer-token-stdin
```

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
| Retrying a failed `tool call` after exit code `3` | Run `tea-mcp session logs <session>` and verify remote state before deciding |
| Running `tea-mcp clean --all` non-interactively without `--yes` | Preview with `tea-mcp clean --all --dry-run`, then pass `--yes` |
