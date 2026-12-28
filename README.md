# tea-mcp

Cross-platform Rust CLI client for the Model Context Protocol (MCP), built on the official `rmcp` SDK for AI Agents and developers.

## Highlights

- **AI-Agent-first CLI (`tea-mcp <resource> <verb>`)**: Deterministic `--json` stdout (pure data, zero banners or prompts), `--fields` projection, stderr-only structured errors, and semantic exit codes (`0/1/2/3/4/5/6/130`).
- **Dual MCP Protocol Support**: Automatic negotiation between MCP `2026-07-28` (`server/discover`, `Peer::listen`) and legacy `<= 2025-11-25` (`initialize`, `resources/subscribe`, `logging/setLevel`).
- **Persistent Cross-Platform Bridge**: Background daemon over Unix Domain Sockets / Windows Named Pipes with OS file-lock liveness probing, automatic recovery for idempotent calls, and strict **never-replay** guarantees for non-idempotent `tool call` disconnects/timeouts.
- **Zero Silent Plaintext Credential Fallback**: Uses OS Keychain (macOS Keychain / Windows Credential Manager / Linux Secret Service) by default and refuses to fall back to plaintext on headless machines. Headless environments opt in explicitly via `--credential-store encrypted-file` (`Argon2id` + `ChaCha20-Poly1305`).
- **Extensible External Credential Providers (`tea-mcp.credential/v1`) & MCP Registry `v0.1`**: `kubectl`-style exec plugin protocol for private Registries and enterprise SSO / device-code logins, keeping core 100% vendor-neutral with strict path-isolated authorization between Registry discovery and vMCP servers. Ships with a standalone Obot device-code plugin ([`plugins/tea-mcp-cred-obot`](plugins/tea-mcp-cred-obot)).
- **Credential-Isolated Local Sandbox (`--proxy`)**: Exposes a local Streamable HTTP MCP proxy without leaking upstream OAuth tokens or `-H` headers. Non-loopback binds require a local bearer token.

## Installation

### Homebrew (macOS & Linux — Recommended for global native CLI)

```bash
brew install futuretea/tap/tea-mcp
```

### npm / pnpm (Recommended for JS/TS repos & quick tryout)

Prebuilt native binaries are distributed via platform-specific `optionalDependencies` with **zero `postinstall` scripts**:

```bash
# Run directly without installing
npx @futuretea/tea-mcp help --skill

# Install globally
npm install -g @futuretea/tea-mcp

# Or add as a version-locked devDependency
pnpm add -D @futuretea/tea-mcp
pnpm exec tea-mcp --version
```

Supported prebuilt platforms: `darwin-arm64`, `darwin-x64`, `linux-x64-gnu`, `linux-arm64-gnu`, `win32-x64-msvc`.

### Prebuilt Binaries (GitHub Releases)

Download the archive for your platform from [GitHub Releases](https://github.com/futuretea/tea-mcp/releases):

- macOS Apple Silicon: `tea-mcp-<tag>-aarch64-apple-darwin.tar.gz`
- macOS Intel: `tea-mcp-<tag>-x86_64-apple-darwin.tar.gz`
- Linux x86_64: `tea-mcp-<tag>-x86_64-unknown-linux-gnu.tar.gz`
- Linux ARM64: `tea-mcp-<tag>-aarch64-unknown-linux-gnu.tar.gz`
- Windows x86_64: `tea-mcp-<tag>-x86_64-pc-windows-msvc.zip`

Verify the download against `SHA256SUMS.txt` before extracting:

```bash
# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

# Linux
sha256sum --ignore-missing -c SHA256SUMS.txt
```

```powershell
# Windows (PowerShell) — compare against the matching line in SHA256SUMS.txt
Get-FileHash tea-mcp-<tag>-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

Extract the archive and place `tea-mcp` (or `tea-mcp.exe` on Windows) onto your `PATH`.

### From Source (Rust 1.89+)

```bash
# Install from GitHub
cargo install --git https://github.com/futuretea/tea-mcp

# Or build locally
cargo build --release
```

### Standalone Credential Provider Plugins

Install the standalone Obot device-code plugin ([`plugins/tea-mcp-cred-obot`](plugins/tea-mcp-cred-obot)) with a single command:

```bash
# Homebrew (macOS & Linux)
brew install futuretea/tap/tea-mcp-cred-obot

# npm (prebuilt binaries, zero postinstall)
npm install -g @futuretea/tea-mcp-cred-obot

# Or build from source
cargo install --git https://github.com/futuretea/tea-mcp tea-mcp-cred-obot
```

Prebuilt `tea-mcp-cred-obot-<tag>-<target>.tar.gz` / `.zip` archives are also attached to every [GitHub Release](https://github.com/futuretea/tea-mcp/releases) and covered by `SHA256SUMS.txt`.

### AI Agent Skill

Install the bundled skill ([skills/tea-mcp/SKILL.md](skills/tea-mcp/SKILL.md)) so coding agents automatically follow `tea-mcp`'s progressive discovery, typed argument, and non-replay rules:

```bash
npx skills add futuretea/tea-mcp
```

You can also print the built-in quick reference at any time with `tea-mcp help --skill`.

## Quick Start

```bash
# Print concise AI agent guide
tea-mcp help --skill

# Connect to an MCP server (HTTP or stdio config)
tea-mcp session connect https://mcp.example.com --name demo

# Progressive tool discovery
tea-mcp grep "search" --json --fields session,tools
tea-mcp tool get -s demo search-docs --json --fields name,inputSchema
tea-mcp tool call -s demo search-docs query:=rust --json

# Resources & background file sync subscriptions
tea-mcp resource list -s demo --json
tea-mcp resource read -s demo file:///readme.txt --raw
tea-mcp resource subscribe -s demo file:///readme.txt ./readme.txt

# OAuth 2.1 (headless M2M with encrypted-file vault)
export TEA_MCP_CREDENTIAL_STORE=encrypted-file
export TEA_MCP_STORE_PASSPHRASE="your-vault-passphrase"
printf '%s' "$CLIENT_SECRET" | tea-mcp auth login https://mcp.example.com \
  --grant client-credentials --client-id bot --client-secret-stdin

# Credential-isolated local proxy for sandboxed agents
printf '%s' "$LOCAL_TOKEN" | tea-mcp session connect https://mcp.example.com \
  --name demo --proxy 8787 --proxy-bearer-token-stdin

# External Credential Provider + Private MCP Registry (e.g. standalone Obot plugin)
tea-mcp auth provider add obot --command tea-mcp-cred-obot
tea-mcp registry add obot https://obot.example.com --provider obot
tea-mcp auth login https://obot.example.com/v0.1/servers --grant exec --provider obot
tea-mcp registry search --registry obot --json
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Usage / argument / schema / confirmation error |
| `2` | Remote MCP server or tool execution error (`isError: true` or unsupported protocol method) |
| `3` | Network / TLS / Bridge disconnect or timeout (`retryable: false` for `tool call`) |
| `4` | Authentication / authorization / credential store / security policy error |
| `5` | Resource / session / tool / grep match not found |
| `130` | Cancelled by user |

## Development & Verification

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tea-guard check --format agent
```

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security design guarantees.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
