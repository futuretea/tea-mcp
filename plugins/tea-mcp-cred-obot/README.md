# tea-mcp-cred-obot

Standalone Obot device-code external credential provider plugin for [`tea-mcp`](https://github.com/futuretea/tea-mcp), implementing the `tea-mcp.credential/v1` protocol.

It lets `tea-mcp` (and host clients such as `tea`) authenticate against private Obot MCP Registries and individual Obot vMCP servers with independent, least-privilege API keys—without embedding any Obot-specific logic inside `tea-mcp` core or requiring `uni` CLI.

## Installation

### Homebrew (macOS & Linux — Recommended)

```bash
brew install futuretea/tap/tea-mcp-cred-obot
```

### npm / pnpm (Zero `postinstall` scripts)

```bash
npm install -g @futuretea/tea-mcp-cred-obot
```

Supported prebuilt platforms: `darwin-arm64`, `darwin-x64`, `linux-x64-gnu`, `linux-arm64-gnu`, `win32-x64-msvc`.

> **Windows note**: `tea-mcp` executes external credential providers directly without a shell (`shell: false`). On Windows, prefer placing `tea-mcp-cred-obot.exe` from GitHub Releases onto your `PATH` (or registering the `.exe` path directly with `--command`).

### Prebuilt Binaries (GitHub Releases)

Download the matching `tea-mcp-cred-obot-<tag>-<target>.tar.gz` (or `.zip` on Windows) from [GitHub Releases](https://github.com/futuretea/tea-mcp/releases), verify it against `SHA256SUMS.txt`, and place `tea-mcp-cred-obot` onto your `PATH`.

### From Source (Rust 1.89+)

```bash
cargo install --git https://github.com/futuretea/tea-mcp tea-mcp-cred-obot
```

## Quick Start

```bash
# 1. Register the plugin with tea-mcp
tea-mcp auth provider add obot --command tea-mcp-cred-obot

# 2. Add your private Obot MCP Registry
tea-mcp registry add obot https://obot.example.com --provider obot

# 3. Log in to the Registry (least-privilege `api` scope via device-code flow)
tea-mcp auth login https://obot.example.com/v0.1/servers --grant exec --provider obot

# 4. Search the private Registry
tea-mcp registry search --registry obot --json

# 5. Authorize an individual vMCP independently (least-privilege `mcp:<id>` scope)
tea-mcp auth login https://obot.example.com/mcp-connect/<vmcp-id> --grant exec --provider obot
```

## Optional Provider Configuration (`--config-json`)

Pass JSON options when registering the provider (`tea-mcp auth provider add obot --command tea-mcp-cred-obot --config-json '...'`):

| Field | Type | Description |
|-------|------|-------------|
| `appUrl` | `string` | Override Obot base URL (defaults to the target resource origin). |
| `authProvider` | `string` | Select a specific Obot auth provider (`id`, `name`, or `namespace/id`) when multiple providers are configured. |
| `tokenEnv` | `string` | Name of an environment variable holding a pre-provisioned Obot API key for headless/CI `get`/`status` (verified via `/api/api-keys/auth` with `/api/me` fallback; returned as `cacheable: false`). |
| `tokenName` | `string` | Custom API key display name (default: `"tea-mcp"`). |
| `tokenDescription` | `string` | Custom API key description. |
| `noExpiration` | `boolean` | Request a non-expiring API key (default: `false`). |
| `scopes` | `string[]` | Default scopes (`api`, `all-mcp`, `mcp:<id>`, `skills`, `llm`, `device-scans`). Overridden by per-login `--scope`. |
| `pollIntervalMs` | `number` | Device-code poll interval in ms (`50`–`5000`, default: `500`). |

## Default Least-Privilege Scopes

- **Registry (`resourceKind: "registry"`)**: requests `canAccessAPI: true` (`api`) only.
- **MCP Server (`resourceKind: "mcp-server"`)**: extracts `<id>` from `/mcp-connect/<id>` and requests `mcpServerIds: ["<id>"]` (`mcp:<id>`) only.

## Security Guarantees

- Tokens obtained via device-code login are returned to `tea-mcp` over stdout and cached exclusively in `tea-mcp`'s OS Keychain or encrypted-file vault—this plugin writes no credential files to disk.
- Enforces connect-time DNS SSRF filtering, same-origin redirects, bounded HTTP response sizes, and verification URI validation before opening a browser or emitting progress JSONL.

## License

Licensed under the [Apache License, Version 2.0](https://github.com/futuretea/tea-mcp/blob/main/LICENSE).
