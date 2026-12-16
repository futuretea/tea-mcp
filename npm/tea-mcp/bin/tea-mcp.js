#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");

const PLATFORMS = {
  "darwin:arm64": {
    pkg: "@futuretea/tea-mcp-darwin-arm64",
    bin: "bin/tea-mcp",
  },
  "darwin:x64": {
    pkg: "@futuretea/tea-mcp-darwin-x64",
    bin: "bin/tea-mcp",
  },
  "linux:x64": {
    pkg: "@futuretea/tea-mcp-linux-x64-gnu",
    bin: "bin/tea-mcp",
  },
  "linux:arm64": {
    pkg: "@futuretea/tea-mcp-linux-arm64-gnu",
    bin: "bin/tea-mcp",
  },
  "win32:x64": {
    pkg: "@futuretea/tea-mcp-win32-x64-msvc",
    bin: "bin/tea-mcp.exe",
  },
};

function isLinuxMusl() {
  if (process.platform !== "linux") return false;
  try {
    const report = process.report && process.report.getReport ? process.report.getReport() : null;
    return Boolean(report && report.header && !report.header.glibcVersionRuntime);
  } catch {
    return false;
  }
}

function resolveBinaryPath() {
  if (process.env.TEA_MCP_BIN) {
    return process.env.TEA_MCP_BIN;
  }
  const key = `${process.platform}:${process.arch}`;
  const target = PLATFORMS[key];
  if (!target) {
    console.error(
      `tea-mcp: unsupported platform ${process.platform}/${process.arch}. ` +
        `Download a binary or build from source: https://github.com/futuretea/tea-mcp`
    );
    process.exit(1);
  }
  try {
    return require.resolve(`${target.pkg}/${target.bin}`);
  } catch {
    if (isLinuxMusl()) {
      console.error(
        `tea-mcp: prebuilt Linux npm packages require glibc (musl/Alpine is not prebuilt yet). ` +
          `Build from source with 'cargo install --git https://github.com/futuretea/tea-mcp' ` +
          `or set TEA_MCP_BIN to a custom binary.`
      );
    } else {
      console.error(
        `tea-mcp: platform package '${target.pkg}' is not installed ` +
          `(ensure optionalDependencies are enabled when installing @futuretea/tea-mcp).`
      );
    }
    process.exit(1);
  }
}

const binPath = resolveBinaryPath();
const result = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });

if (result.error) {
  console.error(`tea-mcp: failed to execute '${binPath}': ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
