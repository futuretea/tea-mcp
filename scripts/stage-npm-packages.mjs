#!/usr/bin/env node
"use strict";

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const TARGETS = [
  {
    id: "darwin-arm64",
    pkgName: "@futuretea/tea-mcp-darwin-arm64",
    rustTarget: "aarch64-apple-darwin",
    os: ["darwin"],
    cpu: ["arm64"],
    binName: "tea-mcp",
  },
  {
    id: "darwin-x64",
    pkgName: "@futuretea/tea-mcp-darwin-x64",
    rustTarget: "x86_64-apple-darwin",
    os: ["darwin"],
    cpu: ["x64"],
    binName: "tea-mcp",
  },
  {
    id: "linux-x64-gnu",
    pkgName: "@futuretea/tea-mcp-linux-x64-gnu",
    rustTarget: "x86_64-unknown-linux-gnu",
    os: ["linux"],
    cpu: ["x64"],
    libc: ["glibc"],
    binName: "tea-mcp",
  },
  {
    id: "linux-arm64-gnu",
    pkgName: "@futuretea/tea-mcp-linux-arm64-gnu",
    rustTarget: "aarch64-unknown-linux-gnu",
    os: ["linux"],
    cpu: ["arm64"],
    libc: ["glibc"],
    binName: "tea-mcp",
  },
  {
    id: "win32-x64-msvc",
    pkgName: "@futuretea/tea-mcp-win32-x64-msvc",
    rustTarget: "x86_64-pc-windows-msvc",
    os: ["win32"],
    cpu: ["x64"],
    binName: "tea-mcp.exe",
  },
];

function nextValue(argv, index, flag) {
  const value = argv[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error(`missing value for ${flag}`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    version: null,
    artifactsDir: null,
    outDir: path.join(REPO_ROOT, "dist/npm"),
    only: null,
    checkOnly: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--version") {
      opts.version = nextValue(argv, i, arg);
      i += 1;
    } else if (arg === "--artifacts-dir") {
      opts.artifactsDir = path.resolve(nextValue(argv, i, arg));
      i += 1;
    } else if (arg === "--out-dir") {
      opts.outDir = path.resolve(nextValue(argv, i, arg));
      i += 1;
    } else if (arg === "--only") {
      opts.only = nextValue(argv, i, arg);
      i += 1;
    } else if (arg === "--check-only") {
      opts.checkOnly = true;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function readCargoVersion() {
  const toml = fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const pkgHeader = toml.search(/^\[package\]\s*$/m);
  if (pkgHeader === -1) throw new Error("missing [package] section in Cargo.toml");
  const afterHeader = toml.slice(pkgHeader + "[package]".length);
  const nextSection = afterHeader.search(/^\[/m);
  const section = nextSection === -1 ? afterHeader : afterHeader.slice(0, nextSection);
  const match = section.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) throw new Error("failed to read package version from Cargo.toml");
  return match[1];
}

function loadAndValidateMainPackage(expectedVersion) {
  const cargoVersion = readCargoVersion();
  const version = expectedVersion || cargoVersion;
  if (version !== cargoVersion) {
    throw new Error(`version mismatch: --version (${version}) != Cargo.toml (${cargoVersion})`);
  }

  const mainPkg = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "npm/tea-mcp/package.json"), "utf8")
  );
  if (mainPkg.version !== version) {
    throw new Error(
      `version mismatch: npm/tea-mcp/package.json (${mainPkg.version}) != ${version}`
    );
  }

  const optDeps = mainPkg.optionalDependencies || {};
  const expectedKeys = TARGETS.map((t) => t.pkgName).sort();
  const actualKeys = Object.keys(optDeps).sort();
  if (
    expectedKeys.length !== actualKeys.length ||
    expectedKeys.some((k, idx) => k !== actualKeys[idx])
  ) {
    throw new Error(
      `optionalDependencies keys mismatch: expected [${expectedKeys.join(", ")}], got [${actualKeys.join(", ")}]`
    );
  }
  for (const key of expectedKeys) {
    if (optDeps[key] !== version) {
      throw new Error(
        `optionalDependencies version mismatch for ${key}: ${optDeps[key]} != ${version}`
      );
    }
  }
  return { version, mainPkg };
}

function stagePlatformPackage(target, version, artifactsDir, outDir, mainPkg) {
  const srcBin = path.join(artifactsDir, target.rustTarget, target.binName);
  if (!fs.existsSync(srcBin)) {
    throw new Error(`missing built binary for ${target.id}: ${srcBin}`);
  }
  const pkgDir = path.join(outDir, `tea-mcp-${target.id}`);
  const binDir = path.join(pkgDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });

  const dstBin = path.join(binDir, target.binName);
  fs.copyFileSync(srcBin, dstBin);
  if (!target.binName.endsWith(".exe")) {
    fs.chmodSync(dstBin, 0o755);
  }

  const manifest = {
    name: target.pkgName,
    version,
    description: `Prebuilt ${target.id} binary for @futuretea/tea-mcp`,
    license: mainPkg.license,
    repository: mainPkg.repository,
    os: target.os,
    cpu: target.cpu,
    ...(target.libc ? { libc: target.libc } : {}),
    preferUnplugged: true,
    files: ["bin/", "LICENSE"],
    publishConfig: { access: "public" },
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(pkgDir, "LICENSE"));
}

function stageMainPackage(version, outDir, mainPkg) {
  const mainDir = path.join(outDir, "tea-mcp");
  fs.mkdirSync(path.join(mainDir, "bin"), { recursive: true });

  fs.writeFileSync(path.join(mainDir, "package.json"), `${JSON.stringify(mainPkg, null, 2)}\n`);

  const dstLauncher = path.join(mainDir, "bin/tea-mcp.js");
  fs.copyFileSync(path.join(REPO_ROOT, "npm/tea-mcp/bin/tea-mcp.js"), dstLauncher);
  fs.chmodSync(dstLauncher, 0o755);
  fs.copyFileSync(path.join(REPO_ROOT, "README.md"), path.join(mainDir, "README.md"));
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(mainDir, "LICENSE"));
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { version, mainPkg } = loadAndValidateMainPackage(opts.version);

  if (opts.checkOnly) {
    console.log(
      `Versions OK: Cargo.toml == @futuretea/tea-mcp@${version} (${TARGETS.length} optionalDependencies)`
    );
    return;
  }
  if (!opts.artifactsDir) {
    throw new Error(
      "--artifacts-dir is required (directory containing <rustTarget>/tea-mcp[.exe])"
    );
  }

  const selected = opts.only ? TARGETS.filter((t) => t.id === opts.only) : TARGETS;
  if (selected.length === 0) {
    throw new Error(`unknown --only target id: ${opts.only}`);
  }

  fs.rmSync(opts.outDir, { recursive: true, force: true });
  fs.mkdirSync(opts.outDir, { recursive: true });

  for (const target of selected) {
    stagePlatformPackage(target, version, opts.artifactsDir, opts.outDir, mainPkg);
  }
  stageMainPackage(version, opts.outDir, mainPkg);

  console.log(
    `Staged ${selected.length} platform package(s) + @futuretea/tea-mcp@${version} in ${opts.outDir}`
  );
}

main();
