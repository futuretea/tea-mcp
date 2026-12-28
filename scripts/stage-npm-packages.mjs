#!/usr/bin/env node
"use strict";

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const PLATFORMS = [
  {
    id: "darwin-arm64",
    rustTarget: "aarch64-apple-darwin",
    os: ["darwin"],
    cpu: ["arm64"],
    exeExt: "",
  },
  {
    id: "darwin-x64",
    rustTarget: "x86_64-apple-darwin",
    os: ["darwin"],
    cpu: ["x64"],
    exeExt: "",
  },
  {
    id: "linux-x64-gnu",
    rustTarget: "x86_64-unknown-linux-gnu",
    os: ["linux"],
    cpu: ["x64"],
    libc: ["glibc"],
    exeExt: "",
  },
  {
    id: "linux-arm64-gnu",
    rustTarget: "aarch64-unknown-linux-gnu",
    os: ["linux"],
    cpu: ["arm64"],
    libc: ["glibc"],
    exeExt: "",
  },
  {
    id: "win32-x64-msvc",
    rustTarget: "x86_64-pc-windows-msvc",
    os: ["win32"],
    cpu: ["x64"],
    exeExt: ".exe",
  },
];

const PACKAGES = [
  {
    dirName: "tea-mcp",
    scopePkg: "@futuretea/tea-mcp",
    cargoToml: "Cargo.toml",
    manifestPath: "npm/tea-mcp/package.json",
    launcherSrc: "npm/tea-mcp/bin/tea-mcp.js",
    launcherDst: "bin/tea-mcp.js",
    readmeSrc: "README.md",
    binBase: "tea-mcp",
  },
  {
    dirName: "tea-mcp-cred-obot",
    scopePkg: "@futuretea/tea-mcp-cred-obot",
    cargoToml: "plugins/tea-mcp-cred-obot/Cargo.toml",
    manifestPath: "npm/tea-mcp-cred-obot/package.json",
    launcherSrc: "npm/tea-mcp-cred-obot/bin/tea-mcp-cred-obot.js",
    launcherDst: "bin/tea-mcp-cred-obot.js",
    readmeSrc: "plugins/tea-mcp-cred-obot/README.md",
    binBase: "tea-mcp-cred-obot",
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

function readCargoVersion(relPath) {
  const toml = fs.readFileSync(path.join(REPO_ROOT, relPath), "utf8");
  const pkgHeader = toml.search(/^\[package\]\s*$/m);
  if (pkgHeader === -1) throw new Error(`missing [package] section in ${relPath}`);
  const afterHeader = toml.slice(pkgHeader + "[package]".length);
  const nextSection = afterHeader.search(/^\[/m);
  const section = nextSection === -1 ? afterHeader : afterHeader.slice(0, nextSection);
  const match = section.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) throw new Error(`failed to read package version from ${relPath}`);
  return match[1];
}

function loadAndValidatePackages(expectedVersion) {
  const rootCargoVersion = readCargoVersion("Cargo.toml");
  const version = expectedVersion || rootCargoVersion;
  if (version !== rootCargoVersion) {
    throw new Error(`version mismatch: --version (${version}) != Cargo.toml (${rootCargoVersion})`);
  }

  const validated = [];
  for (const pkg of PACKAGES) {
    const crateVersion = readCargoVersion(pkg.cargoToml);
    if (crateVersion !== version) {
      throw new Error(
        `version mismatch: ${pkg.cargoToml} (${crateVersion}) != ${version}`
      );
    }

    const mainPkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, pkg.manifestPath), "utf8")
    );
    if (mainPkg.name !== pkg.scopePkg) {
      throw new Error(
        `package name mismatch: ${pkg.manifestPath} (${mainPkg.name}) != ${pkg.scopePkg}`
      );
    }
    if (mainPkg.version !== version) {
      throw new Error(
        `version mismatch: ${pkg.manifestPath} (${mainPkg.version}) != ${version}`
      );
    }

    const optDeps = mainPkg.optionalDependencies || {};
    const expectedKeys = PLATFORMS.map((p) => `${pkg.scopePkg}-${p.id}`).sort();
    const actualKeys = Object.keys(optDeps).sort();
    if (
      expectedKeys.length !== actualKeys.length ||
      expectedKeys.some((k, idx) => k !== actualKeys[idx])
    ) {
      throw new Error(
        `${pkg.manifestPath} optionalDependencies keys mismatch: expected [${expectedKeys.join(", ")}], got [${actualKeys.join(", ")}]`
      );
    }
    for (const key of expectedKeys) {
      if (optDeps[key] !== version) {
        throw new Error(
          `${pkg.manifestPath} optionalDependencies version mismatch for ${key}: ${optDeps[key]} != ${version}`
        );
      }
    }

    for (const relFile of [pkg.launcherSrc, pkg.readmeSrc]) {
      if (!fs.existsSync(path.join(REPO_ROOT, relFile))) {
        throw new Error(`missing required packaging file: ${relFile}`);
      }
    }

    validated.push({ pkg, mainPkg });
  }

  return { version, validated };
}

function stagePlatformPackage(pkg, mainPkg, platform, version, artifactsDir, outDir) {
  const binName = `${pkg.binBase}${platform.exeExt}`;
  const srcBin = path.join(artifactsDir, platform.rustTarget, binName);
  if (!fs.existsSync(srcBin)) {
    throw new Error(`missing built binary for ${pkg.dirName}/${platform.id}: ${srcBin}`);
  }
  const pkgDir = path.join(outDir, `${pkg.dirName}-${platform.id}`);
  const binDir = path.join(pkgDir, "bin");
  fs.mkdirSync(binDir, { recursive: true });

  const dstBin = path.join(binDir, binName);
  fs.copyFileSync(srcBin, dstBin);
  if (!platform.exeExt) {
    fs.chmodSync(dstBin, 0o755);
  }

  const manifest = {
    name: `${pkg.scopePkg}-${platform.id}`,
    version,
    description: `Prebuilt ${platform.id} binary for ${pkg.scopePkg}`,
    license: mainPkg.license,
    repository: mainPkg.repository,
    os: platform.os,
    cpu: platform.cpu,
    ...(platform.libc ? { libc: platform.libc } : {}),
    preferUnplugged: true,
    files: ["bin/", "LICENSE"],
    publishConfig: { access: "public" },
  };
  fs.writeFileSync(path.join(pkgDir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(pkgDir, "LICENSE"));
}

function stageMainPackage(pkg, mainPkg, outDir) {
  const mainDir = path.join(outDir, pkg.dirName);
  const dstLauncher = path.join(mainDir, pkg.launcherDst);
  fs.mkdirSync(path.dirname(dstLauncher), { recursive: true });

  fs.writeFileSync(path.join(mainDir, "package.json"), `${JSON.stringify(mainPkg, null, 2)}\n`);
  fs.copyFileSync(path.join(REPO_ROOT, pkg.launcherSrc), dstLauncher);
  fs.chmodSync(dstLauncher, 0o755);
  fs.copyFileSync(path.join(REPO_ROOT, pkg.readmeSrc), path.join(mainDir, "README.md"));
  fs.copyFileSync(path.join(REPO_ROOT, "LICENSE"), path.join(mainDir, "LICENSE"));
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { version, validated } = loadAndValidatePackages(opts.version);

  if (opts.checkOnly) {
    const summary = validated
      .map(({ pkg }) => `${pkg.scopePkg}@${version}`)
      .join(", ");
    console.log(
      `Versions OK: workspace Cargo.toml == ${summary} (${PLATFORMS.length} optionalDependencies each)`
    );
    return;
  }
  if (!opts.artifactsDir) {
    throw new Error(
      "--artifacts-dir is required (directory containing <rustTarget>/<binary>[.exe])"
    );
  }

  const selected = opts.only ? PLATFORMS.filter((p) => p.id === opts.only) : PLATFORMS;
  if (selected.length === 0) {
    throw new Error(`unknown --only target id: ${opts.only}`);
  }

  fs.rmSync(opts.outDir, { recursive: true, force: true });
  fs.mkdirSync(opts.outDir, { recursive: true });

  for (const { pkg, mainPkg } of validated) {
    for (const platform of selected) {
      stagePlatformPackage(pkg, mainPkg, platform, version, opts.artifactsDir, opts.outDir);
    }
    stageMainPackage(pkg, mainPkg, opts.outDir);
  }

  const pkgNames = validated.map(({ pkg }) => `${pkg.scopePkg}@${version}`).join(", ");
  console.log(
    `Staged ${selected.length} platform package(s) each + ${pkgNames} in ${opts.outDir}`
  );
}

main();
