> **Consumption Protocol**: Before editing code, read `REVIEW.md` top-down from repo root to the target directory. Before design-sensitive changes or touching module/primitive boundaries, also read `CONTRACT.md`. During review, apply these repo-specific passes and severity calibrations alongside `CONTRACT.md`.

# Repository Review Contract

**Typical Failure Mode**: Silent credential/secret leakage, accidental replay of non-idempotent operations, or host-OS changes that silently break the untested platform (Unix vs Windows).

## Hard-Won Pitfalls

Recurring, non-obvious traps in this repository that standard tests on a single OS easily miss:

1. **Windows ACL & IPC blind spot (`src/paths/windows.rs`, `src/bridge/`)**: Local macOS/Linux test runs do not compile or execute `#[cfg(windows)]`. Keep Windows tools resolved under `%SystemRoot%\System32`, reject NTFS reparse points, and watch `icacls.exe` quirks (`/save` emits BOM-less UTF-16LE, `/L` must follow operation flags, SDDL abbreviates `-500` to `LA` and `S-1-5-18` to `SY`).
2. **Detached Bridge stdio & socket lifecycle (`src/bridge/`, `src/mcp/connect.rs`, `src/commands/clean.rs`)**: Detached `stdio` children hit `SIGPIPE` if they inherit a closed CLI `stderr` (pipe and drain asynchronously); short Unix socket paths live alongside `.lock` files under `bridges/`, so cleanup must shut down live sessions before sweeping.
3. **Blocking CLI spawns in async tests (`tests/common/mod.rs`)**: Calling synchronous `std::process::Command` inside a single-threaded `#[tokio::test]` hosting an in-process mock server starves the server task; use `tokio::process::Command`.

## Repo-Specific Review Passes

Beyond standard code/test review and the verification commands in `AGENTS.md`:

1. **Boundary & primitive gate**: Confirm `tea-guard check --format agent` passes (`unresolved=0`, no unjustified ignores) and changes respect `CONTRACT.md` layers and single-entry primitives.
2. **Cross-platform `#[cfg]` symmetry**: Audit both `#[cfg(unix)]` and `#[cfg(windows)]` branches whenever editing `src/paths/`, `src/storage/`, `src/bridge/`, or `src/commands/clean.rs`.
3. **Secret & replay boundaries**: Confirm non-idempotent RPC/IPC operations keep `idempotent = false`, and any new secret path routes through `CONTRACT.md` redaction and subprocess env-scrubbing without leaking into stdout, stderr, logs, `argv`, or child env.

## Severity Calibration

Differences from generic P0/P1/P2 definitions for this repository:

- **P0 (Blocker)**: Secret/credential leakage across any boundary or silent plaintext credential fallback; accidental replay of non-idempotent operations; fail-open local IPC/file permissions; `#[cfg(windows)]` compile or unconditional runtime break.
- **P1 (Must Fix)**: Bypassing a `CONTRACT.md` single-entry primitive or upward layer import; missing confirmation or trust gates on destructive or untrusted-input operations.
- **P2 (Advisory)**: Maintainability polish within `tea-guard` limits, optional defense-in-depth beyond the documented threat model, or contract wording clarifications.

## Skip Paths

- `Cargo.lock` (machine-generated lockfile; audit only for non-`crates.io` sources or license changes)
- `target/` (Cargo build artifacts)
