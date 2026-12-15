# Agent Instructions

## Repo Contract

This repository uses normative `CONTRACT.md` / `REVIEW.md` contracts:

- **Before editing code**, read `REVIEW.md` top-down from the repository root to the target directory (closer files override higher ones; load any referenced project-level skill bindings).
- **Before design-sensitive changes or touching module/primitive boundaries**, also read `CONTRACT.md` first—reuse existing single-entry primitives and never bypass them.
- **Whenever you change architecture boundaries or add/modify a security primitive**, update the affected `CONTRACT.md` in the same change.
- **During review**, read `REVIEW.md` top-down (its review passes and severity calibrations are the repository review bar) and check boundary/primitive changes against `CONTRACT.md`.

## Verification Commands

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo build --all-targets
cargo test
tea-guard check --format agent
```
