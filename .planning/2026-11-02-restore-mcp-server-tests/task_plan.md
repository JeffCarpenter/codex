# Restore MCP server tests

## Goal

Restore MCP server and tests on branch `mcp`, produce release builds for CLI/app-server/MCP server, and commit port source ONLY after tests pass. The user separately authorized a planning-only checkpoint commit and push.

## Done (source changes only)

- Restored `codex-rs/mcp-server/` and interface docs from `531f3836a1^`.
- Registered workspace member and `codex-mcp-server` / `mcp_test_support` dependencies.
- Restored CLI dependency, `mcp-server` subcommand, remote-mode rejection, config forwarding, and strict-config parsing/test case.
- Adapted `SkillsExtensionConfig` in `message_processor.rs` to current catalog-delta, omit-description, and cloud-skill fields. No other restored server/test/doc files differ from the historical source.

## Validation boundary

Only workspace registration passed `cargo metadata --offline --no-deps`, before later CLI/skills changes. Tests were queued behind the V8 dependency download and stopped before compilation. **The port is not compile-validated; no tests passed, no release build finished, and no port-source commit exists.** Cargo.lock still needs updating.

## Remaining steps

1. [complete] Restore source/tests and workspace registration.
2. [complete] Separate the `atuf` recovery note and prepare the planning-only checkpoint. Authorized publication destination: `github/restore-mcp-server-tests` on `JeffCarpenter/codex`; preserve existing remote `mcp` history and leave broken local `origin` unchanged (see `handoff.md`).
3. [paused] Complete the separate machine prerequisite in `disk-space-recovery.md`; resolve/update the lockfile; compile and fix compatibility issues; pass all server unit/integration tests and validate CLI behavior; run formatting/diff checks and release builds for all three binaries.
4. [pending] Review/stage intentional port source changes, then commit after tests pass.

## Resume

Authoritative details: `/home/jeff/code/fork/codex/.planning/2026-11-02-restore-mcp-server-tests/handoff.md`.
Disk recovery: `/home/jeff/code/fork/codex/.planning/2026-11-02-restore-mcp-server-tests/disk-space-recovery.md`.
