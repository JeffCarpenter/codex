# Restore MCP server tests

## Goal and latest authorization

Restore MCP server and tests on branch `mcp` and produce release builds for CLI/app-server/MCP server. The user initially required passing tests before commit, then explicitly authorized pushing the untested port itself: “idk what untested port code is there but we're pushing it”. Publish the restored source as WIP; this does not establish that it compiles or passes tests.

## Done (source changes only)

- Restored `codex-rs/mcp-server/` and interface docs from `531f3836a1^`.
- Registered workspace member and `codex-mcp-server` / `mcp_test_support` dependencies.
- Restored CLI dependency, `mcp-server` subcommand, remote-mode rejection, config forwarding, and strict-config parsing/test case.
- Adapted `SkillsExtensionConfig` in `message_processor.rs` to current catalog-delta, omit-description, and cloud-skill fields. No other restored server/test/doc files differ from the historical source.

## Validation boundary

Only workspace registration passed `cargo metadata --offline --no-deps`, before later CLI/skills changes. Tests waited behind the V8 download and stopped before compilation. **No compilation/tests or release build has succeeded.** Cargo.lock still needs updating. The WIP source publication is explicitly authorized despite those gaps.

## Remaining steps

1. [complete] Restore source/tests and workspace registration.
2. [complete] Separate the machine-specific recovery note and push planning checkpoint commits `33ba8ccfb9` / `09b8883ee9` to `github/restore-mcp-server-tests` on `JeffCarpenter/codex`.
3. [complete] Committed and pushed the restored port as WIP: `90ff14736e` on `github/restore-mcp-server-tests`. GitHub API confirmed the published SHA. Existing remote `mcp` history and local `origin` were preserved.
4. [paused] Complete the separate prerequisite in `disk-space-recovery.md`; resolve/update the lockfile; compile and fix compatibility issues; pass all server unit/integration tests and validate CLI behavior; run formatting/diff checks and release builds for all three binaries.

## Resume

Port details: `/home/jeff/code/fork/codex/.planning/2026-11-02-restore-mcp-server-tests/handoff.md`.
Separate machine prerequisite: `/home/jeff/code/fork/codex/.planning/2026-11-02-restore-mcp-server-tests/disk-space-recovery.md`.
