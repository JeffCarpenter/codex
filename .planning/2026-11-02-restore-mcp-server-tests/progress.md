# Progress

## Source work completed

- Created branch `mcp` from `15a4d55dc7`.
- Restored `codex-rs/mcp-server/` (implementation, standalone binary, unit/integration tests, support crate, Bazel files) and interface docs from `531f3836a1^`.
- Registered workspace member and dependencies in `codex-rs/Cargo.toml`.
- Restored CLI dependency, subcommand/dispatch, remote-mode rejection, config forwarding and strict-config parse coverage in `codex-rs/cli/{Cargo.toml,src/main.rs}`.
- Adapted `SkillsExtensionConfig` in `mcp-server/src/message_processor.rs`: added catalog-delta and omit-description settings; replaced orchestrator skill setting with cloud skill setting. Matched current app-server source.
- Compared restored file blobs: only `message_processor.rs` differs from the restoration source. All restored tests remain unchanged.

## Validation and interruption

- Workspace registration passed `cargo metadata --offline --no-deps` before subsequent CLI/skills edits; this is not compilation validation.
- MCP tests waited behind the old release build's package-cache lock and never compiled or executed.
- Release build was fetching the V8 git submodule and did not finish.
- Stopped both owned Cargo commands and V8 workers; verified exit. See the separate prerequisite in `disk-space-recovery.md` before restarting on that machine.
- No successful compiler/test/formatting validation or completed release artifacts. Lockfile is unchanged and still needs updating.
- Planning checkpoint commits `33ba8ccfb9` and `09b8883ee9` were pushed first.
- User then explicitly authorized pushing the actual restored source despite pending tests. Publish it as WIP; the earlier tests-first commit gate is superseded for this snapshot only.
- Recovery details now live only in `disk-space-recovery.md`, explicitly scoped to `atuf`; port notes retain a cross-reference.
- Initial push failed because `origin` points to unavailable `/mnt/c/Users/c_jef/code/forks/codex`.
- User requested a real remote. Added `github` for verified writable fork `https://github.com/JeffCarpenter/codex.git`; selected new branch `restore-mcp-server-tests` to preserve the existing non-fast-forward `mcp` branch. Left `origin` and `upstream` unchanged.

## WIP source publication completed

- Source commit `90ff14736e` (`feat(mcp): restore server and tests`) was pushed to `https://github.com/JeffCarpenter/codex/tree/restore-mcp-server-tests`.
- GitHub API confirmed remote SHA `90ff14736e133034d8220fadb07aa5b76f4da17a` matched local HEAD after the push.
- Source snapshot includes the restored server/tests/docs, workspace and CLI wiring, and skills-config adaptation. No compilation/tests/release build succeeded; lockfile update remains pending.

## Next

Complete the separate prerequisite in `disk-space-recovery.md`; then complete compatibility/testing, CLI validation, formatting/diff review, and release builds for CLI/app-server/MCP server. The authorized WIP source snapshot is published; continue validation without treating that publication as a test pass. `handoff.md` contains exact files, paths, logs and resume steps and supersedes earlier checkpoints.
