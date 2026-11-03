# MCP server restoration / port handoff

## Current status

**Source restoration and CLI wiring are done. Only one compatibility adaptation has been made. The port has NOT been compiled or tested successfully and must not be described as complete.**

Validation is paused; see the separate machine-specific prerequisite in [disk-space-recovery.md](disk-space-recovery.md). The release build, queued tests, and their V8 download workers were stopped and verified exited. Port source remains unstaged and uncommitted. The user separately authorized committing and pushing this planning checkpoint.

## Goal and authorization

User requested release builds of Codex CLI, app-server, and MCP server; restoration of the removed MCP server and its tests on branch `mcp`; and a port-source commit **only once tests pass**. Do not skip or disable tests to claim success. The user subsequently authorized committing and pushing the planning checkpoint separately; this does not remove the tests-first gate for port source.

Repository: `/home/jeff/code/fork/codex`
Branch: `mcp`, created from `15a4d55dc7` (`build: default Cargo to release on pinned nightly`).

## Completed source changes (not compile-validated)

1. **Restored server, tests, and interface docs** from the parent of upstream removal commit `531f3836a1e38ea61eaaba3dccda6711eb6c0dca` (September 5, 2026):
   - `/home/jeff/code/fork/codex/codex-rs/mcp-server/` — server implementation, standalone binary, unit tests, integration target `all`, test-support crate, and Bazel files.
   - `/home/jeff/code/fork/codex/codex-rs/docs/codex_mcp_interface.md`.
   - These restored files remain untracked and unstaged.
   - Blob comparison against the restoration source confirms that **only `mcp-server/src/message_processor.rs` differs**; all other restored server/test/doc files are unchanged.
2. **Registered workspace packages** in `/home/jeff/code/fork/codex/codex-rs/Cargo.toml`:
   - Workspace member `mcp-server`.
   - Workspace dependencies `codex-mcp-server` and `mcp_test_support`.
3. **Restored CLI integration**:
   - `/home/jeff/code/fork/codex/codex-rs/cli/Cargo.toml`: dependency on `codex-mcp-server`.
   - `/home/jeff/code/fork/codex/codex-rs/cli/src/main.rs`: `McpServer(McpServerCommand)` subcommand, command-local `--strict-config`, remote-mode rejection, dispatch to `codex_mcp_server::run_main`, root config overrides and strict-config forwarding, root strict-config allowance, and strict-config parse-test coverage.
   - The historical deprecation warning was not restored.
4. **Made one current-API compatibility adaptation** in `/home/jeff/code/fork/codex/codex-rs/mcp-server/src/message_processor.rs`:
   - Matched `SkillsExtensionConfig` construction to current app-server usage.
   - Added `catalog_deltas_enabled` from `Feature::SkillCatalogDeltas`.
   - Added `omit_descriptions` from `Feature::OmitSkillDescriptions`.
   - Replaced obsolete `orchestrator_skills_enabled` with `cloud_skill_enabled`.
   - This was based on current local source, not a successful compiler/test run. Further compatibility changes may be required.

## Validation actually performed

- PASSED: `cd codex-rs && cargo metadata --offline --no-deps --format-version 1` after workspace registration, before subsequent CLI/skills edits. It recognized the server lib/bin/`all` test and `mcp_test_support` lib. This does **not** prove compilation or dependency resolution.
- Verified working-tree diff and compared restored file blobs against `531f3836a1^`; only the skills-config adaptation differs within restored sources.
- Attempted `cargo test -p codex-mcp-server -j 2`; it waited on Cargo's package-cache lock behind the earlier build. It never reached compilation or test execution before being stopped.
- Earlier release build was downloading the `https://github.com/denoland/v8.git` submodule; it did not finish.
- **No passing build, test suite, formatting check, or completed release artifacts are established.**
- `codex-rs/Cargo.lock` has not been updated. First dependency resolution will need to register the restored packages; do not use `--locked` until that update is done and reviewed.

## Stopped commands and logs

All process IDs below are historical; verify ownership before signaling any future process.

- Release launcher/cargo PIDs 525387/525389:
  `cargo build --release --locked -j 2 -p codex-cli --bin codex -p codex-app-server --bin codex-app-server`
  - `/tmp/codex-release-build/build.log`
  - `/tmp/codex-release-build/exit-code`
  - Started before restoration and did not include the MCP binary.
- Test launcher/cargo PIDs 527718/527719:
  `cargo test -p codex-mcp-server -j 2`
  - `/tmp/codex-mcp-tests/test.log`
  - `/tmp/codex-mcp-tests/exit-code`
- Both commands and owned V8 git workers were terminated. Logs are interrupted attempts, not validation evidence. `/tmp` artifacts may not survive later cleanup/restarts.

## Pending work, in order

1. Complete the separate prerequisite in `disk-space-recovery.md` before restarting validation on that machine.
2. Recheck branch, diff, available space, and active build/cache-lock owners. Avoid duplicate builds. Inspect current Cargo wrapper/profile settings before choosing build commands.
3. Resolve dependencies and update/review `codex-rs/Cargo.lock`. Run **all** `codex-mcp-server` unit and integration tests with `cargo test -p codex-mcp-server -j 2`. Fix any actual compiler/API/test failures; restored code is not presumed compatible.
4. Validate restored CLI parsing, strict-config forwarding, and dispatch. The new parse-test case has not run. Check any other exhaustive subcommand matches as the compiler requires.
5. Run formatting and diff checks; inspect restored Bazel/build integration and docs for any necessary current-repository adjustments. No formatting or lint validation has yet passed.
6. Build release binaries for **all three** packages: `codex-cli` (`codex`), `codex-app-server`, and `codex-mcp-server`. Use `--locked` only after the lockfile is updated. Prior release command omitted the MCP binary.
7. Stage intentional source/docs/Cargo changes for the port commit separately from the planning checkpoint. Commit port source only after tests pass, following the caveman-commit skill. Report the commit hash and exact validation/build results.

## Planning checkpoint publication

The user authorized a planning-only commit and push, then explicitly requested a real remote. Port source remains outside those commits until tests pass.

- Added remote `github`: `https://github.com/JeffCarpenter/codex.git`; verified that the already-authenticated `JeffCarpenter` account has push permission.
- Checkpoint destination: `github/restore-mcp-server-tests`. The remote branch was absent when checked. Local branch remains `mcp`.
- Existing GitHub branch `mcp` is not an ancestor of this checkpoint; preserve it rather than force-pushing or rebasing the dirty working tree.
- `origin` remains unchanged at unavailable `/mnt/c/Users/c_jef/code/forks/codex`. The OpenAI `upstream` remote is not the publication destination.
- A planning-only push does not transfer the unstaged/untracked port implementation. Resume that work from this working tree until tests pass and its source is committed.

## Tooling and repository instructions

- Toolchain: `nightly-2026-11-03`, installed; pinned in `codex-rs/rust-toolchain.toml`.
- `RUSTC_WRAPPER=sccache`, wrapper at `/home/jeff/.local/bin/sccache`. Cargo settings also exist at `/home/jeff/.cargo/config.toml`.
- Memory: 15 GiB RAM, 4 GiB swap; use `-j 2` for memory safety. Target directory: `/home/jeff/code/fork/codex/codex-rs/target`.
- Rust-specific MCP tools were unavailable. Mcpls document symbols worked, but relevant hover calls returned no information. Empty diagnostics were not accepted as compiler validation. Use semantic tooling when available, then actual compiler/test output.
- Skills: `/home/jeff/.agents/skills/rust-mcp-maximalist/SKILL.md`, `/home/jeff/.agents/skills/mcpls-usage/SKILL.md`, `/home/jeff/.agents/skills/planning-with-files/SKILL.md`, `/home/jeff/.agents/skills/caveman-commit/SKILL.md`.
- Read via `read`, use targeted `edit`, and batch independent calls with codemode. No root AGENTS was found; known nested AGENTS are outside the current edit scope. Recheck if scope expands.
- Preserve update_plan IDs: `restore` completed, `checkpoint` for planning-only commit/push, `compat` paused, and `commit` pending for tested port source.
