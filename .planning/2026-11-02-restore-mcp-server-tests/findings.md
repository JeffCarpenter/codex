# Port findings

- Upstream removed the deprecated server in commit `531f3836a1e38ea61eaaba3dccda6711eb6c0dca`; restoration source is its parent.
- Restored server implementation, binary, unit/integration tests, support crate, Bazel files, and interface docs. Only `mcp-server/src/message_processor.rs` differs from that source; restored tests are unchanged.
- Workspace registration and CLI wiring are restored. CLI changes include strict-config handling/parse coverage and remote-mode rejection.
- One API adaptation is implemented: `SkillsExtensionConfig` now matches current app-server fields for catalog deltas, omitted descriptions, and cloud skills instead of the obsolete orchestrator field.
- Only metadata validation of workspace registration passed, before later CLI/skills edits. No compilation or tests have passed; further API changes may be needed.
- Cargo.lock still needs updating. CLI behavior, formatting, build integration, and release binaries remain unvalidated.
- Validation is paused pending the separate machine prerequisite in `disk-space-recovery.md`. Keep its machine-specific operational details out of these port notes.
- Planning checkpoint was pushed first. The user's latest explicit instruction authorizes committing/pushing the actual untested port as WIP; it supersedes the earlier tests-first commit gate for this snapshot. Validation remains pending. See `handoff.md` for the complete resume state.
