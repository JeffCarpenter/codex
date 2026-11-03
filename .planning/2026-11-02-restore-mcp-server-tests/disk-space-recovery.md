# Disk-space recovery plan — atuf

## Machine scope

**This note applies only to `atuf` and its Windows-hosted WSL environment.** The C: measurements, VHDX identity, user paths, cleanup records, and recovery steps below are specific to `atuf`; they are not general prerequisites for porting or testing Codex on other machines. Recheck current space before acting; the recorded measurements are a snapshot.

## State

- Windows C: has only about 1.5 GiB free. WSL reports 628 GiB free inside its virtual disk; that does not represent available host storage.
- Codex release build, queued MCP tests, and their V8 download workers are stopped.
- Port implementation and validation status are tracked separately in `handoff.md` at the absolute path below.

## Steps

1. Run the existing read-only `Get-WslCompactionPlan.ps1` preflight; check host space and compaction prerequisites.
2. Review results and obtain confirmation before deleting files or compacting.
3. From Windows, outside the WSL session, shut down WSL and run the guarded `Invoke-WslVhdCompaction.ps1` workflow according to its prerequisites.
4. Verify C: has sufficient headroom for the build, then restart WSL.
5. Resume the port's validation workflow from `handoff.md`; this recovery plan does not establish that the port compiles or passes tests.

## Absolute paths

### Windows host (PowerShell)

- Read-only preflight: `C:\Users\c_jef\code\homelab\experiments\du\Get-WslCompactionPlan.ps1`
- Guarded compaction: `C:\Users\c_jef\code\homelab\experiments\du\Invoke-WslVhdCompaction.ps1`
- WSL backing disk (reported by user): `C:\Users\c_jef\AppData\Local\wsl\{d2d76fcf-a440-44dd-ad7d-79ecbd8d7457}\ext4.vhdx`

### WSL

- Tools: `/mnt/c/Users/c_jef/code/homelab/experiments/du`
- Disk-cleanup notes: `/mnt/c/Users/c_jef/code/homelab/.planning/2026-09-13-disk-cleanup`
- Latest compaction record: `/mnt/c/Users/c_jef/code/homelab/.planning/2026-09-13-disk-cleanup/compaction-2026-10-30.md` (47.7 GiB recovered; about 35 minutes).
- Codex repository: `/home/jeff/code/fork/codex`
- This plan: `/home/jeff/code/fork/codex/.planning/2026-11-02-restore-mcp-server-tests/disk-space-recovery.md`
- Codex resume checkpoint: `/home/jeff/code/fork/codex/.planning/2026-11-02-restore-mcp-server-tests/handoff.md`

No cleanup, compaction, or WSL shutdown has been performed or authorized by this plan.
