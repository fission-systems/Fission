---
name: shared-machine
description: Keep the shared 14-core / 24 GB dev Mac usable. Use before any heavy build, test, mutation or benchmark run, when builds are slow, when disk is low, or to move work to an Azure VM.
---

Memory runs out before CPU does. Run `scripts/agent/machine_status.sh` first.

## Limits

- No new heavy job when load is above about 30, swap is nearly full, or disk is under 25 GB.
- One heavy job per session, and 2–3 heavy sessions per machine.
- Machine-wide caps (leave them as they are): `~/.cargo/config.toml` sets `jobs = 4` and sccache; `~/.zshenv` sets `NEXTEST_TEST_THREADS=4`.
- Long runs (cargo mutants, differential batches, sweeps) go off the machine.
- Use `--target-dir` rather than `CARGO_TARGET_DIR`, so the build still hits sccache. Upgrading sccache is machine-wide: follow `docs/BUILD_PERFORMANCE.md`; stop its server only when nothing is building.

## Disk cleanup

Delete only what can be rebuilt, and only after `lsof +D <dir> | wc -l` prints 0. In this order:
1. `target/` of worktrees whose PR merged or whose session is idle.
2. Your own scratch worktrees (`git worktree remove --force`).
3. Regenerable caches: `docker builder prune -af`, `docker image prune -f`, `brew cleanup -s`, `go clean -cache`, `uv cache clean`, RE-loop arenas whose records are committed.
4. Re-pullable public Docker images.

Never delete: other sessions' worktree sources, custom Docker images or volumes, the Claude app data folder, or the sccache directory (`~/Library/Caches/Mozilla.sccache`, capped by `SCCACHE_CACHE_SIZE`). It is not one of the caches to clear: every worktree compiles from it.

## Off the machine

Azure: `~/.local/bin/fission-vm up|ssh|sync|down linux`.
- VM: D4as_v4, 4 vCPU / 16 GB, about $0.26/h. Credit is a one-time ~$95 that expires 2027-11-22.
- Run jobs under `nohup` and poll slowly.
- Always `fission-vm down` at the end. A stopped VM still bills for disk and IP.

Cloud sessions and CI workflow_dispatch also use no local resources.

## Pausing another session

1. `stop_session` stops the turn; the session is kept.
2. Stop leftover processes: `pgrep -fl <worktree>`, then kill only its cargo/rustc processes.
3. Tell parent sessions not to start new sessions.
