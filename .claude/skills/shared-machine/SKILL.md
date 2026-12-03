---
name: shared-machine
description: Keep the shared development Mac usable while many Claude sessions build and test Fission at once. Use before starting a heavy build, test, mutation or benchmark run, when builds feel slow, when disk space is low, or when deciding whether to move work to an Azure VM.
---

# Working on the shared machine

The development machine is a 14-core, 24 GB Mac shared by many concurrent
sessions. Memory is the bottleneck: swap fills before the CPUs do, and then
every build slows down together.

## Before a heavy job

```bash
uptime                                  # load average; > ~30 means contended
sysctl vm.swapusage                     # swap near full = stop adding work
df -h /                                 # keep > 25 GB free
pgrep -fl 'cargo (build|test|nextest)|cargo-mutants' | wc -l
```

- Run at most one heavy build or test per session. The machine as a whole
  should have at most 2–3 heavy sessions.
- Machine-wide caps are already set; don't raise them:
  - `~/.cargo/config.toml`: `[build] jobs = 4`, `rustc-wrapper = "sccache"`;
  - `~/.zshenv`: `NEXTEST_TEST_THREADS=4`.
- sccache is content-addressed, so it is safe to share across worktrees. It
  cannot cache `bin` or test targets (`crate-type`), so test binaries always
  compile.
- Long runs (`cargo mutants`, native differential batches, benchmark sweeps)
  do not belong on this machine. See "Off the machine" below.

## Disk cleanup order

Delete only what can be rebuilt, and never anything in use. Check first:

```bash
lsof +D <dir> | wc -l                   # 0 = nobody is using it
```

1. `target/` of worktrees whose PR has merged, or whose session is idle.
2. Scratch worktrees under your scratchpad (`git worktree remove --force`).
3. Regenerable caches: `docker builder prune -af`, `docker image prune`,
   `brew cleanup -s`, `go clean -cache`, `uv cache clean`, old RE-loop arenas
   under `~/.cache/fission-repipe/` whose records are committed.
4. Public Docker images that can be pulled again. Keep custom-built images
   (for example `fission-msvc-wine`) and volumes unless the owner says so.

Never delete another session's working tree, `.claude/worktrees/*` source
trees, or anything under the Claude app's data folder.

## Off the machine

- **CI:** GitHub Actions, through workflow_dispatch on a branch for full runs.
  Mutants and native differential have scheduled workflows.
- **Azure VM:** `~/.local/bin/fission-vm up|ssh|sync|down linux`.
  - The size is Standard_D4as_v4 (4 vCPU, 16 GB, eastasia, about $0.26/h).
  - The credit is a one-time ~$95 that expires 2027-11-22.
  - Allowed regions and sizes are listed in the script header.
  - Run long jobs under `nohup` and poll slowly.
  - Always `fission-vm down` when finished: it deletes the VM, disk and IP.
    A stopped or deallocated VM still bills for the disk and IP.
- **Cloud sessions** do not use this machine at all.

## Pausing work

To pause another session, stop its current turn (`stop_session`). The session
is kept and can resume later. Background processes it started can outlive the
turn, so check `pgrep -fl <worktree>` and stop leftover cargo/rustc
processes. Tell parent sessions not to start new sessions until load is back
down.
