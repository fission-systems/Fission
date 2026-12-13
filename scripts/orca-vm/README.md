# Orca per-workspace environments

`orca.yaml` defines two recipes. Both connect over SSH and give a workspace its
own machine with Rust, nextest, Node, Claude Code, Codex, the `orca` CLI and a
clone of this repo at `/home/orca/Fission`.

| Recipe | Where | Cost |
| --- | --- | --- |
| `docker-ssh` | container on this machine (arm64 on Apple silicon) | free; uses 6 CPUs and 10 GB by default |
| `azure-vm-ssh` | x86-64 Ubuntu VM, `Standard_D4as_v4` in `eastasia` | billed while it exists |

`scripts.setup` (`scripts/orca/setup.sh`) installs the FID resources and fetches
crates. It does not build.

## One-time setup on the desktop

1. Git push from an environment uses your forwarded ssh-agent. Register an SSH
   key with GitHub and load it: `ssh-add ~/.ssh/id_ed25519`. Fetch needs no
   credential.
2. Orca reads agent forwarding from `~/.ssh/config`. Add:

   ```
   Host orca-fission-docker orca-fission-azure
     ForwardAgent yes
   ```

   Anything running in the environment, coding agents included, can use the
   keys in your agent while the connection is open. Load only what it needs
   (`ssh-add -c` asks before each use).
3. `jq` must be on `PATH`.

## Images

The agent sign-ins are interactive and are saved in an image that stays yours.
Never push or share it. Sign in again when the sessions expire.

```bash
# Docker (needs a running Docker, e.g. `orbctl start`)
scripts/orca-vm/docker-image.sh build
scripts/orca-vm/docker-image.sh auth-start    # prints the two login commands
scripts/orca-vm/docker-image.sh auth-commit

# Azure (billed; needs `az login`)
scripts/orca-vm/azure-image.sh build-base
scripts/orca-vm/azure-image.sh auth-start
scripts/orca-vm/azure-image.sh auth-commit
```

## Check

```bash
orca vm recipe doctor docker-ssh --json               # static, free
orca vm recipe doctor docker-ssh --provision --json   # creates and destroys one
orca vm env doctor --run-setup --json                 # inside the environment
```

The composer lists recipes from the primary checkout's `orca.yaml`.

## Variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `FISSION_ENV_REF` | `main` | ref checked out in the environment's clone |
| `FISSION_ENV_IMAGE` | `orca-fission-auth` | Docker image to boot (`orca-fission-base`: no sign-ins) |
| `FISSION_ENV_CPUS`, `FISSION_ENV_MEMORY` | `6`, `10g` | container limits |
| `FISSION_ENV_AZURE_SIZE`, `FISSION_ENV_AZURE_LOCATION` | `Standard_D4as_v4`, `eastasia` | VM shape |
| `FISSION_ENV_AZURE_IMAGE` | the captured auth image | image id to boot |

## Azure limits

The subscription used so far allows 6 vCPUs per region, so one `D4as_v4`
workspace at a time (set `FISSION_ENV_AZURE_SIZE=Standard_D2s_v4` for more).
Suspend deallocates the VM but its disk and IP still bill, as do the two images.
Every VM shuts down at 17:00 UTC. To remove everything:
`az group delete -n orca-fission-images`.
