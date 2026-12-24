# Orca per-workspace environments

`orca.yaml` defines four recipes. Each gives a workspace its own machine,
reached over SSH, with Rust, nextest, Node, Claude Code, the `orca` CLI and a
clone of this repository at `/home/orca/Fission`.

| Recipe | Where | Default shape | Cost |
| --- | --- | --- | --- |
| `docker-ssh` | container on this machine | 4 CPUs, 8 GB | free; shares this machine |
| `azure-vm-ssh` | Azure VM, `japanwest` | `Standard_B4s_v2` (4 vCPU, 16 GB, burstable) | about $0.22/h |
| `gcp-vm-ssh` | Compute Engine VM, `asia-northeast3-a` | `e2-standard-4` (4 vCPU, 16 GB) | billed |
| `vultr-vm-ssh` | Vultr instance, `icn` | `vc2-4c-8gb` (4 vCPU, 8 GB) | $40/month, billed hourly |

A cloud machine bills while it exists. Suspending an Azure or Google VM stops
the compute charge but not the disk (or, on Azure, the public IP). Vultr bills
a halted instance like a running one, so only destroying it stops the charge.

`scripts.setup` (`scripts/orca/setup.sh`) installs the FID resources and fetches
crates. It does not build.

## One-time desktop setup

1. `jq` and `curl` on `PATH`.
2. Git push from an environment uses your forwarded ssh-agent; fetch needs no
   credential. A key used only for this can be revoked on its own:

   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/orca_fission_github
   ssh-add ~/.ssh/orca_fission_github     # again after a reboot
   ```

   Register `~/.ssh/orca_fission_github.pub` at
   <https://github.com/settings/ssh/new>. A GitHub SSH key reaches every
   repository your account can.
3. Orca reads agent forwarding from `~/.ssh/config`. Add:

   ```
   Host orca-fission-docker orca-fission-azure orca-fission-gcp orca-fission-vultr
     ForwardAgent yes
   ```

   Anything running in an environment, coding agents included, can use every key
   in your agent while the connection is open. Load only what it needs
   (`ssh-add -c` asks before each use).
4. Orca started from the Dock does not see your shell's exports. Put settings in
   `~/.config/orca-fission/env`, a shell file that the scripts source, and keep
   it `chmod 600` if it holds a key.

## Provider setup

| Provider | Needs |
| --- | --- |
| Docker | a running Docker (`orbctl start`) |
| Azure | `az login` |
| Google Cloud | `gcloud auth login`; `compute.googleapis.com` enabled; `FISSION_ENV_GCP_PROJECT` or a gcloud default project |
| Vultr | an API key with this machine's address on its allow list, as `VULTR_API_KEY` in `~/.config/orca-fission/env` or `api-key` in `~/.vultr-cli.yaml` |

Cloud firewalls let SSH in from this machine's current IPv4 address only. It is
looked up at `api.ipify.org`; set `FISSION_ENV_SSH_SOURCE_IP` to override.

## Images

Each provider needs its images once. The sign-in is interactive and is saved in
an image that stays yours: never push or share it.

```bash
scripts/orca-vm/image.sh <docker|azure|gcp|vultr> build        # toolchain
scripts/orca-vm/image.sh <provider> auth-start                 # prints the sign-in command
scripts/orca-vm/image.sh <provider> auth-commit                # verifies, saves, cleans up
scripts/orca-vm/image.sh <provider> status
scripts/orca-vm/image.sh <provider> abort                      # delete a half-done machine
```

Sign in again (`auth-start`, `auth-commit`) when the session expires. Rebuild
with `build` to pick up a newer toolchain or `main`.

## Check

```bash
orca vm recipe doctor <recipe-id> --json               # static, free
orca vm recipe doctor <recipe-id> --provision --json   # creates and destroys one
orca vm env doctor --run-setup --json                  # inside the environment
```

The new-workspace composer lists recipes from the primary checkout's
`orca.yaml`, so a recipe on a branch does not appear there until it is merged.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `FISSION_ENV_REF` | `main` | ref checked out in the environment's clone |
| `FISSION_ENV_CPUS`, `FISSION_ENV_MEMORY` | `4`, `8g` | container limits |
| `FISSION_ENV_AZURE_LOCATION`, `FISSION_ENV_AZURE_SIZE` | `japanwest`, `Standard_B4s_v2` | VM shape |
| `FISSION_ENV_AZURE_SHUTDOWN_UTC` | `1700` | daily shutdown of every Azure VM |
| `FISSION_ENV_GCP_PROJECT` | gcloud default | project |
| `FISSION_ENV_GCP_ZONE`, `FISSION_ENV_GCP_MACHINE` | `asia-northeast3-a`, `e2-standard-4` | VM shape |
| `FISSION_ENV_GCP_MAX_RUN` | `12h` | the VM stops itself after this long |
| `FISSION_ENV_VULTR_REGION`, `FISSION_ENV_VULTR_PLAN` | `icn`, `vc2-4c-8gb` | instance shape |

Azure subscriptions cap vCPUs per region and limit the regions they may use.
Deallocated VMs still count against the cap, so a full region fails with a quota
error; pick another with `FISSION_ENV_AZURE_LOCATION`.

## Removing everything

Destroy the workspaces first; then delete the images and shared resources.

- Docker: `docker rmi orca-fission-auth orca-fission-base`
- Azure: `az group delete -n orca-fission-images`
- Google Cloud: delete the images `orca-fission-base` and `orca-fission-auth`,
  the firewall rule `orca-fission-ssh` and the network `orca-fission`
- Vultr: delete the snapshots and firewall group described `orca-fission*`
