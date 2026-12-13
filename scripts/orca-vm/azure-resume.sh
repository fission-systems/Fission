#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/azure-lib.sh"

name=$(resource_name "$(lifecycle_payload)")
ensure_key
ours "$name"
az vm start -g "$name" -n "$name" -o none
connect_vm "$name"  # also re-opens SSH if this machine's IP changed
emit_result "Fission Azure ${name#orca-fission-}" orca-fission-azure "$VM_IP" 22 "$name"
