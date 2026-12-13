#!/usr/bin/env bash
# Deallocate: compute stops billing; the disk and public IP still bill.
set -euo pipefail
. "$(dirname "$0")/azure-lib.sh"

name=$(resource_name "$(lifecycle_payload)")
ours "$name"
az vm deallocate -g "$name" -n "$name" -o none
