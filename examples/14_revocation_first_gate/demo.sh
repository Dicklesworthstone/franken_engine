#!/usr/bin/env bash
set -euo pipefail

# Live Revocation-First Execution Gate Demo (RC-1210-7 / jjbob.13).
# Executes the real live revocation-first gate example instead of printing
# static placeholder JSON fixtures.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec "${script_dir}/verify.sh" "$@"
