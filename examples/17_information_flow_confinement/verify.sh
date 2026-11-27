#!/usr/bin/env bash
set -euo pipefail

echo "NOTE: fixture shape check - runs no engine code; hashes/signatures here are placeholders (bd-9vouw.20)"

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
input_path="${script_dir}/confidential_input.txt"
receipt_path="${script_dir}/sample_declassification_receipt.json"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
  fi
}

expected_hash="$(sha256_file "${input_path}")"

jq -e --arg expected_hash "${expected_hash}" '
  .data_hash == $expected_hash
  and .label_before == "Confidential"
  and .label_after == "Public"
  and (.authorized_by | type == "string" and length > 0)
  and (.justification | type == "string" and length > 0)
  and (.signature_hex | test("^[0-9a-f]{64}$"))
' "${receipt_path}" > /dev/null

printf 'verified declassification receipt for %s\n' "${input_path}"
cat "${receipt_path}"
