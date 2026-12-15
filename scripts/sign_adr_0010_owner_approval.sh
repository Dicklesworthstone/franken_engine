#!/usr/bin/env bash
# ADR-0010 Ed25519 Owner Approval Ceremony Kit (`bd-9vouw.11` / `bd-rc-2026-12-14-bridge-kbhh6.15`).
#
# Modes:
#   --dry-run   Verifies canonical strict JSON C14N hashing of ADR-0010 policy components,
#               generates an ephemeral Ed25519 test keypair in a temporary scratch directory,
#               signs the ADR-0010 approval preimage, and verifies the Ed25519 signature via
#               Python/OpenSSL WITHOUT modifying tracked `docs/adr/` files.
#   --verify    Audits tracked `docs/adr/native_code_capsule_decision_v1.json` and
#               `docs/adr/native_code_capsule_owner_trust_root_v1.json` fail-closed state.
#   --sign-with-key <PEM> --out-dir <DIR>
#               Signs the canonical ADR-0010 preimage using an out-of-band owner Ed25519
#               private key into <DIR> for producer-distinct review (never commits secrets).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DECISION_JSON="$ROOT_DIR/docs/adr/native_code_capsule_decision_v1.json"
TRUST_ROOT_JSON="$ROOT_DIR/docs/adr/native_code_capsule_owner_trust_root_v1.json"

MODE="${1:---verify}"

if [[ ! -f "$DECISION_JSON" || ! -f "$TRUST_ROOT_JSON" ]]; then
  echo "ERROR: missing ADR-0010 decision or trust root JSON under docs/adr/" >&2
  exit 2
fi

compute_preimage() {
  local out_preimage="$1"
  python3 - "$ROOT_DIR" "$DECISION_JSON" "$TRUST_ROOT_JSON" "$out_preimage" <<'PY'
import hashlib, json, pathlib, sys

root = pathlib.Path(sys.argv[1])
decision_path = pathlib.Path(sys.argv[2])
trust_root_path = pathlib.Path(sys.argv[3])
out_path = pathlib.Path(sys.argv[4])

decision = json.loads(decision_path.read_text(encoding="utf-8"))
trust_root = json.loads(trust_root_path.read_text(encoding="utf-8"))

def c14n_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

preimage = {
    "schema_version": decision["approval_policy"]["signature_preimage_schema"],
    "signature_domain": decision["approval_policy"]["signature_domain"],
    "composite_payload_domain": decision["approval_policy"]["composite_payload_domain"],
    "decision_id": decision["decision_id"],
    "contract_marker": decision["contract_marker"],
    "canonical_proposed_decision_sha256": sha256_hex(c14n_bytes(decision)),
    "canonical_owner_trust_root_sha256": sha256_hex(c14n_bytes(trust_root)),
    "decision_status": decision["status"],
    "implementation_authorized": decision["implementation_authorized"],
}
raw = c14n_bytes(preimage)
out_path.write_bytes(raw)
print(json.dumps({
    "preimage_sha256": sha256_hex(raw),
    "decision_status": decision["status"],
    "implementation_authorized": decision["implementation_authorized"],
    "trust_root_status": trust_root["status"],
    "trusted_key_count": len(trust_root.get("trusted_keys", [])),
}, indent=2))
PY
}

case "$MODE" in
  --verify)
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/adr0010_verify.XXXXXX")"
    compute_preimage "$TMP_DIR/preimage.json"
    ;;
  --dry-run)
    if ! command -v openssl >/dev/null 2>&1; then
      echo "ERROR: openssl is required for Ed25519 --dry-run ceremony verification" >&2
      exit 2
    fi
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/adr0010_dry_run.XXXXXX")"
    compute_preimage "$TMP_DIR/preimage.json" > "$TMP_DIR/meta.json"
    openssl genpkey -algorithm ED25519 -out "$TMP_DIR/ephemeral_owner.pem" >/dev/null 2>&1
    openssl pkey -in "$TMP_DIR/ephemeral_owner.pem" -pubout -out "$TMP_DIR/ephemeral_owner.pub.pem" >/dev/null 2>&1
    openssl pkeyutl -sign -inkey "$TMP_DIR/ephemeral_owner.pem" -rawin -in "$TMP_DIR/preimage.json" -out "$TMP_DIR/approval.sig"
    openssl pkeyutl -verify -pubin -inkey "$TMP_DIR/ephemeral_owner.pub.pem" -rawin -in "$TMP_DIR/preimage.json" -sigfile "$TMP_DIR/approval.sig" >/dev/null
    # Negative tamper check: 1-byte mutation MUST fail verification!
    cp "$TMP_DIR/preimage.json" "$TMP_DIR/preimage_tampered.json"
    printf ' ' >> "$TMP_DIR/preimage_tampered.json"
    if openssl pkeyutl -verify -pubin -inkey "$TMP_DIR/ephemeral_owner.pub.pem" -rawin -in "$TMP_DIR/preimage_tampered.json" -sigfile "$TMP_DIR/approval.sig" >/dev/null 2>&1; then
      echo "FAIL: tampered preimage unexpectedly verified!" >&2
      exit 1
    fi
    python3 - "$TMP_DIR/meta.json" "$TMP_DIR/approval.sig" <<'PY'
import hashlib, json, pathlib, sys
meta = json.loads(pathlib.Path(sys.argv[1]).read_text())
sig = pathlib.Path(sys.argv[2]).read_bytes()
meta["dry_run"] = True
meta["ed25519_signature_bytes"] = len(sig)
meta["ed25519_signature_sha256"] = hashlib.sha256(sig).hexdigest()
meta["signature_verified"] = True
meta["tampered_preimage_rejected"] = True
meta["tracked_adr_mutated"] = False
print(json.dumps(meta, indent=2))
PY
    ;;
  --sign-with-key)
    KEY_PEM="${2:-}"
    OUT_DIR="${4:-}"
    if [[ -z "$KEY_PEM" || ! -f "$KEY_PEM" || "${3:-}" != "--out-dir" || -z "$OUT_DIR" ]]; then
      echo "Usage: $0 --sign-with-key <owner_ed25519.pem> --out-dir <DIR>" >&2
      exit 2
    fi
    mkdir -p "$OUT_DIR"
    compute_preimage "$OUT_DIR/adr_0010_approval_preimage.json"
    openssl pkeyutl -sign -inkey "$KEY_PEM" -rawin -in "$OUT_DIR/adr_0010_approval_preimage.json" -out "$OUT_DIR/adr_0010_approval.sig"
    echo "Signed ADR-0010 preimage into $OUT_DIR/adr_0010_approval.sig (tracked docs/adr/ untouched)."
    ;;
  *)
    echo "Usage: $0 [--verify | --dry-run | --sign-with-key <pem> --out-dir <dir>]" >&2
    exit 2
    ;;
esac
