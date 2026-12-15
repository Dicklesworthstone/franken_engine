#!/usr/bin/env bash
# /dsr M6 Covered-Cone Merkle Claim Recertification Driver (`bd-rc-2026-12-14-bridge-kbhh6.5`).
#
# Modes:
#   --all            Re-execute each OBSERVED claim's live gate via
#                    scripts/reemit_evidence_receipts.py and, ONLY on exit 0,
#                    stamp its M6 covered-cone Merkle root (`franken-cone-v1`).
#   --changed-cones  Re-execute and recertify ONLY claims whose M6 covered cone
#                    drifted since their last receipt.
#   --verify-only    Read-only M6 covered-cone audit (never mutates receipts).
#   --dry-run        Alias for --verify-only.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:---changed-cones}"
if [[ "${2:-}" == "--verify-only" ]]; then
  MODE="--verify-only"
fi
MATRIX_PATH="${CLAIM_TO_PROOF_MATRIX_PATH:-$ROOT_DIR/docs/claim_to_proof_matrix_v1.json}"
EVIDENCE_DIR="$ROOT_DIR/docs/evidence"
OUT_JSON="${DSR_RECERT_REPORT_OUT:-$ROOT_DIR/artifacts/dsr_claim_recert/latest_recert_report.json}"

mkdir -p "$(dirname "$OUT_JSON")"

python3 - "$ROOT_DIR" "$MATRIX_PATH" "$EVIDENCE_DIR" "$MODE" "$OUT_JSON" <<'PY'
import datetime, hashlib, json, pathlib, platform, struct, subprocess, sys

root = pathlib.Path(sys.argv[1])
matrix_path = pathlib.Path(sys.argv[2])
evidence_dir = pathlib.Path(sys.argv[3])
mode = sys.argv[4]
out_json = pathlib.Path(sys.argv[5])

DOMAIN = b"franken-cone-v1"

def push_lp(buf: bytearray, data: bytes) -> None:
    buf.extend(struct.pack("<Q", len(data)))
    buf.extend(data)

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def compute_env_digest() -> str:
    tc = (root / "rust-toolchain.toml").read_text(encoding="utf-8").strip() if (root / "rust-toolchain.toml").is_file() else "unknown"
    payload = f"{platform.system()}|{platform.machine()}|{tc}".encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()[:12]

def collect_files(rel_paths: list[str]) -> tuple[dict[str, str], list[str]]:
    files: dict[str, str] = {}
    missing: list[str] = []
    for raw in rel_paths:
        rel = raw.strip().lstrip("./").replace("\\", "/")
        if not rel:
            continue
        full = root / rel
        if not full.exists():
            missing.append(rel)
        elif full.is_file():
            files[rel] = sha256_bytes(full.read_bytes())
        elif full.is_dir():
            for child in sorted(p for p in full.rglob("*") if p.is_file()):
                crel = child.relative_to(root).as_posix()
                files[crel] = sha256_bytes(child.read_bytes())
    return dict(sorted(files.items())), sorted(set(missing))

def compute_cone_root(files: dict[str, str], env_digest: str, recipe_text: str) -> str:
    recipe_digest = sha256_bytes(recipe_text.encode("utf-8"))
    buf = bytearray()
    push_lp(buf, DOMAIN)
    buf.extend(struct.pack("<Q", len(files)))
    for path, h in sorted(files.items()):
        push_lp(buf, path.encode("utf-8"))
        push_lp(buf, h.encode("utf-8"))
    push_lp(buf, env_digest.encode("utf-8"))
    push_lp(buf, recipe_digest.encode("utf-8"))
    return sha256_bytes(bytes(buf))

head_rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
env_digest = compute_env_digest()
now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
matrix = json.loads(matrix_path.read_text(encoding="utf-8"))

results = []
for row in matrix.get("claims", []):
    if row.get("allowed_state") != "observed":
        continue
    cid = row["claim_id"]
    lock_path = evidence_dir / cid / "repro.lock"
    manifest_path = evidence_dir / cid / "manifest.json"
    if not lock_path.is_file():
        results.append({"claim_id": cid, "status": "MISSING_LOCK"})
        continue
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    inputs = lock.get("inputs", {})
    cone_paths = list(inputs.get("source_files", [])) + list(inputs.get("dependencies", []))
    primary = inputs.get("primary_artifact", {})
    if isinstance(primary, dict) and primary.get("path"):
        cone_paths.append(primary["path"])
    for pinned in ("rust-toolchain.toml", "Cargo.lock"):
        if (root / pinned).is_file():
            cone_paths.append(pinned)
    recipe = lock.get("commands", {}).get("verification", row.get("verification_command", ""))
    files, missing = collect_files(cone_paths)
    live_root = compute_cone_root(files, env_digest, recipe)
    recorded_root = lock.get("covered_cone_merkle_root")

    primary_mismatch = False
    if isinstance(primary, dict) and primary.get("path"):
        ppath = root / primary["path"]
        if ppath.is_file():
            actual_hash = sha256_bytes(ppath.read_bytes())
            if primary.get("hash") != actual_hash:
                primary_mismatch = True

    needs_update = (mode == "--all") or (recorded_root != live_root) or primary_mismatch
    action = "unchanged"
    gate_exit_code = None
    if needs_update and mode not in ("--dry-run", "--verify-only"):
        # Anti-ceremony invariant: NEVER stamp a receipt without executing the
        # claim's live verification gate through reemit_evidence_receipts.py.
        gate_proc = subprocess.run(
            [sys.executable, str(root / "scripts/reemit_evidence_receipts.py"), "--only", cid],
            cwd=root,
            capture_output=True,
            text=True,
        )
        gate_exit_code = gate_proc.returncode
        if gate_exit_code != 0:
            action = "gate_failed_refused"
        else:
            # Reload fresh lock emitted by the live gate before stamping M6 cone root.
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            inputs = lock.get("inputs", {})
            primary = inputs.get("primary_artifact", {})
            files, missing = collect_files(cone_paths)
            live_root = compute_cone_root(files, env_digest, recipe)
            lock["covered_cone_domain"] = "franken-cone-v1"
            lock["covered_cone_merkle_root"] = live_root
            lock["covered_cone_file_count"] = len(files)
            lock["covered_cone_env_digest"] = env_digest
            lock["covered_cone_file_hashes"] = files
            lock_bytes = (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode("utf-8")
            lock_path.write_bytes(lock_bytes)
            lock_sha = sha256_bytes(lock_bytes)
            if manifest_path.is_file():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["covered_cone_merkle_root"] = live_root
                manifest["covered_file_count"] = len(files)
                manifest["repro_lock_sha256"] = lock_sha
                if isinstance(primary, dict) and primary.get("hash"):
                    manifest["primary_artifact_sha256"] = primary["hash"]
                manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            action = "recertified"

    results.append({
        "claim_id": cid,
        "action": action,
        "gate_exit_code": gate_exit_code,
        "covered_file_count": len(files),
        "missing_files": missing,
        "primary_mismatch_before": primary_mismatch,
        "live_cone_root": live_root,
        "recorded_cone_root_before": recorded_root,
    })

report = {
    "schema_version": "franken-engine.dsr-claim-recert-report.v1",
    "mode": mode,
    "head_revision": head_rev,
    "env_digest": env_digest,
    "generated_at_utc": now_utc,
    "observed_claims": len(results),
    "recertified_count": sum(1 for r in results if r.get("action") == "recertified"),
    "results": results,
}
out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps(report, indent=2))
PY
