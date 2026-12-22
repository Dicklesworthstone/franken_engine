#!/usr/bin/env bash
# Deterministic Track-G 6-claim proof bundle producer (`FE-CLAIM-016..021`)
# (`bd-rc-2026-12-14-bridge-kbhh6.9`).
#
# Runs live Lean 4.32.2 (`FE-CLAIM-016`), live translation validation
# (`franken_translation_validation_producer` -> `FE-CLAIM-017`), and live Z3 5.5.0
# (`emit_track_g_proof_bundles` -> `FE-CLAIM-018`, `FE-CLAIM-019`, `FE-CLAIM-020`, `FE-CLAIM-021`
# plus the `.smt2` query of every policy and M5 QF_BV obligation), independently rechecks every `.smt2` file via
# standalone `z3 -smt2`, and writes `repro.lock` binding prover versions and content hashes.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.elan/bin:$HOME/.local/bin:$PATH"

BUNDLE_DIR="${1:-${TRACK_G_BUNDLE_DIR:-$ROOT_DIR/artifacts/rgc_theorem_backed_compiler_inputs}}"
BIN_DIR="${FRANKEN_BIN_DIR:-$ROOT_DIR/target/release}"

mkdir -p "$BUNDLE_DIR"

require_tool() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required prover/tool '$1' not found on PATH ($PATH)" >&2
    exit 2
  fi
}

require_tool lean
require_tool lake
require_tool z3
require_tool python3

TV_BIN="$BIN_DIR/franken_translation_validation_producer"
TG_BIN="$BIN_DIR/emit_track_g_proof_bundles"
if [[ ! -x "$TV_BIN" ]]; then
  echo "ERROR: missing executable $TV_BIN (set FRANKEN_BIN_DIR or build release bins)" >&2
  exit 2
fi
if [[ ! -x "$TG_BIN" ]]; then
  echo "ERROR: missing executable $TG_BIN (set FRANKEN_BIN_DIR or build release bins)" >&2
  exit 2
fi

LEAN_VERSION="$(lean --version | head -n 1)"
LAKE_VERSION="$(lake --version | head -n 1)"
Z3_VERSION="$(z3 --version | head -n 1)"
GIT_REV="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"

echo "[track-g-full] bundle_dir=$BUNDLE_DIR"
echo "[track-g-full] lean=$LEAN_VERSION | z3=$Z3_VERSION"

# 1. FE-CLAIM-016: Verify Lean 4.32.2 proofs are sorry-free & trusted-kernel clean (stripping comments), run lake build.
LEAN_DIR="$ROOT_DIR/proofs/lean4"
python3 - "$LEAN_DIR" <<'PY'
import pathlib, re, sys
lean_dir = pathlib.Path(sys.argv[1])
forbidden = re.compile(r'\b(sorry|admit|native_decide|ofReduceBool|trustCompiler)\b')
hits = []
for p in sorted(lean_dir.glob("*.lean")):
    text = p.read_text(encoding="utf-8")
    # Strip block comments (including doc comments /-! ... -/) and line comments (-- ...)
    cleaned = re.sub(r'/-.*?-/', lambda m: '\n' * m.group(0).count('\n'), text, flags=re.S)
    cleaned = re.sub(r'--[^\n]*', '', cleaned)
    for lineno, line in enumerate(cleaned.splitlines(), 1):
        if forbidden.search(line):
            hits.append(f"{p.name}:{lineno}: {line.strip()}")
if hits:
    print("ERROR: forbidden Lean soundness escape hatch found:", file=sys.stderr)
    for h in hits:
        print(" ", h, file=sys.stderr)
    sys.exit(1)
PY
(
  cd "$LEAN_DIR"
  timeout 300s lake build
)

# Refresh FE-CLAIM-016.proof.json from the live verified Lean 4 build with canonical content_hash.
python3 - "$ROOT_DIR/artifacts/rgc_theorem_backed_compiler_inputs/FE-CLAIM-016.proof.json" \
          "$LEAN_DIR" \
          "$BUNDLE_DIR/FE-CLAIM-016.proof.json" \
          "$LEAN_VERSION" \
          "$LAKE_VERSION" <<'PY'
import datetime, hashlib, json, pathlib, sys

base_path = pathlib.Path(sys.argv[1])
lean_dir = pathlib.Path(sys.argv[2])
out_path = pathlib.Path(sys.argv[3])
lean_ver = sys.argv[4]
lake_ver = sys.argv[5]

if base_path.is_file():
    proof = json.loads(base_path.read_text(encoding="utf-8"))
    proof.pop("content_hash", None)
else:
    proof = {
        "schema_version": "franken-engine.theorem-backed-compiler.proof.v1",
        "claim_id": "FE-CLAIM-016",
        "track": "track-g",
        "proof_kind": "lean-mechanised",
        "source_module": "frankenengine.proofs.lean4",
        "theorem_ids": [],
    }

input_hashes = {}
for p in sorted(lean_dir.iterdir()):
    if p.is_file() and (p.suffix == ".lean" or p.name == "lean-toolchain"):
        input_hashes[p.name] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()

proof["schema_version"] = "franken-engine.theorem-backed-compiler.proof.v1"
proof["claim_id"] = "FE-CLAIM-016"
proof["verdict"] = "proven"
proof["producer_tool"] = "lean4"
proof["producer_version"] = f"lean:{lean_ver};lake:{lake_ver}"
proof["generated_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
proof["input_artifact_hashes"] = input_hashes

encoded = json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")
proof["content_hash"] = "sha256:" + hashlib.sha256(encoded).hexdigest()
out_path.write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[track-g-full] emitted FE-CLAIM-016 -> {out_path} ({proof['content_hash']})")
PY

# 2. FE-CLAIM-017: Live compiler lowering + differential abstract-interpreter translation validation.
"$TV_BIN" --bundle-dir "$BUNDLE_DIR" --out "$BUNDLE_DIR/FE-CLAIM-017.e6.json"

# 3. FE-CLAIM-018, 019, 020, 021: Live Z3 policy theorem engine + M5 QF_BV optimizer verifier.
TRACK_G_BUNDLE_DIR="$BUNDLE_DIR" "$TG_BIN"

# 4. Independent clean-room Z3 recheck of every emitted .smt2 query outside Rust.
POLICY_COUNT=0
M5_COUNT=0
for smt_file in "$BUNDLE_DIR"/smt2/*.smt2; do
  [[ -f "$smt_file" ]] || continue
  case "$(basename "$smt_file")" in
    monotonicity_* | noninterference_* | attenuation_*) POLICY_COUNT=$((POLICY_COUNT + 1)) ;;
    *) M5_COUNT=$((M5_COUNT + 1)) ;;
  esac
  # The policy queries end by asking for a counterexample. After `unsat` there is
  # none, and z3 then exits non-zero, so the first line of its output decides.
  # An error before the check would be that line.
  answer="$(z3 -smt2 -t:5000 "$smt_file")" || true
  verdict="${answer%%$'\n'*}"
  if [[ "$verdict" != "unsat" ]]; then
    echo "ERROR: standalone z3 recheck FAILED for $smt_file (verdict='$verdict')" >&2
    exit 1
  fi
  echo "[track-g-full] standalone z3 -smt2 verified unsat: $(basename "$smt_file")"
done
if [[ "$M5_COUNT" -lt 4 ]]; then
  echo "ERROR: expected at least 4 M5 QF_BV .smt2 files in $BUNDLE_DIR/smt2, found $M5_COUNT" >&2
  exit 1
fi
# Three loss matrices, ten label pairs, two halves of the join rule, one delegation.
if [[ "$POLICY_COUNT" -lt 16 ]]; then
  echo "ERROR: expected at least 16 policy .smt2 files in $BUNDLE_DIR/smt2, found $POLICY_COUNT" >&2
  exit 1
fi

# 5. Write deterministic repro.lock binding all 6 claim bundles and .smt2 queries.
python3 - "$BUNDLE_DIR" "$GIT_REV" "$LEAN_VERSION" "$Z3_VERSION" <<'PY'
import datetime, hashlib, json, pathlib, sys

bundle_dir = pathlib.Path(sys.argv[1])
git_rev = sys.argv[2]
lean_ver = sys.argv[3]
z3_ver = sys.argv[4]

claims = {}
for cid in ["FE-CLAIM-016", "FE-CLAIM-017", "FE-CLAIM-018", "FE-CLAIM-019", "FE-CLAIM-020", "FE-CLAIM-021"]:
    p = bundle_dir / f"{cid}.proof.json"
    if not p.is_file():
        raise SystemExit(f"ERROR: missing expected bundle {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    claims[cid] = {
        "file": p.name,
        "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        "content_hash": data.get("content_hash"),
        "verdict": data.get("verdict"),
        "producer_tool": data.get("producer_tool"),
        "theorem_count": data.get("theorem_count"),
    }

smt2_files = {}
for p in sorted((bundle_dir / "smt2").glob("*.smt2")):
    smt2_files[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()

lock = {
    "schema_version": "franken-engine.track-g-repro-lock.v1",
    "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "git_revision": git_rev,
    "provers": {
        "lean4": lean_ver,
        "z3": z3_ver,
    },
    "claims": claims,
    "smt2_files": smt2_files,
}
lock_path = bundle_dir / "repro.lock"
lock_path.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[track-g-full] wrote {lock_path} (6/6 claims + {len(smt2_files)} smt2 queries)")
PY
