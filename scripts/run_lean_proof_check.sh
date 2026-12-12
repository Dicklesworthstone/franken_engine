#!/usr/bin/env bash
#
# Track-G FE-CLAIM-016 Lean proof runner (bd-cixqu.7.17.3).
#
# Drives `lake build` over `proofs/lean4/`, parses the build verdict, and emits
# `artifacts/rgc_theorem_backed_compiler_inputs/FE-CLAIM-016.proof.json` with the
# gate-compatible schema (canonical-body-hash, see
# `run_fe_claim_016_021_promotion_gate.sh`).
#
# This is the "parallel mapping" path called out in bd-cixqu.7.17.3 step (3): the
# Lean-backed FE-CLAIM-016 lives outside the PolicyTheoremEngine theorem set, so
# rather than extending `claim_id_for_property`, the mapping
# (proofs/lean4/*.lean -> FE-CLAIM-016) is encoded here. The PolicyTheoremEngine
# bundles (FE-CLAIM-018, FE-CLAIM-021) and the translation-validator bundle
# (FE-CLAIM-017) emit through `policy_theorem_engine::write_proof_bundle`; this
# runner produces a byte-compatible JSON without going through Rust.
#
# Modes:
#   ci | verify   build proofs/lean4/ with lake and emit the proof bundle on
#                 success; refuse / no-emit on failure
#   selftest      structural smoke (no lake/lean required) — emits a fixture
#                 proof bundle to a tempdir and verifies it re-validates under
#                 the gate's canonical_body_hash recompute
#   -h | --help   usage
#
# Requires (ci mode):
#   - elan + lake + lean on PATH; install via scripts/install_lean_toolchain.sh
#   - python3 (for canonical-body hashing; same builtin used by the gate)
#
# Output (ci mode):
#   artifacts/rgc_theorem_backed_compiler_inputs/FE-CLAIM-016.proof.json
#     — schema: franken-engine.theorem-backed-compiler.proof.v1
#     — verdict: "proven" iff lake build exits 0
#     — proof_kind: "lean-mechanised"
#     — source_module: "frankenengine.proofs.lean4"
#     — theorem_ids: per-module top-level theorems compiled successfully
#     — producer_tool/version, timeout policy, exact command, and Lean input
#       artifact hashes are recorded for repro.lock-style auditability
#     — content_hash: sha256(canonicalised body) — same scheme the gate script
#       recomputes
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

readonly BEAD="bd-cixqu.7.17.3"
readonly CLAIM_ID="FE-CLAIM-016"
readonly BUNDLE_SCHEMA="franken-engine.theorem-backed-compiler.proof.v1"
readonly BUNDLE_KIND="lean-mechanised"
readonly BUNDLE_SOURCE="frankenengine.proofs.lean4"
readonly LEAN_PROOFS_DIR="${LEAN_PROOFS_DIR:-${PROJECT_DIR}/proofs/lean4}"
readonly DEFAULT_BUNDLE_DIR="${PROJECT_DIR}/artifacts/rgc_theorem_backed_compiler_inputs"
readonly ELAN_BIN_DIR="${HOME}/.elan/bin"
readonly TIMEOUT_SECONDS="${LEAN_PROOF_TIMEOUT_SECONDS:-300}"

MODE="${1:-ci}"

log() { printf '[lean-runner] %s\n' "$*"; }
err() { printf '[lean-runner] ERROR: %s\n' "$*" >&2; }
refuse() { err "$*"; exit 2; }

usage() {
    cat >&2 <<EOF
usage: $0 [ci|verify|selftest]

Modes:
  ci | verify   build proofs/lean4/ + emit FE-CLAIM-016.proof.json
  selftest      structural fixture test (no lake/lean required)

Environment:
  LEAN_PROOF_BUNDLE_DIR   override default bundle output dir
  LEAN_PROOF_TIMEOUT_SECONDS
                          per-run lake build timeout in seconds (default: 300)
EOF
}

case "${MODE}" in
    -h|--help) usage; exit 0 ;;
    ci|verify|selftest) ;;
    *) usage; exit 2 ;;
esac

#-------------------------------------------------------------------------
# Canonical body hash + bundle write (shared between ci and selftest).
# Mirrors the Python recompute the promotion gate does at L310-313 of
# scripts/run_fe_claim_016_021_promotion_gate.sh.
#-------------------------------------------------------------------------
proof_input_hashes_json() {
    LEAN_INPUT_DIR="$LEAN_PROOFS_DIR" python3 <<'PY'
import hashlib
import json
import os

root = os.environ["LEAN_INPUT_DIR"]
paths = {"lakefile.lean", "lean-toolchain"}
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [name for name in dirnames if name != ".lake"]
    for name in filenames:
        if name.endswith(".lean"):
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            paths.add(rel.replace(os.sep, "/"))

hashes = {}
for rel in sorted(paths):
    path = os.path.join(root, *rel.split("/"))
    if not os.path.isfile(path):
        continue
    with open(path, "rb") as fh:
        hashes[rel] = "sha256:" + hashlib.sha256(fh.read()).hexdigest()

print(json.dumps(hashes, sort_keys=True, separators=(",", ":")))
PY
}

emit_proof_bundle() {
    local out_path="$1"
    local verdict="$2"          # "proven" | "unproven"
    shift 2
    local theorem_ids=("$@")    # remaining args = theorem ids
    local producer_tool="${PROOF_PRODUCER_TOOL:-lean4}"
    local producer_version="${PROOF_PRODUCER_VERSION:-lean:unknown;lake:unknown}"
    local timeout_policy="${PROOF_TIMEOUT_POLICY:-per-run lake build timeout}"
    local timeout_seconds="${PROOF_TIMEOUT_SECONDS:-$TIMEOUT_SECONDS}"
    local input_hashes_json="${PROOF_INPUT_HASHES_JSON:-}"
    if [[ -z "$input_hashes_json" ]]; then
        input_hashes_json="{}"
    fi
    local command_desc="${PROOF_COMMAND:-cd proofs/lean4 && lake build}"

    local now_utc
    now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    mkdir -p "$(dirname "$out_path")"

    PROOF_OUT="$out_path" \
    PROOF_CLAIM="$CLAIM_ID" \
    PROOF_BEAD="$BEAD" \
    PROOF_SCHEMA="$BUNDLE_SCHEMA" \
    PROOF_KIND="$BUNDLE_KIND" \
    PROOF_VERDICT="$verdict" \
    PROOF_GENERATED="$now_utc" \
    PROOF_SOURCE="$BUNDLE_SOURCE" \
    PROOF_IDS="$(printf '%s\n' "${theorem_ids[@]}" | tr '\n' '|' | sed 's/|$//')" \
    PROOF_PRODUCER_TOOL="$producer_tool" \
    PROOF_PRODUCER_VERSION="$producer_version" \
    PROOF_TIMEOUT_POLICY="$timeout_policy" \
    PROOF_TIMEOUT_SECONDS="$timeout_seconds" \
    PROOF_INPUT_HASHES_JSON="$input_hashes_json" \
    PROOF_COMMAND="$command_desc" \
    PROOF_PRIVATE_THEOREM_COUNT="${PROOF_PRIVATE_THEOREM_COUNT:-0}" \
    PROOF_KERNEL_THM_AUDITED="${PROOF_KERNEL_THM_AUDITED:-${#theorem_ids[@]}}" \
    PROOF_COMPILER_GEN_THM_AUDITED="${PROOF_COMPILER_GEN_THM_AUDITED:-0}" \
    python3 <<'PY'
import hashlib
import json
import os
import sys

theorem_ids = [s for s in os.environ.get("PROOF_IDS", "").split("|") if s]
try:
    input_artifact_hashes = json.loads(os.environ.get("PROOF_INPUT_HASHES_JSON", "{}"))
except json.JSONDecodeError as exc:
    print(f"[lean-runner] invalid PROOF_INPUT_HASHES_JSON: {exc}", file=sys.stderr)
    sys.exit(2)
if not isinstance(input_artifact_hashes, dict):
    print("[lean-runner] PROOF_INPUT_HASHES_JSON must decode to an object", file=sys.stderr)
    sys.exit(2)

private_theorem_count = int(os.environ.get("PROOF_PRIVATE_THEOREM_COUNT", "0"))
kernel_thm_entries_audited = int(os.environ.get("PROOF_KERNEL_THM_AUDITED", str(len(theorem_ids))))
compiler_generated_thm_entries_audited = int(
    os.environ.get("PROOF_COMPILER_GEN_THM_AUDITED", "0")
)

body = {
    "schema_version": os.environ["PROOF_SCHEMA"],
    "claim_id": os.environ["PROOF_CLAIM"],
    "owning_bead": os.environ["PROOF_BEAD"],
    "track": "track-g",
    "proof_kind": os.environ["PROOF_KIND"],
    "verdict": os.environ["PROOF_VERDICT"],
    "generated_utc": os.environ["PROOF_GENERATED"],
    "source_module": os.environ["PROOF_SOURCE"],
    "producer_tool": os.environ["PROOF_PRODUCER_TOOL"],
    "producer_version": os.environ["PROOF_PRODUCER_VERSION"],
    "timeout_policy": os.environ["PROOF_TIMEOUT_POLICY"],
    "timeout_seconds": int(os.environ["PROOF_TIMEOUT_SECONDS"]),
    "input_artifact_hashes": input_artifact_hashes,
    "command": os.environ["PROOF_COMMAND"],
    "theorem_count": len(theorem_ids),
    "theorem_ids": theorem_ids,
    "private_hand_written_theorem_count": private_theorem_count,
    "kernel_thm_entries_audited": kernel_thm_entries_audited,
    "compiler_generated_thm_entries_audited": compiler_generated_thm_entries_audited,
}

# The gate's canonical-body recompute (separators=(',', ':'), sort_keys=True)
# — keep byte-identical.
encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
body["content_hash"] = "sha256:" + hashlib.sha256(encoded).hexdigest()

out_path = os.environ["PROOF_OUT"]
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(body, fh, indent=2, sort_keys=True)
    fh.write("\n")

print(f"[lean-runner] wrote {out_path}")
PY
}

#-------------------------------------------------------------------------
# Target-closure audit (bd-performance-conformance-bridge-tu32j.1.10):
# Every .lean module under proofs/lean4/ (other than lakefile.lean) MUST be
# declared as a @[default_target] lean_lib in lakefile.lean, and vice versa.
# Prints the sorted list of default target module names on success; exits 2
# on any mismatch so unbuilt or omitted Lean files can never be inventoried.
#-------------------------------------------------------------------------
verify_lean_target_closure() {
    LEAN_INPUT_DIR="$LEAN_PROOFS_DIR" python3 <<'PY'
import os
import re
import sys

root = os.environ["LEAN_INPUT_DIR"]
lakefile = os.path.join(root, "lakefile.lean")
if not os.path.isfile(lakefile):
    print(f"[lean-runner] ERROR: missing {lakefile}", file=sys.stderr)
    sys.exit(2)

with open(lakefile, "r", encoding="utf-8") as fh:
    content = fh.read()

# Match `@[default_target]` followed by `lean_lib «Name»` or `lean_lib Name`.
target_re = re.compile(
    r"@\[default_target\]\s+lean_lib\s+(?:«([^»]+)»|([A-Za-z_][A-Za-z0-9_]*))",
    re.MULTILINE,
)
declared = []
for m in target_re.finditer(content):
    declared.append(m.group(1) or m.group(2))

if not declared:
    print("[lean-runner] ERROR: no @[default_target] lean_lib targets in lakefile.lean", file=sys.stderr)
    sys.exit(2)

if len(declared) != len(set(declared)):
    print(f"[lean-runner] ERROR: duplicate @[default_target] entries in lakefile.lean: {declared}", file=sys.stderr)
    sys.exit(2)

declared_set = set(declared)

disk_modules = set()
for entry in os.listdir(root):
    full = os.path.join(root, entry)
    if os.path.isfile(full) and entry.endswith(".lean") and entry != "lakefile.lean":
        disk_modules.add(entry[:-5])

unbuilt = sorted(disk_modules - declared_set)
missing_files = sorted(declared_set - disk_modules)

if unbuilt:
    print(
        f"[lean-runner] ERROR: Lean module(s) present on disk but NOT declared as @[default_target] in lakefile.lean: {unbuilt}",
        file=sys.stderr,
    )
    sys.exit(2)

if missing_files:
    print(
        f"[lean-runner] ERROR: @[default_target] lean_lib(s) missing corresponding .lean file: {missing_files}",
        file=sys.stderr,
    )
    sys.exit(2)

for name in sorted(declared_set):
    print(name)
PY
}

#-------------------------------------------------------------------------
# Kernel-level axiom-closure check + hand-written theorem extraction:
# Imports every built @[default_target] module into Lean's kernel Environment,
# rejects any module-local custom axiom declarations, runs CollectAxioms
# on EVERY module-local theorem and definition (including compiler-generated
# auxiliary lemmas and private helpers), and fails closed if any axiom outside
# {propext, Classical.choice, Quot.sound} (e.g., sorryAx, Lean.ofReduceBool,
# Lean.trustCompiler) appears.
#
# To prevent boilerplate theorem-count inflation (RC-1210-3 / jjbob.5),
# `theorem_ids` / `theorem_count` reports ONLY kernel-verified hand-written
# public `theorem`/`lemma` declarations extracted from the .lean sources,
# while separately reporting `private_hand_written_theorem_count`,
# `kernel_thm_entries_audited`, and `compiler_generated_thm_entries_audited`.
#-------------------------------------------------------------------------
verify_lean_axiom_closure_and_extract_theorems() {
    local modules=("$@")
    local lean_src
    lean_src="import Lean"$'\n'
    local m
    for m in "${modules[@]}"; do
        lean_src+="import ${m}"$'\n'
    done
    lean_src+='open Lean'$'\n'
    lean_src+='def allowedAxioms : List Name := [Name.mkSimple "propext", Name.mkStr2 "Classical" "choice", Name.mkStr2 "Quot" "sound"]'$'\n'
    lean_src+='def targetModuleNames : List Name := ['$'\n'
    local first=1
    for m in "${modules[@]}"; do
        if (( first == 1 )); then
            lean_src+="  Name.mkSimple \"${m}\""$'\n'
            first=0
        else
            lean_src+="  , Name.mkSimple \"${m}\""$'\n'
        fi
    done
    lean_src+=']'$'\n'
    lean_src+='#eval show MetaM Unit from do'$'\n'
    lean_src+='  let env ← getEnv'$'\n'
    lean_src+='  let mut targetIdxs : Array ModuleIdx := #[]'$'\n'
    lean_src+='  for modName in targetModuleNames do'$'\n'
    lean_src+='    match env.getModuleIdx? modName with'$'\n'
    lean_src+='    | some idx => targetIdxs := targetIdxs.push idx'$'\n'
    lean_src+='    | none => throwError s!"target module {modName} not loaded in kernel environment"'$'\n'
    lean_src+='  let isTargetMod (idx : ModuleIdx) : Bool := targetIdxs.contains idx'$'\n'
    lean_src+='  let mut customAxioms : Array String := #[]'$'\n'
    lean_src+='  let mut forbiddenUses : Array String := #[]'$'\n'
    lean_src+='  let mut auditedPublicTheorems : Array String := #[]'$'\n'
    lean_src+='  let mut auditedPrivateTheorems : Array String := #[]'$'\n'
    lean_src+='  for (name, cinfo) in env.constants.map₁.toList do'$'\n'
    lean_src+='    let some modIdx := env.getModuleIdxFor? name'$'\n'
    lean_src+='      | continue'$'\n'
    lean_src+='    if !isTargetMod modIdx then'$'\n'
    lean_src+='      continue'$'\n'
    lean_src+='    let isPrivate := isPrivateName name'$'\n'
    lean_src+='    if name.isInternal && !isPrivate then'$'\n'
    lean_src+='      continue'$'\n'
    lean_src+='    match cinfo with'$'\n'
    lean_src+='    | .axiomInfo _ =>'$'\n'
    lean_src+='      customAxioms := customAxioms.push s!"{name}"'$'\n'
    lean_src+='    | .defnInfo _ =>'$'\n'
    lean_src+='      let axioms ← Lean.collectAxioms name'$'\n'
    lean_src+='      let bad := axioms.toList.filter (fun ax => !allowedAxioms.contains ax)'$'\n'
    lean_src+='      if !bad.isEmpty then'$'\n'
    lean_src+='        let badStr := ", ".intercalate (bad.map (fun ax => s!"{ax}"))'$'\n'
    lean_src+='        forbiddenUses := forbiddenUses.push s!"{name}: [{badStr}]"'$'\n'
    lean_src+='    | .thmInfo _ =>'$'\n'
    lean_src+='      let axioms ← Lean.collectAxioms name'$'\n'
    lean_src+='      let bad := axioms.toList.filter (fun ax => !allowedAxioms.contains ax)'$'\n'
    lean_src+='      if !bad.isEmpty then'$'\n'
    lean_src+='        let badStr := ", ".intercalate (bad.map (fun ax => s!"{ax}"))'$'\n'
    lean_src+='        forbiddenUses := forbiddenUses.push s!"{name}: [{badStr}]"'$'\n'
    lean_src+='      else if isPrivate then'$'\n'
    lean_src+='        auditedPrivateTheorems := auditedPrivateTheorems.push s!"{privateToUserName name}"'$'\n'
    lean_src+='      else'$'\n'
    lean_src+='        auditedPublicTheorems := auditedPublicTheorems.push s!"{name}"'$'\n'
    lean_src+='    | _ => pure ()'$'\n'
    lean_src+='  if !customAxioms.isEmpty then'$'\n'
    lean_src+='    throwError s!"custom axiom declaration(s) forbidden: {", ".intercalate customAxioms.toList}"'$'\n'
    lean_src+='  if !forbiddenUses.isEmpty then'$'\n'
    lean_src+='    throwError s!"theorem(s) depend on forbidden axiom(s) (sorryAx/ofReduceBool/custom): {"; ".intercalate forbiddenUses.toList}"'$'\n'
    lean_src+='  for thm in auditedPublicTheorems do'$'\n'
    lean_src+='    IO.println s!"AUDITED_PUBLIC_THM:{thm}"'$'\n'
    lean_src+='  for thm in auditedPrivateTheorems do'$'\n'
    lean_src+='    IO.println s!"AUDITED_PRIVATE_THM:{thm}"'$'\n'

    local raw_out rc=0
    raw_out="$(cd "$LEAN_PROOFS_DIR" && printf '%s' "$lean_src" | lake env lean --stdin 2>&1)" || rc=$?
    if (( rc != 0 )); then
        printf '%s\n' "$raw_out" >&2
        return 2
    fi

    LEAN_INPUT_DIR="$LEAN_PROOFS_DIR" \
    LEAN_MODULES="$(printf '%s\n' "${modules[@]}")" \
    LEAN_KERNEL_OUT="$raw_out" \
    python3 <<'PY'
import os
import re
import sys

root = os.environ["LEAN_INPUT_DIR"]
mods = [m.strip() for m in os.environ["LEAN_MODULES"].splitlines() if m.strip()]
raw_out = os.environ["LEAN_KERNEL_OUT"]

audited_public = set()
audited_private = set()
for line in raw_out.splitlines():
    if line.startswith("AUDITED_PUBLIC_THM:"):
        audited_public.add(line[len("AUDITED_PUBLIC_THM:"):].strip())
    elif line.startswith("AUDITED_PRIVATE_THM:"):
        audited_private.add(line[len("AUDITED_PRIVATE_THM:"):].strip())

def strip_comments_and_strings(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    block = 0
    in_str = False
    while i < n:
        if block > 0:
            if src[i:i+2] == "/-":
                block += 1
                i += 2
            elif src[i:i+2] == "-/":
                block -= 1
                i += 2
            elif src[i] == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif in_str:
            if src[i] == "\\" and i + 1 < n:
                i += 2
            elif src[i] == '"':
                in_str = False
                i += 1
            else:
                i += 1
        elif src[i:i+2] == "--":
            while i < n and src[i] != "\n":
                i += 1
        elif src[i:i+2] == "/-":
            block = 1
            i += 2
        elif src[i] == '"':
            in_str = True
            out.append('""')
            i += 1
        else:
            out.append(src[i])
            i += 1
    return "".join(out)

source_public = set()
source_private = set()
for mod in mods:
    path = os.path.join(root, f"{mod}.lean")
    with open(path, "r", encoding="utf-8") as fh:
        clean = strip_comments_and_strings(fh.read())
    scope_stack = []
    for line in clean.splitlines():
        s = line.strip()
        m_ns = re.match(r"^namespace\s+([A-Za-z0-9_.]+)\s*$", s)
        if m_ns:
            scope_stack.append(("namespace", m_ns.group(1).split(".")))
            continue
        m_sec = re.match(r"^section(?:\s+([A-Za-z0-9_.]+))?\s*$", s)
        if m_sec:
            parts = m_sec.group(1).split(".") if m_sec.group(1) else []
            scope_stack.append(("section", parts))
            continue
        m_end = re.match(r"^end(?:\s+([A-Za-z0-9_.]+))?\s*$", s)
        if m_end:
            if m_end.group(1):
                parts = m_end.group(1).split(".")
                if scope_stack and scope_stack[-1][1] == parts:
                    scope_stack.pop()
                else:
                    for idx in range(len(scope_stack) - 1, -1, -1):
                        if scope_stack[idx][1] == parts:
                            del scope_stack[idx]
                            break
            elif scope_stack:
                scope_stack.pop()
            continue
        m_thm = re.match(
            r"^(?P<mods>(?:(?:private|protected|scoped|local|noncomputable|@\[[^\]]+\])\s+)*)"
            r"(?:theorem|lemma)\s+(?P<name>[A-Za-z_][A-Za-z0-9_'.]*)",
            s,
        )
        if m_thm:
            name = m_thm.group("name")
            ns_parts = [p for kind, parts in scope_stack if kind == "namespace" for p in parts]
            fq = ".".join(ns_parts + [name]) if ns_parts else name
            if "private" in m_thm.group("mods").split():
                source_private.add(fq)
            else:
                source_public.add(fq)

missing_public = sorted(source_public - audited_public)
if missing_public:
    print(
        f"[lean-runner] ERROR: source-declared public theorem(s) absent from Lean kernel audit: {missing_public}",
        file=sys.stderr,
    )
    sys.exit(2)

missing_private = sorted(source_private - audited_private)
if missing_private:
    print(
        f"[lean-runner] ERROR: source-declared private theorem(s) absent from Lean kernel audit: {missing_private}",
        file=sys.stderr,
    )
    sys.exit(2)

verified_public = sorted(source_public & audited_public)
compiler_generated_count = len(audited_public) - len(verified_public)

print(f"META:KERNEL_THM_AUDITED={len(audited_public)}")
print(f"META:PRIVATE_HAND_WRITTEN={len(source_private)}")
print(f"META:COMPILER_GENERATED={compiler_generated_count}")
for thm in verified_public:
    print(f"VERIFIED_THM:{thm}")
PY
}

#-------------------------------------------------------------------------
# selftest — emits a fixture bundle to a tempdir and round-trips it through
# the gate's canonical_body_hash recompute. No lake required.
#-------------------------------------------------------------------------
if [[ "$MODE" == "selftest" ]]; then
    log "selftest: starting (no lake/lean invocation)"
    [[ -d "$LEAN_PROOFS_DIR" ]] || refuse "proofs/lean4/ missing"
    [[ -f "$LEAN_PROOFS_DIR/lean-toolchain" ]] || refuse "proofs/lean4/lean-toolchain missing"
    command -v python3 >/dev/null 2>&1 || refuse "python3 required for canonical-body hashing"
    verify_lean_target_closure >/dev/null || refuse "target-closure check failed in selftest"

    tmp_dir="$(mktemp -d -t lean-runner-selftest.XXXXXXXX)"
    trap 'rm -rf "$tmp_dir"' EXIT
    fixture_out="${tmp_dir}/${CLAIM_ID}.proof.json"
    fixture_hashes="$(proof_input_hashes_json)"

    PROOF_PRODUCER_TOOL="lean4" \
    PROOF_PRODUCER_VERSION="lean:structural-check;lake:structural-check" \
    PROOF_TIMEOUT_POLICY="structural check without external theorem command" \
    PROOF_TIMEOUT_SECONDS="0" \
    PROOF_INPUT_HASHES_JSON="$fixture_hashes" \
    PROOF_COMMAND="structural check: emit proof bundle without invoking lake" \
    emit_proof_bundle "$fixture_out" "proven" \
        "IFCLatticeIsomorphism.isomorphism" \
        "CapabilityAlgebraSpecification.compose_associativity"

    # Verify the gate's recompute matches.
    BUNDLE="$fixture_out" python3 <<'PY'
import hashlib
import json
import os
import sys

with open(os.environ["BUNDLE"]) as fh:
    proof = json.load(fh)

body = {k: v for k, v in proof.items() if k != "content_hash"}
encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
expected = "sha256:" + hashlib.sha256(encoded).hexdigest()
if proof["content_hash"] != expected:
    print(f"[lean-runner] selftest: content_hash MISMATCH ({proof['content_hash']} vs {expected})", file=sys.stderr)
    sys.exit(1)

# Required-fields shape check matching the gate.
required = ["schema_version", "claim_id", "track", "proof_kind", "verdict",
            "generated_utc", "source_module", "owning_bead", "producer_tool",
            "producer_version", "timeout_policy", "timeout_seconds",
            "input_artifact_hashes", "command", "theorem_count",
            "theorem_ids", "content_hash"]
missing = [k for k in required if k not in proof]
if missing:
    print(f"[lean-runner] selftest: missing fields {missing}", file=sys.stderr)
    sys.exit(1)
if proof.get("theorem_count") != len(proof.get("theorem_ids", [])):
    print("[lean-runner] selftest: theorem_count does not match theorem_ids", file=sys.stderr)
    sys.exit(1)
if not proof.get("input_artifact_hashes"):
    print("[lean-runner] selftest: input_artifact_hashes is empty", file=sys.stderr)
    sys.exit(1)

# Reject simulation markers — same logic as the gate.
blob = json.dumps(proof).lower()
SIMULATION_FRAGMENTS = ("simulate", "simulated", "placeholder", "mockcertificate",
                        "hot_paths_simulation", "selftest-fixture")
src = str(proof.get("source_module", "")).lower()
if src in {"", "selftest-fixture", "fixture", "placeholder"}:
    print(f"[lean-runner] selftest: source_module is a fixture marker", file=sys.stderr)
    sys.exit(1)
for frag in SIMULATION_FRAGMENTS:
    if frag in blob:
        print(f"[lean-runner] selftest: bundle contains simulation fragment {frag!r}", file=sys.stderr)
        sys.exit(1)

print(f"[lean-runner] selftest: canonical-body recompute MATCHES, schema and fixture-markers OK")
PY
    log "selftest: PASS"
    exit 0
fi

#-------------------------------------------------------------------------
# ci/verify — drive lake build, parse, emit proof bundle.
#-------------------------------------------------------------------------
bundle_dir="${LEAN_PROOF_BUNDLE_DIR:-$DEFAULT_BUNDLE_DIR}"
proof_out="${bundle_dir}/${CLAIM_ID}.proof.json"

[[ -d "$LEAN_PROOFS_DIR" ]] || refuse "proofs/lean4/ missing"
[[ -f "$LEAN_PROOFS_DIR/lakefile.lean" ]] || refuse "proofs/lean4/lakefile.lean missing"
command -v python3 >/dev/null 2>&1 || refuse "python3 required for canonical-body hashing"
[[ "$TIMEOUT_SECONDS" =~ ^[0-9]+$ ]] || refuse "LEAN_PROOF_TIMEOUT_SECONDS must be a non-negative integer"

# Detect lake. Fall back to elan's bin dir if not on PATH yet.
if ! command -v lake >/dev/null 2>&1; then
    if [[ -x "${ELAN_BIN_DIR}/lake" ]]; then
        export PATH="${ELAN_BIN_DIR}:${PATH}"
        log "added ${ELAN_BIN_DIR} to PATH for this run"
    else
        refuse "lake not on PATH — install with scripts/install_lean_toolchain.sh install"
    fi
fi
if ! command -v lean >/dev/null 2>&1; then
    if [[ -x "${ELAN_BIN_DIR}/lean" ]]; then
        export PATH="${ELAN_BIN_DIR}:${PATH}"
        log "added ${ELAN_BIN_DIR} to PATH for lean"
    else
        refuse "lean not on PATH — install with scripts/install_lean_toolchain.sh install"
    fi
fi

lean_version="$(lean --version 2>/dev/null | sed -n '1p' || true)"
lake_version="$(lake --version 2>/dev/null | sed -n '1p' || true)"
producer_version="lean:${lean_version:-unknown};lake:${lake_version:-unknown}"
input_hashes_json="$(proof_input_hashes_json)"
timeout_policy="per-run lake build timeout ${TIMEOUT_SECONDS}s"
command_desc="cd ${LEAN_PROOFS_DIR} && lake build"
if (( TIMEOUT_SECONDS > 0 )) && command -v timeout >/dev/null 2>&1; then
    command_desc="cd ${LEAN_PROOFS_DIR} && timeout ${TIMEOUT_SECONDS}s lake build"
fi

log "verifying lakefile @[default_target] closure against ${LEAN_PROOFS_DIR}/*.lean"
default_target_modules=()
while IFS= read -r _mod; do
    [[ -n "$_mod" ]] && default_target_modules+=("$_mod")
done < <(verify_lean_target_closure)
if (( ${#default_target_modules[@]} == 0 )); then
    refuse "no verified @[default_target] Lean modules found"
fi
log "target-closure OK: ${#default_target_modules[@]} @[default_target] module(s): ${default_target_modules[*]}"

log "running lake build in ${LEAN_PROOFS_DIR} (${timeout_policy})"
build_log="$(mktemp -t lake-build.XXXXXXXX.log)"
trap 'rm -f "$build_log"' EXIT

build_status=0
if (( TIMEOUT_SECONDS > 0 )) && command -v timeout >/dev/null 2>&1; then
    (cd "$LEAN_PROOFS_DIR" && timeout "${TIMEOUT_SECONDS}s" lake build 2>&1) | tee "$build_log" || build_status=$?
else
    if (( TIMEOUT_SECONDS > 0 )); then
        log "timeout command unavailable; recording timeout policy but running lake directly"
    fi
    (cd "$LEAN_PROOFS_DIR" && lake build 2>&1) | tee "$build_log" || build_status=$?
fi

if (( build_status != 0 )); then
    err "lake build exited non-zero (rc=${build_status})"
    err "refusing to emit ${CLAIM_ID}.proof.json — see ${build_log} for details"
    exit "$build_status"
fi

log "lake build succeeded; running independent leanchecker over all ${#default_target_modules[@]} module(s)"
for mod in "${default_target_modules[@]}"; do
    if (( TIMEOUT_SECONDS > 0 )) && command -v timeout >/dev/null 2>&1; then
        (cd "$LEAN_PROOFS_DIR" && timeout "${TIMEOUT_SECONDS}s" lake env leanchecker "$mod") \
            || refuse "leanchecker failed for module ${mod}"
    else
        (cd "$LEAN_PROOFS_DIR" && lake env leanchecker "$mod") \
            || refuse "leanchecker failed for module ${mod}"
    fi
done
log "leanchecker verified all ${#default_target_modules[@]} module(s)"

log "running kernel axiom-closure check (zero sorryAx / custom axioms / native_decide)"
theorem_ids=()
kernel_thm_audited=0
private_hand_written=0
compiler_generated_audited=0
while IFS= read -r _line; do
    case "$_line" in
        META:KERNEL_THM_AUDITED=*) kernel_thm_audited="${_line#META:KERNEL_THM_AUDITED=}" ;;
        META:PRIVATE_HAND_WRITTEN=*) private_hand_written="${_line#META:PRIVATE_HAND_WRITTEN=}" ;;
        META:COMPILER_GENERATED=*) compiler_generated_audited="${_line#META:COMPILER_GENERATED=}" ;;
        VERIFIED_THM:*)
            _theorem_id="${_line#VERIFIED_THM:}"
            [[ -n "$_theorem_id" ]] && theorem_ids+=("$_theorem_id")
            ;;
    esac
done < <(verify_lean_axiom_closure_and_extract_theorems "${default_target_modules[@]}")
if (( ${#theorem_ids[@]} == 0 )); then
    refuse "kernel axiom-closure check produced 0 verified hand-written theorems — refusing to emit empty bundle"
fi
log "kernel axiom-closure OK: ${#theorem_ids[@]} public + ${private_hand_written} private hand-written theorem(s) (${kernel_thm_audited} total kernel .thmInfo entries audited, ${compiler_generated_audited} compiler-generated)"

log "verifying Lean #eval finite truth vectors"

readonly TRUTH_FIXTURE_PATH="${PROJECT_DIR}/crates/franken-engine/tests/fixtures/lean_finite_truth_vectors_v1.json"
eval_vectors_tmp="$(mktemp -t lean-truth-vectors.XXXXXXXX.json)"
trap 'rm -f "$build_log" "$eval_vectors_tmp"' EXIT
(
    cd "$LEAN_PROOFS_DIR" && lake env lean --stdin <<'LEAN' > "$eval_vectors_tmp"
import CapabilityAlgebraSpecification
#eval IO.println CapabilityProfile.exportFiniteTruthVectorsJson
LEAN
) || refuse "Lean #eval exportFiniteTruthVectorsJson failed"
if [[ -f "$TRUTH_FIXTURE_PATH" ]]; then
    if ! cmp -s "$eval_vectors_tmp" "$TRUTH_FIXTURE_PATH"; then
        refuse "Lean #eval finite truth vectors drifted from ${TRUTH_FIXTURE_PATH}"
    fi
    log "verified byte-for-byte parity with ${TRUTH_FIXTURE_PATH}"
fi

log "found ${#theorem_ids[@]} kernel-verified public hand-written theorem(s) (+ ${private_hand_written} private; ${kernel_thm_audited} total kernel .thmInfo audited)"

PROOF_PRODUCER_TOOL="lean4" \
PROOF_PRODUCER_VERSION="$producer_version" \
PROOF_TIMEOUT_POLICY="$timeout_policy" \
PROOF_TIMEOUT_SECONDS="$TIMEOUT_SECONDS" \
PROOF_INPUT_HASHES_JSON="$input_hashes_json" \
PROOF_COMMAND="$command_desc" \
PROOF_PRIVATE_THEOREM_COUNT="$private_hand_written" \
PROOF_KERNEL_THM_AUDITED="$kernel_thm_audited" \
PROOF_COMPILER_GEN_THM_AUDITED="$compiler_generated_audited" \
emit_proof_bundle "$proof_out" "proven" "${theorem_ids[@]}"
log "ci: emitted ${proof_out}"
log "ci: rerun scripts/run_fe_claim_016_021_promotion_gate.sh ci to recheck"
