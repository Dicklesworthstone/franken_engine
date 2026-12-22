# FE-CLAIM-016..021 Matrix-Promotion Decision (G.10)

Operator record for the **Track-G theorem-backed-compiler** matrix-promotion
umbrella — the single fail-closed checkpoint that decides whether the six
claims `FE-CLAIM-016`..`FE-CLAIM-021` may sit at `observed` in the
claim-to-proof matrix. They promote **simultaneously** or not at all.

## Bead anchors

- This decision: **bd-cixqu.7.13** (G.10 — matrix promotion umbrella,
  `HYPOTHESIS -> OBSERVED` for the six theorem-backed-compiler claims).
- Edit child: **bd-cixqu.7.16** (G.13 — the actual matrix JSON + README edits,
  gated on this decision flipping to `PROMOTE_ALL_TO_OBSERVED`).
- Upstream gate: **bd-cixqu.7.12** (G.9 — `run_rgc_theorem_backed_compiler.sh`,
  the proof-recheck mechanism that consumes the G.2..G.8 proof artifacts).
- Track parent: **bd-cixqu.7** (Track G).
- Downstream: **bd-cixqu.47** (GA-EXIT) depends on this decision being honest.

The six claims and the Track-G work each rests on:

| claim | scope | tracks | claim text |
|---|---|---|---|
| FE-CLAIM-016 | security | G.2, G.3 | IFC lattice + capability-algebra formal spec with isomorphism to the Rust impl |
| FE-CLAIM-017 | compiler | G.6 | proof-carrying compilation: each lowering preserves source semantics |
| FE-CLAIM-018 | policy | G.6, G.7 | policy evaluation with formal semantics + proven merge operators |
| FE-CLAIM-019 | optimization | G.8 | mathematically-equivalent fast paths behind isomorphism proofs |
| FE-CLAIM-020 | policy | G.7, G.8 | theorem-backed compiler for high-assurance policy governance |
| FE-CLAIM-021 | policy | G.7 | Policy Theorem Engine: SMT-backed monotonicity / non-interference / attenuation |

## The promotion rule

The six matrix entries may only read `observed` when **all six** carry a real,
re-runnable, machine-checked theorem proof. Concretely, for each claim the G.9
proof bundle (`artifacts/rgc_theorem_backed_compiler_inputs/<claim>.proof.json`,
schema `franken-engine.theorem-backed-compiler.proof.v1`) must recheck clean:

1. present and parseable; and
2. `verdict == "proven"`; and
3. `content_hash` matches the canonical proof body (tamper-evident); and
4. `generated_utc` is fresh (≤ 30 days); and
5. the proof is **not a fixture / simulated artifact** — its `source_module` is
   not a fixture marker and its body carries no simulation fragment
   (`simulate`, `placeholder`, `MockCertificate`, `hot_paths_simulation`,
   `selftest-fixture`).

If any condition fails for any claim, the honest outcome is that all six stay
`hypothesis`. Promoting on a fixture or a simulated verdict is the exact
over-claim `bd-reality-005` exists to prevent.

## Current decision: STAY_HYPOTHESIS

As of the 2026-11-26 E6/G.9 recertification (`bd-performance-conformance-bridge-tu32j.1.10`),
**two of six claims (`FE-CLAIM-016` and `FE-CLAIM-017`) now have live, sound,
non-fixture producers capable of emitting qualifying `proven` proof bundles on
demand, while four of six (`FE-CLAIM-018..021`) still lack live bundles and no
committed 6-claim `repro.lock` bundle exists.** Under the G.10 simultaneous
6-claim umbrella rule, all six rows honestly stay `hypothesis`:

- **FE-CLAIM-016 (G.2/G.3) — live sound Lean 4.32.2 producer verified; held by
  G.10 umbrella & scope bounds.** Both `./scripts/run_lean_proof_check.sh ci`
  and `franken_lean_proof_producer` (plus `scripts/run_dw_proof_spine.sh`)
  now enforce disk-to-lakefile `@[default_target]` closure over all 9 modules
  in `proofs/lean4/` — including `CapabilityAlgebraSpecification.lean`,
  `CapabilityAlgebraIsomorphism.lean`, `IFCLatticeSpecification.lean`,
  `IFCLatticeIsomorphism.lean`, `SmeLabelPropagationEquivalence.lean`,
  `ClaimEvidenceSoundness.lean`, `PureExprSemantics.lean`,
  `translation_validation.lean`, and `FleetConvergenceTheorem.lean` — run
  independent `leanchecker` verification across all 9 modules, run kernel
  `Lean.collectAxioms` closure over all `.thmInfo` and `.defnInfo` entries (171
  public + 1 private = 172 hand-written theorems across 581 audited kernel
  `.thmInfo` entries including 410 compiler-generated auxiliary lemmas excluded
  from `theorem_count`; zero `sorryAx`/custom axioms/
  `native_decide`/`Lean.ofReduceBool`), verify byte-for-byte `#eval` finite
  truth-vector parity against Rust, and emit a fresh non-fixture
  `artifacts/rgc_theorem_backed_compiler_inputs/FE-CLAIM-016.proof.json`
  (`verdict: "proven"`) that passes `./scripts/run_fe_claim_016_021_promotion_gate.sh ci`
  as `proof=proven`. The claim stays `hypothesis` because the G.10 umbrella
  requires all six claims simultaneously, the emitted artifact lives under
  untracked `artifacts/` (no committed 6-claim bundle with `repro.lock`), and
  the 9 Lean modules cover the formal IFC/capability/SME/soundness/convergence
  models rather than every runtime security decision across the engine.

- **FE-CLAIM-017 (G.6) — live non-fixture translation-validation producer
  verified; held by G.10 umbrella & scope bounds.**
  `crates/franken-engine/src/translation_validation_proof_carrier.rs::live_producer`
  and the operator binary `franken_translation_validation_producer` (verified
  by `fe_claim_017_live_producer_integration`) drive 6 real JS modules through
  `parse_module -> Ir0Module -> lower_ir0_to_ir3` (checking deterministic
  byte-identical lowering and non-empty IR3/witnesses/isomorphism_ledger) plus
  all 6 G.6 differential abstract-interpreter validators (`exception`, `async`,
  `generator`, `iterator`, `hostcall`, `ifc`) over both faithful-lowering
  corpora and negative semantics-breaking mutation controls, emitting both the
  strict E6 `ProofProducerArtifact` (accepted by `proof_spine_claim_gate`) and
  a fresh non-fixture G.9 `FE-CLAIM-017.proof.json` (`verdict: "proven"`). The
  claim stays `hypothesis` because the G.10 umbrella requires all six claims
  simultaneously, emitted bundles live under untracked `artifacts/` without a
  committed `repro.lock`, and the producer covers the 6-module lowering corpus
  and 6 validator classes rather than full whole-compiler and optimization-pass
  proof-carrying compilation (`FE-CLAIM-019`/`FE-CLAIM-020`).

- **FE-CLAIM-018 / 021 (G.7) — proofs about the shipped tables, narrower than
  the claims.** Until `kbhh6.61` the solver was given the monotonicity property
  as an axiom, so it "proved" the property for any policy, including the
  shipped one, which violated it. `policy_theorem_engine.rs` now has no axioms.
  It generates the loss matrices, the label join and the flow check from the
  Rust the runtime runs, and proves that a riskier posterior never selects a
  weaker action, that data above a sink's clearance never flows to it whatever
  it is joined with, and that a narrowed capability mask permits nothing its
  parent did not. A bundle carries the hash of those tables.
  This is less than either claim says: it covers neither a semantics for the
  policy language and its merge operators (018) nor whole programs (021). No
  bundle is committed for the live gate to recheck.

- **FE-CLAIM-019 (G.8) — fail-closed verification paths, no qualifying live
  bundle.** `optimization_proof_carriers.rs::verify_proof_obligation` routes
  formal/theorem obligations through Z3, finite-model/symbolic obligations
  through bounded Z3 scripts, and property/differential obligations through
  bounded deterministic sample runners. Empty formulas, missing samples,
  unsupported syntax, and generated prose fail closed. No current non-fixture
  full-optimization proof bundle is present.

- **FE-CLAIM-020 (G.7/G.8) — no end-to-end composition proof.** The broad
  theorem-backed-compiler claim depends on qualifying 018/019/021 evidence.
  There is no current bundle composing those lanes into a re-runnable,
  non-fixture end-to-end compiler proof.

Therefore the six claims correctly remain at `hypothesis`, and the gate exits
`0` because the matrix state is consistent with the (absent) live proof
evidence. The gate enforces the mechanical floor; this document records the
honesty bar.

## Running the gate

```bash
# Evaluate the live tree and emit a decision artifact.
./scripts/run_fe_claim_016_021_promotion_gate.sh ci

# Prove every decision path (real / none / fudge / fixture / tamper /
# not-proven / under-claim) without needing the Rust crate to link.
./scripts/run_fe_claim_016_021_promotion_gate.sh selftest

# Validate a previously emitted decision artifact.
./scripts/run_fe_claim_016_021_promotion_gate.sh verify <artifact.json>

# Full smoke (check + selftest + live consistency).
./scripts/e2e/fe_claim_016_021_promotion_gate_smoke.sh run
```

### Inputs (environment overrides)

| Variable | Default | Meaning |
|---|---|---|
| `CLAIM_TO_PROOF_MATRIX_PATH` | `docs/claim_to_proof_matrix_v1.json` | Matrix to read the six claim states from. |
| `FE_CLAIM_016_021_PROOF_BUNDLE_DIR` | `artifacts/rgc_theorem_backed_compiler_inputs` | G.9 proof bundle to recheck (also honours `RGC_THEOREM_BACKED_COMPILER_BUNDLE_DIR`). |
| `FE_CLAIM_016_021_PROMOTION_ARTIFACT_ROOT` | `artifacts/fe_claim_016_021_promotion` | Decision-artifact output root. |

## Fail-closed behaviour

The gate is bidirectional but conservative:

- **Over-claim → hard fail (exit 1).** If any matrix entry reads `observed`
  while its proof is missing, stale, tampered, unproven, or a fixture, the gate
  emits a stable code — `FeClaim016_021PromotionError::ObservedWithoutProvenTheorem`
  or `…::ObservedWithFixtureProof` — and fails. This is the anti-fudging guard
  the GA-exit bundle (bd-cixqu.47) depends on.
- **Under-claim → advisory (exit 0).** If real proofs exist but the matrix still
  reads `hypothesis`, the gate passes with an advisory recommending promotion.
  Claiming less than the evidence supports is never a gate failure.
- **Umbrella semantics.** The aggregate decision is `PROMOTE_ALL_TO_OBSERVED`
  only when all six claims carry a real proven proof; otherwise
  `STAY_HYPOTHESIS`.

## When the proofs finally land

To promote FE-CLAIM-016..021 to `observed`:

1. Complete the remaining producer and bundle-closure work and emit a real
   `<claim>.proof.json` per claim into
   `artifacts/rgc_theorem_backed_compiler_inputs/` (backed by a committed
   reproducibility bundle with `repro.lock`) with `verdict: "proven"`, a
   correct `content_hash`, a fresh `generated_utc`, and a non-fixture
   `source_module`:
   - 016: **producer landed & verified live** (`./scripts/run_lean_proof_check.sh ci`,
     `franken_lean_proof_producer`, all 9 `@[default_target]` modules,
     `leanchecker`, 171 public + 1 private = 172 kernel-verified hand-written
     theorems across 581 audited kernel `.thmInfo` entries); still needs committed
     reproducibility bundle + scope alignment for full engine security decisions;
   - 017: **producer landed & verified live** (`franken_translation_validation_producer`,
     6 real JS modules through `IR0->IR3` lowering + all 6 G.6 differential
     validators with positive & negative controls); still needs committed
     reproducibility bundle + whole-compiler / optimization-pass composition;
   - 018/021: either narrow the claims to what `kbhh6.61` proves (see above) or
     prove the rest, then run `./scripts/run_track_g_full_proof_bundle.sh`,
     which rechecks every query with a separate Z3 process, at the exact source
     revision;
   - 019: emit and independently recheck a non-fixture bundle from the bounded
     Z3 and differential/property runner paths over product obligations;
   - 020: compose the above end-to-end.
2. Re-run `./scripts/run_rgc_theorem_backed_compiler.sh ci` and confirm all six
   proofs recheck clean.
3. Re-run `./scripts/run_fe_claim_016_021_promotion_gate.sh ci` and confirm the
   decision flips to `PROMOTE_ALL_TO_OBSERVED`.
4. (G.13 / bd-cixqu.7.16) Edit each matrix entry to `observed`, point its
   `artifact_path` at the proof bundle (with a `repro.lock`), set a numeric
   `freshness_days <= 30`, set `verification_command` to
   `./scripts/run_rgc_theorem_backed_compiler.sh ci`, remove the
   `downgrade_text`, and update the README "Where Each Capability Stands Today"
   section. Re-run this gate **and**
   `./scripts/run_claim_to_proof_matrix_gate.sh ci` until both are green.
