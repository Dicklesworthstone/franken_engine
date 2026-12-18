# FrankenEngine release readiness and work across five epics

- **Consumer:** `scripts/e2e/p8_offline_demos_and_graph_audit.sh` and operators triaging `br ready` across overlapping 2026 reality-check epics.
- **Defect Class Justifying This Crosswalk:** Five concurrent reality-check / bridge epics (`tu32j`, `g2vrp`, `9vouw`, `ls9oh`, `kbhh6`) overlapped on CI migration, CLI portability, claim recertification, and Tier-I/B performance, while `259` `BRIDGE` child tasks were deferred without explicit re-entry gates.
- **Deletion Condition:** Delete once `bd-rc-2026-12-14-bridge-kbhh6` closes and the superseded epics (`g2vrp`, `ls9oh`, `9vouw`) are consolidated or closed in `.beads/issues.jsonl`.

## Release decision on 2026-12-18

**Hold the candidate.** An operator can run a real Rust interpreter and
replay a bounded set of decisions. We cannot yet certify a complete ES2020
implementation, production containment, or a throughput advantage. The
strongest immediate reason to hold is reproducible even without a build.
The release matrix rejects every currently observed claim.

The review used engine revision `8e8cff072d676d5443281f08df87d95fcf035924`.
The December 14 tables below are the original allocation of work. Read the
deliverables in section 2 as acceptance targets. Use this review to decide
what to run next for installed-candidate qualification and shared-boundary
release admission. The same consumer and retirement condition apply.

### What a user can actually run

| Surface | Result at review | Limit |
| --- | --- | --- |
| [Published v0.2.0](https://github.com/Dicklesworthstone/franken_engine/releases/tag/v0.2.0), Linux x86_64 | Verified the archive against the published SHA-256. Compiled, verified and ran `const n=6*7;console.log(n);`, got 42 and strictly replayed with zero divergence. | The archive's only executable is `frankenctl`. With a clean search path the Test262 and lockstep commands lacked helpers. The newer `run --emit-evidence-trust` option failed with exit 2. |
| Existing 0.3.0 CLI | README compile, verify, run, replay and debug smoke passed. Example 06 returned 42 for pure compute and a typed `fs:read` denial with a signed chain for the restricted input. Example 12 emitted automatic TSX code importing `react/jsx-runtime`. | This is local execution. It does not show a published 0.3.0, complete React application support or fresh compilation of this revision. |
| Authenticated replay | The live read, denied write and escalation passed 3/3. The wrong trust pin reduced coverage to 2/3 and blocked acceptance. Replaying the pinned inventory after changing the read input on disk still passed 3/3. | That is the declared three-decision inventory. Production incident completeness, independent key custody and counterfactual decisions need separate evidence. |
| Runtime comparisons | Main engine stdout matched Node 26.15.0 and Bun 1.4.5 on nine probes. Five reached four-backend consensus. The extracted core failed two `toSorted` and two typed-array probes with `expected function, got undefined`. | With core omitted, three multiline cases still lacked structured values for consensus. Preserve that distinction. The separate lockstep result of 8/8 covers parser fixtures. Neither result measures speed. |
| Test262 | Six packaged vectors passed. A first-40-file sample on the pinned checkout ran 72 variants through the hybrid lane, 62 passed, 10 failed, none waived, timed out or crashed. Only 14 variants matched the checked-in ES2020 file list and all 14 passed. | The other 58 included all ten failures. A separate set of 12 in-list strict probes passed 11. The Proxy case failed at the host's explicit `$262.createRealm` refusal. There is no full-suite percentage here. |
| Release evidence | Of 28 claims, 13 are labeled observed, eight targets and seven hypotheses. Development mode warned and returned 0. Release mode returned 1 with 13 provisional rows. Strict drift returned 1. | The evidence was 5–11 days old, inside all age limits. Repair coverage, test selection and locks under ADR-0012. Advancing timestamps does nothing for these failures. |
| Raw JavaScript workloads | With two warm-ups and 30 samples, the harness found equivalent behavior and measured outputs on 34/35. Both external runtimes measured all 35. The local CLI stopped on `memory-allocation-pressure`. | Only four cases met the joint admission checks. Both denominators were degraded. This run cannot establish a speed ratio. |
| Promotion decisions | The FE-CLAIM-010 gate reported `STAY_TARGET` with `missing_score`. The 016–021 gate reported `STAY_HYPOTHESIS`, accepting artifacts for 016 and 017 only. | These are reads of the existing evidence. No §14 campaign, theorem build, hardware run or red-team campaign was performed. |

### Vision checklist and route to acceptance

The numbers follow [the plan](../plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md)
§13 in order. Short issue names use the five prefixes in section 1.
Working means exercised on the specified executable. Partial means an
implementation or a bounded demonstration exists. Unproven means the
required deployment or measurement has yet to be demonstrated.

| §13 | Status and evidence | What changes the decision |
| --- | --- | --- |
| 1–2. Native execution and product use | **Working on the probes, partial in the product.** The Rust parser, lowering pipeline and interpreter execute directly. The sibling at `503b61991` enables `engine` by default but requests the engine dependency without its defaults. | `9vouw.15`, `g2vrp.25`, `ls9oh.20–21` must run the same package through the real product feature graph, check effects and denials against the CLI and show migration and revocation. Keep one canonical implementation of each semantic operation. |
| 3, 8–9. Monitoring, compromise and containment | **Partial.** Real host-effect hooks and deny receipts exist in `execution_orchestrator.rs`. A successful denial cannot establish either production target. | `kbhh6.3–4` reconcile static effects and runtime actions. `bd-0lim8` needs the current ten-scenario v2 campaign and linked Rust verdict. Require stable repeats and `min(B_node, B_bun) / max(F, 1) ≥ 10` on distinct compromised scenarios. `tu32j.10.10` measures threshold crossing to effective enforcement under load, median ≤250 ms, with missed actions and tails visible. |
| 4–5. Reproducible claims and release reliability | **Blocked.** The release-mode claim check failed and the published installation differs from the checkout. | `ls9oh.3–6/.18–19/.22–23/.36` and `kbhh6.1–2/.5–6` must agree on one candidate, including negative controls. Re-run the exact `bd-15w28` regression and workspace gates on that revision. |
| 6. ES2020 | **Partial.** Runner selection, manifest membership and executed variants differ. A refusal exists in `test262_harness.rs:31–32`. | `kbhh6.7–8` and `tu32j.13–19` must reconcile the full profile, semantics and independent references. Require 100% of applicable cases and zero unwaived semantic failures. Separately report the conformance roadmap's MUST coverage and MUST pass rate, both ≥95%. |
| 7. Extension throughput | **Unproven.** No qualifying score. `aot_entrygraph_compiler.rs` hashes compilation inputs. Its simulated output cannot execute. ADR-0010 still records `implementation_authorized=false`. | `ls9oh.9–10/.32–33`, `kbhh6.13–16`, `g2vrp.16–17` separate interpreter work, authorized native work and §14 publication. Keep the native decision with the owner. |
| 10. Replay | **Working for the inventory, unproven for incidents.** | `ls9oh.1–2/.11–12/.17` independently enumerate high-severity incidents, authenticate captured code, policy, model, effects and randomness, replay every item, then vary only policy and verify both outcomes. |
| 11–14. Context, evidence, lifecycle and lab | **Partial.** Default integration uses kernel, decision and evidence crates. `sibling-lab` is opt-in. Feature presence cannot establish propagation of one budget or safe shutdown. | `g2vrp.12/.21/.23`, `ls9oh.24–25/.28–31` follow live work through request, drain and finalize across start, reload, suspend, terminate, quarantine and revoke. Inject cancellation and epoch changes, replay failing schedules and reconcile effects with signed decisions. |
| 15–17. Sibling integrations | **Partial.** Cargo wires opt-in FTUI, default SQLModel/FrankenSQLite and FastAPI Core. The adapter inventory lists four raw and six typed stores. | `g2vrp.13/.21/.23`, `ls9oh.26–27` must exercise live terminal rendering, restart and conflict behavior for all ten stores and authorized requests across the five service families with actual providers. |
| 18–19, 23. Production features and adoption | **Unproven.** A demo, feature catalog or local rerun cannot establish adoption. | `bd-three-feature-floor-owner-2fjbh`, `bd-2501.1/.2` require three production differentiators, two independent external benchmark reproductions and evidence of outside use of the standard. Count these separately. |
| 20, 22, 24–25. Fleet, reputation, attestation and learning | **Unproven in deployment.** `anti_entropy.rs` supplies reconciliation primitives. `tee_live_quote.rs` distinguishes simulation. | `tu32j.24/.25`, `bd-twz2`, `bd-1rju` need partition and recovery drills, reduced first-compromise windows, independent verification of fresh bindings on ≥95% of high-impact receipts and continuous improvement over local-only learning with zero budget overruns. Hardware work remains deferred. |
| 21, 36–37. Default optimization and specialization | **Partial.** Translation and receipt machinery exist. The six-claim promotion is withheld. | `bd-bbs2p`, `kbhh6.9–12`, `tu32j.10` must run one high-impact family by default with equivalence, signed proof, transform and rollback links for every activation. Compare throughput and tails with ambient authority at equal semantics. Reject a bad proof and demonstrate fallback. |
| 26–27. Governance and shared contracts | **Partial.** The portfolio audit ledger is optional at construction. The version runner can skip dependency and core changes. | `ls9oh.13–14` must reconcile all automatic and human decisions including overrides. Require a real version and fault matrix at release, retaining deterministic failure reproducers. |
| 28–32. Least authority and escrow | **Unproven in production.** `capability_witness.rs` indexes receipts and `plas_release_gate.rs` checks replay links. | `bd-11ua`, `ls9oh.20–21/.24–25` must measure ≥90% signed cohort coverage, ≤1.10 over-privilege, ≥70% less manual authoring and ≤0.5% benign false denial after burn-in. Reconcile every emergency decision with expiry, rationale and replay. |
| 33–35. Confinement | **Partial.** Label propagation and declassification machinery exist. Documentation and example receipts do not certify every path. | `ls9oh.7–8`, `g2vrp.11` exercise real source and sink locations, block unapproved flows, verify signed provenance on ≥99% of decisions and independently check confinement on published incident and benchmark inputs. |
| 38–39. Native replacement and GA | **Unproven.** `self_replacement.rs` can verify lineage. Default slot resolution still needs independent evidence. | `ls9oh.15–16`, `tu32j.26` enumerate required slots independently, remove access to optional delegates in the test environment and require zero mandatory ones. Verify signed differential, security, performance and rollback evidence for every promoted slot. |

### Reproducing the disputed results

The disk preflight reported 15.5 GiB available against a 20 GiB minimum.
These are SHA-256 identities of the tested bytes. No build provenance was
inferred from a filename or the revision written by a surrounding script.

| Input | SHA-256 |
| --- | --- |
| Published Linux archive | `5be29592ad68fd33900300b7234b5c118075683a0aa08a94d8f6282fd3d41311` |
| Local `target/release/frankenctl` | `e362861903114c6c313ae347685dbd2c34570d2ae12d075403052b557e4dc369` |
| Local release lockstep runner | `ae999cee0002e2fc8516af5a2f7e7a1a9efd687140c8aa760e41eed1ebab5ea0` |
| Standalone debug Test262 runner | `5c3e1efb2390411dcaf0dc121580fb74a6267ffa3351e7133b509783bba5d437` |
| Original replay inventory | `562d8d95ba29e6df7974585fbcdf4186f05db15cbae14a6b2e22e2300cc52d47` |

Use a unique output directory per invocation. New signatures, paths and
timestamps may differ. Compare the authenticated decisions and inputs.

1. Run `scripts/e2e/readme_cli_workflow_smoke.sh` and
   `scripts/run_replay_coverage_metric_gate.sh ci` with `FRANKENCTL_BIN`
   set to the candidate. Pin the resulting inventory digest and repeat
   `pass` on that inventory. Compare `oracle run --engines franken,core,node,bun`
   on the seven JS blocks at README lines 3179–3430, `const n = 6 * 7; console.log(n);`
   and `const z = -0; console.log(z, 0, "" + z, 1 / z, z === 0);`.
   Check every bundle with `oracle report`. Preserve the exact stdout and
   the semantic verdict as different observations.
2. Verify Test262 tree `d0c1b4555b03dd404873fd6422a4b5da00136500` with
   `scripts/lib/test262_pinned_tree.sh`. Run the runner with one worker
   first on the vectors, then with `--suite-path` and `--sample-count 40`.
   Join the case logs to `test262_es2020_normative_manifest_v1.json` by
   removing only the trailing `#strict` for file membership. Keep the
   variant for scoring. The sampled failures belonged to
   `AbstractModuleSource` and `AggregateError`.
3. For each directory below, take its first listed file and run
   `--single-test-id '<file>#strict'` on the same suite. This deliberately
   selected sample tests breadth. It is not representative.

   - Under `language/` use `expressions/optional-chaining`, `statements/for-of`,
     `expressions/coalesce`, `expressions/class`, `statements/try`, `statements/const`.
   - Under `built-ins/` use `Map/prototype/set`, `Array/prototype/map`,
     `RegExp/prototype/exec`, `Promise/resolve`, `Proxy`, `BigInt`.
   - The failing case was `built-ins/Proxy/apply/arguments-realm.js#strict`.
     A text search found `$262.createRealm(` in 156 listed files. That
     is a count of references, not a projected failure count. Six included
     `Promise/withResolvers` files use the feature tag `promise-with-resolvers`
     while the generator excludes `Promise.withResolvers`. Review edition
     membership independently before changing the denominator.
4. Compare `built-ins/Array/S15.4.1_A1.2_T1.js#strict` alone with the
   72-variant run using `scripts/run_test262_ratchet_gate.sh` on both
   evidence JSONL files. Both carry `test262-928351e6c22c` and identical
   pin and profile hashes, as did the packaged run. Forward comparison
   passed with 61 gains even though the larger run was blocked. Reverse
   comparison reported 61 regressions and 71 missing. The ratchet checks
   loss of passes. Release admission must separately verify selection,
   lane, full terminal coverage and absence of unwaived failures.
5. Compare `scripts/run_claim_to_proof_matrix_gate.sh ci` and `release`,
   `python3 scripts/check_evidence_drift.py --fail-on-drift` and
   `DSR_RECERT_REPORT_OUT=<fresh-path> bash scripts/run_dsr_claim_recert.sh --all --verify-only`.
   Four claims (001, 003, 013, 025) lacked supported test selection,
   seven (002, 004, 006, 007, 015, 022, 024) had unbound locks, 008 had
   a primary fingerprint mismatch and 009 had covered-source changes.
   The read-only command exited 0 with 13 `unchanged` actions and 13
   absent recorded roots. Lines 117–155 compute the need to update but
   only change the action in write mode. Both /dsr configurations still
   run strict drift separately. The registered copy here had 16 checks
   versus 28 tracked. Neither a schema validation nor an audit exit code
   establishes that the release check ran successfully.
6. With `VERSION_MATRIX_ARTIFACT_ROOT` set to a fresh directory, run
   `bash scripts/run_version_matrix_lane.sh ci` setting
   `SHARED_BOUNDARY_CHANGED_FILES` to each of `Cargo.lock`,
   `crates/franken-engine/Cargo.toml` and `crates/franken-core/src/lib.rs`
   separately. Inspect `gate_required`, `outcome` and `commands` in the
   manifest. This tests the path selector, without claiming to have built
   any version combination.
7. Run `frankenctl differential-oracle perf --manifest benchmarks/runtime_comparison/manifest.json --warmup 2 --samples 30`
   with fresh `--out` and `--events` paths. The local binary requested
   object 100,001 at 8,878,236 bytes against caps of 100,000 objects
   and 67,108,864 bytes. The two-sample diagnostic failed at the same
   point. The manifest declares a 524,288-object envelope and the reviewed
   source reads it at `differential_oracle_perf.rs:2793–2794`. Verify
   the loaded limits on newly built bytes before inferring a source bug.
   The longer run admitted 10 cases for Node and five for Bun. Both
   denominators reported asymmetric lifecycles. Engine instances were
   fresh while external runtimes retained realm and JIT state. The local
   Node and Bun versions also differed from pins 22.13.1 and 1.1.43.
   The SHA-256 of this diagnostic report was
   `6f4970c6695239d57321f6b666766b27d297e194f6bf924301a9fcb54f82ac0b`.

### What the original queue missed

Before these changes the tracker held 5,314 records. Of those, 344 were
open, 148 in progress, one blocked, 270 deferred and 4,551 closed.
Completing the 492 open and in-progress records alone would leave gaps.
The 259 deferred BRIDGE children include hardware-dependent work. Two
future claims point to deferred owners. FE-CLAIM-004-TEE points to
`tu32j.25.14` and 023 to the superseded `g2vrp.4`. Coordinate the latter
with `tu32j.1.7` and `kbhh6.5` before changing the claim mapping. No review
can supply owner approval, access to hardware or outside adoption.

The review added eight open tasks and extended 23 existing records. No
previous dependencies were removed. The three new tasks ready to start
are `kbhh6.20`, `kbhh6.24` and `kbhh6.26`. The updated graph had zero
active cycles, with three archived cycles among closed records.

One separate check remains red. `python3 scripts/gen_bridge_closeout_manifest.py --check`
returned 1. Comparing the generator inputs from the reviewed commit and
the updated tracker showed identical IDs, titles, statuses and children
across the 466 reachable BRIDGE nodes. Against the **historical manifest**,
269 `status_at_gen` values differ, including 259 transitions to deferred.
This changes the content hash. Preserve the frozen file. In `kbhh6.17–18`
test determinism with identical inputs and check live closure obligations
independently, including denials for removed children or missing evidence.

The following are **gaps in active ownership**. Each has historical or
component work. The missing part is the path from an input to an observable
decision. The new children extend `bd-rc-2026-12-14-bridge-kbhh6`.

| Consumer | Evidence of the missing behavior | Implementation and independent check |
| --- | --- | --- |
| Shared contract suite | `run_version_matrix_lane.sh:412–415` varies an environment variable that has no reader in `crates/`. `tests/version_matrix_lane.rs` exercises a sample specification. | `.20` executes distinct supported sibling pairs and real degraded and fault behavior. `.21` verifies loaded versions, complete coverage and minimized replay independently. |
| Release admission | Neither inspected /dsr config invokes the version runner. Each of three path-only CI probes skipped with exit 0 and zero commands. `bd-1999` closed on script implementation. | `.22` covers the full admitted-base to candidate diff, including core, manifests and locks. `.23` consumes `.21` and `.22` and checks actual /dsr decisions with a multi-commit change, an unrelated change and a known incompatibility. |
| Extension scheduler | `scheduler_lane.rs` provides dispatch primitives. The other `submit_for_extension` calls found in runtime source were tests. Demo 13 exercises resource controllers. | `.24` binds real work and cleanup to per-extension quotas. `.25` checks starvation, receipt replay and p99 under contention, including cancelled and refused requests. |
| Defensive calibration | Demo 19 checks fixture shape. The tournament consumes a simulated payoff matrix. `guardplane_calibration.rs` supplies the calibration cycle. The external comparator in `bd-0lim8` answers a different question. | `.26` feeds verified observations into shadow recommendations and regression replay. `.27` verifies two cycles, held-out decisions, restart, refusal and rollback. Changes to live policy still require the existing authorization. |

### Execution order

1. **Establish the candidate.** In parallel, qualify extracted binaries
   outside the source tree, repair claim verification, bind Test262
   selection and start the three implementation paths `.20/.24/.26`.
   Run the shared-contract verification and release wiring after `.20`.
   Feed `.23/.25/.27` to `kbhh6.19` alongside its original nine checks.
   Hold publication if any required command, result, target or signer is
   missing. Keep the existing four BRIDGE re-entry gates unchanged.
2. **Measure equivalent work.** For G0–G2 freeze Tier R as reference,
   reconcile outputs, exceptions, effect classes, capabilities, labels and
   replay across Tier I and external references, and separate cold, warm
   and steady runs. The 35-case raw suite measures interpreter behavior.
   The §14 claim needs all five extension families at S, M and L against
   both live incumbents in the same invocation. Score each baseline as
   `exp(sum(w_i * ln(throughput_FE / throughput_B)))` with predeclared
   positive normalized weights. Require both scores ≥3, no inequivalent
   cells, and report errors, p50/p95/p99, allocation and peak memory.
   A faster self-comparison is maintenance.
3. **Qualify deployment.** For G3–G6 respect the native-code decision,
   demonstrate deoptimization and conservative recovery, and freeze the
   applicable profile before the full campaign. Keep hardware, regional
   propagation and local enforcement measurements separate. For G7–G8
   require an independently replayable candidate and outside reproductions.
   An adverse result stays visible and blocks only the affected claim.

For §3.2, README lines 1875–1891 identify eight compiled demo paths
(`02/05/06/13/14/16/17/20`), one in-memory mesh (`07`) and four fixture
checks (`09/15/18/19`). This describes the demo contracts. Only the probes
above were exercised here. In particular `scripts/e2e/run_all_canonical_demos_offline.sh`
labels 19 a simulation while the example itself says fixture. Resolve that
disagreement in `kbhh6.17–18`. Count a skipped binary separately.

### What qualifies as progress beyond the demos

Keep the remaining §9F experiments tied to the same executable consumers.
The installed migration test (`ls9oh.20–21`) should change just a dependency,
capability schema or policy and show which signed package nodes from
`tu32j.23.4` were invalidated. For the authenticated host channel
(`ls9oh.24–25`), measure actual payload copies and outstanding credits
under backpressure. For experiment selection (`kbhh6.13–14`), compare the
ranked opportunity with one measured change on held-out workloads and
record a loss if it misses. For the safety twin (`ls9oh.30–31`), freeze
the forecast before the result, score against actual decisions and show
the safe recommendation under high uncertainty.

The critical path depends on which claim is being evaluated. Improving the
interpreter cannot cure a stale receipt. Waiting for native-code authority
need not delay validation of the interpreter. Rebuild with the pinned
toolchain on remote workers after the disk preflight succeeds. Run the
workspace checks and tests, rerun these controls on the extracted /dsr
candidate and have a second verifier cite the exact revision and loaded
bytes. The review changed no promotion state, release authorization or
deferred status.

## 1. Historical Work-Graph Snapshot (`.beads/issues.jsonl`, 2026-12-14)

- **Total issues:** `5,234` (`4,547` closed, `357` open, `59` in_progress, `270` deferred, `1` blocked)
- **Active dependency cycles:** `0` (`br dep cycles` clean)

| Epic ID | Status | Children (Live Breakdown) | Primary Scope & Non-Duplication Boundary |
| --- | --- | --- | --- |
| `bd-performance-conformance-bridge-tu32j` | `open` | `465` (`195` open, `10` closed, `1` in_progress, `259` deferred) | Long-horizon Node/Bun parity, full ES2020 Test262, and fleet/TEE evidence tracks (`BRIDGE-2026`). |
| `bd-rc-2026-11-11-epic-g2vrp` | `open` | `25` (`11` closed, `10` open, `3` in_progress, `1` deferred) | Nov 2026 build/gate remediation. Deferred `.4` (`/dsr` CI) is superseded by `kbhh6.5`. |
| `bd-9vouw` | `open` | `538` (`472` closed, `33` open, `33` in_progress) | Core JS/TS/React/Node correctness and runtime security hardening; `.11` (`ADR-0010` owner ceremony) feeds `kbhh6.15`. |
| `bd-rc-1212-ls9oh` | `open` | `36` (`10` in_progress, `26` open) | Installed-CLI qualification & incident replay; `.5` (5 helper paths) is extended to full 21-site portability + skew guard by `kbhh6.1`; `.18/.22` truth-oracle alignment feeds `kbhh6.5`. |
| `bd-rc-2026-12-14-bridge-kbhh6` | `open` | `19` (`2` in_progress, `17` open) | Dec 2026 Reality-Check Bridge closing the 8 verified high-leverage gaps without duplicating closed work. |

## 2. Pillar Ownership & Deduplication Map

| `kbhh6` Pillar | Supersedes / Integrates With | Intended deliverable as of December 14 |
| --- | --- | --- |
| **P1 (`.5/.6`)** `/dsr` CI & 13/13 Fresh Truth Oracle | Supersedes deferred `g2vrp.4`; integrates `ls9oh.18/.22`, `bd-15w28` | `scripts/dsr/franken_engine.yaml`, `claim_evidence_ledger.rs` M6 cone Merkle verifier, `frankenctl claims evaluate-matrix`, `docs/dsr/GITHUB_ACTIONS_RETIREMENT_APPROVAL.md` |
| **P2 (`.7/.8`)** Test262 YAML 1.2 + `ConformanceEval` + Ratchet | Integrates `tu32j.13.1` | `test262_harness.rs` YAML 1.2 escapes, crate-private `ConformanceEvalToken`, `test262_es2020_normative_manifest_v1.json` (`33,472` ES2020 tests), `scripts/run_test262_ratchet_gate.sh` |
| **P3 (`.3/.4`)** M1 `check`/`run` Soundness & Exit-3 | Integrates `bd-9vouw.7`, `FE-CLAIM-012` | `authority_footprint.rs` (`FE-CAP-0001`/`0002`), `lowering_pipeline.rs` dynamic codegen aliases, shared `CliExitDisposition` exit `3`, 50-vector integration suite |
| **P4 (`.1/.2`)** Workspace Portability & Sibling Skew Guard | Extends `ls9oh.5` (5 sites -> all 21 prod sites across 16 files) | `workspace_locator.rs`, `FE-PORTABILITY-0001` static ban, `FRANKENENGINE_BUILD_FINGERPRINT` + `SiblingBinarySkewError` |
| **P5a (`.13/.14`)** Tier-I De-Regression, 35/35 Heap Envelope, M3 GRO | Integrates `tu32j` perf lanes | Markov deopt hysteresis, Tarjan-SCC AARA hoisting, manifest `resource_envelope`, `perf_eprocess_gate.rs` |
| **P5b (`.15/.16`)** `ADR-0010` Kit, Tier-B OSR, Real Tier-A `.rco` | Integrates `bd-9vouw.11` | `scripts/sign_adr_0010_owner_approval.sh`, live Tier-B S1 OSR, real persisted `.rco` snapshots |
| **P6 (`.9/.10`)** M5 `QF_BV` SMT Verifier & 6/6 Track-G | Integrates `bd-bbs2p`, `bd-cixqu.7.13` | `optimization_proof_carriers.rs` M5 `QF_BV`+IFC+capability verifier, `scripts/run_track_g_full_proof_bundle.sh` (`1/6 -> 6/6` proven) |
| **P7 (`.11/.12`)** M4 Conformal + BOCPD Shadow Graduation | Integrates shadow daemon tracks | `shadow_promotion_controller.rs`, `frankenctl shadow burn-in` |
| **P8 (`.17/.18`)** Offline Prebuilt Demos & Crosswalk | Eliminates `GITHUB_ACTIONS=true` demo leaks | `examples/*/{demo,verify}.sh` prebuilt-first, `scripts/e2e/run_all_canonical_demos_offline.sh` (`<15s` offline), this crosswalk |

## 3. Gated `BRIDGE-2026` (`tu32j`) Un-Deferral Criteria

The `259` deferred `bd-performance-conformance-bridge-tu32j.*` tasks remain deferred until ALL four prerequisite gates pass at a single revision:
1. **Packaging & Portability Gate (`kbhh6.1/.2` closed):** Relocated `frankenctl` + sibling binaries pass `--build-fingerprint` skew checks with `0` production `CARGO_MANIFEST_DIR` sites.
2. **Constitutional `/dsr` Truth Gate (`kbhh6.5/.6` closed):** `dsr repos validate` clean (`workflow: null`) and M6 covered-cone verifier passes with `0` tampered locks.
3. **Test262 Monotonic Ratchet Gate (`kbhh6.7/.8` closed):** Packaged `frankenctl test test262` passes `6/6`, 53k-file `pyyaml` differential audit reports `0` discrepancies, and `run_test262_ratchet_gate.sh` guards the ES2020 pass set.
4. **Same-Invocation Incumbent Perf Baseline (`kbhh6.13/.14` closed):** `35/35` benchmarks execute exact-match against live Node and Bun in the same invocation with zero Tier-I regressions (`<1.0x` vs Tier-R).

Once Gates 1–4 pass, un-defer `tu32j` children strictly in wave order (ES2020 conformance slices -> Tier-B native codegen -> fleet/TEE hardware runs), never reopening deferred tasks speculatively.
