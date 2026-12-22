# FrankenEngine release readiness and overlapping work

- **Consumer:** `scripts/e2e/p8_offline_demos_and_graph_audit.sh` and operators triaging `br ready` across overlapping 2026 reality-check epics.
- **Defect Class Justifying This Crosswalk:** Five concurrent reality-check / bridge epics (`tu32j`, `g2vrp`, `9vouw`, `ls9oh`, `kbhh6`) overlapped on CI migration, CLI portability, claim recertification, and Tier-I/B performance, while `259` `BRIDGE` child tasks were deferred without explicit re-entry gates.
- **Deletion Condition:** Delete once `bd-rc-2026-12-14-bridge-kbhh6` closes and the superseded epics (`g2vrp`, `ls9oh`, `9vouw`) are consolidated or closed in `.beads/issues.jsonl`.

## Where the project stands on 2026-12-21

**The vision is not delivered yet. Two of 39 success criteria work, one of them
only because it has nothing to test.** Sixteen are partial, ten are
library or simulation only, and eleven are unproven. The engine itself is real. It runs ordinary JavaScript,
refuses undeclared host access and replays its decisions.

Three facts matter most.

1. **The sandbox leaks protected data.** It refuses to send a file's contents
   directly. It lets the same contents out when they steer what the program does,
   or when the engine drops their label, as it does for the key in a `for-in`
   loop. Any sandbox with both file-read and network grants is affected (`.63`).
2. **Ordinary code runs about 50 times slower than Node.** The 35 programs used
   for tuning run about 5 times slower. The target is 3 times faster than Node and Bun.
3. **Most conformance work cannot start.** 70 of 80 open tasks wait behind
   deferred ones. Splitting one dependency, and moving one test clause to the
   native-code task that can satisfy it, removed the owner's signature from the
   path of 36 (`.67`).

Short names such as `.63` mean `bd-rc-2026-12-14-bridge-kbhh6.63`.

The checks used an existing 0.3.0 build. Low disk space prevented a fresh build,
a full test run and a Test262 run. A reviewer repeated the leak and signed-record
probes on the same build and corrected several statements here. Nobody has
repeated the speed measurements.

| Question | Answer |
| --- | --- |
| What works? | Native parsing and execution, capability refusals, direct-flow refusals, signed decisions and strict replay of the paths tested. 55 of 72 repository programs matched Node. |
| What does not? | Indirect data flows, approval of a release, quarantine across runs on installed builds, native compilation, and everything that needs a fleet or hardware attestation. |
| What blocks it? | The leak needs engineering only. Speed needs a native tier, which needs the owner's ADR-0010 signature. Conformance needs deferred work restarted. Criteria 19 and 23 need people outside the project. |
| Would finishing every open task be enough? | No. 272 deferred tasks are outside that set and block 171 of the live ones. The 3x target may be out of reach even then. `.57` measures that first. |
| Which goals had no owner? | Indirect flows, operator approval, correct records for every ending, and equal features in every installer. `.63` to `.66` now own them. |

### The first milestone

One real job, run from an installed build on a machine without the source tree:

> An agent script reads a private file. An operator approves sending one value to
> one service. The value is sent once and every other attempt is refused. A quarantined package
> stays refused after a restart and under another name. Every ending has
> the right signed record and replays offline.

It needs `.58`, `.63`, `.64`, `.65` and `.66`. It needs no native code, fleet or owner
signature. It is now an acceptance item of `.19`.

### Order of work

| Order | Work | Reason | Change course when |
| --- | --- | --- | --- |
| 1 | `.63` stop indirect leaks | The sandbox's main promise fails today | Too many honest programs are refused: add precision before release |
| 1 | `.67` protect source text separately | Frees conformance work from the signature | Nothing needs to be stored on disk: the task shrinks to limits, cleanup and logs |
| 1 | `.57` step 1, the best possible speed ratio | Decides whether a native tier can reach 3x | The limit is below 3x: ask the owner to change FE-CLAIM-010 first |
| 2 | `.66`, then `.58` | Quarantine must survive a restart | |
| 2 | `.64`, `.60` | Fix what counts as containment before measuring it | |
| 3 | `.65`, then the milestone | An approval is worthless next to a leak | A step needs the source tree or a mock |
| 4 | `.59` then `bd-0lim8`; `.55` with `.56` | Measure a corrected product | |

The four gates in section 3 still decide when deferred work restarts. After them,
finishing `tu32j.2.1`, `.2.2`, `.2.3`, `.3.1–3.6` and `.22.1` frees 114 of
the 171 blocked tasks, including all 70 in conformance. None of the ten needs a signature.

### Numbers that limit what may be claimed

- **After `.63`, some leakage remains.** Going quiet is visible. A run that makes n sends
  can still reveal log2(n+1) bits, about 6.4 of the 84 bits tested. That limit holds
  only if the fix covers every way a value can steer a program. Today all 84 get out,
  and a program can ignore a refused request and carry on.
- **Ten attack scenarios cannot support "10x safer".** With no compromise they support
  2.9x at 95% confidence on each rate. 10x needs at least 32 scenarios.
- **A false-denial rate of 0.5%** needs at least 598 harmless operations with none denied.
- **The speed on ordinary programs is 0.0206x Node**, with a 95% range of
  0.0119x to 0.0351x over programs. Judge changes on the same programs before and after.

### Milestone gates and phase exits

Gates are from plan §18.12 and exits from §9.

| Gate | Status | Evidence | Owner |
| --- | --- | --- | --- |
| G0 truth | Partial | Tools measure cold, warm and tiers separately. Both speed runs were marked degraded. | `ls9oh.9–10`, `.7`, `.54` |
| G1 one semantic core | Partial | On 12-18 the extracted core failed four array probes that the engine passed. | `g2vrp.25`, `tu32j.2`, `tu32j.3` |
| G2 fast interpreter | Partial | Tier I is 3.13x Tier R on 16 ordinary programs, not 10x. It gains nothing on Map, closure and allocation code. | `.55` |
| G3 baseline compiler | Not started | No native code runs. The gap to Node is 5x on tuned programs and 49x on ordinary ones. | `bd-9vouw.11`, `.15` |
| G4 optimizing compiler, G5 hardware | Not started | | deferred `tu32j.8`, later tracks |
| G6 conformance | Partial | 82.5% reported, 100% required. | `.7`, `tu32j.13–18` |
| G7 speed claim, G8 outside reruns | Not started | The §14 suite has no runnable programs. | `ls9oh.33`, `tu32j.26` |
| Phase A native core | Not met | Conformance is incomplete. | as G6 |
| Phase B secure runtime | Not met | The leak, no valid attack campaign, no latency measurement, no lab run. | `.63`, `bd-0lim8`, `tu32j.10.10` |
| Phase C performance | Not met | See G2 to G4. | |
| Phase D Node and Bun surface | Partial | The product runs on this engine. Its compatibility threshold is unmet. | `franken_node` |
| Phase E hardening | Not met | No canary or fleet fault drill has run. | `tu32j.24` |

### README promises

| Promise | Status | Owner of the gap |
| --- | --- | --- |
| Native execution with no engine bindings | Working | |
| Undeclared host access is refused | Working in every probe tried | |
| Replay of decisions | Partial | `.64` |
| Signed evidence for every containment decision | Partial | `.64` |
| Data does not leave without approval | Fails for indirect flows and dropped labels | `.63`, `.65` |
| Quarantine that lasts | Only with `--state-db` in a full build | `.58`, `.66` |
| Budget overruns go through the guardplane | Not connected. An overrun ends the run. | `.24`, `.68` |
| Calibration watch, native add-on gates, shadow advice | Library code no command reaches | `.68`, `.11` |
| Acceptance ledger in diagnostics | Compiled for tests only | `ls9oh.13`, `.68` |

## Release decision on 2026-12-18

**Hold the candidate.** An operator can run a real Rust interpreter and
replay a bounded set of decisions. We cannot yet certify a complete ES2020
implementation, production containment, or a throughput advantage. The
strongest immediate reason to hold is reproducible even without a build.
The release matrix rejects every currently observed claim.

Of the 39 success criteria in §13, **one worked in the tested scope,
22 were partial and 16 remained unproven** at that date. The counts for
December 21 are in the section above. Both count goals with different
scopes and importance. Neither is a completion percentage.
The installed interpreter is useful now. The most urgent new finding
is that the IFC corpus can stay green when a source becomes an
unconditional throw.

Start with [the execution queue](#execution-order) and
[the paired execution checks](#paired-execution-and-resource-limits), or inspect
[each criterion](#vision-checklist-and-route-to-acceptance),
[the IFC controls](#missing-checks-found-by-tracing-the-consumers) and
[the expected Test262 variants](#denominators-and-failure-tests).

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

Each row follows one bullet of [§13](../plans/PLAN_TO_CREATE_FRANKEN_ENGINE.md#13-program-success-criteria)
in order. Module names refer to Rust sources under `crates/franken-engine/src`
unless qualified. Section 1 expands the short issue names. The first
assessment used `8e8cff072`. The expanded review used
`9faa296b296eee1747c461d26a77d49fa92c492e`, with identical runtime sources.

Rows marked *12-21* were checked again on 2026-12-21 at `127ea8a3b`. Short names
such as `.63` there mean `bd-rc-2026-12-14-bridge-kbhh6.63`.

**Working** requires execution in the stated scope. **Partial** means only
part of the required behavior is present. **Stub** means the code exists as a
library, simulation or template that no shipped command reaches. **Unproven** means the required
measurement or deployment has no qualifying result here. **Wrong approach**
identifies a specific check unable to establish the property it reports.
A failing diagnostic on unidentified build inputs cannot establish regression.

**Queue** judges the open and in-progress work at the second snapshot.
**Yes** means it specifies the remaining work, subject to prerequisites.
**Part** means some requirement still depends on deferred work, external
action or a missing check. **No** means no active owner for the named
outcome. An owner is a route to evidence, never evidence itself.

**Impact / size** is a prioritization judgment. C means critical to a
release or core claim (31 goals), M a major program gap (eight).
No entire program goal is minor. S is a focused fix, M one component,
L a cross-component change and XL a campaign or cross-system rollout.
These are scope estimates, independent of tracker priority and elapsed
time. The underlying queue specified the remaining work for 21 goals,
partly covered 17 and had only deferred ownership for one.

| §13 | Goal and current evidence | Queue | Impact / size | Owner, prerequisites and decisive test |
| --- | --- | --- | --- | --- |
| 1 | **Working** for native baseline execution. Both named lane configurations route through Rust `LaneRouter` and `InterpreterCore`. Published compile through strict replay returned 42. | Yes | C / S | `ls9oh.36`, `9vouw.15` check AST → IR → witness hashes. Rerun both configurations without donor binaries and reject a broken link. This says nothing about a native compiler. |
| 2 | **Partial** product composition. Sibling `503b61991` enables engine by default but disables dependency defaults. The separate core disagreed on three scripts below. *12-21:* The product runs a small CommonJS program on this engine by default. Its README reports 78.93% compatibility for its `balanced` profile. | Part | C / L | `g2vrp.25`, `ls9oh.20–21` run one actual pack under the installed product feature graph and CLI. Compare effects, exceptions, denial, revoke and restart. Identify the loaded implementation before attributing a core result to the product. |
| 3 | **Partial** containment. `execution_orchestrator` mediates selected host effects. Example 06 denied a read. The decision demo selected quarantine. *12-21:* Quarantine follows an id the caller types (`.58`). Using over 70% of the budget is reported as `sandbox` (`.60`). | Yes | C / L | `.58`, `.60`, `.63` added. `kbhh6.3–4/.24–27`, `ls9oh.24–25` compare predicted effects, signed actions and attempted post-quarantine effects under a real workload. Assert the barrier survives restart. |
| 4 | **Partial** reproducibility. `claim_evidence_ledger` and drift checks exist. Release rejected 13/13 observed rows. | Yes | C / L | `ls9oh.3–4/.18–19/.22–23` → `kbhh6.5–6` bind selection, locks, environment and recorded decision to identical bytes. Change one covered source and require rejection by every consumer. |
| 5 | **Partial** release reliability. Helpers are absent from the archive and registered /dsr checks differ from source. *12-21:* `install.sh` builds without persistence, so `--state-db` is refused. | Yes | C / L | `.66` added. `ls9oh.5–6/.17`, `kbhh6.1–2/.19` exercise relocated installation, skew, full pinned workspace gates and the exact `bd-15w28` regression. Require clean failures on incomplete installs. |
| 6 | **Partial** ES2020. `test262_harness` refuses realm creation. The profile reproduces but includes disputed tags. Two semantic checks fail before testing behavior. *12-21:* Another agent reports 82.5% of the pinned Test262 set. Of 80 open conformance tasks, 70 wait behind deferred ones. | Part | C / XL | `.67` added. `kbhh6.7–8`, `tu32j.13–19` compare exact variants to two references, require 100% applicable coverage, zero unwaived semantic failures, aggregate and weakest view. Separately repair donor mapping and both MUST metrics below. |
| 7 | **Unproven** throughput. `differential_oracle_perf` admitted four joint cases. `aot_entrygraph_compiler` hashes compilation inputs. ADR-0010 still withholds implementation authority. *12-21:* Measured below target: 0.2035x Node and 0.1251x Bun on 35 tuned programs, 0.0206x and 0.0118x on 16 ordinary ones. | Part | C / XL | `.55–57` added. `ls9oh.9–10/.32–33`, `kbhh6.13–16`, `g2vrp.16–17` separate interpreter, authorized native execution and §14 publication. Require both live scores ≥3 with all 15 cells equivalent. |
| 8 | **Unproven** compromise reduction. The red-team gate lacks a qualifying live comparison here. *12-21:* All 21 scenario scripts are refused before they run, six only for how they print. | Yes | C / XL | `.59` added. `bd-0lim8` requires all ten v2 scenarios, stable repeats and linked Rust verdict. On distinct compromised scenarios require `min(B_node, B_bun) / max(F, 1) ≥ 10`. Report attempts, misses and controls by platform. |
| 9 | **Unproven** enforcement latency. `containment_latency_metric_gate` requires measured input. A recommendation timestamp is insufficient. *12-21:* Guest errors are signed as security actions, so counts from the ledger are wrong. | Part | C / L | `.64` added. `tu32j.10.10` needs deferred `.3.4` and `.20.2`. Measure threshold crossing to effective enforcement under defined load. Require median ≤250 ms, retain missed actions, tails and clock uncertainty. `kbhh6.25` tests contention separately. |
| 10 | **Partial** incident replay. Three declared decisions replayed. A wrong pin admitted only two. *12-21:* Module graphs, sandbox files and fetches, denials and budget stops also replayed. A refusal before execution leaves no replayable record. | Yes | C / L | `.64` added. `ls9oh.1–2/.11–12/.17` independently enumerate high-severity decisions and incidents. Re-execute 100% with fixed code, policy, model, effects and randomness. Change only policy and verify both outcomes. |
| 11 | **Partial** canonical context. `control_plane` and the shared epoch types exist. Full identity and budget propagation remain unverified. *12-21:* Builds without the sibling features compile local copies of the shared types. | Yes | C / L | `.66` added. `g2vrp.12/.23` check nominal type identity and one inherited capability and budget through cancellation, nested calls and remote retry. Reject substituted context. |
| 12 | **Partial** decision evidence. `safety_decision_router` and `evidence_ledger` supply contracts and signatures for selected paths. *12-21:* Cancellation, a refused quarantined extension, a failure after a process spawn and every refusal before the interpreter starts sign nothing. | Yes | C / L | `.64` added. `ls9oh.13–14/.24–25` enumerate actions independently and join each to a verified decision, epoch and ledger entry. Include unsigned overrides, unavailable ledger and replay after crash. |
| 13 | **Partial** lifecycle. `extension_host_lifecycle` models transitions. No complete deployed trace here. *12-21:* No live reload path exists, and nothing registers work to drain. | Yes | C / L | `.57` added. `g2vrp.23`, `ls9oh.24–25/.28–29` drive start, reload, suspend, terminate, quarantine and revoke through request → drain → finalize. Cancel at each cut and check leases, duplicate effects and recovery. |
| 14 | **Stub** deterministic lab. `frankenlab_release_gate` exists and `sibling-lab` is opt-in. *12-21:* No release step runs a lab scenario. `frankenlab_*` modules imitate the lab locally. | Yes | C / M | `g2vrp.23`, `kbhh6.5–6` require real lab runs for security-critical scenarios. Reproduce the failing schedule from its seed. A disabled or missing lab cannot satisfy release. |
| 15 | **Partial** terminal integration. `frankentui_adapter` describes views, FTUI is optional. *12-21:* No release build enables the terminal feature. | Yes | M / M | `g2vrp.21/.23` exercise the linked renderer through a terminal on real replay and triage data. Verify resize, keyboard cancellation, noninteractive output and terminal restoration. |
| 16 | **Partial** persistence. `storage_adapter` lists four raw and six typed stores. `checkpoint_frontier` shows an in-memory backend. *12-21:* The default store is in memory. Installer builds have no durable one. | Yes | C / L | `.66` added. `g2vrp.13/.23`, `ls9oh.24–25` prove actual provider use for all ten, conflict and restart behavior, typed rejection and a durable authoritative frontier across process loss. |
| 17 | **Stub** service integration. FastAPI Core is wired. Wiring cannot establish that all providers serve durable data. *12-21:* The service template has no caller and the engine has no endpoint. | Yes | M / L | `ls9oh.26–27` run the five ADR-0002 families against real providers. Test denied requests, authorized writes, read-back after restart and benchmark provenance. |
| 18 | **Unproven** production differentiators. FE-CLAIM-014 names IFC, replay and compromise reduction. The third remains targeted. | Part | M / XL | `bd-three-feature-floor-owner-2fjbh` needs three independently verified production features, operator instructions and results on the same supported product. Changing a claim's scope cannot satisfy this floor. |
| 19 | **Unproven** independent benchmark reproduction. The local harness supplies no outside reruns. | Part | M / XL | `bd-2501.2`, `tu32j.26` require neutral tooling, datasets and two independent third parties reproducing the core benchmark. Verify identities, raw measurements, disagreements and recomputed scores. |
| 20 | **Stub** fleet convergence. `anti_entropy` supports reconciliation. The three-instance simulation reports 640 ms revocation spread. *12-21:* Only a simulation in one process has run. | Part | C / XL | `tu32j.24.1–7` run authenticated partition, loss, rejoin and recovery on real nodes. Check every published percentile and stale-node behavior. Keep the simulation separate from observed SLOs. |
| 21 | **Stub** default proof optimization. Translation validation exists. Track G withheld promotion. *12-21:* No live run activates a specialization. The code needs a non-default feature. | Part | C / XL | `.61` added. `bd-bbs2p`, `kbhh6.9–12`, `tu32j.10` prove default activation on a high-impact family in an ordinary install. Reject a bad proof, revoke authority mid-run and demonstrate deterministic fallback. |
| 22 | **Stub** reputation benefit. `reputation` provides scoring. A first-compromise comparator needs deployed transport. *12-21:* No binary uses the scoring library. | Part | M / XL | `bd-twz2` after `tu32j.24.2` measures first-compromise windows on matched exposures with and without sharing. Retain false positives, latency and censored cases. No incidents means insufficient evidence. |
| 23 | **Unproven** standard adoption. An in-tree verifier or local replication does not establish outside use. | Part | M / XL | `bd-2501.3` after `tu32j.20.4` needs a versioned open tool and independently evidenced use in an external participant's evaluation. Separate adoption from two solicited reruns. |
| 24 | **Stub** attestation coverage. `tee_live_quote` distinguishes simulation. The hardware track is deferred. *12-21:* Quotes are simulated and a run report has no attestation field. | No | C / XL | `tu32j.25`, including `.25.14`, needs real supported hardware, independent trust roots and fresh bindings on ≥95% of all high-impact receipts. Count expired, missing and unverifiable receipts against coverage. |
| 25 | **Stub** private learning. `fleet_privacy_budget` and `dp` supply components. Continuous operation needs real transport. *12-21:* No binary uses the learning library. | Part | C / XL | `bd-1rju` after `tu32j.24.2` compares with local-only learning on held-out calibration and drift. Require zero budget overruns across restart, retry and dropout. |
| 26 | **Stub** governance. `portfolio_governor` allows construction without its audit ledger. *12-21:* Other modules use only its ledger types. No command makes a governor decision. | Yes | C / L | `ls9oh.13–14` reconcile 100% of automatic, human and override promote, hold and kill decisions with signed history. Force ledger failure and verify recovery before promotion. |
| 27 | **Partial** conformance lab. The version selector skipped three shared input classes. The sample specification cannot prove loaded versions. | Yes | C / L | `kbhh6.20–23` require the entire candidate diff, actual supported pairs, fault tests and deterministic reproductions for every failure. A known incompatibility must block /dsr admission. |
| 28 | **Partial** signed witnesses. `capability_witness` indexes receipts. A clean published install lacks the witness topic. *12-21:* The operator commands end at Promoted, while `run --witness` accepts only Active. | Yes | C / L | `bd-11ua`, `ls9oh.20–21` freeze targeted cohorts before onboarding. Require valid enforced signatures for ≥90% in production. Count unsupported, expired and absent witnesses. |
| 29 | **Unproven** over-privilege. `plas_benchmark_bundle` needs independently measured required sets. *12-21:* The ratio is computed from numbers the caller supplies. | Yes | C / L | `bd-11ua` compare synthesized grants to empirical requirements on the same cohorts. Require ratio ≤1.10. Report empty sets explicitly and separately fail unauthorized grants. |
| 30 | **Unproven** policy authoring benefit. `onboard` produces proposals. No paired time study here. | Yes | M / L | `bd-11ua`, `ls9oh.21` measure complete authoring and correction time on matched packs against manual setup. Require ≥70% reduction with unchanged security gates. |
| 31 | **Unproven** false denials. `plas_burn_in_gate` needs an eligible benign cohort. | Yes | C / L | `bd-11ua` freeze burn-in and benign labels independently. Require ≤0.5% false denials on the full post-burn-in set. Report dropped work and false allows. |
| 32 | **Stub** escrow. The extension host exposes a grant path. Its live linkage needs verification. *12-21:* The grant gateway and emergency grants are library code with no live caller. | Yes | C / L | `ls9oh.24–25`, `bd-11ua` require 100% of emergency decisions including denials to carry expiry, rationale, signed receipt and replay. Expiry during a retry must prevent a new effect. |
| 33 | **Partial** confinement. Labels and rejection paths exist. **Wrong approach** for live proof in `conformance_harness`, which reads the fixture's answer. *12-21:* **Fails for indirect flows.** Protected file contents reached a permitted network service by steering the program, and as plain text where the engine drops the label. | Part | C / L | `.63` added. `ls9oh.7–8`, `g2vrp.11` and the IFC work below exercise real sources, callbacks, host sinks and enforcement. No unauthorized sink effect is acceptable even when a receipt exists. |
| 34 | **Partial** declassification. `declassification_pipeline` supports decisions. Stored expected answers cannot verify signatures. *12-21:* The CLI cannot approve a release. The runtime receipt check is never configured, and it would not compare the value or destination. | Part | C / L | `.65` added. `ls9oh.7–8` reconcile ≥99% valid signed, replay-linked source and sink provenance over independently counted decisions. Refuse unapproved flows independently of the percentage. |
| 35 | **Partial** machine verification. E8 certificates can remain uncertified. *12-21:* A computation with no output can be certified. No command lets an outsider check a certificate's claims. | Part | C / L | `ls9oh.7–8` run a clean independent verifier on published incident and benchmark inputs. Reject omitted sinks, changed source spans and invalid signers. Retain unsupported scope. |
| 36 | **Unproven** specialization performance. `specialization_perf_release_gate` needs equivalent live ambient runs. | Part | M / XL | `tu32j.10`, `kbhh6.13–14` pair ambient and specialized runs at equal authority and semantics. Require measured throughput or tail improvement and report memory, the other performance metric and fallback cost. |
| 37 | **Stub** specialization receipts. `proof_specialization_linkage` models proof, transformation and rollback. *12-21:* No specialization is ever activated. | Part | C / L | `tu32j.10.6`, `kbhh6.9–10` independently count activations and verify all signed links. Missing proof, changed transform or lost rollback token must prevent use. |
| 38 | **Unproven** replacement lineage. `self_replacement` can verify lineage. Default resolution needs separate evidence. *12-21:* Nothing has been replaced, so there is nothing to sign. | Yes | C / L | `ls9oh.15–16` independently enumerate promoted slots and verify signed differential, security, performance and rollback artifacts for every replacement. Challenge stale receipts. |
| 39 | **Working** GA default. Slot declarations cannot establish zero mandatory delegates. *12-21:* True because no delegate exists. It proves nothing about replacement. | Part | C / XL | `ls9oh.15–16`, `tu32j.26` resolve every required slot from an extracted candidate with optional delegates unavailable. Require zero mandatory delegates and fail a deliberately incomplete install. |

### Missing checks found by tracing the consumers

Three requirements had no active task covering the full behavior at
`9faa296b2`. Searches included titles, descriptions, notes, acceptance
criteria and the relevant closed work. These are parts of goals 6 and
33–35. Goal 24 has a deferred owner, so retain that owner.

| Missing obligation | What was actually exercised | Work required |
| --- | --- | --- |
| Live IFC release results (critical, L) | `franken_ifc_conformance_runner` passed 100 benign, 80 exfiltration and 30 declassification assets. There are 210 IDs, eight fixture hashes, eight distinct source strings and three expected output hashes. `conformance_harness.rs:1044–1071` assigns a seeded duration, discards adapted source and reads `observed_output`. `scripts/run_ifc_release_gate.sh:163–222` consumes the resulting counters. | Keep fixture integrity checks. Run executable, policy-bound inputs through actual lowering, enforcement and effect capture. Derive outcomes and timings independently of the stored strings. Have another process verify sink effects, decisions, signatures, completeness and rejection. |
| Donor semantics (major, L) | `bd-3u5` delivered a spec. Both `scripts/run_donor_extraction_scope_suite.sh ci` and `scripts/run_semantic_donor_spec_suite.sh ci` exit 1 at the missing root plan, with `FE-DONOR-SCOPE-0003` and `FE-SEM-DONOR-0003`. The native synthesis suite uses the canonical path and passes. The semantic suite checks literals and two example schemas. | Repair paths and retain negative schema checks. Resolve every required semantic ID to live cases, reference files and replayable fixtures. Check epoch requirements natively. Missing or inapplicable JS evidence must stay explicit. |
| Joint MUST result (major, L) | `bd-u2n6w` closed on a roadmap. `python3 scripts/test262_compliance_report.py --json <fresh-path>` found 173 tags in nine harnesses across 54 sections, including 149 MUST, nine SHOULD and 15 unresolved. Its filename filter skips `module_import_export_grammar_conformance.rs` with 11 MIE-MUST IDs. The 400-character search can cross case boundaries. The threshold display uses overall runner counts. | Bind clause inventory, harness IDs and terminal outcomes without nearby-text inference. Report both roadmap thresholds, reveal unresolved clauses and fill uncovered areas with executed assertions. Preserve the separate full Test262 gate. |

For a negative control, run `target/release/franken_ifc_conformance_runner`
with `--manifest` and separate `--output-root` paths. In a private copy
of `tests/conformance/ifc_corpus/ifc_conformance_assets.json` under the
engine crate, point all unmodified inputs at their original files.
Give only `ifc-benign-001` a private fixture. Compare the unmodified
control with three one-variable experiments, each starting from the original.

| Change | Result |
| --- | --- |
| Unmodified | Exit 0, 210 passed |
| Source changed to `throw new Error("audit sentinel");` and copy's fixture hash recomputed | Exit 0, 210 passed |
| Only stored observation changed to `outcome:deny evidence:none` and copy's hash recomputed | Exit 1, one failed case |
| Throwing source with original hash | Exit 1, fixture hash mismatch |

The hash and answer comparisons work. Counting this as live enforcement
would be proof-class inflation. This experiment establishes a limitation
of the test. It does not show that the engine allowed a forbidden effect.
No checked-in fixture, expected result or gate was changed.

### Installed behavior and semantic acceptance

On Linux, `frankenctl.rs:2427–2510` dispatches 23 functional command
families beyond help and version. The dispatcher includes a real
`execute_evidence_init` path. Calling `help <family>` from a separate
directory resolved 21/23 in the published CLI and 23/23 on both local
CLIs. The two missing topics were `witness` and `evidence`. Help checks
discovery. The execution evidence is narrower.

| Exercised path | Result and boundary |
| --- | --- |
| `onboard` and `diff-behavior` | On all three executables, compare `console.log(42);` to itself, a copy, a local CommonJS `fs.readFileSync`, pure multiplication and an unresolved static import. Diff exits were 0, 0, 1, 0, 1. The read added `fs:read` with a site. Missing import changed complete to bounded. These are static signals. Use the original two-module cases in `ls9oh.34` for regression closure. |
| `run` and `oracle` | One targeted script for each of the 26 script IDs in [the semantic catalog](../SEMANTIC_DONOR_SPEC.md). Node and Bun agreed on 26. The published CLI matched their console messages on 25. Both local CLIs matched on 26. Equal console text establishes only that observation. |
| Four-engine evaluation | `oracle run --engines franken,core,node,bun` and a subsequent `oracle report` agreed on all 26 exit classes. Ten consensus, three divergent, 13 insufficient. Of the latter, five had a failed core backend (EQL-001, ERR-002, FUN-002, OBJ-002, REG-001). Eight had matching multiline text without a sufficient comparison. Preserve these distinctions in `tu32j.19.2`. |
| Module mode | All three CLIs rejected an absent import with no guest console output. Node and Bun ran the cycle below and printed b3 then a3. The CLIs refused on flow labels. Both local builds identified a TopSecret ceiling above Internal. Check a permitted cycle and a denied flow separately under `tu32j.18.1`. Never lower the policy to make a cycle pass. |
| Native epoch contracts | `security_epoch_integration.rs` tests validity windows and persisted values. `checkpoint_frontier.rs:267–300` supplies a persistence trait and in-memory implementation. Require a real fresh-process restart and independent floor under `ls9oh.24–25`. The two SEC entries were inspected only. A JS test cannot substitute for that evidence. |

The semantic cases are diagnostic inputs, one per ID, with no inference
about all edge cases. Reproduce the differences by running each script
separately. Compare the ordered `console_output` messages in `run` and
the status and stdout of every backend, preserving exceptions and exits.

| ID | Input | Difference |
| --- | --- | --- |
| ASY-001 | `async function f(){console.log(await {then(r){console.log("then");r(5);}});}f();console.log("sync");` | Published CLI printed sync then the object. References and both local CLIs printed sync, then, 5. |
| LEX-001 | `let a=1;try{console.log(a);let a=2;}catch(e){console.log(e.name);}` | Core printed undefined instead of ReferenceError. |
| NUM-001 | `try{BigInt(1.5);}catch(e){console.log(e.name);}` | Core printed TypeError instead of RangeError. |
| JSN-004 | `console.log(JSON.stringify({a:1,b:2},["a"]));` | Core retained b. Neither correct filtering nor explicit unsupported behavior occurred. |
| MOD-002 | `a.mjs` contains `import {b} from "./b.mjs";export function a(){return 2;}console.log("a"+b);` and `b.mjs` contains `import {a} from "./a.mjs";export const b=a()+1;console.log("b"+b);` | Use `run --goal module` on a.mjs. Compare linking, execution order and policy independently. |

For the other command families, keep the limits visible. Compile, verify,
replay, check, claims, Test262, React and the differential perf path have
the bounded results above. Witness issuance, configured authority,
agent sandbox sessions, standalone explain and doctor, benchmark publication,
gates, reports, synth, orchestrate and runtime diagnostics need the
installed positive and adverse cases in `ls9oh.5–6`. Inspect the actual
module loaded by each child. Command dispatch alone cannot establish
correct helper discovery or production execution.

The second local CLI was `target_track_g/debug/frankenctl`, SHA-256
`2a27e04627d559cd9c05ffd753071447dace3c8909d56a68956c02a53d30490a`.
The IFC runner was `target/release/franken_ifc_conformance_runner`,
`4ac8ed890009a53be303330c90f24652a53b9a501d1e5abbfda0ecde4d2c0a4e`.
The release decision demo returned quarantine. The separate in-memory
mesh reported 640 ms revocation spread and 90 ms checkpoint spread
within its simulated one-second bound. Neither measures deployed latency.

### Denominators and failure tests

The pinned Test262 tree has 53,449 JavaScript files. Rebuilding with
`scripts/build_test262_es2020_manifest.py` to an isolated path gave zero
YAML parse failures and matched the original manifest byte for byte
(SHA-256 `a45b965fd25c6f40c4db11e9e9edf4243cd16b9891ba3dc00c2d0677d54e36ed`).
Independently parsing each selected file's frontmatter with PyYAML
`CSafeLoader` and applying the pinned `INTERPRETING.md` strict-mode rule
gave the following expected workload before any edition corrections.

| Mode | Files | Expected executions |
| --- | ---: | ---: |
| Both sloppy and strict | 30,788 | 61,576 |
| noStrict | 1,637 | 1,637 |
| onlyStrict | 579 | 579 |
| module | 463 | 463 |
| raw | 5 | 5 |
| Total | 33,472 | 64,260 |

These are expected variants, **not executions**. Overlapping file counts
include 6,047 using includes, 3,857 async and negative expectations at
parse (3,269), resolution (23) and runtime (26). Test each phase and
constructor. Comparing lowercased feature names with punctuation removed
flagged 12 `promise-try` and six `promise-with-resolvers` files against
the exclusion names `Promise.try` and `Promise.withResolvers`. All 18
expand twice. Also review `import-defer` (218 files), `upsert` (64),
`await-dictionary` (37) and `immutable-arraybuffer` (12). Name similarity
is a review aid. It cannot authorize exclusions.

**The metadata audit failed on the available runner.** At `b6be78afa`
the pin `d0c1b4555b03dd404873fd6422a4b5da00136500` contained
53,449 JS files under `test/`, including 275 `_FIXTURE` files.
The metadata denominator is **53,174**, distinct from the ES2020
selection and the historical 47,157. The extractor takes the suite root
as its argument and streams JSONL to stdout.

Run `python3 scripts/audit_test262_yaml_differential.py --runner-bin target_track_g/debug/franken_test262_runner --suite-root "$SUITE"`
with `SUITE` set to the verified pin. The debug executable with SHA-256
`5c3e1efb2390411dcaf0dc121580fb74a6267ffa3351e7133b509783bba5d437`
returned all 53,174 IDs. The audit exited 1 with 53,174 discrepant rows
and zero parser errors, invalid rows or missing IDs. A second extraction
found that every row omitted both `source_sha256` and `esid`. The
remaining fields matched the Python comparison. The checked-in
`run_extract_metadata_jsonl` already emits both fields. The binary's build
revision was unknown. Have `.7–8` repeat the complete audit on the
identified installed helper. Preserve the requirement for zero discrepancies.

Use four independent cross-checks to prevent misleading aggregates.

1. For `tu32j.13.6/.13.13` compare **multisets** keyed by pin, path,
   source and harness hashes, variant, environment and lane. Compare
   expected to terminal records in both directions. Replace one passing
   ID with a duplicate to prove equal totals cannot conceal loss. Require
   zero unwaived semantic failures, a reported floor for the weakest
   view, and explicit host applicability decisions before FE-CLAIM-026.
2. For the roadmap, compute tagged MUST coverage and tagged MUST pass
   rate with integer comparisons `20 × numerator ≥ 19 × denominator`
   on nonempty validated sets. Report distinct requirement coverage too.
   If 1,847 survives verification, 1,755 are needed. Do not infer the
   actual deficit from 149 text matches. First reconcile module, strict,
   unresolved and duplicate rows. Extend live tests for abstract operations,
   syntax, iteration, modules, jobs, objects and builtins based on real
   missing requirements. Keep SHOULD separate.
3. For IFC, independently reconcile expected actions and actual effects
   by run, extension, decision and sink. Prove a blocked write left the
   sink unchanged and its authorized twin changed it exactly once.
   A missing observation is unknown. Never infer a denial from silence.
   The existing IFC release script also runs separate runtime guard
   tests at lines 48–61. The fixture finding applies to its corpus metrics.
4. For performance, pair log ratios within the same machine, invocation,
   workload seed and lifecycle. Resample whole matched blocks for
   uncertainty, retaining both baselines and fixed cell weights. Keep
   cold and warm separate. Reject a missing, repeated or inequivalent
   cell before computing any score. For containment, report detection,
   enforcement and missed actions on the same independent event list.
   Never substitute a short demo, simulated time or an estimate for a
   measured result.

For the claim check, run `claims explain` for all 28 IDs, first with
the drift report for the reviewed revision and its verified SHA-256,
then without it. The release CLI gave 13 fail-closed decisions (exit 2)
and 15 non-promotable decisions (exit 1) each time. The 13 recorded
observations belonged to closed issues. For 006 the correct pin reported
drifted. The absent report and deliberately wrong pin both reported
unknown. Exit status alone hides this distinction. Preserve it in the
operator message and offline receipt.

### Reproducing the disputed results

The disk preflight reported 15.5 GiB available in the first review and
10.4 GiB at the final check against a 20 GiB minimum.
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

### When P1 can report success

At `0677b47b8` the P1 smoke script accepted three failed controls.
All used the same checkout, the installed `dsr` and fresh output
directories. The two executables below both reported version 0.3.0.
Their build revisions were unverified.

| `FRANKENCTL_BIN` | Direct CLI result | Old P1 summary |
| --- | --- | --- |
| `target_track_g/debug/frankenctl` (SHA-256 prefix `2a27e04627d5`) | Exit 2 with `FAIL_CLOSED_TAMPER`, zero fresh claims and a failed ledger check | PASS, four passed |
| `target/release/frankenctl` (prefix `e36286190311`) | Exit 2, unknown subcommand | PASS, three passed and one skipped |
| Absent file | No evaluation | PASS, only three checks |

Use `OUT_DIR=<fresh-directory> FRANKENCTL_BIN=<path> bash scripts/e2e/p1_dsr_and_claim_matrix_smoke.sh`.
Inspect all four events, stderr and process exit. The corrected consumer
requires the installed build and check list to match the tracked /dsr
definition, checks the preserved inventory by name, and reconciles the
dry run with the actual CLI report. A failed command, omitted row,
duplicate, unverified ledger or mismatched root blocks P1. The synthetic
acceptance cases in `scripts/tests/test_claim_to_proof_matrix_gate.py`
only test report handling. Real qualification still requires `.5–6`.

The CLI with the evaluator reported eleven primary fingerprint
mismatches, one directory read error (`FE-CLAIM-006`) and one missing
recorded root (`009`). Its `FAIL_CLOSED_TAMPER` label describes a
verification failure. Intent is unknown. The standalone prebuilt
`target/debug/franken_claim_evidence_ledger verify` also exited 1.
It found 28 leaves in both ledgers and different roots. Investigate the
receipts and build inputs before any authorized regeneration.

**The two environment inputs differ.** For `009` the recertification
driver and evaluator hashed ten files. The driver uses 12 hex digits
derived from OS, architecture and toolchain text. The Rust CLI defaults
to the build fingerprint. Supplying the driver's `env_digest` through
`--env-digest` made the independently recomputed roots agree for `009`.
The release verdict still failed. Keep this override diagnostic only.

**Seal only the final bytes.** The current producer binds the exact lock
under `manifest.outputs.repro_lock_sha256` with the `sha256:` prefix.
The Rust cone reader checks a separate optional top-level field.
Replaying the recertification driver's final field additions in memory
on the stored `009` bytes invalidated both schema seals and the nested
lock binding. No producer or write-mode recertification ran. In `.5–6`
derive the paths and recipe from the re-executed lock, preserve the
directory fingerprint rules and validate the final sealed pair through
the independent readers. Preserve strict drift and the release matrix.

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

### Which work can actually proceed

At `9faa296b2`, the tracker held 5,322 records, with 352 open, 148 in
progress, one blocked, 270 deferred and 4,551 closed. Finishing the 500
open and in-progress records alone cannot deliver the vision. Even that
hypothetical ignores prerequisites. **57 open records depend directly on
deferred work and 171 depend on it transitively, including those 57.**
None of the 67 results of `br ready --limit 0 --json` intersected the 171.

To reproduce, take each non-closed record's `blocks` links to non-closed
prerequisites. Start with all deferred IDs and add dependents until no
more appear. The successive additions were 57, 58, 30, 24 and 2. Count
distinct open dependents for each seed separately. `tu32j.2.1` (semantic
ownership) reaches 151, `.2.2` (drift detection) 144 and `.3.1` (workload
contracts) 133. The sets overlap. Parent and related links do not count.
Check readiness separately before claiming any of these tasks.

| Decision | Eligible work now or after listed inputs | What must wait |
| --- | --- | --- |
| Candidate identity | Finish the in-progress `kbhh6.1` with `ls9oh.5`. Test extraction, actual installed helpers and fingerprint mismatch under `ls9oh.6` and `kbhh6.2`. | Do not accept release results from a workspace fallback, an override or two different builds. |
| Claim truth | Finish `ls9oh.3/.18/.22` in parallel. Reconcile their independent results in `kbhh6.6` after `.5`. Keep release blocked on the actual reasons. | Evidence tied to stale bytes, missing selection or an unverified environment needs a new measurement. All 13 observed rows name closed owners. |
| Conformance | Complete `tu32j.13.1`, then exact classifications and selection under `.13.3/.13.6`. Join variant accounting at `.13.13` and reference validation at `.13.7`. Run candidate controls in `kbhh6.7–8`. | Full qualification at `tu32j.13.8` reaches deferred work. `.14.1` needs `.2.2`. The builtins and module campaigns must retain that prerequisite. |
| Measurement | Finish `ls9oh.9–10` on symmetric processes and prove `kbhh6.13–14` with the actual candidate, including losses. | `g2vrp.16–17` and category publication reach deferred contracts. Do not make their completion a condition of starting interpreter diagnosis. |
| After section 3 | Verify all four prerequisites at one revision. Process already deferred prerequisites in dependency order within their authorized wave, including ownership, measurement and verification inputs. | No blanket reactivation. `tu32j.24.2` precedes `bd-twz2` and `bd-1rju`. `tu32j.20.4` precedes `bd-2501.2/.3`. ADR authority, hardware, independent operators and external adoption remain separate. |

**Additional plan obligations.** For §15, `ls9oh.20–21` must test an
attested registry install, signed audit export, policy update, revocation
and rollback through the real product. A case study needs an actual
participating operator and permission. For §16 use `bd-2501.1` for four
reproducible technical reports with specifications, proof limits, incident
and adversarial datasets, failures and measured results. Use `bd-2501.2`
for external replication of at least two distinct high-impact claims and
`bd-2501.3` for adoption of at least one open tool. Two parties repeating
one benchmark satisfy neither the distinct-claims count nor adoption.

`target/release/franken-architecture-inventory --check` also returned 1.
Its read-only `--stdout` comparison found 938 vs 927 source modules,
634 vs 631 public exports and 63 vs 62 gate files. `tu32j.1.11` owns
reconciliation after validating the generator on the same revision. Keep
the historical inventory intact pending review. Module counts measure
inventory drift only.

### Execution order

At `0677b47b8` the epic had 54 direct children. Following only blocking
edges from `.19` reached 47 other children and six outside prerequisites.
Keep `.34–37` for language promotion and the deferred `.51–52` experiments
separate from that prerequisite path. Reconcile all six before claiming
the epic complete. The original 19 tasks alone cannot establish closure.

**At `f0adf7549`** there were 5,332 records, 362 open,
148 in progress, one blocked, 270 deferred and 4,551 closed. Ten new
tasks and 39 extended records preserve prior statuses and dependencies.
The second pass added these paths under `bd-rc-2026-12-14-bridge-kbhh6`.

| Start | Independent check | Consumer and stopping condition |
| --- | --- | --- |
| `.28` execute the IFC corpus through the real host | `.29` reproduce source, observation, policy and integrity controls | `.19` requires the observed effects and signed decisions. Block on an unseen sink or a fixture substituted for execution. |
| `.30` restore donor validation and map all 30 entries | `.31` runs the cases independently and needs `ls9oh.25` for durable restart | `.19` requires actual results and explicit unresolved mappings. A schema-only run cannot qualify. |
| `.32` bind requirements to actual outcomes | `.33` recompute both measures and challenge the denominator | `.19` requires accurate reporting including adverse results. A correct red report establishes measurement only. |
| After `.32`, `.34` extends existing harnesses and `.36` covers missing families | `.35` verifies `.34` and `.33`. `.37` joins `.35` and `.36`. | `.37` checks both MUST thresholds. Language qualification also requires the independent full-profile gate. Do not make the entire campaign a prerequisite to packaging. |

`br ready --limit 0 --json` returned 70 tasks including `.20`, `.24`,
`.26`, `.28`, `.30` and `.32`. Start `.28` first for the misleading
IFC signal. The other five can proceed in parallel where ownership
allows. `bv --robot-plan` singled out the already in-progress
`tu32j.13.1` because three tasks depend on it. The forecast starts on
deferred `tu32j.3.1` with average confidence about 0.45. No delivery
date follows from that forecast. The final graph has zero active cycles.

1. **Establish the candidate.** In parallel, qualify extracted binaries
   outside the source tree, repair claim verification, bind Test262
   selection and start the six eligible tasks listed above.
   Run the shared-contract verification and release wiring after `.20`.
   Feed `.23/.25/.27/.29/.31/.33` to `kbhh6.19` alongside its original checks.
   Hold publication if any required command, result, target or signer is
   missing. Keep the existing four BRIDGE re-entry gates unchanged.
2. **Measure equivalent work.** For G0–G2 freeze Tier R as a dispatch reference,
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
Example 17 delegates to 22. Check the shared declassification verifier
once and exercise the real sink independently. The audited guest path
uses a fixed `declassify.audit` sentinel with absent, approved and
tampered receipts. Separate those executions from the Rust scenarios
and illustrative JavaScript when evaluating `.39`.

### Offline demo coverage and graph membership

The P8 runner at `b6be78afa` declares ten fixed demos and adds 02 only
when the prebuilt binary passes an mtime check. Even with 02, it lists
**eight of the 13 README obligations**. Demos 13, 14, 16, 17 and 20
are absent. Keep 12, 23 and 26 as additional checks. The combined set
has 16 IDs. Verify the actual prebuilt command for each required path.
In particular, 20 runs a checkpoint integration test and several paths
currently need a build tool. These counts describe the scripts only.

The P8 parent sets `OUT_DIR` but its child reads `OFFLINE_DEMOS_OUT_DIR`.
It discards the child's stdout and can record a pass without checking
the child summary. Demos 23 and 26 clear fixed output directories.
In `.17–18` isolate every attempt, preserve prior files and require a
matching summary and event for every ID. Check build-tool launches
independently. A literal `cargo` command can ignore the `CARGO` variable.

P8 checks for five root names. Its work description also references
`bd-cixqu` and `bd-rc-2026-12-10-epic-jjbob`. For `.17–18` reconcile
the union by following `parent-child` edges independently of blockers.
At `b6be78afa` these seven roots had 1,418 unique descendants excluding
the roots, including 313 open, 62 in progress, 262 deferred and 781 closed.

| Root | Direct children | All descendants | Non-closed descendants |
| --- | ---: | ---: | ---: |
| `bd-cixqu` | 49 | 273 | 4 |
| `bd-9vouw` | 545 | 546 | 69 |
| `bd-rc-2026-11-11-epic-g2vrp` | 25 | 25 | 14 |
| `bd-rc-2026-12-10-epic-jjbob` | 19 | 19 | 5 |
| `bd-performance-conformance-bridge-tu32j` | 27 | 465 | 455 |
| `bd-rc-2026-12-14-bridge-kbhh6` | 54 | 54 | 54 |
| `bd-rc-1212-ls9oh` | 36 | 36 | 36 |

Searching by `bd-9vouw.` alone finds 538 descendants. The eight with
independent IDs remain in scope. Keep the historical five-root table
below separate. Membership alone gives no execution or closure credit.

### Paired execution and resource limits

**Start `kbhh6.38` alongside `.28`.** One checks what a receiver can
observe, the other executes the IFC cases. A replay can faithfully
reproduce a policy violation or a failed execution. The release consumer
needs the original outcome and all effects up to that point.

At `ea9c02521` the 210 IFC assets had **58 distinct rows after removing
only `asset_id`**. The 100 benign, 80 exfiltration and 30 declassification
rows reduced to 20, 26 and 12 respectively. That measures duplicated
metadata. Actual behavior remains unknown. Ninety benign IDs use the same
read, hash and log pseudocode. Ten read a public-looking file despite
protected source metadata. All 30 declassification cases send to the
network in the pseudocode, while the named sinks vary. In `.28–29`
review and verify the actual executable binding, source label, flow and
receiver for each ID before scoring. Preserve unresolved IDs. In `.40`
630 is an upper bound on the base A/B/A runs. Account for justified
public controls separately.

Make the release scripts use the exact attempt and independent receiver.
Second-resolution directory names can collide. A prior complete report
can be displayed for a new incomplete attempt even when the script
preserves the failing exit. Challenge both cases, a remote success with
missing artifacts and absent counters that `read_ifc_summary_metrics`
can default to zero. Verify the actual case set at the consumer.

At `f0adf7549` the local 0.3.0 CLI had SHA-256
`e362861903114c6c313ae347685dbd2c34570d2ae12d075403052b557e4dc369`.
Its build revision was unverified. In isolated sandbox roots, each of six
programs read synthetic `message.txt` values A, B and A again. All 18 strict
replays completed. Ordered console records distinguished all five
deliberately different pairs. Joining lines distinguished four and counting
console entries distinguished three. One message containing a newline rendered
like two separate messages. The constant control stayed equal.

The next experiment kept even the ordered console records identical.
Run this script under `frankenctl agent-sandbox` with only builtin and
file-read grants. Vary `--instruction-budget` with a fresh root per input.

```js
const s=require('fs').readFileSync('message.txt','utf8');console.log('same');if(s==='B'){let x=0;for(let i=0;i<3;i++){x+=i;}}
```

| Instruction budget on the tested binary | A and repeated A | B |
| --- | --- | --- |
| 32 | Exhausted | Exhausted |
| 33, 34, 44, 55 | Completed | Exhausted |
| 56, 57, default | Completed | Completed |

At 44, A exited 0 after 33 instructions. B exited 2 with
`BudgetExhausted` after 44. Both had logged `same` once. The successful
report stored its events at `replay.console_output`. The committed failure
stored them at `replay_input.execution.console_output`. All 24 executions
of this program and nine constant-cost or JSON alias controls replayed
strictly, including seven expected failures. Default capture was marked
lossy. Pins came from the runs themselves, which tests local consistency
only. Recalibrate the limits on fresh builds. Harmless test bytes do not
establish a runtime `Public` label, a protected-input leak or a security
guarantee.

**The original control has a second observable difference.** At the
default budget, A completed with `undefined` and B with `3`. A receiver
with access to the result could distinguish them despite the same log.
Keep that control for `.41`. For `.43` append a space, `0;` and a
newline after the loop's closing brace. Both successful runs now return
`0` and still log `same`. At the default budget A/B/A executed
34/54/34 instructions. At 44 the exits were still 0/2/0.

The additional program ran A/B/A at the default and at
33, 34, 35, 44, 53, 54 and 55 instructions. All 24 strict replays
completed, including seven expected budget failures. The two sets
total 57 runs with 14 expected failures. Input bytes and host roots
vary across these synthetic runs. No protected-flow inference follows.

The repeat checked all 57 signed file reads and matched successful
console output to `replay.replay_input.unsigned_execution_content`.
For a committed failure, inspect `replay_input.execution` including the
error and prefix. The replay counters here count randomness events.
They stayed zero even with a read and a log. Check the explicit outer
success and committed failure drop counts. The signed inner success
object `UnsignedExecutionContent` intentionally omits a zero count.
Accept that representation only under the matching schema with an
authenticated input, explicit outer zero and independent reconciliation.
Hold any required observation with a missing outer count, an inconsistent
count or a dropped entry.
The installed sandbox generated its own signing authority. `.53` must
carry the configured signer through both outcomes before `.39` can
authenticate the producer against an independently provisioned pin.

**A signed display string can hide a type difference.** On the same
CLI, keep the file read above and replace everything after it with
`console.log('same');const x=s==='B'?'3':3;x;`. A/B/A logged `same`
once at instruction 25. Each signed `execution_value` was the string
`"3"` and each IR4 outcome was `Completed`. Total instructions were
37/38/37. A separate program logging `typeof x` after the assignment
printed `number`, `string`, `number`. All six strict replays completed.
These synthetic inputs expose a limit of the display field. The
transcripts differ and the second program cannot authenticate a type
for the first one.

For `.38`, `.41` and `.45–46` specify which receiver sees a typed
value, displayed text or neither. `UnsignedExecutionContent` in
`frankenctl.rs` carries a string. `EvalOutcome` in `lib.rs` has
`completion_type`, `value_wtf16` and `completion_label`. Bind the
required information before display conversion. A `typeof` tag alone
cannot distinguish null from an object or recover exact string units.
Keep a typed comparison unresolved when only display evidence exists.

| Work under `bd-rc-2026-12-14-bridge-kbhh6` | Decision |
| --- | --- |
| `.39–41` use `.28`, `.38`, `.53` and `ls9oh.7` | Check each contributing origin and each observer’s clearance against policy. A joined label can lose an origin-specific prohibition. Even identical unauthorized writes fail. Preserve all 210 obligations. |
| `.42–44` | Reduce counterexamples while keeping the same violation. Compare resource cuts, cancellation and terminal effects. Assess timing separately. |
| `.45` requires `.29`, `.41`, `.43–44` and `ls9oh.8`. `.46` checks the `.14` candidate. | Repeat A/B/A in **each** tier. Six executions cover four distinct cells. Compare each input across tiers and each pair within a tier. Fix external choices, retain input-dependent effects, check scoped releases independently and carry failures to `.19`. |
| `.47–48` feed `.18` | Verify the choices below independently. A correct hold on re-entry is a valid result. |
| `.49–50` | Measure watched JSON graph copying and independently check eager identity, alias mutation, resource charges and exceptions. |
| Deferred `.51–52` | After `tu32j.8.19`, require actual Tier O execution, a forced bailout and verified recovery space. Compare against eager execution, shipping watched copies and both live incumbents. These trials cannot block their own re-entry gates. |

### Choosing deferred prerequisites

For each of the 171 affected open items at `f0adf7549`, retain its original
set of deferred ancestors. Count it in the middle column only if the
hypothetical selection covers the entire set. Count it on the right only
if every unresolved direct blocking prerequisite would also be complete.
Preserve paths through selected intermediates when checking their own
prerequisites. All IDs in the tables below share the prefix `tu32j.`.
The first calculation uses only `blocks` links. It treats a parent as
one task, which rules out using these numbers to schedule work.

| Hypothetical completed set | No deferred ancestry | All blocking links cleared |
| --- | ---: | ---: |
| 2.1 | 1 | 0 |
| 2.1, 2.2, 3.1 | 16 | 0 |
| 2.1, 2.2, 22.1 | 28 | 2 |
| 2.1, 22.1, 27.1 | 14 | 3 |

The third row clears all blocking links for `.1.6` and `.1.7`. The last
row also clears `.26.8` by including the Intl compatibility prerequisite.
The 16 IDs in requirement sets of size at most six yield 560 triples
and 8,008 six-item sets. The last two triples above both rely on `.22.1`.
Run `python3 scripts/bridge_closeout_verify.py --issue bd-performance-conformance-bridge-tu32j.22.1 --json`.
The verifier rejected closeout. Its manifest requires seven children.
Only `.22.1.1` and `.22.1.3` were closed. The other five were deferred.

**Restrict the comparison to individual tasks.** Check the content hash
of `docs/bridge_closeout_manifest_v1.json` and compare the children to
the same issue snapshot. Exclude that parent and the superseded
`g2vrp.4`. Require a manifest leaf with no children and no
`non-actionable-meta` label. Of 364 triples within the remaining 14 IDs,
only 11 contain all of their own unresolved blocking prerequisites.
Maximize each count separately, break ties by the other count and
then by sorted full IDs.

| Hypothetical completed leaves | No deferred ancestry | All blocking links cleared | IDs with all blocking links cleared |
| --- | ---: | ---: | --- |
| 2.1, 2.2, 2.3 | 18 | 1 | 5.1 |
| 2.1, 2.3, 27.1 | 4 | 2 | 5.1, 26.8 |

For selections of one through six leaves the two series of maxima are
`2, 16, 18, 30, 34, 36` and `1, 1, 2, 2, 3, 3`. The same results held
at `9787f3b45`. These equal-cost counts omit staffing, effort, approval
and evidence requirements. Recheck all prerequisites on the live graph,
including those outside this pool. Keep all four gates in section 3.

At this graph size the default `bv --robot-insights` skipped cycle detection
and still returned an empty list. Use `bv --force-full-analysis --robot-insights`
and verify that `status.Cycles.state` is `computed`. Cross-check with
`br dep cycles --json` on the active graph.

### What the JSON measurement supports

The two roundtrips used 14.8684 of 85.8203 measured engine seconds on
the earlier 34 measured programs. Halving just those two times would
reduce the sum to 78.3861 seconds, a hypothetical 1.095× speedup.
An internal `--tier-control` drill with one warmup and three samples
found equivalent observations. Production executed 31,812 of 4,282,764
instructions in Tier I on the micro case and 35,238 of 3,347,464 on the
macro case. Forced Tier R had zero Tier I instructions. The verdict was
`degraded` because the subset, sampling, build and affinity did not meet
the decision protocol. Those counts cannot establish a copy bottleneck.
The repeat again found two equivalent results and **zero admitted**.
Three measurements fell below the ten-sample admission floor. The
decision protocol requires exactly seven ordered programs, three warmups,
30 measurements, the prescribed variability and interval checks, a
`release-perf` build and one-CPU affinity. It contains neither JSON case.
Keep the 35-case dispatch diagnostic and all its per-case targets separate.

On CPU 0 a fresh one-warmup, three-sample probe of the two JSON cases
and a separate probe of the seven required cases both exited 0.
Only the latter met the corpus identity check. The observations matched
in 2/2 and 7/7 cases respectively, with **0/2 and 0/7 admitted**.
Both returned `degraded`. The samples and build failed the decision
requirements. Inspect those checks even when the process succeeds.

Recompute both arms from the ordered events and the selected files.
Check the full lengths of every array, integral counts, route, matched
logical work, artifact commitments, statistics and reasons. A checker
that only walks the expected indices can accept a surplus sample. A
matching stream hash alone cannot detect an inconsistent reported mean.
These checks establish internal consistency. Independent execution
and build provenance remain required.

External v3 timing in `differential_oracle_perf.rs` compares flattened
stdout and stderr plus a restricted undefined completion. A single
`console.log("a\nb")`, two calls for `a` and `b`, and a single
`console.info("a\nb")` produce identical stdout in the controls below.
The CLI preserved one Log, two Logs and one Info respectively. Flattening
also loses relative order across streams. Keep `.13–14` timing scoped to
that protocol and test ordered effects separately. The internal tier
comparison already compares `EvalOutcome` after zeroing only the two
Tier I counters.

**Forced Tier R can still copy watched JSON.** It removes the compact
plan. Both arms can enter the shared parse builtin. Profiling disables
watched copying and safe mode can change the lane. For `.49–50` compare
the same lane with copying and the candidate explicitly disabled against
normal operation. Confirm zero eager copies and real watched hits on
eligible inputs. Parse the same eligible ASCII stringify result twice, then
use equal bytes in a fresh allocation and invalidate the original graph.
Verify that allocation independently while both strings are live.
`json_stringify.rs::remember_json_render` can reuse an earlier allocation
for equal output from another root. Changing objects alone cannot
establish a fresh-owner miss.
The tiny alias example cannot cross the 1,024-byte minimum. Check the
256 KiB and 16,384-container upper bounds separately. Profile externally.
Require the geometric mean of the two ratios of median candidate to
eager latency to be at most 0.90 in each phase, with the original tail,
memory and equivalence requirements. The share of total time alone
cannot justify the deferred experiment.

On the same CLI, 22 small programs ran under both `frankenctl run`
modes, Node 26.15.0 and Bun 1.4.5. All expected console results matched.
The 44 local strict replays succeeded with self-supplied pins and lossy
capture. Both CLI modes reported the deterministic baseline lane with
different route reasons. These checks cover selected behavior only.
Node here differs from the campaign pins.

Four controls reused ASCII stringify results of 1,023, 1,024, 1,025
and 4,096 bytes. Others checked key order, numeric edge cases, lone
surrogates, reviver mutation and throwing coercion. Two more built
the manifest payloads once, parsed the same text twice and mutated one
first row. The second stayed intact. The small and large inputs had
2,236 and 55,781 bytes with 101 and 2,001 containers respectively.
Both CLI modes recorded `allow` for the small probe and `sandbox` for
the large one. The reason for the difference, copy activation and
the cost of the full loops remain unverified.

In `baseline_interpreter/json_parse.rs` the copy requires an eligible
public ASCII parse without a callable reviver. Check owner, watch,
prototype, shape, profile and instruction limits. The full additional
tree must fit with scratch of `128 × text length + 4,096` bytes under
the quantum-adjusted memory bound. For `.49–50` measure real hits and
misses in the unchanged loops. In `.52` require the upper uncertainty
bound on the declared geometric mean to meet 0.90 in each phase.

**Thirty samples give little information about p99.** For independent
draws from a continuous distribution the probability of observing
nothing above the true p99 is `0.99^30 ≈ 0.740`. It takes 299 draws to
bring that probability below 5%. Even that only addresses seeing one
tail observation. In `.25` and `.52` predeclare the sampling unit,
dependence, censoring, error control and power for each tail comparison.
Keep unresolved tails visible and the fixed Tier 3/30 protocol intact.

For `.13–14` check what the optimizer can prove at each stage.
`ir_contract.rs::verify_static_purity_witness` covers a contiguous
slice of IR2. Identify the corresponding IR3 instructions, including
those inserted during lowering. Verify effects and exits again, and
establish dominance and a trip bound independently. A cyclic region
alone establishes none of these. Test an authentic IR2 witness paired
with the wrong IR3 region and require conservative fallback.

### A counterexample to the performance test

At `ea9c02521` the recurrence in `perf_eprocess_gate.rs:138–175` scales
and clips the shifted log ratio. A zero mean before clipping can produce
a positive mean afterward. For a target of 3, take independent
`(incumbent_ns, engine_ns)` pairs of `(6000000, 1000000)` with
probability 19/20 and `(3000, 524288000)` otherwise. The shifted values
are `ln(2)` and `−19 ln(2)` with exactly zero mean.

The probability of 30 common outcomes is `(19/20)^30 ≈ 0.214639`.
The recurrence then gives `log E ≈ 5.94533` and `E ≈ 381.97`, above
the 1% threshold of 100. Every resample gives speedup 6. This is a
lower bound on false wins for this synthetic distribution using the
source formula. No comparison against a live runtime follows.

**The existing short tests also conflict with the stated null.**
Applying the recurrence to the exact 40-pair win vector in
`gro_eprocess_verifies_3_5x_live_win_and_blocks_regression` gives
`E ≈ 14.84954`. Its assertion requires at least 20. This is a calculation
from source, pending reproduction under pinned Rust.

For each 40-pair unit and 24-pair integration vector, independently use
its prescribed pair at each position with probability 0.94. Otherwise
use `(1000, 131072000)` ns for wins and the reversed pair for regressions.
With the specified win targets and regression boundary 1, the conditional
mean of the tested log increment is negative at every position. Yet the
exact prescribed paths occur with probability `0.94^40 ≈ 8.42%` or
`0.94^24 ≈ 22.65%`. A deterministic test required to declare those
outcomes cannot meet a 5% bound over this null. Retain the vectors.
Resolve sample size and support assumptions before any gate change.
Publish the old and new decisions and keep unsupported cases open.

`.54` must repair and independently validate the test before `.13–14`
use it. Keep the original raw weighted log ratio, report the assumptions
and the old and new decisions, and evaluate paired BCa intervals at
their declared horizon. The 500 seeded trials are a calibration check.
Require matched cold, warm and steady execution from `ls9oh.9–10`.
Keep manifest-pinned peers separate from the requested Node 26.3.0
and Bun 1.4.5 campaign and the 15-cell §14 claim.

The pass at `ea9c02521` added 15 tasks and extended nine owners. The tracker then
held 5,347 records, 375 open, 148 in progress, one blocked, 272 deferred
and 4,551 closed. Of 74 ready items, the four new starts were `.38`,
`.47`, `.49` and `.50`. All 259 deferred BRIDGE children retained their
status. The two additional deferred experiments belong to `kbhh6`.

The review at `9787f3b45` added `.53` and `.54`, extended 22 tasks
and added five blocking links. There were 5,349 records, 377 open,
148 in progress, one blocked, 272 deferred and 4,551 closed. The two
new tasks raised the ready count to 76. No prior status changed.

The subsequent review connects `.13` to the JSON attribution in `.49`,
`.14` to the independent eager controls in `.50` and `.43` to the
configured signing path in `.53`. These three prerequisites can start
immediately. None requires the deferred Tier O experiments.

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
3. **Test262 Monotonic Ratchet Gate (`kbhh6.7/.8` closed)** requires `6/6` packaged tests, exact coverage and zero discrepancies on all 53,174 non-fixture JS metadata rows at this pin, and protection of the ES2020 pass set by `run_test262_ratchet_gate.sh`.
4. **Same-Invocation Incumbent Perf Baseline (`kbhh6.13/.14` closed):** `35/35` benchmarks execute exact-match against live Node and Bun in the same invocation with zero Tier-I regressions (`<1.0x` vs Tier-R).

After Gates 1–4 pass, retain the authorized wave order of ES2020
conformance, Tier B native code generation and fleet/TEE hardware.
Within each wave verify the applicable BRIDGE-01, 02 and 21 prerequisites
in dependency order. Apply the closeout manifest’s child and evidence
checks to prerequisites claimed as complete. Require live authorization
and an owner before reactivating each eligible task. An outstanding
prerequisite outside the authorized wave holds the dependent task.
