# OO.3: Proof-Derived Fleet Convergence SLO (`bd-cixqu.41.3`)

## 1. Theorem-to-SLO Derivation

This document derives FrankenEngine's operational fleet convergence SLOs
(`docs/fleet_convergence_slo_v1.json`, Track B.2 / `FE-CLAIM-005`) directly as
a logical consequence of the mechanized Lean 4 self-stabilizing convergence
theorem in `proofs/lean4/FleetConvergenceTheorem.lean` (Track OO.2,
`bd-cixqu.41.2`).

### 1.1 Mechanized OO.2 Round Bound

From `proofs/lean4/FleetConvergenceTheorem.lean` (verified with Lean 4.32.2 and
`leanchecker`, 0 `sorry`, 0 custom axioms):

- **Precondition (Byzantine fault tolerance)**: Let $N \ge 1$ be the fleet size
  and $f$ be the number of Byzantine nodes satisfying
  $$3f < N \quad\Longleftrightarrow\quad f \le \left\lfloor \frac{N - 1}{3} \right\rfloor.$$
  Then $H = N - f$ honest nodes form a strict honest majority with quorum
  intersection (`honest_quorum_intersection`).
- **Precondition (Connected honest subgraph)**: The honest subgraph is connected
  with finite diameter $D$ satisfying $0 \le D \le H - 1$
  (`connected_honest_subgraph`).
- **Keystone Theorem (`FrankenEngine.FleetConvergence.oo2_convergence_in_D_plus_one_rounds`)**:
  Starting from **any** arbitrary initial fleet configuration $S_0$ (including
  corrupted heartbeats, stale quarantine views, unconfirmed intents, and
  divergent partitions) and under **continuous** adversarial Byzantine behavior
  (`ByzantineAdversary`), synchronous authenticated gossip-and-reconcile
  converges every honest node to the canonical legitimate state in at most
  $$T_{\mathrm{rounds}}(D) = D + 1 \text{ rounds}$$
  (and tightly $D$ rounds for $D \ge 1$, `oo2_convergence_in_D_rounds`), clearing
  all six OO.1 `SelfStabilizationViolation` classes
  (`oo2_clears_all_six_oo1_violations`) and preserving Dijkstra closure for all
  subsequent rounds $t \ge D + 1$ (`oo2_closure_after_convergence`).

### 1.2 Translation from Synchronous Rounds to Wall-Clock Envelope

Let:
- $d_{\mathrm{msg}} > 0$: upper bound on single-hop authenticated message
  propagation delay across the honest overlay (ms),
- $v_{\mathrm{proc}} \ge 0$: upper bound on per-round local signature
  verification, state reconciliation, and decision-ledger processing variance
  (ms),
- $\Delta_{\mathrm{clk}} \ge 0$: upper bound on inter-node clock skew across
  the fleet (ms),
- $\tau_{\mathrm{heal}} \ge 0$: bounded partition detection and overlay healing
  recovery window before synchronous round $0$ begins ($\tau_{\mathrm{heal}} = 0$
  in normal and degraded non-partitioned profiles; ms).

Each synchronous gossip round completes within a per-round budget of
$$B_{\mathrm{round}} = d_{\mathrm{msg}} + v_{\mathrm{proc}}.$$
Because OO.2 proves convergence in at most $D + 1$ synchronous rounds once the
honest subgraph is connected, the worst-case wall-clock convergence time across
all honest nodes (accounting for end-to-end observation clock skew
$\Delta_{\mathrm{clk}}$) is bounded above by:

$$T_{\mathrm{SLO}}(N, f, D) = \tau_{\mathrm{heal}} + (D + 1) \cdot (d_{\mathrm{msg}} + v_{\mathrm{proc}}) + \Delta_{\mathrm{clk}}.$$

This formula is implemented with checked integer arithmetic and fail-closed
precondition enforcement (`N >= 1`, `3 * f < N`, `D < N - f`, `d_msg > 0`) in
`crates/franken-engine/src/convergence_slo.rs`:
- `Oo2TopologyParameters::derive_slo`
- `Oo2DerivedSlo::implies_operational_slo`
- `ConvergenceSloConfig::from_oo2_proof`
- `ConvergenceMeter::validate_against_oo2_bound`

## 2. Concrete Parameter Instantiation (B.2 SLO Equivalence)

Matching the Lean 4 concrete bounds (`concrete_bounds_n10`, `concrete_bounds_n100`,
`concrete_bounds_n1000`) and B.2 operational targets in
`docs/fleet_convergence_slo_v1.json` ($N = 100$, $f \le 33$, $H \ge 67$):

| Profile (B.2 target) | $N$ | $f$ | $H = N-f$ | $D$ | $D+1$ | $d_{\mathrm{msg}}$ (ms) | $v_{\mathrm{proc}}$ (ms) | $\Delta_{\mathrm{clk}}$ (ms) | $\tau_{\mathrm{heal}}$ (ms) | Derived Bound $T_{\mathrm{SLO}}$ | B.2 Operational SLO | Margin |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `normal-hypercube-n100` (`normal`) | 100 | 33 | 67 | 7 | 8 | 250 | 100 | 200 | 0 | **3,000 ms** | 5,000 ms (p99) | +2,000 ms |
| `degraded-mesh-n100` (`degraded`) | 100 | 33 | 67 | 18 | 19 | 500 | 150 | 500 | 0 | **12,850 ms** | 15,000 ms (p95) | +2,150 ms |
| `healing-mesh-n100` (`healing`) | 100 | 33 | 67 | 18 | 19 | 500 | 150 | 500 | 10,000 | **22,850 ms** | 30,000 ms (p99) | +7,150 ms |
| `normal-clique-n10` (small cluster) | 10 | 3 | 7 | 1 | 2 | 80 | 20 | 50 | 0 | **250 ms** | 500 ms | +250 ms |

For every supported B.2 profile, $T_{\mathrm{SLO}} \le \mathrm{SLO}_{\mathrm{B.2}}$,
establishing that B.2's operational wall-clock convergence SLO is a mathematical
consequence of OO.2 rather than an empirical extrapolation.

### Unsupported Profiles (Fail-Closed Preservation)

B.2's `unsupported_profiles` (`permanent_split`, `split_brain`) violate OO.2's
connected-honest-subgraph or single-quorum-intersection preconditions
($3f < N$ and connected honest overlay). Both `Oo2TopologyParameters::derive_slo`
(rejecting $3f \ge N$ or $D \ge N - f$ with `ConvergenceError::InvalidOo2Topology`)
and `ConvergenceGate` refuse to emit a convergence guarantee when those
preconditions do not hold.

## 3. Error Analysis (Proof-to-Wall-Clock Translation)

1. **Message propagation delay ($d_{\mathrm{msg}}$)**: Each synchronous round
   requires one hop of authenticated gossip delivery across honest edges. Using
   a worst-case upper bound $d_{\mathrm{msg}}$ per round accumulates linearly as
   $(D + 1) \cdot d_{\mathrm{msg}}$. Transient jitter below $d_{\mathrm{msg}}$
   is absorbed inside each round; sustained delay exceeding $d_{\mathrm{msg}}$
   is detected by `ConvergenceMeter::validate_against_oo2_bound`.
2. **Processing variance ($v_{\mathrm{proc}}$)**: Local Ed25519 verification,
   quorum intersection checking, and deterministic evidence logging contribute
   per-round CPU variance bounded by $v_{\mathrm{proc}}$, accumulating linearly
   as $(D + 1) \cdot v_{\mathrm{proc}}$.
3. **Inter-node clock skew ($\Delta_{\mathrm{clk}}$)**: Synchronous round
   progression depends on elapsed local durations rather than synchronized wall
   clocks; skew only shifts the observed difference between originator decision
   timestamp and the last-acknowledging node's timestamp by at most one additive
   $\Delta_{\mathrm{clk}}$ term (not multiplied by $D + 1$).
4. **Partition healing window ($\tau_{\mathrm{heal}}$)**: During a transient
   network split, OO.2's self-stabilization clock starts once the honest subgraph
   regains connectivity of diameter $D$. Because OO.2 converges from **any**
   arbitrary post-partition state $S_0$, no state-rollback assumption is needed;
   only the additive connectivity-restoration window $\tau_{\mathrm{heal}}$ enters
   the bound.
5. **Empirical confidence-interval cross-check**: `ConvergenceMeter::validate_against_oo2_bound`
   computes a deterministic integer Student-$t$ 95% upper confidence bound on the
   observed sample mean (`mean_ci95_upper_ms`) alongside exact `observed_max_ms`
   and `unconverged_count`. Validation succeeds (`within_proof_bound == true`)
   only if zero measurements failed to converge, `observed_max_ms <= derived_bound_ms`,
   and `mean_ci95_upper_ms <= derived_bound_ms`, emitting structured JSONL
   evidence under schema `franken-engine.oo3-convergence-slo-validation.v1`
   (`bd-cixqu.45`).

## 4. Executable Verification

- Mechanized Lean 4 proof: `proofs/lean4/FleetConvergenceTheorem.lean`
  (`lake --dir proofs/lean4 build && lake --dir proofs/lean4 env leanchecker FleetConvergenceTheorem`)
- Rust derivation & empirical CI validation:
  `crates/franken-engine/src/convergence_slo.rs` and
  `crates/franken-engine/tests/convergence_slo_integration.rs`
  (`oo3_proof_derived_slo_matches_lean4_oo2_bounds_and_implies_b2_slos`,
  `oo3_empirical_validation_accepts_within_bound_and_flags_exceedance`).
