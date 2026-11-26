#![forbid(unsafe_code)]

//! Provable `(1 - 1/e)` lazy-greedy submodular portfolio optimizer — Track LL.2 (`bd-cixqu.38.2`).
//!
//! Solves the Track LL.1 monotone submodular maximization problem under a hard
//! effort knapsack budget (`SubmodularMoonshotSelectionProblem`):
//!
//! `max_{S subseteq V, c(S) <= B} f(S)`
//!
//! using Minoux (1978) accelerated lazy-greedy evaluation combined with
//! Sviridenko (2004) partial enumeration (`<= 3`-element seeds), yielding a
//! mathematically provable `(1 - 1/e) ~= 63.21%` worst-case approximation
//! guarantee plus an exact instance-specific online submodular upper-bound
//! certificate on `OPT`.
//!
//! All arithmetic is deterministic fixed-point integer math (`BTreeMap`/`BTreeSet`,
//! no floating-point non-determinism).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::hash_tiers::ContentHash;
use crate::submodular_moonshot_selection::{
    MoonshotSelectionEvaluation, SubmodularMoonshotSelectionProblem, SubmodularSelectionError,
};

/// Schema version for serialized Track LL.2 portfolio selections and certificates.
pub const SUBMODULAR_PORTFOLIO_SCHEMA_VERSION: &str = "franken-engine.submodular-portfolio.v1";

/// Schema version for `bd-cixqu.45` structured telemetry events emitted by the optimizer.
pub const SUBMODULAR_PORTFOLIO_EVENT_SCHEMA_VERSION: &str =
    "franken-engine.submodular-portfolio-event.v1";

/// Structured logging component identifier.
pub const SUBMODULAR_PORTFOLIO_COMPONENT: &str = "submodular_portfolio";

/// Owning bead identifier.
pub const SUBMODULAR_PORTFOLIO_BEAD_ID: &str = "bd-cixqu.38.2";

/// Fixed-point unit (`1_000_000` = 100%).
pub const RATIO_UNIT_MILLIONTHS: u64 = 1_000_000;

/// Sviridenko (2004) worst-case approximation guarantee `floor((1 - 1/e) * 1_000_000) = 632_120`.
pub const ONE_MINUS_INV_E_MILLIONTHS: u64 = 632_120;

/// Khuller-Moss-Naor (1999) singleton + density lazy-greedy guarantee
/// `floor((1 - 1/sqrt(e)) * 1_000_000) = 393_469`.
pub const ONE_MINUS_INV_SQRT_E_MILLIONTHS: u64 = 393_469;

/// Maximum candidate count permitted for exact brute-force optimization (`2^20`).
pub const MAX_EXACT_BRUTE_FORCE_CANDIDATES: usize = 20;

/// Default candidate threshold for automatic 3-seed Sviridenko partial enumeration.
pub const DEFAULT_SVIRIDENKO_MAX_CANDIDATES: usize = 40;

/// Algorithm mode controlling the speed vs. theoretical worst-case guarantee trade-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortfolioAlgorithmMode {
    /// Sviridenko (2004) partial enumeration over all feasible subsets of size `<= 3`
    /// plus Minoux lazy-greedy density completion. Provably achieves `>= (1 - 1/e) * OPT`.
    SviridenkoThreeSeed,
    /// Khuller-Moss-Naor (1999) `max(best_singleton, lazy_density_greedy, lazy_unit_greedy)`.
    /// Provably achieves `>= (1 - 1/sqrt(e)) * OPT` in near-linear time for large portfolios.
    LazyDensityWithSingleton,
    /// Automatic selection: uses `SviridenkoThreeSeed` when `|V| <= DEFAULT_SVIRIDENKO_MAX_CANDIDATES`,
    /// otherwise `LazyDensityWithSingleton`.
    Auto,
}

impl PortfolioAlgorithmMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SviridenkoThreeSeed => "sviridenko_three_seed",
            Self::LazyDensityWithSingleton => "lazy_density_with_singleton",
            Self::Auto => "auto",
        }
    }
}

/// Errors raised by Track LL.2 optimization or exact brute-force verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubmodularPortfolioError {
    /// Underlying LL.1 problem validation or evaluation failed.
    Selection(SubmodularSelectionError),
    /// Exact brute-force solver refused a problem exceeding `MAX_EXACT_BRUTE_FORCE_CANDIDATES`.
    TooManyCandidatesForExactSolver {
        candidate_count: usize,
        max_allowed: usize,
    },
    /// Checked integer arithmetic overflowed.
    ArithmeticOverflow,
}

impl From<SubmodularSelectionError> for SubmodularPortfolioError {
    fn from(err: SubmodularSelectionError) -> Self {
        Self::Selection(err)
    }
}

impl fmt::Display for SubmodularPortfolioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selection(err) => write!(f, "submodular selection error: {err}"),
            Self::TooManyCandidatesForExactSolver {
                candidate_count,
                max_allowed,
            } => write!(
                f,
                "exact brute-force solver refused {candidate_count} candidates (max {max_allowed})"
            ),
            Self::ArithmeticOverflow => f.write_str("checked arithmetic overflow in optimizer"),
        }
    }
}

impl std::error::Error for SubmodularPortfolioError {}

/// Per-moonshot marginal contribution to the selected portfolio and its quality bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoonshotQualityContribution {
    pub selection_order: u32,
    pub moonshot_id: String,
    pub effort_millionths: u64,
    pub marginal_eiv_millimillibits: i64,
    pub cumulative_eiv_millimillibits: i64,
    /// Marginal contribution as a fraction of total selected value (millionths, `1_000_000 = 100%`).
    pub contribution_share_millionths: u64,
    pub newly_covered_unlock_atoms: BTreeSet<String>,
}

/// Sensitivity record for swapping one selected moonshot with an unselected candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundarySwapSensitivity {
    pub swap_out_id: String,
    pub swap_in_id: String,
    pub swapped_effort_millionths: u64,
    pub swapped_total_eiv_millimillibits: i64,
    pub value_delta_millimillibits: i64,
    /// True iff the swapped portfolio remains feasible and still achieves at least
    /// `guaranteed_ratio_millionths` of `online_opt_upper_bound_millimillibits`.
    pub preserves_approximation_bound: bool,
}

/// Auditable mathematical certificate bounding the selected portfolio against `OPT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproximationCertificate {
    pub schema_version: String,
    pub bead_id: String,
    pub effective_mode: PortfolioAlgorithmMode,
    /// Theoretical worst-case approximation guarantee in millionths
    /// (`632_120` = `1 - 1/e` for Sviridenko, `393_469` = `1 - 1/sqrt(e)` for fast mode).
    pub guaranteed_ratio_millionths: u64,
    /// Achieved portfolio value `f(S)` in millimillibits.
    pub selected_value_millimillibits: i64,
    /// Sound mathematical upper bound on `OPT` derived via submodular fractional-knapsack
    /// relaxation (`min(frac_knapsack(empty), f(S) + frac_knapsack(residual))`).
    pub online_opt_upper_bound_millimillibits: i64,
    /// Instance-specific certified optimality ratio `floor(f(S) * 1_000_000 / online_opt_upper_bound)`.
    pub certified_instance_ratio_millionths: u64,
    /// Implied worst-case upper bound on `OPT` from the theoretical guarantee alone.
    pub theoretical_opt_upper_bound_millimillibits: i64,
    /// Total marginal-gain evaluations performed by Minoux lazy-greedy.
    pub lazy_evaluations_performed: u64,
    /// Marginal-gain evaluations skipped by lazy upper-bound reuse.
    pub naive_evaluations_avoided: u64,
    /// Number of feasible seed subsets evaluated during partial enumeration.
    pub seed_subsets_evaluated: u64,
    /// Per-moonshot quality contribution breakdown in greedy selection order.
    pub per_selection_contributions: Vec<MoonshotQualityContribution>,
    /// Feasible single-swap boundary sensitivity records.
    pub boundary_sensitivity: Vec<BoundarySwapSensitivity>,
    /// Canonical content hash committing all problem & certificate outputs.
    pub certificate_hash: ContentHash,
}

/// Complete output of Track LL.2 submodular portfolio optimization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmodularPortfolioSelection {
    pub schema_version: String,
    pub selected_ids: BTreeSet<String>,
    pub evaluation: MoonshotSelectionEvaluation,
    pub certificate: ApproximationCertificate,
}

/// Structured `bd-cixqu.45` telemetry record for submodular portfolio optimization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmodularPortfolioLogEvent {
    pub schema_version: String,
    pub component: String,
    pub bead_id: String,
    pub effective_mode: PortfolioAlgorithmMode,
    pub candidate_count: usize,
    pub selected_count: usize,
    pub effort_budget_millionths: u64,
    pub selected_effort_millionths: u64,
    pub selected_value_millimillibits: i64,
    pub online_opt_upper_bound_millimillibits: i64,
    pub guaranteed_ratio_millionths: u64,
    pub certified_instance_ratio_millionths: u64,
    pub lazy_evaluations_performed: u64,
    pub naive_evaluations_avoided: u64,
    pub certificate_hash: ContentHash,
}

impl SubmodularPortfolioSelection {
    /// Emit a structured `bd-cixqu.45` log event summarizing this selection and certificate.
    pub fn to_log_event(&self, candidate_count: usize) -> SubmodularPortfolioLogEvent {
        SubmodularPortfolioLogEvent {
            schema_version: SUBMODULAR_PORTFOLIO_EVENT_SCHEMA_VERSION.to_string(),
            component: SUBMODULAR_PORTFOLIO_COMPONENT.to_string(),
            bead_id: SUBMODULAR_PORTFOLIO_BEAD_ID.to_string(),
            effective_mode: self.certificate.effective_mode,
            candidate_count,
            selected_count: self.selected_ids.len(),
            effort_budget_millionths: self.evaluation.effort_budget_millionths,
            selected_effort_millionths: self.evaluation.selected_effort_millionths,
            selected_value_millimillibits: self
                .evaluation
                .total_expected_information_value_millimillibits,
            online_opt_upper_bound_millimillibits: self
                .certificate
                .online_opt_upper_bound_millimillibits,
            guaranteed_ratio_millionths: self.certificate.guaranteed_ratio_millionths,
            certified_instance_ratio_millionths: self
                .certificate
                .certified_instance_ratio_millionths,
            lazy_evaluations_performed: self.certificate.lazy_evaluations_performed,
            naive_evaluations_avoided: self.certificate.naive_evaluations_avoided,
            certificate_hash: self.certificate.certificate_hash,
        }
    }
}

/// Exact globally optimal portfolio found by brute-force branch-and-bound (`|V| <= 20`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactOptimalPortfolio {
    pub selected_ids: BTreeSet<String>,
    pub evaluation: MoonshotSelectionEvaluation,
    pub feasible_subsets_evaluated: u64,
}

/// Internal max-heap item for Minoux lazy-greedy ordered by exact rational density
/// `gain / effort` (or pure `gain` when `density_weighted == false`).
#[derive(Debug, Clone, Eq, PartialEq)]
struct LazyCandidateEntry {
    gain: u64,
    effort: u64,
    density_weighted: bool,
    last_updated_step: usize,
    moonshot_id: String,
}

impl Ord for LazyCandidateEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        let primary = if self.density_weighted {
            let lhs = u128::from(self.gain).saturating_mul(u128::from(other.effort));
            let rhs = u128::from(other.gain).saturating_mul(u128::from(self.effort));
            lhs.cmp(&rhs)
        } else {
            self.gain.cmp(&other.gain)
        };
        primary
            .then_with(|| self.gain.cmp(&other.gain))
            .then_with(|| other.effort.cmp(&self.effort))
            .then_with(|| other.moonshot_id.cmp(&self.moonshot_id))
    }
}

impl PartialOrd for LazyCandidateEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Default)]
struct LazyStats {
    evaluations: u64,
    avoided: u64,
}

/// Fast incremental state for exact marginal gain queries without rebuilding `BTreeSet`s
/// from scratch on every heap pop.
struct IncrementalState<'a> {
    problem: &'a SubmodularMoonshotSelectionProblem,
    selected_ids: BTreeSet<String>,
    selection_order: Vec<String>,
    selected_effort: u64,
    total_value: i64,
    covered_atoms: BTreeSet<String>,
}

impl<'a> IncrementalState<'a> {
    fn new(problem: &'a SubmodularMoonshotSelectionProblem) -> Self {
        Self {
            problem,
            selected_ids: BTreeSet::new(),
            selection_order: Vec::new(),
            selected_effort: 0,
            total_value: 0,
            covered_atoms: BTreeSet::new(),
        }
    }

    fn marginal_gain(&self, moonshot_id: &str) -> Result<u64, SubmodularPortfolioError> {
        if self.selected_ids.contains(moonshot_id) {
            return Ok(0);
        }
        let option = self.problem.options.get(moonshot_id).ok_or_else(|| {
            SubmodularSelectionError::UnknownMoonshotId {
                moonshot_id: moonshot_id.to_string(),
            }
        })?;
        let mut gain = u64::try_from(option.base_eiv_millimillibits)
            .map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)?;
        for atom_id in &option.unlock_atom_ids {
            if !self.covered_atoms.contains(atom_id) {
                let atom = self.problem.unlock_atoms.get(atom_id).ok_or_else(|| {
                    SubmodularSelectionError::UnknownUnlockAtom {
                        moonshot_id: moonshot_id.to_string(),
                        atom_id: atom_id.clone(),
                    }
                })?;
                let atom_val = u64::try_from(atom.information_value_millimillibits)
                    .map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)?;
                gain = gain
                    .checked_add(atom_val)
                    .ok_or(SubmodularPortfolioError::ArithmeticOverflow)?;
            }
        }
        Ok(gain)
    }

    fn try_add(&mut self, moonshot_id: &str) -> Result<bool, SubmodularPortfolioError> {
        if self.selected_ids.contains(moonshot_id) {
            return Ok(false);
        }
        let option = self.problem.options.get(moonshot_id).ok_or_else(|| {
            SubmodularSelectionError::UnknownMoonshotId {
                moonshot_id: moonshot_id.to_string(),
            }
        })?;
        let next_effort = self
            .selected_effort
            .checked_add(option.effort_millionths)
            .ok_or(SubmodularPortfolioError::ArithmeticOverflow)?;
        if next_effort > self.problem.effort_budget_millionths {
            return Ok(false);
        }
        let gain = self.marginal_gain(moonshot_id)?;
        let gain_i64 =
            i64::try_from(gain).map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)?;
        self.total_value = self
            .total_value
            .checked_add(gain_i64)
            .ok_or(SubmodularPortfolioError::ArithmeticOverflow)?;
        self.selected_effort = next_effort;
        self.selected_ids.insert(moonshot_id.to_string());
        self.selection_order.push(moonshot_id.to_string());
        for atom_id in &option.unlock_atom_ids {
            self.covered_atoms.insert(atom_id.clone());
        }
        Ok(true)
    }
}

/// Run Minoux (1978) accelerated lazy-greedy completion starting from `seed_ids`.
fn lazy_greedy_from_seed(
    problem: &SubmodularMoonshotSelectionProblem,
    seed_ids: &[&str],
    density_weighted: bool,
    stats: &mut LazyStats,
) -> Result<(BTreeSet<String>, Vec<String>, i64, u64), SubmodularPortfolioError> {
    let mut state = IncrementalState::new(problem);
    for &id in seed_ids {
        if !state.try_add(id)? {
            return Ok((
                state.selected_ids,
                state.selection_order,
                state.total_value,
                state.selected_effort,
            ));
        }
    }

    let remaining_budget = problem
        .effort_budget_millionths
        .saturating_sub(state.selected_effort);
    let mut heap = BinaryHeap::new();
    for (id, option) in &problem.options {
        if state.selected_ids.contains(id) || option.effort_millionths > remaining_budget {
            continue;
        }
        let gain = state.marginal_gain(id)?;
        stats.evaluations = stats.evaluations.saturating_add(1);
        heap.push(LazyCandidateEntry {
            gain,
            effort: option.effort_millionths,
            density_weighted,
            last_updated_step: 0,
            moonshot_id: id.clone(),
        });
    }

    let mut step: usize = 0;
    while let Some(mut top) = heap.pop() {
        let rem = problem
            .effort_budget_millionths
            .saturating_sub(state.selected_effort);
        if top.effort > rem {
            continue;
        }

        if top.last_updated_step == step {
            // Already freshly evaluated at the current selected set S.
            if top.gain > 0 {
                state.try_add(&top.moonshot_id)?;
                step += 1;
            }
            continue;
        }

        // Recompute marginal gain lazily for only the top candidate.
        let fresh_gain = state.marginal_gain(&top.moonshot_id)?;
        stats.evaluations = stats.evaluations.saturating_add(1);
        top.gain = fresh_gain;
        top.last_updated_step = step;

        let dominates_next = match heap.peek() {
            None => true,
            Some(next) => top >= *next,
        };
        if dominates_next {
            // Count remaining candidates in heap whose stale upper bounds were NOT recomputed.
            stats.avoided = stats.avoided.saturating_add(heap.len() as u64);
            if top.gain > 0 {
                state.try_add(&top.moonshot_id)?;
                step += 1;
            }
        } else {
            heap.push(top);
        }
    }

    Ok((
        state.selected_ids,
        state.selection_order,
        state.total_value,
        state.selected_effort,
    ))
}

/// Deterministic comparison choosing the better feasible portfolio:
/// higher total EIV, then lower effort, then lexicographically smaller ID set.
fn is_better_candidate(
    cand_value: i64,
    cand_effort: u64,
    cand_ids: &BTreeSet<String>,
    best_value: i64,
    best_effort: u64,
    best_ids: &BTreeSet<String>,
) -> bool {
    cand_value
        .cmp(&best_value)
        .then_with(|| best_effort.cmp(&cand_effort))
        .then_with(|| best_ids.cmp(cand_ids))
        == Ordering::Greater
}

/// Sound ceiling fractional-knapsack upper bound over `(gain, effort)` items with budget `B`.
fn fractional_knapsack_upper_bound(items: &[(u64, u64)], budget: u64) -> u64 {
    if budget == 0 || items.is_empty() {
        return 0;
    }
    let mut sorted: Vec<(u64, u64)> = items
        .iter()
        .copied()
        .filter(|&(g, c)| g > 0 && c > 0)
        .collect();
    // Sort descending by exact rational density g / c.
    sorted.sort_by(|a, b| {
        let lhs = u128::from(b.0).saturating_mul(u128::from(a.1));
        let rhs = u128::from(a.0).saturating_mul(u128::from(b.1));
        lhs.cmp(&rhs).then_with(|| b.0.cmp(&a.0))
    });

    let mut rem = budget;
    let mut total: u128 = 0;
    for (gain, cost) in sorted {
        if rem == 0 {
            break;
        }
        if cost <= rem {
            total = total.saturating_add(u128::from(gain));
            rem -= cost;
        } else {
            // Ceiling rational fraction: ceil(gain * rem / cost) preserves soundness.
            let num = u128::from(gain).saturating_mul(u128::from(rem));
            let frac = num.div_ceil(u128::from(cost));
            total = total.saturating_add(frac);
            break;
        }
    }
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// Compute a mathematically sound online upper bound on `OPT` using monotone submodularity:
/// `OPT <= min(FracKnapsack(B, {f({e})}), f(S) + FracKnapsack(B, {Delta(e | S)}_{e notin S}))`.
fn compute_online_opt_upper_bound(
    problem: &SubmodularMoonshotSelectionProblem,
    selected: &MoonshotSelectionEvaluation,
) -> Result<i64, SubmodularPortfolioError> {
    let mut empty_items = Vec::with_capacity(problem.options.len());
    let mut residual_items = Vec::new();
    let empty_state = IncrementalState::new(problem);

    for (id, option) in &problem.options {
        if option.effort_millionths > problem.effort_budget_millionths {
            // An element exceeding the entire knapsack budget can never appear in any feasible S*.
            continue;
        }
        let single_gain = empty_state.marginal_gain(id)?;
        empty_items.push((single_gain, option.effort_millionths));
        if !selected.selected_ids.contains(id) {
            let mg = problem.marginal_gain(&selected.selected_ids, id)?;
            let mg_u64 = u64::try_from(mg.marginal_total_eiv_millimillibits.max(0))
                .map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)?;
            residual_items.push((mg_u64, option.effort_millionths));
        }
    }

    let bound_from_empty =
        fractional_knapsack_upper_bound(&empty_items, problem.effort_budget_millionths);
    let residual_cap =
        fractional_knapsack_upper_bound(&residual_items, problem.effort_budget_millionths);
    let selected_u64 = u64::try_from(
        selected
            .total_expected_information_value_millimillibits
            .max(0),
    )
    .map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)?;
    let bound_from_residual = selected_u64.saturating_add(residual_cap);
    let tight_bound = bound_from_empty.min(bound_from_residual).max(selected_u64);
    i64::try_from(tight_bound).map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)
}

fn compute_contributions(
    problem: &SubmodularMoonshotSelectionProblem,
    selection_order: &[String],
    total_value: i64,
) -> Result<Vec<MoonshotQualityContribution>, SubmodularPortfolioError> {
    let mut state = IncrementalState::new(problem);
    let mut contributions = Vec::with_capacity(selection_order.len());
    for (idx, id) in selection_order.iter().enumerate() {
        let option =
            problem
                .options
                .get(id)
                .ok_or_else(|| SubmodularSelectionError::UnknownMoonshotId {
                    moonshot_id: id.clone(),
                })?;
        let newly_covered: BTreeSet<String> = option
            .unlock_atom_ids
            .difference(&state.covered_atoms)
            .cloned()
            .collect();
        let gain = state.marginal_gain(id)?;
        let gain_i64 =
            i64::try_from(gain).map_err(|_| SubmodularPortfolioError::ArithmeticOverflow)?;
        state.try_add(id)?;
        let share = if total_value > 0 {
            let num = u128::from(gain).saturating_mul(u128::from(RATIO_UNIT_MILLIONTHS));
            u64::try_from(num / (total_value as u128)).unwrap_or(RATIO_UNIT_MILLIONTHS)
        } else {
            0
        };
        contributions.push(MoonshotQualityContribution {
            selection_order: (idx as u32) + 1,
            moonshot_id: id.clone(),
            effort_millionths: option.effort_millionths,
            marginal_eiv_millimillibits: gain_i64,
            cumulative_eiv_millimillibits: state.total_value,
            contribution_share_millionths: share,
            newly_covered_unlock_atoms: newly_covered,
        });
    }
    Ok(contributions)
}

fn compute_boundary_sensitivity(
    problem: &SubmodularMoonshotSelectionProblem,
    selected: &MoonshotSelectionEvaluation,
    guaranteed_ratio_millionths: u64,
    online_opt_upper_bound: i64,
) -> Result<Vec<BoundarySwapSensitivity>, SubmodularPortfolioError> {
    let mut records = Vec::new();
    let unselected: Vec<&String> = problem
        .options
        .keys()
        .filter(|id| !selected.selected_ids.contains(*id))
        .collect();

    for swap_out_id in &selected.selected_ids {
        let out_effort = problem.options[swap_out_id].effort_millionths;
        let base_effort = selected
            .selected_effort_millionths
            .saturating_sub(out_effort);
        for &swap_in_id in &unselected {
            let in_effort = problem.options[swap_in_id].effort_millionths;
            let swapped_effort = base_effort.saturating_add(in_effort);
            if swapped_effort > problem.effort_budget_millionths {
                continue;
            }
            let mut candidate_set = selected.selected_ids.clone();
            candidate_set.remove(swap_out_id);
            candidate_set.insert(swap_in_id.clone());
            let eval = problem.evaluate_selection(&candidate_set)?;
            let swapped_val = eval.total_expected_information_value_millimillibits;
            let delta = swapped_val - selected.total_expected_information_value_millimillibits;
            let preserves = if online_opt_upper_bound <= 0 {
                true
            } else {
                let lhs = u128::from(u64::try_from(swapped_val.max(0)).unwrap_or(0))
                    .saturating_mul(u128::from(RATIO_UNIT_MILLIONTHS));
                let rhs = u128::from(guaranteed_ratio_millionths)
                    .saturating_mul(u128::from(online_opt_upper_bound as u64));
                lhs >= rhs
            };
            records.push(BoundarySwapSensitivity {
                swap_out_id: swap_out_id.clone(),
                swap_in_id: swap_in_id.clone(),
                swapped_effort_millionths: swapped_effort,
                swapped_total_eiv_millimillibits: swapped_val,
                value_delta_millimillibits: delta,
                preserves_approximation_bound: preserves,
            });
        }
    }
    // Sort most-impactful/closest-to-boundary swaps first (smallest loss / largest value delta).
    records.sort_by(|a, b| {
        b.value_delta_millimillibits
            .cmp(&a.value_delta_millimillibits)
            .then_with(|| a.swap_out_id.cmp(&b.swap_out_id))
            .then_with(|| a.swap_in_id.cmp(&b.swap_in_id))
    });
    Ok(records)
}

fn compute_certificate_hash(
    evaluation: &MoonshotSelectionEvaluation,
    effective_mode: PortfolioAlgorithmMode,
    guaranteed_ratio_millionths: u64,
    online_opt_upper_bound: i64,
    certified_instance_ratio_millionths: u64,
) -> ContentHash {
    let mut buf = Vec::new();
    buf.extend_from_slice(SUBMODULAR_PORTFOLIO_SCHEMA_VERSION.as_bytes());
    buf.push(0);
    buf.extend_from_slice(effective_mode.as_str().as_bytes());
    buf.push(0);
    buf.extend_from_slice(evaluation.content_hash().as_bytes());
    buf.extend_from_slice(&guaranteed_ratio_millionths.to_be_bytes());
    buf.extend_from_slice(&online_opt_upper_bound.to_be_bytes());
    buf.extend_from_slice(&certified_instance_ratio_millionths.to_be_bytes());
    ContentHash::compute(&buf)
}

/// Solve the Track LL.1 submodular knapsack portfolio problem with a provable
/// `(1 - 1/e)` (Sviridenko 2004) or `(1 - 1/sqrt(e))` (fast) approximation certificate.
pub fn optimize_submodular_portfolio(
    problem: &SubmodularMoonshotSelectionProblem,
    mode: PortfolioAlgorithmMode,
) -> Result<SubmodularPortfolioSelection, SubmodularPortfolioError> {
    problem.validate()?;

    let effective_mode = match mode {
        PortfolioAlgorithmMode::Auto => {
            if problem.options.len() <= DEFAULT_SVIRIDENKO_MAX_CANDIDATES {
                PortfolioAlgorithmMode::SviridenkoThreeSeed
            } else {
                PortfolioAlgorithmMode::LazyDensityWithSingleton
            }
        }
        explicit => explicit,
    };

    let guaranteed_ratio_millionths = match effective_mode {
        PortfolioAlgorithmMode::SviridenkoThreeSeed => ONE_MINUS_INV_E_MILLIONTHS,
        PortfolioAlgorithmMode::LazyDensityWithSingleton => ONE_MINUS_INV_SQRT_E_MILLIONTHS,
        PortfolioAlgorithmMode::Auto => unreachable!("resolved above"),
    };

    let mut stats = LazyStats::default();
    let mut seed_subsets_evaluated: u64 = 0;

    let mut best_ids = BTreeSet::new();
    let mut best_order = Vec::new();
    let mut best_value = 0_i64;
    let mut best_effort = 0_u64;

    // 1. Always evaluate density lazy-greedy and unit-gain lazy-greedy from empty set.
    for density_weighted in [true, false] {
        seed_subsets_evaluated += 1;
        let (ids, order, val, eff) =
            lazy_greedy_from_seed(problem, &[], density_weighted, &mut stats)?;
        if is_better_candidate(val, eff, &ids, best_value, best_effort, &best_ids) {
            best_ids = ids;
            best_order = order;
            best_value = val;
            best_effort = eff;
        }
    }

    let feasible_ids: Vec<&str> = problem
        .options
        .iter()
        .filter(|(_, opt)| opt.effort_millionths <= problem.effort_budget_millionths)
        .map(|(id, _)| id.as_str())
        .collect();

    // 2. Always evaluate every feasible singleton (gives 1 - 1/sqrt(e) with density greedy).
    for &id in &feasible_ids {
        seed_subsets_evaluated += 1;
        let mut s = IncrementalState::new(problem);
        if s.try_add(id)?
            && is_better_candidate(
                s.total_value,
                s.selected_effort,
                &s.selected_ids,
                best_value,
                best_effort,
                &best_ids,
            )
        {
            best_ids = s.selected_ids;
            best_order = s.selection_order;
            best_value = s.total_value;
            best_effort = s.selected_effort;
        }
    }

    // 3. Under Sviridenko (2004) mode: enumerate all feasible pairs (size 2) and all
    //    feasible triples (size 3) with lazy-greedy density completion for exact (1 - 1/e).
    if effective_mode == PortfolioAlgorithmMode::SviridenkoThreeSeed {
        let m = feasible_ids.len();
        for i in 0..m {
            let eff_i = problem.options[feasible_ids[i]].effort_millionths;
            for j in (i + 1)..m {
                let eff_ij =
                    eff_i.saturating_add(problem.options[feasible_ids[j]].effort_millionths);
                if eff_ij > problem.effort_budget_millionths {
                    continue;
                }
                seed_subsets_evaluated += 1;
                let mut pair_state = IncrementalState::new(problem);
                pair_state.try_add(feasible_ids[i])?;
                pair_state.try_add(feasible_ids[j])?;
                if is_better_candidate(
                    pair_state.total_value,
                    pair_state.selected_effort,
                    &pair_state.selected_ids,
                    best_value,
                    best_effort,
                    &best_ids,
                ) {
                    best_ids = pair_state.selected_ids;
                    best_order = pair_state.selection_order;
                    best_value = pair_state.total_value;
                    best_effort = pair_state.selected_effort;
                }

                for k in (j + 1)..m {
                    let eff_ijk =
                        eff_ij.saturating_add(problem.options[feasible_ids[k]].effort_millionths);
                    if eff_ijk > problem.effort_budget_millionths {
                        continue;
                    }
                    seed_subsets_evaluated += 1;
                    let seed = [feasible_ids[i], feasible_ids[j], feasible_ids[k]];
                    let (ids, order, val, eff) =
                        lazy_greedy_from_seed(problem, &seed, true, &mut stats)?;
                    if is_better_candidate(val, eff, &ids, best_value, best_effort, &best_ids) {
                        best_ids = ids;
                        best_order = order;
                        best_value = val;
                        best_effort = eff;
                    }
                }
            }
        }
    }

    let evaluation = problem.evaluate_selection(&best_ids)?;
    let selected_value = evaluation.total_expected_information_value_millimillibits;
    let online_opt_upper_bound = compute_online_opt_upper_bound(problem, &evaluation)?;
    let certified_instance_ratio_millionths = if online_opt_upper_bound <= 0 {
        RATIO_UNIT_MILLIONTHS
    } else {
        let num = u128::from(u64::try_from(selected_value.max(0)).unwrap_or(0))
            .saturating_mul(u128::from(RATIO_UNIT_MILLIONTHS));
        u64::try_from(
            (num / (online_opt_upper_bound as u128)).min(u128::from(RATIO_UNIT_MILLIONTHS)),
        )
        .unwrap_or(RATIO_UNIT_MILLIONTHS)
    };
    let theoretical_opt_upper_bound = if selected_value <= 0 {
        0
    } else {
        let num =
            u128::from(selected_value as u64).saturating_mul(u128::from(RATIO_UNIT_MILLIONTHS));
        i64::try_from(num.div_ceil(u128::from(guaranteed_ratio_millionths))).unwrap_or(i64::MAX)
    };

    let per_selection_contributions = compute_contributions(problem, &best_order, selected_value)?;
    let boundary_sensitivity = compute_boundary_sensitivity(
        problem,
        &evaluation,
        guaranteed_ratio_millionths,
        online_opt_upper_bound,
    )?;
    let certificate_hash = compute_certificate_hash(
        &evaluation,
        effective_mode,
        guaranteed_ratio_millionths,
        online_opt_upper_bound,
        certified_instance_ratio_millionths,
    );

    let certificate = ApproximationCertificate {
        schema_version: SUBMODULAR_PORTFOLIO_SCHEMA_VERSION.to_string(),
        bead_id: SUBMODULAR_PORTFOLIO_BEAD_ID.to_string(),
        effective_mode,
        guaranteed_ratio_millionths,
        selected_value_millimillibits: selected_value,
        online_opt_upper_bound_millimillibits: online_opt_upper_bound,
        certified_instance_ratio_millionths,
        theoretical_opt_upper_bound_millimillibits: theoretical_opt_upper_bound,
        lazy_evaluations_performed: stats.evaluations,
        naive_evaluations_avoided: stats.avoided,
        seed_subsets_evaluated,
        per_selection_contributions,
        boundary_sensitivity,
        certificate_hash,
    };

    Ok(SubmodularPortfolioSelection {
        schema_version: SUBMODULAR_PORTFOLIO_SCHEMA_VERSION.to_string(),
        selected_ids: best_ids,
        evaluation,
        certificate,
    })
}

/// Compute the exact globally optimal feasible portfolio via deterministic brute-force
/// search for small instances (`|V| <= MAX_EXACT_BRUTE_FORCE_CANDIDATES = 20`).
pub fn solve_exact_optimal(
    problem: &SubmodularMoonshotSelectionProblem,
) -> Result<ExactOptimalPortfolio, SubmodularPortfolioError> {
    problem.validate()?;
    if problem.options.len() > MAX_EXACT_BRUTE_FORCE_CANDIDATES {
        return Err(SubmodularPortfolioError::TooManyCandidatesForExactSolver {
            candidate_count: problem.options.len(),
            max_allowed: MAX_EXACT_BRUTE_FORCE_CANDIDATES,
        });
    }

    let atom_ids: Vec<&String> = problem.unlock_atoms.keys().collect();
    let atom_index: BTreeMap<&str, usize> = atom_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    let atom_values: Vec<i64> = atom_ids
        .iter()
        .map(|id| problem.unlock_atoms[*id].information_value_millimillibits)
        .collect();

    struct FastOption {
        id: String,
        base_eiv: i64,
        effort: u64,
        atoms: Vec<usize>,
    }

    let options: Vec<FastOption> = problem
        .options
        .values()
        .map(|opt| FastOption {
            id: opt.moonshot_id.clone(),
            base_eiv: opt.base_eiv_millimillibits,
            effort: opt.effort_millionths,
            atoms: opt
                .unlock_atom_ids
                .iter()
                .map(|a| atom_index[a.as_str()])
                .collect(),
        })
        .collect();

    struct ExactSearchCtx<'a> {
        options: &'a [FastOption],
        budget: u64,
        atom_values: &'a [i64],
        atom_counts: Vec<u32>,
        cur_mask: u32,
        best_mask: u32,
        best_value: i64,
        best_effort: u64,
        evaluated: u64,
    }

    impl ExactSearchCtx<'_> {
        fn dfs(&mut self, idx: usize, cur_effort: u64, cur_value: i64) {
            if idx == self.options.len() {
                self.evaluated += 1;
                let better = cur_value
                    .cmp(&self.best_value)
                    .then_with(|| self.best_effort.cmp(&cur_effort))
                    == Ordering::Greater;
                if better {
                    self.best_value = cur_value;
                    self.best_effort = cur_effort;
                    self.best_mask = self.cur_mask;
                }
                return;
            }

            let opt = &self.options[idx];
            if let Some(next_effort) = cur_effort.checked_add(opt.effort)
                && next_effort <= self.budget
            {
                let mut gain = opt.base_eiv;
                for &a in &opt.atoms {
                    if self.atom_counts[a] == 0 {
                        gain = gain.saturating_add(self.atom_values[a]);
                    }
                    self.atom_counts[a] += 1;
                }
                self.cur_mask |= 1u32 << idx;
                self.dfs(idx + 1, next_effort, cur_value.saturating_add(gain));
                self.cur_mask &= !(1u32 << idx);
                for &a in &opt.atoms {
                    self.atom_counts[a] -= 1;
                }
            }

            self.dfs(idx + 1, cur_effort, cur_value);
        }
    }

    let mut ctx = ExactSearchCtx {
        options: &options,
        budget: problem.effort_budget_millionths,
        atom_values: &atom_values,
        atom_counts: vec![0u32; atom_values.len()],
        cur_mask: 0,
        best_mask: 0,
        best_value: 0,
        best_effort: 0,
        evaluated: 0,
    };
    ctx.dfs(0, 0, 0);

    let mut selected_ids = BTreeSet::new();
    for (idx, opt) in options.iter().enumerate() {
        if (ctx.best_mask & (1u32 << idx)) != 0 {
            selected_ids.insert(opt.id.clone());
        }
    }
    let evaluation = problem.evaluate_selection(&selected_ids)?;
    Ok(ExactOptimalPortfolio {
        selected_ids,
        evaluation,
        feasible_subsets_evaluated: ctx.evaluated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::submodular_moonshot_selection::{DependencyUnlockAtom, MoonshotSelectionOption};

    fn opt(id: &str, base: i64, effort: u64, atoms: &[&str]) -> MoonshotSelectionOption {
        MoonshotSelectionOption::try_new(
            id,
            base,
            effort,
            atoms.iter().map(|s| (*s).to_string()).collect(),
        )
        .expect("valid test option")
    }

    fn atom(id: &str, value: i64) -> DependencyUnlockAtom {
        DependencyUnlockAtom::try_new(id, value).expect("valid test atom")
    }

    fn assert_sviridenko_and_certificate_sound(problem: &SubmodularMoonshotSelectionProblem) {
        let approx =
            optimize_submodular_portfolio(problem, PortfolioAlgorithmMode::SviridenkoThreeSeed)
                .expect("sviridenko succeeds");
        let exact = solve_exact_optimal(problem).expect("exact solver succeeds");

        let f_s = approx
            .evaluation
            .total_expected_information_value_millimillibits;
        let opt_val = exact
            .evaluation
            .total_expected_information_value_millimillibits;
        let ub = approx.certificate.online_opt_upper_bound_millimillibits;

        // 1. Feasible solution cannot exceed true optimum, and sound upper bound cannot lie below OPT.
        assert!(f_s <= opt_val, "f(S)={f_s} exceeded OPT={opt_val}");
        assert!(
            opt_val <= ub,
            "sound online upper bound {ub} fell below true OPT={opt_val}"
        );
        // 2. Provable (1 - 1/e) approximation guarantee: f(S) / OPT >= 632_120 / 1_000_000.
        if opt_val > 0 {
            let lhs = u128::from(f_s as u64) * u128::from(RATIO_UNIT_MILLIONTHS);
            let rhs = u128::from(ONE_MINUS_INV_E_MILLIONTHS) * u128::from(opt_val as u64);
            assert!(
                lhs >= rhs,
                "f(S)={f_s} failed (1 - 1/e) guarantee against OPT={opt_val}"
            );
        }
        assert_eq!(
            approx.certificate.guaranteed_ratio_millionths,
            ONE_MINUS_INV_E_MILLIONTHS
        );
    }

    #[test]
    fn unit_01_empty_problem_returns_empty_with_full_ratio() {
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(1_000_000, vec![], vec![]).unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        assert!(res.selected_ids.is_empty());
        assert_eq!(
            res.certificate.certified_instance_ratio_millionths,
            RATIO_UNIT_MILLIONTHS
        );
    }

    #[test]
    fn unit_02_zero_budget_selects_nothing() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            0,
            vec![opt("m1", 500_000, 100_000, &["a1"])],
            vec![atom("a1", 200_000)],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_03_all_candidates_over_budget_selects_nothing() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            50_000,
            vec![
                opt("m1", 500_000, 100_000, &[]),
                opt("m2", 900_000, 200_000, &[]),
            ],
            vec![],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_04_classic_khuller_moss_naor_knapsack_trap() {
        // Density greedy picks small (density 2.0) and blocks large (value 1_000_000, cost 1_000_000),
        // getting only 20_000 vs OPT = 1_000_000 (2%). Sviridenko must defeat the trap completely.
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            1_000_000,
            vec![
                opt("tiny_high_density", 20_000, 10_000, &[]),
                opt("big_full_budget", 1_000_000, 1_000_000, &[]),
            ],
            vec![],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res =
            optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::SviridenkoThreeSeed).unwrap();
        assert!(res.selected_ids.contains("big_full_budget"));
        assert_eq!(
            res.evaluation
                .total_expected_information_value_millimillibits,
            1_000_000
        );
    }

    #[test]
    fn unit_05_two_item_knapsack_trap_defeated_by_sviridenko() {
        // Singletons have value <= 550k, density greedy takes decoy (cost 100k, val 150k)
        // preventing the pair (cost 500k + 500k, val 550k + 550k = 1.1M).
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            1_000_000,
            vec![
                opt("decoy", 150_000, 100_000, &[]),
                opt("half_a", 550_000, 500_000, &[]),
                opt("half_b", 550_000, 500_000, &[]),
            ],
            vec![],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res =
            optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::SviridenkoThreeSeed).unwrap();
        assert_eq!(
            res.evaluation
                .total_expected_information_value_millimillibits,
            1_100_000
        );
    }

    #[test]
    fn unit_06_three_item_sviridenko_seed_trap() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            900_000,
            vec![
                opt("bait", 200_000, 100_000, &[]),
                opt("tri_1", 400_000, 300_000, &["u1"]),
                opt("tri_2", 400_000, 300_000, &["u2"]),
                opt("tri_3", 400_000, 300_000, &["u3"]),
            ],
            vec![
                atom("u1", 100_000),
                atom("u2", 100_000),
                atom("u3", 100_000),
            ],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res =
            optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::SviridenkoThreeSeed).unwrap();
        assert_eq!(
            res.evaluation
                .total_expected_information_value_millimillibits,
            1_500_000
        );
    }

    #[test]
    fn unit_07_overlapping_unlock_atoms_diminishing_returns() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            600_000,
            vec![
                opt("m1", 100_000, 300_000, &["a", "b", "c"]),
                opt("m2", 100_000, 300_000, &["a", "b", "d"]),
                opt("m3", 100_000, 300_000, &["c", "e", "f"]),
                opt("m4", 80_000, 300_000, &["d", "e", "f"]),
            ],
            vec![
                atom("a", 200_000),
                atom("b", 200_000),
                atom("c", 200_000),
                atom("d", 200_000),
                atom("e", 200_000),
                atom("f", 200_000),
            ],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_08_modular_knapsack_8_candidates_exact_match() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            1_200_000,
            vec![
                opt("c1", 210_000, 300_000, &[]),
                opt("c2", 340_000, 450_000, &[]),
                opt("c3", 120_000, 150_000, &[]),
                opt("c4", 410_000, 600_000, &[]),
                opt("c5", 190_000, 250_000, &[]),
                opt("c6", 90_000, 100_000, &[]),
                opt("c7", 275_000, 350_000, &[]),
                opt("c8", 500_000, 700_000, &[]),
            ],
            vec![],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_09_pure_weighted_set_cover_10_candidates() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            1_000_000,
            vec![
                opt("s0", 0, 250_000, &["a0", "a1", "a2"]),
                opt("s1", 0, 250_000, &["a2", "a3", "a4"]),
                opt("s2", 0, 300_000, &["a4", "a5", "a6"]),
                opt("s3", 0, 350_000, &["a6", "a7", "a8"]),
                opt("s4", 0, 400_000, &["a0", "a3", "a6", "a9"]),
                opt("s5", 0, 200_000, &["a1", "a5"]),
                opt("s6", 0, 200_000, &["a7", "a9"]),
                opt("s7", 0, 450_000, &["a0", "a1", "a2", "a3", "a4"]),
                opt("s8", 0, 500_000, &["a5", "a6", "a7", "a8", "a9"]),
                opt("s9", 0, 150_000, &["a8", "a9"]),
            ],
            (0..10)
                .map(|i| atom(&format!("a{i}"), 100_000 + (i as i64) * 25_000))
                .collect(),
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_10_skewed_effort_12_candidates_vs_exact() {
        let atoms: Vec<_> = (0..8)
            .map(|i| atom(&format!("dep_{i}"), 80_000 + (i as i64) * 30_000))
            .collect();
        let options = vec![
            opt("m00", 50_000, 100_000, &["dep_0", "dep_1"]),
            opt("m01", 90_000, 250_000, &["dep_1", "dep_2"]),
            opt("m02", 140_000, 400_000, &["dep_2", "dep_3", "dep_4"]),
            opt("m03", 60_000, 150_000, &["dep_0", "dep_3"]),
            opt("m04", 220_000, 550_000, &["dep_4", "dep_5"]),
            opt("m05", 75_000, 180_000, &["dep_5", "dep_6"]),
            opt("m06", 180_000, 420_000, &["dep_6", "dep_7"]),
            opt("m07", 300_000, 700_000, &["dep_0", "dep_7"]),
            opt("m08", 40_000, 90_000, &["dep_2"]),
            opt("m09", 110_000, 260_000, &["dep_3", "dep_6"]),
            opt("m10", 160_000, 380_000, &["dep_1", "dep_5", "dep_7"]),
            opt("m11", 25_000, 70_000, &["dep_4"]),
        ];
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(1_100_000, options, atoms).unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_11_uniform_cost_cardinality_constraint_14_candidates() {
        let atoms: Vec<_> = (0..10).map(|i| atom(&format!("u{i}"), 150_000)).collect();
        let options: Vec<_> = (0..14)
            .map(|i| {
                let a = format!("u{}", i % 10);
                let b = format!("u{}", (i * 3 + 1) % 10);
                let c = format!("u{}", (i * 5 + 2) % 10);
                opt(
                    &format!("card_{i:02}"),
                    30_000 + (i as i64) * 5_000,
                    250_000,
                    &[&a, &b, &c],
                )
            })
            .collect();
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(1_000_000, options, atoms).unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_12_tight_budget_15_candidates_vs_exact() {
        let atoms: Vec<_> = (0..9).map(|i| atom(&format!("t{i}"), 120_000)).collect();
        let options: Vec<_> = (0..15)
            .map(|i| {
                let a = format!("t{}", i % 9);
                let b = format!("t{}", (i + 4) % 9);
                opt(
                    &format!("tight_{i:02}"),
                    45_000 + ((i * 17) % 90) as i64 * 1_000,
                    120_000 + ((i * 23) % 300) as u64 * 1_000,
                    &[&a, &b],
                )
            })
            .collect();
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(650_000, options, atoms).unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_13_generous_budget_selects_all_positive_items() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            10_000_000,
            vec![
                opt("a", 100_000, 100_000, &["x"]),
                opt("b", 200_000, 200_000, &["y"]),
                opt("c", 300_000, 300_000, &["z"]),
            ],
            vec![atom("x", 50_000), atom("y", 50_000), atom("z", 50_000)],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        assert_eq!(res.selected_ids.len(), 3);
        assert_eq!(
            res.certificate.certified_instance_ratio_millionths,
            RATIO_UNIT_MILLIONTHS
        );
    }

    #[test]
    fn unit_14_zero_value_candidates_are_not_wasted_budget() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            500_000,
            vec![
                opt("zero_1", 0, 100_000, &[]),
                opt("zero_2", 0, 100_000, &[]),
                opt("real", 250_000, 400_000, &["a"]),
            ],
            vec![atom("a", 100_000)],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        assert_eq!(res.selected_ids, BTreeSet::from(["real".to_string()]));
    }

    #[test]
    fn unit_15_redundant_atom_clone_never_selected_if_zero_marginal() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            600_000,
            vec![
                opt("primary", 0, 200_000, &["shared"]),
                opt("clone_zero_base", 0, 200_000, &["shared"]),
                opt("other", 50_000, 200_000, &[]),
            ],
            vec![atom("shared", 500_000)],
        )
        .unwrap();
        assert_sviridenko_and_certificate_sound(&p);
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        assert!(res.selected_ids.contains("other"));
        assert_eq!(res.selected_ids.len(), 2);
    }

    #[test]
    fn unit_16_chain_dependency_graph_16_candidates_vs_exact() {
        let atoms: Vec<_> = (0..12).map(|i| atom(&format!("k{i}"), 90_000)).collect();
        let options: Vec<_> = (0..16)
            .map(|i| {
                let a = format!("k{}", i % 12);
                let b = format!("k{}", (i + 1) % 12);
                opt(
                    &format!("chain_{i:02}"),
                    20_000 + (i as i64 % 5) * 15_000,
                    150_000 + (i as u64 % 4) * 75_000,
                    &[&a, &b],
                )
            })
            .collect();
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(950_000, options, atoms).unwrap();
        assert_sviridenko_and_certificate_sound(&p);
    }

    #[test]
    fn unit_17_lazy_greedy_avoids_redundant_marginal_evaluations() {
        let atoms: Vec<_> = (0..10).map(|i| atom(&format!("a{i}"), 100_000)).collect();
        let options: Vec<_> = (0..20)
            .map(|i| {
                let a = format!("a{}", i % 10);
                opt(
                    &format!("lazy_{i:02}"),
                    (20 - i) as i64 * 40_000,
                    100_000,
                    &[&a],
                )
            })
            .collect();
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(800_000, options, atoms).unwrap();
        let res =
            optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::LazyDensityWithSingleton)
                .unwrap();
        assert!(res.certificate.naive_evaluations_avoided > 0);
        assert!(res.certificate.lazy_evaluations_performed > 0);
    }

    #[test]
    fn unit_18_exact_solver_refuses_more_than_20_candidates_fail_closed() {
        let options: Vec<_> = (0..21)
            .map(|i| opt(&format!("m{i:02}"), 10_000, 50_000, &[]))
            .collect();
        let p =
            SubmodularMoonshotSelectionProblem::try_from_parts(500_000, options, vec![]).unwrap();
        assert!(matches!(
            solve_exact_optimal(&p),
            Err(SubmodularPortfolioError::TooManyCandidatesForExactSolver {
                candidate_count: 21,
                max_allowed: 20
            })
        ));
    }

    #[test]
    fn unit_19_contributions_sum_to_selected_total_value() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            900_000,
            vec![
                opt("a", 120_000, 300_000, &["u1", "u2"]),
                opt("b", 90_000, 300_000, &["u2", "u3"]),
                opt("c", 80_000, 300_000, &["u3", "u4"]),
            ],
            vec![
                atom("u1", 100_000),
                atom("u2", 100_000),
                atom("u3", 100_000),
                atom("u4", 100_000),
            ],
        )
        .unwrap();
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        let sum: i64 = res
            .certificate
            .per_selection_contributions
            .iter()
            .map(|c| c.marginal_eiv_millimillibits)
            .sum();
        assert_eq!(
            sum,
            res.evaluation
                .total_expected_information_value_millimillibits
        );
    }

    #[test]
    fn unit_20_boundary_sensitivity_identifies_valid_swaps() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            600_000,
            vec![
                opt("top_a", 300_000, 300_000, &["u1"]),
                opt("top_b", 290_000, 300_000, &["u2"]),
                opt("runner_up", 285_000, 300_000, &["u2"]),
                opt("weak", 10_000, 300_000, &[]),
            ],
            vec![atom("u1", 100_000), atom("u2", 100_000)],
        )
        .unwrap();
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        let swap_runner = res
            .certificate
            .boundary_sensitivity
            .iter()
            .find(|s| s.swap_out_id == "top_b" && s.swap_in_id == "runner_up")
            .expect("boundary swap top_b -> runner_up should be analyzed");
        assert!(swap_runner.preserves_approximation_bound);
        assert_eq!(swap_runner.value_delta_millimillibits, -5_000);
    }

    #[test]
    fn unit_21_deterministic_replay_and_input_order_invariance() {
        let opts_a = vec![
            opt("alpha", 150_000, 300_000, &["u1"]),
            opt("beta", 200_000, 400_000, &["u1", "u2"]),
            opt("gamma", 170_000, 300_000, &["u2"]),
        ];
        let mut opts_b = opts_a.clone();
        opts_b.reverse();
        let atoms = vec![atom("u1", 120_000), atom("u2", 180_000)];
        let pa = SubmodularMoonshotSelectionProblem::try_from_parts(700_000, opts_a, atoms.clone())
            .unwrap();
        let pb =
            SubmodularMoonshotSelectionProblem::try_from_parts(700_000, opts_b, atoms).unwrap();
        let ra = optimize_submodular_portfolio(&pa, PortfolioAlgorithmMode::Auto).unwrap();
        let rb = optimize_submodular_portfolio(&pb, PortfolioAlgorithmMode::Auto).unwrap();
        assert_eq!(ra, rb);
        assert_eq!(
            ra.certificate.certificate_hash,
            rb.certificate.certificate_hash
        );
    }

    #[test]
    fn unit_22_structured_log_event_serializes_bd_cixqu_45_fields() {
        let p = SubmodularMoonshotSelectionProblem::try_from_parts(
            500_000,
            vec![opt("m1", 200_000, 250_000, &["u1"])],
            vec![atom("u1", 100_000)],
        )
        .unwrap();
        let res = optimize_submodular_portfolio(&p, PortfolioAlgorithmMode::Auto).unwrap();
        let event = res.to_log_event(p.option_count());
        assert_eq!(
            event.schema_version,
            SUBMODULAR_PORTFOLIO_EVENT_SCHEMA_VERSION
        );
        assert_eq!(event.component, SUBMODULAR_PORTFOLIO_COMPONENT);
        assert_eq!(event.certificate_hash, res.certificate.certificate_hash);
        let json = serde_json::to_string(&event).expect("log event serializes");
        assert!(json.contains("guaranteed_ratio_millionths"));
        assert!(json.contains("online_opt_upper_bound_millimillibits"));
    }
}
