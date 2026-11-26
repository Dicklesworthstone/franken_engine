#![forbid(unsafe_code)]
#![cfg(feature = "governance-surfaces")]
//! Integration suite for Track LL.2 (`bd-cixqu.38.2`) and Track LL.3 (`bd-cixqu.38.3`):
//! 30+ real moonshot portfolio optimization scenarios over Track W.1 `EivScore`s
//! and Track LL.1 submodular dependency-unlock graphs, plus W.2 weekly report
//! quality-bound annotations, Ed25519 signing, and backward compatibility.

use std::collections::BTreeSet;

use frankenengine_engine::expected_info_value_scoring::{EivScore, PriorEvidence};
use frankenengine_engine::moonshot_weekly_report::{
    EffortEstimate, QUALITY_BOUND_OPTIMALITY_DISCLAIMER,
    QUALITY_BOUND_WEEKLY_REPORT_SCHEMA_VERSION, ReportConfig, ReportError, WeeklyRankedReport,
    WeeklyReportInput,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::SigningKey;
use frankenengine_engine::submodular_moonshot_selection::{
    DependencyUnlockAtom, MoonshotSelectionOption, SubmodularMoonshotSelectionProblem,
};
use frankenengine_engine::submodular_portfolio::{
    ONE_MINUS_INV_E_MILLIONTHS, ONE_MINUS_INV_SQRT_E_MILLIONTHS, PortfolioAlgorithmMode,
    RATIO_UNIT_MILLIONTHS, optimize_submodular_portfolio, solve_exact_optimal,
};

struct ProjectMoonshotSpec {
    id: &'static str,
    alpha: u32,
    beta: u32,
    effort_millionths: u64,
    effort_bucket: EffortEstimate,
    unlocks: &'static [&'static str],
}

/// Real FrankenEngine roadmap tracks (A..RR) modeled with Bayesian priors,
/// effort estimates, and shared dependency-unlock atoms.
const PROJECT_HISTORY_MOONSHOTS: &[ProjectMoonshotSpec] = &[
    ProjectMoonshotSpec {
        id: "track-a-receipt-mmr",
        alpha: 2,
        beta: 2,
        effort_millionths: 250_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &["atom-signed-evidence", "atom-replay-anchor"],
    },
    ProjectMoonshotSpec {
        id: "track-b-fleet-convergence",
        alpha: 3,
        beta: 2,
        effort_millionths: 300_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &["atom-fleet-quorum", "atom-slo-envelope"],
    },
    ProjectMoonshotSpec {
        id: "track-c-effect-sets",
        alpha: 1,
        beta: 1,
        effort_millionths: 200_000,
        effort_bucket: EffortEstimate::Small,
        unlocks: &["atom-effect-algebra", "atom-commutation"],
    },
    ProjectMoonshotSpec {
        id: "track-g-ifc-runtime-guards",
        alpha: 2,
        beta: 3,
        effort_millionths: 350_000,
        effort_bucket: EffortEstimate::Large,
        unlocks: &["atom-ifc-soundness", "atom-commutation"],
    },
    ProjectMoonshotSpec {
        id: "track-p-wasm-esm-lane",
        alpha: 1,
        beta: 2,
        effort_millionths: 400_000,
        effort_bucket: EffortEstimate::Large,
        unlocks: &["atom-wasm-boundary", "atom-capability-gate"],
    },
    ProjectMoonshotSpec {
        id: "track-t-bonawitz-secagg",
        alpha: 2,
        beta: 1,
        effort_millionths: 320_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &["atom-privacy-agg", "atom-fleet-quorum"],
    },
    ProjectMoonshotSpec {
        id: "track-u-redteam-generator",
        alpha: 1,
        beta: 3,
        effort_millionths: 450_000,
        effort_bucket: EffortEstimate::Large,
        unlocks: &["atom-adversarial-corpus", "atom-capability-gate"],
    },
    ProjectMoonshotSpec {
        id: "track-v-self-replacement",
        alpha: 4,
        beta: 3,
        effort_millionths: 500_000,
        effort_bucket: EffortEstimate::Epic,
        unlocks: &["atom-translation-validation", "atom-signed-evidence"],
    },
    ProjectMoonshotSpec {
        id: "track-ee-proof-memo-cache",
        alpha: 2,
        beta: 2,
        effort_millionths: 220_000,
        effort_bucket: EffortEstimate::Small,
        unlocks: &["atom-translation-validation", "atom-log-n-verify"],
    },
    ProjectMoonshotSpec {
        id: "track-gg-conformal-guardplane",
        alpha: 3,
        beta: 3,
        effort_millionths: 280_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &["atom-calibration", "atom-slo-envelope"],
    },
    ProjectMoonshotSpec {
        id: "track-hh-mazurkiewicz-replay",
        alpha: 1,
        beta: 1,
        effort_millionths: 260_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &["atom-commutation", "atom-replay-anchor"],
    },
    ProjectMoonshotSpec {
        id: "track-jj-bocpd-changepoint",
        alpha: 2,
        beta: 4,
        effort_millionths: 240_000,
        effort_bucket: EffortEstimate::Small,
        unlocks: &["atom-calibration", "atom-adversarial-corpus"],
    },
    ProjectMoonshotSpec {
        id: "track-kk-kl-capacity-saturation",
        alpha: 1,
        beta: 2,
        effort_millionths: 360_000,
        effort_bucket: EffortEstimate::Large,
        unlocks: &["atom-adversarial-corpus", "atom-privacy-agg"],
    },
    ProjectMoonshotSpec {
        id: "track-mm-sme-ifc-mode",
        alpha: 3,
        beta: 4,
        effort_millionths: 420_000,
        effort_bucket: EffortEstimate::Large,
        unlocks: &["atom-ifc-soundness", "atom-effect-algebra"],
    },
    ProjectMoonshotSpec {
        id: "track-oo-lean4-fleet-proof",
        alpha: 1,
        beta: 1,
        effort_millionths: 310_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &[
            "atom-fleet-quorum",
            "atom-slo-envelope",
            "atom-signed-evidence",
        ],
    },
    ProjectMoonshotSpec {
        id: "track-rr-pac-bayes-promotion",
        alpha: 2,
        beta: 1,
        effort_millionths: 270_000,
        effort_bucket: EffortEstimate::Medium,
        unlocks: &["atom-log-n-verify", "atom-calibration"],
    },
];

const PROJECT_UNLOCK_ATOMS: &[(&str, i64)] = &[
    ("atom-signed-evidence", 95_000),
    ("atom-replay-anchor", 85_000),
    ("atom-fleet-quorum", 110_000),
    ("atom-slo-envelope", 75_000),
    ("atom-effect-algebra", 90_000),
    ("atom-commutation", 105_000),
    ("atom-ifc-soundness", 125_000),
    ("atom-wasm-boundary", 80_000),
    ("atom-capability-gate", 100_000),
    ("atom-privacy-agg", 95_000),
    ("atom-adversarial-corpus", 115_000),
    ("atom-translation-validation", 120_000),
    ("atom-log-n-verify", 70_000),
    ("atom-calibration", 88_000),
];

fn build_history_problem(
    budget_millionths: u64,
    subset_len: usize,
    epoch_raw: u64,
) -> (SubmodularMoonshotSelectionProblem, Vec<WeeklyReportInput>) {
    let epoch = SecurityEpoch::from_raw(epoch_raw);
    let mut options = Vec::new();
    let mut weekly_inputs = Vec::new();
    for spec in PROJECT_HISTORY_MOONSHOTS.iter().take(subset_len) {
        let score = EivScore::compute(
            spec.id,
            PriorEvidence::try_new(spec.alpha, spec.beta).unwrap(),
            epoch_raw * 1_000,
            epoch,
        );
        let unlock_set: BTreeSet<String> = spec.unlocks.iter().map(|s| (*s).to_string()).collect();
        options.push(
            MoonshotSelectionOption::from_eiv_score(&score, spec.effort_millionths, unlock_set)
                .unwrap(),
        );
        weekly_inputs.push(WeeklyReportInput {
            eiv_score: score,
            effort: spec.effort_bucket,
            dependency_unlocks: spec.unlocks.len() as u32,
        });
    }
    let atoms = PROJECT_UNLOCK_ATOMS
        .iter()
        .map(|(id, v)| DependencyUnlockAtom::try_new(*id, *v).unwrap())
        .collect();
    let problem =
        SubmodularMoonshotSelectionProblem::try_from_parts(budget_millionths, options, atoms)
            .unwrap();
    (problem, weekly_inputs)
}

fn verify_portfolio_scenario(budget_millionths: u64, subset_len: usize, epoch_raw: u64) {
    let (problem, weekly_inputs) = build_history_problem(budget_millionths, subset_len, epoch_raw);
    let selection =
        optimize_submodular_portfolio(&problem, PortfolioAlgorithmMode::SviridenkoThreeSeed)
            .expect("sviridenko optimization succeeds");
    let exact = solve_exact_optimal(&problem).expect("exact optimal succeeds");

    let f_s = selection
        .evaluation
        .total_expected_information_value_millimillibits;
    let opt = exact
        .evaluation
        .total_expected_information_value_millimillibits;
    let ub = selection.certificate.online_opt_upper_bound_millimillibits;

    assert!(selection.evaluation.selected_effort_millionths <= budget_millionths);
    assert!(f_s <= opt);
    assert!(opt <= ub);
    if opt > 0 {
        let lhs = u128::from(f_s as u64) * u128::from(RATIO_UNIT_MILLIONTHS);
        let rhs = u128::from(ONE_MINUS_INV_E_MILLIONTHS) * u128::from(opt as u64);
        assert!(
            lhs >= rhs,
            "budget={budget_millionths} subset={subset_len}: f(S)={f_s} < (1-1/e)*OPT ({opt})"
        );
    }

    // Attach to W.2 weekly report and verify LL.3 invariants
    let base = WeeklyRankedReport::assemble(
        weekly_inputs,
        ReportConfig::default(),
        epoch_raw,
        epoch_raw * 604_800_000_000_000,
        SecurityEpoch::from_raw(epoch_raw),
    )
    .unwrap();
    let base_hash = base.content_hash();
    let qb = base.with_quality_bound(&selection);
    assert_eq!(
        qb.schema_version,
        QUALITY_BOUND_WEEKLY_REPORT_SCHEMA_VERSION
    );
    assert_eq!(qb.base_report.content_hash(), base_hash);
    assert!(
        qb.header_disclaimer
            .contains(QUALITY_BOUND_OPTIMALITY_DISCLAIMER)
    );
    let md = qb.render_operator_markdown();
    assert!(md.contains(QUALITY_BOUND_OPTIMALITY_DISCLAIMER));
}

macro_rules! history_portfolio_case {
    ($name:ident, $budget:expr, $subset:expr, $epoch:expr) => {
        #[test]
        fn $name() {
            verify_portfolio_scenario($budget, $subset, $epoch);
        }
    };
}

// 30 distinct real-history moonshot portfolio scenarios spanning budgets & cohort sizes
history_portfolio_case!(portfolio_case_01_b200k_n6, 200_000, 6, 1);
history_portfolio_case!(portfolio_case_02_b350k_n6, 350_000, 6, 2);
history_portfolio_case!(portfolio_case_03_b500k_n6, 500_000, 6, 3);
history_portfolio_case!(portfolio_case_04_b750k_n6, 750_000, 6, 4);
history_portfolio_case!(portfolio_case_05_b1000k_n6, 1_000_000, 6, 5);
history_portfolio_case!(portfolio_case_06_b300k_n8, 300_000, 8, 6);
history_portfolio_case!(portfolio_case_07_b550k_n8, 550_000, 8, 7);
history_portfolio_case!(portfolio_case_08_b800k_n8, 800_000, 8, 8);
history_portfolio_case!(portfolio_case_09_b1100k_n8, 1_100_000, 8, 9);
history_portfolio_case!(portfolio_case_10_b1500k_n8, 1_500_000, 8, 10);
history_portfolio_case!(portfolio_case_11_b400k_n10, 400_000, 10, 11);
history_portfolio_case!(portfolio_case_12_b650k_n10, 650_000, 10, 12);
history_portfolio_case!(portfolio_case_13_b900k_n10, 900_000, 10, 13);
history_portfolio_case!(portfolio_case_14_b1250k_n10, 1_250_000, 10, 14);
history_portfolio_case!(portfolio_case_15_b1750k_n10, 1_750_000, 10, 15);
history_portfolio_case!(portfolio_case_16_b500k_n12, 500_000, 12, 16);
history_portfolio_case!(portfolio_case_17_b750k_n12, 750_000, 12, 17);
history_portfolio_case!(portfolio_case_18_b1000k_n12, 1_000_000, 12, 18);
history_portfolio_case!(portfolio_case_19_b1400k_n12, 1_400_000, 12, 19);
history_portfolio_case!(portfolio_case_20_b2000k_n12, 2_000_000, 12, 20);
history_portfolio_case!(portfolio_case_21_b450k_n14, 450_000, 14, 21);
history_portfolio_case!(portfolio_case_22_b850k_n14, 850_000, 14, 22);
history_portfolio_case!(portfolio_case_23_b1200k_n14, 1_200_000, 14, 23);
history_portfolio_case!(portfolio_case_24_b1600k_n14, 1_600_000, 14, 24);
history_portfolio_case!(portfolio_case_25_b2200k_n14, 2_200_000, 14, 25);
history_portfolio_case!(portfolio_case_26_b600k_n16, 600_000, 16, 26);
history_portfolio_case!(portfolio_case_27_b1000k_n16, 1_000_000, 16, 27);
history_portfolio_case!(portfolio_case_28_b1500k_n16, 1_500_000, 16, 28);
history_portfolio_case!(portfolio_case_29_b2500k_n16, 2_500_000, 16, 29);
history_portfolio_case!(portfolio_case_30_b4000k_n16, 4_000_000, 16, 30);

#[test]
fn large_scale_150_moonshot_portfolio_runs_fast_auto_mode_with_certificate() {
    let epoch = SecurityEpoch::from_raw(42);
    let atoms: Vec<_> = (0..30)
        .map(|i| {
            DependencyUnlockAtom::try_new(format!("cap_{i:02}"), 60_000 + (i as i64) * 4_000)
                .unwrap()
        })
        .collect();
    let options: Vec<_> = (0..150)
        .map(|i| {
            let score = EivScore::compute(
                format!("moonshot-{i:03}"),
                PriorEvidence::try_new(1 + (i % 5) as u32, 1 + ((i * 3) % 5) as u32).unwrap(),
                i as u64,
                epoch,
            );
            let unlocks = BTreeSet::from([
                format!("cap_{:02}", i % 30),
                format!("cap_{:02}", (i * 7 + 3) % 30),
            ]);
            MoonshotSelectionOption::from_eiv_score(
                &score,
                100_000 + ((i * 19) % 400) as u64 * 1_000,
                unlocks,
            )
            .unwrap()
        })
        .collect();

    let problem =
        SubmodularMoonshotSelectionProblem::try_from_parts(2_500_000, options, atoms).unwrap();
    let selection = optimize_submodular_portfolio(&problem, PortfolioAlgorithmMode::Auto)
        .expect("150-moonshot auto mode succeeds");
    assert_eq!(
        selection.certificate.effective_mode,
        PortfolioAlgorithmMode::LazyDensityWithSingleton
    );
    assert_eq!(
        selection.certificate.guaranteed_ratio_millionths,
        ONE_MINUS_INV_SQRT_E_MILLIONTHS
    );
    assert!(selection.certificate.naive_evaluations_avoided > 0);
    assert!(
        selection
            .evaluation
            .total_expected_information_value_millimillibits
            <= selection.certificate.online_opt_upper_bound_millimillibits
    );
}

#[test]
fn signed_quality_bound_weekly_report_verifies_and_detects_tampering() {
    let (problem, weekly_inputs) = build_history_problem(1_200_000, 12, 7);
    let selection = optimize_submodular_portfolio(&problem, PortfolioAlgorithmMode::Auto).unwrap();
    let base = WeeklyRankedReport::assemble(
        weekly_inputs,
        ReportConfig::default(),
        7,
        7_000_000,
        SecurityEpoch::from_raw(7),
    )
    .unwrap();
    let signing_key = SigningKey::from_bytes([0x42; 32]).unwrap();
    let mut signed = base
        .with_quality_bound(&selection)
        .sign(&signing_key)
        .unwrap();
    signed.verify().expect("valid signature verifies");

    // Structured bd-cixqu.45 event check
    let log_event = signed.report.to_log_event();
    assert_eq!(
        log_event.certificate_hash,
        selection.certificate.certificate_hash
    );
    assert_eq!(log_event.report_content_hash, signed.content_hash);

    // Mutate disclaimer and ensure fail-closed tamper detection
    signed.report.header_disclaimer.push_str(" (tampered)");
    assert_eq!(signed.verify(), Err(ReportError::ContentHashMismatch));
}
