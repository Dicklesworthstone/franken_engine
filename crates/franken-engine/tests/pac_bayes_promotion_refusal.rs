#![forbid(unsafe_code)]
#![cfg(feature = "governance-surfaces")]
//! Integration negative-test & composition suite for RR.2 (`bd-cixqu.44.2`) and
//! RR.3 (`bd-cixqu.44.3`): hard fail-closed refusal when Catoni (2007)
//! PAC-Bayes certified performance minus complexity penalty does not strictly
//! exceed the baseline threshold.

use frankenengine_engine::pac_bayes_bound::{
    EligibilitySideConditions, FAIL_CLOSED_PAC_BAYES_INSUFFICIENT,
    FAIL_CLOSED_PAC_BAYES_INVALID_INPUT, FAIL_CLOSED_PAC_BAYES_SAMPLE_TOO_SMALL,
    HypothesisDistribution, MILLION, PAC_BAYES_FORM_CATONI_2007,
    PAC_BAYES_PARAMETERS_SCHEMA_VERSION, PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION,
    PAC_BAYES_PROMOTION_EVENT_SCHEMA_VERSION, PacBayesParameters, PacBayesPromotionRequest,
    PromotionRequestedState, PromotionVerdict, distribution, evaluate_promotion_eligibility,
};

const PARAMETERS_JSON: &str = include_str!("../../../docs/pac_bayes_parameters_v1.json");

fn load_checked_in_parameters() -> PacBayesParameters {
    let params: PacBayesParameters =
        serde_json::from_str(PARAMETERS_JSON).expect("docs/pac_bayes_parameters_v1.json parses");
    params
        .validate()
        .expect("checked-in PAC-Bayes parameters are valid");
    params
}

fn uniform_prior() -> HypothesisDistribution {
    distribution(&[
        ("hostcall_elision", 500_000),
        ("typed_slot_fastpath", 500_000),
    ])
}

fn low_kl_posterior() -> HypothesisDistribution {
    distribution(&[
        ("hostcall_elision", 550_000),
        ("typed_slot_fastpath", 450_000),
    ])
}

fn high_kl_posterior() -> HypothesisDistribution {
    distribution(&[
        ("hostcall_elision", 999_000),
        ("typed_slot_fastpath", 1_000),
    ])
}

fn multi_hypothesis_prior() -> HypothesisDistribution {
    distribution(&[
        ("h0", 100_000),
        ("h1", 100_000),
        ("h2", 100_000),
        ("h3", 100_000),
        ("h4", 100_000),
        ("h5", 100_000),
        ("h6", 100_000),
        ("h7", 100_000),
        ("h8", 100_000),
        ("h9", 100_000),
    ])
}

fn peaked_multi_posterior() -> HypothesisDistribution {
    distribution(&[
        ("h0", 991_000),
        ("h1", 1_000),
        ("h2", 1_000),
        ("h3", 1_000),
        ("h4", 1_000),
        ("h5", 1_000),
        ("h6", 1_000),
        ("h7", 1_000),
        ("h8", 1_000),
        ("h9", 1_000),
    ])
}

fn base_request() -> PacBayesPromotionRequest {
    PacBayesPromotionRequest {
        candidate_id: "cand-proof-specialized-fastpath".to_string(),
        requested_state: PromotionRequestedState::Promote,
        baseline_performance_millionths: 800_000,
        empirical_performance_millionths: 960_000,
        additional_complexity_penalty_millionths: 0,
        prior: uniform_prior(),
        posterior: low_kl_posterior(),
        sample_size: 10_000,
        throughput_delta_millionths: 180_000,
        high_transfer_confidence: false,
        low_transfer_confidence: false,
        side_conditions: EligibilitySideConditions::all_met(),
    }
}

#[test]
fn case_01_checked_in_parameters_declare_catoni_2007_delta_and_epsilon() {
    let params = load_checked_in_parameters();
    assert_eq!(params.schema_version, PAC_BAYES_PARAMETERS_SCHEMA_VERSION);
    assert_eq!(params.form, PAC_BAYES_FORM_CATONI_2007);
    assert_eq!(params.delta_millionths, 50_000);
    assert_eq!(params.epsilon_millionths, 10_000);
    assert_eq!(params.catoni_lambda_millionths, 100_000);
    assert_eq!(params.complexity_penalty_weight_millionths, MILLION);
    assert!(params.strict_inequality_required);
}

#[test]
fn case_02_strong_candidate_clearing_catoni_bound_promotes() {
    let params = load_checked_in_parameters();
    let decision = evaluate_promotion_eligibility(&base_request(), &params);
    assert_eq!(decision.verdict, PromotionVerdict::Promote);
    assert!(decision.eligible);
    assert!(decision.pac_criterion_passed);
    assert!(decision.fail_closed_reason_codes.is_empty());
    assert!(decision.certified_performance_millionths > decision.required_threshold_millionths);
    assert!(decision.margin_above_threshold_millionths > 0);
}

#[test]
fn case_03_exact_equality_at_baseline_with_zero_epsilon_is_hard_refused() {
    let mut params = load_checked_in_parameters();
    params.epsilon_millionths = 0;

    let probe = evaluate_promotion_eligibility(&base_request(), &params);
    let exact_bound = probe.pac_lower_bound_performance_millionths;

    let mut req = base_request();
    req.baseline_performance_millionths = exact_bound;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(!decision.pac_criterion_passed);
    assert_eq!(decision.margin_above_baseline_millionths, 0);
    assert_eq!(decision.margin_above_threshold_millionths, 0);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_04_exact_equality_at_baseline_plus_epsilon_is_hard_refused() {
    let params = load_checked_in_parameters();
    let probe = evaluate_promotion_eligibility(&base_request(), &params);
    let exact_certified = probe.certified_performance_millionths;

    let mut req = base_request();
    req.baseline_performance_millionths = exact_certified - params.epsilon_millionths;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(!decision.pac_criterion_passed);
    assert_eq!(decision.margin_above_threshold_millionths, 0);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_05_one_millionth_above_threshold_passes_strict_inequality() {
    let params = load_checked_in_parameters();
    let probe = evaluate_promotion_eligibility(&base_request(), &params);
    let exact_certified = probe.certified_performance_millionths;

    let mut req = base_request();
    req.baseline_performance_millionths = exact_certified - params.epsilon_millionths - 1;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::Promote);
    assert!(decision.eligible);
    assert!(decision.pac_criterion_passed);
    assert_eq!(decision.margin_above_threshold_millionths, 1);
}

#[test]
fn case_06_pac_bound_below_baseline_is_hard_refused() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.empirical_performance_millionths = 790_000;
    req.baseline_performance_millionths = 850_000;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(decision.margin_above_baseline_millionths < 0);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_07_high_empirical_performance_rejected_when_high_complexity_penalty_violates_inequality() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    // Empirical is +18% above baseline, but explicit complexity penalty wipes out margin.
    req.baseline_performance_millionths = 800_000;
    req.empirical_performance_millionths = 980_000;
    req.additional_complexity_penalty_millionths = 175_000;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert!(req.empirical_performance_millionths > req.baseline_performance_millionths + 150_000);
    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(!decision.pac_criterion_passed);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_08_high_empirical_performance_rejected_when_high_kl_and_small_n_pull_catoni_bound_down() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    // Empirical is 96% vs 75% baseline, yet sharply concentrated posterior over 10 hypotheses
    // with only n = 100 samples inflates Catoni KL/n complexity term below threshold.
    req.baseline_performance_millionths = 750_000;
    req.empirical_performance_millionths = 960_000;
    req.prior = multi_hypothesis_prior();
    req.posterior = peaked_multi_posterior();
    req.sample_size = 100;
    let decision = evaluate_promotion_eligibility(&req, &params);

    let bound = decision.pac_bound.as_ref().expect("bound computed");
    assert!(bound.kl_divergence_millionths > 2_000_000);
    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_09_exact_equality_after_subtracting_complexity_penalty_is_refused() {
    let mut params = load_checked_in_parameters();
    params.epsilon_millionths = 0;

    let probe = evaluate_promotion_eligibility(&base_request(), &params);
    let penalty_to_hit_baseline = probe
        .pac_lower_bound_performance_millionths
        .saturating_sub(base_request().baseline_performance_millionths);

    let mut req = base_request();
    req.additional_complexity_penalty_millionths = penalty_to_hit_baseline;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(
        decision.certified_performance_millionths,
        req.baseline_performance_millionths
    );
    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_10_complexity_penalty_weight_above_one_refuses_marginal_candidate() {
    let mut params = load_checked_in_parameters();
    params.epsilon_millionths = 0;

    let mut req = base_request();
    req.prior = multi_hypothesis_prior();
    req.posterior = peaked_multi_posterior();
    req.sample_size = 1_000;

    let base_decision = evaluate_promotion_eligibility(&req, &params);
    // Anchor baseline just below certified performance under weight=1.0
    req.baseline_performance_millionths = base_decision.certified_performance_millionths - 500;
    let pass_at_1x = evaluate_promotion_eligibility(&req, &params);
    assert_eq!(pass_at_1x.verdict, PromotionVerdict::Promote);

    // Raising penalty weight to 2.0x must push the same marginal candidate to FailClosed
    params.complexity_penalty_weight_millionths = 2 * MILLION;
    let refused_at_2x = evaluate_promotion_eligibility(&req, &params);
    assert_eq!(refused_at_2x.verdict, PromotionVerdict::FailClosed);
    assert!(!refused_at_2x.eligible);
    assert!(
        refused_at_2x
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_11_sample_size_below_policy_minimum_is_hard_refused() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.sample_size = params.min_sample_size - 1;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_SAMPLE_TOO_SMALL.to_string())
    );
}

#[test]
fn case_12_zero_sample_size_fails_closed_as_invalid_input() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.sample_size = 0;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(decision.pac_bound.is_none());
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INVALID_INPUT.to_string())
    );
}

#[test]
fn case_13_missing_prior_support_fails_closed() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.posterior = distribution(&[("unseen_hypothesis", MILLION)]);
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(decision.pac_bound.is_none());
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INVALID_INPUT.to_string())
    );
}

#[test]
fn case_14_out_of_range_performance_inputs_fail_closed() {
    let params = load_checked_in_parameters();
    let mut bad_emp = base_request();
    bad_emp.empirical_performance_millionths = MILLION + 1;
    let d1 = evaluate_promotion_eligibility(&bad_emp, &params);
    assert_eq!(d1.verdict, PromotionVerdict::FailClosed);
    assert!(
        d1.fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INVALID_INPUT.to_string())
    );

    let mut bad_base = base_request();
    bad_base.baseline_performance_millionths = MILLION + 1;
    let d2 = evaluate_promotion_eligibility(&bad_base, &params);
    assert_eq!(d2.verdict, PromotionVerdict::FailClosed);
    assert!(
        d2.fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INVALID_INPUT.to_string())
    );
}

#[test]
fn case_15_tampered_policy_parameters_fail_closed() {
    let base_params = load_checked_in_parameters();

    // Relaxing strict inequality is forbidden
    let mut relaxed = base_params.clone();
    relaxed.strict_inequality_required = false;
    assert_eq!(
        evaluate_promotion_eligibility(&base_request(), &relaxed).verdict,
        PromotionVerdict::FailClosed
    );

    // Relaxing bound form away from Catoni 2007 is forbidden
    let mut non_catoni = base_params.clone();
    non_catoni.form = "mcallester_1999".to_string();
    assert_eq!(
        evaluate_promotion_eligibility(&base_request(), &non_catoni).verdict,
        PromotionVerdict::FailClosed
    );

    // Under-weighting complexity penalty below 1.0x is forbidden
    let mut underweighted = base_params;
    underweighted.complexity_penalty_weight_millionths = 999_999;
    assert_eq!(
        evaluate_promotion_eligibility(&base_request(), &underweighted).verdict,
        PromotionVerdict::FailClosed
    );
}

#[test]
fn case_16_pin_requires_pac_clearance_plus_high_delta_and_transfer_confidence() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.requested_state = PromotionRequestedState::Pin;
    req.throughput_delta_millionths = 300_000;
    req.high_transfer_confidence = true;
    let decision = evaluate_promotion_eligibility(&req, &params);
    assert_eq!(decision.verdict, PromotionVerdict::Pin);
    assert!(decision.eligible);
}

#[test]
fn case_17_pac_pass_with_low_throughput_delta_stays_observe_only() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.throughput_delta_millionths = 45_000;
    req.low_transfer_confidence = true;
    let decision = evaluate_promotion_eligibility(&req, &params);
    assert_eq!(decision.verdict, PromotionVerdict::Observe);
    assert!(!decision.eligible);
    assert!(decision.pac_criterion_passed);
}

#[test]
fn case_18_composes_with_bd_4j2ck_semantic_divergence_blocks_even_when_pac_passes() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.side_conditions.semantic_parity_matched = false;
    let decision = evaluate_promotion_eligibility(&req, &params);

    assert!(decision.pac_criterion_passed);
    assert_eq!(decision.verdict, PromotionVerdict::FailClosed);
    assert!(!decision.eligible);
    assert!(
        decision
            .fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-SEMANTIC-DIVERGENCE".to_string())
    );
}

#[test]
fn case_19_composes_with_bd_4j2ck_tail_regression_and_rollback_unready() {
    let params = load_checked_in_parameters();

    let mut tail_req = base_request();
    tail_req.side_conditions.tail_budget_ok = false;
    let tail_dec = evaluate_promotion_eligibility(&tail_req, &params);
    assert_eq!(tail_dec.verdict, PromotionVerdict::FailClosed);
    assert!(
        tail_dec
            .fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-TAIL-REGRESSION".to_string())
    );

    let mut rb_req = base_request();
    rb_req.side_conditions.rollback_ready = false;
    let rb_dec = evaluate_promotion_eligibility(&rb_req, &params);
    assert_eq!(rb_dec.verdict, PromotionVerdict::FailClosed);
    assert!(
        rb_dec
            .fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-ROLLBACK-UNREADY".to_string())
    );
}

#[test]
fn case_20_composes_with_bd_4j2ck_synthetic_contamination_and_stale_evidence() {
    let params = load_checked_in_parameters();

    let mut syn_req = base_request();
    syn_req.side_conditions.no_synthetic_contamination = false;
    let syn_dec = evaluate_promotion_eligibility(&syn_req, &params);
    assert_eq!(syn_dec.verdict, PromotionVerdict::FailClosed);
    assert!(
        syn_dec
            .fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-SYNTHETIC-CONTAMINATION".to_string())
    );

    let mut stale_req = base_request();
    stale_req.side_conditions.proof_inputs_current = false;
    let stale_dec = evaluate_promotion_eligibility(&stale_req, &params);
    assert_eq!(stale_dec.verdict, PromotionVerdict::FailClosed);
    assert!(
        stale_dec
            .fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-STALE-EVIDENCE".to_string())
    );
}

#[test]
fn case_21_composes_with_contract_revision_and_support_surface_failures() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.side_conditions.contract_report_passed = false;
    req.side_conditions.source_revision_aligned = false;
    req.side_conditions.support_surface_aligned = false;
    let dec = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(dec.verdict, PromotionVerdict::FailClosed);
    assert!(
        dec.fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-CONTRACT-FAILED".to_string())
    );
    assert!(
        dec.fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-SOURCE-REVISION-MISMATCH".to_string())
    );
    assert!(
        dec.fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-SUPPORT-TRUTH-DRIFT".to_string())
    );
}

#[test]
fn case_22_accumulates_both_side_condition_and_pac_bayes_failures() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.side_conditions.safe_mode_ready = false;
    req.baseline_performance_millionths = 990_000;
    let dec = evaluate_promotion_eligibility(&req, &params);

    assert_eq!(dec.verdict, PromotionVerdict::FailClosed);
    assert!(
        dec.fail_closed_reason_codes
            .contains(&"FE-OPT-PROMO-ROLLBACK-UNREADY".to_string())
    );
    assert!(
        dec.fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}

#[test]
fn case_23_monotonicity_in_kl_divergence_and_sample_size() {
    let params = load_checked_in_parameters();

    let mut low_kl_req = base_request();
    low_kl_req.sample_size = 500;
    let mut high_kl_req = low_kl_req.clone();
    high_kl_req.posterior = high_kl_posterior();

    let low_kl_dec = evaluate_promotion_eligibility(&low_kl_req, &params);
    let high_kl_dec = evaluate_promotion_eligibility(&high_kl_req, &params);
    assert!(
        low_kl_dec.certified_performance_millionths >= high_kl_dec.certified_performance_millionths
    );

    let mut large_n_req = high_kl_req.clone();
    large_n_req.sample_size = 50_000;
    let large_n_dec = evaluate_promotion_eligibility(&large_n_req, &params);
    assert!(
        large_n_dec.certified_performance_millionths
            >= high_kl_dec.certified_performance_millionths
    );
}

#[test]
fn case_24_deterministic_replay_produces_identical_decision_and_hash() {
    let params = load_checked_in_parameters();
    let req = base_request();

    let first = evaluate_promotion_eligibility(&req, &params);
    let second = evaluate_promotion_eligibility(&req, &params);
    assert_eq!(first, second);
    assert_eq!(first.decision_hash, second.decision_hash);
    assert_eq!(first.decision_hash.len(), 64);
    assert_eq!(
        first.schema_version,
        PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION
    );
}

#[test]
fn case_25_structured_logging_emits_bound_penalty_baseline_and_verdict() {
    let params = load_checked_in_parameters();
    let decision = evaluate_promotion_eligibility(&base_request(), &params);
    let event = decision.to_log_event(&params);

    assert_eq!(
        event.schema_version,
        PAC_BAYES_PROMOTION_EVENT_SCHEMA_VERSION
    );
    assert_eq!(event.verdict, PromotionVerdict::Promote);
    assert_eq!(event.baseline_performance_millionths, 800_000);
    assert_eq!(event.delta_millionths, 50_000);
    assert_eq!(event.epsilon_millionths, 10_000);
    assert_eq!(event.decision_hash, decision.decision_hash);

    let json = serde_json::to_string(&event).expect("JSONL log event serializes");
    assert!(json.contains("pac_lower_bound_performance_millionths"));
    assert!(json.contains("complexity_penalty_millionths"));
    assert!(json.contains("baseline_performance_millionths"));
    assert!(json.contains(&decision.decision_hash));
}

#[test]
fn case_26_refused_decision_emits_structured_fail_closed_log_event() {
    let params = load_checked_in_parameters();
    let mut req = base_request();
    req.additional_complexity_penalty_millionths = 300_000;

    let decision = evaluate_promotion_eligibility(&req, &params);
    let event = decision.to_log_event(&params);
    assert_eq!(event.verdict, PromotionVerdict::FailClosed);
    assert!(!event.eligible);
    assert_eq!(event.complexity_penalty_millionths, 300_000);
    assert!(
        event
            .fail_closed_reason_codes
            .contains(&FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string())
    );
}
