// Unsafe code is forbidden unconditionally — including in test builds — per the
// repository contract in AGENTS.md
// (bd-performance-conformance-bridge-tu32j.1.9). The former `cfg(test)`
// exception existed only for edition-2024 `std::env::set_var`/`remove_var` in
// TEE capability-detection tests; those now drive an injected environment
// fixture instead of mutating process-global state, so the forbid is
// unconditional and `cfg(test)` can no longer reintroduce `unsafe`.
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

extern crate self as frankenengine_engine;

use std::fmt;

pub mod aara_resource_certificate;
pub mod aara_resource_consumer;
// `acceptance_ledger` had zero non-test callers across the workspace
// (verified bd-xun59: `use acceptance_ledger`, `AcceptanceLedger`,
// and `AcceptanceGate` all zero non-self matches; only the unrelated
// `RiskAcceptanceLedger` in `rgc_planning_track` shows up). The module
// is the generic predecessor of `rgc_planning_track::RiskAcceptanceLedger`.
// Kept compiled under `#[cfg(test)]` so its 56 internal tests still run,
// but removed from the public crate API and from the non-test build so
// a future caller goes through the live `RiskAcceptanceLedger` instead.
#[cfg(test)]
mod acceptance_ledger;
pub mod acquisition_experiment_oracle;
#[cfg(feature = "governance-surfaces")]
pub mod activation_lifecycle;
#[cfg(feature = "governance-surfaces")]
pub mod adversarial_campaign;
#[cfg(feature = "governance-surfaces")]
pub mod adversarial_coevolution_harness;
#[cfg(feature = "governance-surfaces")]
pub mod adversarial_supremacy_synthesis;
#[cfg(feature = "governance-surfaces")]
pub mod adversarial_workload_synthesis;
pub mod agent_sandbox;
pub mod algebraic_effects;
#[cfg(feature = "governance-surfaces")]
pub mod algebraic_effects_composition_proofs;
pub mod alloc_domain;
#[cfg(feature = "governance-surfaces")]
pub mod allocation_elision_gate;
#[cfg(feature = "governance-surfaces")]
pub mod ambient_authority;
pub mod anti_entropy;
pub mod aot_entrygraph_compiler;
pub mod architecture_inventory;
#[cfg(feature = "governance-surfaces")]
pub mod array_fast_lane;
#[cfg(feature = "governance-surfaces")]
pub mod artifact_compression_pipeline;
#[cfg(feature = "governance-surfaces")]
pub mod assumptions_ledger;
pub mod ast;
#[cfg(feature = "governance-surfaces")]
pub mod asupersync_contract_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod asupersync_leverage_adoption_gate;
#[cfg(feature = "governance-surfaces")]
pub mod async_module_graph;
#[cfg(feature = "governance-surfaces")]
pub mod async_module_promise_bridge;
#[cfg(feature = "governance-surfaces")]
pub mod async_module_runtime;
#[cfg(feature = "governance-surfaces")]
pub mod async_module_scheduler;
#[cfg(feature = "governance-surfaces")]
pub mod async_translation_validation;
pub mod attack_grammar_synthesizer;
#[cfg(feature = "governance-surfaces")]
pub mod attack_surface_game_model;
#[cfg(feature = "governance-surfaces")]
pub mod attestation_handshake;
pub mod attested_execution_cell;
#[cfg(feature = "governance-surfaces")]
pub mod audit_closure_matrix;
pub mod authority_footprint;
pub mod baseline_interpreter;
#[cfg(feature = "governance-surfaces")]
pub mod bayesian_error_recovery;
pub mod bayesian_posterior;
pub mod behavioral_diff;
#[cfg(feature = "governance-surfaces")]
pub mod benchmark_behavior_equivalence;
#[cfg(feature = "governance-surfaces")]
pub mod benchmark_coverage_saturation;
#[cfg(feature = "governance-surfaces")]
pub mod benchmark_coverage_saturation_gate;
pub mod benchmark_denominator;
pub mod benchmark_e2e;
pub mod benchmark_evidence_bundle;
#[cfg(feature = "governance-surfaces")]
pub mod benchmark_freshness_gate;
#[cfg(feature = "governance-surfaces")]
pub mod benchmark_publication;
#[cfg(feature = "governance-surfaces")]
pub mod bifurcation_boundary_scanner;
pub mod bounded_feedback_controller;
#[cfg(feature = "governance-surfaces")]
pub mod bounded_regret_safety_case;
#[cfg(feature = "governance-surfaces")]
pub mod budget_propagation_contract;
#[cfg(feature = "governance-surfaces")]
pub mod budgeted_optimization;
#[cfg(feature = "governance-surfaces")]
pub mod budgeted_synthesis_engine;
pub mod bulkhead;
#[cfg(feature = "governance-surfaces")]
pub mod bytecode_vm;
#[cfg(feature = "governance-surfaces")]
pub mod cache_oblivious_metadata_substrate;
#[cfg(feature = "governance-surfaces")]
pub mod calibration_sentinel;
#[cfg(feature = "governance-surfaces")]
pub mod callback_stdlib_dispatch;
pub mod cancel_mask;
pub mod cancellation_lifecycle;
pub mod canonical_encoding;
#[cfg(feature = "governance-surfaces")]
pub mod canonical_evidence_emitter;
pub mod capability;
#[cfg(feature = "governance-surfaces")]
pub mod capability_lease;
#[cfg(feature = "governance-surfaces")]
pub mod capability_pruned_dispatch;
pub mod capability_token;
pub mod capability_witness;
#[cfg(feature = "governance-surfaces")]
pub mod capacity;
#[cfg(feature = "governance-surfaces")]
pub mod catastrophe_witness_generator;
#[cfg(feature = "governance-surfaces")]
pub mod catastrophic_tail_tournament_gate;
#[cfg(feature = "governance-surfaces")]
pub mod category_shift_report;
#[cfg(feature = "governance-surfaces")]
pub mod causal_intervention_dag;
#[cfg(feature = "governance-surfaces")]
pub mod causal_intervention_planner;
#[cfg(feature = "governance-surfaces")]
pub mod causal_regret_evidence_gate;
pub mod causal_replay;
#[cfg(feature = "governance-surfaces")]
pub mod causal_uplift_evidence_gate;
#[cfg(feature = "governance-surfaces")]
pub mod causation_graph;
pub mod causation_graph_schema;
#[cfg(feature = "governance-surfaces")]
pub mod certified_optimization_governance;
#[cfg(feature = "governance-surfaces")]
pub mod certified_rewrite_optimizer;
#[cfg(feature = "governance-surfaces")]
pub mod change_point_detector;
pub mod checkpoint;
pub mod checkpoint_frontier;
pub(crate) mod cipher_stream;
#[cfg(feature = "governance-surfaces")]
pub mod claim_atom_lattice;
#[cfg(feature = "governance-surfaces")]
pub mod claim_entitlement;
#[cfg(feature = "governance-surfaces")]
pub mod claim_envelope_contract;
pub mod claim_evidence_lattice;
pub mod claim_evidence_ledger;
#[cfg(feature = "governance-surfaces")]
pub mod claim_integrity_flow;
#[cfg(feature = "governance-surfaces")]
pub mod claim_publication_gate;
#[cfg(feature = "governance-surfaces")]
pub mod cliff_margin_certificate;
pub mod closure_model;
#[cfg(feature = "governance-surfaces")]
pub mod cold_start_aot_governance;
#[cfg(feature = "governance-surfaces")]
pub mod cold_start_compilation_lane;
pub mod compatibility_advisory;
#[cfg(feature = "governance-surfaces")]
pub mod compiler_policy;
#[cfg(feature = "governance-surfaces")]
pub mod component_shape_catalog;
#[cfg(feature = "governance-surfaces")]
pub mod composable_gate_framework;
pub mod compounding_red_team_campaign;
#[cfg(feature = "governance-surfaces")]
pub mod compression_residual_gate;
#[cfg(feature = "governance-surfaces")]
pub mod compromise_rate_disruptive_floor_metric_gate;
pub mod conformal_calibration;
pub mod conformal_calibration_operator;
pub mod conformal_split_independence;
#[cfg(feature = "governance-surfaces")]
pub mod conformance_catalog;
pub mod conformance_harness;
#[cfg(feature = "governance-surfaces")]
pub mod conformance_vector_gen;
#[cfg(feature = "governance-surfaces")]
pub mod constrained_ambient_benchmark_lane;
pub mod containment_executor;
pub mod containment_latency_metric_gate;
#[cfg(feature = "governance-surfaces")]
pub mod contextual_policy_selector;
pub mod control_plane;
#[cfg(feature = "governance-surfaces")]
pub mod control_plane_benchmark_split_gate;
pub mod control_plane_mock_inventory;
#[cfg(feature = "governance-surfaces")]
pub mod control_plane_policy_diagnostics;
#[cfg(feature = "governance-surfaces")]
pub mod controller_composition_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod controller_composition_stability_gate;
#[cfg(feature = "governance-surfaces")]
pub mod controller_interference_guard;
#[cfg(feature = "governance-surfaces")]
pub mod convergence_slo;
pub mod corpus_promotion;
pub mod counterexample_synthesizer;
#[cfg(feature = "governance-surfaces")]
pub mod counterfactual_evaluator;
#[cfg(feature = "governance-surfaces")]
pub mod counterfactual_generation_guard;
#[cfg(feature = "governance-surfaces")]
pub mod counterfactual_intervention_planner;
#[cfg(feature = "governance-surfaces")]
pub mod counterfactual_replay_engine;
pub mod coverage_frontier;
pub mod coverage_frontier_filing;
pub mod coverage_frontier_rank;
pub mod coverage_frontier_xref;
pub mod coverage_summary;
#[cfg(feature = "governance-surfaces")]
pub mod cross_arch_reproducibility;
#[cfg(feature = "governance-surfaces")]
pub mod cross_platform_reproducibility;
#[cfg(feature = "governance-surfaces")]
pub mod cross_repo_contract;
#[cfg(feature = "governance-surfaces")]
pub mod cross_workload_transfer;
pub(crate) mod crypto_aead;
pub(crate) mod crypto_aes_modes;
pub(crate) mod crypto_ed25519;
pub mod crypto_kdf_zeroized;
pub(crate) mod crypto_key_wrap;
pub(crate) mod crypto_x25519;
#[cfg(feature = "governance-surfaces")]
pub mod cut_line_automation;
pub mod cx_threading;
#[cfg(feature = "governance-surfaces")]
pub mod dark_matter_saturation_gate;
pub mod data_contract;
pub mod declassification_pipeline;
#[cfg(feature = "governance-surfaces")]
pub mod delegate_cell_harness;
#[cfg(feature = "governance-surfaces")]
pub mod delegation_chain;
#[cfg(feature = "governance-surfaces")]
pub mod demo_claim_linkage_gate;
pub mod demotion_rollback;
#[cfg(feature = "governance-surfaces")]
pub mod descent_certificate_gate;
#[cfg(feature = "governance-surfaces")]
pub mod detection_delay_bound_proof;
#[cfg(feature = "governance-surfaces")]
pub mod deterministic_probabilistic_telemetry;
pub mod deterministic_replay;
pub mod deterministic_serde;
#[cfg(feature = "governance-surfaces")]
pub mod deterministic_sim_scheduler;
pub mod differential_oracle;
pub mod differential_oracle_perf;
#[cfg(feature = "governance-surfaces")]
pub mod differential_privacy_posterior;
#[cfg(feature = "governance-surfaces")]
pub mod disruption_scorecard;
pub mod disruptive_floor_metric_gate;
#[cfg(feature = "governance-surfaces")]
pub mod distribution_shift_monitor;
#[cfg(feature = "governance-surfaces")]
pub mod docs_accuracy_gate;
#[cfg(feature = "governance-surfaces")]
pub mod dp_budget_accountant;
#[cfg(feature = "governance-surfaces")]
pub mod dual_backend_parser;
#[cfg(feature = "governance-surfaces")]
pub mod e2e_harness;
pub mod e8_analyzed_subset;
#[cfg(feature = "governance-surfaces")]
pub mod e9_equivalence_receipts;
#[cfg(feature = "governance-surfaces")]
pub mod e9_first_activation;
#[cfg(feature = "governance-surfaces")]
pub mod e9_shadow_candidate_discovery;
pub mod effect_set;
pub mod egress_approval;
pub mod engine_object_id;
#[cfg(feature = "governance-surfaces")]
pub mod engine_product_blocker_ledger;
#[cfg(feature = "governance-surfaces")]
pub mod entropic_policy_morphing;
pub mod entropy_evidence_compressor;
pub mod epoch_barrier;
#[cfg(feature = "governance-surfaces")]
pub mod epoch_invalidation;
pub mod eprocess_guardrail;
pub mod erasure_bandwidth_accounting;
pub mod erasure_reconstruction_receipts;
pub mod error_code;
#[cfg(feature = "governance-surfaces")]
pub mod escape_analysis_certificate;
#[cfg(feature = "governance-surfaces")]
pub mod esm_cjs_interop_parity;
#[cfg(feature = "governance-surfaces")]
pub mod esm_cjs_parity_evidence;
#[cfg(feature = "governance-surfaces")]
pub mod esm_loader;
pub mod evidence_contract;
pub mod evidence_emission;
pub mod evidence_ledger;
pub mod evidence_manifest;
pub mod evidence_ordering;
pub mod evidence_replay_checker;
#[cfg(feature = "governance-surfaces")]
pub mod exception_translation_validator;
pub mod execution_cell;
pub mod execution_orchestrator;
#[cfg(feature = "governance-surfaces")]
pub mod execution_truth_ledger;
#[cfg(feature = "governance-surfaces")]
pub mod expected_info_value_scoring;
pub mod expected_loss_selector;
pub mod extension_calls;
#[cfg(feature = "governance-surfaces")]
pub mod extension_host_authority_guard;
pub mod extension_host_lifecycle;
#[cfg(feature = "governance-surfaces")]
pub mod extension_host_topology_assessment;
pub mod extension_lifecycle_manager;
pub mod extension_registry;
pub mod feature_parity_tracker;
#[cfg(feature = "governance-surfaces")]
pub mod federated_posterior_aggregation;
#[cfg(feature = "governance-surfaces")]
pub mod flamegraph_pipeline;
#[cfg(feature = "governance-surfaces")]
pub mod fleet_checkpoint_recovery;
#[cfg(feature = "governance-surfaces")]
pub mod fleet_checkpoint_store;
pub mod fleet_checkpoint_v2;
pub mod fleet_convergence;
#[cfg(feature = "governance-surfaces")]
pub mod fleet_convergence_harness;
#[cfg(feature = "governance-surfaces")]
pub mod fleet_counterfactual_report;
pub mod fleet_immune_protocol;
#[cfg(feature = "governance-surfaces")]
pub mod fleet_privacy_budget;
pub mod fleet_simulator;
pub mod fleet_trace_total_order;
#[cfg(feature = "governance-surfaces")]
pub mod fleet_transport;
#[cfg(feature = "governance-surfaces")]
pub mod flow_envelope;
pub mod flow_lattice;
pub mod forensic_causation_operator;
pub mod forensic_query_api;
pub mod forensic_replayer;
pub mod fork_detection;
#[cfg(feature = "governance-surfaces")]
pub mod frankenlab_bridge_contract;
pub mod frankenlab_extension_lifecycle;
#[cfg(feature = "governance-surfaces")]
pub mod frankenlab_gap_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod frankenlab_harness_migration;
pub mod frankenlab_release_gate;
#[cfg(feature = "governance-surfaces")]
pub mod frankenlab_release_gate_promotion;
#[cfg(feature = "governance-surfaces")]
pub mod frankenlab_surface_gap_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod frankentui_adapter;
#[cfg(feature = "governance-surfaces")]
pub mod frir_schema;
#[cfg(feature = "governance-surfaces")]
pub mod frontier_complex_cartography;
#[cfg(feature = "governance-surfaces")]
pub mod frontier_demo_gate;
#[cfg(feature = "governance-surfaces")]
pub mod frontier_hole_governance;
pub mod frx_lockstep_oracle;
#[cfg(feature = "governance-surfaces")]
pub mod full_ir_translation_validator;
#[cfg(feature = "governance-surfaces")]
pub mod ga_exit_evidence_package;
#[cfg(feature = "governance-surfaces")]
pub mod galaxy_brain_explainability;
pub mod gc;
#[cfg(feature = "governance-surfaces")]
pub mod gc_pause;
#[cfg(feature = "governance-surfaces")]
pub mod generator_translation_validator;
#[cfg(feature = "governance-surfaces")]
pub mod global_coherence_checker;
#[cfg(feature = "governance-surfaces")]
pub mod golden_vectors;
#[cfg(feature = "governance-surfaces")]
pub mod governance_context;
#[cfg(feature = "governance-surfaces")]
pub mod governance_hooks;
#[cfg(feature = "governance-surfaces")]
pub mod governance_mechanism;
#[cfg(feature = "governance-surfaces")]
pub mod governance_scorecard;
pub mod guardplane_adapter;
#[cfg(feature = "governance-surfaces")]
pub mod guardplane_calibration;
#[cfg(feature = "governance-surfaces")]
pub mod guardplane_integration;
#[cfg(feature = "governance-surfaces")]
pub mod hardware_board_claim_gate;
#[cfg(feature = "governance-surfaces")]
pub mod hardware_code_layout_gate;
#[cfg(feature = "governance-surfaces")]
pub mod hardware_code_layout_governance;
#[cfg(feature = "governance-surfaces")]
pub mod hardware_localization_residual;
#[cfg(feature = "governance-surfaces")]
pub mod hardware_parameter_manifold;
pub mod hash_tiers;
pub mod hierarchical_delta_debug;
pub mod hindsight_boundary_capture;
#[cfg(feature = "governance-surfaces")]
pub mod hindsight_escalation_bundle;
#[cfg(feature = "governance-surfaces")]
pub mod hindsight_trace_escalator;
#[cfg(feature = "governance-surfaces")]
pub mod hole_witness_generator;
#[cfg(feature = "governance-surfaces")]
pub mod hook_effect_contract;
#[cfg(feature = "governance-surfaces")]
pub mod hostcall_batch_transport;
#[cfg(feature = "governance-surfaces")]
pub mod hostcall_capability_translation_validator;
#[cfg(feature = "governance-surfaces")]
pub mod hostcall_conformance_governance;
pub mod hostcall_effects_migration;
#[cfg(feature = "governance-surfaces")]
pub mod hostcall_session_governance_gate;
#[cfg(feature = "governance-surfaces")]
pub mod hostcall_session_protocol;
pub mod hostcall_telemetry;
#[cfg(feature = "governance-surfaces")]
pub mod hot_path_telemetry_kernel;
pub mod hybrid_lane_router;
pub mod idempotency_key;
pub mod ifc_artifacts;
#[cfg(feature = "governance-surfaces")]
pub mod ifc_label_translation_validator;
pub mod ifc_provenance_index;
pub mod import_attributes;
#[cfg(feature = "governance-surfaces")]
pub mod incentive_governance_mechanism;
pub mod incident_replay_bundle;
#[cfg(feature = "governance-surfaces")]
pub mod interleaving_explorer;
#[cfg(feature = "governance-surfaces")]
pub mod intl_surface_contract;
pub mod intrinsics_codegen;
pub mod intrinsics_table;
pub mod ir_contract;
pub mod iterator_protocol;
#[cfg(feature = "governance-surfaces")]
pub mod iterator_protocol_translation_validator;
pub mod js_runtime_lane;
pub mod js_string;
#[cfg(feature = "governance-surfaces")]
pub mod json_capabilities;
pub mod jsx_tsx_parser;
#[cfg(feature = "governance-surfaces")]
pub mod kernel_shift_monitor;
pub mod kernel_synthesis_contract;
#[cfg(feature = "governance-surfaces")]
pub mod kernelized_shift_guard;
#[cfg(feature = "governance-surfaces")]
pub mod key_attestation;
pub mod key_derivation;
#[cfg(feature = "governance-surfaces")]
pub mod kl_rate_limited_adversary;
pub mod lab_runtime;
pub mod lamport_evidence_annotation;
pub mod lamport_total_order_merger;
pub mod law_mining;
#[cfg(feature = "governance-surfaces")]
pub mod law_promotion_lifecycle;
#[cfg(feature = "governance-surfaces")]
pub mod law_promotion_pack;
#[cfg(feature = "governance-surfaces")]
pub mod law_proof_refutation;
#[cfg(feature = "governance-surfaces")]
pub mod lean_proof_producer;
pub mod lease_tracker;
#[cfg(feature = "governance-surfaces")]
pub mod live_revocation_first_gate_example;
pub mod lowering_arena;
pub mod lowering_gap_inventory;
#[cfg(feature = "governance-surfaces")]
pub mod lowering_parity_evidence;
pub mod lowering_pipeline;
#[cfg(feature = "governance-surfaces")]
pub mod macos_arm64_worker;
pub mod marker_stream;
pub mod martingale_decision_ledger;
#[cfg(feature = "governance-surfaces")]
pub mod metadata_locality_governance_gate;
#[cfg(feature = "governance-surfaces")]
pub mod metadata_substrate_governance;
#[cfg(feature = "governance-surfaces")]
pub mod metadata_substrate_inventory;
#[cfg(feature = "governance-surfaces")]
pub mod metadata_substrate_optimized;
pub mod migration_compatibility;
#[cfg(feature = "governance-surfaces")]
pub mod migration_contract;
#[cfg(feature = "governance-surfaces")]
pub mod migration_kit;
#[cfg(feature = "governance-surfaces")]
pub mod milestone_release_test_evidence_integrator;
pub mod minimal_causal_set_inference;
#[cfg(feature = "governance-surfaces")]
pub mod minimal_causal_set_minimality_gate;
#[cfg(feature = "governance-surfaces")]
pub mod minimized_repro_extraction;
pub mod mmr_proof;
#[cfg(feature = "governance-surfaces")]
pub mod mock_seam_guardrail;
#[cfg(feature = "governance-surfaces")]
pub mod module_async_evaluation;
#[cfg(feature = "governance-surfaces")]
pub mod module_cache;
pub mod module_compatibility_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod module_index_parity_gate;
#[cfg(feature = "governance-surfaces")]
pub mod module_live_binding;
pub mod module_resolver;
pub mod monitor_scheduler;
#[cfg(feature = "governance-surfaces")]
pub mod moonshot_contract;
#[cfg(feature = "governance-surfaces")]
pub mod moonshot_disruption_track;
#[cfg(feature = "governance-surfaces")]
pub mod moonshot_weekly_report;
#[cfg(feature = "governance-surfaces")]
pub mod native_addon_cohort_gate;
#[cfg(feature = "governance-surfaces")]
pub mod native_addon_membrane;
#[cfg(feature = "governance-surfaces")]
pub mod native_addon_parity_gate;
#[cfg(feature = "native-capsule-fixed-probe")]
pub mod native_capsule_fixed_probe;
#[cfg(feature = "governance-surfaces")]
pub mod nitrosketch_telemetry;
pub mod non_use_certificate;
#[cfg(feature = "governance-surfaces")]
pub mod northstar_scorecard;
pub mod novelty_scoring_contract;
#[cfg(feature = "governance-surfaces")]
pub mod novelty_synthesis_engine;
#[cfg(feature = "governance-surfaces")]
pub mod npm_compatibility_matrix;
pub mod object_model;
pub mod obligation_channel;
pub mod obligation_integration;
#[cfg(feature = "governance-surfaces")]
pub mod obligation_leak_policy;
#[cfg(feature = "governance-surfaces")]
pub mod observability_channel_model;
#[cfg(feature = "governance-surfaces")]
pub mod observability_probe_design;
#[cfg(feature = "governance-surfaces")]
pub mod observability_publication_bundle;
#[cfg(feature = "governance-surfaces")]
pub mod observability_quality_sentinel;
#[cfg(feature = "governance-surfaces")]
pub mod obstruction_certificate;
#[cfg(feature = "governance-surfaces")]
pub mod obstruction_witness_emitter;
#[cfg(feature = "governance-surfaces")]
pub mod offline_synthesis_pipeline;
#[cfg(feature = "governance-surfaces")]
pub mod one_lever_policy;
#[cfg(feature = "governance-surfaces")]
pub mod operator_diagnostic_contract;
#[cfg(feature = "governance-surfaces")]
pub mod opportunity_matrix;
pub mod optimal_stopping;
#[cfg(feature = "governance-surfaces")]
pub mod optimization_baseline;
#[cfg(feature = "governance-surfaces")]
pub mod optimization_proof_carriers;
#[cfg(feature = "governance-surfaces")]
pub mod optimized_metadata_substrate;
#[cfg(feature = "governance-surfaces")]
pub mod oracle_release_gate;
#[cfg(feature = "governance-surfaces")]
pub mod orchestration_context_contract;
#[cfg(feature = "governance-surfaces")]
pub mod outcome_capability_narrowing;
#[cfg(feature = "governance-surfaces")]
pub mod pac_bayes_bound;
pub mod package_admission;
pub mod package_intake;
#[cfg(feature = "governance-surfaces")]
pub mod parallel_interference_gate;
#[cfg(feature = "governance-surfaces")]
pub mod parallel_parser;
pub mod parser;
pub mod parser_api_stability;
#[cfg(feature = "governance-surfaces")]
pub mod parser_arena;
#[cfg(feature = "governance-surfaces")]
pub mod parser_error_recovery;
#[cfg(feature = "governance-surfaces")]
pub mod parser_event_ast_equivalence;
#[cfg(feature = "governance-surfaces")]
pub mod parser_evidence_indexer;
#[cfg(feature = "governance-surfaces")]
pub mod parser_frontier_evidence;
pub mod parser_gap_inventory;
pub mod parser_multi_engine_harness;
pub mod parser_oracle;
pub mod perf_eprocess_gate;
#[cfg(feature = "governance-surfaces")]
pub mod performance_regression_gate;
#[cfg(feature = "governance-surfaces")]
pub mod performance_statistical_validation;
#[cfg(feature = "governance-surfaces")]
pub mod persistence_homology;
#[cfg(feature = "governance-surfaces")]
pub mod persistent_cache_contract;
#[cfg(feature = "governance-surfaces")]
pub mod phase_gate;
#[cfg(feature = "governance-surfaces")]
pub mod plas_benchmark_bundle;
#[cfg(feature = "governance-surfaces")]
pub mod plas_burn_in_gate;
#[cfg(feature = "governance-surfaces")]
pub mod plas_lockstep;
#[cfg(feature = "governance-surfaces")]
pub mod plas_release_gate;
#[cfg(feature = "governance-surfaces")]
pub mod policy_as_data_security;
#[cfg(feature = "governance-surfaces")]
pub mod policy_backtest;
pub mod policy_checkpoint;
pub mod policy_controller;
pub mod policy_theorem_compiler;
#[cfg(feature = "governance-surfaces")]
pub mod policy_theorem_engine;
#[cfg(feature = "governance-surfaces")]
pub mod polymorphic_inline_cache;
#[cfg(feature = "governance-surfaces")]
pub mod portfolio_governor;
pub mod pre_signed_demotion_fallback;
#[cfg(feature = "governance-surfaces")]
pub mod primitive_adoption_schema;
#[cfg(feature = "governance-surfaces")]
pub mod principal_key_roles;
#[cfg(feature = "governance-surfaces")]
pub mod privacy_learning_contract;
#[cfg(feature = "governance-surfaces")]
pub mod production_feature_catalog_gate;
#[cfg(feature = "governance-surfaces")]
pub mod production_hardening_exit_gate;
pub mod profiling;
pub mod promise_model;
#[cfg(feature = "governance-surfaces")]
pub mod promotion_gate_runner;
pub mod proof_artifact;
#[cfg(feature = "governance-surfaces")]
pub mod proof_backed_compression;
#[cfg(feature = "governance-surfaces")]
pub mod proof_bundle_status_panel;
#[cfg(feature = "governance-surfaces")]
pub mod proof_chain_composition;
#[cfg(feature = "governance-surfaces")]
pub mod proof_evidence_index;
#[cfg(feature = "governance-surfaces")]
pub mod proof_ingestion;
#[cfg(feature = "governance-surfaces")]
pub mod proof_obligations;
#[cfg(feature = "governance-surfaces")]
pub mod proof_release_gate;
pub mod proof_schema;
#[cfg(feature = "governance-surfaces")]
pub mod proof_specialization_linkage;
pub mod proof_specialization_receipt;
#[cfg(feature = "governance-surfaces")]
pub mod proof_spine_claim_gate;
#[cfg(feature = "governance-surfaces")]
pub mod quarantine_deescalation;
pub mod quarantine_mesh_gate;
#[cfg(feature = "governance-surfaces")]
pub mod quarantine_propagation;
pub mod queueing_admission_control;
#[cfg(feature = "governance-surfaces")]
pub mod quickening_feedback_lattice;
#[cfg(feature = "governance-surfaces")]
pub mod rch_validation_telemetry;
#[cfg(feature = "governance-surfaces")]
pub mod rch_worker_registry;
pub mod react_client_build;
pub mod react_commonjs;
pub mod react_compilation_pipeline;
#[cfg(feature = "governance-surfaces")]
pub mod react_compile_operator_surface;
#[cfg(feature = "governance-surfaces")]
pub mod react_compile_run_parity;
#[cfg(feature = "governance-surfaces")]
pub mod react_compile_verification;
pub mod react_doctor_preflight;
#[cfg(feature = "governance-surfaces")]
pub mod react_ecosystem_compatibility;
pub mod react_jsx_lowering;
#[cfg(feature = "governance-surfaces")]
pub mod react_lane_inference;
pub mod react_mismatch_catalog;
#[cfg(feature = "governance-surfaces")]
pub mod react_module_graph_verifier;
#[cfg(feature = "governance-surfaces")]
pub mod react_package_cohort;
#[cfg(feature = "governance-surfaces")]
pub mod react_repro_triage;
#[cfg(feature = "governance-surfaces")]
pub mod react_specialization_benchmark_gate;
#[cfg(feature = "governance-surfaces")]
pub mod react_ssr_verification;
pub mod receipt_verifier_pipeline;
pub mod recovery_artifact;
pub mod red_team_compromise_rate_metric_gate;
#[cfg(feature = "governance-surfaces")]
pub mod regexp_deterministic_engine;
#[cfg(feature = "governance-surfaces")]
pub mod regexp_string_governance;
#[cfg(feature = "governance-surfaces")]
pub mod regexp_string_governance_gate;
pub mod regime_detector;
#[cfg(feature = "governance-surfaces")]
pub mod regime_shift_detector;
pub mod regime_signature_feature;
pub mod region_lifecycle;
pub mod regret_bounded_router;
#[cfg(feature = "governance-surfaces")]
pub mod release_checklist_gate;
pub mod release_gate;
pub mod remote_capability_gate;
pub mod remote_computation_registry;
#[cfg(feature = "governance-surfaces")]
pub mod render_lane_specializer;
pub mod replacement_lineage_log;
pub mod replay_coverage_metric_gate;
pub mod replay_time_travel;
#[cfg(feature = "governance-surfaces")]
pub mod replay_vaccine;
#[cfg(feature = "governance-surfaces")]
pub mod replication_checklist;
#[cfg(feature = "governance-surfaces")]
pub mod replication_claim;
pub mod reproducibility_provenance_pack;
#[cfg(feature = "governance-surfaces")]
pub mod reputation;
#[cfg(feature = "governance-surfaces")]
pub mod research_artifact_registry;
#[cfg(feature = "governance-surfaces")]
pub mod resolver_package_index;
pub mod resource_certificate_consumer;
#[cfg(feature = "governance-surfaces")]
pub mod resource_certificate_governance;
#[cfg(feature = "governance-surfaces")]
pub mod resource_certificate_governance_gate;
#[cfg(feature = "governance-surfaces")]
pub mod resource_escalation_control;
pub mod revocation_chain;
#[cfg(feature = "governance-surfaces")]
pub mod revocation_enforcement;
#[cfg(feature = "governance-surfaces")]
pub mod revocation_freshness;
#[cfg(feature = "governance-surfaces")]
pub mod rgc_cross_arch_reproducibility;
#[cfg(feature = "governance-surfaces")]
pub mod rgc_execution_waves;
#[cfg(feature = "governance-surfaces")]
pub mod rgc_planning_track;
pub mod rgc_test_harness;
#[cfg(feature = "governance-surfaces")]
pub mod rollback_governance_extension;
#[cfg(feature = "governance-surfaces")]
pub mod rollback_safemode_synthesizer;
#[cfg(feature = "governance-surfaces")]
pub mod rollout_controller;
#[cfg(feature = "governance-surfaces")]
pub mod rough_path_regime_geometry;
pub mod runtime_comparison_gate;
pub mod runtime_config;
#[cfg(feature = "governance-surfaces")]
pub mod runtime_decision_core;
pub mod runtime_decision_theory;
pub mod runtime_diagnostics_cli;
pub mod runtime_explain_bundle;
pub mod runtime_explain_views;
#[cfg(feature = "governance-surfaces")]
pub mod runtime_hotspot_optimization_campaign;
#[cfg(feature = "governance-surfaces")]
pub mod runtime_image_contract;
#[cfg(feature = "governance-surfaces")]
pub mod runtime_kernel_lane_charter;
pub mod runtime_lockstep_helpers;
pub mod runtime_observability;
#[cfg(feature = "governance-surfaces")]
pub mod s3_fifo_cache_gate;
pub mod safe_mode_fallback;
pub mod safety_decision_router;
pub mod saga_orchestrator;
#[cfg(feature = "governance-surfaces")]
pub mod scalar_replacement_engine;
#[cfg(feature = "governance-surfaces")]
pub mod scheduler_invariants;
pub mod scheduler_lane;
#[cfg(feature = "governance-surfaces")]
pub mod secure_aggregation;
#[cfg(feature = "governance-surfaces")]
pub mod secure_multi_execution_kernel;
#[cfg(feature = "governance-surfaces")]
pub mod security_conformance;
pub mod security_e2e;
pub mod security_epoch;
#[cfg(feature = "governance-surfaces")]
pub mod self_adjusting_resolution_graph;
pub mod self_replacement;
#[cfg(feature = "governance-surfaces")]
pub mod self_replacement_lineage_operator;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_canonical_basis;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_contract_baseline;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_cover_schema;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_dark_matter_engine;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_flattening_inventory;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_transport_ledger;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_twin;
#[cfg(feature = "governance-surfaces")]
pub mod semantic_twin_state_space;
#[cfg(feature = "governance-surfaces")]
pub mod seqlock_candidate_inventory;
#[cfg(feature = "governance-surfaces")]
pub mod seqlock_fastpath;
#[cfg(feature = "governance-surfaces")]
pub mod seqlock_reader_writer_contract;
#[cfg(feature = "governance-surfaces")]
pub mod seqlock_rollout_guard;
#[cfg(feature = "governance-surfaces")]
pub mod session_hostcall_channel;
#[cfg(feature = "governance-surfaces")]
pub mod session_signing_batch;
#[cfg(feature = "governance-surfaces")]
pub mod shadow_ablation_engine;
pub mod shadow_adoption_gates;
#[cfg(feature = "governance-surfaces")]
pub mod shadow_decision_composer;
#[cfg(feature = "governance-surfaces")]
pub mod shadow_evidence_journal;
#[cfg(feature = "governance-surfaces")]
pub mod shadow_handoff_contracts;
pub mod shadow_promotion_controller;
#[cfg(all(test, feature = "governance-surfaces"))]
pub mod shadow_replay_fixtures;
#[cfg(feature = "governance-surfaces")]
pub mod shadow_replay_verifier;
#[cfg(feature = "governance-surfaces")]
pub mod shadow_service_interface;
#[cfg(feature = "governance-surfaces")]
pub mod shape_transition_algebra;
pub mod shipped_path_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod shipped_path_parity_verifier;
#[cfg(feature = "governance-surfaces")]
pub mod sibling_integration_benchmark_gate;
#[cfg(feature = "governance-surfaces")]
pub mod sibling_repo_verification;
pub mod signature_drift_gate;
pub mod signature_preimage;
pub mod simd_lexer;
#[cfg(feature = "governance-surfaces")]
pub mod simd_morsel_kernel;
#[cfg(feature = "governance-surfaces")]
pub mod slot_differential;
pub mod slot_registry;
#[cfg(feature = "governance-surfaces")]
pub mod sme;
pub mod sorted_multisig;
#[cfg(feature = "governance-surfaces")]
pub mod specialization_conformance;
pub mod specialization_index;
#[cfg(feature = "governance-surfaces")]
pub mod specialization_lane_gate;
#[cfg(feature = "governance-surfaces")]
pub mod specialization_perf_release_gate;
#[cfg(feature = "governance-surfaces")]
pub mod specialization_rollback_gate;
pub mod spectral_fleet_convergence;
pub mod stage_envelope_certificate;
#[cfg(feature = "governance-surfaces")]
pub mod statement_translation_validator;
#[cfg(feature = "governance-surfaces")]
pub mod static_analysis_graph;
#[cfg(feature = "governance-surfaces")]
pub mod static_authority_analyzer;
pub mod static_semantics;
pub mod stdlib;
#[cfg(feature = "governance-surfaces")]
pub mod stdlib_workload_verification;
pub mod storage_adapter;
#[cfg(feature = "governance-surfaces")]
pub mod structural_causal_model;
#[cfg(feature = "governance-surfaces")]
pub mod submodular_moonshot_selection;
#[cfg(feature = "governance-surfaces")]
pub mod submodular_portfolio;
#[cfg(feature = "governance-surfaces")]
pub mod succinct_witness_compiler;
#[cfg(feature = "governance-surfaces")]
pub mod superblock_formation;
#[cfg(feature = "governance-surfaces")]
pub mod superoptimization_gate;
#[cfg(feature = "governance-surfaces")]
pub mod supervision;
pub mod support_bundle_export;
#[cfg(feature = "governance-surfaces")]
pub mod supremacy_cell_matrix;
#[cfg(feature = "governance-surfaces")]
pub mod supremacy_evidence_bundle;
#[cfg(feature = "governance-surfaces")]
pub mod supremacy_verdict_engine;
#[cfg(feature = "governance-surfaces")]
pub mod swarm_control_loop;
#[cfg(feature = "governance-surfaces")]
pub mod swarm_execution_queue_runner;
#[cfg(feature = "governance-surfaces")]
pub mod synthesis_budget;
#[cfg(feature = "governance-surfaces")]
pub mod synthesis_eligibility_envelope;
#[cfg(feature = "governance-surfaces")]
pub mod synthesis_kernel_promotion;
pub mod tail_latency_control_plane;
#[cfg(feature = "governance-surfaces")]
pub mod tail_latency_feedback_control;
#[cfg(feature = "governance-surfaces")]
pub mod technical_report;
pub mod tee_attestation_policy;
#[cfg(feature = "governance-surfaces")]
pub mod tee_live_quote;
pub mod test262_conformance_runner;
pub mod test262_harness;
pub mod test262_release_gate;
#[cfg(feature = "governance-surfaces")]
pub mod test_depth_gate;
#[cfg(feature = "governance-surfaces")]
pub mod test_flake_quarantine_workflow;
#[cfg(feature = "governance-surfaces")]
pub mod test_harness_deterministic;
pub mod test_logging_schema;
#[cfg(feature = "governance-surfaces")]
pub mod test_taxonomy;
pub mod third_party_verifier;
#[cfg(feature = "governance-surfaces")]
pub mod threshold_signing;
#[cfg(feature = "governance-surfaces")]
pub mod throughput_disruptive_floor_metric_gate;
pub mod tier_b_s1_lowering;
#[cfg(feature = "governance-surfaces")]
pub mod tier_eligibility_substrate;
#[cfg(feature = "governance-surfaces")]
pub mod tier_telemetry_contract;
#[cfg(feature = "governance-surfaces")]
pub mod tier_up_profiler;
pub mod time_travel_debugger;
#[cfg(feature = "governance-surfaces")]
pub mod timescale_separation_certificate;
pub mod tls_x509_metadata;
#[cfg(feature = "governance-surfaces")]
pub mod trace;
#[cfg(feature = "governance-surfaces")]
pub mod trace_fusion;
#[cfg(feature = "governance-surfaces")]
pub mod trace_fusion_superinstruction;
#[cfg(feature = "governance-surfaces")]
pub mod trace_independence;
#[cfg(feature = "governance-surfaces")]
pub mod transfer_governance_gate;
#[cfg(feature = "governance-surfaces")]
pub mod translation_validation;
#[cfg(feature = "governance-surfaces")]
pub mod translation_validation_proof_carrier;
#[cfg(feature = "governance-surfaces")]
pub mod translation_validation_receipt;
#[cfg(feature = "governance-surfaces")]
pub mod transparency_log;
#[cfg(feature = "governance-surfaces")]
pub mod transport_certificate_ledger;
pub mod tropical_semiring;
#[cfg(feature = "governance-surfaces")]
pub mod trust_card;
pub mod trust_economics;
#[cfg(feature = "governance-surfaces")]
pub mod verification_coverage_contract;
#[cfg(feature = "governance-surfaces")]
pub mod windows_x64_worker;
#[cfg(feature = "governance-surfaces")]
pub mod worker_env_capture;
pub use capability::trust_zone;
#[cfg(feature = "governance-surfaces")]
pub mod ts_module_resolution;
pub mod ts_normalization;
#[cfg(feature = "governance-surfaces")]
pub mod ts_normalization_evidence;
#[cfg(feature = "governance-surfaces")]
pub mod ts_resolution_manifest;
#[cfg(feature = "governance-surfaces")]
pub mod ts_shipped_path_evidence;
#[cfg(feature = "governance-surfaces")]
pub mod typed_array_fast_lane;
pub mod typed_persistence_models;
pub mod unified_authority_algebra;
#[cfg(feature = "governance-surfaces")]
pub mod unit_test_taxonomy;
#[cfg(feature = "governance-surfaces")]
pub mod universal_dominance_ratchet;
#[cfg(feature = "governance-surfaces")]
pub mod vectorized_builtin_governance;
#[cfg(feature = "governance-surfaces")]
pub mod vectorized_lane_contract;
#[cfg(feature = "governance-surfaces")]
pub mod vectorized_lane_governance_gate;
#[cfg(feature = "governance-surfaces")]
pub mod version_matrix_lane;
#[cfg(feature = "governance-surfaces")]
pub mod versioned_rewrite_pack;
pub mod wasm_runtime_lane;
#[cfg(feature = "governance-surfaces")]
pub mod wave_handoff_contract;
#[cfg(feature = "governance-surfaces")]
pub mod workload_corpus_gate;
#[cfg(feature = "governance-surfaces")]
pub mod workload_embedding;
#[cfg(feature = "governance-surfaces")]
pub mod workload_manifold_transfer;
#[cfg(feature = "governance-surfaces")]
pub mod workload_policy_manifold;
#[cfg(feature = "governance-surfaces")]
pub mod workload_preflight_doctor;
#[cfg(feature = "governance-surfaces")]
pub mod workload_transfer_prior;
pub mod workspace_locator;
pub mod zero_placeholder_gate;
pub mod zero_placeholder_scan;

use std::{cmp::Ordering, error::Error};

use crate::ast::{ParseGoal, SourceSpan};
use crate::baseline_interpreter::{
    DETERMINISTIC_PROFILE_LABEL, InterpreterConfig, InterpreterError, LEGACY_QUICKJS_PROFILE_LABEL,
    LEGACY_V8_PROFILE_LABEL, LaneChoice, LaneRouter, THROUGHPUT_PROFILE_LABEL,
};
use crate::capability::RuntimeCapability;
use crate::hash_tiers::ContentHash;
use crate::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use crate::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, LoweringPipelineError, lower_ir0_to_ir3,
};
use crate::parser::{CanonicalEs2020Parser, ParseError, ParseErrorCode, ParserOptions};
use crate::ts_normalization::{
    SourceIngestionSummary, classify_source_language, prepare_source_entry_for_public_entrypoints,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Canonical error classes for deterministic VM semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalErrorClass {
    Parse,
    Resolution,
    Policy,
    Capability,
    Runtime,
    Hostcall,
    Invariant,
}

impl EvalErrorClass {
    const fn sort_rank(self) -> u8 {
        match self {
            Self::Parse => 0,
            Self::Resolution => 1,
            Self::Policy => 2,
            Self::Capability => 3,
            Self::Runtime => 4,
            Self::Hostcall => 5,
            Self::Invariant => 6,
        }
    }

    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Resolution => "resolution",
            Self::Policy => "policy",
            Self::Capability => "capability",
            Self::Runtime => "runtime",
            Self::Hostcall => "hostcall",
            Self::Invariant => "invariant",
        }
    }
}

impl fmt::Display for EvalErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.stable_label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalErrorCode {
    EmptySource,
    ParseFailure,
    ResolutionFailure,
    PolicyDenied,
    CapabilityDenied,
    RuntimeFault,
    HostcallFault,
    InvariantViolation,
}

impl EvalErrorCode {
    const fn sort_rank(self) -> u8 {
        match self {
            Self::EmptySource => 0,
            Self::ParseFailure => 1,
            Self::ResolutionFailure => 2,
            Self::PolicyDenied => 3,
            Self::CapabilityDenied => 4,
            Self::RuntimeFault => 5,
            Self::HostcallFault => 6,
            Self::InvariantViolation => 7,
        }
    }

    pub const fn class(self) -> EvalErrorClass {
        match self {
            Self::EmptySource | Self::ParseFailure => EvalErrorClass::Parse,
            Self::ResolutionFailure => EvalErrorClass::Resolution,
            Self::PolicyDenied => EvalErrorClass::Policy,
            Self::CapabilityDenied => EvalErrorClass::Capability,
            Self::RuntimeFault => EvalErrorClass::Runtime,
            Self::HostcallFault => EvalErrorClass::Hostcall,
            Self::InvariantViolation => EvalErrorClass::Invariant,
        }
    }

    pub const fn stable_namespace(self) -> &'static str {
        match self {
            Self::EmptySource => "eval.parse.empty_source",
            Self::ParseFailure => "eval.parse.failure",
            Self::ResolutionFailure => "eval.resolution.failure",
            Self::PolicyDenied => "eval.policy.denied",
            Self::CapabilityDenied => "eval.capability.denied",
            Self::RuntimeFault => "eval.runtime.fault",
            Self::HostcallFault => "eval.hostcall.fault",
            Self::InvariantViolation => "eval.invariant.violation",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalCorrelationIds {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalSourceLocation {
    pub source_label: String,
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
}

impl EvalSourceLocation {
    fn from_source_span(source_label: impl Into<String>, span: &SourceSpan) -> Self {
        Self {
            source_label: source_label.into(),
            start_line: span.start_line,
            start_column: span.start_column,
            end_line: span.end_line,
            end_column: span.end_column,
        }
    }

    fn stable_display(&self) -> String {
        format!(
            "{}:{}:{}-{}:{}",
            self.source_label, self.start_line, self.start_column, self.end_line, self.end_column
        )
    }
}

impl fmt::Display for EvalSourceLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.stable_display())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalStackFrame {
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<EvalSourceLocation>,
}

impl EvalStackFrame {
    fn stage(stage: &str, location: Option<EvalSourceLocation>) -> Self {
        Self {
            stage: stage.to_string(),
            boundary: None,
            location,
        }
    }

    fn boundary_transition(
        boundary: ExceptionBoundary,
        location: Option<EvalSourceLocation>,
    ) -> Self {
        Self {
            stage: "boundary_transition".to_string(),
            boundary: Some(boundary.stable_label().to_string()),
            location,
        }
    }

    fn stable_trace_fragment(&self) -> String {
        let mut fragment = self.stage.clone();
        if let Some(boundary) = self.boundary.as_deref() {
            fragment.push('[');
            fragment.push_str(boundary);
            fragment.push(']');
        }
        if let Some(location) = self.location.as_ref() {
            fragment.push('@');
            fragment.push_str(&location.stable_display());
        }
        fragment
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalError {
    pub code: EvalErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_ids: Option<EvalCorrelationIds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<EvalSourceLocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_frames: Vec<EvalStackFrame>,
}

impl EvalError {
    pub fn new(code: EvalErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            correlation_ids: None,
            location: None,
            stack_frames: Vec::new(),
        }
    }

    fn empty_source() -> Self {
        Self::new(EvalErrorCode::EmptySource, "source is empty")
    }

    pub fn parse_failure(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::ParseFailure, message)
    }

    pub fn resolution_failure(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::ResolutionFailure, message)
    }

    pub fn policy_denied(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::PolicyDenied, message)
    }

    pub fn capability_denied(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::CapabilityDenied, message)
    }

    pub fn runtime_fault(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::RuntimeFault, message)
    }

    pub fn hostcall_fault(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::HostcallFault, message)
    }

    pub fn invariant_violation(message: impl Into<String>) -> Self {
        Self::new(EvalErrorCode::InvariantViolation, message)
    }

    pub fn class(&self) -> EvalErrorClass {
        self.code.class()
    }

    pub fn stable_namespace(&self) -> &'static str {
        self.code.stable_namespace()
    }

    pub fn with_correlation_ids(
        mut self,
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
    ) -> Self {
        self.correlation_ids = Some(EvalCorrelationIds {
            trace_id: trace_id.into(),
            decision_id: decision_id.into(),
            policy_id: policy_id.into(),
        });
        self
    }

    pub fn with_location(mut self, location: EvalSourceLocation) -> Self {
        self.location = Some(location);
        self
    }

    pub fn push_stack_frame(&mut self, frame: EvalStackFrame) {
        self.stack_frames.push(frame);
    }

    pub fn formatted_stack_trace(&self) -> Vec<String> {
        self.stack_frames
            .iter()
            .map(EvalStackFrame::stable_trace_fragment)
            .collect()
    }

    pub fn diagnostic_summary(&self) -> String {
        let mut rendered = format!(
            "{} [{}]: {}",
            self.stable_namespace(),
            self.class(),
            self.message
        );

        if let Some(location) = self.location.as_ref() {
            rendered.push_str(" @ ");
            rendered.push_str(&location.stable_display());
        }

        if let Some(correlation) = self.correlation_ids.as_ref() {
            rendered.push_str(" [trace_id=");
            rendered.push_str(&correlation.trace_id);
            rendered.push_str(" decision_id=");
            rendered.push_str(&correlation.decision_id);
            rendered.push_str(" policy_id=");
            rendered.push_str(&correlation.policy_id);
            rendered.push(']');
        }

        if !self.stack_frames.is_empty() {
            rendered.push_str(" [stack=");
            rendered.push_str(&self.formatted_stack_trace().join(" -> "));
            rendered.push(']');
        }

        rendered
    }
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.diagnostic_summary())
    }
}

impl Error for EvalError {}

// Rich deterministic diagnostics intentionally make EvalError structurally large.
#[allow(clippy::result_large_err)]
pub type EvalResult<T> = std::result::Result<T, EvalError>;

/// Migration note for deterministic error semantics in bd-2tx.
pub const EVAL_ERROR_MIGRATION_NOTES: &str = "Migrated from ad-hoc eval string failures to a \
typed deterministic taxonomy (`EvalErrorClass` + `EvalErrorCode`) with stable namespace codes, \
stable sorting for multi-error contexts, and explicit propagation helpers for sync/async/hostcall \
boundaries.";

/// Maximum length for error message strings to prevent DoS via memory exhaustion.
/// Malicious extensions could generate huge error messages - bound them to 4KB.
const MAX_ERROR_MSG_LEN: usize = 4096;

const ERROR_TRUNCATION_SUFFIX: &str = "... (truncated for security)";

struct BoundedErrorMessage {
    rendered: String,
    truncated: bool,
}

impl BoundedErrorMessage {
    fn new() -> Self {
        Self {
            rendered: String::new(),
            truncated: false,
        }
    }

    fn finish(mut self) -> String {
        if self.truncated {
            truncate_to_utf8_boundary(
                &mut self.rendered,
                MAX_ERROR_MSG_LEN.saturating_sub(ERROR_TRUNCATION_SUFFIX.len()),
            );
            self.rendered.push_str(ERROR_TRUNCATION_SUFFIX);
        }
        self.rendered
    }
}

impl fmt::Write for BoundedErrorMessage {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.is_empty() {
            return Ok(());
        }

        if self.rendered.len() >= MAX_ERROR_MSG_LEN {
            self.truncated = true;
            return Err(fmt::Error);
        }

        let remaining = MAX_ERROR_MSG_LEN - self.rendered.len();
        if text.len() <= remaining {
            self.rendered.push_str(text);
            return Ok(());
        }

        let split_at = utf8_prefix_len(text, remaining);
        self.rendered.push_str(&text[..split_at]);
        self.truncated = true;
        Err(fmt::Error)
    }
}

fn utf8_prefix_len(text: &str, max_len: usize) -> usize {
    if text.len() <= max_len {
        return text.len();
    }

    let mut split_at = 0;
    for (idx, ch) in text.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_len {
            break;
        }
        split_at = next;
    }
    split_at
}

fn truncate_to_utf8_boundary(text: &mut String, max_len: usize) {
    if text.len() <= max_len {
        return;
    }

    let split_at = utf8_prefix_len(text, max_len);
    text.truncate(split_at);
}

/// Safely render an error to a bounded string to prevent memory exhaustion DoS.
/// Formatting writes into a capped sink instead of allocating the full message
/// and then truncating it.
pub fn bound_error_message<E: std::fmt::Display>(error: E) -> String {
    let mut writer = BoundedErrorMessage::new();
    let _ = fmt::write(&mut writer, format_args!("{error}"));
    writer.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionBoundary {
    SyncCallframe,
    AsyncJob,
    Hostcall,
}

impl ExceptionBoundary {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::SyncCallframe => "sync_callframe",
            Self::AsyncJob => "async_job",
            Self::Hostcall => "hostcall",
        }
    }
}

impl fmt::Display for ExceptionBoundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.stable_label())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionTransitionEvent {
    pub trace_id: String,
    pub decision_id: Option<String>,
    pub policy_id: Option<String>,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_class: String,
    pub error_code: String,
    pub boundary: ExceptionBoundary,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<EvalSourceLocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_frames: Vec<EvalStackFrame>,
}

pub fn emit_exception_transition_event(
    trace_id: impl Into<String>,
    decision_id: Option<String>,
    policy_id: Option<String>,
    component: impl Into<String>,
    boundary: ExceptionBoundary,
    error: &EvalError,
) -> ExceptionTransitionEvent {
    ExceptionTransitionEvent {
        trace_id: trace_id.into(),
        decision_id,
        policy_id,
        component: component.into(),
        event: "exception_transition".to_string(),
        outcome: "error".to_string(),
        error_class: error.class().stable_label().to_string(),
        error_code: error.stable_namespace().to_string(),
        boundary,
        message: error.message.clone(),
        location: error.location.clone(),
        stack_frames: error.stack_frames.clone(),
    }
}

fn compare_eval_errors(lhs: &EvalError, rhs: &EvalError) -> Ordering {
    lhs.class()
        .sort_rank()
        .cmp(&rhs.class().sort_rank())
        .then(lhs.code.sort_rank().cmp(&rhs.code.sort_rank()))
        .then(lhs.message.as_bytes().cmp(rhs.message.as_bytes()))
}

pub fn stable_sort_eval_errors(errors: &mut [EvalError]) {
    errors.sort_by(compare_eval_errors);
}

pub fn sorted_eval_errors(mut errors: Vec<EvalError>) -> Vec<EvalError> {
    stable_sort_eval_errors(&mut errors);
    errors
}

pub fn propagate_error_across_boundary(error: EvalError, boundary: ExceptionBoundary) -> EvalError {
    let mut propagated = error;
    let mut message = propagated.message;
    if !message.is_empty() {
        message.push_str(" | ");
    }
    message.push_str("boundary=");
    message.push_str(boundary.stable_label());
    propagated.message = message;
    let location = propagated.location.clone();
    propagated.push_stack_frame(EvalStackFrame::boundary_transition(boundary, location));
    propagated
}

#[allow(clippy::result_large_err)]
pub fn propagate_result_across_boundary<T>(
    result: EvalResult<T>,
    boundary: ExceptionBoundary,
) -> EvalResult<T> {
    result.map_err(|error| propagate_error_across_boundary(error, boundary))
}

const ADAPTIVE_PROFILE_ROUTER_LABEL: &str = "adaptive_profile_router";

/// Public execution-profile contract exposed by the evaluation pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    QuickJsInspiredNative,
    V8InspiredNative,
    Hybrid,
}

impl EngineKind {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::QuickJsInspiredNative => DETERMINISTIC_PROFILE_LABEL,
            Self::V8InspiredNative => THROUGHPUT_PROFILE_LABEL,
            Self::Hybrid => ADAPTIVE_PROFILE_ROUTER_LABEL,
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            DETERMINISTIC_PROFILE_LABEL
            | LEGACY_QUICKJS_PROFILE_LABEL
            | "QuickJsInspiredNative" => Some(Self::QuickJsInspiredNative),
            THROUGHPUT_PROFILE_LABEL | LEGACY_V8_PROFILE_LABEL | "V8InspiredNative" => {
                Some(Self::V8InspiredNative)
            }
            ADAPTIVE_PROFILE_ROUTER_LABEL | "Hybrid" => Some(Self::Hybrid),
            _ => None,
        }
    }
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.stable_label())
    }
}

impl Serialize for EngineKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.stable_label())
    }
}

impl<'de> Deserialize<'de> for EngineKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_label(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown engine kind `{raw}`")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteReason {
    DirectEngineInvocation,
    ContainsImportKeyword,
    ContainsAwaitKeyword,
    DefaultQuickJsPath,
}

impl RouteReason {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::DirectEngineInvocation => "direct_profile_invocation",
            Self::ContainsImportKeyword => "contains_import_keyword",
            Self::ContainsAwaitKeyword => "contains_await_keyword",
            Self::DefaultQuickJsPath => "default_deterministic_profile",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "direct_profile_invocation" | "DirectEngineInvocation" => {
                Some(Self::DirectEngineInvocation)
            }
            "contains_import_keyword" | "ContainsImportKeyword" => {
                Some(Self::ContainsImportKeyword)
            }
            "contains_await_keyword" | "ContainsAwaitKeyword" => Some(Self::ContainsAwaitKeyword),
            "default_deterministic_profile" | "DefaultQuickJsPath" => {
                Some(Self::DefaultQuickJsPath)
            }
            _ => None,
        }
    }
}

impl fmt::Display for RouteReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.stable_label())
    }
}

impl Serialize for RouteReason {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.stable_label())
    }
}

impl<'de> Deserialize<'de> for RouteReason {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_label(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown route reason `{raw}`")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalOutcome {
    pub engine: EngineKind,
    pub value: String,
    /// ECMAScript `typeof` classification of the completion value. New native
    /// executions always populate this field; `None` is reserved for legacy
    /// serialized outcomes. Keeping the type alongside the display projection
    /// prevents evidence consumers from conflating values such as number `1`
    /// and string `"1"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_type: Option<String>,
    /// Exact UTF-16 code units of the completion value, present iff it is a
    /// string containing lone surrogates (bd-2vzgi). `value` then carries the
    /// U+FFFD projection; exact-semantics consumers (the differential oracle)
    /// compare the (projection, units) pair. `None` for every well-formed
    /// completion value, so the serialized form is unchanged for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_wtf16: Option<Vec<u16>>,
    /// IFC label the top-level completion value carried at its interpreter
    /// dispatch exit (bd-5ilh1). `Some` for the in-process native lanes;
    /// `None` only for legacy serialized outcomes that predate the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_label: Option<crate::ifc_artifacts::Label>,
    pub route_reason: RouteReason,
    #[serde(default)]
    pub console_output: Vec<baseline_interpreter::ConsoleEntry>,
    /// Console entries omitted because `max_console_entries == 0` (`bd-ydr7k`).
    #[serde(default)]
    pub dropped_console_entries: u64,
    #[serde(default)]
    pub source_ingestion: SourceIngestionSummary,
    /// Audit trail for `Function`-constructor-generated code executed during
    /// this eval (bd-8enww.3.4 / YTBG-C4): content-addressed source identity
    /// plus per-invocation instruction-budget spend. Empty unless the source
    /// constructed and ran dynamic code.
    #[serde(default)]
    pub generated_code_audit: Vec<baseline_interpreter::GeneratedCodeAuditEntry>,
    /// Total deterministic interpreter instructions consumed by this eval — the
    /// "consumed steps" of the execution-budget log (bd-8enww.5.5 / YTBG-E5).
    /// Compare it against the budget passed to `eval_with_instruction_budget` /
    /// `eval_with_budgets` (or the containment default for plain `eval`). This is
    /// populated only for a completed eval; a budget-exhaustion fault is surfaced
    /// as an error whose message carries the consumed/limit pair, not as an
    /// outcome. The per-`Function`-constructor breakdown lives in
    /// `generated_code_audit`.
    #[serde(default)]
    pub instructions_executed: u64,
    /// Exact number of source IR3 instructions handled by compact Tier-I
    /// dispatch. This is zero for fully Tier-R executions and remains distinct
    /// from the total instruction budget counter.
    #[serde(default)]
    pub tier_i_instructions_executed: u64,
    /// Exact subset of Tier-I instructions that used a guarded borrowed/scalar
    /// specialization instead of the canonical rich helper path.
    #[serde(default)]
    pub tier_i_specialized_instructions_executed: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTier {
    /// Canonical rich interpreter handlers only.
    #[default]
    TierR,
    /// At least one instruction ran through the compact Tier-I dispatch.
    TierI,
}

impl EvalOutcome {
    /// Fastest production dispatch tier that actually executed at least one
    /// source instruction during this eval. The exact counter is the canonical
    /// serialized fact so deserialization cannot produce a contradictory tier
    /// label and counter.
    pub fn execution_tier(&self) -> ExecutionTier {
        if self.tier_i_instructions_executed == 0 {
            ExecutionTier::TierR
        } else {
            ExecutionTier::TierI
        }
    }
}

/// A prepared execution and its ordered deterministic event digest. The mode
/// is required when the caller stores, replays or compares the digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessedEvalOutcome {
    pub outcome: EvalOutcome,
    pub witness_mode: deterministic_replay::FullWitnessMode,
    pub deterministic_witness: deterministic_replay::DeterministicEventWitness,
}

#[allow(clippy::result_large_err)]
pub trait JsEngine {
    fn kind(&self) -> EngineKind;
    fn eval(&mut self, source: &str) -> EvalResult<EvalOutcome>;
}

#[derive(Debug, Default)]
pub struct QuickJsInspiredNativeEngine;

#[derive(Debug, Default)]
pub struct V8InspiredNativeEngine;

impl JsEngine for QuickJsInspiredNativeEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::QuickJsInspiredNative
    }

    fn eval(&mut self, source: &str) -> EvalResult<EvalOutcome> {
        let prepared = prepare_eval_source(source, "quickjs", None)?;
        self.eval_prepared(prepared, RouteReason::DirectEngineInvocation)
    }
}

impl JsEngine for V8InspiredNativeEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::V8InspiredNative
    }

    fn eval(&mut self, source: &str) -> EvalResult<EvalOutcome> {
        let prepared = prepare_eval_source(source, "v8", None)?;
        self.eval_prepared(prepared, RouteReason::DirectEngineInvocation)
    }
}

impl QuickJsInspiredNativeEngine {
    /// Evaluate a source whose script or module goal is supplied by its host.
    #[allow(clippy::result_large_err)]
    pub fn eval_with_goal(&mut self, source: &str, goal: ParseGoal) -> EvalResult<EvalOutcome> {
        let prepared = prepare_eval_source(source, "quickjs", Some(goal))?;
        self.eval_prepared(prepared, RouteReason::DirectEngineInvocation)
    }

    #[allow(clippy::result_large_err)]
    fn eval_prepared(
        &mut self,
        prepared: PreparedEvalSource,
        route_reason: RouteReason,
    ) -> EvalResult<EvalOutcome> {
        let prepared = compile_prepared_eval_source(prepared, route_reason)?;
        eval_prepared_with_lane(&prepared, LaneChoice::QuickJs, EngineEvalBudgets::default())
    }

    #[allow(clippy::result_large_err)]
    fn eval_compiled_with_budget(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
    ) -> EvalResult<WitnessedEvalOutcome> {
        eval_prepared_with_lane_and_witness(prepared, LaneChoice::QuickJs, budgets)
    }

    #[allow(clippy::result_large_err)]
    fn eval_compiled_with_budget_and_dispatch_policy(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
        dispatch_policy: PreparedTierDispatchPolicy,
    ) -> EvalResult<PreparedTierDispatchObservation> {
        eval_prepared_with_lane_and_dispatch_policy_observation(
            prepared,
            LaneChoice::QuickJs,
            budgets,
            dispatch_policy,
        )
    }
}

impl V8InspiredNativeEngine {
    /// Evaluate a source whose script or module goal is supplied by its host.
    #[allow(clippy::result_large_err)]
    pub fn eval_with_goal(&mut self, source: &str, goal: ParseGoal) -> EvalResult<EvalOutcome> {
        let prepared = prepare_eval_source(source, "v8", Some(goal))?;
        self.eval_prepared(prepared, RouteReason::DirectEngineInvocation)
    }

    #[allow(clippy::result_large_err)]
    fn eval_prepared(
        &mut self,
        prepared: PreparedEvalSource,
        route_reason: RouteReason,
    ) -> EvalResult<EvalOutcome> {
        let prepared = compile_prepared_eval_source(prepared, route_reason)?;
        eval_prepared_with_lane(&prepared, LaneChoice::V8, EngineEvalBudgets::default())
    }

    #[allow(clippy::result_large_err)]
    fn eval_compiled_with_budget(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
    ) -> EvalResult<WitnessedEvalOutcome> {
        eval_prepared_with_lane_and_witness(prepared, LaneChoice::V8, budgets)
    }

    #[allow(clippy::result_large_err)]
    fn eval_compiled_with_budget_and_dispatch_policy(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
        dispatch_policy: PreparedTierDispatchPolicy,
    ) -> EvalResult<PreparedTierDispatchObservation> {
        eval_prepared_with_lane_and_dispatch_policy_observation(
            prepared,
            LaneChoice::V8,
            budgets,
            dispatch_policy,
        )
    }
}

/// Override of the engine lane's heap budget for measurement/benchmark callers.
///
/// The containment defaults (`DEFAULT_QUICKJS_MAX_HEAP_OBJECTS` /
/// `DEFAULT_QUICKJS_MAX_TOTAL_MEMORY_BYTES`) are sized for untrusted extension
/// code, not for object-allocating benchmark loops. The differential-oracle
/// performance arm and corpus sweeps raise this so large-but-terminating
/// workloads can complete rather than failing closed on the containment
/// ceiling. Like the instruction budget, the override is a
/// measurement-configuration fact and must be recorded in whatever artifact the
/// caller emits.
///
/// Note: the baseline interpreter heap is append-only (no live-object
/// reclamation), so the budget counts total allocations rather than live
/// objects. This lever raises the ceiling; it does not introduce GC.
#[derive(Debug, Clone, Copy)]
pub struct EngineMemoryBudget {
    /// Maximum heap objects the interpreter may allocate before failing closed.
    pub max_heap_objects: u32,
    /// Maximum estimated live memory (bytes) before failing closed.
    pub max_total_memory_bytes: u64,
}

/// Per-execution settings for a fresh realm. Neither the host's built-in
/// selection nor a budget override belongs to a reusable compiled program.
#[derive(Debug, Clone, Copy, Default)]
struct EngineEvalBudgets {
    instruction_budget: Option<u64>,
    memory_budget: Option<EngineMemoryBudget>,
    node_builtins: runtime_config::NodeBuiltinTarget,
    witness_mode: deterministic_replay::FullWitnessMode,
}

/// Internal prepared-execution dispatch control used by the matched Tier-I
/// performance experiment. Public eval surfaces always select `Production`;
/// `ForceTierR` exists only so an in-process control can execute the exact same
/// immutable IR3, lane, budgets, and fresh-core lifecycle without supplying the
/// compact plan to the lane router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreparedTierDispatchPolicy {
    Production,
    ForceTierR,
}

/// Crate-private detailed result for the matched Tier-I treatment/control arm.
/// The public eval outcome remains unchanged; the additional digest binds the
/// replay- and security-visible interpreter artifacts that the public outcome
/// intentionally does not expose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedTierDispatchObservation {
    pub outcome: EvalOutcome,
    pub deterministic_witness: deterministic_replay::DeterministicEventWitness,
    pub tier_neutral_execution_artifact_sha256: String,
    /// Router/core execution elapsed time. Full artifact encoding and hashing
    /// happen after this interval so evidence collection cannot dilute the
    /// treatment effect or contaminate the public eval path.
    pub execution_duration_ns: u64,
}

#[derive(Debug)]
pub struct HybridRouter {
    quickjs_lineage: QuickJsInspiredNativeEngine,
    v8_lineage: V8InspiredNativeEngine,
    node_builtins: runtime_config::NodeBuiltinTarget,
    witness_mode: deterministic_replay::FullWitnessMode,
}

impl Default for HybridRouter {
    fn default() -> Self {
        Self::with_node_builtins(runtime_config::NodeBuiltinTarget::default())
    }
}

impl HybridRouter {
    /// Select version-sensitive intrinsics for both native lanes. Prepared
    /// programs may be shared across routers. The executing router selects
    /// the built-ins without changing the program or its capabilities.
    pub fn with_node_builtins(node_builtins: runtime_config::NodeBuiltinTarget) -> Self {
        Self {
            quickjs_lineage: QuickJsInspiredNativeEngine,
            v8_lineage: V8InspiredNativeEngine,
            node_builtins,
            witness_mode: deterministic_replay::FullWitnessMode::Canonical,
        }
    }

    /// Select how this router folds complete deterministic event payloads.
    /// This does not change compiled programs, authority or other routers.
    /// Use [`Self::eval_prepared_with_witness`] to retain the selected
    /// mode alongside the execution's digest.
    pub fn with_witness_mode(mut self, mode: deterministic_replay::FullWitnessMode) -> Self {
        self.witness_mode = mode;
        self
    }

    fn settings(
        &self,
        instruction_budget: Option<u64>,
        memory_budget: Option<EngineMemoryBudget>,
    ) -> EngineEvalBudgets {
        EngineEvalBudgets {
            instruction_budget,
            memory_budget,
            node_builtins: self.node_builtins,
            witness_mode: self.witness_mode,
        }
    }

    pub fn classify_source_route(source: &str) -> RouteReason {
        route_reason_for_source(source)
    }

    #[allow(clippy::result_large_err)]
    pub fn eval(&mut self, source: &str) -> EvalResult<EvalOutcome> {
        self.eval_routed(source, self.settings(None, None))
    }

    /// Same routing and semantics as [`Self::eval`], but with the per-lane
    /// interpreter instruction budget overridden. The defaults
    /// (`DEFAULT_QUICKJS_BUDGET` / `DEFAULT_V8_BUDGET`) are a containment
    /// posture for untrusted extension code; measurement and benchmarking
    /// callers (e.g. the differential-oracle performance arm) use this so
    /// large-but-terminating workloads can complete. The override is a
    /// measurement-configuration fact and must be recorded in whatever
    /// artifact the caller emits.
    #[allow(clippy::result_large_err)]
    pub fn eval_with_instruction_budget(
        &mut self,
        source: &str,
        instruction_budget: u64,
    ) -> EvalResult<EvalOutcome> {
        self.eval_routed(source, self.settings(Some(instruction_budget), None))
    }

    /// Same routing and semantics as [`Self::eval`], but with the per-lane
    /// interpreter instruction budget and/or heap budget overridden. Either
    /// override may be `None` to keep the containment default for that
    /// dimension. Both overrides are measurement-configuration facts (see
    /// [`EngineMemoryBudget`]); the caller must record them in its artifact.
    #[allow(clippy::result_large_err)]
    pub fn eval_with_budgets(
        &mut self,
        source: &str,
        instruction_budget: Option<u64>,
        memory_budget: Option<EngineMemoryBudget>,
    ) -> EvalResult<EvalOutcome> {
        self.eval_routed(source, self.settings(instruction_budget, memory_budget))
    }

    /// Parse, statically validate, and lower one trusted Hybrid eval source
    /// into immutable IR3 that can be executed repeatedly with fresh runtime
    /// state. The handle has no public constructor or mutable IR accessor: it
    /// can only be produced by this canonical frontend and consumed by the
    /// routed execution methods below.
    #[allow(clippy::result_large_err)]
    pub fn prepare_eval(source: &str) -> EvalResult<PreparedHybridEval> {
        Self::prepare_source_with_goal(source, None)
    }

    /// Prepare a script or module using the goal supplied by the embedding host.
    #[allow(clippy::result_large_err)]
    pub fn prepare_eval_with_goal(source: &str, goal: ParseGoal) -> EvalResult<PreparedHybridEval> {
        Self::prepare_source_with_goal(source, Some(goal))
    }

    /// Evaluate a script or module using the host's goal and normal lane routing.
    #[allow(clippy::result_large_err)]
    pub fn eval_with_goal(&mut self, source: &str, goal: ParseGoal) -> EvalResult<EvalOutcome> {
        let prepared = Self::prepare_eval_with_goal(source, goal)?;
        self.eval_prepared(&prepared)
    }

    #[allow(clippy::result_large_err)]
    fn prepare_source_with_goal(
        source: &str,
        goal: Option<ParseGoal>,
    ) -> EvalResult<PreparedHybridEval> {
        let prepared = prepare_eval_source(source, "hybrid", goal)?;
        let route_reason = Self::classify_source_route(prepared.prepared_source.as_str());
        compile_prepared_eval_source(prepared, route_reason)
    }

    /// Execute a prepared eval with the normal per-lane containment budgets.
    /// Runtime state, capabilities, IFC state, replay capture, and evidence
    /// collectors are recreated for every call; only the validated IR3 is
    /// reused.
    #[allow(clippy::result_large_err)]
    pub fn eval_prepared(&mut self, prepared: &PreparedHybridEval) -> EvalResult<EvalOutcome> {
        self.eval_prepared_routed(prepared, self.settings(None, None))
    }

    /// Execute a prepared eval with an explicit instruction budget. The
    /// override remains a per-execution fact and is not cached in the handle.
    #[allow(clippy::result_large_err)]
    pub fn eval_prepared_with_instruction_budget(
        &mut self,
        prepared: &PreparedHybridEval,
        instruction_budget: u64,
    ) -> EvalResult<EvalOutcome> {
        self.eval_prepared_routed(prepared, self.settings(Some(instruction_budget), None))
    }

    /// Crate-private matched-control counterpart of
    /// [`Self::eval_prepared_with_budgets`]. This does not expose a
    /// second product execution mode: it is consumed only by the Tier-I
    /// diagnostic runner, and public callers always use production dispatch.
    #[allow(clippy::result_large_err)]
    pub(crate) fn eval_prepared_with_budgets_and_dispatch_policy(
        &mut self,
        prepared: &PreparedHybridEval,
        instruction_budget: u64,
        memory_budget: Option<EngineMemoryBudget>,
        dispatch_policy: PreparedTierDispatchPolicy,
    ) -> EvalResult<PreparedTierDispatchObservation> {
        self.eval_prepared_routed_with_dispatch_policy(
            prepared,
            self.settings(Some(instruction_budget), memory_budget),
            dispatch_policy,
        )
    }

    /// Execute a prepared eval with per-execution instruction and/or memory
    /// budget overrides. This is the prepared-handle counterpart of
    /// [`Self::eval_with_budgets`]; no override becomes part of the immutable
    /// handle or carries into a later execution.
    #[allow(clippy::result_large_err)]
    pub fn eval_prepared_with_budgets(
        &mut self,
        prepared: &PreparedHybridEval,
        instruction_budget: Option<u64>,
        memory_budget: Option<EngineMemoryBudget>,
    ) -> EvalResult<EvalOutcome> {
        self.eval_prepared_routed(prepared, self.settings(instruction_budget, memory_budget))
    }

    /// Execute in a fresh realm with the same budgets and production dispatch
    /// as [`Self::eval_prepared_with_budgets`], retaining every deterministic
    /// event in the witness. The digest alone does not authenticate a run.
    #[allow(clippy::result_large_err)]
    pub fn eval_prepared_with_witness(
        &mut self,
        prepared: &PreparedHybridEval,
        instruction_budget: Option<u64>,
        memory_budget: Option<EngineMemoryBudget>,
    ) -> EvalResult<WitnessedEvalOutcome> {
        self.eval_prepared_routed_with_witness(
            prepared,
            self.settings(instruction_budget, memory_budget),
        )
    }

    #[allow(clippy::result_large_err)]
    fn eval_routed(&mut self, source: &str, budgets: EngineEvalBudgets) -> EvalResult<EvalOutcome> {
        let prepared = Self::prepare_eval(source)?;
        self.eval_prepared_routed(&prepared, budgets)
    }

    #[allow(clippy::result_large_err)]
    fn eval_prepared_routed(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
    ) -> EvalResult<EvalOutcome> {
        self.eval_prepared_routed_with_witness(prepared, budgets)
            .map(|evaluation| evaluation.outcome)
    }

    #[allow(clippy::result_large_err)]
    fn eval_prepared_routed_with_witness(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
    ) -> EvalResult<WitnessedEvalOutcome> {
        match prepared.route_reason {
            RouteReason::ContainsImportKeyword | RouteReason::ContainsAwaitKeyword => {
                self.v8_lineage.eval_compiled_with_budget(prepared, budgets)
            }
            RouteReason::DefaultQuickJsPath => self
                .quickjs_lineage
                .eval_compiled_with_budget(prepared, budgets),
            RouteReason::DirectEngineInvocation => Err(EvalError::new(
                EvalErrorCode::InvariantViolation,
                "router never emits direct route",
            )),
        }
    }

    #[allow(clippy::result_large_err)]
    fn eval_prepared_routed_with_dispatch_policy(
        &mut self,
        prepared: &PreparedHybridEval,
        budgets: EngineEvalBudgets,
        dispatch_policy: PreparedTierDispatchPolicy,
    ) -> EvalResult<PreparedTierDispatchObservation> {
        match prepared.route_reason {
            RouteReason::ContainsImportKeyword | RouteReason::ContainsAwaitKeyword => self
                .v8_lineage
                .eval_compiled_with_budget_and_dispatch_policy(prepared, budgets, dispatch_policy),
            RouteReason::DefaultQuickJsPath => self
                .quickjs_lineage
                .eval_compiled_with_budget_and_dispatch_policy(prepared, budgets, dispatch_policy),
            RouteReason::DirectEngineInvocation => Err(EvalError::new(
                EvalErrorCode::InvariantViolation,
                "router never emits direct route",
            )),
        }
    }
}

fn route_reason_for_source(source: &str) -> RouteReason {
    let mut scanner = EvalRouteKeywordScanner::new(source);
    scanner.classify_route()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvalRouteKeyword {
    Import,
    Export,
    Await,
}

struct EvalRouteKeywordScanner<'a> {
    source: &'a str,
    index: usize,
}

enum EvalRouteScan {
    End,
    TemplateExpressionEnd,
    Keyword(EvalRouteKeyword),
}

impl<'a> EvalRouteKeywordScanner<'a> {
    const fn new(source: &'a str) -> Self {
        Self { source, index: 0 }
    }

    fn classify_route(&mut self) -> RouteReason {
        let mut saw_await = false;
        while let EvalRouteScan::Keyword(keyword) = self.scan_code(false) {
            match keyword {
                EvalRouteKeyword::Import => return RouteReason::ContainsImportKeyword,
                EvalRouteKeyword::Export => return RouteReason::ContainsImportKeyword,
                EvalRouteKeyword::Await => saw_await = true,
            }
        }

        if saw_await {
            RouteReason::ContainsAwaitKeyword
        } else {
            RouteReason::DefaultQuickJsPath
        }
    }

    fn scan_code(&mut self, stop_at_template_expression: bool) -> EvalRouteScan {
        let mut brace_depth = 0_u32;
        let mut can_start_regex = true;

        while self.index < self.source.len() {
            let rest = &self.source[self.index..];
            if rest.starts_with("//") {
                self.skip_line_comment();
                continue;
            }
            if rest.starts_with("/*") {
                self.skip_block_comment();
                continue;
            }

            let Some(ch) = self.current_char() else {
                return EvalRouteScan::End;
            };
            if stop_at_template_expression && ch == '}' && brace_depth == 0 {
                self.advance_char();
                return EvalRouteScan::TemplateExpressionEnd;
            }
            if matches!(ch, '\'' | '"') {
                self.skip_quoted_literal(ch);
                can_start_regex = false;
                continue;
            }
            if ch == '`' {
                match self.scan_template_literal() {
                    EvalRouteScan::Keyword(keyword) => return EvalRouteScan::Keyword(keyword),
                    EvalRouteScan::End | EvalRouteScan::TemplateExpressionEnd => {}
                }
                can_start_regex = false;
                continue;
            }
            if ch == '/' {
                if can_start_regex {
                    self.skip_regex_literal();
                    can_start_regex = false;
                } else {
                    self.advance_char();
                    can_start_regex = true;
                }
                continue;
            }
            if is_eval_route_identifier_start(ch) {
                let identifier = self.consume_identifier();
                match identifier {
                    "import" => return EvalRouteScan::Keyword(EvalRouteKeyword::Import),
                    "export" => return EvalRouteScan::Keyword(EvalRouteKeyword::Export),
                    "await" => return EvalRouteScan::Keyword(EvalRouteKeyword::Await),
                    _ => {
                        can_start_regex = false;
                        continue;
                    }
                }
            }
            if ch.is_ascii_digit() {
                self.consume_number_like();
                can_start_regex = false;
                continue;
            }

            self.advance_char();
            match ch {
                '{' => {
                    brace_depth = brace_depth.saturating_add(1);
                    can_start_regex = true;
                }
                '}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    can_start_regex = false;
                }
                ')' | ']' => can_start_regex = false,
                _ => can_start_regex = true,
            }
        }

        EvalRouteScan::End
    }

    fn current_char(&self) -> Option<char> {
        self.source[self.index..].chars().next()
    }

    fn advance_char(&mut self) {
        if let Some(ch) = self.current_char() {
            self.index += ch.len_utf8();
        } else {
            self.index = self.source.len();
        }
    }

    fn skip_line_comment(&mut self) {
        let rest = &self.source[self.index..];
        if let Some(offset) = rest.find('\n') {
            self.index += offset + '\n'.len_utf8();
        } else {
            self.index = self.source.len();
        }
    }

    fn skip_block_comment(&mut self) {
        let rest = &self.source[self.index + 2..];
        if let Some(offset) = rest.find("*/") {
            self.index += 2 + offset + 2;
        } else {
            self.index = self.source.len();
        }
    }

    fn skip_quoted_literal(&mut self, delimiter: char) {
        self.advance_char();
        let mut escaped = false;
        while self.index < self.source.len() {
            let Some(ch) = self.current_char() else {
                break;
            };
            self.advance_char();
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == delimiter {
                break;
            }
        }
    }

    fn scan_template_literal(&mut self) -> EvalRouteScan {
        self.advance_char();
        let mut escaped = false;
        while self.index < self.source.len() {
            let rest = &self.source[self.index..];
            if escaped {
                self.advance_char();
                escaped = false;
                continue;
            }
            if rest.starts_with("${") {
                self.index += 2;
                match self.scan_code(true) {
                    EvalRouteScan::Keyword(keyword) => return EvalRouteScan::Keyword(keyword),
                    EvalRouteScan::TemplateExpressionEnd => continue,
                    EvalRouteScan::End => return EvalRouteScan::End,
                }
            }

            let Some(ch) = self.current_char() else {
                break;
            };
            self.advance_char();
            if ch == '\\' {
                escaped = true;
            } else if ch == '`' {
                break;
            }
        }

        EvalRouteScan::End
    }

    fn skip_regex_literal(&mut self) {
        self.advance_char();
        let mut escaped = false;
        let mut in_character_class = false;
        while self.index < self.source.len() {
            let Some(ch) = self.current_char() else {
                break;
            };
            self.advance_char();
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '[' => in_character_class = true,
                ']' => in_character_class = false,
                '/' if !in_character_class => {
                    while self
                        .current_char()
                        .is_some_and(is_eval_route_identifier_continue)
                    {
                        self.advance_char();
                    }
                    break;
                }
                '\n' | '\r' => break,
                _ => {}
            }
        }
    }

    fn consume_identifier(&mut self) -> &'a str {
        let start = self.index;
        self.advance_char();
        while self.index < self.source.len() {
            let Some(ch) = self.current_char() else {
                break;
            };
            if !is_eval_route_identifier_continue(ch) {
                break;
            }
            self.advance_char();
        }
        &self.source[start..self.index]
    }

    fn consume_number_like(&mut self) {
        self.advance_char();
        while self.index < self.source.len() {
            let Some(ch) = self.current_char() else {
                break;
            };
            if !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.')) {
                break;
            }
            self.advance_char();
        }
    }
}

fn is_eval_route_identifier_start(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphabetic()
}

fn is_eval_route_identifier_continue(ch: char) -> bool {
    is_eval_route_identifier_start(ch) || ch.is_alphanumeric()
}

pub(crate) fn infer_parse_goal(source: &str) -> ParseGoal {
    infer_parse_goal_with_tree(source).0
}

fn infer_parse_goal_with_tree(source: &str) -> (ParseGoal, Option<ast::SyntaxTree>) {
    let reason = route_reason_for_source(source);
    if !matches!(
        reason,
        RouteReason::ContainsImportKeyword | RouteReason::ContainsAwaitKeyword
    ) {
        return (ParseGoal::Script, None);
    }

    let parser = CanonicalEs2020Parser;
    let options = ParserOptions::default();
    let module_tree = parser
        .parse_with_options(source, ParseGoal::Module, &options)
        .ok();
    if let Some(tree) = &module_tree
        && (tree.has_top_level_await()
            || tree.body.iter().any(|statement| {
                matches!(
                    statement,
                    ast::Statement::Import(_) | ast::Statement::Export(_)
                )
            }))
    {
        return (ParseGoal::Module, module_tree);
    }
    if reason == RouteReason::ContainsImportKeyword {
        // Dynamic import and import/export property names are legal in scripts.
        // A module-only expression such as import.meta fails this script parse.
        if let Ok(tree) = parser.parse_with_options(source, ParseGoal::Script, &options) {
            return (ParseGoal::Script, Some(tree));
        }
        return (ParseGoal::Module, module_tree);
    }
    (ParseGoal::Script, None)
}

struct PreparedEvalSource {
    prepared_source: String,
    parse_goal: ParseGoal,
    preparsed_syntax_tree: Option<ast::SyntaxTree>,
    source_ingestion: SourceIngestionSummary,
    typed_hostcall_annotations: Option<Vec<lowering_pipeline::TypedHostcallAnnotation>>,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

/// Canonically parsed and lowered trusted Hybrid eval input. This type is
/// deliberately non-serializable and immutable so prepared execution cannot
/// bypass frontend validation or become a persistent artifact compatibility
/// promise. Its fields remain private even though the opaque handle is public.
#[derive(Debug)]
pub struct PreparedHybridEval {
    ir3: std::sync::Arc<Ir3Module>,
    /// The program's text, unless a function of the program has it.
    text: Option<String>,
    compact_tier1: Option<baseline_interpreter::CompactTier1Program>,
    route_reason: RouteReason,
    source_ingestion: SourceIngestionSummary,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

#[allow(clippy::result_large_err)]
fn prepare_eval_source(
    source: &str,
    trace_scope: &str,
    goal: Option<ParseGoal>,
) -> EvalResult<PreparedEvalSource> {
    prepare_eval_input(source, trace_scope, goal, false).map_err(|failure| failure.error)
}

fn prepare_eval_input(
    source: &str,
    trace_scope: &str,
    goal: Option<ParseGoal>,
    test262: bool,
) -> Result<PreparedEvalSource, Box<EvalDiagnostic>> {
    // An eval request must supply source. Host-selected Test262 files are
    // ECMAScript Scripts or Modules and may have an empty statement list.
    if !test262 && source.trim().is_empty() {
        return Err(EvalError::empty_source().into());
    }
    let source_hash = ContentHash::compute(source.as_bytes()).to_hex();
    let trace_suffix = &source_hash[..16];
    let trace_id = format!("eval-{trace_scope}-{trace_suffix}");
    let decision_id = format!("eval-decision-{trace_suffix}");
    let policy_id = format!("eval-policy-{trace_scope}");
    // Test262 has already selected ECMAScript. TypeScript erasure could
    // turn invalid syntax into a passing program, including in a helper.
    let prepared = if test262 {
        ts_normalization::prepare_javascript_entry(source, "<test262>")
    } else {
        let source_label = match classify_source_language(None, source) {
            crate::ts_normalization::SourceLanguage::JavaScript => "<eval>",
            crate::ts_normalization::SourceLanguage::TypeScript => "<eval.ts>",
        };
        prepare_source_entry_for_public_entrypoints(
            source,
            source_label,
            trace_id.as_str(),
            decision_id.as_str(),
            policy_id.as_str(),
        )
        .map_err(|error| {
            let eval_error = EvalError::parse_failure(error.to_string());
            let eval_error = annotate_error_stage(eval_error, "ts_normalization", None);
            attach_eval_correlation(
                eval_error,
                trace_id.as_str(),
                decision_id.as_str(),
                policy_id.as_str(),
            )
        })?
    };
    let (parse_goal, preparsed_syntax_tree) = match goal {
        Some(goal) => (goal, None),
        None => infer_parse_goal_with_tree(&prepared.prepared_source),
    };
    let typed_hostcall_annotations = prepared
        .normalization_output
        .as_ref()
        .map(|out| out.typed_hostcall_annotations.clone());

    Ok(PreparedEvalSource {
        prepared_source: prepared.prepared_source,
        parse_goal,
        preparsed_syntax_tree,
        source_ingestion: prepared.source_ingestion,
        typed_hostcall_annotations,
        trace_id,
        decision_id,
        policy_id,
    })
}

#[allow(clippy::result_large_err)]
fn eval_prepared_with_lane(
    prepared: &PreparedHybridEval,
    lane: LaneChoice,
    budgets: EngineEvalBudgets,
) -> EvalResult<EvalOutcome> {
    eval_prepared_with_lane_and_witness(prepared, lane, budgets)
        .map(|evaluation| evaluation.outcome)
}

#[allow(clippy::result_large_err)]
fn eval_prepared_with_lane_and_witness(
    prepared: &PreparedHybridEval,
    lane: LaneChoice,
    budgets: EngineEvalBudgets,
) -> EvalResult<WitnessedEvalOutcome> {
    let output = execute_prepared_eval(
        prepared,
        lane,
        budgets,
        PreparedTierDispatchPolicy::Production,
        false,
        None,
    )?;
    Ok(WitnessedEvalOutcome {
        witness_mode: budgets.witness_mode,
        deterministic_witness: output.deterministic_witness,
        outcome: eval_outcome_from_native_output(prepared, lane, output),
    })
}

#[allow(clippy::result_large_err)]
fn eval_prepared_with_lane_and_dispatch_policy_observation(
    prepared: &PreparedHybridEval,
    lane: LaneChoice,
    budgets: EngineEvalBudgets,
    dispatch_policy: PreparedTierDispatchPolicy,
) -> EvalResult<PreparedTierDispatchObservation> {
    let output = execute_prepared_eval(prepared, lane, budgets, dispatch_policy, true, None)?;
    let tier_neutral_execution_artifact_sha256 = output
        .tier_neutral_execution_artifact_sha256
        .clone()
        .ok_or_else(|| {
            EvalError::invariant_violation(
                "Tier-control execution did not capture its artifact digest",
            )
        })?;
    let execution_duration_ns = output.execution_duration_ns.ok_or_else(|| {
        EvalError::invariant_violation("Tier-control execution did not capture its duration")
    })?;
    Ok(PreparedTierDispatchObservation {
        tier_neutral_execution_artifact_sha256,
        execution_duration_ns,
        deterministic_witness: output.deterministic_witness,
        outcome: eval_outcome_from_native_output(prepared, lane, output),
    })
}

fn eval_outcome_from_native_output(
    prepared: &PreparedHybridEval,
    lane: LaneChoice,
    output: NativeEvalOutput,
) -> EvalOutcome {
    EvalOutcome {
        engine: engine_kind_for_lane(lane),
        value: output.value,
        completion_type: Some(output.completion_type),
        value_wtf16: output.value_wtf16,
        completion_label: Some(output.completion_label),
        route_reason: prepared.route_reason,
        console_output: output.console_output,
        dropped_console_entries: output.dropped_console_entries,
        source_ingestion: prepared.source_ingestion.clone(),
        generated_code_audit: output.generated_code_audit,
        instructions_executed: output.instructions_executed,
        tier_i_instructions_executed: output.tier_i_instructions_executed,
        tier_i_specialized_instructions_executed: output.tier_i_specialized_instructions_executed,
    }
}

fn engine_kind_for_lane(lane: LaneChoice) -> EngineKind {
    match lane {
        LaneChoice::QuickJs => EngineKind::QuickJsInspiredNative,
        LaneChoice::V8 => EngineKind::V8InspiredNative,
    }
}

struct NativeEvalOutput {
    deterministic_witness: deterministic_replay::DeterministicEventWitness,
    value: String,
    completion_type: String,
    value_wtf16: Option<Vec<u16>>,
    completion_label: crate::ifc_artifacts::Label,
    console_output: Vec<baseline_interpreter::ConsoleEntry>,
    dropped_console_entries: u64,
    generated_code_audit: Vec<baseline_interpreter::GeneratedCodeAuditEntry>,
    instructions_executed: u64,
    tier_i_instructions_executed: u64,
    tier_i_specialized_instructions_executed: u64,
    tier_neutral_execution_artifact_sha256: Option<String>,
    execution_duration_ns: Option<u64>,
}

/// An eval failure together with the ECMAScript exception kind, when the
/// engine can establish it independently of guest-controlled diagnostic text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalDiagnostic {
    pub error: EvalError,
    pub exception_name: Option<&'static str>,
    /// Native callback state when an opted-in async evaluation ended abruptly.
    pub test262_async_completion: Option<baseline_interpreter::Test262AsyncCompletion>,
}

impl From<EvalError> for Box<EvalDiagnostic> {
    fn from(error: EvalError) -> Self {
        Box::new(EvalDiagnostic {
            error,
            exception_name: None,
            test262_async_completion: None,
        })
    }
}

type EvalExceptionSink = std::sync::Arc<std::sync::OnceLock<&'static str>>;
type AsyncCompletionSink =
    std::sync::Arc<std::sync::OnceLock<baseline_interpreter::Test262AsyncCompletion>>;

#[derive(Clone, Debug)]
pub(crate) struct EvalObservation {
    exception_name: EvalExceptionSink,
    async_completion: Option<AsyncCompletionSink>,
    setup: Option<std::sync::Arc<Test262Setup>>,
    conformance_eval: Option<baseline_interpreter::ConformanceEvalToken>,
}

#[derive(Debug)]
struct Test262Setup {
    scripts: Vec<std::sync::Arc<Ir3Module>>,
    failed: std::sync::OnceLock<usize>,
}

/// Per-worker reuse of successfully lowered Test262 Scripts. A cache owns
/// only source bytes and immutable code. Every invocation still instantiates
/// the Script in a new realm and charges the full guest execution budget.
#[derive(Default)]
pub struct Test262HelperCache {
    entries: std::collections::VecDeque<CachedHelper>,
    bytes: u64,
}

struct CachedHelper {
    scope: &'static str,
    source: Box<str>,
    module: std::sync::Arc<Ir3Module>,
    bytes: u64,
}

impl Test262HelperCache {
    const MAX_ENTRIES: usize = 32;
    const MAX_BYTES: u64 = 4 * 1024 * 1024;

    fn lookup(
        &mut self,
        scope: &str,
        label: &str,
        source: &str,
    ) -> Option<std::sync::Arc<Ir3Module>> {
        let index = self.entries.iter().position(|entry| {
            entry.scope == scope
                && entry.module.header.source_label == label
                && entry.source.as_ref() == source
        })?;
        let entry = self.entries.remove(index)?;
        let module = std::sync::Arc::clone(&entry.module);
        self.entries.push_front(entry);
        Some(module)
    }

    fn insert(&mut self, scope: &'static str, source: &str, module: &std::sync::Arc<Ir3Module>) {
        let bytes = baseline_interpreter::InterpreterCore::retained_module_program_bytes(
            module,
            &module.header.source_label,
        )
        .saturating_add(source.len() as u64);
        if bytes > Self::MAX_BYTES {
            return;
        }
        while self.entries.len() >= Self::MAX_ENTRIES || self.bytes > Self::MAX_BYTES - bytes {
            let Some(evicted) = self.entries.pop_back() else {
                return;
            };
            self.bytes -= evicted.bytes;
        }
        self.bytes += bytes;
        self.entries.push_front(CachedHelper {
            scope,
            source: source.into(),
            module: std::sync::Arc::clone(module),
            bytes,
        });
    }
}

struct Test262Scripts<'a> {
    helpers: &'a [(&'a str, &'a str)],
    cache: Option<&'a mut Test262HelperCache>,
}

/// Evaluate through the trusted frontend and retain the identity of a known
/// guest exception on failure. An omitted lane uses the usual hybrid routing.
pub fn eval_with_diagnostics(
    source: &str,
    goal: Option<ParseGoal>,
    lane: Option<LaneChoice>,
) -> Result<EvalOutcome, Box<EvalDiagnostic>> {
    eval_observed_with_diagnostics(source, goal, lane, None, None, Default::default())
}

/// Evaluate a Test262 async case with the realm's native `$DONE` callback.
/// The completion state is sampled after execution and the microtask drain.
pub fn eval_async_test262_with_diagnostics(
    source: &str,
    goal: Option<ParseGoal>,
    lane: Option<LaneChoice>,
) -> Result<(EvalOutcome, baseline_interpreter::Test262AsyncCompletion), Box<EvalDiagnostic>> {
    let completion = AsyncCompletionSink::default();
    let outcome = eval_observed_with_diagnostics(
        source,
        goal,
        lane,
        Some(completion.clone()),
        None,
        Default::default(),
    )?;
    let state = completion
        .get()
        .copied()
        .unwrap_or(baseline_interpreter::Test262AsyncCompletion::Pending);
    Ok((outcome, state))
}

/// Run ordered harness Scripts and the guest in one fresh realm. Each Script
/// has its own declaration instantiation and directive prologue. A setup
/// failure can never supply the guest exception for a negative test.
pub fn eval_test262_with_setup(
    sources: &test262_harness::Test262ExecutionSources<'_>,
    goal: Option<ParseGoal>,
    lane: Option<LaneChoice>,
    asynchronous: bool,
) -> Result<
    (
        EvalOutcome,
        Option<baseline_interpreter::Test262AsyncCompletion>,
    ),
    Box<EvalDiagnostic>,
> {
    HybridRouter::default().eval_test262_with_setup(sources, goal, lane, asynchronous)
}

impl HybridRouter {
    /// Evaluate the helpers and guest in a single realm using this router's
    /// built-ins, including when a native lane is selected explicitly.
    pub fn eval_test262_with_setup(
        &self,
        sources: &test262_harness::Test262ExecutionSources<'_>,
        goal: Option<ParseGoal>,
        lane: Option<LaneChoice>,
        asynchronous: bool,
    ) -> Result<
        (
            EvalOutcome,
            Option<baseline_interpreter::Test262AsyncCompletion>,
        ),
        Box<EvalDiagnostic>,
    > {
        self.eval_test262_with_setup_cache(sources, goal, lane, asynchronous, None)
    }

    /// Reuse helper code across a worker's cases. The cache key includes
    /// the exact source, Script identity (including order) and trace scope.
    /// Runtime built-ins are selected afresh by the executing router.
    pub fn eval_test262_with_setup_cache(
        &self,
        sources: &test262_harness::Test262ExecutionSources<'_>,
        goal: Option<ParseGoal>,
        lane: Option<LaneChoice>,
        asynchronous: bool,
        cache: Option<&mut Test262HelperCache>,
    ) -> Result<
        (
            EvalOutcome,
            Option<baseline_interpreter::Test262AsyncCompletion>,
        ),
        Box<EvalDiagnostic>,
    > {
        let completion = asynchronous.then(AsyncCompletionSink::default);
        let outcome = eval_observed_with_diagnostics(
            &sources.test,
            goal,
            lane,
            completion.clone(),
            Some(Test262Scripts {
                helpers: &sources.setup,
                cache,
            }),
            self.settings(None, None),
        )?;
        Ok((
            outcome,
            completion.map(|sink| {
                sink.get()
                    .copied()
                    .unwrap_or(baseline_interpreter::Test262AsyncCompletion::Pending)
            }),
        ))
    }
}

fn test262_setup_error(label: &str, mut error: EvalError) -> Box<EvalDiagnostic> {
    error.message = format!("Test262 setup {label}: {}", error.message);
    // Preserve the actual error class and location. Only guest execution
    // may populate the exception and completion used by the case matcher.
    annotate_error_stage(error, "test262_setup", None).into()
}

fn eval_observed_with_diagnostics(
    source: &str,
    goal: Option<ParseGoal>,
    lane: Option<LaneChoice>,
    async_completion: Option<AsyncCompletionSink>,
    test262: Option<Test262Scripts<'_>>,
    budgets: EngineEvalBudgets,
) -> Result<EvalOutcome, Box<EvalDiagnostic>> {
    let scope = match lane {
        Some(LaneChoice::QuickJs) => "quickjs",
        Some(LaneChoice::V8) => "v8",
        None => "hybrid",
    };
    let is_test262 = test262.is_some();
    let Test262Scripts { helpers, mut cache } = test262.unwrap_or(Test262Scripts {
        helpers: &[],
        cache: None,
    });
    let conformance_eval_token =
        is_test262.then(baseline_interpreter::ConformanceEvalToken::mint_for_test262_harness);
    let setup = if helpers.is_empty() {
        None
    } else {
        let mut scripts = Vec::with_capacity(helpers.len());
        for (index, &(name, script)) in helpers.iter().enumerate() {
            let label = format!("<test262:{index}:{name}>");
            if let Some(module) = cache
                .as_deref_mut()
                .and_then(|c| c.lookup(scope, &label, script))
            {
                scripts.push(module);
                continue;
            }
            let mut input = prepare_eval_input(script, scope, Some(ParseGoal::Script), true)
                .map_err(|failure| test262_setup_error(&label, failure.error))?;
            let module = std::sync::Arc::new(
                lower_prepared_eval(&mut input, &label, true, conformance_eval_token)
                    .map_err(|failure| test262_setup_error(&label, failure.error))?,
            );
            if let Some(cache) = cache.as_deref_mut() {
                cache.insert(scope, script, &module);
            }
            scripts.push(module);
        }
        Some(std::sync::Arc::new(Test262Setup {
            scripts,
            failed: Default::default(),
        }))
    };
    let source = prepare_eval_input(source, scope, goal, is_test262)?;
    let (lane, reason) = if let Some(lane) = lane {
        (lane, RouteReason::DirectEngineInvocation)
    } else {
        let reason = HybridRouter::classify_source_route(&source.prepared_source);
        let lane = match reason {
            RouteReason::ContainsImportKeyword | RouteReason::ContainsAwaitKeyword => {
                LaneChoice::V8
            }
            RouteReason::DefaultQuickJsPath => LaneChoice::QuickJs,
            RouteReason::DirectEngineInvocation => {
                return Err(EvalError::new(
                    EvalErrorCode::InvariantViolation,
                    "router never emits direct route",
                )
                .into());
            }
        };
        (lane, reason)
    };
    let prepared =
        compile_prepared_eval_detailed(source, reason, setup.is_some(), conformance_eval_token)?;
    let captured = EvalExceptionSink::default();
    let output = execute_prepared_eval(
        &prepared,
        lane,
        budgets,
        PreparedTierDispatchPolicy::Production,
        false,
        Some(EvalObservation {
            exception_name: captured.clone(),
            async_completion: async_completion.clone(),
            setup: setup.clone(),
            conformance_eval: conformance_eval_token,
        }),
    );
    if let Some(setup) = setup
        && let Some(&index) = setup.failed.get()
    {
        let label = &setup.scripts[index].header.source_label;
        let error = output.err().unwrap_or_else(|| {
            EvalError::invariant_violation("setup stopped before guest execution")
        });
        return Err(test262_setup_error(label, error));
    }
    let output = output.map_err(|error| {
        Box::new(EvalDiagnostic {
            error,
            exception_name: captured.get().copied(),
            test262_async_completion: async_completion
                .as_ref()
                .and_then(|sink| sink.get().copied()),
        })
    })?;
    Ok(eval_outcome_from_native_output(&prepared, lane, output))
}

/// Check ECMAScript grammar and static semantics without lowering or running
/// the program. Supplying a goal avoids inference for host-selected modules.
pub fn validate_javascript(
    source: &str,
    goal: Option<ParseGoal>,
) -> Result<(), Box<EvalDiagnostic>> {
    let (source, _) = ts_normalization::normalize_hashbang_for_es2020_parser(source);
    let (goal, tree) = match goal {
        Some(goal) => (goal, None),
        None => infer_parse_goal_with_tree(&source),
    };
    checked_syntax_tree(&source, goal, tree).map(|_| ())
}

fn checked_syntax_tree(
    source: &str,
    goal: ParseGoal,
    tree: Option<ast::SyntaxTree>,
) -> Result<ast::SyntaxTree, Box<EvalDiagnostic>> {
    let syntax_tree = match tree {
        Some(tree) => tree,
        None => CanonicalEs2020Parser
            .parse_module_file_with_options(source, goal, &ParserOptions::default())
            .map_err(|error| {
                let exception_name = matches!(
                    error.code,
                    ParseErrorCode::InvalidGoal
                        | ParseErrorCode::StrictModeWithStatement
                        | ParseErrorCode::AwaitOutsideAsync
                        | ParseErrorCode::InvalidClassElementName
                        | ParseErrorCode::InvalidSyntax
                )
                .then_some("SyntaxError");
                Box::new(EvalDiagnostic {
                    error: map_parse_error(error),
                    exception_name,
                    test262_async_completion: None,
                })
            })?,
    };

    // Static-semantics early errors (ES2020 §13.x-15.x EarlyErrors): enforce
    // all 18 true early-SyntaxError classes of `static_semantics`, using exact
    // source-level directive-prologue detection so `"use\\x20strict"` is not
    // misclassified as strict mode. Runtime error classes (`TemporalDeadZone` ->
    // ReferenceError and `AssignmentToConst` -> TypeError) stay deferred to
    // runtime evaluation so unreachable/deferred branches do not fail early.
    let script_strict = syntax_tree.goal == ParseGoal::Module
        || parser::source_has_use_strict_directive(source, syntax_tree.goal);
    if let Some(static_error) =
        static_semantics::first_early_error(&syntax_tree, script_strict, false)
    {
        let eval_error = EvalError::parse_failure(format!(
            "{} ({})",
            static_error.message,
            static_error.kind.diagnostic_code()
        ));
        return Err(Box::new(EvalDiagnostic {
            error: eval_error,
            exception_name: Some("SyntaxError"),
            test262_async_completion: None,
        }));
    }
    Ok(syntax_tree)
}

#[allow(clippy::result_large_err)]
fn compile_prepared_eval_source(
    prepared: PreparedEvalSource,
    route_reason: RouteReason,
) -> EvalResult<PreparedHybridEval> {
    compile_prepared_eval_detailed(prepared, route_reason, false, None)
        .map_err(|failure| failure.error)
}

fn lower_prepared_eval(
    prepared: &mut PreparedEvalSource,
    label: &str,
    script_realm: bool,
    conformance_eval: Option<baseline_interpreter::ConformanceEvalToken>,
) -> Result<Ir3Module, Box<EvalDiagnostic>> {
    let syntax_tree = checked_syntax_tree(
        &prepared.prepared_source,
        prepared.parse_goal,
        prepared.preparsed_syntax_tree.take(),
    )
    .map_err(|mut failure| {
        failure.error = attach_eval_correlation(
            failure.error,
            &prepared.trace_id,
            &prepared.decision_id,
            &prepared.policy_id,
        );
        failure
    })?;

    // bd-xewby: a direct `QuickJsInspiredNativeEngine::eval` is a TRUSTED
    // top-level eval context, so it is granted the benign process-shape ambient
    // profile (only statically allowlisted `process.<shape>` reads lower; bare,
    // aliased, computed, env-value, and every other ambient access stays denied).
    // Untrusted extension execution
    // goes through `ExecutionOrchestrator`, which builds its own deny-all
    // `LoweringContext`, so this grant never widens the extension lowering path.
    // bd-9vouw.115: this path installs no host-I/O, recorder or process-spawn
    // provider. Host-I/O hostcalls without a provider return undefined, http
    // and net are the in-engine loopback, and external egress is denied, so a
    // hostcall's exceptional completion carries only engine-owned failure
    // state, not provider or host state. Unknown provenance labelled every
    // such completion TopSecret, which the whole-program ceiling handed to
    // every callback parameter (`http.createServer(req => console.log(...))`
    // was refused at lowering).
    let lowering_context = LoweringContext::new(
        prepared.trace_id.as_str(),
        prepared.decision_id.as_str(),
        prepared.policy_id.as_str(),
    )
    .with_ambient_authority_grant(AmbientAuthorityGrant::TrustedProcessShape)
    .with_host_io_exception_provenance(
        frankenengine_extension_host::host_io::HostIoExceptionProvenance::ProviderInternal,
    )
    .with_typed_hostcall_annotations(prepared.typed_hostcall_annotations.take());
    let lowering_context = if script_realm {
        lowering_context.with_script_realm_lexicals()
    } else {
        lowering_context
    };
    // Comments, empty statements and an empty file can all yield an empty
    // statement list. Only normalize after parsing and early-error checks.
    // This leaves the invariant on externally supplied IR0 intact.
    let ir0 = if syntax_tree.body.is_empty() {
        Ir0Module::from_module_file(syntax_tree, label)
    } else {
        Ir0Module::from_syntax_tree_with_source(syntax_tree, label, &prepared.prepared_source)
    };
    let lowering_output = match conformance_eval {
        Some(token) => lowering_pipeline::lower_ir0_to_ir3_with_conformance_eval(
            &ir0,
            &lowering_context,
            token,
        ),
        None => lower_ir0_to_ir3(&ir0, &lowering_context),
    }
    .map_err(map_lowering_error)
    .map_err(|error| {
        attach_eval_correlation(
            error,
            prepared.trace_id.as_str(),
            prepared.decision_id.as_str(),
            prepared.policy_id.as_str(),
        )
    })?;

    Ok(lowering_output.ir3)
}

/// Freeze the final eval program with the same vector extents as the owned
/// copy handed to a Tier-R worker. The realm charges retained capacities,
/// including unused slots, so release lowering's scratch space here, once.
fn retain_prepared_eval_program(mut module: Ir3Module) -> std::sync::Arc<Ir3Module> {
    fn trim<T>(items: &mut Vec<T>) {
        if items.capacity() > items.len() {
            *items = std::mem::take(items).into_boxed_slice().into_vec();
        }
    }

    trim(&mut module.instructions);
    trim(&mut module.instruction_locations);
    trim(&mut module.constant_pool);
    trim(&mut module.function_table);
    trim(&mut module.required_capabilities);
    if let Some(linkage) = &mut module.specialization {
        trim(&mut linkage.proof_input_ids);
    }
    std::sync::Arc::new(module)
}

fn compile_prepared_eval_detailed(
    mut prepared: PreparedEvalSource,
    route_reason: RouteReason,
    script_realm: bool,
    conformance_eval: Option<baseline_interpreter::ConformanceEvalToken>,
) -> Result<PreparedHybridEval, Box<EvalDiagnostic>> {
    let mut ir3 = lower_prepared_eval(&mut prepared, "<eval>", script_realm, conformance_eval)?;
    // Eval completion semantics: the last expression statement's value should
    // be the return value, but the lowering pipeline inserts Pop (no-op Move)
    // after expression statements. Patch the IR3 so the completion value ends
    // up in register 0 where the interpreter will read it.
    patch_eval_completion_value(&mut ir3);
    let ir3 = retain_prepared_eval_program(ir3);
    let compact_tier1 = baseline_interpreter::CompactTier1Program::compile_prepared(&ir3);

    Ok(PreparedHybridEval {
        text: ir3
            .function_sources
            .is_empty()
            .then_some(prepared.prepared_source),
        ir3,
        compact_tier1,
        route_reason,
        source_ingestion: prepared.source_ingestion,
        trace_id: prepared.trace_id,
        decision_id: prepared.decision_id,
        policy_id: prepared.policy_id,
    })
}

#[allow(clippy::result_large_err)]
fn execute_prepared_eval(
    prepared: &PreparedHybridEval,
    lane: LaneChoice,
    budgets: EngineEvalBudgets,
    dispatch_policy: PreparedTierDispatchPolicy,
    capture_tier_control_evidence: bool,
    observation: Option<EvalObservation>,
) -> EvalResult<NativeEvalOutput> {
    let execution_started = capture_tier_control_evidence.then(std::time::Instant::now);
    let setup = observation
        .as_ref()
        .and_then(|obs| obs.setup.as_ref())
        .map_or(&[][..], |setup| setup.scripts.as_slice());
    let conformance_eval_enabled = observation
        .as_ref()
        .is_some_and(|obs| obs.conformance_eval.is_some());
    let mut lane_router = eval_lane_router_for_ir3(
        &prepared.ir3,
        setup,
        budgets,
        lane,
        conformance_eval_enabled,
    )
    .map_err(map_interpreter_error)
    .map_err(|error| {
        attach_eval_correlation(
            error,
            prepared.trace_id.as_str(),
            prepared.decision_id.as_str(),
            prepared.policy_id.as_str(),
        )
    })?;
    if let Some(observation) = observation {
        lane_router.set_eval_observation(observation);
    }
    if let Some(text) = &prepared.text {
        lane_router.install_entry_source(&prepared.ir3.header.source_label, text);
    }
    let routed = match (dispatch_policy, prepared.compact_tier1.as_ref()) {
        (PreparedTierDispatchPolicy::Production, Some(compact_tier1)) => {
            debug_assert!(compact_tier1.compact_instruction_count() > 0);
            lane_router.execute_with_compact_tier1(
                &prepared.ir3,
                compact_tier1,
                prepared.trace_id.as_str(),
                Some(lane),
            )
        }
        (PreparedTierDispatchPolicy::Production, None)
        | (PreparedTierDispatchPolicy::ForceTierR, _) => {
            lane_router.execute(&prepared.ir3, prepared.trace_id.as_str(), Some(lane))
        }
    }
    .map_err(map_interpreter_error)
    .map_err(|error| {
        attach_eval_correlation(
            error,
            prepared.trace_id.as_str(),
            prepared.decision_id.as_str(),
            prepared.policy_id.as_str(),
        )
    })?;
    let execution_duration_ns = execution_started
        .map(|started| u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX));

    // Hash the complete replay/security projection before the public eval
    // mapping intentionally discards those internal artifacts. Tier counters
    // are omitted so treatment and control can be compared neutrally; every
    // other ExecutionResult field participates in this positional projection.
    let tier_neutral_execution_artifact_sha256 = if capture_tier_control_evidence {
        let baseline_interpreter::ExecutionResult {
            value,
            completion_label,
            value_label,
            instructions_executed,
            tier_i_instructions_executed: _,
            tier_i_specialized_instructions_executed: _,
            requested_hook_action,
            witness_events,
            hostcall_decisions,
            folded_hostcall_decisions,
            events,
            console_output,
            dropped_console_entries,
            iteration_traces,
            nondeterminism_trace,
            generated_code_audit,
            exit_code,
        } = &routed.result;
        let mut artifact_bytes = serde_json::to_vec(&(
            value,
            completion_label,
            value_label,
            instructions_executed,
            requested_hook_action,
            witness_events,
            hostcall_decisions,
            folded_hostcall_decisions,
            events,
            console_output,
            dropped_console_entries,
            iteration_traces,
            nondeterminism_trace,
            generated_code_audit,
            exit_code,
        ))
        .map_err(|error| {
            EvalError::new(
                EvalErrorCode::InvariantViolation,
                format!("failed to encode tier-neutral execution artifacts: {error}"),
            )
        })?;
        // Preserve the original canonical projection byte for byte. Bind
        // non-default folding even when the program had no property events.
        if budgets.witness_mode != deterministic_replay::FullWitnessMode::Canonical {
            artifact_bytes.push(0);
            artifact_bytes.extend_from_slice(
                deterministic_replay::WitnessMode::from(budgets.witness_mode)
                    .as_str()
                    .as_bytes(),
            );
        }
        Some(ContentHash::compute(&artifact_bytes).to_hex())
    } else {
        None
    };

    // A lone-surrogate string completion value cannot survive the Display
    // projection below; carry its exact code units alongside (bd-2vzgi).
    let completion_type = routed.result.value.typeof_name().to_string();
    let value_wtf16 = match &routed.result.value {
        baseline_interpreter::Value::Str(s) if !s.is_well_formed() => Some(s.code_units_vec()),
        _ => None,
    };
    Ok(NativeEvalOutput {
        deterministic_witness: routed.result.nondeterminism_trace.deterministic_witness,
        value: routed.result.value.to_string(),
        completion_type,
        value_wtf16,
        completion_label: routed.result.completion_label,
        console_output: routed.result.console_output,
        dropped_console_entries: routed.result.dropped_console_entries,
        generated_code_audit: routed.result.generated_code_audit,
        instructions_executed: routed.result.instructions_executed,
        tier_i_instructions_executed: routed.result.tier_i_instructions_executed,
        tier_i_specialized_instructions_executed: routed
            .result
            .tier_i_specialized_instructions_executed,
        tier_neutral_execution_artifact_sha256,
        execution_duration_ns,
    })
}

fn eval_lane_router_for_ir3(
    ir3: &Ir3Module,
    setup: &[std::sync::Arc<Ir3Module>],
    budgets: EngineEvalBudgets,
    lane: LaneChoice,
    conformance_eval_enabled: bool,
) -> Result<LaneRouter, InterpreterError> {
    let mut granted_capabilities = std::collections::BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
    ]);
    if conformance_eval_enabled {
        // Test262 conformance scripts evaluated dynamically via `ConformanceEval`
        // may reference pure ES2020 intrinsics not statically visible in the outer script;
        // FS, network, process, and env authorities remain strictly ungranted.
        granted_capabilities.insert(RuntimeCapability::Builtin);
    }

    let modules = std::iter::once(ir3).chain(setup.iter().map(std::sync::Arc::as_ref));
    for capability in modules
        .clone()
        .flat_map(|module| &module.required_capabilities)
    {
        if let Some(runtime_capability) = RuntimeCapability::from_tag_str(&capability.0)
            && matches!(
                runtime_capability,
                RuntimeCapability::Builtin | RuntimeCapability::Console | RuntimeCapability::Timer
            )
        {
            granted_capabilities.insert(runtime_capability);
        }
    }

    // Source eval creates a fresh engine-owned realm. Reading one of its
    // canonical pure-compute globals (or the first-class `console` binding,
    // e.g. `asyncFn().then(console.log)`) is an authority declaration just
    // like a directly lowered builtin/console call (bd-9vouw.166 / bd-9vouw.27).
    // First-class aliases do not otherwise appear in required_capabilities.
    // This recovers only Builtin/Console on top-level eval; untrusted
    // extensions (`ExecutionOrchestrator`) and contained `new Function`
    // codegen never call this helper, and host effects still require their
    // separately admitted capabilities.
    let need_builtin = !granted_capabilities.contains(&RuntimeCapability::Builtin);
    let need_console = !granted_capabilities.contains(&RuntimeCapability::Console);
    let mut references_builtin_global = false;
    let mut references_console_global = false;
    if need_builtin || need_console {
        'modules: for ir3 in modules.clone() {
            for instruction in &ir3.instructions {
                let Ir3Instruction::LoadName {
                    name_pool_index, ..
                } = instruction
                else {
                    continue;
                };
                let Some(name) = ir3
                    .constant_pool
                    .get(*name_pool_index as usize)
                    .and_then(|name| name.as_str())
                else {
                    continue;
                };
                if need_console && name == "console" {
                    references_console_global = true;
                }
                if need_builtin
                    && (baseline_interpreter::STANDARD_CONSTRUCTOR_GLOBALS.contains(&name)
                        || lowering_pipeline::GLOBAL_FUNCTION_VALUE_NAMES.contains(&name)
                        || matches!(
                            name,
                            "Function"
                                | "Math"
                                | "Date"
                                | "Promise"
                                | "JSON"
                                | "Reflect"
                                | "Atomics"
                                | "Intl"
                                | "Temporal"
                                | "performance"
                                | "globalThis"
                                | "global"
                        ))
                {
                    references_builtin_global = true;
                }
                if (!need_builtin || references_builtin_global)
                    && (!need_console || references_console_global)
                {
                    break 'modules;
                }
            }
        }
    }
    if references_builtin_global {
        granted_capabilities.insert(RuntimeCapability::Builtin);
    }
    if references_console_global {
        granted_capabilities.insert(RuntimeCapability::Console);
    }

    let mut quickjs_config = InterpreterConfig::quickjs_defaults();
    quickjs_config.node_builtins = budgets.node_builtins;
    quickjs_config.witness_mode = budgets.witness_mode.into();
    quickjs_config.granted_capabilities = granted_capabilities.clone();
    quickjs_config.process_shape_read_allowed = true;
    let mut v8_config = InterpreterConfig::v8_defaults();
    v8_config.node_builtins = budgets.node_builtins;
    v8_config.witness_mode = budgets.witness_mode.into();
    v8_config.granted_capabilities = granted_capabilities;
    v8_config.process_shape_read_allowed = true;
    if let Some(budget) = budgets.instruction_budget {
        quickjs_config.instruction_budget = budget;
        v8_config.instruction_budget = budget;
    }
    if let Some(memory_budget) = budgets.memory_budget {
        quickjs_config.max_heap_objects = memory_budget.max_heap_objects;
        quickjs_config.max_total_memory_bytes = memory_budget.max_total_memory_bytes;
        v8_config.max_heap_objects = memory_budget.max_heap_objects;
        v8_config.max_total_memory_bytes = memory_budget.max_total_memory_bytes;
    }
    let required_registers = modules
        .flat_map(|module| &module.function_table)
        .map(|function| function.frame_size)
        .max()
        .unwrap_or(0);
    let config = match lane {
        LaneChoice::QuickJs => &mut quickjs_config,
        LaneChoice::V8 => &mut v8_config,
    };
    reserve_eval_register_capacity(config, required_registers)?;
    Ok(LaneRouter::with_configs(quickjs_config, v8_config))
}

/// Source eval owns its lane configuration and knows the compiled frame widths;
/// so does the execution orchestrator for the entry module it runs
/// (bd-9vouw.262), and the interpreter for a module it loads (bd-8zkkq).
/// Accommodate those widths without increasing the caller's
/// memory budget or changing raw-interpreter limits. The runtime already accounts register
/// payloads, but not the shallow stacked value/label carriers, so reserve all
/// *additional* carriers for the deepest full-width register file the core
/// admits (`max_call_depth + 1` windows, capped by `register_file_slot_limit`,
/// bd-9vouw.72) before allocating any core. This conservative reservation
/// prevents wide recursive functions from turning automatic frame sizing into
/// an unaccounted allocation channel.
pub(crate) fn reserve_eval_register_capacity(
    config: &mut InterpreterConfig,
    required_registers: u32,
) -> Result<(), InterpreterError> {
    let extra_registers = required_registers.saturating_sub(config.max_registers);
    if extra_registers == 0 {
        return Ok(());
    }
    let carrier_bytes = (std::mem::size_of::<baseline_interpreter::Value>()
        + std::mem::size_of::<ifc_artifacts::Label>()) as u64;
    // Full-width windows the register file can hold at the raised width.
    let frame_count = u64::try_from(config.max_call_depth.saturating_add(1).min(
        baseline_interpreter::register_file_slot_limit(
            config.max_call_depth,
            required_registers as usize,
        ) / (required_registers as usize).max(1),
    ))
    .unwrap_or(u64::MAX);
    let reservation = u64::from(extra_registers)
        .saturating_mul(frame_count)
        .saturating_mul(carrier_bytes);
    if reservation >= config.max_total_memory_bytes {
        return Err(InterpreterError::MemoryBudgetExceeded {
            requested_bytes: reservation,
            max_bytes: config.max_total_memory_bytes,
            requested_heap_objects: 0,
            max_heap_objects: config.max_heap_objects,
        });
    }
    config.max_total_memory_bytes -= reservation;
    config.max_registers = required_registers;
    Ok(())
}

/// Patch IR3 instructions for eval completion semantics.
///
/// In JS, `eval("1 + 1;")` returns `2` — the completion value of the last
/// expression statement. The lowering pipeline correctly inserts `Pop` (which
/// becomes a self-`Move` in IR3) after expression statements, but for eval
/// mode we need the last computed value to end up in register 0 so the
/// interpreter returns it.
///
/// Strategy: scan the main function backwards to find the last instruction
/// that writes to a register other than 0, then patch only the main return to
/// use that register. Deferred function bodies live in the same flat
/// instruction stream, so their returns must be left intact.
pub(crate) fn patch_eval_completion_value(ir3: &mut Ir3Module) {
    let Some(main) = ir3.function_table.first() else {
        return;
    };
    let Ok(main_start) = usize::try_from(main.entry) else {
        return;
    };
    if main_start >= ir3.instructions.len() {
        return;
    }
    let main_end = ir3
        .function_table
        .iter()
        .skip(1)
        .filter_map(|function| usize::try_from(function.entry).ok())
        .filter(|entry| *entry > main_start)
        .min()
        .unwrap_or(ir3.instructions.len())
        .min(ir3.instructions.len());
    let instructions = &mut ir3.instructions[main_start..main_end];

    // Find the register holding the last expression's value by scanning
    // backwards past Pop no-ops, Return, and Halt.
    let mut completion_reg = None;
    for instr in instructions.iter().rev() {
        match instr {
            Ir3Instruction::Move { dst, src } if dst == src => continue,
            Ir3Instruction::Halt | Ir3Instruction::Throw { .. } => continue,
            Ir3Instruction::Return { .. } | Ir3Instruction::ReturnUndefined => continue,
            _ => {
                completion_reg = ir3_destination_register(instr);
                break;
            }
        }
    }

    if let Some(src) = completion_reg
        && src != 0
    {
        // Patch the main function's Return instructions only.
        for instr in instructions.iter_mut() {
            if let Ir3Instruction::Return { value } = instr {
                *value = src;
            }
        }
    }
}

/// Extract the destination register of an IR3 instruction, if any.
fn ir3_destination_register(instr: &Ir3Instruction) -> Option<u32> {
    match instr {
        Ir3Instruction::LoadInt { dst, .. }
        | Ir3Instruction::LoadBigInt { dst, .. }
        | Ir3Instruction::LoadStr { dst, .. }
        | Ir3Instruction::LoadBool { dst, .. }
        | Ir3Instruction::LoadFloat { dst, .. }
        | Ir3Instruction::LoadUndefined { dst }
        | Ir3Instruction::LoadNull { dst }
        | Ir3Instruction::LoadName { dst, .. }
        | Ir3Instruction::Add { dst, .. }
        | Ir3Instruction::Sub { dst, .. }
        | Ir3Instruction::Mul { dst, .. }
        | Ir3Instruction::Div { dst, .. }
        | Ir3Instruction::ForInInit { dst, .. }
        | Ir3Instruction::ForInNext { value_dst: dst, .. }
        | Ir3Instruction::ForOfInit { dst, .. }
        | Ir3Instruction::ForOfNext { value_dst: dst, .. }
        | Ir3Instruction::Mod { dst, .. }
        | Ir3Instruction::Exp { dst, .. }
        | Ir3Instruction::UnaryNeg { dst, .. }
        | Ir3Instruction::UnaryPlus { dst, .. }
        | Ir3Instruction::Inc { dst, .. }
        | Ir3Instruction::Dec { dst, .. }
        | Ir3Instruction::LogicalNot { dst, .. }
        | Ir3Instruction::BitNot { dst, .. }
        | Ir3Instruction::TypeOf { dst, .. }
        | Ir3Instruction::Void { dst, .. }
        | Ir3Instruction::Move { dst, .. }
        | Ir3Instruction::GetProperty { dst, .. }
        | Ir3Instruction::GetPropertyStatic { dst, .. }
        | Ir3Instruction::DeleteProperty { dst, .. }
        | Ir3Instruction::ImportModule { dst, .. }
        | Ir3Instruction::NewObject { dst }
        | Ir3Instruction::NewArray { dst }
        | Ir3Instruction::LoadNewTarget { dst }
        | Ir3Instruction::Lt { dst, .. }
        | Ir3Instruction::Lte { dst, .. }
        | Ir3Instruction::Gt { dst, .. }
        | Ir3Instruction::Gte { dst, .. }
        | Ir3Instruction::Eq { dst, .. }
        | Ir3Instruction::StrictEq { dst, .. }
        | Ir3Instruction::NotEq { dst, .. }
        | Ir3Instruction::StrictNotEq { dst, .. }
        | Ir3Instruction::BitAnd { dst, .. }
        | Ir3Instruction::BitOr { dst, .. }
        | Ir3Instruction::BitXor { dst, .. }
        | Ir3Instruction::Shl { dst, .. }
        | Ir3Instruction::Shr { dst, .. }
        | Ir3Instruction::Ushr { dst, .. }
        | Ir3Instruction::InstanceOf { dst, .. }
        | Ir3Instruction::InOp { dst, .. }
        | Ir3Instruction::Construct { dst, .. }
        | Ir3Instruction::ConstructWithNewTarget { dst, .. }
        | Ir3Instruction::ConstructSuper { dst, .. }
        | Ir3Instruction::TemplateLiteral { dst, .. }
        | Ir3Instruction::Call { dst, .. }
        | Ir3Instruction::HostCall { dst, .. }
        | Ir3Instruction::EnterCatch { dst }
        | Ir3Instruction::PutName { src: dst, .. }
        | Ir3Instruction::PutNameWithStatus { src: dst, .. } => Some(*dst),
        _ => None,
    }
}

fn parse_error_location(error: &ParseError) -> Option<EvalSourceLocation> {
    error
        .span
        .as_ref()
        .map(|span| EvalSourceLocation::from_source_span(error.source_label.as_str(), span))
}

fn annotate_error_stage(
    mut error: EvalError,
    stage: &str,
    location: Option<EvalSourceLocation>,
) -> EvalError {
    if error.location.is_none()
        && let Some(existing) = location.clone()
    {
        error.location = Some(existing);
    }
    error.push_stack_frame(EvalStackFrame::stage(stage, location));
    error
}

fn attach_eval_correlation(
    error: EvalError,
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
) -> EvalError {
    error.with_correlation_ids(trace_id, decision_id, policy_id)
}

fn map_parse_error(error: ParseError) -> EvalError {
    let mapped = match error.code {
        ParseErrorCode::EmptySource => EvalError::empty_source(),
        _ => EvalError::parse_failure(bound_error_message(&error)),
    };
    annotate_error_stage(mapped, "parse", parse_error_location(&error))
}

fn map_lowering_error(error: LoweringPipelineError) -> EvalError {
    // A denied ambient access is an expected decision. Preserve the
    // lowering span when the accessor has one, without inventing a guest
    // exception or widening the active capability profile.
    if let LoweringPipelineError::AmbientAuthorityViolation { span, .. } = &error {
        return annotate_error_stage(
            EvalError::capability_denied(bound_error_message(&error)),
            "lowering",
            span.as_ref()
                .map(|span| EvalSourceLocation::from_source_span("<eval>", span)),
        );
    }
    let mapped = if matches!(error, LoweringPipelineError::SemanticViolation(_)) {
        EvalError::resolution_failure(bound_error_message(&error))
    } else if matches!(error, LoweringPipelineError::FlowLatticeFailure { .. }) {
        EvalError::policy_denied(bound_error_message(&error))
    } else if matches!(error, LoweringPipelineError::UnauthorizedFlow { .. }) {
        EvalError::capability_denied(bound_error_message(&error))
    } else if matches!(error, LoweringPipelineError::UnsupportedSyntax(_)) {
        EvalError::parse_failure(bound_error_message(&error))
    } else {
        EvalError::invariant_violation(bound_error_message(&error))
    };
    annotate_error_stage(mapped, "lowering", None)
}

fn map_interpreter_error(error: InterpreterError) -> EvalError {
    let mapped = match error {
        err @ InterpreterError::CapabilityDenied { .. } => {
            EvalError::capability_denied(bound_error_message(&err))
        }
        err => EvalError::runtime_fault(bound_error_message(&err)),
    };
    annotate_error_stage(mapped, "execute", None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    #[test]
    fn hybrid_routes_simple_input_to_quickjs() {
        let mut router = HybridRouter::default();
        let out = router.eval("1 + 1").expect("eval");
        assert_eq!(out.engine, EngineKind::QuickJsInspiredNative);
        assert_eq!(out.route_reason, RouteReason::DefaultQuickJsPath);
    }

    #[test]
    fn node_builtins_belong_to_the_executing_realm_not_the_prepared_program() {
        use runtime_config::NodeBuiltinTarget::{Node22, Node24, Node26};
        for source in [
            "typeof Atomics.pause === 'function' ? 1 : 0;",
            "async function f() { await 0; } typeof Atomics.pause === 'function' ? 1 : 0;",
        ] {
            let prepared = HybridRouter::prepare_eval(source).unwrap();
            for (target, expected) in [(Node22, "0"), (Node26, "1"), (Node24, "1"), (Node22, "0")] {
                let mut router = HybridRouter::with_node_builtins(target);
                let first = router.eval(source).unwrap();
                assert_eq!(first.value, expected);
                assert_eq!(router.eval_prepared(&prepared).unwrap().value, expected);
                let budgeted = router
                    .eval_prepared_with_budgets(&prepared, Some(50_000), None)
                    .unwrap();
                assert_eq!(budgeted.value, expected);
                assert_eq!(budgeted.engine, first.engine);
                let err = router
                    .eval_prepared_with_instruction_budget(&prepared, 1)
                    .unwrap_err();
                assert_eq!(err.class(), EvalErrorClass::Runtime);
            }
        }
    }

    #[test]
    fn eval_one_plus_one_returns_two() {
        let mut router = HybridRouter::default();
        let out = router.eval("1 + 1;").expect("eval should succeed");
        assert_eq!(out.value, "2");
        assert_eq!(out.execution_tier(), ExecutionTier::TierI);
        assert!(out.tier_i_instructions_executed > 0);
        assert!(out.tier_i_specialized_instructions_executed > 0);
    }

    fn builtin_admission_probe(references_object: bool, capability: &str) -> Ir3Module {
        let prepared = HybridRouter::prepare_eval("0;").expect("prepare probe");
        let mut module = prepared.ir3.as_ref().clone();
        module.constant_pool = vec!["Object".into()];
        module.instructions.clear();
        if references_object {
            module.instructions.push(Ir3Instruction::LoadName {
                name_pool_index: 0,
                dst: 0,
                allow_missing: false,
            });
        }
        module.instructions.extend([
            Ir3Instruction::LoadInt { dst: 0, value: -7 },
            Ir3Instruction::HostCall {
                capability: ir_contract::CapabilityTag(capability.to_string()),
                args: ir_contract::RegRange { start: 0, count: 1 },
                dst: 1,
            },
            Ir3Instruction::Return { value: 1 },
        ]);
        module.function_table[0].entry = 0;
        module.function_table[0].frame_size = 2;
        // A missing declaration must not implicitly grant authority merely
        // because the instruction requests it. Runtime enforcement is required.
        module.required_capabilities.clear();
        module
    }

    #[test]
    fn source_eval_builtin_admission_requires_a_realm_name_reference() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let module = builtin_admission_probe(false, "builtin:MathAbs");
            let router =
                eval_lane_router_for_ir3(&module, &[], EngineEvalBudgets::default(), lane, false)
                    .expect("construct restricted router");
            let error = router
                .execute(&module, "unadmitted-builtin", Some(lane))
                .expect_err("unused Object constant must not grant Builtin");
            assert!(
                matches!(error, InterpreterError::CapabilityDenied { capability }
                if capability == "builtin:MathAbs")
            );

            let module = builtin_admission_probe(true, "builtin:MathAbs");
            let router =
                eval_lane_router_for_ir3(&module, &[], EngineEvalBudgets::default(), lane, false)
                    .expect("construct source-eval router");
            let result = router
                .execute(&module, "admitted-builtin", Some(lane))
                .expect("canonical Object reference admits the pure builtin class");
            assert_eq!(result.result.value, baseline_interpreter::Value::Int(7));
        }
    }

    #[test]
    fn source_eval_builtin_reference_does_not_admit_host_effects() {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            // Authority aliases share canonical denial/evidence identities.
            // Keep the expected keys explicit, independent of the gate mapper.
            for (capability, requested_authority, expected_denial) in [
                ("fs:read", RuntimeCapability::FsRead, "fs:read"),
                ("fs:write", RuntimeCapability::FsWrite, "fs:write"),
                ("net:fetch", RuntimeCapability::NetworkEgress, "net:request"),
                (
                    "process_spawn",
                    RuntimeCapability::ProcessSpawn,
                    "process_spawn",
                ),
                ("env:read", RuntimeCapability::EnvRead, "env_read"),
                ("env:has", RuntimeCapability::EnvRead, "env_read"),
                (
                    "module:require",
                    RuntimeCapability::ModuleLoad,
                    "module_load",
                ),
                (
                    "builtin:CryptoRandomBytes",
                    RuntimeCapability::RandomRead,
                    "random_read",
                ),
            ] {
                let mut module = builtin_admission_probe(true, capability);
                // Even an explicit request in IR must not expand source eval's
                // safe ceiling to host effects.
                module
                    .required_capabilities
                    .push(ir_contract::CapabilityTag(requested_authority.to_string()));
                let router = eval_lane_router_for_ir3(
                    &module,
                    &[],
                    EngineEvalBudgets::default(),
                    lane,
                    false,
                )
                .expect("construct source-eval router");
                let error = router
                    .execute(&module, "unadmitted-host-effect", Some(lane))
                    .expect_err("host effect must remain denied");
                assert!(
                    matches!(&error, InterpreterError::CapabilityDenied { capability: denied }
                    if denied == expected_denial),
                    "{lane:?}: {capability}: expected {expected_denial}, got {error:?}"
                );
            }
        }
    }

    #[test]
    fn prepared_eval_matches_one_shot_and_resets_runtime_state() {
        let source = "var values = [1]; values.push(2); console.log(values.length); values.length;";
        let prepared = HybridRouter::prepare_eval(source).expect("prepare");

        let mut one_shot_router = HybridRouter::default();
        let one_shot = one_shot_router
            .eval_with_instruction_budget(source, 1_000_000)
            .expect("one-shot eval");

        let mut first_router = HybridRouter::default();
        let first = first_router
            .eval_prepared_with_instruction_budget(&prepared, 1_000_000)
            .expect("first prepared eval");
        let mut second_router = HybridRouter::default();
        let second = second_router
            .eval_prepared_with_instruction_budget(&prepared, 1_000_000)
            .expect("second prepared eval");

        assert_eq!(first, one_shot);
        assert_eq!(second, one_shot);
        assert_eq!(first.value, "2");
        assert_eq!(first.console_output.len(), 1);
    }

    #[test]
    fn prepared_full_witness_is_per_realm_and_exact_across_dispatch_paths() {
        use deterministic_replay::FullWitnessMode::{Canonical, ComposableV1};
        for (prefix, engine) in [
            ("", EngineKind::QuickJsInspiredNative),
            (
                "async function f() { await 0; }",
                EngineKind::V8InspiredNative,
            ),
        ] {
            let source = format!(
                "{prefix} const p = {{ x: 7 }}; let s = 0; for (let i = 0; i < 8195; i++) s += p.x; s;"
            );
            let prepared = HybridRouter::prepare_eval(&source).unwrap();
            let mut router = HybridRouter::default();
            let budget = 1_000_000;
            let original = router
                .eval_prepared_with_witness(&prepared, Some(budget), None)
                .unwrap();
            assert_eq!(original.outcome.engine, engine);
            assert_eq!(original.outcome.value, "57365");
            assert_eq!(original.witness_mode, Canonical);
            assert!(original.deterministic_witness.event_count >= 8195);
            assert_eq!(
                router
                    .eval_with_instruction_budget(&source, budget)
                    .unwrap(),
                original.outcome
            );
            for mode in [ComposableV1, Canonical, ComposableV1] {
                let mut selected = HybridRouter::default().with_witness_mode(mode);
                let fuel = original.outcome.instructions_executed;
                let failure = selected.eval_prepared_with_witness(&prepared, Some(fuel - 1), None);
                assert_eq!(failure.unwrap_err().code, EvalErrorCode::RuntimeFault);
                let result = selected
                    .eval_prepared_with_witness(&prepared, Some(budget), None)
                    .unwrap();
                assert_eq!(result.witness_mode, mode);
                assert_eq!(result.outcome, original.outcome);
                assert_eq!(
                    result.deterministic_witness.event_count,
                    original.deterministic_witness.event_count
                );
                assert_eq!(
                    result.deterministic_witness.digest == original.deterministic_witness.digest,
                    mode == Canonical
                );
                let control = selected
                    .eval_prepared_with_budgets_and_dispatch_policy(
                        &prepared,
                        budget,
                        None,
                        PreparedTierDispatchPolicy::ForceTierR,
                    )
                    .unwrap();
                assert_eq!(control.outcome.instructions_executed, fuel);
                assert_eq!(control.outcome.value, original.outcome.value);
                assert_eq!(control.outcome.tier_i_instructions_executed, 0);
                assert_eq!(control.deterministic_witness, result.deterministic_witness);
            }
            assert_eq!(
                router
                    .eval_prepared_with_witness(&prepared, Some(budget), None)
                    .unwrap(),
                original
            );
        }
    }

    #[test]
    fn prepared_full_witness_binds_mode_even_without_property_events() {
        use deterministic_replay::{FullWitnessMode, WitnessMode};
        for reduced in [
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
        ] {
            assert!(FullWitnessMode::try_from(reduced).is_err());
            assert!(
                serde_json::from_value::<FullWitnessMode>(serde_json::to_value(reduced).unwrap())
                    .is_err()
            );
        }
        let prepared = HybridRouter::prepare_eval("1 + 2;").unwrap();
        let observe = |mode| {
            assert_eq!(FullWitnessMode::try_from(WitnessMode::from(mode)), Ok(mode));
            HybridRouter::default()
                .with_witness_mode(mode)
                .eval_prepared_with_budgets_and_dispatch_policy(
                    &prepared,
                    1000,
                    None,
                    PreparedTierDispatchPolicy::Production,
                )
                .unwrap()
        };
        let plain = observe(FullWitnessMode::Canonical);
        let composed = observe(FullWitnessMode::ComposableV1);
        assert_eq!(plain.outcome.value, "3");
        assert_eq!(plain.outcome, composed.outcome);
        assert_eq!(plain.deterministic_witness.event_count, 0);
        assert_eq!(plain.deterministic_witness, composed.deterministic_witness);
        assert_ne!(
            plain.tier_neutral_execution_artifact_sha256,
            composed.tier_neutral_execution_artifact_sha256
        );
    }

    #[test]
    fn prepared_eval_releases_construction_slack_before_charging_each_realm() {
        use baseline_interpreter::InterpreterCore;
        let prepared = HybridRouter::prepare_eval(
            "function wrap(value) { return {key:value}; } console.log(wrap(21).key);",
        )
        .expect("prepare a program with constants, functions and a host call");
        let reference = prepared.ir3.as_ref().clone();
        let measure = |module: &Ir3Module| {
            InterpreterCore::retained_module_program_bytes(module, &module.header.source_label)
        };
        assert_eq!(measure(&prepared.ir3), measure(&reference));
        let mut overallocated = reference.clone();
        overallocated.specialization = Some(ir_contract::SpecializationLinkage {
            proof_input_ids: vec!["proof".to_owned()],
            optimization_class: "test".to_owned(),
            validity_epoch: 7,
            rollback_token: reference.content_hash(),
        });
        let owned = overallocated.clone();
        overallocated.instructions.reserve(500);
        overallocated.constant_pool.reserve(60);
        overallocated.function_table.reserve(16);
        overallocated.instruction_locations.reserve(25);
        overallocated.required_capabilities.reserve(8);
        overallocated
            .specialization
            .as_mut()
            .unwrap()
            .proof_input_ids
            .reserve(10);
        assert!(measure(&overallocated) > measure(&owned));
        let shared = retain_prepared_eval_program(overallocated);
        assert_eq!(shared.as_ref(), &owned);
        assert_eq!(shared.instruction_locations, owned.instruction_locations);
        assert_eq!(
            shared.instruction_locations.capacity(),
            owned.instruction_locations.len()
        );
        assert_eq!(shared.content_hash(), owned.content_hash());
        assert_eq!(measure(&shared), measure(&owned));
    }

    #[test]
    fn prepared_tier_r_control_differs_only_in_tier_counters() {
        let source = "var i = 0; var sum = 0; while (i < 100) { sum = sum + i; i = i + 1; } sum;";
        let prepared = HybridRouter::prepare_eval(source).expect("prepare");

        let mut production_router = HybridRouter::default();
        let production = production_router
            .eval_prepared_with_budgets_and_dispatch_policy(
                &prepared,
                1_000_000,
                None,
                PreparedTierDispatchPolicy::Production,
            )
            .expect("production Tier-I execution");
        let mut control_router = HybridRouter::default();
        let control = control_router
            .eval_prepared_with_budgets_and_dispatch_policy(
                &prepared,
                1_000_000,
                None,
                PreparedTierDispatchPolicy::ForceTierR,
            )
            .expect("forced Tier-R execution");

        assert!(production.outcome.tier_i_instructions_executed > 0);
        assert!(production.outcome.tier_i_specialized_instructions_executed > 0);
        assert_eq!(control.outcome.tier_i_instructions_executed, 0);
        assert_eq!(control.outcome.tier_i_specialized_instructions_executed, 0);
        assert_eq!(
            production.outcome.instructions_executed,
            control.outcome.instructions_executed
        );
        assert_eq!(
            production.tier_neutral_execution_artifact_sha256,
            control.tier_neutral_execution_artifact_sha256
        );

        let mut production_semantics = production.outcome;
        production_semantics.tier_i_instructions_executed = 0;
        production_semantics.tier_i_specialized_instructions_executed = 0;
        assert_eq!(production_semantics, control.outcome);
    }

    #[test]
    fn forced_tier_r_control_preserves_budget_refusal_and_prepared_plan() {
        let source = "var i = 0; while (i < 100) { i = i + 1; } i;";
        let prepared = HybridRouter::prepare_eval(source).expect("prepare");

        let mut production_router = HybridRouter::default();
        let production_error = production_router
            .eval_prepared_with_budgets_and_dispatch_policy(
                &prepared,
                5,
                None,
                PreparedTierDispatchPolicy::Production,
            )
            .expect_err("production budget must fail closed");
        let mut control_router = HybridRouter::default();
        let control_error = control_router
            .eval_prepared_with_budgets_and_dispatch_policy(
                &prepared,
                5,
                None,
                PreparedTierDispatchPolicy::ForceTierR,
            )
            .expect_err("control budget must fail closed");
        assert_eq!(production_error, control_error);

        let mut retry_router = HybridRouter::default();
        let retry = retry_router
            .eval_prepared_with_budgets_and_dispatch_policy(
                &prepared,
                1_000_000,
                None,
                PreparedTierDispatchPolicy::Production,
            )
            .expect("control refusal must not poison the prepared compact plan");
        assert_eq!(retry.outcome.value, "100");
        assert!(retry.outcome.tier_i_instructions_executed > 0);
    }

    #[test]
    fn prepared_eval_preserves_per_execution_budget_failure() {
        let source = "var i = 0; while (i < 100) { i = i + 1; } i;";
        let prepared = HybridRouter::prepare_eval(source).expect("prepare");

        let mut one_shot_router = HybridRouter::default();
        let one_shot_error = one_shot_router
            .eval_with_instruction_budget(source, 5)
            .expect_err("one-shot budget must fail closed");
        let mut prepared_router = HybridRouter::default();
        let prepared_error = prepared_router
            .eval_prepared_with_instruction_budget(&prepared, 5)
            .expect_err("prepared budget must fail closed");

        assert_eq!(prepared_error, one_shot_error);

        let mut retry_router = HybridRouter::default();
        let retry = retry_router
            .eval_prepared_with_instruction_budget(&prepared, 1_000_000)
            .expect("a refused execution must not poison the immutable handle");
        assert_eq!(retry.value, "100");
        assert_eq!(retry.execution_tier(), ExecutionTier::TierI);
        assert!(retry.tier_i_instructions_executed > 100);
        assert!(retry.tier_i_specialized_instructions_executed > 100);
    }

    #[test]
    fn prepared_tier_i_is_identical_across_both_profile_lanes() {
        let source = "var i = 0; var sum = 0; while (i < 100) { sum = sum + i; i = i + 1; } sum;";
        let prepared = HybridRouter::prepare_eval(source).expect("prepare scalar loop");
        let plan = prepared
            .compact_tier1
            .as_ref()
            .expect("scalar loop must produce a compact plan");
        assert!(plan.compact_instruction_count() > 0);

        let quickjs = eval_prepared_with_lane(
            &prepared,
            LaneChoice::QuickJs,
            EngineEvalBudgets {
                instruction_budget: Some(1_000_000),
                ..Default::default()
            },
        )
        .expect("QuickJS-profile Tier-I execution");
        let v8 = eval_prepared_with_lane(
            &prepared,
            LaneChoice::V8,
            EngineEvalBudgets {
                instruction_budget: Some(1_000_000),
                ..Default::default()
            },
        )
        .expect("V8-profile Tier-I execution");

        assert_eq!(quickjs.value, "4950");
        assert_eq!(v8.value, quickjs.value);
        assert_eq!(v8.completion_type, quickjs.completion_type);
        assert_eq!(v8.completion_label, quickjs.completion_label);
        assert_eq!(v8.console_output, quickjs.console_output);
        assert_eq!(v8.instructions_executed, quickjs.instructions_executed);
        assert_eq!(
            v8.tier_i_instructions_executed,
            quickjs.tier_i_instructions_executed
        );
        assert_eq!(
            v8.tier_i_specialized_instructions_executed,
            quickjs.tier_i_specialized_instructions_executed
        );
        assert_eq!(quickjs.execution_tier(), ExecutionTier::TierI);
        assert_eq!(v8.execution_tier(), ExecutionTier::TierI);
        assert_eq!(quickjs.engine, EngineKind::QuickJsInspiredNative);
        assert_eq!(v8.engine, EngineKind::V8InspiredNative);
    }

    #[test]
    fn prepared_eval_preserves_v8_route_and_generated_code_audit() {
        for source in [
            "await Promise.resolve('ready'); 73;",
            r#"var f = new Function("a", "b", "return a + b;"); f(2, 3);"#,
        ] {
            let prepared = HybridRouter::prepare_eval(source).expect("prepare");
            let mut one_shot_router = HybridRouter::default();
            let one_shot = one_shot_router.eval(source).expect("one-shot eval");
            let mut prepared_router = HybridRouter::default();
            let reused = prepared_router
                .eval_prepared(&prepared)
                .expect("prepared eval");
            assert_eq!(reused, one_shot);
        }

        let await_prepared = HybridRouter::prepare_eval("await Promise.resolve('ready'); 73;")
            .expect("prepare await");
        let mut await_router = HybridRouter::default();
        let await_outcome = await_router
            .eval_prepared(&await_prepared)
            .expect("prepared await");
        assert_eq!(
            await_outcome.route_reason,
            RouteReason::ContainsAwaitKeyword
        );
        assert_eq!(await_outcome.engine, EngineKind::V8InspiredNative);

        let generated_prepared = HybridRouter::prepare_eval(
            r#"var f = new Function("a", "b", "return a + b;"); f(2, 3);"#,
        )
        .expect("prepare generated code");
        let mut generated_router = HybridRouter::default();
        let generated_outcome = generated_router
            .eval_prepared(&generated_prepared)
            .expect("prepared generated code");
        assert_eq!(generated_outcome.value, "5");
        assert_eq!(generated_outcome.generated_code_audit.len(), 2);
    }

    #[test]
    fn prepared_eval_preserves_frontend_refusals_and_memory_budget() {
        // A lone `let` is an identifier reference in sloppy code (ES2020
        // 13.5: an ExpressionStatement may start with `let` not followed by
        // `[`), a runtime ReferenceError as in Node, so the parse refusal is
        // a missing initializer.
        for source in ["let x = ;", "break;", "process.env;"] {
            let prepare_error = HybridRouter::prepare_eval(source)
                .expect_err("frontend refusal must occur while preparing");
            let mut one_shot_router = HybridRouter::default();
            let one_shot_error = one_shot_router
                .eval(source)
                .expect_err("one-shot frontend refusal");
            assert_eq!(prepare_error, one_shot_error);
        }

        // Retained objects: the budget bounds live objects, and unreachable
        // ones are reclaimed (bd-9vouw.57).
        let source =
            "var keep=[]; var n=0; var i=0; while(i<100){ keep.push({a:i}); n=n+1; i=i+1; } n;";
        let prepared = HybridRouter::prepare_eval(source).expect("prepare object loop");
        let tight_budget = EngineMemoryBudget {
            max_heap_objects: 30,
            max_total_memory_bytes: 512 * 1024 * 1024,
        };
        let mut one_shot_router = HybridRouter::default();
        let one_shot_error = one_shot_router
            .eval_with_budgets(source, None, Some(tight_budget))
            .expect_err("one-shot memory budget must fail closed");
        let mut prepared_router = HybridRouter::default();
        let prepared_error = prepared_router
            .eval_prepared_with_budgets(&prepared, None, Some(tight_budget))
            .expect_err("prepared memory budget must fail closed");
        assert_eq!(prepared_error, one_shot_error);

        let mut retry_router = HybridRouter::default();
        let retry = retry_router
            .eval_prepared_with_budgets(
                &prepared,
                None,
                Some(EngineMemoryBudget {
                    max_heap_objects: 10_000,
                    max_total_memory_bytes: 512 * 1024 * 1024,
                }),
            )
            .expect("a later prepared execution may use a different memory budget");
        assert_eq!(retry.value, "100");
    }

    #[test]
    fn hybrid_routes_import_to_v8() {
        let route_reason = route_reason_for_source("import x from 'y'");
        assert_eq!(route_reason, RouteReason::ContainsImportKeyword);
        assert_eq!(infer_parse_goal("import x from 'y'"), ParseGoal::Module);
    }

    #[test]
    fn hybrid_routes_export_to_v8() {
        let route_reason = route_reason_for_source("export default value");
        assert_eq!(route_reason, RouteReason::ContainsImportKeyword);
        assert_eq!(infer_parse_goal("export default value"), ParseGoal::Module);
    }

    #[test]
    fn hybrid_preserves_script_grammar_for_import_expressions_and_property_names() {
        for source in [
            "if (false) { import('pkg'); }",
            "var obj = { import: 3 }; obj.import;",
            "var obj = { export: 4 }; obj.export;",
        ] {
            assert_eq!(infer_parse_goal(source), ParseGoal::Script, "{source}");
            assert_eq!(
                HybridRouter::classify_source_route(source),
                RouteReason::ContainsImportKeyword
            );
        }
        for source in ["import.meta;", "await(0); ({ import: 1 });"] {
            assert_eq!(infer_parse_goal(source), ParseGoal::Module, "{source}");
        }

        let result = HybridRouter::default()
            .eval("var obj = { import: 7 }; with (obj) {} obj.import;")
            .expect("import-named properties allow sloppy script semantics");
        assert_eq!(result.value, "7");
    }

    #[test]
    fn hybrid_routes_await_to_v8() {
        let route_reason = route_reason_for_source("await job()");
        assert_eq!(route_reason, RouteReason::ContainsAwaitKeyword);
        assert_eq!(infer_parse_goal("await job()"), ParseGoal::Module);
    }

    #[test]
    fn hybrid_routes_nested_async_await_to_v8_script_goal() {
        let source = "async function f(a) { await 0; return a; } f(1);";
        assert_eq!(
            route_reason_for_source(source),
            RouteReason::ContainsAwaitKeyword
        );
        assert_eq!(infer_parse_goal(source), ParseGoal::Script);
    }

    #[test]
    fn hybrid_route_classifier_ignores_comment_and_literal_keywords_conformance() {
        let cases = [
            ("'import x from \"pkg\"';", RouteReason::DefaultQuickJsPath),
            ("\"await job()\";", RouteReason::DefaultQuickJsPath),
            (
                "`import x from \"pkg\"; await job()`;",
                RouteReason::DefaultQuickJsPath,
            ),
            (
                "// import x from \"pkg\"\n1 + 1;",
                RouteReason::DefaultQuickJsPath,
            ),
            ("/* await job() */ 1 + 1;", RouteReason::DefaultQuickJsPath),
            (
                "// await ignored\nimport x from \"pkg\";",
                RouteReason::ContainsImportKeyword,
            ),
            (
                "/* import ignored */ await job();",
                RouteReason::ContainsAwaitKeyword,
            ),
        ];

        for (source, expected) in cases {
            assert_eq!(
                HybridRouter::classify_source_route(source),
                expected,
                "hybrid route classification diverged for {source:?}"
            );
        }
    }

    #[test]
    fn async_completion_observes_the_native_callback_after_microtasks_on_each_lane() {
        use baseline_interpreter::Test262AsyncCompletion::{Complete, Duplicate, Failed, Pending};

        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            for (source, expected) in [
                ("Promise.resolve().then(() => $DONE());", Complete),
                ("let finish = globalThis.$DONE; finish(0);", Complete),
                ("$DONE('failure');", Failed),
                ("$DONE(); Promise.resolve().then(() => $DONE());", Duplicate),
                ("globalThis.$DONE = () => {}; globalThis.$DONE();", Pending),
                ("console.log('Test262:AsyncTestComplete');", Pending),
            ] {
                let (_, observed) = eval_async_test262_with_diagnostics(
                    source,
                    Some(ParseGoal::Script),
                    Some(lane),
                )
                .unwrap();
                assert_eq!(observed, expected, "{lane:?} {source}");
            }
            let diagnostic = eval_async_test262_with_diagnostics(
                "$DONE(); throw new RangeError();",
                Some(ParseGoal::Script),
                Some(lane),
            )
            .unwrap_err();
            assert_eq!(diagnostic.exception_name, Some("RangeError"));
        }
    }

    #[test]
    fn frontend_validation_distinguishes_syntax_errors_from_execution_and_resource_failures() {
        let script = Some(ParseGoal::Script);
        for source in ["throw new Error();", "while (true) {}", "0; x;", " \t\n"] {
            validate_javascript(source, script).unwrap();
        }
        for source in ["let x; let x;", "export default 1;", "break;"] {
            let failure = validate_javascript(source, script).unwrap_err();
            assert_eq!(failure.exception_name, Some("SyntaxError"), "{source}");
        }
        validate_javascript("export default 1;", Some(ParseGoal::Module)).unwrap();
        let oversized = "0;".repeat(600_000);
        assert_eq!(
            validate_javascript(&oversized, script)
                .unwrap_err()
                .exception_name,
            None
        );
    }

    #[test]
    fn eval_ingestion_preserves_outer_whitespace_and_hashbang_position() {
        let compact = prepare_eval_source("42;", "test", None).unwrap();
        let source = "\n\t42; \r\n";
        let padded = prepare_eval_source(source, "test", None).unwrap();
        assert_eq!(padded.prepared_source, source);
        assert_ne!(compact.trace_id, padded.trace_id);
        assert_ne!(
            compact.source_ingestion.original_source_hash,
            padded.source_ingestion.original_source_hash
        );
        assert_eq!(
            padded.source_ingestion.original_source_hash,
            padded.source_ingestion.normalized_source_hash
        );

        let hashbang = "#!/usr/bin/env node\n42;\n";
        let prepared = prepare_eval_source(hashbang, "test", None).unwrap();
        assert!(prepared.source_ingestion.normalization_applied);
        assert_eq!(prepared.prepared_source.len(), hashbang.len());
        assert!(prepared.prepared_source.ends_with("\n42;\n"));
        let displaced = format!("\n{hashbang}");
        let prepared = prepare_eval_source(&displaced, "test", None).unwrap();
        assert!(!prepared.source_ingestion.normalization_applied);
        assert_eq!(prepared.prepared_source, displaced);
    }

    #[test]
    fn test262_cached_helpers_reuse_only_code_and_keep_fresh_realms() {
        use runtime_config::NodeBuiltinTarget::{Node22, Node26};
        let mut cache = Test262HelperCache::default();
        let helper = "let x=40; function advance(){return ++x;}";
        let sources = test262_harness::Test262ExecutionSources {
            setup: vec![("counter.js", helper), ("use.js", "advance();")],
            test: "advance() + ':' + typeof Atomics.pause;".into(),
        };
        for lane in [None, Some(LaneChoice::QuickJs), Some(LaneChoice::V8)] {
            for (target, expected) in [(Node22, "42:undefined"), (Node26, "42:function")] {
                let router = HybridRouter::with_node_builtins(target);
                let ordinary = router
                    .eval_test262_with_setup(&sources, Some(ParseGoal::Script), lane, false)
                    .unwrap();
                assert_eq!(ordinary.0.value, expected);
                for _ in 0..2 {
                    let cached = router
                        .eval_test262_with_setup_cache(
                            &sources,
                            Some(ParseGoal::Script),
                            lane,
                            false,
                            Some(&mut cache),
                        )
                        .unwrap();
                    assert_eq!(cached, ordinary);
                }
            }
        }
        assert_eq!(cache.entries.len(), 6);
        let label = "<test262:0:counter.js>";
        let first = cache.lookup("hybrid", label, helper).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &first,
            &cache.lookup("hybrid", label, helper).unwrap()
        ));
        assert!(!std::sync::Arc::ptr_eq(
            &first,
            &cache.lookup("v8", label, helper).unwrap()
        ));
        assert!(
            cache
                .lookup("hybrid", "<test262:1:counter.js>", helper)
                .is_none()
        );
        assert!(
            cache
                .lookup("hybrid", label, &helper.replace("40", "41"))
                .is_none()
        );
        let changed = test262_harness::Test262ExecutionSources {
            setup: vec![("counter.js", "throw new RangeError();")],
            test: "throw new TypeError();".into(),
        };
        let router = HybridRouter::default();
        for _ in 0..2 {
            let failure = router
                .eval_test262_with_setup_cache(&changed, None, None, false, Some(&mut cache))
                .unwrap_err();
            assert!(
                failure
                    .error
                    .stack_frames
                    .iter()
                    .any(|frame| frame.stage == "test262_setup")
            );
        }
        let original = router
            .eval_test262_with_setup_cache(
                &sources,
                Some(ParseGoal::Script),
                None,
                false,
                Some(&mut cache),
            )
            .unwrap();
        assert_eq!(original.0.value, "42:undefined");
    }

    #[test]
    fn test262_cached_helpers_do_not_reuse_async_completion_or_errors() {
        use baseline_interpreter::Test262AsyncCompletion::{Complete, Duplicate, Failed, Pending};
        let router = HybridRouter::default();
        let mut cache = Test262HelperCache::default();
        let goal = Some(ParseGoal::Script);
        for lane in [None, Some(LaneChoice::QuickJs), Some(LaneChoice::V8)] {
            for (guest, expected) in [
                ("Promise.resolve().then(() => finish());", Some(Complete)),
                ("finish('rejected');", Some(Failed)),
                ("finish(); finish();", Some(Duplicate)),
                ("void 0;", Some(Pending)),
                ("finish(); throw new RangeError();", None),
                ("finish();", Some(Complete)),
            ] {
                let scripts = test262_harness::Test262ExecutionSources {
                    setup: vec![("finish.js", "function finish(value) { $DONE(value); }")],
                    test: guest.into(),
                };
                let ordinary = router.eval_test262_with_setup(&scripts, goal, lane, true);
                let observed = router.eval_test262_with_setup_cache(
                    &scripts,
                    goal,
                    lane,
                    true,
                    Some(&mut cache),
                );
                assert_eq!(observed, ordinary, "{lane:?} {guest}");
                if let Some(state) = expected {
                    assert_eq!(observed.unwrap().1, Some(state), "{lane:?} {guest}");
                } else {
                    let failure = observed.unwrap_err();
                    assert_eq!(failure.exception_name, Some("RangeError"));
                    assert_eq!(failure.test262_async_completion, Some(Complete));
                }
            }
            let early = test262_harness::Test262ExecutionSources {
                setup: vec![("finish.js", "$DONE();")],
                test: "throw new TypeError();".into(),
            };
            for _ in 0..2 {
                let error = router
                    .eval_test262_with_setup_cache(&early, goal, lane, true, Some(&mut cache))
                    .unwrap_err();
                assert!(
                    error
                        .error
                        .stack_frames
                        .iter()
                        .any(|frame| frame.stage == "test262_setup")
                );
                assert_eq!(error.exception_name, None);
                assert_eq!(error.test262_async_completion, None);
            }
            let sync = test262_harness::Test262ExecutionSources {
                setup: vec![("finish.js", "function finish(value) { $DONE(value); }")],
                test: "typeof globalThis.$DONE;".into(),
            };
            let (outcome, completion) = router
                .eval_test262_with_setup_cache(&sync, goal, lane, false, Some(&mut cache))
                .unwrap();
            assert_eq!(outcome.value, "undefined");
            assert_eq!(completion, None);
        }
        assert_eq!(cache.entries.len(), 6);
    }

    #[test]
    fn test262_helper_cache_is_bounded_and_never_admits_failed_lowering() {
        let router = HybridRouter::default();
        let mut cache = Test262HelperCache::default();
        let invalid = test262_harness::Test262ExecutionSources {
            setup: vec![("first.js", "let x = ;")],
            test: "42;".into(),
        };
        assert!(
            router
                .eval_test262_with_setup_cache(&invalid, None, None, false, Some(&mut cache))
                .is_err()
        );
        assert_eq!(cache.bytes, 0);
        assert!(cache.entries.is_empty());
        let mut input = prepare_eval_input("42;", "hybrid", Some(ParseGoal::Script), true).unwrap();
        let module = std::sync::Arc::new(
            lower_prepared_eval(&mut input, "<test262:0:a.js>", true, None).unwrap(),
        );
        for n in 0..=Test262HelperCache::MAX_ENTRIES {
            cache.insert("hybrid", &format!("42;//{n}"), &module);
        }
        assert_eq!(cache.entries.len(), Test262HelperCache::MAX_ENTRIES);
        assert!(
            cache
                .lookup("hybrid", "<test262:0:a.js>", "42;//0")
                .is_none()
        );
        let big = " ".repeat((Test262HelperCache::MAX_BYTES / 2) as usize);
        cache.insert("hybrid", &big, &module);
        cache.insert("hybrid", &format!("{big}\n"), &module);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.bytes, cache.entries[0].bytes);
        assert!(cache.bytes <= Test262HelperCache::MAX_BYTES);
        cache.insert("hybrid", &big.repeat(2), &module);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.bytes, cache.entries[0].bytes);
    }

    #[test]
    fn test262_empty_programs_complete_normally_after_full_syntax_checks() {
        for goal in [ParseGoal::Script, ParseGoal::Module] {
            for source in [
                "",
                "\t\r\n",
                "\u{feff}\u{a0}",
                ";",
                "// no newline",
                "/* π */\n;",
            ] {
                let sources = test262_harness::Test262ExecutionSources {
                    setup: vec![("empty.js", ""), ("comments.js", "// a\n/* b */")],
                    test: source.into(),
                };
                validate_javascript(source, Some(goal)).unwrap();
                let (result, completion) =
                    eval_test262_with_setup(&sources, Some(goal), None, false).unwrap();
                assert_eq!(result.completion_type.as_deref(), Some("undefined"));
                assert_eq!(result.value, "undefined");
                assert!(result.console_output.is_empty());
                assert!(completion.is_none());
            }
            for invalid in ["/*", " \u{85} ", "/* valid */ let broken = ;"] {
                let failure = validate_javascript(invalid, Some(goal)).unwrap_err();
                assert_eq!(failure.exception_name, Some("SyntaxError"), "{invalid:?}");
            }
        }
        let mut router = HybridRouter::default();
        for source in [";", "// no newline", "/* π */"] {
            let result = router.eval(source).unwrap();
            assert_eq!(result.completion_type.as_deref(), Some("undefined"));
        }
    }

    #[test]
    fn direct_lanes_reject_empty_source_with_stable_error_code() {
        let mut quickjs = QuickJsInspiredNativeEngine;
        let mut v8 = V8InspiredNativeEngine;

        let quickjs_err = quickjs.eval(" ").expect_err("expected empty source error");
        let v8_err = v8.eval("\t").expect_err("expected empty source error");

        assert_eq!(quickjs_err.code, EvalErrorCode::EmptySource);
        assert_eq!(v8_err.code, EvalErrorCode::EmptySource);
        assert_eq!(quickjs_err.class(), EvalErrorClass::Parse);
        assert_eq!(v8_err.class(), EvalErrorClass::Parse);
        assert_eq!(quickjs_err.stable_namespace(), "eval.parse.empty_source");
        assert_eq!(v8_err.stable_namespace(), "eval.parse.empty_source");
    }

    #[test]
    fn hybrid_rejects_empty_source_with_stable_error_code() {
        let mut router = HybridRouter::default();
        let err = router.eval(" ").expect_err("expected empty source error");
        assert_eq!(err.code, EvalErrorCode::EmptySource);
        assert_eq!(err.class(), EvalErrorClass::Parse);
        assert_eq!(err.stable_namespace(), "eval.parse.empty_source");
    }

    #[test]
    fn equivalent_empty_source_failures_are_identical_across_lanes() {
        let mut quickjs = QuickJsInspiredNativeEngine;
        let mut v8 = V8InspiredNativeEngine;
        let mut hybrid = HybridRouter::default();

        let quickjs_err = quickjs
            .eval("")
            .expect_err("quickjs must reject empty source");
        let v8_err = v8.eval(" ").expect_err("v8 must reject empty source");
        let hybrid_err = hybrid
            .eval("\n\t")
            .expect_err("hybrid must reject empty source");

        let quickjs_shape = (
            quickjs_err.code,
            quickjs_err.class(),
            quickjs_err.stable_namespace(),
            quickjs_err.message,
        );
        let v8_shape = (
            v8_err.code,
            v8_err.class(),
            v8_err.stable_namespace(),
            v8_err.message,
        );
        let hybrid_shape = (
            hybrid_err.code,
            hybrid_err.class(),
            hybrid_err.stable_namespace(),
            hybrid_err.message,
        );

        assert_eq!(quickjs_shape, v8_shape);
        assert_eq!(v8_shape, hybrid_shape);
    }

    #[test]
    fn eval_error_code_class_mappings_are_deterministic() {
        let expected = [
            (EvalErrorCode::EmptySource, EvalErrorClass::Parse),
            (EvalErrorCode::ParseFailure, EvalErrorClass::Parse),
            (EvalErrorCode::ResolutionFailure, EvalErrorClass::Resolution),
            (EvalErrorCode::PolicyDenied, EvalErrorClass::Policy),
            (EvalErrorCode::CapabilityDenied, EvalErrorClass::Capability),
            (EvalErrorCode::RuntimeFault, EvalErrorClass::Runtime),
            (EvalErrorCode::HostcallFault, EvalErrorClass::Hostcall),
            (EvalErrorCode::InvariantViolation, EvalErrorClass::Invariant),
        ];

        for (code, class) in expected {
            assert_eq!(code.class(), class);
            assert!(
                code.stable_namespace().starts_with("eval."),
                "stable namespace must be in eval.* namespace"
            );
        }
    }

    #[test]
    fn stable_sort_for_multi_error_context_is_deterministic() {
        let mut errors = vec![
            EvalError::runtime_fault("panic in optimizer"),
            EvalError::capability_denied("fs_write not granted"),
            EvalError::parse_failure("unexpected token `}`"),
            EvalError::empty_source(),
            EvalError::hostcall_fault("bridge timeout"),
            EvalError::policy_denied("policy denied extension"),
        ];

        stable_sort_eval_errors(&mut errors);

        let namespaces: Vec<&str> = errors.iter().map(EvalError::stable_namespace).collect();
        assert_eq!(
            namespaces,
            vec![
                "eval.parse.empty_source",
                "eval.parse.failure",
                "eval.policy.denied",
                "eval.capability.denied",
                "eval.runtime.fault",
                "eval.hostcall.fault"
            ]
        );
    }

    #[test]
    fn propagation_across_sync_async_hostcall_boundaries_is_stable() {
        let parse_error = EvalError::parse_failure("unexpected token");

        let propagated =
            propagate_error_across_boundary(parse_error, ExceptionBoundary::SyncCallframe);
        let propagated = propagate_error_across_boundary(propagated, ExceptionBoundary::AsyncJob);
        let propagated = propagate_error_across_boundary(propagated, ExceptionBoundary::Hostcall);

        assert_eq!(propagated.code, EvalErrorCode::ParseFailure);
        assert_eq!(
            propagated.message,
            "unexpected token | boundary=sync_callframe | boundary=async_job | boundary=hostcall"
        );
        assert_eq!(propagated.stack_frames.len(), 3);
        assert_eq!(propagated.stack_frames[0].stage, "boundary_transition");
        assert_eq!(
            propagated.stack_frames[0].boundary.as_deref(),
            Some("sync_callframe")
        );
        assert_eq!(
            propagated.stack_frames[1].boundary.as_deref(),
            Some("async_job")
        );
        assert_eq!(
            propagated.stack_frames[2].boundary.as_deref(),
            Some("hostcall")
        );
    }

    #[test]
    fn exception_transition_event_emits_structured_deterministic_fields() {
        let err = EvalError::policy_denied("policy denied extension");
        let event = emit_exception_transition_event(
            "trace-01",
            Some("decision-17".to_string()),
            Some("policy-main".to_string()),
            "hybrid_router",
            ExceptionBoundary::SyncCallframe,
            &err,
        );

        assert_eq!(event.trace_id, "trace-01");
        assert_eq!(event.decision_id.as_deref(), Some("decision-17"));
        assert_eq!(event.policy_id.as_deref(), Some("policy-main"));
        assert_eq!(event.component, "hybrid_router");
        assert_eq!(event.event, "exception_transition");
        assert_eq!(event.outcome, "error");
        assert_eq!(event.error_class, "policy");
        assert_eq!(event.error_code, "eval.policy.denied");
        assert_eq!(event.boundary, ExceptionBoundary::SyncCallframe);
        assert_eq!(event.message, "policy denied extension");
        assert!(event.location.is_none());
        assert!(event.stack_frames.is_empty());

        let encoded =
            serde_json::to_string(&event).expect("exception transition event should serialize");
        let decoded: ExceptionTransitionEvent =
            serde_json::from_str(&encoded).expect("exception transition event should deserialize");
        assert_eq!(decoded, event);
    }

    #[test]
    fn parse_failures_capture_correlation_and_parse_stage_stack_frame() {
        let mut quickjs = QuickJsInspiredNativeEngine;
        // Not a lone `let`: that is an identifier reference in sloppy code
        // (ES2020 13.5) and fails at run time, as in Node.
        let err = quickjs
            .eval("let x = ;")
            .expect_err("expected parse failure");

        let correlation = err
            .correlation_ids
            .as_ref()
            .expect("correlation ids should be attached");
        assert!(correlation.trace_id.starts_with("eval-quickjs-"));
        assert!(correlation.decision_id.starts_with("eval-decision-"));
        assert_eq!(correlation.policy_id, "eval-policy-quickjs");

        assert!(!err.stack_frames.is_empty());
        assert_eq!(err.stack_frames[0].stage, "parse");
        assert!(err.stack_frames[0].boundary.is_none());

        let location = err
            .location
            .expect("parse failures should include location");
        assert!(!location.source_label.is_empty());
        assert!(location.start_line >= 1);
        assert!(location.start_column >= 1);
    }

    #[test]
    fn denied_direct_eval_reports_the_missing_capability_on_both_lanes() {
        for (lane, scope) in [(LaneChoice::QuickJs, "quickjs"), (LaneChoice::V8, "v8")] {
            let failure = eval_with_diagnostics("eval('7; var x;');", None, Some(lane))
                .expect_err("the public eval profile denies dynamic code generation");
            assert_eq!(failure.exception_name, None);
            let error = &failure.error;
            assert_eq!(error.code, EvalErrorCode::CapabilityDenied);
            assert_eq!(error.code.class(), EvalErrorClass::Capability);
            assert!(error.message.contains("runtime.eval"));
            let ids = error.correlation_ids.as_ref().expect("eval correlation");
            assert_eq!(ids.policy_id, format!("eval-policy-{scope}"));
            assert!(ids.trace_id.starts_with(&format!("eval-{scope}-")));
            let location = error.location.as_ref().expect("call expression span");
            assert_eq!(location.source_label, "<eval>");
            assert_eq!((location.start_line, location.start_column), (1, 1));
            let frame = error.stack_frames.first().expect("lowering frame");
            assert_eq!(frame.stage, "lowering");
            assert_eq!(frame.location.as_ref(), Some(location));
        }
    }

    #[test]
    fn boundary_propagation_preserves_correlation_ids() {
        let err = EvalError::runtime_fault("runtime panic").with_correlation_ids(
            "trace-1",
            "decision-1",
            "policy-1",
        );

        let propagated = propagate_error_across_boundary(err, ExceptionBoundary::AsyncJob);
        let correlation = propagated
            .correlation_ids
            .expect("correlation ids should survive boundary propagation");
        assert_eq!(correlation.trace_id, "trace-1");
        assert_eq!(correlation.decision_id, "decision-1");
        assert_eq!(correlation.policy_id, "policy-1");
    }

    // -----------------------------------------------------------------------
    // EvalError factory methods
    // -----------------------------------------------------------------------

    #[test]
    fn eval_error_factory_methods_produce_correct_codes() {
        let cases: Vec<(EvalError, EvalErrorCode)> = vec![
            (EvalError::parse_failure("x"), EvalErrorCode::ParseFailure),
            (
                EvalError::resolution_failure("x"),
                EvalErrorCode::ResolutionFailure,
            ),
            (EvalError::policy_denied("x"), EvalErrorCode::PolicyDenied),
            (
                EvalError::capability_denied("x"),
                EvalErrorCode::CapabilityDenied,
            ),
            (EvalError::runtime_fault("x"), EvalErrorCode::RuntimeFault),
            (EvalError::hostcall_fault("x"), EvalErrorCode::HostcallFault),
            (
                EvalError::invariant_violation("x"),
                EvalErrorCode::InvariantViolation,
            ),
        ];
        for (error, expected_code) in cases {
            assert_eq!(error.code, expected_code, "factory for {:?}", expected_code);
        }
    }

    // -----------------------------------------------------------------------
    // EvalError Display format
    // -----------------------------------------------------------------------

    #[test]
    fn eval_error_display_format_includes_namespace_class_message() {
        let err = EvalError::runtime_fault("stack overflow");
        let display = format!("{err}");
        assert!(display.contains("eval.runtime.fault"));
        assert!(display.contains("runtime"));
        assert!(display.contains("stack overflow"));
    }

    #[test]
    fn eval_error_display_includes_location_correlation_and_stack_trace() {
        let location = EvalSourceLocation {
            source_label: "<eval>".to_string(),
            start_line: 2,
            start_column: 4,
            end_line: 2,
            end_column: 8,
        };
        let mut err = EvalError::runtime_fault("boom")
            .with_correlation_ids("trace-a", "decision-a", "policy-a")
            .with_location(location.clone());
        err.push_stack_frame(EvalStackFrame::stage("parse", Some(location.clone())));
        err.push_stack_frame(EvalStackFrame::boundary_transition(
            ExceptionBoundary::Hostcall,
            Some(location),
        ));

        let display = format!("{err}");
        assert!(display.contains("<eval>:2:4-2:8"));
        assert!(display.contains("trace_id=trace-a"));
        assert!(display.contains("decision_id=decision-a"));
        assert!(display.contains("policy_id=policy-a"));
        assert!(display.contains("stack=parse@<eval>:2:4-2:8"));
        assert!(display.contains("boundary_transition[hostcall]@<eval>:2:4-2:8"));
    }

    #[test]
    fn boundary_propagation_copies_error_location_to_boundary_frame() {
        let location = EvalSourceLocation {
            source_label: "mod.ts".to_string(),
            start_line: 9,
            start_column: 3,
            end_line: 9,
            end_column: 11,
        };
        let err = EvalError::runtime_fault("boom").with_location(location.clone());
        let propagated = propagate_error_across_boundary(err, ExceptionBoundary::AsyncJob);
        assert_eq!(propagated.stack_frames.len(), 1);
        assert_eq!(propagated.stack_frames[0].stage, "boundary_transition");
        assert_eq!(
            propagated.stack_frames[0].location.as_ref(),
            Some(&location)
        );
    }

    // -----------------------------------------------------------------------
    // Serde round-trips for core types
    // -----------------------------------------------------------------------

    #[test]
    fn eval_error_class_serde_round_trip() {
        let classes = [
            EvalErrorClass::Parse,
            EvalErrorClass::Resolution,
            EvalErrorClass::Policy,
            EvalErrorClass::Capability,
            EvalErrorClass::Runtime,
            EvalErrorClass::Hostcall,
            EvalErrorClass::Invariant,
        ];
        for class in &classes {
            let json =
                serde_json::to_string(class).expect("eval error class should serialize to JSON");
            let decoded: EvalErrorClass =
                serde_json::from_str(&json).expect("eval error class should deserialize");
            assert_eq!(&decoded, class);
        }
    }

    #[test]
    fn eval_error_code_serde_round_trip() {
        let codes = [
            EvalErrorCode::EmptySource,
            EvalErrorCode::ParseFailure,
            EvalErrorCode::ResolutionFailure,
            EvalErrorCode::PolicyDenied,
            EvalErrorCode::CapabilityDenied,
            EvalErrorCode::RuntimeFault,
            EvalErrorCode::HostcallFault,
            EvalErrorCode::InvariantViolation,
        ];
        for code in &codes {
            let json =
                serde_json::to_string(code).expect("eval error code should serialize to JSON");
            let decoded: EvalErrorCode =
                serde_json::from_str(&json).expect("eval error code should deserialize");
            assert_eq!(&decoded, code);
        }
    }

    #[test]
    fn engine_kind_serde_round_trip() {
        for kind in &[
            EngineKind::QuickJsInspiredNative,
            EngineKind::V8InspiredNative,
            EngineKind::Hybrid,
        ] {
            let json = serde_json::to_string(kind).expect("engine kind should serialize to JSON");
            let expected = match kind {
                EngineKind::QuickJsInspiredNative => DETERMINISTIC_PROFILE_LABEL,
                EngineKind::V8InspiredNative => THROUGHPUT_PROFILE_LABEL,
                EngineKind::Hybrid => ADAPTIVE_PROFILE_ROUTER_LABEL,
            };
            assert_eq!(json, format!("\"{expected}\""));
            let decoded: EngineKind =
                serde_json::from_str(&json).expect("engine kind should deserialize");
            assert_eq!(&decoded, kind);
        }
    }

    #[test]
    fn engine_kind_deserialize_accepts_legacy_lineage_labels() {
        let decoded: EngineKind = serde_json::from_str("\"quickjs_inspired_native\"")
            .expect("legacy engine kind label should deserialize");
        assert_eq!(decoded, EngineKind::QuickJsInspiredNative);
    }

    #[test]
    fn route_reason_serde_round_trip() {
        let reasons = [
            RouteReason::DirectEngineInvocation,
            RouteReason::ContainsImportKeyword,
            RouteReason::ContainsAwaitKeyword,
            RouteReason::DefaultQuickJsPath,
        ];
        for reason in &reasons {
            let json =
                serde_json::to_string(reason).expect("route reason should serialize to JSON");
            let expected = match reason {
                RouteReason::DirectEngineInvocation => "direct_profile_invocation",
                RouteReason::ContainsImportKeyword => "contains_import_keyword",
                RouteReason::ContainsAwaitKeyword => "contains_await_keyword",
                RouteReason::DefaultQuickJsPath => "default_deterministic_profile",
            };
            assert_eq!(json, format!("\"{expected}\""));
            let decoded: RouteReason =
                serde_json::from_str(&json).expect("route reason should deserialize");
            assert_eq!(&decoded, reason);
        }
    }

    #[test]
    fn route_reason_deserialize_accepts_legacy_labels() {
        let decoded: RouteReason = serde_json::from_str("\"DefaultQuickJsPath\"")
            .expect("legacy route reason label should deserialize");
        assert_eq!(decoded, RouteReason::DefaultQuickJsPath);
    }

    #[test]
    fn eval_error_serde_round_trip() {
        let err = EvalError::policy_denied("extension blocked");
        let json = serde_json::to_string(&err).expect("eval error should serialize to JSON");
        let decoded: EvalError =
            serde_json::from_str(&json).expect("eval error should deserialize");
        assert_eq!(decoded, err);
    }

    #[test]
    fn eval_outcome_serde_round_trip() {
        let outcome = EvalOutcome {
            engine: EngineKind::V8InspiredNative,
            value: "42".to_string(),
            completion_type: Some("number".to_string()),
            value_wtf16: None,
            completion_label: Some(crate::ifc_artifacts::Label::Public),
            route_reason: RouteReason::ContainsAwaitKeyword,
            console_output: Vec::new(),
            dropped_console_entries: 0,
            source_ingestion: SourceIngestionSummary::default(),
            generated_code_audit: Vec::new(),
            instructions_executed: 7,
            tier_i_instructions_executed: 6,
            tier_i_specialized_instructions_executed: 4,
        };
        let json = serde_json::to_string(&outcome).expect("eval outcome should serialize to JSON");
        let decoded: EvalOutcome =
            serde_json::from_str(&json).expect("eval outcome should deserialize");
        assert_eq!(decoded, outcome);
    }

    // -----------------------------------------------------------------------
    // sorted_eval_errors (non-in-place variant)
    // -----------------------------------------------------------------------

    #[test]
    fn sorted_eval_errors_returns_new_sorted_vec() {
        let errors = vec![EvalError::runtime_fault("b"), EvalError::parse_failure("a")];
        let sorted = sorted_eval_errors(errors);
        assert_eq!(sorted[0].code, EvalErrorCode::ParseFailure);
        assert_eq!(sorted[1].code, EvalErrorCode::RuntimeFault);
    }

    // -----------------------------------------------------------------------
    // propagate_result_across_boundary
    // -----------------------------------------------------------------------

    #[test]
    fn propagate_result_ok_passes_through() {
        let result: EvalResult<i32> = Ok(42);
        let propagated = propagate_result_across_boundary(result, ExceptionBoundary::AsyncJob);
        assert_eq!(
            propagated.expect("operation should succeed for valid inputs"),
            42
        );
    }

    #[test]
    fn propagate_result_err_annotates_boundary() {
        let result: EvalResult<i32> = Err(EvalError::runtime_fault("oops"));
        let propagated = propagate_result_across_boundary(result, ExceptionBoundary::Hostcall);
        let err = propagated.unwrap_err();
        assert!(err.message.contains("boundary=hostcall"));
        assert_eq!(err.code, EvalErrorCode::RuntimeFault);
    }

    // -----------------------------------------------------------------------
    // ExceptionBoundary
    // -----------------------------------------------------------------------

    #[test]
    fn exception_boundary_stable_labels() {
        assert_eq!(
            ExceptionBoundary::SyncCallframe.stable_label(),
            "sync_callframe"
        );
        assert_eq!(ExceptionBoundary::AsyncJob.stable_label(), "async_job");
        assert_eq!(ExceptionBoundary::Hostcall.stable_label(), "hostcall");
    }

    #[test]
    fn exception_boundary_display_matches_stable_label() {
        for boundary in &[
            ExceptionBoundary::SyncCallframe,
            ExceptionBoundary::AsyncJob,
            ExceptionBoundary::Hostcall,
        ] {
            assert_eq!(format!("{boundary}"), boundary.stable_label());
        }
    }

    #[test]
    fn exception_boundary_serde_round_trip() {
        for boundary in &[
            ExceptionBoundary::SyncCallframe,
            ExceptionBoundary::AsyncJob,
            ExceptionBoundary::Hostcall,
        ] {
            let json = serde_json::to_string(boundary)
                .expect("exception boundary should serialize to JSON");
            let decoded: ExceptionBoundary =
                serde_json::from_str(&json).expect("exception boundary should deserialize");
            assert_eq!(&decoded, boundary);
        }
    }

    // -----------------------------------------------------------------------
    // EvalErrorClass stable_label
    // -----------------------------------------------------------------------

    #[test]
    fn eval_error_class_stable_labels_are_all_lowercase() {
        let classes = [
            EvalErrorClass::Parse,
            EvalErrorClass::Resolution,
            EvalErrorClass::Policy,
            EvalErrorClass::Capability,
            EvalErrorClass::Runtime,
            EvalErrorClass::Hostcall,
            EvalErrorClass::Invariant,
        ];
        for class in &classes {
            let label = class.stable_label();
            assert_eq!(
                label,
                label.to_lowercase(),
                "stable_label must be lowercase: {label}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // EvalErrorCode stable_namespace uniqueness
    // -----------------------------------------------------------------------

    #[test]
    fn eval_error_code_stable_namespaces_are_unique() {
        use std::collections::BTreeSet;
        let codes = [
            EvalErrorCode::EmptySource,
            EvalErrorCode::ParseFailure,
            EvalErrorCode::ResolutionFailure,
            EvalErrorCode::PolicyDenied,
            EvalErrorCode::CapabilityDenied,
            EvalErrorCode::RuntimeFault,
            EvalErrorCode::HostcallFault,
            EvalErrorCode::InvariantViolation,
        ];
        let namespaces: BTreeSet<&str> = codes.iter().map(|c| c.stable_namespace()).collect();
        assert_eq!(
            namespaces.len(),
            codes.len(),
            "all stable namespaces must be unique"
        );
    }

    // -----------------------------------------------------------------------
    // Direct engine eval executes JS semantics through parse/lower/execute
    // -----------------------------------------------------------------------

    #[test]
    fn quickjs_engine_executes_expression_instead_of_echoing_source() {
        let mut engine = QuickJsInspiredNativeEngine;
        let out = engine
            .eval("'hello'")
            .expect("operation should succeed for valid inputs");
        assert_eq!(out.value, "hello");
        assert_eq!(out.engine, EngineKind::QuickJsInspiredNative);
    }

    #[test]
    fn quickjs_eval_array_literal_exposes_length() {
        let mut engine = QuickJsInspiredNativeEngine;
        let out = engine
            .eval("[1, 2, 3].length")
            .expect("array literal eval should expose length");

        assert_eq!(out.value, "3");
        assert_eq!(out.engine, EngineKind::QuickJsInspiredNative);
    }

    #[test]
    fn quickjs_eval_array_some_invokes_callback() {
        let mut engine = QuickJsInspiredNativeEngine;
        let positive = engine
            .eval("[1, 2, 3].some(x => x > 2)")
            .expect("Array.some eval should execute matching callback");
        let negative = engine
            .eval("[1, 2, 3].some(x => x > 5)")
            .expect("Array.some eval should execute non-matching callback");

        assert_eq!(positive.value, "true");
        assert_eq!(positive.engine, EngineKind::QuickJsInspiredNative);
        assert_eq!(negative.value, "false");
        assert_eq!(negative.engine, EngineKind::QuickJsInspiredNative);
    }

    #[test]
    fn v8_engine_executes_expression_instead_of_echoing_source() {
        let mut engine = V8InspiredNativeEngine;
        let out = engine
            .eval("\"world\"")
            .expect("operation should succeed for valid inputs");
        assert_eq!(out.value, "world");
        assert_eq!(out.engine, EngineKind::V8InspiredNative);
    }

    #[test]
    fn control_plane_adoption_adr_contains_required_sections() {
        let adr_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/adr/ADR-0001-control-plane-adoption-asupersync.md");
        let adr = fs::read_to_string(&adr_path).unwrap_or_else(|err| {
            // SAFETY: Test-only panic when ADR file is missing or unreadable.
            // Test expects control plane adoption ADR to exist at compile time.
            panic!("failed to read {}: {err}", adr_path.display())
        });

        let required_sections = [
            "## Exact Imported Control-Plane Surface",
            "## Version Policy",
            "## Escalation Path for Missing APIs",
        ];
        for section in required_sections {
            assert!(
                adr.contains(section),
                "ADR must contain required section: {section}"
            );
        }

        let required_types = [
            "Cx",
            "TraceId",
            "DecisionId",
            "PolicyId",
            "SchemaVersion",
            "Budget",
        ];
        for type_name in required_types {
            assert!(
                adr.contains(&format!("`{type_name}`")),
                "ADR must reference canonical type `{type_name}`"
            );
        }
    }

    /// Regression test for bd-bu828: verify error message bounding prevents DoS
    #[test]
    fn bound_error_message_prevents_memory_exhaustion() {
        // Test normal-sized error (should pass through unchanged)
        #[derive(Debug)]
        struct SmallError(&'static str);
        impl std::fmt::Display for SmallError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "Small error: {}", self.0)
            }
        }
        let small = SmallError("test");
        let bounded_small = bound_error_message(&small);
        assert_eq!(bounded_small, "Small error: test");
        assert!(bounded_small.len() < MAX_ERROR_MSG_LEN);

        // A message at the exact hard limit should remain unchanged. The
        // truncation suffix is reserved only after an actual overflow.
        let exact = "x".repeat(MAX_ERROR_MSG_LEN);
        let bounded_exact = bound_error_message(exact.as_str());
        assert_eq!(bounded_exact.len(), MAX_ERROR_MSG_LEN);
        assert_eq!(bounded_exact, exact);

        // Test huge error (should be truncated)
        #[derive(Debug)]
        struct HugeError;
        impl std::fmt::Display for HugeError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                // Generate 10MB+ error message (potential DoS attack)
                for _ in 0..10_000 {
                    write!(f, "This is a malicious error designed to exhaust memory! ")?;
                }
                write!(f, "Attack completed!")
            }
        }
        let huge = HugeError;
        let bounded_huge = bound_error_message(&huge);

        // Verify truncation occurred and length is bounded
        assert!(bounded_huge.len() <= MAX_ERROR_MSG_LEN);
        assert!(bounded_huge.ends_with("... (truncated for security)"));

        // Verify it doesn't contain the full attack
        assert!(!bounded_huge.contains("Attack completed!"));

        // Verify reasonable performance - should not take significant time
        let start = std::time::Instant::now();
        let _result = bound_error_message(&huge);
        let duration = start.elapsed();
        assert!(
            duration.as_millis() < 100,
            "Bounding should be fast, took {:?}",
            duration
        );
    }
}
