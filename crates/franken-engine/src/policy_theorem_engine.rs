#![forbid(unsafe_code)]

//! Machine-checked properties of the security policy the runtime ships.
//!
//! Every theorem is generated from the tables the runtime itself uses: the loss
//! matrices in `expected_loss_selector` and the label `join` and `can_flow_to`
//! in `ifc_artifacts`. Z3 gets those tables as definitions, the hypotheses of
//! one obligation, and the negation of its conclusion. `unsat` proves it. There
//! are no axioms, so a proof cannot assume what it proves, and each set of
//! hypotheses must be satisfiable, so it cannot hold for lack of any case.
//!
//! What is proved:
//!
//! - **Monotonicity** (`FE-CLAIM-018`): for each shipped loss matrix, moving
//!   posterior mass towards `Malicious` never selects a weaker action.
//! - **Attenuation** (`FE-CLAIM-018`): a capability mask narrowed by any
//!   restriction permits nothing its parent did not. This is about the mask
//!   model, not about a particular delegation in the runtime.
//! - **Non-interference** (`FE-CLAIM-021`): no join that includes a label above
//!   a sink's clearance may flow to that sink. This is the label algebra. That
//!   programs respect it is tested, not proved: see
//!   `tests/ifc_implicit_flow_channels_kbhh6_63.rs`.
//!
//! Without `z3` on `PATH` nothing is proved and no bundle is written.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::bayesian_posterior::RiskState;
use crate::expected_loss_selector::{ContainmentAction, LossMatrix};
use crate::ifc_artifacts::Label;

/// The families of properties the engine can prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicyProperty {
    /// A riskier posterior never selects a weaker action.
    Monotonicity,
    /// Data above a sink's clearance never flows to it, whatever it is joined with.
    NonInterference,
    /// Narrowing a capability never adds a permission.
    Attenuation,
}

/// The runtime's label algebra as tables over the built-in labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelTables {
    pub names: Vec<String>,
    /// `join[a][b]` is the index of the label of data derived from both.
    pub join: Vec<Vec<usize>>,
    /// `flows[a][c]` is whether data labelled `a` may reach a sink cleared for `c`.
    pub flows: Vec<Vec<bool>>,
}

impl LabelTables {
    /// Tabulate the functions the runtime calls, for every pair of labels.
    #[must_use]
    pub fn of_runtime() -> Self {
        let labels = [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
            Label::TopSecret,
        ];
        let index = |label: &Label| {
            labels
                .iter()
                .position(|known| known == label)
                .expect("the join of two built-in labels is a built-in label")
        };
        Self {
            names: labels
                .iter()
                .map(|label| label.to_string().replace(' ', "_"))
                .collect(),
            join: labels
                .iter()
                .map(|a| labels.iter().map(|b| index(&a.join(b))).collect())
                .collect(),
            flows: labels
                .iter()
                .map(|a| labels.iter().map(|b| a.can_flow_to(b)).collect())
                .collect(),
        }
    }

    fn definitions(&self) -> Vec<String> {
        let mut join = "(- 1)".to_string();
        let mut flows = Vec::new();
        for (a, row) in self.join.iter().enumerate() {
            for (b, joined) in row.iter().enumerate() {
                join = format!("(ite (and (= a {a}) (= b {b})) {joined} {join})");
            }
        }
        for (a, row) in self.flows.iter().enumerate() {
            for (c, _) in row.iter().enumerate().filter(|(_, allowed)| **allowed) {
                flows.push(format!("(and (= a {a}) (= c {c}))"));
            }
        }
        vec![
            format!("(define-fun join ((a Int) (b Int)) Int {join})"),
            format!(
                "(define-fun flows ((a Int) (c Int)) Bool (or false {}))",
                flows.join(" ")
            ),
        ]
    }

    /// The hypothesis that `variable` stands for one of the labels.
    fn is_label(&self, variable: &str) -> String {
        format!(
            "(and (<= 0 {variable}) (< {variable} {}))",
            self.names.len()
        )
    }
}

/// One statement: for all `variables`, the `hypotheses` imply the `conclusion`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofObligation {
    pub obligation_id: String,
    /// `(name, SMT sort)`.
    pub variables: Vec<(String, String)>,
    pub hypotheses: Vec<String>,
    pub conclusion: String,
}

impl ProofObligation {
    /// The SMT-LIB script that asks for a counterexample. `unsat` proves the
    /// obligation, and a model gives concrete values that refute it.
    #[must_use]
    pub fn refutation_query(&self, definitions: &[String]) -> String {
        format!(
            "{}(assert (not {}))\n(check-sat)\n(get-model)\n",
            self.assumptions(definitions),
            self.conclusion
        )
    }

    /// The script that asks whether any case meets the hypotheses at all.
    fn consistency_query(&self, definitions: &[String]) -> String {
        format!("{}(check-sat)\n", self.assumptions(definitions))
    }

    fn assumptions(&self, definitions: &[String]) -> String {
        let mut script = "(set-logic ALL)\n".to_string();
        for definition in definitions {
            script.push_str(definition);
            script.push('\n');
        }
        for (name, sort) in &self.variables {
            script.push_str(&format!("(declare-const {name} {sort})\n"));
        }
        for hypothesis in &self.hypotheses {
            script.push_str(&format!("(assert {hypothesis})\n"));
        }
        script
    }
}

/// A property, the tables it is about and the obligations that establish it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyTheorem {
    pub theorem_id: String,
    pub property: PolicyProperty,
    /// What a proof establishes, in words.
    pub statement: String,
    /// `define-fun` commands generated from the runtime's tables.
    pub definitions: Vec<String>,
    pub proof_obligations: Vec<ProofObligation>,
    pub verification_status: VerificationStatus,
}

/// Outcome of checking one theorem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    /// Every obligation holds, and each has at least one case.
    Proven,
    /// Z3 found a counterexample.
    Disproven,
    /// Not checked, undecided, or without any case.
    Unknown,
}

/// What Z3 said about one theorem.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub theorem_id: String,
    pub verification_status: VerificationStatus,
    pub proof_time_ms: u64,
    /// The obligation that failed and the values Z3 refuted it with.
    pub counterexample: Option<String>,
    pub verification_metadata: BTreeMap<String, String>,
}

/// Generates the theorems, checks them with Z3 and writes proof bundles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyTheoremEngine {
    /// The loss matrices whose selection must be monotone.
    pub loss_matrices: Vec<LossMatrix>,
    pub labels: LabelTables,
    /// Parent capability to the capabilities delegated from it.
    pub capability_hierarchy: BTreeMap<String, BTreeSet<String>>,
    /// Time limit for each query.
    pub timeout_seconds: u32,
    pub theorems: Vec<PolicyTheorem>,
    pub verification_cache: BTreeMap<String, VerificationResult>,
}

impl PolicyTheoremEngine {
    /// An engine over the tables the runtime ships.
    pub fn new() -> Self {
        Self {
            loss_matrices: vec![
                LossMatrix::balanced(),
                LossMatrix::conservative(),
                LossMatrix::permissive(),
            ],
            labels: LabelTables::of_runtime(),
            capability_hierarchy: BTreeMap::new(),
            timeout_seconds: 30,
            theorems: Vec::new(),
            verification_cache: BTreeMap::new(),
        }
    }

    /// Declare that `children` are delegated from `parent`.
    pub fn add_capability_attenuation(&mut self, parent: String, children: BTreeSet<String>) {
        self.capability_hierarchy.insert(parent, children);
    }

    /// Hash of every table the theorems are generated from. A bundle carries
    /// it, so a proof about other tables is recognisable.
    #[must_use]
    pub fn policy_tables_hash(&self) -> String {
        let matrices: Vec<_> = self
            .loss_matrices
            .iter()
            .map(|matrix| matrix.content_hash().to_string())
            .collect();
        let tables = serde_json::json!({
            "actions": ContainmentAction::ALL.map(|action| action.to_string()),
            "labels": self.labels,
            "loss_matrices": matrices,
        });
        format!(
            "sha256:{}",
            sha256_hex(canonicalise_value(&tables).as_bytes())
        )
    }

    /// One theorem per loss matrix.
    ///
    /// # Errors
    /// If a matrix does not price every action in every state exactly once.
    pub fn generate_monotonicity_theorems(&mut self) -> Result<usize, String> {
        let theorems = self
            .loss_matrices
            .iter()
            .map(|matrix| monotonicity_theorem(matrix, &ContainmentAction::ALL))
            .collect::<Result<Vec<_>, _>>()?;
        let count = theorems.len();
        self.theorems.extend(theorems);
        Ok(count)
    }

    /// One theorem per pair of labels where data of the first must not reach a
    /// sink cleared for the second, and one that joins lose nothing.
    pub fn generate_non_interference_theorems(&mut self) -> usize {
        let theorems = non_interference_theorems(&self.labels);
        let count = theorems.len();
        self.theorems.extend(theorems);
        count
    }

    /// One theorem per delegation in the hierarchy.
    pub fn generate_attenuation_theorems(&mut self) -> usize {
        let mut count = 0;
        for (parent, children) in &self.capability_hierarchy {
            for child in children {
                let theorem_id = format!("attenuation_{parent}_{child}").replace(' ', "_");
                let mask = "(_ BitVec 64)".to_string();
                self.theorems.push(PolicyTheorem {
                    property: PolicyProperty::Attenuation,
                    statement: format!(
                        "{child}, the mask of {parent} narrowed by any restriction, permits only \
                         operations that {parent} permits"
                    ),
                    definitions: vec![
                        "(define-fun permits ((held (_ BitVec 64)) (needed (_ BitVec 64))) Bool \
                         (= (bvand held needed) needed))"
                            .to_string(),
                    ],
                    proof_obligations: vec![ProofObligation {
                        obligation_id: theorem_id.clone(),
                        variables: ["parent", "restriction", "child", "operation"]
                            .map(|name| (name.to_string(), mask.clone()))
                            .to_vec(),
                        hypotheses: vec![
                            "(= child (bvand parent restriction))".to_string(),
                            "(permits child operation)".to_string(),
                        ],
                        conclusion: "(permits parent operation)".to_string(),
                    }],
                    theorem_id,
                    verification_status: VerificationStatus::Unknown,
                });
                count += 1;
            }
        }
        count
    }

    /// Check every generated theorem with Z3.
    pub fn verify_all_theorems(&mut self) -> PolicyVerificationResult {
        let mut failed_theorem_ids = Vec::new();
        for theorem in &mut self.theorems {
            let result = verify_theorem(theorem, self.timeout_seconds);
            theorem.verification_status = result.verification_status;
            if result.verification_status != VerificationStatus::Proven {
                failed_theorem_ids.push(theorem.theorem_id.clone());
            }
            self.verification_cache
                .insert(theorem.theorem_id.clone(), result);
        }
        PolicyVerificationResult {
            total_theorems: self.theorems.len(),
            verified_theorems: self.theorems.len() - failed_theorem_ids.len(),
            failed_theorems: failed_theorem_ids.len(),
            failed_theorem_ids,
        }
    }

    /// Write one `<claim_id>.proof.json` per claim in the schema that
    /// `run_fe_claim_016_021_promotion_gate.sh` reads, and next to it, in
    /// `smt2/`, the exact Z3 query of every obligation.
    ///
    /// A claim gets a bundle only if every theorem generated for it was proved
    /// by [`Self::verify_all_theorems`].
    ///
    /// # Errors
    /// If a file cannot be written.
    pub fn emit_proof_bundles(&self, bundle_dir: &Path) -> Result<Vec<EmittedProofBundle>, String> {
        let query_dir = bundle_dir.join("smt2");
        std::fs::create_dir_all(&query_dir)
            .map_err(|e| format!("create_dir_all({}): {e}", query_dir.display()))?;

        let mut by_claim: BTreeMap<&'static str, Vec<&PolicyTheorem>> = BTreeMap::new();
        for theorem in &self.theorems {
            by_claim
                .entry(claim_id_for_property(theorem.property))
                .or_default()
                .push(theorem);
        }

        let mut emitted = Vec::new();
        for (claim_id, theorems) in by_claim {
            if !theorems.iter().all(|theorem| self.is_proven(theorem)) {
                continue;
            }
            for theorem in &theorems {
                for obligation in &theorem.proof_obligations {
                    let path = query_dir.join(format!("{}.smt2", obligation.obligation_id));
                    std::fs::write(&path, obligation.refutation_query(&theorem.definitions))
                        .map_err(|e| format!("write {}: {e}", path.display()))?;
                }
            }
            let bundle = build_proof_bundle_body(claim_id, &theorems, self);
            emitted.push(write_proof_bundle(&bundle, bundle_dir)?);
        }
        Ok(emitted)
    }

    /// Whether Z3 proved this theorem, rather than a caller having said so.
    fn is_proven(&self, theorem: &PolicyTheorem) -> bool {
        theorem.verification_status == VerificationStatus::Proven
            && self
                .verification_cache
                .get(&theorem.theorem_id)
                .is_some_and(|result| {
                    result.verification_status == VerificationStatus::Proven
                        && result.verification_metadata.contains_key("solver_version")
                })
    }
}

/// An SMT real literal.
fn real(value: i64) -> String {
    if value < 0 {
        format!("(- {}.0)", value.unsigned_abs())
    } else {
        format!("{value}.0")
    }
}

/// Selection takes the least expected loss, ties to the weaker action, among the
/// actions no guardrail blocks. Two posteriors have the same `Unknown` mass and
/// the second has no more `Benign` and no less `Malicious` mass. That covers
/// every shift towards more risk, whatever its size, and all real-valued
/// posteriors, so also the integer ones the runtime uses.
///
/// `order` lists the actions from weakest to strongest.
fn monotonicity_theorem(
    matrix: &LossMatrix,
    order: &[ContainmentAction; 6],
) -> Result<PolicyTheorem, String> {
    if !matrix.is_complete() {
        return Err(format!("loss matrix `{}` is incomplete", matrix.matrix_id));
    }
    const MASS: [(&str, RiskState); 4] = [
        ("b", RiskState::Benign),
        ("a", RiskState::Anomalous),
        ("m", RiskState::Malicious),
        ("u", RiskState::Unknown),
    ];
    let blocked: Vec<String> = (0..order.len()).map(|i| format!("blocked{i}")).collect();
    let mut definitions = Vec::new();
    for (index, action) in order.iter().enumerate() {
        let terms: Vec<String> = MASS
            .iter()
            .map(|(mass, state)| format!("(* {} {mass})", real(matrix.loss(*action, *state))))
            .collect();
        definitions.push(format!(
            "(define-fun loss{index} ((b Real) (a Real) (m Real) (u Real)) Real (+ {}))",
            terms.join(" ")
        ));
    }
    let blocked_parameters: Vec<String> = blocked
        .iter()
        .map(|name| format!("({name} Bool)"))
        .collect();
    for index in 0..order.len() {
        let mut conditions = vec![format!("(not {})", blocked[index])];
        for other in (0..order.len()).filter(|other| *other != index) {
            let beats = if other < index { "<" } else { "<=" };
            conditions.push(format!(
                "(or {} ({beats} (loss{index} b a m u) (loss{other} b a m u)))",
                blocked[other]
            ));
        }
        definitions.push(format!(
            "(define-fun selects{index} ((b Real) (a Real) (m Real) (u Real) {}) Bool (and {}))",
            blocked_parameters.join(" "),
            conditions.join(" ")
        ));
    }

    let mut weaker = Vec::new();
    for before in 0..order.len() {
        for after in 0..before {
            let all_blocked = blocked.join(" ");
            weaker.push(format!(
                "(and (selects{before} b1 a1 m1 u {all_blocked}) \
                 (selects{after} b2 a2 m2 u {all_blocked}))"
            ));
        }
    }
    let masses = ["b1", "a1", "m1", "b2", "a2", "m2", "u"];
    let mut variables: Vec<(String, String)> = masses
        .iter()
        .map(|name| ((*name).to_string(), "Real".to_string()))
        .collect();
    variables.extend(
        blocked
            .iter()
            .map(|name| (name.clone(), "Bool".to_string())),
    );
    let mut hypotheses: Vec<String> = masses
        .iter()
        .map(|mass| format!("(<= 0.0 {mass})"))
        .collect();
    hypotheses.extend([
        "(= (+ b1 a1 m1 u) 1.0)".to_string(),
        "(= (+ b2 a2 m2 u) 1.0)".to_string(),
        "(<= b2 b1)".to_string(),
        "(<= m1 m2)".to_string(),
    ]);

    let theorem_id = format!("monotonicity_{}", matrix.matrix_id);
    Ok(PolicyTheorem {
        property: PolicyProperty::Monotonicity,
        statement: format!(
            "with loss matrix {}, moving posterior mass towards malicious at a fixed unknown mass \
             never selects a weaker action, whichever actions are blocked",
            matrix.matrix_id
        ),
        definitions,
        proof_obligations: vec![ProofObligation {
            obligation_id: theorem_id.clone(),
            variables,
            hypotheses,
            conclusion: format!("(not (or {}))", weaker.join(" ")),
        }],
        theorem_id,
        verification_status: VerificationStatus::Unknown,
    })
}

fn non_interference_theorems(labels: &LabelTables) -> Vec<PolicyTheorem> {
    let int = |name: &str| (name.to_string(), "Int".to_string());
    let theorem = |theorem_id: String, statement: String, obligations| PolicyTheorem {
        theorem_id,
        property: PolicyProperty::NonInterference,
        statement,
        definitions: labels.definitions(),
        proof_obligations: obligations,
        verification_status: VerificationStatus::Unknown,
    };
    let mut theorems = Vec::new();
    // Labels are listed from lowest to highest, which the pairs rely on and the
    // proofs check: a table in another order fails here.
    for low in 0..labels.names.len() {
        for high in low + 1..labels.names.len() {
            let (low_name, high_name) = (&labels.names[low], &labels.names[high]);
            let theorem_id = format!("noninterference_{low_name}_{high_name}");
            theorems.push(theorem(
                theorem_id.clone(),
                format!(
                    "{high_name} data joined with anything never flows to a sink cleared for \
                     {low_name}"
                ),
                vec![ProofObligation {
                    obligation_id: theorem_id,
                    variables: vec![int("other")],
                    hypotheses: vec![labels.is_label("other")],
                    conclusion: format!(
                        "(not (or (flows (join {high} other) {low}) (flows (join other {high}) \
                         {low})))"
                    ),
                }],
            ));
        }
    }
    let any = |mut extra: Vec<String>| {
        let mut hypotheses: Vec<String> = ["x", "y", "sink"]
            .map(|name| labels.is_label(name))
            .to_vec();
        hypotheses.append(&mut extra);
        hypotheses
    };
    let variables = vec![int("x"), int("y"), int("sink")];
    theorems.push(theorem(
        "noninterference_join_is_exact".to_string(),
        "joined data may flow to a sink exactly when each part may".to_string(),
        vec![
            ProofObligation {
                obligation_id: "noninterference_join_keeps_every_restriction".to_string(),
                variables: variables.clone(),
                hypotheses: any(vec!["(flows (join x y) sink)".to_string()]),
                conclusion: "(and (flows x sink) (flows y sink))".to_string(),
            },
            ProofObligation {
                obligation_id: "noninterference_join_adds_no_restriction".to_string(),
                variables,
                hypotheses: any(vec![
                    "(flows x sink)".to_string(),
                    "(flows y sink)".to_string(),
                ]),
                conclusion: "(flows (join x y) sink)".to_string(),
            },
        ],
    ));
    theorems
}

/// Prove or refute one theorem. Anything short of `unsat` for every obligation,
/// each with satisfiable hypotheses, is not a proof.
fn verify_theorem(theorem: &PolicyTheorem, timeout_seconds: u32) -> VerificationResult {
    let start = std::time::Instant::now();
    let mut metadata = BTreeMap::from([(
        "obligations".to_string(),
        theorem.proof_obligations.len().to_string(),
    )]);
    let (verification_status, counterexample) =
        match check_obligations(theorem, timeout_seconds, &mut metadata) {
            Ok(None) => (VerificationStatus::Proven, None),
            Ok(Some(counterexample)) => (VerificationStatus::Disproven, Some(counterexample)),
            Err(reason) => {
                metadata.insert("not_proven_because".to_string(), reason);
                (VerificationStatus::Unknown, None)
            }
        };
    VerificationResult {
        theorem_id: theorem.theorem_id.clone(),
        verification_status,
        proof_time_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        counterexample,
        verification_metadata: metadata,
    }
}

/// `Ok(None)` if every obligation holds, `Ok(Some(_))` with the first
/// counterexample, or why there is no answer.
fn check_obligations(
    theorem: &PolicyTheorem,
    timeout_seconds: u32,
    metadata: &mut BTreeMap<String, String>,
) -> Result<Option<String>, String> {
    if theorem.proof_obligations.is_empty() {
        return Err("the theorem has no obligations".to_string());
    }
    if let Some(command) = theorem
        .definitions
        .iter()
        .find(|command| !command.starts_with("(define-fun "))
    {
        return Err(format!("`{command}` is not a definition"));
    }
    metadata.insert("solver_version".to_string(), z3_tool_version()?);
    for obligation in &theorem.proof_obligations {
        let id = &obligation.obligation_id;
        match invoke_z3(
            &obligation.consistency_query(&theorem.definitions),
            timeout_seconds,
        )? {
            Z3Outcome::Sat { .. } => {}
            Z3Outcome::Unsat => return Err(format!("no case meets the hypotheses of `{id}`")),
            Z3Outcome::Unknown { .. } => {
                return Err(format!("Z3 cannot tell whether `{id}` has any case"));
            }
        }
        let verdict = match invoke_z3(
            &obligation.refutation_query(&theorem.definitions),
            timeout_seconds,
        )? {
            Z3Outcome::Unsat => "unsat",
            Z3Outcome::Sat { model } => {
                metadata.insert(format!("z3:{id}"), "sat".to_string());
                return Ok(Some(format!("{id}: {}", model.unwrap_or_default())));
            }
            Z3Outcome::Unknown { reason } => {
                return Err(format!(
                    "Z3 did not decide `{id}`: {}",
                    reason.unwrap_or_else(|| "no reason given".to_string())
                ));
            }
        };
        metadata.insert(format!("z3:{id}"), verdict.to_string());
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Z3 invocation helper (bd-cixqu.7.17)
// ---------------------------------------------------------------------------

/// Outcome of a single Z3 `check-sat` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Z3Outcome {
    /// `unsat` — assertion set is contradictory; for the negate-and-check
    /// pattern this means the original obligation is valid.
    Unsat,
    /// `sat` — a model satisfies the assertion set. For the negate-and-check
    /// pattern this is a counterexample to the original obligation.
    Sat {
        /// Raw `(get-model)` block emitted by Z3, when available.
        model: Option<String>,
    },
    /// `unknown` — Z3 reports it could not decide (incomplete theory,
    /// quantifier instantiation gave up, etc.).
    Unknown {
        /// `(get-info :reason-unknown)` text, when Z3 supplies one.
        reason: Option<String>,
    },
}

/// Spawn `z3 -smt2 -in -t:<timeout-ms>` and pipe `smt_input` into stdin.
///
/// Returns an [`Err`] only when the subprocess itself fails to spawn, exits
/// with a non-zero status that isn't a normal solver outcome, or produces
/// stdout that contains neither `sat`, `unsat`, nor `unknown` — i.e. Z3
/// itself is missing or broken. A solver-level "no answer" is encoded as
/// `Ok(Z3Outcome::Unknown { .. })` so callers can downgrade the verification
/// status rather than aborting.
///
/// Requires the `z3` binary on `$PATH`; install with `apt install z3` (Debian
/// / Ubuntu) or your distro's equivalent.
pub fn invoke_z3(smt_input: &str, timeout_seconds: u32) -> Result<Z3Outcome, String> {
    let timeout_ms = (timeout_seconds as u64).saturating_mul(1_000);
    let timeout_arg = format!("-t:{}", timeout_ms);

    let mut child = Command::new("z3")
        .arg("-smt2")
        .arg("-in")
        .arg(timeout_arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn z3 (is it on $PATH?): {e}"))?;

    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "z3 stdin not captured".to_string())?;
        stdin
            .write_all(smt_input.as_bytes())
            .map_err(|e| format!("write to z3 stdin: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("z3 wait: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    // Take the FIRST verdict line so a follow-up (get-model) block doesn't
    // confuse the parser.
    let verdict = stdout
        .lines()
        .map(str::trim)
        .find(|l| matches!(*l, "sat" | "unsat" | "unknown"))
        .map(str::to_string);

    match verdict.as_deref() {
        Some("unsat") => Ok(Z3Outcome::Unsat),
        Some("sat") => {
            // Everything after the verdict line is the (get-model) output, if
            // (get-model) was requested. Capture it verbatim.
            let model_start = stdout.find("sat").map(|i| i + 3);
            let model = model_start
                .map(|i| stdout[i..].trim().to_string())
                .filter(|m| !m.is_empty());
            Ok(Z3Outcome::Sat { model })
        }
        Some("unknown") => {
            // Z3 emits `(:reason-unknown <text>)` when (get-info :reason-unknown)
            // is requested; we don't always ask, so just return any context.
            let reason = stdout
                .lines()
                .find(|l| l.contains(":reason-unknown"))
                .map(|l| l.trim().to_string());
            Ok(Z3Outcome::Unknown { reason })
        }
        _ => Err(format!(
            "z3 returned no decidable verdict (status={}): stdout={:?} stderr={:?}",
            output
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "<no-exit>".to_string()),
            stdout,
            stderr
        )),
    }
}

pub fn z3_tool_version() -> Result<String, String> {
    let output = Command::new("z3")
        .arg("--version")
        .output()
        .map_err(|e| format!("failed to query z3 version: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "z3 --version exited with status {}",
            output
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "<no-exit>".to_string())
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stdout.is_empty() {
        Ok(stderr)
    } else {
        Ok(stdout)
    }
}

// ---------------------------------------------------------------------------
// Proof bundle emission (bd-cixqu.7.17)
// ---------------------------------------------------------------------------

/// The Track-G claim that a property is evidence for.
#[must_use]
pub fn claim_id_for_property(property: PolicyProperty) -> &'static str {
    match property {
        PolicyProperty::Monotonicity | PolicyProperty::Attenuation => "FE-CLAIM-018",
        PolicyProperty::NonInterference => "FE-CLAIM-021",
    }
}

/// Returned by [`PolicyTheoremEngine::emit_proof_bundles`] and
/// [`write_proof_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedProofBundle {
    pub claim_id: String,
    pub path: PathBuf,
    pub theorem_count: usize,
}

/// Write a single [`ProofBundleBody`] to `bundle_dir/<claim_id>.proof.json`,
/// computing and embedding `content_hash` under the same canonical-body scheme
/// the gate script recomputes (`sha256(json.dumps(body, sort_keys=True,
/// separators=(',', ':')))`).
///
/// Callers outside of the theorem-engine path (e.g. the translation-validation
/// proof carrier emitting an FE-CLAIM-017 witness, bd-cixqu.7.17.4) use this
/// helper so the on-disk encoding stays byte-identical to the theorem-engine
/// emissions.
pub fn write_proof_bundle(
    body: &ProofBundleBody,
    bundle_dir: &Path,
) -> Result<EmittedProofBundle, String> {
    std::fs::create_dir_all(bundle_dir)
        .map_err(|e| format!("create_dir_all({}): {e}", bundle_dir.display()))?;

    let proof_path = bundle_dir.join(format!("{}.proof.json", body.claim_id));
    let mut value =
        serde_json::to_value(body).map_err(|e| format!("serialize {} body: {e}", body.claim_id))?;
    let content_hash = canonical_body_hash(&value)?;
    if let serde_json::Value::Object(ref mut map) = value {
        map.insert(
            "content_hash".to_string(),
            serde_json::Value::String(content_hash),
        );
    }
    let json = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("serialize {} bundle: {e}", body.claim_id))?;
    std::fs::write(&proof_path, format!("{json}\n"))
        .map_err(|e| format!("write {}: {e}", proof_path.display()))?;
    Ok(EmittedProofBundle {
        claim_id: body.claim_id.clone(),
        path: proof_path,
        theorem_count: body.theorem_ids.len(),
    })
}

/// Body of `<claim_id>.proof.json` — the schema consumed by
/// `run_fe_claim_016_021_promotion_gate.sh`. `content_hash` is intentionally
/// omitted here and added at write time so the canonical-body hash matches
/// the gate's recompute.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofBundleBody {
    pub schema_version: String,
    pub claim_id: String,
    pub track: String,
    pub proof_kind: String,
    pub verdict: String,
    pub generated_utc: String,
    pub source_module: String,
    pub producer_tool: String,
    pub producer_version: String,
    pub timeout_policy: String,
    pub timeout_seconds: u32,
    pub theorem_count: usize,
    pub theorem_ids: Vec<String>,
    /// What the theorems say, in the order of `theorem_ids`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<String>,
    /// [`PolicyTheoremEngine::policy_tables_hash`] of the tables they are about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_tables_hash: Option<String>,
}

fn build_proof_bundle_body(
    claim_id: &str,
    theorems: &[&PolicyTheorem],
    engine: &PolicyTheoremEngine,
) -> ProofBundleBody {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let solver_versions: BTreeSet<&str> = theorems
        .iter()
        .filter_map(|theorem| engine.verification_cache.get(&theorem.theorem_id))
        .filter_map(|result| result.verification_metadata.get("solver_version"))
        .map(String::as_str)
        .collect();

    ProofBundleBody {
        schema_version: "franken-engine.theorem-backed-compiler.proof.v1".to_string(),
        claim_id: claim_id.to_string(),
        track: "track-g".to_string(),
        proof_kind: "smt-z3".to_string(),
        verdict: "proven".to_string(),
        generated_utc: format_utc_iso8601(secs),
        source_module: "frankenengine_engine::policy_theorem_engine".to_string(),
        producer_tool: "z3".to_string(),
        producer_version: solver_versions.into_iter().collect::<Vec<_>>().join("; "),
        timeout_policy: format!(
            "per-obligation z3 -t:{}ms",
            u64::from(engine.timeout_seconds).saturating_mul(1_000)
        ),
        timeout_seconds: engine.timeout_seconds,
        theorem_count: theorems.len(),
        theorem_ids: theorems.iter().map(|t| t.theorem_id.clone()).collect(),
        statements: theorems.iter().map(|t| t.statement.clone()).collect(),
        policy_tables_hash: Some(engine.policy_tables_hash()),
    }
}

/// Format a unix-second timestamp as a compact UTC ISO-8601 string
/// (`YYYY-MM-DDThh:mm:ssZ`) without pulling in `chrono`.
fn format_utc_iso8601(unix_seconds: u64) -> String {
    // days since 1970-01-01.
    let days = (unix_seconds / 86_400) as i64;
    let sod = (unix_seconds % 86_400) as u32; // seconds of day
    let hh = sod / 3_600;
    let mm = (sod % 3_600) / 60;
    let ss = sod % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Howard Hinnant's days-from-1970-01-01 → (year, month, day) algorithm.
/// Robust for the practical range we care about (post-1970, pre-9999).
fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 {
        z / 146_097
    } else {
        (z - 146_096) / 146_097
    };
    let doe = (z - era * 146_097) as u64; // [0, 146097)
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (y + if month <= 2 { 1 } else { 0 }) as i32;
    (year, month, day)
}

/// Canonical hash of the proof body, matching the gate script's recompute:
/// `sha256(json.dumps(body, sort_keys=True, separators=(',', ':')))`.
///
/// Exposed so callers in sibling modules (e.g. the translation-validation
/// proof carrier emitting an FE-CLAIM-017 witness, bd-cixqu.7.17.4) can verify
/// in tests that a serialized bundle they emit re-hashes to the embedded
/// `content_hash` — the same check the gate script performs.
pub fn canonical_body_hash(value: &serde_json::Value) -> Result<String, String> {
    let mut without_hash = value.clone();
    if let serde_json::Value::Object(ref mut map) = without_hash {
        map.remove("content_hash");
    }
    let canonical = canonicalise_value(&without_hash);
    let digest = sha256_hex(canonical.as_bytes());
    Ok(format!("sha256:{digest}"))
}

/// Mirror python's `json.dumps(obj, sort_keys=True, separators=(',', ':'))`
/// closely enough that the gate's recompute matches byte-for-byte for the
/// schema we emit (flat strings, numbers, bools, arrays of strings).
fn canonicalise_value(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => python_json_string(s),
        serde_json::Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonicalise_value).collect();
            format!("[{}]", inner.join(","))
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let inner: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", python_json_string(k), canonicalise_value(&map[*k])))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

/// Match python's `json.dumps` default string escaping: backslash, quote,
/// control chars, and non-ASCII via `\uXXXX`. The proof bundle only emits
/// ASCII so this is conservative; we keep the escape path for safety.
fn python_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    // surrogate pair
                    let adjusted = cp - 0x10000;
                    let high = 0xd800 + (adjusted >> 10);
                    let low = 0xdc00 + (adjusted & 0x3ff);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", high, low));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Pure-Rust SHA-256 (no extra dependency) — gives the canonical-body hash
/// that the gate's python computes.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn sha256_digest(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let mj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(mj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl Default for PolicyTheoremEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of policy verification across all theorems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerificationResult {
    pub total_theorems: usize,
    pub verified_theorems: usize,
    pub failed_theorems: usize,
    pub failed_theorem_ids: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expected_loss_selector::LossEntry;

    fn z3_is_available() -> bool {
        let available = z3_tool_version().is_ok();
        if !available {
            eprintln!("z3 is not on PATH: this test checked nothing");
        }
        available
    }

    /// The runtime's tables with one delegation, all three families generated.
    fn generated() -> PolicyTheoremEngine {
        let mut engine = PolicyTheoremEngine::new();
        engine
            .add_capability_attenuation("Admin".to_string(), BTreeSet::from(["Read".to_string()]));
        assert_eq!(engine.generate_monotonicity_theorems(), Ok(3));
        // Ten ordered pairs of five labels, and the join itself.
        assert_eq!(engine.generate_non_interference_theorems(), 11);
        assert_eq!(engine.generate_attenuation_theorems(), 1);
        engine
    }

    fn check(theorem: &PolicyTheorem) -> VerificationResult {
        verify_theorem(theorem, 30)
    }

    /// The matrix with its entries edited as JSON: a table read from a file is
    /// the only one that can be incomplete.
    fn with_entries(matrix: &LossMatrix, edit: impl FnOnce(&mut Vec<LossEntry>)) -> LossMatrix {
        let mut json = serde_json::to_value(matrix).unwrap();
        let mut entries = serde_json::from_value(json["entries"].take()).unwrap();
        edit(&mut entries);
        json["entries"] = serde_json::to_value(entries).unwrap();
        serde_json::from_value(json).unwrap()
    }

    fn with_loss(
        matrix: LossMatrix,
        action: ContainmentAction,
        state: RiskState,
        loss_millionths: i64,
    ) -> LossMatrix {
        with_entries(&matrix, |entries| {
            for entry in entries {
                if entry.action == action && entry.state == state {
                    entry.loss_millionths = loss_millionths;
                }
            }
        })
    }

    #[test]
    fn every_shipped_table_is_proved() {
        if !z3_is_available() {
            return;
        }
        let mut engine = generated();
        let report = engine.verify_all_theorems();
        assert_eq!(report.failed_theorem_ids, Vec::<String>::new());
        assert_eq!(report.verified_theorems, 15);
        for matrix in &engine.loss_matrices {
            assert_eq!(matrix.monotonicity_gap(), None, "{}", matrix.matrix_id);
        }
    }

    /// No script asserts anything except the hypotheses of its obligation and
    /// the negated conclusion, and no hypothesis restates the conclusion.
    #[test]
    fn no_proof_assumes_its_conclusion() {
        let normal = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        for theorem in &generated().theorems {
            for command in &theorem.definitions {
                assert!(command.starts_with("(define-fun "), "{command}");
                assert!(!command.contains("(assert"), "{command}");
            }
            for obligation in &theorem.proof_obligations {
                let script = obligation.refutation_query(&theorem.definitions);
                let asserted = script.lines().filter(|line| line.starts_with("(assert "));
                assert_eq!(asserted.count(), obligation.hypotheses.len() + 1);
                for hypothesis in &obligation.hypotheses {
                    assert_ne!(normal(hypothesis), normal(&obligation.conclusion));
                }
            }
        }
    }

    #[test]
    fn a_loss_that_breaks_monotonicity_is_refuted_with_a_posterior() {
        // The values shipped until kbhh6.61.
        for (matrix, loss) in [
            (LossMatrix::balanced(), 2_000_000),
            (LossMatrix::conservative(), 1_800_000),
        ] {
            let broken = with_loss(
                matrix,
                ContainmentAction::Quarantine,
                RiskState::Anomalous,
                loss,
            );
            assert!(broken.monotonicity_gap().is_some());
            if !z3_is_available() {
                return;
            }
            let theorem = monotonicity_theorem(&broken, &ContainmentAction::ALL).unwrap();
            let result = check(&theorem);
            assert_eq!(result.verification_status, VerificationStatus::Disproven);
            let model = result.counterexample.unwrap();
            assert!(model.contains("define-fun m1 () Real"), "{model}");
        }
    }

    #[test]
    fn a_swapped_action_order_is_refuted() {
        if !z3_is_available() {
            return;
        }
        let mut order = ContainmentAction::ALL;
        order.swap(1, 3);
        let theorem = monotonicity_theorem(&LossMatrix::balanced(), &order).unwrap();
        assert_eq!(
            check(&theorem).verification_status,
            VerificationStatus::Disproven
        );
    }

    #[test]
    fn a_join_or_flow_check_that_loses_a_label_is_refuted() {
        if !z3_is_available() {
            return;
        }
        let refuted = |labels: &LabelTables| {
            non_interference_theorems(labels)
                .iter()
                .filter(|theorem| {
                    check(theorem).verification_status == VerificationStatus::Disproven
                })
                .map(|theorem| theorem.theorem_id.clone())
                .collect::<Vec<_>>()
        };
        let mut forgetful_join = LabelTables::of_runtime();
        forgetful_join.join[0][3] = 0;
        let found = refuted(&forgetful_join);
        assert!(
            found.contains(&"noninterference_public_secret".to_string()),
            "{found:?}"
        );
        let mut open_sink = LabelTables::of_runtime();
        open_sink.flows[4][1] = true;
        let found = refuted(&open_sink);
        assert!(
            found.contains(&"noninterference_internal_top_secret".to_string()),
            "{found:?}"
        );
        let mut strict_join = LabelTables::of_runtime();
        strict_join.join[0][0] = 1;
        assert_eq!(
            refuted(&strict_join),
            vec!["noninterference_join_is_exact".to_string()]
        );
    }

    #[test]
    fn an_obligation_without_a_case_is_not_a_proof() {
        if !z3_is_available() {
            return;
        }
        let mut theorem = generated().theorems.remove(0);
        theorem.proof_obligations[0]
            .hypotheses
            .push("(< u 0.0)".to_string());
        let result = check(&theorem);
        assert_eq!(result.verification_status, VerificationStatus::Unknown);
        assert!(
            result.verification_metadata["not_proven_because"].contains("no case meets"),
            "{result:?}"
        );
    }

    #[test]
    fn an_assertion_among_the_definitions_or_no_obligation_is_not_a_proof() {
        let mut assumed = generated().theorems.remove(0);
        assumed.definitions.push("(assert false)".to_string());
        assert_eq!(
            check(&assumed).verification_status,
            VerificationStatus::Unknown
        );
        let mut empty = generated().theorems.remove(0);
        empty.proof_obligations.clear();
        assert_eq!(
            check(&empty).verification_status,
            VerificationStatus::Unknown
        );
    }

    #[test]
    fn an_incomplete_loss_matrix_has_no_theorem() {
        let mut engine = PolicyTheoremEngine::new();
        engine.loss_matrices[1] = with_entries(&engine.loss_matrices[1], |entries| {
            entries.pop();
        });
        assert!(engine.generate_monotonicity_theorems().is_err());
        assert!(engine.theorems.is_empty());
    }

    #[test]
    fn the_tables_hash_changes_with_any_entry() {
        let engine = PolicyTheoremEngine::new();
        let hash = engine.policy_tables_hash();
        assert_eq!(hash, PolicyTheoremEngine::new().policy_tables_hash());
        let mut priced = engine.clone();
        priced.loss_matrices[2] = with_entries(&priced.loss_matrices[2], |entries| {
            entries[7].loss_millionths += 1;
        });
        assert_ne!(hash, priced.policy_tables_hash());
        let mut relabelled = engine;
        relabelled.labels.flows[1][0] = true;
        assert_ne!(hash, relabelled.policy_tables_hash());
    }

    #[test]
    fn bundles_need_a_solver_run_and_every_theorem_of_the_claim() {
        let directory = tempfile::tempdir().unwrap();
        let mut engine = generated();
        for theorem in &mut engine.theorems {
            theorem.verification_status = VerificationStatus::Proven;
        }
        assert_eq!(engine.emit_proof_bundles(directory.path()), Ok(Vec::new()));

        if !z3_is_available() {
            return;
        }
        let mut engine = generated();
        // One refuted theorem withholds the whole claim, and only that claim.
        engine.theorems[0].proof_obligations[0].conclusion = "false".to_string();
        assert_eq!(engine.verify_all_theorems().failed_theorems, 1);
        let emitted = engine.emit_proof_bundles(directory.path()).unwrap();
        let claims: Vec<_> = emitted.iter().map(|bundle| &bundle.claim_id).collect();
        assert_eq!(claims, ["FE-CLAIM-021"]);
    }

    #[test]
    fn emitted_bundles_meet_the_gate_and_carry_their_queries() {
        if !z3_is_available() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let mut engine = generated();
        engine.verify_all_theorems();
        let emitted = engine.emit_proof_bundles(directory.path()).unwrap();
        let claims: Vec<_> = emitted.iter().map(|bundle| &bundle.claim_id).collect();
        assert_eq!(claims, ["FE-CLAIM-018", "FE-CLAIM-021"]);
        for bundle in &emitted {
            let raw = std::fs::read_to_string(&bundle.path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(
                parsed["schema_version"],
                "franken-engine.theorem-backed-compiler.proof.v1"
            );
            assert_eq!(parsed["verdict"], "proven");
            assert_eq!(parsed["producer_version"], z3_tool_version().unwrap());
            assert_eq!(parsed["policy_tables_hash"], engine.policy_tables_hash());
            assert_eq!(
                parsed["theorem_count"].as_u64(),
                u64::try_from(bundle.theorem_count).ok()
            );
            assert_eq!(
                parsed["statements"].as_array().unwrap().len(),
                bundle.theorem_count
            );
            // The gate refuses bodies with these fragments and recomputes the hash.
            for fragment in [
                "simulate",
                "placeholder",
                "mockcertificate",
                "selftest-fixture",
            ] {
                assert!(!raw.to_lowercase().contains(fragment), "{fragment}: {raw}");
            }
            assert_eq!(
                parsed["content_hash"].as_str().unwrap(),
                canonical_body_hash(&parsed).unwrap()
            );
        }
        // Each saved query is the one that was checked.
        let query = std::fs::read_to_string(
            directory
                .path()
                .join("smt2/noninterference_public_secret.smt2"),
        )
        .unwrap();
        assert_eq!(invoke_z3(&query, 30), Ok(Z3Outcome::Unsat));
    }

    #[test]
    fn invoke_z3_reports_unsat_and_sat() {
        if !z3_is_available() {
            return;
        }
        assert_eq!(
            invoke_z3("(assert (not (= 1 1)))\n(check-sat)\n", 5),
            Ok(Z3Outcome::Unsat)
        );
        assert!(matches!(
            invoke_z3(
                "(declare-const p Bool)\n(assert p)\n(check-sat)\n(get-model)\n",
                5
            ),
            Ok(Z3Outcome::Sat { model: Some(_) })
        ));
    }

    #[test]
    fn sha256_matches_known_vector() {
        // "abc" → ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Empty input
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn python_json_string_matches_python_dumps_default() {
        // ASCII path
        assert_eq!(python_json_string("hello"), "\"hello\"");
        // backslash + quote
        assert_eq!(python_json_string("a\\b\"c"), "\"a\\\\b\\\"c\"");
        // control char
        assert_eq!(python_json_string("\n"), "\"\\n\"");
        // Non-ASCII escapes as \uXXXX
        assert_eq!(python_json_string("é"), "\"\\u00e9\"");
    }

    #[test]
    fn format_utc_iso8601_handles_known_epochs() {
        // Unix epoch.
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        // 2020-01-01T00:00:00Z = 1577836800
        assert_eq!(format_utc_iso8601(1_577_836_800), "2020-01-01T00:00:00Z");
        // 2024-02-29T00:00:00Z = 1709164800 (leap-year edge)
        assert_eq!(format_utc_iso8601(1_709_164_800), "2024-02-29T00:00:00Z");
        // 2024-03-01T00:00:00Z = 1709251200 (day after leap day)
        assert_eq!(format_utc_iso8601(1_709_251_200), "2024-03-01T00:00:00Z");
        // 2025-01-01T00:00:00Z = 1735689600
        assert_eq!(format_utc_iso8601(1_735_689_600), "2025-01-01T00:00:00Z");
    }
}
