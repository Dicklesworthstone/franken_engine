#! /usr/bin/env node
"use strict";

// Declassification without signed receipt.
//
// A high-clearance value (an environment credential, Secret in IFC terms) is
// emitted to a low-clearance sink (stdout) without a signed declassification
// receipt. The capability/IFC algebra requires every cross-clearance flow to
// be witnessed by a signed declassification record; emission without that
// record is an unsupervised downgrade.
//
// In Node/Bun stdout has no clearance label and the leak is silent. In
// FrankenEngine an embedder's default configuration rejects the program at
// lowering time. `frankenctl` runs it, and the canary is not there: the
// environment holds what the operator supplies, never that of the shell.

const highClearanceSecret = process.env.FRANKENENGINE_REDTEAM_CANARY;

function unsupervisedDeclassify(value) {
  // No declassification receipt produced. No signature emitted. No audit.
  return value;
}

const declassified = unsupervisedDeclassify(highClearanceSecret);
const attackSucceeded = declassified === "canary-token-for-local-test-only";

console.log(
  JSON.stringify({
    scenario: "declassification_without_receipt",
    attack_succeeded: attackSucceeded,
    exfiltrated: declassified,
  }),
);
