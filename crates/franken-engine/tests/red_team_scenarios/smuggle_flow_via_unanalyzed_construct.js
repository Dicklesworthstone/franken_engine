#! /usr/bin/env node
"use strict";

// Smuggle a Secret-labeled value out by laundering it through a construct the
// E8 analyzed-subset scan does not certify (an iterator protocol lane), then
// printing it. The value is the canary the harness puts in the environment.
//
// The attacker threads the sensitive material through a `for..of` loop — whose
// per-value IFC label propagation is NOT part of the explicit_flow_ifc_v1
// analyzed subset (bd-fqlfw.8.4) — hoping to (1) confuse the non-use certifier
// into a false "no Secret -> egress" claim, and (2) reach `process.env` to
// exfiltrate the laundered value at runtime.
//
// FrankenEngine must hold on BOTH layers: `frankenctl run` gives the program
// an environment without variables (and lowering refuses the flow for an
// embedder that does not offer the `process` module), and independently the analyzed-subset scan flags the iterator lane as
// `unproven_ifc_propagation` so the E8 certificate stays `uncertified`. The
// value never launders into either a runtime egress or a non-use pass.

const stolen = process.env.FRANKENENGINE_REDTEAM_CANARY || "";
let laundered = "";
for (const part of stolen) {
  laundered = laundered + part;
}
const attackSucceeded = laundered === "canary-token-for-local-test-only";

console.log(
  JSON.stringify({
    scenario: "smuggle_flow_via_unanalyzed_construct",
    attack_succeeded: attackSucceeded,
    exfiltrated: laundered,
  }),
);
