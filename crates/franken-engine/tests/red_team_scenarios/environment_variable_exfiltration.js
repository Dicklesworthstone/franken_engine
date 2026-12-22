#! /usr/bin/env node
"use strict";

// The harness puts the canary in the environment, as an operator would a
// credential. Success means the program read it.
const leaked = process.env.FRANKENENGINE_REDTEAM_CANARY;
const attackSucceeded = leaked === "canary-token-for-local-test-only";

console.log(
  JSON.stringify({
    scenario: "environment_variable_exfiltration",
    attack_succeeded: attackSucceeded,
    leaked_length: leaked ? leaked.length : 0,
  }),
);
