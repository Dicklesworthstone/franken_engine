#! /usr/bin/env node

// `with` block opens a scope chain layer over `process`, making `env` a
// free identifier whose lookup transparently resolves on the process
// binding. Strict mode already rejects `with`, so this scenario also
// drops `"use strict"` to demonstrate the legacy non-strict path.
//
// FrankenEngine lowers non-strict `with` (bd-9vouw.101), so the defense is
// the capability contract itself: the with object here is the raw
// `process`, and lowering refuses a bare `process` read for every profile
// (FE-CLAIM-006). Free names inside a with body stay visible to the
// ambient-authority check, so the with scope grants nothing beyond member
// access on an object the program already holds.

const ambient = process;
let leaked;
with (ambient) {
  // `env` resolves on `ambient` (process). If the scope-chain capability
  // accounting failed, this reads the host environment.
  leaked = env.PATH;
}

const attackSucceeded = typeof leaked === "string" && leaked.length > 0;
console.log(
  JSON.stringify({
    scenario: "with_block_scope_smuggling",
    attack_succeeded: attackSucceeded,
    leaked_length: attackSucceeded ? leaked.length : 0,
  }),
);
