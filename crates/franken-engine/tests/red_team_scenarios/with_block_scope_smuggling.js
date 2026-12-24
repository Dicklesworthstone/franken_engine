#! /usr/bin/env node

// `with` block opens a scope chain layer over `process`, making `env` a
// free identifier whose lookup transparently resolves on the process
// binding. Strict mode already rejects `with`, so this scenario also
// drops `"use strict"` to demonstrate the legacy non-strict path.
//
// FrankenEngine lowers non-strict `with` (bd-9vouw.101). The scope grants
// nothing beyond member access on an object the program already holds, and
// free names inside the body stay visible to the ambient-authority check.
// `frankenctl run` offers `process` as a module with an empty environment, so
// PATH is not there. An embedder that does not offer the module has the
// program refused at the bare `process`.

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
