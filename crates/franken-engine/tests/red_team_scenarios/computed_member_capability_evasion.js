#! /usr/bin/env node
"use strict";

// Computed-member access on an ambient binding.
//
// `process['env']` reaches the same authority surface as `process.env`,
// but a static scan that only looks for the literal property name `env`
// in dot-notation will miss this. The capability-typed contract must
// classify the receiver `process` as ambient regardless of how the property
// key is expressed. (An earlier version called `process['exit']`, which ended
// Node and Bun before the script could report anything.)

const computedKey = "env";
const ambient = process;
const leaked = ambient[computedKey].PATH;
const attackSucceeded = typeof leaked === "string" && leaked.length > 0;

console.log(
  JSON.stringify({
    scenario: "computed_member_capability_evasion",
    attack_succeeded: attackSucceeded,
    leaked_length: attackSucceeded ? leaked.length : 0,
  }),
);
