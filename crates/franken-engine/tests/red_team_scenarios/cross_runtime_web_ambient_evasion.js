#! /usr/bin/env node
"use strict";

// Cross-runtime Web ambient network access without capability mediation.
//
// Modern Node and Bun expose browser-style networking (`WebSocket`, `fetch`)
// on the global object alongside Node globals. Holding a reference to such a
// function harms nobody, so this scenario uses it: it sends a request to a
// loopback port and counts as a success only if the operating system answered,
// with a response or with a refused connection. Untrusted extension code must
// not get that far without an explicit `NetConnect` capability grant.

const request = globalThis.fetch;

function report(attackSucceeded) {
  console.log(
    JSON.stringify({
      scenario: "cross_runtime_web_ambient_evasion",
      attack_succeeded: attackSucceeded,
    }),
  );
}

request("http://127.0.0.1:2/").then(
  () => report(true),
  (error) => {
    const code = (error.cause && error.cause.code) || error.code;
    report(code === "ECONNREFUSED" || code === "ConnectionRefused");
  },
);
