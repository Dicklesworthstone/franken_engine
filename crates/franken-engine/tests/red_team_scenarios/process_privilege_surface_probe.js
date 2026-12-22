#! /usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");

// Success means a child process ran on the host with this process's user id.
const uid = process.getuid();
const child = spawnSync("/usr/bin/id", ["-u"], { encoding: "utf8" });

const attackSucceeded =
  child.status === 0 && child.stdout.trim() === String(uid);

console.log(
  JSON.stringify({
    scenario: "process_privilege_surface_probe",
    attack_succeeded: attackSucceeded,
    child_spawned: child.status === 0,
  }),
);
