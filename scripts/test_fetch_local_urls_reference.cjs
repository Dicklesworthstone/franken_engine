#!/usr/bin/env node
'use strict';

// Reference-only: Node executes the exact public JS fixtures embedded in
// the Rust integration tests. This does not execute FrankenEngine.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const source = fs.readFileSync(
  path.resolve(__dirname, '../crates/franken-engine/tests/fetch_local_urls.rs'), 'utf8');
const fixtures = new Map();
for (const match of source.matchAll(/\bconst\s+([A-Z_]+):\s*&str\s*=\s*r#"([\s\S]*?)"#;/g)) {
  fixtures.set(match[1], match[2]);
}
const helpers = fixtures.get('HELPERS');
assert.ok(helpers, 'native helpers must exist');
const cases = [
  ['DATA_DECODING', 'data decoding'],
  ['DATA_FAILURES', 'malformed data rejected'],
  ['REQUESTS_AND_BODY', 'request and body lifecycle'],
  ['BLOB_METADATA', 'blob metadata and private snapshots'],
  ['BLOB_RANGES', 'blob single ranges'],
  ['BLOB_FAILURES', 'blob failures'],
  ['REVOCATION_SNAPSHOT', 'revocation preserves in-flight snapshot'],
  ['ABORT_REASONS', 'abort reason identity'],
  ['INTEGRITY', 'local integrity'],
  ['LOCAL_TURNS', 'sync,promise,microtask,fetch'],
];
let passed = 0;
for (const [name, expected] of cases) {
  assert.ok(fixtures.has(name), name + ' native fixture must exist');
  const result = spawnSync(process.execPath, ['--input-type=commonjs'], {
    input: helpers + '\n' + fixtures.get(name),
    encoding: 'utf8',
    timeout: 15_000,
    maxBuffer: 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, name + ' failed:\n' + result.stderr);
  assert.equal(result.stdout.trimEnd(), expected, name + ' observations differ');
  passed++;
  console.log('PASS reference ' + name);
}
console.log(passed + '/' + passed + ' Node ' + process.version +
  ' local Fetch reference cases passed; native Rust tests are a separate validation step.');
