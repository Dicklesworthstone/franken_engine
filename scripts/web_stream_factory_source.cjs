'use strict';
// Supply the engine's private profile input when exercising the exact Web
// Streams factory on Node primitives. Keep the caller's choice of realm.
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { runInThisContext } = require('node:vm');
const shipped = join(__dirname, '../crates/franken-engine/src/lowering_pipeline/web_stream_module.js');
const major = Number(process.versions.node.split('.')[0]);

function webStreamSource(filename = shipped) {
  const expression = readFileSync(filename, 'utf8');
  return `((__franken_node_major) => (${expression}\n))(() => ${major})`;
}

function createWebStreams(filename = shipped) {
  return runInThisContext(webStreamSource(filename), { filename });
}

module.exports = { createWebStreams, webStreamSource };
