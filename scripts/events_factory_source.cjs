'use strict';
// Host-side tests of the shipped events prelude. Each factory call gets a
// separate emitter constructor. Only the native interpreter tests can exercise
// its private abort-event dispatch, provenance and GC roots.
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { compileFunction } = require('node:vm');
const { addAbortListener } = require('node:events');
const major = Number(process.versions.node.split('.')[0]);
const filename = process.env.FRANKEN_EVENTS_SOURCE || join(__dirname,
  '../crates/franken-engine/src/lowering_pipeline/events_module.js');
const source = readFileSync(filename, 'utf8');

function createEvents(Emitter, { Controller = AbortController, Signal = AbortSignal,
  text = source, once = unexpectedOnce } = {}) {
  const factory = compileFunction('return ' + text, [
    '__franken_events_constructor', '__franken_events_once', '__franken_events_add_abort_listener',
    'AbortController', 'AbortSignal', '__franken_node_major', '__franken_events_deliver_preaborted',
  ], { filename });
  return factory(() => Emitter, once, addAbortListener, Controller, Signal, () => major, () => {
    throw new Error('use the native engine to test delivery of a trusted late abort event');
  });
}

function unexpectedOnce() {
  throw new Error('candidate delegated observable once registration');
}

module.exports = { createEvents };
