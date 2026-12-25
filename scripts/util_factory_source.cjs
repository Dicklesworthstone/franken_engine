'use strict';
const fs = require('node:fs');
const path = require('node:path');
const util = require('node:util');
const vm = require('node:vm');

// The engine binds this private intrinsic when lowering the util factory.
// Keep it lexical in each host test too, including isolated vm contexts
// whose process object is absent or deliberately throws on access.
function utilFactorySource(filename, major = Number(process.versions.node.split('.')[0])) {
  if (!Number.isSafeInteger(major)) throw new TypeError('Expected a numeric Node major');
  const source = fs.readFileSync(filename, 'utf8');
  return `((__franken_node_major) => ${source}\n)(() => ${major})`;
}

// Trusted test inputs only. Keep the host realm for prototype and receiver
// checks, and identify the actual source file in syntax errors and stacks.
function evaluateFactory(source, bindings, filename) {
  const load = vm.compileFunction('return ' + source, Object.keys(bindings), { filename });
  return load(...Object.values(bindings));
}

function utilBindings(typeTag) {
  return {
    __franken_util_inspect: (value, depth, settings) => util.inspect(value, { ...settings, depth }),
    __franken_util_format: args => util.format(...args),
    __franken_util_type_tag: typeTag,
  };
}

function assertionFactories(directory, typeTag) {
  const utilFile = path.join(directory, 'util_module.js');
  const assertFile = path.join(directory, 'assert_module.js');
  const candidateUtil = evaluateFactory(utilFactorySource(utilFile), utilBindings(typeTag), utilFile);
  const source = utilFactorySource(assertFile);
  function loadCandidate() {
    return evaluateFactory(source, {
      __franken_assert_util: candidateUtil, __franken_util_type_tag: typeTag,
      // Only the text of a message comes from these two. The engine's texts
      // are compared with Node in crates/franken-engine/tests/fixtures/assert.
      __franken_assert_call_expression: () => undefined,
      __franken_assert_line_diff: (actual, expected) => '\n+ ' + actual + '\n- ' + expected,
    }, assertFile);
  }
  return { candidateUtil, loadCandidate };
}

module.exports = { utilFactorySource, evaluateFactory, utilBindings, assertionFactories };
