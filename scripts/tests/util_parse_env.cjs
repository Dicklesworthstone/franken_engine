'use strict';
// Run the exact engine-owned factory against the selected live Node oracle.
// This checks JavaScript semantics on a host, not native engine execution.
// Run: node scripts/tests/util_parse_env.cjs [baseline-util-source.js]
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const util = require('node:util');
const vm = require('node:vm');
const major = Number(process.versions.node.split('.')[0]);
const ownKeysOnly = major >= 25;
const prototype = ownKeysOnly ? null : Object.prototype;
function record(fields) {
  return Object.assign(Object.create(prototype), fields);
}
const sourcePath = process.argv[2] || path.resolve(__dirname,
  '../../crates/franken-engine/src/lowering_pipeline/util_module.js');
const source = fs.readFileSync(sourcePath, 'utf8');
const implementation = vm.compileFunction('return ' + source, [
  '__franken_util_inspect', '__franken_util_format', '__franken_util_type_tag', '__franken_node_major'
], { filename: sourcePath })(
  (value, depth) => util.inspect(value, { depth }),
  args => util.format(...args),
  () => { throw new Error('parseEnv must not call the type-tag intrinsic'); },
  () => major
);
assert.equal(typeof implementation.parseEnv, 'function', 'util.parseEnv must be exported');
assert.equal(implementation.parseEnv.length, 1);
let checks = 0;
function outcome(parse, value) {
  try { return { value: parse(value) }; }
  catch (error) { return { error: { name: error.name, code: error.code, message: error.message } }; }
}
function compare(content, label = JSON.stringify(content)) {
  const actual = outcome(implementation.parseEnv, content);
  const expected = outcome(util.parseEnv, content);
  assert.deepStrictEqual(actual, expected, label);
  if (actual.value) {
    assert.equal(Object.getPrototypeOf(actual.value), prototype, label + ' prototype');
    assert.deepStrictEqual(Object.keys(actual.value), Object.keys(expected.value), label + ' key order');
    assert.ok(Object.values(actual.value).every(value => typeof value === 'string'));
  }
  checks++;
  return actual.value;
}
const examples = [
  '', ' ', '\t\r\n', '# comment', '# comment\n', 'PORT=3000', 'ZERO=0\nBOOL=true\nJSON={"a":1}',
  'HELLO=world\nHELLO=oh my\n', 'Z=z\nA=a\nM=m', '10=ten\n2=two\nB=b\nA=a',
  'export HOST=localhost\nexport  PORT = 8080\nexport\tLITERAL=x',
  'A=one # tail\nB="two # not a comment"\nC=\'three # literal\'\nD=`four # literal`',
  'A="first\nsecond"\nB=\'first\nsecond\'\nC=`first\nsecond`',
  'A="line\\nnext\\r\\t"\nB=\'line\\nnext\'\nC=`line\\nnext`',
  'A="embedded\\"quote"\nB=y', 'A="x" trailing=y\nB=z',
  'A="unclosed\nB=next', 'A=\'unclosed # literal\t\nB=next', 'A=`unclosed # literal\t\nB=next',
  'A=\nB=x', 'A= \nB=x', 'A= \t', 'A=', 'bad\nother\nA=ok', '=x=y', '=\nA=x',
  'A=x\rB=y', 'A="x\ry"', 'A=one\r\nB=two\r\n', 'A=\u00a0x\u00a0', '\uFEFFA=1',
  'A=\v x\f', '\vA=x\f', 'A=${HOME}\nB=$(echo never)\nC=`not a command`',
  '__proto__=string\nconstructor=string\ntoString=string\n__proto__=another',
  '\uE000=bmp\n\u{10000}=astral\n\uD800=\uDFFF', 'A=a\u0000b\n\u0000B=c',
  '# first\n  # accepted-by-node22=x\nB=y', 'A="x"\n  # accepted-by-node22=y',
  'A=\n  # accepted-by-node22=y', '# first\n\t\n# ignored=x\nB=y',
  'A=x\n  # ignored=y\nB=z'
];
examples.push(
  'malformed\n  also bad\n# skip=x\nZ=last\nA=first',
  'missing\n= =\tNEXT=ok\nignored\nno more separators',
  'junk\n\n# ignored\nKEY="first\nsecond=inside"\nmalformed\nOTHER=last',
  'A\u{10000}=one\nA\uE000=two\nA\u{10FFFF}=three\nA\uFFFF=four\nA=prefix',
  'service=雪\nservice_id=🚀\nservice_name=mañana\nservice=last'
);
for (const text of examples) compare(text);
for (const value of [undefined, null, true, false, 0, -0, 3.5, NaN, Infinity, 1n,
  Symbol('env'), {}, [], Buffer.from('A=x'), new String('A=x'), function parser() {}]) {
  compare(value, 'invalid content: ' + typeof value);
}
// Independent expectations cover useful application behavior, not just equality
// with an incumbent that might also be wrong.
assert.deepStrictEqual(implementation.parseEnv('export APP = "hello # world"\nAPP=override\nPORT=3000'),
  record({ APP: 'override', PORT: '3000' }));
const untrusted = implementation.parseEnv('__proto__=not-an-object\nconstructor=ordinary-value');
assert.equal(Object.getPrototypeOf(untrusted), prototype);
assert.equal(Object.hasOwn(untrusted, '__proto__'), ownKeysOnly);
assert.deepStrictEqual(Object.getOwnPropertyDescriptor(untrusted, '__proto__'), ownKeysOnly
  ? { value: 'not-an-object', writable: true, enumerable: true, configurable: true }
  : undefined);
assert.equal(untrusted.constructor, 'ordinary-value');
assert.deepStrictEqual(implementation.parseEnv('LITERAL=${HOME}\nSHELL=$(exit 1)'),
  record({ LITERAL: '${HOME}', SHELL: '$(exit 1)' }));
checks += 3;
let seed = 572993;
function random(n) { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) % n; }
const lines = ['A=x', 'B=y', 'export C=z', 'BAD', '# comment', 'A="x"', "B='x'", 'C=`x`',
  'A="x\\ny"', 'A="unclosed', "B='unclosed", 'C=`unclosed', 'A=', 'B= \t', 'A= # comment',
  'A="x" trailing', '__proto__=safe', 'constructor=ok', 'export  D = two words', '\t E \t = \t y #tail'];
for (let i = 0; i < 10000; i++) {
  const content = Array.from({ length: 1 + random(16) }, () => lines[random(lines.length)])
    .join(random(2) ? '\n' : '\r\n');
  compare(content, 'generated lines ' + i);
}
// A separate fixed-seed character corpus covers malformed separators, quote
// recovery, comment/blank-line transitions and CR normalization together.
seed = 63222;
const alphabet = 'AB= #\n\r\t\'"`xyz\\';
for (let i = 0; i < 30000; i++) {
  const content = Array.from({ length: random(80) }, () => alphabet[random(alphabet.length)]).join('');
  compare(content, 'generated characters ' + i);
}
// Fresh state per call and no ambient environment mutation or interpolation.
const savedEnvironment = { ...process.env };
const first = implementation.parseEnv('ONLY=first');
first.ONLY = 'changed';
assert.deepStrictEqual(implementation.parseEnv('ONLY=second'), record({ ONLY: 'second' }));
assert.deepStrictEqual(implementation.parseEnv('OTHER=next'), record({ OTHER: 'next' }));
assert.deepStrictEqual({ ...process.env }, savedEnvironment);
let coerced = false;
const nonString = { toString() { coerced = true; throw new Error('coercion must not run'); } };
compare(nonString, 'non-string is not coerced');
assert.equal(coerced, false);
checks += 3;
// The same key exercises inherited Set on 22/24 and own storage on 25/26.
function inheritedSetter(parse) {
  const values = [];
  const old = Object.getOwnPropertyDescriptor(Object.prototype, 'FRANKEN_ENV_SETTER');
  Object.defineProperty(Object.prototype, 'FRANKEN_ENV_SETTER', {
    configurable: true, set(value) { values.push(value); }
  });
  try {
    const result = parse('FRANKEN_ENV_SETTER=one\nFRANKEN_ENV_SETTER=two\nZ=z');
    return { values, result, own: Object.hasOwn(result, 'FRANKEN_ENV_SETTER') };
  } finally {
    if (old) Object.defineProperty(Object.prototype, 'FRANKEN_ENV_SETTER', old);
    else delete Object.prototype.FRANKEN_ENV_SETTER;
  }
}
const inherited = inheritedSetter(implementation.parseEnv);
assert.deepStrictEqual(inherited, inheritedSetter(util.parseEnv));
assert.deepStrictEqual(inherited.values, ownKeysOnly ? [] : ['two']);
assert.equal(inherited.own, ownKeysOnly);
checks++;
compare(Array.from({ length: 20000 }, (_, i) => 'PACKAGE_' + i + '=version-' + i).reverse().join('\n'),
  'large package environment');
// Count character dispatch rather than elapsed time. A shared ASCII prefix
// must not be walked by the JS comparator for every pair in the sort.
const prefix = 'APPLICATION_BACKEND_WORKER_POOL_';
const service = Array.from({ length: 128 }, (_, i) =>
  prefix + String((i * 37) % 128).padStart(3, '0') + '=worker-' + i).join('\n');
const expectedService = compare(service, 'shared service prefixes');
const codePointAt = String.prototype.codePointAt;
let prefixReads = 0;
let serviceResult;
try {
  String.prototype.codePointAt = function (at) {
    prefixReads++;
    return Reflect.apply(codePointAt, this, [at]);
  };
  serviceResult = implementation.parseEnv(service);
} finally {
  String.prototype.codePointAt = codePointAt;
}
assert.deepStrictEqual(Object.entries(serviceResult), Object.entries(expectedService));
assert.ok(prefixReads <= service.length, 'repeated JS key comparisons: ' + prefixReads);
// Count the logical spans passed to string searches and slices, not timing or
// native instructions. In particular, empty-key recovery on one physical line
// must not rescan/copy the suffix once per separator. Patching these methods is
// instrumentation of this factory, not an assertion about incumbent internals.
const indexOf = String.prototype.indexOf;
const slice = String.prototype.slice;
const scanWork = [];
for (const size of [1024, 8192, 65536]) {
  for (const content of ['not-an-assignment\n'.repeat(size) + 'VALID=last',
    '='.repeat(size) + 'VALID=last', '= \t'.repeat(size) + 'VALID=last']) {
    let searchSpan = 0;
    let sliceSpan = 0;
    String.prototype.indexOf = function (search, from = 0) {
      const result = Reflect.apply(indexOf, this, [search, from]);
      searchSpan += Math.max(0, (result < 0 ? this.length : result + search.length) - from);
      return result;
    };
    String.prototype.slice = function (...args) {
      const result = Reflect.apply(slice, this, args);
      sliceSpan += result.length;
      return result;
    };
    try { assert.deepStrictEqual(implementation.parseEnv(content), record({ VALID: 'last' })); }
    finally { String.prototype.indexOf = indexOf; String.prototype.slice = slice; }
    assert.ok(searchSpan <= content.length * 3, 'separator recovery must not rescan line suffixes');
    assert.ok(sliceSpan <= content.length * 3, 'separator recovery must not copy line suffixes');
    scanWork.push({ input_units: content.length, search_span: searchSpan, slice_span: sliceSpan });
    compare(content, 'bounded recovery ' + size + ':' + content.length);
    checks++;
  }
}
console.log(JSON.stringify({ suite: 'engine util.parseEnv host differential', node: process.version, prefixReads,
  checks, scan_work: scanWork, native_engine_verified: false, bun_verified: false }));
