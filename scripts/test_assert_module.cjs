'use strict';
// Host differential validation of the exact engine-owned JavaScript.
// This does NOT execute the Rust parser, lowering, interpreter, IFC or heap.
const fs = require('node:fs');
const path = require('node:path');
const oracle = require('node:assert');
const check = require('node:assert/strict');
const util = require('node:util');
const root = path.resolve(__dirname, '..');
const directory = path.join(root, 'crates/franken-engine/src/lowering_pipeline');
function typeTag(value) {
  const tags = [
    ['isProxy', 'Proxy'], ['isDate', 'Date'], ['isRegExp', 'RegExp'],
    ['isMap', 'Map'], ['isSet', 'Set'], ['isWeakMap', 'WeakMap'], ['isWeakSet', 'WeakSet'],
    ['isPromise', 'Promise'], ['isArrayBuffer', 'ArrayBuffer'],
    ['isSharedArrayBuffer', 'SharedArrayBuffer'], ['isDataView', 'DataView'],
    ['isNativeError', 'Error'], ['isNumberObject', 'BoxedNumber'],
    ['isStringObject', 'BoxedString'], ['isBooleanObject', 'BoxedBoolean'],
    ['isBigIntObject', 'BoxedBigInt'], ['isSymbolObject', 'BoxedSymbol'],
  ];
  for (const [test, tag] of tags) if (util.types[test](value)) return tag;
  for (const tag of ['Int8Array','Uint8Array','Uint8ClampedArray','Int16Array','Uint16Array',
      'Int32Array','Uint32Array','Float32Array','Float64Array','BigInt64Array','BigUint64Array']) {
    if (util.types['is' + tag](value)) return tag;
  }
  return Array.isArray(value) ? 'Array' : typeof value === 'object' ? 'Object' : typeof value;
}

const { assertionFactories } = require('./util_factory_source.cjs');
const { candidateUtil, loadCandidate } = assertionFactories(directory, typeTag);
const candidate = loadCandidate();
const major = Number(process.versions.node.split('.')[0]);
let checks = 0;
let failures = 0;
function outcome(module, name, args) {
  try {
    const result = module[name](...args);
    return {kind: 'returned', undefined: result === undefined};
  } catch (error) {
    return {
      kind: 'thrown', name: error.name, code: error.code, operator: error.operator,
      generatedMessage: error.generatedMessage,
      assertion: error instanceof module.AssertionError,
      originalMessage: error === args[2],
      actualIdentity: error.actual === args[0], expectedIdentity: error.expected === args[1]
    };
  }
}
function compare(label, actual, expected) {
  checks++;
  try { check.deepStrictEqual(actual, expected); }
  catch (error) {
    failures++;
    if (failures <= 20) console.error('FAIL', label, util.inspect({actual, expected}, {depth: 5}));
  }
}
const scalars = [undefined, null, false, true, 0, -0, NaN, Infinity, -Infinity,
  1, 2, '', '0', '1', '2', 'x', 0n, 1n, Symbol.for('assert-case')];
for (const method of ['equal', 'notEqual', 'strictEqual', 'notStrictEqual']) {
  for (const a of scalars) for (const b of scalars) {
    compare(method + ':' + String(a) + ':' + String(b),
      outcome(candidate, method, [a,b]), outcome(oracle, method, [a,b]));
  }
  for (const args of [[], [1], [1, 2, 'message'], [1, 2, new Error('original')]]) {
    compare(method + ' arguments', outcome(candidate, method, args), outcome(oracle, method, args));
  }
}
// Exact primitive Map matches stay reserved while the remaining entries
// search for coercively equal keys. Exercise overlaps, non-transitive ==
// classes, nil alternates, Map values and both assertion polarities.
let collectionCases = 0;
function compareCollections(label, a, b) {
  for (const method of ['deepEqual', 'notDeepEqual']) {
    compare(method + ' ' + label + ' ' + util.inspect([a, b]), outcome(candidate, method, [a, b]),
      outcome(oracle, method, [a, b]));
  }
  collectionCases++;
}
const keyFamilies = [
  [null, undefined],
  [false, 0, '', '0', 0n],
  [true, 1, '1', 1n],
  [null, undefined, 'null', 'undefined'],
  [NaN, Infinity, 'Infinity', Symbol.for('assert-collection-key')],
];
for (const family of keyFamilies) {
  const keyPairs = [];
  for (let i = 0; i < family.length; i++) {
    for (let j = i + 1; j < family.length; j++) keyPairs.push([family[i], family[j]]);
  }
  for (const left of keyPairs) for (const right of keyPairs) {
    for (let mask = 0; mask < 16; mask++) {
      compareCollections('coercive Map keys and values',
        new Map([[left[0], mask & 1], [left[1], (mask >> 1) & 1]]),
        new Map([[right[0], (mask >> 2) & 1], [right[1], (mask >> 3) & 1]]));
    }
  }
}
for (const keys of [[false, 0, ''], [true, 1, '1'], [0n, 0, '0']]) {
  const left = new Map([[keys[0], { n: 1 }], [keys[1], { n: 1 }]]);
  const right = new Map([[keys[0], { n: '1' }], [keys[2], { n: '1' }]]);
  compareCollections('nested values, exact key first', left, right);
  compareCollections('nested values, reverse direction', right, left);
  compareCollections('nested values, reversed iteration',
    new Map([...left].reverse()), new Map([...right].reverse()));
}

// A mixed Map revisits its exact primitive match before matching the
// coercive remainder. Getters and mutations must remain observable in that
// order, including when a comparison fails after the mutation.
function observeMixedMap(module, mutateAt) {
  const reads = [];
  let right;
  function value(name) {
    let count = 0;
    return { get n() {
      reads.push(name + ':' + (++count));
      if (name === 'a' && count === mutateAt) right.set('', { n: 9 });
      return 1;
    } };
  }
  const left = new Map([[false, value('a')], [0, value('c')]]);
  right = new Map([[false, value('b')], ['', value('d')]]);
  let result = 'returned';
  try { module.deepEqual(left, right, 'Map observation'); }
  catch (error) {
    if (error.code !== 'ERR_ASSERTION') throw error;
    result = error.operator;
  }
  return { result, reads };
}
for (const mutateAt of [0, 1, 2]) {
  compare('mixed Map getter and mutation order ' + mutateAt,
    observeMixedMap(candidate, mutateAt), observeMixedMap(oracle, mutateAt));
}

const pairs = [
  [{n:1},{n:'1'}], [[1,2],['1',2]], [new Set([{n:1}, {n:2}]),new Set([{n:'2'}, {n:'1'}])],
  [new Map([[{id:1}, {n:2}]]),new Map([[{id:'1'}, {n:'2'}]])],
  [new Set([null]),new Set([undefined])],
  [new Set([1,'1']),new Set([1,true])],
  [new Set([{n:1},{n:1}]),new Set([{n:1},{n:2}])],
  [Object.create({x:1}),{}], [new (class A {constructor(){this.n=1;}})(),{n:1}],
  [[,],[undefined]], [[],new Array(3)],
  [new Date(1),new Date(1)], [new Date(NaN),new Date(NaN)],
  [/a/g,/a/g], [/a/g,/a/i], [Object(1),Object(1)], [Object(1),1],
  [new Uint8Array([1,2]),new Uint8Array([1,3])],
  [new Float64Array([NaN]),new Float64Array([NaN])],
  [new Float64Array([-0]),new Float64Array([0])],
  [new Uint8Array([1,2]).buffer,new Uint8Array([1,3]).buffer],
  [new DataView(new Uint8Array([9,1,2,9]).buffer,1,2),new DataView(new Uint8Array([1,2]).buffer)],
  [new WeakMap(),new WeakMap()], [new WeakSet(),new WeakSet()],
  [new TypeError('x'),new TypeError('x')], [new TypeError('x'),new Error('x')],
];
const sym = Symbol('extra');
pairs.push([{[sym]:1},{[sym]:2}]);
const cycleA={n:1}, cycleB={n:'1'}, cycleC={n:2};
cycleA.self=cycleA; cycleB.self=cycleB; cycleC.self=cycleC;
pairs.push([cycleA,cycleB], [cycleA,cycleC]);
const self = {}, ring = {};
self.next = self; ring.next = { next: ring };
pairs.push([self, ring], [ring, self], [Promise.resolve(1), Promise.resolve(1)]);
const causeA=new Error('same', {cause:{n:1}}), causeB=new Error('same', {cause:{n:'1'}});
pairs.push([causeA,causeB]);
for (const method of ['deepEqual','notDeepEqual','deepStrictEqual','notDeepStrictEqual']) {
  pairs.forEach(([a,b],i) => {
    const actual = outcome(candidate,method,[a,b]);
    const expected = outcome(oracle,method,[a,b]);
    if (i === 7 && (method === 'deepStrictEqual' || method === 'notDeepStrictEqual')) {
      // Node 22.16 ignores this changed prototype when both objects inherit
      // Object as constructor. Retain the existing engine's exact-prototype
      // contract, and report this as divergence, never as a differential pass.
      check.equal(actual.kind, method === 'deepStrictEqual' ? 'thrown' : 'returned');
      check.equal(expected.kind, method === 'deepStrictEqual' ? 'returned' : 'thrown');
      console.log('KNOWN_REFERENCE_DIVERGENCE', method, 'distinct plain-object prototypes');
      return;
    }
    compare(method + ' case ' + i,actual,expected);
  });
}
for (const method of ['match','doesNotMatch']) {
  for (const value of ['alpha','beta',null,7]) {
    for (const pattern of [/a/,/z/,{},undefined]) {
      compare(method + ' argument types', outcome(candidate,method,[value,pattern]),
        outcome(oracle,method,[value,pattern]));
    }
  }
}
for (const module of [candidate, oracle]) {
  const regex = /a/g;
  module.match('a',regex);
  check.equal(regex.lastIndex,1);
  module.doesNotMatch('a',regex);
  check.equal(regex.lastIndex,0);
}
for (const args of [[],[undefined],[null],['reason'],[0],[false],[''],[new Error('explicit')],
  [1,2], [1,2,'legacy'], ['left', 'right', new Error('marker')]]) {
  compare('fail arguments', outcome(candidate,'fail',args),outcome(oracle,'fail',args));
}
function errorFields(module, message, diff) {
  const reads = [];
  const options = new Proxy({ actual: 1, expected: 2, operator: '==', message, diff }, {
    get(target, key) { reads.push(key); return target[key]; }
  });
  const e = new module.AssertionError(options);
  return [reads, e.message, e.generatedMessage, Object.keys(e),
    Object.getOwnPropertyDescriptor(e, 'diff')];
}
for (const message of [undefined, null, false, 0, '', 'reason']) {
  for (const diff of [undefined, null, 'full', 'simple', false, 'custom']) {
    compare('AssertionError constructor', errorFields(candidate, message, diff),
      errorFields(oracle, message, diff));
  }
}
for (const value of scalars) {
  compare('ifError',outcome(candidate,'ifError',[value]),outcome(oracle,'ifError',[value]));
}
for (const module of [candidate,oracle]) {
  check.equal(module === module.ok, major < 26);
  check.equal(module.name, major < 26 ? 'ok' : 'assert');
  check.equal(module.length, 0);
  check.equal(module.ok.length, 0);
  check.equal(module.fail.length, major < 26 ? 5 : 1);
  check.equal(module.strict.strict,module.strict);
  check.equal(module.strict.ok,module.ok);
  check.equal(module.strict.equal,module.strictEqual);
  check.equal(module.strict.deepEqual,module.deepStrictEqual);
  const a={x:1},b={x:2};
  try { module.deepStrictEqual(a,b,'custom explanation'); check.fail('must throw'); }
  catch(error) {
    // Node appends a presentation diff to custom deep-equality messages.
    // The engine retains the supplied explanation without claiming identical
    // color, source-expression extraction or stack/diff presentation.
    check.equal(error.message.startsWith('custom explanation'),true);
    check.equal(error.actual,a);
    check.equal(error.expected,b);
    check.equal(error.generatedMessage,false);
    check.equal(error.code,'ERR_ASSERTION');
    check.equal(error instanceof module.AssertionError,true);
  }
}

const rustPath = path.join(root, 'crates/franken-engine/tests/assert_module.rs');
const rust = fs.readFileSync(rustPath, 'utf8');
const programs = [...rust.matchAll(/const ([A-Z_]+): &str = r#"([\s\S]*?)"#;/g)];
const expectedByName = new Map(
  [...rust.matchAll(/assert_output\(\s*([A-Z_]+)\s*,\s*"((?:[^"\\]|\\[\s\S])*)"\s*,?\s*\)/g)]
    .map(([,name,value]) => [name, JSON.parse('"' + value.replace(/\\\r?\n\s*/g, '') + '"')])
);
for (const [,name,value,target] of rust.matchAll(
  /assert_target_output\(\s*([A-Z_]+)\s*,\s*"((?:[^"\\]|\\[\s\S])*)"\s*,\s*NodeBuiltinTarget::Node(\d+)\s*,?\s*\)/g)) {
  if (Number(target) === major) {
    check.equal(expectedByName.has(name), true, 'default fixture is mandatory: ' + name);
    expectedByName.set(name, JSON.parse('"' + value.replace(/\\\r?\n\s*/g, '') + '"'));
  }
}
function runProgram(source, module, utilModule) {
  const output = [];
  require('node:vm').compileFunction(source, ['require', 'console'], { filename: rustPath })(specifier => {
    if (specifier === 'assert' || specifier === 'node:assert') return module;
    if (specifier === 'assert/strict' || specifier === 'node:assert/strict') return module.strict;
    if (specifier === 'util' || specifier === 'node:util') return utilModule;
    throw new Error('unexpected test require: ' + specifier);
  }, {log: (...args) => output.push(util.format(...args))});
  return output.join('\n');
}
for (const [,name,source] of programs) {
  const saved = util.isDeepStrictEqual;
  const savedCandidate = candidateUtil.isDeepStrictEqual;
  try {
    check.equal(expectedByName.has(name),true,'predeclared native expectation: ' + name);
    const actual = runProgram(source,loadCandidate(),candidateUtil);
    const expected = runProgram(source,oracle,util);
    compare('native fixture expectation ' + name,expected,expectedByName.get(name));
    compare('shared Rust fixture ' + name,actual,expected);
  } finally {
    util.isDeepStrictEqual = saved;
    candidateUtil.isDeepStrictEqual = savedCandidate;
  }
}

console.log(JSON.stringify({host:process.version, scope:'host adapters, not native Rust execution', checks, collectionCases, failures}));
process.exitCode = failures ? 1 : 0;
