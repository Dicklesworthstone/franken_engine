'use strict';
// `util.types` for every kind of value, and equality of the values that only
// these checks tell apart.
const util = require('util');
const assert = require('assert');
const crypto = require('crypto');

const types = util.types;
const args = function () { return arguments; };
const secret = crypto.createSecretKey(Buffer.from('aaaa'));
const pem = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=
-----END PUBLIC KEY-----`;
const shared = (byte) => {
  const buffer = new SharedArrayBuffer(2);
  new Uint8Array(buffer)[0] = byte;
  return buffer;
};
const values = {
  undefined: undefined, null: null, number: 1, text: 's', bigint: 1n, symbol: Symbol('s'),
  object: {}, array: [], arguments: args(1), 'proxy of arguments': new Proxy(args(1), {}),
  'named Arguments': { [Symbol.toStringTag]: 'Arguments' },
  'map entries': new Map().entries(), 'map keys': new Map().keys(), 'map values': new Map().values(),
  'set values': new Set().values(), 'set entries': new Set().entries(),
  'array iterator': [][Symbol.iterator](), 'text iterator': ''[Symbol.iterator](),
  'child of a map iterator': Object.create(new Map().entries()),
  map: new Map(), set: new Set(), weakmap: new WeakMap(), weakset: new WeakSet(),
  buffer: new ArrayBuffer(4), 'shared buffer': new SharedArrayBuffer(4), view: new DataView(new ArrayBuffer(1)),
  bytes: new Uint8Array(1), floats: new Float64Array(1), Buffer: Buffer.from('a'),
  'secret key': secret, 'public key': crypto.createPublicKey(pem), hash: crypto.createHash('sha256'),
  'named KeyObject': { [Symbol.toStringTag]: 'KeyObject' },
  date: new Date(0), regexp: /a/, error: new Error('e'), 'aggregate error': new AggregateError([]),
  promise: Promise.resolve(), generator: (function* () {})(), 'generator function': function* () {},
  'async function': async () => {}, 'async generator function': async function* () {},
  'Object(1)': Object(1), 'Object("s")': Object('s'), 'Object(true)': Object(true),
  'Object(1n)': Object(1n), 'Object(Symbol())': Object(Symbol()), function() {}, class: class {},
};
const names = Object.keys(types).sort();
console.log(names.join());
for (const [name, value] of Object.entries(values)) {
  console.log(`${name}: ${names.filter((check) => types[check](value)).join()}`);
}
console.log(names.filter((check) => types[check]()).join());

const pairs = {
  'one key': [secret, secret],
  'same bytes': [secret, crypto.createSecretKey(Buffer.from('aaaa'))],
  'other bytes': [secret, crypto.createSecretKey(Buffer.from('bbbb'))],
  'secret and public': [secret, crypto.createPublicKey(pem)],
  'public twice': [crypto.createPublicKey(pem), crypto.createPublicKey(pem)],
  'key and object': [secret, {}],
  'shared buffers': [shared(1), shared(1)],
  'other shared contents': [shared(1), shared(2)],
  'shared and not': [new SharedArrayBuffer(2), new ArrayBuffer(2)],
  arguments: [args(1, 2), args(1, 2)],
  'other arguments': [args(1, 2), args(1, 3)],
  'arguments and object': [args(1, 2), { 0: 1, 1: 2 }],
  'arguments and array': [args(1, 2), [1, 2]],
  'map iterators': [new Map([[1, 2]]).entries(), new Map([[1, 3]]).entries()],
  'map and set iterator': [new Map([[1, 2]]).entries(), new Set([1]).entries()],
};
const holds = (check) => {
  try { check(); return 'equal'; } catch (e) { return e.code === 'ERR_ASSERTION' ? 'different' : `${e}`; }
};
for (const [name, [a, b]] of Object.entries(pairs)) {
  for (const [place, wrap] of Object.entries({
    '': (x) => x, 'in an object': (x) => ({ k: x }), 'in an array': (x) => [x],
    'in a map': (x) => new Map([[1, x]]), 'in a set': (x) => new Set([x]),
  })) {
    console.log(name, place, util.isDeepStrictEqual(wrap(a), wrap(b)), holds(() => assert.deepStrictEqual(wrap(a), wrap(b))),
      holds(() => assert.deepEqual(wrap(a), wrap(b))), holds(() => assert.partialDeepStrictEqual(wrap(a), wrap(b))));
  }
}

crypto.webcrypto.subtle.importKey('raw', Buffer.alloc(16), 'AES-GCM', false, ['encrypt']).then((key) => {
  console.log('CryptoKey:', names.filter((check) => types[check](key)).join());
  console.log(util.isDeepStrictEqual(key, key), util.isDeepStrictEqual(key, secret));
});
import('fs').then((fs) => console.log('namespace:', names.filter((check) => types[check](fs)).join()));
