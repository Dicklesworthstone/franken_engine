'use strict';
// `zlib.crc32`: values, seeds, which bytes of a view it reads, and what it refuses.
const { crc32 } = require('zlib');
const row = (name, run) => {
  try {
    console.log(name, run());
  } catch (error) {
    console.log(name, error.name, error.code, error.message);
  }
};
const hex = (value) => value.toString(16).padStart(8, '0');
function randomFrom(seed) {
  return () => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return seed >>> 0;
  };
}

for (const text of ['', '123456789', 'hello', 'café 😀\r\n', '\0\ud800\udfff\ud800tail', '東京\n',
  'x'.repeat(16385), 'café/東京/😀/\ud800\n'.repeat(1024), ('A\ud800B😀é').repeat(1024)]) {
  row(`text of ${text.length}`, () => `${hex(crc32(text))} ${crc32(text) === crc32(Buffer.from(text))}`);
}
row('two parts', () => crc32('world', crc32('hello')));
for (const seed of [undefined, 0, 1, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff]) {
  row(`seed ${seed}`, () => ['', 'x', Buffer.from([0, 255, 128, 1])].map((data) => hex(crc32(data, seed))).join());
}

let conversions = 0;
const counting = { valueOf() { conversions++; return 0; }, toString() { conversions++; return 'abc'; },
  get buffer() { conversions++; return 0; }, get byteLength() { conversions++; return 1; } };
for (const seed of [null, true, '0', 1n, {}, [], () => 0, Symbol('seed'), counting,
  NaN, Infinity, -Infinity, -1, 4294967296, 0.5, Number.MAX_SAFE_INTEGER]) {
  row(`seed of type ${typeof seed}`, () => crc32('abc', seed));
}
for (const data of [undefined, null, 1, true, {}, [], new String('abc'), new ArrayBuffer(4),
  new SharedArrayBuffer(4), new Proxy(new Uint8Array(1), {}), counting]) {
  row(`data of type ${typeof data}`, () => crc32(data, -1));
}
console.log('conversions', conversions);

const raw = Uint8Array.from({ length: 64 }, (_, i) => (i * 73 + 19) & 255);
for (const Kind of [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array,
  Uint32Array, Float32Array, Float64Array, BigInt64Array, BigUint64Array]) {
  const size = Kind.BYTES_PER_ELEMENT;
  row(Kind.name, () => `${hex(crc32(new Kind(raw.buffer, size, 4)))} ${hex(crc32(raw.subarray(size, size * 5)))}`);
}
row('DataView', () => hex(crc32(new DataView(raw.buffer, 7, 23))));
row('Buffer', () => hex(crc32(Buffer.from(raw.buffer, 5, 11))));
row('empty views', () => [new Uint8Array(0), new DataView(new ArrayBuffer(0)), Buffer.alloc(0)]
  .map((view) => crc32(view, 0)).join());
row('shared', () => {
  const view = new Uint8Array(new SharedArrayBuffer(16));
  view.set([1, 2, 3, 4, 5, 6]);
  return `${hex(crc32(view.subarray(1, 5)))} ${hex(crc32(new DataView(view.buffer, 2, 7)))}`;
});
row('own accessors are not read', () => [Uint8Array.from([82, 69, 65, 76]),
  new DataView(Uint8Array.from([82, 69, 65, 76]).buffer), Buffer.from('REAL')].map((view) => {
  const refuse = { get() { throw new Error('read'); } };
  Object.defineProperties(view, { buffer: refuse, byteOffset: refuse, byteLength: refuse, length: refuse });
  return crc32(view);
}).join());
row('a subclass', () => {
  class Bytes extends Uint8Array {
    get buffer() { throw new Error('buffer'); }
    get byteLength() { throw new Error('length'); }
  }
  return crc32(new Bytes([82, 69, 65, 76]));
});

// Every unit alone, then sequences that no surrogate pair may cross.
let fold = 0;
for (let unit = 0; unit <= 0xffff; unit++) {
  fold = crc32(String.fromCharCode(unit), (fold ^ Math.imul(unit, 65537)) >>> 0);
  if ((unit & 0x1fff) === 0x1fff) console.log('units to', unit.toString(16), hex(fold));
}
const units = [0, 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000, 0xffff];
fold = 0;
for (const first of units) {
  for (const second of units) {
    for (const third of units) {
      const text = String.fromCharCode(first, second, third);
      for (let cut = 0; cut <= 3; cut++) fold = crc32(text.slice(cut), crc32(text.slice(0, cut), fold));
    }
  }
}
console.log('cut texts', hex(fold));
const random = randomFrom(0x2ad79e41);
fold = 0;
for (let trial = 0; trial < 256; trial++) {
  let text = '';
  for (let i = random() % 129; i > 0; i--) text += String.fromCharCode(random() & 0xffff);
  fold = crc32(text, (fold ^ random()) >>> 0);
}
console.log('random texts', hex(fold));

fold = 0;
let split = 0;
for (let trial = 0; trial < 64; trial++) {
  const data = Buffer.alloc(random() % 1025);
  for (let i = 0; i < data.length; i++) data[i] = random() & 255;
  const seed = random();
  const wanted = crc32(data, seed);
  let actual = seed;
  for (let i = 0; i < data.length;) {
    const end = Math.min(data.length, i + 1 + (random() % 71));
    actual = crc32(data.subarray(i, end), actual);
    i = end;
  }
  if (actual === wanted) split++;
  fold = (Math.imul(fold, 31) ^ wanted) >>> 0;
}
console.log('random bytes', hex(fold), split);

row('replaced methods', () => {
  const kept = [ArrayBuffer.isView, Buffer.from, String.prototype.charCodeAt, Reflect.apply];
  const refuse = () => { throw new Error('called'); };
  ArrayBuffer.isView = () => false;
  Buffer.from = String.prototype.charCodeAt = Reflect.apply = refuse;
  try {
    return `${crc32(raw)} ${crc32('REAL')} ${crc32.call({ other: true }, '😀')}`;
  } finally {
    [ArrayBuffer.isView, Buffer.from, String.prototype.charCodeAt, Reflect.apply] = kept;
  }
});
