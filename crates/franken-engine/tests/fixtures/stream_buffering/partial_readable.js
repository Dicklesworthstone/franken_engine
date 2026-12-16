const stream = require('stream');
// Split a single chunk, then promote the remaining view into a wrapped queue.
// The prefix and suffix must still alias the input until coalesced.
const one = new stream.Readable({ read() {} });
const bytes = Buffer.from([1, 2, 3, 4]);
one.push(bytes);
const first = one.read(2);
bytes[0] = 9;
bytes[2] = 8;
if (first[0] !== 9) throw new Error('partial read lost the shared view');
one.unshift(Buffer.from([0]));
one.push(Buffer.from([5, 6]));
if (one.read(4).toString('hex') !== '00080405' || one.read()[0] !== 6) {
  throw new Error('wrapped read lost the updated suffix');
}
one.push(bytes);
if (one.read() !== bytes || one.readableLength !== 0) throw new Error('single chunk identity');
one.destroy();

// A read across buffers copies the result. The unread tail remains a
// shared view. Neither operation dispatches through the chunk's methods.
const span = new stream.Readable({ read() {} });
const head = Buffer.from('it');
const body = Buffer.from('works');
let called = 0;
body.slice = body.subarray = body.copy = function () {
  called++;
  throw new Error('spanning read called a chunk method');
};
span.push(head);
span.push(body);
const joined = span.read(4);
joined[0] = 90;
joined[2] = 89;
body[3] = 75;
if (joined.toString() !== 'ZtYo' || head[0] !== 105 || body[0] !== 119 ||
    span.read().toString() !== 'rKs' || called !== 0) throw new Error('spanning copy');

// Unlike push, byte-mode unshift creates a fresh view of the same range.
span.unshift(body);
const view = span.read();
if (view === body || view.buffer !== body.buffer || view.byteOffset !== body.byteOffset ||
    view.length !== body.length) throw new Error('prepended view');
view[0] = 65;
body[1] = 66;
if (body[0] !== 65 || view[1] !== 66 || view.toString() !== 'ABrKs') throw new Error('view alias');
span.destroy();

// A synchronous data handler may read again. It must see the shorter
// queue, including when a sized read grows the high-water mark after EOF.
const ended = new stream.Readable({ encoding: 'utf8', highWaterMark: 1,
  read() { throw new Error('unexpected refill'); } });
ended.push('abcdef');
ended.push('ghijkl');
ended.push(null);
const events = [];
const emit = ended.emit;
ended.emit = function (kind, part) {
  if (kind === 'data') {
    events.push(part + '@' + this.readableLength);
    if (events.length === 1) events.push('inner=' + this.read('2units'));
  }
  return emit.call(this, kind, part);
};
const integer = Number.isInteger, parse = Number.parseInt, nan = Number.isNaN;
let calls = 0;
try {
  Number.isInteger = function () { calls++; return true; };
  Number.parseInt = function () { calls++; return 0; };
  Number.isNaN = function () { calls++; return false; };
  events.push('outer=' + ended.read(1));
  events.push('split=' + ended.read(4.5));
  events.push('tail=' + ended.read());
} finally {
  Number.isInteger = integer;
  Number.parseInt = parse;
  Number.isNaN = nan;
}
if (calls !== 0 || ended.readableHighWaterMark !== 4 || ended.readableLength !== 0 ||
    events.join('|') !== 'a@11|bc@9|inner=bc|outer=a|defg@5|split=defg|hijkl@0|tail=hijkl') {
  throw new Error('reentrant read: ' + calls + ' ' + events.join('|'));
}
ended.destroy();

const decoded = new stream.Readable({ encoding: 'latin1', read() {} });
decoded.unshift(Buffer.from([0xc2, 0xa3]));
if (decoded.read() !== '\u00a3') throw new Error('raw prepend on decoded stream');
decoded.unshift(Buffer.from([0xc2, 0xa3]));
decoded.push('xy');
if (decoded.read(3) !== '\u00a3x' || decoded.read() !== 'y') throw new Error('mixed partial read');
decoded.destroy();

// Split an astral character, grow the ring with that partial head, then
// synchronously refill while reading across the original chunk boundary.
const crossing = new stream.Readable({
  encoding: 'utf8', highWaterMark: 1,
  read() { this.push('!'); this.push(null); },
});
const original = 'a\uD83D\uDE89z'.repeat(32);
crossing.push(original);
if (crossing.read(2) !== original.slice(0, 2)) throw new Error('split high surrogate');
for (let i = 0; i < 10; i++) crossing.push('xy');
const remaining = original.slice(2) + 'xy'.repeat(10);
if (crossing.readableLength !== remaining.length || crossing.read(remaining.length) !== remaining
    || crossing.readableLength !== 1 || crossing.read() !== '!' || crossing.read() !== null) {
  throw new Error('partial head lost during growth or synchronous refill');
}
crossing.destroy();

const r = new stream.Readable({ encoding: 'utf8', read() {} });
let reference = '';
let checksum = 0;
const chunks = ['ab', '\uD83D\uDE00', '\uD800X', '\uDC00', '\u0000'];
for (let i = 0; i < 128; i++) {
  const chunk = chunks[i % chunks.length];
  if (i % 3 === 0) { r.unshift(chunk); reference = chunk + reference; }
  else { r.push(chunk); reference += chunk; }
  if (i % 4 === 0) {
    const n = Math.min(reference.length, 1 + i % 9);
    const value = r.read(n);
    if (value !== reference.slice(0, n)) throw new Error('UTF-16 partial read');
    for (let j = 0; j < value.length; j++) checksum += value.charCodeAt(j);
    reference = reference.slice(n);
  }
}
r.push(null);
const tail = r.read();
if (tail !== reference || r.readableLength !== 0) throw new Error('text tail');
console.log('text', checksum, tail.length);
r.destroy();
const b = new stream.Readable({ read() {} });
for (let i = 0; i < 16; i++) b.push(Buffer.from([i, i + 16]));
const prefix = b.read(7);
b.unshift(Buffer.from([254, 255]));
const middle = b.read(6);
b.push(null);
console.log('bytes', prefix.toString('hex'), middle.toString('hex'), b.read().toString('hex'));
b.destroy();
