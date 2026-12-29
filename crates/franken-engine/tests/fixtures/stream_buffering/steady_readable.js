const stream = require('stream');
const r = new stream.Readable({ objectMode: true, highWaterMark: 16, read() {} });
for (let i = 0; i < 64; i++) r.push(i);
let sum = 0;
for (let i = 0; i < 4096; i++) {
  const value = r.read();
  if (value !== (i < 64 ? i : i - 64)) throw new Error('FIFO order');
  sum += value;
  r.push(i);
}
for (let i = 0; i < 33; i++) r.unshift(-i - 1);
for (let i = 33; i > 0; i--) {
  if (r.read() !== -i) throw new Error('prepend order');
}
r.push(null);
for (let i = 4032; i < 4096; i++) {
  if (r.read() !== i) throw new Error('wrapped tail');
}
if (r.read() !== null || r.readableLength !== 0) throw new Error('EOF');
console.log('fifo', sum, r.readableLength);
r.destroy();

// Grow a contiguous queue, then wrap its head and force a second growth.
// The decoder may withhold the first half of a character on every push.
const decoded = new stream.Readable({ encoding: 'utf8', highWaterMark: 17, read() {} });
const first = Buffer.from([0xcf]);
const last = new Uint8Array([0x80]);
for (let i = 0; i < 64; i++) {
  if (decoded.push(first) !== (i < 17) || decoded.readableLength !== i) {
    throw new Error('incomplete character affected pressure');
  }
  if (decoded.push(last) !== (i + 1 < 17)) throw new Error('decoded pressure');
}
if (decoded.read(13) !== 'π'.repeat(13)) throw new Error('decoded prefix');
for (let i = 0; i < 20; i++) decoded.push('a');
decoded.unshift('62', 'hex');
decoded.push(null);
if (decoded.readableLength !== 72 || decoded.read() !== 'b' + 'π'.repeat(51) + 'a'.repeat(20)) {
  throw new Error('wrapped decoded queue');
}
if (decoded.read() !== null || decoded.readableLength !== 0) throw new Error('decoded EOF');
decoded.destroy();
