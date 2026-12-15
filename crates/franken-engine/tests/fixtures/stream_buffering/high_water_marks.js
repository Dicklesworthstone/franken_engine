// Shared by native engine execution and the live Node source differential.
const stream = require('stream');
function check(value, message) { if (!value) throw new Error(message); }
let refusals = 0;
function refused(action, name, code) {
  let caught;
  try { action(); } catch (error) { caught = error; }
  check(caught && caught.name === name && caught.code === code, 'wrong buffering refusal: ' + code);
  refusals++;
}
const byteDefault = stream.getDefaultHighWaterMark(false);
const objectDefault = stream.getDefaultHighWaterMark(true);
const original = new stream.Readable({ read() {} });
const constructors = ['Readable', 'Writable', 'Duplex', 'Transform', 'PassThrough'];
let coerced = 0;
const coercible = { valueOf() { coerced++; return 4; }, toString() { coerced++; return '4'; } };
const invalid = [-1, 0.5, NaN, Infinity, -Infinity, '4', true, {}, [], coercible, 1n, Symbol('size')];
for (const name of constructors) {
  for (const value of invalid) {
    refused(() => new stream[name]({ highWaterMark: value }), 'TypeError', 'ERR_INVALID_ARG_VALUE');
  }
}
for (const name of ['Duplex', 'Transform', 'PassThrough']) {
  for (const key of ['readableHighWaterMark', 'writableHighWaterMark']) {
    for (const value of invalid) {
      const options = {}; options[key] = value;
      refused(() => new stream[name](options), 'TypeError', 'ERR_INVALID_ARG_VALUE');
    }
  }
}
check(coerced === 0, 'constructor coerced a buffer limit');

stream.setDefaultHighWaterMark(false, 8);
stream.setDefaultHighWaterMark(true, 3);
check(stream.getDefaultHighWaterMark() === 8, 'byte default');
check(stream.getDefaultHighWaterMark(true) === 3, 'object default');
check(require('node:stream').getDefaultHighWaterMark(false) === 8, 'CJS alias defaults');
check(original.readableHighWaterMark === byteDefault, 'existing stream changed');
const bytes = new stream.Readable({ read() {} });
check(bytes.push('1234567') === true && bytes.push('8') === false, 'byte default backpressure');
check(bytes.read(8).toString() === '12345678', 'byte default delivery'); bytes.destroy();
const objects = new stream.Readable({ objectMode: true, read() {} });
const first = {};
check(objects.push(first) === true && objects.push(2) === true && objects.push(3) === false,
  'object default backpressure');
check(objects.read() === first, 'object default delivery'); objects.destroy();
const writes = [];
const writable = new stream.Writable({ objectMode: true,
  write(chunk, encoding, done) { writes.push(chunk); done(); }
});
writable.cork();
check(writable.write(0) === true && writable.write(1) === true && writable.write(2) === false,
  'writable default backpressure');
writable.uncork(); writable.end();
check(writes.join(',') === '0,1,2', 'writable default delivery');
for (const name of constructors) {
  const byte = new stream[name]();
  const object = new stream[name]({ objectMode: true });
  if (byte.readableHighWaterMark !== undefined) {
    check(byte.readableHighWaterMark === 8, name + ' byte read default');
    check(object.readableHighWaterMark === 3, name + ' object read default');
  }
  if (byte.writableHighWaterMark !== undefined) {
    check(byte.writableHighWaterMark === 8, name + ' byte write default');
    check(object.writableHighWaterMark === 3, name + ' object write default');
  }
  byte.destroy(); object.destroy();
}
const split = new stream.Duplex({ readableObjectMode: true });
check(split.readableHighWaterMark === 3 && split.writableHighWaterMark === 8, 'split object mode');
split.destroy();
const reverse = new stream.Duplex({ writableObjectMode: true });
check(reverse.readableHighWaterMark === 8 && reverse.writableHighWaterMark === 3, 'reverse object mode');
reverse.destroy();
const explicit = new stream.Duplex({
  highWaterMark: 7, readableHighWaterMark: -1, writableHighWaterMark: 'invalid'
});
check(explicit.readableHighWaterMark === 7 && explicit.writableHighWaterMark === 7, 'explicit precedence');
explicit.destroy();
const side = new stream.Duplex({ highWaterMark: null, readableHighWaterMark: 2, writableHighWaterMark: 5 });
check(side.readableHighWaterMark === 2 && side.writableHighWaterMark === 5, 'duplex side overrides');
side.destroy();
const inherited = new stream.Readable(Object.create({ highWaterMark: 11 }));
check(inherited.readableHighWaterMark === 11, 'inherited option'); inherited.destroy();
for (const value of [0, -0, 1, 9007199254740992]) {
  const r = new stream.Readable({ highWaterMark: value });
  check(Object.is(r.readableHighWaterMark, value), 'valid constructor integer changed'); r.destroy();
}
const noValue = new stream.Readable({ highWaterMark: null });
check(noValue.readableHighWaterMark === 8, 'null must use default'); noValue.destroy();

for (const objectMode of [false, true]) {
  for (const value of invalid.concat([undefined, null, 9007199254740992])) {
    const previous = stream.getDefaultHighWaterMark(objectMode);
    refused(() => stream.setDefaultHighWaterMark(objectMode, value),
      typeof value === 'number' ? 'RangeError' : 'TypeError',
      typeof value === 'number' ? 'ERR_OUT_OF_RANGE' : 'ERR_INVALID_ARG_TYPE');
    check(stream.getDefaultHighWaterMark(objectMode) === previous, 'failed default update changed state');
  }
}
check(coerced === 0, 'setter coerced a buffer limit');
for (const name of ['getDefaultHighWaterMark', 'setDefaultHighWaterMark']) {
  const descriptor = Object.getOwnPropertyDescriptor(stream, name);
  check(descriptor.enumerable && descriptor.configurable && descriptor.writable, 'export descriptor');
}
check(stream.getDefaultHighWaterMark.length === 1 && stream.setDefaultHighWaterMark.length === 2, 'export arity');
let getters = '';
const observed = new stream.Readable({ get highWaterMark() { getters += 'h'; return 6; } });
check(getters === 'hh' && observed.readableHighWaterMark === 6, 'option getter order'); observed.destroy();
const abrupt = new Error('buffer limit getter');
let caught;
try { new stream.Readable({ get highWaterMark() { throw abrupt; } }); } catch (error) { caught = error; }
check(caught === abrupt, 'getter throw identity');

stream.setDefaultHighWaterMark(false, 0);
stream.setDefaultHighWaterMark(true, 0);
const zeroRead = new stream.Readable({ read() {} });
const zeroWrite = new stream.Writable({ objectMode: true, write(chunk, encoding, done) { done(); } });
check(zeroRead.readableHighWaterMark === 0 && zeroWrite.writableHighWaterMark === 0, 'zero default');
check(zeroWrite.write(1) && !zeroWrite.writableNeedDrain, 'synchronous write at zero limit');
let pending;
const held = new stream.Writable({ write(chunk, encoding, done) { pending = done; } });
check(held.write(Buffer.from('')) && !held.writableNeedDrain, 'empty pending write');
pending();
check(!held.write('x') && held.writableNeedDrain, 'nonempty pending write');
let drains = 0;
held.on('drain', () => { drains++; });
pending();
check(drains === 1 && !held.writableNeedDrain, 'pending write drains once');
held.destroy();
zeroRead.destroy(); zeroWrite.destroy();
stream.setDefaultHighWaterMark(false, byteDefault);
stream.setDefaultHighWaterMark(true, objectDefault);
original.destroy();
console.log('buffer-limits', refusals, coerced, stream.getDefaultHighWaterMark(false) === byteDefault,
  stream.getDefaultHighWaterMark(true) === objectDefault);

const order = [];
const mixed = new stream.Writable({
  objectMode: true, highWaterMark: 1, write(chunk, encoding, done) { done(); }
});
function shared() { order.push('callback'); }
mixed.write(1, shared);
process.nextTick(() => order.push('marker'));
mixed.write(2);
mixed.write(3, shared);
mixed.end(() => order.push('end'));

let constructions = 0;
for (const name of ['Duplex', 'Transform', 'PassThrough']) {
  refused(() => new stream[name]({
    writableHighWaterMark: -1,
    construct(done) { constructions++; done(); }
  }), 'TypeError', 'ERR_INVALID_ARG_VALUE');
}
setImmediate(() => {
  check(order.join(',') === 'callback,callback,marker,end', 'mixed write completion order');
  check(constructions === 0, 'a failed constructor started acquiring resources');
  console.log('failed-construction', constructions);
});
