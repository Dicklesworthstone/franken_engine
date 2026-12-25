'use strict';
// The system errors that `util` knows, `util._extend`, and `util.promisify` of
// the timers that every program has.
const util = require('util');

const early = util.promisify(setTimeout);
const earlyImmediate = util.promisify(setImmediate);

for (const err of [-2, -1, -12345, 0, 5, -2.5, 'a', undefined, null, -4095, -3008, NaN, -Infinity, -2n, -(2 ** 60), {}]) {
  for (const name of ['getSystemErrorName', 'getSystemErrorMessage']) {
    let text;
    try { text = JSON.stringify(util[name](err)); } catch (e) { text = `${e.name} ${e.code} ${e.message}`; }
    console.log(`${name} ${util.inspect(err)} => ${text}`);
  }
}
const map = util.getSystemErrorMap();
console.log(map instanceof Map, map.size, map === util.getSystemErrorMap());
for (const [number, [name, text]] of map) console.log(number, name, text);

const target = { a: 1, b: 1 };
console.log(util._extend(target, { b: 2, c: 3 }) === target, target);
console.log(util._extend(target, null) === target, util._extend(target, 5) === target, target);
console.log(util._extend.length, util.getSystemErrorName.length, util.getSystemErrorMap.length);

const promises = require('timers/promises');
const timers = require('timers');
console.log(early === promises.setTimeout, earlyImmediate === promises.setImmediate);
console.log(util.promisify(setTimeout) === early, util.promisify(timers.setTimeout) === early);
console.log(setTimeout[util.promisify.custom] === early);
early(1, 'late').then((value) => console.log('timeout', value))
  .then(() => earlyImmediate('soon')).then((value) => console.log('immediate', value));
const stop = new AbortController();
early(1000, 'never', { signal: stop.signal }).catch((e) => console.log(e.name, e.code));
stop.abort();
