'use strict';
// What a program gets when it misuses Node's own functions: class, code and
// the text of the error, which for most of them shows the code.
const crypto = require('crypto');
const { Blob } = require('buffer');
const key16 = Buffer.alloc(16);
const show = (name, call) => {
  let line;
  try {
    const value = call();
    line = `gives ${typeof value === 'object' && value !== null ? value.constructor.name : String(value)}`;
  } catch (e) {
    const text = String(e);
    const first = String(e.stack).slice(0, text.length);
    line = `${e.name} ${e.code} | ${text}${first === text ? '' : ` | stack: ${first}`}`;
  }
  console.log(`${name} => ${line}`);
};
const every = (name, values, call) => {
  for (const [shown, value] of values) show(`${name} ${shown}`, () => call(value));
};
const wrong = [['undefined', undefined], ['null', null], ['number', 5], ['string', 'a'], ['object', {}], ['array', [1]],
  ['function', function f() {}], ['symbol', Symbol('s')], ['wide', new Uint16Array(2)], ['storage', new ArrayBuffer(2)]];
const bounds = [['undefined', undefined], ['null', null], ['below', -1], ['above', 99], ['far', 2 ** 40], ['half', 1.5], ['NaN', NaN],
  ['Infinity', Infinity], ['string', '1'], ['words', 'a'], ['object', {}]];

every('Buffer.compare first', wrong, (value) => Buffer.compare(value, key16));
every('Buffer.compare second', wrong, (value) => Buffer.compare(key16, value));
every('compare', wrong, (value) => key16.compare(value));
every('equals', wrong, (value) => key16.equals(value));
every('copy', wrong.filter(([name]) => name !== 'wide'), (value) => key16.copy(value));
every('compare targetStart', bounds, (value) => key16.compare(key16, value));
every('compare targetEnd', bounds, (value) => key16.compare(key16, 0, value));
every('compare sourceStart', bounds, (value) => key16.compare(key16, 0, 16, value));
every('compare sourceEnd', bounds, (value) => key16.compare(key16, 0, 16, 0, value));
every('copy targetStart', bounds, (value) => key16.copy(Buffer.alloc(3), value));
every('copy sourceStart', bounds, (value) => key16.copy(Buffer.alloc(3), 0, value));
every('copy sourceEnd', bounds, (value) => key16.copy(Buffer.alloc(3), 0, 0, value));
show('Buffer.from encoding', () => Buffer.from('a', 'nope'));
show('Buffer.from no text', () => Buffer.from('', 'nope'));
show('Buffer.from encoding in capitals', () => Buffer.from('a', 'NOPE'));
show('Buffer.byteLength encoding', () => Buffer.byteLength('abc', 'nope'));
show('write encoding', () => key16.write('a', 'nope'));
show('write encoding after a length', () => key16.write('a', 0, 1, 'NoPe'));
show('write number', () => key16.write(5));
show('write nothing', () => key16.write());
show('toString encoding', () => key16.toString('nope'));
for (const [method, size] of [['swap16', 3], ['swap32', 6], ['swap64', 12]]) show(method, () => Buffer.alloc(size)[method]());

show('new TextDecoder label', () => new TextDecoder('nope'));
show('new TextDecoder label with room', () => new TextDecoder(' UTF8 ').encoding.length);
show('new TextDecoder number', () => new TextDecoder(5));
every('new TextDecoder options', wrong.filter(([name]) => !['wide', 'storage', 'array'].includes(name)), (value) => new TextDecoder('utf-8', value));
show('decode bytes', () => new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array([255])));
show('decode half a unit', () => new TextDecoder('utf-16le', { fatal: true }).decode(new Uint8Array([0])));
every('decode', wrong.filter(([name]) => !['wide', 'storage'].includes(name)), (value) => new TextDecoder().decode(value));
every('encodeInto source', wrong.filter(([name]) => name !== 'symbol'), (value) => new TextEncoder().encodeInto(value, new Uint8Array(3)));
every('encodeInto target', wrong, (value) => new TextEncoder().encodeInto('a', value));

show('new URLSearchParams short pair', () => new URLSearchParams([['a']]));
show('new URLSearchParams long pair', () => new URLSearchParams([['a', 'b', 'c']]));
show('new URLSearchParams number', () => new URLSearchParams([1]));
show('new URLSearchParams null', () => new URLSearchParams([null]));
show('new URLSearchParams object', () => new URLSearchParams([{}]));
show('new URLSearchParams string', () => new URLSearchParams(['ab']));
show('new URLSearchParams no iterator', () => new URLSearchParams({ [Symbol.iterator]: 1 }));
show('params get on another object', () => URLSearchParams.prototype.get.call({}, 'a'));
show('params get', () => new URLSearchParams().get());
show('params set', () => new URLSearchParams().set('a'));
show('params forEach', () => new URLSearchParams().forEach(1));

show('createHash', () => crypto.createHash('nope'));
every('createHash', wrong.filter(([name]) => name !== 'string'), (value) => crypto.createHash(value));
every('hash.update', wrong.filter(([name]) => name !== 'string'), (value) => crypto.createHash('sha256').update(value));
show('createHmac', () => crypto.createHmac('nope', 'k'));
show('createHmac number', () => crypto.createHmac(1, 'k'));
show('hmac.update number', () => crypto.createHmac('sha256', 'k').update(1));
show('pbkdf2Sync digest', () => crypto.pbkdf2Sync('a', 'b', 1, 1, 'nope'));
show('pbkdf2Sync no digest', () => crypto.pbkdf2Sync('a', 'b', 1, 1));
show('pbkdf2Sync password', () => crypto.pbkdf2Sync(1, 'b', 1, 1, 'sha256'));
show('pbkdf2Sync nothing', () => crypto.pbkdf2Sync());
show('pbkdf2Sync salt', () => crypto.pbkdf2Sync('a', {}, 1, 1, 'sha256'));
every('pbkdf2Sync iterations', [['zero', 0], ...bounds.filter(([name]) => name !== 'above')], (value) => crypto.pbkdf2Sync('a', 'b', value, 1, 'sha256'));
every('pbkdf2Sync keylen', bounds.filter(([name]) => name !== 'above'), (value) => crypto.pbkdf2Sync('a', 'b', 1, value, 'sha256'));
show('pbkdf2 no callback', () => crypto.pbkdf2('a', 'b', 1, 1, 'sha256'));
show('pbkdf2 callback', () => crypto.pbkdf2('a', 'b', 1, 1, 'sha256', 5));
show('scryptSync password', () => crypto.scryptSync(1, 'b', 1));
show('scryptSync salt', () => crypto.scryptSync('a', null, 1));
every('scryptSync keylen', bounds.filter(([name]) => name !== 'above'), (value) => crypto.scryptSync('a', 'b', value));
for (const option of ['N', 'cost', 'r', 'blockSize', 'p', 'parallelization', 'maxmem']) {
  every(`scryptSync ${option}`, [['below', -1], ['half', 1.5], ['string', '1'], ['null', null]], (value) => crypto.scryptSync('a', 'b', 1, { [option]: value }));
}
show('scryptSync N odd', () => crypto.scryptSync('a', 'b', 1, { N: 3 }));
show('scryptSync N one', () => crypto.scryptSync('a', 'b', 1, { N: 1 }));
show('scryptSync defaults for zero', () => crypto.scryptSync('a', 'b', 4, { N: 0, r: 0, p: 0, maxmem: 0 }).toString('hex') === crypto.scryptSync('a', 'b', 4).toString('hex'));
show('scryptSync memory', () => crypto.scryptSync('a', 'b', 1, { N: 1048576 }));
show('scryptSync N twice', () => crypto.scryptSync('a', 'b', 1, { N: 2, cost: 2 }));
show('scryptSync options', () => crypto.scryptSync('a', 'b', 1, 5));
show('scrypt no callback', () => crypto.scrypt('a', 'b', 1));
show('sign no key', () => crypto.sign('sha256', Buffer.from('a')));
show('sign data', () => crypto.sign('sha256', 1, 'a'));
show('sign nothing', () => crypto.sign());
show('sign algorithm', () => crypto.sign(1, 'a', 'a'));
show('verify data', () => crypto.verify('sha256', 1, 'a', Buffer.from('a')));
show('verify signature', () => crypto.verify('sha256', 'a', 'a', 1));
show('createSign', () => crypto.createSign(1));
show('createSign nothing', () => crypto.createSign());
show('createSign name', () => crypto.createSign('nope'));
show('createVerify', () => crypto.createVerify(1));
show('sign.update', () => crypto.createSign('sha256').update(1));
show('verify.update', () => crypto.createVerify('sha256').update({}));
show('timingSafeEqual', () => crypto.timingSafeEqual(1, key16));
show('timingSafeEqual second', () => crypto.timingSafeEqual(key16, 'a'));

show('new AbortSignal', () => new AbortSignal());
every('AbortSignal.timeout', bounds.filter(([name]) => name !== 'above'), (value) => AbortSignal.timeout(value));
every('AbortSignal.any', wrong.filter(([name]) => !['wide', 'storage'].includes(name)), (value) => AbortSignal.any(value));
show('AbortSignal.any object inside', () => AbortSignal.any([new AbortController().signal, {}]));
show('new Event', () => new Event());
every('new Event options', wrong.filter(([name]) => !['wide', 'storage'].includes(name)), (value) => new Event('a', value));
show('new CustomEvent', () => new CustomEvent());
every('addEventListener', wrong.filter(([name]) => !['wide', 'storage', 'undefined', 'null'].includes(name)), (value) => new EventTarget().addEventListener('a', value));
show('addEventListener no listener', () => new EventTarget().addEventListener('a'));
show('addEventListener nothing', () => new EventTarget().addEventListener());
show('removeEventListener no listener', () => new EventTarget().removeEventListener('a'));
every('dispatchEvent', wrong.filter(([name]) => !['wide', 'storage'].includes(name)), (value) => new EventTarget().dispatchEvent(value));
show('dispatchEvent nothing', () => new EventTarget().dispatchEvent());
show('dispatchEvent on another object', () => EventTarget.prototype.dispatchEvent.call({}, new Event('a')));
show('aborted on another object', () => Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get.call({}));
show('abort on another object', () => AbortController.prototype.abort.call({}));

every('new Blob', wrong.filter(([name]) => !['wide', 'storage', 'array', 'undefined'].includes(name)), (value) => new Blob(value));
show('new Blob symbol inside', () => new Blob([Symbol('a')]));
show('new Blob options', () => new Blob([], 5));
show('blob text on another object', () => Object.getOwnPropertyDescriptor(Blob.prototype, 'size').get.call({}));

show('require nothing', () => require());
show('require empty', () => require(''));
show('require number', () => require(5));
show('require object', () => require({}));
show('structuredClone', () => structuredClone());
