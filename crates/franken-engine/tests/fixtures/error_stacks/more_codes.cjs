// What the first table left open: orders of checks and texts with two parts.
const crypto = require('crypto');
const os = require('os');
const show = (name, run) => {
  let out;
  try {
    const value = run();
    out = `gives ${value === undefined ? 'undefined' : typeof value}`;
  } catch (e) {
    out = `${e.name} ${e.code} | ${String(e)}`;
  }
  console.log(`${name} => ${out}`);
};
show('randomInt nothing', () => crypto.randomInt());
show('randomInt string', () => crypto.randomInt('a'));
show('randomInt half', () => crypto.randomInt(1.5));
show('randomInt min', () => crypto.randomInt('a', 5));
show('randomInt max', () => crypto.randomInt(1, 'a'));
show('randomInt zero', () => crypto.randomInt(0));
show('randomInt equal', () => crypto.randomInt(5, 5));
show('randomInt far', () => crypto.randomInt(2 ** 48));
show('randomInt far apart', () => crypto.randomInt(-5, 2 ** 48));
show('randomInt callback', () => crypto.randomInt(1, 5, 5));
show('randomInt null callback', () => crypto.randomInt(1, null));
show('randomInt callback before range', () => crypto.randomInt('a', 5, 5));
show('hash.update after digest', () => { const h = crypto.createHash('sha256'); h.digest(); h.update(1); });
show('sign.update after sign', () => { const s = crypto.createSign('sha256'); try { s.sign('x'); } catch {} s.update(1); });
show('createHmac key first', () => crypto.createHmac('nope', 1));
show('createHmac no key', () => crypto.createHmac('nope'));
show('pbkdf2 function as digest', () => crypto.pbkdf2('a', 'b', 1, 1, () => {}));
show('pbkdf2 digest or callback', () => crypto.pbkdf2('a', 'b', 1, 1, 'nope'));
show('pbkdf2Sync digest last', () => crypto.pbkdf2Sync('a', 'b', 0, 1, 'nope'));
show('scryptSync maxmem exact', () => crypto.scryptSync('a', 'b', 1, { N: 1024, r: 8, p: 1, maxmem: 128 * 8 + 128 * 8 * 1026 }));
show('scryptSync maxmem one less', () => crypto.scryptSync('a', 'b', 1, { N: 1024, r: 8, p: 1, maxmem: 128 * 8 + 128 * 8 * 1026 - 1 }));
show('scryptSync N for r', () => crypto.scryptSync('a', 'b', 1, { N: 65536, r: 1, p: 1 }));
show('scryptSync p for r', () => crypto.scryptSync('a', 'b', 1, { N: 2, r: 8, p: 2 ** 28, maxmem: 2 ** 50 }));
show('scrypt callback before memory', () => crypto.scrypt('a', 'b', 1, { N: 3 }, 5));
show('scrypt options before callback', () => crypto.scrypt('a', 'b', 1, { N: 'a' }, 5));
show('sign key zero', () => crypto.sign('sha256', 'a', 0));
show('verify no key', () => crypto.verify('sha256', 'a', undefined, Buffer.from('a')));
show('verify text signature', () => crypto.verify('sha256', 'a', 'a', 'a'));
show('verify storage signature', () => crypto.verify('sha256', 'a', 'a', new ArrayBuffer(1)));
show('sign algorithm null', () => crypto.sign(null, 1, 'a'));
show('getPriority', () => os.getPriority('a'));
show('getPriority far', () => os.getPriority(2 ** 40));
show('setPriority', () => os.setPriority(0, 1000));
show('setPriority half', () => os.setPriority(0, 1.5));
show('generateKeyPairSync', () => crypto.generateKeyPairSync(5));
show('write empty encoding', () => Buffer.alloc(4).write('ab', ''));
show('write offset', () => Buffer.alloc(4).write('ab', 9));
show('write offset half', () => Buffer.alloc(4).write('ab', 1.5));
show('write length far', () => Buffer.alloc(4).write('ab', 0, 9));
show('write length below', () => Buffer.alloc(4).write('ab', 0, -1));
show('copy floor', () => Buffer.alloc(4).copy(Buffer.alloc(4), -0.5));
show('copy unsafe', () => Buffer.alloc(4).copy(Buffer.alloc(4), -(2 ** 60)));
show('copy symbol', () => Buffer.alloc(4).copy(Buffer.alloc(4), Symbol()));
show('copy into words', () => Buffer.from([1, 2, 3, 4]).copy(new Uint16Array(4)));
show('copy into words, start', () => Buffer.from([1, 2, 3, 4]).copy(new Uint16Array(4), 7));
show('compare empty', () => console.log(Buffer.from('ab').compare(Buffer.from('ab'), 2, 2, 2, 2), Buffer.from('ab').compare(Buffer.from('ab'), 1, 1), Buffer.from('ab').compare(Buffer.from('ab'), 0, 1, 2, 2), Buffer.from('ab').compare(Buffer.from('ab'), 99, 1, 99, 1)));
show('Buffer.compare second first', () => Buffer.compare(1, 2));
// Errors that are DOMExceptions, and arguments that convert themselves.
const thrown = (name, run) => {
  try {
    console.log(`${name} gives ${run()}`);
  } catch (e) {
    console.log(`${name} throws ${e.constructor.name} ${e instanceof DOMException} ${Object.keys(e)} ${e.code} | ${String(e)}`);
  }
};
const says = (text) => ({ toString: () => text });
const buffer = new ArrayBuffer(1);
const querystring = require('querystring');
thrown('btoa', () => btoa('\u{1f600}'));
thrown('clone function', () => structuredClone(() => 1));
thrown('clone, transferred twice', () => structuredClone(buffer, { transfer: [buffer, buffer] }));
const gone = new ArrayBuffer(4);
structuredClone(gone, { transfer: [gone] });
for (const [name, value] of Object.entries({ buffer: gone, view: new Uint8Array(4), weakref: new WeakRef({}), url: new URL('http://a/'), params: new URLSearchParams('a=1'), headers: new Headers(), request: new Request('http://a/'), response: new Response('') })) {
  thrown(`clone ${name}`, () => structuredClone({ a: [value] }).a.length);
}
for (const [name, transfer] of Object.entries({ number: [1], second: [new ArrayBuffer(1), null], object: [{}], view: [new Uint8Array(1)], shared: [new SharedArrayBuffer(1)], detached: [gone], 'no list': 5, 'no iterator': {}, null: null })) {
  thrown(`transfer ${name}`, () => structuredClone(1, { transfer }));
}
thrown('clone options', () => structuredClone(1, 5));
// A view whose buffer is gone, one that its buffer became too short for, and
// classes that have no clone.
const early = new ArrayBuffer(4);
const tracking = new ArrayBuffer(16, { maxByteLength: 16 });
const lost = { fixed: new Uint8Array(early), tracking: new Uint8Array(tracking, 4), node: Buffer.from(tracking, 4, 4), data: new DataView(tracking, 4) };
structuredClone(1, { transfer: [early, tracking] });
const shrunk = new ArrayBuffer(16, { maxByteLength: 16 });
const short = { 'short view': new Uint8Array(shrunk, 4, 4), 'short buffer': Buffer.from(shrunk, 4, 4), 'short data view': new DataView(shrunk, 4) };
shrunk.resize(2);
const form = new FormData();
form.own = 1;
const classes = { form: new FormData(), 'form with a property': form, registry: new FinalizationRegistry(() => {}), segments: new Intl.Segmenter('en').segment('a') };
for (const service of ['NumberFormat', 'DateTimeFormat', 'Collator', 'PluralRules', 'ListFormat', 'RelativeTimeFormat', 'Segmenter']) classes[service] = new Intl[service]('en');
for (const [name, value] of Object.entries({ ...lost, ...short, ...classes })) thrown(`clone ${name}`, () => typeof structuredClone([value]));
thrown('clone an object made of FormData', () => JSON.stringify(structuredClone(Object.create(FormData.prototype, { a: { value: 1, enumerable: true } }))));
const gives = (iterator) => ({ [Symbol.iterator]: () => iterator });
for (const [name, transfer] of Object.entries({ 'iterator 5': { [Symbol.iterator]: 5 }, 'iterator null': { [Symbol.iterator]: null }, 'gives 5': gives(5), 'gives null': gives(null), 'gives {}': gives({}), 'next is 5': gives({ next: 5 }), 'next gives 5': gives({ next: () => 5 }), 'next throws': gives({ next() { throw new RangeError('mine'); } }), 'done at once': gives({ next: () => ({ done: true }) }), function: () => 1 })) {
  thrown(`transfer ${name}`, () => structuredClone(1, { transfer }));
}
thrown('escape object', () => querystring.escape(says('a b')));
thrown('escape array', () => querystring.escape(['a b', 1]));
thrown('escape symbol', () => querystring.escape(Symbol('s')));
thrown('escape object that throws', () => querystring.escape({ toString() { throw new Error('mine'); } }));
thrown('unescape object', () => querystring.unescape(says('a%20b')));
thrown('params, symbol key', () => new URLSearchParams({ [Symbol('s')]: 1, get a() { console.log('read a'); return 1; } }));
thrown('params, hidden symbol key', () => new URLSearchParams(Object.defineProperty({ a: 1 }, Symbol('s'), { value: 1 })));
thrown('decoder label object', () => new TextDecoder(says('utf-16le')).encoding);
thrown('decoder label array', () => new TextDecoder(['latin1']).encoding);
thrown('decoder label object that throws', () => new TextDecoder({ toString() { throw new Error('mine'); } }));
thrown('copy to an object', () => { const to = Buffer.alloc(3); return Buffer.from('ab').copy(to, { valueOf: () => 1 }) + to.toString('hex'); });
for (const target of [new DataView(new ArrayBuffer(6), 1), new Float64Array(1), new ArrayBuffer(6), [0, 0]]) {
  thrown(`copy to ${target.constructor.name}`, () => `${Buffer.from('abcd').copy(target, 1, 1, 3)} ${Buffer.from(target.buffer).toString('hex')}`);
}
thrown('copy from a bigint', () => Buffer.from('ab').copy(Buffer.alloc(2), 0, 1n));
thrown('copy, target detached meanwhile', () => { const to = new Uint8Array(2); return Buffer.from('ab').copy(to, { valueOf() { structuredClone(to.buffer, { transfer: [to.buffer] }); return 0; } }); });
const dom = (error) => [error.name, error.message, error.code, 'cause' in error, String(error.cause), error instanceof DOMException].join(', ');
const aborted = new DOMException('text', 'AbortError');
thrown('clone DOMException', () => dom(structuredClone(aborted)));
thrown('clone DOMException, stack', () => structuredClone(aborted).stack === aborted.stack);
thrown('clone DOMException, tag', () => Object.prototype.toString.call(structuredClone({ aborted }).aborted));
thrown('clone DOMException, own name', () => dom(structuredClone(new DOMException('m', 'Mine'))));
thrown('clone DOMException, cause', () => dom(structuredClone(new DOMException('m', { name: 'AbortError', cause: 5 }))));
thrown('clone abort reason', () => dom(structuredClone(AbortSignal.abort().reason)));
for (const [name, options] of Object.entries({ both: { name: 'AbortError', cause: 5 }, name: { name: 'AbortError' }, empty: {}, array: [], null: null, undefined, number: 5, 'undefined cause': { name: 'A', cause: undefined }, inherited: Object.create({ name: 'I', cause: 'up' }), 'symbol name': { name: Symbol('s') }, 'name that throws': { get name() { throw new Error('mine'); } }, 'cause that throws': { get cause() { throw new Error('mine'); } } })) {
  thrown(`DOMException options ${name}`, () => dom(new DOMException('m', options)));
}
thrown('DOMException order', () => {
  const log = [];
  const options = { get name() { log.push('name'); return { toString() { log.push('text'); return 'N'; } }; }, get cause() { log.push('cause'); return 1; } };
  const error = new DOMException({ toString() { log.push('message'); return 'x'; } }, options);
  return `${log} ${dom(error)}`;
});
