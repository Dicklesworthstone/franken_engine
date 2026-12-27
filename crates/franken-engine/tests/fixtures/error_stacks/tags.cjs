'use strict';
// Which errors of Node's own API carry `[CODE]` in `String(error)` and in the
// first line of `stack`. Only the tag is compared here, not the message.
const util = require('util');
const events = require('events');
const crypto = require('crypto');
const zlib = require('zlib');
const url = require('url');
const path = require('path');
const assert = require('assert');
const stream = require('stream');
const timers = require('timers');
const string_decoder = require('string_decoder');
const querystring = require('querystring');
const async_hooks = require('async_hooks');
const key16 = Buffer.alloc(16);
const tag = (text) => (/^[^:\n]*?\[(\w+)\]/.exec(text) || [])[1] || '-';
const row = (name, e) => {
  if (!(e instanceof Error)) return console.log(`${name} => no error`);
  console.log(`${name} => ${e.name} ${e.code} | ${tag(String(e))} | ${tag(String(e.stack))} | ${tag(Error.prototype.toString.call(e))} | ${Object.keys(e)}`);
};
const calls = {
  'path.join': () => path.join(1),
  'path.format': () => path.format(1),
  'Buffer.alloc size': () => Buffer.alloc(-1),
  'Buffer.alloc type': () => Buffer.alloc('a'),
  'Buffer.from number': () => Buffer.from(5),
  'Buffer.concat': () => Buffer.concat(1),
  'Buffer.compare': () => Buffer.compare(1, 2),
  'Buffer.byteLength': () => Buffer.byteLength(1),
  'buffer encoding': () => Buffer.from('a', 'nope'),
  'buffer toString encoding': () => Buffer.from('a').toString('nope'),
  'buffer read outside': () => Buffer.alloc(3).readUInt32LE(0),
  'buffer read offset': () => Buffer.alloc(9).readUInt8(99),
  'buffer read offset type': () => Buffer.alloc(9).readUInt8('a'),
  'buffer write value': () => Buffer.alloc(9).writeUInt8(999),
  'buffer swap16': () => Buffer.alloc(3).swap16(),
  'buffer fill': () => Buffer.alloc(3).fill('a', 0, 99),
  'buffer copy': () => Buffer.alloc(3).copy(1),
  'buffer equals': () => Buffer.alloc(3).equals(1),
  'btoa': () => btoa(),
  'atob': () => atob('*'),
  'events listener': () => new events().on('x', 1),
  'events max': () => new events().setMaxListeners(-1),
  'events unhandled': () => new events().emit('error', 5),
  'events.once': () => events.setMaxListeners(-1),
  'util.inherits': () => util.inherits(1, 2),
  'util.promisify': () => util.promisify(1),
  'util.callbackify': () => util.callbackify(1),
  'util.styleText': () => util.styleText('nope', 'a'),
  'util.parseArgs unknown': () => util.parseArgs({ args: ['--x'], options: {} }),
  'util.parseArgs positional': () => util.parseArgs({ args: ['x'], options: {} }),
  'util.getSystemErrorName': () => util.getSystemErrorName(5),
  'util.MIMEType': () => new util.MIMEType('nope'),
  'util.TextDecoder': () => new util.TextDecoder('nope'),
  'util.TextDecoder data': () => new util.TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array([255])),
  'util.TextDecoder input': () => new util.TextDecoder().decode(1),
  'setTimeout': () => setTimeout(1),
  'setInterval': () => setInterval(1),
  'setImmediate': () => setImmediate(1),
  'queueMicrotask': () => queueMicrotask(1),
  'nextTick': () => process.nextTick(1),
  'process.hrtime': () => process.hrtime(1),
  'process.emitWarning': () => process.emitWarning(1),
  'process.exitCode': () => { process.exitCode = 'a'; },
  'structuredClone function': () => structuredClone(() => 1),
  'structuredClone nothing': () => structuredClone(),
  'new URL': () => new URL('nope'),
  'new URL nothing': () => new URL(),
  'url.parse': () => url.parse(1),
  'url.fileURLToPath': () => url.fileURLToPath('http://a/b'),
  'url.fileURLToPath type': () => url.fileURLToPath(1),
  'url.pathToFileURL': () => url.pathToFileURL(1),
  'url.format': () => url.format(1),
  'url.domainToASCII': () => url.domainToASCII(),
  'URLSearchParams append': () => new URLSearchParams().append('a'),
  'URLSearchParams pairs': () => new URLSearchParams([['a']]),
  'URLSearchParams this': () => URLSearchParams.prototype.get.call({}, 'a'),
  'querystring': () => querystring.escape({ toString: 1, valueOf: 1 }),
  'querystring escape half': () => querystring.escape('\ud800'),
  'assert.throws': () => assert.throws(1),
  'assert.ok nothing': () => assert(),
  'assert.strictEqual few': () => assert.strictEqual(1),
  'assert.match': () => assert.match('a', 1),
  'assert.equal': () => assert.strictEqual(1, 2),
  'string_decoder': () => new string_decoder.StringDecoder('nope'),
  'string_decoder write': () => new string_decoder.StringDecoder().write(1),
  'zlib level': () => zlib.deflateSync('a', { level: 99 }),
  'zlib level type': () => zlib.deflateSync('a', { level: 'a' }),
  'zlib input': () => zlib.deflateSync(1),
  'zlib data': () => zlib.inflateSync(Buffer.from([1])),
  'zlib wrong data': () => zlib.gunzipSync(Buffer.from('nope nope')),
  'zlib brotli': () => zlib.brotliDecompressSync(Buffer.from('nope nope')),
  'zlib brotli option': () => zlib.brotliCompressSync('a', { params: { 99: 1 } }),
  'zlib too large': () => zlib.gunzipSync(zlib.gzipSync(Buffer.alloc(100)), { maxOutputLength: 5 }),
  'gcm authentication': () => { const d = crypto.createDecipheriv('aes-128-gcm', key16, key16); d.setAuthTag(key16); d.update('a'); d.final(); },
  'crypto.createHash': () => crypto.createHash('nope'),
  'crypto.createHash type': () => crypto.createHash(1),
  'hash update': () => crypto.createHash('sha256').update(1),
  'hash digest twice': () => { const h = crypto.createHash('sha256'); h.digest(); h.digest(); },
  'hash update after': () => { const h = crypto.createHash('sha256'); h.digest(); h.update('a'); },
  'crypto.createHmac': () => crypto.createHmac('nope', 'k'),
  'crypto.createHmac key': () => crypto.createHmac('sha256'),
  'crypto.pbkdf2Sync digest': () => crypto.pbkdf2Sync('a', 'b', 1, 1, 'nope'),
  'crypto.pbkdf2Sync count': () => crypto.pbkdf2Sync('a', 'b', 0, 1, 'sha256'),
  'crypto.pbkdf2Sync length': () => crypto.pbkdf2Sync('a', 'b', 1, -1, 'sha256'),
  'crypto.scryptSync': () => crypto.scryptSync('a', 'b', 1, { N: 3 }),
  'crypto.hkdfSync': () => crypto.hkdfSync('nope', 'a', 'b', 'c', 1),
  'crypto.hkdfSync length': () => crypto.hkdfSync('sha256', 'a', 'b', 'c', 1e6),
  'crypto.timingSafeEqual': () => crypto.timingSafeEqual(Buffer.alloc(1), Buffer.alloc(2)),
  'crypto.timingSafeEqual type': () => crypto.timingSafeEqual(1, 2),
  'crypto.randomBytes': () => crypto.randomBytes(-1),
  'crypto.randomInt': () => crypto.randomInt(5, 1),
  'crypto.randomFillSync': () => crypto.randomFillSync(1),
  'cipher name': () => crypto.createCipheriv('nope', key16, key16),
  'cipher name type': () => crypto.createCipheriv(1, key16, key16),
  'cipher key': () => crypto.createCipheriv('aes-128-cbc', Buffer.alloc(3), key16),
  'cipher iv': () => crypto.createCipheriv('aes-128-cbc', key16, Buffer.alloc(3)),
  'cipher iv type': () => crypto.createCipheriv('aes-128-cbc', key16, 1),
  'cipher final twice': () => { const c = crypto.createCipheriv('aes-128-cbc', key16, key16); c.final(); c.final(); },
  'cipher data': () => crypto.createCipheriv('aes-128-cbc', key16, key16).update(1),
  'gcm tag length': () => crypto.createDecipheriv('aes-128-gcm', key16, key16).setAuthTag(Buffer.alloc(3)),
  'gcm tag early': () => crypto.createCipheriv('aes-128-gcm', key16, key16).getAuthTag(),
  'createSecretKey': () => crypto.createSecretKey(1),
  'createSecretKey text': () => crypto.createSecretKey('a'),
  'createPublicKey': () => crypto.createPublicKey('nope'),
  'createPrivateKey': () => crypto.createPrivateKey(1),
  'KeyObject export': () => crypto.createSecretKey(key16).export({ format: 'nope' }),
  'crypto.sign key': () => crypto.sign('sha256', Buffer.from('a')),
  'crypto.createSign': () => crypto.createSign(1),
  'crypto.createSign name': () => crypto.createSign('nope'),
  'stream pipeline': () => stream.pipeline(new stream.PassThrough()),
  'stream pipeline callback': () => stream.pipeline(new stream.PassThrough(), new stream.PassThrough(), 1),
  'stream write null': () => new stream.PassThrough().write(null),
  'stream write type': () => new stream.PassThrough().write(5),
  'stream encoding': () => new stream.PassThrough().setDefaultEncoding('nope'),
  'stream high water': () => new stream.PassThrough({ highWaterMark: -1 }),
  'Readable.from': () => stream.Readable.from(5),
  'stream.finished': () => stream.finished(5),
  'async_hooks resource': () => new async_hooks.AsyncResource(5),
  'require nothing': () => require(''),
  'require missing': () => require('./nope.js'),
  'require missing core': () => require('node:nope'),
  'AbortSignal reason': () => AbortSignal.abort().throwIfAborted(),
  'AbortSignal constructor': () => new AbortSignal(),
  'AbortSignal.timeout': () => AbortSignal.timeout(-1),
  'Event nothing': () => new Event(),
  'EventTarget listener': () => new EventTarget().addEventListener('a', 1),
  'EventTarget dispatch': () => new EventTarget().dispatchEvent(1),
  'Headers name': () => new Headers({ 'a b': 1 }),
  'Response status': () => new Response('', { status: 1 }),
  'Request url': () => new Request('nope'),
  'Blob': () => new Blob(1),
  'Blob parts': () => new Blob([Symbol('a')]),
  'decodeURIComponent': () => decodeURIComponent('%'),
  // Last, because Node 24 blames later OpenSSL failures on this one.
  'crypto.scryptSync memory': () => crypto.scryptSync('a', 'b', 1, { N: 1048576 }),
};
for (const [name, call] of Object.entries(calls)) {
  try {
    call();
    console.log(`${name} => nothing thrown`);
  } catch (e) {
    row(name, e);
  }
}
const later = [
  ['pbkdf2', (done) => crypto.pbkdf2('a', 'b', 1, 1, 'nope', done)],
  ['write after end', (done) => { const s = new stream.PassThrough(); s.on('error', done); s.end(); s.write('a'); }],
  ['push after end', (done) => { const s = new stream.Readable({ read() {} }); s.on('error', done); s.push(null); s.push('a'); }],
  ['no _read', (done) => { const s = new stream.Readable(); s.on('error', done); s.read(); }],
  ['no _write', (done) => { const s = new stream.Writable(); s.on('error', done); s.write('a'); }],
  ['premature close', (done) => { const s = new stream.PassThrough(); stream.finished(s, done); s.destroy(); }],
  ['write after destroy', (done) => { const s = new stream.PassThrough(); s.destroy(); s.write('a', done); }],
  ['chunk type from read', (done) => { const s = new stream.Readable({ read() { this.push(5); } }); s.on('error', done); s.resume(); }],
  ['callback twice', (done) => { const s = new stream.Writable({ write(c, e, cb) { cb(); cb(); } }); s.on('error', done); s.write('a'); }],
  ['pipeline aborted', (done) => { const c = new AbortController(); stream.addAbortSignal(c.signal, new stream.PassThrough()).on('error', done); c.abort(); }],
  ['events.once aborted', (done) => { events.once(new events(), 'x', { signal: AbortSignal.abort() }).catch(done); }],
  ['timers aborted', (done) => { require('timers/promises').setTimeout(1, 1, { signal: AbortSignal.abort() }).catch(done); }],
  ['callbackify nothing', (done) => { util.callbackify(() => Promise.reject(null))(done); }],
  ['gunzip data', (done) => { zlib.gunzip(Buffer.from('nope nope'), done); }],
  ['gunzip stream data', (done) => { const s = zlib.createGunzip(); s.on('error', done); s.end(Buffer.from('nope nope')); }],
  ['import missing', (done) => { import('node:nope').catch(done); }],
];
(function next() {
  const [name, run] = later.shift() ?? [];
  if (!name) return;
  let ended = false;
  const done = (e) => { if (!ended) { ended = true; row(name, e); setImmediate(next); } };
  try { run(done); } catch (e) { console.log(`${name} threw`); done(e); }
  setTimeout(() => { if (!ended) { ended = true; console.log(`${name} => never`); next(); } }, 50);
})();
