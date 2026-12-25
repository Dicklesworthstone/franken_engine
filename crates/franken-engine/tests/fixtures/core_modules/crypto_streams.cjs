// Hashes, HMACs, ciphers, signers and verifiers as streams (bd-mrxny).
const crypto = require('crypto');
const { pipeline, Readable, Writable, Transform, PassThrough, Duplex, Stream } = require('stream');
const EventEmitter = require('events');
const key = Buffer.alloc(32, 7), iv = Buffer.alloc(16, 9), n12 = Buffer.alloc(12, 3);
const say = (...parts) => console.log(...parts);
const text = (v) => (Buffer.isBuffer(v) ? v.toString('hex') : String(v));
const failure = (e) => `${e.name} ${e.code}: ${e.message}`;
const attempt = (name, f) => { let out; try { out = f(); } catch (e) { out = failure(e); } say(name + ':', out); };
const kinds = {
  hash: () => crypto.createHash('sha256'),
  hmac: () => crypto.createHmac('sha256', 'key'),
  cipher: () => crypto.createCipheriv('aes-256-cbc', key, iv),
  decipher: () => crypto.createDecipheriv('aes-256-cbc', key, iv),
  sign: () => crypto.createSign('sha256'),
  verify: () => crypto.createVerify('sha256'),
};
// What they are.
for (const [name, make] of Object.entries(kinds)) {
  const one = make();
  attempt(name + ' class', () => [one.constructor.name, Object.prototype.toString.call(one), typeof one].join());
  attempt(name + ' is a', () => [Transform, Duplex, Readable, Writable, Stream, EventEmitter].map((c) => one instanceof c).join());
  attempt(name + ' has', () => ['write', 'end', 'on', 'once', 'emit', 'pipe', 'read', 'push', 'destroy', 'unpipe', 'resume', 'cork', 'setEncoding', 'update'].map((m) => typeof one[m]).join());
  attempt(name + ' in', () => ['write', 'pipe', 'on', 'update', 'nothing'].map((m) => m in one).join());
  attempt(name + ' state', () => [one.readable, one.writable, one.destroyed, one.writableEnded, one.readableEnded, one.writableObjectMode, one.writableHighWaterMark, one.readableHighWaterMark].join());
  attempt(name + ' chain', () => { const c = crypto[one.constructor.name]; return [typeof c, one instanceof c, Object.getPrototypeOf(one) === c.prototype, c.length].join(); });
}
for (const c of ['Hash', 'Hmac', 'Cipheriv', 'Decipheriv', 'Sign', 'Verify']) {
  attempt('members of ' + c, () => Object.getOwnPropertyNames(crypto[c].prototype).sort().join());
}
attempt('hash by class', () => crypto.Hash('sha256').update('a').digest('hex'));
attempt('hash by new', () => new crypto.Hash('sha256').update('a').digest('hex'));
attempt('cipher by class', () => crypto.Cipheriv('aes-256-cbc', key, iv).update('0123456789abcdef', 'utf8', 'hex'));
attempt('copy is a Hash', () => crypto.createHash('sha256').copy() instanceof crypto.Hash);
attempt('borrowed method', () => { const a = crypto.createHash('sha256'), b = crypto.createHash('sha256'); a.update.call(b, 'x'); return b.digest('hex').slice(0, 8); });
attempt('method of the prototype', () => { const a = crypto.createHash('sha256'); crypto.Hash.prototype.update.call(a, 'x'); return a.digest('hex').slice(0, 8); });
attempt('attributes', () => ['constructor', 'update', '_transform'].map((name) => {
  const d = Object.getOwnPropertyDescriptor(crypto.Hash.prototype, name);
  return [typeof d.value, d.writable, d.enumerable, d.configurable].join('/');
}).join());
attempt('subclass', () => {
  class Own extends crypto.Hash { constructor() { super('sha256'); } update(text) { return super.update(text + '!'); } }
  const own = new Own();
  return [own instanceof Own, own instanceof Transform, own.constructor.name, own.update('a').digest('hex')].join();
});
attempt('added method', () => {
  crypto.Hash.prototype.hex = function () { return this.digest('hex'); };
  const hex = crypto.createHash('sha256').update('a').hex();
  return [hex, delete crypto.Hash.prototype.hex, crypto.createHash('sha256').hex].join();
});
attempt('assigned member', () => {
  const h = crypto.createHash('sha256'), other = crypto.createHash('sha256');
  h.write = (text) => 'mine ' + text;
  return [h.write('x'), Object.keys(h).includes('write'), other.write === Transform.prototype.write].join();
});
attempt('method of a plain object', () => { const o = Object.create(crypto.Hash.prototype); try { o.update('x'); } catch (e) { return e.name; } });
attempt('own names', () => Object.getOwnPropertyNames(crypto.createHash('sha256')).join());

const steps = [
  (done) => { const h = kinds.hash(); h.on('readable', () => { const d = h.read(); if (d) { say('docs example', d.toString('hex')); done(); } }); h.write('some data'); h.end(); },
  (done) => { const h = kinds.hash(); h.on('data', (d) => say('hash data', text(d))); h.on('end', () => { say('hash end'); done(); }); h.write('a'); h.write(Buffer.from('b')); h.end('c'); },
  (done) => { const h = kinds.hash(); h.setEncoding('hex'); h.on('data', (d) => say('hash text', d)); h.on('end', done); h.end('abc'); },
  (done) => { const h = kinds.hash(); h.on('finish', () => { say('finish', h.digest('hex')); done(); }); h.end('abc'); },
  (done) => { const h = kinds.hmac(); h.on('finish', () => { say('hmac finish', JSON.stringify(h.digest('hex')), text(h.read())); done(); }); h.end('abc'); },
  (done) => { const h = kinds.hash(); h.update('a'); h.end('bc', () => { say('mixed', text(h.read())); done(); }); },
  (done) => { const h = kinds.hash(); h.write('00ff', 'hex'); h.end(() => { say('hex chunk', text(h.read())); done(); }); },
  (done) => { const h = kinds.hash(); Readable.from(['x', 'y', Buffer.from('z')]).pipe(h).on('finish', () => { say('piped', text(h.read())); done(); }); },
  (done) => { Readable.from([Buffer.alloc(20, 65), Buffer.alloc(20, 66)]).pipe(kinds.cipher()).pipe(kinds.decipher()).on('data', (d) => say('there and back', d.toString())).on('end', done); },
  (done) => { const c = kinds.cipher(); const parts = []; c.on('data', (d) => parts.push(d.length)); c.on('end', () => { say('cipher parts', parts.join()); done(); }); c.write('abc'); c.write(Buffer.alloc(40)); c.end(); },
  (done) => { const d = kinds.decipher(); d.on('error', (e) => { say('bad decipher', failure(e), d.destroyed); done(); }); d.end(Buffer.alloc(32, 1)); d.resume(); },
  (done) => { pipeline(Readable.from([Buffer.alloc(7)]), kinds.decipher(), new PassThrough(), (e) => { say('pipeline fails', failure(e)); done(); }).resume(); },
  (done) => {
    const c = crypto.createCipheriv('aes-256-gcm', key, n12); c.setAAD(Buffer.from('head'));
    const parts = []; pipeline(Readable.from(['one', 'two']), c, async function (source) { for await (const part of source) parts.push(part); }, (e) => {
      const d = crypto.createDecipheriv('aes-256-gcm', key, n12); d.setAAD(Buffer.from('head')); d.setAuthTag(c.getAuthTag());
      let out = ''; d.setEncoding('utf8'); d.on('data', (t) => { out += t; }); d.on('end', () => { say('gcm', e, Buffer.concat(parts).toString('hex'), c.getAuthTag().toString('hex'), out); done(); });
      for (const part of parts) d.write(part); d.end();
    });
  },
  (done) => { (async () => { const h = kinds.hash(); h.end('abc'); for await (const d of h) say('for await', text(d)); done(); })(); },
  (done) => { const h = crypto.createHash('sha256', { highWaterMark: 5 }); say('options', h.writableHighWaterMark, h.readableHighWaterMark); done(); },
  (done) => { const h = kinds.hash(); h.on('close', () => { say('destroyed', h.destroyed); done(); }); h.destroy(); },
  (done) => { const h = kinds.hash(); h.on('error', (e) => { say('write after end', failure(e)); done(); }); h.end(); h.write('x'); },
  (done) => { const h = kinds.hash(); try { h.write(5); } catch (e) { say('write 5', failure(e)); } done(); },
  (done) => { const h = kinds.hash(); const seen = []; h.on('finish', () => seen.push('finish')); h.on('end', () => { say('early listeners', seen.join(), h.listenerCount('finish') > 0); done(); }); h.end('a'); h.resume(); },
  (done) => { require('stream/promises').pipeline(Readable.from(['a']), kinds.hash(), async (source) => { for await (const d of source) say('promised pipeline', text(d)); }).then(done); },
  (done) => { const h = kinds.hash(); h.once('own', (v) => { say('own event', v, h.listenerCount('own')); done(); }); h.emit('own', 3); },
  (done) => { const s = kinds.sign(); s.on('finish', () => { say('sign finish'); done(); }); s.write('a'); s.end('b'); },
  (done) => { const s = kinds.sign(); say('sign returns', s.update('a') === s, s.end('b') === s, s.writable, s.writableEnded); done(); },
  (done) => { const v = kinds.verify(); Readable.from(['x']).pipe(v).on('finish', () => { say('verify finish', v.writableFinished); done(); }); },
  (done) => { const h = kinds.hash(); h.mark = 1; class Own extends Transform {} say('others unchanged', new Own() instanceof crypto.Hash, Object.keys(h).includes('mark')); done(); },
  (done) => { const h = kinds.hash(); h.on('error', (e) => { say('digest, then write', failure(e)); done(); }); h.digest(); h.write('x'); },
];
const run = (i) => { if (i < steps.length) steps[i](() => setImmediate(run, i + 1)); };
run(0);
