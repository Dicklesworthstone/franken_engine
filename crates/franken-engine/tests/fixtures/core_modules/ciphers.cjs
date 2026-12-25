// Ciphers (bd-vmf1q): their life, tags, associated data, padding, encodings and errors,
// `getCipherInfo` and the one-shot `hash`.
const crypto = require('crypto');
const key = Buffer.alloc(32, 7), iv = Buffer.alloc(16, 9), n12 = Buffer.alloc(12, 3);
function show(name, f) {
  let out;
  try {
    out = f();
    if (Buffer.isBuffer(out)) out = 'Buffer ' + out.toString('hex');
    else if (typeof out === 'object' && out) out = JSON.stringify(out);
  } catch (e) {
    out = `${e.name} ${e.code}: ${e.message}`;
    const own = Object.keys(e).filter((k) => k !== 'code');
    if (own.length) out += ' {' + own.map((k) => k + '=' + JSON.stringify(e[k])).join() + '}';
  }
  console.log(name + ':', out);
}
const c = (alg = 'aes-256-cbc', i = iv, o) => crypto.createCipheriv(alg, key, i, o);
const d = (alg = 'aes-256-cbc', i = iv, o) => crypto.createDecipheriv(alg, key, i, o);
const gc = (o) => c('aes-256-gcm', n12, o), gd = (o) => d('aes-256-gcm', n12, o);
// Before any cipher: Node's text for this depends on the errors that ciphers left behind.
show('hash nope', () => crypto.hash('nope', 'abc'));
// The life of a cipher.
show('update after final', () => { const x = c(); x.final(); return x.update('a'); });
show('final twice', () => { const x = c(); x.final(); return x.final(); });
show('final twice, gcm', () => { const x = gc(); x.final(); return x.final(); });
show('update after final, gcm', () => { const x = gc(); x.final(); return x.update('a'); });
show('bad decrypt', () => { const x = d(); x.update(Buffer.alloc(32, 1)); return x.final(); });
show('empty decrypt', () => d().final());
show('short decrypt', () => { const x = d(); x.update(Buffer.alloc(7)); return x.final(); });
show('gcm without tag', () => { const x = gd(); x.update(Buffer.alloc(7)); return x.final(); });
show('gcm wrong tag', () => { const x = gd(); x.setAuthTag(Buffer.alloc(16)); x.update(Buffer.alloc(7)); return x.final(); });
show('gcm wrong tag, nothing else', () => { const x = gd(); x.setAuthTag(Buffer.alloc(16)); return x.final(); });
show('gcm final after failure', () => { const x = gd(); x.setAuthTag(Buffer.alloc(16)); try { x.final(); } catch {} return x.final(); });
show('getAuthTag before final', () => gc().getAuthTag());
show('getAuthTag twice', () => { const x = gc(); x.final(); return x.getAuthTag().equals(x.getAuthTag()); });
show('getAuthTag on decipher', () => typeof gd().getAuthTag);
show('setAuthTag on cipher', () => typeof gc().setAuthTag);
show('setAuthTag twice', () => { const x = gd(); x.setAuthTag(Buffer.alloc(16)); return x.setAuthTag(Buffer.alloc(16)); });
show('setAuthTag after update', () => { const e = gc(); const b = Buffer.concat([e.update('hello'), e.final()]); const x = gd(); const o = x.update(b); x.setAuthTag(e.getAuthTag()); return Buffer.concat([o, x.final()]).toString(); });
show('setAuthTag after final', () => { const x = gd(); x.setAuthTag(Buffer.alloc(16)); try { x.final(); } catch {} return x.setAuthTag(Buffer.alloc(16)); });
for (const n of [0, 3, 4, 8, 11, 12, 13, 14, 15, 17, 32]) show('setAuthTag of ' + n, () => typeof gd().setAuthTag(Buffer.alloc(n)));
for (const v of ['abcdefghijklmnop', 5, null, undefined, {}]) show('setAuthTag ' + String(v), () => typeof gd().setAuthTag(v));
show('setAuthTag text with encoding', () => typeof gd().setAuthTag('00'.repeat(16), 'hex'));
for (const n of [0, 3, 4, 8, 12, 13, 15, 16, 17, 'x', null, -1, 1.5]) show('authTagLength ' + String(n), () => { const x = gc({ authTagLength: n }); x.update('body'); x.final(); return x.getAuthTag(); });
show('authTagLength on cbc', () => typeof c('aes-256-cbc', iv, { authTagLength: 3 }));
show('short tag verifies', () => { const e = gc({ authTagLength: 8 }); const b = Buffer.concat([e.update('hello'), e.final()]); const x = gd({ authTagLength: 8 }); x.setAuthTag(e.getAuthTag()); return x.update(b, null, 'utf8') + x.final('utf8'); });
show('short tag, wrong', () => { const x = gd({ authTagLength: 8 }); x.setAuthTag(Buffer.alloc(8)); x.update('hello'); return x.final(); });
// Associated data.
show('setAAD after final', () => { const x = gc(); x.final(); return x.setAAD(Buffer.from('a')); });
show('setAAD after empty update', () => { const x = gc(); x.update(''); return typeof x.setAAD(Buffer.from('a')); });
show('setAAD then empty update then setAAD', () => { const x = gc(); x.setAAD(Buffer.from('a')); x.update(''); x.setAAD(Buffer.from('b')); x.final(); return x.getAuthTag(); });
show('setAAD empty', () => { const x = gc(); x.setAAD(Buffer.alloc(0)); x.final(); return x.getAuthTag(); });
show('setAAD long', () => { const x = gc(); x.setAAD(Buffer.alloc(100, 1)); x.setAAD(Buffer.alloc(33, 2)); x.update(Buffer.alloc(50, 3)); x.final(); return x.getAuthTag(); });
show('setAAD view', () => { const x = gc(); x.setAAD(new Uint16Array([1, 2])); x.final(); return x.getAuthTag(); });
show('setAAD array buffer', () => { const x = gc(); x.setAAD(new Uint8Array([1, 0, 2, 0]).buffer); x.final(); return x.getAuthTag(); });
show('setAAD with encoding', () => { const x = gc(); x.setAAD('0100', { encoding: 'hex' }); x.final(); return x.getAuthTag(); });
show('setAAD option length', () => { const x = gc(); x.setAAD(Buffer.from('a'), { plaintextLength: 5 }); x.final(); return x.getAuthTag(); });
show('setAAD option length wrong', () => gc().setAAD(Buffer.from('a'), { plaintextLength: 'x' }));
for (const v of [undefined, null, {}, [1], true]) show('setAAD ' + String(v), () => typeof gc().setAAD(v));
show('setAAD on ctr', () => typeof c('aes-256-ctr').setAAD(Buffer.from('a')));
show('setAAD on decipher after update', () => { const x = gd(); x.update('a'); return typeof x.setAAD(Buffer.from('a')); });
// Padding.
show('setAutoPadding on ctr', () => { const x = c('aes-256-ctr'); return x.setAutoPadding(false) === x; });
show('setAutoPadding on gcm', () => { const x = gc(); return x.setAutoPadding(false) === x; });
show('setAutoPadding after update', () => { const x = c(); x.update('abc'); x.setAutoPadding(false); return x.final(); });
show('setAutoPadding after update, whole', () => { const x = c(); const a = x.update(Buffer.alloc(16)); x.setAutoPadding(false); return Buffer.concat([a, x.final()]); });
for (const v of [0, '', 'false', null, undefined, 1]) show('setAutoPadding ' + JSON.stringify(v), () => { const x = c(); x.setAutoPadding(v); return Buffer.concat([x.update(Buffer.alloc(16)), x.final()]).length; });
show('decipher without padding', () => { const e = c(); const b = Buffer.concat([e.update('hello'), e.final()]); const x = d(); x.setAutoPadding(false); return Buffer.concat([x.update(b), x.final()]); });
show('decipher without padding, sizes', () => { const x = d(); x.setAutoPadding(false); return [x.update(Buffer.alloc(16)).length, x.update(Buffer.alloc(20)).length, x.update(Buffer.alloc(12)).length, x.final().length].join(); });
show('decipher padding changed late', () => { const e = c(); const b = Buffer.concat([e.update(Buffer.alloc(20, 65)), e.final()]); const x = d(); const o = x.update(b); x.setAutoPadding(false); return [o.length, x.final().length].join(); });
// Creating one.
for (const [name, args] of Object.entries({
  'no arguments': [], 'algorithm 5': [5, key, iv], 'unknown': ['nope', key, iv], 'short key': ['aes-256-cbc', Buffer.alloc(5), iv],
  'short iv': ['aes-256-cbc', key, Buffer.alloc(5)], 'no iv': ['aes-256-cbc', key], 'null iv': ['aes-256-cbc', key, null],
  'key 5': ['aes-256-cbc', 5, iv], 'iv 5': ['aes-256-cbc', key, 5], 'empty gcm iv': ['aes-256-gcm', key, Buffer.alloc(0)],
  'gcm null iv': ['aes-256-gcm', key, null], 'ecb with iv': ['aes-256-ecb', key, iv], 'ecb empty iv': ['aes-256-ecb', key, Buffer.alloc(0)],
  'ecb empty text iv': ['aes-256-ecb', key, ''], 'upper case': ['AES-256-CBC', key, iv], 'text key': ['aes-128-cbc', '0123456789abcdef', 'fedcba9876543210'],
})) {
  show('cipher, ' + name, () => typeof crypto.createCipheriv(...args));
  show('decipher, ' + name, () => typeof crypto.createDecipheriv(...args));
}
// ECB.
for (const n of [16, 24, 32]) show('ecb ' + n, () => { const x = crypto.createCipheriv(`aes-${n * 8}-ecb`, Buffer.alloc(n, 1), null); const a = Buffer.concat([x.update('0123456789'), x.update('0123456789abcdef'), x.final()]); const y = crypto.createDecipheriv(`aes-${n * 8}-ecb`, Buffer.alloc(n, 1), null); return a.toString('hex') + ' ' + y.update(a, null, 'utf8') + y.final('utf8'); });
// Input and output.
for (const v of [5, null, undefined, {}, [1], true]) show('update ' + String(v), () => c().update(v));
show('update with bad encoding', () => c().update('abc', 'nope'));
show('update output encoding', () => { const x = c(); return x.update(Buffer.alloc(20), null, 'base64') + '|' + x.final('base64'); });
show('update hex to hex', () => { const x = c(); return x.update('00'.repeat(20), 'hex', 'hex') + '|' + x.final('hex'); });
show('update view', () => { const x = c(); return Buffer.concat([x.update(new Uint16Array([1, 2, 3])), x.final()]); });
show('other output encoding later', () => { const x = c(); x.update('a', 'utf8', 'hex'); return x.final('base64'); });
show('utf8 split over updates', () => { const e = c(); const b = Buffer.concat([e.update('naïve €uro 😀 text that is long'), e.final()]); const x = d(); let s = ''; for (let i = 0; i < b.length; i += 5) s += '[' + x.update(b.subarray(i, i + 5), null, 'utf8') + ']'; return s + x.final('utf8'); });
// Information.
for (const n of ['aes-256-gcm', 'AES-128-CBC', 'aes-192-ctr', 'aes-128-ecb', 'aes256', 'id-aes128-gcm', 'nope', '', 901, 419, 1e6]) show('info ' + n, () => String(JSON.stringify(crypto.getCipherInfo(n))));
show('info key length', () => String(JSON.stringify(crypto.getCipherInfo('aes-256-cbc', { keyLength: 32 }))) + String(JSON.stringify(crypto.getCipherInfo('aes-256-cbc', { keyLength: 16 }))));
show('info iv length', () => String(JSON.stringify(crypto.getCipherInfo('aes-256-gcm', { ivLength: 16 }))) + String(JSON.stringify(crypto.getCipherInfo('aes-256-cbc', { ivLength: 12 }))) + String(JSON.stringify(crypto.getCipherInfo('aes-256-cbc', { ivLength: 16 }))));
for (const v of [undefined, null, {}, true]) show('info of ' + String(v), () => crypto.getCipherInfo(v));
show('info options 5', () => crypto.getCipherInfo('aes-256-cbc', 5));
show('info options null', () => crypto.getCipherInfo('aes-256-cbc', null));
show('info key length text', () => crypto.getCipherInfo('aes-256-cbc', { keyLength: 'x' }));
show('info iv length text', () => crypto.getCipherInfo('aes-256-cbc', { ivLength: 1.5 }));
// One-shot hash.
try { crypto.hash('nope', 'abc'); } catch { /* This empties Node's queue of those errors. */ }
for (const alg of ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'SHA256', 'RSA-SHA256', 5, undefined]) show('hash ' + alg, () => crypto.hash(alg, 'abc'));
for (const enc of ['hex', 'base64', 'base64url', 'latin1', 'buffer', 'HEX', 'utf8', 'nope', 5, null, undefined]) show('hash to ' + enc, () => { const r = crypto.hash('sha256', 'abc', enc); return typeof r === 'string' ? JSON.stringify(r) : r; });
for (const v of [Buffer.from('abc'), new Uint16Array([1, 2]), new DataView(new ArrayBuffer(3)), new ArrayBuffer(3), 5, null, undefined, {}]) show('hash of ' + Object.prototype.toString.call(v), () => crypto.hash('sha256', v));
show('hash options object', () => crypto.hash('sha256', 'abc', { outputEncoding: 'base64' }));
show('aad both ways', () => { const x = c('aes-256-gcm', n12); x.setAAD(Buffer.from('head')); const b = Buffer.concat([x.update('body'), x.final()]); const y = d('aes-256-gcm', n12); y.setAAD(Buffer.from('head')); y.setAuthTag(x.getAuthTag()); return y.update(b, null, 'utf8') + y.final('utf8'); });
show('aad differs', () => { const x = c('aes-256-gcm', n12); x.setAAD(Buffer.from('head')); const b = Buffer.concat([x.update('body'), x.final()]); const y = d('aes-256-gcm', n12); y.setAAD(Buffer.from('Head')); y.setAuthTag(x.getAuthTag()); y.update(b); return y.final('utf8'); });
const bad = Buffer.alloc(5);
// Which complaint comes first.
show('unknown cipher, bad key', () => crypto.createCipheriv('nope', bad, bad));
show('unknown cipher, key 5', () => crypto.createCipheriv('nope', 5, bad));
show('key 5, iv 5', () => crypto.createCipheriv('aes-256-cbc', 5, 5));
show('short key, short iv', () => crypto.createCipheriv('aes-256-cbc', bad, bad));
show('short key, no iv', () => crypto.createCipheriv('aes-256-cbc', bad, null));
show('short gcm key, empty iv', () => crypto.createCipheriv('aes-256-gcm', bad, ''));
show('short gcm key, bad tag length', () => crypto.createCipheriv('aes-256-gcm', bad, n12, { authTagLength: 3 }));
show('empty iv, bad tag length', () => crypto.createCipheriv('aes-256-gcm', key, '', { authTagLength: 3 }));
show('iv 5, tag length x', () => crypto.createCipheriv('aes-256-gcm', key, 5, { authTagLength: 'x' }));
show('unknown cipher, tag length x', () => crypto.createCipheriv('nope', key, iv, { authTagLength: 'x' }));
show('cbc, tag length x', () => crypto.createCipheriv('aes-256-cbc', key, iv, { authTagLength: 'x' }));
show('order of option reads', () => {
  const seen = [];
  crypto.createCipheriv('aes-256-gcm', key, n12, { get encoding() { seen.push('encoding'); }, get authTagLength() { seen.push('authTagLength'); } });
  return seen.filter((name) => /encoding|authTagLength/.test(name)).join();
});
show('option getter throws', () => crypto.createCipheriv('aes-256-gcm', key, n12, { get authTagLength() { throw new Error('mine'); } }));
show('options 5', () => typeof crypto.createCipheriv('aes-256-gcm', key, n12, 5));
show('options null', () => typeof crypto.createCipheriv('aes-256-gcm', key, n12, null));
show('options text', () => typeof crypto.createCipheriv('aes-256-gcm', key, n12, 'x'));
show('key encoding', () => { const x = crypto.createCipheriv('aes-256-cbc', '07'.repeat(32), iv, { encoding: 'hex' }); return x.final(); });
show('key encoding 5', () => crypto.createCipheriv('aes-256-cbc', key, iv, { encoding: 5 }));
show('key encoding nope', () => crypto.createCipheriv('aes-256-cbc', 'abc', iv, { encoding: 'nope' }));
for (const n of [1, 8, 128, 129, 200]) show('gcm iv of ' + n, () => { const x = crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(n, 1)); x.final(); return x.getAuthTag(); });
show('key object', () => crypto.createCipheriv('aes-256-cbc', crypto.createSecretKey(key), iv).final());
show('array buffer key and iv', () => crypto.createCipheriv('aes-256-cbc', new Uint8Array(key).buffer, new Uint8Array(iv).buffer).final());
// Output encodings.
for (const e of ['buffer', '', null, 0, false, 5, {}, 'nope', 'utf-8', 'UTF8', 'ucs2', 'binary', 'ascii', 'base64url', 'Hex']) {
  show('update to ' + String(e), () => { const x = c(); const a = x.update(Buffer.alloc(17), null, e); return (Buffer.isBuffer(a) ? 'Buffer ' + a.toString('hex') : typeof a + ' ' + JSON.stringify(a)) + ' | ' + x.final().toString('hex'); });
  show('final to ' + String(e), () => { const x = c(); const a = x.final(e); return Buffer.isBuffer(a) ? 'Buffer ' + a.toString('hex') : typeof a + ' ' + JSON.stringify(a); });
}
show('bad output encoding consumes the text', () => { const x = c(); try { x.update(Buffer.alloc(16), null, 'nope'); } catch {} return x.final(); });
show('bad output encoding after hex', () => { const x = c(); x.update('a', 'utf8', 'hex'); return x.update('a', 'utf8', 'nope'); });
show('5 after hex', () => { const x = c(); x.update('a', 'utf8', 'hex'); return x.update('a', 'utf8', 5); });
show('utf8 after utf-8', () => { const x = c(); x.update('a', 'utf8', 'utf-8'); return typeof x.update('a', 'utf8', 'utf8'); });
show('binary after latin1', () => { const x = c(); x.update('a', 'utf8', 'latin1'); return typeof x.update('a', 'utf8', 'binary'); });
show('buffer after hex', () => { const x = c(); x.update('a', 'utf8', 'hex'); return x.final(); });
show('changed encoding ends the cipher', () => { const x = c(); x.update('a', 'utf8', 'hex'); try { x.final('base64'); } catch {} return x.final(); });
show('changed encoding consumes the text', () => { const x = c('aes-256-ctr'); x.update('a', 'utf8', 'hex'); try { x.update('b', 'utf8', 'base64'); } catch {} return x.update('c', 'utf8', 'hex'); });
show('base64 rest', () => { const x = c('aes-256-ctr'); return [x.update('a', 'utf8', 'base64'), x.update('bc', 'utf8', 'base64'), x.update('d', 'utf8', 'base64'), x.final('base64')].join('|'); });
show('base64 rest, dropped', () => { const x = c('aes-256-ctr'); return x.update('a', 'utf8', 'base64') + '|' + x.final().length; });
show('ucs2 rest', () => { const x = d('aes-256-ctr'); const y = c('aes-256-ctr').update('a😀b', 'ucs2'); return [y.subarray(0, 3), y.subarray(3, 5), y.subarray(5)].map((part) => JSON.stringify(x.update(part, null, 'ucs2'))).join() + JSON.stringify(x.final('ucs2')); });
show('utf8 rest at the end', () => { const x = d('aes-256-ctr'); const y = c('aes-256-ctr').update(Buffer.from([0x61, 0xe2, 0x82])); return JSON.stringify([x.update(y, null, 'utf8'), x.final('utf8')]); });
// Input encodings.
show('hex of odd length', () => c().update('abc', 'hex'));
show('hex with a bad digit', () => { const x = c('aes-256-ctr'); return x.update('00zz00', 'hex'); });
show('HEX', () => { const x = c('aes-256-ctr'); return x.update('0000', 'HEX'); });
show('input encoding 5', () => { const x = c('aes-256-ctr'); return x.update('ab', 5); });
show('input encoding buffer', () => { const x = c('aes-256-ctr'); return x.update('ab', 'buffer'); });
show('input base64', () => { const x = c('aes-256-ctr'); return x.update('AAAA', 'base64'); });
show('update of ArrayBuffer', () => c().update(new ArrayBuffer(4)));
show('update after final, wrong kind', () => { const x = c(); x.final(); return x.update(5); });
show('lone surrogate', () => { const x = c('aes-256-ctr'); return x.update('\ud800'); });
// Associated data and tags.
show('setAAD bad encoding', () => gc().setAAD('a', { encoding: 'nope' }));
show('setAAD encoding 5', () => gc().setAAD('a', { encoding: 5 }));
show('setAAD encoding 5 of bytes', () => gc().setAAD(Buffer.alloc(1), { encoding: 5 }));
show('setAAD wrong kind after final', () => { const x = gc(); x.final(); return x.setAAD(5); });
show('setAAD length on wrong kind', () => gc().setAAD(5, { plaintextLength: -1 }));
show('setAAD options 5', () => typeof gc().setAAD('a', 5));
show('setAAD encoding buffer', () => typeof gc().setAAD('a', { encoding: 'buffer' }));
show('setAAD after setAuthTag', () => { const e = gc(); e.setAAD('a'); e.final(); const x = gd(); x.setAuthTag(e.getAuthTag()); x.setAAD('a'); return x.final(); });
show('setAuthTag bad encoding', () => gd().setAuthTag('a', 'nope'));
show('setAuthTag ArrayBuffer', () => typeof gd().setAuthTag(new ArrayBuffer(16)));
show('setAuthTag twice, wrong length', () => { const x = gd(); x.setAuthTag(Buffer.alloc(16)); return x.setAuthTag(Buffer.alloc(3)); });
show('setAuthTag on cbc', () => d().setAuthTag(Buffer.alloc(16)));
show('getAuthTag on cbc', () => { const x = c(); x.final(); return x.getAuthTag(); });
show('decipher option, other length', () => gd({ authTagLength: 8 }).setAuthTag(Buffer.alloc(16)));
show('decipher tag length 3', () => gd({ authTagLength: 3 }));
show('decipher tag length 17', () => gd({ authTagLength: 17 }));
show('final failed, then update', () => { const x = d(); try { x.final(); } catch {} return x.update('a'); });
show('setAutoPadding after failure', () => { const x = d(); try { x.final(); } catch {} return x.setAutoPadding(true); });
show('setAutoPadding no argument', () => { const x = c(); x.setAutoPadding(); return x.final(); });
show('tag after failed final', () => { const x = c(); x.setAutoPadding(false); x.update('a'); try { x.final(); } catch {} return x.getAuthTag(); });
show('stack array', () => { const x = d(); try { x.final(); } catch (e) { return [Array.isArray(e.opensslErrorStack), e.opensslErrorStack.length, Object.keys(e).join(), Object.getOwnPropertyNames(e).join()].join(' '); } });
// Lengths and names of the methods.
show('methods', () => ['update', 'final', 'setAutoPadding', 'setAAD', 'getAuthTag'].map((n) => c()[n].name + c()[n].length).join() + ' ' + d().setAuthTag.name + d().setAuthTag.length);
show('functions', () => ['createCipheriv', 'createDecipheriv', 'getCipherInfo', 'hash', 'getCiphers'].map((n) => crypto[n].name + crypto[n].length).join());
// More of getCipherInfo.
show('info of alias aes128', () => crypto.getCipherInfo('aes128'));
show('info of AES256', () => crypto.getCipherInfo('AES256'));
show('info of -1', () => String(crypto.getCipherInfo(-1)));
show('info of 1.5', () => String(crypto.getCipherInfo(1.5)));
show('info of 901.5', () => String(JSON.stringify(crypto.getCipherInfo(901.5))));
show('info of NaN', () => String(crypto.getCipherInfo(NaN)));
show('info ivLength 0 of ecb', () => String(JSON.stringify(crypto.getCipherInfo('aes-128-ecb', { ivLength: 0 }))));
show('info ivLength 5 of ecb', () => String(JSON.stringify(crypto.getCipherInfo('aes-128-ecb', { ivLength: 5 }))));
show('info ivLength 0 of gcm', () => String(JSON.stringify(crypto.getCipherInfo('aes-128-gcm', { ivLength: 0 }))));
show('info ivLength 129 of gcm', () => String(JSON.stringify(crypto.getCipherInfo('aes-128-gcm', { ivLength: 129 }))));
show('info both', () => String(JSON.stringify(crypto.getCipherInfo('aes-128-gcm', { ivLength: 16, keyLength: 16 }))));
show('info keyLength -1', () => crypto.getCipherInfo('aes-128-gcm', { keyLength: -1 }));
show('info keyLength 2**31', () => crypto.getCipherInfo('aes-128-gcm', { keyLength: 2 ** 31 }));
show('info keyLength undefined', () => crypto.getCipherInfo('aes-128-gcm', { keyLength: undefined }));
show('info keyLength null', () => crypto.getCipherInfo('aes-128-gcm', { keyLength: null }));
show('info options array', () => crypto.getCipherInfo('aes-128-gcm', []));
show('info options function', () => crypto.getCipherInfo('aes-128-gcm', () => {}));
show('info prototype', () => String(Object.getPrototypeOf(crypto.getCipherInfo('aes-128-gcm')) === Object.prototype));
show('ciphers known', () => crypto.getCiphers().filter((n) => /^(id-)?aes-?(128|192|256)(-(cbc|ctr|ecb|gcm))?$/.test(n)).join());
// More of hash.
show('hash with nothing', () => crypto.hash());
show('hash options 5', () => crypto.hash('sha256', 'a', { outputEncoding: 5 }));
show('hash options nope', () => crypto.hash('sha256', 'a', { outputEncoding: 'nope' }));
show('hash options empty', () => crypto.hash('sha256', 'a', {}));
show('hash options length same', () => crypto.hash('sha256', 'a', { outputLength: 32 }));
show('hash options length other', () => crypto.hash('sha256', 'a', { outputLength: 16 }));
show('hash options length x', () => crypto.hash('sha256', 'a', { outputLength: 'x' }));
show('hash array option', () => crypto.hash('sha256', 'a', ['hex']));
show('hash of lone surrogate', () => crypto.hash('sha256', '\ud800'));
show('hash wrong both', () => crypto.hash('nope', 5));
show('hash unknown, bad encoding', () => crypto.hash('nope', 'a', 'nope'));
