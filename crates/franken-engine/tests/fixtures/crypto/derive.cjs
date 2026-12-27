// What key derivation, short GCM tags and the encodings of new keys are refused for.
const crypto = require('crypto');
const show = (name, f) => {
  try { const v = f(); console.log(name, '=>', ArrayBuffer.isView(v) || v instanceof ArrayBuffer ? `bytes ${v.byteLength}` : String(v)); }
  catch (e) { console.log(name, '!!', e.name, e.code, e.message.split('\n')[0]); }
};
const later = [];
const both = (name, sync, async, args) => {
  show(`${name}Sync`, () => crypto[sync](...args));
  later.push([name, async, args]);
};
const p = { 'length 0': ['p', 's', 1, 0, 'sha256'], 'length -1': ['p', 's', 1, -1, 'sha256'], 'length 1.5': ['p', 's', 1, 1.5, 'sha256'], 'length 2**31': ['p', 's', 1, 2 ** 31, 'sha256'], 'length text': ['p', 's', 1, '1', 'sha256'],
  'length NaN': ['p', 's', 1, NaN, 'sha256'], 'iterations 0': ['p', 's', 0, 1, 'sha256'], 'iterations 2**31': ['p', 's', 2 ** 31, 1, 'sha256'], 'iterations text': ['p', 's', '1', 1, 'sha256'], 'iterations 1.5': ['p', 's', 1.5, 1, 'sha256'], 'digest none': ['p', 's', 1, 1], 'digest null': ['p', 's', 1, 1, null], 'digest wrong': ['p', 's', 1, 1, 'nope'],
  'password number': [1, 's', 1, 1, 'sha256'], 'salt number': ['p', 1, 1, 1, 'sha256'], 'password and iterations': [1, 's', 0, 0, 'nope'], 'iterations and digest': ['p', 's', 0, 1, 'nope'], 'digest upper': ['p', 's', 1, 1, 'SHA256'], 'digest RSA-SHA256': ['p', 's', 1, 1, 'RSA-SHA256'] };
for (const [n, a] of Object.entries(p)) both(`pbkdf2 ${n}`, 'pbkdf2Sync', 'pbkdf2', a);
const h = { 'length 0': ['sha256', 'k', 's', 'i', 0], 'too long': ['sha256', 'k', 's', 'i', 255 * 32 + 1], 'length -1': ['sha256', 'k', 's', 'i', -1], 'length text': ['sha256', 'k', 's', 'i', '1'], 'length 1.5': ['sha256', 'k', 's', 'i', 1.5], 'digest wrong': ['nope', 'k', 's', 'i', 1], 'digest number': [5, 'k', 's', 'i', 1],
  'key number': ['sha256', 5, 's', 'i', 1], 'key empty': ['sha256', '', 's', 'i', 1], 'salt number': ['sha256', 'k', 5, 'i', 1], 'info number': ['sha256', 'k', 's', 5, 1], 'info long': ['sha256', 'k', 's', Buffer.alloc(1025), 1], 'info 1024': ['sha256', 'k', 's', Buffer.alloc(1024), 1], 'length 2**31': ['sha256', 'k', 's', 'i', 2 ** 31] };
for (const [n, a] of Object.entries(h)) both(`hkdf ${n}`, 'hkdfSync', 'hkdf', a);
const s = { 'length 0': ['p', 's', 0], 'length -1': ['p', 's', -1], 'N 3': ['p', 's', 1, { N: 3 }], 'N 1': ['p', 's', 1, { N: 1 }], 'N and cost': ['p', 's', 1, { N: 2, cost: 2 }],
  'r 0': ['p', 's', 1, { r: 0 }], 'p 0': ['p', 's', 1, { p: 0 }], 'maxmem 1': ['p', 's', 1, { maxmem: 1 }], 'maxmem text': ['p', 's', 1, { maxmem: 'x' }],
  'password number': [1, 's', 1], 'salt number': ['p', 1, 1], 'options null': ['p', 's', 1, null], 'N text': ['p', 's', 1, { N: '2' }] };
for (const [n, a] of Object.entries(s)) both(`scrypt ${n}`, 'scryptSync', 'scrypt', a);
const key = Buffer.alloc(32, 1), iv = Buffer.alloc(12, 2);
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const enc = Buffer.concat([c.update('hello world, hello'), c.final()]);
const tag = c.getAuthTag();
for (const n of [0, 1, 3, 4, 5, 8, 11, 12, 13, 14, 15, 16, 17]) for (const declared of [undefined, n, 16]) show(`gcm tag ${n} declared ${declared}`, () => {
  const x = crypto.createDecipheriv('aes-256-gcm', key, iv, declared === undefined ? undefined : { authTagLength: declared });
  x.setAuthTag(Buffer.concat([tag, tag]).subarray(0, n));
  return x.update(enc, null, 'utf8') + x.final('utf8');
});
show('gcm wrong short tag', () => { const x = crypto.createDecipheriv('aes-256-gcm', key, iv); x.setAuthTag(Buffer.alloc(4)); x.update(enc); return x.final(); });
const gen = (type, options) => () => { crypto.generateKeyPairSync(type, options); return 'made'; };
const P = { namedCurve: 'P-256' };
for (const [n, e] of Object.entries({ 'pkcs1 pem': { type: 'pkcs1', format: 'pem' }, nothing: {}, 'no format': { type: 'spki' }, 'no type': { format: 'pem' }, 'format x': { type: 'spki', format: 'x' }, 'type x': { type: 'x', format: 'pem' }, text: 'pem', number: 5, array: [] })) {
  show(`new ec, public ${n}`, gen('ec', { ...P, publicKeyEncoding: e }));
  show(`new ed25519, public ${n}`, gen('ed25519', { publicKeyEncoding: e }));
  if (n !== 'pkcs1 pem') show(`new rsa, public ${n}`, gen('rsa', { modulusLength: 1024, publicKeyEncoding: e }));
}
show('public null and curve none', gen('ec', { publicKeyEncoding: null }));
show('public x and curve nope', gen('ec', { namedCurve: 'nope', publicKeyEncoding: { type: 'x' } }));
(async () => { for (const [name, f, args] of later) await new Promise((done) => {
  try { crypto[f](...args, (e, v) => { console.log(name, 'later =>', e ? `${e.name} ${e.code} ${e.message}` : `bytes ${v.byteLength}`); done(); }); } catch (e) { console.log(name, 'at once !!', e.name, e.code, e.message.split('\n')[0]); done(); }
}); console.log('end'); })();
