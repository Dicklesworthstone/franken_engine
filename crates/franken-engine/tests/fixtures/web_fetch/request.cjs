// The options of a Request: which it keeps, what it answers for them and what it refuses.
const text = (v) => { try { return JSON.stringify(v); } catch { return String(v); } };
const plain = (v) => v.replace(/[\0-\x1f]/g, (c) => text(c).slice(1, -1));
const row = (name, make) => {
  let shown;
  try { shown = String(make()); } catch (e) { shown = `throws ${e} | ${e.cause === undefined ? '' : `${e.cause} ${text(e.cause)}`}`; }
  console.log(plain(`${name} => ${shown}`));
};
const U = 'http://a.test/';
const MEMBERS = ['method', 'mode', 'credentials', 'cache', 'redirect', 'referrer', 'referrerPolicy', 'integrity', 'keepalive', 'duplex', 'destination'];
const about = (q) => MEMBERS.map((k) => `${k}=${q[k]}`).join(' ');
const stream = () => new Response('x').body;

row('plain', () => about(new Request(U)));
for (const cache of ['default', 'no-store', 'reload', 'no-cache', 'force-cache', 'only-if-cached']) row('cache ' + cache, () => about(new Request(U, { cache })));
row('only-if-cached, same-origin', () => about(new Request(U, { cache: 'only-if-cached', mode: 'same-origin' })));
for (const credentials of ['omit', 'same-origin', 'include']) row('credentials ' + credentials, () => about(new Request(U, { credentials })));
for (const mode of ['same-origin', 'no-cors', 'cors', 'navigate']) row('mode ' + mode, () => about(new Request(U, { mode })));
for (const keepalive of [1, 0, '', null]) row('keepalive ' + text(keepalive), () => about(new Request(U, { keepalive })));
for (const priority of ['high', 'low', 'auto', 'nope']) row('priority ' + priority, () => about(new Request(U, { priority })));
row('priority symbol', () => about(new Request(U, { priority: Symbol('s') })));
for (const referrer of ['', 'about:client', 'about:client?x', 'about:blank', 'http://x.test/a?b#c', 'http://u:p@x.test/a#b', 'HTTP://X.test', 'http://a.test/from', 'data:,x', 'file:///a', 'foo://h/p', '/p', 5, null]) row('referrer ' + referrer, () => about(new Request(U, { referrer })));
row('referrer symbol', () => about(new Request(U, { referrer: Symbol('s') })));
for (const referrerPolicy of ['', 'no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin', 'strict-origin', 'origin-when-cross-origin', 'strict-origin-when-cross-origin', 'unsafe-url']) row('referrerPolicy ' + referrerPolicy, () => about(new Request(U, { referrerPolicy })));

const ALL = { cache: 'reload', credentials: 'omit', mode: 'same-origin', keepalive: true, redirect: 'manual' };
const first = () => new Request(U, { ...ALL, referrer: 'http://x.test/a', referrerPolicy: 'unsafe-url' });
row('all of them', () => about(first()));
row('clone', () => about(first().clone()));
row('copied', () => about(new Request(first())));
row('copied, {}', () => about(new Request(first(), {})));
row('copied, undefined member', () => about(new Request(first(), { cache: undefined })));
row('copied, unknown member', () => about(new Request(first(), { zz: 1 })));
row('copied, cache', () => about(new Request(first(), { cache: 'no-store' })));
row('copied, policy', () => about(new Request(first(), { referrerPolicy: 'origin' })));
row('copied, referrer', () => about(new Request(first(), { referrer: '' })));
row('copied, keepalive', () => about(new Request(first(), { keepalive: false })));
row('copied, window', () => about(new Request(first(), { window: null })));

const wrong = [
  ['cache', 'x'], ['credentials', 'x'], ['mode', 'x'], ['redirect', 'x'], ['referrerPolicy', 'x'], ['duplex', 'x'],
  ['cache', null], ['mode', {}], ['cache', Symbol('s')], ['method', Symbol('s')], ['integrity', Symbol('s')],
  ['window', 'x'], ['window', null],
  ['signal', 5], ['signal', {}], ['signal', 'x'], ['signal', 5n], ['signal', Symbol('s')], ['signal', true], ['signal', () => 1], ['signal', class A {}], ['signal', [1, { a: { b: { c: 1 } } }]], ['signal', null],
  ['method', 'a b'], ['method', ''], ['method', 'TRACE'], ['method', 'connect'], ['method', 'Track'], ['method', 'post'], ['method', '\u0100'], ['method', 'a\u0100'],
  ['integrity', 5], ['body', 'x'],
];
for (const [k, v] of wrong) row(`${k} ${typeof v === 'object' ? text(v) : String(v)}`, () => about(new Request(U, { [k]: v })));
for (const headers of [5, null, 'x', [['a']], [['a', 'b', 'c']], [[]], [5], ['ab'], [{}], [null], [['a', 'b'], 5], [['a', Symbol('s')]], { 'a b': '1' }, { a: '1\n2' }, { a: '\u0100' }, { '\u0100': 'a' }, { a: Symbol('s') }, { [Symbol('s')]: 1 }, [new Set(['a', 'b'])], new Map([['a', 'b']])]) {
  row('headers ' + text(headers), () => text([...new Request(U, { headers }).headers]));
}

for (const u of ['/api', '', 'http://', 'http://a:b@c/', 'http://a@c/', 5, undefined, null, {}, Symbol('s'), new URL(U)]) row('url ' + String(u), () => new Request(u).url);
row('no url', () => new Request());
for (const init of [5, 'x', true, null, undefined, () => 1, 5n, Symbol('s')]) row('init ' + String(init), () => about(new Request(U, init)));
row('body on HEAD', () => new Request(U, { method: 'HEAD', body: 'x' }));
row('body symbol', () => new Request(U, { method: 'POST', body: Symbol('s') }));
row('body from request', () => new Request(new Request(U, { method: 'POST', body: 'x' }), { method: 'GET' }));
row('no-cors, PUT', () => about(new Request(U, { mode: 'no-cors', method: 'PUT' })));
row('no-cors, POST', () => about(new Request(U, { mode: 'no-cors', method: 'POST' })));
row('no-cors, own header', () => text([...new Request(U, { mode: 'no-cors', headers: { 'x-a': '1', accept: 'text/css' } }).headers]));
row('stream without duplex', () => new Request(U, { method: 'POST', body: stream() }));
row('stream with duplex', () => about(new Request(U, { method: 'POST', body: stream(), duplex: 'half' })));
row('stream, no-cors', () => about(new Request(U, { method: 'POST', body: stream(), duplex: 'half', mode: 'no-cors' })));
row('stream, keepalive', () => about(new Request(U, { method: 'POST', body: stream(), duplex: 'half', keepalive: true })));
row('locked stream', () => { const body = stream(); body.getReader(); return about(new Request(U, { method: 'POST', body, duplex: 'half' })); });

row('order: url, window', () => new Request('/x', { window: 5 }));
row('order: member, url', () => new Request('/x', { cache: 'x' }));
row('order: signal, url', () => new Request('/x', { signal: null, cache: 'x' }));
row('order: window, referrer', () => new Request(U, { window: 5, referrer: 'x' }));
row('order: referrer, mode', () => new Request(U, { mode: 'navigate', referrer: 'x' }));
row('order: mode, cache', () => new Request(U, { mode: 'navigate', cache: 'only-if-cached' }));
row('order: cache, method', () => new Request(U, { cache: 'only-if-cached', method: 'a b' }));
row('order: method, headers', () => new Request(U, { method: 'a b', headers: { 'a b': 1 } }));
row('order: no-cors, headers', () => new Request(U, { mode: 'no-cors', method: 'PUT', headers: { 'a b': 1 } }));
row('order: headers, body', () => new Request(U, { headers: { 'a b': 1 }, body: 'x' }));

for (const k of ['url', 'method', 'headers', 'signal', 'referrer', 'body', 'bodyUsed']) row(`${k} on {}`, () => Object.getOwnPropertyDescriptor(Request.prototype, k).get.call({}));
row('clone on {}', () => Request.prototype.clone.call({}));
row('cause of an error', () => {
  try { new Request('/x'); } catch (e) {
    const d = Object.getOwnPropertyDescriptor(e, 'cause');
    return text([d.enumerable, d.writable, d.configurable, Object.keys(e.cause), e.cause instanceof TypeError, e.stack.split('\n')[0]]);
  }
});
(async () => {
  const used = new Request(U, { method: 'POST', body: 'x' });
  await used.text();
  row('used', () => new Request(used).url);
  row('used, new body', () => new Request(used, { body: 'y', method: 'POST' }).url);
  row('used, clone', () => used.clone());
  for (const m of ['text', 'json', 'arrayBuffer', 'blob', 'bytes', 'formData']) {
    const [error] = await used[m]().then(() => [], (e) => [e]);
    row('used, ' + m, () => { throw error; });
    const [other] = await Request.prototype[m].call({}).then(() => [], (e) => [e]);
    row(m + ' on {}', () => { throw other; });
  }
})();
