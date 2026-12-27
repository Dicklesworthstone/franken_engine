// Response and Headers: what they answer and what they refuse.
const text = (v) => { try { return JSON.stringify(v); } catch { return String(v); } };
const plain = (v) => v.replace(/[\0-\x1f]/g, (c) => text(c).slice(1, -1));
const row = (name, make) => {
  let shown;
  try { shown = String(make()); } catch (e) { shown = `throws ${e} | ${e.cause === undefined ? '' : `${e.cause} ${text(e.cause)}`}`; }
  console.log(plain(`${name} => ${shown}`));
};
const settled = async (name, promise) => {
  const [error, value] = await promise.then((v) => [undefined, v], (e) => [e]);
  row(name, () => { if (error) throw error; return text(value); });
};
const U = 'http://a.test/';

for (const status of [0, 5, 199, 600, 101, 204, 205, 304, 'x', 200.9, 65736, -1, 201n, null, { valueOf: () => 202 }]) row('status ' + (typeof status === 'object' ? text(status) : status), () => new Response('x', { status }).status);
row('status symbol', () => new Response('x', { status: Symbol('s') }));
row('null body, 204', () => new Response(null, { status: 204 }).status);
for (const statusText of ['\n', '\u0100', 'ok\u0100', '\x7f', 'ok', 5, null, Symbol('s')]) row('statusText ' + (typeof statusText === 'symbol' ? 'symbol' : text(statusText)), () => new Response('', { statusText }).statusText);
for (const init of [5, 'x', null, undefined, () => 1, Symbol('s')]) row('init ' + String(init), () => new Response('', init).status);
row('body symbol', () => new Response(Symbol('s')));
row('locked body', () => { const { body } = new Response('x'); body.getReader(); return new Response(body); });
row('order: status, statusText', () => new Response('', { status: 5, statusText: '\n' }));
row('order: status, headers', () => new Response('', { status: 5, headers: { 'a b': 1 } }));
row('order: statusText, headers', () => new Response('', { statusText: '\n', headers: { 'a b': 1 } }));
row('order: headers, null body', () => new Response('x', { status: 204, headers: { 'a b': 1 } }));

row('redirect', () => { const r = Response.redirect('http://a.test/b c', 301); return `${r.status} ${r.headers.get('location')} ${r.type}`; });
for (const a of [['nope'], ['nope', 5], [U, 200], [U, 'x'], [U, undefined], [U, 307n], []]) row('redirect ' + a.map(String).join(), () => Response.redirect(...a).status);
row('redirect symbol', () => Response.redirect(Symbol('s')));
row('redirect, set', () => Response.redirect(U).headers.set('a', 'b'));
row('redirect, wrong name', () => Response.redirect(U).headers.set('a b', 'b'));
row('json, no argument', () => Response.json());
row('json undefined', () => Response.json(undefined));
row('json function', () => Response.json(() => 1));
row('json symbol', () => Response.json(Symbol('s')));
row('json bigint', () => Response.json(1n));
row('json 204', () => Response.json(1, { status: 204 }));
row('json init', () => Response.json(1, 5));
row('json header', () => text([...Response.json(1, { headers: { 'content-type': 'a/b' } }).headers]));
row('error', () => { const r = Response.error(); return `${r.type} ${r.status} ${r.ok}`; });
row('error, append', () => Response.error().headers.append('a', 'b'));
row('error, delete', () => Response.error().headers.delete('a'));

const inputs = [5, null, 'x', true, [['a']], [['a', 'b', 'c']], [[]], [5], ['ab'], [{}], [null], [['a', 'b'], 5], [[1, 2]], [['a', Symbol('s')]], [[Symbol('s'), 'a']], [['a b', 1]], { a: 1 }, { 'a b': 1 }, { '': 'x' }, { a: '1\n2' }, { a: '\u0100' }, { a: Symbol('s') }, { [Symbol('s')]: 1 }, [new Set(['a', 'b'])], new Map([['a', 'b']]), new Headers({ b: '2' })];
for (const input of inputs) {
  row('Headers ' + text(input), () => text([...new Headers(input)]));
  row('response headers ' + text(input), () => text([...new Response(null, { headers: input }).headers]));
}
row('Headers symbol', () => new Headers(Symbol('s')));
row('Headers undefined', () => text([...new Headers(undefined)]));
for (const v of ['a\n', '\r\na', ' a\t', 'a\0', 'a\rb', '\n', '', 5, null, undefined]) {
  row('value ' + text(v), () => text([...new Headers({ x: v })]));
  row('set value ' + text(v), () => { const h = new Headers(); h.set('x', v); return text([...h]); });
}
const calls = [
  ['append'], ['append', 'a'], ['append', 'a b', '1'], ['append', 'a', '1\n2'], ['append', 'a', '\u0100'], ['append', '\u0100', 'a'], ['append', 'a b', '1\n2'], ['append', Symbol('s'), 'a'], ['append', 'a', Symbol('s')], ['append', 'a', '2'],
  ['set'], ['set', 'a'], ['set', 'a b', '1'], ['set', 'a', '\0'], ['set', 'a', Symbol('s')],
  ['get'], ['get', 'a b'], ['get', ''], ['get', 'zz'], ['get', '\u0100'], ['get', Symbol('s')], ['get', 'A'],
  ['has'], ['has', 'a b'], ['has', Symbol('s')], ['has', 'A'],
  ['delete'], ['delete', 'a b'], ['delete', Symbol('s')], ['delete', 'zz'], ['delete', 'a', '\n'],
  ['forEach'], ['forEach', 5], ['forEach', null],
];
for (const [m, ...a] of calls) row(`${m} ${a.map((v) => typeof v === 'symbol' ? String(v) : text(v)).join()}`, () => { const h = new Headers({ a: '1' }); const v = h[m](...a); return text([v ?? null, [...h]]); });
for (const m of ['append', 'get', 'has', 'set', 'delete', 'forEach', 'entries', 'keys', 'values', 'getSetCookie']) {
  row(`Headers.${m} on {}`, () => Headers.prototype[m].call({}, 'a', 'b'));
  row(`Headers.${m} on undefined`, () => (0, Headers.prototype[m])());
}
row('next on {}', () => new Headers().entries().next.call({}));
row('next on undefined', () => (0, new Headers().entries().next)());
for (const k of ['status', 'ok', 'headers', 'type', 'url', 'body', 'bodyUsed']) row(`${k} on {}`, () => Object.getOwnPropertyDescriptor(Response.prototype, k).get.call({}));
row('clone on {}', () => Response.prototype.clone.call({}));

(async () => {
  const used = new Response('x');
  await used.text();
  row('used, clone', () => used.clone());
  const locked = () => { const r = new Response('x'); r.body.getReader(); return r; };
  row('locked, clone', () => locked().clone());
  for (const m of ['text', 'json', 'arrayBuffer', 'blob', 'bytes', 'formData']) {
    await settled('used, ' + m, used[m]());
    await settled('locked, ' + m, locked()[m]());
    await settled(m + ' on {}', Response.prototype[m].call({}));
  }
  await settled('json of nothing', new Response('').json());
  await settled('json, bad', new Response('{').json());
  const form = (type, body = 'x') => new Response(body, type && { headers: { 'content-type': type } }).formData();
  await settled('form, no type', form());
  await settled('form, null body', new Response(null).formData());
  await settled('form, other type', form('text/css'));
  await settled('form, bad type', form('nope'));
  await settled('form, no boundary', form('multipart/form-data'));
  await settled('form, boundary not there', form('multipart/form-data; boundary=a'));
  const part = (head, end = '\r\n--a--\r\n') => `--a\r\n${head}\r\n\r\nv${end}`;
  await settled('form, no end', form('multipart/form-data; boundary=a', part('Content-Disposition: form-data; name="n"', '')));
  await settled('form, no name', form('multipart/form-data; boundary=a', part('Content-Disposition: form-data')));
  await settled('form, no disposition', form('multipart/form-data; boundary=a', part('Content-Type: a/b')));
  await settled('form, other disposition', form('multipart/form-data; boundary=a', part('Content-Disposition: attachment; name="n"')));
  await settled('form, open quote', form('multipart/form-data; boundary=a', part('Content-Disposition: form-data; name="n')));
  await settled('form, no colon', form('multipart/form-data; boundary=a', part('Content-Disposition')));
  await settled('form, bad header name', form('multipart/form-data; boundary=a', part('Content Disposition: form-data; name="n"')));
  const good = await form('multipart/form-data; boundary=a', part('Content-Disposition: form-data; name="n"'));
  row('form', () => text([...good]));
})();
