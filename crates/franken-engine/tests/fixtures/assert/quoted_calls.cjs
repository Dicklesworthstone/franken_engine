const assert = require('assert');
const x = 0, o = { a: assert, 'b': assert.ok };
const rows = [];
let late;
function row(name, f) {
  try { f(); rows.push([name, 'no error']); }
  catch (e) { rows.push([name, e.name, e.code, JSON.stringify(e.message)]); }
}
row('template over lines', () => { assert.ok(`a
b` === x); });
row('template on one line', () => { assert.ok(`a${x}b)` === x); });
row('template with braces', () => { assert.ok(`a${{ b: ')' }.b}` === x); });
row('regexp', () => { assert.ok(/[)/]\)/.test('x')); });
row('division', () => { assert.ok(x / 2 / 3); });
row('comment over lines', () => { assert.ok(x /* a
b */); });
row('string with paren', () => { assert.ok(')' === '('); });
row('line comment', () => { assert.ok(x // y )
  ); });
row('through object', () => { o.a.ok(x); });
row('through quoted', () => { o['a']['ok'](x); });
row('through number', () => { [assert][0](x); });
row('optional', () => { assert?.ok?.(x); });
row('semicolon before', () => { let y = 1; assert(y - 1); });
row('await', () => { late = (async () => { await assert(x); })(); });
row('new', () => { new o.b(x); });
row('comma', () => { (assert(true), assert(x)); });
row('nested', () => { assert(assert.ok(true)); });
row('return', () => { return assert(x); });
row('this', function () { this.assert(x); }.bind({ assert }));
row('private regexp after paren', () => { if (true) assert(/a/ in o); });
row('escape', () => { assert('	' === '\u0001'); });
row('control', () => { assert(''); });
row('non-ascii', () => { const ä = 0, 𝒳 = '😀'; assert.ok(ä, null); });
row('number tokens', () => { assert.ok(0x1f === .5e3 + 1_000n.length); });
row('hash', () => { class A { #p = 0; m() { assert.ok(this.#p); } } new A().m(); });
row('keyword callee', () => { const f = { default: assert }; f.default(x); });
row('spread', () => { assert(...[0]); });
row('arrow argument', () => { assert((() => 0)()); });
row('bracket call', () => { [assert, assert][1](x); });
row('two on a line', () => { assert.ok(true); assert.ok(x); });
row('undefined message', () => { assert.ok(x, undefined); });
row('html comment', () => { assert(x) <!-- y
});
for (const r of rows) console.log(r.join(' | '));
late.catch((e) => console.log(['await, later', e.name, e.code, JSON.stringify(e.message)].join(' | ')));
