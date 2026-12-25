// A function whose parameters have initializers keeps its body's `var`s apart
// from them (ECMA-262, FunctionDeclarationInstantiation, step 28): a closure
// made by an initializer goes on seeing the parameter.
const show = (name, run) => {
  let text;
  try { text = JSON.stringify(run()); } catch (e) { text = `${e.name}: ${e.message}`; }
  console.log(`${name} => ${text}`);
};
var x = 'outer';
show('var with a value', () => ((a, b = () => a) => { var a = 9; return [a, b()]; })(1));
show('var without a value', () => ((a, b = () => a) => { var a; const first = a; a = 2; return [first, a, b()]; })(1));
show('no var', () => ((a, b = () => a) => { a = 9; return [a, b()]; })(1));
show('closure that writes', () => ((a, b = () => { a = 5; }) => { var a; b(); return a; })(1));
show('closure that writes and reads', () => ((a, b = () => ++a, c = () => a) => { var a; b(); b(); return [a, c()]; })(1));
show('no var, closure that writes', () => ((a, b = () => { a = 5; }) => { b(); return a; })(1));
show('function declaration', () => ((a, b = () => a) => { function a() {} return [typeof a, b()]; })(1));
show('function in a block', () => ((a, b = () => a) => { { function a() {} } return [typeof a, b()]; })(1));
show('var in a block', () => ((a, b = () => a) => { if (true) { var a = 3; } return [a, b()]; })(1));
show('var in a loop', () => ((a, b = () => a) => { for (var a = 0; a < 3; a++); return [a, b()]; })(1));
show('var of for-of', () => ((a, b = () => a) => { for (var a of [7]); return [a, b()]; })(1));
show('var of a pattern', () => ((a, b = () => a) => { var { a } = { a: 4 }; return [a, b()]; })(1));
show('pattern parameter', () => (({ a }, b = () => a) => { var a = 9; return [a, b()]; })({ a: 1 }));
show('default of the parameter itself', () => ((a = 1, b = () => a) => { var a = 9; return [a, b()]; })());
show('closure inside a pattern', () => (({ a, f = () => a }) => { var a = 9; return [a, f()]; })({ a: 1 }));
show('closure in a computed key', () => { const keep = []; return ((a, { [(keep.push(() => a), 'k')]: k }) => { var a = 9; return [a, keep[0](), k]; })(1, { k: 2 }); });
show('rest parameter', () => ((f = () => rest, ...rest) => { var rest = 'mine'; return [rest, f()]; })(undefined, 1, 2));
show('two closures', () => ((a, r = () => a, w = (v) => { a = v; }) => { var a = 'body'; w('new'); return [a, r()]; })(1));
show('the closure is the parameter', () => ((a = () => typeof a) => { var a = 9; return a; })());
show('nested closure', () => ((a, b = () => () => a) => { var a = 9; return [a, b()()]; })(1));
show('class in an initializer', () => ((a, B = class { get() { return a; } }) => { var a = 9; return [a, new B().get()]; })(1));
show('named function expression', () => ((a, b = function n() { return a; }) => { var a = 9; return [a, b()]; })(1));
show('outer name', () => ((f = () => x) => { var x = 'inner'; return [x, f()]; })());
show('outer name, no closure', () => ((f = x) => { var x = 'inner'; return [x, f]; })());
show('body closures see the body', () => ((a, b = () => a) => { var a = 9; const c = () => a; a = 10; return [c(), b()]; })(1));
show('let in a block', () => ((a, b = () => a) => { { let a = 9; } return [a, b()]; })(1));
show('function', () => (function (a, b = () => a) { var a = 9; return [a, b(), arguments[0], arguments.length]; })(1));
show('arguments in an initializer', () => (function (a, b = () => arguments[0]) { var a = 9; return [a, b()]; })(1));
show('arguments as a var', () => (function (b = () => arguments) { var arguments = 'mine'; return [arguments, typeof b(), b().length]; })());
show('method', () => ({ m(a, b = () => a) { var a = 9; return [a, b()]; } }).m(1));
show('constructor', () => { class K { constructor(a, b = () => a) { var a = 9; this.r = [a, b()]; } } return new K(1).r; });
show('setter', () => { let r; const o = { set s({ a, b = () => a }) { var a = 9; r = [a, b()]; } }; o.s = { a: 1 }; return r; });
show('generator', () => { function* g(a, b = () => a) { var a = 9; yield a; a = 10; yield b(); yield a; } return [...g(1)]; });
show('recursion', () => { function f(n, get = () => n) { var n = n * 10; return n > 1000 ? [n, get()] : [...f(n), n, get()]; } return f(3); });
show('loop of calls', () => { const got = []; const f = (a, b = () => a) => { var a = a + 1; got.push(b); return a; }; return [f(1), f(2), f(3), ...got.map((g) => g())]; });
show('changed after the call', () => { const f = (a, get = () => a, set = (v) => { a = v; }) => { var a; return { get, set, body: () => a }; }; const o = f(1); o.set(5); return [o.get(), o.body()]; });
show('typeof before the var', () => ((a, b = () => a) => { const t = typeof a; var a = 'text'; return [t, b()]; })(1));
show('two vars', () => ((a, b, c = () => [a, b]) => { var a = 8, b = 9; return [a, b, c()]; })(1, 2));
show('parameter twice in sloppy code', () => (function (a, b) { var a = 9; return [a, b, arguments[0]]; })(1, 2));
(async () => {
  const f = async (a, b = () => a) => { var a = 9; await null; a++; return [a, b()]; };
  console.log(`async => ${JSON.stringify(await f(1))}`);
  async function* g(a, b = () => a) { var a = 9; yield a; await null; yield b(); }
  const got = [];
  for await (const v of g(1)) got.push(v);
  console.log(`async generator => ${JSON.stringify(got)}`);
})();
