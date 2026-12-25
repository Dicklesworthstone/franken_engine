// Bindings that are read before their declaration has run.
const say = (name, f) => {
  try {
    const value = f();
    console.log(`${name} | no error ${value}`);
  } catch (e) {
    console.log(`${name} | ${e.name}: ${e.message}`);
  }
};
say('bare let', () => { x; let x = 1; });
say('bare const', () => { x; const x = 1; });
say('bare class', () => { X; class X {} });
say('bare in block', () => { { x; let x = 1; } });
say('bare in try', () => { let r = 'none'; try { X; } catch (e) { r = e.name; } class X {} return r; });
say('used let', () => { const y = x; let x = 1; });
say('typeof', () => { typeof x; let x = 1; });
say('void', () => { void x; let x = 1; });
say('comma', () => { (x, 1); let x = 1; });
say('and', () => { true && x; let x = 1; });
say('conditional', () => { true ? x : 0; let x = 1; });
say('undeclared', () => { nothingHere; });
say('undeclared void', () => { void nothingHere; });
say('undeclared comma', () => { (nothingHere, 1); });
say('undeclared and', () => { true && nothingHere; });
say('undeclared in for', () => { for (nothingHere; false;) {} });
say('in for', () => { for (x; false;) {} let x = 1; });
say('captured', () => { const f = () => x; f(); let x = 1; });
say('captured bare', () => { const f = () => { x; }; f(); let x = 1; });
say('captured class bare', () => { const f = () => { X; }; f(); class X {} });
say('own initializer', () => { let x = (x, 1); });
say('class own heritage', () => { class X extends X {} });
say('class own key', () => { class X { [X.name]() {} } });
say('switch', () => { switch (1) { case 0: let x; case 1: x; } });
say('switch class', () => { switch (1) { case 0: class X {} case 1: X; } });
say('assign', () => { x = 1; let x; });
say('update', () => { x++; let x = 1; });
say('destructure', () => { [x] = [1]; let x; });
say('parameter', () => { ((a = b, b) => {})(); });
say('loop', () => { for (const x of [x]) {} });
say('global getter', () => { let n = 0; Object.defineProperty(globalThis, 'probe1', { get() { n++; return 1; }, configurable: true }); probe1; return n; });
say('member', () => { let n = 0; const o = { get a() { n++; } }; o.a; o['a']; return n; });
say('nullish member', () => { const o = null; o.a; });
say('template', () => { `${x}`; let x = 1; });
say('this in derived', () => { class A {} class B extends A { constructor() { this; super(); } } new B(); });
say('unary plus symbol', () => { +Symbol(); });
say('bigint mix', () => { 1n + 1; });
say('in non object', () => { 'a' in 1; });
say('instanceof', () => { 1 instanceof 1; });
say('comparison effect', () => { let n = 0; ({ valueOf() { n++; return 1; } }) < 1; return n; });
// The same for classes, whose declaration is their only initialization.
say('class typeof', () => { typeof X; class X {} });
say('class assigned from', () => { const y = X; class X {} return y; });
say('class extended', () => { class Y extends X {} class X {} });
say('class with a field', () => { X; class X { a = 1; } });
say('class with a static field', () => { X; class X { static a = 1; } });
say('class that extends', () => { X; class X extends Array {} });
say('class that names itself', () => { X; class X { m() { return X; } } });
say('class in a block', () => { { X; class X {} } });
say('class after a branch', () => { if (true) { X; } class X {} });
say('class in the second round', () => {
  let seen = '';
  for (let i = 0; i < 2; i++) {
    try { X; seen += 'read '; } catch (e) { seen += e.name + ' '; }
    class X {}
  }
  return seen;
});
say('class read after', () => { class X { a() { return 1; } } return new X().a() + X.name; });
say('class read after a branch', () => { if (false) return 0; class X {} return X.name; });
say('class read in a later case', () => {
  switch (0) { case 0: class X {} default: return X.name; }
});
say('class of each round', () => {
  const made = [];
  for (let i = 0; i < 2; i++) { class X { static n = i; } made.push(X); }
  return made[0] === made[1] ? 'one' : made[0].n + ' ' + made[1].n;
});
say('class assigned after', () => { class X {} const first = X; X = 5; return first.name + X; });
say('class replaced before', () => { X = 5; class X {} return X; });
say('class and a function', () => { return f(); function f() { return X.name; } class X {} });
say('class and many names', () => {
  try { X; } catch (e) { return e.message; }
  class X {}
  const [a, b, c] = [1, 2, 3];
  return a + b + c;
});
