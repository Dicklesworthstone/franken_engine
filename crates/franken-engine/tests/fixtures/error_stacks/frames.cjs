'use strict';
const out = [];
// The frames of this file. Code without a name is `file` here.
const at = (e) => e.stack.split('\n').slice(1).filter((l) => l.includes('frames.cjs'))
  .map((l) => l.trim().replace(/\/[^ ]*\//, '').replace(/^at (Object\.)?<anonymous> /, 'at file ')
    .replace(/^at (frames\.cjs:\d+:\d+)$/, 'at file ($1)')).slice(0, 3).join(' ; ');
class A extends Error { constructor(m) { super(m); this.name = 'A'; } }
class B extends A { constructor(m) { super(m); } }
class C extends Error {}
function make(K) { return new K('x'); }
function viaReflect(K, N) { return Reflect.construct(K, ['x'], N); }
class Plain { constructor() { this.e = new Error('in'); } }
function Old(m) { const e = new Error(m); return e; }
class Late extends Error { constructor() { helper(); super('x'); } }
function helper() { helper.e = new Error('h'); }
class Inner extends Error { constructor(m) { super(m); this.inner = new Error('i'); } }
class Nested extends Error { constructor(m) { super(m); this.inner = m ? new Nested('') : null; } }
out.push('A: ' + at(make(A)));
out.push('B: ' + at(make(B)));
out.push('C: ' + at(make(C)));
out.push('Error: ' + at(make(Error)));
out.push('TypeError: ' + at(make(TypeError)));
out.push('Plain: ' + at(new Plain().e));
out.push('Old: ' + at(make(Old)));
make(Late);
out.push('helper: ' + at(helper.e));
out.push('Inner: ' + at(make(Inner)));
out.push('Inner.inner: ' + at(make(Inner).inner));
out.push('Nested.inner: ' + at(make(Nested).inner));
out.push('reflect A,B: ' + at(viaReflect(A, B)));
out.push('reflect Error,A: ' + at(viaReflect(Error, A)));
out.push('reflect Error,Plain: ' + at(viaReflect(Error, Plain)));
out.push('Error(): ' + at((function call() { return Error('x'); })()));
out.push('recursive: ' + at((function f(n) { return n ? f(n - 1) : new A('x'); })(1)));
out.push('bound: ' + at(make(A.bind(null))));
out.push('aggregate: ' + at((function agg() { return new (class M extends AggregateError { constructor() { super([], 'x'); } })(); })()));
{
  const row = (name, f) => out.push(name + ": " + f());
  const Base = Error;
  const { TypeError: T } = globalThis;
  class Renamed extends Base {}
  class RenamedOwn extends Base { constructor(m) { super(m); } }
  class Taken extends T { constructor(m) { super(m); } }
  class Many extends AggregateError { constructor(m) { super([], m); } }
  const Anonymous = class extends Error { constructor(m) { super(m); } };
  class Inner extends Error { constructor(m) { super(m); this.other = new Error('o'); } }
  class Factory { static make(m) { return new this.Kind(m); } static Kind = class Kind extends Error { constructor(m) { super(m); } }; }
  function make(C) { return new C('m'); }
  row('renamed', () => at(make(Renamed)));
  row('renamed, own constructor', () => at(make(RenamedOwn)));
  row('taken from the global', () => at(make(Taken)));
  row('aggregate', () => at(make(Many)));
  row('anonymous', () => at(make(Anonymous)));
  row('error made in the constructor', () => at(make(Inner).other));
  row('made by a static method', () => at(Factory.make('m')));
  row('Reflect.construct', () => at(Reflect.construct(Error, ['m'])));
  row('Reflect.construct, renamed', () => at(Reflect.construct(Base, ['m'], Renamed)));
  row('Reflect.construct, class', () => at(Reflect.construct(RenamedOwn, ['m'])));
  row('Reflect.construct, other target', () => at(Reflect.construct(RenamedOwn, ['m'], Taken)));
  row('called without new', () => at(Error('m')));
  row('called without new, renamed', () => at(Base('m')));
  row('in a callback', () => at([1].map(() => new RenamedOwn('m'))[0]));
  row('in a getter', () => at({ get e() { return new RenamedOwn('m'); } }.e));
  row('Error.call', () => at(Error.call(null, 'm')));
  function Old(m) { const e = Error.call(this, m); return e; }
  row('Error.call in a constructor', () => at(new Old('m')));
  function Old2(m) { Error.captureStackTrace(this, Old2); this.message = m; }
  Old2.prototype = Object.create(Error.prototype);
  row('captured below itself', () => at(new Old2('m')));
}
Error.stackTraceLimit = 1;
out.push('limit 1: ' + at(make(B)));
console.log(out.join('\n'));
