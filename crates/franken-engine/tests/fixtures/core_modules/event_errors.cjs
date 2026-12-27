'use strict';
const EventEmitter = require('events');
const util = require('util');
const say = (name, run) => {
  let text;
  try { text = `ok ${util.inspect(run())}`; } catch (e) {
    text = e instanceof Error
      ? `${e.name} | ${e.message} | ${e.code} | ${Object.keys(e)} | ${'context' in e ? (e.context instanceof Broken ? 'broken' : util.inspect(e.context)) : 'none'}`
      : `thrown ${util.inspect(e)}`;
  }
  console.log(`${name} => ${JSON.stringify(text)}`);
};
class Own { constructor() { this.a = 1; } }
class Printed { [util.inspect.custom]() { return 'PRINTED'; } }
class Broken { [util.inspect.custom]() { throw new Error('inside'); } }
const values = {
  text: 'text', empty: '', number: 5, zero: 0, nothing: null, undef: undefined, yes: true, no: false,
  big: 5n, symbol: Symbol('s'), object: { a: 1, b: { c: { d: { e: 1 } } } }, array: [1, 'a'],
  own: new Own(), printed: new Printed(), func: function f() {}, map: new Map([[1, 2]]),
  looksLikeAnError: { name: 'Error', message: 'fake', stack: 'x' }, madeFromError: Object.create(Error.prototype),
  quote: "it's", lines: 'a\nb', long: 'x'.repeat(200),
};
for (const key of Object.keys(values)) say(`emit ${key}`, () => new EventEmitter().emit('error', values[key]));
say('emit broken', () => new EventEmitter().emit('error', new Broken()));
class Told extends Broken { toString() { return 'told'; } }
say('emit broken, own text', () => new EventEmitter().emit('error', new Told()));
class Primitive extends Broken { [Symbol.toPrimitive](hint) { return `as ${hint}`; } }
say('emit broken, toPrimitive', () => new EventEmitter().emit('error', new Primitive()));
class Mute extends Broken { toString() { throw new RangeError('no text'); } }
say('emit broken, no text', () => new EventEmitter().emit('error', new Mute()));
say('emit none', () => new EventEmitter().emit('error'));
say('emit two', () => new EventEmitter().emit('error', 'a', 'b'));
say('emit error', () => new EventEmitter().emit('error', new RangeError('r')));
say('emit subclass', () => { class E extends Error {} return new EventEmitter().emit('error', new E('sub')); });
say('emit type error with code', () => { const e = new TypeError('t'); e.code = 'C'; return new EventEmitter().emit('error', e); });
say('listener', () => { const e = new EventEmitter(); let got; e.on('error', (v) => { got = v; }); return [e.emit('error', 'text'), got]; });
say('identity', () => { const e = new RangeError('same'); try { new EventEmitter().emit('error', e); } catch (x) { return x === e; } });
say('context identity', () => { const v = { a: 1 }; try { new EventEmitter().emit('error', v); } catch (x) { return [x.context === v, x instanceof Error, Object.getOwnPropertyDescriptor(x, 'context'), Object.getOwnPropertyDescriptor(x, 'code')]; } });
say('monitor', () => { const e = new EventEmitter(); const seen = []; e.on(EventEmitter.errorMonitor, (v) => seen.push(v)); try { e.emit('error', 'm'); } catch (x) { return [seen, x.message]; } });
for (const n of [-1, NaN, '5', null, undefined, 1.5, -0, Infinity, -0.5, true, {}, 5n, 0, 3]) {
  say(`setMaxListeners ${typeof n} ${String(n)}`, () => { const e = new EventEmitter(); const r = e.setMaxListeners(n); return [r === e, e.getMaxListeners()]; });
}
for (const n of [-1, NaN, '5', null, 1.5, 7]) {
  say(`static setMaxListeners ${typeof n} ${String(n)}`, () => { const e = new EventEmitter(); EventEmitter.setMaxListeners(n, e); return e.getMaxListeners(); });
}
// A changed default holds for the emitters that have no limit of their own.
{
  const before = new EventEmitter();
  const own = new EventEmitter().setMaxListeners(3);
  EventEmitter.defaultMaxListeners = 50;
  class Mine extends EventEmitter {}
  say('new default', () => [before, own, new Mine(), new EventEmitter()].map((e) => e.getMaxListeners()));
  EventEmitter.setMaxListeners(7);
  say('new default by call', () => [EventEmitter.defaultMaxListeners, before.getMaxListeners(), own.getMaxListeners(), Mine.defaultMaxListeners]);
}
