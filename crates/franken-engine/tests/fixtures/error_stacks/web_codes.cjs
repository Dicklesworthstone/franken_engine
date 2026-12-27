'use strict';
// What a program gets when it misuses the web classes: class, code and text.
const show = (name, run) => {
  let text;
  try {
    const value = run();
    text = 'gives ' + (typeof value === 'object' && value ? Object.prototype.toString.call(value) : String(value));
  } catch (error) {
    text = `${error.name} ${error.code} | ${String(error)}`;
  }
  console.log(`${name} => ${text}`);
};
function f() {}
const bytes = () => new Uint8Array([97]);
for (const value of [undefined, null, 5, 'a', true, [], f, Symbol('s'), {}]) {
  const name = typeof value === 'object' ? JSON.stringify(value) : typeof value;
  show(`decode options ${name}`, () => new TextDecoder().decode(bytes(), value));
  show(`decode wide options ${name}`, () => new TextDecoder('utf-16le').decode(bytes(), value));
  show(`decoder options ${name}`, () => new TextDecoder('utf-8', value).fatal);
}
show('decoder label and options', () => new TextDecoder('nope', 5));
show('decoder label symbol', () => new TextDecoder(Symbol('s')));
show('decode wrong input and options', () => new TextDecoder().decode(5, 5));
show('encode on another object', () => TextEncoder.prototype.encode.call({}, 'a'));
show('encodeInto on another object', () => TextEncoder.prototype.encodeInto.call({}, 'a', bytes()));
show('encode on undefined', () => TextEncoder.prototype.encode.call(undefined, 'a'));
show('decode on another object', () => TextDecoder.prototype.decode.call({}, bytes()));
show('encoding of another object', () => Object.getOwnPropertyDescriptor(TextEncoder.prototype, 'encoding').get.call({}));
show('decoder encoding of another object', () => Object.getOwnPropertyDescriptor(TextDecoder.prototype, 'encoding').get.call({}));
show('abort on undefined', () => AbortController.prototype.abort.call(undefined));
show('signal of another object', () => Object.getOwnPropertyDescriptor(AbortController.prototype, 'signal').get.call({}));
show('signal of a number', () => Object.getOwnPropertyDescriptor(AbortController.prototype, 'signal').get.call(5));
show('type of another object', () => Object.getOwnPropertyDescriptor(Event.prototype, 'type').get.call({}));
show('listen on another object', () => EventTarget.prototype.addEventListener.call({}, 'a', f));
show('listen on another object, nothing given', () => EventTarget.prototype.addEventListener.call({}));
show('listen, undefined', () => new EventTarget().addEventListener('a', undefined));
show('listen, options number', () => new EventTarget().addEventListener('a', f, 5));
show('listen, options string', () => new EventTarget().addEventListener('a', f, 'x'));
show('listen, options function', () => new EventTarget().addEventListener('a', f, f));
show('listen, signal number', () => new EventTarget().addEventListener('a', f, { signal: 5 }));
show('listen, signal null', () => new EventTarget().addEventListener('a', f, { signal: null }));
show('listen, signal object', () => new EventTarget().addEventListener('a', f, { signal: {} }));
show('listen, options read first', () => new EventTarget().addEventListener('a', 5, { get once() { throw new Error('read'); } }));
show('listen, type symbol', () => new EventTarget().addEventListener(Symbol('s'), f));
show('event type symbol', () => new Event(Symbol('s')));
show('event type and options', () => new Event(Symbol('s'), 5));
show('custom event options', () => new CustomEvent('a', 5));
show('dispatch wrong on another object', () => EventTarget.prototype.dispatchEvent.call({}, 5));
show('dispatch nothing on another object', () => EventTarget.prototype.dispatchEvent.call({}));
show('any, getter', () => AbortSignal.any({ get [Symbol.iterator]() { throw new Error('read'); } }));
show('any, iterator number', () => AbortSignal.any({ [Symbol.iterator]: 5 }));
show('any, iterator gives number', () => AbortSignal.any({ [Symbol.iterator]() { return 5; } }));
show('any, next missing', () => AbortSignal.any({ [Symbol.iterator]() { return {}; } }));
show('any, nothing given', () => AbortSignal.any());
show('any, set', () => AbortSignal.any(new Set([5])));
show('blob, getter', () => new Blob({ get [Symbol.iterator]() { throw new Error('read'); } }));
show('blob, iterator number', () => new Blob({ [Symbol.iterator]: 5 }));
show('blob, iterator gives number', () => new Blob({ [Symbol.iterator]() { return 5; } }));
show('blob, symbol later', () => new Blob(['a', Symbol('s')]));
show('blob, symbol after 12', () => new Blob([...'abcdefghijkl', Symbol('s')]));
show('blob, symbol type', () => new Blob([], { type: Symbol('s') }));
show('blob, options string', () => new Blob([], 'a'));
show('blob, options function', () => new Blob([], f));
show('blob, options array', () => new Blob([], []));
show('blob, both wrong', () => new Blob(5, 5));
show('blob, object that gives a symbol', () => new Blob([{ toString() { return Symbol('s'); }, valueOf: null }]));
show('params, iterator null', () => new URLSearchParams({ [Symbol.iterator]: null, a: 1 }));
show('params, pair iterator number', () => new URLSearchParams([{ [Symbol.iterator]: 1 }]));
show('params, pair iterator null', () => new URLSearchParams([{ [Symbol.iterator]: null }]));
show('params, pair iterator gives number', () => new URLSearchParams([{ [Symbol.iterator]() { return 5; } }]));
show('params, pair function', () => new URLSearchParams([f]));
show('params, pair undefined', () => new URLSearchParams([undefined]));
show('params, empty pair', () => new URLSearchParams([[]]));
show('params, set pair', () => new URLSearchParams([new Set(['a', 'b'])]).get('a'));
show('params, set pair of one', () => new URLSearchParams([new Set(['a'])]).get('a'));
show('params, symbol in pair', () => new URLSearchParams([['a', Symbol('s')]]));
show('timeout nothing', () => AbortSignal.timeout());
show('new AbortController().abort twice', () => { const c = new AbortController(); c.abort(1); c.abort(2); return c.signal.reason; });
