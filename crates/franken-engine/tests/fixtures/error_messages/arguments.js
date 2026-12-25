// What Buffer.concat, Buffer.byteLength and others say about their arguments.
class Own {}
const show = (name, call) => {
  let line;
  try {
    const value = call();
    line = Buffer.isBuffer(value) ? 'buffer ' + value.length + ' ' + value.toString('hex') : typeof value + ' ' + String(value);
  } catch (error) {
    line = error.name + ' ' + error.code + ' ' + error.message;
  }
  console.log(name + ' | ' + line);
};
const b = (text) => Buffer.from(text);
const lists = {
  'no argument': [],
  'empty list': [[]],
  'empty list, bad length': [[], 'x'],
  'two buffers': [[b('ab'), b('cd')]],
  'a view and a buffer': [[new Uint8Array([1, 2]), b('x')]],
  'length shorter': [[b('ab'), b('cd')], 3],
  'length longer': [[b('ab')], 5],
  'length undefined': [[b('ab')], undefined],
  'length null': [[b('ab')], null],
  'length text': [[b('ab')], '2'],
  'length fraction': [[b('ab')], 1.5],
  'length negative': [[b('ab')], -1],
  'length NaN': [[b('ab')], NaN],
  'length infinite': [[b('ab')], Infinity],
  'length zero': [[b('ab')], 0],
  'text element': [['ab']],
  'number element': [[b('a'), 5]],
  'null element': [[null]],
  'null element with length': [[null], 2],
  'undefined element': [[b('a'), undefined]],
  'hole': [[b('a'), , b('c')], 4],
  'array element': [[[1, 2]]],
  'wide view element': [[new Uint16Array(2)]],
  'clamped view element': [[new Uint8ClampedArray(2)]],
  'array buffer element': [[new ArrayBuffer(2)]],
  'data view element': [[new DataView(new ArrayBuffer(2))]],
  'own element': [[new Own()]],
  'function element': [[function named() {}]],
  'class element': [[Own]],
  'promise element': [[Promise.resolve(1)]],
  'array-like list': [{ length: 1, 0: b('a') }],
  'buffer as list': [b('abc')],
  'text as list': ['abc'],
  'set as list': [new Set([b('a')])],
  'iterator as list': [[b('a')].values()],
  'own as list': [new Own()],
  'function as list': [Own],
  'proxy of a list': [new Proxy([b('a'), b('b')], {})],
  'length beyond everything': [[b('a')], 2 ** 53],
  'first bad element after the length is full': [[b('abc'), 'x'], 2],
};
for (const [name, args] of Object.entries(lists)) show('concat ' + name, () => Buffer.concat(...args));
const values = {
  'array buffer': [new ArrayBuffer(5)],
  'shared buffer': [new SharedArrayBuffer(6)],
  'wide view': [new Uint16Array(3)],
  'data view': [new DataView(new ArrayBuffer(8), 2)],
  'wrapped text': [new String('abc')],
  'object': [{}],
  'list': [[1, 2]],
  'number': [5],
  'nothing': [],
  'null': [null],
  'function': [Own],
  'own': [new Own()],
  'null prototype': [Object.create(null)],
  'symbol': [Symbol('s')],
  'iterator': [[1].values()],
  'encoding of another kind': ['é', 5],
  'unknown encoding': ['é', 'nope'],
  'latin1': ['é', 'latin1'],
  'base64': ['YWJj', 'base64'],
};
for (const [name, args] of Object.entries(values)) show('byteLength ' + name, () => Buffer.byteLength(...args));
const kinds = {
  promise: Promise.resolve(1),
  'promise of a class': (class Later extends Promise {}).resolve(1),
  generator: (function* () {})(),
  'async generator': (async function* () {})(),
  'array iterator': [1].values(),
  'map iterator': new Map().keys(),
  map: new Map(),
  regexp: /a/,
  error: new TypeError('x'),
  own: new Own(),
  bare: Object.create(null),
  proxy: new Proxy({}, {}),
  symbol: Symbol('s'),
  bigint: 5n,
  nan: NaN,
  true: true,
};
const events = require('events');
for (const [name, value] of Object.entries(kinds)) {
  show('from ' + name, () => Buffer.from(value));
  show('listener ' + name, () => new events().on('x', value));
}
