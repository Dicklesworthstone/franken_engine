'use strict';
// Where a built-in wants text and gets something else, the value's own methods
// convert it. An option may come from a getter or a prototype.
const path = require('path');
const { checkServerIdentity } = require('tls');

const asked = [];
const text = (value) => ({ toString() { asked.push(value); return value; } });
const show = (name, run) => {
  let answer;
  try { answer = JSON.stringify(run()); } catch (e) { answer = `${e.name} ${e.message}`; }
  console.log(name, answer, asked.splice(0).join());
};

for (const kind of ['posix', 'win32']) {
  const format = (name, parts) => show(`${kind} ${name}`, () => path[kind].format(parts));
  format('own methods', { dir: text('a'), base: text('b') });
  format('base before name', { dir: text('a'), base: text('b'), name: text('n'), ext: text('e') });
  format('name and ext', { dir: 'd', name: text('n'), ext: text('e') });
  format('lists', { dir: ['a', 'b'], base: ['c'] });
  format('false parts', { dir: null, root: 0, base: false, name: 'n', ext: null });
  format('true', { dir: true, base: true });
  format('same text, not the same value', { dir: 'a', root: 'a', base: 'b' });
  format('getter', { get dir() { return 'a'; }, get base() { return 'b'; } });
  format('inherited', Object.create({ dir: 'a', base: 'b' }));
  format('symbol', { dir: 'a', base: Symbol('s') });
  format('throws', { dir: 'a', get base() { throw new RangeError('no'); } });
}

const compared = [['c'], [['a']], text('c'), new String('a'), new Error('x'), null, undefined, 1n, Symbol('s')];
compared.forEach((other, n) => show(`localeCompare ${n}`, () => 'b'.localeCompare(other)));

const bytes = Buffer.from('61');
const encodings = [['hex'], text('hex'), new String('latin1'), ['HEX'], 'NoNe', null, 5, Symbol('s')];
// Not `indexOf`: Node 24 and 26 abort when it gets such an encoding.
encodings.forEach((encoding, n) => show(`toString ${n}`, () => bytes.toString(encoding)));

const matches = (name, host, certificate) =>
  show(`identity ${name}`, () => checkServerIdentity(host, certificate) === undefined);
matches('host with a method', text('a.b'), { subject: { CN: 'a.b' } });
matches('host a list', ['a.b'], { subject: { CN: 'a.b' } });
matches('getters', 'a.b', { get subject() { return { get CN() { return 'a.b'; } }; } });
matches('inherited', 'a.b', Object.create({ subject: Object.create({ CN: 'a.b' }) }));
matches('other', 'a.c', { subject: { CN: 'a.b' } });
matches('alternative names', 'a.b', { subject: {}, get subjectaltname() { return 'DNS:x, DNS:a.b'; } });

for (const [name, message] of [['text', 'm'], ['list', ['a', ['b']]], ['method', { toString: () => 't' }], ['number', 1], ['nothing', undefined]]) {
  show(`clone, message a ${name}`, () => {
    const error = new TypeError('x');
    error.message = message;
    const clone = structuredClone(error);
    return [clone instanceof TypeError, clone.message, Object.hasOwn(clone, 'message')];
  });
}
show('clone, message a symbol', () => structuredClone(Object.assign(new Error('x'), { message: Symbol('s') })));

for (const [name, adder] of [['list', ['a', 'b']], ['number', 1], ['object', { a: 1 }], ['null', null]]) {
  show(`adder a ${name}`, () => {
    class Own extends Map {}
    Own.prototype.set = adder;
    return new Own([[1, 2]]);
  });
}
