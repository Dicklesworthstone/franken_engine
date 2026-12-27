// util.styleText: options, streams, styles inside styles, hexadecimal colors and refusals.
const util = require('util');
const { Writable, Readable } = require('stream');
const row = (name, f) => {
  let shown;
  try { shown = JSON.stringify(f()); } catch (e) { shown = `${e.name} ${e.code}: ${e.message}`; }
  console.log(`${name} => ${shown}`);
};
const plain = new Writable({ write(c, e, cb) { cb(); } });
const terminal = Object.assign(new Writable({ write(c, e, cb) { cb(); } }), { isTTY: true });
const deep = (n) => Object.assign(new Writable({ write(c, e, cb) { cb(); } }), { isTTY: true, getColorDepth: () => n });
const always = { validateStream: false };
row('default', () => util.styleText('red', 'x'));
row('default, two', () => util.styleText(['bold', 'underline'], 'y'));
row('default, undefined options', () => util.styleText('red', 'x', undefined));
row('default, empty options', () => util.styleText('red', 'x', {}));
row('null options', () => util.styleText('red', 'x', null));
row('options that are no object', () => util.styleText('red', 'x', 5));
row('always', () => util.styleText('red', 'x', always));
row('always, two', () => util.styleText(['bold', 'underline'], 'y', always));
row('always, three', () => util.styleText(['bold', 'red', 'bgBlue'], 'y', always));
row('always, alias', () => util.styleText('grey', 'g', always));
row('always, none', () => util.styleText('none', 'g', always));
row('always, none and red', () => util.styleText(['none', 'red'], 'g', always));
row('always, no format', () => util.styleText([], 'e', always));
row('always, nested', () => util.styleText('red', `a${util.styleText('blue', 'b', always)}c`, always));
row('always, nested at the end', () => util.styleText('red', `a${util.styleText('blue', 'b', always)}`, always));
row('always, nested bold in dim', () => util.styleText('dim', `a${util.styleText('bold', 'b', always)}c`, always));
row('always, nested dim in bold', () => util.styleText('bold', `a${util.styleText('dim', 'b', always)}c`, always));
row('always, nested twice', () => util.styleText(['red', 'bold'], `a${util.styleText(['blue', 'bold'], 'b', always)}c`, always));
row('always, empty text', () => util.styleText('red', '', always));
row('stream', () => util.styleText('red', 'x', { stream: plain }));
row('terminal', () => util.styleText('red', 'x', { stream: terminal }));
row('terminal, depth 1', () => util.styleText('red', 'x', { stream: deep(1) }));
row('terminal, depth 4', () => util.styleText('red', 'x', { stream: deep(4) }));
row('readable stream', () => util.styleText('red', 'x', { stream: Readable.from([1]) }));
row('stream undefined', () => util.styleText('red', 'x', { stream: undefined }));
row('stream null', () => util.styleText('red', 'x', { stream: null }));
row('stream {}', () => util.styleText('red', 'x', { stream: {} }));
row('stream 5', () => util.styleText('red', 'x', { stream: 5 }));
row('stream {}, always', () => util.styleText('red', 'x', { stream: {}, validateStream: false }));
row('stdout', () => util.styleText('red', 'x', { stream: process.stdout }));
row('validateStream 1', () => util.styleText('red', 'x', { validateStream: 1 }));
row('validateStream undefined', () => util.styleText('red', 'x', { validateStream: undefined }));
row('bad format', () => util.styleText('nope', 'x'));
row('bad format, always', () => util.styleText('nope', 'x', always));
row('bad in array', () => util.styleText(['red', 5], 'x'));
row('bad text', () => util.styleText('red', 5));
row('bad text and format', () => util.styleText('nope', 5));
row('bad stream and format', () => util.styleText('nope', 'x', { stream: 5 }));
row('undefined format', () => util.styleText(undefined, 'x'));
row('hex', () => util.styleText('#ff0000', 'x', always));
row('hex, short', () => util.styleText('#f00', 'x', always));
row('length', () => [util.styleText.length, util.styleText.name]);
for (const format of ['#ggg', '#12345', '#', '#FFFFFF', '#aBc']) {
  row(`format ${format}`, () => util.styleText(format, 'x', { validateStream: false }));
  row(`format [${format}]`, () => util.styleText([format], 'x', { validateStream: false }));
}
for (const value of [0, '', null, NaN]) {
  row(`validateStream ${JSON.stringify(value)}`, () => util.styleText('red', 'x', { validateStream: value }));
  row(`validateStream ${JSON.stringify(value)}, list`, () => util.styleText(['red'], 'x', { validateStream: value }));
}
row('options []', () => util.styleText('red', 'x', []));
row('options function', () => util.styleText('red', 'x', () => {}));
row('options text', () => util.styleText('red', 'x', 'a'));
row('hidden colour in the list', () => util.styleText(['red', 'grey'], 'x', { validateStream: false }));
