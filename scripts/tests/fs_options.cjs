// Run in a directory with inputs/abc containing the five UTF-8 bytes "hello"
// and an empty file named empty.txt. Each case prints one comparison row.
const fs = require('node:fs');
const file = 'inputs/abc';
function check(name, run) {
  try {
    let result = run();
    if (Array.isArray(result)) result = result[0];
    if (Buffer.isBuffer(result)) result = 'Buffer ' + result.toString('hex');
    console.log(name, JSON.stringify(result));
  } catch (e) {
    console.log(name, e.name, e.code, e.message);
  }
}
const settings = [
  ['empty', ''], ['empty-key', { encoding: '' }], ['utf8', 'utf-8'],
  ['null', null], ['null-key', { encoding: null }], ['hex', 'hex'],
  ['invalid', 'nope'], ['invalid-key', { encoding: 'nope' }],
  ['buffer', 'buffer'], ['number', 5], ['boolean', false],
  ['numeric-key', { encoding: 5 }], ['false-key', { encoding: false }],
  ['invalid-signal', { signal: false }], ['null-signal', { signal: null }],
  ['unread-signal', { signal: { get aborted() { throw new Error('read aborted'); } } }]
];
for (const [name, value] of settings) {
  check('file-' + name, () => fs.readFileSync(file, value));
  check('directory-' + name, () => fs.readdirSync('inputs', value));
  // Compare just the result type. The sandbox and Node have different roots.
  check('realpath-' + name, () => {
    const result = fs.realpathSync(file, value);
    return Buffer.isBuffer(result) ? 'Buffer' : typeof result;
  });
}
check('empty-file-buffer', () => fs.readFileSync('empty.txt', 'buffer'));
check('missing-buffer', () => fs.readFileSync('missing.txt', 'buffer'));
check('bad-encoding-before-read', () => fs.readFileSync('missing.txt', 'nope'));
check('path', () => fs.readFileSync(false));
check('flag', () => fs.readFileSync(file, {flag: 'nonsense'}));
check('mode', () => fs.accessSync(file, 'read'));
check('position', () => fs.readSync(12345, Buffer.alloc(1), 0, 1, 'bad'));
check('callback', () => fs.readFile(file, 'utf8', 42));
check('stream', () => fs.createReadStream(file, {encoding: 'nope'}));
check('typed-directory', () => {
  const entry = fs.readdirSync('inputs', { encoding: 'buffer', withFileTypes: true })[0];
  return [Buffer.isBuffer(entry.name), entry.name.toString('hex'), entry.isFile()].join(' ');
});
check('encoding-control', () => fs.readFileSync(file, "bad'\0"));
check('flag-boolean', () => fs.readFileSync(file, {flag: false}));
check('flag-fraction', () => fs.readFileSync(file, {flag: 1.5}));
check('flag-int32', () => fs.readFileSync(file, {flag: 4294967296}));
check('mode-range', () => fs.accessSync(file, 8));
check('mode-nan', () => fs.accessSync(file, NaN));
check('position-fraction', () => fs.readSync(12345, Buffer.alloc(1), 0, 1, 0.5));
check('position-negative', () => fs.readSync(12345, Buffer.alloc(1), 0, 1, -2));
check('position-negative-bigint', () => fs.readSync(12345, Buffer.alloc(1), 0, 1, -2n));
check('position-large-bigint', () => fs.readSync(12345, Buffer.alloc(1), 0, 1, 9223372036854775808n));
check('callback-omitted', () => fs.readFile(file, 'utf8'));
check('callback-null', () => fs.readFile(file, null));
check('callback-encoding', () => fs.readFile(file, 'bad', () => console.log('unexpected delivery')));
// Chain asynchronous reads for deterministic ordering. A synchronous
// throw must be distinguishable from a callback reporting an error.
function callbackRead(name, encoding, next) {
  let inline = true;
  try {
    fs.readFile(file, encoding, (error, bytes) => {
      check(inline ? name + '-inline' : name, () => { if (error) throw error; return bytes; });
      next();
    });
  } catch (e) {
    check(name + '-throw', () => { throw e; });
    next();
  }
  inline = false;
}
function promiseReads() {
  fs.promises.readFile(file, {encoding: ''}).then(
    value => check('promise-empty', () => value),
    e => check('promise-empty', () => { throw e; })
  ).then(() => fs.promises.readFile(file, 'buffer')).then(
    value => check('promise-buffer', () => value),
    e => check('promise-buffer', () => { throw e; })
  );
}
callbackRead('callback-empty', '', () => callbackRead('callback-buffer', 'buffer', promiseReads));
