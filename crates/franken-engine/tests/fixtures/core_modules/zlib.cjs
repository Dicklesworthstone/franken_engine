// The functions of `zlib` that take a whole input: options, limits and errors.
// `zlib.node.txt` holds what Node v26.15.1 prints. Brotli windows of more than
// 24 bits are left out: the engine refuses them.
const zlib = require('zlib');
const rows = [];
function row(name, make) {
  let text;
  try {
    const r = make();
    text = Buffer.isBuffer(r) ? 'bytes ' + r.length + ' ' + r.toString('hex').slice(0, 80) : String(r);
  } catch (e) { text = e.name + ' ' + e.code + ' ' + e.message; }
  rows.push(name + ': ' + text);
}
function laterRow(name, make) {
  const at = rows.push(name) - 1;
  try {
    make((e, r) => {
      rows[at] = name + ': ' + (e ? e.name + ' ' + e.code + ' ' + e.errno + ' ' + e.message : 'bytes ' + r.length);
    });
  } catch (e) { rows[at] = name + ': throws ' + e.name + ' ' + e.code + ' ' + e.message; }
}
row('sync null', () => zlib.gzipSync(null));
row('sync undefined', () => zlib.gzipSync());
row('sync array', () => zlib.gzipSync([1]));
row('sync shared', () => zlib.gunzipSync(zlib.gzipSync(new SharedArrayBuffer(3))));
row('sync words', () => zlib.inflateRawSync(zlib.deflateRawSync(new Uint16Array([1, 2]))));
row('options null', () => zlib.gunzipSync(zlib.gzipSync('x', null)));
row('options number', () => zlib.gunzipSync(zlib.gzipSync('x', 5)));
row('options string', () => zlib.gunzipSync(zlib.gzipSync('x', 'abc')));
row('options function', () => zlib.gzipSync('x', Object.assign(() => {}, { level: 77 })));
row('level NaN', () => zlib.gzipSync('x', { level: NaN }).length);
row('level 1.5', () => zlib.gzipSync('x', { level: 1.5 }).length);
row('level null', () => zlib.gzipSync('x', { level: null }).length);
row('level bigint', () => zlib.gzipSync('x', { level: 1n }).length);
row('level Infinity', () => zlib.gzipSync('x', { level: Infinity }).length);
row('both bad', () => zlib.gzipSync(5, { level: 77 }).length);
row('order', () => zlib.gzipSync('x', { chunkSize: 1, strategy: 9, memLevel: 99 }).length);
row('dictionary text', () => zlib.deflateSync('x', { dictionary: 'abc' }));
row('dictionary null', () => zlib.deflateSync('x', { dictionary: null }));
row('dictionary empty', () => zlib.deflateSync('x', { dictionary: Buffer.alloc(0) }));
row('dictionary buffer', () => zlib.inflateSync(zlib.deflateSync('x', { dictionary: new ArrayBuffer(4) }), { dictionary: new ArrayBuffer(4) }));
row('finishFlush 9', () => zlib.gunzipSync(zlib.gzipSync('x'), { finishFlush: 9 }));
row('finishFlush 5', () => zlib.gunzipSync(zlib.gzipSync('x'), { finishFlush: 5 }));
row('finishFlush 0 deflate', () => zlib.deflateSync('x', { finishFlush: 0 }));
row('finishFlush 2 deflate', () => zlib.deflateSync('x', { finishFlush: 2 }));
row('br finishFlush 3', () => zlib.brotliDecompressSync(zlib.brotliCompressSync('x'), { finishFlush: 3 }));
row('br finishFlush 1', () => zlib.brotliCompressSync('x', { finishFlush: 1 }));
row('br finishFlush 4', () => zlib.brotliCompressSync('x', { finishFlush: 4 }));
row('br params number', () => zlib.brotliCompressSync('x', { params: 5 }));
row('br params text', () => zlib.brotliCompressSync('x', { params: 'ab' }));
row('br params null', () => zlib.brotliCompressSync('x', { params: null }));
row('br params 9', () => zlib.brotliCompressSync('x', { params: { 9: 1 } }));
row('br params 8', () => zlib.brotliCompressSync('x', { params: { 8: 1 } }));
row('br params 7', () => zlib.brotliCompressSync('x', { params: { 7: 1 } }));
row('br params 1.5', () => zlib.brotliCompressSync('x', { params: { 1.5: 1 } }));
row('br params twice', () => zlib.brotliCompressSync('x', { params: { 1: 1, '1.0': 2 } }));
row('br params text value', () => zlib.brotliCompressSync('x', { params: { 1: '5' } }));
row('br params true', () => zlib.brotliCompressSync('x', { params: { 1: true } }));
row('br params -1', () => zlib.brotliCompressSync('x', { params: { 1: -1 } }));
row('br params fraction', () => zlib.brotliCompressSync('x', { params: { 1: 2.9 } }));
row('br level', () => zlib.brotliCompressSync('x', { level: 77 }));
row('br decode params 5', () => zlib.brotliDecompressSync(zlib.brotliCompressSync('x'), { params: { 5: 1 } }));
row('max 0', () => zlib.gunzipSync(zlib.gzipSync('hello'), { maxOutputLength: 0 }));
row('max 5', () => zlib.gunzipSync(zlib.gzipSync('hello'), { maxOutputLength: 5 }));
row('max text', () => zlib.gunzipSync(zlib.gzipSync('hello'), { maxOutputLength: '5' }));
row('chunkSize text', () => zlib.gzipSync('x', { chunkSize: '5' }));
row('chunkSize 100.5', () => zlib.gzipSync('x', { chunkSize: 100.5 }).length);
row('windowBits 7', () => zlib.gunzipSync(zlib.gzipSync('x'), { windowBits: 7 }));
row('windowBits 8 gzip', () => zlib.gzipSync('x', { windowBits: 8 }));
row('windowBits 0 gzip', () => zlib.gzipSync('x', { windowBits: 0 }));
row('windowBits 0 raw', () => zlib.inflateRawSync(zlib.deflateRawSync('x'), { windowBits: 0 }));
row('windowBits 8 raw', () => zlib.deflateRawSync('x', { windowBits: 8 }));
row('huge level', () => zlib.gzipSync('x', { level: 12345678901 }));
row('garbage flag', () => zlib.gunzipSync(zlib.gzipSync('x'), { rejectGarbageAfterEnd: 5 }));
row('garbage true', () => zlib.inflateSync(Buffer.concat([zlib.deflateSync('x'), Buffer.from('abc')]), { rejectGarbageAfterEnd: true }));
row('crc text value', () => zlib.crc32('x', '5'));
row('crc number', () => zlib.crc32(5));
row('crc range', () => zlib.crc32('x', -1));
row('crc fraction', () => zlib.crc32('x', 1.5));
row('crc NaN', () => zlib.crc32('x', NaN));
row('crc buffer', () => zlib.crc32(new ArrayBuffer(3)));
row('br code', () => JSON.stringify(Object.getOwnPropertyNames((() => { try { zlib.brotliDecompressSync(Buffer.alloc(9, 255)); } catch (e) { return e; } })())));
row('gz code', () => JSON.stringify(Object.getOwnPropertyNames((() => { try { zlib.gunzipSync('nope'); } catch (e) { return e; } })())));
laterRow('async null', (cb) => zlib.gzip(null, cb));
laterRow('async undefined', (cb) => zlib.gzip(undefined, cb));
laterRow('async empty inflate', (cb) => zlib.gunzip(undefined, cb));
laterRow('async number', (cb) => zlib.gzip(5, cb));
laterRow('async array buffer', (cb) => zlib.gzip(new ArrayBuffer(3), cb));
laterRow('async max', (cb) => zlib.gunzip(zlib.gzipSync('hello'), { maxOutputLength: 2 }, cb));
laterRow('async option', (cb) => zlib.gunzip(zlib.gzipSync('hello'), { level: 77 }, cb));
laterRow('async bad', (cb) => zlib.gunzip('nope', cb));
row('no callback', () => zlib.gzip('x'));
row('no callback 2', () => zlib.gzip('x', {}));
row('no callback 3', () => zlib.gzip('x', {}, 5));
row('no callback, bad input', () => zlib.gzip(5));
setTimeout(() => console.log(rows.join('\n')), 100);
