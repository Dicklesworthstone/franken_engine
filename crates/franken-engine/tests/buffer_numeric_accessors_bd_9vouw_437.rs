//! bd-9vouw.437: Node's Buffer numeric accessors beyond the 8/16/32-bit
//! unsigned and 32-bit signed ones, and `buf.write(string)`. readInt8,
//! readInt16LE/BE, the variable-width readIntLE/readUIntBE family, float,
//! double, BigInt64 and the lowercase `Uint` aliases (readUint16BE ==
//! readUInt16BE), each with its write, were missing: calling one threw
//! "expected function, got undefined". Binary protocol code uses them all.
//! Expected lines are Node v22.2.0's for the same program, values, return
//! offsets and Node's error codes and messages included.
//!
//! `buf.fill` with a string or bytes went to %TypedArray%.prototype.fill and
//! wrote zeros without a word; its rows follow the numbers.
//!
//! The last rows are about searches from the end, which compared numbers only,
//! and about what `map` and `filter` of a Buffer make (bd-m3nzf). Their
//! expected lines are Node v26.15.1's.
//!
//! The methods named after an encoding (`latin1Slice`, `utf8Write`, bd-yniu8)
//! have their rows and Node v26.15.1's answers in `fixtures/buffer`.

use std::process::Command;

const PROGRAM: &str = r#"import { Buffer } from 'node:buffer';
import { inspect } from 'node:util';
const out = [];
const t = (name, f) => {
  try { out.push(name + ' = ' + f()); } catch (e) { out.push(name + ' ! ' + e.name + ' ' + (e.code || '') + ' ' + e.message); }
};
const b = Buffer.alloc(16);
t('writeInt8', () => [b.writeInt8(-5, 0), b.readInt8(0), b.readUInt8(0), b.readUint8(0)].join());
t('writeUint8', () => [b.writeUint8(250, 1), b.readUint8(1), b.readInt8(1)].join());
t('writeInt16LE', () => [b.writeInt16LE(-2, 2), b.readInt16LE(2), b.readUInt16LE(2), b.readUint16LE(2), b[2], b[3]].join());
t('writeInt16BE', () => [b.writeInt16BE(-300, 4), b.readInt16BE(4), b.readUint16BE(4), b[4], b[5]].join());
t('writeUint16LE', () => [b.writeUint16LE(0xabcd, 6), b.readUInt16LE(6), b.readUint16BE(6)].join());
t('writeUint32BE', () => [b.writeUint32BE(0xdeadbeef, 8), b.readUint32BE(8), b.readUint32LE(8), b.readInt32BE(8)].join());
t('writeUint32LE', () => [b.writeUint32LE(4000000000, 12), b.readUInt32LE(12)].join());
t('IntLE', () => [b.writeIntLE(-123456789, 0, 6), b.readIntLE(0, 6), b.readUIntLE(0, 6), b.readIntLE(0, 3)].join());
t('IntBE', () => [b.writeIntBE(-2, 0, 5), b.readIntBE(0, 5), b.readUIntBE(0, 5), b.readUintBE(0, 2)].join());
t('UIntLE', () => [b.writeUIntLE(0x123456789a, 0, 5), b.readUIntLE(0, 5), b.readUintLE(0, 5), b.writeUintLE(1, 0, 1)].join());
t('UIntBE', () => [b.writeUIntBE(0xffffff, 3, 3), b.readUIntBE(3, 3), b.writeUintBE(258, 0, 2), b.readUInt16BE(0)].join());
t('Float', () => [b.writeFloatLE(1.5, 0), b.readFloatLE(0), b.writeFloatBE(-0.1, 4), b.readFloatBE(4), b.readFloatLE(4)].join());
t('Double', () => [b.writeDoubleLE(Math.PI, 0), b.readDoubleLE(0), b.writeDoubleBE(-1e300, 8), b.readDoubleBE(8)].join());
t('Double nan', () => [b.writeDoubleLE(NaN, 0), b.readDoubleLE(0), b.writeFloatLE(Infinity, 0), b.readFloatLE(0)].join());
t('BigInt64', () => [b.writeBigInt64LE(-5n, 0), b.readBigInt64LE(0), b.readBigUInt64LE(0), b.readBigUint64LE(0)].join());
t('BigInt64BE', () => [b.writeBigInt64BE(1n << 62n, 8), b.readBigInt64BE(8), b.readBigUInt64BE(8)].join());
t('BigUInt64', () => [b.writeBigUInt64LE(18446744073709551615n, 0), b.readBigUInt64LE(0), b.readBigInt64LE(0), b.writeBigUint64BE(7n, 8), b.readBigUint64BE(8)].join());
t('err int8 range', () => b.writeInt8(200, 0));
t('err int16 range', () => b.writeInt16LE(-40000, 0));
t('err uint32 range', () => b.writeUint32BE(4294967296, 0));
t('err intLE range', () => b.writeIntLE(2 ** 47, 0, 6));
t('err uintBE range', () => b.writeUIntBE(-1, 0, 5));
t('err byteLength', () => b.readIntLE(0, 7));
t('err byteLength missing', () => b.readUIntBE(0));
t('err read offset', () => b.readInt16LE(15));
t('err write offset', () => b.writeDoubleLE(1, 9));
t('err bigint type', () => b.writeBigInt64LE(5, 0));
t('err bigint range', () => b.writeBigInt64LE(1n << 63n, 0));
t('err biguint range', () => b.writeBigUInt64BE(-1n, 0));
const w = Buffer.alloc(8);
t('write', () => [w.write('hi'), w.toString('utf8', 0, 2)].join());
t('write offset', () => [w.write('xyz', 5), w.toString('latin1')].join('|'));
t('write offset length', () => [w.write('abcdef', 1, 3), w.toString('latin1', 0, 5)].join('|'));
t('write encoding', () => [w.write('ff00', 'hex'), w[0], w[1]].join());
t('write offset encoding', () => [w.write('ffee', 2, 'hex'), w[2], w[3]].join());
t('write partial utf8', () => [Buffer.alloc(2).write('€'), Buffer.alloc(4).write('a€'), Buffer.alloc(4).write('a€x')].join());
t('write ucs2', () => { const u = Buffer.alloc(3); return [u.write('ab', 'ucs2'), u[0], u[1], u[2]].join(); });
t('write base64', () => { const u = Buffer.alloc(4); return [u.write('aGk=', 'base64'), u.toString('latin1', 0, 2)].join(); });
t('write return chain', () => { const c = Buffer.alloc(8); let o = c.writeInt8(1, 0); o = c.writeInt16BE(2, o); o = c.writeFloatLE(3, o); return [o, c.readInt8(0), c.readInt16BE(1), c.readFloatLE(3)].join(); });
const full = () => Buffer.alloc(6, 0xff);
const hex = (buffer) => buffer.toString('hex');
t('fill text', () => [full().fill('ab'), full().fill('ab', 1), full().fill('ab', 1, 4), full().fill('')].map(hex).join());
t('fill encodings', () => [full().fill('6162', 'hex'), full().fill('6162', 1, 'hex'), full().fill('6162', 1, 5, 'hex'), full().fill('YWI=', 'base64'), full().fill('é'), full().fill('é', 'LATIN1'), full().fill('é', 'utf16le'), full().fill('x', 0, 2, null)].map(hex).join());
t('fill bytes', () => [full().fill(Buffer.from('xyz')), full().fill(new Uint8Array([1, 2])), full().fill(new Uint16Array([0x0102])), full().fill(new DataView(new ArrayBuffer(2)), 2), full().fill(new ArrayBuffer(2))].map(hex).join());
t('fill itself', () => { const own = Buffer.from('abcd'); return hex(own.fill(own.subarray(1, 3))); });
t('fill numbers', () => [full().fill(65), full().fill(321, 2, 3), full().fill(-1.5), full().fill(true), full().fill(null), full().fill(), full().fill({ valueOf() { return 66; } }), full().fill([7]), full().fill(1, undefined, 2)].map(hex).join());
t('fill nothing', () => [full().fill('x', 4, 2), full().fill('x', 9), Buffer.alloc(0).fill('zz', 'hex')].map(hex).join());
t('fill returns', () => { const same = full(); return same.fill(1) === same; });
t('fill on bytes', () => [Buffer.prototype.fill.call(new Uint8Array(3), 'ab').join(), new Uint8Array(3).fill('7').join(), Buffer.prototype.fill === Uint8Array.prototype.fill].join(' '));
t('fill resized', () => { const store = new ArrayBuffer(6, { maxByteLength: 6 }); const view = Buffer.from(store); view.fill({ valueOf() { store.resize(2); return 5; } }); return hex(Buffer.from(store)); });
t('from resizable', () => { const store = new ArrayBuffer(6, { maxByteLength: 8 }); const views = [Buffer.from(store), Buffer.from(store, 2), Buffer.from(store, 0, 4)]; const sizes = () => views.map((view) => view.length).join(); const seen = []; for (const size of [8, 3, 1]) { store.resize(size); seen.push(sizes()); } return seen.join(' '); });
t('print', () => inspect([Buffer.alloc(0), Buffer.from('a')]));
t('err fill hex', () => full().fill('zz', 'hex'));
t('err fill empty', () => full().fill(Buffer.alloc(0)));
t('err fill encoding', () => full().fill('x', 9, 'nope'));
t('err fill encoding text', () => full().fill('x', '1'));
t('err fill encoding type', () => full().fill('x', 0, 2, 5));
t('err fill offset', () => full().fill('x', -1));
t('err fill offset part', () => full().fill('x', 1.5));
t('err fill offset type', () => full().fill(1, '1'));
t('err fill end', () => full().fill('x', 0, 7));
t('err fill end type', () => full().fill(1, 0, null));
t('fill refused', () => { const kept = full(); try { kept.fill('zz', 0, 6, 'hex'); } catch { return hex(kept); } });
t('alloc fill', () => [Buffer.alloc(5, 'ab'), Buffer.alloc(5, '6162', 'hex'), Buffer.alloc(3, new Uint16Array([0x0102])), Buffer.alloc(3, ''), Buffer.alloc(3, { valueOf() { return 66; } }), Buffer.alloc(0, 'ab', 'nope')].map(hex).join());
t('err alloc hex', () => Buffer.alloc(3, 'zz', 'hex'));
t('err alloc empty', () => Buffer.alloc(3, Buffer.alloc(0)));
t('err alloc encoding', () => Buffer.alloc(3, 'ab', 'nope'));
const twice = Buffer.from('abcabc');
const last = (...rows) => rows.map((row) => twice.lastIndexOf(...row)).join();
t('last text', () => last(['c'], ['c', 4], ['c', -2], ['c', -7], ['abc', 3], ['abc', 2], ['x'], ['abcabcabc']));
t('last empty', () => last([''], ['', 2], ['', -10]) + ';' + Buffer.from('').lastIndexOf('') + ',' + Buffer.from('').lastIndexOf('a'));
t('last number', () => last([99], [355], [99.7, 4.9], [120]));
t('last bytes', () => last([Buffer.from('bc')], [new Uint8Array([97, 98]), 2]));
t('last encoding', () => last(['6263', 'hex'], ['YmM=', undefined, 'base64']));
t('last position', () => last(['b', null], ['b', undefined], ['b', NaN], ['b', {}], ['b', []], ['b', true], ['b', { valueOf() { return 3; } }], ['b', Infinity], ['b', -Infinity]));
t('first position', () => [twice.indexOf('b', { valueOf() { return 3; } }), twice.indexOf('b', [2]), twice.indexOf('b', Infinity), twice.indexOf('b', -2), twice.includes('b', 5)].join());
t('last wide', () => { const w = Buffer.from('aba', 'utf16le'); return [w.lastIndexOf('a', undefined, 'utf16le'), w.lastIndexOf('a', 3, 'ucs2'), w.lastIndexOf('a', -3, 'ucs2')].join(); });
t('last accent', () => [Buffer.from('caf\u00e9caf\u00e9').lastIndexOf('\u00e9'), Buffer.from('caf\u00e9', 'latin1').lastIndexOf('\u00e9', undefined, 'latin1')].join());
t('last of an array view', () => Buffer.prototype.lastIndexOf.call(new Uint8Array([1, 2, 1]), 1));
t('err last value', () => twice.lastIndexOf(undefined));
t('err index value', () => twice.indexOf(null));
t('err last encoding', () => twice.lastIndexOf('a', 'nope'));
t('err index encoding', () => twice.indexOf('a', 0, 'nope'));
t('map', () => { const m = Buffer.from('abc').map((x) => x + 1); return [m, Buffer.isBuffer(m), m.constructor === Buffer].join(); });
t('filter', () => Buffer.from('abc').filter((x) => x > 97).toString('latin1'));
t('species', () => {
  const plain = Buffer.from('abc'), bytes = Buffer.from('abc');
  plain.constructor = undefined; bytes.constructor = Uint8Array;
  class Bytes extends Uint8Array {}
  return [plain, bytes].map((b) => Buffer.isBuffer(b.map((x) => x))).join() + ',' + (new Bytes(2).map((x) => x) instanceof Bytes) + ',' + Buffer.isBuffer(Uint8Array.prototype.map.call(Buffer.from('abc'), (x) => x));
});
t('toLocaleString', () => Buffer.from('ab').toLocaleString() + ',' + Buffer.from('ab').toLocaleString('hex'));
console.log(out.join('\n'));
"#;

const EXPECTED: &[&str] = &[
    "writeInt8 = 1,-5,251,251",
    "writeUint8 = 2,250,-6",
    "writeInt16LE = 4,-2,65534,65534,254,255",
    "writeInt16BE = 6,-300,65236,254,212",
    "writeUint16LE = 8,43981,52651",
    "writeUint32BE = 12,3735928559,4022250974,-559038737",
    "writeUint32LE = 16,4000000000",
    "IntLE = 6,-123456789,281474853253867,-6016277",
    "IntBE = 5,-2,1099511627774,65535",
    "UIntLE = 5,78187493530,78187493530,1",
    "UIntBE = 6,16777215,2,258",
    "Float = 4,1.5,8,-0.10000000149011612,-429496224",
    "Double = 8,3.141592653589793,16,-1e+300",
    "Double nan = 8,NaN,4,Infinity",
    "BigInt64 = 8,-5,18446744073709551611,18446744073709551611",
    "BigInt64BE = 16,4611686018427387904,4611686018427387904",
    "BigUInt64 = 8,18446744073709551615,-1,16,7",
    "err int8 range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= -128 and <= 127. Received 200",
    "err int16 range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= -32768 and <= 32767. Received -40000",
    "err uint32 range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= 0 and <= 4294967295. Received 4294967296",
    "err intLE range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= -(2 ** 47) and < 2 ** 47. Received 140_737_488_355_328",
    "err uintBE range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= 0 and < 2 ** 40. Received -1",
    "err byteLength ! RangeError ERR_OUT_OF_RANGE The value of \"byteLength\" is out of range. It must be >= 1 and <= 6. Received 7",
    "err byteLength missing ! TypeError ERR_INVALID_ARG_TYPE The \"byteLength\" argument must be of type number. Received undefined",
    "err read offset ! RangeError ERR_OUT_OF_RANGE The value of \"offset\" is out of range. It must be >= 0 and <= 14. Received 15",
    "err write offset ! RangeError ERR_OUT_OF_RANGE The value of \"offset\" is out of range. It must be >= 0 and <= 8. Received 9",
    "err bigint type ! TypeError  Cannot mix BigInt and other types, use explicit conversions",
    "err bigint range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= -(2n ** 63n) and < 2n ** 63n. Received 9_223_372_036_854_775_808n",
    "err biguint range ! RangeError ERR_OUT_OF_RANGE The value of \"value\" is out of range. It must be >= 0n and < 2n ** 64n. Received -1n",
    "write = 2,hi",
    "write offset = 3|hi\0\0\0xyz",
    "write offset length = 3|habc\0",
    "write encoding = 2,255,0",
    "write offset encoding = 2,255,238",
    "write partial utf8 = 0,4,4",
    "write ucs2 = 2,97,0,0",
    "write base64 = 2,hi",
    "write return chain = 7,1,2,3",
    // `fill` and the fill of `Buffer.alloc`: observed on Node v26.15.1.
    "fill text = 616261626162,ff6162616261,ff616261ffff,000000000000",
    "fill encodings = 616261626162,ff6162616261,ff61626162ff,616261626162,c3a9c3a9c3a9,e9e9e9e9e9e9,e900e900e900,7878ffffffff",
    "fill bytes = 78797a78797a,010201020102,020102010201,ffff00000000,000000000000",
    "fill itself = 62636263",
    "fill numbers = 414141414141,ffff41ffffff,ffffffffffff,010101010101,000000000000,000000000000,424242424242,070707070707,010101010101",
    "fill nothing = ffffffffffff,ffffffffffff,",
    "fill returns = true",
    "fill on bytes = 97,98,97 7,7,7 false",
    "fill resized = 0505",
    "from resizable = 8,6,4 3,1,0 1,0,0",
    "print = [ <Buffer >, <Buffer 61> ]",
    "err fill hex ! TypeError ERR_INVALID_ARG_VALUE The argument 'value' is invalid. Received 'zz'",
    "err fill empty ! TypeError ERR_INVALID_ARG_VALUE The argument 'value' is invalid. Received <Buffer >",
    "err fill encoding ! TypeError ERR_UNKNOWN_ENCODING Unknown encoding: nope",
    "err fill encoding text ! TypeError ERR_UNKNOWN_ENCODING Unknown encoding: 1",
    "err fill encoding type ! TypeError ERR_INVALID_ARG_TYPE The \"encoding\" argument must be of type string. Received type number (5)",
    "err fill offset ! RangeError ERR_OUT_OF_RANGE The value of \"offset\" is out of range. It must be >= 0 && <= 9007199254740991. Received -1",
    "err fill offset part ! RangeError ERR_OUT_OF_RANGE The value of \"offset\" is out of range. It must be an integer. Received 1.5",
    "err fill offset type ! TypeError ERR_INVALID_ARG_TYPE The \"offset\" argument must be of type number. Received type string ('1')",
    "err fill end ! RangeError ERR_OUT_OF_RANGE The value of \"end\" is out of range. It must be >= 0 && <= 6. Received 7",
    "err fill end type ! TypeError ERR_INVALID_ARG_TYPE The \"end\" argument must be of type number. Received null",
    "fill refused = ffffffffffff",
    "alloc fill = 6162616261,6162616261,020102,000000,424242,",
    "err alloc hex ! TypeError ERR_INVALID_ARG_VALUE The argument 'value' is invalid. Received 'zz'",
    "err alloc empty ! TypeError ERR_INVALID_ARG_VALUE The argument 'value' is invalid. Received <Buffer >",
    "err alloc encoding ! TypeError ERR_UNKNOWN_ENCODING Unknown encoding: nope",
    "last text = 5,2,2,-1,3,0,-1,-1",
    "last empty = 6,2,0;0,-1",
    "last number = 5,5,2,-1",
    "last bytes = 4,0",
    "last encoding = 4,4",
    "last position = -1,4,4,4,-1,1,1,4,-1",
    "first position = 4,4,-1,4,false",
    "last wide = 4,0,0",
    "last accent = 8,3",
    "last of an array view = 2",
    "err last value ! TypeError ERR_INVALID_ARG_TYPE The \"value\" argument must be one of type number or string or an instance of Buffer or Uint8Array. Received undefined",
    "err index value ! TypeError ERR_INVALID_ARG_TYPE The \"value\" argument must be one of type number or string or an instance of Buffer or Uint8Array. Received null",
    "err last encoding ! TypeError ERR_UNKNOWN_ENCODING Unknown encoding: nope",
    "err index encoding ! TypeError ERR_UNKNOWN_ENCODING Unknown encoding: nope",
    "map = bcd,true,true",
    "filter = bc",
    "species = false,false,true,true",
    "toLocaleString = ab,6162",
];

#[test]
fn buffer_numeric_accessors_and_write_match_node() {
    assert_eq!(
        printed_by(PROGRAM, "buffer_numeric.mjs", "module"),
        EXPECTED
    );
}

/// `latin1Slice` and its thirteen relatives, and searches for a Buffer in
/// UTF-16 units: a needle of one byte holds no unit.
#[test]
fn the_methods_named_after_an_encoding_match_node_bd_yniu8() {
    let printed = printed_by(
        include_str!("fixtures/buffer/encoding_methods.cjs"),
        "encoding_methods.cjs",
        "commonjs",
    );
    let expected: Vec<&str> = include_str!("fixtures/buffer/encoding_methods.node.txt")
        .lines()
        .collect();
    let different: Vec<_> = printed
        .iter()
        .map(String::as_str)
        .zip(expected.iter().copied())
        .filter(|(engine, node)| engine != node)
        .collect();
    assert!(different.is_empty(), "(engine, Node): {different:#?}");
    assert_eq!(printed.len(), expected.len());
}

/// The lines that `frankenctl run` prints for the program.
fn printed_by(program: &str, file: &str, goal: &str) -> Vec<String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "bd_9vouw_437_buf_num_{}_{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent temp dir");
    let entry = root.join(file);
    std::fs::write(&entry, program).expect("write program");
    let report = root.join("report.json");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            entry.to_str().expect("utf8 path"),
            "--goal",
            goal,
            "--extension-id",
            "buffer-numeric-accessors",
            "--out",
            report.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("frankenctl should execute");
    assert!(
        output.status.success(),
        "frankenctl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("read report")).expect("json");
    report["console_output"]
        .as_array()
        .expect("console_output")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .flat_map(|message| message.split('\n').map(str::to_string))
        .collect()
}
