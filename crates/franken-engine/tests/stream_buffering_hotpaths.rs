//! Stream queue regressions through real source lowering and execution.
//! Source-level Node tests live in scripts/tests/stream_buffering.cjs.
use frankenengine_engine::HybridRouter;

// Match the existing stream-module regression target's execution envelope.
const INSTRUCTION_BUDGET: u64 = 200_000_000;

fn console_lines(source: &str) -> String {
    let outcome = HybridRouter::default()
        .eval_with_instruction_budget(source, INSTRUCTION_BUDGET)
        .unwrap_or_else(|error| panic!("stream buffering probe failed: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn partial_buffer_reads_keep_the_original_head_on_either_slice_error() {
    let source = r#"
const stream = require("node:stream");
const native = Buffer.prototype.slice;
for (const failure of [0, 1, 2]) {
    const input = new stream.Readable({read() {}});
    const bytes = Buffer.from("abcde");
    const calls = [];
    let raised = false;
    bytes.slice = function(start, end) {
        calls.push(start + ":" + String(end));
        if (calls.length === failure) throw new Error("stop");
        return native.call(this, start, end);
    };
    input.push(bytes);
    input.push(null);
    let first;
    try { first = input.read(2); } catch (e) { raised = e.message === "stop"; }
    const left = input.readableLength;
    if (raised) first = input.read(2);
    first[1] = 90;
    bytes[3] = 75;
    console.log(raised, left, calls.join(","), String(first), String(input.read()), String(bytes));
    input.destroy();
}
"#;
    assert_eq!(
        console_lines(source),
        "false 3 0:2,2:undefined aZ cKe aZcKe\n\
         true 5 0:2,0:2,2:undefined aZ cKe aZcKe\n\
         true 5 0:2,2:undefined,0:2,2:undefined aZ cKe aZcKe"
    );
}

#[test]
fn warmed_buffer_reads_keep_view_identity_and_recheck_both_methods_before_slicing() {
    let source = r#"
const streams = require('node:stream');
for (const name of ['slice', 'subarray']) {
    const input = new streams.Readable({read() {}});
    const bytes = Buffer.from('0abcdefghijk!');
    const chunk = bytes.subarray(1,12);
    input.push(chunk);
    input.push(null);
    const events = [];
    let nested = false;
    input.emit = function(event, piece) {
        if (event === 'data') {
            events.push(String(piece) + '/' + this.readableLength);
            if (!nested && piece.length === 2) {
                nested = true;
                this.read(1)[0] = 88;
            }
        }
    };
    const a = input.read(1);
    const bc = input.read(2);
    bc[1] = 89;
    bytes[6] = 90;
    const saved = Buffer.prototype[name];
    const calls = [];
    let error = '';
    try {
        Buffer.prototype[name] = function(start, end) {
            calls.push([start,end,arguments.length].join('.'));
            if (calls.length === 2) throw new Error('tail');
            return saved.call(this, start, end);
        };
        input.read(2);
    } catch (e) {
        error = e.message;
    } finally {
        Buffer.prototype[name] = saved;
    }
    const before = input.readableLength;
    const ef = input.read(2);
    const last = input.read();
    console.log(name, error, calls.join(','), before, String(a), String(bc),
        String(ef), String(last), String(bytes), ef.buffer === bytes.buffer,
        ef.byteOffset - bytes.byteOffset, events.join(','));
    input.destroy();
}
"#;
    assert_eq!(
        console_lines(source),
        "slice tail 0.2.2,2..1 7 a bY eZ ghijk 0abYXeZghijk! true 5 a/10,bc/8,d/7,eZ/5,ghijk/0\n\
         subarray tail 0.2.2,2..2 7 a bY eZ ghijk 0abYXeZghijk! true 5 a/10,bc/8,d/7,eZ/5,ghijk/0"
    );
}

#[test]
fn nested_text_reads_use_exact_utf16_and_publish_the_new_length_before_data() {
    let source = r#"
const streams = require('node:stream');
const make = () => {
    const input = new streams.Readable({encoding: 'utf8', read() {}});
    input.push('A😀bcdefghijklmnopqrstuvwxyz');
    input.push(null);
    return input;
};
const input = make();
const events = [];
let nested = false;
input.emit = function(event, piece) {
    if (event === 'data') {
        events.push(piece.charCodeAt(0) + '/' + this.readableLength);
        if (!nested && piece.charCodeAt(0) === 55357) {
            nested = true;
            const low = this.read(1);
            events.push('nested:' + low.charCodeAt(0));
        }
    }
};
console.log(input.read(1), input.read(1).charCodeAt(0), input.read(2), events.join(','));
console.log(input.readableLength, input.read(11), input.read());
input.destroy();

const second = make();
second.read(1);
const saved = String.prototype.slice;
let slices = 0;
try {
    String.prototype.slice = function(start, end) {
        ++slices;
        return saved.call(this, start, end);
    };
    const part = second.read(2);
    console.log(part, slices, second.readableLength);
} finally {
    String.prototype.slice = saved;
}
console.log(second.read(2), second.readableLength);
second.destroy();
"#;
    assert_eq!(
        console_lines(source),
        "A 55357 bc 65/27,55357/26,56832/25,nested:56832,98/23\n\
         23 defghijklmn opqrstuvwxyz\n\
         😀 2 25\n\
         bc 23"
    );
}

#[test]
fn text_slice_overrides_receive_the_unread_head_and_preserve_it_on_throw() {
    let source = r#"
const {Readable} = require('node:stream');
for (const failed of [0,1,2]) {
    const input = new Readable({encoding:'utf8',read(){}});
    input.push("aBC😀defgABCDEFGH0123456789");
    input.push(null);
    input.read(1); input.read(1);
    const saved = String.prototype.slice;
    const calls = [];
    let raised = false, piece = '';
    try {
        String.prototype.slice = function(start, end) {
            calls.push([String(this), start, end, arguments.length].join(':'));
            if (calls.length === failed) throw new RangeError('boom');
            return saved.call(this, start, end);
        };
        piece = input.read(3);
    } catch (e) { raised = e.message === 'boom'; }
    finally { String.prototype.slice = saved; }
    console.log(raised, piece, input.readableLength, calls.join(','), input.read());
    input.destroy();
}
"#;
    assert_eq!(
        console_lines(source),
        "false C😀 22 C😀defgABCDEFGH0123456789:0:3:2,C😀defgABCDEFGH0123456789:3::1 defgABCDEFGH0123456789\n\
         true  25 C😀defgABCDEFGH0123456789:0:3:2 C😀defgABCDEFGH0123456789\n\
         true  25 C😀defgABCDEFGH0123456789:0:3:2,C😀defgABCDEFGH0123456789:3::1 C😀defgABCDEFGH0123456789"
    );
}

#[test]
fn steady_readable_preserves_fifo_prepend_and_eof() {
    assert_eq!(
        console_lines(include_str!("fixtures/stream_buffering/steady_readable.js")),
        "fifo 8128512 0"
    );
}

#[test]
fn partial_reads_preserve_exact_strings_and_bytes() {
    assert_eq!(
        console_lines(include_str!(
            "fixtures/stream_buffering/partial_readable.js"
        )),
        "text 4538275 44\nbytes 00100111021203 feff13041405 1506160717081809190a1a0b1b0c1c0d1d0e1e0f1f"
    );
}

#[test]
fn steady_readable_storage_is_bounded_by_backlog_not_total_reads() {
    let source = r#"
const stream = require('stream');
const r = new stream.Readable({objectMode: true, read() {}});
for (let i = 0; i < 32; i++) r.push({i: i});
for (let i = 0; i < 4096; i++) { r.read(); r.push({i: i}); }
const buffer = r._readableState.buffer;
if (buffer.size() !== 32 || buffer.chunks.length > 64) throw new Error('unbounded queue');
console.log('bounded');
r.destroy();
"#;
    assert_eq!(console_lines(source), "bounded");
}

#[test]
fn buffered_writes_preserve_callbacks_backpressure_and_finish_order() {
    assert_eq!(
        console_lines(include_str!(
            "fixtures/stream_buffering/buffered_writable.js"
        )),
        "write 2048 2048 2096128 drain,end-callback,finish"
    );
}

#[test]
fn writable_adapters_preserve_chunks_and_object_mode_encoding_arguments() {
    let source = r#"
const stream = require("node:stream");
const tags = [];
const sink = new stream.Writable({
    objectMode: true, defaultEncoding: "hex",
    write(chunk, encoding, done) { tags.push(chunk + ":" + String(encoding)); done(); },
    writev(entries, done) {
        tags.push("vector:" + entries.allBuffers);
        for (const entry of entries) tags.push(entry.chunk + ":" + String(entry.encoding));
        done();
    }
});
sink.write(1);
sink.write(2, () => tags.push("callback"));
sink.cork();
sink.write(3, "custom");
sink.write(4, false);
sink.write = () => { throw Error("public write called by end"); };
sink.end(5, () => console.log(tags.join(",")));

const bytes = Buffer.from("ok");
const hops = [];
let delivered = 0;
for (let i = 0; i < 12; i++) {
    hops.push(new stream.Writable({
        highWaterMark: 2,
        write(chunk, encoding, done) {
            if (chunk !== bytes || encoding !== "buffer") throw Error("chunk changed");
            delivered++;
            if (i + 1 < hops.length && !hops[i + 1].write(chunk)) throw Error("pressure");
            done();
        }
    }));
}
console.log(hops[0].write(bytes), delivered, hops[0].writableLength);
for (const hop of hops) hop.end();
"#;
    assert_eq!(
        console_lines(source),
        "true 12 0\n1:undefined,2:null,vector:false,3:custom,4:false,5:null,callback"
    );
}

#[test]
fn stream_buffer_limits_validate_and_defaults_are_shared_by_cjs_aliases() {
    assert_eq!(
        console_lines(include_str!(
            "fixtures/stream_buffering/high_water_marks.js"
        )),
        "buffer-limits 162 0 true true\nfailed-construction 0"
    );
}

#[test]
fn stream_buffer_default_exports_work_through_named_esm_imports() {
    let source = r#"
import { getDefaultHighWaterMark as get, setDefaultHighWaterMark as set, Readable, Duplex } from 'node:stream';
const stream = require('stream');
const initial = get(false);
const existing = new Readable({ read() {} });
set(false, 9);
set(true, 4);
const current = new Duplex({ readableObjectMode: true });
console.log(stream.getDefaultHighWaterMark(false), get(true), current.readableHighWaterMark,
  current.writableHighWaterMark, existing.readableHighWaterMark === initial);
existing.destroy(); current.destroy();
"#;
    assert_eq!(console_lines(source), "9 4 4 9 true");
    // A new interpreter realm must not inherit the previous module's defaults.
    assert_eq!(
        console_lines(
            "const stream = require('stream'); console.log(stream.getDefaultHighWaterMark(false), stream.getDefaultHighWaterMark(true));"
        ),
        "65536 16"
    );
}
