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
