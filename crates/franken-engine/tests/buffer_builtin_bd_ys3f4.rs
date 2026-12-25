//! bd-ys3f4: Node-compatible `Buffer` core through `HybridRouter::eval`.
//!
//! The expected outputs below are pinned against Bun 1.3.14, the reference
//! runtime used by franken_node's compatibility corpus in
//! `crates/franken-node/tests/fixtures/compat_corpus/buffer/`. Focused tests
//! outside that corpus follow Node when Bun differs (for example, Node skips
//! encoding validation when `Buffer.prototype.toString` selects an empty range).
//!
//! Coverage accounting:
//!
//! | Corpus cases | Requirements | Status |
//! | --- | ---: | --- |
//! | 0001-0027 | 27 | asserted through the public router |
//! | 0028-0030 | 3 | asserted through the public router |
//!
//! The extra tests pin lowering/runtime invariants that the corpus depends on
//! but does not isolate: a local `Buffer` binding must shadow the global,
//! Buffers remain distinguishable from plain `Uint8Array` values while still
//! inheriting typed-array identity, slice/subarray views share backing bytes,
//! and backing-store bytes participate in the public engine memory budget.
//!
//! `HybridRouter` exposes only a completed `EvalOutcome` or an `EvalError`; a
//! memory-budget fault aborts the evaluation and exposes no post-failure heap
//! or accounting state. Consequently this public integration surface cannot
//! prove that failure while publishing the ArrayBuffer-plus-view pair leaves
//! no partial charge. That atomicity belongs in `baseline_interpreter` unit
//! coverage. The paired budget test below can still prove that an allocation
//! fits while a same-sized temporary byte copy is rejected under the same cap.

use frankenengine_engine::{EngineMemoryBudget, HybridRouter};

#[derive(Clone, Copy)]
struct CorpusCase {
    id: &'static str,
    source: &'static str,
    expected: &'static str,
}

fn try_eval_console(source: &str) -> Result<String, String> {
    let mut engine = HybridRouter::default();
    engine
        .eval(source)
        .map(|outcome| {
            outcome
                .console_output
                .iter()
                .map(|entry| entry.message.clone())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .map_err(|error| error.to_string())
}

fn eval_console(source: &str) -> String {
    try_eval_console(source).unwrap_or_else(|error| panic!("eval failed for {source:?}: {error}"))
}

fn assert_cases(cases: &[CorpusCase]) {
    let mut failures = Vec::new();

    for case in cases {
        match try_eval_console(case.source) {
            Ok(actual) if actual == case.expected => {}
            Ok(actual) => failures.push(format!(
                "{} output mismatch\n  expected: {:?}\n  actual:   {:?}",
                case.id, case.expected, actual
            )),
            Err(error) => failures.push(format!("{} eval failed: {error}", case.id)),
        }
    }

    assert!(
        failures.is_empty(),
        "{} Buffer conformance case(s) failed:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
}

const CORE_CORPUS_CASES: &[CorpusCase] = &[
    CorpusCase {
        id: "tc::buffer::0001",
        source: r#"
            const b = Buffer.from('hello', 'utf8');
            console.log(b.toString('hex'));
            console.log(b.length);
        "#,
        expected: "68656c6c6f\n5",
    },
    CorpusCase {
        id: "tc::buffer::0002",
        source: r#"
            const b = Buffer.from('68656c6c6f', 'hex');
            console.log(b.toString('utf8'));
            console.log(b.length);
        "#,
        expected: "hello\n5",
    },
    CorpusCase {
        id: "tc::buffer::0003",
        source: r#"
            const b = Buffer.from('aGVsbG8gd29ybGQ=', 'base64');
            console.log(b.toString('utf8'));
            console.log(Buffer.from('hello world').toString('base64'));
        "#,
        expected: "hello world\naGVsbG8gd29ybGQ=",
    },
    CorpusCase {
        id: "tc::buffer::0004",
        source: r#"
            const b = Buffer.from('café', 'latin1');
            console.log(b.toString('hex'));
            console.log(b.length);
        "#,
        expected: "636166e9\n4",
    },
    CorpusCase {
        id: "tc::buffer::0005",
        source: r#"
            const b = Buffer.from([104, 105, 33, 255]);
            console.log(b.toString('hex'));
            console.log(b[3]);
        "#,
        expected: "686921ff\n255",
    },
    CorpusCase {
        id: "tc::buffer::0006",
        source: r#"
            const ab = new ArrayBuffer(8);
            new Uint8Array(ab).set([1, 2, 3, 4, 5, 6, 7, 8]);
            const b = Buffer.from(ab, 2, 4);
            console.log(b.toString('hex'));
            console.log(b.length);
        "#,
        expected: "03040506\n4",
    },
    CorpusCase {
        id: "tc::buffer::0007",
        source: r#"
            const b = Buffer.from('héllo', 'utf8');
            console.log(b.toString('base64'));
            console.log(b.toString('hex'));
        "#,
        expected: "aMOpbGxv\n68c3a96c6c6f",
    },
    CorpusCase {
        id: "tc::buffer::0008",
        source: r#"
            const b = Buffer.from('abcdefgh');
            console.log(b.toString('utf8', 2, 5));
            console.log(b.toString('hex', 0, 3));
        "#,
        expected: "cde\n616263",
    },
    CorpusCase {
        id: "tc::buffer::0009",
        source: r#"
            const b = Buffer.alloc(5);
            console.log(b.toString('hex'));
            console.log(b.length);
        "#,
        expected: "0000000000\n5",
    },
    CorpusCase {
        id: "tc::buffer::0010",
        source: r#"
            console.log(Buffer.alloc(4, 0xab).toString('hex'));
            console.log(Buffer.alloc(6, 'ab').toString('utf8'));
        "#,
        expected: "abababab\nababab",
    },
    CorpusCase {
        id: "tc::buffer::0011",
        source: r#"
            const b = Buffer.allocUnsafe(8);
            console.log(b.length === 8);
            console.log(Buffer.isBuffer(b));
        "#,
        expected: "true\ntrue",
    },
    CorpusCase {
        id: "tc::buffer::0012",
        source: r#"
            const s = 'héllo€';
            console.log(Buffer.byteLength(s, 'utf8'));
            console.log(Buffer.byteLength(s, 'latin1'));
            console.log(s.length);
        "#,
        expected: "9\n6\n6",
    },
    CorpusCase {
        id: "tc::buffer::0013",
        source: r#"
            const a = Buffer.from('foo'), b = Buffer.from('bar'), c = Buffer.from('baz');
            const all = Buffer.concat([a, b, c]);
            console.log(all.toString('utf8'));
            console.log(Buffer.concat([a, b], 4).toString('utf8'));
            console.log(all.length);
        "#,
        expected: "foobarbaz\nfoob\n9",
    },
    CorpusCase {
        id: "tc::buffer::0014",
        source: r#"
            const b = Buffer.from('abcdef');
            const s = b.slice(1, 4);
            s[0] = 0x58;
            console.log(b.toString('utf8'));
            console.log(s.toString('utf8'));
        "#,
        expected: "aXcdef\nXcd",
    },
    CorpusCase {
        id: "tc::buffer::0015",
        source: r#"
            const b = Buffer.from('abcdef');
            const s = b.subarray(2, 5);
            b[2] = 0x5a;
            console.log(s.toString('utf8'));
            console.log(s.length);
        "#,
        expected: "Zde\n3",
    },
    CorpusCase {
        id: "tc::buffer::0016",
        source: r#"
            const b = Buffer.from('hello hello');
            console.log(b.indexOf('llo'));
            console.log(b.indexOf('llo', 4));
            console.log(b.indexOf(0x6c));
            console.log(b.indexOf('zzz'));
            console.log(b.includes('hello'));
            console.log(b.includes('nope'));
        "#,
        expected: "2\n8\n2\n-1\ntrue\nfalse",
    },
    CorpusCase {
        id: "tc::buffer::0017",
        source: r#"
            const a = Buffer.from('abc');
            console.log(a.equals(Buffer.from('abc')));
            console.log(a.equals(Buffer.from('abd')));
            console.log(a.equals(Buffer.from('ab')));
        "#,
        expected: "true\nfalse\nfalse",
    },
    CorpusCase {
        id: "tc::buffer::0018",
        source: r#"
            const a = Buffer.from('abc'), b = Buffer.from('abd');
            console.log(Buffer.compare(a, b));
            console.log(Buffer.compare(b, a));
            console.log(Buffer.compare(a, Buffer.from('abc')));
            console.log(a.compare(b));
        "#,
        expected: "-1\n1\n0\n-1",
    },
    CorpusCase {
        id: "tc::buffer::0019",
        source: r#"
            const b = Buffer.alloc(3);
            b.writeUInt8(0xff, 0);
            b.writeUInt8(1, 2);
            console.log(b.readUInt8(0));
            console.log(b.toString('hex'));
        "#,
        expected: "255\nff0001",
    },
    CorpusCase {
        id: "tc::buffer::0020",
        source: r#"
            const b = Buffer.alloc(2);
            b.writeUInt16LE(0x1234, 0);
            console.log(b.toString('hex'));
            console.log(b.readUInt16LE(0));
            console.log(b.readUInt16BE(0));
        "#,
        expected: "3412\n4660\n13330",
    },
    CorpusCase {
        id: "tc::buffer::0021",
        source: r#"
            const b = Buffer.alloc(4);
            b.writeInt32BE(-2, 0);
            console.log(b.toString('hex'));
            console.log(b.readInt32BE(0));
            console.log(b.readUInt32BE(0));
        "#,
        expected: "fffffffe\n-2\n4294967294",
    },
    CorpusCase {
        id: "tc::buffer::0022",
        source: r#"
            const src = Buffer.from('abcdef');
            const dst = Buffer.from('123456');
            const n = src.copy(dst, 1, 2, 5);
            console.log(dst.toString('utf8'));
            console.log(n);
        "#,
        expected: "1cde56\n3",
    },
    CorpusCase {
        id: "tc::buffer::0023",
        source: r#"
            console.log(Buffer.isBuffer(Buffer.from('x')));
            console.log(Buffer.isBuffer(new Uint8Array(2)));
            console.log(Buffer.isBuffer('str'));
        "#,
        expected: "true\nfalse\nfalse",
    },
    CorpusCase {
        id: "tc::buffer::0024",
        source: r#"
            const j = Buffer.from([1, 2, 255]).toJSON();
            console.log(j.type);
            console.log(j.data.join(','));
        "#,
        expected: "Buffer\n1,2,255",
    },
    CorpusCase {
        id: "tc::buffer::0025",
        source: r#"
            const b = Buffer.from([10, 20, 30]);
            console.log([...b.keys()].join(','));
            console.log([...b.values()].join(','));
            console.log([...b.entries()].map(e => e.join(':')).join(','));
        "#,
        expected: "0,1,2\n10,20,30\n0:10,1:20,2:30",
    },
    CorpusCase {
        id: "tc::buffer::0026",
        source: r#"
            const b = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
            b.swap16();
            console.log(b.toString('hex'));
            b.swap32();
            console.log(b.toString('hex'));
        "#,
        expected: "0201040306050807\n0304010207080506",
    },
    CorpusCase {
        id: "tc::buffer::0027",
        source: r#"
            const b = Buffer.from([251, 255, 190]);
            console.log(b.toString('base64'));
            console.log(b.toString('base64url'));
            console.log(Buffer.from('-_-_', 'base64url').toString('hex'));
        "#,
        expected: "+/++\n-_--\nfbffbf",
    },
];

#[test]
fn core_buffer_corpus_0001_through_0027_matches_bun() {
    assert_cases(CORE_CORPUS_CASES);
}

#[test]
fn direct_buffer_spread_consumes_the_byte_iterator() {
    assert_eq!(
        eval_console("console.log([...Buffer.from([1, 2])].join(','));"),
        "1,2"
    );
}

#[test]
fn buffer_alloc_validates_size_before_fractional_truncation() {
    let source = r#"
        function rejectsMissing() {
          try { Buffer.alloc(); return false; }
          catch (error) { return error instanceof TypeError; }
        }
        function rejectsSize(value) {
          try { Buffer.alloc(value); return false; }
          catch (error) { return error instanceof TypeError; }
        }
        console.log(rejectsMissing());
        console.log(rejectsSize(undefined));
        console.log(rejectsSize('3'));
        console.log(rejectsSize(true));
        console.log(rejectsSize(null));
        console.log(rejectsSize(3n));
        console.log(Buffer.alloc(3.9).length);
    "#;
    assert_eq!(
        eval_console(source),
        "true\ntrue\ntrue\ntrue\ntrue\ntrue\n3"
    );
}

#[test]
fn buffer_concat_validates_and_truncates_an_explicit_total_length() {
    let source = r#"
        const chunks = [Buffer.from('abcd')];
        function rejectsType(value) {
          try { Buffer.concat(chunks, value); return false; }
          catch (error) { return error instanceof TypeError; }
        }
        function rejectsRange(value) {
          try { Buffer.concat(chunks, value); return false; }
          catch (error) { return error instanceof RangeError; }
        }
        console.log(rejectsType('2'));
        console.log(rejectsType(true));
        console.log(rejectsType(null));
        console.log(rejectsType(2n));
        console.log(rejectsRange(Infinity));
        console.log(rejectsRange(-1));
        console.log(rejectsRange(NaN));
        console.log(rejectsRange(2.9));
        console.log(Buffer.concat(chunks, 2).toString());
        console.log(Buffer.concat(chunks, undefined).toString());
    "#;
    assert_eq!(
        eval_console(source),
        "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nab\nabcd"
    );
}

#[test]
fn buffer_byte_length_handles_invalid_encodings_estimates_and_binary_views() {
    let source = r#"
        const backing = new ArrayBuffer(5);
        console.log(Buffer.byteLength('😀', 'not-an-encoding'));
        console.log(Buffer.byteLength('😀', null));
        console.log(Buffer.byteLength('😀', 42));
        console.log(Buffer.byteLength('😀', true));
        console.log(Buffer.byteLength('😀', {}));
        try {
          Buffer.from('😀', 'not-an-encoding');
          console.log(false);
        } catch (error) {
          console.log(error instanceof TypeError);
        }
        try {
          Buffer.from('😀').toString('not-an-encoding');
          console.log(false);
        } catch (error) {
          console.log(error instanceof TypeError);
        }
        console.log(Buffer.byteLength('YQ==Yg==', 'base64'));
        console.log(Buffer.byteLength(backing));
        console.log(Buffer.byteLength(new DataView(backing, 1, 3)));
        console.log(Buffer.byteLength(new Int32Array(3)));
    "#;
    assert_eq!(
        eval_console(source),
        "4\n4\n4\n4\n4\ntrue\ntrue\n4\n5\n3\n12"
    );
}

#[test]
fn buffer_ascii_uses_low_code_unit_bytes_and_masks_decoded_bytes() {
    let source = r#"
        const input = String.fromCharCode(
          0x80, 0xff, 0x100, 0x20ac, 0xd83d, 0xde00, 0xd800
        );
        const encoded = Buffer.from(input, 'ascii');
        const decoded = Buffer.from([0x80, 0xff, 0xe9]).toString('ASCII');
        console.log(encoded.toString('hex') === '80ff00ac3d0000');
        console.log(
          decoded.length === 3 &&
          decoded.charCodeAt(0) === 0 &&
          decoded.charCodeAt(1) === 0x7f &&
          decoded.charCodeAt(2) === 0x69
        );
        console.log(Buffer.byteLength(input, 'AsCiI') === 7);
    "#;
    assert_eq!(eval_console(source), "true\ntrue\ntrue");
}

#[test]
fn buffer_utf16le_aliases_preserve_exact_units_and_ignore_odd_tail_bytes() {
    let source = r#"
        const input = 'Aé' + String.fromCharCode(0xd83d, 0xde00, 0xd800);
        const aliases = ['ucs2', 'ucs-2', 'utf16le', 'utf-16le', 'UTF-16LE'];
        for (let i = 0; i < aliases.length; i++) {
          const alias = aliases[i];
          const encoded = Buffer.from(input, alias);
          console.log(
            encoded.toString('hex') === '4100e9003dd800de00d8' &&
            encoded.toString(alias) === input &&
            Buffer.byteLength(input, alias) === 10
          );
        }

        const decoded = Buffer.from([
          0x41, 0x00, 0x80, 0xff, 0x3d, 0xd8,
          0x00, 0xde, 0x00, 0xd8, 0x42
        ]).toString('ucs-2');
        console.log(
          decoded.length === 5 &&
          decoded.charCodeAt(0) === 0x41 &&
          decoded.charCodeAt(1) === 0xff80 &&
          decoded.charCodeAt(2) === 0xd83d &&
          decoded.charCodeAt(3) === 0xde00 &&
          decoded.charCodeAt(4) === 0xd800
        );
        console.log(Buffer.from([0x61, 0x00, 0x62]).toString('utf-16le') === 'a');
        console.log(
          Buffer.from([0x00, 0x61, 0x00, 0x62]).toString('utf16le', 1, 4) === 'a'
        );
        const loneLow = String.fromCharCode(0xdc00);
        console.log(
          Buffer.from(loneLow, 'ucs2').toString('hex') === '00dc' &&
          Buffer.from([0x00, 0xdc]).toString('utf16le') === loneLow
        );
        const pair = Buffer.from('😀', 'utf-16le');
        console.log(
          pair.toString('ucs-2', 0, 2).charCodeAt(0) === 0xd83d &&
          pair.toString('ucs2', 2, 4).charCodeAt(0) === 0xde00
        );
    "#;
    assert_eq!(
        eval_console(source),
        "true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue"
    );
}

#[test]
fn buffer_search_accepts_encoding_as_the_second_argument() {
    let source = r#"
        const b = Buffer.from('hello');
        console.log(b.indexOf('68', 'hex'));
        console.log(b.includes('68', 'hex'));
        console.log(b.indexOf('6c', 'hex'));
        console.log(b.includes('6c', 'hex'));
    "#;
    assert_eq!(eval_console(source), "0\ntrue\n2\ntrue");
}

#[test]
fn buffer_utf16le_string_search_uses_node_code_unit_alignment() {
    let source = r#"
        const aligned = Buffer.from([0x61, 0x00, 0x62, 0x00]);
        console.log(aligned.indexOf('a', 'ucs2'));
        console.log(aligned.indexOf('a', 1, 'ucs-2'));
        console.log(aligned.indexOf('a', 2, 'utf16le'));

        const oddOnly = Buffer.from([0x00, 0x61, 0x00, 0x62]);
        console.log(oddOnly.indexOf('a', 'utf-16le'));
        console.log(oddOnly.includes('a', 'UTF-16LE'));

        const later = Buffer.from([0x00, 0x00, 0x61, 0x00]);
        console.log(later.indexOf('a', 1, 'ucs2'));
    "#;
    assert_eq!(eval_console(source), "0\n0\n-1\n-1\nfalse\n2");
}

#[test]
fn buffer_copy_rejects_source_start_past_the_end_without_mutation() {
    let source = r#"
        const src = Buffer.from('ab');
        const dst = Buffer.from('zz');
        try {
          src.copy(dst, 0, 3);
          console.log(false);
        } catch (error) {
          console.log(error instanceof RangeError);
        }
        console.log(dst.toString());
    "#;
    assert_eq!(eval_console(source), "true\nzz");
}

#[test]
fn instance_buffer_compare_honors_target_and_source_ranges() {
    let source = r#"
        const source = Buffer.from('abcdef');
        console.log(source.compare(Buffer.from('xxcdey'), 2, 5, 2, 5));
        console.log(source.compare(Buffer.from('xxcdfy'), 2, 5, 2, 5));
        console.log(source.compare(Buffer.from('xxcddy'), 2, 5, 2, 5));
        console.log(source.compare(Buffer.from('zz'), 0, 0, 0, 0));
        console.log(source.compare(Buffer.from('zz'), 0, 2, 6, 6));
        console.log(source.compare(Buffer.from('zz'), 2, 2, 0, 2));
    "#;
    assert_eq!(eval_console(source), "0\n-1\n1\n0\n-1\n1");
}

#[test]
fn buffer_apis_reject_bigint_inputs_without_mutation() {
    let source = r#"
        function rejectsFrom() {
          try { Buffer.from([1n]); return false; }
          catch (error) { return error instanceof TypeError; }
        }
        function rejectsFill() {
          try { Buffer.alloc(2, 1n); return false; }
          catch (error) { return error instanceof TypeError; }
        }
        const b = Buffer.from([7]);
        function rejectsWrite() {
          try { b.writeUInt8(1n, 0); return false; }
          catch (error) { return error instanceof TypeError; }
        }
        console.log(rejectsFrom());
        console.log(rejectsFill());
        console.log(rejectsWrite());
        console.log(b.toString('hex'));
    "#;
    assert_eq!(eval_console(source), "true\ntrue\ntrue\n07");
}

#[test]
fn fresh_eyes_encoding_and_bounds_regressions_match_bun() {
    let cases = [
        CorpusCase {
            id: "buffer-to-string-negative-bounds",
            source: r#"
                const b = Buffer.from('abcdef');
                console.log(JSON.stringify(b.toString('utf8', -2)));
                console.log(JSON.stringify(b.toString('utf8', 0, -2)));
                console.log(JSON.stringify(b.toString('utf8', -3, 3)));
                console.log(JSON.stringify(b.toString('utf8', 4, -1)));
            "#,
            expected: "\"abcdef\"\n\"\"\n\"abc\"\n\"\"",
        },
        CorpusCase {
            id: "buffer-from-int32array-narrows-elements",
            source: r#"
                console.log(Buffer.from(new Int32Array([-1, 256])).toString('hex'));
            "#,
            expected: "ff00",
        },
        CorpusCase {
            id: "buffer-latin1-uses-utf16-code-units",
            source: r#"
                console.log(Buffer.from('😀', 'latin1').toString('hex'));
                console.log(Buffer.byteLength('😀', 'latin1'));
            "#,
            expected: "3d00\n2",
        },
        CorpusCase {
            id: "buffer-base64-is-forgiving-and-alphabet-agnostic",
            source: r#"
                console.log(Buffer.from('+/_-', 'base64').toString('hex'));
                console.log(Buffer.from(' +/ $_-!!\n', 'base64').toString('hex'));
                console.log(Buffer.from('YW$Jj\nZA==!!', 'base64').toString('utf8'));
            "#,
            expected: "fbfffe\nfbfffe\nabcd",
        },
        CorpusCase {
            id: "buffer-base64-stops-at-first-padding",
            source: r#"
                console.log(Buffer.from('YQ==Yg==', 'base64').toString('hex'));
            "#,
            expected: "61",
        },
        CorpusCase {
            id: "buffer-write-uint8-coerces-fractional-and-non-finite-values",
            source: r#"
                const b = Buffer.alloc(3, 9);
                b.writeUInt8(1.5, 0);
                b.writeUInt8(NaN, 1);
                b.writeUInt8(undefined, 2);
                console.log(b.toString('hex'));
            "#,
            expected: "010000",
        },
    ];

    assert_cases(&cases);
}

#[test]
fn local_buffer_binding_shadows_the_global_builtin() {
    let source = r#"
        const Buffer = {
          from: (value) => 'local:' + value,
          isBuffer: () => 'local-check'
        };
        console.log(Buffer.from('x'));
        console.log(Buffer.isBuffer({}));
    "#;
    assert_eq!(eval_console(source), "local:x\nlocal-check");
}

#[test]
fn buffer_is_distinct_from_a_plain_uint8array() {
    let source = r#"
        const b = Buffer.from([1, 2]);
        const u = new Uint8Array(2);
        console.log(Buffer.isBuffer(b));
        console.log(Buffer.isBuffer(u));
    "#;
    assert_eq!(eval_console(source), "true\nfalse");
}

#[test]
fn guest_properties_cannot_forge_or_remove_buffer_identity() {
    let source = r#"
        const plain = new Uint8Array(1);
        plain.__isBuffer = true;
        const buffer = Buffer.from([1]);
        buffer.__isBuffer = false;
        console.log(Buffer.isBuffer(plain));
        console.log(Buffer.isBuffer(buffer));
        console.log(String(plain.__isBuffer));
        console.log(String(buffer.__isBuffer));
    "#;
    assert_eq!(eval_console(source), "false\ntrue\ntrue\nfalse");
}

#[test]
fn slice_and_subarray_share_one_backing_store() {
    let source = r#"
        const b = Buffer.from([1, 2, 3, 4]);
        const slice = b.slice(1, 3);
        const subarray = b.subarray(2, 4);
        slice[1] = 9;
        subarray[1] = 8;
        console.log(b.toString('hex'));
        console.log(slice.toString('hex'));
        console.log(subarray.toString('hex'));
    "#;
    assert_eq!(eval_console(source), "01020908\n0209\n0908");
}

#[test]
fn buffer_backing_bytes_obey_the_public_memory_budget() {
    const SOURCE: &str = "const b = Buffer.alloc(1048576); console.log(b.length);";

    let mut tight_router = HybridRouter::default();
    let tight = tight_router.eval_with_budgets(
        SOURCE,
        None,
        Some(EngineMemoryBudget {
            max_heap_objects: 10_000,
            max_total_memory_bytes: 256 * 1024,
        }),
    );
    let error = tight.expect_err("a 1 MiB Buffer must fail under a 256 KiB memory budget");
    assert!(
        error
            .to_string()
            .contains("RangeError: Array buffer allocation failed"),
        "{error}"
    );

    let mut generous_router = HybridRouter::default();
    let outcome = generous_router
        .eval_with_budgets(
            SOURCE,
            None,
            Some(EngineMemoryBudget {
                max_heap_objects: 10_000,
                max_total_memory_bytes: 4 * 1024 * 1024,
            }),
        )
        .expect("the same 1 MiB Buffer must fit under a 4 MiB memory budget");
    let actual = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(actual, "1048576");
}

/// One buffer may take all of the run's memory budget (it used to stop at
/// 8 MiB, so `bson` could not load), and one that could never fit is Node's
/// error, which the program can catch. Using the memory up ends the run.
#[test]
fn a_buffer_may_be_as_large_as_the_memory_budget() {
    let run = |source: &str| {
        HybridRouter::default()
            .eval_with_budgets(
                source,
                Some(10_000_000),
                Some(EngineMemoryBudget {
                    max_heap_objects: 10_000,
                    max_total_memory_bytes: 256 * 1024 * 1024,
                }),
            )
            .map(|outcome| {
                let lines = outcome.console_output.into_iter();
                lines.map(|entry| entry.message).collect::<Vec<_>>()
            })
            .map_err(|error| error.to_string())
    };
    // The expected lines are Node's.
    assert_eq!(
        run(r#"const M = 1024 * 1024;
const shown = (make) => { try { return make(); } catch (e) { return `${e.name}: ${e.message}`; } };
console.log(shown(() => Buffer.alloc(17 * M).length), shown(() => new Uint8Array(17 * M).length), shown(() => new Float64Array(2 * M).length));
console.log(shown(() => Buffer.from('x'.repeat(10 * M + 1)).length), shown(() => Buffer.concat([Buffer.alloc(5 * M), Buffer.alloc(5 * M)]).length));
console.log(shown(() => new ArrayBuffer(12 * M).slice(0, 9 * M).byteLength), shown(() => { const b = new ArrayBuffer(1, { maxByteLength: 12 * M }); b.resize(12 * M); return b.byteLength; }));
console.log(shown(() => structuredClone(new ArrayBuffer(9 * M)).byteLength), shown(() => new ArrayBuffer(9 * M).transfer(10 * M).byteLength));
console.log(shown(() => new ArrayBuffer(2 ** 40)));
console.log(shown(() => new Uint8Array(2 ** 40)));
console.log(shown(() => Buffer.alloc(2 ** 40)));
console.log(shown(() => Buffer.from({ length: 2 ** 40 })));
console.log(shown(() => new ArrayBuffer(1).transfer(2 ** 40)));
console.log(shown(() => 'ab'.repeat(2 ** 29)));
"#)
        .expect("large buffers fit"),
        [
            "17825792 17825792 2097152",
            "10485761 10485760",
            "9437184 12582912",
            "9437184 10485760",
            "RangeError: Array buffer allocation failed",
            "RangeError: Array buffer allocation failed",
            "RangeError: Array buffer allocation failed",
            "RangeError: Array buffer allocation failed",
            "RangeError: Array buffer allocation failed",
            "RangeError: Invalid string length",
        ]
    );
    let error = run(
        "const kept = []; try { while (true) kept.push(new ArrayBuffer(1048576)); } \
         catch (error) { console.log('caught'); }",
    )
    .expect_err("used up memory is not an exception");
    assert!(error.contains("memory budget"), "{error}");
}

#[test]
fn buffer_temporary_copy_obeys_the_public_memory_budget() {
    const FOUR_MIB: usize = 4 * 1024 * 1024;
    const SIX_MIB: u64 = 6 * 1024 * 1024;
    let budget = EngineMemoryBudget {
        max_heap_objects: 10_000,
        max_total_memory_bytes: SIX_MIB,
    };

    let mut allocation_router = HybridRouter::default();
    let allocated = allocation_router
        .eval_with_budgets(
            &format!("const b = Buffer.alloc({FOUR_MIB}); console.log(b.length);"),
            None,
            Some(budget),
        )
        .expect("a 4 MiB Buffer must fit under the 6 MiB cap before temporary copying");
    let allocated_output = allocated
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(allocated_output, FOUR_MIB.to_string());

    let mut copying_router = HybridRouter::default();
    let copied = copying_router.eval_with_budgets(
        &format!("const b = Buffer.alloc({FOUR_MIB}); console.log(b.toString('hex').length);"),
        None,
        Some(budget),
    );
    let error = copied
        .expect_err("the additional 4 MiB temporary copy must exceed the same 6 MiB memory cap");
    let rendered = error.to_string().to_lowercase();
    assert!(
        rendered.contains("memory budget")
            || rendered.contains("total memory")
            || rendered.contains("total cap"),
        "expected a temporary-memory budget failure, got: {error}"
    );
}

#[test]
fn buffer_iterator_spread_obeys_the_public_memory_budget() {
    const ONE_MIB: usize = 1024 * 1024;
    const TWO_MIB: u64 = 2 * 1024 * 1024;
    let budget = EngineMemoryBudget {
        max_heap_objects: 10_000,
        max_total_memory_bytes: TWO_MIB,
    };

    let mut allocation_router = HybridRouter::default();
    let allocated = allocation_router
        .eval_with_budgets(
            &format!("const b = Buffer.alloc({ONE_MIB}); console.log(b.length);"),
            None,
            Some(budget),
        )
        .expect("a 1 MiB Buffer must fit under the 2 MiB cap before iterator expansion");
    let allocated_output = allocated
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(allocated_output, ONE_MIB.to_string());

    let mut spreading_router = HybridRouter::default();
    // Each element costs an instruction. The default budget would run out first.
    let spread = spreading_router.eval_with_budgets(
        &format!("const b = Buffer.alloc({ONE_MIB}); console.log([...b].length);"),
        Some(100_000_000),
        Some(budget),
    );
    let error = spread
        .expect_err("materializing a 1 MiB Buffer iterator must exceed the same 2 MiB memory cap");
    let rendered = error.to_string().to_lowercase();
    assert!(
        rendered.contains("memory budget")
            || rendered.contains("total memory")
            || rendered.contains("total cap"),
        "expected an iterator-spread memory-budget failure, got: {error}"
    );
}

#[test]
fn integer_writes_reject_out_of_range_values_before_mutation() {
    let source = r#"
        const b = Buffer.from([1, 2, 3, 4]);
        try { b.writeUInt8(256, 0); } catch (e) { console.log(e instanceof RangeError); }
        try { b.writeUInt16LE(-1, 0); } catch (e) { console.log(e instanceof RangeError); }
        try { b.writeInt32BE(2147483648, 0); } catch (e) { console.log(e instanceof RangeError); }
        try { b.writeUInt32LE(-1, 0); } catch (e) { console.log(e instanceof RangeError); }
        console.log(b.toString('hex'));
    "#;
    assert_eq!(eval_console(source), "true\ntrue\ntrue\ntrue\n01020304");
}

#[test]
fn buffer_copy_infinite_bounds_coerce_to_zero_but_finite_negatives_throw() {
    let source = r#"
        const src = Buffer.from('abcd');
        function run(targetStart, sourceStart, sourceEnd) {
          const dst = Buffer.from('1234');
          try {
            console.log(src.copy(dst, targetStart, sourceStart, sourceEnd));
          } catch (error) {
            console.log(error instanceof RangeError);
          }
          console.log(dst.toString('utf8'));
        }
        run(Infinity, 0, 2);
        run(-Infinity, 0, 2);
        run(0, Infinity, 2);
        run(0, -Infinity, 2);
        run(0, 0, Infinity);
        run(0, 0, -Infinity);
        run(-1, 0, 2);
        run(0, -1, 2);
        run(0, 0, -1);
    "#;
    assert_eq!(
        eval_console(source),
        "2\nab34\n2\nab34\n2\nab34\n2\nab34\n0\n1234\n0\n1234\ntrue\n1234\ntrue\n1234\ntrue\n1234"
    );
}

#[test]
fn structured_node_error_codes_0028_through_0030() {
    let cases = [
        CorpusCase {
            id: "tc::buffer::0028",
            source: r#"
                try {
                  Buffer.from('abc').toString('bogus');
                  console.log('no-throw');
                } catch (e) {
                  console.log(e instanceof TypeError);
                  console.log(String(e.code));
                }
            "#,
            expected: "true\nERR_UNKNOWN_ENCODING",
        },
        CorpusCase {
            id: "tc::buffer::0029",
            source: r#"
                try {
                  Buffer.alloc(-1);
                  console.log('no-throw');
                } catch (e) {
                  console.log(e instanceof RangeError);
                  console.log(String(e.code));
                }
            "#,
            expected: "true\nERR_OUT_OF_RANGE",
        },
        CorpusCase {
            id: "tc::buffer::0030",
            source: r#"
                const b = Buffer.alloc(2);
                try {
                  b.readUInt32LE(0);
                  console.log('no-throw');
                } catch (e) {
                  console.log(e instanceof RangeError);
                  console.log(String(e.code));
                }
            "#,
            expected: "true\nERR_BUFFER_OUT_OF_BOUNDS",
        },
    ];

    assert_cases(&cases);
}

#[test]
fn structured_range_codes_distinguish_size_and_integer_read_failures() {
    let source = r#"
        for (const size of [-1, NaN, Infinity]) {
          try { Buffer.alloc(size); }
          catch (error) { console.log(error.code); }
        }

        const short = Buffer.alloc(2);
        for (const offset of [0, 2, -1, Infinity]) {
          try { short.readUInt32LE(offset); }
          catch (error) { console.log(error.code); }
        }

        const exact = Buffer.alloc(4);
        for (const offset of [1, -1, 0.1, Infinity]) {
          try { exact.readUInt32LE(offset); }
          catch (error) { console.log(error.code); }
        }
        console.log(exact.readUInt32LE(undefined));
    "#;
    assert_eq!(
        eval_console(source),
        "ERR_OUT_OF_RANGE\nERR_OUT_OF_RANGE\nERR_OUT_OF_RANGE\nERR_BUFFER_OUT_OF_BOUNDS\nERR_BUFFER_OUT_OF_BOUNDS\nERR_BUFFER_OUT_OF_BOUNDS\nERR_BUFFER_OUT_OF_BOUNDS\nERR_OUT_OF_RANGE\nERR_OUT_OF_RANGE\nERR_OUT_OF_RANGE\nERR_OUT_OF_RANGE\n0"
    );
}

#[test]
fn buffer_to_string_codes_unknown_encodings_but_skips_empty_ranges() {
    let source = r#"
        for (const encoding of ['bogus', 123, null, {}]) {
          try { Buffer.from('a').toString(encoding); }
          catch (error) {
            console.log(error instanceof TypeError);
            console.log(error.code);
          }
        }
        console.log('[' + Buffer.alloc(0).toString('bogus') + ']');
        console.log('[' + Buffer.from('a').toString('bogus', 1, 1) + ']');
        console.log('[' + Buffer.from('a').toString('bogus', 9, 10) + ']');
    "#;
    assert_eq!(
        eval_console(source),
        "true\nERR_UNKNOWN_ENCODING\ntrue\nERR_UNKNOWN_ENCODING\ntrue\nERR_UNKNOWN_ENCODING\ntrue\nERR_UNKNOWN_ENCODING\n[]\n[]\n[]"
    );
}

#[test]
fn numeric_writes_run_to_primitive_once_with_number_hint() {
    for (write, read, width) in [
        ("writeUInt8", "readUInt8", 1),
        ("writeUint8", "readUint8", 1),
        ("writeInt8", "readInt8", 1),
        ("writeUInt16LE", "readUInt16LE", 2),
        ("writeUInt16BE", "readUInt16BE", 2),
        ("writeUint16LE", "readUint16LE", 2),
        ("writeUint16BE", "readUint16BE", 2),
        ("writeInt16LE", "readInt16LE", 2),
        ("writeInt16BE", "readInt16BE", 2),
        ("writeUInt32LE", "readUInt32LE", 4),
        ("writeUInt32BE", "readUInt32BE", 4),
        ("writeUint32LE", "readUint32LE", 4),
        ("writeUint32BE", "readUint32BE", 4),
        ("writeInt32LE", "readInt32LE", 4),
        ("writeInt32BE", "readInt32BE", 4),
        ("writeUIntLE", "readUIntLE", 6),
        ("writeUIntBE", "readUIntBE", 6),
        ("writeUintLE", "readUintLE", 6),
        ("writeUintBE", "readUintBE", 6),
        ("writeIntLE", "readIntLE", 6),
        ("writeIntBE", "readIntBE", 6),
        ("writeFloatLE", "readFloatLE", 4),
        ("writeFloatBE", "readFloatBE", 4),
        ("writeDoubleLE", "readDoubleLE", 8),
        ("writeDoubleBE", "readDoubleBE", 8),
    ] {
        let source = format!(
            r#"
                const calls = [];
                const value = {{
                    [Symbol.toPrimitive](hint) {{ calls.push(hint); return "42"; }}
                }};
                const b = Buffer.alloc(8, 17);
                console.log(b.{write}(value, 0, {width}));
                console.log(b.{read}(0, {width}));
                console.log(calls.join(','));
            "#,
        );
        assert_eq!(
            eval_console(&source),
            format!("{width}\n42\nnumber"),
            "{write}"
        );
    }
}

#[test]
fn numeric_writes_observe_ordinary_conversion_and_preserve_number_special_values() {
    let source = r#"
        const calls = [];
        const value = {
            get [Symbol.toPrimitive]() { calls.push('exotic'); return undefined; },
            valueOf() { calls.push(this === value ? 'valueOf' : 'wrong-this'); return {}; },
            toString() { calls.push(this === value ? 'toString' : 'wrong-this'); return '\uFEFF42\u00A0'; }
        };
        const b = Buffer.alloc(8);
        console.log(b.writeUInt8(value), b.readUInt8(0), calls.join(','));
        console.log(b.writeDoubleLE({ valueOf() { return -0; } }), Object.is(b.readDoubleLE(0), -0));
        console.log(b.writeFloatBE({ valueOf() { return NaN; } }), Number.isNaN(b.readFloatBE(0)));
        console.log(b.writeUInt8(undefined), b.readUInt8(0));
    "#;
    assert_eq!(
        eval_console(source),
        "1 42 exotic,valueOf,toString\n8 true\n4 true\n1 0"
    );
}

#[test]
fn numeric_writes_reject_symbols_and_bigints_without_mutating_bytes() {
    let source = r#"
        const values = [
            Symbol('value'),
            1n,
            Object(1n),
            { valueOf() { return Symbol('primitive'); } }
        ];
        for (const method of ['writeUInt8', 'writeInt32LE', 'writeInt8', 'writeUIntLE', 'writeFloatLE', 'writeDoubleBE']) {
            for (const value of values) {
                const b = Buffer.alloc(8, 17);
                try { b[method](value, 0, 3); console.log('missed-error'); }
                catch (error) { console.log(error instanceof TypeError, b.toString('hex')); }
            }
        }
    "#;
    assert_eq!(
        eval_console(source),
        vec!["true 1111111111111111"; 24].join("\n")
    );
}

#[test]
fn numeric_write_validation_order_and_guest_exceptions_match_node() {
    let source = r#"
        for (const method of ['writeUInt8', 'writeInt32LE', 'writeInt8', 'writeUIntLE', 'writeFloatLE', 'writeDoubleBE']) {
            const calls = [];
            const b = Buffer.alloc(8, 17);
            const value = { valueOf() { calls.push('value'); return 1; } };
            const offset = { valueOf() { calls.push('offset'); return 0; } };
            try { b[method](value, offset, 3); console.log('missed-offset-error'); }
            catch (error) { console.log(error.code, calls.join(','), b.toString('hex')); }
            const sentinel = {};
            try { b[method]({ valueOf() { throw sentinel; } }, 0, 3); }
            catch (error) { console.log(error === sentinel, b.toString('hex')); }
        }
        const calls = [];
        const b = Buffer.alloc(8, 17);
        const value = { valueOf() { calls.push('value'); return 1; } };
        try { b.writeUIntLE(value, 0, 0); }
        catch (error) { console.log(error.code, calls.length, b.toString('hex')); }
    "#;
    let mut expected =
        vec!["ERR_INVALID_ARG_TYPE value 1111111111111111\ntrue 1111111111111111"; 6];
    expected.push("ERR_OUT_OF_RANGE 0 1111111111111111");
    assert_eq!(eval_console(source), expected.join("\n"));
}

#[test]
fn integer_write_range_checks_precede_fractional_truncation() {
    let source = r#"
        const cases = [
            ['writeUInt8', 255.9],
            ['writeUInt8', -0.1],
            ['writeUInt16LE', 65535.9],
            ['writeUInt16BE', -0.1],
            ['writeUInt32LE', 4294967295.5],
            ['writeUInt32BE', -0.1],
            ['writeInt32LE', 2147483647.5],
            ['writeInt32BE', -2147483648.5]
        ];
        for (const entry of cases) {
            const b = Buffer.alloc(4, 17);
            try { b[entry[0]](entry[1], 0); console.log('missed-error'); }
            catch (error) { console.log(error.code, b.toString('hex')); }
        }
        const b = Buffer.alloc(4);
        console.log(b.writeUInt8(1.9), b.readUInt8(0));
        console.log(b.writeInt32BE(-1.9), b.readInt32BE(0));
    "#;
    let mut expected = vec!["ERR_OUT_OF_RANGE 11111111"; 8];
    expected.extend(["1 1", "4 -1"]);
    assert_eq!(eval_console(source), expected.join("\n"));
}

#[test]
fn numeric_write_refreshes_the_buffer_after_value_conversion_detaches_it() {
    let source = r#"
        for (const method of ['writeUInt8', 'writeInt8', 'writeInt32LE', 'writeDoubleLE']) {
            const b = Buffer.alloc(8, 17);
            let transferred;
            let calls = 0;
            const value = {
                valueOf() {
                    calls++;
                    transferred = b.buffer.transfer();
                    return 1;
                }
            };
            try { b[method](value, 0); console.log('missed-error'); }
            catch (error) {
                console.log(error.code, calls, Buffer.from(transferred).toString('hex'));
            }
        }
    "#;
    assert_eq!(
        eval_console(source),
        ["ERR_BUFFER_OUT_OF_BOUNDS 1 1111111111111111"; 4].join("\n")
    );
}

#[test]
fn buffer_static_members_observe_replacement_and_preserve_receivers() {
    let source = r#"
        const replacement = function (value) {
          return (this === Buffer) + ':' + value;
        };
        Buffer.from = replacement;
        Buffer.alloc = replacement;
        Buffer.allocUnsafe = replacement;
        Buffer.byteLength = replacement;
        Buffer.concat = replacement;
        Buffer.compare = replacement;
        Buffer.isBuffer = replacement;
        Buffer.isEncoding = replacement;
        console.log(Buffer.from === replacement, Buffer['from'] === replacement);
        console.log(Buffer.from('from'), Buffer.alloc('alloc'),
          Buffer.allocUnsafe('unsafe'), Buffer.byteLength('length'));
        console.log(Buffer.concat('concat'), Buffer.compare('compare'),
          Buffer.isBuffer('buffer'), Buffer.isEncoding('encoding'));
        function nested() { return Buffer['from']?.(...['nested']); }
        console.log(nested());
    "#;
    assert_eq!(
        eval_console(source),
        "true true\ntrue:from true:alloc true:unsafe true:length\ntrue:concat true:compare true:buffer true:encoding\ntrue:nested"
    );
}

#[test]
fn buffer_member_getters_run_before_arguments_and_keep_the_captured_callee() {
    let source = r#"
        const events = [];
        Object.defineProperty(Buffer, 'from', {
          configurable: true,
          get() {
            events.push('get:' + (this === Buffer));
            return function (value) {
              events.push('call:' + (this === Buffer));
              return value;
            };
          }
        });
        function argument() { events.push('arg'); return 7; }
        console.log(Buffer.from(argument()), events.join(','));
        Object.defineProperty(Buffer, 'from', {
          configurable: true, writable: true,
          value: function () { return 'first'; }
        });
        function replace() {
          Buffer.from = function () { return 'second'; };
          return ['value'];
        }
        console.log(Buffer.from(...replace()), Buffer.from('value'));
    "#;
    assert_eq!(
        eval_console(source),
        "7 get:true,arg,call:true\nfirst second"
    );
}

#[test]
fn deleted_buffer_members_and_getter_failures_follow_ordinary_call_order() {
    let source = r#"
        console.log(delete Buffer.isBuffer, typeof Buffer.isBuffer, 'isBuffer' in Buffer);
        let ran = false;
        try { Buffer.isBuffer((ran = true)); }
        catch (error) { console.log(error instanceof TypeError, ran); }
        const token = {};
        Object.defineProperty(Buffer, 'alloc', {
          configurable: true,
          get() { throw token; }
        });
        ran = false;
        try { Buffer.alloc((ran = true)); }
        catch (error) { console.log(error === token, ran); }
    "#;
    assert_eq!(
        eval_console(source),
        "true undefined false\ntrue true\ntrue false"
    );
}

#[test]
fn saved_buffer_static_intrinsics_survive_member_replacement() {
    let source = r#"
        const from = Buffer.from;
        const alloc = Buffer.alloc;
        const byteLength = Buffer.byteLength;
        const isBuffer = Buffer.isBuffer;
        Buffer.from = function () { return 'replacement'; };
        Buffer.alloc = function () { return 'replacement'; };
        Buffer.byteLength = function () { return 'replacement'; };
        Buffer.isBuffer = function () { return 'replacement'; };
        const bytes = from('ab');
        const zeros = alloc(2);
        console.log(bytes[0], bytes[1], zeros[0], zeros[1]);
        console.log(byteLength('é'), isBuffer(bytes), isBuffer(zeros));
        console.log(Buffer.from('x'), Buffer.alloc(2),
          Buffer.byteLength('x'), Buffer.isBuffer(bytes));
    "#;
    assert_eq!(
        eval_console(source),
        "97 98 0 0\n2 true true\nreplacement replacement replacement replacement"
    );
}

#[test]
fn replaced_buffer_factories_do_not_authenticate_guest_result_methods() {
    let source = r#"
        Buffer.from = function (value) {
          return { toString() { return 'from:' + value; } };
        };
        Buffer.alloc = function (value) {
          return { readUInt32LE() { return value + 10; } };
        };
        console.log(Buffer.from('direct').toString());
        const named = Buffer.from('named');
        console.log(named.toString());
        console.log(Buffer.alloc(2).readUInt32LE(0));
        const allocated = Buffer.alloc(3);
        console.log(allocated.readUInt32LE(0));
    "#;
    assert_eq!(eval_console(source), "from:direct\nfrom:named\n12\n13");
}

#[test]
fn mutable_buffer_members_keep_builtin_authority_explicit() {
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterError, QuickJsLane,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser_api_stability::parse_script;

    for (source, expected_capability) in [
        ("Buffer.from('native');", "builtin:BufferFrom"),
        ("Buffer.alloc(4);", "builtin:BufferAlloc"),
        (
            "function check() { return Buffer.isBuffer({}); } check();",
            "builtin:BufferIsBuffer",
        ),
    ] {
        let tree = parse_script(source).expect("Buffer member source parses");
        let ir0 = Ir0Module::from_syntax_tree(tree, "mutable_buffer_authority.js");
        let context = LoweringContext::new("buffer-authority", "buffer-call", "builtin-policy");
        let lowered = lower_ir0_to_ir3(&ir0, &context).expect("Buffer member source lowers");
        assert!(
            lowered
                .ir3
                .required_capabilities
                .iter()
                .any(|tag| tag.0 == "builtin"),
            "a live Buffer method must still declare builtin authority: {source}"
        );
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
        ]
        .into_iter()
        .collect();
        let error = QuickJsLane::with_config(config)
            .execute(&lowered.ir3, "mutable-buffer-authority")
            .expect_err("native Buffer invocation requires builtin authority");
        assert!(
            matches!(error, InterpreterError::CapabilityDenied { ref capability }
                if capability == expected_capability),
            "{source}: expected {expected_capability} denial, got {error:?}"
        );
    }
}

#[test]
fn replaced_buffer_members_cannot_hide_sensitive_results_or_guest_observations() {
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser_api_stability::parse_script;

    // The compiler cannot follow a replaced member, so it names the flow and
    // leaves it to the run. ifc_flow_label_ceiling_bd_9vouw_1 runs these programs.
    for source in [
        "const secret = hostcall('random_read'); \
         Buffer.from = function () { return secret; }; console.log(Buffer.from('input'));",
        "const secret = hostcall('random_read'); \
         Buffer.alloc = function () { return secret; }; console.log(Buffer.alloc(1));",
        "const secret = hostcall('random_read'); \
         Buffer.isBuffer = function () { return secret; }; console.log(Buffer.isBuffer({}));",
        "const secret = hostcall('random_read'); \
         Buffer.from = function () { return { toString() { return secret; } }; }; \
         console.log(Buffer.from('input').toString());",
    ] {
        let tree = parse_script(source).expect("sensitive Buffer replacement source parses");
        let ir0 = Ir0Module::from_syntax_tree(tree, "mutable_buffer_sensitive_result.js");
        let context = LoweringContext::new("buffer-flow", "patched-buffer", "secret-policy");
        let flows = lower_ir0_to_ir3(&ir0, &context)
            .unwrap_or_else(|error| panic!("{source}: {error}"))
            .ir2_flow_proof_artifact;
        assert!(
            flows.deferred_flows.iter().any(|flow| {
                flow.capability.as_deref() == Some("console:log")
                    && flow.source_label >= Label::Secret
                    && flow.sink_clearance == Label::Internal
            }),
            "{source}: the run must check what reaches the console: {flows:?}"
        );
    }
}

fn assert_buffer_from_in_both_profiles(source: &str, expected: &[&str]) {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser_api_stability::parse_script;

    let tree = parse_script(source).expect("Buffer.from source must parse");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "buffer-from-objects.js"),
        &LoweringContext::new("buffer-from", "object-conversion", "builtin-policy"),
    )
    .expect("Buffer.from source must lower")
    .ir3;
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "buffer-from-objects");
        let result = core
            .execute(&module)
            .expect("Buffer.from source must execute");
        let output: Vec<&str> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(output, expected);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}

#[test]
fn buffer_from_accepts_object_conversions_and_json_roundtrips() {
    assert_buffer_from_in_both_profiles(
        r#"
const bytes = Buffer.from([1, 2, 255]);
console.log(Buffer.from(JSON.parse(JSON.stringify(bytes))).toString('hex'));
console.log(Buffer.from(new String('boxed')).toString());
console.log(Buffer.from({ valueOf() { return '6162'; } }, 'hex').toString());
console.log(Buffer.from({ valueOf() { return [67, 68]; } }).toString());
console.log(Buffer.from({ valueOf() { return { type: 'Buffer', data: [69, 70] }; } }).toString());
console.log(Buffer.from({ [Symbol.toPrimitive](hint) { return hint === 'string' ? 'GH' : 'wrong'; } }).toString());
const promise = Promise.resolve(0);
promise.valueOf = function () { return 'IJ'; };
console.log(Buffer.from(promise).toString());
console.log(Buffer.from('KL', 1).toString(), Buffer.from('MN', '').toString());
"#,
        &["0102ff", "boxed", "ab", "CD", "EF", "GH", "IJ", "KL MN"],
    );
}

#[test]
fn buffer_from_preserves_observable_hooks_and_element_order() {
    assert_buffer_from_in_both_profiles(
        r#"
let reads = 0, receiver = false;
const first = {};
Object.defineProperty(first, 'valueOf', {
  get() {
    reads++;
    if (reads === 1) return 1;
    return function () { receiver = this === first; return 'ab'; };
  }
});
console.log(Buffer.from(first).toString(), reads, receiver);
let exoticReads = 0, hint = '';
const second = { valueOf: null };
Object.defineProperty(second, Symbol.toPrimitive, {
  get() {
    exoticReads++;
    return function (value) { hint = value; return 'cd'; };
  }
});
console.log(Buffer.from(second).toString(), exoticReads, hint);
let lengthRead = false, order = [];
const source = {
  get length() { lengthRead = true; return 2; },
  get 0() { order.push(lengthRead ? 'get0' : 'early'); return { valueOf() { order.push('convert0'); return 65; } }; },
  get 1() { order.push('get1'); return { valueOf() { order.push('convert1'); return 66; } }; }
};
console.log(Buffer.from(source).toString(), order.join(','));
let dataReads = 0;
const json = { type: 'Buffer', get data() { dataReads++; return dataReads === 1 ? [88] : [89]; } };
console.log(Buffer.from(json).toString(), dataReads);
let iteratorReads = 0;
const arrayLike = { length: 2, 0: 67, 1: 68, get [Symbol.iterator]() { iteratorReads++; throw 1; } };
console.log(Buffer.from(arrayLike).toString(), iteratorReads);
const n = { valueOf() { throw 1; } };
console.log(Buffer.from({ length: n }).length, Buffer.from({ length: '2', 0: 65 }).length);
"#,
        &[
            "ab 2 true",
            "cd 2 string",
            "AB get0,convert0,get1,convert1",
            "Y 2",
            "CD 0",
            "0 0",
        ],
    );
}

#[test]
fn buffer_from_invalid_sources_and_guest_errors_remain_distinct() {
    assert_buffer_from_in_both_profiles(
        r#"
const bad = [undefined, null, 1, 1n, true, Symbol('x'), function () {}, {}, Object.create(null),
  new Number(1), new Boolean(true), { valueOf: null }, { valueOf() { return null; } },
  { valueOf() { return undefined; } }, { [Symbol.toPrimitive]() { return 1; } },
  { type: 'Buffer', data: new Uint8Array([1]) }];
console.log(bad.map(function (value) {
  try { Buffer.from(value); return 'accepted'; }
  catch (error) { return error.name + ':' + error.code; }
}).join(','));
const token = {};
const sources = [
  { get valueOf() { throw token; } },
  { valueOf() { throw token; } },
  { get length() { throw token; } },
  { get type() { throw token; } },
  { type: 'Buffer', get data() { throw token; } },
  { get [Symbol.toPrimitive]() { throw token; } },
  { [Symbol.toPrimitive]() { throw token; } },
  { length: 2, 0: 65, get 1() { throw token; } },
  { length: 2, 0: 65, 1: { valueOf() { throw token; } } }
];
console.log(sources.map(function (value) {
  try { Buffer.from(value); return false; }
  catch (error) { return error === token; }
}).join(','));
let calls = 0;
function rejected() {}
Object.defineProperty(rejected, 'valueOf', { get() { calls++; throw token; } });
try { Buffer.from(rejected); } catch (error) { console.log(error.code, calls); }
"#,
        &[
            "TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE,TypeError:ERR_INVALID_ARG_TYPE",
            "true,true,true,true,true,true,true,true,true",
            "ERR_INVALID_ARG_TYPE 0",
        ],
    );
}

#[test]
fn buffer_from_keeps_view_and_typed_element_copy_contracts() {
    assert_buffer_from_in_both_profiles(
        r#"
const backing = new ArrayBuffer(4);
backing.valueOf = function () { throw 1; };
backing[Symbol.toPrimitive] = function () { throw 2; };
const view = Buffer.from(backing, 1, 2);
view[0] = 17;
console.log(view.length, new Uint8Array(backing)[1]);
const redirected = Buffer.from({ valueOf() { return backing; } }, 2, 1);
redirected[0] = 18;
console.log(redirected.length, new Uint8Array(backing)[2]);
const original = new Uint8Array([19, 20]);
const copy = Buffer.from(original);
original[0] = 99;
console.log(copy.toString('hex'), original[0]);
console.log(Buffer.from(new Int16Array([300, -1, 256])).toString('hex'));
console.log(Buffer.from(new BigInt64Array(0)).length);
try { Buffer.from(new BigInt64Array([1n])); } catch (error) { console.log(error.name); }
console.log(Buffer.from(new DataView(new ArrayBuffer(2))).length);
console.log([NaN, -1, -Infinity, 0, 2.9].map(function (length) {
  return Buffer.from({ length: length, 0: 21, 1: 22 }).toString('hex');
}).join('|'));
"#,
        &[
            "2 17",
            "1 18",
            "1314 99",
            "2cff00",
            "0",
            "TypeError",
            "0",
            "||||1516",
        ],
    );
}

fn runtime_labeled_buffer_from_module(
    source: &str,
    input_register: u32,
) -> frankenengine_engine::ir_contract::Ir3Module {
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser_api_stability::parse_script;

    let tree = parse_script(source).expect("runtime Buffer.from source must parse");
    let mut module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "buffer-from-runtime.js"),
        &LoweringContext::new("buffer-from", "runtime-input", "builtin-policy"),
    )
    .expect("runtime Buffer.from source must lower")
    .ir3;
    let marker = module
        .constant_pool
        .iter()
        .position(|text| text == "buffer-from-runtime-input")
        .expect("runtime input marker must be present") as u32;
    let mut replaced = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = instruction
            && *pool_index == marker
        {
            *instruction = Ir3Instruction::Move {
                src: input_register,
                dst: *dst,
            };
            replaced += 1;
        }
    }
    assert_eq!(replaced, 1, "replace only the unique runtime input");
    module
}

#[test]
fn buffer_from_hook_observations_follow_bytes_and_original_exceptions() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ifc_artifacts::Label;

    // Use lexical bindings (`const`/`let`) rather than top-level Script `var`
    // bindings so `input` stays in its own declarative binding cell instead of
    // writing to `globalThis` (which legitimately taints `globalThis`'s object
    // mutation label and would both mask missing error-label propagation on
    // `var result` and spill onto unrelated `var original` reads).
    let cases = [
        (
            "const source = { get valueOf() { return input; }, length: 1, 0: 65 }; \
             Buffer.from(source)[0];",
            Value::Int(65),
            true,
        ),
        (
            "const source = { get valueOf() { return input; } }; \
             let result; try { Buffer.from(source); } catch (error) { result = error.code; } result;",
            Value::str("ERR_INVALID_ARG_TYPE"),
            true,
        ),
        (
            "const token = {}; \
             const source = { get valueOf() { return input; }, get length() { throw token; } }; \
             let result; try { Buffer.from(source); } catch (error) { result = error === token; } result;",
            Value::Bool(true),
            true,
        ),
        (
            "const source = { get valueOf() { return input; } }; \
             try { Buffer.from(source); } catch (error) {} 'after';",
            Value::str("after"),
            false,
        ),
        (
            "const backing = new ArrayBuffer(1); const original = new Uint8Array(backing); \
             original[0] = 65; Buffer.from(backing, { valueOf() { return input; } }); original[0];",
            Value::Int(65),
            false,
        ),
        (
            "const backing = new ArrayBuffer(1); const original = new Uint8Array(backing); \
             original[0] = 65; const view = Buffer.from(backing, { valueOf() { return input; } }); view[0];",
            Value::Int(65),
            true,
        ),
    ];
    for (program, expected, carries_observation) in cases {
        let source = format!("const input = 'buffer-from-runtime-input'; {program}");
        for label in [Label::Public, Label::Secret] {
            for mut config in [
                InterpreterConfig::quickjs_defaults(),
                InterpreterConfig::v8_defaults(),
            ] {
                config.granted_capabilities = [
                    RuntimeCapability::VmDispatch,
                    RuntimeCapability::HeapAllocate,
                    RuntimeCapability::Builtin,
                ]
                .into_iter()
                .collect();
                let input_register = config.max_registers - 1;
                let module = runtime_labeled_buffer_from_module(&source, input_register);
                let mut core = InterpreterCore::new(config, "buffer-from-observations");
                core.seed_register(input_register, Value::Undefined)
                    .unwrap();
                core.set_register_label(input_register, label.clone())
                    .unwrap();
                let result = core
                    .execute(&module)
                    .expect("runtime Buffer.from case must execute");
                assert_eq!(result.value, expected);
                assert_eq!(
                    result.completion_label,
                    if carries_observation {
                        label.clone()
                    } else {
                        Label::Public
                    }
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }
}

#[test]
fn buffer_from_arraylike_work_exhaustion_remains_uncatchable_and_accounted() {
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterCore, InterpreterError, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;

    let source = "var length = 'buffer-from-runtime-input'; var caught = false; \
                  try { Buffer.from({ length: length, 0: 65 }); } \
                  catch (error) { caught = true; } caught;";
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.instruction_budget = 512;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let input_register = config.max_registers - 1;
        let module = runtime_labeled_buffer_from_module(source, input_register);
        for length in [1, 131_072] {
            let mut core = InterpreterCore::new(config.clone(), "buffer-from-work-budget");
            core.seed_register(input_register, Value::Int(length))
                .unwrap();
            let outcome = core.execute(&module);
            if length == 1 {
                assert_eq!(
                    outcome.expect("short input must fit the same budget").value,
                    Value::Bool(false)
                );
            } else {
                assert!(
                    matches!(
                        &outcome,
                        Err(InterpreterError::BudgetExhausted { budget: 512, .. })
                    ),
                    "the guest catch must not absorb native copy exhaustion: {outcome:?}"
                );
            }
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }
}
