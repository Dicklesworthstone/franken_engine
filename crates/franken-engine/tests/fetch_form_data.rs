//! FormData through the actual parser, lowerer, native Fetch slots and task
//! queue. Construction/decoding require no module-load or network authority.

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

fn assert_script(source: &str, gc_stress: bool) {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "fetch-form-data.js".into(),
                text: format!("function check(value, message) {{ if (!value) throw new Error(message); }}\n{source}"),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("form body fixture parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "fetch-form-data.js"),
        &LoweringContext::new("fetch-form-data", "decision", "policy"),
    )
    .expect("form body fixture lowers")
    .ir3;
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.instruction_budget = 8_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "fetch-form-data");
        if gc_stress {
            core.set_gc_stress_interval(Some(1));
        }
        let result = core.execute(&module).expect("native form body execution");
        let output: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(output, ["ok"], "source:\n{source}");
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "form body accounting"
        );
    }
}

#[test]
fn multipart_response_round_trip_preserves_fields_files_clones_and_body_state() {
    assert_script(
        r#"
        const OriginalFile = File;
        const OriginalFormData = FormData;
        const form = new FormData();
        form.append('title', 'one\ntwo\rthree\r\nfour');
        form.append('title', 'second');
        form.append('line\nname"', 'value');
        const file = new File([new Uint8Array([0, 255, 65, 13, 10])], 'résumé".bin',
                              {type: 'APPLICATION/OCTET-STREAM', lastModified: 123});
        form.append('upload', file);
        form.entries = () => { throw new Error('public iterator'); };
        form[Symbol.iterator] = form.entries;
        Object.defineProperty(file, 'name', {get() { throw new Error('public filename'); }});
        Object.defineProperty(file, 'type', {get() { throw new Error('public type'); }});
        const response = new Response(form);
        check(response.headers.get('content-type').startsWith('multipart/form-data; boundary='), 'generated MIME');
        const copy = response.clone();
        form.append('late', 'not in the extracted body');
        const pending = response.formData();
        check(response.bodyUsed && !copy.bodyUsed, 'independent disturbance');
        let cloneRejected = false;
        try { response.clone(); } catch (error) { cloneRejected = error.name === 'TypeError'; }
        check(cloneRejected, 'disturbed body cannot clone');
        globalThis.FormData = function () { throw new Error('public FormData constructor'); };
        globalThis.File = function () { throw new Error('public File constructor'); };
        Promise.all([pending, copy.formData()]).then(async results => {
            for (const decoded of results) {
                check(decoded instanceof OriginalFormData, 'intrinsic FormData result');
                check(decoded.getAll('title').join('|') === 'one\r\ntwo\r\nthree\r\nfour|second', 'line endings and duplicates');
                check(decoded.get('line\r\nname"') === 'value' && !decoded.has('late'), 'name and extraction snapshot');
                const upload = decoded.get('upload');
                check(upload instanceof OriginalFile && upload.name === 'résumé".bin', 'intrinsic filename');
                check(upload.type === 'application/octet-stream' && upload.size === 5, 'native metadata');
                check(Array.from(new Uint8Array(await upload.arrayBuffer())).join(',') === '0,255,65,13,10', 'binary payload');
            }
            let refused = false;
            try { await response.formData(); } catch (error) { refused = error.name === 'TypeError'; }
            check(refused, 'single consumption');
            console.log('ok');
        });
    "#,
        true,
    );
}

#[test]
fn request_dictionary_finishes_before_form_entry_extraction() {
    assert_script(
        r#"
        const form = new FormData();
        form.append('first', '1');
        form.toString = () => { throw new Error('FormData must retain its brand'); };
        const events = [];
        const request = new Request('https://example.test/upload', {
            get body() { events.push('body'); return form; },
            get headers() { events.push('headers'); form.append('headers', '2'); return {}; },
            get method() { events.push('method'); form.append('method', '3'); return 'POST'; }
        });
        check(events.join(',') === 'body,headers,method', 'dictionary conversion order');
        form.append('after', '4');
        const clone = request.clone();
        Promise.all([request.formData(), clone.formData()]).then(results => {
            for (const result of results) {
                check(Array.from(result.keys()).join(',') === 'first,headers,method', 'late dictionary mutation');
            }
            check(request.bodyUsed && clone.bodyUsed, 'both bodies consumed');
            const overridden = new Response(form, {headers: {'Content-Type': 'application/custom'}});
            check(overridden.headers.get('content-type') === 'application/custom', 'explicit header preserved');
            console.log('ok');
        });
    "#,
        false,
    );
}

#[test]
fn urlencoded_body_decoding_handles_raw_bytes_duplicates_bom_and_malformed_utf8() {
    assert_script(
        r#"
        const response = new Response('\uFEFFlead=one&?key=1&x=a+b&x=%2B&bad=%E0%A4%A&novalue&=empty&bom=%EF%BB%BFz', {
            headers: {'Content-Type': 'Application/X-Www-Form-Urlencoded; charset=windows-1252'}
        });
        response.formData().then(form => {
            check(form.get('\uFEFFlead') === 'one' && form.get('?key') === '1', 'raw body prefix');
            check(form.getAll('x').join('|') === 'a b|+', 'plus and duplicate decoding');
            check(form.get('bad') === '\uFFFD%A', 'replacement UTF-8 decoding');
            check(form.get('novalue') === '' && form.get('') === 'empty', 'empty fields');
            check(form.get('bom') === '\uFEFFz', 'BOM retained in field value');
            check(Array.from(form).length === 8, 'entry count');
            console.log('ok');
        });
    "#,
        false,
    );
}

#[test]
fn multipart_parser_preserves_case_binary_false_boundaries_and_empty_filenames() {
    assert_script(
        r#"
        const boundary = 'MiXeD+Case';
        const body = new Blob([
            'preamble\r\n--' + boundary + '\r\ncontent-disposition: FORM-DATA; NAME="text"\r\nContent-Type: text/plain;charset=windows-1252\r\n\r\n\uFEFFé',
            '\r\n--' + boundary + '\r\nContent-Disposition: form-data; name="file"; filename=""\r\nX-Extension: ignored\r\n\r\n',
            new Uint8Array([0, 255]), '\r\n--' + boundary + 'not-a-delimiter',
            '\r\n--' + boundary + '--\r\nepilogue'
        ]);
        const response = new Response(body, {headers: {'content-type': 'Multipart/Form-Data; boundary="MiXeD+Case"'}});
        response.formData().then(async form => {
            check(form.get('text') === '\uFEFFé', 'UTF-8 and BOM behavior');
            const file = form.get('file');
            check(file instanceof File && file.name === '' && file.type === 'text/plain', 'filename presence and default type');
            const bytes = new Uint8Array(await file.arrayBuffer());
            check(bytes[0] === 0 && bytes[1] === 255, 'binary input preserved');
            check(new TextDecoder().decode(bytes.subarray(2)) === '\r\n--MiXeD+Casenot-a-delimiter', 'complete delimiter validation');
            console.log('ok');
        });
    "#,
        false,
    );
}

#[test]
fn malformed_form_bodies_reject_and_null_bodies_remain_reusable() {
    assert_script(
        r#"
        async function verify() {
            for (const [body, type] of [
                ['x=y', undefined], ['x=y', 'text/plain'],
                ['anything', 'multipart/form-data'],
                ['--b\r\nContent-Disposition: form-data; name="x"\r\n\r\nvalue', 'multipart/form-data;boundary=b'],
                ['--b\r\nContent-Disposition: attachment; name="x"\r\n\r\nvalue\r\n--b--', 'multipart/form-data;boundary=b'],
                ['--b\r\nContent-Disposition: form-data\r\n\r\nvalue\r\n--b--', 'multipart/form-data;boundary=b']
            ]) {
                const response = new Response(body, {headers: type === undefined ? {} : {'content-type': type}});
                const promise = response.formData();
                check(promise instanceof Promise && response.bodyUsed, 'Promise and synchronous disturbance');
                let rejected = false;
                try { await promise; } catch (error) { rejected = error.name === 'TypeError'; }
                check(rejected, 'malformed or unsupported form rejected');
            }
            const empty = new Response(null, {headers: {'content-type': 'application/x-www-form-urlencoded'}});
            check(Array.from(await empty.formData()).length === 0 && !empty.bodyUsed, 'null body stays reusable');
            check(Array.from(await empty.formData()).length === 0, 'second null body read');
            const blank = new Response('', {headers: {'content-type': 'application/x-www-form-urlencoded'}});
            check(Array.from(await blank.formData()).length === 0 && blank.bodyUsed, 'empty non-null body consumed');
            let rejected = 0;
            for (const method of [Response.prototype.formData, Request.prototype.formData]) {
                const promise = method.call({});
                check(promise instanceof Promise, 'invalid receiver returns a Promise');
                try { await promise; } catch (error) { if (error.name === 'TypeError') rejected++; }
                check(method.length === 0, 'Web IDL method arity');
            }
            check(rejected === 2, 'native body receiver branding');
            console.log('ok');
        }
        verify();
    "#,
        false,
    );
}

#[test]
fn live_content_type_is_read_at_deferred_form_conversion() {
    assert_script(
        r#"
        const response = new Response('field=value', {headers: {'content-type': 'text/plain'}});
        const pending = response.formData();
        check(response.bodyUsed, 'disturbed before the checkpoint');
        Promise.resolve().then(() => response.headers.set('content-type', 'application/x-www-form-urlencoded'));
        pending.then(form => {
            check(form.get('field') === 'value', 'current authenticated MIME');
            console.log('ok');
        });
    "#,
        false,
    );
}

#[test]
fn form_like_objects_and_proxies_cannot_supply_private_entry_lists() {
    assert_script(
        r#"
        async function verify() {
            const fake = { [Symbol.toStringTag]: 'FormData', entries() { throw new Error('spoofed entries'); },
                           toString() { return 'ordinary'; } };
            const response = new Response(fake);
            check(response.headers.get('content-type') === 'text/plain;charset=UTF-8', 'ordinary BodyInit string');
            check(await response.text() === 'ordinary', 'spoofed tag ignored');
            const form = new FormData(); form.append('a', 'b');
            const proxy = new Proxy(form, {get(target, key) { if (key === 'toString') return () => 'proxy'; return Reflect.get(target, key); }});
            check(await new Response(proxy).text() === 'proxy', 'proxy lacks private brand');
            console.log('ok');
        }
        verify();
    "#,
        false,
    );
}
