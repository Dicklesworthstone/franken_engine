//! Canonical File/FormData globals and the private binary factory boundary.
//! Execute through both native interpreter profiles without loader/network grants.

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

fn assert_script(source: &str) {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "form-data-globals.js".into(),
                text: format!(
                    "function check(value, message) {{ if (!value) throw new Error(message); }}\n{source}"
                ),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("FormData globals fixture parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "form-data-globals.js"),
        &LoweringContext::new("form-data-globals", "decision", "policy"),
    )
    .expect("FormData globals fixture lowers")
    .ir3;
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.instruction_budget = 1_000_000;
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "form-data-globals");
        let result = core
            .execute(&module)
            .expect("native FormData globals execution");
        let output: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(output, ["ok"], "source:\n{source}");
    }
}

#[test]
fn canonical_classes_are_subclassable_without_module_or_network_authority() {
    assert_script(
        r#"
        const F = File, D = FormData;
        check(F === globalThis.File && D === globalThis.FormData, 'canonical globals');
        check(F.name === 'File' && F.length === 2, 'File metadata');
        check(D.name === 'FormData' && D.length === 0, 'FormData metadata');
        for (const name of ['File', 'FormData']) {
          const descriptor = Object.getOwnPropertyDescriptor(globalThis, name);
          check(descriptor.writable && descriptor.configurable && !descriptor.enumerable,
                'ordinary global descriptor');
        }
        class Upload extends File {}
        class Fields extends FormData {}
        const file = new Upload(['payload'], 'upload.txt', { lastModified: 19 });
        const form = new Fields();
        form.append('upload', file);
        form.append('text', 'one');
        form.append('text', 'two');
        check(file instanceof Upload && file instanceof File && file instanceof Blob,
              'File subclass retains native Blob');
        check(form instanceof Fields && form instanceof FormData, 'FormData subclass');
        check(form.get('upload') === file && file.name === 'upload.txt', 'original File identity');
        check(form.getAll('text').join(',') === 'one,two', 'ordered entries');
        console.log('ok');
        "#,
    );
}

#[test]
fn assignment_and_deletion_before_first_access_survive_factory_initialization() {
    assert_script(
        r#"
        const fileDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'File');
        const formDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'FormData');
        check(fileDescriptor.get.name === 'get File' && fileDescriptor.get.length === 0,
              'lazy getter metadata');
        check(formDescriptor.set.name === 'set FormData' && formDescriptor.set.length === 1,
              'lazy setter metadata');
        File = 'replacement file';
        FormData = 'replacement form';
        const binary = require('node:buffer');
        check(File === 'replacement file' && FormData === 'replacement form',
              'factory respects assigned globals');
        delete globalThis.File;
        delete globalThis.FormData;
        check(fileDescriptor.get() === binary.File, 'captured getter returns canonical File');
        const Form = formDescriptor.get();
        check(new Form().get('absent') === null, 'captured constructor remains usable');
        require('buffer');
        check(!Object.hasOwn(globalThis, 'File') && !Object.hasOwn(globalThis, 'FormData'),
              'captured getters and repeated loads do not resurrect globals');
        console.log('ok');
        "#,
    );
}

#[test]
fn public_export_replacement_never_selects_private_constructors_or_helpers() {
    assert_script(
        r#"
        const binary = require('node:buffer');
        const OriginalFile = binary.File;
        binary.File = function ForgedFile() { throw new Error('public constructor selected'); };
        binary.__franken_form_data_intrinsics = {
          File: binary.File,
          FormData: binary.File,
          isFormData() { return true; }
        };
        check(File === OriginalFile, 'global File uses captured constructor');
        const file = new File(['native'], 'native.txt', { lastModified: 3 });
        const form = new FormData();
        form.append('file', file);
        check(form.get('file') === file, 'private factory remains authentic');
        const fake = Object.create(FormData.prototype);
        let refused = false;
        try { FormData.prototype.get.call(fake, 'file'); }
        catch (error) { refused = error instanceof TypeError; }
        check(refused, 'prototype is not a FormData brand');
        console.log('ok');
        "#,
    );
}

#[test]
fn original_private_exports_are_hidden_and_guest_descriptors_are_preserved() {
    assert_script(
        r#"
        const getter = Object.getOwnPropertyDescriptor(globalThis, 'FormData').get;
        let selected = 0;
        function replacement() { selected++; return 42; }
        Object.defineProperty(globalThis, 'FormData', { get: replacement, configurable: true });
        const binary = require('buffer');
        check(!Object.hasOwn(binary, '__franken_form_data_intrinsics'), 'private helper export removed');
        const Original = getter();
        check(new Original().has('x') === false, 'saved intrinsic still usable');
        check(selected === 0, 'intrinsic path does not invoke guest descriptor');
        check(Object.getOwnPropertyDescriptor(globalThis, 'FormData').get === replacement,
              'guest descriptor preserved');
        check(FormData === 42 && selected === 1, 'guest getter still active');
        console.log('ok');
        "#,
    );
}

#[test]
fn nonconfigurable_lazy_accessors_remain_readable_without_redefinition() {
    assert_script(
        r#"
        const original = Object.getOwnPropertyDescriptor(globalThis, 'FormData');
        Object.defineProperty(globalThis, 'FormData', { configurable: false });
        const Form = FormData;
        check(new Form().get('absent') === null, 'nonconfigurable getter returns class');
        const current = Object.getOwnPropertyDescriptor(globalThis, 'FormData');
        check(current.get === original.get && current.configurable === false,
              'getter does not rewrite nonconfigurable descriptor');
        console.log('ok');
        "#,
    );
}

#[test]
fn primordial_poisoning_before_first_use_cannot_forge_private_brands() {
    assert_script(
        r#"
        const NativeWeakMap = WeakMap;
        const weakGet = WeakMap.prototype.get, weakSet = WeakMap.prototype.set;
        const apply = Reflect.apply, create = Object.create, define = Object.defineProperty;
        const descriptor = Object.getOwnPropertyDescriptor;
        const getPrototype = Object.getPrototypeOf, setPrototype = Object.setPrototypeOf;
        const own = Object.prototype.hasOwnProperty, wellFormed = String.prototype.toWellFormed;
        let poisonCalls = 0;
        function poisoned() { poisonCalls++; throw new Error('public primordial selected'); }
        WeakMap.prototype.get = function () { poisonCalls++; return []; };
        WeakMap.prototype.set = poisoned;
        globalThis.WeakMap = poisoned;
        Reflect.apply = poisoned;
        Object.create = poisoned;
        Object.defineProperty = poisoned;
        Object.getOwnPropertyDescriptor = poisoned;
        Object.getPrototypeOf = poisoned;
        Object.setPrototypeOf = poisoned;
        Object.prototype.hasOwnProperty = poisoned;
        String.prototype.toWellFormed = function () { poisonCalls++; return 'forged'; };
        const Form = FormData, NativeFile = File;
        const form = new Form();
        const file = new NativeFile(['payload'], 'a\ud800.txt', { lastModified: 7 });
        form.append('field', 'value');
        form.append('file', file);
        let refused = false;
        try { Form.prototype.get.call({}, 'field'); }
        catch (error) { refused = error instanceof TypeError; }
        const value = form.get('field'), stored = form.get('file');
        globalThis.WeakMap = NativeWeakMap;
        NativeWeakMap.prototype.get = weakGet;
        NativeWeakMap.prototype.set = weakSet;
        Reflect.apply = apply;
        Object.create = create;
        Object.defineProperty = define;
        Object.getOwnPropertyDescriptor = descriptor;
        Object.getPrototypeOf = getPrototype;
        Object.setPrototypeOf = setPrototype;
        Object.prototype.hasOwnProperty = own;
        String.prototype.toWellFormed = wellFormed;
        check(poisonCalls === 0, 'initialization and private operations use authentic primordials');
        check(refused && value === 'value' && stored === file, 'private WeakMap brand is intact');
        check(file.name === 'a\ufffd.txt', 'filename uses original USV conversion');
        console.log('ok');
        "#,
    );
}

#[test]
fn first_use_does_not_run_public_array_iterators_or_base64_getters() {
    assert_script(
        r#"
        const iterator = Array.prototype[Symbol.iterator];
        const atobDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'atob');
        const btoaDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'btoa');
        let calls = 0;
        function poisoned() { calls++; throw new Error('initializer ran guest code'); }
        Array.prototype[Symbol.iterator] = poisoned;
        Object.defineProperty(globalThis, 'atob', { get: poisoned, configurable: true });
        Object.defineProperty(globalThis, 'btoa', { get: poisoned, configurable: true });
        const Form = FormData, NativeFile = File;
        Array.prototype[Symbol.iterator] = iterator;
        Object.defineProperty(globalThis, 'atob', atobDescriptor);
        Object.defineProperty(globalThis, 'btoa', btoaDescriptor);
        check(calls === 0, 'factory initialization did not consult guest hooks');
        const form = new Form();
        const file = new NativeFile(['x'], 'x.txt', { lastModified: 1 });
        form.append('file', file);
        check(form.get('file') === file, 'initialized classes remain usable');
        const binary = require('buffer');
        check(binary.btoa('x') === 'eA==' && binary.atob('eA==') === 'x', 'native base64 exports');
        console.log('ok');
        "#,
    );
}

#[test]
fn web_stream_constructors_are_canonical_lazy_globals_and_survive_export_tampering() {
    assert_script(
        r#"
        const names = [
          'ReadableStream',
          'ReadableStreamDefaultReader',
          'ReadableStreamDefaultController',
          'ReadableByteStreamController',
          'ReadableStreamBYOBReader',
          'ReadableStreamBYOBRequest',
          'WritableStream',
          'WritableStreamDefaultWriter',
          'WritableStreamDefaultController',
          'TransformStream',
          'TransformStreamDefaultController',
          'CountQueuingStrategy',
          'ByteLengthQueuingStrategy',
          'TextEncoderStream',
          'TextDecoderStream',
        ];
        for (const name of names) {
          const desc = Object.getOwnPropertyDescriptor(globalThis, name);
          check(desc && typeof desc.get === 'function' && typeof desc.set === 'function',
                'lazy accessor exists for ' + name);
          check(desc.configurable && !desc.enumerable, 'lazy descriptor flags for ' + name);
          check(desc.get.name === 'get ' + name && desc.get.length === 0, 'getter name ' + name);
          check(desc.set.name === 'set ' + name && desc.set.length === 1, 'setter name ' + name);
        }
        const savedGetter = Object.getOwnPropertyDescriptor(globalThis, 'WritableStream').get;
        WritableStream = 'guest-writable';
        delete globalThis.TransformStream;
        const rs = new ReadableStream({
          start(controller) { controller.enqueue(new Uint8Array([1, 2])); controller.close(); }
        });
        check(rs instanceof ReadableStream && globalThis.ReadableStream === ReadableStream,
              'canonical ReadableStream global without ModuleLoad');
        const resolvedDesc = Object.getOwnPropertyDescriptor(globalThis, 'ReadableStream');
        check(resolvedDesc.writable && resolvedDesc.configurable && !resolvedDesc.enumerable,
              'memoized global descriptor');
        check(WritableStream === 'guest-writable', 'assigned global preserved');
        check(!Object.hasOwn(globalThis, 'TransformStream'), 'deleted global not resurrected');
        const CapturedWritable = savedGetter();
        check(new CapturedWritable() instanceof CapturedWritable,
              'captured getter still returns canonical constructor');
        check(WritableStream === 'guest-writable', 'captured getter does not overwrite assignment');
        console.log('ok');
        "#,
    );
}
