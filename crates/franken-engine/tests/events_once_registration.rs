//! Observable events.once registration (bd-9vouw.489), native execution only.
//! Both interpreter profiles run with and without allocation-triggered GC.

use frankenengine_engine::baseline_interpreter::{
    InterpreterConfig, InterpreterCore, InterpreterError,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser_api_stability::parse_script;
use frankenengine_engine::runtime_config::NodeBuiltinTarget;

fn assert_events(source: &str, expected: &str) {
    // A constructor alias that also reads E.once already selected the full
    // module. Separate or destructured once imports used to take a different
    // native wait shortcut, bypassing all observable registration and adoption.
    for (shape, source) in [
        ("constructor", source.to_string()),
        (
            "destructured",
            source
                .replace(
                    "const E = require(",
                    "const { EventEmitter: E, once: wait } = require(",
                )
                .replace("E.once(", "wait("),
        ),
        (
            "namespace",
            source
                .replace(
                    "const E = require(",
                    "const events = require('events'); const { EventEmitter: E } = require(",
                )
                .replace("E.once(", "events.once("),
        ),
    ] {
        assert_events_shape(&source, expected, shape, false);
    }
}

fn assert_events_shape(source: &str, expected: &str, shape: &str, timer: bool) {
    assert_events_target(source, expected, shape, timer, NodeBuiltinTarget::default());
}

fn assert_events_target(
    source: &str,
    expected: &str,
    shape: &str,
    timer: bool,
    target: NodeBuiltinTarget,
) {
    let tree = parse_script(source).expect("events source parses");
    let lowered = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "events-once-registration.js"),
        &LoweringContext::new("events-once", "bd-9vouw.489", "builtin-only"),
    )
    .expect("events source lowers without filesystem authority");
    for v8_profile in [false, true] {
        for stress in [None, Some(7)] {
            let mut config = if v8_profile {
                InterpreterConfig::v8_defaults()
            } else {
                InterpreterConfig::quickjs_defaults()
            };
            config.node_builtins = target;
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
                RuntimeCapability::Console,
            ]
            .into_iter()
            .collect();
            if timer {
                config.granted_capabilities.insert(RuntimeCapability::Timer);
            }
            let mut core = InterpreterCore::new(config, "events-once");
            core.set_gc_stress_interval(stress);
            let result = core.execute(&lowered.ir3).expect("events source executes");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "{shape}, v8={v8_profile}, GC={stress:?}"
            );
            let output = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(
                output, expected,
                "{shape}, {target:?}, v8={v8_profile}, GC={stress:?}"
            );
        }
    }
}

const REGISTRATION: &str = r#"
const E = require('node:events');
const emitter = new E();
const name = Symbol('ready');
const seen = [];
emitter.on('newListener', (event, listener) => {
  seen.push((event === name ? 'ready' : event) + ':' + typeof listener);
});
const pending = E.once(emitter, name);
console.log(seen.join(','));
const raw = emitter.rawListeners(name)[0];
console.log(raw !== emitter.listeners(name)[0], raw.listener === emitter.listeners(name)[0]);
const marker = {};
pending.then(values => console.log(values.length, values[0] === marker, values[1]));
emitter.emit(name, marker, 42);
emitter.emit(name, 'ignored');
console.log(emitter.listenerCount(name), emitter.listenerCount('error'));
"#;

#[test]
fn once_notifies_new_listener_and_installs_native_one_shot_wrappers() {
    assert_events(
        REGISTRATION,
        "ready:function,error:function\ntrue true\n0 0\n2 true 42",
    );
}

const OVERRIDE: &str = r#"
const E = require('events');
const emitter = new E();
const original = emitter.once;
emitter.once = function (name, listener) {
  console.log('register', name, this === emitter);
  return original.call(this, name, listener);
};
E.once(emitter, 'ready').then(values => console.log(values[0]));
emitter.emit('ready', 7);
"#;

#[test]
fn once_honors_instance_registration_overrides() {
    assert_events(OVERRIDE, "register ready true\nregister error true\n7");
}

const REJECTION: &str = r#"
const E = require('events');
const emitter = new E();
E.once(emitter, 'ready').catch(error => console.log('rejected', error === undefined));
emitter.emit('error', undefined);
E.once(emitter, 'error').then(values => console.log('resolved', values[0] === false, values[1]));
emitter.emit('error', false, 9);
console.log(emitter.listenerCount('ready'), emitter.listenerCount('error'));
"#;

#[test]
fn falsey_errors_reject_without_confusing_success_and_failure() {
    assert_events(REJECTION, "0 0\nrejected true\nresolved true 9");
}

const ORDERING: &str = r#"
const E = require('events');
const emitter = new E();
E.once(emitter, 'ready').then(() => console.log('once'));
Promise.resolve().then(() => console.log('before'));
emitter.emit('ready');
Promise.resolve().then(() => console.log('after')).then(() => console.log('after2'));
console.log('sync');
"#;

#[test]
fn once_adopts_its_event_promise_with_node_reaction_ordering() {
    assert_events(ORDERING, "sync\nbefore\nafter\nafter2\nonce");
}

const EVENT_TARGET: &str = r#"
const E = require('events');
const target = new EventTarget();
const original = target.addEventListener;
target.addEventListener = function (name, listener, options) {
  console.log('register', name, options.once);
  return original.call(this, name, listener, options);
};
const event = new Event('ready');
E.once(target, 'ready').then(values => console.log(values.length, values[0] === event));
console.log(target.dispatchEvent(event));
target.dispatchEvent(new Event('ready'));
"#;

#[test]
fn once_supports_event_targets_through_public_one_shot_registration() {
    assert_events(EVENT_TARGET, "register ready true\ntrue\n1 true");
}

const INVALID_EMITTER: &str = r#"
const E = require('events');
let synchronous = false;
try {
  E.once(42, 'ready').catch(error => console.log(error.name, error.code));
} catch (error) { synchronous = true; }
console.log('sync', synchronous);
"#;

#[test]
fn invalid_emitter_rejects_the_async_helper_without_throwing_synchronously() {
    assert_events(
        INVALID_EMITTER,
        "sync false\nTypeError ERR_INVALID_ARG_TYPE",
    );
}

// These cleanup contracts deliberately exceed Node's behavior when registration
// reenters completion or throws. They must not leave a half-installed listener.
const REENTRANT: &str = r#"
const E = require('events');
const emitter = new E();
emitter.on('newListener', name => {
  if (name === 'error') { emitter.emit('ready', 42); }
});
E.once(emitter, 'ready').then(values => console.log('complete', values[0]));
console.log('clean', emitter.listenerCount('ready'), emitter.listenerCount('error'));
const broken = new E();
const failure = new Error('registration failed');
broken.on('newListener', name => { if (name === 'error') { throw failure; } });
E.once(broken, 'ready').catch(error => console.log('same', error === failure));
console.log('rollback', broken.listenerCount('ready'), broken.listenerCount('error'));
"#;

#[test]
fn reentrant_completion_and_registration_failure_release_every_listener() {
    assert_events(REENTRANT, "clean 0 0\nrollback 0 0\ncomplete 42\nsame true");
}

const CANCELLED: &str = r#"
const E = require('events');
const emitter = new E();
const controller = new AbortController();
controller.signal.addEventListener('abort', event => event.stopImmediatePropagation());
E.once(emitter, 'ready', { signal: controller.signal }).catch(error => {
  console.log(error.name, error.code, error.cause === 'stop');
});
controller.abort('stop');
console.log(emitter.listenerCount('ready'), emitter.listenerCount('error'));
"#;

#[test]
fn observable_once_retains_authenticated_abort_cleanup() {
    assert_events(CANCELLED, "0 0\nAbortError ABORT_ERR true");
}

const PROTECTED_REGISTRATION: &str = r#"
const E = require('events');
const emitter = new E();
const controller = new AbortController();
const push = Array.prototype.push;
const isArray = Array.isArray;
let calls = 0, once, iterator, pending, returned;
function poison() { calls++; throw new Error('guest Array helper'); }
try {
  Array.prototype.push = poison;
  Array.isArray = poison;
  once = E.once(emitter, 'ready', { signal: controller.signal });
  iterator = E.on(emitter, 'data', { signal: controller.signal, close: ['end'] });
  pending = iterator.next();
  emitter.emit('ready', 42);
  emitter.emit('data', 7);
  returned = iterator.return();
} finally {
  Array.prototype.push = push;
  Array.isArray = isArray;
}
console.log('untouched', calls, emitter.eventNames().length);
Promise.all([once, pending, returned]).then(values => {
  console.log('values', values[0][0], values[1].value[0], values[2].done);
});
"#;

#[test]
fn guest_array_helpers_cannot_intercept_listener_registration_and_cleanup() {
    assert_events(PROTECTED_REGISTRATION, "untouched 0 0\nvalues 42 7 true");
}

const PROTECTED_ABORT: &str = r#"
'use strict';
const E = require('events');
const { addAbortListener: listen } = require('node:events');
const controller = new AbortController(), signal = controller.signal;
let original;
signal.addEventListener('abort', event => {
  original = event;
  console.log('stop');
  event.stopImmediatePropagation();
});
signal.addEventListener('abort', () => console.log('ordinary must stay stopped'),
  { resistStopPropagation: true, __type: 'ProtectedAbortListener' });
const removed = listen(signal, () => console.log('disposed must stay absent'));
removed[Symbol.dispose](); removed[Symbol.dispose]();
E.addAbortListener(signal, function (event) {
  console.log('protected', this === signal, event === original,
    event.target === signal, signal.aborted, signal.reason);
});
listen(signal, () => console.log('protected2'));
controller.abort('reason'); controller.abort('ignored');
const synthetic = new AbortController(), event = new Event('abort');
synthetic.signal.addEventListener('abort', e => e.stopImmediatePropagation());
listen(synthetic.signal, function (value) {
  console.log('synthetic', value === event, this === synthetic.signal, this.aborted);
  this.dispatchEvent(new Event('abort'));
});
synthetic.signal.dispatchEvent(event);
synthetic.abort('later');
const duplicate = new AbortController();
function ordinary() { console.log('duplicate must stay ordinary'); }
duplicate.signal.addEventListener('abort', e => e.stopImmediatePropagation());
duplicate.signal.addEventListener('abort', ordinary);
listen(duplicate.signal, ordinary);
duplicate.abort();
console.log('done');
"#;

#[test]
fn add_abort_listener_retains_original_dispatch_identity_and_protected_delivery() {
    assert_events(
        PROTECTED_ABORT,
        "stop\nprotected true true true true reason\nprotected2\nsynthetic true true false\ndone",
    );
}

const PREABORT: &str = r#"
'use strict';
const E = require('events');
const controller = new AbortController();
controller.abort('earlier');
const disposable = E.addAbortListener(controller.signal, function (event) {
  console.log('later', this === undefined, event === undefined);
});
disposable[Symbol.dispose]();
console.log('sync');
"#;

#[test]
fn preaborted_listener_cannot_queue_without_timer_authority() {
    let tree = parse_script(PREABORT).expect("pre-aborted listener parses");
    let lowered = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "events-preaborted.js"),
        &LoweringContext::new("events-preaborted", "bd-irwzi", "timer-denied"),
    )
    .expect("listener lowers");
    for target in [
        NodeBuiltinTarget::Node22,
        NodeBuiltinTarget::Node24,
        NodeBuiltinTarget::Node26,
    ] {
        for mut config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            config.node_builtins = target;
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
                RuntimeCapability::Console,
            ]
            .into_iter()
            .collect();
            let mut core = InterpreterCore::new(config, "events-preaborted");
            let err = core.execute(&lowered.ir3).expect_err("no Timer grant");
            assert!(
                matches!(&err, InterpreterError::CapabilityDenied { capability } if capability == "builtin:QueueMicrotask"),
                "{target:?}: {err:?}"
            );
        }
    }
}

#[test]
fn preaborted_listener_keeps_queued_delivery_even_after_disposal() {
    assert_events_shape(PREABORT, "sync\nlater true true", "pre-aborted", true);
    assert_events_target(
        PREABORT,
        "sync\nlater true true",
        "pre-aborted",
        true,
        NodeBuiltinTarget::Node24,
    );
    assert_events_target(
        PREABORT,
        "sync",
        "pre-aborted",
        true,
        NodeBuiltinTarget::Node26,
    );
}

const PREABORT_ACTIVE: &str = r#"
'use strict';
const E = require('events');
const controller = new AbortController();
const signal = controller.signal;
controller.abort('earlier');
let repeated = 0, prior;
signal.addEventListener('abort', () => { repeated++; });
const skipped = E.addAbortListener(signal, () => console.log('disposed'));
skipped[Symbol.dispose]();
skipped[Symbol.dispose]();
queueMicrotask(() => console.log('before'));
for (let i = 0; i < 2; i++) {
  E.addAbortListener(signal, function (event) {
    console.log('call', i, arguments.length, this === undefined, signal.reason);
    if (event === undefined) return;
    console.log(event instanceof Event, event.type, event.isTrusted, event.target === signal,
      event.currentTarget === signal, event.eventPhase, event.composedPath()[0] === signal,
      event.bubbles, event.cancelable, event.composed, event !== prior);
    prior = event;
  });
}
queueMicrotask(() => {
  console.log('after', repeated);
  if (prior) console.log(prior.target === signal, prior.currentTarget === null, prior.eventPhase,
                          prior.composedPath().length);
});
console.log('sync');
"#;

#[test]
fn each_retained_preaborted_listener_gets_the_recorded_profiles_delivery() {
    for target in [NodeBuiltinTarget::Node22, NodeBuiltinTarget::Node24] {
        assert_events_target(
            PREABORT_ACTIVE,
            "sync\ndisposed\nbefore\ncall 0 0 true earlier\ncall 1 0 true earlier\nafter 0",
            "queued legacy listener",
            true,
            target,
        );
    }
    assert_events_target(
        PREABORT_ACTIVE,
        "sync\nbefore\ncall 0 1 true earlier\ntrue abort true true true 2 true false false false true\n\
         call 1 1 true earlier\ntrue abort true true true 2 true false false false true\n\
         after 0\ntrue true 0 0",
        "queued event",
        true,
        NodeBuiltinTarget::Node26,
    );
}

const REMOVE_LISTENER: &str = r#"
const E = require('node:events');
function label(name, sym) { return name === sym ? 'sym' : String(name); }

const e1 = new E();
const seen1 = [];
const added1 = new Map();
e1.on('removeListener', (name, fn) => {
  seen1.push('rm:' + name + ':' + (added1.get(name) === fn));
});
e1.on('newListener', (name, fn) => { added1.set(name, fn); seen1.push('new:' + name); });
const p1 = E.once(e1, 'go');
const c1 = e1.listenerCount('go') + '/' + e1.listenerCount('error');
e1.emit('go', 7);

const e2 = new E();
const sym = Symbol('ready');
const seen2 = [];
const added2 = new Map();
e2.on('removeListener', (name, fn) => {
  seen2.push('rm:' + label(name, sym) + ':' + (added2.get(name) === fn));
});
e2.on('newListener', (name, fn) => { added2.set(name, fn); seen2.push('new:' + label(name, sym)); });
const p2 = E.once(e2, sym);
e2.emit('error', 'boom');

const e3 = new E();
const seen3 = [];
const controller = new AbortController();
e3.on('removeListener', name => seen3.push('rm:' + name));
e3.on('newListener', name => seen3.push('new:' + name));
const p3 = E.once(e3, 'wait', { signal: controller.signal });
controller.abort('stop');

const e4 = new E();
const seen4 = [];
e4.on('removeListener', name => seen4.push('rm:' + name));
e4.on('newListener', name => seen4.push('new:' + name));
const p4 = E.once(e4, 'error');
e4.emit('error', 'ok');

Promise.all([
  p1.then(values => ['go', seen1.join(','), c1, e1.listenerCount('go'), e1.listenerCount('error'), values[0]].join(' ')),
  p2.catch(err => ['sym-err', seen2.join(','), e2.listenerCount(sym), e2.listenerCount('error'), err].join(' ')),
  p3.catch(err => ['abort', seen3.join(','), e3.listenerCount('wait'), e3.listenerCount('error'), err.name].join(' ')),
  p4.then(values => ['err-target', seen4.join(','), e4.listenerCount('error'), values[0]].join(' ')),
]).then(lines => {
  for (const line of lines) { console.log(line); }
});
"#;

#[test]
fn once_notifies_remove_listener_on_settle_and_abort() {
    assert_events(
        REMOVE_LISTENER,
        "go new:go,new:error,rm:go:true,rm:error:true 1/1 0 0 7\n\
         sym-err new:sym,new:error,rm:error:true,rm:sym:true 0 0 boom\n\
         abort new:wait,new:error,rm:wait,rm:error 0 0 AbortError\n\
         err-target new:error,rm:error 0 ok",
    );
}
