//! bd-2dmnn: Node-compatible `EventEmitter` core through `HybridRouter::eval`.
//!
//! The engine already used an emitter listener table for HTTP request/response
//! streams. This suite pins the standalone `require('events')` lowering and the
//! shared receiver-aware runtime semantics that franken_node's compatibility
//! corpus exercises. Promise-backed module `once` and lexical arrow `this`
//! remain separate follow-ups; callable `rawListeners` wrappers are covered here.

use frankenengine_engine::HybridRouter;

fn eval_console(src: &str) -> String {
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval(src)
        .unwrap_or_else(|error| panic!("eval failed for {src:?}: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn eval_error(src: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(src) {
        Ok(outcome) => panic!("expected eval failure for {src:?}, got {outcome:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn ordered_emit_repetition_boolean_and_arguments() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const out = [];
        e.on('tick', () => out.push('a'));
        e.on('args', (a, b, c) => console.log(a + '|' + b + '|' + String(c)));
        console.log(e.emit('tick'));
        console.log(e.emit('tick'));
        console.log(out.join(','));
        e.emit('args', 'x', 7, true);
        e.emit('args', 'only');
        console.log(e.emit('nobody'));
    "#;
    assert_eq!(
        eval_console(src),
        "true\ntrue\na,a\nx|7|true\nonly|undefined|undefined\nfalse"
    );
}

#[test]
fn registration_order_once_prepend_and_chaining() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        e.on('ordered', () => console.log('second'));
        e.prependListener('ordered', () => console.log('first'));
        e.prependOnceListener('ordered', () => console.log('front-once'));
        console.log(e.on('a', () => {}) === e);
        console.log(e.once('b', () => {}) === e);
        console.log(e.prependListener('c', () => {}) === e);
        e.emit('ordered');
        e.emit('ordered');
        console.log(e.listenerCount('ordered'));
    "#;
    assert_eq!(
        eval_console(src),
        "true\ntrue\ntrue\nfront-once\nfirst\nsecond\nfirst\nsecond\n2"
    );
}

#[test]
fn selective_duplicate_and_bulk_removal() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const duplicate = () => console.log('duplicate');
        const removed = () => console.log('wrong');
        e.on('d', duplicate);
        e.on('d', duplicate);
        e.on('x', removed);
        e.off('x', removed);
        e.removeListener('d', duplicate);
        console.log(e.listenerCount('d'));
        console.log(e.emit('x'));
        e.emit('d');
        e.on('keep', () => console.log('kept'));
        e.on('drop', () => console.log('wrong'));
        e.removeAllListeners('drop');
        e.emit('drop');
        e.emit('keep');
        console.log(e.removeAllListeners() === e);
        console.log(e.eventNames().length);
    "#;
    assert_eq!(eval_console(src), "1\nfalse\nduplicate\nkept\ntrue\n0");
}

#[test]
fn emit_uses_a_listener_snapshot() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const second = () => console.log('second');
        e.on('r', () => {
          console.log('first');
          e.removeListener('r', second);
        });
        e.on('r', second);
        e.emit('r');
        console.log('count:' + e.listenerCount('r'));
        e.emit('r');
    "#;
    assert_eq!(eval_console(src), "first\nsecond\ncount:1\nfirst");
}

#[test]
fn listener_introspection_returns_detached_arrays() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        e.on('zeta', () => {});
        e.on('alpha', () => console.log('fired'));
        e.once('mid', () => {});
        console.log(e.eventNames().slice().sort().join(','));
        console.log(e.eventNames().length);
        const copy = e.listeners('alpha');
        copy.length = 0;
        console.log(e.listenerCount('alpha'));
        e.emit('alpha');
    "#;
    assert_eq!(eval_console(src), "alpha,mid,zeta\n3\n1\nfired");
}

#[test]
fn symbol_event_names_preserve_identity_and_string_separation_bd_9vouw_307() {
    let src = r#"
        const EventEmitter = require('events');
        const e = new EventEmitter();
        const first = Symbol('tick');
        const second = Symbol('tick');
        const shared = Symbol.for('tick');
        const out = [];
        e.on(first, value => out.push('first:' + value));
        e.on(second, value => out.push('second:' + value));
        e.on(shared, value => out.push('shared:' + value));
        e.on('tick', value => out.push('string:' + value));
        e.on('Symbol(tick)', value => out.push('display:' + value));
        e.on('~pk~s:14', value => out.push('encoded:' + value));
        console.log(e.listenerCount(first) + ':' + e.listenerCount(second) + ':' +
          e.listenerCount(Symbol.for('tick')) + ':' + e.listenerCount(Symbol('tick')));
        const names = e.eventNames();
        console.log(names.length + ':' + names.includes(first) + ':' +
          names.includes(second) + ':' + names.includes(shared) + ':' +
          names.includes('tick') + ':' + names.includes('Symbol(tick)') + ':' +
          names.includes('~pk~s:14'));
        e.emit(second, 2);
        e.emit(first, 1);
        e.emit(shared, 3);
        e.emit('tick', 4);
        e.emit('Symbol(tick)', 5);
        e.emit('~pk~s:14', 6);
        console.log(out.join(','));
        console.log(e.emit(Symbol('error'), 'ordinary symbol event'));
        e.removeAllListeners(first);
        console.log(e.listenerCount(first) + ':' + e.listenerCount(second) + ':' +
          e.listenerCount('tick') + ':' + e.eventNames().includes(first));
        e.removeAllListeners();
        console.log(e.eventNames().length);
    "#;
    assert_eq!(
        eval_console(src),
        "1:1:1:0\n6:true:true:true:true:true:true\nsecond:2,first:1,shared:3,string:4,display:5,encoded:6\nfalse\n0:1:1:false\n0"
    );
}

#[test]
fn symbol_once_prepend_removal_and_reentrant_wrappers_bd_9vouw_307() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const key = Symbol();
        const out = [];
        const duplicate = () => out.push('tail');
        const front = () => out.push('front');
        const first = () => out.push('once');
        e.on(key, duplicate);
        e.on(key, duplicate);
        e.prependListener(key, front);
        e.prependOnceListener(key, first);
        const raw = e.rawListeners(key);
        console.log(e.listenerCount(key) + ':' + e.listenerCount(key, duplicate));
        console.log((raw[0].listener === first) + ':' +
          (e.listeners(key)[0] === first) + ':' + (raw[1] === front));
        e.emit(key);
        e.off(key, duplicate);
        e.removeListener(key, front);
        console.log(e.listenerCount(key) + ':' + e.listenerCount(key, duplicate));
        e.emit(key);
        console.log(out.join(','));

        const manual = Symbol('manual');
        const original = value => { out.push(value); return value; };
        e.once(manual, original);
        const wrapper = e.rawListeners(manual)[0];
        console.log(wrapper('direct') + ':' + e.listenerCount(manual));
        console.log(String(wrapper('again')) + ':' + e.emit(manual));
        e.once(manual, original);
        e.removeListener(manual, original);
        e.once(manual, original);
        e.off(manual, e.rawListeners(manual)[0]);
        console.log(e.emit(manual));

        const recursive = Symbol('recursive');
        let calls = 0;
        e.once(recursive, () => { calls += 1; e.emit(recursive); });
        e.emit(recursive);
        console.log(calls + ':' + e.listenerCount(recursive));
    "#;
    assert_eq!(
        eval_console(src),
        "4:2\ntrue:true:true\n1:1\nonce,front,tail,tail,tail\ndirect:0\nundefined:false\nfalse\n1:0"
    );
}

#[test]
fn symbol_meta_events_and_exact_utf16_names_bd_9vouw_307() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const key = Symbol('removeListener');
        const original = () => {};
        const out = [];
        e.on('newListener', (name, listener) => {
          if (name === key) out.push('add:' + (listener === original));
        });
        e.on('removeListener', (name, listener) => {
          if (name === key) out.push('remove:' + (listener === original));
        });
        e.once(key, original);
        e.emit(key);
        e.on(key, original);
        e.removeAllListeners(key);
        console.log(out.join(','));
        e.on(key, original);
        e.removeAllListeners();
        console.log(e.eventNames().length);

        const exact = new EventEmitter();
        exact.on('\uD800', () => out.push('d800'));
        exact.on('\uD801', () => out.push('d801'));
        exact.on('\uFFFD', () => out.push('replacement'));
        out.length = 0;
        exact.emit('\uD801');
        exact.emit('\uD800');
        exact.emit('\uFFFD');
        console.log(out.join(','));
        console.log(exact.eventNames().length + ':' +
          exact.eventNames().includes('\uD800') + ':' +
          exact.eventNames().includes('\uD801'));
    "#;
    assert_eq!(
        eval_console(src),
        "add:true,remove:true,add:true,remove:true\n0\nd801,d800,replacement\n3:true:true"
    );
}

#[test]
fn raw_listeners_expose_stable_callable_once_wrappers_bd_asw4m_2() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const original = (value) => {
          console.log('original:' + value);
          return 'return:' + value;
        };
        const replacement = () => console.log('replacement');
        e.once('work', original);
        const first = e.rawListeners('work');
        const second = e.rawListeners('work');
        console.log(first.length);
        console.log(typeof first[0]);
        console.log(first[0] === second[0]);
        console.log(first[0].listener === original);
        console.log(e.listeners('work')[0] === original);
        first[0].listener = replacement;
        console.log(e.listeners('work')[0] === replacement);
        console.log(e.listenerCount('work', replacement));
        console.log(first[0]('manual'));
        console.log(e.listenerCount('work'));
        console.log(String(first[0]()));

        const projection = new EventEmitter();
        const projected = () => {};
        const persistent = () => {};
        projection.once('shape', projected);
        const projectedWrapper = projection.rawListeners('shape')[0];
        projectedWrapper.listener = 1;
        console.log(projection.listeners('shape')[0] === 1);
        projection.on('shape', persistent);
        console.log(projection.listeners('shape')[0] === projectedWrapper);
        console.log(projection.listenerCount('shape', 1));
        projectedWrapper.listener = 0;
        console.log(projection.listeners('shape')[0] === projectedWrapper);
        console.log(projection.listenerCount('shape', 0));
    "#;
    assert_eq!(
        eval_console(src),
        "1\nfunction\ntrue\ntrue\ntrue\ntrue\n1\noriginal:manual\nreturn:manual\n0\nundefined\ntrue\ntrue\n1\ntrue\n1"
    );
}

#[test]
fn raw_once_wrapper_order_removal_and_reentrancy_bd_asw4m_2() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const out = [];
        const persistent = () => out.push('persistent');
        const front = () => out.push('front');
        e.on('order', persistent);
        e.prependOnceListener('order', front);
        const orderRaw = e.rawListeners('order');
        console.log(orderRaw[0].listener === front);
        console.log(orderRaw[1] === persistent);
        orderRaw.length = 0;
        console.log(e.listenerCount('order'));
        e.emit('order');
        e.emit('order');
        console.log(out.join(','));

        const removed = () => {};
        e.once('byOriginal', removed);
        e.removeListener('byOriginal', removed);
        console.log(e.emit('byOriginal'));
        e.once('byWrapper', removed);
        const wrapper = e.rawListeners('byWrapper')[0];
        e.removeListener('byWrapper', wrapper);
        console.log(e.emit('byWrapper'));

        let calls = 0;
        e.once('reentrant', () => {
          calls += 1;
          e.emit('reentrant');
        });
        e.emit('reentrant');
        console.log(calls);
    "#;
    assert_eq!(
        eval_console(src),
        "true\ntrue\n2\nfront,persistent,persistent\nfalse\nfalse\n1"
    );
}

#[test]
fn raw_once_wrapper_remove_listener_meta_identity_bd_asw4m_2() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const meta = () => {};
        e.on('removeListener', (name, listener) => {
          if (name === 'meta') console.log(listener === meta);
        });
        e.once('meta', meta);
        e.removeListener('meta', meta);

        const many = () => {};
        const keep = () => {};
        e.once('multiMeta', many);
        e.on('multiMeta', keep);
        const manyWrapper = e.rawListeners('multiMeta')[0];
        e.on('removeListener', (name, listener) => {
          if (name === 'multiMeta') console.log(listener === manyWrapper);
        });
        e.emit('multiMeta');
    "#;
    assert_eq!(eval_console(src), "true\ntrue");
}

#[test]
fn once_removes_before_invocation_and_forwards_all_arguments() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        e.once('hit', () => console.log('hit'));
        e.once('cfg', (host, port) => console.log(host + ':' + port));
        e.emit('hit');
        e.emit('hit');
        e.emit('hit');
        e.emit('cfg', 'localhost', 8080);
        e.emit('cfg', 'other', 9999);
        console.log(e.listenerCount('hit'));
    "#;
    assert_eq!(eval_console(src), "hit\nlocalhost:8080\n0");
}

#[test]
fn callable_string_global_is_shadow_aware() {
    assert_eq!(
        eval_console("console.log(String()); console.log(String(true)); console.log(String(7));"),
        "\ntrue\n7"
    );
    assert_eq!(
        eval_console("const String = (value) => 'local:' + value; console.log(String('x'));"),
        "local:x"
    );
}

#[test]
fn meta_events_observe_before_add_and_after_remove() {
    let src = r#"
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        const gone = () => {};
        e.once('newListener', (name) => {
          console.log('new:' + String(name) + ':' + e.listenerCount(name));
        });
        e.on('removeListener', (name, listener) => {
          if (name === 'gone') console.log('removed:' + (listener === gone));
        });
        e.on('gone', gone);
        console.log('after:' + e.listenerCount('gone'));
        e.off('gone', gone);
    "#;
    assert_eq!(
        eval_console(src),
        "new:removeListener:0\nafter:1\nremoved:true"
    );
}

#[test]
fn max_listener_and_module_constants_match_node_defaults() {
    let src = r#"
        const { EventEmitter } = require('events');
        const events = require('node:events');
        const e = new EventEmitter();
        console.log(e.getMaxListeners());
        console.log(e.setMaxListeners(25) === e);
        console.log(e.getMaxListeners());
        console.log(EventEmitter.defaultMaxListeners);
        console.log(typeof EventEmitter.defaultMaxListeners);
        console.log(events.captureRejections === false);
        console.log(typeof events.captureRejections);
    "#;
    assert_eq!(eval_console(src), "10\ntrue\n25\n10\nnumber\ntrue\nboolean");
}

#[test]
fn events_module_parameter_shadow_uses_local_value_bd_2dmnn_1() {
    let src = r#"
        const events = require('events');
        const read = (events) => events.captureRejections;
        {
          const events = { captureRejections: 'block' };
          console.log(events.captureRejections);
        }
        console.log(events.captureRejections);
        console.log(read({ captureRejections: 'local' }));
    "#;
    assert_eq!(eval_console(src), "block\nfalse\nlocal");
}

#[test]
fn event_emitter_local_shadow_uses_local_constructor_bd_2dmnn_1() {
    let src = r#"
        const { EventEmitter } = require('events');
        const outer = new EventEmitter();
        function make() {
          const EventEmitter = function LocalEmitter() {
            this.kind = 'local';
          };
          return new EventEmitter();
        }
        console.log(outer.getMaxListeners());
        console.log(make().kind);
    "#;
    assert_eq!(eval_console(src), "10\nlocal");
}

#[test]
fn handled_error_emits_and_unhandled_error_throws_original_value() {
    let src = r#"
        const { EventEmitter } = require('events');
        const handled = new EventEmitter();
        handled.on('error', (error) => console.log('handled:' + error.message));
        console.log(handled.emit('error', new Error('soft')));
        const unhandled = new EventEmitter();
        try {
          unhandled.emit('error', new Error('boom'));
          console.log('no-throw');
        } catch (error) {
          console.log('threw:' + error.message);
        }
    "#;
    assert_eq!(eval_console(src), "handled:soft\ntrue\nthrew:boom");
}

#[test]
fn dynamic_and_unknown_events_require_remains_ambient_refused() {
    // First-class literal `require('events')` and `events.once` are implemented
    // via `%events_module` (`events_default_import_bd_9vouw_165`,
    // `events_once_bd_asw4m_1`), while dynamic and unknown module loads must
    // remain fail-closed with ambient authority refusal.
    assert_eq!(
        eval_console(
            r#"
            const events = require('events');
            const { EventEmitter, once } = require('events');
            console.log(typeof events, typeof once, events.EventEmitter === EventEmitter);
            "#
        ),
        "function function true"
    );
    for source in [
        "const name = 'events'; require(name); console.log('unreachable');",
        "const unknown = require('events/unknown'); console.log(unknown);",
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("ambient authority violation"),
            "dynamic or unknown require('events') must stay ambient-refused, got: {error}"
        );
    }
}

/// A listener that is not a function was taken and never called. Expected
/// lines are Node v26.15.1's (bd-m3nzf).
#[test]
fn a_listener_that_is_not_a_function_is_refused() {
    let src = r#"
        const out = [];
        const { EventEmitter } = require('events');
        const e = new EventEmitter();
        let added = 0;
        e.on('newListener', () => { added += 1; });
        for (const [name, value] of [['on', 5], ['addListener', 'x'], ['prependListener', {}], ['once', []], ['prependOnceListener', true], ['off', 1], ['removeListener', null], ['on', undefined]]) {
          try { e[name]('a', value); out.push(name + ' took it'); } catch (error) { out.push(name + ' ' + error.name + ' ' + error.code + ' ' + error.message); }
        }
        out.push(added + ' ' + e.listenerCount('a'));
        console.log(out.join('\n'));
    "#;
    assert_eq!(
        eval_console(src).split('\n').collect::<Vec<_>>(),
        [
            "on TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received type number (5)",
            "addListener TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received type string ('x')",
            "prependListener TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received an instance of Object",
            "once TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received an instance of Array",
            "prependOnceListener TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received type boolean (true)",
            "off TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received type number (1)",
            "removeListener TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received null",
            "on TypeError ERR_INVALID_ARG_TYPE The \"listener\" argument must be of type function. Received undefined",
            "0 0",
        ]
    );
}
