//! Intl.ListFormat's streaming StringListFromIterable and exact UTF-16 parts.
//! Real guest source through the public HybridRouter path. Expected protocol
//! and code-unit observations were checked against an independent V8 Intl.

use frankenengine_engine::HybridRouter;

fn console_output(source: &str) -> Result<String, String> {
    let mut engine = HybridRouter::default();
    // The table of exact cases needs 176,000 instructions.
    let outcome = engine
        .eval_with_instruction_budget(source, 1_000_000)
        .map_err(|error| error.to_string())?;
    Ok(outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n"))
}

#[test]
fn list_format_validates_each_yield_and_closes_before_advancing() {
    let source = r#"
const formatter = new Intl.ListFormat('en', { style: 'long', type: 'conjunction' });
for (const method of ['format', 'formatToParts']) {
    let calls = 0, closes = 0, coercions = 0;
    const invalid = { toString() { coercions++; return 'string'; } };
    const unbounded = {
        [Symbol.iterator]() { return this; },
        next() {
            calls++;
            if (calls > 4) throw new Error('over-consumed');
            return { value: invalid, done: false };
        },
        return() { closes++; return {}; }
    };
    let failure = '';
    try { formatter[method](unbounded); } catch (error) { failure = error.name; }
    console.log(method, 'first-invalid', failure, calls, closes, coercions);

    const events = [];
    function* strings() {
        try {
            events.push('first');
            yield 'a';
            events.push('invalid');
            yield 42;
            events.push('after-invalid');
            yield 'b';
        } finally {
            events.push('finally');
        }
    }
    try { formatter[method](strings()); } catch (error) { events.push(error.name); }
    console.log(method, 'generator', events.join(','));

    for (const mode of ['get-throws', 'noncallable', 'call-throws', 'primitive', 'absent', 'object']) {
        const trace = [];
        const iterable = {
            [Symbol.iterator]() { trace.push('iterator'); return this; },
            next() {
                trace.push('next');
                return {
                    get done() { trace.push('done'); return false; },
                    get value() { trace.push('value'); return 42; }
                };
            },
            get return() {
                trace.push('return:get');
                if (mode === 'get-throws') throw new RangeError('close-getter');
                if (mode === 'noncallable') return 7;
                if (mode === 'absent') return undefined;
                return function () {
                    trace.push('return:call');
                    if (mode === 'call-throws') throw new RangeError('close-call');
                    if (mode === 'primitive') return 7;
                    return {
                        get done() { throw new Error('close-done-read'); },
                        get value() { throw new Error('close-value-read'); }
                    };
                };
            }
        };
        try { formatter[method](iterable); } catch (error) { trace.push(error.name); }
        console.log(method, mode, trace.join(','));
    }
}
"#;
    let expected = r#"format first-invalid TypeError 1 1 0
format generator first,invalid,finally,TypeError
format get-throws iterator,next,done,value,return:get,TypeError
format noncallable iterator,next,done,value,return:get,TypeError
format call-throws iterator,next,done,value,return:get,return:call,TypeError
format primitive iterator,next,done,value,return:get,return:call,TypeError
format absent iterator,next,done,value,return:get,TypeError
format object iterator,next,done,value,return:get,return:call,TypeError
formatToParts first-invalid TypeError 1 1 0
formatToParts generator first,invalid,finally,TypeError
formatToParts get-throws iterator,next,done,value,return:get,TypeError
formatToParts noncallable iterator,next,done,value,return:get,TypeError
formatToParts call-throws iterator,next,done,value,return:get,return:call,TypeError
formatToParts primitive iterator,next,done,value,return:get,return:call,TypeError
formatToParts absent iterator,next,done,value,return:get,TypeError
formatToParts object iterator,next,done,value,return:get,return:call,TypeError"#;
    assert_eq!(console_output(source).unwrap(), expected);
}

#[test]
fn list_format_observes_iterator_protocol_and_rejects_array_like_fallback() {
    let source = r#"
const formatter = new Intl.ListFormat('en');
for (const method of ['format', 'formatToParts']) {
    for (const fault of ['next', 'done', 'value']) {
        const marker = {};
        const events = [];
        const iterable = {
            [Symbol.iterator]() { return this; },
            next() {
                events.push('next');
                if (fault === 'next') throw marker;
                return {
                    get done() {
                        events.push('done');
                        if (fault === 'done') throw marker;
                        return false;
                    },
                    get value() { events.push('value'); throw marker; }
                };
            },
            return() { events.push('return'); return {}; }
        };
        let exact = false;
        try { formatter[method](iterable); } catch (error) { exact = error === marker; }
        console.log(method, fault, exact, events.join(','));
    }
    let iteratorReads = 0, nextReads = 0, steps = 0;
    const iterator = {
        get next() {
            nextReads++;
            return function () {
                steps++;
                Object.defineProperty(iterator, 'next', {
                    configurable: true,
                    get() { throw new Error('next read again'); }
                });
                return { done: steps === 3, value: steps === 1 ? 'a' : 'b' };
            };
        }
    };
    const iterable = {
        get [Symbol.iterator]() {
            iteratorReads++;
            return function () { return iterator; };
        }
    };
    const result = formatter[method](iterable);
    const rendered = method === 'format' ? result : result.map(part => part.value).join('');
    console.log(method, 'cached-next', rendered, iteratorReads, nextReads, steps);

    const errors = [];
    for (const value of [null, 1, true, Symbol('x'), { 0: 'a', length: 1 }, ['a', new String('b')]]) {
        try { formatter[method](value); errors.push('accepted'); }
        catch (error) { errors.push(error.name); }
    }
    console.log(method, 'strict-iterable-and-string', errors.join(','));
}
console.log('undefined', JSON.stringify(formatter.format()), JSON.stringify(formatter.formatToParts(undefined)));
const original = String.prototype[Symbol.iterator];
try {
    for (const disabled of [null, undefined]) {
        String.prototype[Symbol.iterator] = disabled;
        const errors = [];
        for (const method of ['format', 'formatToParts']) {
            try { formatter[method]('ab'); errors.push('accepted'); }
            catch (error) { errors.push(error.name); }
        }
        console.log('disabled-string', errors.join(','), Array.from('ab').join('|'));
    }
    let starts = 0;
    String.prototype[Symbol.iterator] = function* () { starts++; yield 'override'; };
    console.log('overridden-string', formatter.format('ab'), starts);
} finally {
    String.prototype[Symbol.iterator] = original;
}
"#;
    let expected = r#"format next true next
format done true next,done
format value true next,done,value
format cached-next a and b 1 1 3
format strict-iterable-and-string TypeError,TypeError,TypeError,TypeError,TypeError,TypeError
formatToParts next true next
formatToParts done true next,done
formatToParts value true next,done,value
formatToParts cached-next a and b 1 1 3
formatToParts strict-iterable-and-string TypeError,TypeError,TypeError,TypeError,TypeError,TypeError
undefined "" []
disabled-string TypeError,TypeError a|b
disabled-string TypeError,TypeError a|b
overridden-string override 1"#;
    assert_eq!(console_output(source).unwrap(), expected);
}

#[test]
fn list_format_preserves_exact_utf16_and_part_boundaries() {
    let source = r#"
function units(text) {
    const result = [];
    for (let index = 0; index < text.length; index++) {
        result.push(text.charCodeAt(index).toString(16));
    }
    return result.join(',');
}
function describe(parts) {
    return parts.map(part => part.type + ':' + units(part.value)).join('|');
}
const exact = ['', '\ud800', '\udc00', '\ud800\udc00', '\udc00\ud800', 'a\ud800b', 'a\ud83d\ude00\udc00b'];
let checks = 0;
for (const locale of ['en', 'de', 'ja', 'zh', 'ko']) {
    for (const type of ['conjunction', 'disjunction', 'unit']) {
        for (const style of ['long', 'short', 'narrow']) {
            const formatter = new Intl.ListFormat(locale, { type, style });
            for (const sample of exact) {
                const values = [sample, '\ud800', '', '\udc00', '\ud83d\ude00'];
                const parts = formatter.formatToParts(values);
                const elements = parts.filter(part => part.type === 'element').map(part => part.value);
                const expected = values.filter(value => value !== '');
                let correct = elements.length === expected.length;
                for (let index = 0; index < expected.length; index++) {
                    correct = correct && elements[index] === expected[index];
                }
                correct = correct && formatter.format(values) === parts.map(part => part.value).join('');
                for (let index = 0; index < parts.length; index++) {
                    correct = correct && parts[index].value.length > 0;
                    if (index > 0) correct = correct && !(parts[index].type === 'literal' && parts[index - 1].type === 'literal');
                }
                if (!correct) throw new Error(locale + '/' + type + '/' + style + ':' + units(sample));
                checks++;
            }
        }
    }
}
console.log('exact-cases', checks);
const formatter = new Intl.ListFormat('en');
for (const values of [[], [''], ['', ''], ['', '', ''], ['a', '', 'b'], ['', '\ud800', '']]) {
    console.log('empty-parts', JSON.stringify(describe(formatter.formatToParts(values))), JSON.stringify(units(formatter.format(values))));
}
const adjacent = new Intl.ListFormat('ja', { type: 'unit', style: 'narrow' });
console.log('surrogate-boundary', units(adjacent.format(['\ud800', '\udc00'])), describe(adjacent.formatToParts(['\ud800', '\udc00'])));
console.log('string-iterator', describe(formatter.formatToParts('\ud800a\udc00\ud83d\ude00')));
"#;
    let expected = r#"exact-cases 315
empty-parts "" ""
empty-parts "" ""
empty-parts "literal:20,61,6e,64,20" "20,61,6e,64,20"
empty-parts "literal:2c,20,2c,20,61,6e,64,20" "2c,20,2c,20,61,6e,64,20"
empty-parts "element:61|literal:2c,20,2c,20,61,6e,64,20|element:62" "61,2c,20,2c,20,61,6e,64,20,62"
empty-parts "literal:2c,20|element:d800|literal:2c,20,61,6e,64,20" "2c,20,d800,2c,20,61,6e,64,20"
surrogate-boundary d800,dc00 element:d800|element:dc00
string-iterator element:d800|literal:2c,20|element:61|literal:2c,20|element:dc00|literal:2c,20,61,6e,64,20|element:d83d,de00"#;
    assert_eq!(console_output(source).unwrap(), expected);
}
