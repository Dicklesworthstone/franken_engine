'use strict';
// Execute the exact engine-owned SSR JavaScript, not the Rust VM.
// Optional production oracle: NODE_ENV=production REACT_REFERENCE_ROOT=/path/to/node_modules (React 18.3.1).
function fixtures(React) {
  const C = React.Children, h = React.createElement;
  const element = key => h('i', key === undefined ? null : { key }, 'x');
  const failure = fn => { try { fn(); return 'no error'; } catch (error) { return error.constructor.name; } };
  return [
    { name: 'empty leaves count and retain callback positions',
      expected: [7, ['null:0', 'null:1', 'null:2', 'null:3', 'element:4', '0:5', ':6']],
      run() {
        const children = [null, false, [undefined, , element()], 0, ''], seen = [];
        C.forEach(children, (child, index) => seen.push(
          (child === null ? 'null' : React.isValidElement(child) ? 'element' : String(child)) + ':' + index));
        return [C.count(children), seen];
      } },
    { name: 'top-level empty contracts',
      expected: [0, 0, 1, 1, true, true, 0, 0],
      run() { return [C.count(null), C.count(undefined), C.count(false), C.count(true),
        C.map(null, null) === null, C.map(undefined, null) === undefined,
        C.toArray(null).length, C.toArray(undefined).length]; } },
    { name: 'callback receivers and return values',
      expected: [['ctx:0:empty', 'ctx:1:x'], ['ctx:0:empty', 'ctx:1:x'], true],
      run() {
        const receiver = { label: 'ctx' }, seen = [];
        function describe(child, index) { return this.label + ':' + index + ':' + (child === null ? 'empty' : child); }
        const result = C.forEach([false, 'x'], function(child, index) {
          seen.push(describe.call(this, child, index));
        }, receiver);
        return [C.map([false, 'x'], describe, receiver), seen, result === undefined];
      } },
    { name: 'source keys and nested paths',
      expected: ['.$a=0b=2c/d//e', '.1:0', '.1:1:$z', '.2'],
      run() { return C.toArray([element('a=b:c/d//e'), [element(), [element('z')]], element()]).map(x => x.key); } },
    { name: 'mapped arrays compose source and result keys',
      expected: ['.$a///b//c/.$x/y', '.$a///b//c/.1:0', '.$a///b//c/.1:$z'],
      run() { return C.map([element('a//b/c')], () => [element('x/y'), [element(), element('z')]]).map(x => x.key); } },
    { name: 'replacement keys preserve matching and empty keys',
      expected: ['.$a', '.$a', '0/.$a', 'x=:y//z/.$a'],
      run() { return ['a', '', 0, 'x=:y/z'].map(key => C.map(element('a'), () => element(key))[0].key); } },
    { name: 'direct mapped values retain identity without recursive traversal',
      expected: [true, true, true, true, true, true, 0, 0],
      run() {
        const object = {}, set = new Set([1]), fn = function() {}, symbol = Symbol('x');
        return [C.map([1], () => object)[0] === object, C.map([1], () => set)[0] === set,
          C.map([1], () => fn)[0] === fn, C.map([1], () => symbol)[0] === symbol,
          C.map([1], () => false)[0] === false, C.map([1], () => 1n)[0] === 1n,
          C.map([1], () => null).length, C.map([1], () => undefined).length];
      } },
    { name: 'mapped arrays filter unsupported input leaves',
      expected: [['text', 3], 'Error'],
      run() { return [C.map([1], () => [null, undefined, true, false, 1n, Symbol('x'), function() {}, 'text', 3]),
        failure(() => C.map([1], () => [{}]))]; } },
    { name: 'ignored primitive inputs never invoke callbacks',
      expected: [0, [], true],
      run() {
        const children = [1n, Symbol('x'), function() {}];
        return [C.count(children), C.map(children, null), C.forEach(children, null) === undefined];
      } },
    { name: 'invalid objects fail all traversals',
      expected: ['Error', 'Error', 'Error', 'Error'],
      run() { return ['count', 'map', 'forEach', 'toArray'].map(name => failure(() => C[name]([{}], x => x))); } },
    { name: 'only rejects arrays and keeps fragments opaque',
      expected: [true, 1, 1, 'Error', 'Error', 'Error'],
      run() {
        const fragment = h(React.Fragment, null, [element(), element()]);
        return [C.only(fragment) === fragment, C.count(fragment), C.toArray(fragment).length,
          failure(() => C.only([fragment])), failure(() => C.only(null)), failure(() => C.only(false))];
      } },
    { name: 'array traversal sees callback mutation and appended children',
      expected: [1, 9, 3],
      run() {
        const children = [1, 2];
        return C.map(children, (child, index) => {
          if (index === 0) { children[1] = 9; children.push(3); }
          return child;
        });
      } },
    { name: 'arrays ignore replaced iterators',
      expected: [1, 2],
      run() {
        const children = [1, 2];
        children[Symbol.iterator] = () => { throw new Error('must not run'); };
        return C.toArray(children);
      } },
    { name: 'sets use the same key paths as arrays',
      expected: ['.$a', '.1:0', '.1:$b'],
      run() { return C.toArray(new Set([element('a'), [element(), element('b')]])).map(x => x.key); } },
    { name: 'iterator reads interleave with callbacks',
      expected: [['v'], ['iterator', 'receiver:true', 'next-get', 'next-call', 'done', 'value', 'callback:0', 'next-get', 'next-call']],
      run() {
        const log = [], iterable = { get [Symbol.iterator]() {
          log.push('iterator');
          return function() {
            log.push('receiver:' + (this === iterable));
            let index = 0;
            return { get next() {
              log.push('next-get');
              return function() {
                log.push('next-call');
                if (index++ > 0) return { done: true };
                return { get done() { log.push('done'); return false; },
                  get value() { log.push('value'); return 'v'; } };
              };
            } };
          };
        } };
        return [C.map(iterable, (child, index) => { log.push('callback:' + index); return child; }), log];
      } },
    { name: 'legacy iterator fallback is conditional',
      expected: [[7], ['symbol', 'legacy'], 'Error'],
      run() {
        const log = [], iterable = {
          get [Symbol.iterator]() { log.push('symbol'); return false; },
          get '@@iterator'() {
            log.push('legacy');
            return function() { let index = 0; return {
              next() { return index++ ? { done: true } : { done: false, value: 7 }; }
            }; };
          }
        };
        const invalid = { [Symbol.iterator]: {}, '@@iterator': () => [][Symbol.iterator]() };
        return [C.toArray(iterable), log, failure(() => C.toArray(invalid))];
      } },
    { name: 'callback errors do not close iterators',
      expected: [true, ['next']],
      run() {
        const log = [], marker = {}, iterable = { [Symbol.iterator]() {
          let index = 0;
          return {
            next() { log.push('next'); return index++ ? { done: true } : { value: 1, done: false }; },
            return() { log.push('return'); return { done: true }; }
          };
        } };
        let exact = false;
        try { C.map(iterable, () => { throw marker; }); } catch (error) { exact = error === marker; }
        return [exact, log];
      } },
    { name: 'root keys are read after mapping callbacks',
      expected: ['.$after'],
      run() {
        const child = Object.assign({}, element('before'));
        return C.map(child, x => { x.key = 'after'; return x; }).map(x => x.key);
      } },
    { name: 'array key paths precede callbacks',
      expected: ['.$before'],
      run() {
        const child = Object.assign({}, element('before'));
        return C.map([child], x => { x.key = 'after'; return x; }).map(x => x.key);
      } },
    { name: 'rekeying preserves ref props and type without reapplying defaults',
      expected: [true, true, true, true, '.$a'],
      run() {
        const ref = { current: null };
        function Child() {}
        const child = h(Child, { key: 'a', ref, value: 1 });
        Object.defineProperty(Child, 'defaultProps', { get() { throw new Error('defaults re-read'); } });
        const mapped = C.toArray(child)[0];
        return [mapped !== child, mapped.type === child.type, mapped.props === child.props, mapped.ref === ref, mapped.key];
      } },
    { name: 'base36 positions and repeated traversal',
      expected: ['.10', '.$a', '.$.$a'],
      run() {
        const children = new Array(37); children[36] = element();
        const first = C.toArray(element('a'));
        return [C.toArray(children)[0].key, first[0].key, C.toArray(first)[0].key];
      } },
    { name: 'callback validation remains lazy',
      expected: [[], true, 'TypeError', 'TypeError'],
      run() { return [C.map([], null), C.forEach([], null) === undefined,
        failure(() => C.map(false, null)), failure(() => C.forEach([null], null))]; } },
    { name: 'nested calls have independent indexes',
      expected: [[0, '0:x,1:y'], [1, '0:x,1:y']],
      run() {
        return C.map([1, 2], (child, index) => ({ index,
          nested: C.map(['x', 'y'], (value, nestedIndex) => nestedIndex + ':' + value).join(',')
        })).map(value => [value.index, value.nested]);
      } },
    { name: 'root key access follows forEach callbacks',
      expected: ['callback', 'key', 'key'],
      run() {
        const events = [], child = Object.assign({}, element());
        Object.defineProperty(child, 'key', { get() { events.push('key'); return 'a'; } });
        C.forEach(child, () => events.push('callback'));
        return events;
      } }
  ];
}

function renderFixtures(React, render) {
  const h = React.createElement;
  return [
    { name: 'SSR useId counts positions in lists and restarts on a render-phase update',
      expected: '<div id=":R0:"><i id=":R3:">:R3H1:</i><b id=":R7:"><i id=":Rf:">:RfH1:</i></b></div>',
      run() {
        function Field() { return h('i', { id: React.useId() }, React.useId()); }
        const Part = React.memo(React.forwardRef((props, ref) => h('b', { id: React.useId() }, h(Field))));
        function Form() {
          const id = React.useId();
          const [value, setValue] = React.useState(0);
          if (value === 0) setValue(1);
          return h('div', { id }, h(Field), null, h(Part));
        }
        return render(h(Form));
      } },
    { name: 'SSR useId retains deep forks, iterable positions and separate roots',
      expected: ['<i id=":R1alalal:">:R1alalalH1:</i>', '<i id=":R2:">:R2H1:</i>', '<i id=":R0:">:R0H1:</i>'],
      run() {
        function Field() { return h('i', { id: React.useId() }, React.useId()); }
        let nested = h(Field);
        for (let i = 0; i < 16; i++) nested = [nested, null];
        return [render(nested), render(new Set([false, h(Field)])), render(h(Field))];
      } },
    { name: 'SSR renders Set children and components',
      expected: '<main><span>a</span><em>b</em></main>',
      run() {
        function Item() { return h('em', null, 'b'); }
        return render(h('main', null, new Set([h('span', { key: 'a' }, 'a'), h(Item, { key: 'b' }), false])));
      } },
    { name: 'SSR materializes an iterator before rendering components',
      expected: ['<ul><li>0</li><li>1</li></ul>', ['iterator', 'next:0', 'next:1', 'next:2', 'render:0', 'render:1']],
      run() {
        const log = [];
        function Item(props) { log.push('render:' + props.id); return h('li', null, props.id); }
        const children = { [Symbol.iterator]() {
          log.push('iterator'); let index = 0;
          return { next() {
            log.push('next:' + index);
            return index < 2 ? { value: h(Item, { id: index++ }), done: false } : { done: true };
          } };
        } };
        return [render(h('ul', null, children)), log];
      } },
    { name: 'SSR legacy iterators work',
      expected: '<section><strong>legacy</strong></section>',
      run() {
        const children = { '@@iterator': function() {
          let index = 0;
          return { next() { return index++ ? { done: true } : { value: h('strong', null, 'legacy'), done: false }; } };
        } };
        return render(h('section', null, children));
      } },
    { name: 'SSR completes iteration before a child throws',
      expected: [true, ['next:0', 'next:1', 'next:2', 'render']],
      run() {
        const log = [], marker = {};
        function Broken() { log.push('render'); throw marker; }
        const children = { [Symbol.iterator]() {
          let index = 0;
          return {
            next() { log.push('next:' + index); return index++ < 2 ? { value: h(Broken), done: false } : { done: true }; },
            return() { log.push('return'); return { done: true }; }
          };
        } };
        let exact = false;
        try { render(h('div', null, children)); } catch (error) { exact = error === marker; }
        return [exact, log];
      } },
    { name: 'SSR iteration failure renders no partial children',
      expected: [true, ['next:0', 'next:1']],
      run() {
        const log = [], marker = {};
        function Item() { log.push('render'); return h('span', null, 'partial'); }
        const children = { [Symbol.iterator]() { let index = 0; return {
          next() { log.push('next:' + index); if (index++ > 0) throw marker; return { value: h(Item), done: false }; },
          return() { log.push('return'); return { done: true }; }
        }; } };
        let exact = false;
        try { render(h('div', null, children)); } catch (error) { exact = error === marker; }
        return [exact, log];
      } },
    { name: 'SSR captures array length but reads later elements live',
      expected: '<div><i>first</i><b>changed</b></div>',
      run() {
        const children = [];
        function First() { children[1] = h('b', null, 'changed'); children.push(h('u', null, 'extra')); return h('i', null, 'first'); }
        children.push(h(First), h('b', null, 'before'));
        return render(h('div', null, children));
      } },
    { name: 'SSR omits unsupported primitive children',
      expected: '<div>tail</div>',
      run() { return render(h('div', null, [1n, Symbol('x'), function() {}, 'tail'])); } },
    { name: 'SSR preserves adjacent text positions across empty and nested children',
      expected: [
        'a<!-- -->b<!-- -->c', 'a<!-- -->b', 'a<!-- -->0<!-- -->0<!-- -->b',
        'plain', '', '0', 'a<!-- -->b<!-- -->c'
      ],
      run() {
        return [
          render(['a', ['b', ['c']]]),
          render(['a', null, undefined, false, true, '', [], 'b']),
          render(['a', 0, '', -0, 'b']),
          render('plain'), render(''), render(0),
          render(['a', new Set(['b', 'c'])])
        ];
      } },
    { name: 'SSR carries text boundaries through functions classes fragments and context',
      expected: '<main>a<!-- -->b<!-- -->c<!-- -->d<!-- -->e<!-- -->f<!-- -->g</main>',
      run() {
        function FunctionText(props) { return props.value; }
        class ClassText extends React.Component { render() { return this.props.value; } }
        const Scope = React.createContext('default');
        function ContextText() { return React.useContext(Scope); }
        const Wrapped = React.memo(React.forwardRef(props => props.value));
        return render(h('main', null, [
          'a', h(FunctionText, { value: 'b' }),
          h(React.Fragment, null, '', 'c', false),
          h(ClassText, { value: 'd' }),
          h(Scope.Provider, { value: 'e' }, h(ContextText)),
          h(Scope.Consumer, null, () => 'f'), h(Wrapped, { value: 'g' })
        ]));
      } },
    { name: 'SSR host and raw HTML boundaries separate surrounding text streams',
      expected: 'a<i></i>b<!-- -->c<br/>d<!-- -->e<div><b>raw</b>text</div>f<!-- -->g',
      run() {
        return render(['a', h('i'), 'b', 'c', h('br'), 'd', 'e',
          h('div', { dangerouslySetInnerHTML: { __html: '<b>raw</b>text' } }), 'f', 'g']);
      } },
    { name: 'SSR escapes each text node without losing its boundary',
      expected: '<div>&lt;&amp;<!-- -->&gt;&quot;&#x27;<!-- -->NaN<!-- -->Infinity</div>',
      run() { return render(h('div', null, ['<&', '>"' + "'", NaN, Infinity])); } },
    { name: 'SSR reads an own children getter once and in property order',
      expected: ['<div id="one">a<!-- -->b</div>', ['id', 'children']],
      run() {
        const seen = [], props = {};
        Object.defineProperty(props, 'id', { enumerable: true,
          get() { seen.push('id'); return 'one'; } });
        Object.defineProperty(props, 'children', { enumerable: true,
          get() {
            seen.push('children');
            if (seen.length !== 2) throw new Error('children read more than once');
            return ['a', 'b'];
          } });
        return [render(Object.assign({}, h('div'), { props })), seen];
      } },
    { name: 'SSR ignores inherited and nonenumerable host children',
      expected: ['<div></div>', '<div></div>', '<textarea></textarea>'],
      run() {
        const hidden = {};
        Object.defineProperty(hidden, 'children', { value: ['wrong', 'text'] });
        return [
          render(Object.assign({}, h('div'), { props: Object.create({ children: 'wrong' }) })),
          render(Object.assign({}, h('div'), { props: hidden })),
          render(Object.assign({}, h('textarea'), { props: Object.create({ children: 'wrong' }) }))
        ];
      } },
    { name: 'SSR reentrant renders have independent text-boundary state',
      expected: [
        'a<!-- -->&lt;b&gt;x&lt;!-- --&gt;y&lt;/b&gt;<!-- -->c',
        'a<!-- -->b<!-- -->c', 'a<!-- -->b'
      ],
      run() {
        function Nested() { return render(h('b', null, ['x', 'y'])); }
        function Recovery() {
          try { render({}); } catch (error) {}
          return 'b';
        }
        return [
          render(['a', h(Nested), 'c']),
          render(['a', h(Recovery), 'c']),
          render(['a', 'b'])
        ];
      } },
    { name: 'SSR text traversal observes later array reads after component rendering',
      expected: ['<div>a<!-- -->b<!-- -->changed</div>', ['render', 'get:1', 'get:2']],
      run() {
        const log = [], children = [];
        function First() {
          log.push('render');
          Object.defineProperty(children, 2, { configurable: true,
            get() { log.push('get:2'); return 'changed'; } });
          return 'a';
        }
        children.push(h(First), null, 'old');
        Object.defineProperty(children, 1, { get() { log.push('get:1'); return 'b'; } });
        return [render(h('div', null, children)), log];
      } },
    { name: 'SSR textarea emits one escaped value without text comments or value attributes',
      expected: [
        '<textarea>ab</textarea>', '<textarea>ab</textarea>', '<textarea>a,b</textarea>',
        '<textarea>false</textarea>', '<textarea>3</textarea>', '<textarea></textarea>',
        '<textarea></textarea>', '<textarea>default</textarea>', '<textarea>value</textarea>',
        '<textarea>&lt;&amp;&gt;</textarea>'
      ],
      run() {
        return [
          render(h('textarea', null, 'ab')), render(h('textarea', null, ['ab'])),
          render(h('textarea', null, [['a', 'b']])), render(h('textarea', null, false)),
          render(h('textarea', null, 3)), render(h('textarea', null, [null])),
          render(h('textarea')), render(h('textarea', { defaultValue: 'default' })),
          render(h('textarea', { value: 'value', defaultValue: 'default' })),
          render(h('textarea', { defaultValue: '<&>' }))
        ];
      } },
    { name: 'SSR textarea rejects multiple children and conflicting value sources',
      expected: [true, true, true, true, true, true],
      run() {
        const refused = element => { try { render(element); return false; } catch (error) { return true; } };
        return [
          refused(h('textarea', null, ['a', 'b'])),
          refused(h('textarea', null, ['', ''])),
          refused(h('textarea', { value: 'value' }, 'child')),
          refused(h('textarea', { defaultValue: 'default' }, 'child')),
          refused(h('textarea', { value: 0 }, '')),
          refused(h('textarea', { value: Symbol('value') }))
        ];
      } },
    { name: 'SSR textarea validation preserves getter order and skips raw HTML getters',
      expected: [true, ['children', 'defaultValue', 'value', 'id'], true, ['danger']],
      run() {
        const values = { children: 'child', defaultValue: 'default', value: 'value', id: 'id' };
        const seen = [], props = {};
        for (const name of Object.keys(values)) {
          Object.defineProperty(props, name, { enumerable: true,
            get() { seen.push(name); return values[name]; } });
        }
        let conflicting = false;
        try { render(Object.assign({}, h('textarea'), { props })); } catch (error) { conflicting = true; }
        const dangerLog = [], dangerousProps = {};
        Object.defineProperty(dangerousProps, 'dangerouslySetInnerHTML', { enumerable: true,
          get() { dangerLog.push('danger'); return {
            get __html() { dangerLog.push('html'); throw new Error('must not access raw HTML'); }
          }; } });
        Object.defineProperty(dangerousProps, 'children', { enumerable: true,
          get() { dangerLog.push('children'); return 'child'; } });
        let dangerous = false;
        try { render(Object.assign({}, h('textarea'), { props: dangerousProps })); } catch (error) { dangerous = true; }
        return [conflicting, seen, dangerous, dangerLog];
      } },
    { name: 'SSR textarea coerces with the default hint and preserves thrown values',
      expected: ['<textarea>coerced</textarea>', ['default'], true],
      run() {
        const hints = [], value = { [Symbol.toPrimitive](hint) { hints.push(hint); return 'coerced'; } };
        const html = render(h('textarea', { value }));
        const marker = {}, throwing = { toString() { throw marker; } };
        let exact = false;
        try { render(h('textarea', { value: throwing })); } catch (error) { exact = error === marker; }
        return [html, hints, exact];
      } },
    { name: 'SSR preserves textarea child coercion and initial newline distinctions',
      expected: [
        '<textarea>\n\nx</textarea>', '<textarea>\n\nx</textarea>',
        '<textarea>\n\nx</textarea>', '<textarea>\n\nx,y</textarea>',
        '<textarea>\n\nx</textarea>', '<textarea>\nx</textarea>',
        '<textarea>\nx</textarea>', '<textarea>\nx</textarea>',
        '<pre>\n\nx</pre>', '<listing>\n\nx</listing>',
        '<pre>\n\nraw</pre>', '<listing>\n\nraw</listing>',
        '<pre>\n<!-- -->x</pre>', '<TEXTAREA>a<!-- -->b</TEXTAREA>'
      ],
      run() {
        return [
          render(h('textarea', null, '\nx')),
          render(h('textarea', null, new String('\nx'))),
          render(h('textarea', null, { toString() { return '\nx'; } })),
          render(h('textarea', null, [['\nx', 'y']])),
          render(h('textarea', { defaultValue: '\nx' })),
          render(h('textarea', { value: { toString() { return '\nx'; } } })),
          render(h('textarea', { defaultValue: new String('\nx') })),
          render(h('textarea', { value: ['\nx'] })),
          render(h('pre', null, '\nx')), render(h('listing', null, '\nx')),
          render(h('pre', { dangerouslySetInnerHTML: { __html: '\nraw' } })),
          render(h('listing', { dangerouslySetInnerHTML: { __html: '\nraw' } })),
          render(h('pre', null, ['\n', 'x'])), render(h('TEXTAREA', null, ['a', 'b']))
        ];
      } }
  ];
}
module.exports = { fixtures, renderFixtures };

async function runTests() {
  const assert = require('node:assert/strict'), { test } = require('node:test');
  const fs = require('node:fs'), path = require('node:path');
  const file = process.env.REACT_SSR_SOURCE || path.join(__dirname, '../../crates/franken-engine/src/react_client_build.rs');
  const rust = fs.readFileSync(file, 'utf8'), marker = 'const SSR_JSX_RUNTIME_SOURCE: &str = r#"';
  assert.equal(rust.split(marker).length, 2, 'one exact embedded SSR runtime');
  const source = rust.split(marker)[1].split('"#;')[0];
  // Load the actual module, including its exports, unchanged.
  const { default: candidate } = await import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
  const lanes = [['candidate', candidate, element => JSON.parse(candidate.__frankenRenderSsrEntry({ default: element })).html]];
  if (process.env.REACT_REFERENCE_ROOT) {
    assert.equal(process.env.NODE_ENV, 'production', 'the React 18.3.1 oracle requires NODE_ENV=production');
    const reference = require(path.join(process.env.REACT_REFERENCE_ROOT, 'react'));
    const server = require(path.join(process.env.REACT_REFERENCE_ROOT, 'react-dom/server'));
    assert.equal(reference.version, '18.3.1');
    assert.equal(server.version, '18.3.1');
    lanes.push(['react-18.3.1', reference, element => server.renderToString(element)]);
    test('useId matches React across variable-width forks and repeated base-32 spills', () => {
      function tree(React, seed) {
        const h = React.createElement;
        function Leaf() { return h('i', { id: React.useId() }, React.useId()); }
        function Branch(props) { return h('aside', { id: React.useId() }, props.children); }
        let node = h(Leaf);
        for (let depth = 0; depth < 32; depth++) {
          seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
          const children = Array((seed >>> 8) % 33 + 1).fill(null);
          children[seed % children.length] = node;
          node = seed & 1 ? children : h(Branch, null, children);
        }
        return node;
      }
      for (let seed = 0; seed < 256; seed++) {
        const expected = server.renderToString(tree(reference, seed));
        const actual = JSON.parse(candidate.__frankenRenderSsrEntry({ default: tree(candidate, seed) }));
        assert.equal(actual.html, expected, 'tree seed ' + seed);
      }
    });
  }
  for (const [name, react, render] of lanes) {
    for (const fixture of fixtures(react).concat(renderFixtures(react, render))) {
      test(name + ': ' + fixture.name, () => assert.deepEqual(fixture.run(), fixture.expected));
    }
  }
  test('candidate: cyclic children fail at the bounded traversal limit', () => {
    const children = []; children.push(children);
    assert.throws(() => candidate.Children.count(children), {
      name: 'RangeError', message: 'React.Children traversal exceeded maximum depth'
    });
  });
}

if (typeof require === 'function' && require.main === module) {
  runTests().catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
}
