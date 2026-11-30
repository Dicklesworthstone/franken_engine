'use strict';
// Execute the exact engine-owned SSR JavaScript, not the Rust VM.
// Optional live oracle: REACT_REFERENCE_ROOT=/path/to/node_modules (React 18.3.1).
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
      run() { return render(h('div', null, [1n, Symbol('x'), function() {}, 'tail'])); } }
  ];
}
module.exports = { fixtures, renderFixtures };

if (typeof require === 'function' && require.main === module) {
  const assert = require('node:assert/strict'), { test } = require('node:test');
  const fs = require('node:fs'), path = require('node:path');
  const file = process.env.REACT_SSR_SOURCE || path.join(__dirname, '../../crates/franken-engine/src/react_client_build.rs');
  const rust = fs.readFileSync(file, 'utf8'), marker = 'const SSR_JSX_RUNTIME_SOURCE: &str = r#"';
  assert.equal(rust.split(marker).length, 2, 'one exact embedded SSR runtime');
  const source = rust.split(marker)[1].split('"#;')[0];
  const candidate = new Function('"use strict";\n' +
    source.replace(/^export (const|function|class) /gm, '$1 ').replace('export default {', 'return {'))();
  const lanes = [['candidate', candidate, element => JSON.parse(candidate.__frankenRenderSsrEntry({ default: element })).html]];
  if (process.env.REACT_REFERENCE_ROOT) {
    const reference = require(path.join(process.env.REACT_REFERENCE_ROOT, 'react'));
    const server = require(path.join(process.env.REACT_REFERENCE_ROOT, 'react-dom/server'));
    assert.equal(reference.version, '18.3.1');
    assert.equal(server.version, '18.3.1');
    lanes.push(['react-18.3.1', reference, element => server.renderToString(element)]);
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
