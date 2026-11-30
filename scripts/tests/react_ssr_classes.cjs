'use strict';
// Differential checks for the exact engine-owned SSR JavaScript. This is a
// host-language oracle suite, not native Rust interpreter or browser DOM proof.
// Install react@18.3.1 and react-dom@18.3.1 into an external test directory, then:
// NODE_ENV=production REACT_REFERENCE_ROOT=/path/to/node_modules node scripts/tests/react_ssr_classes.cjs
// FRANKEN_REACT_SOURCE can select another react_client_build.rs for comparison.
const fixtures = [
  {
    name: "roots",
    setup: `
const h = React.createElement;
class Page extends React.PureComponent {
  constructor(props, context) {
    super(props, context);
    this.state = { value: props.start };
    this.setState({ value: 99 });
  }
  render() {
    return h("b", null, [this.props.label, this.state.value,
      this instanceof React.Component, this instanceof React.PureComponent].join(":"));
  }
}
Page.defaultProps = { label: "class", start: 4 };
`,
    entry: `Page`,
    expected: "<b>class:4:true:true</b>",
  },
  {
    name: "mount",
    setup: `
const h = React.createElement;
const trace = [];
class Page extends React.Component {
  constructor(props, context) {
    super(props, context);
    this.state = { value: 1, retained: "keep" };
    this.setState({ value: 99 });
    trace.push("ctor");
  }
  componentWillMount() {
    trace.push("mount:" + this.state.value);
    this.setState({ value: 2 }, () => { throw new Error("server callback ran"); });
    this.setState(function(state, props, context) {
      trace.push("update:" + state.value + ":" + (props === this.props) + ":" +
        (context === this.context) + ":" + arguments.length);
      this.setState({ value: 99 });
      return { value: state.value + 3 };
    });
    this.forceUpdate(() => { throw new Error("server force callback ran"); });
  }
  UNSAFE_componentWillMount() {
    trace.push("unsafe:" + this.state.value);
    this.setState(state => ({ value: state.value * 2 }));
  }
  shouldComponentUpdate() { throw new Error("server update check ran"); }
  componentDidMount() { throw new Error("server did-mount ran"); }
  componentDidUpdate() { throw new Error("server did-update ran"); }
  componentWillUnmount() { throw new Error("server unmount ran"); }
  render() {
    this.setState(() => { throw new Error("render update ran"); });
    this.forceUpdate(() => { throw new Error("render force callback ran"); });
    trace.push("render:" + this.state.value);
    return h("output", { ref: () => { throw new Error("server ref ran"); } },
      this.state.value + ":" + this.state.retained + "|" + trace.join(","));
  }
}
`,
    entry: `h(Page, { ref: () => { throw new Error('server class ref ran'); } })`,
    expected: "<output>10:keep|ctor,mount:1,unsafe:1,update:2:true:true:3,render:10</output>",
  },
  {
    name: "lifecycles",
    setup: `
const h = React.createElement;
class Assigned extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 1 }; }
  componentWillMount() {
    this.setState({ value: 2 });
    this.state = { value: 10 };
    this.setState(state => ({ value: state.value + 1 }));
  }
  UNSAFE_componentWillMount() { this.setState({ value: 20 }); }
  render() { return h("b", null, this.state.value); }
}
class Derived extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 1, retained: true }; }
  static getDerivedStateFromProps(props, state) {
    if (this !== undefined || arguments.length !== 2 || state.value !== 1) {
      throw new Error("derived state invocation mismatch");
    }
    return { value: props.value + 1 };
  }
  componentWillMount() { throw new Error("derived mount ran"); }
  UNSAFE_componentWillMount() { throw new Error("derived unsafe mount ran"); }
  render() { return h("b", null, this.state.value + ":" + this.state.retained); }
}
class Snapshot extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 1 }; }
  getSnapshotBeforeUpdate() { throw new Error("server snapshot ran"); }
  componentWillMount() { throw new Error("snapshot mount ran"); }
  UNSAFE_componentWillMount() { throw new Error("snapshot unsafe mount ran"); }
  render() { return h("b", null, this.state.value); }
}
`,
    entry: `h("main", null, h(Assigned), h(Derived, { value: 4 }), h(Snapshot))`,
    expected: "<main><b>10</b><b>5:true</b><b>1</b></main>",
  },
  {
    name: "contexts",
    setup: `
const h = React.createElement;
const Theme = React.createContext("base");
const validate = () => null;
class LegacyProvider extends React.Component {
  getChildContext() { return { color: this.props.color }; }
  render() { return this.props.children; }
}
LegacyProvider.childContextTypes = { color: validate };
class Read extends React.Component {
  constructor(props, context) {
    super(props, context);
    this.state = { initial: context };
  }
  componentWillMount() {
    this.setState(function(state, props, context) { return { color: context.color }; });
  }
  render() {
    return h("b", null, [this.state.initial, this.context, String(this.state.color)].join(":"));
  }
}
Read.contextType = Theme;
Read.contextTypes = { color: validate };
function LegacyRead(props, context) {
  const [value] = React.useState(context.color);
  return h("i", null, value);
}
LegacyRead.contextTypes = { color: validate };
`,
    entry: `h("main", null,
  h(LegacyProvider, { color: "outer" },
    h(Theme.Provider, { value: "scoped" },
      h(Read), h(LegacyProvider, { color: "inner" }, h(Read)), h(LegacyRead))),
  h(Read))`,
    expected: "<main><b>scoped:scoped:outer</b><b>scoped:scoped:inner</b><i>outer</i><b>base:base:undefined</b></main>",
  },
  {
    name: "base_api",
    setup: `
const h = React.createElement;
const events = [];
const custom = {
  enqueueSetState(instance, update, callback, name) {
    events.push(name + ":" + (instance === injected) + ":" + (update === patch) + ":" + (callback === done));
  },
  enqueueForceUpdate(instance, callback, name) {
    events.push(name + ":" + (instance === injected) + ":" + (callback === done));
  }
};
const patch = { value: 3 };
function done() { throw new Error("unmounted callback ran"); }
const injected = new React.Component({}, {}, custom);
injected.setState(patch, done);
injected.forceUpdate(done);
const plain = new React.Component({});
plain.setState(null);
plain.setState(undefined);
let invalid = false;
try { plain.setState(3); } catch (error) { invalid = true; }
function Transpiled(props, context) {
  React.Component.call(this, props, context);
  this.state = { value: props.value };
}
Transpiled.prototype = Object.create(React.Component.prototype);
Transpiled.prototype.constructor = Transpiled;
Transpiled.prototype.render = function() {
  return h("b", null, this.state.value + ":" + invalid + "|" + events.join(","));
};
`,
    entry: `h(Transpiled, { value: 7 })`,
    expected: "<b>7:true|setState:true:true:true,forceUpdate:true:true</b>",
  },
  {
    name: "cleanup",
    setup: `
const h = React.createElement;
const render = React.__frankenRenderSsrEntry;
const Theme = React.createContext("base");
const validate = () => null;
const failure = new Error("child failed");
let saved;
let lateUpdate = false;
class LegacyProvider extends React.Component {
  getChildContext() { return { color: "leaked" }; }
  render() { return this.props.children; }
}
LegacyProvider.childContextTypes = { color: validate };
class Boundary extends React.Component {
  static getDerivedStateFromError() { throw new Error("server boundary derived state ran"); }
  componentDidCatch() { throw new Error("server error boundary ran"); }
  render() { return this.props.children; }
}
class Boom extends React.Component {
  constructor(props, context) { super(props, context); saved = this; this.state = { value: 1 }; }
  componentWillMount() { this.setState({ value: 2 }); }
  render() { throw failure; }
}
let caught = false;
try {
  render({ default: h(Theme.Provider, { value: "leaked" },
    h(LegacyProvider, null, h(Boundary, null, h(Boom)))) });
} catch (error) { caught = error === failure; }
saved.setState(() => { lateUpdate = true; return { value: 99 }; });
let invalidHook = false;
try { React.useState(0); } catch (error) { invalidHook = true; }
class Good extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 7 }; }
  render() { return h("b", null, this.context + ":" + this.state.value); }
}
Good.contextType = Theme;
function LegacyRead(props, context) { return h("i", null, String(context.color)); }
LegacyRead.contextTypes = { color: validate };
const recovered = JSON.parse(render({ default: h("main", null, h(Good), h(LegacyRead)) })).html;
`,
    entry: `h("output", null, [caught, invalidHook, !lateUpdate, saved.state.value === 2, recovered === "<main><b>base:7</b><i>undefined</i></main>"].join("|"))`,
    expected: "<output>true|true|true|true|true</output>",
  }
];


function verifyClassSsr(React, server, source) {
  if (React.version !== '18.3.1' || server.version !== '18.3.1') {
    throw new Error('This oracle is pinned to React and ReactDOMServer 18.3.1');
  }
  const marker = 'const SSR_JSX_RUNTIME_SOURCE: &str = r#"';
  const start = source.indexOf(marker);
  if (start < 0) throw new Error('Missing production SSR runtime');
  const end = source.indexOf('"#;', start + marker.length);
  if (end < 0) throw new Error('Missing production SSR runtime terminator');
  const body = source.slice(start + marker.length, end)
    .replace(/^export (const|function|class) /gm, '$1 ')
    .replace(/^export default \{/m, 'return {');
  const runtime = () => Function('"use strict";\n' + body)();
  const results = [];
  function check(name, kind, run) {
    try { run(); results.push({ name, kind, passed: true }); }
    catch (error) { results.push({ name, kind, passed: false, error: String(error.stack || error) }); }
  }
  function equal(actual, expected) {
    if (actual !== expected) {
      throw new Error('Expected ' + JSON.stringify(expected) + ', received ' + JSON.stringify(actual));
    }
  }
  function failure(run) {
    try { run(); } catch (error) { return error; }
    throw new Error('Expected execution to throw');
  }
  function referenceRender(namespace) {
    let value = namespace.default !== undefined ? namespace.default :
      namespace.render !== undefined ? namespace.render : namespace.App;
    if (typeof value === 'function' || (value && typeof value === 'object' &&
        (value.$$typeof === Symbol.for('react.memo') || value.$$typeof === Symbol.for('react.forward_ref')))) {
      value = React.createElement(value, {});
    }
    return JSON.stringify({ html: server.renderToString(value) });
  }
  const reference = Object.assign({}, React, { __frankenRenderSsrEntry: referenceRender });
  function fixtureResult(implementation, fixture, entry, rootKind) {
    const value = Function('React', '"use strict";\n' + fixture.setup + '\nreturn ' + entry + ';')(implementation);
    const namespace = rootKind === 'named_render' ? { render: value } :
      rootKind === 'named_app' ? { App: value } : { default: value };
    return JSON.parse(implementation.__frankenRenderSsrEntry(namespace));
  }
  for (const fixture of fixtures) {
    check(fixture.name, 'html_differential', () => {
      equal(fixtureResult(reference, fixture, fixture.entry).html, fixture.expected);
      equal(fixtureResult(runtime(), fixture, fixture.entry).html, fixture.expected);
    });
  }
  for (const [entry, rootKind] of [
    ['Page', 'named_render'], ['Page', 'named_app'],
    ['h(Page)', 'element'], ['React.memo(Page)', 'function_component'],
  ]) {
    check('class root ' + rootKind + ' ' + entry, 'html_differential', () => {
      const fixture = fixtures[0];
      const candidate = fixtureResult(runtime(), fixture, entry, rootKind);
      equal(candidate.html, fixtureResult(reference, fixture, entry, rootKind).html);
      equal(candidate.html, fixture.expected);
      equal(candidate.root_kind, rootKind);
    });
  }
  for (const method of [
    'constructor(props, context) { super(props, context); React.useState(0); } render() { return null; }',
    'componentWillMount() { React.useState(0); } render() { return null; }',
    'render() { React.useState(0); return null; }',
  ]) {
    check('class hook rejection ' + method.split('(')[0], 'rejection_differential', () => {
      const fixture = { setup: 'class Bad extends React.Component { ' + method + ' }', entry: 'Bad' };
      equal(failure(() => fixtureResult(reference, fixture, fixture.entry)).name, 'Error');
      const error = failure(() => fixtureResult(runtime(), fixture, fixture.entry));
      equal(error.name, 'Error');
      equal(error.message.includes('Invalid hook call'), true);
    });
  }
  check('undeclared legacy context', 'rejection_differential', () => {
    const fixture = {
      setup: 'class Bad extends React.Component { getChildContext() { return { wrong: 1 }; } render() { return null; } } Bad.childContextTypes = { declared: () => null };',
      entry: 'Bad',
    };
    equal(failure(() => fixtureResult(reference, fixture, fixture.entry)).name, 'Error');
    const error = failure(() => fixtureResult(runtime(), fixture, fixture.entry));
    equal(error.name, 'Error');
    equal(error.message.includes('undeclared context key wrong'), true);
  });
  check('class render depth budget', 'engine_bound', () => {
    const fixture = {
      setup: 'class Recursive extends React.Component { render() { return React.createElement(Recursive); } }',
      entry: 'Recursive',
    };
    const error = failure(() => fixtureResult(runtime(), fixture, fixture.entry));
    equal(error.name, 'RangeError');
    equal(error.message.includes('maximum element depth'), true);
  });
  const templates = Array.from(source.matchAll(/r#"(export function hydrateApplication\(doc\) \{[\s\S]*?)"#/g),
    match => match[1].replace(/^export function /gm, 'function '));
  equal(templates.length, 2);
  for (const rootKind of ['function_component', 'named_render', 'named_app']) {
    for (let mode = 0; mode < templates.length; mode++) {
      check('class hydration ' + rootKind + (mode === 0 ? ' factory' : ' refusal'), 'hydration_template', () => {
        let constructors = 0;
        class Selected extends React.Component {
          constructor(props, context) { super(props, context); constructors += 1; }
          render() { return null; }
        }
        const entry = rootKind === 'named_render' ? { render: Selected, App: () => null } :
          rootKind === 'named_app' ? { App: Selected } : { default: Selected };
        const hydrate = Function('entry', 'React', 'SSR_ROOT_KIND', '"use strict";\n' +
          'const document = undefined;\n' +
          'function readHydrationPayload() { return { entry, container: {} }; }\n' +
          'const createElement = React.createElement;\n' +
          'function hydrateRoot(container, element) { return element; }\n' +
          templates[mode] + '\nreturn hydrateApplication({});');
        if (mode === 0) {
          const result = hydrate(entry, React, rootKind);
          equal(React.isValidElement(result), true);
          equal(result.type, Selected);
          equal(Object.keys(result.props).length, 0);
        } else {
          const error = failure(() => hydrate(entry, React, rootKind));
          equal(error.message.includes('Class component hydration requires'), true);
        }
        equal(constructors, 0);
      });
    }
  }
  return { cases: results.length, passed: results.filter(result => result.passed).length, results };
}

module.exports = { verifyClassSsr };
if (require.main === module) {
  if (process.env.NODE_ENV !== 'production') {
    throw new Error('The React 18.3.1 oracle requires NODE_ENV=production');
  }
  const fs = require('node:fs');
  const path = require('node:path');
  const referenceRoot = process.env.REACT_REFERENCE_ROOT;
  const loadReference = name => require(referenceRoot ? path.join(referenceRoot, name) : name);
  const React = loadReference('react');
  const server = loadReference('react-dom/server');
  const source = fs.readFileSync(process.env.FRANKEN_REACT_SOURCE ||
    path.join(__dirname, '../../crates/franken-engine/src/react_client_build.rs'), 'utf8');
  const report = verifyClassSsr(React, server, source);
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  if (report.passed !== report.cases) process.exitCode = 1;
}
