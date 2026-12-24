// `Error.stackTraceLimit`, `Error.captureStackTrace(target, function)` and
// `Error.prepareStackTrace(error, callSites)`: packages use them to find out
// who called them. Rows avoid what differs by design: the frames below this
// file, and how a stack's text names methods and unnamed functions.
const show = (label, f) => {
  try {
    console.log(label, '|', f())
  } catch (e) {
    console.log(label, '| THROWS', e && e.name, e && e.message)
  }
}
const base = (text) => String(text).replace(/\(.*\//, '(').replace(/^\/.*\//, '')
const place = (s) => [s.getFunctionName(), base(s.getFileName()), s.getLineNumber(), s.getColumnNumber()].join(':')
const frame = (stack, i) => base(stack.split('\n')[i].trim())
const count = (stack) => stack.split('\n').length - 1
const deep = (n, f) => (n ? [deep(n - 1, f)][0] : f())

// Call sites, the way `depd` and `callsites` ask for them.
function sites(ctor) {
  const old = Error.prepareStackTrace
  Error.prepareStackTrace = (o, s) => s
  const o = {}
  Error.captureStackTrace(o, ctor)
  const s = o.stack
  Error.prepareStackTrace = old
  return s
}
function outer() { return inner() }
function inner() { return sites() }
function below() { return sites(below) }
function above() { return below() }
show('call sites, newest first', () => outer().slice(0, 4).map(place).join(' '))
show('call sites below a function', () => above().slice(0, 2).map(place).join(' '))
const one = outer()[0]
show('a list', () => Array.isArray(outer()))
show('class of a call site', () => one.constructor.name + Object.prototype.toString.call(one) + Reflect.ownKeys(one).length)
for (const name of ['isEval', 'isNative', 'isConstructor', 'isToplevel', 'isAsync', 'isPromiseAll', 'getPromiseIndex', 'getEvalOrigin', 'getTypeName', 'getMethodName']) {
  show(name, () => typeof one[name]() + ' ' + one[name]())
}
show('getScriptNameOrSourceURL', () => one.getScriptNameOrSourceURL() === one.getFileName())
show('call site as text', () => base(one))
show('call site printed', () => require('util').inspect(one))
show('member of a call site', () => JSON.stringify(Object.getOwnPropertyDescriptor(Object.getPrototypeOf(one), 'getFileName')))
show('member on another object', () => one.getFileName.call({}))
class A {
  constructor() { this.s = sites() }
  m() { return sites() }
  static st() { return sites() }
}
class B extends A {}
const told = (s) => [base(s), s.isToplevel(), s.isConstructor(), s.getFunctionName(), s.getTypeName(), s.getMethodName()].join(' ')
show('constructor', () => told(new A().s[1]))
show('method', () => told(new A().m()[1]))
show('inherited method', () => told(new B().m()[1]))
show('static method', () => told(A.st()[1]))
show('inherited static method', () => told(B.st()[1]))
show('method of a literal', () => told({ go() { return sites() } }.go()[1]))
show('method without a prototype', () => told(Object.assign(Object.create(null), { go() { return sites() } }).go()[1]))
show('outside of a named function', () => told(sites()[1]))

// What the hook is called with, and when.
Error.prepareStackTrace = function (e, s) {
  return ['P', e.name, e.message, s.length > 1, this === Error, arguments.length].join(':')
}
show('hook on new Error', () => new Error('m').stack)
show('hook on TypeError', () => new TypeError('m').stack)
show('hook on an engine error', () => { try { null.x } catch (e) { return e.stack } })
show('hook on a subclass', () => {
  class E2 extends Error { constructor(m) { super(m); this.name = 'E2' } }
  return new E2('q').stack
})
show('hook on an inherited one', () => {
  class E2 extends Error {}
  E2.prepareStackTrace = () => 'mine'
  return new E2('q').stack
})
show('hook on a plain object', () => { const o = { name: 'N', message: 'M' }; Error.captureStackTrace(o); return o.stack })
show('stack is an accessor', () => {
  const d = Object.getOwnPropertyDescriptor(new Error('m'), 'stack')
  return [Object.keys(d).join(), d.enumerable, d.configurable, JSON.stringify([d.get.name, d.get.length, d.set.name, d.set.length])].join(' ')
})
let calls = []
const counted = (f) => { calls = []; const result = f(); return result + ' ' + calls.join() }
const hook = (e) => { calls.push(e.message); return { of: e.message } }
Error.prepareStackTrace = hook
show('never read', () => counted(() => new Error('x').message))
show('read twice', () => counted(() => { const e = new Error('x'); return e.stack === e.stack }))
show('read through an heir', () => counted(() => { const e = new Error('x'); const o = Object.create(e); return [typeof o.stack, typeof e.stack, Object.hasOwn(o, 'stack')] }))
show('assigned before a read', () => counted(() => { const e = new Error('x'); e.stack = 'mine'; return e.stack + Object.keys(e).length }))
show('assigned after a read', () => counted(() => { const e = new Error('x'); e.stack; e.stack = 'mine'; return e.stack }))
show('assigned to an heir', () => counted(() => { const e = new Error('x'); const o = Object.create(e); o.stack = 'o'; return [o.stack, e.stack, Object.hasOwn(o, 'stack')] }))
show('redefined', () => counted(() => { const e = new Error('x'); Object.defineProperty(e, 'stack', { value: 5 }); return e.stack }))
show('deleted', () => counted(() => { const e = new Error('x'); delete e.stack; return e.stack }))
show('frozen', () => counted(() => { const e = Object.freeze(new Error('x')); return e.stack === e.stack }))
show('own names', () => counted(() => Object.getOwnPropertyNames(new Error('x'))))
show('not enumerable', () => counted(() => JSON.stringify({ ...new Error('x') })))
show('captured twice', () => counted(() => { const o = { message: 'x' }; Error.captureStackTrace(o); o.stack; Error.captureStackTrace(o); return typeof o.stack }))
show('changed before the read', () => counted(() => {
  const e = new Error('x')
  Error.prepareStackTrace = () => 'second'
  const stack = e.stack
  Error.prepareStackTrace = hook
  return stack
}))
show('removed before the read', () => counted(() => {
  const e = new Error('x')
  Error.prepareStackTrace = undefined
  const stack = e.stack
  Error.prepareStackTrace = hook
  return frame(stack, 0)
}))
Error.prepareStackTrace = () => { throw new RangeError('hook') }
show('throwing hook', () => new Error('x').stack)
show('throwing hook, never read', () => new Error('x').message)
Error.prepareStackTrace = () => typeof new Error('in').stack + ' ' + frame(new Error('in').stack, 0)
show('errors inside of a hook', () => new Error('x').stack)
Error.prepareStackTrace = (e) => 'HOOK ' + e.message + '\n    at nowhere'
show('printed', () => require('util').inspect(new Error('p')))
show('printed inside of an object', () => require('util').inspect({ e: new Error('p') }))
show('call sites in the text', () => {
  Error.prepareStackTrace = (e, s) => s.slice(0, 2).map((site) => 'at ' + base(site)).join(';')
  function f() { return new Error('x') }
  function g() { return f() }
  return g().stack
})
Error.prepareStackTrace = 5
show('hook that is no function', () => frame(new Error('x').stack, 0))
delete Error.prepareStackTrace
show('no hook', () => 'prepareStackTrace' in Error)

// The number of frames.
show('limit', () => JSON.stringify(Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit')))
show('frames by default', () => deep(20, () => count(new Error('x').stack)))
for (const limit of [0, 1, 2.9, 15, -1, NaN]) {
  Error.stackTraceLimit = limit
  show('frames at a limit of ' + limit, () => deep(20, () => count(new Error('x').stack)))
  show('call sites at a limit of ' + limit, () => deep(20, () => sites().length))
}
Error.stackTraceLimit = Infinity
show('frames without a limit', () => deep(30, () => count(new Error('x').stack) > 30))
for (const limit of [undefined, '3', null]) {
  Error.stackTraceLimit = limit
  show('stack at a limit of ' + typeof limit, () => {
    const e = new Error('x')
    return Object.getOwnPropertyNames(e).join() + ' ' + e.stack
  })
}
delete Error.stackTraceLimit
show('stack without the property', () => new Error('x').stack)
Error.stackTraceLimit = 10

// Where a stack starts.
class Base extends Error {
  constructor(m) { super(m); this.name = this.constructor.name; Error.captureStackTrace(this, this.constructor) }
}
class Own extends Base { constructor(m) { super(m) } }
class Default extends Base {}
class Further extends Default {}
function make(C) { return new C('x') }
for (const C of [Base, Own, Default, Further]) {
  show('error class ' + C.name, () => frame(make(C).stack, 0) + ' ' + frame(make(C).stack, 1))
}
function Old(m) { this.message = m; Error.captureStackTrace(this, Old) }
Old.prototype = Object.create(Error.prototype)
Old.prototype.name = 'Old'
show('error function', () => frame(make(Old).stack, 0) + ' ' + frame(make(Old).stack, 1))
show('below a method', () => {
  const o = { m() { const e = {}; Error.captureStackTrace(e, o.m); return e.stack } }
  function call() { return o.m() }
  return frame(call(), 1)
})
show('below the newest call', () => {
  function f(n) { if (n) return f(n - 1); const o = {}; Error.captureStackTrace(o, f); return o.stack }
  return frame(f(3), 1)
})
show('below a function that is not running', () => { const o = {}; Error.captureStackTrace(o, () => 1); return JSON.stringify(o.stack) })
show('below a value', () => { function f() { const o = {}; Error.captureStackTrace(o, 5); return frame(o.stack, 1) } return f() })
show('below a bound function', () => {
  function f() { const o = {}; Error.captureStackTrace(o, bound); return frame(o.stack, 1) }
  const bound = f.bind(null)
  return bound()
})
show('frozen target', () => { Error.captureStackTrace(Object.freeze({})) })
show('sealed target with a stack', () => { const o = Object.seal({ stack: 1 }); Error.captureStackTrace(o); return typeof o.stack })
show('list as target', () => { const a = []; Error.captureStackTrace(a); return Object.keys(a).length + typeof a.stack })
