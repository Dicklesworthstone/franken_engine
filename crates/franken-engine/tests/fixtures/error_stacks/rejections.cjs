// What a promise is rejected with when the engine itself throws inside a job:
// the same Error object that `try`/`catch` would get, and its place. V8 also
// names the receiver of a method and the awaiting callers; not compared here.
'use strict';
const o = {};
const jobs = [];
const place = (e) => e.stack.split('\n').slice(1).map((line) => line.trim())
  .filter((line) => /rejections\.cjs/.test(line) && !line.startsWith('at async '))
  .map((line) => line.replace('at Object.', 'at ').replace(' [as then]', ''))
  .map((line) => line.replace(/\/.*\/(rejections\.cjs)/, '$1')).slice(0, 2).join(' | ');
const row = (name, promise) => jobs.push(promise.then(
  () => [name, 'fulfilled'],
  (e) => [name, typeof e, e instanceof Error, e.name, e.constructor === globalThis[e.name], e.message, place(e)],
));
const after = Promise.resolve(1);
row('method', after.then(function first() { o.f(); }));
row('deeper', after.then(function first() { second(); function second() { o.deep(); } }));
row('null', after.then(function first() { null.x; }));
row('const', after.then(function first() { const c = 1; c = 2; }));
row('new', after.then(function first() { new o.K(); }));
row('bigint', after.then(function first() { return 1n + 1; }));
row('symbol', after.then(function first() { return Symbol() + ''; }));
row('in', after.then(function first() { return 'x' in 1; }));
row('repeat', after.then(function first() { return 'x'.repeat(-1); }));
row('iterate', after.then(function first() { for (const x of 5); }));
row('dead zone', after.then(function first() { x; let x = 1; }));
row('unknown name', after.then(function first() { return nowhere; }));
row('json', after.then(function first() { JSON.parse('{'); }));
row('rethrown', after.then(function first() { try { o.f(); } catch (e) { throw e; } }));
row('in a callback', after.then(function first() { [1].forEach(function each() { o.each(); }); }));
row('second argument', Promise.reject(0).then(null, function first() { o.f(); }));
row('catch', Promise.reject(0).catch(function first() { o.f(); }));
row('finally', after.finally(function first() { o.f(); }));
row('executor', new Promise(function first() { o.f(); }));
row('thenable', Promise.resolve({ then: function first() { o.f(); } }));
row('async', (async function first() { o.f(); })());
row('async, later', (async function first() { await 1; o.f(); })());
row('await of a reaction', (async () => { await after.then(function first() { o.f(); }); })());
row('own error', after.then(function first() { throw new TypeError('own'); }));
row('all', Promise.all([1, after.then(function first() { o.f(); })]));
try { [1].forEach(function each() { o.f(); }); } catch (e) { console.log('forEach', e.message, place(e)); }
try { [2, 1].sort(function order() { null.x; }); } catch (e) { console.log('sort', e.message, place(e)); }
try { 'a'.replace('a', function text() { o.f(); }); } catch (e) { console.log('replace', e.message, place(e)); }
try { JSON.stringify({ toJSON() { o.f(); } }); } catch (e) { console.log('toJSON', e.message, place(e)); }
try { `${{ toString() { o.f(); } }}`; } catch (e) { console.log('toString', e.message, place(e)); }
Promise.all(jobs).then((rows) => {
  for (const line of rows) console.log(line.join(' ; '));
  Error.stackTraceLimit = 1;
  return after.then(function first() { second(); function second() { o.f(); } });
}).catch((e) => {
  console.log('limit', e.stack.split('\n').length, place(e));
  let frames;
  Error.prepareStackTrace = (error, sites) => { frames = sites; return 'hook'; };
  return after.then(function first() { o.f(); }).catch((error) => {
    console.log('hook', error.stack, frames[0].getFunctionName(), frames[0].getLineNumber() > 0);
    class Box { open() { o.f(); } }
    return after.then(function first() { new Box().open(); });
  }).catch((error) => {
    console.log('method', error.stack, frames[0].getTypeName(), frames[0].getMethodName(), frames[0].isToplevel());
  });
});
