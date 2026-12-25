const vm = require('vm');
function t(label, f) {
  try { console.log(label, '->', f()); } catch (e) { console.log(label, '!!', e.name, e.code, e.message); }
}
t('members', () => Object.keys(vm).join());
t('lengths', () => Object.keys(vm).filter((name) => name !== 'constants').map((name) => vm[name].length).join());
t('script', () => Object.getOwnPropertyNames(vm.Script.prototype).sort().join());
t('constants', () => Object.entries(vm.constants).map(([name, value]) => `${name} ${String(value)}`).join());
t('constants stay', () => Object.isFrozen(vm.constants) && Object.getPrototypeOf(vm.constants) === null);
for (const value of [{}, [], function named() {}, globalThis, null, undefined, 1, 'a text longer than what is shown of it', true, 5n]) {
  t('isContext', () => vm.isContext(value));
}
