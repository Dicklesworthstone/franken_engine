(function () {
  'use strict';
  // Engine-owned `constants` module (bd-c7uks): Node's old name for the
  // numbers of `os`, `fs` and `crypto` in one frozen object.
  const load = (id) => __franken_core_dependency(id);
  const os = load('os').constants;
  const all = {};
  for (const group of [os.dlopen, os.errno, os.priority, os.signals,
    load('fs').constants, load('crypto').constants]) {
    for (const name of Object.keys(group)) all[name] = group[name];
  }
  return Object.freeze(all);
})()
