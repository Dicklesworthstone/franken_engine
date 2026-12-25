const Module = require('module');
function t(label, f) {
  try { console.log(label, '->', f()); } catch (e) { console.log(label, '!!', e.name, e.code, e.message); }
}
t('class', () => [typeof Module, Module.name, Module.length, Module === Module.Module, Module.prototype.constructor === Module]);
t('names', () => Module.builtinModules.join(' '));
t('list', () => [Array.isArray(Module.builtinModules), Object.isFrozen(Module.builtinModules)]);
for (const name of ['fs', 'node:fs', 'fs/promises', 'node:fs/promises', 'test', 'node:test', 'test/reporters',
  'node:test/reporters', 'sqlite', 'node:sqlite', 'sea', 'node:sea', 'sys', 'process', 'module', '_http_agent',
  '_stream_readable', 'node:_stream_readable', 'nope', 'node:nope', '', 'node:', 'node:node:fs', './fs', 'FS',
  'Node:fs', 'fs ', 'internal/util', 'constructor', 'node:__proto__', undefined, null, 5, {}, ['fs']]) {
  t(`isBuiltin ${typeof name} ${String(name)}`, () => Module.isBuiltin(name));
}
for (const from of ['/', '/a', '/a/b/', '/a/b/c.js', '/a/node_modules', '/a/node_modules/b', '/node_modules/x/node_modules/y',
  '/a/xnode_modules/b', '/a/node_modulesx/b', '/a/../b/./c', '//a//b', '/caf\u00e9/a b']) {
  t(`paths ${from}`, () => Module._nodeModulePaths(from).join(':'));
}
t('wrap', () => JSON.stringify(Module.wrap('x = 1;')));
t('wrapper', () => JSON.stringify(Module.wrapper));
t('extensions', () => Object.keys(Module._extensions).join());
t('no hooks', () => Object.getPrototypeOf(Module._extensions));
t('resolve', () => ['fs', 'node:test', 'path/posix'].map((name) => Module._resolveFilename(name)).join());
t('constants', () => JSON.stringify(Module.constants));
t('frozen', () => [Object.isFrozen(Module.constants), Object.isFrozen(Module.constants.compileCacheStatus)]);
t('source map', () => Module.findSourceMap('/a.js'));
t('cache folder', () => Module.getCompileCacheDir());
t('lengths', () => ['isBuiltin', '_nodeModulePaths', '_load', '_resolveFilename', 'createRequire', 'syncBuiltinESMExports',
  'registerHooks', 'register', 'enableCompileCache', 'findPackageJSON', 'flushCompileCache', 'getCompileCacheDir',
  'findSourceMap'].map((name) => `${name} ${Module[name].name} ${Module[name].length}`).join('; '));
t('instance', () => {
  const parent = new Module('/a/parent.js');
  const child = new Module('/a/b/child.js', parent);
  return [Object.keys(child).join(), child.id, child.path, child.filename, child.loaded, JSON.stringify(child.exports),
    parent.children[0] === child, child.children.length, child instanceof Module].join('|');
});
t('no id', () => { const m = new Module(); return [JSON.stringify(m.id), m.path].join(); });
t('own require', () => Module.createRequire(__filename)('fs') === require('fs'));
t('same function', () => Module.createRequire === require('node:module').createRequire);
