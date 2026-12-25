(function () {
  'use strict';
  // Engine-owned `module` module (bd-9qapu). It lists the core modules and
  // names the folders that a package may be in. Files are loaded only by the
  // engine's own loader, which a program cannot replace: a method that would
  // compile text, load a file by another way or put a hook in between throws.
  const { createRequire, builtinModules, prefixOnly } = __franken_core_dependency('module');
  const { dirname, resolve } = __franken_core_dependency('path');
  const known = new Set(builtinModules);
  for (const name of prefixOnly) known.add(`node:${name}`);
  function unavailable(name) {
    const error = new TypeError(`The feature module.${name} is unavailable in this engine`);
    error.code = 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM';
    return error;
  }
  function isBuiltin(id) {
    if (known.has(id)) return true;
    return typeof id === 'string' && id.startsWith('node:') && known.has(id.slice(5));
  }
  // The objects that the loader gives to CommonJS files are not made here, so
  // they are no instances of this class.
  function Module(id = '', parent) {
    this.id = id;
    this.path = dirname(id);
    this.exports = {};
    if (parent && parent.children) parent.children.push(this);
    this.filename = null;
    this.loaded = false;
    this.children = [];
  }
  Module.prototype.load = function (filename) { throw unavailable('Module.prototype.load'); };
  Module.prototype.require = function (id) { throw unavailable('Module.prototype.require'); };
  Module.prototype._compile = function (content, filename, format) {
    throw unavailable('Module.prototype._compile');
  };
  const wrapper = [
    '(function (exports, require, module, __filename, __dirname) { ',
    '\n});',
  ];
  Module._cache = { __proto__: null };
  Module._pathCache = { __proto__: null };
  Module._extensions = {
    __proto__: null,
    '.js': function (module, filename) { throw unavailable("_extensions['.js']"); },
    '.json': function (module, filename) { throw unavailable("_extensions['.json']"); },
    '.node': function (module, filename) { throw unavailable("_extensions['.node']"); },
  };
  Module.globalPaths = [];
  Module.wrapper = wrapper;
  Module.wrap = function wrap(script) { return Module.wrapper[0] + script + Module.wrapper[1]; };
  Module.isBuiltin = isBuiltin;
  Module._nodeModulePaths = function (from) {
    const parts = resolve(from).split('/').filter((part) => part !== '');
    const paths = [];
    for (let count = parts.length; count > 0; count--) {
      if (parts[count - 1] === 'node_modules') continue;
      paths.push(`/${parts.slice(0, count).join('/')}/node_modules`);
    }
    paths.push('/node_modules');
    return paths;
  };
  Module._load = function (request, parent, isMain) { throw unavailable('_load'); };
  Module._resolveFilename = function (request, parent, isMain, options) {
    if (isBuiltin(request)) return request;
    throw unavailable('_resolveFilename');
  };
  Module.createRequire = createRequire;
  Module.syncBuiltinESMExports = function syncBuiltinESMExports() {
    throw unavailable('syncBuiltinESMExports');
  };
  Module.Module = Module;
  Module.registerHooks = function registerHooks(hooks) { throw unavailable('registerHooks'); };
  Module.builtinModules = Object.freeze(builtinModules);
  Module.register = function register(specifier, parentURL = undefined, options) {
    throw unavailable('register');
  };
  // Nothing is compiled ahead, and no source map is read.
  const compileCacheStatus = { __proto__: null, FAILED: 0, ENABLED: 1, ALREADY_ENABLED: 2, DISABLED: 3 };
  Module.constants = Object.freeze({
    __proto__: null, compileCacheStatus: Object.freeze(compileCacheStatus),
  });
  Module.enableCompileCache = function enableCompileCache(options) {
    return { status: compileCacheStatus.FAILED, message: 'This engine has no compile cache' };
  };
  Module.findPackageJSON = function findPackageJSON(specifier, base = undefined) {
    throw unavailable('findPackageJSON');
  };
  Module.flushCompileCache = function flushCompileCache() {};
  Module.getCompileCacheDir = function getCompileCacheDir() {};
  Module.findSourceMap = function findSourceMap(sourceURL) {};
  return Module;
})()
