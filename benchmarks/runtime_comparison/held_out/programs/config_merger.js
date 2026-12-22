'use strict';

// Settings resolver for an editor plugin: merges default, user, workspace and
// folder settings, expands ${variables}, and reports where each value came from.

const isPlain = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

function merge(base, layer) {
  const result = { ...base };
  for (const [key, value] of Object.entries(layer)) {
    if (value === null) {
      delete result[key];
    } else if (key.endsWith('+')) {
      const target = key.slice(0, -1);
      result[target] = [...new Set([...(result[target] ?? []), ...value])];
    } else if (isPlain(value) && isPlain(result[key])) {
      result[key] = merge(result[key], value);
    } else {
      result[key] = value;
    }
  }
  return result;
}

function lookup(settings, path) {
  let at = settings;
  for (const part of path.split('.')) at = at?.[part];
  return at;
}

function expand(settings) {
  const active = new Set();
  const expandString = (text) => text.replace(/\$\{([\w.]+)(?::([^}]*))?\}/g, (_, path, fallback) => {
    if (active.has(path)) throw new ReferenceError(`circular setting ${[...active, path].join(' > ')}`);
    const value = lookup(settings, path);
    if (value === undefined) {
      if (fallback === undefined) throw new ReferenceError(`undefined setting ${path}`);
      return fallback;
    }
    active.add(path);
    try {
      return typeof value === 'string' ? expandString(value) : JSON.stringify(value);
    } finally {
      active.delete(path);
    }
  });
  return JSON.parse(JSON.stringify(settings), (key, value) => (typeof value === 'string' ? expandString(value) : value));
}

function flatten(value, prefix = '', out = new Map()) {
  if (isPlain(value)) {
    for (const key of Object.keys(value)) flatten(value[key], prefix ? `${prefix}.${key}` : key, out);
  } else {
    out.set(prefix, value);
  }
  return out;
}

function trace(layers, resolved) {
  const flat = layers.map(({ name, settings }) => ({ name, values: flatten(settings) }));
  const origin = {};
  for (const path of flatten(resolved).keys()) {
    const source = flat.findLast(({ values }) => values.has(path) || values.has(`${path}+`));
    const name = source?.name ?? 'inherited';
    origin[name] = (origin[name] ?? 0) + 1;
  }
  return origin;
}

const DEFAULTS = `{
  "editor": { "tabSize": 4, "rulers": [80], "font": { "family": "mono", "size": 13, "ligatures": false } },
  "paths": { "root": "/work", "out": "\${paths.root}/out", "cache": "\${paths.out}/.cache", "tmp": "\${env.TMP:/var/tmp}" },
  "lint": { "enabled": true, "rules": { "semi": "error", "quotes": ["warn", "single"], "eqeqeq": "off" }, "ignore": ["dist"] },
  "tasks": { "build": { "command": "make -C \${paths.root} OUT=\${paths.out}", "env": { "JOBS": "4" } } },
  "telemetry": { "level": "off", "endpoint": "https://t.example/\${telemetry.level}" }
}`;

let state = 8086;
const random = (limit) => {
  state = (Math.imul(state, 134775813) + 1) >>> 0;
  return Math.floor((state / 4294967296) * limit);
};
const pick = (...options) => options[random(options.length)];

function randomLayer(depth) {
  const layer = {};
  if (random(2)) layer.editor = { tabSize: pick(2, 4, 8), 'rulers+': [80 + random(5) * 10], font: { size: 10 + random(8) } };
  if (random(2)) layer.paths = { root: `/work/${pick('app', 'lib', 'site')}-${random(50)}`, ...(random(6) === 0 && { cache: pick('${paths.tmp}/c', '${paths.cache}/x') }) };
  if (random(2)) {
    layer.lint = { rules: { [pick('semi', 'curly', 'eqeqeq', 'no-var')]: pick('off', 'warn', ['error', { max: random(10) }]) }, 'ignore+': [pick('dist', 'vendor', 'tmp')] };
  }
  if (random(3) === 0) layer.lint = { ...layer.lint, enabled: random(2) === 1, rules: random(3) ? layer.lint?.rules ?? {} : null };
  if (random(3) === 0) {
    layer.tasks = { [`${pick('test', 'watch', 'pack')}${depth}`]: { command: `run \${paths.${pick('out', 'cache', 'tmp', 'missing')}} --depth ${depth}`, env: { DEBUG: '${telemetry.level}' } } };
  }
  if (random(8) === 0) layer.telemetry = null;
  return layer;
}

const problems = new Map();
const origins = {};
const distinct = new Set();
let checksum = 0;
let sample = '';
for (let folder = 0; folder < 200; folder++) {
  const layers = [
    { name: 'default', settings: JSON.parse(DEFAULTS) },
    ...['user', 'workspace', 'folder'].map((name, depth) => ({ name, settings: randomLayer(depth) })),
  ];
  const merged = layers.map(({ settings }) => settings).reduce(merge, {});
  try {
    const resolved = expand(merged);
    const text = JSON.stringify(resolved, null, 1);
    distinct.add(text);
    for (let i = 0; i < text.length; i += 3) checksum = (Math.imul(checksum, 65599) + text.charCodeAt(i)) >>> 0;
    for (const [name, count] of Object.entries(trace(layers, resolved))) origins[name] = (origins[name] ?? 0) + count;
    sample = JSON.stringify({ paths: resolved.paths, rules: resolved.lint.rules, rulers: resolved.editor.rulers });
  } catch (error) {
    if (!(error instanceof ReferenceError)) throw error;
    problems.set(error.message, (problems.get(error.message) ?? 0) + 1);
  }
}

console.log(`distinct=${distinct.size} checksum=${checksum} origins=${JSON.stringify(origins)}`);
for (const [message, count] of [...problems].sort(([a], [b]) => (a < b ? -1 : 1))) console.log(`${count} x ${message}`);
console.log(sample);
