'use strict';

// Manifest validator for a plugin registry: compiles a JSON-Schema subset into
// closures once, then checks many JSON documents and explains what is wrong.

const typeOf = (value) => (value === null ? 'null' : Array.isArray(value) ? 'array' : Number.isInteger(value) ? 'integer' : typeof value);

const KEYWORDS = {
  type(expected) {
    const allowed = [].concat(expected);
    return (value, path, report) => {
      const actual = typeOf(value);
      if (!allowed.includes(actual) && !(actual === 'integer' && allowed.includes('number'))) report(path, `should be ${allowed.join(' or ')}, not ${actual}`);
    };
  },
  enum(options) {
    const known = new Set(options.map((option) => JSON.stringify(option)));
    return (value, path, report) => {
      if (!known.has(JSON.stringify(value))) report(path, `should be one of ${[...known].join(' ')}`);
    };
  },
  pattern(source) {
    const regex = new RegExp(source, 'u');
    return (value, path, report) => {
      if (typeof value === 'string' && !regex.test(value)) report(path, `does not match ${source}`);
    };
  },
  required: (names) => (value, path, report) => {
    if (typeOf(value) !== 'object') return;
    for (const name of names) if (!Object.hasOwn(value, name)) report(path, `is missing "${name}"`);
  },
  uniqueItems: (enabled) => (value, path, report) => {
    if (enabled && Array.isArray(value) && new Set(value.map((v) => JSON.stringify(v))).size !== value.length) report(path, 'has duplicates');
  },
  items(schema, compile) {
    const check = compile(schema);
    return (value, path, report) => {
      if (Array.isArray(value)) value.forEach((item, index) => check(item, `${path}[${index}]`, report));
    };
  },
  properties(shape, compile, { additionalProperties = true }) {
    const checks = new Map(Object.entries(shape).map(([key, schema]) => [key, compile(schema)]));
    return (value, path, report) => {
      if (typeOf(value) !== 'object') return;
      for (const key of Object.keys(value)) {
        const check = checks.get(key);
        if (check) check(value[key], path ? `${path}.${key}` : key, report);
        else if (!additionalProperties) report(path, `has unknown property "${key}"`);
      }
    };
  },
};

function compileSchema(root) {
  const compiled = new Map();
  const compile = (schema) => {
    if (schema.$ref) {
      const name = schema.$ref.replace('#/definitions/', '');
      const target = root.definitions?.[name];
      if (!target) throw new TypeError(`unresolved reference ${schema.$ref}`);
      if (!compiled.has(name)) {
        compiled.set(name, null); // recursive references find this and wait
        compiled.set(name, compile(target));
      }
      return (...args) => compiled.get(name)(...args);
    }
    const checks = Object.entries(schema).flatMap(([keyword, argument]) => KEYWORDS[keyword]?.(argument, compile, schema) ?? []);
    return (value, path, report) => {
      for (const check of checks) check(value, path, report);
    };
  };
  return compile(root);
}

const validate = compileSchema({
  type: 'object',
  required: ['name', 'version', 'main'],
  additionalProperties: false,
  properties: {
    name: { type: 'string', pattern: '^[a-z][a-z0-9-]*$' },
    version: { type: 'string', pattern: '^\\d+\\.\\d+\\.\\d+(-[a-z]+\\.\\d+)?$' },
    main: { type: 'string', pattern: '\\.js$' },
    activation: { type: 'array', uniqueItems: true, items: { enum: ['startup', 'command', 'language', 'view'] } },
    settings: { type: 'array', items: { $ref: '#/definitions/setting' } },
  },
  definitions: {
    setting: {
      type: 'object',
      required: ['key'],
      properties: {
        key: { type: 'string', pattern: '^[\\w.]+$' },
        default: { type: ['string', 'boolean', 'number', 'array'], items: { type: 'integer' } },
        children: { type: 'array', items: { $ref: '#/definitions/setting' } },
      },
    },
  },
});

let seed = 65537;
const random = (limit) => {
  seed = (Math.imul(seed, 1140671485) + 12820163) & 0xffffff;
  return (seed >>> 4) % limit;
};
const pick = (...list) => list[random(list.length)];
const makeSetting = (depth) => ({
  ...(random(60) && { key: random(40) ? pick('editor.size', 'theme', 'lint.max') : 'a b' }),
  default: random(25) ? pick('dark', true, 12, 2.5, [1, 2, 3]) : pick([1, 'x', 0.5], null),
  ...(depth > 0 && random(3) === 0 && { children: Array.from({ length: 1 + random(3) }, () => makeSetting(depth - 1)) }),
});
const makeManifest = (i) => {
  const manifest = {
    name: `${random(20) ? 'tool' : 'Tool'}-${i}`,
    version: `${random(4)}.${random(20)}.${random(9)}${random(20) ? pick('', '-beta.2') : '-rc'}`,
    main: random(20) ? pick('index.js', 'out/main.js') : pick('main.ts', 7),
    activation: Array.from({ length: random(3) }, () => (random(30) ? pick('startup', 'command', 'language', 'view') : 'never')),
    settings: Array.from({ length: random(5) }, () => makeSetting(3)),
  };
  if (random(25) === 0) delete manifest[pick('name', 'version', 'main')];
  if (random(25) === 0) manifest.licence = 'MIT';
  return manifest;
};

const documents = Array.from({ length: 700 }, (_, i) => {
  const text = JSON.stringify(makeManifest(i), null, i % 2 ? 2 : 0);
  return random(40) === 0 ? text.slice(0, -(1 + random(20))) : text;
});

const tally = new Map();
let valid = 0;
let unreadable = 0;
let digest = 0;
let worst = { errors: [] };
documents.forEach((text, index) => {
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    unreadable++;
    return;
  }
  const errors = [];
  validate(manifest, '', (path, message) => errors.push(`${path || '(root)'} ${message}`));
  if (errors.length === 0) valid++;
  if (errors.length > worst.errors.length) worst = { index, errors };
  for (const line of errors) {
    const shape = line.replace(/\[\d+\]/g, '[]');
    tally.set(shape, (tally.get(shape) ?? 0) + 1);
    digest = (Math.imul(digest, 41) + line.length + index) >>> 0;
  }
});

const common = [...tally].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
console.log(`valid=${valid} unreadable=${unreadable} kinds=${common.length} digest=${digest}`);
console.log(common.slice(0, 5).map(([shape, n]) => `${n} ${shape}`).join('\n'));
console.log(`worst #${worst.index}: ${worst.errors.length} problems, e.g. ${worst.errors.at(-1)}`);
