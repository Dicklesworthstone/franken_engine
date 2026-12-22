'use strict';

// Ignore-file matcher for a file watcher: compiles gitignore-style rules to
// regular expressions, applies the last matching rule, and reports unused rules.

class RuleSyntaxError extends Error {
  constructor(message, line) {
    super(`${message} (line ${line})`);
    this.name = 'RuleSyntaxError';
    this.line = line;
  }
}

function globToRegExp(glob, line) {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        i++;
        if (glob[i + 1] === '/') {
          i++;
          out += '(?:[^/]+/)*';
        } else {
          out += '.*';
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (ch === '[') {
      const end = glob.indexOf(']', i + 1);
      if (end < 0) throw new RuleSyntaxError('unterminated character class', line);
      out += `[${glob.slice(i + 1, end).replace(/^!/, '^')}]`;
      i = end;
    } else if (ch === '{') {
      const end = glob.indexOf('}', i + 1);
      if (end < 0) throw new RuleSyntaxError('unterminated alternation', line);
      out += `(?:${glob.slice(i + 1, end).split(',').map((s) => s.replace(/[.+^$()|\\]/g, '\\$&')).join('|')})`;
      i = end;
    } else {
      out += /[.+^$()|\\\]}]/.test(ch) ? `\\${ch}` : ch;
    }
  }
  return out;
}

function compileRules(text) {
  const rules = [];
  const errors = [];
  text.split(/\r?\n/).forEach((raw, index) => {
    const trimmed = raw.trim();
    if (trimmed === '' || trimmed.startsWith('#')) return;
    const { negate, anchor, body, dir } = /^(?<negate>!?)(?<anchor>\/?)(?<body>.*?)(?<dir>\/?)$/.exec(trimmed).groups;
    try {
      const source = globToRegExp(body, index + 1);
      const prefix = anchor || body.includes('/') ? '^' : '^(?:.*/)?';
      rules.push({
        text: trimmed,
        line: index + 1,
        ignore: negate === '',
        pattern: new RegExp(`${prefix}${source}${dir ? '/.*' : '(?:/.*)?'}$`),
        hits: 0,
      });
    } catch (error) {
      if (!(error instanceof RuleSyntaxError)) throw error;
      errors.push(error);
    }
  });
  return { rules, errors };
}

function* walk(tree, prefix = '') {
  for (const [name, child] of Object.entries(tree)) {
    if (child === null) yield prefix + name;
    else yield* walk(child, `${prefix}${name}/`);
  }
}

function decide(rules, path) {
  for (let i = rules.length - 1; i >= 0; i--) {
    if (rules[i].pattern.test(path)) {
      rules[i].hits++;
      return rules[i];
    }
  }
  return null;
}

let state = 415;
const random = (limit) => {
  state = (state * 16807) % 2147483647;
  return state % limit;
};
const pick = (list) => list[random(list.length)];

const DIRS = ['src', 'dist', 'node_modules', 'test', 'build', '.cache', 'docs', 'generated', 'lib', 'fixtures'];
const STEMS = ['index', 'main', 'util', 'README', 'data', 'config', 'important', 'worker', 'a.min', 'report'];
const EXTS = ['.js', '.ts', '.map', '.log', '.json', '.md', '.css', '.tmp', '.d.ts', '.snap'];

function makeTree(depth) {
  const tree = {};
  for (let i = 4 + random(6); i > 0; i--) tree[pick(STEMS) + (random(3) ? '' : random(20)) + pick(EXTS)] = null;
  if (depth > 0) for (let i = 3 + random(3); i > 0; i--) tree[pick(DIRS)] = makeTree(depth - 1);
  return tree;
}

const { rules, errors } = compileRules(`
# build output
dist/
/build/**
node_modules/
*.log
*.{map,tmp}
!src/**/important*.log
**/generated/*.[jt]s
!generated/index.js
.cache
*.min.js
[a-c]*.css
docs/**/report?.md
docs/**/report1?.md
fixtures/[!d]*.json
!fixtures/config.json
broken[class
coverage/
src/{lib,test}/**/*.snap
!README.md
oops{a,b
`);

const tree = { ...makeTree(0), ...Object.fromEntries(DIRS.map((name) => [name, makeTree(3)])) };
const kept = [];
const byRule = new Map();
let total = 0;
let digest = 17;
for (const path of walk(tree)) {
  total++;
  const rule = decide(rules, path);
  if (rule) byRule.set(rule.text, (byRule.get(rule.text) ?? 0) + path.length);
  if (!rule?.ignore) kept.push(path);
  digest = (Math.imul(digest, 37) + path.length * (rule?.line ?? 1)) | 0;
}

kept.sort((a, b) => a.split('/').length - b.split('/').length || (a < b ? -1 : a > b ? 1 : 0));
const busiest = [...byRule].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 4);
console.log(`files=${total} kept=${kept.length} digest=${digest}`);
console.log(`errors: ${errors.map((e) => e.message).join('; ')}`);
console.log(`unused: ${rules.filter((r) => r.hits === 0).map((r) => r.text).join(' ')}`);
console.log(busiest.map(([text, size]) => `${text}=${size}`).join(' '));
console.log([kept[0], kept[kept.length >> 1], kept.at(-1)].join('\n'));
