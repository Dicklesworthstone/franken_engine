// Prints a seeded variant of a JavaScript program (kbhh6.56). An optimization
// that recognises the shape of one benchmark program, and not the work it
// does, gains less on the variant.
//
//   node --expose-internals program_variant.cjs <program.js> <seed> <stage>
//
// Stage `same` renames bindings, swaps operands and reorders independent
// declarations. The output must stay as it was. Stage `full` then also changes
// constants and strides and adds a data-dependent branch, which changes the
// output, so Node and Bun have to agree on it before it is used.
//
// The parser is the copy of acorn inside Node.
'use strict';

const fs = require('fs');
const acorn = require('internal/deps/acorn/acorn/dist/acorn');
const walk = require('internal/deps/acorn/acorn-walk/dist/walk');

/** SplitMix32: the same seed gives the same variant on every machine. */
function random(seed) {
  let state = seed >>> 0;
  return (bound) => {
    state = (state + 0x9e3779b9) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 16), 0x21f0aaad);
    mixed = Math.imul(mixed ^ (mixed >>> 15), 0x735a2d97);
    return ((mixed ^ (mixed >>> 15)) >>> 0) % bound;
  };
}

const parse = (source) => acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script' });

/** Apply `[start, end, text]` edits, dropping any that overlap an earlier one. */
function splice(source, edits) {
  const taken = [];
  for (const edit of edits) {
    if (!taken.some(([start, end]) => edit[0] < end && start < edit[1])) taken.push(edit);
  }
  taken.sort((left, right) => right[0] - left[0]);
  return taken.reduce((text, [start, end, put]) => text.slice(0, start) + put + text.slice(end), source);
}

/** No calls, assignments or property reads: evaluation order cannot matter. */
function isPlain(node) {
  switch (node.type) {
    case 'Literal':
      return !node.regex;
    case 'Identifier':
      return true;
    case 'UnaryExpression':
      return node.operator !== 'delete' && isPlain(node.argument);
    case 'BinaryExpression':
      return node.operator !== 'in' && node.operator !== 'instanceof' && isPlain(node.left) && isPlain(node.right);
    case 'ArrayExpression':
      return node.elements.every((element) => element && isPlain(element));
    default:
      return false;
  }
}

function namesIn(node) {
  const names = new Set();
  walk.full(node, (inner) => {
    if (inner.type === 'Identifier') names.add(inner.name);
  });
  return names;
}

/** Swap neighbouring declarations when neither uses the other's names. */
function reorder(source, pick) {
  const edits = [];
  const visit = (body) => {
    for (let index = 0; index + 1 < body.length; index += 1) {
      const [first, second] = [body[index], body[index + 1]];
      const movable = [first, second].every(
        (statement) =>
          statement.type === 'VariableDeclaration' &&
          statement.declarations.every((one) => one.id.type === 'Identifier' && one.init && isPlain(one.init)),
      );
      if (!movable || pick(2) === 0) continue;
      const used = namesIn(second);
      if ([...namesIn(first)].some((name) => used.has(name))) continue;
      const between = source.slice(first.end, second.start);
      edits.push([
        first.start,
        second.end,
        source.slice(second.start, second.end) + between + source.slice(first.start, first.end),
      ]);
      index += 1;
    }
  };
  walk.simple(parse(source), {
    Program: (node) => visit(node.body),
    BlockStatement: (node) => visit(node.body),
  });
  return splice(source, edits);
}

const MIRRORED = { '*': '*', '&': '&', '|': '|', '^': '^', '===': '===', '!==': '!==', '<': '>', '>': '<', '<=': '>=', '>=': '<=' };

/** `a * b` to `b * a`, `a < b` to `b > a`. Not `+`, which may join strings. */
function swap(source, pick) {
  const edits = [];
  walk.simple(parse(source), {
    BinaryExpression(node) {
      const operator = MIRRORED[node.operator];
      if (!operator || !isPlain(node.left) || !isPlain(node.right) || pick(2) === 0) return;
      const [left, right] = [node.left, node.right].map((side) => `(${source.slice(side.start, side.end)})`);
      edits.push([node.start, node.end, `${right} ${operator} ${left}`]);
    },
  });
  return splice(source, edits);
}

/** Every name the program declares, in any scope. */
function declaredNames(tree) {
  const names = new Set();
  const bind = (pattern) => {
    if (!pattern) return;
    if (pattern.type === 'Identifier') names.add(pattern.name);
    else if (pattern.type === 'AssignmentPattern') bind(pattern.left);
    else if (pattern.type === 'RestElement') bind(pattern.argument);
    else if (pattern.type === 'ArrayPattern') pattern.elements.forEach(bind);
    else if (pattern.type === 'ObjectPattern') pattern.properties.forEach((one) => bind(one.value || one));
  };
  const enter = (node) => {
    bind(node.id);
    node.params.forEach(bind);
  };
  walk.full(tree, (node) => {
    if (node.type === 'VariableDeclarator') bind(node.id);
    else if (/Function/.test(node.type)) enter(node);
    else if (/^Class(Declaration|Expression)$/.test(node.type)) bind(node.id);
    else if (node.type === 'CatchClause') bind(node.param);
  });
  names.delete('arguments');
  return names;
}

/** Give each declared name a new one, the same everywhere, so scopes hold. */
function rename(source, pick) {
  const tree = parse(source);
  const all = namesIn(tree);
  const renamed = new Map();
  for (const name of declaredNames(tree)) {
    let fresh;
    do {
      // The underscore keeps it from being a reserved word.
      fresh = String.fromCharCode(97 + pick(26)) + pick(1e6).toString(36) + '_';
    } while (all.has(fresh));
    all.add(fresh);
    renamed.set(name, fresh);
  }
  const edits = [];
  const seen = new Set();
  const visit = (node, parent, key) => {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'Identifier') {
      const isKey =
        (key === 'property' && !parent.computed) ||
        (key === 'key' && !parent.computed) ||
        key === 'label';
      const fresh = renamed.get(node.name);
      if (fresh && !isKey && !seen.has(node.start)) {
        seen.add(node.start);
        edits.push([node.start, node.end, fresh]);
      }
      return;
    }
    if (node.type === 'Property' && node.shorthand) {
      // `{ a }` and `{ a = 1 }` name a property and a binding at once.
      const target = node.value.type === 'AssignmentPattern' ? node.value.left : node.value;
      const fresh = renamed.get(target.name);
      if (fresh && !seen.has(target.start)) {
        seen.add(target.start);
        edits.push([target.start, target.end, `${target.name}: ${fresh}`]);
      }
      if (node.value.type === 'AssignmentPattern') visit(node.value.right, node.value, 'right');
      return;
    }
    for (const [name, child] of Object.entries(node)) {
      if (Array.isArray(child)) child.forEach((one) => visit(one, node, name));
      else if (child && typeof child === 'object') visit(child, node, name);
    }
  };
  visit(tree, null, '');
  return splice(source, edits);
}

/** Move integer constants a little. 0 to 4 often steer rather than count. The
 *  same number moves the same way everywhere, so a size and the `%` that
 *  relies on it stay equal. `a[7]` and the lengths of written-out arrays stay
 *  as they are: reading past the end is a different kind of program. */
function constants(source, pick) {
  const tree = parse(source);
  const kept = new Set();
  const lengths = new Set();
  walk.full(tree, (node) => {
    if (node.type === 'ArrayExpression') lengths.add(node.elements.length);
    if (node.type === 'MemberExpression' && node.computed) kept.add(node.property.start);
  });
  const moved = new Map();
  const edits = [];
  walk.simple(tree, {
    Literal(node) {
      const value = node.value;
      if (!Number.isInteger(value) || value < 5 || !/^\d+$/.test(node.raw)) return;
      if (kept.has(node.start) || lengths.has(value)) return;
      if (!moved.has(value)) {
        const reach = Math.max(1, Math.floor(value / 16));
        moved.set(value, value - reach + pick(2 * reach + 1));
      }
      edits.push([node.start, node.end, String(moved.get(value))]);
    },
  });
  return splice(source, edits);
}

/** The counter that a statement or `for` update raises by one, if any. */
function counterOf(node) {
  if (node.type === 'UpdateExpression' && node.operator === '++') return node.argument.name;
  if (node.type !== 'AssignmentExpression' || node.left.type !== 'Identifier') return undefined;
  const name = node.left.name;
  if (node.operator === '+=' && node.right.value === 1) return name;
  const sum = node.right;
  const adds = node.operator === '=' && sum.type === 'BinaryExpression' && sum.operator === '+';
  return adds && sum.left.name === name && sum.right.value === 1 ? name : undefined;
}

/** Count a loop in steps of two or three, up to a bound raised to match. A
 *  counter that indexes an array is left alone: it would run off the end. */
function strides(source, pick) {
  const edits = [];
  const visit = (loop) => {
    const { test, body } = loop;
    if (!test || test.type !== 'BinaryExpression' || test.operator !== '<') return;
    if (test.left.type !== 'Identifier' || !Number.isInteger(test.right.value)) return;
    const name = test.left.name;
    const steps = loop.update
      ? [loop.update]
      : body.type === 'BlockStatement'
        ? body.body.filter((one) => one.type === 'ExpressionStatement').map((one) => one.expression)
        : [];
    const step = steps.filter((one) => counterOf(one) === name);
    let indexes = false;
    walk.full(body, (node) => {
      if (node.type === 'MemberExpression' && node.computed) {
        indexes ||= namesIn(node.property).has(name);
      }
      if (node.type === 'CallExpression') {
        indexes ||= node.arguments.some((argument) => namesIn(argument).has(name));
      }
    });
    if (step.length !== 1 || indexes || pick(2) === 0) return;
    const stride = 2 + pick(2);
    edits.push([step[0].start, step[0].end, `${name} += ${stride}`]);
    edits.push([test.right.start, test.right.end, String(test.right.value * stride)]);
  };
  walk.simple(parse(source), { ForStatement: visit, WhileStatement: visit });
  return splice(source, edits);
}

/** One loop also takes a branch that follows a random sequence. */
function branch(source, pick) {
  const tree = parse(source);
  const loops = [];
  walk.full(tree, (node) => {
    if (/^(For|While|DoWhile)/.test(node.type) && node.body.type === 'BlockStatement') loops.push(node.body);
  });
  if (loops.length === 0) return source;
  const body = loops[pick(loops.length)];
  const all = namesIn(tree);
  const fresh = (stem) => {
    let name = stem;
    while (all.has(name)) name += '_';
    return name;
  };
  const [state, taken] = [fresh('mixState'), fresh('mixTaken')];
  const often = 1 + pick(6);
  const first = tree.body.find((node) => !node.directive);
  return splice(source, [
    [first.start, first.start, `var ${state} = ${1 + pick(1e6)}, ${taken} = 0;\n`],
    [
      body.start + 1,
      body.start + 1,
      // Xorshift: integer operations that no runtime finds expensive.
      ` ${state} ^= ${state} << 13; ${state} ^= ${state} >>> 17; ${state} ^= ${state} << 5;` +
        ` if ((${state} & 7) < ${often}) { ${taken} = ${taken} + 1; }`,
    ],
    [source.length, source.length, `\n;console.log(${taken});\n`],
  ]);
}

function variant(source, seed, stage) {
  const pick = random(seed);
  const same = [reorder, swap, rename].reduce((text, change) => change(text, pick), source);
  if (stage === 'same') return same;
  return [constants, strides, branch].reduce((text, change) => change(text, pick), same);
}

const [path, seed, stage] = process.argv.slice(2);
if (!/^\d+$/.test(seed || '') || !['same', 'full'].includes(stage)) {
  process.stderr.write('usage: node --expose-internals program_variant.cjs <program.js> <seed> same|full\n');
  process.exit(2);
}
process.stdout.write(variant(fs.readFileSync(path, 'utf8'), Number(seed), stage));
