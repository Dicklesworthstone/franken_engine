'use strict';

// Formula language for a table plugin: a tokenizer, a precedence-climbing
// parser that builds node objects, and an evaluator run over many rows.

class FormulaError extends Error {
  constructor(message, at) {
    super(`${message} at ${at}`);
    this.name = this.constructor.name;
  }
}
class ParseError extends FormulaError {}
class EvaluationError extends FormulaError {}

function* tokenize(source) {
  const pattern = /\s*(?:(\d+(?:\.\d+)?)|([A-Za-z_]\w*)|"([^"]*)"|([<>=!]=|&&|\|\||[-+*/%<>()?:,]))/y;
  const end = source.trimEnd().length;
  while (pattern.lastIndex < end) {
    const at = pattern.lastIndex;
    const match = pattern.exec(source);
    if (!match) throw new ParseError(`unexpected "${source.slice(at).trim()[0]}"`, at);
    const [, number, name, string, op] = match;
    if (number !== undefined) yield { type: 'number', value: Number(number), at };
    else if (name !== undefined) yield { type: 'name', value: name, at };
    else if (string !== undefined) yield { type: 'string', value: string, at };
    else yield { type: 'op', value: op, at };
  }
  yield { type: 'end', value: '', at: end };
}

const PRECEDENCE = { '||': 1, '&&': 2, '==': 3, '!=': 3, '<': 4, '>': 4, '<=': 4, '>=': 4, '+': 5, '-': 5, '*': 6, '/': 6, '%': 6 };

class Parser {
  constructor(source) {
    this.tokens = tokenize(source);
    this.advance();
  }
  advance() {
    const token = this.current;
    this.current = this.tokens.next().value;
    return token;
  }
  accept(value) {
    return this.current.type === 'op' && this.current.value === value ? this.advance() : null;
  }
  expect(value) {
    if (!this.accept(value)) throw new ParseError(`expected "${value}"`, this.current.at);
  }
  parse() {
    const node = this.ternary();
    if (this.current.type !== 'end') throw new ParseError('unexpected input', this.current.at);
    return node;
  }
  ternary() {
    const test = this.binary(1);
    if (!this.accept('?')) return test;
    const yes = this.ternary();
    this.expect(':');
    return { kind: 'cond', test, yes, no: this.ternary() };
  }
  binary(minimum) {
    let left = this.unary();
    for (;;) {
      const { type, value: op, at } = this.current;
      const level = type === 'op' ? PRECEDENCE[op] : undefined;
      if (level === undefined || level < minimum) return left;
      this.advance();
      left = { kind: 'binary', op, at, left, right: this.binary(level + 1) };
    }
  }
  unary() {
    if (this.accept('-')) return { kind: 'negate', value: this.unary() };
    const { type, value, at } = this.advance();
    if (type === 'number' || type === 'string') return { kind: 'literal', value };
    if (type === 'name') {
      if (!this.accept('(')) return { kind: 'field', name: value, at };
      const args = [];
      if (!this.accept(')')) {
        do args.push(this.ternary()); while (this.accept(','));
        this.expect(')');
      }
      return { kind: 'call', name: value, args, at };
    }
    if (value !== '(') throw new ParseError('expected a value', at);
    const inner = this.ternary();
    this.expect(')');
    return inner;
  }
}

const OPERATORS = {
  '+': (a, b) => a + b, '-': (a, b) => a - b, '*': (a, b) => a * b, '%': (a, b) => a % b,
  '<': (a, b) => a < b, '>': (a, b) => a > b, '<=': (a, b) => a <= b, '>=': (a, b) => a >= b,
  '==': (a, b) => a === b, '!=': (a, b) => a !== b,
};
const FUNCTIONS = {
  min: Math.min, max: Math.max, round: (x) => Math.floor(x + 0.5), len: (s) => String(s).length,
  upper: (s) => String(s).toUpperCase(), clamp: (x, lo, hi) => (x < lo ? lo : x > hi ? hi : x),
};

function evaluate(node, row) {
  switch (node.kind) {
    case 'literal': return node.value;
    case 'field':
      if (!(node.name in row)) throw new EvaluationError(`unknown field ${node.name}`, node.at);
      return row[node.name];
    case 'negate': return -evaluate(node.value, row);
    case 'cond': return evaluate(evaluate(node.test, row) ? node.yes : node.no, row);
    case 'call': {
      const fn = FUNCTIONS[node.name];
      if (!fn) throw new EvaluationError(`unknown function ${node.name}`, node.at);
      return fn(...node.args.map((arg) => evaluate(arg, row)));
    }
    default: {
      const left = evaluate(node.left, row);
      if (node.op === '&&') return left && evaluate(node.right, row);
      if (node.op === '||') return left || evaluate(node.right, row);
      const right = evaluate(node.right, row);
      if (node.op !== '/') return OPERATORS[node.op](left, right);
      if (right === 0) throw new EvaluationError('division by zero', node.at);
      return left / right;
    }
  }
}

let seed = 1201;
const random = (limit) => (seed = (seed * 16807) % 2147483647) % limit;
const FORMULAS = [
  () => 'price * qty - discount - 1.5', () => `round(price * qty * (100 - discount) / ${random(90) + 10})`, () => 'qty > 10 && price < 50 ? "bulk" : "retail"',
  () => `clamp(qty * ${random(9)} - 7, 0, 60 * 60 / 90)`, () => 'len(name) % 4 == 0 || discount >= 2 * 5 ? -price : price + 0.5', () => 'total / 2 / (qty % 5)',
  () => 'upper(name) + "-" + round(price)', () => `max(price, qty, discount * 1.${random(9)}) - min(price, -(-qty))`, () => `wat(${random(3)})`,
  () => 'missing + 1', () => `round(((price + 3) * (qty - ${random(20)}) + (discount - 1) * 4) / 7) % 97`, () => '(price', () => 'price +* 2', () => 'price # 3',
];

const problems = new Map();
let numeric = 0;
let text = 0;
for (let column = 0; column < 260; column++) {
  const source = FORMULAS[column % FORMULAS.length]();
  try {
    const formula = new Parser(source).parse();
    for (let i = 0; i < 32; i++) {
      const [price, qty, discount] = [random(9000) / 100, 1 + random(25), random(20)];
      const result = evaluate(formula, { name: `row${i}`, price, qty, discount, total: Math.round(price * qty) });
      if (typeof result === 'number') numeric = (numeric * 7 + Math.round(result * 100)) % 1000000007;
      else for (const ch of result) text = (text * 31 + ch.charCodeAt(0)) >>> 0;
    }
  } catch (error) {
    if (!(error instanceof FormulaError)) throw error;
    const label = `${error.name}: ${error.message}`;
    problems.set(label, (problems.get(label) ?? 0) + 1);
  }
}
console.log(`numeric=${numeric} text=${text}`);
console.log([...problems].map(([message, count]) => `${count} x ${message}`).join('\n'));
console.log(JSON.stringify(new Parser('price * (2 + -qty) >= 10 / 4 ? "a" : min(b, 1)').parse()));
