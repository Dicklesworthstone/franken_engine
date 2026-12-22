'use strict';

// CSV report generator: a lazy pipeline of generators parses quoted CSV,
// types the columns, filters, groups, and prints an aligned pivot table.

function* parseCsv(text) {
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch !== '"') field += ch;
      else if (text[i + 1] === '"') field += text[i++];
      else quoted = false;
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      yield row;
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (quoted) throw new SyntaxError('unterminated quote');
  if (field || row.length) yield [...row, field];
}

class Pipeline {
  constructor(source) {
    this.source = source;
  }
  static from(iterable) {
    return new Pipeline(iterable);
  }
  [Symbol.iterator]() {
    return this.source[Symbol.iterator]();
  }
  through(stage, ...args) {
    return new Pipeline(stage(this.source, ...args));
  }
  map(fn) {
    return this.through(function* (items) {
      let index = 0;
      for (const item of items) yield fn(item, index++);
    });
  }
  filter(test) {
    return this.through(function* (items) {
      for (const item of items) if (test(item)) yield item;
    });
  }
  take(count) {
    return this.through(function* (items) {
      if (count <= 0) return;
      let left = count;
      for (const item of items) {
        yield item;
        if (--left === 0) return;
      }
    });
  }
  groupBy(keyOf) {
    const groups = new Map();
    for (const item of this) {
      const key = keyOf(item);
      if (groups.has(key)) groups.get(key).push(item);
      else groups.set(key, [item]);
    }
    return groups;
  }
}

const CONVERTERS = {
  amount(text) {
    const value = Number(text.replace(/[$,]/g, ''));
    if (Number.isNaN(value)) throw new TypeError(`bad amount "${text}"`);
    return Math.round(value * 100);
  },
  date(text) {
    const [, year, month, day] = /^(\d{4})-(\d\d)-(\d\d)$/.exec(text) ?? [];
    if (!year || Number(month) > 12) throw new TypeError(`bad date "${text}"`);
    return { year: Number(year), quarter: Math.ceil(Number(month) / 3), day: Number(day) };
  },
};

function* toRecords(rows, rejects) {
  const iterator = rows[Symbol.iterator]();
  const { value: header } = iterator.next();
  let line = 1;
  for (const row of iterator) {
    line++;
    try {
      if (row.length !== header.length) throw new RangeError(`expected ${header.length} fields, got ${row.length}`);
      yield Object.fromEntries(header.map((name, i) => [name, CONVERTERS[name]?.(row[i]) ?? row[i]]));
    } catch (error) {
      rejects.push({ line, reason: `${error.name} ${error.message}` });
    }
  }
}

let seed = 24601;
const random = (limit) => {
  seed = (seed * 40692) % 2147483399;
  return seed % limit;
};
const pick = (list) => list[random(list.length)];
const quote = (text) => (/[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text);
const money = (cents) => (cents / 100).toFixed(2).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

const REGIONS = ['north', 'south', 'east', 'west', 'online'];
const NOTES = ['paid', 'late, twice', 'said "call me"', 'line one\nline two', '', 'gift'];
const CUSTOMERS = Array.from({ length: 70 }, (_, i) => `${pick(['Blue', 'Red', 'Old', 'New'])} ${pick(['Fox', 'Mill', 'Lamp'])} ${i}${random(5) ? '' : ', Inc.'}`);

const lines = ['date,region,customer,amount,note'];
for (let i = 0; i < 1900; i++) {
  const date = `${2023 + random(3)}-${String(1 + random(random(50) ? 12 : 19)).padStart(2, '0')}-${String(1 + random(28)).padStart(2, '0')}`;
  const amount = random(60) === 0 ? 'n/a' : `$${money(random(random(4) ? 90000 : 2500000))}`;
  const fields = [date, pick(REGIONS), pick(CUSTOMERS), amount, pick(NOTES)].map(quote);
  lines.push(random(90) ? fields.join(',') : fields.slice(1).join(','));
}
const text = lines.join('\n');

const rejects = [];
const records = [...Pipeline.from(parseCsv(text)).through(toRecords, rejects)];
const pivot = Pipeline.from(records)
  .filter(({ note, amount }) => note !== 'gift' && amount > 0)
  .groupBy(({ date: { year, quarter } }) => `${year} Q${quarter}`);

const table = [['period', ...REGIONS, 'total']];
for (const period of [...pivot.keys()].sort()) {
  const sums = Object.fromEntries(REGIONS.map((region) => [region, 0]));
  for (const { region, amount } of pivot.get(period)) sums[region] += amount;
  const values = Object.values(sums);
  table.push([period, ...values.map(money), money(values.reduce((a, b) => a + b, 0))]);
}
const widths = table[0].map((_, column) => Math.max(...table.map((row) => row[column].length)));
for (const row of table) console.log(row.map((cell, i) => (i ? cell.padStart(widths[i]) : cell.padEnd(widths[i]))).join('  '));

const customers = [...Pipeline.from(records).groupBy((record) => record.customer)]
  .map(([customer, list]) => ({ customer, spent: list.reduce((sum, { amount }) => sum + amount, 0), orders: list.length }))
  .sort((a, b) => b.spent - a.spent || b.orders - a.orders);
const large = Pipeline.from(records)
  .filter(({ amount }) => amount > 2000000)
  .map(({ customer, date: { year, day } }, i) => `${i + 1}) ${customer} ${year}/${day}`)
  .take(3);
console.log(`bytes=${text.length} records=${records.length} rejected=${rejects.length} first="${rejects[0].reason}" line ${rejects.at(-1).line}`);
console.log(customers.slice(0, 3).map(({ customer, spent, orders }) => `${customer}: ${money(spent)} in ${orders}`).join(' | '));
console.log([...large].join(' '));
