'use strict';

// Log summarizer for a "why is the server slow" command: parses mixed-format
// lines, groups messages by shape, and prints latency percentiles per route.

const LINE = /^(?<date>\d{4}-\d\d-\d\d)T(?<h>\d\d):(?<m>\d\d):(?<s>\d\d)\.\d{3}Z\s+(?<level>DEBUG|INFO|WARN|ERROR)\s+\[(?<scope>[\w.-]+)\]\s+(?<message>.*)$/;
const REQUEST = /^(GET|POST|PUT|DELETE) (\S+) (\d{3}) (\d+(?:\.\d+)?)ms$/;

const LEVELS = ['DEBUG', 'INFO', 'WARN', 'ERROR'];

function normalizeRoute(path) {
  return path
    .replace(/\?.*$/, '')
    .replace(/\/[0-9a-f]{8}(?=\/|$)/g, '/:hash')
    .replace(/\/\d+(?=\/|$)/g, '/:id');
}

function fingerprint(message) {
  return message
    .replace(/"[^"]*"/g, '"?"')
    .replace(/\b0x[0-9a-f]+\b/gi, '<addr>')
    .replace(/\b\d+(\.\d+)?(?=ms\b|\b)/g, '<n>');
}

function groupInto(map, key, create) {
  let group = map.get(key);
  if (group === undefined) map.set(key, (group = create()));
  return group;
}

function percentile(sorted, fraction) {
  const position = (sorted.length - 1) * fraction;
  const low = Math.floor(position);
  const high = Math.min(low + 1, sorted.length - 1);
  return sorted[low] + (sorted[high] - sorted[low]) * (position - low);
}

function summarize(text) {
  const routes = new Map();
  const shapes = new Map();
  const perMinute = new Map();
  const levels = Object.fromEntries(LEVELS.map((level) => [level, 0]));
  const scopes = new Set();
  let unparsed = 0;
  let last = null;

  for (const line of text.split('\n')) {
    const groups = LINE.exec(line)?.groups;
    if (!groups) {
      // Stack traces belong to the entry above them.
      if (last && /^\s+at /.test(line)) last.frames++;
      else if (line !== '') unparsed++;
      continue;
    }
    const { level, scope, message, h, m } = groups;
    levels[level]++;
    scopes.add(scope);
    const request = REQUEST.exec(message);
    if (request) {
      const [, method, path, status, elapsed] = request;
      const route = groupInto(routes, `${method} ${normalizeRoute(path)}`, () => ({ times: [], failed: 0 }));
      route.times.push(Number(elapsed));
      if (status[0] === '5') route.failed++;
      const minute = Number(h) * 60 + Number(m);
      perMinute.set(minute, (perMinute.get(minute) ?? 0) + 1);
      last = null;
    } else {
      last = groupInto(shapes, fingerprint(message), () => ({ count: 0, worst: 0, frames: 0, first: line.slice(11, 19) }));
      last.count++;
      last.worst = Math.max(last.worst, LEVELS.indexOf(level));
    }
  }
  return { routes, shapes, perMinute, levels, scopes, unparsed };
}

let state = 60607;
const random = (limit) => {
  state = (Math.imul(state, 214013) + 2531011) >>> 0;
  return (state >>> 12) % limit;
};
const pad = (n, width = 2) => String(n).padStart(width, '0');

function* generateLog(count) {
  let clock = 8 * 3600 * 1000;
  const paths = [
    () => `/api/users/${random(5000)}`, () => `/api/users/${random(5000)}/posts?page=${random(9)}`, () => '/health',
    () => `/assets/${pad(random(1 << 16).toString(16), 8)}`, () => `/api/orders/${random(900)}/items/${random(40)}`,
  ];
  const messages = [
    () => ['WARN', `slow query took ${random(4000)}ms on "orders_${random(9)}"`],
    () => ['INFO', `cache refreshed: ${random(100)} keys, ${random(5)}.${random(10)} MB`],
    () => ['ERROR', `connection reset by peer 0x${random(1 << 18).toString(16)}`],
    () => ['DEBUG', `gc pause ${random(30)}ms`],
  ];
  for (let i = 0; i < count; i++) {
    clock += random(900);
    const seconds = Math.floor(clock / 1000);
    const stamp = `2026-03-14T${pad(Math.floor(seconds / 3600))}:${pad(Math.floor(seconds / 60) % 60)}:${pad(seconds % 60)}.${pad(clock % 1000, 3)}Z`;
    if (random(10) < 7) {
      const which = random(paths.length);
      const status = [200, 200, 200, 304, 404, 500, 503][random(7)];
      yield `${stamp} INFO  [http] ${['GET', 'POST'][random(2)]} ${paths[which]()} ${status} ${(random(3000) / 10 + which * 11).toFixed(1)}ms`;
    } else {
      const [level, message] = messages[random(messages.length)]();
      yield `${stamp} ${level.padEnd(5)} [worker.${random(6)}] ${message}`;
      if (level === 'ERROR') for (let f = random(4); f > 0; f--) yield `    at frame${f} (server.js:${random(300)}:${random(80)})`;
    }
    if (random(200) === 0) yield '--- log rotated ---';
  }
}

const text = [...generateLog(3600)].join('\n');
const { routes, shapes, perMinute, levels, scopes, unparsed } = summarize(text);

const table = [...routes]
  .map(([route, { times, failed }]) => {
    const sorted = times.sort((a, b) => a - b);
    return { route, count: sorted.length, failed, p50: percentile(sorted, 0.5), p95: percentile(sorted, 0.95), max: sorted.at(-1) };
  })
  .sort((a, b) => b.p95 - a.p95 || b.count - a.count);
const [busyMinute, busyCount] = [...perMinute].reduce((best, entry) => (entry[1] > best[1] ? entry : best));

console.log(`bytes=${text.length} unparsed=${unparsed} scopes=${scopes.size} ${JSON.stringify(levels)}`);
for (const { route, count, failed, p50, p95, max } of table) {
  console.log(`${route.padEnd(32)} ${pad(count, 5)} ${pad(failed, 4)} ${p50.toFixed(2)} ${p95.toFixed(2)} ${max.toFixed(1)}`);
}
for (const [shape, info] of [...shapes].sort((a, b) => b[1].count - a[1].count)) {
  console.log(`${LEVELS[info.worst]} x${info.count} frames=${info.frames} since ${info.first}: ${shape}`);
}
console.log(`busiest ${pad(Math.floor(busyMinute / 60))}:${pad(busyMinute % 60)} with ${busyCount}`);
