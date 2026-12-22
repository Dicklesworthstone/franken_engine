'use strict';

// Event bus for an editor extension host: dotted topics, wildcard
// subscriptions, priorities, one-shot listeners and disposables.

function createRandom(seed) {
  let state = seed >>> 0;
  return (limit) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 4294967296) * limit);
  };
}

class EventBus {
  constructor({ onError } = {}) {
    this.exact = new Map();
    this.patterns = [];
    this.routes = new Map();
    this.sequence = 0;
    this.onError = onError ?? (() => {});
  }

  on(topic, handler, { priority = 0, once = false } = {}) {
    const entry = { topic, handler, priority, once, order: this.sequence++, active: true };
    if (topic.includes('*')) {
      this.patterns.push({ segments: topic.split('.'), entry });
    } else {
      if (!this.exact.has(topic)) this.exact.set(topic, new Set());
      this.exact.get(topic).add(entry);
    }
    this.routes.clear();
    return { dispose: () => this.remove(entry) };
  }

  once(topic, handler, options) {
    return this.on(topic, handler, { ...options, once: true });
  }

  remove(entry) {
    if (!entry.active) return;
    entry.active = false;
    this.exact.get(entry.topic)?.delete(entry);
    this.patterns = this.patterns.filter((pattern) => pattern.entry !== entry);
    this.routes.clear();
  }

  resolve(topic) {
    const cached = this.routes.get(topic);
    if (cached) return cached;
    const parts = topic.split('.');
    const matched = [...(this.exact.get(topic) ?? [])];
    for (const { segments, entry } of this.patterns) {
      const open = segments[segments.length - 1] === '**';
      if (open ? parts.length < segments.length : parts.length !== segments.length) continue;
      if (segments.every((s, i) => s === '*' || s === '**' || s === parts[i])) matched.push(entry);
    }
    matched.sort((a, b) => b.priority - a.priority || a.order - b.order);
    this.routes.set(topic, matched);
    return matched;
  }

  emit(topic, payload) {
    const event = { topic, payload, stopped: false };
    let delivered = 0;
    for (const entry of this.resolve(topic)) {
      if (!entry.active) continue;
      if (entry.once) this.remove(entry);
      try {
        entry.handler(event);
        delivered++;
      } catch (error) {
        this.onError(error, entry);
      }
      if (event.stopped) break;
    }
    return delivered;
  }
}

const random = createRandom(20261);
const failures = new Map();
const bus = new EventBus({
  onError(error, entry) {
    const key = `${entry.topic}:${error.name}`;
    failures.set(key, (failures.get(key) ?? 0) + 1);
  },
});

// "Extensions" that listen to the bus.
const dirty = new Set();
const lengths = new Map();
const audit = { events: 0, hash: 7 };
let saves = 0;
let blocked = 0;

bus.on('document.open', ({ payload }) => lengths.set(payload.uri, payload.size));
bus.on('document.*', ({ topic, payload }) => {
  audit.events++;
  audit.hash = (Math.imul(audit.hash, 31) + topic.length * payload.uri.length + (payload.size ?? 0)) | 0;
}, { priority: -5 });
bus.on('document.change', ({ payload: { uri, delta } }) => {
  if (!lengths.has(uri)) throw new RangeError(`unknown document ${uri}`);
  lengths.set(uri, Math.max(0, lengths.get(uri) + delta));
  dirty.add(uri);
});
bus.on('document.change', (event) => {
  if (event.payload.uri.endsWith('.lock')) {
    blocked++;
    event.stopped = true;
  }
}, { priority: 10 });
bus.on('document.save', ({ payload: { uri } }) => {
  if (dirty.delete(uri)) saves++;
});
bus.on('document.close', ({ payload: { uri } }) => {
  lengths.delete(uri);
  dirty.delete(uri);
});

const extensions = ['js', 'md', 'json', 'lock', 'css'];
const uris = Array.from({ length: 60 }, (_, i) => `file:///work/src/module-${i}.${extensions[i % 5]}`);
const watchers = [];
let watcherHits = 0;
let delivered = 0;

for (let step = 0; step < 13000; step++) {
  const uri = uris[random(uris.length)];
  const roll = random(100);
  if (roll < 12) delivered += bus.emit('document.open', { uri, size: random(4000) });
  else if (roll < 75) delivered += bus.emit('document.change', { uri, delta: random(80) - 30 });
  else if (roll < 88) delivered += bus.emit('document.save', { uri });
  else if (roll < 94) delivered += bus.emit('document.close', { uri });
  else delivered += bus.emit(`diagnostics.${roll % 2 ? 'lint' : 'types'}.publish`, { uri, count: random(9) });

  if (step % 400 === 0) {
    const weight = 1 + (step % 7);
    watchers.push(bus.on('diagnostics.**', ({ payload }) => { watcherHits += payload.count * weight; }));
    bus.once('document.save', () => { watcherHits += 1000; }, { priority: 1 });
    if (watchers.length > 6) watchers.shift().dispose();
  }
}

const longest = [...lengths].sort(([a, x], [b, y]) => y - x || (a < b ? -1 : 1)).slice(0, 3);
console.log(`delivered=${delivered} audit=${audit.events}/${audit.hash} watchers=${watcherHits}`);
console.log(`open=${lengths.size} dirty=${dirty.size} saves=${saves} blocked=${blocked}`);
console.log(`failures=${[...failures].map(([key, count]) => `${key}x${count}`).join(',')}`);
console.log(longest.map(([uri, size]) => `${uri.slice(17)}=${size}`).join(' '));
