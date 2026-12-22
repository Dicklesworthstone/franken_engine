'use strict';

// File-metadata caches for a language server: an LRU cache, a variant with
// expiry, and a two-tier cache, all driven by the same simulated request log.

class Cache {
  constructor(capacity) {
    if (!Number.isInteger(capacity) || capacity < 1) throw new RangeError('capacity must be a positive integer');
    this.capacity = capacity;
    this.stats = { hits: 0, misses: 0, evictions: 0 };
  }

  fetch(key, load) {
    const found = this.get(key);
    if (found !== undefined) {
      this.stats.hits++;
      return found;
    }
    this.stats.misses++;
    const value = load(key);
    this.set(key, value);
    return value;
  }

  describe() {
    const { hits, misses, evictions } = this.stats;
    return `${this.constructor.name}: ${hits}/${hits + misses} (${((hits * 100) / (hits + misses)).toFixed(2)}%) evicted=${evictions}`;
  }
}

class LruCache extends Cache {
  constructor(capacity) {
    super(capacity);
    this.entries = new Map();
    this.head = { key: null, value: null, prev: null, next: null };
    this.head.prev = this.head.next = this.head;
  }

  unlink(node) {
    node.prev.next = node.next;
    node.next.prev = node.prev;
  }

  pushFront(node) {
    node.next = this.head.next;
    node.prev = this.head;
    node.next.prev = node;
    this.head.next = node;
  }

  get(key) {
    const node = this.entries.get(key);
    if (!node) return undefined;
    this.unlink(node);
    this.pushFront(node);
    return node.value;
  }

  set(key, value) {
    let node = this.entries.get(key);
    if (node) {
      node.value = value;
      this.unlink(node);
    } else {
      if (this.entries.size >= this.capacity) this.evict(this.head.prev);
      node = { key, value, prev: null, next: null };
      this.entries.set(key, node);
    }
    this.pushFront(node);
  }

  evict(node) {
    this.unlink(node);
    this.entries.delete(node.key);
    this.stats.evictions++;
    this.onEvict?.(node.key, node.value);
  }

  *[Symbol.iterator]() {
    for (let node = this.head.next; node !== this.head; node = node.next) yield [node.key, node.value];
  }
}

class ExpiringCache extends LruCache {
  constructor(capacity, lifetime, clock) {
    super(capacity);
    this.lifetime = lifetime;
    this.clock = clock;
  }

  get(key) {
    const node = this.entries.get(key);
    if (node && this.clock() - node.value.storedAt > this.lifetime) {
      this.evict(node);
      return undefined;
    }
    return super.get(key)?.data;
  }

  set(key, data) {
    super.set(key, { data, storedAt: this.clock() });
  }
}

class TieredCache extends LruCache {
  constructor(hot, cold) {
    super(hot);
    this.cold = new LruCache(cold);
    this.onEvict = (key, value) => this.cold.set(key, value);
  }

  get(key) {
    const hot = super.get(key);
    if (hot !== undefined) return hot;
    const cold = this.cold.get(key);
    if (cold !== undefined) this.set(key, cold);
    return cold;
  }
}

let seed = 31337;
const random = () => {
  seed = (Math.imul(seed, 69069) + 1) >>> 0;
  return seed / 4294967296;
};

// Requests cluster around a slowly moving "working set" of files.
const requests = Array.from({ length: 9000 }, (_, i) => {
  const focus = Math.floor(i / 1000) * 60;
  const spread = random() < 0.8 ? 120 : 1500;
  return `src/pkg${Math.floor(random() * random() * spread + focus) % 1700}/index.ts`;
});

let now = 0;
let loads = 0;
const loadMetadata = (path) => {
  loads++;
  let version = now;
  for (let i = 3; i < path.length; i++) version = (version * 31 + path.charCodeAt(i)) % 65521;
  return { path, version, exports: ['default', `v${version % 100}`] };
};

const caches = [new LruCache(150), new ExpiringCache(150, 900, () => now), new TieredCache(40, 160)];
const sums = caches.map(() => 0);
for (const path of requests) {
  now++;
  caches.forEach((cache, i) => {
    const { version, exports: [, second] } = cache.fetch(path, loadMetadata);
    sums[i] = (sums[i] * 3 + version + second.length) % 1000003;
  });
}

caches.forEach((cache, i) => {
  const order = [...cache].map(([key]) => key.slice(4, -9));
  console.log(`${cache.describe()} sum=${sums[i]} recent=${order.slice(0, 4).join()} oldest=${order.at(-1)}`);
});
console.log(`loads=${loads}`);
