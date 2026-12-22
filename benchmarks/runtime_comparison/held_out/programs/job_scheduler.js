'use strict';

// Background job scheduler for a chat bot, run against a virtual clock:
// one-off jobs, repeating jobs, and flaky jobs that back off and retry.

class BinaryHeap {
  #items = [];
  #before;

  constructor(before) {
    this.#before = before;
  }

  peek() {
    return this.#items[0];
  }

  push(item) {
    const items = this.#items;
    let index = items.push(item) - 1;
    while (index > 0) {
      const parent = (index - 1) >> 1;
      if (!this.#before(item, items[parent])) break;
      items[index] = items[parent];
      index = parent;
    }
    items[index] = item;
  }

  pop() {
    const items = this.#items;
    const top = items[0];
    const last = items.pop();
    if (items.length === 0) return top;
    let index = 0;
    for (;;) {
      let child = index * 2 + 1;
      if (child + 1 < items.length && this.#before(items[child + 1], items[child])) child++;
      if (child >= items.length || !this.#before(items[child], last)) break;
      items[index] = items[child];
      index = child;
    }
    items[index] = last;
    return top;
  }
}

class Job {
  static #nextId = 1;

  constructor(name, runAt, { priority = 0, duration = 1 } = {}) {
    Object.assign(this, { id: Job.#nextId++, name, runAt, priority, duration, runs: 0 });
  }

  run() {
    this.runs++;
    return this.duration;
  }

  // Returns the next time to run, or null when the job is finished.
  reschedule(finishedAt, error) {
    if (error) throw error;
    return null;
  }
}

class RepeatingJob extends Job {
  constructor(name, runAt, { every, times = Infinity, ...options }) {
    super(name, runAt, options);
    this.every = every;
    this.remaining = times;
  }

  reschedule(finishedAt, error) {
    if (--this.remaining <= 0) return super.reschedule(finishedAt, error);
    const missed = Math.floor((finishedAt - this.runAt) / this.every);
    return this.runAt + this.every * (missed + 1);
  }
}

class FlakyJob extends Job {
  constructor(name, runAt, { failures, ...options }) {
    super(name, runAt, options);
    this.failures = failures;
  }

  run() {
    const duration = super.run();
    if (this.runs <= this.failures) throw new Error(`${this.name} failed attempt ${this.runs}`);
    return duration;
  }

  reschedule(finishedAt, error) {
    return error && this.runs < 4 ? finishedAt + 5 * 2 ** this.runs : super.reschedule(finishedAt, error);
  }
}

class Scheduler {
  constructor(workers) {
    this.queue = new BinaryHeap((a, b) => (a.runAt - b.runAt || b.priority - a.priority || a.id - b.id) < 0);
    this.workers = Array.from({ length: workers }, (_, index) => ({ index, freeAt: 0, busy: 0, jobs: 0 }));
    this.history = [];
    this.abandoned = [];
  }

  runUntil(limit) {
    while (this.queue.peek()?.runAt <= limit) {
      const job = this.queue.pop();
      const worker = this.workers.reduce((best, w) => (w.freeAt < best.freeAt ? w : best));
      const start = Math.max(worker.freeAt, job.runAt);
      let failure = null;
      let took = 1;
      try {
        took = job.run();
      } catch (error) {
        failure = error;
      }
      worker.freeAt = start + took;
      worker.busy += took;
      worker.jobs++;
      this.history.push({ id: job.id, start, late: start - job.runAt, worker: worker.index, ok: failure === null });
      try {
        const next = job.reschedule(worker.freeAt, failure);
        if (next !== null) {
          job.runAt = next;
          this.queue.push(job);
        }
      } catch (error) {
        this.abandoned.push(error.message);
      }
    }
  }
}

let seed = 4242;
const random = (limit) => {
  seed = (Math.imul(seed, 22695477) + 1) >>> 0;
  return (seed >>> 16) % limit;
};

const scheduler = new Scheduler(4);
for (let i = 0; i < 1500; i++) {
  const at = random(9000);
  const options = { priority: random(5), duration: 1 + random(12) };
  const kind = random(10);
  if (kind < 6) scheduler.queue.push(new Job(`send-${i}`, at, options));
  else if (kind < 8) scheduler.queue.push(new RepeatingJob(`poll-${i}`, at, { ...options, every: 60 + random(300), times: 1 + random(9) }));
  else scheduler.queue.push(new FlakyJob(`sync-${i}`, at, { ...options, failures: random(6) }));
}
scheduler.runUntil(8000);

const { history, abandoned, workers } = scheduler;
let digest = 1;
for (const { id, start, worker, ok } of history) digest = (Math.imul(digest, 48271) + id * 5 + start + worker + (ok ? 0 : 99)) >>> 0;
const late = history.map((entry) => entry.late).sort((a, b) => b - a);
console.log(`ran=${history.length} digest=${digest} waiting time total=${late.reduce((a, b) => a + b)} worst=${late.slice(0, 3)}`);
console.log(`failures=${history.filter((entry) => !entry.ok).length} abandoned=${abandoned.length} last="${abandoned.at(-1)}"`);
console.log(workers.map((w) => `w${w.index}:${w.jobs}/${w.busy}`).join(' '));
