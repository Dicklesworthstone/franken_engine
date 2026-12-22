'use strict';

// Reactive state for a sidebar panel: signals, cached computed values with
// automatic dependency tracking, and effects flushed together in a microtask.

const stats = { computed: 0, effects: 0 };
const pending = new Set();
let observer = null;
let flushing = null;
let effectCount = 0;

function track(subscribers) {
  if (!observer) return;
  subscribers.add(observer);
  observer.sources.add(subscribers);
}

function release(node) {
  for (const subscribers of node.sources) subscribers.delete(node);
  node.sources.clear();
}

function runWith(node, fn) {
  const outer = observer;
  release(node);
  observer = node;
  const result = fn();
  observer = outer;
  return result;
}

function flush() {
  flushing = null;
  const batch = [...pending].sort((a, b) => a.order - b.order);
  pending.clear();
  for (const effect of batch) if (!effect.disposed) effect.run();
}

const notify = (subscribers) => [...subscribers].forEach((node) => node.invalidate());

function signal(value) {
  const subscribers = new Set();
  return {
    get value() {
      track(subscribers);
      return value;
    },
    set value(next) {
      if (Object.is(next, value)) return;
      value = next;
      notify(subscribers);
    },
  };
}

function computed(compute) {
  const subscribers = new Set();
  let cached;
  let stale = true;
  const node = {
    sources: new Set(),
    invalidate() {
      if (stale) return;
      stale = true;
      notify(subscribers);
    },
  };
  return {
    get value() {
      track(subscribers);
      if (stale) {
        stats.computed++;
        cached = runWith(node, compute);
        stale = false;
      }
      return cached;
    },
  };
}

function effect(fn) {
  let cleanup;
  const node = {
    order: effectCount++,
    sources: new Set(),
    disposed: false,
    invalidate() {
      pending.add(node);
      flushing ??= Promise.resolve().then(flush);
    },
    run() {
      stats.effects++;
      cleanup?.();
      cleanup = runWith(node, fn);
    },
  };
  node.run();
  return () => {
    node.disposed = true;
    cleanup?.();
    release(node);
  };
}

let seed = 1999;
const random = (limit) => {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return Math.floor((seed / 4294967296) * limit);
};

async function main() {
  // The panel: a filterable, sortable task list with per-project totals.
  const PROJECTS = ['engine', 'docs', 'website', 'tools'];
  const tasks = Array.from({ length: 80 }, (_, id) => ({
    id,
    title: `${['fix', 'write', 'review', 'plan'][random(4)]} item ${id}`,
    project: signal(PROJECTS[random(4)]),
    minutes: signal(5 + random(120)),
    done: signal(random(3) === 0),
  }));
  const filter = signal('');
  const showDone = signal(false);

  const visible = computed(() => tasks.filter((task) => (showDone.value || !task.done.value) && task.title.includes(filter.value)));
  const sorted = computed(() => [...visible.value].sort((a, b) => b.minutes.value - a.minutes.value || a.id - b.id));
  const totals = new Map(PROJECTS.map((name) => [
    name,
    computed(() => tasks.reduce((sum, { project, minutes, done }) => (project.value === name && !done.value ? sum + minutes.value : sum), 0)),
  ]));

  let digest = 0;
  const headlines = [];
  const mounted = new Set();
  effect(() => {
    for (const { id, minutes } of sorted.value.slice(0, 12)) digest = (Math.imul(digest, 131) + id * 1000 + minutes.value) >>> 0;
  });
  effect(() => {
    const [name, minutes] = [...totals].map(([key, total]) => [key, total.value]).reduce((a, b) => (b[1] > a[1] ? b : a));
    headlines.push(`${name} needs ${Math.floor(minutes / 60)}h${minutes % 60}`);
  });
  const rows = Array.from({ length: 5 }, (_, row) => effect(() => {
    const title = `${row}:${sorted.value[row]?.title ?? 'empty'}`;
    mounted.add(title);
    return () => mounted.delete(title);
  }));

  for (let tick = 0; tick < 200; tick++) {
    for (let n = 1 + random(4); n > 0; n--) {
      const task = tasks[random(tasks.length)];
      const action = random(12);
      if (action < 5) task.minutes.value = Math.max(0, task.minutes.value + random(41) - 20);
      else if (action < 8) task.done.value = !task.done.value;
      else if (action === 8) task.project.value = PROJECTS[random(4)];
      else if (action === 9) filter.value = ['', 'fix', 'e', 'item 1', 'nothing'][random(5)];
      else showDone.value = !showDone.value;
    }
    await flushing;
    if (tick === 100) rows.splice(1, 2).forEach((stop) => stop());
  }

  console.log(`digest=${digest} mounted=${[...mounted].join()} ${JSON.stringify(stats)}`);
  console.log(`headlines=${headlines.length} last="${headlines.at(-1)}"`);
  console.log([...totals].map(([name, total]) => `${name}=${total.value}`).join(' '));
}

main();
