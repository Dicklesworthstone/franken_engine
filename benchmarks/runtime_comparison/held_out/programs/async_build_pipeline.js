'use strict';

// Incremental build tool core: tasks with dependencies run through a limited
// pool of async workers, with content hashing, retries and cached outputs.

class TaskError extends Error {
  constructor(task, attempt, options) {
    super(`${task} failed on attempt ${attempt}`, options);
    this.name = 'TaskError';
    this.task = task;
  }
}

class Semaphore {
  constructor(slots) {
    this.free = slots;
    this.waiting = [];
    this.peak = 0;
    this.used = 0;
  }
  async acquire() {
    if (this.free > 0) this.free--;
    else await new Promise((resolve) => this.waiting.push(resolve));
    this.peak = Math.max(this.peak, ++this.used);
  }
  release() {
    this.used--;
    const next = this.waiting.shift();
    if (next) next();
    else this.free++;
  }
}

function hashText(text, start = 0x811c9dc5) {
  let hash = start;
  for (let i = 0; i < text.length; i++) hash = Math.imul(hash ^ text.charCodeAt(i), 0x01000193);
  return hash >>> 0;
}

// Stand-ins for slow file access: resolve after a few turns of the job queue.
async function settle(turns) {
  while (turns-- > 0) await null;
}

class Builder {
  constructor(files, { workers }) {
    this.files = files;
    this.pool = new Semaphore(workers);
    this.cache = new Map();
    this.stats = { built: 0, cached: 0, retries: 0, skipped: 0 };
  }

  async read(name) {
    await settle(1 + (name.length % 3));
    const text = this.files.get(name);
    if (text === undefined) throw new TaskError(name, 0, { cause: 'missing file' });
    return text;
  }

  async compile(name, source, inputs, attempt) {
    await settle(2);
    if (source.includes('flaky') && attempt < 2) throw new TaskError(name, attempt, { cause: 'transient' });
    if (source.includes('syntax error')) throw new TaskError(name, attempt, { cause: 'permanent' });
    const body = source.replace(/\/\/.*$/gm, '').replace(/import (\w+);\n/g, (_, dep) => `/* ${dep}:${inputs.get(dep).toString(36)} */\n`);
    return body.replace(/\s+/g, ' ').trim();
  }

  // One promise per target and build, so shared dependencies build only once.
  build(name, running) {
    if (!running.has(name)) running.set(name, this.run(name, running));
    return running.get(name);
  }

  async run(name, running) {
    const source = await this.read(name);
    const imports = Array.from(source.matchAll(/^import (\w+);$/gm), ([, dep]) => dep);
    const settled = await Promise.allSettled(imports.map((dep) => this.build(dep, running)));
    const broken = settled.find(({ status }) => status === 'rejected');
    if (broken) {
      this.stats.skipped++;
      throw broken.reason;
    }
    const inputs = new Map(imports.map((dep, i) => [dep, settled[i].value.hash]));
    const key = hashText([...inputs.values()].join(), hashText(source));
    const previous = this.cache.get(name);
    if (previous?.key === key) {
      this.stats.cached++;
      return previous;
    }
    await this.pool.acquire();
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const code = await this.compile(name, source, inputs, attempt);
          const output = { key, code, hash: hashText(code) };
          this.cache.set(name, output);
          this.stats.built++;
          return output;
        } catch (error) {
          if (error.cause !== 'transient') throw error;
          this.stats.retries++;
        }
      }
    } finally {
      this.pool.release();
    }
  }

  async *results(targets) {
    const running = new Map();
    const jobs = targets.map((name) => this.build(name, running).then((output) => ({ name, output }), (error) => ({ name, error })));
    for (const job of jobs) yield await job;
  }
}

let seed = 90210;
const random = (limit) => {
  seed = (Math.imul(seed, 1597334677) + 3812015801) >>> 0;
  return (seed >>> 10) % limit;
};
const nameOf = (i) => `mod${i}`;

function makeSource(i, version) {
  const imports = new Set(Array.from({ length: i === 0 ? 0 : random(4) }, () => nameOf(Math.max(0, i - 1 - random(40)))));
  const lines = Array.from({ length: 3 + random(6) }, (_, n) => `  let v${n} = ${random(1000)} * ${n + version}; // note ${n}`);
  const header = random(17) === 0 ? '// flaky\n' : '';
  return `${header}${[...imports].map((dep) => `import ${dep};\n`).join('')}export function f${i}() {\n${lines.join('\n')}\n}`;
}

async function main() {
  const size = 260;
  const files = new Map(Array.from({ length: size }, (_, i) => [nameOf(i), makeSource(i, 1)]));
  const builder = new Builder(files, { workers: 6 });
  const targets = Array.from({ length: size }, (_, i) => nameOf(size - 1 - i));
  const failures = new Map();
  let digest = 0;
  for (let round = 1; round <= 6; round++) {
    let ok = 0;
    for await (const { name, output, error } of builder.results(targets)) {
      if (error) {
        failures.set(error.task, (failures.get(error.task) ?? 0) + 1);
      } else {
        ok++;
        digest = (Math.imul(digest, 31) + output.hash + name.length) >>> 0;
      }
    }
    console.log(`round ${round}: ok=${ok} ${JSON.stringify(builder.stats)}`);
    for (let k = 0; k < 6; k++) {
      const i = 40 + random(size - 40);
      files.set(nameOf(i), k === 0 ? 'syntax error' : makeSource(i, round + 1));
    }
  }
  console.log(`digest=${digest} peak=${builder.pool.peak} failures=${[...failures].map((pair) => pair.join(':')).join(' ')}`);
  console.log(builder.cache.get(nameOf(size - 1)).code.slice(0, 120));
}

main().catch((error) => console.log(`unexpected ${error.name}`));
