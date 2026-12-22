'use strict';

// Build planner for a monorepo tool: resolves package dependencies, reports
// cycles, orders the packages into parallel stages and finds the slowest chain.

class CycleError extends Error {
  constructor(members) {
    super(`dependency cycle: ${members.join(' -> ')}`);
    this.name = 'CycleError';
    this.members = members;
  }
}

class PackageGraph {
  constructor() {
    this.nodes = new Map();
  }

  add({ name, cost, dependencies = {}, devDependencies = {} }) {
    this.nodes.set(name, { name, cost, needs: new Set(Object.keys({ ...devDependencies, ...dependencies })), usedBy: new Set() });
  }

  link() {
    const missing = [];
    for (const node of this.nodes.values()) {
      for (const need of node.needs) {
        const target = this.nodes.get(need);
        if (target) {
          target.usedBy.add(node.name);
        } else {
          missing.push(`${node.name}>${need}`);
          node.needs.delete(need);
        }
      }
    }
    return missing;
  }

  // Tarjan's strongly connected components.
  components() {
    const state = new Map();
    const stack = [];
    const found = [];
    let counter = 0;
    const visit = (name) => {
      const info = { index: counter, low: counter, onStack: true };
      counter++;
      state.set(name, info);
      stack.push(name);
      for (const need of this.nodes.get(name).needs) {
        const other = state.get(need);
        if (!other) info.low = Math.min(info.low, visit(need).low);
        else if (other.onStack) info.low = Math.min(info.low, other.index);
      }
      if (info.low === info.index) {
        const group = [];
        let member;
        do {
          member = stack.pop();
          state.get(member).onStack = false;
          group.push(member);
        } while (member !== name);
        if (group.length > 1) found.push(group.sort());
      }
      return info;
    };
    for (const name of this.nodes.keys()) if (!state.has(name)) visit(name);
    return found;
  }

  stages() {
    const waiting = new Map();
    let ready = [];
    for (const { name, needs } of this.nodes.values()) {
      waiting.set(name, needs.size);
      if (needs.size === 0) ready.push(name);
    }
    const result = [];
    let placed = 0;
    while (ready.length) {
      ready.sort((a, b) => this.nodes.get(b).cost - this.nodes.get(a).cost || (a < b ? -1 : 1));
      result.push(ready);
      placed += ready.length;
      const following = [];
      for (const name of ready) {
        for (const user of this.nodes.get(name).usedBy) {
          const left = waiting.get(user) - 1;
          waiting.set(user, left);
          if (left === 0) following.push(user);
        }
      }
      ready = following;
    }
    if (placed !== this.nodes.size) throw new CycleError(this.components()[0]);
    return result;
  }
}

function criticalPath(graph, stages) {
  const best = new Map();
  let tail = null;
  for (const name of stages.flat()) {
    const { cost, needs } = graph.nodes.get(name);
    let via = null;
    for (const need of needs) if (via === null || best.get(need).total > best.get(via).total) via = need;
    const total = cost + (via === null ? 0 : best.get(via).total);
    best.set(name, { total, via });
    if (tail === null || total > best.get(tail).total) tail = name;
  }
  const chain = [];
  for (let at = tail; at !== null; at = best.get(at).via) chain.unshift(at);
  return { total: best.get(tail).total, chain };
}

let seed = 9176;
const random = (limit) => {
  seed = (seed * 48271) % 2147483647;
  return seed % limit;
};

function makeWorkspace(size, backEdges) {
  const graph = new PackageGraph();
  const nameOf = (i) => `@acme/${['core', 'ui', 'cli', 'docs'][i % 4]}-${i}`;
  for (let i = 0; i < size; i++) {
    const manifest = { name: nameOf(i), cost: 5 + random(95), dependencies: {}, devDependencies: {} };
    for (let k = random(7); k > 0 && i > 0; k--) manifest.dependencies[nameOf(random(i))] = `^${random(5)}.0.0`;
    if (random(4) === 0) manifest.devDependencies[`external-${random(30)}`] = '*';
    if (random(1000) < backEdges && i + 9 < size) manifest.devDependencies[nameOf(i + 1 + random(8))] = '*';
    graph.add(manifest);
  }
  return graph;
}

let checksum = 0;
let cycles = 0;
const report = [];
for (let round = 0; round < 9; round++) {
  const graph = makeWorkspace(320, round % 3 === 2 ? 60 : 0);
  const missing = graph.link();
  try {
    const stages = graph.stages();
    const { total, chain } = criticalPath(graph, stages);
    stages.forEach((names, level) => {
      for (const name of names) checksum = (Math.imul(checksum, 131) + name.length * (level + 1) + graph.nodes.get(name).cost) >>> 0;
    });
    report.push(`#${round} stages=${stages.length} missing=${missing.length} slowest=${total} via ${chain.length} ending ${chain.at(-1)}`);
  } catch (error) {
    if (!(error instanceof CycleError)) throw error;
    const groups = graph.components();
    cycles += groups.length;
    checksum = (checksum ^ groups.reduce((sum, group) => sum * 7 + group.join().length, 1)) >>> 0;
    report.push(`#${round} ${error.message.slice(0, 70)}`);
  }
}
console.log(report.join('\n'));
console.log(`cycles=${cycles} checksum=${checksum}`);
