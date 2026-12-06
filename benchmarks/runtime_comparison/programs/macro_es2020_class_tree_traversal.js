// Real ES2020 Macro-Benchmark: Class-based Tree Traversal
// Exercises ES2020 `class`, default parameters, destructuring, arrow callbacks,
// recursive construction, DFS/BFS traversal, and deterministic JSON digesting.

class TreeNode {
  constructor(value, left = null, right = null) {
    this.value = value;
    this.left = left;
    this.right = right;
    this.meta = { visits: 0, tag: value % 7 };
  }

  visit() {
    this.meta.visits += 1;
    return this.value;
  }

  isLeaf() {
    return !this.left && !this.right;
  }

  childCount() {
    let count = 0;
    if (this.left) count += 1;
    if (this.right) count += 1;
    return count;
  }
}

function buildTree(depth, seed = 1, gen = (v) => (v * 3 + 1) % 997) {
  if (depth <= 0) {
    return null;
  }
  const value = gen(seed);
  return new TreeNode(
    value,
    buildTree(depth - 1, seed * 2, gen),
    buildTree(depth - 1, seed * 2 + 1, gen),
  );
}

function dfsSum(node) {
  if (!node) return { sum: 0, leaves: 0, edges: 0 };
  const visited = node.visit();
  const { left, right } = node;
  const l = dfsSum(left);
  const r = dfsSum(right);
  return {
    sum: visited + l.sum + r.sum,
    leaves: (node.isLeaf() ? 1 : 0) + l.leaves + r.leaves,
    edges: node.childCount() + l.edges + r.edges,
  };
}

function bfsVisitOrder(root) {
  const queue = [root];
  let head = 0;
  let weighted = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    weighted += cur.visit() * ((head % 11) + 1);
    if (cur.left) queue.push(cur.left);
    if (cur.right) queue.push(cur.right);
  }
  return { visited: head, weighted };
}

const tree = buildTree(8);
const dfs = dfsSum(tree);
const bfs = bfsVisitOrder(tree);
const snapshot = JSON.stringify({
  dfsSum: dfs.sum,
  leaves: dfs.leaves,
  edges: dfs.edges,
  bfsVisited: bfs.visited,
  bfsWeighted: bfs.weighted,
  rootVisits: tree.meta.visits,
});
console.log(snapshot);
