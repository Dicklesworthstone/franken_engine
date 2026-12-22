'use strict';

// Bundle-size viewer: rolls module sizes up a folder tree, lays the tree out as
// a squarified treemap, and answers "what is under the pointer" queries.

class Rect {
  constructor(x, y, w, h) {
    this.x = x;
    this.y = y;
    this.w = w;
    this.h = h;
  }
  contains(px, py) {
    return px >= this.x && px < this.x + this.w && py >= this.y && py < this.y + this.h;
  }
  inset(margin, header) {
    const w = this.w - margin * 2;
    const h = this.h - margin - header;
    return w > 4 && h > 4 ? new Rect(this.x + margin, this.y + header, w, h) : null;
  }
}

function buildTree(modules) {
  const root = { name: '', size: 0, children: new Map() };
  for (const { path, size } of modules) {
    let node = root;
    node.size += size;
    for (const part of path.split('/')) {
      let child = node.children.get(part);
      if (!child) node.children.set(part, (child = { name: part, size: 0, children: new Map() }));
      child.size += size;
      node = child;
    }
  }
  return root;
}

// Worst aspect ratio of a row of areas laid along a side of the given length.
function worstRatio(sum, smallest, largest, side) {
  const square = side * side;
  const total = sum * sum;
  return Math.max((square * largest) / total, total / (square * smallest));
}

function squarify(items, bounds, place) {
  const free = new Rect(bounds.x, bounds.y, bounds.w, bounds.h);
  const scale = (bounds.w * bounds.h) / items.reduce((sum, { size }) => sum + size, 0);
  let index = 0;
  while (index < items.length) {
    const side = Math.min(free.w, free.h);
    const largest = items[index].size * scale;
    let sum = largest;
    let worst = worstRatio(sum, largest, largest, side);
    let end = index + 1;
    while (end < items.length) {
      const area = items[end].size * scale;
      const ratio = worstRatio(sum + area, area, largest, side);
      if (ratio > worst) break;
      worst = ratio;
      sum += area;
      end++;
    }
    const thickness = sum / side;
    let offset = 0;
    for (; index < end; index++) {
      const length = (items[index].size * scale) / thickness;
      if (free.w >= free.h) place(items[index], new Rect(free.x, free.y + offset, thickness, length));
      else place(items[index], new Rect(free.x + offset, free.y, length, thickness));
      offset += length;
    }
    if (free.w >= free.h) {
      free.x += thickness;
      free.w -= thickness;
    } else {
      free.y += thickness;
      free.h -= thickness;
    }
  }
}

function layout(node, rect, depth = 0) {
  const box = { name: node.name, size: node.size, rect, depth, hidden: 0, children: [] };
  const inner = node.children.size > 0 ? rect.inset(2, depth === 0 ? 0 : 12) : null;
  if (inner) {
    const items = [...node.children.values()].sort((a, b) => b.size - a.size || (a.name < b.name ? -1 : 1));
    squarify(items, inner, (child, childRect) => {
      if (childRect.w < 1.5 || childRect.h < 1.5) box.hidden++;
      else box.children.push(layout(child, childRect, depth + 1));
    });
  }
  return box;
}

function* leaves(box) {
  if (box.children.length === 0) yield box;
  else for (const child of box.children) yield* leaves(child);
}

function hitTest(box, x, y) {
  const trail = [];
  for (let at = box; at; at = at.children.find((child) => child.rect.contains(x, y))) trail.push(at.name);
  return trail;
}

// Green, yellow, then red as a module takes a larger share of the bundle.
function colorFor(share) {
  const t = Math.min(1, Math.sqrt(share) * 11);
  const red = t < 0.5 ? Math.round(80 + 350 * t) : 255;
  const green = t < 0.5 ? 190 : Math.round(190 - 300 * (t - 0.5));
  return (red << 16) | (green << 8) | 60;
}

let seed = 140737;
const random = () => {
  seed = (seed * 16807) % 2147483647;
  return seed / 2147483647;
};

function makeModules(count) {
  const roots = ['node_modules/react-dom', 'node_modules/lodash', 'node_modules/date-tools', 'src/app', 'src/widgets', 'vendor'];
  return Array.from({ length: count }, (_, i) => {
    const folder = roots[Math.floor(random() * random() * roots.length)];
    const nested = random() < 0.6 ? `/part${Math.floor(random() * 9)}` : '';
    const deeper = nested && random() < 0.5 ? `/inner${Math.floor(random() * 5)}` : '';
    const u = random();
    return { path: `${folder}${nested}${deeper}/m${i}.js`, size: Math.ceil(120 + (u * u * u * 60000) / (1 + random() * 4)) };
  });
}

let digest = 0;
const mix = (value) => {
  digest = (Math.imul(digest, 16777619) ^ value) >>> 0;
};
for (const [width, height, count] of [[1280, 720, 700], [390, 844, 450], [1920, 400, 600]]) {
  const tree = buildTree(makeModules(count));
  const map = layout(tree, new Rect(0, 0, width, height));
  let shown = 0;
  let slivers = 0;
  for (const { rect, size } of leaves(map)) {
    shown++;
    const ratio = rect.w > rect.h ? rect.w / rect.h : rect.h / rect.w;
    if (ratio > 4) slivers++;
    mix(Math.round(rect.x * 16) + Math.round(rect.y * 16) * 31 + Math.round(rect.w * 16) * 961);
    mix(colorFor(size / tree.size));
  }
  const hits = new Map();
  for (let i = 0; i < 1000; i++) {
    const trail = hitTest(map, random() * width, random() * height);
    const folder = trail.slice(1, 3).join('/');
    hits.set(folder, (hits.get(folder) ?? 0) + 1);
    mix(trail.length);
  }
  const [name, hitCount] = [...hits].reduce((a, b) => (b[1] > a[1] ? b : a));
  console.log(`${width}x${height}: total=${tree.size} shown=${shown}/${count} slivers=${slivers} most hit ${name || '(edge)'} x${hitCount}`);
}
console.log(`digest=${digest}`);
