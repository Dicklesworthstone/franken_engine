// Real ES2020 Macro-Benchmark: Destructuring, Closures, Map/Set & HOF Pipeline
// Exercises lexical `let`/`const`, closures, object/array destructuring with
// defaults and rest elements, `Map`/`Set`, and `map`/`filter`/`reduce`.

function makeScorer(multiplier, bias = 3) {
  let invocations = 0;
  return ({ value = 0, weight = 1, tags: [primary = "base", ...extra] = [] }) => {
    invocations += 1;
    const tagBonus = primary.length + extra.length * 2;
    return {
      score: value * weight * multiplier + bias + tagBonus,
      seq: invocations,
      primary,
    };
  };
}

const scorer = makeScorer(5, 7);
const items = [];
const palette = ["alpha", "beta", "gamma", "delta"];
for (let i = 0; i < 400; i++) {
  const primary = palette[i % palette.length];
  const tags = i % 3 === 0 ? [primary, "hot", "verified"] : [primary];
  items.push({
    value: (i * 17) % 113,
    weight: (i % 4) + 1,
    tags,
  });
}

const scored = items.map((entry) => scorer(entry));
const high = scored.filter(({ score }) => score >= 250);
const byTag = new Map();
const distinctTags = new Set();

for (const { primary, score } of high) {
  distinctTags.add(primary);
  byTag.set(primary, (byTag.get(primary) || 0) + score);
}

const total = high.reduce((acc, { score, seq }) => acc + score + (seq % 7), 0);
const summary = [...distinctTags]
  .sort()
  .map((tag) => `${tag}:${byTag.get(tag)}`)
  .join(",");

console.log(`${high.length}|${total}|${summary}`);
