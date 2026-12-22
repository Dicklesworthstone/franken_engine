'use strict';

// "Reflow comment" command: strips comment prefixes, wraps paragraphs so that
// line lengths are as even as possible, and restores prefixes and list indents.

function displayWidth(word) {
  let width = 0;
  for (const ch of word) {
    const code = ch.codePointAt(0);
    width += code >= 0x1100 && (code <= 0x115f || (code >= 0x2e80 && code <= 0x9fff) || code >= 0x1f300) ? 2 : 1;
  }
  return width;
}

// Choose breaks that minimize the sum of squared trailing space.
function balancedBreaks(widths, limit) {
  const n = widths.length;
  const cost = new Float64Array(n + 1).fill(Infinity);
  const next = new Int32Array(n + 1);
  cost[n] = 0;
  for (let start = n - 1; start >= 0; start--) {
    let length = -1;
    for (let end = start; end < n; end++) {
      length += widths[end] + 1;
      if (length > limit && end > start) break;
      const slack = Math.max(0, limit - length);
      const overflow = Math.max(0, length - limit);
      const penalty = end === n - 1 ? 0 : slack * slack;
      const total = penalty + overflow * 1000 + cost[end + 1];
      if (total < cost[start]) {
        cost[start] = total;
        next[start] = end + 1;
      }
    }
  }
  const breaks = [];
  for (let at = 0; at < n; at = next[at]) breaks.push([at, next[at]]);
  return { breaks, cost: cost[0] };
}

function justify(words, widths, limit) {
  const gaps = words.length - 1;
  const spare = limit - widths.reduce((a, b) => a + b, 0);
  if (gaps === 0 || spare > gaps * 3) return words.join(' ');
  const each = Math.floor(spare / gaps);
  const extra = spare % gaps;
  return words.reduce((line, word, i) => line + ' '.repeat(each + (i <= extra ? 1 : 0)) + word);
}

function parseBlocks(comment) {
  const blocks = [];
  let block = null;
  for (const line of comment.split('\n')) {
    const [, prefix, body] = /^(\s*(?:\/\/+|#+|\*)\s?)?(.*)$/.exec(line);
    const bullet = /^(\s*(?:[-*]|\d+[.)])\s+)(.*)$/.exec(body);
    if (body.trim() === '') {
      block = null;
      blocks.push({ prefix: prefix ?? '', blank: true });
    } else if (bullet || block === null || block.prefix !== (prefix ?? '')) {
      block = { prefix: prefix ?? '', lead: bullet?.[1] ?? '', words: (bullet?.[2] ?? body).trim().split(/\s+/) };
      blocks.push(block);
    } else {
      block.words.push(...body.trim().split(/\s+/));
    }
  }
  return blocks;
}

function reflow(comment, { width = 72, align = 'left' } = {}) {
  const out = [];
  let raggedness = 0;
  for (const { prefix, lead, words, blank } of parseBlocks(comment)) {
    if (blank) {
      out.push(prefix.trimEnd());
      continue;
    }
    const widths = words.map(displayWidth);
    const limit = Math.max(10, width - prefix.length - lead.length);
    const { breaks, cost } = balancedBreaks(widths, limit);
    raggedness += cost;
    breaks.forEach(([from, to], i) => {
      const part = words.slice(from, to);
      const last = i === breaks.length - 1;
      const text = align === 'justify' && !last ? justify(part, widths.slice(from, to), limit) : part.join(' ');
      out.push(prefix + (i === 0 ? lead : ' '.repeat(lead.length)) + text);
    });
  }
  return { lines: out, raggedness };
}

let state = 0x1f2e3d4c;
const random = (limit) => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % limit;
};

const SYLLABLES = ['re', 'con', 'fig', 'u', 'ra', 'tion', 'load', 'er', 'mod', 'ule', 'cache', 'in', 'valid', 'ate', 'the', 'a'];
const RARE = ['naïve', '設定ファイル', 'https://example.test/a/very/long/path/that/does/not/fit?query=1', '🚀', 'O(n²)', 'ディスク'];
const makeWord = () => {
  if (random(25) === 0) return RARE[random(RARE.length)];
  let word = '';
  for (let i = 1 + random(4); i > 0; i--) word += SYLLABLES[random(SYLLABLES.length)];
  return random(12) === 0 ? `${word},` : word;
};

function makeComment(prefix) {
  const lines = [];
  for (let p = 2 + random(4); p > 0; p--) {
    const bullets = random(3) === 0;
    for (let l = 3 + random(9); l > 0; l--) {
      const lead = bullets && l % 3 === 0 ? (random(2) ? '- ' : `${l}. `) : '';
      lines.push(`${prefix} ${lead}${Array.from({ length: 4 + random(16) }, makeWord).join(' ')}`);
    }
    lines.push(prefix);
  }
  return lines.join('\n');
}

let hash = 2166136261;
let lineCount = 0;
let longest = 0;
let raggedness = 0;
let sample;
for (let i = 0; i < 45; i++) {
  const comment = makeComment(['//', '#', ' *'][i % 3]);
  const options = { width: 48 + random(6) * 8, ...(i % 2 && { align: 'justify' }) };
  const result = reflow(comment, options);
  raggedness += result.raggedness;
  lineCount += result.lines.length;
  for (const line of result.lines) {
    longest = Math.max(longest, displayWidth(line));
    for (let c = 0; c < line.length; c++) hash = Math.imul(hash ^ line.charCodeAt(c), 16777619) >>> 0;
  }
  if (i === 31) sample = result.lines.slice(0, 5);
}
console.log(`lines=${lineCount} longest=${longest} raggedness=${raggedness} hash=${hash.toString(16)}`);
console.log(sample.join('\n'));
