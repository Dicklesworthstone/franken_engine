// Line diff for a "compare with saved" command: Myers' algorithm, grouped into
// unified hunks, then applied back to the old text to prove the patch is right.

function diffLines(before, after) {
  var ids = new Map();
  function intern(lines) {
    return Int32Array.from(lines, function (line) {
      var id = ids.get(line);
      if (id === undefined) {
        id = ids.size;
        ids.set(line, id);
      }
      return id;
    });
  }
  var a = intern(before);
  var b = intern(after);
  var max = a.length + b.length;
  var frontier = new Int32Array(2 * max + 2);
  var trace = [];
  var x, y;

  search: for (var d = 0; d <= max; d++) {
    trace.push(frontier.slice(max - d, max + d + 2));
    for (var k = -d; k <= d; k += 2) {
      if (k === -d || (k !== d && frontier[max + k - 1] < frontier[max + k + 1])) x = frontier[max + k + 1];
      else x = frontier[max + k - 1] + 1;
      y = x - k;
      while (x < a.length && y < b.length && a[x] === b[y]) {
        x++;
        y++;
      }
      frontier[max + k] = x;
      if (x >= a.length && y >= b.length) break search;
    }
  }

  // Walk the saved frontiers backwards to recover the edit script.
  var edits = [];
  x = a.length;
  y = b.length;
  for (d = trace.length - 1; d >= 0; d--) {
    var saved = trace[d];
    var diagonal = x - y;
    var fromAbove = diagonal === -d || (diagonal !== d && saved[d + diagonal - 1] < saved[d + diagonal + 1]);
    var previous = fromAbove ? diagonal + 1 : diagonal - 1;
    var startX = d === 0 ? 0 : saved[d + previous];
    var startY = d === 0 ? 0 : startX - previous;
    while (x > startX && y > startY) {
      x--;
      y--;
      edits.push({ op: ' ', text: before[x], oldLine: x, newLine: y });
    }
    if (d === 0) break;
    if (fromAbove) edits.push({ op: '+', text: after[--y], oldLine: x, newLine: y });
    else edits.push({ op: '-', text: before[--x], oldLine: x, newLine: y });
  }
  return edits.reverse();
}

function toHunks(edits, context) {
  var hunks = [];
  var current = null;
  var lastChange = -Infinity;
  edits.forEach(function (edit, index) {
    if (edit.op === ' ') return;
    if (current === null || index - lastChange > context * 2) {
      if (current) current.end = Math.min(edits.length, lastChange + context + 1);
      current = { start: Math.max(0, index - context), end: 0 };
      hunks.push(current);
    }
    lastChange = index;
  });
  if (current) current.end = Math.min(edits.length, lastChange + context + 1);
  return hunks.map(function (range) {
    var lines = edits.slice(range.start, range.end);
    var removed = lines.filter(function (l) { return l.op !== '+'; }).length;
    var added = lines.filter(function (l) { return l.op !== '-'; }).length;
    var header = '@@ -' + (lines[0].oldLine + 1) + ',' + removed + ' +' + (lines[0].newLine + 1) + ',' + added + ' @@';
    return { header: header, oldStart: lines[0].oldLine, lines: lines };
  });
}

function applyPatch(before, hunks) {
  var out = [];
  var cursor = 0;
  hunks.forEach(function (hunk) {
    while (cursor < hunk.oldStart) out.push(before[cursor++]);
    hunk.lines.forEach(function (line) {
      if (line.op === '+') {
        out.push(line.text);
        return;
      }
      if (before[cursor] !== line.text) throw new Error('patch does not apply at line ' + (cursor + 1));
      if (line.op === ' ') out.push(line.text);
      cursor++;
    });
  });
  return out.concat(before.slice(cursor));
}

var state = 0x2545f491;
function random(limit) {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return (state >>> 0) % limit;
}

var STATEMENTS = ['let total = 0;', 'return total;', 'if (!item) continue;', '}', '', 'total += item.price;', 'log(item);'];
function makeLine() {
  var indent = '  '.repeat(random(4));
  return random(3) === 0 ? indent + 'call' + random(500) + '(arg' + random(9) + ');' : indent + STATEMENTS[random(STATEMENTS.length)];
}

function mutate(lines, count) {
  var copy = lines.slice();
  for (var i = 0; i < count; i++) {
    var at = random(copy.length);
    var kind = random(4);
    if (kind === 0) copy.splice(at, 1 + random(4));
    else if (kind === 1) copy.splice(at, 0, makeLine(), makeLine());
    else if (kind === 2) copy[at] = copy[at] + ' // edited';
    else copy.splice(random(copy.length), 0, ...copy.splice(at, 5));
  }
  return copy;
}

var saved = Array.from({ length: 900 }, makeLine);
var hash = 5381;
var totals = { hunks: 0, added: 0, removed: 0 };
var sample = '';
for (var revision = 1; revision <= 12; revision++) {
  var edited = mutate(saved, 12 + revision * 4);
  var hunks = toHunks(diffLines(saved, edited), 3);
  if (applyPatch(saved, hunks).join('\n') !== edited.join('\n')) throw new Error('round trip failed');
  hunks.forEach(function (hunk) {
    var text = hunk.header;
    hunk.lines.forEach(function (line) {
      if (line.op === '+') totals.added++;
      if (line.op === '-') totals.removed++;
      text += '\n' + line.op + line.text;
    });
    for (var i = 0; i < text.length; i++) hash = (hash * 33 + text.charCodeAt(i)) >>> 0;
    if (revision === 12 && !sample) sample = text;
  });
  totals.hunks += hunks.length;
  saved = edited;
}
console.log('hunks=' + totals.hunks + ' added=' + totals.added + ' removed=' + totals.removed + ' lines=' + saved.length);
console.log('hash=' + hash);
console.log(sample);
