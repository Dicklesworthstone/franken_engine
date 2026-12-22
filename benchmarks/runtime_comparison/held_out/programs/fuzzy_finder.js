// Fuzzy file finder, as behind an editor's "quick open" box. Scores each path
// against the query with a small dynamic program that rewards word starts and runs.

var NEVER = -10000;

function isSeparator(code) {
  return code === 47 || code === 45 || code === 95 || code === 46 || code === 32;
}

function bonusAt(text, index) {
  if (index === 0) return 10;
  var before = text.charCodeAt(index - 1);
  var here = text.charCodeAt(index);
  if (before === 47) return 9;
  if (isSeparator(before)) return 7;
  if (before >= 97 && before <= 122 && here >= 65 && here <= 90) return 6;
  return 0;
}

function Matcher(maxLength) {
  this.width = maxLength + 1;
  this.ending = new Int16Array(this.width * 32);
  this.best = new Int16Array(this.width * 32);
}

// Cheap test that rejects most candidates before the table is filled.
Matcher.prototype.contains = function (query, lower) {
  var from = 0;
  for (var i = 0; i < query.length; i++) {
    from = lower.indexOf(query[i], from) + 1;
    if (from === 0) return false;
  }
  return true;
};

Matcher.prototype.score = function (query, entry) {
  var rows = query.length;
  var columns = entry.path.length;
  if (rows > 31 || columns >= this.width || !this.contains(query, entry.lower)) return null;
  var ending = this.ending;
  var best = this.best;
  for (var i = 0; i < rows; i++) {
    var wanted = query.charCodeAt(i);
    var row = i * this.width;
    var running = NEVER;
    for (var j = 0; j < columns; j++) {
      var value = NEVER;
      if (entry.lower.charCodeAt(j) === wanted) {
        if (i === 0) {
          value = entry.bonus[j] - Math.min(j, 15);
        } else if (j > 0) {
          var diagonal = row - this.width + j - 1;
          var viaRun = ending[diagonal] + 8;
          var viaGap = best[diagonal] + entry.bonus[j] - 2;
          value = viaRun > viaGap ? viaRun : viaGap;
        }
        if (value > NEVER) value += 4;
      }
      ending[row + j] = Math.max(value, NEVER);
      running = Math.max(running - 1, value, NEVER);
      best[row + j] = running;
    }
  }
  var last = (rows - 1) * this.width;
  var score = best[last + columns - 1];
  return score <= NEVER / 2 ? null : { score: score, positions: this.trace(query, entry, last, columns) };
};

Matcher.prototype.trace = function (query, entry, row, columns) {
  var positions = [];
  var j = columns - 1;
  for (var i = query.length - 1; i >= 0; i--, row -= this.width, j--) {
    while (j > 0 && this.ending[row + j] !== this.best[row + j]) j--;
    positions.unshift(j);
  }
  return positions;
};

function compareResults(a, b) {
  return b.score - a.score || a.entry.path.length - b.entry.path.length || (a.entry.path < b.entry.path ? -1 : 1);
}

function search(matcher, entries, query, limit) {
  var needle = query.toLowerCase().replace(/\s+/g, '');
  var top = [];
  var matched = 0;
  entries.forEach(function (entry) {
    var result = matcher.score(needle, entry);
    if (!result) return;
    matched++;
    var candidate = { entry: entry, score: result.score, positions: result.positions };
    if (top.length === limit && compareResults(candidate, top[limit - 1]) > 0) return;
    top.push(candidate);
    top.sort(compareResults);
    if (top.length > limit) top.pop();
  });
  return { matched: matched, top: top };
}

function highlight(path, positions) {
  var out = '';
  for (var i = 0; i < path.length; i++) out += positions.indexOf(i) >= 0 ? '[' + path[i] + ']' : path[i];
  return out;
}

var state = 987654321;
function random(limit) {
  state = (Math.imul(state, 1566083941) + 2531011) >>> 0;
  return (state >>> 11) % limit;
}

var FOLDERS = ['src', 'components', 'hooks', 'server', 'api', 'shared-utils', 'views', 'legacy_code', 'testData', 'i18n'];
var WORDS = ['User', 'Profile', 'Table', 'Button', 'Fetch', 'Cache', 'Router', 'Panel', 'Search', 'Index', 'Color', 'Theme'];
var SUFFIXES = ['.js', '.ts', '.test.js', '.css', '.d.ts', '.json'];

var entries = [];
var seen = Object.create(null);
while (entries.length < 700) {
  var path = '';
  for (var d = 1 + random(4); d > 0; d--) path += FOLDERS[random(FOLDERS.length)] + '/';
  for (var w = 1 + random(3); w > 0; w--) path += WORDS[random(WORDS.length)];
  path += SUFFIXES[random(SUFFIXES.length)];
  if (seen[path]) continue;
  seen[path] = true;
  var bonus = new Int8Array(path.length);
  for (var c = 0; c < path.length; c++) bonus[c] = bonusAt(path, c);
  entries.push({ path: path, lower: path.toLowerCase(), bonus: bonus });
}

var matcher = new Matcher(120);
var digest = 0;
var lines = [];
// Each keystroke searches again, as the real box does.
['uptab', 'srcapi rt', 'shut color', 'thmidx.d', 'zebra', 'i18n search'].forEach(function (query) {
  for (var typed = 2; typed <= query.length; typed++) {
    var result = search(matcher, entries, query.slice(0, typed), 8);
    result.top.forEach(function (hit, rank) {
      var where = hit.positions.reduce(function (sum, p) { return sum * 5 + p; }, rank);
      digest = (Math.imul(digest, 1000003) + hit.score * 17 + where) >>> 0;
    });
  }
  var first = result.top[0];
  lines.push(query + ' (' + result.matched + '): ' + (first ? first.score + ' ' + highlight(first.entry.path, first.positions) : 'no match'));
});
console.log(lines.join('\n'));
console.log('digest=' + digest);
