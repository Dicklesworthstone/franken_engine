'use strict';

// Text buffer with undo: a piece table where every edit produces new pieces,
// and an undo tree of grouped edits that roll back when one of them fails.

class Piece {
  constructor(source, start, length) {
    this.source = source;
    this.start = start;
    this.length = length;
  }
  split(at) {
    return [new Piece(this.source, this.start, at), new Piece(this.source, this.start + at, this.length - at)];
  }
}

const totalLength = (pieces) => pieces.reduce((sum, piece) => sum + piece.length, 0);

class TextBuffer {
  constructor(text) {
    this.sources = [text, ''];
    this.pieces = [new Piece(0, 0, text.length)];
    this.length = text.length;
  }

  // Index of the piece that begins at the offset, splitting one if needed.
  boundary(offset) {
    let at = 0;
    for (let i = 0; i < this.pieces.length; i++) {
      if (at === offset) return i;
      const piece = this.pieces[i];
      if (offset < at + piece.length) {
        this.pieces.splice(i, 1, ...piece.split(offset - at));
        return i + 1;
      }
      at += piece.length;
    }
    return this.pieces.length;
  }

  replace(offset, removed, text) {
    if (offset + removed > this.length) throw new RangeError(`edit ${offset}+${removed} is outside the buffer`);
    const added = text ? [new Piece(1, this.sources[1].length, text.length)] : [];
    this.sources[1] += text;
    return this.swap(offset, removed, added);
  }

  swap(offset, removed, after) {
    const from = this.boundary(offset);
    const before = this.pieces.splice(from, this.boundary(offset + removed) - from, ...after);
    this.length += totalLength(after) - removed;
    return { offset, before, after };
  }

  toString() {
    return this.pieces.map(({ source, start, length }) => this.sources[source].slice(start, start + length)).join('');
  }
}

class History {
  constructor(buffer) {
    this.buffer = buffer;
    this.current = { parent: null, children: [], edits: [] };
    this.nodes = 1;
  }

  transact(run) {
    const edits = [];
    try {
      run((...args) => edits.push(this.buffer.replace(...args)));
    } catch (error) {
      this.revert(edits);
      throw error;
    }
    const node = { parent: this.current, children: [], edits };
    this.current.children.push(node);
    this.current = node;
    this.nodes++;
  }

  revert(edits) {
    for (const { offset, before, after } of edits.toReversed()) this.buffer.swap(offset, totalLength(after), before);
  }

  undo() {
    if (!this.current.parent) return false;
    this.revert(this.current.edits);
    this.current = this.current.parent;
    return true;
  }

  redo(branch = this.current.children.length - 1) {
    const node = this.current.children[branch];
    if (!node) return false;
    for (const { offset, before, after } of node.edits) this.buffer.swap(offset, totalLength(before), after);
    this.current = node;
    return true;
  }
}

let state = 1618033;
const random = (limit) => {
  state = (Math.imul(state, 1103515245) + 12345) >>> 0;
  return (state >>> 9) % limit;
};
const SNIPPETS = ['const x = 1;\n', 'foo', ' ', '// todo\n', '}', 'if (ready) {\n  ', 'return', '"str"', '\n\n', 'value + '];
const hash = (text) => {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (Math.imul(h, 31) + text.charCodeAt(i)) | 0;
  return h >>> 0;
};

const original = Array.from({ length: 90 }, (_, i) => `line ${i}: the quick brown fox`).join('\n');
const buffer = new TextBuffer(original);
const history = new History(buffer);
const counts = { typed: 0, undone: 0, redone: 0, rejected: 0 };
const snapshots = [];

for (let step = 1; step <= 420; step++) {
  const action = random(20);
  if (action < 13) {
    try {
      history.transact((edit) => {
        let at = random(buffer.length + 1);
        edit(at, Math.min(random(12), buffer.length - at), '');
        for (let n = 1 + random(3); n > 0; n--) {
          const snippet = SNIPPETS[random(SNIPPETS.length)];
          edit(at, 0, snippet);
          at += snippet.length + (random(40) === 0 ? buffer.length : 0);
        }
      });
      counts.typed++;
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      counts.rejected++;
    }
  } else if (action < 17) {
    for (let n = random(4); n > 0; n--) if (history.undo()) counts.undone++;
  } else if (history.redo(random(5) === 0 ? 0 : undefined)) {
    counts.redone++;
  }
  if (step % 20 === 0) snapshots.push(hash(buffer.toString()));
}

const finalText = buffer.toString();
console.log(`length=${buffer.length}/${finalText.length} pieces=${buffer.pieces.length} nodes=${history.nodes} ${JSON.stringify(counts)}`);
console.log(`text=${hash(finalText)} snapshots=${snapshots.reduce((a, b) => (a * 3 + b) % 4294967291, 0)}`);
while (history.undo());
console.log(`restored=${buffer.toString() === original} start=${JSON.stringify(finalText.slice(0, 90))}`);
