'use strict';

// Preview renderer for a notes plugin: a practical subset of Markdown to HTML,
// with a table of contents built from the headings.

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
const escapeHtml = (text) => text.replace(/[&<>"]/g, (ch) => ESCAPES[ch]);

function renderInline(source, links) {
  const codeSpans = [];
  let text = source.replace(/`([^`]+)`/g, (_, code) => {
    codeSpans.push(`<code>${escapeHtml(code)}</code>`);
    return `\u0001${codeSpans.length - 1}\u0001`;
  });
  text = escapeHtml(text)
    .replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, '<img alt="$1" src="$2">')
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, href) => {
      links.push(href);
      return `<a href="${href}">${label}</a>`;
    })
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|\W)_([^_]+)_(?=\W|$)/g, '$1<em>$2</em>');
  return text.replace(/\u0001(\d+)\u0001/g, (_, index) => codeSpans[Number(index)]);
}

function slugify(text, used) {
  const base = text.toLowerCase().replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '-');
  const seen = used.get(base) ?? 0;
  used.set(base, seen + 1);
  return seen === 0 ? base : `${base}-${seen}`;
}

function render(markdown) {
  const lines = markdown.split('\n');
  const html = [];
  const toc = [];
  const links = [];
  const slugs = new Map();
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    let match;
    if (line.trim() === '') {
      i++;
    } else if ((match = /^```(\w*)$/.exec(line))) {
      const body = [];
      for (i++; i < lines.length && lines[i] !== '```'; i++) body.push(escapeHtml(lines[i]));
      i++;
      html.push(`<pre><code class="lang-${match[1] || 'text'}">${body.join('\n')}</code></pre>`);
    } else if ((match = /^(#{1,6})\s+(.*)$/.exec(line))) {
      const level = match[1].length;
      const id = slugify(match[2], slugs);
      toc.push({ level, id, title: match[2] });
      html.push(`<h${level} id="${id}">${renderInline(match[2], links)}</h${level}>`);
      i++;
    } else if (/^\s*(?:[-*]|\d+\.)\s/.test(line)) {
      const stack = [];
      while (i < lines.length && (match = /^(\s*)([-*]|\d+\.)\s+(.*)$/.exec(lines[i]))) {
        const depth = match[1].length;
        const tag = /\d/.test(match[2]) ? 'ol' : 'ul';
        while (stack.length && stack[stack.length - 1].depth > depth) html.push(`</li></${stack.pop().tag}>`);
        if (!stack.length || stack[stack.length - 1].depth < depth) {
          stack.push({ depth, tag });
          html.push(`<${tag}>`);
        } else {
          html.push('</li>');
        }
        html.push(`<li>${renderInline(match[3], links)}`);
        i++;
      }
      while (stack.length) html.push(`</li></${stack.pop().tag}>`);
    } else if (line.startsWith('>')) {
      const quoted = [];
      while (i < lines.length && lines[i].startsWith('>')) quoted.push(lines[i++].replace(/^>\s?/, ''));
      const inner = render(quoted.join('\n'));
      links.push(...inner.links);
      html.push(`<blockquote>${inner.html}</blockquote>`);
    } else {
      const paragraph = [];
      while (i < lines.length && lines[i].trim() !== '' && !/^(#|>|```)/.test(lines[i])) paragraph.push(lines[i++].trim());
      html.push(`<p>${renderInline(paragraph.join(' '), links)}</p>`);
    }
  }
  return { html: html.join('\n'), toc, links };
}

// Generate a long note.
let seed = 77003;
const next = (limit) => {
  seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
  return (seed >> 8) % limit;
};
const WORDS = 'the build cache stores parsed modules so a later run can skip <work> & reuse "results" when inputs match'.split(' ');
const DECORATE = [
  (w) => `**${w}**`, (w) => `_${w}_`, (w) => `\`${w} < 1\``,
  (w) => `[${w}](https://example.test/${w.replace(/\W/g, '')})`, (w) => `![${w}](img/${next(50)}.png)`,
];
const phrase = (length) => Array.from({ length }, () => {
  const word = WORDS[next(WORDS.length)];
  return next(9) === 0 ? DECORATE[next(DECORATE.length)](word) : word;
}).join(' ');

function section(index) {
  const out = [`${'#'.repeat(1 + next(4))} ${phrase(3)}`, '', phrase(20 + next(30)), phrase(12), ''];
  const kind = index % 4;
  if (kind === 0) for (let k = 0; k < 7; k++) out.push(`${'  '.repeat(next(3))}- ${phrase(6)}`);
  if (kind === 1) out.push('```js', `const v${index} = a < b && c > ${next(100)};`, 'emit(v);', '```');
  if (kind === 2) out.push(`> ${phrase(9)}`, '>', `> 1. ${phrase(4)}`, `> 2. ${phrase(4)}`);
  if (kind === 3) for (let k = 1; k < 5; k++) out.push(`${k}. ${phrase(8)}`);
  return out.concat('').join('\n');
}

const note = Array.from({ length: 300 }, (_, i) => section(i)).join('\n');
const { html, toc, links } = render(note);

let hash = 0;
for (let i = 0; i < html.length; i++) hash = (Math.imul(hash, 33) ^ html.charCodeAt(i)) | 0;
const hosts = new Set(links);
console.log(`input=${note.length} html=${html.length} hash=${hash >>> 0}`);
console.log(`toc=${toc.length} deepest=${toc.filter((h) => h.level === 4).length} links=${links.length}/${hosts.size}`);
console.log(toc.slice(-3).map((h) => `${h.level}:${h.id}`).join(' | '));
console.log(html.slice(0, 160).replace(/\n/g, ' '));
