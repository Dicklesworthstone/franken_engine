// What an invalid URL leaves behind: a plain text from `new URL`, the code in
// the text from `href` and the legacy parser, and the parts that did not fit.
const url = require('url');
const show = (name, run) => {
  let out;
  try {
    out = `gives ${String(run())}`;
  } catch (e) {
    const own = Object.keys(e).map((key) => `${key}=${JSON.stringify(e[key])}`);
    out = `${String(e)} | ${e.stack.split('\n')[0]} | ${own.join(' ')}`;
  }
  console.log(`${name} => ${out}`);
};
show('text', () => new URL('nope'));
show('number', () => new URL(5));
show('object', () => new URL({ toString() { return 'x y'; } }));
show('half a character', () => new URL('\ud800'));
show('base', () => new URL('nope', 'also'));
show('base undefined', () => new URL('nope', undefined));
show('base null', () => new URL('nope', null));
show('base number', () => new URL('nope', 5));
show('good base', () => new URL('http://', 'http://a/'));
show('good base, URL', () => new URL('http://', new URL('http://a/b')));
show('parse', () => URL.parse('nope'));
show('canParse', () => URL.canParse('nope'));
show('href', () => { new URL('http://a/').href = 'nope'; });
show('url.parse', () => url.parse('http://[/'));
show('url.format', () => url.format('http://[/'));
show('url.resolve', () => url.resolve('http://[', 'x'));
show('url.resolve, second', () => url.resolve('http://a/', 'http://['));
show('url.fileURLToPath', () => url.fileURLToPath('nope'));
