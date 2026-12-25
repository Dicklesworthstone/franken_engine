// The classes of `http` without a network: a message writes to a socket that
// this program made. `http.node.txt` holds what Node v26.15.1 prints.
const http = require('http');
const { Writable, Readable, Stream } = require('stream');
const EventEmitter = require('events');
const util = require('util');

function row(name, body) {
  let shown;
  try {
    shown = body();
  } catch (error) {
    shown = `${error.name} ${error.code}: ${error.message}`;
  }
  console.log(`${name}: ${shown}`);
}
const shape = (value) => (typeof value === 'function' ? `${value.name}/${value.length}` : typeof value);

for (const name of ['Agent', 'ClientRequest', 'IncomingMessage', 'OutgoingMessage', 'Server',
  'ServerResponse', 'createServer', 'get', 'request', 'setMaxIdleHTTPParsers', 'maxHeaderSize',
  'globalAgent']) {
  row(name, () => shape(http[name]));
}
row('status codes', () => JSON.stringify(http.STATUS_CODES));
row('methods', () => http.METHODS.join());
row('chain', () => [
  Object.getPrototypeOf(http.ServerResponse.prototype) === http.OutgoingMessage.prototype,
  Object.getPrototypeOf(http.ClientRequest.prototype) === http.OutgoingMessage.prototype,
  Object.getPrototypeOf(http.OutgoingMessage.prototype) === Stream.prototype,
  Object.getPrototypeOf(http.IncomingMessage.prototype) === Readable.prototype,
  Object.getPrototypeOf(http.ServerResponse) === http.OutgoingMessage,
  http.Server.prototype instanceof EventEmitter
].join());
for (const [name, prototype] of [['outgoing', http.OutgoingMessage.prototype],
  ['response', http.ServerResponse.prototype]]) {
  for (const method of ['write', 'end', 'setHeader', 'setHeaders', 'appendHeader', 'getHeader',
    'getHeaders', 'getHeaderNames', 'getRawHeaderNames', 'hasHeader', 'removeHeader',
    'addTrailers', 'flushHeaders', 'cork', 'uncork', 'destroy', 'pipe', 'setTimeout', 'writeHead',
    'writeContinue', 'writeProcessing', 'writeEarlyHints', 'assignSocket', 'detachSocket']) {
    if (Object.hasOwn(prototype, method)) row(`${name}.${method}`, () => shape(prototype[method]));
  }
}
row('blank prototype', () => {
  const made = Object.create(http.ServerResponse.prototype);
  return [made.headersSent, made.statusCode, made.statusMessage].join();
});

// Everything a message says to its socket, with the date taken out.
const waiting = [];
function answer(name, options, act) {
  const req = new http.IncomingMessage(null);
  req.method = options.method || 'GET';
  req.httpVersionMajor = 1;
  req.httpVersionMinor = options.minor === undefined ? 1 : options.minor;
  const res = new (options.Response || http.ServerResponse)(req);
  const events = [];
  const written = [];
  const socket = new Writable({
    write(chunk, encoding, callback) {
      written.push(chunk.toString('latin1'));
      callback();
    }
  });
  for (const event of ['socket', 'prefinish', 'finish', 'close', 'error']) {
    res.on(event, (value) => {
      events.push(event === 'error' ? `error ${value.code}` : event);
    });
  }
  if (!options.late) res.assignSocket(socket);
  waiting.push({ name, res, events, written });
  row(name, () => act(res, socket, events));
  if (options.late) res.assignSocket(socket);
}

answer('one end', {}, (res) => { res.end('hello'); return [res.headersSent, res.writableEnded, res.finished].join(); });
answer('empty end', {}, (res) => { res.end(); return res.writableFinished; });
answer('chunks', {}, (res) => {
  res.setHeader('Content-Type', 'text/plain');
  return [res.write('ab'), res.write(Buffer.from('cde')), res.end('é') === res].join();
});
answer('own length', {}, (res) => { res.setHeader('content-length', 3); res.write('a'); res.end('bc'); return res.getHeader('Content-Length'); });
answer('no date', {}, (res) => { res.sendDate = false; res.end('x'); return res.sendDate; });
answer('head', { method: 'HEAD' }, (res) => { res.write('gone'); res.end('gone'); return res.statusCode; });
answer('204', {}, (res) => { res.writeHead(204); res.end('gone'); return res.statusMessage; });
answer('304 with coding', {}, (res) => { res.setHeader('Transfer-Encoding', 'chunked'); res.writeHead(304); res.end(); return res.shouldKeepAlive; });
answer('HTTP/1.0', { minor: 0 }, (res) => { res.write('a'); res.end('b'); return res.shouldKeepAlive; });
answer('reason', {}, (res) => { res.writeHead(299, 'So So', { 'X-One': 1 }); res.end(); return res.statusMessage; });
answer('unknown status', {}, (res) => { res.statusCode = 799; res.end(); return res.statusMessage; });
answer('flat list', {}, (res) => { res.writeHead(200, ['X-A', '1', 'x-a', '2', 'X-B', '3']); res.end(); return res.getHeaderNames().length; });
answer('list over fields', {}, (res) => {
  res.setHeader('X-A', 'old');
  res.writeHead(200, ['X-A', '1', 'X-A', '2']);
  res.end();
  return JSON.stringify(res.getHeaders());
});
answer('cookies', {}, (res) => {
  res.setHeader('Set-Cookie', ['a=1', 'b=2']);
  res.appendHeader('Set-Cookie', 'c=3').appendHeader('X-New', ['1', '2']);
  res.end();
  return JSON.stringify([res.getHeaders(), res.getHeaderNames(), res.getRawHeaderNames()]);
});
answer('Map of headers', {}, (res) => {
  res.setHeaders(new Map([['a', '1'], ['set-cookie', ['x=1', 'y=2']]]));
  res.end();
  return [res.hasHeader('A'), res.hasHeader('b'), res.getHeader('set-cookie').length].join();
});
answer('removed', {}, (res) => {
  res.setHeader('X-A', 1);
  res.removeHeader('x-a');
  res.removeHeader('Date');
  res.removeHeader('Transfer-Encoding');
  res.removeHeader('Connection');
  res.write('a');
  res.end('b');
  return res.hasHeader('x-a');
});
answer('connection close', {}, (res) => { res.setHeader('Connection', 'close'); res.end('x'); return res.shouldKeepAlive; });
answer('trailers', {}, (res) => {
  res.setHeader('Trailer', 'X-Sum');
  res.write('body');
  res.addTrailers({ 'X-Sum': 'abc' });
  res.end();
  return res.chunkedEncoding;
});
answer('trailers without coding', {}, (res) => { res.setHeader('Trailer', 'X-Sum'); res.setHeader('Content-Length', 1); res.end('x'); });
answer('early hints', {}, (res) => { res.writeEarlyHints({ link: '</a.css>; rel=preload' }); res.writeContinue(); res.end('ok'); return res._sent100; });
answer('flushHeaders', {}, (res) => { res.flushHeaders(); res.end('late'); return res.headersSent; });
answer('latin1 text', {}, (res) => { res.end('é', 'latin1'); return res.writableLength; });
answer('typed array', {}, (res) => { res.write(new Uint8Array([104, 105])); res.end(); });
answer('late socket', { late: true }, (res) => { res.write('a'); res.end('b'); return res.socket; });
answer('end callback', {}, (res, socket, events) => { res.end('x', () => { events.push('ended'); }); });
answer('end twice', {}, (res, socket, events) => {
  res.end('x');
  return res.end((error) => { events.push(`again ${error && error.code}`); }) === res;
});
answer('write after end', {}, (res, socket, events) => { res.end('x'); return res.write('y', (error) => { events.push(`callback ${error.code}`); }); });
answer('destroyed', {}, (res) => { res.destroy(); return [res.destroyed, res.write('x')].join(); });
answer('implicit head is replaceable', {}, (res) => {
  const original = res.writeHead;
  res.writeHead = function (...args) {
    this.setHeader('X-Hook', 'ran');
    return original.apply(this, args);
  };
  res.end('x');
  return res.getHeader('x-hook');
});
answer('strict length', {}, (res) => { res.strictContentLength = true; res.setHeader('Content-Length', 5); res.end('abc'); });

function Called(req) { http.ServerResponse.call(this, req); this.own = 1; }
util.inherits(Called, http.ServerResponse);
answer('called on an object', { Response: Called }, (res) => { res.end('sub'); return [res instanceof http.ServerResponse, res.own].join(); });
class Extended extends http.ServerResponse {
  writeHead(...args) { this.setHeader('X-Class', 'yes'); return super.writeHead(...args); }
}
answer('extended', { Response: Extended }, (res) => { res.end('sub'); return res instanceof Extended; });

const errors = {
  'header name': (res) => res.setHeader('a b', 1),
  'header name type': (res) => res.setHeader(5, 1),
  'header undefined': (res) => res.setHeader('a', undefined),
  'header value': (res) => res.setHeader('a', 'x\ny'),
  'getHeader type': (res) => res.getHeader(5),
  'setHeaders type': (res) => res.setHeaders({ a: 1 }),
  'after head': (res) => { res.end(); res.setHeader('a', 1); },
  'append after head': (res) => { res.end(); res.appendHeader('a', 1); },
  'remove after head': (res) => { res.end(); res.removeHeader('a'); },
  'head twice': (res) => { res.writeHead(200); res.writeHead(200); },
  'status small': (res) => res.writeHead(99),
  'status text': (res) => res.writeHead('abc'),
  'reason characters': (res) => res.writeHead(200, 'a\nb'),
  'odd list': (res) => res.writeHead(200, ['a']),
  'null chunk': (res) => res.write(null),
  'number chunk': (res) => res.write(5),
  'object chunk': (res) => res.end({}),
  'second socket': (res, socket) => res.assignSocket(socket),
  'trailer name': (res) => res.addTrailers({ 'a b': 1 }),
  'name check': () => http.validateHeaderName('a b'),
  'name label': () => http.validateHeaderName('', 'Field'),
  'value check': () => http.validateHeaderValue('x', 'a\u0001'),
  'value missing': () => http.validateHeaderValue('x'),
  'value fine': () => http.validateHeaderValue('x', 'fine'),
  'implicit head': () => new http.OutgoingMessage().end(),
  'idle parsers': () => http.setMaxIdleHTTPParsers(0),
  'server options': () => new http.Server(5)
};
for (const [name, act] of Object.entries(errors)) answer(name, {}, act);

row('incoming', () => {
  const req = new http.IncomingMessage(null);
  req._addHeaderLines(['Host', 'a', 'HOST', 'b', 'Accept', 'x', 'accept', 'y', 'Cookie', 'c=1',
    'cookie', 'd=2', 'Set-Cookie', 's=1', 'set-cookie', 's=2', 'X-Own', '1', 'x-own', '2'], 20);
  return JSON.stringify([req.headers, req.headersDistinct, req.rawHeaders.length, req.trailers,
    req.url, req.method, req.complete, req.aborted]);
});
row('server', () => {
  const server = http.createServer({ keepAliveTimeout: 7 }, () => {});
  return [server instanceof http.Server, http.Server() instanceof http.Server, server.listening,
    server.address(), server.keepAliveTimeout, server.headersTimeout, server.requestTimeout,
    server.timeout, server.maxHeadersCount, server.listenerCount('request')].join();
});
http.createServer().close((error) => { console.log(`close without listen: ${error.code}: ${error.message}`); });

// A request as a program makes it for its own handler.
const body = [];
const req = new http.IncomingMessage(null);
req.setEncoding('utf8');
req.on('data', (chunk) => { body.push(chunk); });
req.on('end', () => { console.log(`request body: ${body.join('|')}`); });
req.push('one');
req.push('two');
req.complete = true;
req.push(null);

setTimeout(() => {
  for (const { name, events, written } of waiting) {
    const text = written.join('').replace(/Date: [^\r]*GMT/, 'Date: now');
    console.log(`${name} -> ${JSON.stringify(text)} ${events.join()}`);
  }
}, 20);
