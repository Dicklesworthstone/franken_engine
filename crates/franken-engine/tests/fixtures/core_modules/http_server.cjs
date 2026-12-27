// A server and its client in one program, over the loopback interface.
// `http_server.node.txt` holds what Node v26.15.1 prints.
const http = require('http');

const log = (...parts) => console.log(parts.join(' '));

class Tagged extends http.ServerResponse {
  writeHead(...args) {
    this.setHeader('X-Tag', 'own class');
    return super.writeHead(...args);
  }
}

const routes = {
  '/plain': (req, res) => { res.end('hello'); },
  '/chunks': (req, res) => {
    res.setHeader('Content-Type', 'text/plain');
    res.write('one ');
    setTimeout(() => { res.write(Buffer.from('two ')); res.end('three'); }, 5);
  },
  '/json': (req, res) => {
    const body = JSON.stringify({ a: 1 });
    res.writeHead(201, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
    res.end(body);
  },
  '/reason': (req, res) => { res.writeHead(299, 'So So'); res.end(); },
  '/none': (req, res) => { res.statusCode = 204; res.end(); },
  '/moved': (req, res) => { res.writeHead(302, { Location: '/plain' }); res.end(); },
  '/cookies': (req, res) => { res.setHeader('Set-Cookie', ['a=1', 'b=2']); res.end('c'); },
  '/head': (req, res) => { res.setHeader('Content-Length', 4); res.end('body'); },
  '/values': (req, res) => {
    res.setHeader('Content-Disposition', 'attachment; filename=a.txt');
    res.setHeader('X-Link', new URL('http://a/b'));
    res.setHeader('X-List', ['a', 5, { toString() { return 'own text'; } }]);
    res.end('x');
  },
  '/empty': (req, res) => {
    for (const name of ['Content-Length', 'Connection', 'X-None']) res.setHeader(name, []);
    res.end('x');
  },
  '/once': (req, res) => {
    const list = ['kept'];
    let asked = 0;
    const shown = { toString() { return 'text'; }, valueOf() { asked += 1; return asked; } };
    res.writeHead(200, { 'X-List': list, 'X-Shown': shown, 'X-Asked': [shown] });
    list[0] = 'changed';
    list.push('added');
    shown.valueOf = () => 'changed';
    res.end();
  },
  '/framing': (req, res) => {
    const { 'content-length': length, 'transfer-encoding': coding, connection } = req.headers;
    req.resume().on('end', () => { log('framing', req.method, length, coding, connection, req.complete); res.end(); });
  },
  '/upload': (req, res) => {
    const parts = [];
    req.on('data', (part) => { parts.push(part); });
    req.on('end', () => {
      log('upload', req.method, req.headers['content-type'], req.headers['content-length'], req.complete);
      res.end(Buffer.concat(parts).toString().toUpperCase());
    });
  },
  '/text': (req, res) => {
    let text = '';
    req.setEncoding('utf8');
    req.on('data', (part) => { text += part; });
    req.on('end', () => { res.end(`${text.length} characters`); });
  },
  '/iterate': async (req, res) => {
    let size = 0;
    for await (const part of req) size += part.length;
    res.end(`${size} bytes`);
  },
  '/unread': (req, res) => { res.end('not read'); },
  '/dropped': (req, res) => { res.destroy(); },
  '/piped': (req, res) => { req.pipe(res); },
  '/events': (req, res) => {
    const seen = [];
    for (const name of ['prefinish', 'finish', 'close']) res.on(name, () => { seen.push(`res ${name}`); });
    server.on('close', () => { log('events', seen.join(', ')); });
    res.end('x', () => { seen.push('ended'); });
    seen.push(`${res.writableEnded} ${res.headersSent}`);
  },
  '/twice': (req, res) => {
    res.end('once');
    try { res.setHeader('a', 1); } catch (error) { log('twice', error.code); }
    try { res.writeHead(500); } catch (error) { log('twice', error.code); }
    res.on('error', (error) => { log('twice', error.code); });
    log('twice', res.write('more'));
  },
  '/request': (req, res) => {
    log('request', req instanceof http.IncomingMessage, res instanceof http.ServerResponse, res instanceof Tagged,
      req.httpVersion, req.url, req.method, req.socket === req.connection, res.req === req,
      req.socket.remoteAddress, req.headers['x-one'], req.headersDistinct['x-one'].length,
      req.rawHeaders.includes('X-One'));
    res.end();
  },
  '/async': async (req, res) => {
    await new Promise((resolve) => { setTimeout(resolve, 5); });
    res.setHeader('X-Late', 'yes');
    res.end('late');
  }
};

const server = http.createServer({ ServerResponse: Tagged }, (req, res) => {
  const route = routes[req.url.split('?')[0]];
  if (route) route(req, res);
  else { res.statusCode = 404; res.end(`no ${req.url}`); }
});

function ask(path, options = {}, body) {
  return new Promise((resolve) => {
    const request = http.request({ host: '127.0.0.1', port: server.address().port, path, ...options }, (answer) => {
      if (answer.complete) log(path, 'complete before its end');
      let text = '';
      answer.setEncoding('utf8');
      answer.on('data', (part) => { text += part; });
      answer.on('end', () => {
        if (!answer.complete) log(path, 'not complete');
        const headers = Object.keys(answer.headers).filter((name) => !['date', 'keep-alive', 'connection'].includes(name))
          .sort().map((name) => `${name}: ${JSON.stringify(answer.headers[name])}`);
        log(options.method || 'GET', path, answer.statusCode, answer.statusMessage, `{${headers.join(', ')}}`, JSON.stringify(text));
        resolve();
      });
    });
    request.on('error', (error) => { log(path, 'error', error.code, error.message); resolve(); });
    if (Array.isArray(body)) {
      for (const part of body) request.write(part);
      request.end();
    } else if (body === undefined) request.end();
    else request.end(body);
  });
}

server.on('listening', () => { log('listening', server.listening); });
server.on('connection', (socket) => { if (typeof socket.remoteAddress !== 'string') log('no address'); });
const returned = server.listen(0, '127.0.0.1', async () => {
  const { address, family, port } = server.address();
  log('address', address, family, port > 0, returned === server);
  for (const path of ['/plain', '/chunks', '/json', '/reason', '/none', '/moved', '/cookies', '/twice', '/async', '/nowhere?x=1', '/events']) {
    await ask(path);
  }
  await ask('/request', { headers: { 'X-One': '1' } });
  await ask('/head', { method: 'HEAD' });
  await ask('/upload', { method: 'POST', headers: { 'Content-Type': 'text/plain', 'Content-Length': 5 } }, 'hello');
  await ask('/text', { method: 'PUT', headers: { 'Content-Length': 7 } }, 'h\u00e9llo\n');
  await ask('/iterate', { method: 'POST', headers: { 'Content-Length': 5 } }, 'hello');
  await ask('/unread', { method: 'POST', headers: { 'Content-Length': 5 } }, 'hello');
  await ask('/piped', { method: 'POST', headers: { 'Content-Length': 5 } }, 'hello');
  await ask('/values');
  await ask('/empty');
  await ask('/once');
  const kept = new http.Agent({ keepAlive: true });
  await ask('/framing', { method: 'POST', agent: false }, 'hello');
  await ask('/framing', { method: 'POST' });
  await ask('/framing', { method: 'PUT', agent: new http.Agent() }, ['he', 'llo']);
  await ask('/framing', { method: 'PATCH', agent: kept }, 'h\u00e9llo');
  await ask('/framing', { method: 'POST', headers: { Connection: 'close', 'Content-Length': 5 } }, 'hello');
  await ask('/framing', { method: 'DELETE' });
  await ask('/dropped');
  try { server.listen(0); } catch (error) { log('listen twice', error.code); }
  await new Promise((resolve) => { setTimeout(resolve, 20); });
  server.close((error) => {
    log('closed', error, server.listening, server.address());
  });
  if (server.closeAllConnections) server.closeAllConnections();
});
