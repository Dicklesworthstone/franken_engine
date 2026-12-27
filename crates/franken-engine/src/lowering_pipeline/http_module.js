(function () {
  'use strict';
  // Engine-owned `http` module (bd-m7mgf): the message classes and the server.
  //
  // A message renders its head and body into whatever socket it is given, so a
  // program can answer a request that never came from a network, as
  // `light-my-request` does. The connections of `Server` lead to the loopback
  // transport inside this program. That transport takes a status, headers and
  // a body, so for it nothing is rendered; it has no trailers and no
  // informational answers.
  //
  // The client (`get`, `request`, `Agent`) is the native one: its requests and
  // answers are not instances of the classes here. Making a server touches no
  // network. `listen` does, and needs the grant for it.
  const load = (id) => __franken_core_dependency(id);
  const native = load('http');
  const Stream = load('stream');
  const EventEmitter = load('events');
  const { Readable } = Stream;
  const { STATUS_CODES, METHODS } = native;

  const kState = Symbol('kState');
  const kHeaders = Symbol('kHeaders');
  const kHeadersDistinct = Symbol('kHeadersDistinct');
  const kHeadersCount = Symbol('kHeadersCount');
  const kTrailers = Symbol('kTrailers');
  const kTrailersDistinct = Symbol('kTrailersDistinct');
  const kTrailersCount = Symbol('kTrailersCount');
  const kIncomingMessage = Symbol('IncomingMessage');
  const kServerResponse = Symbol('ServerResponse');
  const kTransport = Symbol('kTransport');
  const kConnections = Symbol('http.server.connections');

  const nop = () => {};
  const later = (callback, ...args) => load('process').nextTick(callback, ...args);

  function failure(Base, code, message) {
    const error = new Base(message);
    error.code = code;
    return error;
  }
  function received(value) {
    if (value === null || value === undefined) return `Received ${value}`;
    if (typeof value === 'function') return `Received function ${value.name}`;
    if (typeof value === 'object') {
      const name = value.constructor && value.constructor.name;
      return name ? `Received an instance of ${name}` : 'Received [Object: null prototype] {}';
    }
    let shown = String(value);
    if (shown.length > 28) shown = `${shown.slice(0, 25)}...`;
    return `Received type ${typeof value} (${typeof value === 'string' ? `'${shown}'` : shown})`;
  }
  const wrongType = (what, expected, value) => failure(TypeError, 'ERR_INVALID_ARG_TYPE',
    `The ${what} must be ${expected}. ${received(value)}`);
  const headersSent = (action) => failure(Error, 'ERR_HTTP_HEADERS_SENT',
    `Cannot ${action} headers after they are sent to the client`);
  const invalidCharacter = (where, name) => failure(TypeError, 'ERR_INVALID_CHAR',
    `Invalid character in ${where}${name === undefined ? '' : ` ["${name}"]`}`);
  const destroyedStream = (action) => failure(Error, 'ERR_STREAM_DESTROYED',
    `Cannot call ${action} after a stream was destroyed`);
  const writeAfterEnd = () => failure(Error, 'ERR_STREAM_WRITE_AFTER_END', 'write after end');
  const invalidHeaders = (headers) => failure(TypeError, 'ERR_INVALID_ARG_VALUE',
    `The argument 'headers' is invalid. Received ${load('util').inspect(headers)}`);

  const token = /^[\^_`a-zA-Z\-0-9!#$%&'*+.|~]+$/;
  const forbiddenInValue = /[^\t\x20-\x7e\x80-\xff]/;

  function validateHeaderName(name, label) {
    if (typeof name !== 'string' || !token.test(name)) {
      throw failure(TypeError, 'ERR_INVALID_HTTP_TOKEN',
        `${label || 'Header name'} must be a valid HTTP token ["${String(name)}"]`);
    }
  }
  function validateHeaderValue(name, value) {
    if (value === undefined) {
      throw failure(TypeError, 'ERR_HTTP_INVALID_HEADER_VALUE',
        `Invalid value "${value}" for header "${name}"`);
    }
    if (forbiddenInValue.test(value)) throw invalidCharacter('header content', name);
  }
  function checkString(value, name) {
    if (typeof value !== 'string') throw wrongType(`"${name}" argument`, 'of type string', value);
  }

  // What `OutgoingMessage` keeps to itself. A program may ask a prototype or an
  // object made with `Object.create` for `headersSent` and the like.
  function newState(options) {
    return {
      socket: null, transport: null,
      // The header fields set so far: lower-case name to [name, value].
      fields: null,
      // Whether the head is composed, and its fields for the transport.
      composed: false, head: [],
      bytesWritten: 0, needDrain: false, corked: 0, chunks: [], chunkBytes: 0,
      error: null, flushed: false, flushError: null, endCallbacks: [],
      highWaterMark: options && options.highWaterMark !== undefined ? options.highWaterMark : 65536,
      refuseBody: Boolean(options && options.rejectNonStandardBodyWrites)
    };
  }
  const blank = Object.freeze(newState());
  const stateOf = (message) => message[kState] || blank;

  function OutgoingMessage(options) {
    Stream.call(this);
    this.outputData = [];
    this.outputSize = 0;
    this.writable = true;
    this.destroyed = false;
    this._last = false;
    this.chunkedEncoding = false;
    this.shouldKeepAlive = true;
    this.maxRequestsOnConnectionReached = false;
    this._defaultKeepAlive = true;
    this.useChunkedEncodingByDefault = true;
    this.sendDate = false;
    this._removedConnection = false;
    this._removedContLen = false;
    this._removedTE = false;
    this.strictContentLength = false;
    this._contentLength = null;
    this._hasBody = true;
    this._trailer = '';
    this.finished = false;
    this._headerSent = false;
    this._closed = false;
    this._header = null;
    this._keepAliveTimeout = 0;
    this._onPendingData = nop;
    Object.defineProperty(this, kState, { value: newState(options) });
  }
  Object.setPrototypeOf(OutgoingMessage.prototype, Stream.prototype);
  Object.setPrototypeOf(OutgoingMessage, Stream);

  // Written as `get name() {...}`, by which the engine tells them from getters
  // that a program puts on the module (is_deferred_native_factory_accessor).
  function accessors(prototype, described, options) {
    for (const name of Object.keys(described)) {
      const { get, set } = Object.getOwnPropertyDescriptor(described, name);
      Object.defineProperty(prototype, name, Object.assign({ get, set }, options));
    }
  }
  const visible = { configurable: true, enumerable: true };
  const outgoing = OutgoingMessage.prototype;
  accessors(outgoing, {
    get errored() { return stateOf(this).error; },
    get closed() { return this._closed; },
    get writableFinished() { return stateOf(this).flushed; },
    get writableObjectMode() { return false; },
    get writableLength() {
      const { chunkBytes, composed, socket } = stateOf(this);
      let waiting = chunkBytes;
      if (waiting !== 0) {
        waiting += waiting.toString(16).length + 4;
        if (!this._headerSent && composed) waiting += this._header.length;
      }
      return this.outputSize + waiting + (socket ? socket.writableLength : 0);
    },
    get writableHighWaterMark() {
      const { socket, highWaterMark } = stateOf(this);
      return socket ? socket.writableHighWaterMark : highWaterMark;
    },
    get writableCorked() { return stateOf(this).corked; },
    get writableEnded() { return this.finished; },
    get writableNeedDrain() {
      return !this.destroyed && !this.finished && stateOf(this).needDrain;
    },
    get socket() { return stateOf(this).socket; },
    set socket(socket) {
      const state = this[kState];
      for (let held = 0; held < state.corked; held++) {
        if (socket) socket.cork();
        if (state.socket) state.socket.uncork();
      }
      state.socket = socket;
      state.transport = (socket && socket[kTransport]) || null;
    },
    get connection() { return stateOf(this).socket; },
    set connection(socket) { this.socket = socket; }
  });
  accessors(outgoing, { get headersSent() { return stateOf(this).composed; } }, visible);

  outgoing._renderHeaders = function _renderHeaders() {
    const { composed, fields } = stateOf(this);
    if (composed) throw headersSent('render');
    const headers = {};
    for (const key in fields) headers[fields[key][0]] = fields[key][1];
    return headers;
  };

  outgoing.cork = function cork() {
    const state = this[kState];
    state.corked++;
    if (state.socket) state.socket.cork();
  };
  outgoing.uncork = function uncork() {
    const state = this[kState];
    state.corked--;
    if (state.corked === 0) flushChunks(this, state);
    if (state.socket) state.socket.uncork();
    if (state.needDrain && this.writableLength === 0) {
      state.needDrain = false;
      this.emit('drain');
    }
  };

  // Chunks written in one turn leave as one chunk of the transfer coding.
  function flushChunks(message, state) {
    if (state.chunks.length === 0) return;
    const chunks = state.chunks;
    const size = state.chunkBytes;
    state.chunks = [];
    state.chunkBytes = 0;
    if (message.destroyed || (state.socket && state.socket.destroyed)) {
      const error = state.error || destroyedStream('write');
      for (const { callback } of chunks) if (callback !== nop) later(callback, error);
      return;
    }
    message._send(size.toString(16), 'latin1', null);
    message._send('\r\n', 'latin1', null);
    for (const { chunk, encoding } of chunks) message._send(chunk, encoding, null);
    message._send('\r\n', 'latin1', (error) => {
      for (const { callback } of chunks) callback(error);
    });
  }

  outgoing.setTimeout = function setTimeout(msecs, callback) {
    if (callback) this.on('timeout', callback);
    const { socket } = stateOf(this);
    if (socket) socket.setTimeout(msecs);
    else this.once('socket', (assigned) => { assigned.setTimeout(msecs); });
    return this;
  };

  function closeMessage(message) {
    if (message._closed) return;
    message.destroyed = true;
    message._closed = true;
    message.emit('close');
  }

  outgoing.destroy = function destroy(error) {
    if (this.destroyed) return this;
    const state = this[kState];
    this.destroyed = true;
    state.error = error;
    flushChunks(this, state);
    if (state.socket) state.socket.destroy(error);
    else later(closeMessage, this);
    return this;
  };

  // The head goes out with the first piece of the body.
  outgoing._send = function _send(data, encoding, callback, byteLength) {
    const { composed, transport } = this[kState];
    if (transport) return sendToTransport(this, transport, data, encoding, callback);
    if (!this._headerSent && composed) {
      const header = this._header;
      if (typeof data === 'string' && (encoding === 'utf8' || encoding === 'latin1' || !encoding)) {
        data = header + data;
      } else {
        this.outputData.unshift({ data: header, encoding: 'latin1', callback: null });
        this.outputSize += header.length;
        this._onPendingData(header.length);
      }
      this._headerSent = true;
    }
    return this._writeRaw(data, encoding, callback, byteLength);
  };

  function sendToTransport(message, transport, data, encoding, callback) {
    if (message.socket.destroyed) return false;
    if (!message._headerSent) {
      message._headerSent = true;
      transport.writeHead(message.statusCode, message.statusMessage);
      for (const [name, value] of message[kState].head) transport.setHeader(name, value);
    }
    if (data.length !== 0) {
      transport.write(typeof data === 'string' && encoding ? Buffer.from(data, encoding) : data);
    }
    if (callback) later(callback);
    return true;
  }

  outgoing._writeRaw = function _writeRaw(data, encoding, callback) {
    const { socket, highWaterMark, transport } = this[kState];
    if (socket && socket.destroyed) return false;
    if (typeof encoding === 'function') {
      callback = encoding;
      encoding = null;
    }
    // Raw text on this program's own transport: an informational answer.
    if (transport) {
      if (callback) later(callback);
      return true;
    }
    if (socket && socket._httpMessage === this && socket.writable) {
      if (this.outputData.length) this._flushOutput(socket);
      return socket.write(data, encoding, callback);
    }
    this.outputData.push({ data, encoding, callback });
    this.outputSize += data.length;
    this._onPendingData(data.length);
    return this.outputSize < highWaterMark;
  };

  function eachField(headers, visit) {
    if (Array.isArray(headers)) {
      if (headers.length && Array.isArray(headers[0])) {
        for (const entry of headers) visit(entry[0], entry[1]);
        return;
      }
      if (headers.length % 2 !== 0) throw invalidHeaders(headers);
      for (let at = 0; at < headers.length; at += 2) visit(headers[at], headers[at + 1]);
    } else {
      for (const name of Object.keys(headers)) visit(name, headers[name]);
    }
  }

  outgoing._storeHeader = function _storeHeader(firstLine, headers) {
    const state = this[kState];
    const seen = Object.create(null);
    let text = firstLine;
    // A value is turned into text once. What the program does to it afterwards
    // is not sent.
    const line = (name, value) => {
      const shown = '' + value;
      text += `${name}: ${shown}\r\n`;
      return shown;
    };
    const add = (name, value, check) => {
      if (check) validateHeaderName(name);
      const key = name.toLowerCase();
      if (key === 'content-disposition' && this._contentLength) {
        value = Array.isArray(value) ? value.map((part) => Buffer.from(part, 'latin1'))
          : Buffer.from(value, 'latin1');
      }
      if (Array.isArray(value) && value.length > 1 && key === 'cookie') value = value.join('; ');
      const shown = [];
      for (const part of Array.isArray(value) ? value : [value]) {
        if (check) validateHeaderValue(name, part);
        shown.push(line(name, part));
        this[kNotice](key, part);
      }
      // An empty list sends no line, so the server's own one is still due.
      if (shown.length) seen[key] = true;
      addToHead(state.head, key, name, Array.isArray(value) ? shown : shown[0]);
    };
    const own = (name, value) => {
      addToHead(state.head, name.toLowerCase(), name, line(name, value));
    };

    state.head = [];
    if (headers) {
      if (headers === state.fields) for (const key in headers) add(headers[key][0], headers[key][1]);
      else eachField(headers, (name, value) => { add(name, value, true); });
    }
    if (this.sendDate && !seen.date) own('Date', new Date().toUTCString());

    // These two never have a body, so a coding for one would confuse the peer.
    if (this.chunkedEncoding && (this.statusCode === 204 || this.statusCode === 304)) {
      this.chunkedEncoding = false;
      this.shouldKeepAlive = false;
    }

    if (this._removedConnection) {
      this._last = !this.shouldKeepAlive;
    } else if (!seen.connection) {
      const keep = this.shouldKeepAlive
        && (seen['content-length'] || this.useChunkedEncodingByDefault || this.agent);
      if (keep && !this.maxRequestsOnConnectionReached) {
        own('Connection', 'keep-alive');
        if (this._keepAliveTimeout && this._defaultKeepAlive) {
          const most = ~~this._maxRequestsPerSocket;
          own('Keep-Alive', `timeout=${Math.floor(this._keepAliveTimeout / 1000)}`
            + (most > 0 ? `, max=${most}` : ''));
        }
      } else {
        if (!keep) this._last = true;
        own('Connection', 'close');
      }
    }

    if (!seen['content-length'] && !seen['transfer-encoding']) {
      if (!this._hasBody) {
        this.chunkedEncoding = false;
      } else if (!this.useChunkedEncodingByDefault) {
        this._last = true;
      } else if (!seen.trailer && !this._removedContLen && typeof this._contentLength === 'number') {
        own('Content-Length', this._contentLength);
      } else if (!this._removedTE) {
        own('Transfer-Encoding', 'chunked');
        this.chunkedEncoding = true;
      } else {
        this._last = true;
      }
    }
    if (this.chunkedEncoding !== true && seen.trailer) {
      throw failure(Error, 'ERR_HTTP_TRAILER_INVALID',
        'Trailers are invalid with this transfer encoding');
    }
    this._header = `${text}\r\n`;
    this._headerSent = false;
    state.composed = true;
    if (seen.expect) this._send('');
  };

  // What a field of the head says about the message itself.
  const kNotice = Symbol('kNotice');
  Object.defineProperty(outgoing, kNotice, {
    value: function (key, value) {
      switch (key) {
        case 'connection':
          this._removedConnection = false;
          if (/(?:^|\W)close(?:$|\W)/i.test(value)) this._last = true;
          else this.shouldKeepAlive = true;
          break;
        case 'transfer-encoding':
          this._removedTE = false;
          if (/(?:^|\W)chunked(?:$|\W)/i.test(value)) this.chunkedEncoding = true;
          break;
        case 'content-length':
          this._contentLength = +value;
          this._removedContLen = false;
          break;
        case 'keep-alive':
          this._defaultKeepAlive = false;
          break;
      }
    }
  });

  function addToHead(head, key, name, value) {
    const same = head.find((field) => field[0].toLowerCase() === key);
    if (same) same[1] = [].concat(same[1], value);
    else head.push([name, value]);
  }

  outgoing.setHeader = function setHeader(name, value) {
    const state = this[kState];
    if (state.composed) throw headersSent('set');
    validateHeaderName(name);
    validateHeaderValue(name, value);
    if (state.fields === null) state.fields = Object.create(null);
    state.fields[name.toLowerCase()] = [name, value];
    return this;
  };
  outgoing.setHeaders = function setHeaders(headers) {
    if (stateOf(this).composed) throw headersSent('set');
    if (!headers || Array.isArray(headers) || typeof headers.keys !== 'function'
        || typeof headers.get !== 'function') {
      throw wrongType('"headers" argument', 'an instance of Headers or Map', headers);
    }
    // Reading `set-cookie` with `get` would join the cookies with commas.
    const cookies = [];
    for (const [name, value] of headers) {
      if (name === 'set-cookie') cookies.push(...(Array.isArray(value) ? value : [value]));
      else this.setHeader(name, value);
    }
    if (cookies.length) this.setHeader('set-cookie', cookies);
    return this;
  };
  outgoing.appendHeader = function appendHeader(name, value) {
    const { composed, fields } = stateOf(this);
    if (composed) throw headersSent('append');
    validateHeaderName(name);
    validateHeaderValue(name, value);
    const field = fields && fields[name.toLowerCase()];
    if (!field) return this.setHeader(name, value);
    if (!Array.isArray(field[1])) field[1] = [field[1]];
    if (Array.isArray(value)) field[1].push(...value);
    else field[1].push(value);
    return this;
  };
  outgoing.getHeader = function getHeader(name) {
    checkString(name, 'name');
    const { fields } = stateOf(this);
    const field = fields && fields[name.toLowerCase()];
    return field ? field[1] : undefined;
  };
  outgoing.getHeaderNames = function getHeaderNames() {
    return Object.keys(stateOf(this).fields || {});
  };
  outgoing.getRawHeaderNames = function getRawHeaderNames() {
    return Object.values(stateOf(this).fields || {}).map((field) => field[0]);
  };
  outgoing.getHeaders = function getHeaders() {
    const { fields } = stateOf(this);
    const headers = Object.create(null);
    for (const key in fields) headers[key] = fields[key][1];
    return headers;
  };
  outgoing.hasHeader = function hasHeader(name) {
    checkString(name, 'name');
    const { fields } = stateOf(this);
    return fields !== null && fields[name.toLowerCase()] !== undefined;
  };
  outgoing.removeHeader = function removeHeader(name) {
    checkString(name, 'name');
    const { composed, fields } = stateOf(this);
    if (composed) throw headersSent('remove');
    const key = name.toLowerCase();
    if (key === 'connection') this._removedConnection = true;
    else if (key === 'content-length') this._removedContLen = true;
    else if (key === 'transfer-encoding') this._removedTE = true;
    else if (key === 'date') this.sendDate = false;
    if (fields !== null) delete fields[key];
  };

  outgoing._implicitHeader = function _implicitHeader() {
    throw failure(Error, 'ERR_METHOD_NOT_IMPLEMENTED',
      'The _implicitHeader() method is not implemented');
  };

  outgoing.write = function write(chunk, encoding, callback) {
    if (typeof encoding === 'function') {
      callback = encoding;
      encoding = null;
    }
    const accepted = writeChunk(this, chunk, encoding, callback, false);
    if (!accepted) this[kState].needDrain = true;
    return accepted;
  };

  function reportLater(message, error, callback) {
    if (message.destroyed) {
      later(callback, error);
      return;
    }
    later(() => {
      callback(error);
      if (!message.destroyed) message.emit('error', error);
    });
  }
  // Whether the program asked for the body to be held against its length.
  function countsLength(message) {
    return message.strictContentLength && message._contentLength !== null && message._hasBody
      && !message._removedContLen && !message.chunkedEncoding
      && !message.hasHeader('transfer-encoding');
  }
  const wrongLength = (written, stated) => failure(Error, 'ERR_HTTP_CONTENT_LENGTH_MISMATCH',
    `Response body's content-length of ${written} byte(s) does not match the content-length of `
    + `${stated} byte(s) set in header`);

  function writeChunk(message, chunk, encoding, callback, last) {
    if (typeof callback !== 'function') callback = nop;
    if (chunk === null) {
      throw failure(TypeError, 'ERR_STREAM_NULL_VALUES', 'May not write null values to stream');
    }
    if (typeof chunk !== 'string' && !(chunk instanceof Uint8Array)) {
      throw wrongType('"chunk" argument',
        'of type string or an instance of Buffer or Uint8Array', chunk);
    }
    if (message.finished || message.destroyed) {
      reportLater(message, message.finished ? writeAfterEnd() : destroyedStream('write'), callback);
      return false;
    }
    const state = message[kState];
    const size = typeof chunk === 'string' ? Buffer.byteLength(chunk, encoding) : chunk.byteLength;
    if (message.strictContentLength) {
      const total = state.bytesWritten + size;
      if (countsLength(message)
          && (last ? total !== message._contentLength : total > message._contentLength)) {
        throw wrongLength(total, message._contentLength);
      }
      state.bytesWritten = total;
    }
    if (!state.composed) {
      if (last) message._contentLength = size;
      message._implicitHeader();
    }
    if (!message._hasBody) {
      if (state.refuseBody) {
        throw failure(Error, 'ERR_HTTP_BODY_NOT_ALLOWED',
          'Adding content for this request method or response status is not allowed.');
      }
      later(callback);
      return true;
    }
    if (typeof chunk === 'string' && encoding && !Buffer.isEncoding(encoding)) {
      throw failure(TypeError, 'ERR_UNKNOWN_ENCODING', `Unknown encoding: ${encoding}`);
    }
    if (!message.chunkedEncoding || state.transport) {
      return message._send(chunk, encoding, callback, size);
    }
    if (size === 0 && state.chunks.length === 0) return message._send('', null, callback);
    if (!last && state.socket && state.corked === 0) {
      message.cork();
      later(() => { if (state.corked) message.uncork(); });
    }
    state.chunks.push({ chunk, encoding, callback });
    state.chunkBytes += size;
    if (state.corked === 0) flushChunks(message, state);
    return message.writableLength < message.writableHighWaterMark;
  }

  outgoing.addTrailers = function addTrailers(headers) {
    this._trailer = '';
    const add = (name, value) => {
      validateHeaderName(name, 'Trailer name');
      for (const part of Array.isArray(value) ? value : [value]) {
        if (forbiddenInValue.test(part)) throw invalidCharacter('trailer content', name);
        this._trailer += `${name}: ${part}\r\n`;
      }
    };
    if (Array.isArray(headers)) for (const [name, value] of headers) add(name, value);
    else for (const name of Object.keys(headers)) add(name, headers[name]);
  };

  function callWhenEnded(state, callback) {
    if (state.flushed) {
      callback(failure(Error, 'ERR_STREAM_ALREADY_FINISHED',
        'Cannot call end after a stream was finished'));
    } else if (state.flushError) {
      later(callback, state.flushError);
    } else {
      state.endCallbacks.push(callback);
    }
  }
  function flushed(message, state, error) {
    const callbacks = state.endCallbacks;
    state.endCallbacks = [];
    const problem = error || state.error || (state.socket && state.socket.errored) || null;
    if (problem) state.flushError = problem;
    else state.flushed = true;
    for (const callback of callbacks) callback(problem);
    if (!problem) message.emit('finish');
  }

  outgoing.end = function end(chunk, encoding, callback) {
    if (typeof chunk === 'function') {
      callback = chunk;
      chunk = null;
      encoding = null;
    } else if (typeof encoding === 'function') {
      callback = encoding;
      encoding = null;
    }
    const state = this[kState];
    const given = typeof callback === 'function';
    if (this.finished) {
      if (chunk) reportLater(this, writeAfterEnd(), given ? callback : nop);
      else if (given) callWhenEnded(state, callback);
      return this;
    }
    const { socket } = state;
    if (socket) socket.cork();
    if (chunk) {
      writeChunk(this, chunk, encoding, nop, true);
    } else if (!state.composed) {
      this._contentLength = 0;
      this._implicitHeader();
    }
    if (given) callWhenEnded(state, callback);
    if (countsLength(this) && state.bytesWritten !== this._contentLength) {
      throw wrongLength(state.bytesWritten, this._contentLength);
    }
    flushChunks(this, state);

    const finish = (error) => { flushed(this, state, error); };
    if (state.transport) {
      this._send('');
      state.transport.end();
      later(finish);
    } else if (this._hasBody && this.chunkedEncoding) {
      this._send(`0\r\n${this._trailer}\r\n`, 'latin1', finish);
    } else {
      this._send('', 'latin1', finish);
    }
    for (; state.corked > 0; state.corked--) if (socket) socket.uncork();
    if (socket) socket.uncork();
    this.finished = true;
    if (this.outputData.length === 0 && socket && socket._httpMessage === this) this._finish();
    return this;
  };

  outgoing._finish = function _finish() { this.emit('prefinish'); };
  outgoing._flush = function _flush() {
    const state = this[kState];
    if (!state.socket || !state.socket.writable) return;
    const accepted = this._flushOutput(state.socket);
    if (this.finished) {
      this._finish();
    } else if (state.needDrain && accepted !== false) {
      state.needDrain = false;
      this.emit('drain');
    }
  };
  outgoing._flushOutput = function _flushOutput(socket) {
    const waiting = this.outputData;
    if (waiting.length === 0) return undefined;
    let accepted;
    socket.cork();
    for (const { data, encoding, callback } of waiting) {
      accepted = socket.write(data, encoding, callback);
    }
    socket.uncork();
    this.outputData = [];
    this._onPendingData(-this.outputSize);
    this.outputSize = 0;
    return accepted;
  };
  outgoing.flushHeaders = function flushHeaders() {
    if (!stateOf(this).composed) this._implicitHeader();
    this._send('');
  };
  outgoing.pipe = function pipe() {
    this.emit('error', failure(Error, 'ERR_STREAM_CANNOT_PIPE', 'Cannot pipe, not readable'));
  };

  function ServerResponse(req, options) {
    OutgoingMessage.call(this, options);
    if (req.method === 'HEAD') this._hasBody = false;
    this.req = req;
    this.sendDate = true;
    this._sent100 = false;
    this._expect_continue = false;
    if (req.httpVersionMajor < 1 || req.httpVersionMinor < 1) {
      this.useChunkedEncodingByDefault = /(?:^|\W)chunked(?:$|\W)/i.test(req.headers.te);
      this.shouldKeepAlive = false;
    }
  }
  Object.setPrototypeOf(ServerResponse.prototype, OutgoingMessage.prototype);
  Object.setPrototypeOf(ServerResponse, OutgoingMessage);
  const response = ServerResponse.prototype;
  response._finish = function _finish() { OutgoingMessage.prototype._finish.call(this); };
  response.statusCode = 200;
  response.statusMessage = undefined;

  function onSocketClose() {
    if (this._httpMessage) closeMessage(this._httpMessage);
  }
  response.assignSocket = function assignSocket(socket) {
    if (socket._httpMessage) {
      throw failure(Error, 'ERR_HTTP_SOCKET_ASSIGNED', 'ServerResponse has an already assigned socket');
    }
    socket._httpMessage = this;
    socket.on('close', onSocketClose);
    this.socket = socket;
    this.emit('socket', socket);
    this._flush();
  };
  response.detachSocket = function detachSocket(socket) {
    socket.removeListener('close', onSocketClose);
    socket._httpMessage = null;
    this.socket = null;
  };
  response.writeInformation = function writeInformation(statusCode, headers, callback) {
    if (stateOf(this).composed) throw headersSent('write');
    if (typeof statusCode !== 'number') {
      throw wrongType('"statusCode" argument', 'of type number', statusCode);
    }
    if (!Number.isInteger(statusCode) || statusCode < 100 || statusCode > 199) {
      throw failure(RangeError, 'ERR_OUT_OF_RANGE', 'The value of "statusCode" is out of range. '
        + `It must be ${Number.isInteger(statusCode) ? '>= 100 && <= 199' : 'an integer'}. `
        + `Received ${statusCode}`);
    }
    if (statusCode === 101) throw invalidStatus(statusCode);
    let head = `HTTP/1.1 ${statusCode} ${STATUS_CODES[statusCode] || 'unknown'}\r\n`;
    if (headers !== undefined && headers !== null) {
      eachField(headers, (name, value) => {
        validateHeaderName(name);
        validateHeaderValue(name, value);
        head += `${name}: ${value}\r\n`;
      });
    }
    return this._writeRaw(`${head}\r\n`, 'ascii', callback);
  };
  response.writeContinue = function writeContinue(callback) {
    this.writeInformation(100, null, callback);
    this._sent100 = true;
  };
  response.writeProcessing = function writeProcessing(callback) {
    this.writeInformation(102, null, callback);
  };
  response.writeEarlyHints = function writeEarlyHints(hints, callback) {
    if (hints === null || typeof hints !== 'object' || Array.isArray(hints)) {
      throw wrongType('"hints" argument', 'of type object', hints);
    }
    if (hints.link === null || hints.link === undefined) return;
    const link = [].concat(hints.link).join(', ');
    if (link.length === 0) return;
    const headers = { Link: link };
    for (const name of Object.keys(hints)) if (name !== 'link') headers[name] = hints[name];
    this.writeInformation(103, headers, callback);
  };
  response._implicitHeader = function _implicitHeader() { this.writeHead(this.statusCode); };

  const invalidStatus = (status) => failure(RangeError, 'ERR_HTTP_INVALID_STATUS_CODE',
    `Invalid status code: ${String(status)}`);
  response.writeHead = function writeHead(statusCode, reason, headers) {
    const state = this[kState];
    if (state.composed) throw headersSent('write');
    const status = statusCode | 0;
    if (status < 100 || status > 999) throw invalidStatus(statusCode);
    if (typeof reason === 'string') {
      this.statusMessage = reason;
    } else {
      this.statusMessage = this.statusMessage || STATUS_CODES[status] || 'unknown';
      if (headers === undefined || headers === null) headers = reason;
    }
    this.statusCode = status;
    if (state.fields && headers) {
      if (Array.isArray(headers)) {
        if (headers.length % 2 !== 0) throw invalidHeaders(headers);
        for (let at = 0; at < headers.length; at += 2) this.removeHeader(headers[at]);
        for (let at = 0; at < headers.length; at += 2) {
          if (headers[at]) this.appendHeader(headers[at], headers[at + 1]);
        }
      } else {
        for (const name of Object.keys(headers)) if (name) this.setHeader(name, headers[name]);
      }
    }
    if (forbiddenInValue.test(this.statusMessage)) throw invalidCharacter('statusMessage');
    if (status === 204 || status === 304 || status < 200) this._hasBody = false;
    if (this._expect_continue && !this._sent100) this.shouldKeepAlive = false;
    this._storeHeader(`HTTP/1.1 ${status} ${this.statusMessage}\r\n`, state.fields || headers);
    return this;
  };
  response.writeHeader = response.writeHead;

  function IncomingMessage(socket) {
    const options = { autoDestroy: true };
    if (socket && socket.readableHighWaterMark) options.highWaterMark = socket.readableHighWaterMark;
    Readable.call(this, options);
    this.socket = socket;
    this.httpVersionMajor = null;
    this.httpVersionMinor = null;
    this.httpVersion = null;
    this.complete = false;
    this[kHeaders] = null;
    this[kHeadersCount] = 0;
    this.rawHeaders = [];
    this[kTrailers] = null;
    this[kTrailersCount] = 0;
    this.rawTrailers = [];
    this.joinDuplicateHeaders = false;
    this.aborted = false;
    this.upgrade = null;
    this.url = '';
    this.method = null;
    this.statusCode = null;
    this.statusMessage = null;
    this.client = socket;
    this._consuming = false;
    this._dumped = false;
  }
  Object.setPrototypeOf(IncomingMessage.prototype, Readable.prototype);
  Object.setPrototypeOf(IncomingMessage, Readable);
  const incoming = IncomingMessage.prototype;
  // Each table is made from the raw pairs when it is first asked for.
  function headerTable(message, cache, pairs, count, distinct) {
    if (!message[cache]) {
      const table = distinct ? Object.create(null) : {};
      for (let at = 0; at < count; at += 2) {
        if (distinct) message._addHeaderLineDistinct(pairs[at], pairs[at + 1], table);
        else message._addHeaderLine(pairs[at], pairs[at + 1], table);
      }
      message[cache] = table;
    }
    return message[cache];
  }
  accessors(incoming, {
    get connection() { return this.socket; },
    set connection(socket) { this.socket = socket; },
    get headers() {
      return headerTable(this, kHeaders, this.rawHeaders, this[kHeadersCount], false);
    },
    set headers(table) { this[kHeaders] = table; },
    get headersDistinct() {
      return headerTable(this, kHeadersDistinct, this.rawHeaders, this[kHeadersCount], true);
    },
    set headersDistinct(table) { this[kHeadersDistinct] = table; },
    get trailers() {
      return headerTable(this, kTrailers, this.rawTrailers, this[kTrailersCount], false);
    },
    set trailers(table) { this[kTrailers] = table; },
    get trailersDistinct() {
      return headerTable(this, kTrailersDistinct, this.rawTrailers, this[kTrailersCount], true);
    },
    set trailersDistinct(table) { this[kTrailersDistinct] = table; }
  });
  incoming.setTimeout = function setTimeout(msecs, callback) {
    if (callback) this.on('timeout', callback);
    this.socket.setTimeout(msecs);
    return this;
  };
  incoming._read = function _read() { this._consuming = true; };
  incoming._destroy = function _destroy(error, callback) {
    if (!this.readableEnded || !this.complete) {
      this.aborted = true;
      this.emit('aborted');
      if (this.socket && !this.socket.destroyed) this.socket.destroy(error);
    }
    later(() => {
      if (error && this.listenerCount('error') === 0) callback();
      else callback(error);
    });
  };
  incoming._addHeaderLines = function _addHeaderLines(headers, count) {
    if (!headers || !headers.length) return;
    const table = this.complete ? this[kTrailers] : this[kHeaders];
    if (this.complete) {
      this.rawTrailers = headers;
      this[kTrailersCount] = count;
    } else {
      this.rawHeaders = headers;
      this[kHeadersCount] = count;
    }
    if (table) {
      for (let at = 0; at < count; at += 2) {
        this._addHeaderLine(headers[at], headers[at + 1], table);
      }
    }
  };
  // RFC 9110, 5.3 lets a recipient join repeated fields with a comma. These
  // fields have a single value, so the first one counts.
  const single = new Set(['age', 'authorization', 'content-length', 'content-type', 'date', 'etag',
    'expires', 'from', 'host', 'if-modified-since', 'if-unmodified-since', 'last-modified',
    'location', 'max-forwards', 'proxy-authorization', 'referer', 'retry-after', 'server',
    'user-agent']);
  incoming._addHeaderLine = function _addHeaderLine(name, value, table) {
    const key = name.toLowerCase();
    if (key === 'set-cookie') {
      if (table[key] !== undefined) table[key].push(value);
      else table[key] = [value];
    } else if (typeof table[key] !== 'string') {
      table[key] = value;
    } else if (!single.has(key) || this.joinDuplicateHeaders) {
      table[key] += (key === 'cookie' ? '; ' : ', ') + value;
    }
  };
  incoming._addHeaderLineDistinct = function _addHeaderLineDistinct(name, value, table) {
    const key = name.toLowerCase();
    if (table[key]) table[key].push(value);
    else table[key] = [value];
  };
  incoming._dump = function _dump() {
    if (this._dumped) return;
    this._dumped = true;
    this.resume();
  };

  // One connection of a server. The transport behind it carries one exchange.
  function Connection(server, transport) {
    EventEmitter.call(this);
    this.server = server;
    this.remoteAddress = '127.0.0.1';
    this.remoteFamily = 'IPv4';
    this.localAddress = '127.0.0.1';
    this.localPort = (server.address() || {}).port;
    this.readable = true;
    this.writable = true;
    this.destroyed = false;
    this.connecting = false;
    this.writableLength = 0;
    this.writableHighWaterMark = 65536;
    this.readableHighWaterMark = 65536;
    this._httpMessage = null;
    Object.defineProperty(this, kTransport, { value: transport });
  }
  Object.setPrototypeOf(Connection.prototype, EventEmitter.prototype);
  Object.assign(Connection.prototype, {
    address() { return { address: this.localAddress, family: 'IPv4', port: this.localPort }; },
    cork() {},
    uncork() {},
    pause() { return this; },
    resume() { return this; },
    ref() { return this; },
    unref() { return this; },
    setKeepAlive() { return this; },
    setNoDelay() { return this; },
    // The exchange happens inside this program, so it cannot time out.
    setTimeout(msecs, callback) {
      if (callback) this.once('timeout', callback);
      return this;
    },
    end() { return this.destroy(); },
    destroySoon() { this.destroy(); },
    destroy(error) {
      if (this.destroyed) return this;
      this.destroyed = true;
      this.readable = false;
      this.writable = false;
      // The client sees the connection break if it has no whole answer yet.
      native.resetConnection(this[kTransport]);
      this.server[kConnections].delete(this);
      later(() => {
        if (error && this.listenerCount('error') > 0) this.emit('error', error);
        this.emit('close', Boolean(error));
      });
      return this;
    }
  });

  function Server(options, requestListener) {
    if (!(this instanceof Server)) return new Server(options, requestListener);
    if (typeof options === 'function') {
      requestListener = options;
      options = {};
    } else if (options === undefined || options === null) {
      options = {};
    } else if (typeof options !== 'object' || Array.isArray(options)) {
      throw wrongType('"options" argument', 'of type object', options);
    }
    EventEmitter.call(this);
    this[kIncomingMessage] = options.IncomingMessage || IncomingMessage;
    this[kServerResponse] = options.ServerResponse || ServerResponse;
    this[kConnections] = new Set();
    this[kTransport] = null;
    const setting = (name, value) => (options[name] === undefined ? value : options[name]);
    this.requestTimeout = setting('requestTimeout', 300000);
    this.headersTimeout = setting('headersTimeout', Math.min(60000, this.requestTimeout));
    this.keepAliveTimeout = setting('keepAliveTimeout', 5000);
    this.connectionsCheckingInterval = setting('connectionsCheckingInterval', 30000);
    this.requireHostHeader = setting('requireHostHeader', true);
    this.joinDuplicateHeaders = setting('joinDuplicateHeaders', undefined);
    this.rejectNonStandardBodyWrites = setting('rejectNonStandardBodyWrites', false);
    this.maxHeaderSize = setting('maxHeaderSize', undefined);
    this.httpAllowHalfOpen = false;
    this.timeout = 0;
    this.maxHeadersCount = null;
    this.maxRequestsPerSocket = 0;
    if (requestListener) this.on('request', requestListener);
  }
  Object.setPrototypeOf(Server.prototype, EventEmitter.prototype);
  Object.setPrototypeOf(Server, EventEmitter);
  const server = Server.prototype;
  accessors(server, { get listening() { return Boolean(this[kTransport]); } }, visible);

  server.listen = function listen(...args) {
    if (this[kTransport]) {
      throw failure(Error, 'ERR_SERVER_ALREADY_LISTEN',
        'Listen method has been called more than once without closing.');
    }
    if (typeof args[args.length - 1] === 'function') this.once('listening', args.pop());
    const transport = native.createServer((request, answer) => { accept(this, request, answer); });
    transport.on('listening', () => { this.emit('listening'); });
    transport.on('error', (error) => {
      this[kTransport] = null;
      this.emit('error', error);
    });
    transport.on('close', () => { this.emit('close'); });
    transport.listen(...args);
    this[kTransport] = transport;
    return this;
  };
  server.address = function address() {
    return this[kTransport] ? this[kTransport].address() : null;
  };
  server.close = function close(callback) {
    const transport = this[kTransport];
    if (typeof callback === 'function') {
      if (transport) {
        this.once('close', callback);
      } else {
        this.once('close', () => {
          callback(failure(Error, 'ERR_SERVER_NOT_RUNNING', 'Server is not running.'));
        });
      }
    }
    this[kTransport] = null;
    if (transport) transport.close();
    else later(() => { this.emit('close'); });
    return this;
  };
  server.closeAllConnections = function closeAllConnections() {
    for (const connection of [...this[kConnections]]) connection.destroy();
  };
  // A connection ends with its exchange, so none is idle.
  server.closeIdleConnections = function closeIdleConnections() {};
  server.getConnections = function getConnections(callback) {
    later(callback, null, this[kConnections].size);
    return this;
  };
  server.setTimeout = function setTimeout(msecs, callback) {
    this.timeout = msecs;
    if (callback) this.on('timeout', callback);
    return this;
  };
  server.ref = function ref() { return this; };
  server.unref = function unref() { return this; };
  server[Symbol.asyncDispose] = function () {
    return new Promise((resolve, reject) => {
      this.close((error) => { if (error) reject(error); else resolve(); });
    });
  };

  function accept(owner, request, transport) {
    const connection = new Connection(owner, transport);
    owner[kConnections].add(connection);
    owner.emit('connection', connection);

    const req = new owner[kIncomingMessage](connection);
    req.httpVersionMajor = 1;
    req.httpVersionMinor = 1;
    req.httpVersion = '1.1';
    req.method = request.method;
    req.url = request.url;
    req.joinDuplicateHeaders = Boolean(owner.joinDuplicateHeaders);
    req._addHeaderLines(request.rawHeaders, request.rawHeaders.length);
    request.on('data', (chunk) => { req.push(chunk); });
    request.on('end', () => {
      req.complete = true;
      req.push(null);
    });

    const res = new owner[kServerResponse](req, {
      highWaterMark: connection.writableHighWaterMark,
      rejectNonStandardBodyWrites: owner.rejectNonStandardBodyWrites
    });
    res._keepAliveTimeout = owner.keepAliveTimeout;
    res._maxRequestsPerSocket = owner.maxRequestsPerSocket;
    res.shouldKeepAlive = !/(?:^|\W)close(?:$|\W)/i.test(req.headers.connection);
    res.assignSocket(connection);
    res.on('finish', () => {
      if (!req._consuming) req._dump();
      res.detachSocket(connection);
      later(closeMessage, res);
      connection.destroy();
    });

    if (req.headers.expect !== undefined) {
      if (/(?:^|\W)100-continue(?:$|\W)/i.test(req.headers.expect)) {
        res._expect_continue = true;
        if (owner.listenerCount('checkContinue') > 0) {
          owner.emit('checkContinue', req, res);
          return;
        }
        res.writeContinue();
      } else if (owner.listenerCount('checkExpectation') > 0) {
        owner.emit('checkExpectation', req, res);
        return;
      } else {
        res.writeHead(417);
        res.end();
        return;
      }
    }
    owner.emit('request', req, res);
  }

  // The native request, made as Node's class makes one.
  function ClientRequest(input, options, callback) {
    return native.request(input, options, callback);
  }
  Object.setPrototypeOf(ClientRequest.prototype, OutgoingMessage.prototype);
  Object.setPrototypeOf(ClientRequest, OutgoingMessage);

  function createServer(options, requestListener) { return new Server(options, requestListener); }
  function setMaxIdleHTTPParsers(max) {
    if (typeof max !== 'number') throw wrongType('"max" argument', 'of type number', max);
    if (!Number.isInteger(max) || max < 1) {
      throw failure(RangeError, 'ERR_OUT_OF_RANGE', 'The value of "max" is out of range. '
        + `It must be ${Number.isInteger(max) ? '>= 1 && <= 9007199254740991' : 'an integer'}. `
        + `Received ${max}`);
    }
  }

  return {
    METHODS,
    STATUS_CODES,
    Agent: native.Agent,
    ClientRequest,
    IncomingMessage,
    OutgoingMessage,
    Server,
    ServerResponse,
    createServer,
    validateHeaderName,
    validateHeaderValue,
    get: native.get,
    request: native.request,
    setMaxIdleHTTPParsers,
    maxHeaderSize: 16384,
    globalAgent: new native.Agent({ keepAlive: true, scheduling: 'lifo', timeout: 5000 })
  };
})()
