(function () {
  'use strict';
  // Engine-owned `zlib` module. The codecs are native, with their limits, work
  // charges and labels: one call each for a whole input, and for the stream
  // classes (bd-bogmv) one call for each piece of output. Zstandard has its
  // names, which packages read when they load, and no codec.
  const load = (id) => __franken_core_dependency(id);
  const Transform = load('stream').Transform;
  const constants = __franken_zlib_constants();

  const kFlush = Symbol('flush');
  const later = (callback, ...args) => load('process').nextTick(callback, ...args);
  // What a codec has made is delivered as if another thread had made it.
  const deliver = (callback) => load('timers').setImmediate(callback);

  function failure(Base, code, message) {
    const error = new Base(message);
    error.code = code;
    return error;
  }
  function inRange(value, name, least, most, fallback) {
    if (value === undefined) return fallback;
    if (typeof value !== 'number') {
      const shown = value === null ? 'null'
        : typeof value === 'string' ? `type string ('${value}')`
          : typeof value === 'object' ? 'an instance of Object'
            : `type ${typeof value} (${String(value)})`;
      throw failure(TypeError, 'ERR_INVALID_ARG_TYPE',
        `The "${name}" argument must be of type number. Received ${shown}`);
    }
    if (value !== value) return fallback;
    if (value < least || value > most) {
      const wanted = value - value === 0 ? `>= ${least} and <= ${most}` : 'a finite number';
      throw failure(RangeError, 'ERR_OUT_OF_RANGE',
        `The value of "${name}" is out of range. It must be ${wanted}. Received ${value}`);
    }
    return value;
  }
  const trailingJunk = () => failure(TypeError, 'ERR_TRAILING_JUNK_AFTER_STREAM_END',
    'Trailing junk found after the end of the compressed stream');
  function openHandle(stream) {
    if (!stream._handle) throw failure(Error, 'ERR_INTERNAL_ASSERTION', 'zlib binding closed');
    return stream._handle;
  }

  // The state of a codec. `writeSync` fills a buffer of the caller and says in
  // `_writeState` what is left, as the native object of Node does: `pngjs`
  // drives it.
  class Handle {
    #native;
    #stream;
    constructor(native, stream) {
      this.#native = native;
      this.#stream = stream;
    }
    // Both the output and the size of the rest carry the label of the data.
    run(chunk, offset, flush, room) {
      const output = __franken_zlib_stream_write(this.#native, chunk, offset, flush, room);
      return { output, left: __franken_zlib_stream_left(this.#native) };
    }
    writeSync(flush, input, start, length, output, offset, room) {
      const chunk = input ? input.subarray(start, start + length) : Buffer.alloc(0);
      let done;
      try {
        done = this.run(chunk, 0, flush, room);
      } catch (error) {
        this.#stream.destroy(error);
        return;
      }
      output.set(done.output, offset);
      this.#stream._writeState[0] = room - done.output.length;
      this.#stream._writeState[1] = done.left;
    }
    params(level, strategy) { __franken_zlib_stream_params(this.#native, level, strategy); }
    reset() { __franken_zlib_stream_reset(this.#native); }
    close() {
      if (this.#native !== null) __franken_zlib_stream_close(this.#native);
      this.#native = null;
    }
  }

  function closeHandle(stream) {
    if (stream._handle) stream._handle.close();
    stream._handle = null;
  }

  function processChunk(stream, chunk, flush, done) {
    if (stream._handle) step(stream, { chunk, offset: 0, flush, done });
    else later(done);
  }
  function step(stream, work) {
    const room = stream._chunkSize - stream._outOffset;
    let result, error;
    try {
      result = stream._handle.run(work.chunk, work.offset, work.flush, room);
    } catch (caught) {
      error = caught;
    }
    deliver(() => {
      if (error !== undefined) stream.destroy(error);
      else if (stream.destroyed) work.done();
      else afterStep(stream, work, room, result.output, result.left);
    });
  }
  function afterStep(stream, work, room, output, left) {
    const end = work.chunk.byteLength - left;
    stream.bytesWritten += end - work.offset;
    let wait = false;
    if (output.length > 0) {
      stream._outOffset += output.length;
      wait = !stream.push(output);
      if (stream.destroyed) {
        work.done();
        return;
      }
    }
    const filled = output.length === room;
    if (stream._outOffset >= stream._chunkSize) stream._outOffset = 0;
    if (filled) {
      // There may be more, also without more input.
      work.offset = end;
      if (!wait) {
        step(stream, work);
        return;
      }
      const read = stream._read;
      stream._read = function (size) {
        this._read = read;
        if (this._handle) step(this, work);
        else later(work.done);
        this._read(size);
      };
      return;
    }
    if (left > 0) {
      // The codec had room and wants no more: its data has ended.
      if (stream._rejectGarbageAfterEnd) {
        stream.destroy(trailingJunk());
        return;
      }
      stream.push(null);
    }
    work.done();
  }

  // The same for a whole input at once, which ends the stream.
  function processChunkSync(stream, chunk, flush) {
    const pieces = [];
    let size = 0;
    let offset = 0;
    for (;;) {
      const room = stream._chunkSize - stream._outOffset;
      const { output, left } = stream._handle.run(chunk, offset, flush, room);
      offset = chunk.byteLength - left;
      if (output.length > 0) {
        pieces.push(output);
        size += output.length;
        if (size > stream._maxOutputLength) {
          closeHandle(stream);
          throw failure(RangeError, 'ERR_BUFFER_TOO_LARGE',
            `Cannot create a Buffer larger than ${stream._maxOutputLength} bytes`);
        }
      }
      if (output.length === room) continue;
      if (left > 0 && stream._rejectGarbageAfterEnd) {
        closeHandle(stream);
        throw trailingJunk();
      }
      break;
    }
    stream.bytesWritten = offset;
    closeHandle(stream);
    return pieces.length === 1 ? pieces[0] : Buffer.concat(pieces, size);
  }

  function ZlibBase(opts, mode, handle, { fullFlush }) {
    // The options of a stream that would change what a chunk is.
    const settings = { autoDestroy: true, ...opts, decodeStrings: true };
    if (settings.encoding || settings.objectMode || settings.writableObjectMode) {
      settings.encoding = null;
      settings.objectMode = false;
      settings.writableObjectMode = false;
    }
    Transform.call(this, settings);
    this.bytesWritten = 0;
    this._handle = new Handle(handle, this);
    this._outBuffer = Buffer.allocUnsafe(handle.chunkSize);
    this._outOffset = 0;
    this._chunkSize = handle.chunkSize;
    this._defaultFlushFlag = handle.flush;
    this._finishFlushFlag = handle.finishFlush;
    this._defaultFullFlushFlag = fullFlush;
    this._flushBoundIdx = fullFlush === constants.Z_FULL_FLUSH ? 0 : 1;
    this._info = opts ? opts.info : undefined;
    this._maxOutputLength = handle.maxOutputLength;
    this._rejectGarbageAfterEnd = handle.rejectGarbageAfterEnd;
  }
  Object.setPrototypeOf(ZlibBase.prototype, Transform.prototype);
  Object.setPrototypeOf(ZlibBase, Transform);
  const accessors = { get _closed() { return !this._handle; } };
  Object.defineProperty(ZlibBase.prototype, '_closed',
    Object.getOwnPropertyDescriptor(accessors, '_closed'));

  // The flush operations of zlib from the weakest to the strongest. Those of
  // Brotli keep their order in it.
  const { Z_NO_FLUSH, Z_BLOCK, Z_PARTIAL_FLUSH, Z_SYNC_FLUSH, Z_FULL_FLUSH, Z_FINISH } = constants;
  const strength =
    [Z_NO_FLUSH, Z_BLOCK, Z_PARTIAL_FLUSH, Z_SYNC_FLUSH, Z_FULL_FLUSH, Z_FINISH];
  const stronger = (a, b) => (strength.indexOf(a) > strength.indexOf(b) ? a : b);

  ZlibBase.prototype.reset = function () { openHandle(this).reset(); };
  ZlibBase.prototype._flush = function (callback) {
    this._transform(Buffer.alloc(0), '', callback);
  };
  // `_flush` ends the codec, after the last chunk has gone through.
  ZlibBase.prototype._final = function (callback) { callback(); };
  ZlibBase.prototype.flush = function (kind, callback) {
    if (typeof kind === 'function' || (kind === undefined && !callback)) {
      callback = kind;
      kind = undefined;
    }
    kind = inRange(kind, 'kind', 0, this._flushBoundIdx === 0 ? Z_BLOCK : 3,
      this._defaultFullFlushFlag);
    if (this.writableFinished) {
      if (callback) later(callback);
    } else if (this.writableEnded) {
      if (callback) this.once('end', callback);
    } else {
      // An empty chunk takes the operation to its place between the writes.
      const chunk = Buffer.alloc(0);
      chunk[kFlush] = kind;
      this.write(chunk, '', callback);
    }
  };
  ZlibBase.prototype.close = function (callback) {
    if (callback) load('stream').finished(this, callback);
    this.destroy();
  };
  ZlibBase.prototype._destroy = function (error, callback) {
    closeHandle(this);
    callback(error);
  };
  ZlibBase.prototype._transform = function (chunk, encoding, callback) {
    let flush = typeof chunk[kFlush] === 'number' ? chunk[kFlush] : this._defaultFlushFlag;
    if (this.writableEnded && this.writableLength === chunk.byteLength) {
      flush = stronger(flush, this._finishFlushFlag);
    }
    processChunk(this, chunk, flush, callback);
  };
  ZlibBase.prototype._processChunk = function (chunk, flush, callback) {
    if (typeof callback === 'function') processChunk(this, chunk, flush, callback);
    else return processChunkSync(this, chunk, flush);
  };

  // `_writeState` comes first in Node, before anything can run.
  function begin(stream, opts, mode) {
    const handle = __franken_zlib_stream_open(mode, opts);
    stream._writeState = new Uint32Array(2);
    return handle;
  }
  function Zlib(opts, mode) {
    const handle = begin(this, opts, mode);
    ZlibBase.call(this, opts, mode, handle, { fullFlush: Z_FULL_FLUSH });
    this._level = handle.level;
    this._strategy = handle.strategy;
    this._mode = mode;
  }
  Object.setPrototypeOf(Zlib.prototype, ZlibBase.prototype);
  Object.setPrototypeOf(Zlib, ZlibBase);
  Zlib.prototype.params = function (level, strategy, callback) {
    level = inRange(level, 'level', constants.Z_MIN_LEVEL, constants.Z_MAX_LEVEL);
    strategy = inRange(strategy, 'strategy', constants.Z_DEFAULT_STRATEGY, constants.Z_FIXED);
    if (this._level === level && this._strategy === strategy) {
      later(callback);
      return;
    }
    // What came before keeps the old settings.
    this.flush(Z_SYNC_FLUSH, () => {
      openHandle(this).params(level === undefined ? this._level : level,
        strategy === undefined ? this._strategy : strategy);
      if (this.destroyed) return;
      this._level = level;
      this._strategy = strategy;
      if (callback) callback();
    });
  };

  function Brotli(opts, mode) {
    const handle = begin(this, opts, mode);
    ZlibBase.call(this, opts, mode, handle, { fullFlush: constants.BROTLI_OPERATION_FLUSH });
  }
  Object.setPrototypeOf(Brotli.prototype, Zlib.prototype);
  Object.setPrototypeOf(Brotli, Zlib);

  function subclass(Class, Base) {
    Object.setPrototypeOf(Class.prototype, Base.prototype);
    Object.setPrototypeOf(Class, Base);
  }
  function Deflate(opts) {
    if (!(this instanceof Deflate)) return new Deflate(opts);
    Zlib.call(this, opts, constants.DEFLATE);
  }
  function Inflate(opts) {
    if (!(this instanceof Inflate)) return new Inflate(opts);
    Zlib.call(this, opts, constants.INFLATE);
  }
  function Gzip(opts) {
    if (!(this instanceof Gzip)) return new Gzip(opts);
    Zlib.call(this, opts, constants.GZIP);
  }
  function Gunzip(opts) {
    if (!(this instanceof Gunzip)) return new Gunzip(opts);
    Zlib.call(this, opts, constants.GUNZIP);
  }
  function DeflateRaw(opts) {
    if (!(this instanceof DeflateRaw)) return new DeflateRaw(opts);
    Zlib.call(this, opts, constants.DEFLATERAW);
  }
  function InflateRaw(opts) {
    if (!(this instanceof InflateRaw)) return new InflateRaw(opts);
    Zlib.call(this, opts, constants.INFLATERAW);
  }
  function Unzip(opts) {
    if (!(this instanceof Unzip)) return new Unzip(opts);
    Zlib.call(this, opts, constants.UNZIP);
  }
  function BrotliCompress(opts) {
    if (!(this instanceof BrotliCompress)) return new BrotliCompress(opts);
    Brotli.call(this, opts, constants.BROTLI_ENCODE);
  }
  function BrotliDecompress(opts) {
    if (!(this instanceof BrotliDecompress)) return new BrotliDecompress(opts);
    Brotli.call(this, opts, constants.BROTLI_DECODE);
  }
  for (const Class of [Deflate, Inflate, Gzip, Gunzip, DeflateRaw, InflateRaw, Unzip]) {
    subclass(Class, Zlib);
  }
  subclass(BrotliCompress, Brotli);
  subclass(BrotliDecompress, Brotli);

  // With `info` a program also gets the stream that did the work.
  function bytesOf(input) {
    if (typeof input === 'string') return Buffer.from(input);
    return ArrayBuffer.isView(input) ? input : Buffer.from(input);
  }
  function withEngine(Class, input, opts) {
    const engine = new Class(opts);
    const buffer = processChunkSync(engine, bytesOf(input), engine._finishFlushFlag);
    return { buffer, engine };
  }
  const whole = (Class, run) => function syncBufferWrapper(buffer, opts) {
    return opts && opts.info ? withEngine(Class, buffer, opts) : run(buffer, opts);
  };
  const wholeAsync = (Class, run) => function asyncBufferWrapper(buffer, opts, callback) {
    if (typeof opts === 'function') {
      callback = opts;
      opts = {};
    }
    if (typeof callback === 'function' && opts && opts.info) {
      const input = bytesOf(buffer);
      const engine = new Class(opts);
      deliver(() => {
        let result;
        try {
          result = processChunkSync(engine, input, engine._finishFlushFlag);
        } catch (error) {
          callback(error);
          return;
        }
        callback(null, { buffer: result, engine });
      });
      return;
    }
    // The native call takes only a function of a program, and refuses what is
    // no function.
    run(buffer, opts, typeof callback !== 'function' ? callback : (...args) => callback(...args));
  };
  function missing(name) {
    return { [name]: function () {
      throw failure(Error, 'ERR_METHOD_NOT_IMPLEMENTED', `The ${name} method is not implemented`);
    } }[name];
  }

  const exports = {
    crc32: function crc32(data, value = 0) { return __franken_zlib_crc32(data, value); },
    Deflate, Inflate, Gzip, Gunzip, DeflateRaw, InflateRaw, Unzip, BrotliCompress,
    BrotliDecompress,
    ZstdCompress: missing('ZstdCompress'),
    ZstdDecompress: missing('ZstdDecompress'),
    deflate: wholeAsync(Deflate, (a, b, c) => __franken_zlib_deflate(a, b, c)),
    deflateSync: whole(Deflate, (a, b) => __franken_zlib_deflate_sync(a, b)),
    gzip: wholeAsync(Gzip, (a, b, c) => __franken_zlib_gzip(a, b, c)),
    gzipSync: whole(Gzip, (a, b) => __franken_zlib_gzip_sync(a, b)),
    deflateRaw: wholeAsync(DeflateRaw, (a, b, c) => __franken_zlib_deflate_raw(a, b, c)),
    deflateRawSync: whole(DeflateRaw, (a, b) => __franken_zlib_deflate_raw_sync(a, b)),
    unzip: wholeAsync(Unzip, (a, b, c) => __franken_zlib_unzip(a, b, c)),
    unzipSync: whole(Unzip, (a, b) => __franken_zlib_unzip_sync(a, b)),
    inflate: wholeAsync(Inflate, (a, b, c) => __franken_zlib_inflate(a, b, c)),
    inflateSync: whole(Inflate, (a, b) => __franken_zlib_inflate_sync(a, b)),
    gunzip: wholeAsync(Gunzip, (a, b, c) => __franken_zlib_gunzip(a, b, c)),
    gunzipSync: whole(Gunzip, (a, b) => __franken_zlib_gunzip_sync(a, b)),
    inflateRaw: wholeAsync(InflateRaw, (a, b, c) => __franken_zlib_inflate_raw(a, b, c)),
    inflateRawSync: whole(InflateRaw, (a, b) => __franken_zlib_inflate_raw_sync(a, b)),
    brotliCompress:
      wholeAsync(BrotliCompress, (a, b, c) => __franken_zlib_brotli_compress(a, b, c)),
    brotliCompressSync: whole(BrotliCompress, (a, b) => __franken_zlib_brotli_compress_sync(a, b)),
    brotliDecompress:
      wholeAsync(BrotliDecompress, (a, b, c) => __franken_zlib_brotli_decompress(a, b, c)),
    brotliDecompressSync:
      whole(BrotliDecompress, (a, b) => __franken_zlib_brotli_decompress_sync(a, b)),
    zstdCompress: missing('zstdCompress'),
    zstdCompressSync: missing('zstdCompressSync'),
    zstdDecompress: missing('zstdDecompress'),
    zstdDecompressSync: missing('zstdDecompressSync')
  };

  const fixed = (name, value, enumerable, configurable) => Object.defineProperty(exports, name,
    { value, enumerable, configurable, writable: false });
  fixed('createDeflate', function createDeflate(opts) { return new Deflate(opts); }, true, true);
  fixed('createInflate', function createInflate(opts) { return new Inflate(opts); }, true, true);
  fixed('createDeflateRaw', function createDeflateRaw(opts) { return new DeflateRaw(opts); },
    true, true);
  fixed('createInflateRaw', function createInflateRaw(opts) { return new InflateRaw(opts); },
    true, true);
  fixed('createGzip', function createGzip(opts) { return new Gzip(opts); }, true, true);
  fixed('createGunzip', function createGunzip(opts) { return new Gunzip(opts); }, true, true);
  fixed('createUnzip', function createUnzip(opts) { return new Unzip(opts); }, true, true);
  fixed('createBrotliCompress',
    function createBrotliCompress(opts) { return new BrotliCompress(opts); }, true, true);
  fixed('createBrotliDecompress',
    function createBrotliDecompress(opts) { return new BrotliDecompress(opts); }, true, true);
  fixed('createZstdCompress', missing('createZstdCompress'), true, true);
  fixed('createZstdDecompress', missing('createZstdDecompress'), true, true);
  fixed('constants', constants, true, false);

  const codes = {};
  for (const name of ['Z_OK', 'Z_STREAM_END', 'Z_NEED_DICT', 'Z_ERRNO', 'Z_STREAM_ERROR',
    'Z_DATA_ERROR', 'Z_MEM_ERROR', 'Z_BUF_ERROR', 'Z_VERSION_ERROR']) {
    codes[name] = constants[name];
    codes[constants[name]] = name;
  }
  fixed('codes', Object.freeze(codes), true, false);
  // Old programs read `zlib.Z_SYNC_FLUSH`.
  for (const name of Object.keys(constants)) {
    if (!name.startsWith('BROTLI')) fixed(name, constants[name], false, false);
  }
  return exports;
})()
