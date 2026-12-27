(function () {
  'use strict';
  // Engine-owned `process` module (bd-zfara). The native object carries
  // `nextTick`, `exitCode` and the argument getters. Everything here uses the
  // operations that the direct forms (`process.exit()`, `process.env.CI`) use,
  // so a member needs the same grant, at the time it is used.
  //
  // What reaches the host's process is not offered: `kill`, `abort`, `chdir`,
  // `binding`, `umask`, the user and group ids and `memoryUsage`. A listener
  // for a signal or for `rejectionHandled` is accepted and never called.
  const process = __franken_process_object();
  const EventEmitter = __franken_process_events();
  const ModuleBuffer = Buffer;
  const { create, defineProperty, setPrototypeOf } = Object;
  const { getOwnPropertyDescriptor, ownKeys: listKeys } = Reflect;
  const { isArray } = Array;
  const { isView } = ArrayBuffer;
  const { floor } = Math;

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
  function wrongType(name, expected, value) {
    return failure(TypeError, 'ERR_INVALID_ARG_TYPE',
      `The "${name}" argument must be ${expected}. ${received(value)}`);
  }

  // ---- constants ----
  function constant(name, value) {
    defineProperty(process, name, { value, writable: false, enumerable: true, configurable: true });
  }
  constant('version', __franken_process_version());
  constant('versions', __franken_process_versions());
  constant('arch', __franken_process_arch());
  constant('platform', __franken_process_platform());
  constant('release', { name: 'node' });
  process.title = 'node';

  // ---- standard output and error ----
  // Text goes to the record that console.log writes to. A line that is not
  // finished waits there for the rest. Neither stream is a terminal.
  function outputStream(fd, print) {
    const stream = new EventEmitter();
    let decoder;
    function text(chunk, encoding) {
      if (typeof chunk === 'string') {
        if (!encoding || encoding === 'utf8' || encoding === 'utf-8') return chunk;
        chunk = ModuleBuffer.from(chunk, encoding);
      } else if (chunk === null) {
        throw failure(TypeError, 'ERR_STREAM_NULL_VALUES', 'May not write null values to stream');
      } else if (!isView(chunk)) {
        throw wrongType('chunk',
          'of type string or an instance of Buffer, TypedArray, or DataView', chunk);
      }
      // A character can be split between two chunks.
      if (decoder === undefined) {
        decoder = new (__franken_process_string_decoder().StringDecoder)('utf8');
      }
      return decoder.write(ModuleBuffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    }
    stream.fd = fd;
    stream._isStdio = true;
    stream.writable = true;
    stream.writableEnded = false;
    stream.writableLength = 0;
    stream.writableHighWaterMark = 16384;
    stream.write = function write(chunk, encoding, callback) {
      if (typeof encoding === 'function') {
        callback = encoding;
        encoding = undefined;
      }
      const shown = text(chunk, encoding);
      let error = null;
      if (stream.writableEnded) {
        error = failure(Error, 'ERR_STREAM_WRITE_AFTER_END', 'write after end');
      } else {
        print(shown);
      }
      if (typeof callback === 'function') __franken_util_callbackify_next_tick(callback, error);
      if (error !== null) __franken_util_callbackify_next_tick(emitError, stream, error);
      return error === null;
    };
    stream.end = function end(chunk, encoding, callback) {
      if (typeof chunk === 'function') {
        callback = chunk;
        chunk = undefined;
      } else if (typeof encoding === 'function') {
        callback = encoding;
        encoding = undefined;
      }
      if (chunk !== undefined && chunk !== null) stream.write(chunk, encoding);
      if (typeof callback === 'function') stream.once('finish', callback);
      if (!stream.writableEnded) {
        stream.writableEnded = true;
        stream.writable = false;
        __franken_util_callbackify_next_tick(emitFinish, stream);
      }
      return stream;
    };
    stream.cork = function cork() {};
    stream.uncork = function uncork() {};
    stream.setDefaultEncoding = function setDefaultEncoding() { return stream; };
    // As in Node, these two streams stay open, also after `end`.
    stream.destroy = function destroy() { return stream; };
    return stream;
  }
  function emitError(stream, error) { stream.emit('error', error); }
  function emitFinish(stream) {
    stream.emit('finish');
    stream.writableEnded = false;
    stream.writable = true;
  }
  process.stdout = outputStream(1, (text) => { __franken_process_write_output(text); });
  process.stderr = outputStream(2, (text) => { __franken_process_write_error(text); });

  // ---- environment ----
  // Assigned names live in `target`. Any other name is asked for when it is
  // read: the mode names (capability::ENVIRONMENT_MODE_NAMES) are not set
  // without the env_read grant, and every other name needs it, unless the
  // operator said that there are no variables.
  const MODES = create(null);
  for (const name of ['CI', 'COLORTERM', 'DEBUG', 'FORCE_COLOR', 'NODE_DEBUG',
    'NODE_DISABLE_COLORS', 'NODE_ENV', 'NO_COLOR', 'TERM']) MODES[name] = true;
  const removed = create(null);
  function isSet(name) {
    if (removed[name] === true) return false;
    return MODES[name] === true ? __franken_env_mode_has(name) : __franken_env_has(name);
  }
  function read(name) {
    if (removed[name] === true) return undefined;
    return MODES[name] === true ? __franken_env_mode_read(name) : __franken_env_read(name);
  }
  process.env = __franken_process_environment({}, {
    get(target, name) {
      return typeof name === 'symbol' || name in target ? target[name] : read(name);
    },
    has(target, name) {
      return typeof name === 'symbol' || name in target ? name in target : isSet(name);
    },
    set(target, name, value) {
      name = `${name}`;
      target[name] = `${value}`;
      delete removed[name];
      return true;
    },
    deleteProperty(target, name) {
      if (typeof name === 'string') removed[name] = true;
      return delete target[name];
    },
    defineProperty(target, name, descriptor) {
      if (!descriptor.configurable || !descriptor.writable || !descriptor.enumerable
        || !('value' in descriptor)) {
        throw failure(TypeError, 'ERR_INVALID_OBJECT_DEFINE_PROPERTY',
          "'process.env' only accepts a configurable, writable, and enumerable data descriptor");
      }
      name = `${name}`;
      target[name] = `${descriptor.value}`;
      delete removed[name];
      return true;
    },
    getOwnPropertyDescriptor(target, name) {
      const own = getOwnPropertyDescriptor(target, name);
      if (own !== undefined || typeof name === 'symbol' || !isSet(name)) return own;
      return { value: read(name), writable: true, enumerable: true, configurable: true };
    },
    ownKeys(target) {
      const names = __franken_process_environment_names();
      if (names === undefined) {
        throw failure(Error, 'ERR_ACCESS_DENIED',
          'The names of the environment variables cannot be listed. Read each variable by its name.');
      }
      const listed = listKeys(target);
      for (let i = 0; i < names.length; i += 1) {
        const name = names[i];
        if (!(name in target) && removed[name] !== true) listed[listed.length] = name;
      }
      return listed;
    }
  });

  // ---- time: the clock of performance.now() ----
  function hrtime(time) {
    const elapsed = __franken_process_now();
    let seconds = floor(elapsed / 1000);
    let nanoseconds = floor((elapsed - seconds * 1000) * 1e6);
    if (time !== undefined) {
      if (!isArray(time)) throw wrongType('time', 'an instance of Array', time);
      if (time.length !== 2) {
        throw failure(RangeError, 'ERR_OUT_OF_RANGE',
          `The value of "time" is out of range. It must be 2. Received ${time.length}`);
      }
      seconds -= time[0];
      nanoseconds -= time[1];
      if (nanoseconds < 0) {
        seconds -= 1;
        nanoseconds += 1e9;
      }
    }
    return [seconds, nanoseconds];
  }
  hrtime.bigint = function bigint() { return BigInt(floor(__franken_process_now() * 1e6)); };
  process.hrtime = hrtime;
  process.uptime = function uptime() { return __franken_process_now() / 1000; };

  // The folder that path.resolve() starts from.
  process.cwd = function cwd() { return __franken_process_cwd(); };

  process.exit = function exit(code) { __franken_process_exit(code); };

  // `undefined` for a name that is not a core module's.
  process.getBuiltinModule = function getBuiltinModule(id) {
    if (typeof id !== 'string') throw wrongType('id', 'of type string', id);
    return __franken_process_builtin_module(id);
  };

  // ---- warnings ----
  function showWarning(warning) {
    const code = warning.code ? `[${warning.code}] ` : '';
    const detail = typeof warning.detail === 'string' ? `\n${warning.detail}` : '';
    process.stderr.write(`(node:1) ${code}${warning}${detail}\n`);
    process.emit('warning', warning);
  }
  process.emitWarning = function emitWarning(warning, type, code) {
    let detail;
    if (type !== null && typeof type === 'object' && !isArray(type)) {
      ({ code, detail } = type);
      type = type.type || 'Warning';
    } else if (typeof type === 'function') {
      type = undefined;
      code = undefined;
    }
    if (type !== undefined && typeof type !== 'string') throw wrongType('type', 'of type string', type);
    if (typeof warning === 'string') {
      warning = new Error(warning);
      warning.name = type || 'Warning';
      if (typeof code === 'string') warning['code'] = code;
      if (typeof detail === 'string') warning.detail = detail;
    } else if (!(warning instanceof Error)) {
      throw wrongType('warning', 'of type string or an instance of Error', warning);
    }
    if (warning.name === 'DeprecationWarning' && process.noDeprecation) return;
    __franken_util_callbackify_next_tick(showWarning, warning);
  };

  // ---- events: the engine emits `beforeExit`, `exit`, `uncaughtException`,
  // `uncaughtExceptionMonitor` and `unhandledRejection` ----
  setPrototypeOf(process, create(EventEmitter.prototype, {
    constructor: { value: function process() {}, writable: true, configurable: true },
    [Symbol.toStringTag]: { value: 'process', configurable: true }
  }));
  EventEmitter.call(process);
  return process;
})()
