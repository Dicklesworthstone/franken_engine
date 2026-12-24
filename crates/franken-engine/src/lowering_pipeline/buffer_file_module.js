(function installBinaryFiles(module) {
  'use strict';
  // File metadata is interpreter-owned state; payload storage and copying stay
  // in the realm's native Blob. No filesystem access, second byte store, or
  // external implementation is introduced by constructing a File.
  const primordials = __franken_buffer_primordials;
  const BlobClass = module.Blob;
  const apply = primordials.apply;
  const define = primordials.define;
  const descriptor = primordials.descriptor;
  const own = primordials.own;
  const create = primordials.create;
  const setPrototype = primordials.setPrototype;
  const WeakMapClass = primordials.WeakMap;
  const weakGet = primordials.weakGet;
  const weakSet = primordials.weakSet;
  const iterator = primordials.iterator;
  const tag = primordials.tag;
  const printed = primordials.inspectCustom;
  const StringClass = primordials.String;
  const TypeError = primordials.TypeError;
  const wellFormed = primordials.wellFormed;
  const replace = primordials.replace;
  const now = primordials.now;
  const nativeEol = process.platform === 'win32' ? '\r\n' : '\n';
  const convertBeforeOptions = __franken_node_major() >= 24;
  const isView = primordials.isView;
  const bufferLength = primordials.bufferLength;
  const blobSize = primordials.blobSize;
  const blobType = primordials.blobType;
  const blobSlice = primordials.blobSlice;
  const blobArrayBuffer = primordials.blobArrayBuffer;
  const Bytes = primordials.Uint8Array;
  const byteSet = primordials.byteSet;
  const typedLength = primordials.typedLength;
  let metadata;
  let filePrototype;

  function error(code, message) {
    const value = new TypeError(message);
    value.code = code;
    return value;
  }
  function object(value) {
    return value !== null && (typeof value === 'object' || typeof value === 'function');
  }
  function string(value) {
    // String(symbol) accepts a Symbol, whereas Web IDL's ToString does not.
    if (typeof value === 'symbol') throw new TypeError('Cannot convert a Symbol value to a string');
    return StringClass(value);
  }
  function binary(value) {
    if (!object(value)) return false;
    if (isView(value)) return true;
    try { apply(bufferLength, value, []); return true; } catch (ignored) {}
    try { apply(blobSize, value, []); return true; } catch (ignored) {}
    return false;
  }
  function* streamingParts(parts, native) {
    if (parts === undefined) return;
    // Node 22 copies each view before resuming the producer and preserves
    // a bare CR. String conversion also runs at this point.
    for (const part of parts) {
      if (binary(part)) yield part;
      else {
        const text = string(part);
        yield native ? apply(replace, text, [/\r?\n/g, nativeEol]) : text;
      }
    }
  }
  function invalidSequence() {
    throw error('ERR_INVALID_ARG_TYPE', 'Value cannot be converted to sequence.');
  }
  function convertParts(parts) {
    // Current Node 24/26 consume the sequence before reading options. Keep
    // binary references live until Blob copies them, but convert other parts
    // now. An iterator or an option getter can mutate an earlier view.
    const saved = create(null);
    saved.length = 0;
    if (parts === undefined) return saved;
    if (!object(parts)) invalidSequence();
    const method = parts[iterator];
    if (typeof method !== 'function') invalidSequence();
    const cursor = apply(method, parts, []);
    if (!object(cursor)) invalidSequence();
    const next = cursor.next;
    if (typeof next !== 'function') invalidSequence();
    while (true) {
      const step = apply(next, cursor, []);
      if (!object(step)) invalidSequence();
      if (step.done) return saved;
      const value = step.value;
      try {
        if (typeof value === 'symbol') {
          throw error('ERR_INVALID_ARG_TYPE', 'Value[' + saved.length +
            '] is a Symbol and cannot be converted to a string.');
        }
        saved[saved.length] = binary(value) ? value : string(value);
        saved.length++;
      } catch (failure) {
        // Keep the original abrupt completion even if producer cleanup fails.
        try {
          const close = cursor.return;
          if (typeof close === 'function') apply(close, cursor, []);
        } catch (ignored) {}
        throw failure;
      }
    }
  }
  function* convertedParts(saved, native) {
    for (let i = 0; i < saved.length; i++) {
      const value = saved[i];
      yield native && typeof value === 'string'
        ? apply(replace, value, [/\r\n?|\n/g, nativeEol]) : value;
    }
  }
  function state(value) {
    const result = metadata === undefined ? undefined : apply(weakGet, metadata, [value]);
    if (result === undefined) throw new TypeError('Illegal invocation');
    return result;
  }
  function property(target, name, value) {
    const attributes = create(null);
    attributes.value = value;
    attributes.writable = true;
    attributes.configurable = true;
    attributes.enumerable = true;
    define(target, name, attributes);
  }

  if (!apply(own, module, ['File'])) {
    const RuntimeFile = class File extends BlobClass {
      constructor(fileBits, fileName, options = undefined) {
        if (arguments.length < 2) {
          throw error('ERR_MISSING_ARGS', 'The "fileBits" and "fileName" arguments must be specified');
        }
        let saved;
        if (convertBeforeOptions) {
          saved = convertParts(fileBits);
        } else if (fileBits !== undefined && (!object(fileBits) || typeof fileBits[iterator] !== 'function')) {
          throw error('ERR_INVALID_ARG_TYPE', 'The "sources" argument must be a sequence');
        }
        if (options == null) options = create(null);
        if (!object(options)) throw error('ERR_INVALID_ARG_TYPE', 'The "options" argument must be a dictionary');
        let type;
        if (!convertBeforeOptions) type = options.type;
        const endingOption = options.endings;
        if (convertBeforeOptions) type = options.type;
        const endings = endingOption === undefined ? 'transparent' : string(endingOption);
        if (endings !== 'transparent' && endings !== 'native') {
          throw error('ERR_INVALID_ARG_VALUE', 'The property "options.endings" must be "transparent" or "native"');
        }
        const native = endings === 'native';
        const sources = convertBeforeOptions ? convertedParts(saved, native) : streamingParts(fileBits, native);
        // The native Blob performs the single observable MIME conversion
        // after it has copied all of the bytes.
        super(sources, { type: type, endings: 'transparent' });
        const modified = options.lastModified;
        // Unary + is ToNumber (unlike Number it rejects BigInt). Node retains
        // fractional and infinite timestamps, and maps NaN to zero.
        let timestamp = modified === undefined ? now() : +modified;
        if (timestamp !== timestamp) timestamp = 0;
        const name = apply(wellFormed, string(fileName), []);
        if (metadata === undefined) metadata = new WeakMapClass();
        apply(weakSet, metadata, [this, { name: name, lastModified: timestamp }]);
      }
      get name() { return state(this).name; }
      get lastModified() { return state(this).lastModified; }
      // What util.inspect and the console print, as in Node.
      [printed](depth, options, inspect) {
        if (depth < 0) return this;
        const own = state(this);
        const shown = { size: apply(blobSize, this, []), type: apply(blobType, this, []),
          name: own.name, lastModified: own.lastModified };
        const nested = options.depth == null ? null : options.depth - 1;
        return 'File ' + inspect(shown, { ...options, depth: nested });
      }
    };
    function enumerable(name) {
      const attributes = descriptor(RuntimeFile.prototype, name);
      attributes.enumerable = true;
      define(RuntimeFile.prototype, name, attributes);
    }
    enumerable('name');
    enumerable('lastModified');
    const attributes = create(null);
    attributes.value = 'File'; attributes.configurable = true;
    define(RuntimeFile.prototype, tag, attributes);
    filePrototype = RuntimeFile.prototype;
    property(module, 'File', RuntimeFile);
  }
  function fileFromBlob(payload, name, lastModified) {
    if (filePrototype === undefined) throw new TypeError('Canonical File constructor is unavailable');
    // Internal FormData wrapping uses the same Blob storage and File metadata,
    // without invoking the public class whose superclass can be replaced.
    const size = apply(blobSize, payload, []);
    const type = apply(blobType, payload, []);
    const file = apply(blobSlice, payload, [0, size, type]);
    setPrototype(file, filePrototype);
    if (metadata === undefined) metadata = new WeakMapClass();
    const timestamp = lastModified === undefined ? now() : lastModified;
    apply(weakSet, metadata, [file, { name: name, lastModified: timestamp }]);
    return file;
  }
  function cloneFile(source, copiedBlob) {
    const original = metadata === undefined ? undefined : apply(weakGet, metadata, [source]);
    if (original === undefined) return copiedBlob;
    // The native clone walker has copied the authenticated Blob payload once.
    // Preserve File identity from private metadata, never replaceable getters,
    // constructors, or the source's mutable prototype. Do not copy bytes again.
    apply(blobSize, copiedBlob, []);
    setPrototype(copiedBlob, filePrototype);
    apply(weakSet, metadata, [copiedBlob, {
      name: original.name, lastModified: original.lastModified
    }]);
    return copiedBlob;
  }
  // The immediately composed FormData installer consumes these helpers before
  // the module loader can publish the Buffer namespace.
  const internal = create(null);
  internal.value = fileFromBlob;
  internal.configurable = true;
  define(module, '__franken_file_from_blob', internal);
  internal.value = cloneFile;
  define(module, '__franken_clone_file', internal);
  // The byte-stream machinery is the same private module as stream/web. Its
  // constructor/protocols are acquired on first stream(), not on a Buffer
  // import or File construction. Loading that dependency confers no I/O.
  let protocols;
  function streamProtocols() {
    if (protocols === undefined) {
      const web = __franken_buffer_web_streams;
      const controller = web.ReadableByteStreamController.prototype;
      const request = web.ReadableStreamBYOBRequest.prototype;
      protocols = {
        Stream: web.ReadableStream,
        request: descriptor(request, 'view').get,
        controllerRequest: descriptor(controller, 'byobRequest').get,
        respond: request.respond,
        enqueue: controller.enqueue,
        close: controller.close
      };
    }
    return protocols;
  }
  function byteStream(payload, size) {
    const operations = streamProtocols();
    let offset = 0;
    let cancelled = false;
    function finish(controller) {
      payload = undefined;
      apply(operations.close, controller, []);
      // At EOF a BYOB read (including one with min > bytes available) still
      // owns its destination. Commit its final partial/empty result explicitly.
      const request = apply(operations.controllerRequest, controller, []);
      if (request !== null) apply(operations.respond, request, [0]);
    }
    return new operations.Stream({
      type: 'bytes',
      async pull(controller) {
        if (cancelled) return;
        if (offset === size) { finish(controller); return; }
        try {
          const request = apply(operations.controllerRequest, controller, []);
          const view = request === null ? undefined : apply(operations.request, request, []);
          let count = size - offset;
          if (count > 65536) count = 65536;
          if (view !== undefined) {
            const available = apply(typedLength, view, []);
            if (count > available) count = available;
          }
          // Only the demanded range is copied. A large immutable Blob is not
          // first converted to one whole ArrayBuffer, nor prefetched at load.
          const part = apply(blobSlice, payload, [offset, offset + count]);
          const bytes = new Bytes(await apply(blobArrayBuffer, part, []));
          if (cancelled) return;
          if (apply(typedLength, bytes, []) !== count) {
            throw new TypeError('Blob binary read returned an unexpected byte count');
          }
          offset += count;
          if (request === null) apply(operations.enqueue, controller, [bytes]);
          else {
            apply(byteSet, view, [bytes]);
            apply(operations.respond, request, [count]);
          }
          if (offset === size) finish(controller);
        } catch (failure) { payload = undefined; throw failure; }
      },
      cancel() { cancelled = true; payload = undefined; }
    }, { highWaterMark: 0 });
  }
  if (descriptor(BlobClass.prototype, 'stream') === undefined) {
    property(BlobClass.prototype, 'stream', function stream() {
      // Authenticate before acquiring the stream dependency. Own size/slice/
      // arrayBuffer properties cannot substitute bytes or redirect the reader.
      return byteStream(this, apply(blobSize, this, []));
    });
  }
  return module;
})
