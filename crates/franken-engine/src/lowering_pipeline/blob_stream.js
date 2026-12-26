(function installBlobReader(web) {
  'use strict';
  // Capture the realm's constructors before the loader publishes stream/web.
  // The native loader retains this operation privately and removes the key.
  const native = __franken_web_binary_primordials();
  const apply = native.apply;
  const Stream = web.ReadableStream;
  const Decoder = web.TextDecoderStream;
  const pipeThrough = Stream.prototype.pipeThrough;
  const controller = web.ReadableByteStreamController.prototype;
  const request = web.ReadableStreamBYOBRequest.prototype;
  const requestView = native.descriptor(request, 'view').get;
  const controllerRequest = native.descriptor(controller, 'byobRequest').get;
  const respond = request.respond;
  const enqueue = controller.enqueue;
  const close = controller.close;
  const Bytes = native.Uint8Array;
  const Invalid = native.TypeError;

  function readBlob(payload, text) {
    const size = apply(native.blobSize, payload, []);
    let offset = 0;
    let cancelled = false;
    function finish(target) {
      payload = undefined;
      apply(close, target, []);
      // Commit a final partial BYOB read, including an empty first read.
      const pending = apply(controllerRequest, target, []);
      if (pending !== null) apply(respond, pending, [0]);
    }
    const source = native.create(null);
    source.type = 'bytes';
    source.pull = async function (target) {
      if (cancelled) return;
      if (offset === size) { finish(target); return; }
      try {
        const pending = apply(controllerRequest, target, []);
        const view = pending === null ? undefined : apply(requestView, pending, []);
        let count = size - offset;
        if (count > 65536) count = 65536;
        if (view !== undefined) {
          const available = apply(native.typedLength, view, []);
          if (count > available) count = available;
        }
        // Read only the demanded range. Never ask a public property of the
        // Blob for bytes or stage the complete payload for a small read.
        const part = apply(native.blobSlice, payload, [offset, offset + count]);
        const bytes = new Bytes(await apply(native.blobArrayBuffer, part, []));
        if (cancelled) return;
        if (apply(native.typedLength, bytes, []) !== count) {
          throw new Invalid('Blob binary read returned an unexpected byte count');
        }
        offset += count;
        if (pending === null) apply(enqueue, target, [bytes]);
        else {
          apply(native.byteSet, view, [bytes]);
          apply(respond, pending, [count]);
        }
        if (offset === size) finish(target);
      } catch (failure) { payload = undefined; throw failure; }
    };
    source.cancel = function () { cancelled = true; payload = undefined; };
    const strategy = native.create(null);
    strategy.highWaterMark = 0;
    const stream = new Stream(source, strategy);
    return text ? apply(pipeThrough, stream, [new Decoder()]) : stream;
  }
  const descriptor = native.create(null);
  descriptor.value = readBlob;
  descriptor.configurable = true;
  native.define(web, '\u0000franken-engine/blob-stream', descriptor);
  return web;
})
