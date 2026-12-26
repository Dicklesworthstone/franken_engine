(function () {
  'use strict';
  // Node's buffer module over the realm's Buffer, atob, btoa and Blob
  // (bd-305gi.3). Initialization uses private native operations even when a
  // program replaced public prototype methods before its first Buffer load.
  var primordials = __franken_buffer_primordials;
  var MAX_LENGTH = 9007199254740991;
  var MAX_STRING_LENGTH = 536870888;
  var typedBuffer = primordials.typedBuffer;
  var typedOffset = primordials.typedOffset;
  var typedLength = primordials.typedLength;
  var arrayBufferLength = primordials.bufferLength;
  var isView = primordials.isView;
  var validateBytes = primordials.validateBytes;
  var ByteView = primordials.Uint8Array;
  var WordView = primordials.DataView;
  var readWord = primordials.readWord;
  var defineWord = primordials.define;
  var wordDescriptor = primordials.create(null);
  wordDescriptor.value = readWord;
  var apply = primordials.apply;
  var NativeError = primordials.Error;
  var NativeTypeError = primordials.TypeError;
  function invalidArgument(name, value) {
    var error = new NativeTypeError('The "' + name + '" argument must be an instance of ' +
      'Buffer, TypedArray, or ArrayBuffer. Received ' + (value === null ? 'null' : typeof value));
    error.code = 'ERR_INVALID_ARG_TYPE';
    return error;
  }
  function bytesOf(name, input) {
    var buffer, offset = 0, length;
    if (isView(input)) {
      // Only typed arrays (including Buffers), not DataViews. Authenticate
      // their backing window without invoking replaceable guest metadata.
      try { buffer = apply(typedBuffer, input, []); }
      catch (error) { throw invalidArgument(name, input); }
      offset = apply(typedOffset, input, []);
      length = apply(typedLength, input, []);
    } else {
      // A branded accessor accepts foreign-realm ArrayBuffers and rejects
      // forged prototypes without consulting @@hasInstance or @@toStringTag.
      try { length = apply(arrayBufferLength, input, []); }
      catch (error) { throw invalidArgument(name, input); }
      buffer = input;
    }
    try { return new ByteView(buffer, offset, length); }
    catch (cause) {
      // Unavailable storage is not valid empty text. Do not turn allocation
      // or other non-TypeError failures into a successful validation result.
      if (!(cause instanceof NativeTypeError)) throw cause;
      var error = new NativeError('Cannot validate detached buffer storage');
      error.code = 'ERR_INVALID_STATE'; error.cause = cause;
      throw error;
    }
  }
  // Promote only sustained ASCII runs. A private own method keeps the captured
  // word operation callable without per-word argument arrays or mutable public
  // prototype lookup. The high-bit mask is independent of byte order.
  // No decoded text or payload copy is created. Short/non-ASCII inputs stay
  // on the existing byte path and allocate no DataView.
  function wordReader(bytes, length) {
    var view = new WordView(apply(typedBuffer, bytes, []),
      apply(typedOffset, bytes, []), length);
    defineWord(view, 'read', wordDescriptor);
    return view;
  }
  function SlowBuffer(size) {
    return Buffer.alloc(size);
  }
  function encodingName(encoding) {
    if (encoding === undefined || encoding === null || encoding === '') return 'utf8';
    if (typeof encoding !== 'string') return null;
    switch (encoding.toLowerCase()) {
      case 'utf8':
      case 'utf-8':
        return 'utf8';
      case 'ucs2':
      case 'ucs-2':
      case 'utf16le':
      case 'utf-16le':
        return 'utf16le';
      case 'latin1':
      case 'binary':
        return 'latin1';
      case 'ascii':
        return 'ascii';
      default:
        return null;
    }
  }
  function transcodeError(code, errno) {
    var error = new NativeError('Unable to transcode Buffer [' + code + ']');
    error.code = code;
    error.errno = errno;
    return error;
  }
  function transcode(source, fromEncoding, toEncoding) {
    if (!isView(source) || !(source instanceof ByteView)) {
      throw invalidArgument('source', source);
    }
    // The source is a byte view, not an array-like. Own buffer/offset/length
    // properties must not redirect conversion to a different allocation.
    var bytes = Buffer.from(typedBuffer.call(source), typedOffset.call(source), typedLength.call(source));
    // Node returns a fresh empty Buffer before examining either encoding.
    if (bytes.length === 0) return Buffer.alloc(0);
    var from = encodingName(fromEncoding);
    var to = encodingName(toEncoding);
    if (from === null || to === null) {
      throw transcodeError('U_ILLEGAL_ARGUMENT_ERROR', 1);
    }
    // This identity conversion is a byte copy, not a decode/re-encode. It
    // retains snapshot semantics without a source-sized intermediate string.
    if (from === 'latin1' && to === 'latin1') return Buffer.from(bytes);
    var text;
    if ((from === 'utf8' && to === 'utf16le') || (from === 'utf16le' && to === 'utf8')) {
      // Node's Unicode-to-Unicode fast paths reject malformed input rather
      // than inserting substitution characters. The UTF-16 -> UTF-8 path
      // consumes complete code units only, but refuses a nonempty byte-only
      // input. A BOM is data here, unlike TextDecoder's default behavior.
      var input = from === 'utf16le' ? bytes.subarray(0, bytes.length - bytes.length % 2) : bytes;
      if (input.length === 0) throw transcodeError('U_INVALID_CHAR_FOUND', 10);
      try {
        text = new TextDecoder(from === 'utf16le' ? 'utf-16le' : 'utf-8', { fatal: true, ignoreBOM: true }).decode(input);
      } catch (error) {
        throw transcodeError('U_INVALID_CHAR_FOUND', 10);
      }
    } else if (from === 'utf16le' && to === 'utf16le') {
      // The identity UTF-16 conversion still repairs lone surrogates and
      // truncated code units; a byte copy would silently preserve them.
      text = new TextDecoder('utf-16le', { ignoreBOM: true }).decode(bytes);
    } else if (from === 'ascii') {
      // Buffer.toString('ascii') masks the high bit. ICU transcoding instead
      // substitutes invalid ASCII, except the byte-widening UTF-16 path.
      text = bytes.toString('latin1');
      if (to !== 'utf16le') text = text.replace(/[\x80-\xff]/g, '\ufffd');
    } else {
      text = bytes.toString(from);
    }
    // ICU omits unrepresentable Default_Ignorable_Code_Point characters.
    // Soft hyphen is the only such character representable in Latin-1, so
    // retain it for that target. Keep this a native regexp operation, not a
    // guest callback per character in a potentially large input.
    if (to === 'ascii' || to === 'latin1') {
      text = text.replace(/[\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu, '');
      if (to === 'ascii') text = text.replace(/\u00ad/g, '');
    }
    // One substitution per Unicode scalar, not one per surrogate. The `u`
    // flag also treats an unpaired surrogate as one unrepresentable value.
    if (to === 'ascii') {
      text = text.replace(/[^\x00-\x7f]/gu, '?');
    } else if (to === 'latin1') {
      text = text.replace(/[^\x00-\xff]/gu, '?');
    }
    return Buffer.from(text, to);
  }
  function isUtf8(input) {
    var bytes = bytesOf('input', input);
    // The native scanner meters partial blocks too. Keep the same branded
    // window for every length and let scanner failures propagate directly.
    if (validateBytes !== undefined) return validateBytes(bytes, false);
    var length = apply(typedLength, bytes, []);
    var index = 0;
    var words;
    // Validate bytes directly: no decoder, input-sized string or replacement
    // characters. UTF-8 encodes scalar values only, in their shortest form.
    while (index < length) {
      var first = bytes[index++];
      if (first <= 0x7f) {
        // Establish an ASCII run before paying for the word reader. Reuse it
        // across later runs, but never skip a word containing any high bit.
        var start = index;
        while (index + 4 <= length &&
            ((bytes[index] | bytes[index + 1] | bytes[index + 2] | bytes[index + 3]) & 0x80) === 0) {
          index += 4;
          if (index - start >= 32 && index + 16 <= length) {
            if (words === undefined) words = wordReader(bytes, length);
            while (index + 16 <= length &&
                ((words.read(index) | words.read(index + 4) | words.read(index + 8) | words.read(index + 12)) & 0x80808080) === 0) {
              index += 16;
            }
            break;
          }
        }
        continue;
      }
      if (first < 0xc2 || first > 0xf4 || index === length) return false;
      var second = bytes[index++];
      if (second < 0x80 || second > 0xbf) return false;
      if (first <= 0xdf) continue;
      if ((first === 0xe0 && second < 0xa0) ||
          (first === 0xed && second > 0x9f) ||
          (first === 0xf0 && second < 0x90) ||
          (first === 0xf4 && second > 0x8f) || index === length) return false;
      var third = bytes[index++];
      if (third < 0x80 || third > 0xbf) return false;
      if (first <= 0xef) continue;
      if (index === length) return false;
      var fourth = bytes[index++];
      if (fourth < 0x80 || fourth > 0xbf) return false;
    }
    return true;
  }
  function isAscii(input) {
    var bytes = bytesOf('input', input);
    if (validateBytes !== undefined) return validateBytes(bytes, true);
    var length = apply(typedLength, bytes, []);
    var index = 0;
    // Check a short prefix first: invalid prefixes and tiny inputs need no
    // word-reader allocation, regardless of the full backing-buffer size.
    for (; index < 32 && index + 4 <= length; index += 4) {
      if (((bytes[index] | bytes[index + 1] | bytes[index + 2] | bytes[index + 3]) & 0x80) !== 0) return false;
    }
    if (index + 16 <= length) {
      var words = wordReader(bytes, length);
      for (; index + 16 <= length; index += 16) {
        if (((words.read(index) | words.read(index + 4) | words.read(index + 8) | words.read(index + 12)) & 0x80808080) !== 0) return false;
      }
    }
    for (; index + 4 <= length; index += 4) {
      if (((bytes[index] | bytes[index + 1] | bytes[index + 2] | bytes[index + 3]) & 0x80) !== 0) return false;
    }
    for (; index < length; index++) if (bytes[index] > 0x7f) return false;
    return true;
  }
  function resolveObjectURL(id) {
    if (arguments.length === 0) {
      return undefined;
    }
    return __franken_buffer_resolve_object_url(id);
  }
  var constants = {};
  var constantDescriptor = primordials.create(null);
  constantDescriptor.value = MAX_LENGTH; constantDescriptor.enumerable = true;
  defineWord(constants, 'MAX_LENGTH', constantDescriptor);
  constantDescriptor.value = MAX_STRING_LENGTH;
  defineWord(constants, 'MAX_STRING_LENGTH', constantDescriptor);
  var module = {
    Buffer: Buffer,
    SlowBuffer: SlowBuffer,
    transcode: transcode,
    isUtf8: isUtf8,
    isAscii: isAscii,
    kMaxLength: MAX_LENGTH,
    kStringMaxLength: MAX_STRING_LENGTH,
    btoa: primordials.btoa,
    atob: primordials.atob,
    constants: constants,
    INSPECT_MAX_BYTES: 50,
    Blob: Blob,
    resolveObjectURL: resolveObjectURL
  };
  if (typeof File === 'function') {
    module.File = File;
  }
  return module;
})()
