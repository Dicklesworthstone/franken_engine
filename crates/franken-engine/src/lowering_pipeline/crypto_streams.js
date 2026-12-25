
// The stream side of the classes of `crypto` (bd-mrxny): Node's LazyTransform
// and the `_transform`, `_flush` and `_write` of its classes. This text is part
// of the retained `stream` factory only. crypto_streams.rs takes the member off
// the exports before a program sees them.
module.exports['\u0000franken-engine/crypto-streams'] = (function (Stream) {
  'use strict';
  const Transform = Stream.Transform;
  const Writable = Stream.Writable;
  const ErrorClass = Error;
  const apply = Reflect.apply;
  // The native methods, as they were before a program could replace them.
  return function (update, digest, copy, cipherUpdate, cipherFinal) {
    function hashTransform() {
      return function _transform(chunk, encoding, callback) {
        try {
          apply(update, this, [chunk, encoding]);
        } catch {
          // Node's native object only answers that the update failed.
          const error = new ErrorClass('Hash update failed');
          error.code = 'ERR_CRYPTO_HASH_UPDATE_FAILED';
          callback(error);
          return;
        }
        callback();
      };
    }
    const hash = {
      _transform: hashTransform(),
      // `digest()` still answers after the end of the stream.
      _flush: function _flush(callback) {
        this.push(apply(digest, apply(copy, this, []), []));
        callback();
      },
    };
    const hmac = {
      _transform: hash._transform,
      _flush: function _flush(callback) {
        this.push(apply(digest, this, []));
        callback();
      },
    };
    const cipher = {
      _transform: function _transform(chunk, encoding, callback) {
        this.push(apply(cipherUpdate, this, [chunk, encoding]));
        callback();
      },
      _flush: function _flush(callback) {
        try {
          this.push(apply(cipherFinal, this, []));
        } catch (error) {
          callback(error);
          return;
        }
        callback();
      },
    };
    const signature = {
      _write: function _write(chunk, encoding, callback) {
        this.update(chunk, encoding);
        callback();
      },
    };
    return {
      Hash: hash,
      Hmac: hmac,
      Cipheriv: cipher,
      Decipheriv: cipher,
      Sign: signature,
      Verify: signature,
      // Give `this` the state of a stream when it is first needed.
      start: function (transform) {
        if (transform) {
          Transform.call(this, this._options);
          this._writableState.decodeStrings = false;
        } else {
          Writable.call(this, this._options);
        }
      },
    };
  };
})(module.exports);
