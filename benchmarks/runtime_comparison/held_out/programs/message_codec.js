'use strict';

// Binary message codec for a plugin's worker channel: varints, zigzag numbers,
// UTF-8 strings, a CRC per frame, and a decoder that survives damage.

class CodecError extends Error {}

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c;
});

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

class Writer {
  constructor(size) {
    this.bytes = new Uint8Array(size);
    this.view = new DataView(this.bytes.buffer);
    this.length = 0;
  }
  reserve(count) {
    const at = this.length;
    this.length += count;
    if (this.length > this.bytes.length) {
      const grown = new Uint8Array(Math.max(this.bytes.length * 2, this.length));
      grown.set(this.bytes);
      this.bytes = grown;
      this.view = new DataView(grown.buffer);
    }
    return at;
  }
  append(bytes) {
    const at = this.reserve(bytes.length);
    this.bytes.set(bytes, at);
  }
  varint(value) {
    const digits = [];
    for (; value > 127; value = Math.floor(value / 128)) digits.push((value & 127) | 128);
    this.append([...digits, value]);
  }
}

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.at = 0;
  }
  skip(count) {
    const from = this.at;
    this.at += count;
    if (this.at > this.bytes.length) throw new CodecError('unexpected end');
    return from;
  }
  varint() {
    let value = 0;
    for (let scale = 1; ; scale *= 128) {
      const byte = this.bytes[this.skip(1)];
      value += (byte & 127) * scale;
      if (byte < 128) return value;
    }
  }
}

const integer = {
  write: (out, value) => out.varint(value < 0 ? -value * 2 - 1 : value * 2),
  read(input) {
    const raw = input.varint();
    return raw % 2 ? -(raw + 1) / 2 : raw / 2;
  },
};
const string = {
  write(out, text) {
    const encoded = [];
    for (const ch of text) {
      const code = ch.codePointAt(0);
      if (code < 0x80) encoded.push(code);
      else if (code < 0x800) encoded.push(0xc0 | (code >> 6), 0x80 | (code & 63));
      else if (code < 0x10000) encoded.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
      else encoded.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 63), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
    }
    out.varint(encoded.length);
    out.append(encoded);
  },
  read(input) {
    const end = input.varint() + input.at;
    let text = '';
    while (input.at < end) {
      const lead = input.bytes[input.skip(1)];
      const more = lead < 0x80 ? 0 : lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
      let code = more === 0 ? lead : lead & (0x3f >> more);
      for (let i = 0; i < more; i++) code = (code << 6) | (input.bytes[input.skip(1)] & 63);
      text += String.fromCodePoint(code);
    }
    return text;
  },
};
const FIELDS = Object.entries({ id: integer, method: string, uri: string, line: integer, offset: integer });

function encodeStream(messages) {
  const out = new Writer(1024);
  for (const message of messages) {
    const body = new Writer(48);
    for (const [name, field] of FIELDS) field.write(body, message[name]);
    const payload = body.bytes.subarray(0, body.length);
    out.append([0xf5, 0xa5]);
    out.varint(payload.length);
    const at = out.reserve(4);
    out.view.setUint32(at, crc32(payload));
    out.append(payload);
  }
  return out.bytes.slice(0, out.length);
}

function* decodeStream(bytes) {
  let at = 0;
  while (at < bytes.length) {
    if (bytes[at] !== 0xf5 || bytes[at + 1] !== 0xa5) {
      at++;
      continue;
    }
    const frame = new Reader(bytes.subarray(at + 2));
    try {
      const size = frame.varint();
      const expected = frame.view.getUint32(frame.skip(4));
      const start = frame.skip(size);
      const payload = new Reader(frame.bytes.subarray(start, start + size));
      if (crc32(payload.bytes) !== expected) throw new CodecError('checksum mismatch');
      yield { message: Object.fromEntries(FIELDS.map(([name, field]) => [name, field.read(payload)])) };
      at += 2 + frame.at;
    } catch (error) {
      if (!(error instanceof CodecError)) throw error;
      yield { error };
      at += 2; // look for the next frame marker
    }
  }
}

let seed = 271828;
const random = (limit) => (seed = (seed * 48271) % 2147483647) % limit;
const METHODS = ['hover', 'définition', '補完', 'rename 🚀', 'format'];
const messages = Array.from({ length: 700 }, (_, id) => (
  { id, method: METHODS[random(5)], uri: `file:///src/f${random(400)}.ts`, line: random(900) - 50, offset: random(2 ** 30) }
));
const stream = encodeStream(messages);
const clean = [...decodeStream(stream)].map(({ message }) => message);
const identical = clean.filter((message, i) => JSON.stringify(message) === JSON.stringify(messages[i])).length;

const damaged = stream.slice(0, stream.length - 9);
for (let i = 0; i < 60; i++) damaged[random(damaged.length)] ^= 1 << random(8);
const reasons = {};
let idSum = 0;
for (const { message, error } of decodeStream(damaged)) {
  if (error) reasons[error.message] = (reasons[error.message] ?? 0) + 1;
  else idSum += message.id * (message.line + 51);
}
console.log(`bytes=${stream.length} crc=${crc32(stream).toString(16)} identical=${identical}/${messages.length}`);
console.log(`after damage: idSum=${idSum} ${JSON.stringify(reasons)}`);
console.log(JSON.stringify(clean[388]));
