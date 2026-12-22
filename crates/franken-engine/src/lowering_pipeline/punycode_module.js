(function () {
  'use strict';
  // RFC 3492 Bootstring with the Punycode parameters, and the domain helpers
  // of Node's punycode module. Text only.
  var maxInt = 2147483647;
  function fail(message) {
    throw new RangeError(message);
  }
  function overflow() {
    fail('Overflow: input needs wider integers to process');
  }
  function quotient(a, b) {
    return (a - a % b) / b;
  }
  function decodeText(string) {
    var points = [];
    var length = string.length;
    for (var at = 0; at < length; at++) {
      var unit = string.charCodeAt(at);
      if (unit >= 0xD800 && unit <= 0xDBFF && at + 1 < length) {
        var next = string.charCodeAt(at + 1);
        if (next >= 0xDC00 && next <= 0xDFFF) {
          unit = (unit - 0xD800) * 0x400 + (next - 0xDC00) + 0x10000;
          at++;
        }
      }
      points.push(unit);
    }
    return points;
  }
  function encodeText(points) {
    var text = '';
    for (var at = 0; at < points.length; at++) { text += String.fromCodePoint(points[at]); }
    return text;
  }
  function digitOf(unit) {
    if (unit >= 0x30 && unit <= 0x39) { return unit - 0x30 + 26; }
    if (unit >= 0x41 && unit <= 0x5A) { return unit - 0x41; }
    if (unit >= 0x61 && unit <= 0x7A) { return unit - 0x61; }
    return 36;
  }
  function characterOf(digit) {
    return String.fromCharCode(digit < 26 ? digit + 0x61 : digit - 26 + 0x30);
  }
  function threshold(k, bias) {
    return k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
  }
  function adapt(delta, count, first) {
    delta = first ? quotient(delta, 700) : quotient(delta, 2);
    delta += quotient(delta, count);
    var k = 0;
    for (; delta > 455; k += 36) { delta = quotient(delta, 35); }
    return k + quotient(36 * delta, delta + 38);
  }
  function decode(input) {
    var points = [];
    var length = input.length;
    var n = 128;
    var i = 0;
    var bias = 72;
    var basic = Math.max(input.lastIndexOf('-'), 0);
    for (var j = 0; j < basic; j++) {
      if (input.charCodeAt(j) >= 0x80) { fail('Illegal input >= 0x80 (not a basic code point)'); }
      points.push(input.charCodeAt(j));
    }
    for (var at = basic > 0 ? basic + 1 : 0; at < length;) {
      var before = i;
      for (var w = 1, k = 36; ; k += 36) {
        if (at >= length) { fail('Invalid input'); }
        var digit = digitOf(input.charCodeAt(at++));
        if (digit >= 36) { fail('Invalid input'); }
        if (digit > quotient(maxInt - i, w)) { overflow(); }
        i += digit * w;
        var t = threshold(k, bias);
        if (digit < t) { break; }
        if (w > quotient(maxInt, 36 - t)) { overflow(); }
        w *= 36 - t;
      }
      var count = points.length + 1;
      bias = adapt(i - before, count, before === 0);
      if (quotient(i, count) > maxInt - n) { overflow(); }
      n += quotient(i, count);
      i %= count;
      points.splice(i++, 0, n);
    }
    return encodeText(points);
  }
  function encode(input) {
    var points = decodeText(input);
    var output = '';
    var at;
    for (at = 0; at < points.length; at++) {
      if (points[at] < 0x80) { output += String.fromCharCode(points[at]); }
    }
    var basic = output.length;
    var handled = basic;
    var n = 128;
    var delta = 0;
    var bias = 72;
    if (basic > 0) { output += '-'; }
    while (handled < points.length) {
      var smallest = maxInt;
      for (at = 0; at < points.length; at++) {
        if (points[at] >= n && points[at] < smallest) { smallest = points[at]; }
      }
      if (smallest - n > quotient(maxInt - delta, handled + 1)) { overflow(); }
      delta += (smallest - n) * (handled + 1);
      n = smallest;
      for (at = 0; at < points.length; at++) {
        if (points[at] < n && ++delta > maxInt) { overflow(); }
        if (points[at] !== n) { continue; }
        var q = delta;
        for (var k = 36; ; k += 36) {
          var t = threshold(k, bias);
          if (q < t) { break; }
          output += characterOf(t + (q - t) % (36 - t));
          q = quotient(q - t, 36 - t);
        }
        output += characterOf(q);
        bias = adapt(delta, handled + 1, handled === basic);
        delta = 0;
        handled++;
      }
      delta++;
      n++;
    }
    return output;
  }
  // The part before an `@` is a mail user and stays as written.
  function eachLabel(domain, change) {
    var parts = domain.split('@');
    var user = '';
    if (parts.length > 1) {
      user = parts[0] + '@';
      domain = parts[1];
    }
    return user + domain.replace(/[\u3002\uFF0E\uFF61]/g, '.').split('.').map(change).join('.');
  }
  function toUnicode(input) {
    return eachLabel(input, function (label) {
      return label.slice(0, 4) === 'xn--' ? decode(label.slice(4).toLowerCase()) : label;
    });
  }
  function toASCII(input) {
    return eachLabel(input, function (label) {
      return /[^\0-\x7F]/.test(label) ? 'xn--' + encode(label) : label;
    });
  }
  return {
    version: '2.1.0',
    ucs2: { decode: decodeText, encode: encodeText },
    decode: decode,
    encode: encode,
    toASCII: toASCII,
    toUnicode: toUnicode
  };
})()
