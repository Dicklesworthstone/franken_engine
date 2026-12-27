(function installMIME(util, native) {
  'use strict';
  // MIME records and their ordered parameters share util's existing loader.
  // Specification-based parsing retains Node's parameter recovery behavior.
  // Only the engine loader supplies the private, metered native operations.
  const define = Object.defineProperty;
  const create = Object.create;
  const setPrototype = Object.setPrototypeOf;
  const getPrototype = Object.getPrototypeOf;
  // Capture Function.prototype.call through an existing protected global.
  // Binding the receiver once avoids an argument array for each map access.
  const call = Reflect.apply.call;
  const textPart = call.bind(String.prototype.slice);
  const indexOf = call.bind(String.prototype.indexOf);
  const replaceAll = call.bind(String.prototype.replaceAll);
  const asciiLower = call.bind(String.prototype.toLowerCase);
  const join = call.bind(Array.prototype.join);
  const Maps = Map;
  const mapGet = call.bind(Map.prototype.get);
  const mapHas = call.bind(Map.prototype.has);
  const mapSet = call.bind(Map.prototype.set);
  const mapDelete = call.bind(Map.prototype.delete);
  const mapEntries = call.bind(Map.prototype.entries);
  const mapKeys = call.bind(Map.prototype.keys);
  const mapValues = call.bind(Map.prototype.values);
  const mapNext = call.bind(getPrototype(mapEntries(new Maps())).next);
  const Weak = WeakMap;
  const weakGet = call.bind(WeakMap.prototype.get);
  const weakSet = call.bind(WeakMap.prototype.set);
  const Type = TypeError;
  const iterator = Symbol.iterator;
  let mimeStates, parameterStates, nodeMajor, foldNames;

  function property(object, key, value) {
    const descriptor = create(null);
    descriptor.value = value; descriptor.writable = true; descriptor.configurable = true;
    define(object, key, descriptor);
  }
  function parts() { return setPrototype([], null); }
  function find(text, character, from, end) {
    const at = indexOf(text, character, from);
    return at < 0 ? end : at;
  }
  function whitespace(ch) { return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n'; }
  // Keep validation independent of the caller's RegExp match state.
  const tokenChar = String.prototype.includes.bind(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_\x60|~");
  function validToken(text) {
    for (let i = 0; i < text.length; i++) if (!tokenChar(text[i])) return false;
    return text.length !== 0;
  }
  function validValue(text) {
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch < ' ' ? ch !== '\t' : ch === '\x7f' || ch > '\xff') return false;
    }
    return true;
  }
  function syntax(part) {
    const error = new Type('Invalid MIME ' + part);
    error.code = 'ERR_INVALID_MIME_SYNTAX';
    return error;
  }
  function mimeState(object) {
    const state = mimeStates === undefined ? undefined : weakGet(mimeStates, object);
    if (state === undefined) throw new Type('Invalid MIMEType receiver');
    return state;
  }
  function parameterState(object) {
    const state = parameterStates === undefined ? undefined : weakGet(parameterStates, object);
    if (state === undefined) throw new Type('Invalid MIMEParams receiver');
    return state;
  }
  function lookupKey(name) {
    if (!foldNames) return name;
    const text = `${name}`;
    // Only ASCII tokens enter the map. Unicode lowercasing could otherwise
    // turn an invalid name such as the Kelvin sign into an existing key.
    return validToken(text) ? asciiLower(text) : text;
  }
  // String search values ordinarily consult String.prototype[Symbol.replace].
  // A private key with no prototype cannot acquire a guest replacement hook.
  const slashKey = create(null), quoteKey = create(null);
  slashKey.toString = () => '\\';
  quoteKey.toString = () => '"';
  function parametersString(map) {
    if (native) return __franken_mime_parameters_string(map);
    const output = parts();
    const entries = mapEntries(map);
    for (;;) {
      const item = mapNext(entries);
      if (item.done) break;
      const name = item.value[0], value = item.value[1];
      if (output.length !== 0) output[output.length] = ';';
      output[output.length] = name; output[output.length] = '=';
      if (validToken(value)) output[output.length] = value;
      else {
        output[output.length] = '"';
        const escaped = indexOf(value, '\\') < 0 ? value : replaceAll(value, slashKey, '\\\\');
        output[output.length] = indexOf(escaped, '"') < 0 ? escaped : replaceAll(escaped, quoteKey, '\\"');
        output[output.length] = '"';
      }
    }
    return join(output, '');
  }
  function registerParameters(params, map) {
    if (parameterStates === undefined) {
      nodeMajor = __franken_node_major();
      // Current 24 and 26 fold names. The 25.x host retains raw keys.
      foldNames = nodeMajor === 24 || nodeMajor >= 26;
      parameterStates = new Weak();
    }
    weakSet(parameterStates, params, map);
  }
  class MIMEParams {
    constructor() { registerParameters(this, new Maps()); }
    delete(name) { mapDelete(parameterState(this), lookupKey(name)); }
    get(name) {
      const map = parameterState(this);
      const value = mapGet(map, lookupKey(name));
      return value === undefined ? null : value;
    }
    has(name) { return mapHas(parameterState(this), lookupKey(name)); }
    set(name, value) {
      const map = parameterState(this), key = `${name}`, text = `${value}`;
      if (native) {
        const error = __franken_mime_parameter_error(key, text);
        if (error !== null) throw syntax(error);
      } else {
        if (!validToken(key)) throw syntax('parameter name');
        if (!validValue(text)) throw syntax('parameter value');
      }
      mapSet(map, foldNames ? asciiLower(key) : key, text);
    }
    *entries() {
      const iterator = mapEntries(parameterState(this));
      for (;;) { const item = mapNext(iterator); if (item.done) return; yield item.value; }
    }
    *keys() {
      const iterator = mapKeys(parameterState(this));
      for (;;) { const item = mapNext(iterator); if (item.done) return; yield item.value; }
    }
    *values() {
      const iterator = mapValues(parameterState(this));
      for (;;) { const item = mapNext(iterator); if (item.done) return; yield item.value; }
    }
    toString() { return parametersString(parameterState(this)); }
  }
  property(MIMEParams.prototype, iterator, MIMEParams.prototype.entries);
  property(MIMEParams.prototype, 'toJSON', MIMEParams.prototype.toString);

  function parse(input) {
    if (native) {
      const state = __franken_mime_parse(input);
      // The parser builds the ordered map once. Keep the public wrapper
      // and the live iterator identity across every subsequent mutation.
      if (state !== undefined) {
        const params = create(MIMEParams.prototype);
        registerParameters(params, state.params);
        state.params = params;
        return state;
      }
    }
    // Preserve unpaired UTF-16 units and the exact syntax error category.
    let start = 0, end = input.length;
    while (start < end && whitespace(input[start])) start++;
    let position = find(input, '/', start, end);
    const type = textPart(input, start, position);
    if (position === end || !validToken(type)) throw syntax('type');
    start = ++position;
    position = find(input, ';', start, end);
    let subtypeEnd = position;
    while (subtypeEnd > start && whitespace(input[subtypeEnd - 1])) subtypeEnd--;
    const subtype = textPart(input, start, subtypeEnd);
    if (!validToken(subtype)) throw syntax('subtype');
    const params = new MIMEParams(), map = parameterState(params);
    if (nodeMajor >= 26) {
      while (end > position && whitespace(input[end - 1])) end--;
    }
    // Keep each delimiter cursor until parsing passes it. Repeated
    // malformed names and quotes without escapes share the same lookahead.
    let equals = -1, semi = position, quote = -1, escape = -1;
    while (position < end) {
      position++; // The semicolon at the end of the preceding component.
      while (position < end && whitespace(input[position])) position++;
      start = position;
      if (equals < start) equals = find(input, '=', start, end);
      if (equals === end) break;
      if (semi < start) semi = find(input, ';', start, end);
      if (semi < equals) { position = semi; continue; }
      const rawName = textPart(input, start, equals);
      position = equals + 1;
      if (position === end) break;
      let value;
      if (input[position] === '"') {
        start = ++position;
        let fragments;
        while (position < end) {
          if (quote < position) quote = find(input, '"', position, end);
          if (escape < position) escape = find(input, '\\', position, end);
          if (quote <= escape) { position = quote; break; }
          if (escape + 1 === end) { position = end; break; }
          if (fragments === undefined) fragments = parts();
          fragments[fragments.length] = textPart(input, start, escape);
          // Keep the escaped unit in the next span, even for an escaped
          // quote. Resume searching one unit beyond it.
          start = escape + 1;
          position = start + 1;
        }
        value = textPart(input, start, position);
        if (fragments !== undefined) {
          fragments[fragments.length] = value; value = join(fragments, '');
        }
        if (position < end) position++;
        // The current 26.x parser discards junk after the closing quote.
        // Earlier profiles resume after a single separator character.
        if (nodeMajor >= 26) {
          if (semi < position) semi = find(input, ';', position, end);
          position = semi;
        }
      } else {
        start = position;
        position = semi;
        let valueEnd = position;
        while (valueEnd > start && whitespace(input[valueEnd - 1])) valueEnd--;
        value = textPart(input, start, valueEnd);
        if (value.length === 0) continue;
      }
      if (validToken(rawName) && validValue(value)) {
        const name = asciiLower(rawName);
        if (!mapHas(map, name)) mapSet(map, name, value);
      }
    }
    return { type: asciiLower(type), subtype: asciiLower(subtype), params: params };
  }
  class MIMEType {
    constructor(input) {
      const state = parse(`${input}`);
      if (mimeStates === undefined) mimeStates = new Weak();
      weakSet(mimeStates, this, state);
    }
    get type() { return mimeState(this).type; }
    set type(value) {
      const text = `${value}`;
      if (!validToken(text)) throw syntax('type');
      mimeState(this).type = asciiLower(text);
    }
    get subtype() { return mimeState(this).subtype; }
    set subtype(value) {
      const text = `${value}`;
      if (!validToken(text)) throw syntax('subtype');
      mimeState(this).subtype = asciiLower(text);
    }
    get essence() { const state = mimeState(this); return state.type + '/' + state.subtype; }
    get params() { return mimeState(this).params; }
    toString() {
      const state = mimeState(this), parameters = parametersString(parameterState(state.params));
      return state.type + '/' + state.subtype + (parameters.length === 0 ? '' : ';' + parameters);
    }
  }
  property(MIMEType.prototype, 'toJSON', MIMEType.prototype.toString);
  // Do not consult guest iteration or inherited setters while publishing exports.
  function exportClass(name, value) {
    const descriptor = create(null);
    descriptor.value = value; descriptor.writable = true;
    descriptor.configurable = true; descriptor.enumerable = true;
    define(util, name, descriptor);
  }
  exportClass('MIMEType', MIMEType); exportClass('MIMEParams', MIMEParams);
  return util;
})
