(function installFormData(module) {
  'use strict';
  // Entries and iterator cursors remain in the interpreter's ordinary heap.
  // Fetch receives only the private snapshot closure captured by the native
  // module loader; public methods, tags and File getters are not authorities.
  const primordials = __franken_buffer_primordials;
  const FileClass = module.File;
  const fileFromBlob = module.__franken_file_from_blob;
  const cloneFile = module.__franken_clone_file;
  delete module.__franken_file_from_blob;
  delete module.__franken_clone_file;
  const apply = primordials.apply;
  const define = primordials.define;
  const descriptor = primordials.descriptor;
  const own = primordials.own;
  const create = primordials.create;
  const WeakMapClass = primordials.WeakMap;
  const weakGet = primordials.weakGet;
  const weakSet = primordials.weakSet;
  const StringClass = primordials.String;
  const TypeError = primordials.TypeError;
  const wellFormed = primordials.wellFormed;
  const iterator = primordials.iterator;
  const tag = primordials.tag;
  const printed = primordials.inspectCustom;
  const blobSize = primordials.blobSize;
  const fileName = descriptor(FileClass.prototype, 'name').get;
  const fileTime = descriptor(FileClass.prototype, 'lastModified').get;
  const forms = new WeakMapClass();
  const cursors = new WeakMapClass();

  function data(target, key, value, enumerable = true, writable = true) {
    const attributes = create(null);
    attributes.value = value;
    attributes.writable = writable;
    attributes.configurable = true;
    attributes.enumerable = enumerable;
    define(target, key, attributes);
  }
  function list() {
    const result = create(null);
    data(result, 'length', 0, false);
    return result;
  }
  function push(values, value) {
    data(values, values.length, value);
    values.length++;
  }
  function remove(values, index) {
    for (let next = index + 1; next < values.length; next++) {
      data(values, next - 1, values[next]);
    }
    delete values[values.length - 1];
    values.length--;
  }
  function state(value) {
    const result = apply(weakGet, forms, [value]);
    if (result === undefined) throw new TypeError('Illegal invocation');
    return result;
  }
  function required(count, minimum) {
    if (count < minimum) throw new TypeError('Not enough arguments for FormData operation');
  }
  function usv(value) {
    if (typeof value === 'symbol') throw new TypeError('Cannot convert a Symbol value to a string');
    return apply(wellFormed, StringClass(value), []);
  }
  function isBlob(value) {
    if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false;
    try { apply(blobSize, value, []); return true; } catch (ignored) {}
    return false;
  }
  function originalFileName(value) {
    try { return apply(fileName, value, []); } catch (ignored) {}
    return undefined;
  }
  function entry(name, value, filename, hasFilename) {
    const result = create(null);
    result.name = name;
    if (!isBlob(value)) {
      if (hasFilename) throw new TypeError('FormData filename requires a Blob value');
      result.value = usv(value);
      return result;
    }
    // A supplied third argument selects the Blob overload even when it is
    // undefined; only a defined filename requests a new File object.
    const override = filename === undefined ? undefined : usv(filename);
    const original = originalFileName(value);
    if (original !== undefined && override === undefined) {
      result.value = value;
      result.filename = original;
      return result;
    }
    const modified = original === undefined ? undefined : apply(fileTime, value, []);
    const nameValue = override === undefined ? 'blob' : override;
    result.value = fileFromBlob(value, nameValue, modified);
    result.filename = nameValue;
    return result;
  }

  const iteratorPrototype = create(primordials.iteratorPrototype);
  data(iteratorPrototype, 'next', function next() {
    const cursor = apply(weakGet, cursors, [this]);
    if (cursor === undefined) throw new TypeError('Illegal invocation');
    const values = state(cursor.form);
    if (cursor.index >= values.length) {
      return { value: undefined, done: true };
    }
    const current = values[cursor.index++];
    const value = cursor.kind === 'keys' ? current.name
      : cursor.kind === 'values' ? current.value : [current.name, current.value];
    return { value: value, done: false };
  });
  data(iteratorPrototype, tag, 'FormData Iterator', false, false);
  function iterate(form, kind) {
    state(form);
    const result = create(iteratorPrototype);
    const cursor = create(null);
    cursor.form = form;
    cursor.index = 0;
    cursor.kind = kind;
    apply(weakSet, cursors, [result, cursor]);
    return result;
  }

  const RuntimeFormData = class FormData {
    constructor(form = undefined) {
      if (form !== undefined) throw new TypeError('FormData HTML form construction is unavailable');
      apply(weakSet, forms, [this, list()]);
    }
    append(name, value) {
      const values = state(this);
      required(arguments.length, 2);
      const hasFilename = arguments.length >= 3;
      const item = entry(usv(name), value, hasFilename ? arguments[2] : undefined, hasFilename);
      push(values, item);
    }
    delete(name) {
      const values = state(this);
      required(arguments.length, 1);
      name = usv(name);
      for (let index = 0; index < values.length;) {
        if (values[index].name === name) remove(values, index);
        else index++;
      }
    }
    get(name) {
      const values = state(this);
      required(arguments.length, 1);
      name = usv(name);
      for (let index = 0; index < values.length; index++) {
        if (values[index].name === name) return values[index].value;
      }
      return null;
    }
    getAll(name) {
      const values = state(this);
      required(arguments.length, 1);
      name = usv(name);
      const result = [];
      for (let index = 0; index < values.length; index++) {
        if (values[index].name === name) data(result, result.length, values[index].value);
      }
      return result;
    }
    has(name) {
      const values = state(this);
      required(arguments.length, 1);
      name = usv(name);
      for (let index = 0; index < values.length; index++) {
        if (values[index].name === name) return true;
      }
      return false;
    }
    set(name, value) {
      const values = state(this);
      required(arguments.length, 2);
      const hasFilename = arguments.length >= 3;
      const item = entry(usv(name), value, hasFilename ? arguments[2] : undefined, hasFilename);
      let replaced = false;
      for (let index = 0; index < values.length;) {
        if (values[index].name !== item.name) index++;
        else if (!replaced) { data(values, index++, item); replaced = true; }
        else remove(values, index);
      }
      if (!replaced) push(values, item);
    }
    keys() { return iterate(this, 'keys'); }
    values() { return iterate(this, 'values'); }
    entries() { return iterate(this, 'entries'); }
    forEach(callback) {
      const values = state(this);
      required(arguments.length, 1);
      if (typeof callback !== 'function') throw new TypeError('FormData callback must be callable');
      const receiver = arguments.length >= 2 ? arguments[1] : undefined;
      for (let index = 0; index < values.length; index++) {
        const current = values[index];
        apply(callback, receiver, [current.value, current.name, this]);
      }
    }
    // What util.inspect and the console print, as in Node: one property for
    // each name, with a list for a name that has several entries.
    [printed](depth, options, inspect) {
      const values = state(this);
      const shown = {};
      const repeated = create(null);
      for (let index = 0; index < values.length; index++) {
        const name = values[index].name;
        const value = values[index].value;
        if (!apply(own, shown, [name])) data(shown, name, value);
        else if (apply(own, repeated, [name])) {
          data(repeated[name], repeated[name].length, value);
        } else {
          data(repeated, name, [shown[name], value]);
          data(shown, name, repeated[name]);
        }
      }
      return 'FormData ' + inspect(shown, options);
    }
  };
  const names = ['append', 'delete', 'get', 'getAll', 'has', 'set', 'keys', 'values', 'entries', 'forEach'];
  for (let index = 0; index < names.length; index++) {
    const name = names[index];
    const method = descriptor(RuntimeFormData.prototype, name).value;
    data(RuntimeFormData.prototype, name, method);
  }
  data(RuntimeFormData.prototype, iterator, RuntimeFormData.prototype.entries);
  data(RuntimeFormData.prototype, tag, 'FormData', false, false);

  function isFormData(value) {
    return apply(weakGet, forms, [value]) !== undefined;
  }
  function snapshot(value) {
    const values = apply(weakGet, forms, [value]);
    if (values === undefined) return null;
    const result = [];
    for (let index = 0; index < values.length; index++) {
      const item = values[index];
      const row = typeof item.value === 'string' ? [item.name, item.value]
        : [item.name, item.value, item.filename];
      data(result, index, row);
    }
    return result;
  }
  function ownValue(object, key) {
    const property = descriptor(object, key);
    if (property === undefined || !apply(own, property, ['value'])) {
      throw new TypeError('Invalid private FormData entry');
    }
    return property.value;
  }
  function fromEntries(rows) {
    const result = new RuntimeFormData();
    const values = state(result);
    const length = ownValue(rows, 'length');
    for (let index = 0; index < length; index++) {
      const row = ownValue(rows, index);
      const name = ownValue(row, '0');
      const value = ownValue(row, '1');
      if (typeof name !== 'string') throw new TypeError('Invalid private FormData field name');
      const filename = typeof value === 'string' ? undefined : ownValue(row, '2');
      if (typeof value !== 'string' && typeof filename !== 'string') {
        throw new TypeError('Invalid private FormData filename');
      }
      push(values, entry(name, value, filename, typeof value !== 'string'));
    }
    return result;
  }
  const intrinsics = create(null);
  data(intrinsics, 'File', FileClass);
  data(intrinsics, 'cloneFile', cloneFile);
  data(intrinsics, 'FormData', RuntimeFormData);
  data(intrinsics, 'isFormData', isFormData);
  data(intrinsics, 'snapshot', snapshot);
  data(intrinsics, 'fromEntries', fromEntries);
  data(module, '__franken_form_data_intrinsics', intrinsics, false);
  return module;
})
