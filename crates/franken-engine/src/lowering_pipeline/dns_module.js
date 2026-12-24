(function () {
  'use strict';
  // Engine-owned `dns` module (bd-c7uks). The engine has no name lookup for
  // programs: `http`, `https`, `net` and `tls` hand a host name to the host,
  // which resolves it. What needs no lookup is answered. An address is its own
  // answer, and `localhost` is the loopback address (RFC 6761, 6.3). Every
  // other question fails with ENOTIMP, the code of a server that does not
  // serve this kind of request, and says so.
  const load = (id) => __franken_core_dependency(id);
  const flags = { ADDRCONFIG: 32, ALL: 16, V4MAPPED: 8 };
  const codes = {
    NODATA: 'ENODATA', FORMERR: 'EFORMERR', SERVFAIL: 'ESERVFAIL', NOTFOUND: 'ENOTFOUND',
    NOTIMP: 'ENOTIMP', REFUSED: 'EREFUSED', BADQUERY: 'EBADQUERY', BADNAME: 'EBADNAME',
    BADFAMILY: 'EBADFAMILY', BADRESP: 'EBADRESP', CONNREFUSED: 'ECONNREFUSED',
    TIMEOUT: 'ETIMEOUT', EOF: 'EOF', FILE: 'EFILE', NOMEM: 'ENOMEM',
    DESTRUCTION: 'EDESTRUCTION', BADSTR: 'EBADSTR', BADFLAGS: 'EBADFLAGS',
    NONAME: 'ENONAME', BADHINTS: 'EBADHINTS', NOTINITIALIZED: 'ENOTINITIALIZED',
    LOADIPHLPAPI: 'ELOADIPHLPAPI', ADDRGETNETWORKPARAMS: 'EADDRGETNETWORKPARAMS',
    CANCELLED: 'ECANCELLED'
  };
  const orders = ['verbatim', 'ipv4first', 'ipv6first'];
  const families = [0, 4, 6];
  let defaultOrder = 'verbatim';

  // ---- arguments ----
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
  function kind(name) {
    return name.includes('.') ? 'property' : 'argument';
  }
  function wrongType(name, expected, value) {
    return failure(TypeError, 'ERR_INVALID_ARG_TYPE',
      `The "${name}" ${kind(name)} must be ${expected}. ${received(value)}`);
  }
  function wrongValue(name, value, reason) {
    let shown = load('util').inspect(value);
    if (shown.length > 128) shown = `${shown.slice(0, 128)}...`;
    return failure(TypeError, 'ERR_INVALID_ARG_VALUE',
      `The ${kind(name)} '${name}' ${reason || 'is invalid'}. Received ${shown}`);
  }
  function checkType(name, value, type) {
    if (typeof value !== type) throw wrongType(name, `of type ${type}`, value);
  }
  function checkName(name, value) {
    checkType(name, value, 'string');
    if (value.includes('\0')) {
      throw wrongValue(name, value, 'must be a string without null bytes');
    }
  }
  function checkOneOf(name, value, allowed) {
    if (!allowed.includes(value)) {
      const list = allowed.map((one) => (typeof one === 'string' ? `'${one}'` : one)).join(', ');
      throw wrongValue(name, value, `must be one of: ${list}`);
    }
  }
  function checkPort(port) {
    if ((typeof port !== 'number' && typeof port !== 'string')
      || (typeof port === 'string' && port.trim().length === 0)
      || +port !== +port >>> 0 || port > 65535) {
      throw failure(RangeError, 'ERR_SOCKET_BAD_PORT',
        `Port should be >= 0 and < 65536. ${received(port)}.`);
    }
  }

  // ---- addresses ----
  function isIPv4(text) {
    const parts = text.split('.');
    return parts.length === 4
      && parts.every((part) => /^(?:0|[1-9][0-9]{0,2})$/.test(part) && Number(part) < 256);
  }
  function isIPv6(text) {
    const zone = text.indexOf('%');
    if (zone !== -1) {
      if (!/^[0-9a-zA-Z.:-]+$/.test(text.slice(zone + 1))) return false;
      text = text.slice(0, zone);
    }
    const halves = text.split('::');
    if (halves.length > 2) return false;
    let groups = 0;
    for (let half = 0; half < halves.length; half++) {
      if (halves[half] === '') {
        if (halves.length === 1) return false;
        continue;
      }
      const parts = halves[half].split(':');
      for (let at = 0; at < parts.length; at++) {
        if (/^[0-9a-fA-F]{1,4}$/.test(parts[at])) {
          groups += 1;
        } else if (half === halves.length - 1 && at === parts.length - 1 && isIPv4(parts[at])) {
          groups += 2;
        } else {
          return false;
        }
      }
    }
    return halves.length === 1 ? groups === 8 : groups < 8;
  }
  function familyOf(text) {
    if (isIPv4(text)) return 4;
    return isIPv6(text) ? 6 : 0;
  }

  // ---- answers ----
  function noLookup(syscall, hostname) {
    const error = new Error(`${syscall} ENOTIMP ${hostname}: `
      + 'this engine looks up names only for http, https, net and tls');
    error.errno = undefined;
    error.code = 'ENOTIMP';
    error.syscall = syscall;
    error.hostname = hostname;
    return error;
  }
  function known(hostname, family) {
    const literal = familyOf(hostname);
    if (literal !== 0) return { address: hostname, family: literal };
    if (/^(?:.*\.)?localhost\.?$/i.test(hostname)) {
      return family === 6 ? { address: '::1', family: 6 } : { address: '127.0.0.1', family: 4 };
    }
    return undefined;
  }
  function lookupOptions(options, namesFamily) {
    const read = { family: 0, all: false };
    if (typeof options === 'number') {
      checkOneOf('family', options, families);
      read.family = options + 0;
      return read;
    }
    if (options === undefined || options === null) return read;
    const { hints, family, all, verbatim, order } = options;
    if (hints !== undefined && hints !== null) {
      checkType('options.hints', hints, 'number');
      if (((hints >>> 0) & ~(flags.ADDRCONFIG | flags.ALL | flags.V4MAPPED)) !== 0) {
        throw wrongValue('hints', hints >>> 0);
      }
    }
    if (family !== undefined && family !== null) {
      if (namesFamily && (family === 'IPv4' || family === 'IPv6')) {
        read.family = family === 'IPv4' ? 4 : 6;
      } else {
        checkOneOf('options.family', family, families);
        read.family = family + 0;
      }
    }
    if (all !== undefined && all !== null) {
      checkType('options.all', all, 'boolean');
      read.all = all;
    }
    if (verbatim !== undefined && verbatim !== null) {
      checkType('options.verbatim', verbatim, 'boolean');
    }
    if (order !== undefined && order !== null) checkOneOf('options.order', order, orders);
    return read;
  }
  function checkHostname(hostname) {
    if (!hostname) throw wrongValue('hostname', hostname, 'must be a non-empty string');
  }
  function lookup(hostname, options, callback) {
    if (hostname) checkName('hostname', hostname);
    let read;
    if (typeof options === 'function') {
      callback = options;
      read = lookupOptions(undefined);
    } else if (options !== undefined && typeof options !== 'number' && typeof options !== 'object') {
      checkType('callback', arguments.length === 2 ? options : callback, 'function');
      throw wrongType('options', 'of type object or integer', options);
    } else {
      checkType('callback', callback, 'function');
      read = lookupOptions(options, true);
    }
    checkHostname(hostname);
    const answer = known(hostname, read.family);
    const { nextTick } = load('process');
    if (answer === undefined) nextTick(callback, noLookup('getaddrinfo', hostname));
    else if (read.all) nextTick(callback, null, [answer]);
    else nextTick(callback, null, answer.address, answer.family);
    return {};
  }
  function lookupService(address, port, callback) {
    if (arguments.length !== 3) {
      throw failure(TypeError, 'ERR_MISSING_ARGS',
        'The "address", "port", and "callback" arguments must be specified');
    }
    checkType('address', address, 'string');
    if (familyOf(address) === 0) throw wrongValue('address', address);
    checkPort(port);
    checkType('callback', callback, 'function');
    load('process').nextTick(callback, noLookup('getnameinfo', address));
    return {};
  }

  // ---- resolvers ----
  const queries = [
    ['resolveAny', 'queryAny', 'ANY'], ['resolve4', 'queryA', 'A'],
    ['resolve6', 'queryAaaa', 'AAAA'], ['resolveCaa', 'queryCaa', 'CAA'],
    ['resolveCname', 'queryCname', 'CNAME'], ['resolveMx', 'queryMx', 'MX'],
    ['resolveNs', 'queryNs', 'NS'], ['resolveTlsa', 'queryTlsa', 'TLSA'],
    ['resolveTxt', 'queryTxt', 'TXT'], ['resolveSrv', 'querySrv', 'SRV'],
    ['resolvePtr', 'queryPtr', 'PTR'], ['resolveNaptr', 'queryNaptr', 'NAPTR'],
    ['resolveSoa', 'querySoa', 'SOA'], ['reverse', 'getHostByAddr']
  ];
  const hidden = { writable: true, enumerable: false, configurable: true };
  function method(target, key, name, value) {
    Object.defineProperty(value, 'name', { value: name, configurable: true });
    Object.defineProperty(target, key, Object.assign({ value }, hidden));
    return value;
  }
  const servers = new WeakMap();
  class ResolverBase {
    constructor() { servers.set(this, []); }
    cancel() {}
    getServers() {
      return servers.get(this).map(([family, address, port]) => {
        if (port === 53) return address;
        return family === 6 ? `[${address}]:${port}` : `${address}:${port}`;
      });
    }
    setServers(list) {
      if (!Array.isArray(list)) throw wrongType('servers', 'an instance of Array', list);
      servers.set(this, list.map((server, index) => {
        checkType(`servers[${index}]`, server, 'string');
        const family = familyOf(server);
        if (family !== 0) return [family, server, 53];
        const parts = /^\[([^[\]]*)\](?::(\d+))?/.exec(server) || /^(.+?)(?::(\d+))?$/.exec(server);
        const named = parts === null ? 0 : familyOf(parts[1]);
        if (named === 0) {
          throw failure(TypeError, 'ERR_INVALID_IP_ADDRESS', `Invalid IP address: ${server}`);
        }
        return [named, parts[1], parts[2] === undefined ? 53 : Number(parts[2])];
      }));
    }
    setLocalAddress(ipv4, ipv6) {
      throw failure(TypeError, 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM',
        'The feature dns.Resolver.setLocalAddress is unavailable in this engine');
    }
  }
  function resolverClass(Base, ask) {
    const byType = {};
    for (const [key, name, type] of queries) {
      const query = method(Base.prototype, key, name, ask(name));
      if (type !== undefined) byType[type] = query;
    }
    return byType;
  }
  class Resolver extends ResolverBase {}
  const callbackQueries = resolverClass(Resolver, (syscall) => function (name, callback) {
    if (arguments.length > 2) callback = arguments[2];
    checkName('name', name);
    checkType('callback', callback, 'function');
    load('process').nextTick(callback, noLookup(syscall, name));
    return {};
  });
  method(Resolver.prototype, 'resolve', 'resolve', function (hostname, rrtype, callback) {
    if (typeof rrtype === 'function') {
      callback = rrtype;
      rrtype = 'A';
    } else if (typeof rrtype !== 'string') {
      throw wrongType('rrtype', 'of type string', rrtype);
    }
    if (!Object.hasOwn(callbackQueries, rrtype)) throw wrongValue('rrtype', rrtype);
    return callbackQueries[rrtype].call(this, hostname, callback);
  });
  // `dns/promises` has a class of the same name.
  const PromiseResolver = (() => {
    class Resolver extends ResolverBase {}
    return Resolver;
  })();
  const promiseQueries = resolverClass(PromiseResolver, (syscall) => function (name, options) {
    checkName('name', name);
    return Promise.reject(noLookup(syscall, name));
  });
  method(PromiseResolver.prototype, 'resolve', 'resolve', function (hostname, rrtype) {
    if (rrtype === undefined) rrtype = 'A';
    else if (typeof rrtype !== 'string') throw wrongType('rrtype', 'of type string', rrtype);
    if (!Object.hasOwn(promiseQueries, rrtype)) throw wrongValue('rrtype', rrtype);
    return promiseQueries[rrtype].call(this, hostname);
  });

  // ---- modules ----
  function getDefaultResultOrder() { return defaultOrder; }
  function setDefaultResultOrder(value) {
    checkOneOf('dnsOrder', value, orders);
    defaultOrder = value;
  }
  const bound = ['getServers', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa',
    'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa',
    'resolveSrv', 'resolveTlsa', 'resolveTxt', 'reverse'];
  function bindTo(target, Class, list) {
    const resolver = new Class();
    resolver.setServers(list);
    for (const name of bound) target[name] = resolver[name].bind(resolver);
  }
  // Each of the two modules has its own servers.
  function serverSetter(target, Class) {
    return function defaultResolverSetServers(servers) { bindTo(target, Class, servers); };
  }
  const promises = {
    lookup(hostname, options) {
      if (hostname) checkName('hostname', hostname);
      if (options !== undefined && typeof options !== 'number' && typeof options !== 'object') {
        throw wrongType('options', 'of type object or integer', options);
      }
      const read = lookupOptions(options);
      if (!hostname) {
        return Promise.reject(wrongValue('hostname', hostname, 'must be a non-empty string'));
      }
      const answer = known(hostname, read.family);
      if (answer === undefined) return Promise.reject(noLookup('getaddrinfo', hostname));
      return Promise.resolve(read.all ? [answer] : answer);
    },
    lookupService(address, port) {
      if (arguments.length !== 2) {
        throw failure(TypeError, 'ERR_MISSING_ARGS',
          'The "address" and "port" arguments must be specified');
      }
      checkType('address', address, 'string');
      if (familyOf(address) === 0) throw wrongValue('address', address);
      checkPort(port);
      return Promise.reject(noLookup('getnameinfo', address));
    },
    Resolver: PromiseResolver, getDefaultResultOrder, setDefaultResultOrder
  };
  const dns = { lookup, lookupService, Resolver, getDefaultResultOrder, setDefaultResultOrder };
  dns.setServers = serverSetter(dns, Resolver);
  promises.setServers = serverSetter(promises, PromiseResolver);
  Object.assign(dns, flags, codes);
  Object.assign(promises, codes);
  bindTo(dns, Resolver, []);
  bindTo(promises, PromiseResolver, []);
  dns.promises = promises;
  return dns;
})()
