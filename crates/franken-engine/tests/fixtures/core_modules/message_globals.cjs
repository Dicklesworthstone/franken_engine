// The globals of Node that belong to `worker_threads` or to no module: ports,
// channels, their events and `navigator`. `message_globals.node.txt` holds what
// Node v26.15.1 prints. Left out: `navigator.locks`, which the engine lacks.
function row(name, body) {
  let shown;
  try {
    shown = String(body());
  } catch (error) {
    shown = `${error.name} ${error.code}: ${error.message}`;
  }
  console.log(`${name}: ${shown}`);
}
const own = (object) => Reflect.ownKeys(object).filter((key) => key !== 'locks').map((key) => {
  const { get, enumerable } = Object.getOwnPropertyDescriptor(object, key);
  return `${String(key)}${get ? '[get]' : ''}${enumerable ? 'e' : ''}`;
}).join();

// Before anything has loaded the module, and with a class as a program sees it.
row('typeof', () => [typeof MessagePort, typeof MessageChannel, typeof BroadcastChannel, typeof navigator].join());
row('in', () => ['MessagePort' in globalThis, Object.keys(globalThis).includes('navigator')].join());
const threads = require('worker_threads');
for (const name of ['MessageChannel', 'MessagePort', 'BroadcastChannel']) {
  row(name, () => globalThis[name] === threads[name]);
}
row('not in the module', () => ['MessageEvent', 'CloseEvent', 'navigator'].filter((name) => name in threads).length);

for (const name of ['MessageEvent', 'CloseEvent', 'ErrorEvent', 'Navigator']) {
  row(`${name} class`, () => {
    const Class = globalThis[name];
    return `${Class.name} ${Class.length} ${Object.getPrototypeOf(Class).name} ${own(Class)}`;
  });
  row(`${name} prototype`, () => own(globalThis[name].prototype));
  row(`new ${name}`, () => new globalThis[name]());
}
row('message event', () => {
  const { port1 } = new MessageChannel();
  const event = new MessageEvent('x', { data: 1, origin: 'o\ud800', lastEventId: 'l', bubbles: true, source: port1, ports: [port1] });
  return [event.data, event.origin, event.lastEventId, event.source === port1, event.ports[0] === port1,
    Object.isFrozen(event.ports), event.type, event.bubbles, event.cancelable, event instanceof Event, `${event}`].join();
});
row('empty message event', () => {
  const event = new MessageEvent('x');
  return [event.data, JSON.stringify(event.origin), JSON.stringify(event.lastEventId), event.source, event.ports.length].join();
});
row('init', () => {
  const event = new MessageEvent('x');
  event.initMessageEvent('y', true, true, 5, 'a', 'b', null, []);
  return `${event.type} ${event.data}`;
});
for (const [name, init] of [['number', 5], ['text', 'a'], ['ports 5', { ports: 5 }], ['ports [5]', { ports: [5] }], ['source 5', { source: 5 }]]) {
  row(`message event with ${name}`, () => new MessageEvent('x', init));
}
row('close event', () => {
  const event = new CloseEvent('close', { wasClean: 1, code: 65537, reason: 'r' });
  return [event.wasClean, event.code, event.reason, event.type].join();
});
row('empty close event', () => {
  const event = new CloseEvent('close', null);
  return [event.wasClean, event.code, JSON.stringify(event.reason)].join();
});
row('error event', () => {
  const event = new ErrorEvent('error', { message: 'm', filename: 'f', lineno: 3, colno: -1, error: 'e' });
  return [event.message, event.filename, event.lineno, event.colno, event.error].join();
});
row('empty error event', () => {
  const event = new ErrorEvent('error');
  return [JSON.stringify(event.message), JSON.stringify(event.filename), event.lineno, event.colno, event.error].join();
});
row('navigator', () => [typeof navigator.hardwareConcurrency, navigator.language, navigator.languages.join(),
  Object.isFrozen(navigator.languages), navigator.userAgent, navigator.platform, `${navigator}`].join());
row('assigned navigator', () => {
  const before = navigator;
  globalThis.navigator = 5;
  return navigator === before;
});
row('strictly assigned navigator', () => {
  'use strict';
  globalThis.navigator = 5;
});

const { port1, port2 } = new MessageChannel();
port2.onmessage = (event) => {
  row('message', () => [event.data.a, event instanceof MessageEvent, event.target === port2,
    JSON.stringify(event.origin), event.source, event.ports.length].join());
  port1.close();
};
port1.postMessage({ a: 1 });
setTimeout(() => {
  const one = new BroadcastChannel('n');
  const two = new BroadcastChannel('n');
  two.onmessage = (event) => {
    row('broadcast', () => [event.data, event instanceof MessageEvent].join());
    one.close();
    two.close();
  };
  one.postMessage('hello');
}, 20);
