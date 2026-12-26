const { MessageChannel, receiveMessageOnPort, BroadcastChannel, MessagePort } = require('worker_threads');
const t = (label, f) => { try { const r = f(); console.log(label, '->', Buffer.isBuffer(r) ? r.toString('hex') : r); } catch (e) { console.log(label, '!!', e.name, e.code, e.message, JSON.stringify(e)); } };
const threads = require('node:worker_threads');
// A synchronous receive and an event listener consume the same FIFO. Keep
// these checks silent so the original Node transcript still has to match.
function take(port, expected) {
  const packet = receiveMessageOnPort(port);
  if (!packet || packet.message !== expected) throw new Error('expected queued value ' + expected);
}
{
  const { port1: sender, port2: receiver } = new MessageChannel();
  const record = { version: 1 };
  sender.postMessage(record);
  record.version = 2;
  if (receiveMessageOnPort(receiver).message.version !== 1) throw new Error('late clone');
  const bytes = new ArrayBuffer(4);
  sender.postMessage(bytes, [bytes]);
  if (bytes.byteLength || receiveMessageOnPort(receiver).message.byteLength !== 4) {
    throw new Error('incorrect transfer');
  }
  const intact = new ArrayBuffer(8);
  threads.markAsUntransferable(intact);
  let denied = false;
  try { sender.postMessage(intact, { transfer: [intact] }); }
  catch (error) { denied = error.name === 'DataCloneError'; }
  if (!denied || intact.byteLength !== 8) throw new Error('transfer mark ignored');
  denied = false;
  try { sender.postMessage(Symbol('invalid')); }
  catch (error) { denied = error.name === 'DataCloneError'; }
  if (!denied) throw new Error('symbol must not enter the queue');
  sender.postMessage(undefined);
  take(receiver, undefined);
  sender.postMessage(0);
  for (let i = 1; i <= 1050; i++) {
    sender.postMessage(i);
    take(receiver, i - 1);
  }
  take(receiver, 1050);
  if (receiveMessageOnPort(receiver) !== undefined) throw new Error('queue not drained');
  sender.close();
}
console.log(threads.isMainThread, threads.threadId, threads.parentPort, threads.workerData, threads.resourceLimits);
threads.setEnvironmentData('key', 5);
console.log(threads.getEnvironmentData('key'), threads.getEnvironmentData('other'), String(threads.SHARE_ENV));
const kept = new ArrayBuffer(1);
threads.markAsUntransferable(kept);
console.log(threads.isMarkedAsUntransferable(kept), threads.isMarkedAsUntransferable(new ArrayBuffer(1)));
const refused = [];
for (const id of [0, 5]) {
  threads.postMessageToThread(id, 1).catch((e) => refused.push(`${id}: ${e.name} ${e.code} ${e.message}`));
}
setTimeout(() => console.log(refused.sort().join('\n')), 50);
t('new port', () => new MessagePort());
{
  const { port1, port2 } = new MessageChannel();
  port1.postMessage({ a: 1 }); port1.postMessage('two');
  console.log(receiveMessageOnPort(port2), receiveMessageOnPort(port2), receiveMessageOnPort(port2));
  t('receive on object', () => receiveMessageOnPort({}));
  t('post nothing', () => port1.postMessage());
  try { port1.postMessage(() => 1); } catch (e) { console.log(e.name, e.message); }
  t('hasRef', () => port1.hasRef());
  console.log(Object.keys(port1), Object.keys(new MessageChannel()), typeof port1.onmessage, port1.onmessage);
}
const log = [];
{
  const { port1, port2 } = new MessageChannel();
  port2.addEventListener('message', (e) => log.push('listener without start ' + e.data));
  port1.postMessage('A');
  setTimeout(() => { port1.close(); }, 30);
}
{
  const { port1, port2 } = new MessageChannel();
  port2.on('message', (v) => { log.push('on ' + JSON.stringify(v)); if (v === 'last') port2.close(); });
  port2.on('close', (e) => log.push('close2 ' + typeof e));
  port1.on('close', () => log.push('close1'));
  port1.postMessage('first'); port1.postMessage({ b: [1] }); port1.postMessage('last'); port1.postMessage('after');
  log.push('sync end');
  Promise.resolve().then(() => log.push('microtask'));
  process.nextTick(() => log.push('tick'));
}
{
  const { port1, port2 } = new MessageChannel();
  port2.onmessage = (e) => { log.push('onmessage ' + e.constructor.name + ' ' + e.data + ' ' + (e.target === port2) + ' ' + e.ports.length + ' ' + JSON.stringify(e.origin) + ' ' + e.source); port2.onmessage = null; port1.close(); };
  port1.postMessage(5);
  console.log(port2.listenerCount('message'));
}
{
  const a = new BroadcastChannel('n'), b = new BroadcastChannel('n'), c = new BroadcastChannel('other');
  b.onmessage = (e) => { log.push('b got ' + e.data + ' ' + e.type); a.close(); b.close(); c.close(); t('post closed', () => a.postMessage(1)); };
  a.onmessage = () => log.push('a got its own');
  c.onmessage = () => log.push('c got other');
  a.postMessage('hello');
  t('broadcast nothing', () => a.postMessage()); t('broadcast no name', () => new BroadcastChannel());
}
setTimeout(() => { console.log(log.join('\n')); }, 100);
{
  const { port1: sender, port2: receiver } = new MessageChannel();
  const seen = [];
  receiver.on('message', (message) => {
    seen.push(String(message));
    if (message === 1) {
      take(receiver, 2);
      sender.postMessage(5);
      take(receiver, 3);
      Promise.resolve().then(() => take(receiver, 4));
    }
    if (message === 5) sender.postMessage(undefined);
    if (message === undefined) sender.close();
  });
  for (const n of [1, 2, 3, 4]) sender.postMessage(n);
  setTimeout(() => {
    if (seen.join() !== '1,5,undefined') throw new Error('redelivery: ' + seen.join());
    if (receiveMessageOnPort(receiver) !== undefined) throw new Error('stale message');
  }, 100);
}
{
  const { port1: sender, port2: receiver } = new MessageChannel();
  const seen = [];
  receiver.once('message', (value) => {
    seen.push(value);
    receiver.addEventListener('message', (event) => seen.push(event.data), { once: true });
  });
  for (const n of [1, 2, 3]) sender.postMessage(n);
  setTimeout(() => {
    if (seen.join() !== '1,2' || receiver.hasRef()) throw new Error('listener did not stop');
    take(receiver, 3);
    sender.close();
  }, 100);
}
{
  const a = new BroadcastChannel('pending'), b = new BroadcastChannel('pending');
  let events = 0;
  b.onmessage = (event) => {
    events++;
    if (event.data !== 'start') throw new Error('broadcast redelivered');
    take(b, 'next');
    a.close();
    b.close();
  };
  a.postMessage('start');
  a.postMessage('next');
  setTimeout(() => { if (events !== 1) throw new Error('missing broadcast'); }, 100);
}
{
  const { port1: sender, port2: receiver } = new MessageChannel();
  const stop = new AbortController();
  const seen = [];
  function listener(event) {
    seen.push(event.data);
    stop.abort();
  }
  receiver.addEventListener('message', listener, { signal: stop.signal });
  receiver.addEventListener('message', listener);
  sender.postMessage(10);
  sender.postMessage(11);
  setTimeout(() => {
    if (receiver.hasRef() || seen.join() !== '10') throw new Error('still receiving after abort');
    take(receiver, 11);
    sender.close();
  }, 100);
}
{
  const { port1: sender, port2: receiver } = new MessageChannel();
  const stop = new AbortController();
  const unexpected = () => { throw new Error('listener survived bulk removal'); };
  receiver.on('message', unexpected);
  receiver.addEventListener('message', unexpected, { signal: stop.signal, capture: true });
  receiver.onmessage = unexpected;
  if (receiver.listenerCount('message') !== 3) throw new Error('missing listener');
  receiver.removeAllListeners('message');
  stop.abort();
  if (receiver.listenerCount('message') || !receiver.hasRef()) throw new Error('bulk removal');
  sender.postMessage('already started');
  setTimeout(() => {
    if (receiveMessageOnPort(receiver) !== undefined) throw new Error('port was stopped');
    sender.close();
  }, 100);
}
