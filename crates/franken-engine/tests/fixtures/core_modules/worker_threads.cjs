const { MessageChannel, receiveMessageOnPort, BroadcastChannel, MessagePort } = require('worker_threads');
const t = (label, f) => { try { const r = f(); console.log(label, '->', Buffer.isBuffer(r) ? r.toString('hex') : r); } catch (e) { console.log(label, '!!', e.name, e.code, e.message, JSON.stringify(e)); } };
const threads = require('node:worker_threads');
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
