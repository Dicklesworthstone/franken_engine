const dns = require('dns'), promises = require('dns/promises');
const out = [];
const show = (e) => e && e instanceof Error ? `${e.name} ${e.code} ${e.message} ${JSON.stringify(Object.assign({}, e))}` : JSON.stringify(e);
const t = (label, f) => {
  try {
    const r = f();
    out.push(`${label} -> ${typeof r === 'function' ? 'function' : r instanceof Promise ? 'promise' : JSON.stringify(r)}`);
    if (r instanceof Promise) r.then((v) => out.push(`${label} => ${JSON.stringify(v)}`), (e) => out.push(`${label} rejects ${show(e)}`));
  } catch (e) { out.push(`${label} !! ${show(e)}`); }
};
const cb = (label) => (...a) => out.push(`${label}: ${a.map(show).join(' | ')}`);
t('ip', () => dns.lookup('10.1.2.3', cb('ip')));
t('ip all', () => dns.lookup('10.1.2.3', { all: true }, cb('ip all')));
t('ip6', () => dns.lookup('fe80::1%eth0', cb('ip6')));
t('ip6 family 4', () => dns.lookup('::1', 4, cb('ip6 family 4')));
for (const text of ['1.2.3', '01.2.3.4', '256.1.1.1', '::', '1::', '::1', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::', '1:2:3:4:5:6:7:8:9', '::ffff:1.2.3.4', '1:2:3:4:5:6:1.2.3.4', '1:2:3:4:5:6:7:1.2.3.4', ':::', '1:', ':1', '12345::', '::g', 'fe80::1%', '1::2::3', '::1.2.3', '::1.2.3.4:5', '0.0.0.0']) {
  t('service ' + text, () => { try { dns.lookupService(text, 1, 5); } catch (e) { return e.code + ' ' + e.message.slice(0, 60); } });
}
for (const bad of [undefined, null, '', 0, false, 5, {}, 'a\0b']) t('lookup ' + JSON.stringify(bad), () => dns.lookup(bad, cb('x')));
t('no callback', () => dns.lookup('10.0.0.1'));
t('no callback, options', () => dns.lookup('10.0.0.1', {}));
t('text options', () => dns.lookup('10.0.0.1', 'x', cb('x')));
t('text options, no callback', () => dns.lookup('10.0.0.1', 'x'));
t('null options', () => dns.lookup('10.0.0.1', null, cb('null options')));
for (const o of [5, { family: 5 }, { family: '4' }, { family: 'IPv6' }, { hints: 1 }, { hints: 'x' }, { hints: 32 }, { all: 1 }, { verbatim: 1 }, { order: 'x' }, { order: 'ipv4first' }, { family: null }]) {
  t('options ' + JSON.stringify(o), () => dns.lookup('10.0.0.1', o, cb('options ' + JSON.stringify(o))));
  t('promise options ' + JSON.stringify(o), () => promises.lookup('10.0.0.1', o));
}
t('service args', () => dns.lookupService('1.1.1.1', 1));
t('service port', () => dns.lookupService('1.1.1.1', 70000, cb('x')));
t('service port text', () => dns.lookupService('1.1.1.1', 'x', cb('x')));
t('service type', () => dns.lookupService(5, 1, cb('x')));
t('resolve type', () => dns.resolve('a', 'NOPE', cb('x')));
t('resolve type 5', () => dns.resolve('a', 5, cb('x')));
t('resolve name', () => dns.resolve4(5, cb('x')));
t('resolve no callback', () => dns.resolve4('a'));
t('promise resolve type', () => promises.resolve('a', 'NOPE'));
t('promise lookup ip', () => promises.lookup('::1'));
t('promise lookup all', () => promises.lookup('1.1.1.1', { all: true }));
t('promise lookup empty', () => promises.lookup(''));
t('promise service args', () => promises.lookupService('1.1.1.1'));
t('promise service type', () => promises.lookupService('x', 1));
t('order', () => {
  const a = dns.getDefaultResultOrder(); dns.setDefaultResultOrder('ipv4first');
  const b = [a, dns.getDefaultResultOrder(), promises.getDefaultResultOrder()]; dns.setDefaultResultOrder('verbatim'); return b;
});
t('order bad', () => dns.setDefaultResultOrder('x'));
t('servers', () => { dns.setServers(['1.1.1.1', '8.8.8.8:5353', '[::1]:53', '::2', '[::3]:99', '[::4]']); return dns.getServers(); });
t('servers bad', () => dns.setServers(['x']));
t('servers bad port', () => dns.setServers(['1.1.1.1:x']));
t('servers type', () => dns.setServers('1.1.1.1'));
t('servers item', () => dns.setServers([5]));
t('resolver', () => { const r = new dns.Resolver(); r.setServers(['9.9.9.9']); return [r.getServers(), r.cancel()]; });
t('classes', () => [dns.Resolver === promises.Resolver, dns.promises === promises, dns.promises.setServers === dns.setServers]);
setTimeout(() => console.log(out.sort().join('\n')), 60);
