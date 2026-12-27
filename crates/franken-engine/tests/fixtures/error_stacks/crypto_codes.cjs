'use strict';
// Options and arguments of node:crypto that contradict each other.
const crypto = require('crypto');
function f() {}
class Mine {}
const show = (name, run) => {
  try {
    const value = run();
    console.log(name, '=> gives', value === null || typeof value !== 'object' ? String(value) : value.constructor.name);
  } catch (e) {
    console.log(name, '=>', e.name, e.code, '|', String(e));
  }
};
for (const [name, value] of [['number', 5], ['null', null], ['array', []], ['function', f], ['string', 'a'], ['class', new Mine()]])
  show('generateKeyPairSync options ' + name, () => { crypto.generateKeyPairSync('ed25519', value); return 'keys'; });
show('scrypt pair', () => crypto.scryptSync('a', 'b', 4, { N: 16, cost: 16 }));
show('scrypt pair, bad first', () => crypto.scryptSync('a', 'b', 4, { N: 'x', cost: 16 }));
show('scrypt pair, bad second', () => crypto.scryptSync('a', 'b', 4, { N: 16, cost: 'x' }));
show('scrypt pair, undefined', () => crypto.scryptSync('a', 'b', 4, { N: 16, cost: undefined }));
show('scrypt three pairs', () => crypto.scryptSync('a', 'b', 4, { r: 1, blockSize: 1, p: -1 }));
show('scrypt maxmem zero', () => crypto.scryptSync('a', 'b', 4, { maxmem: 0 }));
show('scrypt N and maxmem', () => crypto.scryptSync('a', 'b', 4, { N: 3, maxmem: 'x' }));
show('scrypt r zero', () => crypto.scryptSync('a', 'b', 4, { r: 0, p: 0, N: 0 }).toString('hex'));
show('scrypt with a getter', () => crypto.scryptSync('a', 'b', 4, { get N() { return 3; } }));
show('scrypt inherited', () => crypto.scryptSync('a', 'b', 4, Object.create({ N: 3 })));
show('hkdf far', () => crypto.hkdfSync('sha256', 'a', 'b', 'c', 2 ** 60));
show('hkdf minus', () => crypto.hkdfSync('sha256', 'a', 'b', 'c', -(2 ** 40)));
show('hkdf info', () => crypto.hkdfSync('sha256', 'a', 'b', Buffer.alloc(1025), 5));
show('sign class', () => crypto.sign(null, new Mine(), 'x'));
show('sign function', () => crypto.sign(f, 'a', 'x'));
show('sign with a callback', () => crypto.sign(null, 'a', 'x', 5));
show('sign undefined callback', () => crypto.sign(null, 5, 'x', undefined));
show('verify key first', () => crypto.verify(null, 'a', 5, 5));
show('hash after digest with a wrong encoding', () => { const h = crypto.createHash('md5'); h.digest(); h.update(5, 'nope'); });
show('hash with a wrong encoding', () => crypto.createHash('md5').update('a', 'nope').digest('hex'));
show('createHash options', () => crypto.createHash('md5', 5));
show('hash.update class', () => crypto.createHash('md5').update(new Mine()));
show('timingSafeEqual storage', () => crypto.timingSafeEqual(new ArrayBuffer(1), 'a'));
