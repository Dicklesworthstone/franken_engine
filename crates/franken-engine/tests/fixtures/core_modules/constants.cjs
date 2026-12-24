// Without the version and the cipher lists of OpenSSL.
const constants = require('constants'), os = require('os'), fs = require('fs'), crypto = require('crypto');
const absent = ['OPENSSL_VERSION_NUMBER', 'defaultCoreCipherList', 'defaultCipherList'];
function show(name, group) {
  for (const key of Object.keys(group)) {
    if (absent.includes(key)) continue;
    console.log(`${name}.${key} ${typeof group[key] === 'object' ? 'group' : group[key]}`);
  }
}
show('constants', constants);
show('os', os.constants);
for (const name of ['dlopen', 'errno', 'signals', 'priority']) show(name, os.constants[name]);
show('fs', fs.constants);
show('crypto', crypto.constants);
console.log(Object.isFrozen(constants), constants === require('node:constants'), fs.promises.constants === fs.constants);
