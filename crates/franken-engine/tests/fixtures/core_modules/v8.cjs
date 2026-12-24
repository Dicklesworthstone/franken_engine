const v8 = require('v8');
function t(label, f) {
  try { console.log(label, '->', f()); } catch (e) { console.log(label, '!!', e.name, e.code, e.message); }
}
t('building', () => v8.startupSnapshot.isBuildingSnapshot());
t('serialize callback', () => v8.startupSnapshot.addSerializeCallback(() => {}));
t('deserialize callback', () => v8.startupSnapshot.addDeserializeCallback(() => {}));
t('main function', () => v8.startupSnapshot.setDeserializeMainFunction(() => {}));
for (const text of ['', 'abc', 'caf\u00e9', '\u0100', 'a\ud83d\ude00']) {
  t(JSON.stringify(text), () => v8.isStringOneByteRepresentation(text));
}
t('coverage', () => [v8.takeCoverage(), v8.stopCoverage()].length);
