// What Intl.NumberFormat writes in many languages. The expected output is
// that of Node v26.15.1 (ICU 78). Characters that cannot be told apart on
// paper are printed as escapes.
const seen = (text) => text.replace(/[\u200e\u200f\u061c\xa0\u202f]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));

const locales = ['en-US', 'en-GB', 'en-AU', 'en-CA', 'en-IN', 'en-ZA', 'en-150', 'en-DE', 'de-DE', 'de-AT', 'de-CH', 'fr-FR', 'fr-CA', 'fr-CH',
  'es-ES', 'es-MX', 'es-419', 'it-IT', 'pt-BR', 'pt-PT', 'nl-NL', 'sv-SE', 'da-DK', 'nb-NO', 'fi-FI', 'pl-PL', 'cs-CZ', 'lt-LT', 'ru-RU', 'uk-UA',
  'tr-TR', 'ja-JP', 'zh-CN', 'zh-TW', 'ko-KR', 'id-ID', 'vi-VN', 'hu-HU', 'ro-RO', 'el-GR', 'he-IL', 'hi-IN', 'bn-BD', 'mr-IN', 'th-TH', 'fa-IR', 'ar-EG', 'ar-AE'];
const price = (currency, more) => ({ style: 'currency', currency, ...more });
const options = {
  decimal: {}, percent: { style: 'percent' }, USD: price('USD'), EUR: price('EUR'), JPY: price('JPY'), CHF: price('CHF'), INR: price('INR'), KWD: price('KWD'), BRL: price('BRL'),
  code: price('EUR', { currencyDisplay: 'code' }), narrow: price('CAD', { currencyDisplay: 'narrowSymbol' }), accounting: price('USD', { currencySign: 'accounting' }),
  scientific: { notation: 'scientific' }, engineering: { notation: 'engineering' },
};
const formats = (locale, option) => [1234567.891, -1234.5, 0.256].map((value) => seen(new Intl.NumberFormat(locale, option).format(value))).join(' | ');
for (const locale of locales) for (const name in options) console.log(locale, name, formats(locale, options[name]));

// The names of large numbers. Those of Arabic, and the long ones of Slavic
// languages, depend on the number in ways the engine does not know.
for (const locale of locales) if (!locale.startsWith('ar')) {
  console.log(locale, 'compact', formats(locale, { notation: 'compact' }), formats(locale, price('EUR', { notation: 'compact' })));
}
for (const locale of ['en-US', 'en-IN', 'de-DE', 'fr-FR', 'es-ES', 'it-IT', 'pt-BR', 'nl-NL', 'sv-SE', 'tr-TR', 'ja-JP', 'zh-CN', 'ko-KR', 'hi-IN', 'id-ID']) {
  const long = new Intl.NumberFormat(locale, { notation: 'compact', compactDisplay: 'long' });
  console.log(locale, 'long', [999, 1000, 1500, 999950, 1e6, 1.5e6, -2e6, 1e9, 1e12, 1e15, 12345678901234567890n].map((value) => seen(long.format(value))).join(' | '));
}
const compact = new Intl.NumberFormat('en', { notation: 'compact' });
console.log([0, 0.0123, 1.55, 99.5, 999.4, 999.5, 1049, 1050, 9950, 99500, 999499, 999500, 1e18, NaN, -Infinity].map((value) => compact.format(value)).join(' | '));

// Parts.
const parts = (list) => list.map((part) => (part.source ? part.source + ':' : '') + part.type + '=' + seen(part.value)).join('|');
for (const [locale, value, option] of [
  ['de-DE', -1234.5, price('EUR')], ['de-CH', -1234.5, price('CHF')], ['he-IL', -1234.5, price('ILS')], ['ar-AE', -0.256, { style: 'percent' }], ['fa-IR', -1234.5, {}], ['nl-NL', -1234.5, price('EUR')],
  ['en-US', -1234.5, price('USD', { currencySign: 'accounting' })], ['en-US', 1500, { notation: 'compact' }], ['fr-FR', 1000, { notation: 'compact', compactDisplay: 'long' }], ['ja-JP', 12345678, price('JPY', { notation: 'compact' })],
  ['sv-SE', 0.000123, { notation: 'scientific' }], ['he-IL', 0.000123, { notation: 'engineering' }], ['en-US', 1234, { style: 'unit', unit: 'kilometer', notation: 'compact' }], ['tr-TR', 0.5, { style: 'percent', signDisplay: 'always' }],
]) {
  const formatter = new Intl.NumberFormat(locale, option);
  const list = formatter.formatToParts(value);
  console.log(locale, JSON.stringify(option), parts(list), list.map((part) => part.value).join('') === formatter.format(value));
}

// Ranges.
for (const [locale, option] of [
  ['de-DE', price('EUR')], ['nl-NL', price('EUR')], ['he-IL', price('ILS')], ['fr-FR', { style: 'percent' }], ['ar-AE', { style: 'percent' }], ['es-ES', {}], ['fr-FR', { notation: 'compact', compactDisplay: 'long' }],
  ['nl-NL', price('USD', { notation: 'compact' })], ['de-DE', { notation: 'scientific' }], ['ja-JP', price('JPY')], ['hi-IN', { notation: 'compact' }],
]) for (const [start, end] of [[1000, 2000], [-3, -2], [-2, 1e6], [1000, 1000], [-2000, -2000]]) {
  const formatter = new Intl.NumberFormat(locale, option);
  console.log(locale, JSON.stringify(option), start, end, seen(formatter.formatRange(start, end)), parts(formatter.formatRangeToParts(start, end)));
}

// Options, and what became of them.
for (const [locale, option] of [
  ['en', { notation: 'compact' }], ['en', { notation: 'compact', maximumFractionDigits: 1 }], ['en', { notation: 'compact', useGrouping: 'false' }], ['de', price('EUR', { notation: 'compact', compactDisplay: 'long', currencyDisplay: 'code', currencySign: 'accounting' })],
  ['en', { notation: 'scientific' }], ['en', { useGrouping: 'min2' }], ['en', { useGrouping: true }], ['en', { roundingPriority: 'morePrecision' }], ['en', { roundingPriority: 'lessPrecision', maximumFractionDigits: 1, minimumSignificantDigits: 2 }],
  ['ar-EG', {}], ['fa', { style: 'percent', numberingSystem: 'arabext' }], ['en', { numberingSystem: 'nope' }], ['en', price('JPY', { maximumFractionDigits: 1 })], ['zh-HK', {}], ['de-DE-u-nu-latn', {}], ['tlh', {}],
  ['ar-EG-u-nu-latn', price('EGP')], ['ar-EG', { numberingSystem: 'latn' }], ['ar-EG-u-nu-latn', { numberingSystem: 'arab' }], ['ar-EG-u-nu-arab', {}], ['ar-EG-u-nu-nope', {}],
  ['fa-IR-u-nu-latn', { style: 'percent', numberingSystem: 'latn' }], ['bn-u-nu-latn', { notation: 'compact' }], ['de-u-co-phonebk-nu-latn', {}],
]) {
  const formatter = new Intl.NumberFormat(locale, option);
  console.log(locale, JSON.stringify(option), seen(formatter.format(1234.5678)), JSON.stringify(formatter.resolvedOptions()));
}
const values = [0, 1, 1.2, 1.23456, 12.3456, 9.996, 99.95, 999.95, 1234.5678, 0.00123456, 123456];
for (const roundingPriority of ['auto', 'morePrecision', 'lessPrecision']) for (const option of [
  { maximumFractionDigits: 2, maximumSignificantDigits: 3 }, { minimumFractionDigits: 2, maximumFractionDigits: 2, minimumSignificantDigits: 2, maximumSignificantDigits: 2 },
  { minimumFractionDigits: 2, maximumSignificantDigits: 3 }, { maximumFractionDigits: 1, minimumSignificantDigits: 4 }, { minimumSignificantDigits: 3 }, { maximumFractionDigits: 1 },
]) {
  const formatter = new Intl.NumberFormat('en', { roundingPriority, ...option });
  console.log(roundingPriority, JSON.stringify(option), values.map((value) => formatter.format(value)).join(' '));
}
for (const option of [
  price('us1'), price(''), price('USDX'), { style: 'currency' }, { currency: 'x' }, price('USD', { currencyDisplay: 'nope' }), price('USD', { currencySign: 'nope' }), { notation: 'nope' }, { notation: 'compact', compactDisplay: 'nope' },
  { useGrouping: 'nope' }, { numberingSystem: 'x' }, { numberingSystem: '' }, { roundingPriority: 'nope' }, { signDisplay: 'nope' }, { style: 'nope' }, { roundingIncrement: 5, maximumSignificantDigits: 2 },
  { notation: 'compact', roundingIncrement: 5 }, { minimumFractionDigits: 3, maximumFractionDigits: 1 }, { minimumSignificantDigits: 3, maximumSignificantDigits: 2 }, { roundingIncrement: 3 }, { maximumFractionDigits: 101 },
]) {
  try {
    console.log(JSON.stringify(option), new Intl.NumberFormat('en', option).format(1234.5));
  } catch (error) {
    console.log(JSON.stringify(option), String(error));
  }
}
console.log(Intl.NumberFormat.supportedLocalesOf(['fr', 'en-CH', 'tlh', 'zh-Hant-HK', 'ar-EG-u-nu-latn', 'sr-Latn-RS', 'es-419', 'xx']).join());
