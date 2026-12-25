// Intl.NumberFormat with `style: 'unit'`, in English.
const units = [
  'acre', 'bit', 'byte', 'celsius', 'centimeter', 'day', 'degree', 'fahrenheit', 'fluid-ounce', 'foot', 'gallon',
  'gigabit', 'gigabyte', 'gram', 'hectare', 'hour', 'inch', 'kilobit', 'kilobyte', 'kilogram', 'kilometer', 'liter',
  'megabit', 'megabyte', 'meter', 'microsecond', 'mile', 'mile-scandinavian', 'milliliter', 'millimeter', 'millisecond',
  'minute', 'month', 'nanosecond', 'ounce', 'percent', 'petabyte', 'pound', 'second', 'stone', 'terabit', 'terabyte',
  'week', 'yard', 'year',
];
const displays = ['long', 'short', 'narrow'];
const show = (unit, options, locale = 'en-US') => new Intl.NumberFormat(locale, { style: 'unit', unit, ...options });
for (const unit of units) {
  // As a unit of its own, before "per" and after it.
  const forms = [unit, unit + '-per-hour', 'megabyte-per-' + unit];
  console.log(unit, forms.map((form) => displays.map((unitDisplay) => {
    const format = show(form, { unitDisplay });
    return format.format(1) + '/' + format.format(2);
  }).join(' ')).join(' | '));
}
for (const unit of ['mile-per-hour', 'mile-per-gallon', 'percent-per-day', 'mile-per-second']) {
  console.log(unit, displays.map((unitDisplay) => show(unit, { unitDisplay }).format(1234.5)).join(' '));
}

// "1" alone is singular: the shown digits decide, not the number.
const hours = { unitDisplay: 'long' };
console.log([1, -1, 0, 0.999, 0.9999, 1.0001, 1.5, NaN, Infinity, -0, 1000000].map((n) => show('hour', hours).format(n)).join('; '));
console.log(show('hour', { ...hours, minimumFractionDigits: 1 }).format(1), show('hour', { ...hours, minimumIntegerDigits: 2 }).format(1));
console.log(show('hour', { ...hours, maximumSignificantDigits: 1 }).format(1.4), show('hour', { ...hours, signDisplay: 'always' }).format(1));
console.log(show('hour', hours).format(1n), show('hour', hours).format('1.0'), show('hour', { ...hours, useGrouping: false }).format(12345));
console.log((5).toLocaleString('en', { style: 'unit', unit: 'liter' }), 12n.toLocaleString('en-PH', { style: 'unit', unit: 'day', unitDisplay: 'narrow' }));

const parts = (list) => list.map(({ type, value }) => type + '=' + value).join(',');
for (const unitDisplay of displays) {
  console.log(parts(show('celsius', { unitDisplay }).formatToParts(-1234.5)));
  console.log(parts(show('kilometer-per-hour', { unitDisplay }).formatToParts(1)));
}
console.log(parts(show('day', {}).formatToParts(-Infinity)), parts(show('day', {}).formatToParts(NaN)));

for (const unitDisplay of displays) {
  const format = show('kilometer', { unitDisplay });
  console.log(format.formatRange(1, 5), '|', format.formatRange(1, 1), '|', format.formatRange(-3, -1));
  console.log(format.formatRangeToParts(0, 1).map(({ type, value, source }) => [type, value, source].join(':')).join(','));
}

console.log(JSON.stringify(show('mile', {}).resolvedOptions()));
console.log(JSON.stringify(show('second-per-mile', { unitDisplay: 'long', maximumFractionDigits: 0 }).resolvedOptions()));
// `unit` is checked, and otherwise ignored, with another style.
console.log(new Intl.NumberFormat('en', { unit: 'meter', unitDisplay: 'long' }).format(5), 'unit' in new Intl.NumberFormat('en', { unit: 'meter' }).resolvedOptions());
for (const options of [
  { style: 'unit' }, { style: 'unit', unit: 'parsec' }, { style: 'unit', unit: 'Meter' }, { style: 'unit', unit: '' },
  { style: 'unit', unit: 'meter-per' }, { style: 'unit', unit: 'meter-per-hour-per-day' }, { style: 'unit', unit: 'per-hour' },
  { style: 'unit', unit: 'mile-scandinavian-per-hour' }, { unit: 'light-year' }, { style: 'unit', unit: 'meter', unitDisplay: 'wide' },
  { style: 'unit', unit: 5 }, { style: 'unit', unit: null },
]) {
  try {
    console.log(JSON.stringify(options), new Intl.NumberFormat('en', options).format(3));
  } catch (error) {
    console.log(JSON.stringify(options), error.name + ': ' + error.message);
  }
}
const seen = [];
const options = new Proxy({ style: 'unit', unit: 'day' }, { get(target, key) { seen.push(key); return target[key]; } });
new Intl.NumberFormat('en', options);
console.log(seen.join());
