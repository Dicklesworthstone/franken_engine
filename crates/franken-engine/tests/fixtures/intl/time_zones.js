// Dates in other time zones, en-US unless a row says otherwise (bd-n4nzp).
// time_zones.node.txt is what Node 26.15.1 prints for this program.
const winter = Date.UTC(2024, 0, 15, 17, 5, 9);
const summer = Date.UTC(2024, 6, 15, 4, 5, 9);
const attempt = (f) => { try { return f(); } catch (e) { return e.name + ': ' + e.message; } };

// The reported identifier.
for (const timeZone of ['America/New_York', 'us/eastern', 'EST', 'EST5EDT', 'Etc/GMT+5', 'Asia/Kolkata',
  'Europe/Kyiv', 'europe/london', 'UTC', 'Zulu', 'Etc/UTC', 'gmt', '+05:30', '-0800', '+05', '-00:00',
  '', 'Nope/Zone', '+24:00', '+5', '+05:30:00', 'GMT+5', 'local']) {
  console.log('zone', timeZone, attempt(() => new Intl.DateTimeFormat('en-US', { timeZone }).resolvedOptions().timeZone));
}

// Names and offsets.
for (const timeZone of ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Phoenix',
  'America/Los_Angeles', 'America/Anchorage', 'America/Adak', 'Pacific/Honolulu', 'America/Halifax',
  'America/St_Johns', 'America/Sao_Paulo', 'Europe/London', 'Europe/Dublin', 'Europe/Paris', 'Europe/Moscow',
  'Africa/Casablanca', 'Africa/Lagos', 'Asia/Kolkata', 'Asia/Kathmandu', 'Asia/Tokyo', 'Asia/Tehran',
  'Australia/Lord_Howe', 'Pacific/Chatham', 'Pacific/Apia', 'Antarctica/Troll', 'EST5EDT', 'UTC', '+00:00', '-08:00']) {
  const shown = ['short', 'long', 'shortOffset', 'longOffset'].map((timeZoneName) => {
    const f = new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName });
    return [winter, summer].map((t) => f.formatToParts(t).at(-1).value).join('/');
  });
  console.log(timeZone, shown.join(' | '));
}

// The clock around changes of the rules.
const clock = (timeZone, from, step, count) => {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone, month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit', hour12: false, timeZoneName: 'short',
  });
  return Array.from({ length: count }, (_, i) => f.format(from + i * step)).join(' | ');
};
console.log(clock('America/New_York', Date.UTC(2024, 2, 10, 6), 1800000, 4));
console.log(clock('America/New_York', Date.UTC(2024, 10, 3, 5), 1800000, 5));
console.log(clock('Australia/Lord_Howe', Date.UTC(2024, 3, 6, 14, 30), 900000, 5));
console.log(clock('Pacific/Apia', Date.UTC(2011, 11, 30, 9), 3600000, 3));
console.log(clock('Europe/London', Date.UTC(1970, 5, 1), 86400000 * 200, 4));
console.log(clock('America/New_York', Date.UTC(1883, 10, 18, 16), 3600000, 3));
console.log(clock('Europe/Moscow', Date.UTC(1991, 2, 1), 86400000 * 100, 8));

// Date's own methods, styles and locales.
const date = new Date(winter);
for (const timeZone of ['Asia/Tokyo', 'America/Los_Angeles']) {
  console.log(date.toLocaleString('en-US', { timeZone }), '|', date.toLocaleDateString('en-US', { timeZone }), '|',
    date.toLocaleTimeString('en-US', { timeZone, timeZoneName: 'short' }));
  for (const style of ['full', 'long', 'medium', 'short']) {
    console.log(date.toLocaleString('en-US', { timeZone, dateStyle: style, timeStyle: style }));
  }
  console.log(['de-DE', 'en-GB', 'ja-JP', 'fr-FR'].map((l) => date.toLocaleString(l, { timeZone })).join(' | '));
}
console.log(JSON.stringify(new Intl.DateTimeFormat('en-US', {
  timeZone: 'asia/kolkata', era: 'short', timeZoneName: 'long', year: 'numeric', month: 'long', weekday: 'short', day: 'numeric',
}).resolvedOptions()));
console.log(attempt(() => date.toLocaleString('en-US', { timeZone: 'Mars/Phobos' })));
console.log(attempt(() => new Intl.DateTimeFormat('en-US', { timeZoneName: 'Short' })));

// The fields that luxon, date-fns-tz and dayjs read to find an offset.
const fields = { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' };
const luxon = new Intl.DateTimeFormat('en-US', { hour12: false, timeZone: 'Europe/Paris', era: 'short', ...fields });
console.log(luxon.format(winter), luxon.formatToParts(winter).map((p) => p.type + ':' + p.value).join());
const fns = new Intl.DateTimeFormat('en-US', { hourCycle: 'h23', timeZone: 'America/New_York', ...fields });
console.log(fns.format(summer), fns.formatToParts(summer).map((p) => p.type).join());

// Eras.
const old = Date.UTC(0, 0, 1) - 86400000 * 365.25 * 1950;
for (const era of ['short', 'long', 'narrow']) {
  const f = new Intl.DateTimeFormat('en-US', { era, year: 'numeric', month: 'short', day: 'numeric' });
  console.log(era, f.format(winter), '|', f.format(old));
}

// Which parts are shown decides their order and what stands between them. Left
// out are the combinations for which ICU has no pattern and writes `AD (day: 15)`.
for (const weekday of [undefined, 'short'])
  for (const era of [undefined, 'short'])
    for (const year of [undefined, 'numeric'])
      for (const month of [undefined, 'numeric', 'short', 'long'])
        for (const day of [undefined, 'numeric']) {
          if (day && year && !month) continue;
          if (era && !year && !(month && day) && (month || day || weekday)) continue;
          if (weekday && month && month !== 'short' && !year && !day) continue;
          // Nor is there one for an era beside nothing but a time.
          const hours = era && !(year || month || day) ? [undefined] : [undefined, 'numeric'];
          const shown = hours.flatMap((hour) => [undefined, 'short'].map((timeZoneName) =>
            new Intl.DateTimeFormat('en-US', {
              timeZone: 'America/New_York', weekday, era, year, month, day, hour, timeZoneName,
            }).format(winter)));
          console.log([weekday, era, year, month, day].map((part) => part || '-').join(' '), '=>', shown.join(' | '));
        }
