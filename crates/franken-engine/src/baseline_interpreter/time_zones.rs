//! Time zones of formatted dates (ECMA-402 `timeZone` and `timeZoneName`).
//!
//! The rules are those that Temporal uses (`temporal_rs`). `time_zones.txt`
//! adds what they lack: the English names of a zone, and which of its
//! identifiers ICU reports. It was read from Node 26.15.1 for the years 1840
//! to 2037; the last period of a zone goes on after that.
//!
//! The text has three parts with an empty line between them:
//! - names, one a line;
//! - zones: `Zone period period…`. A period is `offset=name,…`, and all but the
//!   first begin with `epoch second:`. An offset counts quarter hours, or
//!   seconds with an `s`; a name is its line number. ICU has no name for an
//!   offset that is not there and prints the offset;
//! - `Reported identifier…`, for zones with several identifiers.

use temporal_rs::{Instant, TimeZone};

const DATA: &str = include_str!("time_zones.txt");

/// The values of `timeZoneName` that are formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ZoneStyle {
    Short,
    Long,
    ShortOffset,
    LongOffset,
}

impl ZoneStyle {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "short" => Some(Self::Short),
            "long" => Some(Self::Long),
            "shortOffset" => Some(Self::ShortOffset),
            "longOffset" => Some(Self::LongOffset),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Zone {
    rules: TimeZone,
    /// As `resolvedOptions().timeZone` has it.
    pub(super) name: String,
}

impl Zone {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        Self::from_rules(TimeZone::try_from_identifier_str(name).ok()?)
    }

    /// The zone whose `name` this is.
    pub(super) fn from_reported(name: String) -> Option<Self> {
        let rules = TimeZone::try_from_identifier_str(&name).ok()?;
        Some(Self { rules, name })
    }

    pub(super) fn from_rules(rules: TimeZone) -> Option<Self> {
        let name = reported(&rules.identifier().ok()?).to_string();
        Some(Self { rules, name })
    }

    /// Seconds east of UTC at `time`, in milliseconds since the epoch.
    pub(super) fn offset(&self, time: f64) -> Option<i64> {
        if self.name == "UTC" {
            return Some(0);
        }
        let instant = Instant::from_epoch_milliseconds(time as i64).ok()?;
        let zoned = instant.to_zoned_date_time_iso(self.rules).ok()?;
        Some(zoned.offset_nanoseconds() / 1_000_000_000)
    }

    /// What en-US prints for the zone at `time`, when its offset is `offset`.
    pub(super) fn label(&self, time: f64, offset: i64, style: ZoneStyle) -> String {
        let named = matches!(style, ZoneStyle::Short | ZoneStyle::Long);
        let name = match self.name.as_str() {
            _ if !named => None,
            "UTC" => Some("Coordinated Universal Time"),
            "+00:00" => Some("Greenwich Mean Time"),
            zone => english_name(zone, time, offset),
        };
        let name = match style {
            ZoneStyle::Short => name.and_then(|name| abbreviation(&self.name, name)),
            _ => name,
        };
        name.map_or_else(
            || {
                offset_text(
                    offset,
                    matches!(style, ZoneStyle::Long | ZoneStyle::LongOffset),
                )
            },
            str::to_string,
        )
    }
}

/// The identifier that ICU reports for the zone called `name`.
fn reported(name: &str) -> &str {
    DATA.rsplit_once("\n\n")
        .and_then(|(_, zones)| {
            zones
                .lines()
                .find(|line| line.split(' ').skip(1).any(|other| other == name))
        })
        .and_then(|line| line.split(' ').next())
        .unwrap_or(name)
}

/// The identifiers that ICU reports, sorted.
pub(super) fn reported_names() -> impl Iterator<Item = &'static str> {
    let zones = DATA.split("\n\n").nth(1).unwrap_or_default();
    zones.lines().filter_map(|line| line.split(' ').next())
}

fn english_name(zone: &str, time: f64, offset: i64) -> Option<&'static str> {
    let (names, rest) = DATA.split_once("\n\n")?;
    let (zones, _) = rest.split_once("\n\n")?;
    let periods = zones
        .lines()
        .find_map(|line| line.strip_prefix(zone)?.strip_prefix(' '))?;
    let second = (time / 1000.0).floor() as i64;
    let mut current = "";
    for period in periods.split(' ') {
        match period.split_once(':') {
            None => current = period,
            Some((start, period)) if start.parse::<i64>().ok()? <= second => current = period,
            Some(_) => break,
        }
    }
    let line = current.split(',').find_map(|pair| {
        let (written, line) = pair.split_once('=')?;
        let seconds = match written.strip_suffix('s') {
            Some(seconds) => seconds.parse::<i64>().ok()?,
            None => written.parse::<i64>().ok()? * 900,
        };
        (seconds == offset).then(|| line.parse::<usize>().ok())?
    })?;
    names.lines().nth(line)
}

/// en-US abbreviates the names of zones in its own regions only.
fn abbreviation(zone: &str, name: &str) -> Option<&'static str> {
    Some(match name {
        "Coordinated Universal Time" => "UTC",
        "Greenwich Mean Time" => "GMT",
        "Eastern Standard Time" => "EST",
        "Eastern Daylight Time" => "EDT",
        "Central Standard Time" => "CST",
        "Central Daylight Time" => "CDT",
        "Mountain Standard Time" => "MST",
        "Mountain Daylight Time" => "MDT",
        "Pacific Standard Time" => "PST",
        "Pacific Daylight Time" => "PDT",
        "Alaska Standard Time" => "AKST",
        "Alaska Daylight Time" => "AKDT",
        "Atlantic Standard Time" => "AST",
        "Atlantic Daylight Time" => "ADT",
        "Hawaii-Aleutian Standard Time" if zone == "Pacific/Honolulu" => "HST",
        "Hawaii-Aleutian Standard Time" => "HAST",
        "Hawaii-Aleutian Daylight Time" => "HADT",
        _ => return None,
    })
}

/// `GMT+5:30`, or `GMT+05:30` when `long`.
fn offset_text(offset: i64, long: bool) -> String {
    let sign = if offset < 0 { '-' } else { '+' };
    let all = offset.unsigned_abs();
    let (hour, minute, second) = (all / 3600, all / 60 % 60, all % 60);
    let mut text = if long {
        format!("GMT{sign}{hour:02}:{minute:02}")
    } else if minute == 0 && second == 0 {
        format!("GMT{sign}{hour}")
    } else {
        format!("GMT{sign}{hour}:{minute:02}")
    };
    if second != 0 {
        text.push_str(&format!(":{second:02}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every zone of the text exists, its periods are in order, and all but
    /// seven begin with an offset that has a name. Every name is used.
    #[test]
    fn the_names_fit_the_rules_of_their_zones() {
        let (names, rest) = DATA.split_once("\n\n").expect("names");
        let (zones, aliases) = rest.split_once("\n\n").expect("zones");
        let names: Vec<&str> = names.lines().collect();
        let mut used = vec![false; names.len()];
        assert_eq!(zones.lines().count(), 418);
        let mut unnamed = Vec::new();
        for line in zones.lines() {
            let (name, periods) = line.split_once(' ').expect("zone and periods");
            let zone = Zone::from_name(name).unwrap_or_else(|| panic!("{name} is no zone"));
            assert_eq!(zone.name, name);
            let starts: Vec<i64> = periods
                .split(' ')
                .filter_map(|period| period.split_once(':'))
                .map(|(start, _)| start.parse().expect("a second"))
                .collect();
            assert!(starts.is_sorted(), "{name}");
            for start in starts {
                let time = start as f64 * 1000.0;
                let offset = zone.offset(time).expect("offset");
                let period = periods
                    .split(' ')
                    .find_map(|period| period.strip_prefix(&format!("{start}:")))
                    .expect("this period");
                if !period.is_empty() && english_name(name, time, offset).is_none() {
                    unnamed.push((name, start));
                }
            }
            for pair in periods
                .split([' ', ':', ','])
                .filter_map(|p| p.split_once('='))
            {
                used[pair.1.parse::<usize>().expect("a line")] = true;
            }
        }
        assert!(used.iter().all(|used| *used));
        // Node prints an offset here as well, such as GMT+02:00.
        let without_name = [
            ("Africa/Windhoek", 778_640_400),
            ("America/Jujuy", 657_086_400),
            ("America/Mendoza", 655_963_200),
            ("Asia/Famagusta", 1_473_282_000),
            ("Europe/Dublin", -37_242_000),
            ("Europe/London", -37_242_000),
            ("Pacific/Galapagos", 722_930_400),
        ];
        assert_eq!(unnamed, without_name);
        for line in aliases.lines() {
            let reported = line.split(' ').next().expect("a name");
            for alias in line.split(' ') {
                let zone = Zone::from_name(alias).unwrap_or_else(|| panic!("{alias} is no zone"));
                assert_eq!(zone.name, reported, "{alias}");
            }
        }
    }

    #[test]
    fn labels_are_those_of_node() {
        // 2024-01-15T17:05:09Z and 2024-07-15T04:05:09Z, Node 26.15.1.
        let (winter, summer) = (1_705_338_309_000.0, 1_721_016_309_000.0);
        let label = |name: &str, time: f64, style| {
            let zone = Zone::from_name(name).expect("a zone");
            zone.label(time, zone.offset(time).expect("offset"), style)
        };
        use ZoneStyle::{Long, LongOffset, Short, ShortOffset};
        for (name, time, short, long, short_offset, long_offset) in [
            (
                "us/eastern",
                winter,
                "EST",
                "Eastern Standard Time",
                "GMT-5",
                "GMT-05:00",
            ),
            (
                "Europe/London",
                summer,
                "GMT+1",
                "British Summer Time",
                "GMT+1",
                "GMT+01:00",
            ),
            (
                "Asia/Kolkata",
                summer,
                "GMT+5:30",
                "India Standard Time",
                "GMT+5:30",
                "GMT+05:30",
            ),
            ("-08:00", winter, "GMT-8", "GMT-08:00", "GMT-8", "GMT-08:00"),
            (
                "EST5EDT",
                summer,
                "GMT-4",
                "GMT-04:00",
                "GMT-4",
                "GMT-04:00",
            ),
            (
                "+00:00",
                winter,
                "GMT",
                "Greenwich Mean Time",
                "GMT+0",
                "GMT+00:00",
            ),
            (
                "Zulu",
                winter,
                "UTC",
                "Coordinated Universal Time",
                "GMT+0",
                "GMT+00:00",
            ),
        ] {
            assert_eq!(label(name, time, Short), short, "{name}");
            assert_eq!(label(name, time, Long), long, "{name}");
            assert_eq!(label(name, time, ShortOffset), short_offset, "{name}");
            assert_eq!(label(name, time, LongOffset), long_offset, "{name}");
        }
        // Local mean time, before the zones had names.
        let old = -2_840_140_800_000.0;
        assert_eq!(label("America/New_York", old, Short), "GMT-4:56:02");
        for name in ["", "Nope/Zone", "+24:00", "+05:30:15", "5", "Factory"] {
            assert!(Zone::from_name(name).is_none(), "{name}");
        }
    }
}
