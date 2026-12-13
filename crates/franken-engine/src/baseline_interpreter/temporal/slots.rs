//! The ES internal slots contain native calendar values, never property bags,
//! JS references or textual dates awaiting a second parse. Serialize only at
//! the snapshot boundary. In particular ISO YearMonth and MonthDay carry a
//! reference day/year which normal JS stringification is allowed to omit.

use super::*;

#[derive(Clone, Debug)]
pub(in super::super) enum TemporalValue {
    Instant(Instant),
    Duration(Span),
    PlainDate(PlainDate),
    PlainTime(PlainTime),
    PlainDateTime(PlainDateTime),
    PlainYearMonth(PlainYearMonth),
    PlainMonthDay(PlainMonthDay),
    ZonedDateTime(ZonedDateTime),
}

impl TemporalValue {
    pub(super) fn class(&self) -> &'static str {
        match self {
            Self::Instant(_) => "Instant",
            Self::Duration(_) => "Duration",
            Self::PlainDate(_) => "PlainDate",
            Self::PlainTime(_) => "PlainTime",
            Self::PlainDateTime(_) => "PlainDateTime",
            Self::PlainYearMonth(_) => "PlainYearMonth",
            Self::PlainMonthDay(_) => "PlainMonthDay",
            Self::ZonedDateTime(_) => "ZonedDateTime",
        }
    }

    pub(super) fn calendar(&self) -> Option<&Calendar> {
        match self {
            Self::PlainDate(d) => Some(d.calendar()),
            Self::PlainDateTime(d) => Some(d.calendar()),
            Self::PlainYearMonth(d) => Some(d.calendar()),
            Self::PlainMonthDay(d) => Some(d.calendar()),
            Self::ZonedDateTime(d) => Some(d.calendar()),
            _ => None,
        }
    }
}

impl PartialEq for TemporalValue {
    fn eq(&self, rhs: &Self) -> bool {
        match (self, rhs) {
            (Self::Instant(a), Self::Instant(b)) => a == b,
            (Self::Duration(a), Self::Duration(b)) => a == b,
            (Self::PlainDate(a), Self::PlainDate(b)) => a == b,
            (Self::PlainTime(a), Self::PlainTime(b)) => a == b,
            (Self::PlainDateTime(a), Self::PlainDateTime(b)) => a == b,
            (Self::PlainYearMonth(a), Self::PlainYearMonth(b)) => a == b,
            (Self::PlainMonthDay(a), Self::PlainMonthDay(b)) => a == b,
            (Self::ZonedDateTime(a), Self::ZonedDateTime(b)) => {
                a.to_instant() == b.to_instant()
                    && a.time_zone() == b.time_zone()
                    && a.calendar() == b.calendar()
            }
            _ => false,
        }
    }
}

// Durations contain integers only. Instant and calendar types exclude invalid
// dates at construction. No NaN or fallible guest comparison is involved.
impl Eq for TemporalValue {}

#[derive(Serialize, Deserialize)]
enum Snapshot {
    Instant(String),
    Duration([i64; 8], String, String),
    PlainDate(String),
    PlainTime(String),
    PlainDateTime(String),
    PlainYearMonth(String),
    PlainMonthDay(String),
    ZonedDateTime {
        nanoseconds: String,
        zone: String,
        calendar: String,
    },
}

impl Serialize for TemporalValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        let snapshot = match self {
            Self::Instant(i) => Snapshot::Instant(i.as_i128().to_string()),
            Self::Duration(d) => Snapshot::Duration(
                [
                    d.years(),
                    d.months(),
                    d.weeks(),
                    d.days(),
                    d.hours(),
                    d.minutes(),
                    d.seconds(),
                    d.milliseconds(),
                ],
                d.microseconds().to_string(),
                d.nanoseconds().to_string(),
            ),
            Self::PlainTime(t) => Snapshot::PlainTime(
                t.to_ixdtf_string(Default::default())
                    .map_err(S::Error::custom)?,
            ),
            Self::PlainDate(d) => Snapshot::PlainDate(d.to_ixdtf_string(DisplayCalendar::Always)),
            Self::PlainDateTime(d) => Snapshot::PlainDateTime(
                d.to_ixdtf_string(Default::default(), DisplayCalendar::Always)
                    .map_err(S::Error::custom)?,
            ),
            Self::PlainMonthDay(d) => {
                Snapshot::PlainMonthDay(d.to_ixdtf_string(DisplayCalendar::Always))
            }
            Self::PlainYearMonth(d) => {
                Snapshot::PlainYearMonth(d.to_ixdtf_string(DisplayCalendar::Always))
            }
            Self::ZonedDateTime(d) => Snapshot::ZonedDateTime {
                nanoseconds: d.to_instant().as_i128().to_string(),
                zone: d.time_zone().identifier().map_err(S::Error::custom)?,
                calendar: d.calendar().identifier().to_string(),
            },
        };
        snapshot.serialize(serializer)
    }
}

// Parse the ISO constructor arguments themselves. Using Temporal.from here
// would normalize the reference fields (for example 1980-02-29 to 1972-02-29).
fn reference_fields<E: serde::de::Error>(s: &str) -> Result<(i32, u8, u8, Calendar), E> {
    let malformed = || E::custom("invalid Temporal reference date");
    let (date, id) = s
        .strip_suffix(']')
        .and_then(|s| s.split_once("[u-ca="))
        .ok_or_else(malformed)?;
    let (ym, d) = date.rsplit_once('-').ok_or_else(malformed)?;
    let (y, m) = ym.rsplit_once('-').ok_or_else(malformed)?;
    Ok((
        y.parse().map_err(E::custom)?,
        m.parse().map_err(E::custom)?,
        d.parse().map_err(E::custom)?,
        Calendar::try_from_utf8(id.as_bytes()).map_err(E::custom)?,
    ))
}

impl<'de> Deserialize<'de> for TemporalValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        match Snapshot::deserialize(deserializer)? {
            Snapshot::Instant(n) => {
                Instant::try_new(n.parse().map_err(D::Error::custom)?).map(Self::Instant)
            }
            Snapshot::Duration([y, mo, w, d, h, m, s, ms], us, ns) => Span::new(
                y,
                mo,
                w,
                d,
                h,
                m,
                s,
                ms,
                us.parse().map_err(D::Error::custom)?,
                ns.parse().map_err(D::Error::custom)?,
            )
            .map(Self::Duration),
            Snapshot::PlainDate(d) => PlainDate::from_utf8(d.as_bytes()).map(Self::PlainDate),
            Snapshot::PlainTime(t) => PlainTime::from_utf8(t.as_bytes()).map(Self::PlainTime),
            Snapshot::PlainDateTime(d) => {
                PlainDateTime::from_utf8(d.as_bytes()).map(Self::PlainDateTime)
            }
            Snapshot::PlainYearMonth(d) => {
                let (y, m, d, c) = reference_fields::<D::Error>(&d)?;
                PlainYearMonth::try_new(y, m, Some(d), c).map(Self::PlainYearMonth)
            }
            Snapshot::PlainMonthDay(d) => {
                let (y, m, d, c) = reference_fields::<D::Error>(&d)?;
                PlainMonthDay::new_with_overflow(m, d, c, Overflow::Reject, Some(y))
                    .map(Self::PlainMonthDay)
            }
            Snapshot::ZonedDateTime {
                nanoseconds,
                zone,
                calendar,
            } => ZonedDateTime::try_new(
                nanoseconds.parse().map_err(D::Error::custom)?,
                TimeZone::try_from_identifier_str(&zone).map_err(D::Error::custom)?,
                Calendar::try_from_utf8(calendar.as_bytes()).map_err(D::Error::custom)?,
            )
            .map(Self::ZonedDateTime),
        }
        .map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn temporal_snapshots_preserve_precision_calendar_and_reference_fields() {
        let cases = [
            TemporalValue::Instant(Instant::try_new(-8_640_000_000_000_000_000_000).unwrap()),
            TemporalValue::Duration(
                Span::new(1, 2, 0, 1, 25, 0, 0, 1, 0, 123_456_789_123_456_784).unwrap(),
            ),
            TemporalValue::PlainDate(PlainDate::from_utf8(b"2024-02-29[u-ca=hebrew]").unwrap()),
            TemporalValue::PlainDateTime(
                PlainDateTime::from_utf8(b"-000100-04-04T01:02:03.123456789").unwrap(),
            ),
            TemporalValue::PlainTime(PlainTime::from_utf8(b"23:59:59.999999999").unwrap()),
            TemporalValue::PlainMonthDay(
                PlainMonthDay::new_with_overflow(
                    2,
                    29,
                    Calendar::ISO,
                    Overflow::Reject,
                    Some(1980),
                )
                .unwrap(),
            ),
            TemporalValue::PlainYearMonth(PlainYearMonth::try_new_iso(-90, 2, Some(19)).unwrap()),
            TemporalValue::ZonedDateTime(
                ZonedDateTime::try_new_iso(
                    -1,
                    TimeZone::try_from_identifier_str("America/New_York").unwrap(),
                )
                .unwrap(),
            ),
        ];
        for value in cases {
            let serialized = serde_json::to_value(&value).unwrap();
            let recovered: TemporalValue = serde_json::from_value(serialized).unwrap();
            assert_eq!(recovered, value);
        }
        for snapshot in [
            r#"{"Instant":"8640000000000000000001"}"#,
            r#"{"PlainMonthDay":"1971-02-29[u-ca=iso8601]"}"#,
            r#"{"PlainYearMonth":"bad"}"#,
        ] {
            assert!(serde_json::from_str::<TemporalValue>(snapshot).is_err());
        }
    }
}
