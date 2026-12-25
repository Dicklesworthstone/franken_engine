//! Operations on validated Temporal internal slots. Calendar and time-zone
//! calculations go through the same provider for constructors, arithmetic,
//! comparison and formatting. No conversion passes through a JS Date.

use super::*;
use std::cmp::Ordering;

fn epoch_nanos(i: &Instant) -> Value {
    Value::BigInt(i.as_i128().to_string().into())
}

fn comparison(order: Ordering) -> Value {
    Value::Int(match order {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    })
}

fn not_member(class: &str, key: &str) -> InterpreterError {
    type_error(format!("a Temporal.{class} member"), key)
}

fn date_getter(d: &PlainDate, key: &str) -> ResultOf<Value> {
    Ok(match key {
        "year" => Value::Int(d.year().into()),
        "era" => d.era().map_or(Value::Undefined, |s| Value::str(s.as_str())),
        "eraYear" => d
            .era_year()
            .map_or(Value::Undefined, |n| Value::Int(n.into())),
        "month" => Value::Int(d.month().into()),
        "monthCode" => Value::str(d.month_code().as_str()),
        "day" => Value::Int(d.day().into()),
        "dayOfWeek" => Value::Int(d.day_of_week().into()),
        "dayOfYear" => Value::Int(d.day_of_year().into()),
        "weekOfYear" => d
            .week_of_year()
            .map_or(Value::Undefined, |n| Value::Int(n.into())),
        "yearOfWeek" => d
            .year_of_week()
            .map_or(Value::Undefined, |n| Value::Int(n.into())),
        "daysInWeek" => Value::Int(d.days_in_week().into()),
        "daysInMonth" => Value::Int(d.days_in_month().into()),
        "daysInYear" => Value::Int(d.days_in_year().into()),
        "monthsInYear" => Value::Int(d.months_in_year().into()),
        "inLeapYear" => Value::Bool(d.in_leap_year()),
        _ => return Err(not_member("PlainDate", key)),
    })
}

fn time_getter(t: &PlainTime, key: &str) -> Option<Value> {
    Some(Value::Int(match key {
        "hour" => t.hour().into(),
        "minute" => t.minute().into(),
        "second" => t.second().into(),
        "millisecond" => t.millisecond().into(),
        "microsecond" => t.microsecond().into(),
        "nanosecond" => t.nanosecond().into(),
        _ => return None,
    }))
}

impl TemporalValue {
    pub(super) fn getter(&self, key: &str) -> ResultOf<Value> {
        if key == "calendarId"
            && let Some(calendar) = self.calendar()
        {
            return Ok(Value::str(calendar.identifier()));
        }
        let missing = || not_member(self.class(), key);
        Ok(match self {
            TV::PlainDate(d) => date_getter(d, key)?,
            TV::PlainTime(t) => time_getter(t, key).ok_or_else(missing)?,
            TV::PlainDateTime(d) => match time_getter(&d.to_plain_time(), key) {
                Some(v) => v,
                None => date_getter(&d.to_plain_date(), key)?,
            },
            TV::PlainMonthDay(d) => match key {
                "day" => Value::Int(d.day().into()),
                "monthCode" => Value::str(d.month_code().as_str()),
                _ => return Err(missing()),
            },
            TV::PlainYearMonth(d) => match key {
                "year" => Value::Int(d.year().into()),
                "era" => d.era().map_or(Value::Undefined, |s| Value::str(s.as_str())),
                "eraYear" => d
                    .era_year()
                    .map_or(Value::Undefined, |n| Value::Int(n.into())),
                "month" => Value::Int(d.month().into()),
                "monthCode" => Value::str(d.month_code().as_str()),
                "daysInMonth" => Value::Int(d.days_in_month().into()),
                "daysInYear" => Value::Int(d.days_in_year().into()),
                "monthsInYear" => Value::Int(d.months_in_year().into()),
                "inLeapYear" => Value::Bool(d.in_leap_year()),
                _ => return Err(missing()),
            },
            TV::Instant(i) => match key {
                "epochNanoseconds" => epoch_nanos(i),
                "epochMilliseconds" => Value::Int(i.epoch_milliseconds()),
                _ => return Err(missing()),
            },
            TV::ZonedDateTime(d) => match key {
                "timeZoneId" => Value::str(d.time_zone().identifier()?),
                "epochNanoseconds" => epoch_nanos(&d.to_instant()),
                "epochMilliseconds" => Value::Int(d.epoch_milliseconds()),
                "hoursInDay" => js_number_to_value(d.hours_in_day()?),
                "offset" => Value::str(d.offset()),
                "offsetNanoseconds" => Value::Int(d.offset_nanoseconds()),
                _ => match time_getter(&d.to_plain_time(), key) {
                    Some(v) => v,
                    None => date_getter(&d.to_plain_date(), key)?,
                },
            },
            TV::Duration(d) => match key {
                "years" => Value::Int(d.years()),
                "months" => Value::Int(d.months()),
                "weeks" => Value::Int(d.weeks()),
                "days" => Value::Int(d.days()),
                "hours" => Value::Int(d.hours()),
                "minutes" => Value::Int(d.minutes()),
                "seconds" => Value::Int(d.seconds()),
                "milliseconds" => js_number_to_value(d.milliseconds() as f64),
                "microseconds" => js_number_to_value(d.microseconds() as f64),
                "nanoseconds" => js_number_to_value(d.nanoseconds() as f64),
                "sign" => Value::Int(d.sign() as i64),
                "blank" => Value::Bool(d.is_zero()),
                _ => return Err(missing()),
            },
        })
    }

    fn add_duration(&self, duration: &Span, overflow: Overflow) -> ResultOf<Self> {
        Ok(match self {
            TV::Instant(i) => TV::Instant(i.add(duration)?),
            TV::PlainDate(d) => TV::PlainDate(d.add(duration, Some(overflow))?),
            TV::PlainTime(t) => TV::PlainTime(t.add(duration)?),
            TV::PlainDateTime(d) => TV::PlainDateTime(d.add(duration, Some(overflow))?),
            TV::ZonedDateTime(d) => TV::ZonedDateTime(d.add(duration, Some(overflow))?),
            TV::PlainYearMonth(d) => TV::PlainYearMonth(d.add(duration, overflow)?),
            TV::Duration(d) => TV::Duration(d.add(duration)?),
            _ => return Err(not_member(self.class(), "add")),
        })
    }

    fn difference(&self, other: &TV, since: bool, settings: DifferenceSettings) -> ResultOf<Span> {
        // Since reverses rounding as well as sign. Reversing the operands
        // changes the calendar reference point for months and DST boundaries.
        macro_rules! diff {
            ($a:expr,$b:expr) => {
                if since {
                    $a.since($b, settings)?
                } else {
                    $a.until($b, settings)?
                }
            };
        }
        Ok(match (self, other) {
            (TV::Instant(a), TV::Instant(b)) => diff!(a, b),
            (TV::PlainTime(a), TV::PlainTime(b)) => diff!(a, b),
            (TV::PlainDate(a), TV::PlainDate(b)) => diff!(a, b),
            (TV::PlainDateTime(a), TV::PlainDateTime(b)) => diff!(a, b),
            (TV::PlainYearMonth(a), TV::PlainYearMonth(b)) => diff!(a, b),
            (TV::ZonedDateTime(a), TV::ZonedDateTime(b)) => diff!(a, b),
            _ => return Err(not_member(self.class(), "difference")),
        })
    }
}

impl InterpreterCore {
    pub(super) fn temporal_static(
        &mut self,
        module: &Ir3Module,
        owner: &str,
        key: &str,
        args: RegRange,
    ) -> ResultOf<Value> {
        let input = self.temporal_arg(args, 0)?;
        let second = self.temporal_arg(args, 1)?;
        let slot = match (owner, key) {
            (_, "from") => self.temporal_from(module, owner, &input, &second)?,
            ("Instant", "fromEpochMilliseconds") => {
                TV::Instant(self.temporal_milliseconds(module, input)?)
            }
            ("Instant", "fromEpochNanoseconds") => {
                TV::Instant(Instant::try_new(self.temporal_nanoseconds(module, input)?)?)
            }
            (_, "compare") => {
                let a = self.temporal_from(module, owner, &input, &Value::Undefined)?;
                let b = self.temporal_from(module, owner, &second, &Value::Undefined)?;
                let order = match (&a, &b) {
                    (TV::PlainDate(a), TV::PlainDate(b)) => a.compare_iso(b),
                    (TV::PlainTime(a), TV::PlainTime(b)) => a.cmp(b),
                    (TV::PlainDateTime(a), TV::PlainDateTime(b)) => a.compare_iso(b),
                    (TV::PlainYearMonth(a), TV::PlainYearMonth(b)) => a.compare_iso(b),
                    (TV::ZonedDateTime(a), TV::ZonedDateTime(b)) => a.compare_instant(b),
                    (TV::Instant(a), TV::Instant(b)) => a.cmp(b),
                    (TV::Duration(a), TV::Duration(b)) => {
                        let options = self.temporal_arg(args, 2)?;
                        let relative = self.temporal_relative(module, &options)?;
                        a.compare(b, relative)?
                    }
                    _ => return Err(not_member(owner, key)),
                };
                return Ok(comparison(order));
            }
            _ => return Err(not_member(owner, key)),
        };
        self.temporal_wrap(slot)
    }

    /// The date overload accepts either a zone directly or a property bag.
    /// Read and validate timeZone before observing the optional plainTime.
    fn temporal_zone_date(
        &mut self,
        module: &Ir3Module,
        date: &PlainDate,
        input: &Value,
    ) -> ResultOf<ZonedDateTime> {
        if input.is_object_like() {
            let zone = self.temporal_get(module, input, "timeZone")?;
            if !matches!(zone, Value::Undefined) {
                let zone = self.temporal_zone(&zone)?;
                let time = self.temporal_get(module, input, "plainTime")?;
                return Ok(
                    date.to_zoned_date_time(zone, self.temporal_optional_time(module, &time)?)?
                );
            }
        }
        Ok(date.to_zoned_date_time(self.temporal_zone(input)?, None)?)
    }

    pub(super) fn temporal_instance(
        &mut self,
        module: &Ir3Module,
        value: TV,
        key: &str,
        args: RegRange,
    ) -> ResultOf<Value> {
        let owner = value.class();
        let first = self.temporal_arg(args, 0)?;
        let second = self.temporal_arg(args, 1)?;
        let result = match key {
            "toString" => return self.temporal_format(module, &value, &first),
            "toJSON" => return self.temporal_format(module, &value, &Value::Undefined),
            "valueOf" => return Err(type_error("an explicit Temporal conversion", owner)),
            "toLocaleString" => return self.temporal_localize(module, &value, &first, &second),
            "equals" => {
                let other = self.temporal_from(module, owner, &first, &Value::Undefined)?;
                return Ok(Value::Bool(match (&value, &other) {
                    (TV::ZonedDateTime(a), TV::ZonedDateTime(b)) => a.equals(b)?,
                    _ => value == other,
                }));
            }
            "since" | "until" => {
                let other = self.temporal_from(module, owner, &first, &Value::Undefined)?;
                if value.calendar() != other.calendar() {
                    return Err(range("cannot compare different calendars"));
                }
                let settings = self.temporal_difference_settings(module, &second, owner)?;
                TV::Duration(value.difference(&other, key == "since", settings)?)
            }
            "add" | "subtract" => {
                let mut duration = self.temporal_duration(module, &first, None)?;
                if key == "subtract" {
                    duration = duration.negated()
                }
                let overflow = if value.calendar().is_some() {
                    self.temporal_enum::<Overflow>(module, &second, "overflow")?
                        .unwrap_or_default()
                } else {
                    Overflow::Constrain
                };
                value.add_duration(&duration, overflow)?
            }
            "with" => self.temporal_with(module, &value, &first, &second)?,
            "withCalendar" => {
                let calendar = self.temporal_calendar(&first)?;
                match value {
                    TV::PlainDate(d) => TV::PlainDate(d.with_calendar(calendar)),
                    TV::PlainDateTime(d) => TV::PlainDateTime(d.with_calendar(calendar)),
                    TV::ZonedDateTime(d) => TV::ZonedDateTime(d.with_calendar(calendar)),
                    _ => return Err(not_member(owner, key)),
                }
            }
            "withPlainTime" => {
                let time = self.temporal_optional_time(module, &first)?;
                match value {
                    TV::PlainDateTime(d) => TV::PlainDateTime(d.with_time(time)?),
                    TV::ZonedDateTime(d) => TV::ZonedDateTime(d.with_plain_time(time)?),
                    _ => return Err(not_member(owner, key)),
                }
            }
            "round" => {
                let (opts, relative) = self.temporal_round_options(module, &first, owner)?;
                match value {
                    TV::Instant(i) => TV::Instant(i.round(opts)?),
                    TV::Duration(d) => TV::Duration(d.round(opts, relative)?),
                    TV::PlainTime(t) => TV::PlainTime(t.round(opts)?),
                    TV::PlainDateTime(d) => TV::PlainDateTime(d.round(opts)?),
                    TV::ZonedDateTime(d) => TV::ZonedDateTime(d.round(opts)?),
                    _ => return Err(not_member(owner, key)),
                }
            }
            _ => match (&value, key) {
                (TV::Duration(d), "abs") => TV::Duration(d.abs()),
                (TV::Duration(d), "negated") => TV::Duration(d.negated()),
                (TV::Duration(d), "total") => {
                    let relative = if matches!(first, Value::Str(_)) {
                        None
                    } else {
                        self.temporal_relative(module, &first)?
                    };
                    let unit = self.temporal_required_option::<Unit>(module, &first, "unit")?;
                    UnitGroup::DateTime.validate_unit(Some(unit), None)?;
                    return Ok(js_number_to_value(d.total(unit, relative)?.as_inner()));
                }
                (TV::Instant(i), "toZonedDateTimeISO") => {
                    TV::ZonedDateTime(i.to_zoned_date_time_iso(self.temporal_zone(&first)?)?)
                }
                (TV::PlainYearMonth(_) | TV::PlainMonthDay(_), "toPlainDate") => {
                    TV::PlainDate(self.temporal_reference_date(module, &value, &first)?)
                }
                (TV::PlainDate(d), "toPlainYearMonth") => {
                    TV::PlainYearMonth(d.to_plain_year_month()?)
                }
                (TV::PlainDate(d), "toPlainMonthDay") => TV::PlainMonthDay(d.to_plain_month_day()?),
                (TV::PlainDate(d), "toPlainDateTime") => TV::PlainDateTime(
                    d.to_plain_date_time(self.temporal_optional_time(module, &first)?)?,
                ),
                (TV::PlainDate(d), "toZonedDateTime") => {
                    TV::ZonedDateTime(self.temporal_zone_date(module, d, &first)?)
                }
                (TV::PlainDateTime(d), "toPlainDate") => TV::PlainDate(d.to_plain_date()),
                (TV::PlainDateTime(d), "toPlainTime") => TV::PlainTime(d.to_plain_time()),
                (TV::PlainDateTime(d), "toZonedDateTime") => {
                    let zone = self.temporal_zone(&first)?;
                    let disambiguation = self
                        .temporal_enum::<Disambiguation>(module, &second, "disambiguation")?
                        .unwrap_or_default();
                    TV::ZonedDateTime(d.to_zoned_date_time(zone, disambiguation)?)
                }
                (TV::ZonedDateTime(d), "withTimeZone") => {
                    TV::ZonedDateTime(d.with_timezone(self.temporal_zone(&first)?)?)
                }
                (TV::ZonedDateTime(d), "toPlainDate") => TV::PlainDate(d.to_plain_date()),
                (TV::ZonedDateTime(d), "toPlainTime") => TV::PlainTime(d.to_plain_time()),
                (TV::ZonedDateTime(d), "toPlainDateTime") => {
                    TV::PlainDateTime(d.to_plain_date_time())
                }
                (TV::ZonedDateTime(d), "toInstant") => TV::Instant(d.to_instant()),
                (TV::ZonedDateTime(d), "startOfDay") => TV::ZonedDateTime(d.start_of_day()?),
                (TV::ZonedDateTime(d), "getTimeZoneTransition") => {
                    let direction = self
                        .temporal_required_option::<temporal_rs::provider::TransitionDirection>(
                            module,
                            &first,
                            "direction",
                        )?;
                    let Some(transition) = d.get_time_zone_transition(direction)? else {
                        return Ok(Value::Null);
                    };
                    TV::ZonedDateTime(transition)
                }
                _ => return Err(not_member(owner, key)),
            },
        };
        self.temporal_wrap(result)
    }
}

impl InterpreterCore {
    fn temporal_localize(
        &mut self,
        module: &Ir3Module,
        value: &TV,
        locales: &Value,
        options: &Value,
    ) -> ResultOf<Value> {
        use intl::DateOptionsFor as Format;
        // Civil fields are formatted as if they were UTC. Floor before
        // converting to f64 so an instant one nanosecond before midnight
        // remains on the preceding day.
        let millis = |n: i128| n.div_euclid(1_000_000) as f64;
        let mut shown_in = intl::ShownIn::Nowhere;
        let (mode, time) = match value {
            TV::PlainDate(d) => (Format::DateString, millis(d.epoch_ns_for_utc().as_i128())),
            TV::PlainTime(t) => (Format::TimeString, millis(t.epoch_ns_for_utc().as_i128())),
            TV::PlainDateTime(dt) => (Format::String, millis(dt.epoch_ns_for_utc().as_i128())),
            TV::Instant(i) => {
                shown_in = intl::ShownIn::Asked;
                (Format::String, i.epoch_milliseconds() as f64)
            }
            TV::ZonedDateTime(z) => {
                shown_in = time_zones::Zone::from_rules(*z.time_zone())
                    .map(intl::ShownIn::Own)
                    .ok_or_else(|| range("unknown time zone"))?;
                (Format::ZonedDateTime, z.epoch_milliseconds() as f64)
            }
            TV::PlainMonthDay(_) | TV::PlainYearMonth(_) => {
                let requested = self.intl_locale_list(module, locales)?;
                let input = self.temporal_option(module, options, "calendar")?;
                let calendar = if matches!(input, Value::Undefined) {
                    let iso = requested
                        .first()
                        .is_some_and(|locale| locale.contains("-ca-iso8601"));
                    (if iso { "iso8601" } else { "gregory" }).to_owned()
                } else {
                    self.temporal_string(module, input)?.to_ascii_lowercase()
                };
                if value
                    .calendar()
                    .is_none_or(|cal| cal.identifier() != calendar.as_str())
                {
                    return Err(range("mismatched calendars"));
                }
                if calendar != "iso8601" {
                    return Err(Self::intl_refusal(
                        "DateTimeFormat",
                        format!("partial date in {calendar}"),
                    ));
                }
                return self.temporal_format(module, value, &Value::Undefined);
            }
            TV::Duration(d) => return self.temporal_localize_duration(module, d, locales, options),
        };
        if let Some(calendar) = value.calendar()
            && !matches!(calendar.identifier(), "iso8601" | "gregory")
        {
            return Err(range("mismatched calendars"));
        }
        self.date_to_locale_with_options(module, mode, time, locales, options, shown_in)
    }

    fn temporal_localize_duration(
        &mut self,
        module: &Ir3Module,
        duration: &Span,
        locales: &Value,
        options: &Value,
    ) -> ResultOf<Value> {
        let requested = self.intl_locale_list(module, locales)?;
        if let Some(locale) = requested.first()
            && !matches!(locale.split('-').next(), Some("en"))
        {
            return Err(Self::intl_refusal("DurationFormat", locale.clone()));
        }
        if matches!(options, Value::Null) {
            return Err(type_error("duration options", "null"));
        }
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            "DurationFormat",
        )?;
        self.intl_string_option(
            module,
            options,
            "numberingSystem",
            &["latn"],
            "DurationFormat",
        )?;
        let style = self.intl_string_option(
            module,
            options,
            "style",
            &["long", "short", "narrow", "digital"],
            "DurationFormat",
        )?;
        let text = english_duration(duration, style.as_deref().unwrap_or("short"));
        self.check_string_limit(text.len())?;
        Ok(Value::str(text))
    }
}

/// English unit and digital layouts for the bounded locale provider. Only
/// the first field carries a sign, including -0 hours in a negative clock.
fn english_duration(duration: &Span, style: &str) -> String {
    const LONG: [&str; 10] = [
        "year",
        "month",
        "week",
        "day",
        "hour",
        "minute",
        "second",
        "millisecond",
        "microsecond",
        "nanosecond",
    ];
    const SHORT: [&str; 10] = [
        "yr", "mth", "wk", "day", "hr", "min", "sec", "ms", "μs", "ns",
    ];
    const NARROW: [&str; 10] = ["y", "m", "w", "d", "h", "m", "s", "ms", "μs", "ns"];
    let fields = conversion::span_fields(duration);
    let digital = style == "digital";
    let narrow = style == "narrow";
    let mut parts = Vec::new();
    for (index, value) in fields.iter().take(if digital { 4 } else { 10 }).enumerate() {
        if *value == 0 {
            continue;
        }
        let digits = value.unsigned_abs().to_string();
        let mut part = String::new();
        for (i, c) in digits.char_indices() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                part.push(',')
            }
            part.push(c);
        }
        if narrow {
            part.push_str(NARROW[index]);
        } else {
            part.push(' ');
            part.push_str(if style == "long" {
                LONG[index]
            } else {
                SHORT[index]
            });
            if (index < 4 || style == "long") && value.unsigned_abs() != 1 {
                part.push('s')
            }
        }
        parts.push(part);
    }
    if digital {
        let ns = fields[6].unsigned_abs() * 1_000_000_000
            + fields[7].unsigned_abs() * 1_000_000
            + fields[8].unsigned_abs() * 1000
            + fields[9].unsigned_abs();
        let mut clock = format!(
            "{}:{:02}:{:02}",
            fields[4].unsigned_abs(),
            fields[5].unsigned_abs(),
            ns / 1_000_000_000
        );
        let fraction = ns % 1_000_000_000;
        if fraction != 0 {
            clock.push_str(format!(".{fraction:09}").trim_end_matches('0'))
        }
        parts.push(clock);
    }
    let mut result = parts.join(if narrow { " " } else { ", " });
    if fields.iter().any(|field| *field < 0) {
        result.insert(0, '-')
    }
    result
}
