//! Observable ECMAScript conversions. Reads and coercions are interleaved:
//! a getter or @@toPrimitive may mutate the next field, replace a method,
//! throw, or carry a stronger label than the object holding it.

use super::*;
use temporal_rs::{
    MonthCode, UtcOffset,
    fields::{CalendarFields, DateTimeFields, ZonedDateTimeFields},
    partial::{PartialDate, PartialDateTime, PartialTime, PartialYearMonth, PartialZonedDateTime},
};

fn narrow<T: TryFrom<i128>>(n: i128) -> ResultOf<T> {
    T::try_from(n).map_err(|_| range("Temporal field out of range"))
}

pub(super) fn span_fields(d: &Span) -> [i128; 10] {
    [
        d.years().into(),
        d.months().into(),
        d.weeks().into(),
        d.days().into(),
        d.hours().into(),
        d.minutes().into(),
        d.seconds().into(),
        d.milliseconds().into(),
        d.microseconds(),
        d.nanoseconds(),
    ]
}

fn duration([y, mo, w, d, h, m, s, ms, us, ns]: [i128; 10]) -> ResultOf<Span> {
    Ok(Span::new(
        narrow(y)?,
        narrow(mo)?,
        narrow(w)?,
        narrow(d)?,
        narrow(h)?,
        narrow(m)?,
        narrow(s)?,
        narrow(ms)?,
        us,
        ns,
    )?)
}

impl InterpreterCore {
    pub(super) fn temporal_get(
        &mut self,
        module: &Ir3Module,
        input: &Value,
        key: &str,
    ) -> ResultOf<Value> {
        self.json_charge_work()?;
        let result = self.get_v(module, input, &RuntimePropertyKey::String(key.into()))?;
        self.observe_scoped_callback_result()?;
        Ok(result)
    }

    fn temporal_number(
        &mut self,
        module: &Ir3Module,
        input: Value,
        integral: bool,
    ) -> ResultOf<i128> {
        let number = self.conversion_to_number(Some(module), input, false)?;
        if !number.is_finite() || (integral && number.fract() != 0.0) {
            return Err(range("expected a finite Temporal integer"));
        }
        // Every supported field bound is strictly inside i128. A larger
        // finite Number saturates here and is rejected (or constrained)
        // after the remaining observable conversions, just like any other
        // out-of-range value.
        Ok(number as i128)
    }

    pub(super) fn temporal_text(&mut self, text: &JsString) -> ResultOf<()> {
        self.check_string_limit(text.len())?;
        self.check_temporary_memory_budget((text.len() as u64).saturating_mul(3))?;
        for _ in 0..text.len().div_ceil(64) {
            self.json_charge_work()?;
        }
        Ok(())
    }

    pub(super) fn temporal_string(&mut self, module: &Ir3Module, value: Value) -> ResultOf<String> {
        let text = self.conversion_to_string(Some(module), value)?;
        self.temporal_text(&text)?;
        Ok(text.to_string())
    }

    /// Month codes and offsets use ToPrimitive with the string hint, then
    /// require an actual string. Era names and option values use ToString.
    fn temporal_string_field<T>(
        &mut self,
        module: &Ir3Module,
        value: Value,
        parse: impl FnOnce(&[u8]) -> Result<T, TemporalError>,
    ) -> ResultOf<T> {
        let primitive = self.coerce_runtime_primitive(Some(module), value, true)?;
        self.conversion_observe_hooks()?;
        let Value::Str(text) = primitive else {
            return Err(type_error("Temporal string field", primitive.type_name()));
        };
        self.temporal_text(&text)?;
        let input = text
            .as_str()
            .ok_or_else(|| range("invalid Temporal string field"))?;
        Ok(parse(input.as_bytes())?)
    }

    pub(super) fn temporal_nanoseconds(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> ResultOf<i128> {
        let primitive = self.object_to_number_primitive(Some(module), value)?;
        self.conversion_observe_hooks()?;
        if let Value::Str(text) = &primitive {
            self.temporal_text(text)?;
        }
        let Value::BigInt(digits) = self.coerce_to_bigint(primitive)? else {
            return Err(type_error("BigInt", "invalid Temporal nanoseconds"));
        };
        digits
            .parse()
            .map_err(|_| range("epoch nanoseconds out of range"))
    }

    pub(super) fn temporal_milliseconds(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> ResultOf<Instant> {
        let millis = self.temporal_number(module, value, true)?;
        Ok(Instant::from_epoch_milliseconds(narrow(millis)?)?)
    }

    pub(super) fn temporal_zone(&mut self, input: &Value) -> ResultOf<TimeZone> {
        if let Some(TV::ZonedDateTime(zdt)) = self.temporal_slot(input)? {
            return Ok(*zdt.time_zone());
        }
        let Value::Str(text) = input else {
            return Err(type_error(
                "a time zone string or Temporal.ZonedDateTime",
                input.type_name(),
            ));
        };
        self.temporal_text(text)?;
        Ok(TimeZone::try_from_str(&text.to_string())?)
    }

    pub(super) fn temporal_calendar(&mut self, value: &Value) -> ResultOf<Calendar> {
        if let Some(slot) = self.temporal_slot(value)?
            && let Some(calendar) = slot.calendar()
        {
            return Ok(calendar.clone());
        }
        let Value::Str(text) = value else {
            return Err(type_error(
                "a calendar string or Temporal calendar holder",
                value.type_name(),
            ));
        };
        self.temporal_text(text)?;
        Ok(text.to_string().parse::<Calendar>()?)
    }

    fn temporal_ctor_calendar(&mut self, value: Value) -> ResultOf<Calendar> {
        match value {
            Value::Undefined => Ok(Calendar::ISO),
            Value::Str(text) => {
                self.temporal_text(&text)?;
                Ok(Calendar::try_from_utf8(text.to_string().as_bytes())?)
            }
            _ => Err(type_error("a calendar identifier", value.type_name())),
        }
    }

    fn temporal_ctor_number(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        index: u32,
        default: Option<i128>,
    ) -> ResultOf<i128> {
        let value = self.temporal_arg(args, index)?;
        if matches!(value, Value::Undefined)
            && let Some(n) = default
        {
            return Ok(n);
        }
        self.temporal_number(module, value, false)
    }

    /// Convert arguments before reading new.target.prototype. A hostile
    /// prototype getter must not observe a constructor whose arguments fail.
    pub(in super::super) fn prepare_temporal_constructor(
        &mut self,
        module: &Ir3Module,
        name: &str,
        args: RegRange,
    ) -> ResultOf<TV> {
        self.json_charge_work()?;
        let arg = |core: &mut Self, i| core.temporal_ctor_number(module, args, i, None);
        let calendar =
            |core: &mut Self, i| core.temporal_ctor_calendar(core.temporal_arg(args, i)?);
        match name {
            "Instant" => Ok(TV::Instant(Instant::try_new(
                self.temporal_nanoseconds(module, self.temporal_arg(args, 0)?)?,
            )?)),
            "Duration" => {
                let mut values = [0; 10];
                for (i, field) in values.iter_mut().enumerate() {
                    let value = self.temporal_arg(args, i as u32)?;
                    if !matches!(value, Value::Undefined) {
                        *field = self.temporal_number(module, value, true)?;
                    }
                }
                Ok(TV::Duration(duration(values)?))
            }
            "PlainDate" => {
                let (y, m, d, c) = (
                    arg(self, 0)?,
                    arg(self, 1)?,
                    arg(self, 2)?,
                    calendar(self, 3)?,
                );
                Ok(TV::PlainDate(PlainDate::try_new(
                    narrow(y)?,
                    narrow(m)?,
                    narrow(d)?,
                    c,
                )?))
            }
            "PlainTime" | "PlainDateTime" => {
                let date = if name == "PlainDateTime" {
                    Some((arg(self, 0)?, arg(self, 1)?, arg(self, 2)?))
                } else {
                    None
                };
                let start = if date.is_some() { 3 } else { 0 };
                let mut time = [0; 6];
                for (i, field) in time.iter_mut().enumerate() {
                    *field = self.temporal_ctor_number(module, args, start + i as u32, Some(0))?;
                }
                let [h, m, s, ms, us, ns] = time;
                if let Some((y, mo, d)) = date {
                    let c = calendar(self, 9)?;
                    Ok(TV::PlainDateTime(PlainDateTime::try_new(
                        narrow(y)?,
                        narrow(mo)?,
                        narrow(d)?,
                        narrow(h)?,
                        narrow(m)?,
                        narrow(s)?,
                        narrow(ms)?,
                        narrow(us)?,
                        narrow(ns)?,
                        c,
                    )?))
                } else {
                    Ok(TV::PlainTime(PlainTime::try_new(
                        narrow(h)?,
                        narrow(m)?,
                        narrow(s)?,
                        narrow(ms)?,
                        narrow(us)?,
                        narrow(ns)?,
                    )?))
                }
            }
            "PlainYearMonth" => {
                let (y, m, c) = (arg(self, 0)?, arg(self, 1)?, calendar(self, 2)?);
                let d = self.temporal_ctor_number(module, args, 3, Some(1))?;
                Ok(TV::PlainYearMonth(PlainYearMonth::try_new(
                    narrow(y)?,
                    narrow(m)?,
                    Some(narrow(d)?),
                    c,
                )?))
            }
            "PlainMonthDay" => {
                let (m, d, c) = (arg(self, 0)?, arg(self, 1)?, calendar(self, 2)?);
                let y = self.temporal_ctor_number(module, args, 3, Some(1972))?;
                Ok(TV::PlainMonthDay(PlainMonthDay::new_with_overflow(
                    narrow(m)?,
                    narrow(d)?,
                    c,
                    Overflow::Reject,
                    Some(narrow(y)?),
                )?))
            }
            "ZonedDateTime" => {
                let ns = self.temporal_nanoseconds(module, self.temporal_arg(args, 0)?)?;
                let _ = Instant::try_new(ns)?;
                let zone = self.temporal_arg(args, 1)?;
                let Value::Str(name) = zone else {
                    return Err(type_error("a time zone identifier", zone.type_name()));
                };
                self.temporal_text(&name)?;
                let zone = TimeZone::try_from_identifier_str(&name.to_string())?;
                Ok(TV::ZonedDateTime(ZonedDateTime::try_new(
                    ns,
                    zone,
                    calendar(self, 2)?,
                )?))
            }
            _ => Err(type_error("a Temporal constructor", name)),
        }
    }
}

// Duration property iteration is alphabetical, independent of constructor
// order and of the order in which the user created the properties.
const DURATION_KEYS: [(&str, usize); 10] = [
    ("days", 3),
    ("hours", 4),
    ("microseconds", 8),
    ("milliseconds", 7),
    ("minutes", 5),
    ("months", 1),
    ("nanoseconds", 9),
    ("seconds", 6),
    ("weeks", 2),
    ("years", 0),
];

impl InterpreterCore {
    pub(super) fn temporal_duration(
        &mut self,
        module: &Ir3Module,
        input: &Value,
        base: Option<&Span>,
    ) -> ResultOf<Span> {
        if base.is_none() {
            if let Some(TV::Duration(value)) = self.temporal_slot(input)? {
                return Ok(value);
            }
            if let Value::Str(text) = input {
                self.temporal_text(text)?;
                return Ok(Span::from_utf8(text.to_string().as_bytes())?);
            }
        }
        if !input.is_object_like() {
            return Err(type_error("duration properties", input.type_name()));
        }
        let mut values = base.map_or([0; 10], span_fields);
        let mut read = false;
        for (key, index) in DURATION_KEYS {
            let value = self.temporal_get(module, input, key)?;
            if !matches!(value, Value::Undefined) {
                read = true;
                values[index] = self.temporal_number(module, value, true)?;
            }
        }
        if !read {
            return Err(type_error(
                "at least one duration field",
                "empty property bag",
            ));
        }
        duration(values)
    }
}

#[derive(Default)]
struct Fields {
    date: CalendarFields,
    time: PartialTime,
    negative_time: bool,
    offset: Option<UtcOffset>,
    zone: Option<TimeZone>,
}

impl Fields {
    fn check(&self, overflow: Overflow) -> ResultOf<()> {
        if self.negative_time && overflow == Overflow::Reject {
            return Err(range("negative time component"));
        }
        Ok(())
    }

    fn zoned(self) -> ZonedDateTimeFields {
        ZonedDateTimeFields {
            calendar_fields: self.date,
            time: self.time,
            offset: self.offset,
        }
    }
    fn datetime(self) -> DateTimeFields {
        DateTimeFields {
            calendar_fields: self.date,
            time: self.time,
        }
    }
}

impl InterpreterCore {
    fn temporal_field_calendar(&mut self, module: &Ir3Module, input: &Value) -> ResultOf<Calendar> {
        if let Some(slot) = self.temporal_slot(input)?
            && let Some(calendar) = slot.calendar()
        {
            return Ok(calendar.clone());
        }
        let calendar = self.temporal_get(module, input, "calendar")?;
        if matches!(calendar, Value::Undefined) {
            Ok(Calendar::ISO)
        } else {
            self.temporal_calendar(&calendar)
        }
    }

    fn temporal_positive_field(&mut self, module: &Ir3Module, value: Value) -> ResultOf<u8> {
        let n = self.temporal_number(module, value, false)?;
        if n <= 0 {
            return Err(range("month and day must be positive"));
        }
        Ok(n.min(255) as u8)
    }

    // PrepareCalendarFields and ToTemporalTimeRecord use a specified,
    // lexicographic access order. Do not iterate the object's own keys:
    // inherited accessors and undefined properties are observable too.
    fn temporal_fields(
        &mut self,
        module: &Ir3Module,
        input: &Value,
        kind: &str,
        calendar: &Calendar,
    ) -> ResultOf<Fields> {
        let date = kind != "PlainTime";
        let time = matches!(
            kind,
            "PlainTime" | "PlainDateTime" | "ZonedDateTime" | "ZonedFields" | "RelativeTo"
        );
        let zone = matches!(kind, "ZonedDateTime" | "RelativeTo");
        let mut fields = Fields::default();
        for key in [
            "day",
            "era",
            "eraYear",
            "hour",
            "microsecond",
            "millisecond",
            "minute",
            "month",
            "monthCode",
            "nanosecond",
            "offset",
            "second",
            "timeZone",
            "year",
        ] {
            let read = match key {
                "day" => date && !matches!(kind, "PlainYearMonth" | "Year"),
                "month" | "monthCode" => date && !matches!(kind, "Day" | "Year"),
                "year" => date && kind != "Day",
                "era" | "eraYear" => {
                    date && kind != "Day"
                        && !matches!(calendar.identifier(), "iso8601" | "chinese" | "dangi")
                }
                "offset" => zone || kind == "ZonedFields",
                "timeZone" => zone,
                _ => time,
            };
            if !read {
                continue;
            }
            let value = self.temporal_get(module, input, key)?;
            if matches!(value, Value::Undefined) {
                if key == "timeZone" && kind == "ZonedDateTime" {
                    return Err(type_error("timeZone", "undefined"));
                }
                continue;
            }
            match key {
                "day" => fields.date.day = Some(self.temporal_positive_field(module, value)?),
                "month" => fields.date.month = Some(self.temporal_positive_field(module, value)?),
                "monthCode" => {
                    fields.date.month_code =
                        Some(self.temporal_string_field(module, value, MonthCode::try_from_utf8)?)
                }
                "year" => {
                    fields.date.year = Some(narrow(self.temporal_number(module, value, false)?)?)
                }
                "era" => {
                    fields.date.era = Some(
                        self.temporal_string(module, value)?
                            .parse()
                            .map_err(|_| range("invalid calendar era"))?,
                    )
                }
                "eraYear" => {
                    fields.date.era_year =
                        Some(narrow(self.temporal_number(module, value, false)?)?)
                }
                "offset" => {
                    fields.offset =
                        Some(self.temporal_string_field(module, value, UtcOffset::from_utf8)?)
                }
                "timeZone" => fields.zone = Some(self.temporal_zone(&value)?),
                _ => {
                    let n = self.temporal_number(module, value, false)?;
                    // Keep the sign until the options have been read. Negative
                    // fields constrain to zero, while overflow: reject throws.
                    fields.negative_time |= n < 0;
                    let small = n.clamp(0, 255) as u8;
                    let sub = n.clamp(0, 65535) as u16;
                    match key {
                        "hour" => fields.time.hour = Some(small),
                        "minute" => fields.time.minute = Some(small),
                        "second" => fields.time.second = Some(small),
                        "millisecond" => fields.time.millisecond = Some(sub),
                        "microsecond" => fields.time.microsecond = Some(sub),
                        "nanosecond" => fields.time.nanosecond = Some(sub),
                        _ => return Err(type_error("a time field", key)),
                    }
                }
            }
        }
        Ok(fields)
    }

    pub(super) fn temporal_reference_date(
        &mut self,
        module: &Ir3Module,
        value: &TV,
        input: &Value,
    ) -> ResultOf<PlainDate> {
        if !input.is_object_like() {
            return Err(type_error("a calendar field bag", input.type_name()));
        }
        match value {
            TV::PlainMonthDay(d) => {
                let year = self
                    .temporal_fields(module, input, "Year", d.calendar())?
                    .date;
                Ok(d.to_plain_date(Some(year))?)
            }
            TV::PlainYearMonth(d) => {
                let day = self
                    .temporal_fields(module, input, "Day", d.calendar())?
                    .date;
                Ok(d.to_plain_date(Some(day))?)
            }
            _ => Err(type_error(
                "a Temporal year-month or month-day",
                value.class(),
            )),
        }
    }

    pub(super) fn temporal_with(
        &mut self,
        module: &Ir3Module,
        base: &TV,
        input: &Value,
        options: &Value,
    ) -> ResultOf<TV> {
        if let TV::Duration(d) = base {
            return Ok(TV::Duration(self.temporal_duration(
                module,
                input,
                Some(d),
            )?));
        }
        if !input.is_object_like()
            || self
                .temporal_slot(input)?
                .is_some_and(|s| s.calendar().is_some() || matches!(s, TV::PlainTime(_)))
        {
            return Err(type_error(
                "a partial Temporal property bag",
                input.type_name(),
            ));
        }
        for key in ["calendar", "timeZone"] {
            if !matches!(self.temporal_get(module, input, key)?, Value::Undefined) {
                return Err(type_error("a partial Temporal property bag", key));
            }
        }
        let calendar = base.calendar().cloned().unwrap_or(Calendar::ISO);
        // timeZone was checked above. A ZonedDateTime replacement can
        // supply an offset, never a new time zone.
        let kind = if matches!(base, TV::ZonedDateTime(_)) {
            "ZonedFields"
        } else {
            base.class()
        };
        let fields = self.temporal_fields(module, input, kind, &calendar)?;
        if fields.date.is_empty() && fields.time.is_empty() && fields.offset.is_none() {
            return Err(type_error(
                "at least one relevant Temporal field",
                "empty property bag",
            ));
        }
        let (disambiguation, offset, overflow) = self.temporal_from_options(
            module,
            options,
            base.class(),
            OffsetDisambiguation::Prefer,
        )?;
        fields.check(overflow)?;
        let overflow = Some(overflow);
        Ok(match base {
            TV::PlainDate(d) => TV::PlainDate(d.with(fields.date, overflow)?),
            TV::PlainTime(t) => TV::PlainTime(t.with(fields.time, overflow)?),
            TV::PlainDateTime(d) => TV::PlainDateTime(d.with(fields.datetime(), overflow)?),
            TV::PlainYearMonth(d) => TV::PlainYearMonth(d.with(fields.date.into(), overflow)?),
            TV::PlainMonthDay(d) => TV::PlainMonthDay(d.with(fields.date, overflow)?),
            TV::ZonedDateTime(d) => TV::ZonedDateTime(d.with(
                fields.zoned(),
                Some(disambiguation),
                Some(offset),
                overflow,
            )?),
            _ => return Err(type_error("a Temporal date or time", base.class())),
        })
    }
}

impl InterpreterCore {
    fn temporal_parse(
        &mut self,
        module: &Ir3Module,
        kind: &str,
        input: &JsString,
        options: &Value,
    ) -> ResultOf<TV> {
        use temporal_rs::parsed_intermediates::{ParsedDate, ParsedDateTime, ParsedZonedDateTime};
        self.temporal_text(input)?;
        let text = input
            .as_str()
            .ok_or_else(|| range("invalid Temporal string"))?;
        let source = text.as_bytes();
        let read_options = |core: &mut Self| {
            core.temporal_from_options(module, options, kind, OffsetDisambiguation::Reject)
        };
        // Parsing and validating the source precedes observable option reads.
        // Resolving calendar fields and zone ambiguities can then use them.
        Ok(match kind {
            "PlainDate" => {
                let parsed = ParsedDate::from_utf8(source)?;
                read_options(self)?;
                TV::PlainDate(PlainDate::from_parsed(parsed)?)
            }
            "PlainDateTime" => {
                let parsed = ParsedDateTime::from_utf8(source)?;
                read_options(self)?;
                TV::PlainDateTime(PlainDateTime::from_parsed(parsed)?)
            }
            "PlainTime" => {
                let time = PlainTime::from_utf8(source)?;
                read_options(self)?;
                TV::PlainTime(time)
            }
            "PlainMonthDay" => {
                let parsed = ParsedDate::month_day_from_utf8(source)?;
                read_options(self)?;
                TV::PlainMonthDay(PlainMonthDay::from_parsed(parsed)?)
            }
            "PlainYearMonth" => {
                let parsed = ParsedDate::year_month_from_utf8(source)?;
                read_options(self)?;
                TV::PlainYearMonth(PlainYearMonth::from_parsed(parsed)?)
            }
            "ZonedDateTime" => {
                let parsed = ParsedZonedDateTime::from_utf8(source)?;
                let (disambiguation, offset, _) = read_options(self)?;
                TV::ZonedDateTime(ZonedDateTime::from_parsed(parsed, disambiguation, offset)?)
            }
            "Instant" => TV::Instant(Instant::from_utf8(source)?),
            _ => return Err(type_error("Temporal input", kind)),
        })
    }

    pub(super) fn temporal_from(
        &mut self,
        module: &Ir3Module,
        kind: &str,
        input: &Value,
        options: &Value,
    ) -> ResultOf<TV> {
        if kind == "Duration" {
            return Ok(TV::Duration(self.temporal_duration(module, input, None)?));
        }
        if let Some(slot) = self.temporal_slot(input)? {
            let value = match (&slot, kind) {
                (_, name) if name == slot.class() => Some(slot.clone()),
                (TV::ZonedDateTime(d), "Instant") => Some(TV::Instant(d.to_instant())),
                (TV::ZonedDateTime(d), "PlainTime") => Some(TV::PlainTime(d.to_plain_time())),
                (TV::ZonedDateTime(d), "PlainDate") => Some(TV::PlainDate(d.to_plain_date())),
                (TV::ZonedDateTime(d), "PlainDateTime") => {
                    Some(TV::PlainDateTime(d.to_plain_date_time()))
                }
                (TV::PlainDateTime(d), "PlainTime") => Some(TV::PlainTime(d.to_plain_time())),
                (TV::PlainDateTime(d), "PlainDate") => Some(TV::PlainDate(d.to_plain_date())),
                (TV::PlainDate(d), "PlainDateTime") => {
                    Some(TV::PlainDateTime(d.to_plain_date_time(None)?))
                }
                _ => None,
            };
            if let Some(value) = value {
                if kind != "Instant" {
                    self.temporal_from_options(
                        module,
                        options,
                        kind,
                        OffsetDisambiguation::Reject,
                    )?;
                }
                return Ok(value);
            }
        }
        if let Value::Str(text) = input {
            return self.temporal_parse(module, kind, text, options);
        }
        if !input.is_object_like() {
            return Err(type_error(
                format!("Temporal.{kind} string or object"),
                input.type_name(),
            ));
        }
        if kind == "Instant" {
            let primitive = self.coerce_runtime_primitive(Some(module), input.clone(), true)?;
            self.conversion_observe_hooks()?;
            let Value::Str(text) = primitive else {
                return Err(type_error("an instant string", primitive.type_name()));
            };
            return self.temporal_parse(module, kind, &text, options);
        }
        let calendar = if kind == "PlainTime" {
            Calendar::ISO
        } else {
            self.temporal_field_calendar(module, input)?
        };
        let fields = self.temporal_fields(module, input, kind, &calendar)?;
        if kind == "PlainTime" && fields.time.is_empty() {
            return Err(type_error("at least one time field", "empty property bag"));
        }
        let (disambiguation, offset, overflow) =
            self.temporal_from_options(module, options, kind, OffsetDisambiguation::Reject)?;
        fields.check(overflow)?;
        let overflow = Some(overflow);
        Ok(match kind {
            "PlainDate" => TV::PlainDate(PlainDate::from_partial(
                PartialDate {
                    calendar,
                    calendar_fields: fields.date,
                },
                overflow,
            )?),
            "PlainTime" => TV::PlainTime(PlainTime::from_partial(fields.time, overflow)?),
            "PlainDateTime" => TV::PlainDateTime(PlainDateTime::from_partial(
                PartialDateTime {
                    calendar,
                    fields: fields.datetime(),
                },
                overflow,
            )?),
            "PlainYearMonth" => TV::PlainYearMonth(PlainYearMonth::from_partial(
                PartialYearMonth {
                    calendar,
                    calendar_fields: fields.date.into(),
                },
                overflow,
            )?),
            "PlainMonthDay" => TV::PlainMonthDay(PlainMonthDay::from_partial(
                PartialDate {
                    calendar,
                    calendar_fields: fields.date,
                },
                overflow,
            )?),
            "ZonedDateTime" => TV::ZonedDateTime(ZonedDateTime::from_partial(
                PartialZonedDateTime {
                    calendar,
                    timezone: fields.zone,
                    fields: fields.zoned(),
                },
                overflow,
                Some(disambiguation),
                Some(offset),
            )?),
            _ => return Err(type_error("a Temporal class", kind)),
        })
    }

    pub(super) fn temporal_relative(
        &mut self,
        module: &Ir3Module,
        options: &Value,
    ) -> ResultOf<Option<RelativeTo>> {
        let input = self.temporal_option(module, options, "relativeTo")?;
        if matches!(input, Value::Undefined) {
            return Ok(None);
        }
        if let Value::Str(text) = &input {
            self.temporal_text(text)?;
            return Ok(Some(RelativeTo::try_from_str(&text.to_string())?));
        }
        if !input.is_object_like() {
            return Err(type_error(
                "a calendar date or zoned date-time",
                input.type_name(),
            ));
        }
        let relative = match self.temporal_slot(&input)? {
            Some(TV::ZonedDateTime(d)) => RelativeTo::from(d),
            Some(TV::PlainDate(d)) => RelativeTo::from(d),
            Some(TV::PlainDateTime(d)) => RelativeTo::from(d.to_plain_date()),
            _ => {
                let calendar = self.temporal_field_calendar(module, &input)?;
                let fields = self.temporal_fields(module, &input, "RelativeTo", &calendar)?;
                if fields.zone.is_some() {
                    RelativeTo::from(ZonedDateTime::from_partial(
                        PartialZonedDateTime {
                            calendar,
                            timezone: fields.zone,
                            fields: fields.zoned(),
                        },
                        Some(Overflow::Constrain),
                        Some(Disambiguation::Compatible),
                        Some(OffsetDisambiguation::Reject),
                    )?)
                } else {
                    RelativeTo::from(PlainDate::from_partial(
                        PartialDate {
                            calendar,
                            calendar_fields: fields.date,
                        },
                        Some(Overflow::Constrain),
                    )?)
                }
            }
        };
        Ok(Some(relative))
    }

    pub(super) fn temporal_optional_time(
        &mut self,
        module: &Ir3Module,
        input: &Value,
    ) -> ResultOf<Option<PlainTime>> {
        if matches!(input, Value::Undefined) {
            return Ok(None);
        }
        let TV::PlainTime(t) = self.temporal_from(module, "PlainTime", input, &Value::Undefined)?
        else {
            return Err(type_error("Temporal.PlainTime", input.type_name()));
        };
        Ok(Some(t))
    }
}
