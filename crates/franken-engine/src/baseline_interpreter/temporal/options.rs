//! Read options at the operation that consumes them. Property reads are
//! observable (including on functions, inherited accessors and proxies).
//! The string shorthand for rounding, total and transition direction must not
//! consult String.prototype or materialize an object in the guest heap.

use super::*;
use std::str::FromStr;
use temporal_rs::parsers::Precision;

fn parse<T: FromStr>(text: &str, key: &str) -> ResultOf<T> {
    text.parse()
        .map_err(|_| range(format!("invalid Temporal {key}")))
}

impl InterpreterCore {
    pub(super) fn temporal_option(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
    ) -> ResultOf<Value> {
        if matches!(options, Value::Undefined) {
            return Ok(Value::Undefined);
        }
        if !options.is_object_like() {
            return Err(type_error("an options object", options.type_name()));
        }
        self.temporal_get(module, options, key)
    }

    pub(super) fn temporal_enum<T: FromStr>(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
    ) -> ResultOf<Option<T>> {
        let opt = self.temporal_option(module, options, key)?;
        if matches!(opt, Value::Undefined) {
            return Ok(None);
        }
        parse(&self.temporal_string(module, opt)?, key).map(Some)
    }

    pub(super) fn temporal_from_options(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        kind: &str,
        default_offset: OffsetDisambiguation,
    ) -> ResultOf<(Disambiguation, OffsetDisambiguation, Overflow)> {
        let (disambiguation, offset) = if kind == "ZonedDateTime" {
            (
                self.temporal_enum(module, options, "disambiguation")?
                    .unwrap_or_default(),
                self.temporal_enum(module, options, "offset")?
                    .unwrap_or(default_offset),
            )
        } else {
            (Disambiguation::Compatible, default_offset)
        };
        let overflow = self
            .temporal_enum(module, options, "overflow")?
            .unwrap_or_default();
        Ok((disambiguation, offset, overflow))
    }

    pub(super) fn temporal_required_option<T: FromStr>(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
    ) -> ResultOf<T> {
        if let Value::Str(text) = options {
            self.temporal_text(text)?;
            return parse(&text.to_string(), key);
        }
        if matches!(options, Value::Undefined) {
            return Err(type_error("Temporal options", "undefined"));
        }
        self.temporal_enum(module, options, key)?
            .ok_or_else(|| range(format!("missing Temporal {key}")))
    }

    fn temporal_increment(
        &mut self,
        module: &Ir3Module,
        options: &Value,
    ) -> ResultOf<Option<RoundingIncrement>> {
        let inc = self.temporal_option(module, options, "roundingIncrement")?;
        if matches!(inc, Value::Undefined) {
            return Ok(None);
        }
        let raw = self.conversion_to_number(Some(module), inc, false)?;
        Ok(Some(RoundingIncrement::try_new(raw as u32)?))
    }

    pub(super) fn temporal_difference_settings(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        kind: &str,
    ) -> ResultOf<DifferenceSettings> {
        let mut settings = DifferenceSettings::default();
        settings.largest_unit = self.temporal_enum(module, options, "largestUnit")?;
        settings.increment = self.temporal_increment(module, options)?;
        settings.rounding_mode =
            self.temporal_enum::<RoundingMode>(module, options, "roundingMode")?;
        settings.smallest_unit = self.temporal_enum(module, options, "smallestUnit")?;
        let group = match kind {
            "Instant" | "PlainTime" => UnitGroup::Time,
            "PlainDate" | "PlainYearMonth" => UnitGroup::Date,
            _ => UnitGroup::DateTime,
        };
        group.validate_unit(settings.largest_unit, Some(Unit::Auto))?;
        group.validate_unit(settings.smallest_unit, None)?;
        if kind == "PlainYearMonth"
            && [settings.largest_unit, settings.smallest_unit]
                .into_iter()
                .any(|unit| matches!(unit, Some(Unit::Week | Unit::Day)))
        {
            return Err(range("PlainYearMonth differences use years and months"));
        }
        Ok(settings)
    }

    pub(super) fn temporal_round_options(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        kind: &str,
    ) -> ResultOf<(RoundingOptions, Option<RelativeTo>)> {
        if matches!(options, Value::Undefined) {
            return Err(type_error("rounding options", "undefined"));
        }
        let mut opts = RoundingOptions::default();
        let mut relative = None;
        if matches!(options, Value::Str(_)) {
            opts.smallest_unit =
                Some(self.temporal_required_option(module, options, "smallestUnit")?);
        } else {
            if kind == "Duration" {
                opts.largest_unit = self.temporal_enum(module, options, "largestUnit")?;
                relative = self.temporal_relative(module, options)?;
            }
            opts.increment = self.temporal_increment(module, options)?;
            opts.rounding_mode = self.temporal_enum(module, options, "roundingMode")?;
            opts.smallest_unit = self.temporal_enum(module, options, "smallestUnit")?;
        }
        if kind == "Duration" {
            if opts.largest_unit.is_none() && opts.smallest_unit.is_none() {
                return Err(range("Duration.round requires largestUnit or smallestUnit"));
            }
            UnitGroup::DateTime.validate_unit(opts.smallest_unit, None)?;
        } else {
            let day = matches!(kind, "PlainDateTime" | "ZonedDateTime").then_some(Unit::Day);
            UnitGroup::Time.validate_required_unit(opts.smallest_unit, day)?;
        }
        Ok((opts, relative))
    }

    fn temporal_precision(&mut self, module: &Ir3Module, options: &Value) -> ResultOf<Precision> {
        let input = self.temporal_option(module, options, "fractionalSecondDigits")?;
        let n = match input {
            Value::Undefined => return Ok(Precision::Auto),
            Value::Int(n) => n as f64,
            Value::Float(n) => n.inner(),
            other => {
                if self.temporal_string(module, other)? == "auto" {
                    return Ok(Precision::Auto);
                }
                return Err(range("fractionalSecondDigits must be auto or numeric"));
            }
        };
        if !(0.0..10.0).contains(&n) {
            return Err(range("fractionalSecondDigits out of range"));
        }
        Ok(Precision::Digit(n as u8))
    }

    pub(super) fn temporal_format(
        &mut self,
        module: &Ir3Module,
        value: &TV,
        options: &Value,
    ) -> ResultOf<Value> {
        let calendar = if value.calendar().is_some() {
            self.temporal_enum(module, options, "calendarName")?
                .unwrap_or_default()
        } else {
            DisplayCalendar::Auto
        };
        let mut rounding = ToStringRoundingOptions::default();
        let mut offset = DisplayOffset::Auto;
        if !matches!(
            value,
            TV::PlainDate(_) | TV::PlainYearMonth(_) | TV::PlainMonthDay(_)
        ) {
            rounding.precision = self.temporal_precision(module, options)?;
            if matches!(value, TV::ZonedDateTime(_)) {
                offset = self
                    .temporal_enum(module, options, "offset")?
                    .unwrap_or_default();
            }
            rounding.rounding_mode = self.temporal_enum(module, options, "roundingMode")?;
            rounding.smallest_unit = self.temporal_enum(module, options, "smallestUnit")?;
        }
        let text = match value {
            TV::PlainDate(d) => d.to_ixdtf_string(calendar),
            TV::PlainYearMonth(d) => d.to_ixdtf_string(calendar),
            TV::PlainMonthDay(d) => d.to_ixdtf_string(calendar),
            TV::PlainDateTime(d) => d.to_ixdtf_string(rounding, calendar)?,
            TV::PlainTime(t) => t.to_ixdtf_string(rounding)?,
            TV::Instant(i) => {
                let tz = self.temporal_option(module, options, "timeZone")?;
                let zone = if matches!(tz, Value::Undefined) {
                    None
                } else {
                    Some(self.temporal_zone(&tz)?)
                };
                i.to_ixdtf_string(zone, rounding)?
            }
            TV::ZonedDateTime(d) => {
                let zone = self
                    .temporal_enum::<DisplayTimeZone>(module, options, "timeZoneName")?
                    .unwrap_or_default();
                d.to_ixdtf_string(offset, zone, calendar, rounding)?
            }
            TV::Duration(d) => {
                if rounding.smallest_unit == Some(Unit::Minute) {
                    return Err(range("invalid Duration string unit"));
                }
                d.as_temporal_string(rounding)?
            }
        };
        self.check_string_limit(text.len())?;
        Ok(Value::str(text))
    }
}
