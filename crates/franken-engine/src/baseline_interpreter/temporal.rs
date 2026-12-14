//! Native Temporal intrinsics. The interpreter owns all guest observations,
//! limits and object identities. temporal_rs operates only on the already
//! converted fields and immutable, bundled calendar and time-zone data.

use super::*;
use temporal_rs::{
    Calendar, Duration as Span, Instant, PlainDate, PlainDateTime, PlainMonthDay, PlainTime,
    PlainYearMonth, TemporalError, TimeZone, ZonedDateTime,
    options::{
        DifferenceSettings, Disambiguation, DisplayCalendar, DisplayOffset, DisplayTimeZone,
        OffsetDisambiguation, Overflow, RelativeTo, RoundingIncrement, RoundingMode,
        RoundingOptions, ToStringRoundingOptions, Unit, UnitGroup,
    },
};

mod conversion;
mod operations;
mod options;
mod slots;
#[cfg(test)]
mod tests;

use TemporalValue as TV;
pub(super) use slots::TemporalValue;
// The provider data and calendars are shared statics. A zone is an
// identifier or fixed offset, independent of the input string's size.
pub(super) const SLOT_BYTES: u64 =
    (std::mem::size_of::<TV>() + std::mem::size_of::<Box<TV>>()) as u64;

pub(super) fn available(target: NodeBuiltinTarget) -> bool {
    matches!(target, NodeBuiltinTarget::Node26)
}

type ResultOf<T> = Result<T, InterpreterError>;

fn type_error(expected: impl Into<String>, got: impl Into<String>) -> InterpreterError {
    InterpreterError::TypeError {
        expected: expected.into(),
        got: got.into(),
    }
}

fn range(message: impl Into<String>) -> InterpreterError {
    InterpreterError::RangeError {
        message: message.into(),
    }
}

impl From<TemporalError> for InterpreterError {
    fn from(error: TemporalError) -> Self {
        match error.kind() {
            temporal_rs::error::ErrorKind::Type => type_error("Temporal input", error.to_string()),
            temporal_rs::error::ErrorKind::Assert => Self::InternalError {
                details: error.to_string(),
            },
            _ => range(error.to_string()),
        }
    }
}

pub(super) struct Class {
    pub name: &'static str,
    pub length: i64,
    getters: &'static [(&'static str, &'static str)],
    methods: &'static [(&'static str, i64)],
    statics: &'static [(&'static str, i64)],
}

// One list drives installation, [[GetOwnProperty]], name and length. Getter
// function names include "get ", while their property keys do not.
macro_rules! class {
    ($name:ident, $length:literal, [$($get:ident),*], [$($method:ident:$n:literal),*], [$($static:ident:$k:literal),*]) => {
        Class {
            name:stringify!($name),
            length:$length,
            getters:&[$((stringify!($get),concat!("get ",stringify!($get)))),*],
            methods:&[$((stringify!($method),$n)),*],
            statics:&[$((stringify!($static),$k)),*],
        }
    };
}

pub(super) static CLASSES: [Class; 8] = [
    class!(PlainDate,3,
        [era,eraYear,calendarId,year,month,monthCode,day,dayOfWeek,dayOfYear,weekOfYear,yearOfWeek,daysInWeek,daysInMonth,daysInYear,monthsInYear,inLeapYear],
        [toPlainYearMonth:0,toPlainMonthDay:0,add:1,subtract:1,with:1,withCalendar:1,until:1,since:1,equals:1,toPlainDateTime:0,toZonedDateTime:1,toString:0,toLocaleString:0,toJSON:0,valueOf:0],
        [from:1,compare:2]),
    class!(PlainTime,0,
        [hour,minute,second,millisecond,microsecond,nanosecond],
        [add:1,subtract:1,with:1,until:1,since:1,round:1,equals:1,toLocaleString:0,toString:0,toJSON:0,valueOf:0],
        [from:1,compare:2]),
    class!(PlainDateTime,3,
        [calendarId,era,eraYear,year,month,monthCode,day,hour,minute,second,millisecond,microsecond,nanosecond,dayOfWeek,dayOfYear,weekOfYear,yearOfWeek,daysInWeek,daysInMonth,daysInYear,monthsInYear,inLeapYear],
        [with:1,withCalendar:1,withPlainTime:0,add:1,subtract:1,until:1,since:1,round:1,equals:1,toLocaleString:0,toJSON:0,toString:0,valueOf:0,toZonedDateTime:1,toPlainDate:0,toPlainTime:0],
        [from:1,compare:2]),
    class!(ZonedDateTime,2,
        [timeZoneId,calendarId,era,eraYear,year,month,monthCode,day,hour,minute,second,millisecond,microsecond,nanosecond,epochMilliseconds,epochNanoseconds,dayOfWeek,dayOfYear,weekOfYear,yearOfWeek,hoursInDay,daysInWeek,daysInMonth,daysInYear,monthsInYear,inLeapYear,offsetNanoseconds,offset],
        [with:1,withCalendar:1,withPlainTime:0,withTimeZone:1,add:1,subtract:1,until:1,since:1,round:1,equals:1,toLocaleString:0,toString:0,toJSON:0,valueOf:0,startOfDay:0,getTimeZoneTransition:1,toInstant:0,toPlainDate:0,toPlainTime:0,toPlainDateTime:0],
        [from:1,compare:2]),
    class!(Duration,0,
        [years,months,weeks,days,hours,minutes,seconds,milliseconds,microseconds,nanoseconds,sign,blank],
        [with:1,negated:0,abs:0,add:1,subtract:1,round:1,total:1,toLocaleString:0,toString:0,toJSON:0,valueOf:0],
        [from:1,compare:2]),
    class!(Instant,1,
        [epochMilliseconds,epochNanoseconds],
        [add:1,subtract:1,until:1,since:1,round:1,equals:1,toLocaleString:0,toString:0,toJSON:0,valueOf:0,toZonedDateTimeISO:1],
        [from:1,fromEpochMilliseconds:1,fromEpochNanoseconds:1,compare:2]),
    class!(PlainYearMonth,2,
        [calendarId,era,eraYear,year,month,monthCode,daysInYear,daysInMonth,monthsInYear,inLeapYear],
        [with:1,add:1,subtract:1,until:1,since:1,equals:1,toLocaleString:0,toString:0,toJSON:0,valueOf:0,toPlainDate:1],
        [from:1,compare:2]),
    class!(PlainMonthDay,2,
        [calendarId,monthCode,day],
        [with:1,equals:1,toLocaleString:0,toString:0,toJSON:0,valueOf:0,toPlainDate:1],
        [from:1]),
];

const NOW: [&str; 6] = [
    "instant",
    "timeZoneId",
    "plainDateTimeISO",
    "zonedDateTimeISO",
    "plainDateISO",
    "plainTimeISO",
];

#[inline]
pub(super) fn class(name: &str) -> Option<&'static Class> {
    CLASSES.iter().find(|class| class.name == name)
}

pub(super) fn metadata(specifier: &str) -> Option<(&'static str, i64)> {
    let (owner, member) = specifier.split_once('.')?;
    match owner {
        "Now" => NOW
            .into_iter()
            .find(|name| *name == member)
            .map(|name| (name, 0)),
        "Date" if member == "toTemporalInstant" => Some(("toTemporalInstant", 0)),
        _ => {
            let owner = class(owner)?;
            owner
                .statics
                .iter()
                .chain(owner.methods)
                .find(|(name, _)| *name == member)
                .copied()
                .or_else(|| {
                    owner
                        .getters
                        .iter()
                        .find(|(name, _)| *name == member)
                        .map(|(_, name)| (*name, 0))
                })
        }
    }
}

pub(super) fn method(owner: &str, key: &str) -> Value {
    Value::BuiltinFunction(BuiltinFunction {
        kind: BuiltinFunctionKind::TemporalMethod,
        module_specifier: format!("{owner}.{key}").into(),
        iterator_handle: None,
        bound_object: None,
    })
}

impl Class {
    pub(super) fn static_keys(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.statics.iter().map(|(name, _)| *name)
    }

    pub(super) fn static_method(&self, key: &str) -> Option<Value> {
        self.static_keys()
            .any(|name| name == key)
            .then(|| method(self.name, key))
    }
}

impl InterpreterCore {
    fn temporal_tag(&mut self, object: ObjectId, name: &str) -> ResultOf<()> {
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        self.set_object_runtime_property(object, key.clone(), Value::str(name))?;
        self.set_own_property_attributes(
            object,
            &key,
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: true,
            },
        )
    }

    pub(super) fn alloc_temporal_namespace(&mut self) -> ResultOf<ObjectId> {
        let now_members = NOW.map(|key| (key, method("Now", key)));
        let now = self.alloc_object_with_properties(&now_members)?;
        self.mark_builtin_members_non_enumerable(now)?;
        self.temporal_tag(now, "Temporal.Now")?;
        let mut members = Vec::with_capacity(CLASSES.len() + 1);
        members.push(("Now", Value::Object(now)));
        for owner in &CLASSES {
            members.push((
                owner.name,
                Value::BuiltinFunction(BuiltinFunction::standard_constructor(owner.name)),
            ));
        }
        let namespace = self.alloc_object_with_properties(&members)?;
        self.mark_builtin_members_non_enumerable(namespace)?;
        self.temporal_tag(namespace, "Temporal")?;
        Ok(namespace)
    }

    pub(super) fn install_temporal_prototype(
        &mut self,
        owner: &Class,
        prototype: ObjectId,
    ) -> ResultOf<()> {
        self.install_prototype_constructor(
            prototype,
            Value::BuiltinFunction(BuiltinFunction::standard_constructor(owner.name)),
        )?;
        for &(name, _) in owner.getters {
            let key = RuntimePropertyKey::String(name.into());
            self.define_accessor_property(
                prototype,
                key.clone(),
                method(owner.name, name),
                AccessorKind::Get,
            )?;
            self.set_own_property_attributes(
                prototype,
                &key,
                PropertyAttributes {
                    writable: false,
                    enumerable: false,
                    configurable: true,
                },
            )?;
        }
        for &(name, _) in owner.methods {
            let key = RuntimePropertyKey::String(name.into());
            self.set_object_runtime_property(prototype, key.clone(), method(owner.name, name))?;
            self.set_own_property_attributes(prototype, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
        }
        self.temporal_tag(prototype, &format!("Temporal.{}", owner.name))
    }

    fn temporal_arg(&self, args: RegRange, index: u32) -> ResultOf<Value> {
        Ok(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined))
    }

    fn temporal_slot(&mut self, receiver: &Value) -> ResultOf<Option<TV>> {
        let Value::Object(object) = receiver else {
            return Ok(None);
        };
        let Some(slot) = self
            .heap
            .get(object.0 as usize)
            .and_then(HeapObject::temporal_value)
        else {
            return Ok(None);
        };
        let slot = slot.clone();
        if let Some(label) = self.object_mutation_labels.get(object) {
            self.check_temporary_memory_budget(Self::estimate_label_bytes(label))?;
            self.json_observe_label(label.clone())?;
        }
        Ok(Some(slot))
    }

    pub(super) fn temporal_object(
        &mut self,
        slot: TV,
        prototype: Option<ObjectId>,
    ) -> ResultOf<Value> {
        let prototype = match prototype {
            Some(proto) => proto,
            None => self.ensure_builtin_prototype(slot.class())?,
        };
        let label = self.json_parse_context_label()?;
        self.check_temporary_memory_budget(
            MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES.saturating_add(SLOT_BYTES),
        )?;
        let object = self.alloc_object_with_prototype(Some(prototype))?;
        self.apply_memory_component_delta(0, SLOT_BYTES)?;
        self.mutate_heap(|heap| {
            heap[object.0 as usize].rare_mut().time_value =
                Some(TimeValue::Temporal(Box::new(slot)));
        });
        if label != Label::Public {
            self.join_object_mutation_label(object, &label)?;
        }
        Ok(Value::Object(object))
    }

    fn temporal_wrap(&mut self, slot: TV) -> ResultOf<Value> {
        self.temporal_object(slot, None)
    }

    /// Keep observations across each argument conversion, property read and
    /// callback. In particular a public getter must not clear an earlier
    /// classified read, even if a later conversion throws.
    pub(super) fn temporal_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> ResultOf<Value> {
        let spec = &*builtin.module_specifier;
        let (owner, key) = spec
            .split_once('.')
            .filter(|_| metadata(spec).is_some())
            .ok_or_else(|| type_error("a Temporal intrinsic", spec))?;
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation =
            self.begin_property_observation(receiver_register.into_iter().chain(args.start..end))?;
        let outcome = self.temporal_invoke(
            module,
            owner,
            key,
            args,
            receiver.unwrap_or(Value::Undefined),
        );
        self.finish_property_read_observation(observation, outcome)
    }

    fn temporal_invoke(
        &mut self,
        module: &Ir3Module,
        owner: &str,
        key: &str,
        args: RegRange,
        receiver: Value,
    ) -> ResultOf<Value> {
        self.json_charge_work()?;
        if owner == "Date" {
            self.observe_date_value_label(&receiver)?;
            let ms = match &receiver {
                Value::Object(id) => self.heap.get(id.0 as usize).and_then(HeapObject::date_time),
                _ => None,
            }
            .ok_or_else(|| type_error("a Date receiver", receiver.type_name()))?;
            if !ms.is_finite() {
                return Err(range("invalid Date"));
            }
            return self.temporal_wrap(TV::Instant(Instant::from_epoch_milliseconds(ms as i64)?));
        }
        if owner == "Now" {
            return self.temporal_now(key, args);
        }
        let owner = class(owner).ok_or_else(|| type_error("Temporal class", owner))?;
        if owner.static_keys().any(|name| name == key) {
            return self.temporal_static(module, owner.name, key, args);
        }
        let value = self
            .temporal_slot(&receiver)?
            .filter(|slot| slot.class() == owner.name)
            .ok_or_else(|| {
                type_error(
                    format!("an initialized Temporal.{}", owner.name),
                    receiver.type_name(),
                )
            })?;
        if owner.getters.iter().any(|(name, _)| *name == key) {
            return value.getter(key);
        }
        self.temporal_instance(module, value, key, args)
    }

    fn temporal_now(&mut self, key: &str, args: RegRange) -> ResultOf<Value> {
        if key == "timeZoneId" {
            return Ok(Value::str("UTC"));
        }
        let zone = if key == "instant" {
            TimeZone::utc()
        } else {
            let input = self.temporal_arg(args, 0)?;
            if matches!(input, Value::Undefined) {
                TimeZone::utc()
            } else {
                self.temporal_zone(&input)?
            }
        };
        // This is the same policy and virtual epoch as Date.now(). Never
        // ask the operating system for the ambient zone or the wall clock.
        let pc = u32::try_from(self.ip).unwrap_or(u32::MAX);
        check_hostcall_capability_gate(self, "builtin:DateNow", pc)?;
        let now = self.virtual_wall_clock_ms().clamp(-8.64e15, 8.64e15) as i64;
        let instant = Instant::from_epoch_milliseconds(now)?;
        if key == "instant" {
            return self.temporal_wrap(TV::Instant(instant));
        }
        let zdt = instant.to_zoned_date_time_iso(zone)?;
        let slot = match key {
            "zonedDateTimeISO" => TV::ZonedDateTime(zdt),
            "plainDateISO" => TV::PlainDate(zdt.to_plain_date()),
            "plainTimeISO" => TV::PlainTime(zdt.to_plain_time()),
            "plainDateTimeISO" => TV::PlainDateTime(zdt.to_plain_date_time()),
            _ => return Err(type_error("Temporal.Now method", key)),
        };
        self.temporal_wrap(slot)
    }
}
