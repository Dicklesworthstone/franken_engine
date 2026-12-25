use super::*;
use crate::HybridRouter;

fn both(source: &str, expected: &[&str]) {
    let router = HybridRouter::with_node_builtins(NodeBuiltinTarget::Node26);
    let sources = crate::test262_harness::Test262ExecutionSources {
        setup: vec![],
        test: source.into(),
    };
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let (out, _) = router
            .eval_test262_with_setup(
                &sources,
                Some(crate::ast::ParseGoal::Script),
                Some(lane),
                false,
            )
            .unwrap();
        let lines: Vec<_> = out
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        assert_eq!(lines, expected, "{lane:?} running {source}");
    }
}

#[test]
fn namespace_and_date_bridge_follow_the_realm() {
    use NodeBuiltinTarget::{Node22, Node24, Node26};
    let prepared = HybridRouter::prepare_eval(
        "typeof Temporal + '/' + typeof Date.prototype.toTemporalInstant + '/' + typeof PlainDate;",
    )
    .unwrap();
    for target in [Node22, Node26, Node24, Node26, Node22] {
        let mut router = HybridRouter::with_node_builtins(target);
        let out = router.eval_prepared(&prepared).unwrap();
        let expected = if target == Node26 {
            "object/function/undefined"
        } else {
            "undefined/undefined/undefined"
        };
        assert_eq!(out.value, expected, "{target:?}");
    }
}

#[test]
fn instant_arithmetic_is_exact_across_the_epoch() {
    both(
        r#"
const i = Temporal.Instant.from("1969-12-31T23:59:59.999999999Z");
console.log(i.epochNanoseconds === -1n, i.epochMilliseconds, i.add({nanoseconds: 2}).toString());
console.log(i.round({smallestUnit:"second", roundingMode:"floor"}).toString());
console.log(new Date(-1).toTemporalInstant().epochNanoseconds === -1000000n);
console.log(Temporal.Instant.compare(i, Temporal.Instant.fromEpochMilliseconds(0)));
"#,
        &[
            "true -1 1970-01-01T00:00:00.000000001Z",
            "1969-12-31T23:59:59Z",
            "true",
            "-1",
        ],
    );
}

#[test]
fn dates_constrain_leap_days_and_preserve_the_iso_reference() {
    both(
        r#"
const leap = new Temporal.PlainDate(2024, 2, 29);
console.log(leap.dayOfYear, leap.dayOfWeek, leap.inLeapYear, leap.add({years:1}).toString());
console.log(leap.withCalendar("hebrew").calendarId, leap.withCalendar("hebrew").withCalendar("iso8601").equals(leap));
console.log(leap.add({months:1}).until(leap, {largestUnit:"month"}).toString());
console.log(Temporal.PlainDate.from({year:2024, monthCode:"M02", day: 32}).toString());
"#,
        &["60 4 true 2025-02-28", "hebrew true", "-P1M", "2024-02-29"],
    );
    both(
        r#"
let ym = new Temporal.PlainYearMonth(2024, 2);
let md = new Temporal.PlainMonthDay(2, 29);
console.log(ym.daysInMonth, ym.add({months:11}).toString(), md.toPlainDate({year:2023}).toString());
console.log(ym.toPlainDate({day:29}).toPlainMonthDay().equals(md), md.monthCode, Temporal.PlainYearMonth.from("2024-02").equals(ym));
"#,
        &["29 2025-01 2023-02-28", "true M02 true"],
    );
}

#[test]
fn carry_over_midnight_and_date_relative_durations() {
    both(
        r#"
const t = new Temporal.PlainTime(23, 59, 59, 999, 999, 999);
console.log(t.add({nanoseconds:1}).toString(), t.round("second").toString(), t.toString({fractionalSecondDigits:3}));
let dt = new Temporal.PlainDateTime(2024, 2, 29, 12, 0, 0, 0, 0, 1);
console.log(dt.withPlainTime(t).add({nanoseconds:1}).toString(), dt.with({day:3}).toJSON());
console.log(Temporal.PlainTime.from("14:12:34").until("15:12:00").toString());
"#,
        &[
            "00:00:00 00:00:00 23:59:59.999",
            "2024-03-01T00:00:00 2024-02-03T12:00:00.000000001",
            "PT59M26S",
        ],
    );
    both(
        r#"
let d = Temporal.Duration.from("PT1H30M");
console.log(d.total("minute"), d.round({smallestUnit:"hour"}).toString(), d.negated().sign);
console.log(new Temporal.Duration(0,0,0,0,0,0,0,0,0,999).toString(), d.add({minutes:30}).toString());
console.log(Temporal.Duration.compare({months:1},{days:30},{relativeTo:"2024-02-01"}), d.with({hours:0}).toString());
"#,
        &["90 PT2H -1", "PT0.000000999S PT2H", "-1 PT30M"],
    );
}

#[test]
fn calendar_days_and_elapsed_hours_across_a_gap() {
    both(
        r#"
const z = Temporal.ZonedDateTime.from("2024-03-10T00:00-05:00[America/New_York]");
console.log(z.hoursInDay, z.add({days:1}).hour, z.add({hours:24}).hour, z.offset);
console.log(z.getTimeZoneTransition("next").toInstant().toString());
console.log(z.withTimeZone("UTC").toString(), z.toInstant().toZonedDateTimeISO("America/New_York").equals(z));
const gap=Temporal.PlainDateTime.from("2024-03-10T02:30");
console.log(gap.toZonedDateTime("America/New_York",{disambiguation:"earlier"}).hour, gap.toZonedDateTime("America/New_York").hour);
"#,
        &[
            "23 0 1 -05:00",
            "2024-03-10T07:00:00Z",
            "2024-03-10T05:00:00+00:00[UTC] true",
            "1 3",
        ],
    );
}

#[test]
fn immutable_slots_survive_subclassing_and_prototype_edits() {
    both(
        r#"
class D extends Temporal.PlainDate {}
const d = new D(2024,1,1);
const getter = Object.getOwnPropertyDescriptor(Temporal.PlainDate.prototype, "year");
console.log(d instanceof D, d instanceof Temporal.PlainDate, d.year, d.add({days:1}) instanceof D);
console.log(getter.get.name, getter.get.length, getter.set === undefined, getter.enumerable, getter.configurable);
console.log(Object.prototype.toString.call(d), Object.keys(d).length, Object.freeze(d).month);
for (let fake of [Object.create(Temporal.PlainDate.prototype), new Proxy(d, {}), {year:2024}, new Date(0)]) {
 try { getter.get.call(fake); console.log("invalid"); } catch (e) { console.log(e.name); }
}
"#,
        &[
            "true true 2024 false",
            "get year 0 true false true",
            "[object Temporal.PlainDate] 0 1",
            "TypeError",
            "TypeError",
            "TypeError",
            "TypeError",
        ],
    );
    both(
        r#"
let o = Temporal.Instant.fromEpochNanoseconds(9007199254740993n);
let p = Object.getPrototypeOf(o);
Object.setPrototypeOf(o,null);
console.log(p.toJSON.call(o), Object.getPrototypeOf(o) === null);
console.log(Temporal.Instant.from(o).epochNanoseconds===9007199254740993n);
try { Date.prototype.getTime.call(o); } catch(e) { console.log(e.name); }
console.log(JSON.stringify({d: new Temporal.PlainDate(2024,2,29)}));
"#,
        &[
            "1970-04-15T05:59:59.254740993Z true",
            "true",
            "TypeError",
            r#"{"d":"2024-02-29"}"#,
        ],
    );
}

#[test]
fn constructor_properties_have_standard_descriptors_and_deletions() {
    both(
        r#"
const ns=Object.getOwnPropertyDescriptor(globalThis,"Temporal");
console.log(Temporal===globalThis.Temporal, ns.writable, ns.enumerable, ns.configurable, Object.keys(Temporal).length, typeof Instant);
console.log(Object.prototype.toString.call(Temporal), Object.prototype.toString.call(Temporal.Now));
const C=Temporal.Instant;
console.log(C.name,C.length,C.prototype.constructor===C,C.from.name,C.from.length,C.compare.length);
console.log(Object.getOwnPropertyNames(C).join(","), C.prototype.toString.length);
console.log(delete C.from, typeof C.from, typeof Temporal.PlainDate.from);
"#,
        &[
            "true true false true 0 undefined",
            "[object Temporal] [object Temporal.Now]",
            "Instant 1 true from 1 2",
            "length,name,prototype,from,fromEpochMilliseconds,fromEpochNanoseconds,compare 0",
            "true undefined function",
        ],
    );
}

#[test]
fn month_code_and_offset_require_string_primitives() {
    let field_errors =
        "TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,RangeError,RangeError";
    both(
        r#"
const D=Temporal.PlainDate, Z=Temporal.ZonedDateTime;
for(const test of [
    x=>D.from({year:2024,monthCode:x,day:1}),
    x=>D.from({calendar:'gregory',era:x,eraYear:2024,month:7,day:1}),
    x=>Z.from({year:2024,month:7,day:1,offset:x,timeZone:"UTC"},{offset:"ignore"}),
    x=>Temporal.PlainYearMonth.from({year:2024,monthCode:x}),
    x=>Temporal.PlainMonthDay.from({monthCode:x,day:1})
]) {
    const log=[];
    for (const x of [0,null,true,1000n,Symbol(),{toString(){return 5;}},{},'bad']) {
        try { test(x); log.push("ok"); } catch (e) { log.push(e.name) }
    }
    console.log(log.join());
}
"#,
        &[
            field_errors,
            "RangeError,RangeError,RangeError,RangeError,TypeError,RangeError,RangeError,RangeError",
            field_errors,
            field_errors,
            field_errors,
        ],
    );
    both(
        r#"
let log=[];
const text=s=>({[Symbol.toPrimitive](hint){log.push(hint);return s}});
let d=Temporal.PlainDate.from({year:2026,monthCode:text("M05"),day:2});
let z=Temporal.ZonedDateTime.from({year:2026,month:1,day:1,timeZone:"UTC",offset:text("+00:00")});
console.log(d.toString(),z.offset,log.join());
const boom={};log=[];
try {
    Temporal.PlainDate.from({monthCode:{
        toString(){log.push('toString');return{}},valueOf(){log.push('valueOf');return 3}
    },get year(){log.push('year');throw boom},day:1})
} catch(e) {console.log(e.name,log.join())}
try{z.with({offset:{toString(){throw boom}}})}catch(e){console.log(e===boom)}
try{d.add({days:1},{overflow:text(1)})}catch(e){console.log(e.name)}
"#,
        &[
            "2026-05-02 +00:00 string,string",
            "TypeError toString,valueOf",
            "true",
            "RangeError",
        ],
    );
}

#[test]
fn conversions_precede_new_target_and_reject_invalid_values() {
    both(
        r#"
let log = [];
let bag = new Proxy({year:2020,month:7,day:3}, {get(t,k){log.push(k);return t[k]}});
let d = Temporal.PlainDate.from(bag, { get overflow(){log.push("overflow");return "reject"} });
console.log(log.join(),d.toString());
log=[];
const target = new Proxy(function T(){}, {get(t,k,r){log.push(k);return Reflect.get(t,k,r)}});
let arg = {valueOf(){log.push("year"); return 2024}};
let x = Reflect.construct(Temporal.PlainDate, [arg,2,29],target);
console.log(log.join(),Object.getPrototypeOf(x)===target.prototype);
log=[];
try { Reflect.construct(Temporal.PlainDate,[arg,2,31],target); } catch (e) { console.log(log.join(),e.name); }
"#,
        &[
            "calendar,day,month,monthCode,year,overflow 2020-07-03",
            "year,prototype true",
            "year RangeError",
        ],
    );
    both(
        r#"
for (let op of [() => Temporal.Instant(0n), () => new Temporal.Instant(1), () => new Temporal.Instant(8640000000000000000001n),
 () => new Temporal.PlainTime(24), () => Temporal.PlainDate.from("2024-02-30"), () => new Date(NaN).toTemporalInstant(),
 () => new Temporal.Duration(1,-1), () => Temporal.PlainDate.from({year:2024}), () => new Temporal.Instant(0n) + 1,
 () => new Temporal.PlainDate(2020,1,1).with({calendar:"iso8601",day:1})]) {
 try { op();console.log('unexpected'); } catch(e) {console.log(e.name)}
}
"#,
        &[
            "TypeError",
            "TypeError",
            "RangeError",
            "RangeError",
            "RangeError",
            "RangeError",
            "RangeError",
            "TypeError",
            "TypeError",
            "TypeError",
        ],
    );
}

#[test]
fn local_time_and_explicit_locale_formatting() {
    both(
        r#"
let i=Temporal.Now.instant();
console.log(typeof i.epochNanoseconds, Temporal.Now.timeZoneId(), i instanceof Temporal.Instant);
console.log(Temporal.Now.zonedDateTimeISO("America/Los_Angeles").timeZoneId, Temporal.Now.plainDateISO("UTC").calendarId);
console.log(Temporal.Now.plainDateTimeISO("UTC") instanceof Temporal.PlainDateTime, Temporal.Now.plainTimeISO() instanceof Temporal.PlainTime);
"#,
        &[
            "bigint UTC true",
            "America/Los_Angeles iso8601",
            "true true",
        ],
    );
    both(
        r#"
console.log(new Temporal.PlainDate(2024,2,29).toLocaleString("en-US"));
console.log(new Temporal.PlainTime(16,30).toLocaleString("en-US"));
console.log(Temporal.Duration.from("PT1H30M").toLocaleString("en-US"));
console.log(new Temporal.ZonedDateTime(0n, "UTC").toLocaleString("en-US"));
"#,
        &[
            "2/29/2024",
            "4:30:00 PM",
            "1 hr, 30 min",
            "1/1/1970, 12:00:00 AM UTC",
        ],
    );
}

/// Node 26.15.1 prints these lines. A `timeZone` moves an Instant only: the
/// plain types have none, and a ZonedDateTime keeps its own.
#[test]
fn locale_formatting_uses_the_zone_of_the_value() {
    both(
        r#"
const at="2024-01-15T17:05:09", options=[undefined,{timeZone:"Asia/Tokyo"},{timeZoneName:"short"},{timeZoneName:"longOffset"},{timeStyle:"full"}];
const show=(value)=>console.log(options.map(o=>{try{return value.toLocaleString("en-US",o);}catch(e){return e.name+": "+e.message;}}).join(" | "));
show(Temporal.PlainDateTime.from(at));
show(Temporal.Instant.from(at+"Z"));
show(Temporal.ZonedDateTime.from(at+"[America/New_York]"));
show(Temporal.ZonedDateTime.from(at+"[+05:30]"));
show(Temporal.ZonedDateTime.from("2024-07-15T17:05:09[Europe/London]"));
console.log(Temporal.PlainDate.from("2024-01-15").toLocaleString("en-US",{timeZone:"Asia/Tokyo",timeZoneName:"short"}));
"#,
        &[
            "1/15/2024, 5:05:09 PM | 1/15/2024, 5:05:09 PM | 1/15/2024, 5:05:09 PM | 1/15/2024, 5:05:09 PM | 5:05:09 PM",
            "1/15/2024, 5:05:09 PM | 1/16/2024, 2:05:09 AM | 1/15/2024, 5:05:09 PM UTC | 1/15/2024, 5:05:09 PM GMT+00:00 | 5:05:09 PM Coordinated Universal Time",
            "1/15/2024, 5:05:09 PM EST | TypeError: Invalid time zone specified: America/New_York | 1/15/2024, 5:05:09 PM EST | 1/15/2024, 5:05:09 PM GMT-05:00 | 5:05:09 PM Eastern Standard Time",
            "1/15/2024, 5:05:09 PM GMT+5:30 | TypeError: Invalid time zone specified: +05:30 | 1/15/2024, 5:05:09 PM GMT+5:30 | 1/15/2024, 5:05:09 PM GMT+05:30 | 5:05:09 PM GMT+05:30",
            "7/15/2024, 5:05:09 PM GMT+1 | TypeError: Invalid time zone specified: Europe/London | 7/15/2024, 5:05:09 PM GMT+1 | 7/15/2024, 5:05:09 PM GMT+01:00 | 5:05:09 PM British Summer Time",
            "1/15/2024",
        ],
    );
}

fn core() -> InterpreterCore {
    let config = InterpreterConfig {
        node_builtins: NodeBuiltinTarget::Node26,
        granted_capabilities: BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]),
        ..InterpreterConfig::quickjs_defaults()
    };
    InterpreterCore::new(config, "temporal-test")
}

#[test]
fn now_uses_the_virtual_epoch_and_respects_clock_denial() {
    let mut vm = core();
    let args = RegRange { start: 0, count: 0 };
    vm.set_clock_epoch_ms(-12345);
    let result = vm.temporal_now("instant", args).unwrap();
    assert_eq!(
        vm.temporal_slot(&result).unwrap(),
        Some(TV::Instant(Instant::try_new(-12_345_000_000).unwrap()))
    );
    vm.config
        .granted_capabilities
        .remove(&RuntimeCapability::Builtin);
    let count = vm.heap.len();
    assert!(matches!(
        vm.temporal_now("instant", args),
        Err(InterpreterError::CapabilityDenied { .. })
    ));
    assert_eq!(vm.heap.len(), count);
}

#[test]
fn slots_round_trip_and_are_charged_before_publication() {
    let mut vm = core();
    let proto = vm.ensure_builtin_prototype("Instant").unwrap();
    let slot = TV::Instant(Instant::try_new(-1).unwrap());
    let before = vm.estimated_memory_bytes();
    let count = vm.heap.len();
    let limit = vm.config.max_total_memory_bytes;
    let charge = MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES + SLOT_BYTES;
    vm.config.max_total_memory_bytes = before + charge - 1;
    assert!(matches!(
        vm.temporal_object(slot.clone(), Some(proto)),
        Err(InterpreterError::MemoryBudgetExceeded { .. })
    ));
    assert_eq!(vm.estimated_memory_bytes(), before);
    assert_eq!(vm.heap.len(), count);
    vm.config.max_total_memory_bytes = limit;
    let result = vm.temporal_object(slot.clone(), Some(proto)).unwrap();
    assert_eq!(vm.estimated_memory_bytes() - before, charge);
    assert_eq!(vm.temporal_slot(&result).unwrap(), Some(slot.clone()));
    let object = &vm.heap[count];
    assert_eq!(InterpreterCore::estimate_heap_object_bytes(object), charge);
    let mut wire = serde_json::to_value(object).unwrap();
    assert!(wire.get("date_value").is_none());
    let restored: HeapObject = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(restored.temporal_value(), Some(&slot));
    assert!(restored.date_time().is_none());
    wire["date_value"] = serde_json::to_value(Float64::new(0.0)).unwrap();
    assert!(serde_json::from_value::<HeapObject>(wire).is_err());
}

#[test]
fn classified_inputs_label_immutable_slot_reads() {
    let mut vm = core();
    let proto = vm.ensure_builtin_prototype("Instant").unwrap();
    vm.replace_pending_hostcall_result_label(Some(Label::Secret))
        .unwrap();
    let slot = TV::Instant(Instant::try_new(1).unwrap());
    let result = vm.temporal_object(slot.clone(), Some(proto)).unwrap();
    vm.replace_pending_hostcall_result_label(None).unwrap();
    assert_eq!(vm.active_inline_callback_context_label, None);
    assert_eq!(vm.temporal_slot(&result).unwrap(), Some(slot));
    assert_eq!(vm.active_inline_callback_context_label, Some(Label::Secret));
}
