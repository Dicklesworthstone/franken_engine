//! A minimal ECMA-402 `Intl` over the engine's locale formatters.
//!
//! `Intl` was not defined, so code that formats through it (`new
//! Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' })`,
//! `Intl.DateTimeFormat().resolvedOptions().timeZone`, luxon) threw a
//! ReferenceError. This provides NumberFormat, DateTimeFormat, Collator and
//! PluralRules over number_locale, date_locale and collation,
//! RelativeTimeFormat and ListFormat over pattern tables generated from Node
//! v22.2.0's ICU (en, de, ja, zh, ko; bd-9vouw.171), and
//! getCanonicalLocales. A service object reads its options once, at
//! construction, into the object `resolvedOptions()` copies. Methods live
//! on realm-owned intrinsic prototypes. NumberFormat / DateTimeFormat
//! `format` and Collator `compare` accessors return stable bound functions,
//! so `values.map(nf.format)` works; other methods use their actual receiver.
//!
//! Each constructor and its `supportedLocalesOf` method use the same
//! provider inventory and deterministic locale lookup. Constructors choose
//! the first matching provider, falling back to en-US, and report the
//! selected locale in `resolvedOptions`. This is provider selection, not
//! full ResolveLocale: relevant Unicode extension modes that do not match
//! the applied options remain typed refusals, as do unsupported options
//! and formatter combinations.
//!
//! Best fit uses lookup. Alias data covers a subset of CLDR. Direct
//! Number, BigInt and Date formatting uses the corresponding constructor's
//! provider lookup. NumberFormat supports ranges and range parts over
//! the same decimal, currency and percent layouts as formatToParts.
//! DateTimeFormat has the zone rules of Temporal (`time_zones`) and lacks
//! ranges. DisplayNames and Locale are unavailable.
//! Constructors and `supportedLocalesOf` share one
//! provider inventory. Segmenter exposes the en/en-US root provider over
//! UAX #29, without new locale tailoring (see `intl_segmenter`). Service
//! constructors materialize lazily on `Intl` and expose canonical prototypes
//! with bound `format`/`compare` getters and brand-checked prototype methods
//! (`bd-9vouw.142`). The optional legacy constructor mode that initializes
//! an existing receiver is not implemented.

use super::*;

use date_locale::{DateComponents, Digits, FormatStyle, HourCycle, MonthStyle, TextWidth};
use time_zones::{Zone, ZoneStyle};

/// Part type, text and optional metadata (relative time unit or range source).
type FormattedParts = Vec<(&'static str, String, Option<&'static str>)>;

/// Which caller's ToDateTimeOptions `required` / `defaults` apply (ECMA-402
/// 11.1.2): the DateTimeFormat constructor (any, date) or
/// Date.prototype.toLocaleDateString (date, date), toLocaleTimeString
/// (time, time) and toLocaleString (any, all).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DateOptionsFor {
    Constructor,
    DateString,
    TimeString,
    String,
    /// Temporal.ZonedDateTime, which shows its zone by default.
    ZonedDateTime,
}

/// Which zone a value is shown in.
#[derive(Debug)]
pub(super) enum ShownIn {
    /// That of the `timeZone` option.
    Asked,
    /// A Temporal.ZonedDateTime brings its own.
    Own(Zone),
    /// None: the fields of the other Temporal types are read as UTC, and a
    /// `timeZone` or `timeZoneName` option has no effect on them.
    Nowhere,
}

/// The service constructors on `Intl`.
const SERVICES: [&str; 7] = [
    "NumberFormat",
    "DateTimeFormat",
    "Collator",
    "PluralRules",
    "RelativeTimeFormat",
    "ListFormat",
    "Segmenter",
];

pub(super) fn service_name(name: &str) -> Option<&'static str> {
    SERVICES.iter().copied().find(|service| *service == name)
}

fn service_constructor(service: &str) -> Value {
    Value::BuiltinFunction(BuiltinFunction {
        kind: BuiltinFunctionKind::IntlConstructor,
        module_specifier: BuiltinModuleSpecifier::from_nonempty(service),
        iterator_handle: None,
        bound_object: None,
    })
}

fn service_method(service: &str, method: &str, bound: Option<ObjectId>) -> Value {
    Value::BuiltinFunction(BuiltinFunction {
        kind: BuiltinFunctionKind::IntlMethod,
        module_specifier: BuiltinModuleSpecifier::from_nonempty(&format!("{service}.{method}")),
        iterator_handle: None,
        bound_object: bound.map(|object| object.0),
    })
}

pub(super) fn supported_locales_method(service: &str) -> Value {
    service_method(service, "supportedLocalesOf", None)
}

fn bound_service_method(service: &str, method: &str) -> bool {
    matches!(
        (service, method),
        ("NumberFormat" | "DateTimeFormat", "format") | ("Collator", "compare")
    )
}

/// The languages RelativeTimeFormat and ListFormat have patterns for.
const PATTERN_LANGUAGES: [&str; 5] = ["en", "de", "ja", "zh", "ko"];

/// The locales that say relative times as their language does.
const RELATIVE_TIME_LOCALES: &[&str] = &[
    "de",
    "de-BE",
    "de-DE",
    "de-IT",
    "de-LU",
    "en",
    "en-001",
    "en-150",
    "en-AU",
    "en-CA",
    "en-GB",
    "en-HK",
    "en-IE",
    "en-IN",
    "en-JM",
    "en-KE",
    "en-MY",
    "en-NG",
    "en-NZ",
    "en-PH",
    "en-PK",
    "en-SG",
    "en-US",
    "en-ZA",
    "ja",
    "ja-JP",
    "ko",
    "ko-KP",
    "ko-KR",
    "zh",
    "zh-CN",
    "zh-HK",
    "zh-Hans",
    "zh-Hans-CN",
    "zh-Hans-SG",
    "zh-Hant",
    "zh-Hant-HK",
    "zh-Hant-TW",
    "zh-SG",
    "zh-TW",
];

/// Languages whose collation uses the root order implemented by collation.
const COLLATION_LANGUAGES: [&str; 6] = ["en", "de", "fr", "it", "nl", "pt"];

/// Only provider locales belong to AvailableLocales; the default fallback
/// does not make an arbitrary requested locale supported. Root-only tables
/// register their language and the explicit en-US default, rather than
/// echoing regions or extensions for which they have no separate data.
fn intl_has_locale(service: &str, locale: &str) -> bool {
    match service {
        "NumberFormat" => number_locale::has_locale(locale),
        "DateTimeFormat" => date_locale::AVAILABLE_LOCALES.contains(&locale),
        "Collator" => locale == "en-US" || COLLATION_LANGUAGES.contains(&locale),
        "PluralRules" => {
            locale == "en-US"
                || (!locale.contains('-') && intl_plural_categories(locale, false).is_some())
        }
        "RelativeTimeFormat" => RELATIVE_TIME_LOCALES.contains(&locale),
        "ListFormat" => locale == "en-US" || PATTERN_LANGUAGES.contains(&locale),
        "Segmenter" => matches!(locale, "en" | "en-US"),
        _ => false,
    }
}

/// RelativeTimeFormat units, singular (ECMA-402 SingularRelativeTimeUnit).
const RELATIVE_TIME_UNITS: [&str; 8] = [
    "second", "minute", "hour", "day", "week", "month", "quarter", "year",
];

/// Prefix for per-service constructor property objects rooted in
/// `builtin_prototypes` so constructor identity stays immutable even if guest
/// code mutates `Intl.<Service>.prototype.constructor`.
const INTL_CTOR_PROPS_KEY_PREFIX: &str = "\0franken-engine/intl-ctor-props/";

impl InterpreterCore {
    fn intl_event_target_builtin(specifier: &str, bound_object: Option<u32>) -> Value {
        Value::BuiltinFunction(BuiltinFunction {
            kind: BuiltinFunctionKind::EventTargetMethod,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(specifier),
            iterator_handle: None,
            bound_object,
        })
    }

    /// The `Intl` namespace object (1 heap object at startup; each service
    /// constructor and canonical prototype materializes lazily on first access,
    /// matching `alloc_webassembly_shell` so startup heap budgets stay flat).
    pub(super) fn alloc_intl_object(&mut self) -> Result<ObjectId, InterpreterError> {
        let functions = [
            (
                "getCanonicalLocales",
                BuiltinFunctionKind::IntlGetCanonicalLocales,
            ),
            (
                "supportedValuesOf",
                BuiltinFunctionKind::IntlSupportedValuesOf,
            ),
        ]
        .map(|(name, kind)| {
            (
                name,
                Value::BuiltinFunction(BuiltinFunction::new_kind(kind)),
            )
        });
        let intl = self.alloc_object_with_properties(&functions)?;
        for (name, _) in functions {
            self.set_own_property_attributes(
                intl,
                &RuntimePropertyKey::String(JsString::from(name)),
                NON_ENUMERABLE_DATA_ATTRIBUTES,
            )?;
        }
        for service in SERVICES {
            let get_spec = format!("Intl.get:{service}");
            let set_spec = format!("Intl.set:{service}");
            let _ = self.define_own_property_from_descriptor(
                intl,
                RuntimePropertyKey::String(JsString::from(service)),
                PropertyDescriptorFields {
                    get: Some(Self::intl_event_target_builtin(&get_spec, None)),
                    set: Some(Self::intl_event_target_builtin(&set_spec, None)),
                    enumerable: Some(false),
                    configurable: Some(true),
                    ..PropertyDescriptorFields::default()
                },
            )?;
        }
        self.intl_to_string_tag(intl, "Intl")?;
        Ok(intl)
    }

    fn intl_service_constructor_value(service: &str, props: ObjectId) -> Value {
        Value::BuiltinFunction(BuiltinFunction {
            kind: BuiltinFunctionKind::IntlConstructor,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(service),
            iterator_handle: None,
            bound_object: Some(props.0),
        })
    }

    /// Materialize (or return the cached) canonical prototype and constructor
    /// property object for an ECMA-402 `Intl` service (`bd-9vouw.142`).
    fn materialize_intl_service(
        &mut self,
        service: &str,
    ) -> Result<(ObjectId, ObjectId), InterpreterError> {
        if !SERVICES.contains(&service) {
            return Err(InterpreterError::TypeError {
                expected: "an Intl service constructor".to_string(),
                got: service.to_string(),
            });
        }
        let proto_key = format!("Intl.{service}");
        let props_key = format!("{INTL_CTOR_PROPS_KEY_PREFIX}{service}");
        if let (Some(&proto), Some(&props)) = (
            self.builtin_prototypes.get(&proto_key),
            self.builtin_prototypes.get(&props_key),
        ) {
            return Ok((proto, props));
        }

        let object_proto = self.ensure_builtin_prototype("Object")?;
        let function_proto = self.ensure_builtin_prototype("Function")?;
        let proto = self.alloc_object_with_prototype(Some(object_proto))?;
        self.intl_to_string_tag(proto, &proto_key)?;

        let props = self.alloc_object_with_prototype(Some(function_proto))?;
        self.set_object_property(props, "length".to_string(), Value::Int(0))?;
        self.set_object_property(props, "name".to_string(), Value::str(service))?;
        self.set_object_property(props, "prototype".to_string(), Value::Object(proto))?;
        self.set_object_property(
            props,
            "supportedLocalesOf".to_string(),
            supported_locales_method(service),
        )?;
        self.mark_builtin_members_non_enumerable(props)?;
        self.mark_materialized_constructor_name_and_length(props)?;
        self.set_own_property_attributes(
            props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;

        let ctor = Self::intl_service_constructor_value(service, props);
        self.set_object_property(proto, "constructor".to_string(), ctor)?;
        self.set_own_property_attributes(
            proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;

        match service {
            "NumberFormat" => {
                let _ = self.define_own_property_from_descriptor(
                    proto,
                    RuntimePropertyKey::String(JsString::from("format")),
                    PropertyDescriptorFields {
                        get: Some(Self::intl_event_target_builtin(
                            "Intl.NumberFormat.getFormat",
                            None,
                        )),
                        enumerable: Some(false),
                        configurable: Some(true),
                        ..PropertyDescriptorFields::default()
                    },
                )?;
                self.install_intl_prototype_methods(
                    proto,
                    service,
                    &[
                        "formatToParts",
                        "formatRange",
                        "formatRangeToParts",
                        "resolvedOptions",
                    ],
                )?;
            }
            "DateTimeFormat" => {
                let _ = self.define_own_property_from_descriptor(
                    proto,
                    RuntimePropertyKey::String(JsString::from("format")),
                    PropertyDescriptorFields {
                        get: Some(Self::intl_event_target_builtin(
                            "Intl.DateTimeFormat.getFormat",
                            None,
                        )),
                        enumerable: Some(false),
                        configurable: Some(true),
                        ..PropertyDescriptorFields::default()
                    },
                )?;
                self.install_intl_prototype_methods(
                    proto,
                    service,
                    &["formatToParts", "resolvedOptions"],
                )?;
            }
            "Collator" => {
                let _ = self.define_own_property_from_descriptor(
                    proto,
                    RuntimePropertyKey::String(JsString::from("compare")),
                    PropertyDescriptorFields {
                        get: Some(Self::intl_event_target_builtin(
                            "Intl.Collator.getCompare",
                            None,
                        )),
                        enumerable: Some(false),
                        configurable: Some(true),
                        ..PropertyDescriptorFields::default()
                    },
                )?;
                self.install_intl_prototype_methods(proto, service, &["resolvedOptions"])?;
            }
            "PluralRules" => {
                self.install_intl_prototype_methods(
                    proto,
                    service,
                    &["select", "resolvedOptions"],
                )?;
            }
            "RelativeTimeFormat" | "ListFormat" => {
                self.install_intl_prototype_methods(
                    proto,
                    service,
                    &["format", "formatToParts", "resolvedOptions"],
                )?;
            }
            "Segmenter" => {
                self.install_intl_prototype_methods(
                    proto,
                    service,
                    &["segment", "resolvedOptions"],
                )?;
            }
            _ => unreachable!("service validated against SERVICES"),
        }

        // Register only after all allocations succeed so memory refusals stay atomic.
        self.mutate_builtin_prototypes(|bp| {
            bp.insert(proto_key, proto);
            bp.insert(props_key, props);
        });
        Ok((proto, props))
    }

    fn install_intl_prototype_methods(
        &mut self,
        proto: ObjectId,
        service: &str,
        methods: &[&str],
    ) -> Result<(), InterpreterError> {
        for &method in methods {
            let specifier = format!("Intl.{service}.{method}");
            let value = Self::intl_event_target_builtin(&specifier, None);
            self.set_object_property(proto, method.to_string(), value)?;
            self.set_own_property_attributes(
                proto,
                &RuntimePropertyKey::String(JsString::from(method)),
                NON_ENUMERABLE_DATA_ATTRIBUTES,
            )?;
        }
        Ok(())
    }

    pub(super) fn ensure_intl_service_prototype(
        &mut self,
        service: &str,
    ) -> Result<ObjectId, InterpreterError> {
        let (proto, _) = self.materialize_intl_service(service)?;
        Ok(proto)
    }

    fn ensure_intl_service_constructor(
        &mut self,
        service: &str,
    ) -> Result<Value, InterpreterError> {
        let (_, props) = self.materialize_intl_service(service)?;
        Ok(Self::intl_service_constructor_value(service, props))
    }

    fn intl_checked_resolved_id(
        &self,
        object_id: ObjectId,
        service: &str,
    ) -> Result<ObjectId, InterpreterError> {
        let expected_brand = format!("Intl.{service}");
        self.heap
            .get(object_id.0 as usize)
            .filter(|object| object.brand() == Some(expected_brand.as_str()))
            .and_then(HeapObject::intl_resolved_id)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: format!("an Intl.{service} object"),
                got: "an object without matching Intl state".to_string(),
            })
    }

    fn intl_receiver_object_id(
        &self,
        receiver: &Value,
        service: &str,
    ) -> Result<(ObjectId, ObjectId), InterpreterError> {
        let Value::Object(object_id) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: format!("an Intl.{service} object"),
                got: receiver.type_name().to_string(),
            });
        };
        let resolved = self.intl_checked_resolved_id(*object_id, service)?;
        Ok((*object_id, resolved))
    }

    fn intl_owner_with_lazy_accessor(
        &self,
        start: ObjectId,
        key: &RuntimePropertyKey,
        spec: &str,
    ) -> Option<ObjectId> {
        let mut current = Some(start);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let id = current?;
            let object = self.heap.get(id.0 as usize)?;
            if let Some(Value::Accessor { get, set }) = object.own_runtime_property_value(key) {
                let matches_get = get.as_deref().is_some_and(|v| {
                    matches!(v, Value::BuiltinFunction(b)
                        if b.kind == BuiltinFunctionKind::EventTargetMethod
                            && b.module_specifier.0.as_deref() == Some(spec))
                });
                let matches_set = set.as_deref().is_some_and(|v| {
                    matches!(v, Value::BuiltinFunction(b)
                        if b.kind == BuiltinFunctionKind::EventTargetMethod
                            && b.module_specifier.0.as_deref() == Some(spec))
                });
                if matches_get || matches_set {
                    return Some(id);
                }
                return None;
            }
            if object.contains_own_runtime_property(key) {
                return None;
            }
            current = object.prototype;
        }
        None
    }

    /// Dispatch for ECMA-402 `Intl` lazy constructor accessors, bound
    /// `format`/`compare` getters and formatters, and prototype methods
    /// (`bd-9vouw.142`).
    pub(super) fn intl_prototype_or_accessor_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        spec: &str,
        receiver: &Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if let Some(service) = spec.strip_prefix("Intl.get:") {
            let ctor = self.ensure_intl_service_constructor(service)?;
            let key = RuntimePropertyKey::String(JsString::from(service));
            if let Value::Object(recv_id) = receiver
                && let Some(owner_id) = self.intl_owner_with_lazy_accessor(*recv_id, &key, spec)
            {
                let _ = self.define_own_property_from_descriptor(
                    owner_id,
                    key,
                    PropertyDescriptorFields {
                        value: Some(ctor.clone()),
                        writable: Some(true),
                        enumerable: Some(false),
                        configurable: Some(true),
                        ..PropertyDescriptorFields::default()
                    },
                )?;
            }
            return Ok(ctor);
        }
        if let Some(service) = spec.strip_prefix("Intl.set:") {
            let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            let mut label = self.join_arg_range_label(args)?;
            if let Some(exec_ctx) = self.active_execution_context_label() {
                label = label.join(exec_ctx);
            }
            if let Value::Object(target_id) = receiver {
                let key = RuntimePropertyKey::String(JsString::from(service));
                let is_owner =
                    self.intl_owner_with_lazy_accessor(*target_id, &key, spec) == Some(*target_id);
                let _ = self.define_own_property_from_descriptor(
                    *target_id,
                    key,
                    PropertyDescriptorFields {
                        value: Some(value),
                        writable: Some(true),
                        enumerable: Some(!is_owner),
                        configurable: Some(true),
                        ..PropertyDescriptorFields::default()
                    },
                )?;
                if label != Label::Public {
                    self.join_object_mutation_label(*target_id, &label)?;
                }
            }
            return Ok(Value::Undefined);
        }

        let Some(rest) = spec.strip_prefix("Intl.") else {
            return Err(InterpreterError::TypeError {
                expected: "an Intl prototype method".to_string(),
                got: spec.to_string(),
            });
        };
        let Some((service, method)) = rest.split_once('.') else {
            return Err(InterpreterError::TypeError {
                expected: "an Intl prototype method".to_string(),
                got: spec.to_string(),
            });
        };

        match (service, method) {
            ("NumberFormat", "getFormat")
            | ("DateTimeFormat", "getFormat")
            | ("Collator", "getCompare") => {
                let (object_id, resolved) = self.intl_receiver_object_id(receiver, service)?;
                let mut observed = self
                    .take_pending_hostcall_result_label()
                    .unwrap_or(Label::Public);
                if let Some(exec_ctx) = self.active_execution_context_label() {
                    observed = observed.join(exec_ctx);
                }
                if let Some(obj_label) = self.object_mutation_labels.get(&object_id) {
                    observed = observed.join(obj_label);
                }
                if let Some(resolved_label) = self.object_mutation_labels.get(&resolved) {
                    observed = observed.join(resolved_label);
                }
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                let bound_spec = if service == "Collator" {
                    "Intl.Collator.boundCompare"
                } else if service == "NumberFormat" {
                    "Intl.NumberFormat.boundFormat"
                } else {
                    "Intl.DateTimeFormat.boundFormat"
                };
                Ok(Self::intl_event_target_builtin(
                    bound_spec,
                    Some(object_id.0),
                ))
            }
            ("NumberFormat", "boundFormat")
            | ("DateTimeFormat", "boundFormat")
            | ("Collator", "boundCompare") => {
                let Some(object_id) = builtin.bound_object.map(ObjectId) else {
                    return Err(InterpreterError::TypeError {
                        expected: format!("a bound Intl.{service} formatter"),
                        got: "missing bound receiver".to_string(),
                    });
                };
                let resolved = self.intl_checked_resolved_id(object_id, service)?;
                let target_method = if method == "boundCompare" {
                    "compare"
                } else {
                    "format"
                };
                self.intl_method_on_receiver(
                    module,
                    service,
                    target_method,
                    object_id,
                    resolved,
                    args,
                )
            }
            _ => {
                let (object_id, resolved) = self.intl_receiver_object_id(receiver, service)?;
                self.intl_method_on_receiver(module, service, method, object_id, resolved, args)
            }
        }
    }

    /// Install one intrinsic's actual property descriptors in the existing
    /// realm prototype registry. These objects participate in ordinary
    /// mutation, GC and execution-seed restoration like the other intrinsics.
    pub(super) fn install_intl_prototype_members(
        &mut self,
        service: &str,
        prototype: ObjectId,
    ) -> Result<(), InterpreterError> {
        if service_name(service).is_none() {
            return Ok(());
        }
        self.install_prototype_constructor(prototype, service_constructor(service))?;
        let methods: &[&str] = match service {
            "NumberFormat" => &[
                "format",
                "formatToParts",
                "formatRange",
                "formatRangeToParts",
                "resolvedOptions",
            ],
            "DateTimeFormat" => &["format", "formatToParts", "resolvedOptions"],
            "Collator" => &["compare", "resolvedOptions"],
            "RelativeTimeFormat" | "ListFormat" => &["format", "formatToParts", "resolvedOptions"],
            "Segmenter" => &["segment", "resolvedOptions"],
            _ => &["select", "resolvedOptions"],
        };
        for method in methods {
            let key = RuntimePropertyKey::String(JsString::from(*method));
            if bound_service_method(service, method) {
                self.define_accessor_property(
                    prototype,
                    key.clone(),
                    Value::BuiltinFunction(BuiltinFunction::prototype_getter(service, method)),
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
            } else {
                self.set_object_runtime_property(
                    prototype,
                    key.clone(),
                    service_method(service, method, None),
                )?;
                self.set_own_property_attributes(prototype, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
            }
        }
        self.intl_to_string_tag(prototype, &format!("Intl.{service}"))
    }

    /// The initialized internal slots, rather than a prototype or public
    /// @@toStringTag, authenticate each service. A Proxy does not acquire its
    /// target's Intl slots; a different Intl service is also incompatible.
    fn intl_service_receiver(
        &mut self,
        service: &str,
        receiver: &Value,
    ) -> Result<(ObjectId, ObjectId), InterpreterError> {
        let Value::Object(object) = receiver else {
            return Err(InterpreterError::TypeError {
                expected: format!("an initialized Intl.{service} receiver"),
                got: receiver.type_name().to_string(),
            });
        };
        let brand = format!("Intl.{service}");
        let resolved = self
            .heap
            .get(object.0 as usize)
            .filter(|object| object.brand() == Some(brand.as_str()))
            .and_then(HeapObject::intl_resolved_id)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: format!("an initialized {brand} receiver"),
                got: "an object without matching Intl internal slots".to_string(),
            })?;
        if let Some(label) = self.object_mutation_labels.get(object).cloned() {
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok((*object, resolved))
    }

    pub(super) fn intl_bound_method_getter(
        &mut self,
        service: &str,
        method: &str,
        receiver: &Value,
    ) -> Result<Value, InterpreterError> {
        let (object, _) = self.intl_service_receiver(service, receiver)?;
        // Builtin identity includes the immutable private object handle. The
        // same receiver therefore returns the same callable identity, whose
        // mutable own properties use the ordinary builtin backing registry.
        Ok(service_method(service, method, Some(object)))
    }

    /// ECMA-402 preserves callable construction only for these three legacy
    /// services. The others require [[Construct]] before reading arguments.
    pub(super) fn call_intl_constructor(
        &mut self,
        module: &Ir3Module,
        service: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if !matches!(service, "NumberFormat" | "DateTimeFormat" | "Collator") {
            return Err(InterpreterError::TypeError {
                expected: format!("new Intl.{service}(...)"),
                got: format!("Intl.{service} called without new"),
            });
        }
        self.construct_intl_service(module, service, args)
    }

    fn intl_to_string_tag(&mut self, object: ObjectId, tag: &str) -> Result<(), InterpreterError> {
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        self.set_object_runtime_property(object, key.clone(), Value::str(tag))?;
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

    /// `new Intl.<service>(locales, options)` with its intrinsic prototype.
    /// The ordinary builtin construction boundary replaces that prototype
    /// when an explicit new.target chooses a subclass or custom object.
    pub(super) fn construct_intl_service(
        &mut self,
        module: &Ir3Module,
        service: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let locales = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let selected = self.intl_resolved_locale(module, service, &locales)?;
        let requested = selected.as_ref().map(|selected| selected.locale.clone());
        if matches!(options, Value::Null) {
            return Err(InterpreterError::TypeError {
                expected: format!("an options object for Intl.{service}"),
                got: "null".to_string(),
            });
        }
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?)
            .join(&self.intl_locale_list_label(&locales));
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Value::Object(opt_id) = options
            && let Some(mutation_label) = self.object_mutation_labels.get(&opt_id)
        {
            observed = observed.join(mutation_label);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        let resolved = match service {
            "NumberFormat" => {
                self.intl_number_format_options(module, selected.as_ref(), &options)?
            }
            "DateTimeFormat" => self.intl_date_time_format_options(
                module,
                selected.as_ref(),
                &options,
                DateOptionsFor::Constructor,
                &ShownIn::Asked,
            )?,
            "Collator" => self.intl_collator_options(module, requested, &options)?,
            "PluralRules" => self.intl_plural_rules_options(module, requested, &options)?,
            "RelativeTimeFormat" => {
                self.intl_relative_time_format_options(module, requested, &options)?
            }
            "ListFormat" => self.intl_list_format_options(module, requested, &options)?,
            "Segmenter" => self.intl_segmenter_options(module, requested, &options)?,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "an Intl service constructor".to_string(),
                    got: other.to_string(),
                });
            }
        };
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            observed = observed.join(&pending);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        if let Some(selected) = &selected {
            intl_check_locale_extensions(service, selected, &resolved)?;
        }
        let resolved_id = self.alloc_object_with_properties(&resolved)?;
        // Short-name intrinsics (`NumberFormat.prototype`) carry the realm
        // accessor table. Instances follow the lazy `Intl.<Service>` prototype
        // that `IntlConstructor`'s `.prototype` already returns, including
        // formatToParts and the labeled bound getters.
        self.ensure_builtin_prototype(service)?;
        let prototype = self.ensure_intl_service_prototype(service)?;
        let object = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_object_brand(object, &format!("Intl.{service}"))?;
        self.set_host_slots(object, HostObjectSlots::IntlResolved(resolved_id))?;
        if observed != Label::Public {
            self.taint_intl_object_properties(resolved_id, &observed)?;
            self.join_object_mutation_label(object, &observed)?;
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(Value::Object(object))
    }

    /// Service methods use the actual receiver. Only the three legacy
    /// accessor-created functions retain an initialized receiver privately.
    pub(super) fn intl_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let name = builtin
            .module_specifier
            .0
            .as_deref()
            .unwrap_or_default()
            .to_string();
        let (service, method) = name.split_once('.').unwrap_or(("", ""));
        if service == "Segments" {
            return self.intl_segments_method(module, builtin, method, args);
        }
        if method == "supportedLocalesOf" && service_name(service).is_some() {
            return self.intl_supported_locales(module, service, args);
        }
        let receiver = if bound_service_method(service, method) {
            builtin
                .bound_object
                .map(|object| Value::Object(ObjectId(object)))
                .unwrap_or(receiver)
        } else {
            receiver
        };
        let (bound_id, resolved) = self.intl_service_receiver(service, &receiver)?;
        self.intl_method_on_receiver(module, service, method, bound_id, resolved, args)
    }

    fn intl_method_on_receiver(
        &mut self,
        module: &Ir3Module,
        service: &str,
        method: &str,
        bound_id: ObjectId,
        resolved: ObjectId,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Some(bound_label) = self.object_mutation_labels.get(&bound_id) {
            observed = observed.join(bound_label);
        }
        if let Some(resolved_label) = self.object_mutation_labels.get(&resolved) {
            observed = observed.join(resolved_label);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        let arg = |core: &Self, index: u32| -> Result<Value, InterpreterError> {
            Ok(core.builtin_arg(args, index)?.unwrap_or(Value::Undefined))
        };
        match method {
            "resolvedOptions" => {
                let copy = self.alloc_object_with_prototype(None)?;
                let entries: Vec<(String, Value)> = self
                    .heap
                    .get(resolved.0 as usize)
                    .map(|object| {
                        object
                            .properties
                            .exact_entries()
                            .into_iter()
                            .map(|(key, value)| (key.to_string(), value.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                for (key, value) in entries {
                    let value = match value {
                        // pluralCategories: a fresh array each call.
                        Value::Object(list) => {
                            let values = self.array_like_values(list)?;
                            let array = self.alloc_array_from_values(&values)?;
                            if observed != Label::Public {
                                self.taint_intl_object_properties(array, &observed)?;
                            }
                            Value::Object(array)
                        }
                        other => other,
                    };
                    self.set_object_property(copy, key, value)?;
                }
                if observed != Label::Public {
                    self.taint_intl_object_properties(copy, &observed)?;
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                Ok(Value::Object(copy))
            }
            "segment" if service == "Segmenter" => {
                let input = arg(self, 0)?;
                let input = self.intl_to_js_string(module, input)?;
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                self.intl_segment(resolved, input)
            }
            "formatRange" | "formatRangeToParts" if service == "NumberFormat" => {
                let (start, end) = (arg(self, 0)?, arg(self, 1)?);
                // Both arguments must be present before invoking either
                // conversion hook. Check NaN only after both conversions.
                if matches!(start, Value::Undefined) || matches!(end, Value::Undefined) {
                    return Err(InterpreterError::TypeError {
                        expected: "two defined number range endpoints".to_string(),
                        got: "undefined".to_string(),
                    });
                }
                let start = self.intl_numeric_primitive(module, start, &mut observed)?;
                let start = Self::intl_numeric_value(&start)?;
                let end = self.intl_numeric_primitive(module, end, &mut observed)?;
                let end = Self::intl_numeric_value(&end)?;
                if [start, end]
                    .iter()
                    .any(|n| matches!(n, number_locale::NumberLocaleValue::Number(v) if v.is_nan()))
                {
                    return Err(InterpreterError::RangeError {
                        message: "Invalid number range endpoint: NaN".to_string(),
                    });
                }
                let (locale, options) = self.intl_number_options_from(resolved)?;
                self.intl_number_range([start, end], &locale, &options, method, &observed)
            }
            "format" | "formatToParts" if service == "NumberFormat" => {
                let primitive =
                    self.intl_numeric_primitive(module, arg(self, 0)?, &mut observed)?;
                let number = Self::intl_numeric_value(&primitive)?;
                let (locale, options) = self.intl_number_options_from(resolved)?;
                let formatted =
                    self.intl_format_numeric_result(number, &locale, &options, method)?;
                if observed != Label::Public {
                    if let Value::Object(array_id) = &formatted {
                        let array_id = *array_id;
                        let elements = self.array_like_values(array_id)?;
                        for element in elements {
                            if let Value::Object(part) = element {
                                self.taint_intl_object_properties(part, &observed)?;
                            }
                        }
                        self.taint_intl_object_properties(array_id, &observed)?;
                    }
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                Ok(formatted)
            }
            // ECMA-402 17.3.3-4: ToNumber(value), ToString(unit), then the
            // pattern for the unit, sign and plural category.
            "format" | "formatToParts" if service == "RelativeTimeFormat" => {
                let value = self.intl_to_number(module, arg(self, 0)?)?;
                let unit = arg(self, 1)?;
                let unit = self.intl_to_string(module, unit)?;
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                let parts = self.intl_relative_time_parts(resolved, value, &unit, method)?;
                self.intl_parts_result_with_label(method, parts, &observed)
            }
            // ECMA-402 13.3.3-4: StringListFromIterable, then the patterns.
            "format" | "formatToParts" if service == "ListFormat" => {
                let items = match arg(self, 0)? {
                    Value::Undefined => Vec::new(),
                    _ => self.intl_string_list(module, args)?,
                };
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                self.intl_list_result_with_label(resolved, &items, method, &observed)
            }
            // format and formatToParts (ECMA-402 11.4.3, 11.4.4) lay out
            // the same pieces; formatToParts returns them as { type, value }.
            "format" | "formatToParts" => {
                let date = arg(self, 0)?;
                let time = match date {
                    Value::Undefined => {
                        let now = self.dispatch_builtin_hostcall(
                            "builtin:DateNow",
                            RegRange {
                                start: args.start,
                                count: 0,
                            },
                            Some(module),
                        )?;
                        self.intl_to_number(module, now)?
                    }
                    // ECMA-402 DateTimeFormat converts even a Date through
                    // ToNumber: an own valueOf/@@toPrimitive must run. Reading
                    // the former __timestamp property here both skipped that
                    // conversion and let plain objects forge a Date value.
                    other => self.intl_to_number(module, other)?,
                };
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                if !time.is_finite() || time.abs() > 8.64e15 {
                    return Err(InterpreterError::RangeError {
                        message: "Invalid time value".to_string(),
                    });
                }
                let request = self.intl_date_request_from(resolved)?;
                let parts = self
                    .intl_format_date_parts(time.trunc(), &request)
                    .map_err(|what| InterpreterError::TypeError {
                        expected: "a date Intl.DateTimeFormat formats".to_string(),
                        got: what,
                    })?;
                if method == "format" {
                    if observed != Label::Public {
                        self.replace_pending_hostcall_result_label(Some(observed))?;
                    }
                    return Ok(Value::str(parts.joined()));
                }
                let mut list = Vec::with_capacity(parts.0.len());
                for (kind, text) in parts.0 {
                    let part = self.alloc_object_with_properties(&[
                        ("type", Value::str(kind.name())),
                        ("value", Value::str(text)),
                    ])?;
                    if observed != Label::Public {
                        self.taint_intl_object_properties(part, &observed)?;
                    }
                    list.push(Value::Object(part));
                }
                let array = self.alloc_array_from_values(&list)?;
                if observed != Label::Public {
                    self.taint_intl_object_properties(array, &observed)?;
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                Ok(Value::Object(array))
            }
            "compare" => {
                let (a, b) = (arg(self, 0)?, arg(self, 1)?);
                let a = self.intl_to_string(module, a)?;
                let b = self.intl_to_string(module, b)?;
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                let options = self.intl_collation_options_from(resolved);
                let ordering = collation::locale_compare(&a, &b, &options);
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                Ok(Value::Int(ordering as i64))
            }
            "select" => {
                let number = self.intl_to_number(module, arg(self, 0)?)?;
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&pending);
                }
                let locale = self.intl_resolved_string(resolved, "locale");
                let ordinal = self.intl_resolved_string(resolved, "type") == "ordinal";
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                Ok(Value::str(intl_plural_category(&locale, ordinal, number)))
            }
            other => Err(InterpreterError::TypeError {
                expected: "an Intl service method".to_string(),
                got: other.to_string(),
            }),
        }
    }

    /// `Intl.getCanonicalLocales(locales)` (ECMA-402 8.3.1).
    pub(super) fn intl_get_canonical_locales(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let locales = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?)
            .join(&self.intl_locale_list_label(&locales));
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        let list: Vec<Value> = self
            .intl_locale_list(module, &locales)?
            .into_iter()
            .map(Value::str)
            .collect();
        let array = self.alloc_array_from_values(&list)?;
        if observed != Label::Public {
            self.taint_intl_object_properties(array, &observed)?;
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(Value::Object(array))
    }

    /// `Intl.supportedValuesOf(key)` (ECMA-402 8.3.2): what the services here
    /// take, which is less than what ICU does. DateTimeFormat knows one
    /// calendar, Collator only the usual order, and NumberFormat one numbering
    /// system for every language; a few languages have another of their own.
    pub(super) fn intl_supported_values_of(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let key = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let key = self.intl_to_string(module, key)?;
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        let values: Vec<Value> = match key.as_str() {
            "calendar" => vec![Value::str("gregory")],
            "collation" => Vec::new(),
            "currency" => number_locale::CURRENCIES
                .split(' ')
                .map(Value::str)
                .collect(),
            "numberingSystem" => vec![Value::str("latn")],
            "timeZone" => time_zones::reported_names().map(Value::str).collect(),
            "unit" => number_locale::unit_names().map(Value::str).collect(),
            _ => {
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                return Err(InterpreterError::RangeError {
                    message: format!("Invalid key : {key}"),
                });
            }
        };
        let array = self.alloc_array_from_values(&values)?;
        if observed != Label::Public {
            self.taint_intl_object_properties(array, &observed)?;
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(Value::Object(array))
    }

    pub(super) fn taint_intl_object_properties(
        &mut self,
        object_id: ObjectId,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if *label == Label::Public {
            return Ok(());
        }
        self.join_object_mutation_label(object_id, label)?;
        let keys: Vec<RuntimePropertyKey> = self
            .heap
            .get(object_id.0 as usize)
            .map(|object| {
                object
                    .properties
                    .keys()
                    .map(|key| RuntimePropertyKey::String(JsString::from(key.as_str())))
                    .collect()
            })
            .unwrap_or_default();
        for key in keys {
            self.set_own_runtime_property_label(object_id, &key, label)?;
        }
        Ok(())
    }

    fn intl_locale_list_label(&self, locales: &Value) -> Label {
        let Value::Object(list) = locales else {
            return Label::Public;
        };
        let mut observed = self
            .object_mutation_labels
            .get(list)
            .cloned()
            .unwrap_or(Label::Public);
        if let Some(labels) = self
            .heap
            .get(list.0 as usize)
            .and_then(HeapObject::property_labels)
        {
            for prop_label in labels.values() {
                observed = observed.join(prop_label);
            }
        }
        observed
    }

    /// SupportedLocales (ECMA-402 9.2.8-10). This static method uses its
    /// intrinsic service's inventory, independently of the call receiver.
    fn intl_supported_locales(
        &mut self,
        module: &Ir3Module,
        service: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let locales = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let saved = self.begin_property_observation([])?;
        let mut retained_bytes = 0u64;
        let outcome = (|| {
            // Canonicalize the entire list before touching options, even
            // when no requested locale can match this service.
            let requested = self.intl_locale_list(module, &locales)?;
            let bytes = requested.iter().fold(0u64, |bytes, locale| {
                bytes.saturating_add((locale.len() as u64).saturating_mul(3).saturating_add(256))
            });
            self.json_reserve_temporary(bytes)?;
            retained_bytes = bytes;
            if !matches!(options, Value::Undefined) {
                if matches!(options, Value::Null) {
                    return Err(InterpreterError::TypeError {
                        expected: format!(
                            "an options object for Intl.{service}.supportedLocalesOf"
                        ),
                        got: "null".to_string(),
                    });
                }
                // ToObject must box primitives before Get, so an inherited
                // getter receives the wrapper. Callable objects retain
                // their own properties and their original receiver.
                let options = if options.is_object_like() {
                    options
                } else {
                    Value::Object(self.alloc_primitive_wrapper(options)?)
                };
                let matcher = self.get_v(
                    module,
                    &options,
                    &RuntimePropertyKey::String(JsString::from("localeMatcher")),
                )?;
                self.observe_scoped_callback_result()?;
                if !matches!(matcher, Value::Undefined) {
                    let matcher = self.intl_to_string(module, matcher)?;
                    self.observe_scoped_callback_result()?;
                    if !matches!(matcher.as_str(), "lookup" | "best fit") {
                        return Err(InterpreterError::RangeError {
                            message: format!(
                                "Value {matcher} out of range for Intl.{service} options property localeMatcher"
                            ),
                        });
                    }
                }
            }
            // The implementation-defined best-fit matcher uses the same
            // deterministic lookup as the explicit lookup matcher.
            let mut supported = Vec::new();
            for locale in requested {
                if self.intl_lookup_locale(service, &locale)?.is_some() {
                    // Keep the canonical request, including extensions;
                    // only constructor resolution returns the provider tag.
                    supported.push(Value::str(locale));
                }
            }
            Ok(Value::Object(self.alloc_array_from_values(&supported)?))
        })();
        self.json_release_temporary(retained_bytes);
        self.finish_property_read_observation(saved, outcome)
    }

    /// BestAvailableLocale. No provider tag contains an extension, so
    /// right-to-left truncation also removes Unicode locale extensions
    /// before any provider can match, as LookupSupportedLocales requires.
    fn intl_lookup_locale<'a>(
        &mut self,
        service: &str,
        locale: &'a str,
    ) -> Result<Option<&'a str>, InterpreterError> {
        let mut candidate = locale;
        loop {
            self.json_charge_work()?;
            if intl_has_locale(service, candidate) {
                return Ok(Some(candidate));
            }
            let Some(mut position) = candidate.rfind('-') else {
                return Ok(None);
            };
            // Remove a singleton together with its last remaining subtag.
            if position >= 2 && candidate.as_bytes()[position - 2] == b'-' {
                position -= 2;
            }
            candidate = &candidate[..position];
        }
    }

    fn intl_resolved_locale(
        &mut self,
        module: &Ir3Module,
        service: &str,
        locales: &Value,
    ) -> Result<Option<IntlLocaleSelection>, InterpreterError> {
        let requested = self.intl_locale_list(module, locales)?;
        for locale in requested {
            if let Some(provider) = self.intl_lookup_locale(service, &locale)? {
                return Ok(Some(IntlLocaleSelection {
                    locale: provider.to_string(),
                    keywords: intl_locale_extension_requests(service, &locale),
                }));
            }
        }
        // Each service explicitly registers the en-US default. Fallback
        // is for construction only; it never adds supportedLocalesOf tags.
        Ok(None)
    }

    /// CanonicalizeLocaleList (ECMA-402 9.2.1). Capture length once, then
    /// interleave HasProperty, Get and ToString. Copying element storage first
    /// loses holes, inherited indices, getters, Proxy traps and their order.
    pub(super) fn intl_locale_list(
        &mut self,
        module: &Ir3Module,
        locales: &Value,
    ) -> Result<Vec<String>, InterpreterError> {
        let saved = self.begin_property_observation([])?;
        let mut retained_bytes = 0u64;
        let outcome = (|| {
            if matches!(locales, Value::Undefined) {
                return Ok(Vec::new());
            }
            let mut canonical = Vec::new();
            let mut seen = BTreeSet::new();
            if let Value::Str(_) = locales {
                self.intl_append_locale(
                    module,
                    locales.clone(),
                    &mut canonical,
                    &mut seen,
                    &mut retained_bytes,
                )?;
                return Ok(canonical);
            }
            if matches!(locales, Value::Null) {
                return Err(InterpreterError::TypeError {
                    expected: "an object-coercible locale list".to_string(),
                    got: "null".to_string(),
                });
            }
            let (object, receiver) = if locales.is_object_like() {
                let Some(object) = self.own_property_holder(Some(module), locales, true)? else {
                    return Ok(canonical);
                };
                (object, locales.clone())
            } else {
                // ToObject also applies to numbers, booleans, symbols and
                // BigInts. Usually their length is absent, but inherited
                // accessors must see the wrapper as their receiver.
                let object = self.alloc_primitive_wrapper(locales.clone())?;
                (object, Value::Object(object))
            };
            let length = self.json_reviver_array_length(Some(module), object, receiver.clone())?;
            for index in 0..length {
                // Even an all-hole array-like is guest-controlled native
                // work. Keep cancellation and the instruction limit active.
                self.json_charge_work()?;
                let key = Self::generic_index_key(index);
                let present =
                    self.proxy_aware_has_runtime_property(Some(module), object, &key, 0)?;
                self.observe_scoped_callback_result()?;
                if !present {
                    continue;
                }
                let value =
                    self.iterator_protocol_property(Some(module), object, &key, receiver.clone())?;
                self.intl_append_locale(
                    module,
                    value,
                    &mut canonical,
                    &mut seen,
                    &mut retained_bytes,
                )?;
            }
            Ok(canonical)
        })();
        // Retained tags are charged across guest callbacks and released on
        // every exit, including a getter/conversion throw or budget refusal.
        self.json_release_temporary(retained_bytes);
        self.finish_property_read_observation(saved, outcome)
    }

    fn intl_append_locale(
        &mut self,
        module: &Ir3Module,
        value: Value,
        canonical: &mut Vec<String>,
        seen: &mut BTreeSet<String>,
        retained_bytes: &mut u64,
    ) -> Result<(), InterpreterError> {
        if !matches!(value, Value::Str(_)) && !value.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "a string or object locale tag".to_string(),
                got: value.type_name().to_string(),
            });
        }
        let text = self.conversion_to_string(Some(module), value)?;
        self.observe_scoped_callback_result()?;
        // Structural validation retains subtag slices and the set of
        // variants as well as the canonical string.
        let scratch = (text.len() as u64).saturating_mul(32).saturating_add(256);
        self.json_reserve_temporary(scratch)?;
        let tag = text.to_string();
        let result = canonicalize_locale_tag(&tag).ok_or_else(|| InterpreterError::RangeError {
            message: format!("Incorrect locale information provided: {tag}"),
        });
        self.json_release_temporary(scratch);
        let tag = result?;
        if !seen.contains(&tag) {
            // Covers both owned strings, vector growth and tree bookkeeping.
            let bytes = (tag.len() as u64).saturating_mul(2).saturating_add(256);
            self.json_reserve_temporary(bytes)?;
            *retained_bytes = retained_bytes.saturating_add(bytes);
            seen.insert(tag.clone());
            canonical.push(tag);
        }
        Ok(())
    }

    fn intl_option(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
    ) -> Result<Value, InterpreterError> {
        let prior = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        match options {
            Value::Object(id) => {
                let prop_key = RuntimePropertyKey::String(JsString::from(key));
                let mut observed = prior.join(&self.runtime_property_label(*id, &prop_key));
                if let Some(mutation_label) = self.object_mutation_labels.get(id) {
                    observed = observed.join(mutation_label);
                }
                let value =
                    self.proxy_aware_get_property(Some(module), *id, key, options.clone(), 0)?;
                if let Some(getter_label) = self.take_pending_hostcall_result_label() {
                    observed = observed.join(&getter_label);
                }
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                Ok(value)
            }
            _ => {
                if prior != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(prior))?;
                }
                Ok(Value::Undefined)
            }
        }
    }

    /// GetOption for a string option restricted to `allowed`.
    pub(super) fn intl_string_option(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
        allowed: &[&str],
        service: &str,
    ) -> Result<Option<String>, InterpreterError> {
        let value = self.intl_option(module, options, key)?;
        if matches!(value, Value::Undefined) {
            return Ok(None);
        }
        let text = self.intl_to_string(module, value)?;
        if !allowed.contains(&text.as_str()) {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Value {text} out of range for Intl.{service} options property {key}"
                ),
            });
        }
        Ok(Some(text))
    }

    fn intl_bool_option(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        key: &str,
    ) -> Result<Option<bool>, InterpreterError> {
        let value = self.intl_option(module, options, key)?;
        Ok((!matches!(value, Value::Undefined)).then(|| value.is_truthy()))
    }

    pub(super) fn intl_refusal(service: &str, what: String) -> InterpreterError {
        InterpreterError::TypeError {
            expected: format!("a locale and options Intl.{service} supports"),
            got: what,
        }
    }

    fn intl_number_error(error: number_locale::NumberLocaleError) -> InterpreterError {
        match error {
            number_locale::NumberLocaleError::Range(message) => {
                InterpreterError::RangeError { message }
            }
            number_locale::NumberLocaleError::Type(message) => {
                InterpreterError::type_error(message)
            }
            number_locale::NumberLocaleError::Unsupported(what) => {
                Self::intl_refusal("NumberFormat", what)
            }
        }
    }

    /// DefaultNumberOption, without a fallback: callers distinguish an
    /// absent fraction bound from an explicitly supplied value. Validate
    /// before flooring, and perform ToNumber rather than ToString.
    fn intl_number_option_value(
        &mut self,
        module: &Ir3Module,
        value: Value,
        key: &str,
        minimum: u32,
        maximum: u32,
    ) -> Result<Option<u32>, InterpreterError> {
        if matches!(value, Value::Undefined) {
            return Ok(None);
        }
        let number = self.intl_to_number(module, value)?;
        if !(f64::from(minimum)..=f64::from(maximum)).contains(&number) {
            return Err(InterpreterError::RangeError {
                message: format!("{key} value is out of range."),
            });
        }
        Ok(Some(number.floor() as u32))
    }

    /// What SetNumberFormatDigitOptions reads; `digit_limits` has the rest.
    /// Acquire the four precision values before reading rounding policy,
    /// then convert only the precision families that will be applied.
    /// Getter and valueOf ordering is observable even for ignored bounds.
    fn intl_number_format_digit_options(
        &mut self,
        module: &Ir3Module,
        options: &Value,
        parsed: &mut number_locale::NumberLocaleOptions,
    ) -> Result<(), InterpreterError> {
        const SERVICE: &str = "NumberFormat";
        let integer = self.intl_option(module, options, "minimumIntegerDigits")?;
        parsed.minimum_integer_digits = self
            .intl_number_option_value(module, integer, "minimumIntegerDigits", 1, 21)?
            .unwrap_or(1);
        let mut retained = 0;
        let outcome = (|| {
            let mut precision = [
                Value::Undefined,
                Value::Undefined,
                Value::Undefined,
                Value::Undefined,
            ];
            // Values returned by earlier getters remain native locals while
            // subsequent getters run. Admit their payloads and prevent a
            // nested collection from losing these temporarily held objects.
            self.gc_nested_request = None;
            for (slot, key) in precision.iter_mut().zip([
                "minimumFractionDigits",
                "maximumFractionDigits",
                "minimumSignificantDigits",
                "maximumSignificantDigits",
            ]) {
                *slot = self.intl_option(module, options, key)?;
                StringOutputBuffer::reserve(self, &mut retained, Self::estimate_value_bytes(slot))?;
            }
            let increment = self.intl_option(module, options, "roundingIncrement")?;
            parsed.rounding_increment = self
                .intl_number_option_value(module, increment, "roundingIncrement", 1, 5000)?
                .unwrap_or(1);
            if !number_locale::ROUNDING_INCREMENTS.contains(&parsed.rounding_increment) {
                return Err(InterpreterError::RangeError {
                    message: "roundingIncrement value is out of range.".to_string(),
                });
            }
            parsed.rounding_mode = self
                .intl_string_option(
                    module,
                    options,
                    "roundingMode",
                    number_locale::RoundingMode::NAMES,
                    SERVICE,
                )?
                .and_then(|name| number_locale::RoundingMode::from_name(&name))
                .unwrap_or_default();
            parsed.rounding_priority = self
                .intl_string_option(
                    module,
                    options,
                    "roundingPriority",
                    number_locale::RoundingPriority::NAMES,
                    SERVICE,
                )?
                .and_then(|name| number_locale::RoundingPriority::from_name(&name))
                .unwrap_or_default();
            parsed.strip_trailing_zeros_if_integer = self
                .intl_string_option(
                    module,
                    options,
                    "trailingZeroDisplay",
                    &["auto", "stripIfInteger"],
                    SERVICE,
                )?
                .is_some_and(|name| name == "stripIfInteger");
            let [
                minimum_fraction,
                maximum_fraction,
                minimum_significant,
                maximum_significant,
            ] = precision;
            if !matches!(minimum_significant, Value::Undefined)
                || !matches!(maximum_significant, Value::Undefined)
            {
                let minimum = self
                    .intl_number_option_value(
                        module,
                        minimum_significant,
                        "minimumSignificantDigits",
                        1,
                        21,
                    )?
                    .unwrap_or(1);
                let maximum = self
                    .intl_number_option_value(
                        module,
                        maximum_significant,
                        "maximumSignificantDigits",
                        minimum,
                        21,
                    )?
                    .unwrap_or(21);
                parsed.significant_digits = Some((minimum, maximum));
            }
            if parsed.significant_digits.is_none()
                || parsed.rounding_priority != number_locale::RoundingPriority::Auto
            {
                parsed.minimum_fraction_digits = self.intl_number_option_value(
                    module,
                    minimum_fraction,
                    "minimumFractionDigits",
                    0,
                    100,
                )?;
                parsed.maximum_fraction_digits = self.intl_number_option_value(
                    module,
                    maximum_fraction,
                    "maximumFractionDigits",
                    0,
                    100,
                )?;
            }
            Ok(())
        })();
        self.json_release_temporary(retained);
        outcome
    }

    fn intl_number_format_options(
        &mut self,
        module: &Ir3Module,
        selected: Option<&IntlLocaleSelection>,
        options: &Value,
    ) -> Result<Vec<(&'static str, Value)>, InterpreterError> {
        use number_locale::{
            CurrencyDisplay, Grouping, Notation, NumberLocaleOptions, NumberLocaleStyle,
            SignDisplay, Unit, UnitDisplay,
        };
        const SERVICE: &str = "NumberFormat";
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            SERVICE,
        )?;
        let numbering = match self.intl_option(module, options, "numberingSystem")? {
            Value::Undefined => None,
            other => Some(self.intl_to_string(module, other)?),
        };
        if let Some(name) = &numbering
            && !name.split('-').all(|part| {
                (3..=8).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_alphanumeric())
            })
        {
            return Err(InterpreterError::RangeError {
                message: format!("Invalid numberingSystem : {name}"),
            });
        }
        let style = self
            .intl_string_option(
                module,
                options,
                "style",
                &["decimal", "percent", "currency", "unit"],
                SERVICE,
            )?
            .unwrap_or_else(|| "decimal".to_string());
        let currency = match self.intl_option(module, options, "currency")? {
            Value::Undefined => None,
            other => {
                let code = self.intl_to_string(module, other)?;
                if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                    return Err(InterpreterError::RangeError {
                        message: format!("Invalid currency code : {code}"),
                    });
                }
                Some(code.to_ascii_uppercase())
            }
        };
        if style == "currency" && currency.is_none() {
            return Err(InterpreterError::type_error(
                "Currency code is required with currency style.",
            ));
        }
        let currency_display = self
            .intl_string_option(
                module,
                options,
                "currencyDisplay",
                CurrencyDisplay::NAMES,
                SERVICE,
            )?
            .and_then(|name| CurrencyDisplay::from_name(&name))
            .unwrap_or_default();
        let accounting = self
            .intl_string_option(
                module,
                options,
                "currencySign",
                &["standard", "accounting"],
                SERVICE,
            )?
            .is_some_and(|sign| sign == "accounting");
        let unit = match self.intl_option(module, options, "unit")? {
            Value::Undefined => None,
            other => Some(self.intl_to_string(module, other)?),
        };
        let invalid_unit =
            |unit: &str| format!("Invalid unit argument for Intl.{SERVICE}() '{unit}'");
        let unit = match &unit {
            None if style == "unit" => {
                return Err(InterpreterError::type_error(invalid_unit("")));
            }
            None => None,
            Some(name) => Some(Unit::from_identifier(name, Default::default()).ok_or_else(
                || InterpreterError::RangeError {
                    message: invalid_unit(name),
                },
            )?),
        };
        let unit_display = self
            .intl_string_option(module, options, "unitDisplay", UnitDisplay::NAMES, SERVICE)?
            .and_then(|name| UnitDisplay::from_name(&name))
            .unwrap_or_default();
        let locale_style = match (style.as_str(), currency, unit) {
            ("percent", ..) => NumberLocaleStyle::Percent,
            ("currency", Some(code), _) => NumberLocaleStyle::Currency(code),
            ("unit", _, Some(unit)) => NumberLocaleStyle::Unit(unit.shown(unit_display)),
            _ => NumberLocaleStyle::Decimal,
        };
        let notation = self
            .intl_string_option(module, options, "notation", Notation::NAMES, SERVICE)?
            .and_then(|name| Notation::from_name(&name))
            .unwrap_or_default();
        let mut parsed = NumberLocaleOptions {
            style: locale_style,
            notation,
            currency_display,
            accounting,
            ..Default::default()
        };
        self.intl_number_format_digit_options(module, options, &mut parsed)?;
        let limits = parsed.digit_limits().map_err(Self::intl_number_error)?;
        parsed.long_compact = self
            .intl_string_option(
                module,
                options,
                "compactDisplay",
                &["short", "long"],
                SERVICE,
            )?
            .is_some_and(|name| name == "long");
        let grouping = self.intl_option(module, options, "useGrouping")?;
        // ES2023 GetBooleanOrStringNumberFormatOption: true is "always", any
        // falsy value (0, "", null, NaN) false, the strings "true" and
        // "false" the default; temporal-polyfill passes `useGrouping: 0`.
        let default_grouping = if notation == Notation::Compact {
            Grouping::Min2
        } else {
            Grouping::Auto
        };
        parsed.use_grouping = match &grouping {
            Value::Undefined => default_grouping,
            Value::Bool(true) => Grouping::Always,
            falsy if !falsy.is_truthy() => Grouping::Never,
            other => match self.intl_to_string(module, other.clone())?.as_str() {
                "true" | "false" => default_grouping,
                text => Grouping::from_name(text).ok_or_else(|| InterpreterError::RangeError {
                    message: format!(
                        "Value {text} out of range for Intl.NumberFormat options property useGrouping"
                    ),
                })?,
            },
        };
        parsed.sign_display = self
            .intl_string_option(module, options, "signDisplay", SignDisplay::NAMES, SERVICE)?
            .and_then(|name| SignDisplay::from_name(&name))
            .unwrap_or_default();
        // ResolveLocale: the extension stays in the locale if it says what is
        // used. A numbering system that nobody knows is ignored.
        let mut locale =
            selected.map_or_else(|| "en-US".to_string(), |selected| selected.locale.clone());
        let requested = selected.and_then(|selected| {
            let (_, name) = selected.keywords.iter().find(|(key, _)| *key == "nu")?;
            *name
        });
        let numbering_system = numbering
            .and_then(|name| number_locale::known_numbering_system(&name.to_ascii_lowercase()))
            .or(requested)
            .unwrap_or_else(|| number_locale::numbering_system(&locale));
        if requested == Some(numbering_system) {
            locale.push_str("-u-nu-");
            locale.push_str(numbering_system);
        }
        parsed.numbering_system = Some(numbering_system);
        number_locale::check_options(&locale, &parsed).map_err(Self::intl_number_error)?;
        let mut resolved = vec![
            ("locale", Value::str(locale)),
            ("numberingSystem", Value::str(numbering_system)),
            ("style", Value::str(style)),
        ];
        if let NumberLocaleStyle::Currency(code) = &parsed.style {
            resolved.extend([
                ("currency", Value::str(code.clone())),
                (
                    "currencyDisplay",
                    Value::str(parsed.currency_display.name()),
                ),
                (
                    "currencySign",
                    Value::str(if accounting { "accounting" } else { "standard" }),
                ),
            ]);
        }
        if let NumberLocaleStyle::Unit(unit) = &parsed.style {
            resolved.push(("unit", Value::str(unit.identifier())));
            resolved.push(("unitDisplay", Value::str(unit.display().name())));
        }
        resolved.push((
            "minimumIntegerDigits",
            Value::Int(i64::from(parsed.minimum_integer_digits)),
        ));
        for (range, names) in [
            (
                limits.fraction,
                ["minimumFractionDigits", "maximumFractionDigits"],
            ),
            (
                limits.significant,
                ["minimumSignificantDigits", "maximumSignificantDigits"],
            ),
        ] {
            if let Some((minimum, maximum)) = range {
                resolved.push((names[0], Value::Int(i64::from(minimum))));
                resolved.push((names[1], Value::Int(i64::from(maximum))));
            }
        }
        resolved.extend([
            (
                "useGrouping",
                match parsed.use_grouping.name() {
                    Some(name) => Value::str(name),
                    None => Value::Bool(false),
                },
            ),
            ("notation", Value::str(notation.name())),
        ]);
        if notation == Notation::Compact {
            resolved.push((
                "compactDisplay",
                Value::str(if parsed.long_compact { "long" } else { "short" }),
            ));
        }
        resolved.extend([
            ("signDisplay", Value::str(parsed.sign_display.name())),
            (
                "roundingIncrement",
                Value::Int(i64::from(parsed.rounding_increment)),
            ),
            ("roundingMode", Value::str(parsed.rounding_mode.name())),
            ("roundingPriority", Value::str(limits.priority.name())),
            (
                "trailingZeroDisplay",
                Value::str(if parsed.strip_trailing_zeros_if_integer {
                    "stripIfInteger"
                } else {
                    "auto"
                }),
            ),
        ]);
        Ok(resolved)
    }

    /// The locale and formatter options a NumberFormat resolved to.
    fn intl_number_options_from(
        &self,
        resolved: ObjectId,
    ) -> Result<(String, number_locale::NumberLocaleOptions), InterpreterError> {
        Ok(intl_number_options_from_lookup(|key| {
            self.intl_resolved_value(resolved, key)
        }))
    }

    /// Number/BigInt.prototype.toLocaleString(locales, options): reuse
    /// NumberFormat negotiation and formatting without a service object.
    pub(super) fn intl_format_number(
        &mut self,
        module: &Ir3Module,
        number: number_locale::NumberLocaleValue<'_>,
        locales: &Value,
        options: &Value,
    ) -> Result<Value, InterpreterError> {
        let selected = self.intl_resolved_locale(module, "NumberFormat", locales)?;
        if matches!(options, Value::Null) {
            return Err(InterpreterError::TypeError {
                expected: "an options object for toLocaleString".to_string(),
                got: "null".to_string(),
            });
        }
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.intl_locale_list_label(locales));
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Value::Object(opt_id) = options
            && let Some(mutation_label) = self.object_mutation_labels.get(opt_id)
        {
            observed = observed.join(mutation_label);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        let resolved = self.intl_number_format_options(module, selected.as_ref(), options)?;
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            observed = observed.join(&pending);
        }
        if let Some(selected) = &selected {
            intl_check_locale_extensions("NumberFormat", selected, &resolved)?;
        }
        let (locale, options) = intl_number_options_from_lookup(|key| {
            resolved
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.clone())
        });
        let formatted = self.intl_format_numeric_result(number, &locale, &options, "format")?;
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(formatted)
    }

    fn intl_numeric_primitive(
        &mut self,
        module: &Ir3Module,
        value: Value,
        observed: &mut Label,
    ) -> Result<Value, InterpreterError> {
        let primitive = if value.is_object_like() {
            self.coerce_runtime_primitive(Some(module), value, false)?
        } else {
            value
        };
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            *observed = observed.join(&pending);
        }
        Ok(primitive)
    }

    fn intl_numeric_value(
        value: &Value,
    ) -> Result<number_locale::NumberLocaleValue<'_>, InterpreterError> {
        use number_locale::NumberLocaleValue;
        if let Value::BigInt(digits) = value {
            return Ok(NumberLocaleValue::BigInt(digits));
        }
        let number = Self::coerce_to_float(value).ok_or_else(|| InterpreterError::TypeError {
            expected: "a value convertible to a number".to_string(),
            got: value.type_name().to_string(),
        })?;
        // Keep the original decimal digits for ordinary numeric strings.
        // Exponent and radix spellings still use StringToNumber.
        if number.is_finite()
            && let Value::Str(text) = value
        {
            let text = text.trim_matches(primitive_conversion::is_js_whitespace);
            let text = text.strip_prefix('+').unwrap_or(text);
            let unsigned = text.strip_prefix('-').unwrap_or(text);
            if !unsigned.is_empty() && unsigned.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return Ok(NumberLocaleValue::Decimal(text));
            }
        }
        Ok(NumberLocaleValue::Number(number))
    }

    fn intl_number_range(
        &mut self,
        endpoints: [number_locale::NumberLocaleValue<'_>; 2],
        locale: &str,
        options: &number_locale::NumberLocaleOptions,
        method: &str,
        observed: &Label,
    ) -> Result<Value, InterpreterError> {
        // Both result forms share the same partition. Account for both
        // endpoints while the guest array or concatenated string is built.
        let bytes = endpoints.iter().fold(0u64, |total, n| {
            total.saturating_add(Self::intl_numeric_scratch(n.digit_bytes(), true))
        });
        self.json_reserve_temporary(bytes)?;
        let outcome = (|| {
            for n in endpoints {
                self.intl_charge_digits(n.digit_bytes())?;
            }
            let parts =
                number_locale::format_range_parts(endpoints[0], endpoints[1], locale, options)
                    .map_err(Self::intl_number_error)?;
            if method == "formatRange" {
                let size = parts
                    .iter()
                    .fold(0usize, |size, (_, text, _)| size.saturating_add(text.len()));
                self.check_string_limit(size)?;
            } else {
                for (_, text, _) in &parts {
                    self.check_string_limit(text.len())?;
                }
            }
            self.intl_parts_result_with_label(method, parts, observed)
        })();
        self.json_release_temporary(bytes);
        outcome
    }

    /// Public numeric entry points use the same decimal formatter and
    /// resource admission. A BigInt can be much wider than a finite Number;
    /// admit its linear formatting scratch before materializing any digits or
    /// parts. The shared string/JSON scratch ledger keeps the allowance live
    /// while parts become guest objects; normal heap admission then counts the
    /// actual objects alongside that scratch instead of losing the temporary
    /// ownership during an allocation or memory reconciliation.
    fn intl_numeric_scratch(digits: usize, parts: bool) -> u64 {
        if digits == 0 {
            return 0;
        }
        // Thirty-two bytes per digit cover rounding, grouping, final string
        // copies and their geometric capacity, with digits and separators of
        // up to four bytes. Up to 100 fraction digits, a percent shift,
        // carry, sign and currency fit the fixed margin.
        let mut bytes_per_digit = 32u64;
        if parts {
            // Indian grouping yields at most one part per integer digit.
            // Both Rust parts vectors and the guest-value vector may be
            // live together, plus short type/value string allocations.
            bytes_per_digit = bytes_per_digit
                .saturating_add(2 * std::mem::size_of::<(&str, String, Option<&str>)>() as u64)
                .saturating_add(std::mem::size_of::<Value>() as u64)
                .saturating_add(2 * MEMORY_ESTIMATE_STRING_BASE_BYTES);
        }
        (digits as u64)
            .saturating_add(128)
            .saturating_mul(bytes_per_digit)
    }

    fn intl_charge_digits(&mut self, digits: usize) -> Result<(), InterpreterError> {
        for _ in 0..digits.div_ceil(256) {
            self.json_charge_work()?;
        }
        Ok(())
    }

    fn intl_format_numeric_result(
        &mut self,
        number: number_locale::NumberLocaleValue<'_>,
        locale: &str,
        options: &number_locale::NumberLocaleOptions,
        method: &str,
    ) -> Result<Value, InterpreterError> {
        let temporary_bytes = Self::intl_numeric_scratch(number.digit_bytes(), method != "format");
        self.json_reserve_temporary(temporary_bytes)?;
        let outcome = (|| {
            self.intl_charge_digits(number.digit_bytes())?;
            if method == "format" {
                let text = number_locale::format_number_locale(number, Some(locale), options)
                    .map_err(Self::intl_number_error)?;
                self.check_string_limit(text.len())?;
                return Ok(Value::str(text));
            }
            let parts = number_locale::format_number_locale_parts(number, Some(locale), options)
                .map_err(Self::intl_number_error)?;
            // Parts allocate separate strings; their concatenation is not a
            // guest string and must not acquire an artificial size limit.
            for (_, text, _) in &parts {
                self.check_string_limit(text.len())?;
            }
            self.intl_parts_result_with_label(method, parts, &Label::Public)
        })();
        self.json_release_temporary(temporary_bytes);
        outcome
    }

    fn intl_date_time_format_options(
        &mut self,
        module: &Ir3Module,
        selected: Option<&IntlLocaleSelection>,
        options: &Value,
        caller: DateOptionsFor,
        shown_in: &ShownIn,
    ) -> Result<Vec<(&'static str, Value)>, InterpreterError> {
        const SERVICE: &str = "DateTimeFormat";
        const NUMERIC: [&str; 2] = ["numeric", "2-digit"];
        const TEXT: [&str; 3] = ["long", "short", "narrow"];
        const MONTH: [&str; 5] = ["numeric", "2-digit", "long", "short", "narrow"];
        const STYLES: [&str; 4] = ["full", "long", "medium", "short"];
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            SERVICE,
        )?;
        for (key, only) in [("calendar", "gregory"), ("numberingSystem", "latn")] {
            let value = self.intl_option(module, options, key)?;
            if !matches!(value, Value::Undefined) && self.intl_to_string(module, value)? != only {
                return Err(Self::intl_refusal(
                    SERVICE,
                    format!("a {key} other than {only}"),
                ));
            }
        }
        let hour12 = self.intl_bool_option(module, options, "hour12")?;
        let hour_cycle = self.intl_string_option(
            module,
            options,
            "hourCycle",
            &["h11", "h12", "h23", "h24"],
            SERVICE,
        )?;
        let zone = self.intl_option(module, options, "timeZone")?;
        let zone = match (zone, shown_in) {
            (Value::Undefined, ShownIn::Own(own)) => own.name.clone(),
            (Value::Undefined, _) => "UTC".to_string(),
            (_, ShownIn::Own(own)) => {
                return Err(InterpreterError::type_error(format!(
                    "Invalid time zone specified: {}",
                    own.name
                )));
            }
            (zone, _) => {
                let asked = self.intl_to_string(module, zone)?;
                Zone::from_name(&asked)
                    .ok_or_else(|| InterpreterError::RangeError {
                        message: format!("Invalid time zone specified: {asked}"),
                    })?
                    .name
            }
        };
        let weekday = self.intl_string_option(module, options, "weekday", &TEXT, SERVICE)?;
        let era = self.intl_string_option(module, options, "era", &TEXT, SERVICE)?;
        for key in ["dayPeriod", "fractionalSecondDigits"] {
            if !matches!(self.intl_option(module, options, key)?, Value::Undefined) {
                return Err(Self::intl_refusal(SERVICE, format!("option {key}")));
            }
        }
        let year = self.intl_string_option(module, options, "year", &NUMERIC, SERVICE)?;
        let month = self.intl_string_option(module, options, "month", &MONTH, SERVICE)?;
        let day = self.intl_string_option(module, options, "day", &NUMERIC, SERVICE)?;
        let hour = self.intl_string_option(module, options, "hour", &NUMERIC, SERVICE)?;
        let minute = self.intl_string_option(module, options, "minute", &NUMERIC, SERVICE)?;
        let second = self.intl_string_option(module, options, "second", &NUMERIC, SERVICE)?;
        let time_zone_name = self.intl_string_option(
            module,
            options,
            "timeZoneName",
            &[
                "short",
                "long",
                "shortOffset",
                "longOffset",
                "shortGeneric",
                "longGeneric",
            ],
            SERVICE,
        )?;
        if let Some(name) = &time_zone_name
            && ZoneStyle::from_name(name).is_none()
        {
            return Err(Self::intl_refusal(SERVICE, format!("timeZoneName {name}")));
        }
        self.intl_string_option(
            module,
            options,
            "formatMatcher",
            &["basic", "best fit"],
            SERVICE,
        )?;
        let date_style = self.intl_string_option(module, options, "dateStyle", &STYLES, SERVICE)?;
        let time_style = self.intl_string_option(module, options, "timeStyle", &STYLES, SERVICE)?;
        let has_date = [&weekday, &year, &month, &day]
            .iter()
            .any(|value| value.is_some());
        let has_time = [&hour, &minute, &second]
            .iter()
            .any(|value| value.is_some());
        let has_components = has_date || has_time || era.is_some() || time_zone_name.is_some();
        if (date_style.is_some() || time_style.is_some()) && has_components {
            return Err(InterpreterError::TypeError {
                expected: "dateStyle and timeStyle without date-time component options".to_string(),
                got: "both".to_string(),
            });
        }
        if (caller == DateOptionsFor::DateString && time_style.is_some())
            || (caller == DateOptionsFor::TimeString && date_style.is_some())
        {
            return Err(InterpreterError::TypeError {
                expected: "a style the method formats".to_string(),
                got: "timeStyle for a date string, or dateStyle for a time string".to_string(),
            });
        }
        // ToDateTimeOptions: the required fields decide whether the
        // defaults are added.
        let styled = date_style.is_some() || time_style.is_some();
        let need_defaults = !styled
            && match caller {
                DateOptionsFor::DateString => !has_date,
                DateOptionsFor::TimeString => !has_time,
                DateOptionsFor::Constructor
                | DateOptionsFor::String
                | DateOptionsFor::ZonedDateTime => !has_date && !has_time,
            };
        let default_date = need_defaults
            && matches!(
                caller,
                DateOptionsFor::Constructor
                    | DateOptionsFor::DateString
                    | DateOptionsFor::String
                    | DateOptionsFor::ZonedDateTime
            );
        let default_time = need_defaults
            && matches!(
                caller,
                DateOptionsFor::TimeString | DateOptionsFor::String | DateOptionsFor::ZonedDateTime
            );
        let time_zone_name = if need_defaults && caller == DateOptionsFor::ZonedDateTime {
            time_zone_name.or_else(|| Some("short".to_string()))
        } else {
            time_zone_name
        };
        let provider = selected.map_or("en-US", |selection| selection.locale.as_str());
        let keywords = selected.map_or(&[][..], |selection| selection.keywords.as_slice());
        let requested_cycle = keywords
            .iter()
            .find(|(key, _)| *key == "hc")
            .and_then(|(_, value)| *value)
            .and_then(HourCycle::from_name);
        let cycle = match hour12 {
            Some(twelve) => requested_cycle
                .filter(|cycle| cycle.is_twelve_hour() == twelve)
                .unwrap_or(if twelve {
                    HourCycle::H12
                } else {
                    HourCycle::H23
                }),
            None => hour_cycle
                .as_deref()
                .and_then(HourCycle::from_name)
                .or(requested_cycle)
                .unwrap_or_else(|| HourCycle::locale_default(provider)),
        };
        // Preserve supported requests in canonical key order. An explicit
        // option that changes a keyword also removes it from the locale tag.
        let has_hour = hour.is_some() || default_time || time_style.is_some();
        let mut locale = provider.to_string();
        for &(key, value) in keywords {
            let Some(value) = value else { continue };
            let keep = match key {
                "hc" => {
                    value == cycle.name()
                        && (has_hour || (hour12.is_none() && hour_cycle.is_none()))
                }
                "ca" => value == "gregory",
                "nu" => value == "latn",
                _ => false,
            };
            if keep {
                if locale.len() == provider.len() {
                    locale.push_str("-u");
                }
                locale.push('-');
                locale.push_str(key);
                locale.push('-');
                locale.push_str(value);
            }
        }
        let mut resolved = vec![
            ("locale", Value::str(locale)),
            ("calendar", Value::str("gregory")),
            ("numberingSystem", Value::str("latn")),
            ("timeZone", Value::str(zone)),
        ];
        let numeric = || Some("numeric".to_string());
        let (year, month, day) = if default_date {
            (numeric(), numeric(), numeric())
        } else {
            (year, month, day)
        };
        let (hour, minute, second) = if default_time {
            (numeric(), numeric(), numeric())
        } else {
            (hour, minute, second)
        };
        if hour.is_some() || time_style.is_some() {
            resolved.push(("hourCycle", Value::str(cycle.name())));
            resolved.push(("hour12", Value::Bool(cycle.is_twelve_hour())));
        }
        for (key, value) in [
            ("weekday", weekday),
            ("era", era),
            ("year", year),
            ("month", month),
            ("day", day),
            ("hour", hour),
            ("minute", minute),
            ("second", second),
            ("timeZoneName", time_zone_name),
            ("dateStyle", date_style),
            ("timeStyle", time_style),
        ] {
            if let Some(value) = value {
                resolved.push((key, Value::str(value)));
            }
        }
        // Validate against a fixed date: a layout the formatter lacks is a
        // refusal now, not on the first format call.
        let resolved_id = self.alloc_object_with_properties(&resolved)?;
        let request = self.intl_date_request_from(resolved_id)?;
        if let Err(what) = self.intl_format_date(0.0, &request) {
            return Err(Self::intl_refusal(SERVICE, what));
        }
        Ok(resolved)
    }

    /// Date.prototype.toLocaleString / toLocaleDateString /
    /// toLocaleTimeString with options (ECMA-402 20.4.1-3): a
    /// DateTimeFormat over ToDateTimeOptions for the method. `time` is the
    /// date's finite time value.
    pub(super) fn date_to_locale_with_options(
        &mut self,
        module: &Ir3Module,
        caller: DateOptionsFor,
        time: f64,
        locales: &Value,
        options: &Value,
        shown_in: ShownIn,
    ) -> Result<Value, InterpreterError> {
        let selected = self.intl_resolved_locale(module, "DateTimeFormat", locales)?;
        if matches!(options, Value::Null) {
            return Err(InterpreterError::TypeError {
                expected: "an options object for Date.prototype.toLocaleString".to_string(),
                got: "null".to_string(),
            });
        }
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.intl_locale_list_label(locales));
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Value::Object(opt_id) = options
            && let Some(mutation_label) = self.object_mutation_labels.get(opt_id)
        {
            observed = observed.join(mutation_label);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        let resolved = self.intl_date_time_format_options(
            module,
            selected.as_ref(),
            options,
            caller,
            &shown_in,
        )?;
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            observed = observed.join(&pending);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
        }
        if let Some(selected) = &selected {
            intl_check_locale_extensions("DateTimeFormat", selected, &resolved)?;
        }
        let resolved_id = self.alloc_object_with_properties(&resolved)?;
        let mut request = self.intl_date_request_from(resolved_id)?;
        if matches!(shown_in, ShownIn::Nowhere) {
            request.zone = None;
            request.components.time_zone_name = None;
        }
        let parts = self
            .intl_format_date_parts(time, &request)
            .map_err(|what| Self::intl_refusal("DateTimeFormat", what))?;
        let formatted = Value::str(parts.joined());
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(formatted)
    }

    /// What a DateTimeFormat formats, read back from its resolved options.
    fn intl_date_request_from(
        &self,
        resolved: ObjectId,
    ) -> Result<IntlDateRequest, InterpreterError> {
        let text = |key: &str| {
            let value = self.intl_resolved_string(resolved, key);
            (!value.is_empty()).then_some(value)
        };
        let digits = |value: Option<String>| {
            value.map(|value| match value.as_str() {
                "2-digit" => Digits::TwoDigit,
                _ => Digits::Numeric,
            })
        };
        let width = |value: Option<String>| {
            value.map(|value| match value.as_str() {
                "long" => TextWidth::Long,
                "narrow" => TextWidth::Narrow,
                _ => TextWidth::Short,
            })
        };
        let style = |value: Option<String>| {
            value.map(|value| match value.as_str() {
                "full" => FormatStyle::Full,
                "long" => FormatStyle::Long,
                "medium" => FormatStyle::Medium,
                _ => FormatStyle::Short,
            })
        };
        let month = text("month").map(|month| match month.as_str() {
            "numeric" => MonthStyle::Digits(Digits::Numeric),
            "2-digit" => MonthStyle::Digits(Digits::TwoDigit),
            "long" => MonthStyle::Text(TextWidth::Long),
            "narrow" => MonthStyle::Text(TextWidth::Narrow),
            _ => MonthStyle::Text(TextWidth::Short),
        });
        let locale = self.intl_resolved_string(resolved, "locale");
        let provider = locale
            .split_once("-u-")
            .map_or(locale.as_str(), |(base, _)| base);
        let hour_cycle = HourCycle::from_name(&self.intl_resolved_string(resolved, "hourCycle"))
            .unwrap_or_else(|| HourCycle::locale_default(provider));
        let zone = self.intl_resolved_string(resolved, "timeZone");
        let zone = Zone::from_reported(zone).ok_or_else(|| {
            Self::intl_refusal("DateTimeFormat", "a changed timeZone".to_string())
        })?;
        Ok(IntlDateRequest {
            locale: provider.to_string(),
            zone: Some(zone),
            date_style: style(text("dateStyle")),
            time_style: style(text("timeStyle")),
            components: DateComponents {
                weekday: width(text("weekday")),
                era: width(text("era")),
                year: digits(text("year")),
                month,
                day: digits(text("day")),
                hour: digits(text("hour")),
                minute: digits(text("minute")),
                second: digits(text("second")),
                hour_cycle,
                time_zone_name: text("timeZoneName")
                    .as_deref()
                    .and_then(ZoneStyle::from_name),
            },
        })
    }

    fn intl_format_date(&self, time: f64, request: &IntlDateRequest) -> Result<String, String> {
        self.intl_format_date_parts(time, request)
            .map(|parts| parts.joined())
    }

    /// The typed pieces of a formatted date (formatToParts; `format` joins
    /// them).
    fn intl_format_date_parts(
        &self,
        time: f64,
        request: &IntlDateRequest,
    ) -> Result<date_locale::DateParts, String> {
        use date_math::*;
        let offset = match &request.zone {
            Some(zone) => zone
                .offset(time)
                .ok_or_else(|| format!("a time in {}", zone.name))?,
            None => 0,
        };
        let zone = |style| Some(request.zone.as_ref()?.label(time, offset, style));
        let time = time + offset as f64 * 1000.0;
        let fields = date_locale::DateFields {
            year: year_from_time(time) as i64,
            month: month_from_time(time) as u32,
            day: date_from_time(time) as u32,
            hour: hour(time) as u32,
            minute: minute(time) as u32,
            second: second(time) as u32,
        };
        let locale = Some(request.locale.as_str());
        if request.date_style.is_some() || request.time_style.is_some() {
            return date_locale::format_date_styles_parts(
                fields,
                locale,
                request.date_style,
                request.time_style,
                request.components.hour_cycle,
                &zone,
            );
        }
        // The locale's default numeric date, time or both (the layouts every
        // formatted locale has), with its default hour cycle.
        let numeric = Some(Digits::Numeric);
        let date = DateComponents {
            weekday: None,
            era: None,
            year: numeric,
            month: Some(MonthStyle::Digits(Digits::Numeric)),
            day: numeric,
            hour: None,
            minute: None,
            second: None,
            hour_cycle: HourCycle::locale_default(&request.locale),
            time_zone_name: None,
        };
        let time = DateComponents {
            year: None,
            month: None,
            day: None,
            hour: numeric,
            minute: numeric,
            second: numeric,
            ..date
        };
        let both = DateComponents {
            hour: numeric,
            minute: numeric,
            second: numeric,
            ..date
        };
        let kind = if request.components == date {
            Some(date_locale::DateLocaleKind::Date)
        } else if request.components == time {
            Some(date_locale::DateLocaleKind::Time)
        } else if request.components == both {
            Some(date_locale::DateLocaleKind::DateTime)
        } else {
            None
        };
        match kind {
            Some(kind) => date_locale::format_date_locale_parts(fields, locale, kind),
            None => date_locale::format_date_components_parts(
                fields,
                locale,
                &request.components,
                &zone,
            ),
        }
    }

    fn intl_collator_options(
        &mut self,
        module: &Ir3Module,
        requested: Option<String>,
        options: &Value,
    ) -> Result<Vec<(&'static str, Value)>, InterpreterError> {
        const SERVICE: &str = "Collator";
        let usage = self
            .intl_string_option(module, options, "usage", &["sort", "search"], SERVICE)?
            .unwrap_or_else(|| "sort".to_string());
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            SERVICE,
        )?;
        let collation = self.intl_option(module, options, "collation")?;
        if !matches!(collation, Value::Undefined)
            && self.intl_to_string(module, collation)? != "default"
        {
            return Err(Self::intl_refusal(
                SERVICE,
                "a collation other than default".to_string(),
            ));
        }
        let numeric = self
            .intl_bool_option(module, options, "numeric")?
            .unwrap_or(false);
        let case_first = self
            .intl_string_option(
                module,
                options,
                "caseFirst",
                &["upper", "lower", "false"],
                SERVICE,
            )?
            .unwrap_or_else(|| "false".to_string());
        if case_first != "false" {
            return Err(Self::intl_refusal(
                SERVICE,
                format!("caseFirst {case_first}"),
            ));
        }
        let sensitivity = self
            .intl_string_option(
                module,
                options,
                "sensitivity",
                &["base", "accent", "case", "variant"],
                SERVICE,
            )?
            .unwrap_or_else(|| "variant".to_string());
        let ignore_punctuation = self
            .intl_bool_option(module, options, "ignorePunctuation")?
            .unwrap_or(false);
        let locale = requested.unwrap_or_else(|| "en-US".to_string());
        let language = locale.split('-').next().unwrap_or_default();
        // Languages whose collation is the root order the engine implements.
        if !COLLATION_LANGUAGES.contains(&language) {
            return Err(Self::intl_refusal(
                SERVICE,
                format!("locale {locale:?} (root-order locales: en, de, fr, it, nl, pt)"),
            ));
        }
        Ok(vec![
            ("locale", Value::str(locale)),
            ("usage", Value::str(usage)),
            ("sensitivity", Value::str(sensitivity)),
            ("ignorePunctuation", Value::Bool(ignore_punctuation)),
            ("collation", Value::str("default")),
            ("numeric", Value::Bool(numeric)),
            ("caseFirst", Value::str(case_first)),
        ])
    }

    fn intl_collation_options_from(&self, resolved: ObjectId) -> collation::CollationOptions {
        collation::CollationOptions {
            sensitivity: match self.intl_resolved_string(resolved, "sensitivity").as_str() {
                "base" => collation::Sensitivity::Base,
                "accent" => collation::Sensitivity::Accent,
                "case" => collation::Sensitivity::Case,
                _ => collation::Sensitivity::Variant,
            },
            numeric: matches!(
                self.intl_resolved_value(resolved, "numeric"),
                Some(Value::Bool(true))
            ),
            ignore_punctuation: matches!(
                self.intl_resolved_value(resolved, "ignorePunctuation"),
                Some(Value::Bool(true))
            ),
        }
    }

    fn intl_plural_rules_options(
        &mut self,
        module: &Ir3Module,
        requested: Option<String>,
        options: &Value,
    ) -> Result<Vec<(&'static str, Value)>, InterpreterError> {
        const SERVICE: &str = "PluralRules";
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            SERVICE,
        )?;
        let plural_type = self
            .intl_string_option(module, options, "type", &["cardinal", "ordinal"], SERVICE)?
            .unwrap_or_else(|| "cardinal".to_string());
        for key in [
            "minimumIntegerDigits",
            "minimumFractionDigits",
            "maximumFractionDigits",
            "minimumSignificantDigits",
            "maximumSignificantDigits",
        ] {
            if !matches!(self.intl_option(module, options, key)?, Value::Undefined) {
                return Err(Self::intl_refusal(SERVICE, format!("option {key}")));
            }
        }
        let locale = requested.unwrap_or_else(|| "en-US".to_string());
        let categories =
            intl_plural_categories(&locale, plural_type == "ordinal").ok_or_else(|| {
                Self::intl_refusal(
                    SERVICE,
                    format!("locale {locale:?} (plural locales: en, de, fr, ja, zh, ko)"),
                )
            })?;
        let categories: Vec<Value> = categories
            .iter()
            .map(|category| Value::str(*category))
            .collect();
        let categories = Value::Object(self.alloc_array_from_values(&categories)?);
        Ok(vec![
            ("locale", Value::str(locale)),
            ("type", Value::str(plural_type)),
            ("minimumIntegerDigits", Value::Int(1)),
            ("minimumFractionDigits", Value::Int(0)),
            ("maximumFractionDigits", Value::Int(3)),
            ("pluralCategories", categories),
            ("roundingIncrement", Value::Int(1)),
            ("roundingMode", Value::str("halfExpand")),
            ("roundingPriority", Value::str("auto")),
            ("trailingZeroDisplay", Value::str("auto")),
        ])
    }

    /// `new Intl.RelativeTimeFormat(locales, options)` (ECMA-402 17.1.1):
    /// localeMatcher, numberingSystem (Latin digits only), style, numeric.
    fn intl_relative_time_format_options(
        &mut self,
        module: &Ir3Module,
        requested: Option<String>,
        options: &Value,
    ) -> Result<Vec<(&'static str, Value)>, InterpreterError> {
        const SERVICE: &str = "RelativeTimeFormat";
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            SERVICE,
        )?;
        let numbering_system = self.intl_option(module, options, "numberingSystem")?;
        if !matches!(numbering_system, Value::Undefined) {
            let system = self.intl_to_string(module, numbering_system)?;
            if system != "latn" {
                return Err(Self::intl_refusal(
                    SERVICE,
                    format!("numberingSystem {system:?}"),
                ));
            }
        }
        let style = self
            .intl_string_option(
                module,
                options,
                "style",
                &["long", "short", "narrow"],
                SERVICE,
            )?
            .unwrap_or_else(|| "long".to_string());
        let numeric = self
            .intl_string_option(module, options, "numeric", &["always", "auto"], SERVICE)?
            .unwrap_or_else(|| "always".to_string());
        let locale = Self::intl_pattern_locale(SERVICE, requested)?;
        Ok(vec![
            ("locale", Value::str(locale)),
            ("style", Value::str(style)),
            ("numeric", Value::str(numeric)),
            ("numberingSystem", Value::str("latn")),
        ])
    }

    /// `new Intl.ListFormat(locales, options)` (ECMA-402 13.1.1):
    /// localeMatcher, type, style.
    fn intl_list_format_options(
        &mut self,
        module: &Ir3Module,
        requested: Option<String>,
        options: &Value,
    ) -> Result<Vec<(&'static str, Value)>, InterpreterError> {
        const SERVICE: &str = "ListFormat";
        self.intl_string_option(
            module,
            options,
            "localeMatcher",
            &["lookup", "best fit"],
            SERVICE,
        )?;
        let list_type = self
            .intl_string_option(
                module,
                options,
                "type",
                &["conjunction", "disjunction", "unit"],
                SERVICE,
            )?
            .unwrap_or_else(|| "conjunction".to_string());
        let style = self
            .intl_string_option(
                module,
                options,
                "style",
                &["long", "short", "narrow"],
                SERVICE,
            )?
            .unwrap_or_else(|| "long".to_string());
        let locale = Self::intl_pattern_locale(SERVICE, requested)?;
        Ok(vec![
            ("locale", Value::str(locale)),
            ("type", Value::str(list_type)),
            ("style", Value::str(style)),
        ])
    }

    /// The requested locale (default en-US) when the pattern tables cover
    /// its language, else a typed refusal.
    fn intl_pattern_locale(
        service: &str,
        requested: Option<String>,
    ) -> Result<String, InterpreterError> {
        let locale = requested.unwrap_or_else(|| "en-US".to_string());
        if intl_pattern_language(&locale).is_none() {
            return Err(Self::intl_refusal(
                service,
                format!("locale {locale:?} (pattern locales: en, de, ja, zh, ko)"),
            ));
        }
        Ok(locale)
    }

    /// ECMA-402 17.5.2 PartitionRelativeTimePattern: a `numeric: "auto"`
    /// phrase for the value if the locale has one, else the number between
    /// the pattern's literals for the unit, sign and plural category.
    fn intl_relative_time_parts(
        &self,
        resolved: ObjectId,
        value: f64,
        unit: &str,
        method: &str,
    ) -> Result<FormattedParts, InterpreterError> {
        if !value.is_finite() {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Value need to be finite number for Intl.RelativeTimeFormat.prototype.{method}()"
                ),
            });
        }
        let singular = unit.strip_suffix('s').unwrap_or(unit);
        let Some(unit) = RELATIVE_TIME_UNITS
            .iter()
            .copied()
            .find(|candidate| *candidate == singular)
        else {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Invalid unit argument for Intl.RelativeTimeFormat.prototype.{method}() '{unit}'"
                ),
            });
        };
        let locale = self.intl_resolved_string(resolved, "locale");
        let style = self.intl_resolved_string(resolved, "style");
        let language = intl_pattern_language(&locale).unwrap_or("en");
        let Some((_, _, _, patterns, auto)) =
            RELATIVE_TIME_PATTERNS
                .iter()
                .find(|(lang, pattern_style, pattern_unit, _, _)| {
                    *lang == language && *pattern_style == style && *pattern_unit == unit
                })
        else {
            return Err(Self::intl_refusal(
                "RelativeTimeFormat",
                format!("{style} {unit} patterns for {locale:?}"),
            ));
        };
        if self.intl_resolved_string(resolved, "numeric") == "auto"
            && value.fract() == 0.0
            && value.abs() <= 2.0
        {
            // ToString(-0) is "0", so -0 takes the 0 phrase too.
            let key = value as i8;
            if let Some((_, phrase)) = auto.iter().find(|(entry, _)| *entry == key) {
                return Ok(vec![("literal", (*phrase).to_string(), None)]);
            }
        }
        let past = value < 0.0 || (value == 0.0 && value.is_sign_negative());
        let number = number_locale::format_number_locale_parts(
            value.abs(),
            Some(&locale),
            &number_locale::NumberLocaleOptions::default(),
        )
        .map_err(Self::intl_number_error)?;
        // ResolvePlural sees the number as formatted (1.0001 is "1").
        let one = matches!(number.as_slice(), [(_, text, _)] if text == "1")
            && intl_plural_category(&locale, false, 1.0) == "one";
        let pattern = patterns[usize::from(past) * 2 + usize::from(!one)];
        let (prefix, suffix) = pattern.split_once("{0}").unwrap_or((pattern, ""));
        let mut parts = Vec::new();
        if !prefix.is_empty() {
            parts.push(("literal", prefix.to_string(), None));
        }
        parts.extend(
            number
                .into_iter()
                .map(|(kind, text, _)| (kind, text, Some(unit))),
        );
        if !suffix.is_empty() {
            parts.push(("literal", suffix.to_string(), None));
        }
        Ok(parts)
    }

    /// ECMA-402 13.5.3 StringListFromIterable over the first argument.
    /// Validate each yield before requesting another, then retain the exact
    /// JS strings from the charged result array without another coercion.
    fn intl_string_list(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Vec<JsString>, InterpreterError> {
        let list = self.iterable_to_string_array(
            module,
            RegRange {
                start: args.start,
                count: 1,
            },
        )?;
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let Value::Object(list) = list else {
            return Err(InterpreterError::TypeError {
                expected: "an iterable of strings".to_string(),
                got: list.type_name().to_string(),
            });
        };
        if let Some(list_label) = self.object_mutation_labels.get(&list) {
            observed = observed.join(list_label);
        }
        let length_key = RuntimePropertyKey::String(JsString::from("length"));
        observed = observed.join(&self.runtime_property_label(list, &length_key));
        let length = self.array_like_length(list)?;
        let scratch = (length as u64).saturating_mul(
            (std::mem::size_of::<Value>() + std::mem::size_of::<JsString>()) as u64,
        );
        self.json_reserve_temporary(scratch)?;
        let outcome = (|| {
            let mut items = Vec::with_capacity(length);
            for (index, value) in self.array_like_values(list)?.into_iter().enumerate() {
                let elem_key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                observed = observed.join(&self.runtime_property_label(list, &elem_key));
                let Value::Str(text) = value else {
                    // The array is private and every element was validated
                    // before insertion; no guest callback can change it here.
                    return Err(InterpreterError::TypeError {
                        expected: "validated Intl.ListFormat string element".to_string(),
                        got: value.type_name().to_string(),
                    });
                };
                items.push(text);
            }
            if observed != Label::Public {
                self.replace_pending_hostcall_result_label(Some(observed))?;
            }
            Ok(items)
        })();
        self.json_release_temporary(scratch);
        outcome
    }

    /// ECMA-402 CreatePartsFromList. Keep guest elements as exact UTF-16;
    /// only the locale's literal separators are Rust strings. Empty elements
    /// still select the list pattern but do not create empty output parts.
    fn intl_list_result_with_label(
        &mut self,
        resolved: ObjectId,
        items: &[JsString],
        method: &str,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let locale = self.intl_resolved_string(resolved, "locale");
        let list_type = self.intl_resolved_string(resolved, "type");
        let style = self.intl_resolved_string(resolved, "style");
        let language = intl_pattern_language(&locale).unwrap_or("en");
        let Some((_, _, _, [pair, start, middle, end])) =
            LIST_PATTERNS
                .iter()
                .find(|(lang, pattern_type, pattern_style, _)| {
                    *lang == language && *pattern_type == list_type && *pattern_style == style
                })
        else {
            return Err(Self::intl_refusal(
                "ListFormat",
                format!("{list_type} {style} patterns for {locale:?}"),
            ));
        };
        let separators = items.len().saturating_sub(1) as u64;
        let separator_bytes = [pair, start, middle, end]
            .iter()
            .map(|separator| separator.len() as u64)
            .max()
            .unwrap_or(0);
        let separator_units = [pair, start, middle, end]
            .iter()
            .map(|separator| separator.encode_utf16().count() as u64)
            .max()
            .unwrap_or(0);
        let text_bytes = items
            .iter()
            .fold(separators.saturating_mul(separator_bytes), |bytes, text| {
                bytes.saturating_add(text.len() as u64)
            });
        let text_units = items
            .iter()
            .fold(separators.saturating_mul(separator_units), |units, text| {
                units.saturating_add(text.utf16_len() as u64)
            });
        let parts_capacity = items.len().saturating_mul(2);
        // Both native vectors, retained source strings, separator strings,
        // and the final UTF-16/projection copies remain admitted together.
        // One linear exact-unit join avoids repeatedly copying malformed
        // strings as each separator is appended.
        let scratch =
            items
                .iter()
                .fold(0_u64, |bytes, text| {
                    bytes.saturating_add(Self::estimate_js_string_bytes(text))
                })
                .saturating_add(
                    (items.len() as u64).saturating_mul(std::mem::size_of::<JsString>() as u64),
                )
                .saturating_add(
                    (parts_capacity as u64)
                        .saturating_mul(std::mem::size_of::<(&str, JsString)>() as u64),
                )
                .saturating_add(separators.saturating_mul(
                    MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_add(separator_bytes),
                ))
                .saturating_add(text_bytes.saturating_mul(2))
                .saturating_add(text_units.saturating_mul(4))
                .saturating_add(3 * MEMORY_ESTIMATE_STRING_BASE_BYTES);
        self.json_reserve_temporary(scratch)?;
        let outcome = (|| {
            let mut parts: Vec<(&str, JsString)> = Vec::with_capacity(parts_capacity);
            let mut literal = String::new();
            for (index, item) in items.iter().enumerate() {
                self.json_charge_work()?;
                if index > 0 {
                    let separator = match (items.len(), index) {
                        (2, _) => pair,
                        (_, 1) => start,
                        (count, index) if index == count - 1 => end,
                        _ => middle,
                    };
                    literal.push_str(separator);
                }
                if !item.is_empty() {
                    if !literal.is_empty() {
                        parts.push(("literal", JsString::from(std::mem::take(&mut literal))));
                    }
                    parts.push(("element", item.clone()));
                }
            }
            if !literal.is_empty() {
                parts.push(("literal", JsString::from(literal)));
            }
            if method == "format" {
                let bytes = parts
                    .iter()
                    .fold(0_usize, |bytes, (_, text)| bytes.saturating_add(text.len()));
                let text = if parts.iter().all(|(_, text)| text.is_well_formed()) {
                    self.check_string_limit(bytes)?;
                    let mut text = String::with_capacity(bytes);
                    for (_, part) in &parts {
                        for _ in 0..part.len().div_ceil(256) {
                            self.json_charge_work()?;
                        }
                        text.push_str(part.as_utf8_projection());
                    }
                    JsString::from(text)
                } else {
                    let units = parts.iter().fold(0_usize, |units, (_, text)| {
                        units.saturating_add(text.utf16_len())
                    });
                    let mut text = Vec::with_capacity(units);
                    for (_, part) in &parts {
                        for _ in 0..part.utf16_len().div_ceil(256) {
                            self.json_charge_work()?;
                        }
                        part.append_code_units_to(&mut text);
                    }
                    let text = JsString::from_code_units(&text);
                    // Adjacent unpaired elements can heal across an empty
                    // separator, so check the actual result's UTF-8 size.
                    self.check_string_limit(text.len())?;
                    text
                };
                if *label != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(label.clone()))?;
                }
                return Ok(Value::Str(text));
            }
            let array = self.alloc_array_from_values(&[])?;
            self.with_gc_nested_request(vec![Value::Object(array)], |core| {
                let length = parts.len();
                for (index, (kind, text)) in parts.into_iter().enumerate() {
                    core.json_charge_work()?;
                    let part = core.alloc_object_with_properties(&[
                        ("type", Value::str(kind)),
                        ("value", Value::Str(text)),
                    ])?;
                    if *label != Label::Public {
                        core.taint_intl_object_properties(part, label)?;
                    }
                    core.set_object_property(array, index.to_string(), Value::Object(part))?;
                }
                core.set_object_property(array, "length".to_string(), Value::Int(length as i64))?;
                if *label != Label::Public {
                    core.taint_intl_object_properties(array, label)?;
                    core.replace_pending_hostcall_result_label(Some(label.clone()))?;
                }
                Ok(Value::Object(array))
            })
        })();
        self.json_release_temporary(scratch);
        outcome
    }

    /// String methods join the parts. Each part object has type and value,
    /// plus source for ranges or unit for the numbers in relative time.
    fn intl_parts_result_with_label(
        &mut self,
        method: &str,
        parts: FormattedParts,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        if matches!(method, "format" | "formatRange") {
            if *label != Label::Public {
                self.replace_pending_hostcall_result_label(Some(label.clone()))?;
            }
            return Ok(Value::str(
                parts
                    .iter()
                    .map(|(_, text, _)| text.as_str())
                    .collect::<String>(),
            ));
        }
        let mut list = Vec::with_capacity(parts.len());
        for (kind, text, metadata) in parts {
            let mut properties = vec![("type", Value::str(kind)), ("value", Value::str(text))];
            if let Some(extra) = metadata {
                let key = if method == "formatRangeToParts" {
                    "source"
                } else {
                    "unit"
                };
                properties.push((key, Value::str(extra)));
            }
            let part = self.alloc_object_with_properties(&properties)?;
            if *label != Label::Public {
                self.taint_intl_object_properties(part, label)?;
            }
            list.push(Value::Object(part));
        }
        let array = self.alloc_array_from_values(&list)?;
        if *label != Label::Public {
            self.taint_intl_object_properties(array, label)?;
            self.replace_pending_hostcall_result_label(Some(label.clone()))?;
        }
        Ok(Value::Object(array))
    }

    fn intl_resolved_value(&self, resolved: ObjectId, key: &str) -> Option<Value> {
        self.heap
            .get(resolved.0 as usize)
            .and_then(|object| object.properties.get(key).cloned())
    }

    fn intl_resolved_string(&self, resolved: ObjectId, key: &str) -> String {
        match self.intl_resolved_value(resolved, key) {
            Some(Value::Str(text)) => text.to_string(),
            _ => String::new(),
        }
    }

    pub(super) fn intl_to_number(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> Result<f64, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let primitive = if value.is_object_like() {
            let coerced = self.coerce_runtime_primitive(Some(module), value, false)?;
            if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                observed = observed.join(&coercion_label);
            }
            coerced
        } else {
            value
        };
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Self::coerce_to_float(&primitive).ok_or_else(|| InterpreterError::TypeError {
            expected: "a value convertible to a number".to_string(),
            got: primitive.type_name().to_string(),
        })
    }

    fn intl_to_string(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> Result<String, InterpreterError> {
        self.intl_to_js_string(module, value)
            .map(|text| text.to_string())
    }

    /// ToString without discarding unpaired UTF-16 code units. Algorithms
    /// returning input substrings must retain this carrier through coercion.
    fn intl_to_js_string(
        &mut self,
        module: &Ir3Module,
        value: Value,
    ) -> Result<JsString, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        let primitive = if value.is_object_like() {
            let coerced = self.coerce_runtime_primitive(Some(module), value, true)?;
            if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                observed = observed.join(&coercion_label);
            }
            coerced
        } else {
            value
        };
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        match primitive {
            Value::Str(text) => Ok(text),
            Value::Symbol(_) => Err(Self::symbol_to_string_error()),
            other => Ok(JsString::from(self.value_to_string(&other))),
        }
    }
}

/// What an Intl.DateTimeFormat lays out.
struct IntlDateRequest {
    locale: String,
    zone: Option<Zone>,
    date_style: Option<FormatStyle>,
    time_style: Option<FormatStyle>,
    components: DateComponents,
}

/// Keep only bounded, static keyword modes across guest option getters,
/// rather than retaining a potentially large requested locale string.
struct IntlLocaleSelection {
    locale: String,
    keywords: Vec<(&'static str, Option<&'static str>)>,
}

/// The first value for `key` in the Unicode extension. A bare boolean key
/// has an empty value; private-use content is never a Unicode extension.
fn intl_unicode_extension_type<'a>(locale: &'a str, key: &str) -> Option<&'a str> {
    let mut subtags = locale.split('-');
    let mut offset = 0usize;
    let mut in_unicode = false;
    while let Some(subtag) = subtags.next() {
        offset = offset.saturating_add(subtag.len() + 1).min(locale.len());
        if subtag.len() == 1 {
            if subtag == "x" {
                return None;
            }
            in_unicode = subtag == "u";
        } else if in_unicode && subtag == key {
            let start = offset;
            let mut end = start;
            for part in subtags {
                if part.len() < 3 {
                    break;
                }
                if end != start {
                    end += 1;
                }
                end += part.len();
            }
            return Some(&locale[start..end]);
        }
    }
    None
}

fn intl_locale_extension_requests(
    service: &str,
    locale: &str,
) -> Vec<(&'static str, Option<&'static str>)> {
    let keys: &[&'static str] = match service {
        "NumberFormat" | "RelativeTimeFormat" => &["nu"],
        "DateTimeFormat" => &["ca", "hc", "nu"],
        "Collator" => &["co", "kf", "kn"],
        _ => &[],
    };
    let mut requests = Vec::new();
    for &key in keys {
        if let Some(value) = intl_unicode_extension_type(locale, key) {
            let value = if key == "kn" && value.is_empty() {
                "true"
            } else {
                value
            };
            let known = if key == "nu" {
                match number_locale::known_numbering_system(value) {
                    // A system that nobody knows is ignored.
                    None => continue,
                    known => known,
                }
            } else {
                [
                    "gregory", "h11", "h12", "h23", "h24", "true", "false", "default",
                ]
                .into_iter()
                .find(|known| *known == value)
            };
            requests.push((key, known));
        }
    }
    requests
}

/// Until ResolveLocale applies these keyword modes, accept one only when
/// the resolved options prove it is actually in effect. This conservative
/// check runs after option reads and also rejects conflicting overrides.
fn intl_check_locale_extensions(
    service: &str,
    selected: &IntlLocaleSelection,
    resolved: &[(&'static str, Value)],
) -> Result<(), InterpreterError> {
    for &(key, requested) in &selected.keywords {
        // DateTimeFormat negotiates all four supported hour cycles itself,
        // and NumberFormat the numbering system. A user-supplied
        // hour12/hourCycle or numberingSystem may override a locale request.
        if (service == "DateTimeFormat"
            && key == "hc"
            && requested.and_then(HourCycle::from_name).is_some())
            || (service == "NumberFormat" && key == "nu")
        {
            continue;
        }
        let property = match key {
            "ca" => "calendar",
            "hc" => "hourCycle",
            "nu" => "numberingSystem",
            "co" => "collation",
            "kf" => "caseFirst",
            "kn" => "numeric",
            _ => unreachable!("only relevant Intl Unicode keys are retained"),
        };
        let applied = requested.is_some_and(|requested| {
            resolved
                .iter()
                .find(|(name, _)| *name == property)
                .is_some_and(|(_, value)| match value {
                    Value::Str(value) => value == requested,
                    Value::Bool(value) => requested == if *value { "true" } else { "false" },
                    _ => false,
                })
        });
        if !applied {
            return Err(InterpreterCore::intl_refusal(
                service,
                format!("Unicode locale extension {key} is not applied by the selected options"),
            ));
        }
    }
    Ok(())
}

/// A BCP 47 tag in canonical case (language lower, script title, region
/// upper), or `None` when it is not well formed.
/// The locale and formatter options of resolved NumberFormat options read
/// through `lookup` (a service's resolved object or the entries directly).
fn intl_number_options_from_lookup(
    lookup: impl Fn(&str) -> Option<Value>,
) -> (String, number_locale::NumberLocaleOptions) {
    use number_locale::{
        CurrencyDisplay, Grouping, Notation, NumberLocaleOptions, NumberLocaleStyle, RoundingMode,
        RoundingPriority, SignDisplay, Unit, UnitDisplay,
    };
    let string = |key: &str| match lookup(key) {
        Some(Value::Str(text)) => text.to_string(),
        _ => String::new(),
    };
    let style = match string("style").as_str() {
        "percent" => NumberLocaleStyle::Percent,
        "currency" => NumberLocaleStyle::Currency(string("currency")),
        "unit" => Unit::from_identifier(
            &string("unit"),
            UnitDisplay::from_name(&string("unitDisplay")).unwrap_or_default(),
        )
        .map_or(NumberLocaleStyle::Decimal, NumberLocaleStyle::Unit),
        _ => NumberLocaleStyle::Decimal,
    };
    let digits = |key: &str| match lookup(key) {
        Some(Value::Int(value)) => u32::try_from(value).ok(),
        _ => None,
    };
    (
        string("locale"),
        NumberLocaleOptions {
            style,
            numbering_system: number_locale::known_numbering_system(&string("numberingSystem")),
            notation: Notation::from_name(&string("notation")).unwrap_or_default(),
            long_compact: string("compactDisplay") == "long",
            currency_display: CurrencyDisplay::from_name(&string("currencyDisplay"))
                .unwrap_or_default(),
            accounting: string("currencySign") == "accounting",
            minimum_integer_digits: digits("minimumIntegerDigits").unwrap_or(1),
            minimum_fraction_digits: digits("minimumFractionDigits"),
            maximum_fraction_digits: digits("maximumFractionDigits"),
            significant_digits: digits("minimumSignificantDigits")
                .zip(digits("maximumSignificantDigits")),
            rounding_priority: RoundingPriority::from_name(&string("roundingPriority"))
                .unwrap_or_default(),
            rounding_mode: RoundingMode::from_name(&string("roundingMode")).unwrap_or_default(),
            rounding_increment: digits("roundingIncrement").unwrap_or(1),
            strip_trailing_zeros_if_integer: string("trailingZeroDisplay") == "stripIfInteger",
            sign_display: SignDisplay::from_name(&string("signDisplay")).unwrap_or_default(),
            use_grouping: Grouping::from_name(&string("useGrouping")).unwrap_or(Grouping::Never),
        },
    )
}

/// Unicode language identifier without extensions. Callers supply lower
/// case ASCII subtags, so repeated variants compare case-insensitively.
fn intl_language_id_is_valid(subtags: &[&str]) -> bool {
    let Some(language) = subtags.first() else {
        return false;
    };
    if !matches!(language.len(), 2..=3 | 5..=8)
        || !language.bytes().all(|byte| byte.is_ascii_alphabetic())
    {
        return false;
    }
    let mut position = 1;
    if subtags.get(position).is_some_and(|subtag| {
        subtag.len() == 4 && subtag.bytes().all(|byte| byte.is_ascii_alphabetic())
    }) {
        position += 1;
    }
    if subtags.get(position).is_some_and(|subtag| {
        (subtag.len() == 2 && subtag.bytes().all(|byte| byte.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|byte| byte.is_ascii_digit()))
    }) {
        position += 1;
    }
    let mut variants = BTreeSet::new();
    for subtag in &subtags[position..] {
        if !((5..=8).contains(&subtag.len())
            || (subtag.len() == 4 && subtag.as_bytes()[0].is_ascii_digit()))
            || !variants.insert(*subtag)
        {
            return false;
        }
    }
    true
}

/// Validate the extension productions in the Unicode locale identifier
/// grammar used by ECMA-402. In particular, `u` keys and `t` field keys
/// have different shapes, and a transformed field must have a value.
fn intl_locale_extension_is_valid(singleton: &str, subtags: &[&str]) -> bool {
    if subtags.is_empty() {
        return false;
    }
    match singleton {
        "u" => {
            let mut position = 0;
            // Attributes precede keyword pairs. Repeated attributes and
            // keys are structurally valid under ECMA-402 2020.
            while subtags
                .get(position)
                .is_some_and(|subtag| subtag.len() >= 3)
            {
                position += 1;
            }
            while let Some(key) = subtags.get(position) {
                if key.len() != 2 || !key.as_bytes()[1].is_ascii_alphabetic() {
                    return false;
                }
                position += 1;
                while subtags
                    .get(position)
                    .is_some_and(|subtag| subtag.len() >= 3)
                {
                    position += 1;
                }
            }
            true
        }
        "t" => {
            let field_key = |subtag: &str| {
                subtag.len() == 2
                    && subtag.as_bytes()[0].is_ascii_alphabetic()
                    && subtag.as_bytes()[1].is_ascii_digit()
            };
            let mut position = subtags
                .iter()
                .position(|subtag| field_key(subtag))
                .unwrap_or(subtags.len());
            if position != 0 && !intl_language_id_is_valid(&subtags[..position]) {
                return false;
            }
            while let Some(key) = subtags.get(position) {
                if !field_key(key) {
                    return false;
                }
                position += 1;
                let start = position;
                while subtags
                    .get(position)
                    .is_some_and(|subtag| subtag.len() >= 3)
                {
                    position += 1;
                }
                if position == start {
                    return false;
                }
            }
            true
        }
        "x" => true,
        _ => subtags.iter().all(|subtag| subtag.len() >= 2),
    }
}

fn intl_locale_tag_is_valid(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    let subtags: Vec<&str> = lower.split('-').collect();
    if subtags.iter().any(|subtag| {
        subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|byte| byte.is_ascii_alphanumeric())
    }) {
        return false;
    }
    let mut position = subtags
        .iter()
        .position(|subtag| subtag.len() == 1)
        .unwrap_or(subtags.len());
    if !intl_language_id_is_valid(&subtags[..position]) {
        return false;
    }
    let mut seen = 0u64;
    while position < subtags.len() {
        let singleton = subtags[position];
        let byte = singleton.as_bytes()[0];
        let index = if byte.is_ascii_digit() {
            byte - b'0'
        } else {
            byte - b'a' + 10
        };
        let bit = 1u64 << index;
        if seen & bit != 0 {
            return false;
        }
        seen |= bit;
        let start = position + 1;
        // A private-use tail may contain one-character subtags; they are
        // payload, not additional singleton extensions.
        let end = if singleton == "x" {
            subtags.len()
        } else {
            subtags[start..]
                .iter()
                .position(|subtag| subtag.len() == 1)
                .map_or(subtags.len(), |offset| start + offset)
        };
        if !intl_locale_extension_is_valid(singleton, &subtags[start..end]) {
            return false;
        }
        position = end;
    }
    true
}

/// Normalize Unicode extension syntax without CLDR alias data. Keep the
/// first occurrence of each keyword, sort attributes and keys, and spell
/// a boolean true type as the key alone (ECMA-402 2020 6.2.3).
fn intl_canonical_unicode_extension(tag: String) -> String {
    let subtags: Vec<&str> = tag.split('-').collect();
    let Some(start) = subtags
        .iter()
        .take_while(|subtag| **subtag != "x")
        .position(|subtag| *subtag == "u")
    else {
        return tag;
    };
    let end = subtags[start + 1..]
        .iter()
        .position(|subtag| subtag.len() == 1)
        .map_or(subtags.len(), |offset| start + 1 + offset);
    let unicode = &subtags[start + 1..end];
    let mut attributes = BTreeSet::new();
    let mut keywords = BTreeMap::new();
    let mut position = 0;
    while unicode
        .get(position)
        .is_some_and(|subtag| subtag.len() >= 3)
    {
        attributes.insert(unicode[position]);
        position += 1;
    }
    while let Some(&key) = unicode.get(position) {
        position += 1;
        let value_start = position;
        while unicode
            .get(position)
            .is_some_and(|subtag| subtag.len() >= 3)
        {
            position += 1;
        }
        keywords
            .entry(key)
            .or_insert(&unicode[value_start..position]);
    }
    let mut canonical = subtags[..start].join("-");
    canonical.push_str("-u");
    for attribute in attributes {
        canonical.push('-');
        canonical.push_str(attribute);
    }
    for (key, value) in keywords {
        canonical.push('-');
        canonical.push_str(key);
        if value != ["true"] {
            for subtag in value {
                canonical.push('-');
                canonical.push_str(subtag);
            }
        }
    }
    for subtag in &subtags[end..] {
        canonical.push('-');
        canonical.push_str(subtag);
    }
    canonical
}

fn canonicalize_locale_tag(tag: &str) -> Option<String> {
    if !intl_locale_tag_is_valid(tag) {
        return None;
    }
    let mut subtags = tag.split('-');
    let language = subtags.next()?;
    let language_ok = matches!(language.len(), 2..=3 | 5..=8)
        && language.bytes().all(|byte| byte.is_ascii_alphabetic());
    if !language_ok {
        return None;
    }
    // Apply language aliases before deduplication and lookup, leaving
    // extension and private-use subtags untouched. This covers two-letter
    // aliases and three-letter names for our service languages (CLDR 46,
    // checked against Node 22.13.1). An explicit script wins over sh's
    // implied Latin script.
    let language = language.to_ascii_lowercase();
    let mut out = match language.as_str() {
        "chi" | "cmn" | "zho" => "zh".to_owned(),
        "deu" | "ger" => "de".to_owned(),
        "dut" | "nld" => "nl".to_owned(),
        "eng" => "en".to_owned(),
        "fra" | "fre" => "fr".to_owned(),
        "in" => "id".to_owned(),
        "ita" => "it".to_owned(),
        "iw" => "he".to_owned(),
        "ji" => "yi".to_owned(),
        "jpn" => "ja".to_owned(),
        "jw" => "jv".to_owned(),
        "kor" => "ko".to_owned(),
        "mo" => "ro".to_owned(),
        "por" => "pt".to_owned(),
        "sh" if subtags
            .clone()
            .next()
            .is_some_and(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_alphabetic())) =>
        {
            "sr".to_owned()
        }
        "sh" => "sr-Latn".to_owned(),
        "tl" => "fil".to_owned(),
        _ => language,
    };
    let mut in_extension = false;
    for subtag in subtags {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return None;
        }
        out.push('-');
        if subtag.len() == 1 {
            in_extension = true;
        }
        if in_extension {
            out.push_str(&subtag.to_ascii_lowercase());
        } else if subtag.len() == 4 && subtag.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            let mut chars = subtag.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
            }
            out.push_str(&chars.as_str().to_ascii_lowercase());
        } else if (subtag.len() == 2 && subtag.bytes().all(|byte| byte.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|byte| byte.is_ascii_digit()))
        {
            let region = subtag.to_ascii_uppercase();
            out.push_str(match region.as_str() {
                "DD" => "DE",
                "UK" => "GB",
                _ => &region,
            });
        } else {
            out.push_str(&subtag.to_ascii_lowercase());
        }
    }
    Some(intl_canonical_unicode_extension(out))
}

#[cfg(test)]
mod numeric_format_budget_tests {
    use super::*;

    #[test]
    fn number_range_admits_and_charges_both_endpoints_bd_xj3sh() {
        let digits = "7".repeat(256);
        let endpoints = [number_locale::NumberLocaleValue::BigInt(&digits); 2];
        let options = number_locale::NumberLocaleOptions::default();
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1;
        let mut core = InterpreterCore::new(config, "range-work");
        let before = core.estimated_memory_bytes();
        let limit = core.config.max_total_memory_bytes;
        core.config.max_total_memory_bytes =
            before + InterpreterCore::intl_numeric_scratch(digits.len(), true);
        assert!(matches!(
            core.intl_number_range(endpoints, "en", &options, "formatRange", &Label::Public),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(core.instructions_executed, 0);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        core.config.max_total_memory_bytes = limit;
        assert!(matches!(
            core.intl_number_range(
                endpoints,
                "en",
                &options,
                "formatRangeToParts",
                &Label::Public
            ),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.instructions_executed, 1);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(core.estimated_memory_bytes(), before);
    }

    #[test]
    fn number_range_labels_include_the_source_and_shared_separator_bd_xj3sh() {
        use number_locale::NumberLocaleValue::Number;
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "range-labels");
        let options = number_locale::NumberLocaleOptions::default();
        let render = |core: &mut InterpreterCore| {
            core.intl_number_range(
                [Number(1.0), Number(2.0)],
                "en",
                &options,
                "formatRangeToParts",
                &Label::Secret,
            )
        };
        let before = core.estimated_memory_bytes();
        assert!(matches!(
            render(&mut core),
            Err(InterpreterError::CapabilityDenied { capability }) if capability == "HeapAllocate"
        ));
        assert_eq!(core.estimated_memory_bytes(), before);
        assert_eq!(core.json_parse_temporary_bytes, 0);
        core.config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        let Value::Object(parts) = render(&mut core).unwrap() else {
            panic!("expected a range parts array")
        };
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        assert_eq!(core.own_property_label(parts, "length"), Label::Secret);
        let elements = core.array_like_values(parts).unwrap();
        assert_eq!(elements.len(), 3);
        for (element, source) in elements
            .into_iter()
            .zip(["startRange", "shared", "endRange"])
        {
            let Value::Object(part) = element else {
                panic!("expected a range part")
            };
            assert_eq!(
                core.heap[part.0 as usize].properties.get("source"),
                Some(&Value::str(source))
            );
            for key in ["type", "value", "source"] {
                assert_eq!(core.own_property_label(part, key), Label::Secret);
            }
        }
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn bigint_formatting_admits_scratch_before_allocation() {
        let mut core = InterpreterCore::new(InterpreterConfig::quickjs_defaults(), "intl-memory");
        let before = core.estimated_memory_bytes();
        core.config.max_total_memory_bytes = before + 1_024;
        let digits = "9".repeat(400);
        for method in ["format", "formatToParts"] {
            assert!(matches!(
                core.intl_format_numeric_result(
                    number_locale::NumberLocaleValue::BigInt(&digits),
                    "en-US",
                    &number_locale::NumberLocaleOptions::default(),
                    method,
                ),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(core.json_parse_temporary_bytes, 0);
            assert_eq!(core.estimated_memory_bytes(), before);
        }
    }

    #[test]
    fn bigint_formatting_charges_work_and_releases_scratch_on_exhaustion() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.instruction_budget = 1;
        let mut core = InterpreterCore::new(config, "intl-work");
        let digits = "9".repeat(400);
        assert!(matches!(
            core.intl_format_numeric_result(
                number_locale::NumberLocaleValue::BigInt(&digits),
                "en-US",
                &number_locale::NumberLocaleOptions::default(),
                "format",
            ),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.instructions_executed, 1);
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn bigint_formatting_releases_scratch_after_string_limit_and_success() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_string_size = 2;
        let mut core = InterpreterCore::new(config, "intl-string");
        let options = number_locale::NumberLocaleOptions::default();
        assert!(matches!(
            core.intl_format_numeric_result(
                number_locale::NumberLocaleValue::BigInt("999"),
                "en-US",
                &options,
                "format",
            ),
            Err(InterpreterError::StringLimitExceeded { .. })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.intl_format_numeric_result(
                number_locale::NumberLocaleValue::BigInt("12"),
                "en-US",
                &options,
                "format",
            )
            .unwrap(),
            Value::str("12")
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }

    #[test]
    fn bigint_currency_preserves_the_existing_utf8_byte_ceiling() {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_string_size = "€1".len();
        let mut core = InterpreterCore::new(config, "intl-string-bytes");
        let options = number_locale::NumberLocaleOptions {
            style: number_locale::NumberLocaleStyle::Currency("EUR".to_string()),
            maximum_fraction_digits: Some(0),
            ..number_locale::NumberLocaleOptions::default()
        };
        assert_eq!(
            core.intl_format_numeric_result(
                number_locale::NumberLocaleValue::BigInt("1"),
                "en-US",
                &options,
                "format",
            )
            .unwrap(),
            Value::str("€1")
        );
        core.config.max_string_size -= 1;
        assert!(matches!(
            core.intl_format_numeric_result(
                number_locale::NumberLocaleValue::BigInt("1"),
                "en-US",
                &options,
                "format",
            ),
            Err(InterpreterError::StringLimitExceeded { length: 4, max: 3 })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }
}

#[cfg(test)]
mod locale_identifier_tests {
    use super::*;

    #[test]
    fn malformed_locale_structure_is_rejected_before_lookup() {
        for locale in [
            "en-u",
            "en-a",
            "en-x",
            "en-u-12",
            "en-u-ca-12",
            "en-t-h0",
            "en-t-en-h0",
            "en-t-12",
            "en-a-foo-a-bar",
            "en-u-ca-gregory-u-nu-latn",
            "sl-rozaj-ROZAJ",
            "de-1901-1901",
            "en-US-GB",
            "en-US-Latn",
            "en--US",
        ] {
            assert!(canonicalize_locale_tag(locale).is_none(), "{locale}");
        }
    }

    #[test]
    fn valid_unicode_transformed_and_private_use_extensions_survive() {
        for locale in [
            "en-u-ca",
            "en-u-abc",
            "en-u-foo-foo-ca-gregory-ca-buddhist",
            "en-t-en",
            "en-t-h0-hybrid",
            "en-t-en-us-h0-hybrid",
            "en-a-foo-b-bar",
            "en-x-a-u",
        ] {
            assert!(canonicalize_locale_tag(locale).is_some(), "{locale}");
        }
        assert_eq!(
            canonicalize_locale_tag("EN-latn-us-1901-u-CA-gregory-x-U-HC"),
            Some("en-Latn-US-1901-u-ca-gregory-x-u-hc".to_string())
        );
    }

    #[test]
    fn unicode_extension_canonicalization_merges_equivalent_locale_requests() {
        for (requested, expected) in [
            ("en-u-nu-latn-nu-arab", "en-u-nu-latn"),
            (
                "en-u-foo-bar-foo-nu-latn-ca-gregory",
                "en-u-bar-foo-ca-gregory-nu-latn",
            ),
            ("en-u-kn-true", "en-u-kn"),
            ("en-u-kn-true-co-phonebk", "en-u-co-phonebk-kn"),
            (
                "en-t-en-u-nu-latn-ca-gregory-x-u-ca-buddhist",
                "en-t-en-u-ca-gregory-nu-latn-x-u-ca-buddhist",
            ),
            ("en-x-u-kn-true", "en-x-u-kn-true"),
        ] {
            assert_eq!(
                canonicalize_locale_tag(requested).as_deref(),
                Some(expected),
                "{requested}"
            );
        }
    }

    #[test]
    fn only_relevant_unicode_keyword_modes_are_retained() {
        assert_eq!(
            intl_locale_extension_requests("DateTimeFormat", "en-u-ca-gregory-hc-h23-nu-latn"),
            vec![
                ("ca", Some("gregory")),
                ("hc", Some("h23")),
                ("nu", Some("latn")),
            ]
        );
        assert_eq!(
            intl_locale_extension_requests("Collator", "en-u-kn"),
            vec![("kn", Some("true"))]
        );
        assert_eq!(
            intl_locale_extension_requests("NumberFormat", "en-u-nu-arab"),
            vec![("nu", Some("arab"))]
        );
        assert!(intl_locale_extension_requests("NumberFormat", "en-u-nu-roman").is_empty());
        assert_eq!(
            intl_locale_extension_requests("NumberFormat", "en-u-nu-latn-nu-arab"),
            vec![("nu", Some("latn"))]
        );
        assert!(intl_locale_extension_requests("DateTimeFormat", "en-x-u-hc-h23").is_empty());
        assert!(intl_locale_extension_requests("ListFormat", "en-u-nu-arab").is_empty());
    }
}

/// The pattern-table language of `locale`, if the tables cover it.
fn intl_pattern_language(locale: &str) -> Option<&'static str> {
    let language = intl_plural_language(locale);
    PATTERN_LANGUAGES
        .iter()
        .copied()
        .find(|candidate| *candidate == language)
}

fn intl_plural_language(locale: &str) -> String {
    locale
        .split('-')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// The CLDR plural categories of `locale` in Node's order, or `None` for a
/// locale without rules here.
fn intl_plural_categories(locale: &str, ordinal: bool) -> Option<&'static [&'static str]> {
    Some(match (intl_plural_language(locale).as_str(), ordinal) {
        ("en", false) | ("de", false) => &["one", "other"],
        ("en", true) => &["few", "one", "two", "other"],
        ("fr", false) => &["many", "one", "other"],
        ("fr", true) => &["one", "other"],
        ("de", true) | ("ja" | "zh" | "ko", _) => &["other"],
        _ => return None,
    })
}

/// The plural category of `number` (CLDR rules for the supported locales).
fn intl_plural_category(locale: &str, ordinal: bool, number: f64) -> &'static str {
    let magnitude = number.abs();
    let integer = magnitude.fract() == 0.0 && magnitude.is_finite();
    match (intl_plural_language(locale).as_str(), ordinal) {
        ("en" | "de", false) if magnitude == 1.0 => "one",
        ("fr", false) if magnitude < 2.0 => "one",
        ("fr", true) if magnitude == 1.0 => "one",
        ("en", true) if integer => {
            let (ten, hundred) = (magnitude % 10.0, magnitude % 100.0);
            if ten == 1.0 && hundred != 11.0 {
                "one"
            } else if ten == 2.0 && hundred != 12.0 {
                "two"
            } else if ten == 3.0 && hundred != 13.0 {
                "few"
            } else {
                "other"
            }
        }
        _ => "other",
    }
}

/// Relative-time patterns by (language, style, unit): future one, future
/// other, past one, past other (`{0}` is the formatted number), and the
/// `numeric: "auto"` phrases by value. Generated from Node v22.2.0 (ICU 74)
/// output, not transcribed (bd-9vouw.171).
#[allow(clippy::type_complexity)]
const RELATIVE_TIME_PATTERNS: &[(&str, &str, &str, [&str; 4], &[(i8, &str)])] = &[
    (
        "en",
        "long",
        "second",
        [
            "in {0} second",
            "in {0} seconds",
            "{0} second ago",
            "{0} seconds ago",
        ],
        &[(0, "now")],
    ),
    (
        "en",
        "long",
        "minute",
        [
            "in {0} minute",
            "in {0} minutes",
            "{0} minute ago",
            "{0} minutes ago",
        ],
        &[(0, "this minute")],
    ),
    (
        "en",
        "long",
        "hour",
        [
            "in {0} hour",
            "in {0} hours",
            "{0} hour ago",
            "{0} hours ago",
        ],
        &[(0, "this hour")],
    ),
    (
        "en",
        "long",
        "day",
        ["in {0} day", "in {0} days", "{0} day ago", "{0} days ago"],
        &[(-1, "yesterday"), (0, "today"), (1, "tomorrow")],
    ),
    (
        "en",
        "long",
        "week",
        [
            "in {0} week",
            "in {0} weeks",
            "{0} week ago",
            "{0} weeks ago",
        ],
        &[(-1, "last week"), (0, "this week"), (1, "next week")],
    ),
    (
        "en",
        "long",
        "month",
        [
            "in {0} month",
            "in {0} months",
            "{0} month ago",
            "{0} months ago",
        ],
        &[(-1, "last month"), (0, "this month"), (1, "next month")],
    ),
    (
        "en",
        "long",
        "quarter",
        [
            "in {0} quarter",
            "in {0} quarters",
            "{0} quarter ago",
            "{0} quarters ago",
        ],
        &[
            (-1, "last quarter"),
            (0, "this quarter"),
            (1, "next quarter"),
        ],
    ),
    (
        "en",
        "long",
        "year",
        [
            "in {0} year",
            "in {0} years",
            "{0} year ago",
            "{0} years ago",
        ],
        &[(-1, "last year"), (0, "this year"), (1, "next year")],
    ),
    (
        "en",
        "short",
        "second",
        ["in {0} sec.", "in {0} sec.", "{0} sec. ago", "{0} sec. ago"],
        &[(0, "now")],
    ),
    (
        "en",
        "short",
        "minute",
        ["in {0} min.", "in {0} min.", "{0} min. ago", "{0} min. ago"],
        &[(0, "this minute")],
    ),
    (
        "en",
        "short",
        "hour",
        ["in {0} hr.", "in {0} hr.", "{0} hr. ago", "{0} hr. ago"],
        &[(0, "this hour")],
    ),
    (
        "en",
        "short",
        "day",
        ["in {0} day", "in {0} days", "{0} day ago", "{0} days ago"],
        &[(-1, "yesterday"), (0, "today"), (1, "tomorrow")],
    ),
    (
        "en",
        "short",
        "week",
        ["in {0} wk.", "in {0} wk.", "{0} wk. ago", "{0} wk. ago"],
        &[(-1, "last wk."), (0, "this wk."), (1, "next wk.")],
    ),
    (
        "en",
        "short",
        "month",
        ["in {0} mo.", "in {0} mo.", "{0} mo. ago", "{0} mo. ago"],
        &[(-1, "last mo."), (0, "this mo."), (1, "next mo.")],
    ),
    (
        "en",
        "short",
        "quarter",
        [
            "in {0} qtr.",
            "in {0} qtrs.",
            "{0} qtr. ago",
            "{0} qtrs. ago",
        ],
        &[(-1, "last qtr."), (0, "this qtr."), (1, "next qtr.")],
    ),
    (
        "en",
        "short",
        "year",
        ["in {0} yr.", "in {0} yr.", "{0} yr. ago", "{0} yr. ago"],
        &[(-1, "last yr."), (0, "this yr."), (1, "next yr.")],
    ),
    (
        "en",
        "narrow",
        "second",
        ["in {0}s", "in {0}s", "{0}s ago", "{0}s ago"],
        &[(0, "now")],
    ),
    (
        "en",
        "narrow",
        "minute",
        ["in {0}m", "in {0}m", "{0}m ago", "{0}m ago"],
        &[(0, "this minute")],
    ),
    (
        "en",
        "narrow",
        "hour",
        ["in {0}h", "in {0}h", "{0}h ago", "{0}h ago"],
        &[(0, "this hour")],
    ),
    (
        "en",
        "narrow",
        "day",
        ["in {0}d", "in {0}d", "{0}d ago", "{0}d ago"],
        &[(-1, "yesterday"), (0, "today"), (1, "tomorrow")],
    ),
    (
        "en",
        "narrow",
        "week",
        ["in {0}w", "in {0}w", "{0}w ago", "{0}w ago"],
        &[(-1, "last wk."), (0, "this wk."), (1, "next wk.")],
    ),
    (
        "en",
        "narrow",
        "month",
        ["in {0}mo", "in {0}mo", "{0}mo ago", "{0}mo ago"],
        &[(-1, "last mo."), (0, "this mo."), (1, "next mo.")],
    ),
    (
        "en",
        "narrow",
        "quarter",
        ["in {0}q", "in {0}q", "{0}q ago", "{0}q ago"],
        &[(-1, "last qtr."), (0, "this qtr."), (1, "next qtr.")],
    ),
    (
        "en",
        "narrow",
        "year",
        ["in {0}y", "in {0}y", "{0}y ago", "{0}y ago"],
        &[(-1, "last yr."), (0, "this yr."), (1, "next yr.")],
    ),
    (
        "de",
        "long",
        "second",
        [
            "in {0} Sekunde",
            "in {0} Sekunden",
            "vor {0} Sekunde",
            "vor {0} Sekunden",
        ],
        &[(0, "jetzt")],
    ),
    (
        "de",
        "long",
        "minute",
        [
            "in {0} Minute",
            "in {0} Minuten",
            "vor {0} Minute",
            "vor {0} Minuten",
        ],
        &[(0, "in dieser Minute")],
    ),
    (
        "de",
        "long",
        "hour",
        [
            "in {0} Stunde",
            "in {0} Stunden",
            "vor {0} Stunde",
            "vor {0} Stunden",
        ],
        &[(0, "in dieser Stunde")],
    ),
    (
        "de",
        "long",
        "day",
        ["in {0} Tag", "in {0} Tagen", "vor {0} Tag", "vor {0} Tagen"],
        &[
            (-2, "vorgestern"),
            (-1, "gestern"),
            (0, "heute"),
            (1, "morgen"),
            (2, "\u{fc}bermorgen"),
        ],
    ),
    (
        "de",
        "long",
        "week",
        [
            "in {0} Woche",
            "in {0} Wochen",
            "vor {0} Woche",
            "vor {0} Wochen",
        ],
        &[
            (-1, "letzte Woche"),
            (0, "diese Woche"),
            (1, "n\u{e4}chste Woche"),
        ],
    ),
    (
        "de",
        "long",
        "month",
        [
            "in {0} Monat",
            "in {0} Monaten",
            "vor {0} Monat",
            "vor {0} Monaten",
        ],
        &[
            (-1, "letzten Monat"),
            (0, "diesen Monat"),
            (1, "n\u{e4}chsten Monat"),
        ],
    ),
    (
        "de",
        "long",
        "quarter",
        [
            "in {0} Quartal",
            "in {0} Quartalen",
            "vor {0} Quartal",
            "vor {0} Quartalen",
        ],
        &[
            (-1, "letztes Quartal"),
            (0, "dieses Quartal"),
            (1, "n\u{e4}chstes Quartal"),
        ],
    ),
    (
        "de",
        "long",
        "year",
        [
            "in {0} Jahr",
            "in {0} Jahren",
            "vor {0} Jahr",
            "vor {0} Jahren",
        ],
        &[
            (-1, "letztes Jahr"),
            (0, "dieses Jahr"),
            (1, "n\u{e4}chstes Jahr"),
        ],
    ),
    (
        "de",
        "short",
        "second",
        ["in {0} Sek.", "in {0} Sek.", "vor {0} Sek.", "vor {0} Sek."],
        &[(0, "jetzt")],
    ),
    (
        "de",
        "short",
        "minute",
        ["in {0} Min.", "in {0} Min.", "vor {0} Min.", "vor {0} Min."],
        &[(0, "in dieser Minute")],
    ),
    (
        "de",
        "short",
        "hour",
        ["in {0} Std.", "in {0} Std.", "vor {0} Std.", "vor {0} Std."],
        &[(0, "in dieser Stunde")],
    ),
    (
        "de",
        "short",
        "day",
        ["in {0} Tag", "in {0} Tagen", "vor {0} Tag", "vor {0} Tagen"],
        &[
            (-2, "vorgestern"),
            (-1, "gestern"),
            (0, "heute"),
            (1, "morgen"),
            (2, "\u{fc}bermorgen"),
        ],
    ),
    (
        "de",
        "short",
        "week",
        [
            "in {0} Woche",
            "in {0} Wochen",
            "vor {0} Woche",
            "vor {0} Wochen",
        ],
        &[
            (-1, "letzte Woche"),
            (0, "diese Woche"),
            (1, "n\u{e4}chste Woche"),
        ],
    ),
    (
        "de",
        "short",
        "month",
        [
            "in {0} Monat",
            "in {0} Monaten",
            "vor {0} Monat",
            "vor {0}\u{a0}Monaten",
        ],
        &[
            (-1, "letzten Monat"),
            (0, "diesen Monat"),
            (1, "n\u{e4}chsten Monat"),
        ],
    ),
    (
        "de",
        "short",
        "quarter",
        [
            "in {0} Quart.",
            "in {0} Quart.",
            "vor {0} Quart.",
            "vor {0} Quart.",
        ],
        &[
            (-1, "letztes Quartal"),
            (0, "dieses Quartal"),
            (1, "n\u{e4}chstes Quartal"),
        ],
    ),
    (
        "de",
        "short",
        "year",
        [
            "in {0} Jahr",
            "in {0} Jahren",
            "vor {0} Jahr",
            "vor {0} Jahren",
        ],
        &[
            (-1, "letztes Jahr"),
            (0, "dieses Jahr"),
            (1, "n\u{e4}chstes Jahr"),
        ],
    ),
    (
        "de",
        "narrow",
        "second",
        ["in {0} s", "in {0} s", "vor {0} s", "vor {0} s"],
        &[(0, "jetzt")],
    ),
    (
        "de",
        "narrow",
        "minute",
        ["in {0} m", "in {0} m", "vor {0} m", "vor {0} m"],
        &[(0, "in dieser Minute")],
    ),
    (
        "de",
        "narrow",
        "hour",
        ["in {0} Std.", "in {0} Std.", "vor {0} Std.", "vor {0} Std."],
        &[(0, "in dieser Stunde")],
    ),
    (
        "de",
        "narrow",
        "day",
        ["in {0} Tag", "in {0} Tagen", "vor {0} Tag", "vor {0} Tagen"],
        &[
            (-2, "vorgestern"),
            (-1, "gestern"),
            (0, "heute"),
            (1, "morgen"),
            (2, "\u{fc}bermorgen"),
        ],
    ),
    (
        "de",
        "narrow",
        "week",
        ["in {0} Wo.", "in {0} Wo.", "vor {0} Wo.", "vor {0} Wo."],
        &[
            (-1, "letzte Woche"),
            (0, "diese Woche"),
            (1, "n\u{e4}chste Woche"),
        ],
    ),
    (
        "de",
        "narrow",
        "month",
        [
            "in {0} Monat",
            "in {0} Monaten",
            "vor {0}\u{a0}Monat",
            "vor {0} Monaten",
        ],
        &[
            (-1, "letzten Monat"),
            (0, "diesen Monat"),
            (1, "n\u{e4}chsten Monat"),
        ],
    ),
    (
        "de",
        "narrow",
        "quarter",
        ["in {0} Q", "in {0} Q", "vor {0} Q", "vor {0} Q"],
        &[
            (-1, "letztes Quartal"),
            (0, "dieses Quartal"),
            (1, "n\u{e4}chstes Quartal"),
        ],
    ),
    (
        "de",
        "narrow",
        "year",
        [
            "in {0} Jahr",
            "in {0} Jahren",
            "vor {0} Jahr",
            "vor {0} Jahren",
        ],
        &[
            (-1, "letztes Jahr"),
            (0, "dieses Jahr"),
            (1, "n\u{e4}chstes Jahr"),
        ],
    ),
    (
        "ja",
        "long",
        "second",
        [
            "{0} \u{79d2}\u{5f8c}",
            "{0} \u{79d2}\u{5f8c}",
            "{0} \u{79d2}\u{524d}",
            "{0} \u{79d2}\u{524d}",
        ],
        &[(0, "\u{4eca}")],
    ),
    (
        "ja",
        "long",
        "minute",
        [
            "{0} \u{5206}\u{5f8c}",
            "{0} \u{5206}\u{5f8c}",
            "{0} \u{5206}\u{524d}",
            "{0} \u{5206}\u{524d}",
        ],
        &[(0, "1 \u{5206}\u{4ee5}\u{5185}")],
    ),
    (
        "ja",
        "long",
        "hour",
        [
            "{0} \u{6642}\u{9593}\u{5f8c}",
            "{0} \u{6642}\u{9593}\u{5f8c}",
            "{0} \u{6642}\u{9593}\u{524d}",
            "{0} \u{6642}\u{9593}\u{524d}",
        ],
        &[(0, "1 \u{6642}\u{9593}\u{4ee5}\u{5185}")],
    ),
    (
        "ja",
        "long",
        "day",
        [
            "{0} \u{65e5}\u{5f8c}",
            "{0} \u{65e5}\u{5f8c}",
            "{0} \u{65e5}\u{524d}",
            "{0} \u{65e5}\u{524d}",
        ],
        &[
            (-2, "\u{4e00}\u{6628}\u{65e5}"),
            (-1, "\u{6628}\u{65e5}"),
            (0, "\u{4eca}\u{65e5}"),
            (1, "\u{660e}\u{65e5}"),
            (2, "\u{660e}\u{5f8c}\u{65e5}"),
        ],
    ),
    (
        "ja",
        "long",
        "week",
        [
            "{0} \u{9031}\u{9593}\u{5f8c}",
            "{0} \u{9031}\u{9593}\u{5f8c}",
            "{0} \u{9031}\u{9593}\u{524d}",
            "{0} \u{9031}\u{9593}\u{524d}",
        ],
        &[
            (-1, "\u{5148}\u{9031}"),
            (0, "\u{4eca}\u{9031}"),
            (1, "\u{6765}\u{9031}"),
        ],
    ),
    (
        "ja",
        "long",
        "month",
        [
            "{0} \u{304b}\u{6708}\u{5f8c}",
            "{0} \u{304b}\u{6708}\u{5f8c}",
            "{0} \u{304b}\u{6708}\u{524d}",
            "{0} \u{304b}\u{6708}\u{524d}",
        ],
        &[
            (-1, "\u{5148}\u{6708}"),
            (0, "\u{4eca}\u{6708}"),
            (1, "\u{6765}\u{6708}"),
        ],
    ),
    (
        "ja",
        "long",
        "quarter",
        [
            "{0} \u{56db}\u{534a}\u{671f}\u{5f8c}",
            "{0} \u{56db}\u{534a}\u{671f}\u{5f8c}",
            "{0} \u{56db}\u{534a}\u{671f}\u{524d}",
            "{0} \u{56db}\u{534a}\u{671f}\u{524d}",
        ],
        &[
            (-1, "\u{524d}\u{56db}\u{534a}\u{671f}"),
            (0, "\u{4eca}\u{56db}\u{534a}\u{671f}"),
            (1, "\u{7fcc}\u{56db}\u{534a}\u{671f}"),
        ],
    ),
    (
        "ja",
        "long",
        "year",
        [
            "{0} \u{5e74}\u{5f8c}",
            "{0} \u{5e74}\u{5f8c}",
            "{0} \u{5e74}\u{524d}",
            "{0} \u{5e74}\u{524d}",
        ],
        &[
            (-1, "\u{6628}\u{5e74}"),
            (0, "\u{4eca}\u{5e74}"),
            (1, "\u{6765}\u{5e74}"),
        ],
    ),
    (
        "ja",
        "short",
        "second",
        [
            "{0} \u{79d2}\u{5f8c}",
            "{0} \u{79d2}\u{5f8c}",
            "{0} \u{79d2}\u{524d}",
            "{0} \u{79d2}\u{524d}",
        ],
        &[(0, "\u{4eca}")],
    ),
    (
        "ja",
        "short",
        "minute",
        [
            "{0} \u{5206}\u{5f8c}",
            "{0} \u{5206}\u{5f8c}",
            "{0} \u{5206}\u{524d}",
            "{0} \u{5206}\u{524d}",
        ],
        &[(0, "1 \u{5206}\u{4ee5}\u{5185}")],
    ),
    (
        "ja",
        "short",
        "hour",
        [
            "{0} \u{6642}\u{9593}\u{5f8c}",
            "{0} \u{6642}\u{9593}\u{5f8c}",
            "{0} \u{6642}\u{9593}\u{524d}",
            "{0} \u{6642}\u{9593}\u{524d}",
        ],
        &[(0, "1 \u{6642}\u{9593}\u{4ee5}\u{5185}")],
    ),
    (
        "ja",
        "short",
        "day",
        [
            "{0} \u{65e5}\u{5f8c}",
            "{0} \u{65e5}\u{5f8c}",
            "{0} \u{65e5}\u{524d}",
            "{0} \u{65e5}\u{524d}",
        ],
        &[
            (-2, "\u{4e00}\u{6628}\u{65e5}"),
            (-1, "\u{6628}\u{65e5}"),
            (0, "\u{4eca}\u{65e5}"),
            (1, "\u{660e}\u{65e5}"),
            (2, "\u{660e}\u{5f8c}\u{65e5}"),
        ],
    ),
    (
        "ja",
        "short",
        "week",
        [
            "{0} \u{9031}\u{9593}\u{5f8c}",
            "{0} \u{9031}\u{9593}\u{5f8c}",
            "{0} \u{9031}\u{9593}\u{524d}",
            "{0} \u{9031}\u{9593}\u{524d}",
        ],
        &[
            (-1, "\u{5148}\u{9031}"),
            (0, "\u{4eca}\u{9031}"),
            (1, "\u{6765}\u{9031}"),
        ],
    ),
    (
        "ja",
        "short",
        "month",
        [
            "{0} \u{304b}\u{6708}\u{5f8c}",
            "{0} \u{304b}\u{6708}\u{5f8c}",
            "{0} \u{304b}\u{6708}\u{524d}",
            "{0} \u{304b}\u{6708}\u{524d}",
        ],
        &[
            (-1, "\u{5148}\u{6708}"),
            (0, "\u{4eca}\u{6708}"),
            (1, "\u{6765}\u{6708}"),
        ],
    ),
    (
        "ja",
        "short",
        "quarter",
        [
            "{0} \u{56db}\u{534a}\u{671f}\u{5f8c}",
            "{0} \u{56db}\u{534a}\u{671f}\u{5f8c}",
            "{0} \u{56db}\u{534a}\u{671f}\u{524d}",
            "{0} \u{56db}\u{534a}\u{671f}\u{524d}",
        ],
        &[
            (-1, "\u{524d}\u{56db}\u{534a}\u{671f}"),
            (0, "\u{4eca}\u{56db}\u{534a}\u{671f}"),
            (1, "\u{7fcc}\u{56db}\u{534a}\u{671f}"),
        ],
    ),
    (
        "ja",
        "short",
        "year",
        [
            "{0} \u{5e74}\u{5f8c}",
            "{0} \u{5e74}\u{5f8c}",
            "{0} \u{5e74}\u{524d}",
            "{0} \u{5e74}\u{524d}",
        ],
        &[
            (-1, "\u{6628}\u{5e74}"),
            (0, "\u{4eca}\u{5e74}"),
            (1, "\u{6765}\u{5e74}"),
        ],
    ),
    (
        "ja",
        "narrow",
        "second",
        [
            "{0}\u{79d2}\u{5f8c}",
            "{0}\u{79d2}\u{5f8c}",
            "{0}\u{79d2}\u{524d}",
            "{0}\u{79d2}\u{524d}",
        ],
        &[(0, "\u{4eca}")],
    ),
    (
        "ja",
        "narrow",
        "minute",
        [
            "{0}\u{5206}\u{5f8c}",
            "{0}\u{5206}\u{5f8c}",
            "{0}\u{5206}\u{524d}",
            "{0}\u{5206}\u{524d}",
        ],
        &[(0, "1 \u{5206}\u{4ee5}\u{5185}")],
    ),
    (
        "ja",
        "narrow",
        "hour",
        [
            "{0}\u{6642}\u{9593}\u{5f8c}",
            "{0}\u{6642}\u{9593}\u{5f8c}",
            "{0}\u{6642}\u{9593}\u{524d}",
            "{0}\u{6642}\u{9593}\u{524d}",
        ],
        &[(0, "1 \u{6642}\u{9593}\u{4ee5}\u{5185}")],
    ),
    (
        "ja",
        "narrow",
        "day",
        [
            "{0}\u{65e5}\u{5f8c}",
            "{0}\u{65e5}\u{5f8c}",
            "{0}\u{65e5}\u{524d}",
            "{0}\u{65e5}\u{524d}",
        ],
        &[
            (-2, "\u{4e00}\u{6628}\u{65e5}"),
            (-1, "\u{6628}\u{65e5}"),
            (0, "\u{4eca}\u{65e5}"),
            (1, "\u{660e}\u{65e5}"),
            (2, "\u{660e}\u{5f8c}\u{65e5}"),
        ],
    ),
    (
        "ja",
        "narrow",
        "week",
        [
            "{0}\u{9031}\u{9593}\u{5f8c}",
            "{0}\u{9031}\u{9593}\u{5f8c}",
            "{0}\u{9031}\u{9593}\u{524d}",
            "{0}\u{9031}\u{9593}\u{524d}",
        ],
        &[
            (-1, "\u{5148}\u{9031}"),
            (0, "\u{4eca}\u{9031}"),
            (1, "\u{6765}\u{9031}"),
        ],
    ),
    (
        "ja",
        "narrow",
        "month",
        [
            "{0}\u{304b}\u{6708}\u{5f8c}",
            "{0}\u{304b}\u{6708}\u{5f8c}",
            "{0}\u{304b}\u{6708}\u{524d}",
            "{0}\u{304b}\u{6708}\u{524d}",
        ],
        &[
            (-1, "\u{5148}\u{6708}"),
            (0, "\u{4eca}\u{6708}"),
            (1, "\u{6765}\u{6708}"),
        ],
    ),
    (
        "ja",
        "narrow",
        "quarter",
        [
            "{0}\u{56db}\u{534a}\u{671f}\u{5f8c}",
            "{0}\u{56db}\u{534a}\u{671f}\u{5f8c}",
            "{0}\u{56db}\u{534a}\u{671f}\u{524d}",
            "{0}\u{56db}\u{534a}\u{671f}\u{524d}",
        ],
        &[
            (-1, "\u{524d}\u{56db}\u{534a}\u{671f}"),
            (0, "\u{4eca}\u{56db}\u{534a}\u{671f}"),
            (1, "\u{7fcc}\u{56db}\u{534a}\u{671f}"),
        ],
    ),
    (
        "ja",
        "narrow",
        "year",
        [
            "{0}\u{5e74}\u{5f8c}",
            "{0}\u{5e74}\u{5f8c}",
            "{0}\u{5e74}\u{524d}",
            "{0}\u{5e74}\u{524d}",
        ],
        &[
            (-1, "\u{6628}\u{5e74}"),
            (0, "\u{4eca}\u{5e74}"),
            (1, "\u{6765}\u{5e74}"),
        ],
    ),
    (
        "zh",
        "long",
        "second",
        [
            "{0}\u{79d2}\u{949f}\u{540e}",
            "{0}\u{79d2}\u{949f}\u{540e}",
            "{0}\u{79d2}\u{949f}\u{524d}",
            "{0}\u{79d2}\u{949f}\u{524d}",
        ],
        &[(0, "\u{73b0}\u{5728}")],
    ),
    (
        "zh",
        "long",
        "minute",
        [
            "{0}\u{5206}\u{949f}\u{540e}",
            "{0}\u{5206}\u{949f}\u{540e}",
            "{0}\u{5206}\u{949f}\u{524d}",
            "{0}\u{5206}\u{949f}\u{524d}",
        ],
        &[(0, "\u{6b64}\u{523b}")],
    ),
    (
        "zh",
        "long",
        "hour",
        [
            "{0}\u{5c0f}\u{65f6}\u{540e}",
            "{0}\u{5c0f}\u{65f6}\u{540e}",
            "{0}\u{5c0f}\u{65f6}\u{524d}",
            "{0}\u{5c0f}\u{65f6}\u{524d}",
        ],
        &[(0, "\u{8fd9}\u{4e00}\u{65f6}\u{95f4} / \u{6b64}\u{65f6}")],
    ),
    (
        "zh",
        "long",
        "day",
        [
            "{0}\u{5929}\u{540e}",
            "{0}\u{5929}\u{540e}",
            "{0}\u{5929}\u{524d}",
            "{0}\u{5929}\u{524d}",
        ],
        &[
            (-2, "\u{524d}\u{5929}"),
            (-1, "\u{6628}\u{5929}"),
            (0, "\u{4eca}\u{5929}"),
            (1, "\u{660e}\u{5929}"),
            (2, "\u{540e}\u{5929}"),
        ],
    ),
    (
        "zh",
        "long",
        "week",
        [
            "{0}\u{5468}\u{540e}",
            "{0}\u{5468}\u{540e}",
            "{0}\u{5468}\u{524d}",
            "{0}\u{5468}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{5468}"),
            (0, "\u{672c}\u{5468}"),
            (1, "\u{4e0b}\u{5468}"),
        ],
    ),
    (
        "zh",
        "long",
        "month",
        [
            "{0}\u{4e2a}\u{6708}\u{540e}",
            "{0}\u{4e2a}\u{6708}\u{540e}",
            "{0}\u{4e2a}\u{6708}\u{524d}",
            "{0}\u{4e2a}\u{6708}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{4e2a}\u{6708}"),
            (0, "\u{672c}\u{6708}"),
            (1, "\u{4e0b}\u{4e2a}\u{6708}"),
        ],
    ),
    (
        "zh",
        "long",
        "quarter",
        [
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{540e}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{540e}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{524d}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{5b63}\u{5ea6}"),
            (0, "\u{672c}\u{5b63}\u{5ea6}"),
            (1, "\u{4e0b}\u{5b63}\u{5ea6}"),
        ],
    ),
    (
        "zh",
        "long",
        "year",
        [
            "{0}\u{5e74}\u{540e}",
            "{0}\u{5e74}\u{540e}",
            "{0}\u{5e74}\u{524d}",
            "{0}\u{5e74}\u{524d}",
        ],
        &[
            (-1, "\u{53bb}\u{5e74}"),
            (0, "\u{4eca}\u{5e74}"),
            (1, "\u{660e}\u{5e74}"),
        ],
    ),
    (
        "zh",
        "short",
        "second",
        [
            "{0}\u{79d2}\u{540e}",
            "{0}\u{79d2}\u{540e}",
            "{0}\u{79d2}\u{524d}",
            "{0}\u{79d2}\u{524d}",
        ],
        &[(0, "\u{73b0}\u{5728}")],
    ),
    (
        "zh",
        "short",
        "minute",
        [
            "{0}\u{5206}\u{949f}\u{540e}",
            "{0}\u{5206}\u{949f}\u{540e}",
            "{0}\u{5206}\u{949f}\u{524d}",
            "{0}\u{5206}\u{949f}\u{524d}",
        ],
        &[(0, "\u{6b64}\u{523b}")],
    ),
    (
        "zh",
        "short",
        "hour",
        [
            "{0}\u{5c0f}\u{65f6}\u{540e}",
            "{0}\u{5c0f}\u{65f6}\u{540e}",
            "{0}\u{5c0f}\u{65f6}\u{524d}",
            "{0}\u{5c0f}\u{65f6}\u{524d}",
        ],
        &[(0, "\u{8fd9}\u{4e00}\u{65f6}\u{95f4} / \u{6b64}\u{65f6}")],
    ),
    (
        "zh",
        "short",
        "day",
        [
            "{0}\u{5929}\u{540e}",
            "{0}\u{5929}\u{540e}",
            "{0}\u{5929}\u{524d}",
            "{0}\u{5929}\u{524d}",
        ],
        &[
            (-2, "\u{524d}\u{5929}"),
            (-1, "\u{6628}\u{5929}"),
            (0, "\u{4eca}\u{5929}"),
            (1, "\u{660e}\u{5929}"),
            (2, "\u{540e}\u{5929}"),
        ],
    ),
    (
        "zh",
        "short",
        "week",
        [
            "{0}\u{5468}\u{540e}",
            "{0}\u{5468}\u{540e}",
            "{0}\u{5468}\u{524d}",
            "{0}\u{5468}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{5468}"),
            (0, "\u{672c}\u{5468}"),
            (1, "\u{4e0b}\u{5468}"),
        ],
    ),
    (
        "zh",
        "short",
        "month",
        [
            "{0}\u{4e2a}\u{6708}\u{540e}",
            "{0}\u{4e2a}\u{6708}\u{540e}",
            "{0}\u{4e2a}\u{6708}\u{524d}",
            "{0}\u{4e2a}\u{6708}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{4e2a}\u{6708}"),
            (0, "\u{672c}\u{6708}"),
            (1, "\u{4e0b}\u{4e2a}\u{6708}"),
        ],
    ),
    (
        "zh",
        "short",
        "quarter",
        [
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{540e}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{540e}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{524d}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{5b63}\u{5ea6}"),
            (0, "\u{672c}\u{5b63}\u{5ea6}"),
            (1, "\u{4e0b}\u{5b63}\u{5ea6}"),
        ],
    ),
    (
        "zh",
        "short",
        "year",
        [
            "{0}\u{5e74}\u{540e}",
            "{0}\u{5e74}\u{540e}",
            "{0}\u{5e74}\u{524d}",
            "{0}\u{5e74}\u{524d}",
        ],
        &[
            (-1, "\u{53bb}\u{5e74}"),
            (0, "\u{4eca}\u{5e74}"),
            (1, "\u{660e}\u{5e74}"),
        ],
    ),
    (
        "zh",
        "narrow",
        "second",
        [
            "{0}\u{79d2}\u{540e}",
            "{0}\u{79d2}\u{540e}",
            "{0}\u{79d2}\u{524d}",
            "{0}\u{79d2}\u{524d}",
        ],
        &[(0, "\u{73b0}\u{5728}")],
    ),
    (
        "zh",
        "narrow",
        "minute",
        [
            "{0}\u{5206}\u{949f}\u{540e}",
            "{0}\u{5206}\u{949f}\u{540e}",
            "{0}\u{5206}\u{949f}\u{524d}",
            "{0}\u{5206}\u{949f}\u{524d}",
        ],
        &[(0, "\u{6b64}\u{523b}")],
    ),
    (
        "zh",
        "narrow",
        "hour",
        [
            "{0}\u{5c0f}\u{65f6}\u{540e}",
            "{0}\u{5c0f}\u{65f6}\u{540e}",
            "{0}\u{5c0f}\u{65f6}\u{524d}",
            "{0}\u{5c0f}\u{65f6}\u{524d}",
        ],
        &[(0, "\u{8fd9}\u{4e00}\u{65f6}\u{95f4} / \u{6b64}\u{65f6}")],
    ),
    (
        "zh",
        "narrow",
        "day",
        [
            "{0}\u{5929}\u{540e}",
            "{0}\u{5929}\u{540e}",
            "{0}\u{5929}\u{524d}",
            "{0}\u{5929}\u{524d}",
        ],
        &[
            (-2, "\u{524d}\u{5929}"),
            (-1, "\u{6628}\u{5929}"),
            (0, "\u{4eca}\u{5929}"),
            (1, "\u{660e}\u{5929}"),
            (2, "\u{540e}\u{5929}"),
        ],
    ),
    (
        "zh",
        "narrow",
        "week",
        [
            "{0}\u{5468}\u{540e}",
            "{0}\u{5468}\u{540e}",
            "{0}\u{5468}\u{524d}",
            "{0}\u{5468}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{5468}"),
            (0, "\u{672c}\u{5468}"),
            (1, "\u{4e0b}\u{5468}"),
        ],
    ),
    (
        "zh",
        "narrow",
        "month",
        [
            "{0}\u{4e2a}\u{6708}\u{540e}",
            "{0}\u{4e2a}\u{6708}\u{540e}",
            "{0}\u{4e2a}\u{6708}\u{524d}",
            "{0}\u{4e2a}\u{6708}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{4e2a}\u{6708}"),
            (0, "\u{672c}\u{6708}"),
            (1, "\u{4e0b}\u{4e2a}\u{6708}"),
        ],
    ),
    (
        "zh",
        "narrow",
        "quarter",
        [
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{540e}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{540e}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{524d}",
            "{0}\u{4e2a}\u{5b63}\u{5ea6}\u{524d}",
        ],
        &[
            (-1, "\u{4e0a}\u{5b63}\u{5ea6}"),
            (0, "\u{672c}\u{5b63}\u{5ea6}"),
            (1, "\u{4e0b}\u{5b63}\u{5ea6}"),
        ],
    ),
    (
        "zh",
        "narrow",
        "year",
        [
            "{0}\u{5e74}\u{540e}",
            "{0}\u{5e74}\u{540e}",
            "{0}\u{5e74}\u{524d}",
            "{0}\u{5e74}\u{524d}",
        ],
        &[
            (-1, "\u{53bb}\u{5e74}"),
            (0, "\u{4eca}\u{5e74}"),
            (1, "\u{660e}\u{5e74}"),
        ],
    ),
    (
        "ko",
        "long",
        "second",
        [
            "{0}\u{cd08} \u{d6c4}",
            "{0}\u{cd08} \u{d6c4}",
            "{0}\u{cd08} \u{c804}",
            "{0}\u{cd08} \u{c804}",
        ],
        &[(0, "\u{c9c0}\u{ae08}")],
    ),
    (
        "ko",
        "long",
        "minute",
        [
            "{0}\u{bd84} \u{d6c4}",
            "{0}\u{bd84} \u{d6c4}",
            "{0}\u{bd84} \u{c804}",
            "{0}\u{bd84} \u{c804}",
        ],
        &[(0, "\u{d604}\u{c7ac} \u{bd84}")],
    ),
    (
        "ko",
        "long",
        "hour",
        [
            "{0}\u{c2dc}\u{ac04} \u{d6c4}",
            "{0}\u{c2dc}\u{ac04} \u{d6c4}",
            "{0}\u{c2dc}\u{ac04} \u{c804}",
            "{0}\u{c2dc}\u{ac04} \u{c804}",
        ],
        &[(0, "\u{d604}\u{c7ac} \u{c2dc}\u{ac04}")],
    ),
    (
        "ko",
        "long",
        "day",
        [
            "{0}\u{c77c} \u{d6c4}",
            "{0}\u{c77c} \u{d6c4}",
            "{0}\u{c77c} \u{c804}",
            "{0}\u{c77c} \u{c804}",
        ],
        &[
            (-2, "\u{adf8}\u{c800}\u{aed8}"),
            (-1, "\u{c5b4}\u{c81c}"),
            (0, "\u{c624}\u{b298}"),
            (1, "\u{b0b4}\u{c77c}"),
            (2, "\u{baa8}\u{b808}"),
        ],
    ),
    (
        "ko",
        "long",
        "week",
        [
            "{0}\u{c8fc} \u{d6c4}",
            "{0}\u{c8fc} \u{d6c4}",
            "{0}\u{c8fc} \u{c804}",
            "{0}\u{c8fc} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c}\u{c8fc}"),
            (0, "\u{c774}\u{bc88} \u{c8fc}"),
            (1, "\u{b2e4}\u{c74c} \u{c8fc}"),
        ],
    ),
    (
        "ko",
        "long",
        "month",
        [
            "{0}\u{ac1c}\u{c6d4} \u{d6c4}",
            "{0}\u{ac1c}\u{c6d4} \u{d6c4}",
            "{0}\u{ac1c}\u{c6d4} \u{c804}",
            "{0}\u{ac1c}\u{c6d4} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c}\u{b2ec}"),
            (0, "\u{c774}\u{bc88} \u{b2ec}"),
            (1, "\u{b2e4}\u{c74c} \u{b2ec}"),
        ],
    ),
    (
        "ko",
        "long",
        "quarter",
        [
            "{0}\u{bd84}\u{ae30} \u{d6c4}",
            "{0}\u{bd84}\u{ae30} \u{d6c4}",
            "{0}\u{bd84}\u{ae30} \u{c804}",
            "{0}\u{bd84}\u{ae30} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c} \u{bd84}\u{ae30}"),
            (0, "\u{c774}\u{bc88} \u{bd84}\u{ae30}"),
            (1, "\u{b2e4}\u{c74c} \u{bd84}\u{ae30}"),
        ],
    ),
    (
        "ko",
        "long",
        "year",
        [
            "{0}\u{b144} \u{d6c4}",
            "{0}\u{b144} \u{d6c4}",
            "{0}\u{b144} \u{c804}",
            "{0}\u{b144} \u{c804}",
        ],
        &[
            (-1, "\u{c791}\u{b144}"),
            (0, "\u{c62c}\u{d574}"),
            (1, "\u{b0b4}\u{b144}"),
        ],
    ),
    (
        "ko",
        "short",
        "second",
        [
            "{0}\u{cd08} \u{d6c4}",
            "{0}\u{cd08} \u{d6c4}",
            "{0}\u{cd08} \u{c804}",
            "{0}\u{cd08} \u{c804}",
        ],
        &[(0, "\u{c9c0}\u{ae08}")],
    ),
    (
        "ko",
        "short",
        "minute",
        [
            "{0}\u{bd84} \u{d6c4}",
            "{0}\u{bd84} \u{d6c4}",
            "{0}\u{bd84} \u{c804}",
            "{0}\u{bd84} \u{c804}",
        ],
        &[(0, "\u{d604}\u{c7ac} \u{bd84}")],
    ),
    (
        "ko",
        "short",
        "hour",
        [
            "{0}\u{c2dc}\u{ac04} \u{d6c4}",
            "{0}\u{c2dc}\u{ac04} \u{d6c4}",
            "{0}\u{c2dc}\u{ac04} \u{c804}",
            "{0}\u{c2dc}\u{ac04} \u{c804}",
        ],
        &[(0, "\u{d604}\u{c7ac} \u{c2dc}\u{ac04}")],
    ),
    (
        "ko",
        "short",
        "day",
        [
            "{0}\u{c77c} \u{d6c4}",
            "{0}\u{c77c} \u{d6c4}",
            "{0}\u{c77c} \u{c804}",
            "{0}\u{c77c} \u{c804}",
        ],
        &[
            (-2, "\u{adf8}\u{c800}\u{aed8}"),
            (-1, "\u{c5b4}\u{c81c}"),
            (0, "\u{c624}\u{b298}"),
            (1, "\u{b0b4}\u{c77c}"),
            (2, "\u{baa8}\u{b808}"),
        ],
    ),
    (
        "ko",
        "short",
        "week",
        [
            "{0}\u{c8fc} \u{d6c4}",
            "{0}\u{c8fc} \u{d6c4}",
            "{0}\u{c8fc} \u{c804}",
            "{0}\u{c8fc} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c}\u{c8fc}"),
            (0, "\u{c774}\u{bc88} \u{c8fc}"),
            (1, "\u{b2e4}\u{c74c} \u{c8fc}"),
        ],
    ),
    (
        "ko",
        "short",
        "month",
        [
            "{0}\u{ac1c}\u{c6d4} \u{d6c4}",
            "{0}\u{ac1c}\u{c6d4} \u{d6c4}",
            "{0}\u{ac1c}\u{c6d4} \u{c804}",
            "{0}\u{ac1c}\u{c6d4} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c}\u{b2ec}"),
            (0, "\u{c774}\u{bc88} \u{b2ec}"),
            (1, "\u{b2e4}\u{c74c} \u{b2ec}"),
        ],
    ),
    (
        "ko",
        "short",
        "quarter",
        [
            "{0}\u{bd84}\u{ae30} \u{d6c4}",
            "{0}\u{bd84}\u{ae30} \u{d6c4}",
            "{0}\u{bd84}\u{ae30} \u{c804}",
            "{0}\u{bd84}\u{ae30} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c} \u{bd84}\u{ae30}"),
            (0, "\u{c774}\u{bc88} \u{bd84}\u{ae30}"),
            (1, "\u{b2e4}\u{c74c} \u{bd84}\u{ae30}"),
        ],
    ),
    (
        "ko",
        "short",
        "year",
        [
            "{0}\u{b144} \u{d6c4}",
            "{0}\u{b144} \u{d6c4}",
            "{0}\u{b144} \u{c804}",
            "{0}\u{b144} \u{c804}",
        ],
        &[
            (-1, "\u{c791}\u{b144}"),
            (0, "\u{c62c}\u{d574}"),
            (1, "\u{b0b4}\u{b144}"),
        ],
    ),
    (
        "ko",
        "narrow",
        "second",
        [
            "{0}\u{cd08} \u{d6c4}",
            "{0}\u{cd08} \u{d6c4}",
            "{0}\u{cd08} \u{c804}",
            "{0}\u{cd08} \u{c804}",
        ],
        &[(0, "\u{c9c0}\u{ae08}")],
    ),
    (
        "ko",
        "narrow",
        "minute",
        [
            "{0}\u{bd84} \u{d6c4}",
            "{0}\u{bd84} \u{d6c4}",
            "{0}\u{bd84} \u{c804}",
            "{0}\u{bd84} \u{c804}",
        ],
        &[(0, "\u{d604}\u{c7ac} \u{bd84}")],
    ),
    (
        "ko",
        "narrow",
        "hour",
        [
            "{0}\u{c2dc}\u{ac04} \u{d6c4}",
            "{0}\u{c2dc}\u{ac04} \u{d6c4}",
            "{0}\u{c2dc}\u{ac04} \u{c804}",
            "{0}\u{c2dc}\u{ac04} \u{c804}",
        ],
        &[(0, "\u{d604}\u{c7ac} \u{c2dc}\u{ac04}")],
    ),
    (
        "ko",
        "narrow",
        "day",
        [
            "{0}\u{c77c} \u{d6c4}",
            "{0}\u{c77c} \u{d6c4}",
            "{0}\u{c77c} \u{c804}",
            "{0}\u{c77c} \u{c804}",
        ],
        &[
            (-2, "\u{adf8}\u{c800}\u{aed8}"),
            (-1, "\u{c5b4}\u{c81c}"),
            (0, "\u{c624}\u{b298}"),
            (1, "\u{b0b4}\u{c77c}"),
            (2, "\u{baa8}\u{b808}"),
        ],
    ),
    (
        "ko",
        "narrow",
        "week",
        [
            "{0}\u{c8fc} \u{d6c4}",
            "{0}\u{c8fc} \u{d6c4}",
            "{0}\u{c8fc} \u{c804}",
            "{0}\u{c8fc} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c}\u{c8fc}"),
            (0, "\u{c774}\u{bc88} \u{c8fc}"),
            (1, "\u{b2e4}\u{c74c} \u{c8fc}"),
        ],
    ),
    (
        "ko",
        "narrow",
        "month",
        [
            "{0}\u{ac1c}\u{c6d4} \u{d6c4}",
            "{0}\u{ac1c}\u{c6d4} \u{d6c4}",
            "{0}\u{ac1c}\u{c6d4} \u{c804}",
            "{0}\u{ac1c}\u{c6d4} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c}\u{b2ec}"),
            (0, "\u{c774}\u{bc88} \u{b2ec}"),
            (1, "\u{b2e4}\u{c74c} \u{b2ec}"),
        ],
    ),
    (
        "ko",
        "narrow",
        "quarter",
        [
            "{0}\u{bd84}\u{ae30} \u{d6c4}",
            "{0}\u{bd84}\u{ae30} \u{d6c4}",
            "{0}\u{bd84}\u{ae30} \u{c804}",
            "{0}\u{bd84}\u{ae30} \u{c804}",
        ],
        &[
            (-1, "\u{c9c0}\u{b09c} \u{bd84}\u{ae30}"),
            (0, "\u{c774}\u{bc88} \u{bd84}\u{ae30}"),
            (1, "\u{b2e4}\u{c74c} \u{bd84}\u{ae30}"),
        ],
    ),
    (
        "ko",
        "narrow",
        "year",
        [
            "{0}\u{b144} \u{d6c4}",
            "{0}\u{b144} \u{d6c4}",
            "{0}\u{b144} \u{c804}",
            "{0}\u{b144} \u{c804}",
        ],
        &[
            (-1, "\u{c791}\u{b144}"),
            (0, "\u{c62c}\u{d574}"),
            (1, "\u{b0b4}\u{b144}"),
        ],
    ),
];

/// List separators by (language, type, style): between the two items of
/// a pair, and after the first, each middle and the next-to-last item of a
/// longer list. Generated from Node v22.2.0 (ICU 74) output (bd-9vouw.171).
const LIST_PATTERNS: &[(&str, &str, &str, [&str; 4])] = &[
    ("en", "conjunction", "long", [" and ", ", ", ", ", ", and "]),
    ("en", "conjunction", "short", [" & ", ", ", ", ", ", & "]),
    ("en", "conjunction", "narrow", [", ", ", ", ", ", ", "]),
    ("en", "disjunction", "long", [" or ", ", ", ", ", ", or "]),
    ("en", "disjunction", "short", [" or ", ", ", ", ", ", or "]),
    ("en", "disjunction", "narrow", [" or ", ", ", ", ", ", or "]),
    ("en", "unit", "long", [", ", ", ", ", ", ", "]),
    ("en", "unit", "short", [", ", ", ", ", ", ", "]),
    ("en", "unit", "narrow", [" ", " ", " ", " "]),
    ("de", "conjunction", "long", [" und ", ", ", ", ", " und "]),
    ("de", "conjunction", "short", [" und ", ", ", ", ", " und "]),
    (
        "de",
        "conjunction",
        "narrow",
        [" und ", ", ", ", ", " und "],
    ),
    (
        "de",
        "disjunction",
        "long",
        [" oder ", ", ", ", ", " oder "],
    ),
    (
        "de",
        "disjunction",
        "short",
        [" oder ", ", ", ", ", " oder "],
    ),
    (
        "de",
        "disjunction",
        "narrow",
        [" oder ", ", ", ", ", " oder "],
    ),
    ("de", "unit", "long", [", ", ", ", ", ", " und "]),
    ("de", "unit", "short", [", ", ", ", ", ", " und "]),
    ("de", "unit", "narrow", [", ", ", ", ", ", " und "]),
    (
        "ja",
        "conjunction",
        "long",
        ["\u{3001}", "\u{3001}", "\u{3001}", "\u{3001}"],
    ),
    (
        "ja",
        "conjunction",
        "short",
        ["\u{3001}", "\u{3001}", "\u{3001}", "\u{3001}"],
    ),
    (
        "ja",
        "conjunction",
        "narrow",
        ["\u{3001}", "\u{3001}", "\u{3001}", "\u{3001}"],
    ),
    (
        "ja",
        "disjunction",
        "long",
        [
            "\u{307e}\u{305f}\u{306f}",
            "\u{3001}",
            "\u{3001}",
            "\u{3001}\u{307e}\u{305f}\u{306f}",
        ],
    ),
    (
        "ja",
        "disjunction",
        "short",
        [
            "\u{307e}\u{305f}\u{306f}",
            "\u{3001}",
            "\u{3001}",
            "\u{3001}\u{307e}\u{305f}\u{306f}",
        ],
    ),
    (
        "ja",
        "disjunction",
        "narrow",
        [
            "\u{307e}\u{305f}\u{306f}",
            "\u{3001}",
            "\u{3001}",
            "\u{3001}\u{307e}\u{305f}\u{306f}",
        ],
    ),
    ("ja", "unit", "long", [" ", " ", " ", " "]),
    ("ja", "unit", "short", [" ", " ", " ", " "]),
    ("ja", "unit", "narrow", ["", "", "", ""]),
    (
        "zh",
        "conjunction",
        "long",
        ["\u{548c}", "\u{3001}", "\u{3001}", "\u{548c}"],
    ),
    (
        "zh",
        "conjunction",
        "short",
        ["\u{548c}", "\u{3001}", "\u{3001}", "\u{548c}"],
    ),
    (
        "zh",
        "conjunction",
        "narrow",
        ["\u{3001}", "\u{3001}", "\u{3001}", "\u{3001}"],
    ),
    (
        "zh",
        "disjunction",
        "long",
        ["\u{6216}", "\u{3001}", "\u{3001}", "\u{6216}"],
    ),
    (
        "zh",
        "disjunction",
        "short",
        ["\u{6216}", "\u{3001}", "\u{3001}", "\u{6216}"],
    ),
    (
        "zh",
        "disjunction",
        "narrow",
        ["\u{6216}", "\u{3001}", "\u{3001}", "\u{6216}"],
    ),
    ("zh", "unit", "long", ["", "", "", ""]),
    ("zh", "unit", "short", ["", "", "", ""]),
    ("zh", "unit", "narrow", ["", "", "", ""]),
    (
        "ko",
        "conjunction",
        "long",
        [" \u{bc0f} ", ", ", ", ", " \u{bc0f} "],
    ),
    (
        "ko",
        "conjunction",
        "short",
        [" \u{bc0f} ", ", ", ", ", " \u{bc0f} "],
    ),
    (
        "ko",
        "conjunction",
        "narrow",
        [" \u{bc0f} ", ", ", ", ", " \u{bc0f} "],
    ),
    (
        "ko",
        "disjunction",
        "long",
        [" \u{b610}\u{b294} ", ", ", ", ", " \u{b610}\u{b294} "],
    ),
    (
        "ko",
        "disjunction",
        "short",
        [" \u{b610}\u{b294} ", ", ", ", ", " \u{b610}\u{b294} "],
    ),
    (
        "ko",
        "disjunction",
        "narrow",
        [" \u{b610}\u{b294} ", ", ", ", ", " \u{b610}\u{b294} "],
    ),
    ("ko", "unit", "long", [" ", " ", " ", " "]),
    ("ko", "unit", "short", [" ", " ", " ", " "]),
    ("ko", "unit", "narrow", [" ", " ", " ", " "]),
];

#[cfg(test)]
mod intl_prototype_tests {
    use super::*;

    fn test_config() -> InterpreterConfig {
        let mut config = InterpreterConfig::quickjs_defaults();
        config
            .granted_capabilities
            .insert(RuntimeCapability::Builtin);
        config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        config
    }

    #[test]
    fn intl_prototypes_survive_gc_and_propagate_ifc_labels_bd_9vouw_142() {
        let mut core = InterpreterCore::new(test_config(), "intl-proto-gc-ifc");
        core.inject_runtime_globals().expect("inject globals");
        let empty_module = Ir3Module::new(
            ContentHash::compute(b"intl-proto-gc-ifc"),
            "intl-proto-gc-ifc.js",
        );

        // Materialize DateTimeFormat constructor + prototype and verify GC rooting.
        let ctor = core
            .ensure_intl_service_constructor("DateTimeFormat")
            .expect("materialize DateTimeFormat");
        let proto = core
            .ensure_intl_service_prototype("DateTimeFormat")
            .expect("materialize DateTimeFormat.prototype");
        core.gc_safe_point();
        assert!(
            core.heap.get(proto.0 as usize).is_some(),
            "Intl.DateTimeFormat.prototype must remain GC-rooted"
        );
        let props = InterpreterCore::builtin_function_property_object(match &ctor {
            Value::BuiltinFunction(b) => b,
            other => panic!("expected BuiltinFunction, got {other:?}"),
        })
        .expect("IntlConstructor must expose property object");
        assert!(
            core.heap.get(props.0 as usize).is_some(),
            "Intl.DateTimeFormat constructor props must remain GC-rooted"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "Intl service materialization must preserve exact memory accounting"
        );

        // Construct a Secret-tainted DateTimeFormat and verify both `get format`
        // and `Intl.DateTimeFormat.prototype.formatToParts.call(...)` propagate Secret.
        core.mutate_registers(|regs| {
            regs[0] = Value::str("en-US");
            regs[1] = Value::Undefined;
        });
        core.sync_estimated_memory_bytes()
            .expect("sync fixture registers");
        core.set_register_label(0, Label::Secret)
            .expect("taint locale");
        let dtf = core
            .construct_intl_service(
                &empty_module,
                "DateTimeFormat",
                RegRange { start: 0, count: 1 },
            )
            .expect("construct secret DateTimeFormat");
        let Value::Object(dtf_id) = dtf else {
            panic!("expected DateTimeFormat object, got {dtf:?}");
        };
        let _ = core.take_pending_hostcall_result_label();

        // Reading `dtf.format` through the prototype getter must observe Secret.
        let bound_format = core
            .proxy_aware_get_property(
                Some(&empty_module),
                dtf_id,
                "format",
                Value::Object(dtf_id),
                0,
            )
            .expect("read dtf.format");
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret),
            "reading secret dtf.format must propagate Secret label"
        );

        // Calling bound_format with a Public timestamp must still propagate Secret.
        core.mutate_registers(|regs| {
            regs[2] = Value::Int(0);
        });
        core.set_register_label(2, Label::Public)
            .expect("public arg");
        let Value::BuiltinFunction(bound_builtin) = bound_format else {
            panic!("expected bound formatter builtin, got {bound_format:?}");
        };
        let formatted = core
            .event_target_method(
                &empty_module,
                &bound_builtin,
                RegRange { start: 2, count: 1 },
                None,
            )
            .expect("call bound format");
        assert_eq!(formatted, Value::str("1/1/1970"));
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret),
            "calling bound formatter of secret DateTimeFormat must propagate Secret label"
        );

        // Calling Intl.DateTimeFormat.prototype.formatToParts with receiver = secret dtf
        // must propagate Secret onto both the pending result label and returned array.
        let format_to_parts = core
            .proxy_aware_get_property(
                Some(&empty_module),
                proto,
                "formatToParts",
                Value::Object(proto),
                0,
            )
            .expect("read Intl.DateTimeFormat.prototype.formatToParts");
        let Value::BuiltinFunction(parts_builtin) = format_to_parts else {
            panic!("expected formatToParts builtin, got {format_to_parts:?}");
        };
        let parts = core
            .event_target_method(
                &empty_module,
                &parts_builtin,
                RegRange { start: 2, count: 1 },
                Some(Value::Object(dtf_id)),
            )
            .expect("call formatToParts on secret receiver");
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret),
            "formatToParts.call(secretDtf, 0) must propagate Secret label"
        );
        let Value::Object(parts_id) = parts else {
            panic!("expected array object, got {parts:?}");
        };
        assert_eq!(
            core.object_mutation_labels.get(&parts_id),
            Some(&Label::Secret),
            "returned parts array must inherit Secret mutation label"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "Intl prototype getter and method dispatch must preserve exact memory accounting"
        );
    }
}

#[cfg(test)]
mod list_format_exact_tests {
    use super::*;

    fn fixture(locale: &str, list_type: &str, style: &str) -> (InterpreterCore, ObjectId) {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "intl-list-exact");
        let resolved = core
            .alloc_object_with_properties(&[
                ("locale", Value::str(locale)),
                ("type", Value::str(list_type)),
                ("style", Value::str(style)),
            ])
            .unwrap();
        (core, resolved)
    }

    #[test]
    fn exact_list_results_preserve_labels_and_survive_collection() {
        let (mut core, resolved) = fixture("ja", "unit", "narrow");
        let items = [
            JsString::from_code_units(&[0xd800]),
            JsString::from_code_units(&[0xdc00]),
        ];
        let Value::Str(formatted) = core
            .intl_list_result_with_label(resolved, &items, "format", &Label::Secret)
            .unwrap()
        else {
            panic!("expected a formatted JS string");
        };
        assert_eq!(formatted.code_units_vec(), [0xd800, 0xdc00]);
        assert!(formatted.is_well_formed());
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        let Value::Object(parts) = core
            .intl_list_result_with_label(resolved, &items, "formatToParts", &Label::Secret)
            .unwrap()
        else {
            panic!("expected a parts array");
        };
        core.seed_register(0, Value::Object(parts)).unwrap();
        let before = core.gc_stats();
        core.set_gc_stress_interval(Some(1));
        core.gc_arm_event_loop(None);
        core.gc_event_loop_safe_point();
        core.gc_disarm_event_loop();
        core.set_gc_stress_interval(None);
        let after = core.gc_stats();
        assert_eq!(after.collections, before.collections + 1);
        assert_eq!(after.skipped_collections, before.skipped_collections);
        let elements = core.array_like_values(parts).unwrap();
        assert_eq!(elements.len(), 2);
        for (element, expected) in elements.into_iter().zip(items) {
            let Value::Object(part) = element else {
                panic!("expected a part object");
            };
            assert_eq!(
                core.heap[part.0 as usize].properties.get("value"),
                Some(&Value::Str(expected))
            );
            assert_eq!(core.own_property_label(part, "type"), Label::Secret);
            assert_eq!(core.own_property_label(part, "value"), Label::Secret);
        }
        assert_eq!(core.own_property_label(parts, "length"), Label::Secret);
        assert_eq!(
            core.take_pending_hostcall_result_label(),
            Some(Label::Secret)
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn list_result_admission_and_work_refusals_preserve_outer_scratch() {
        let items = [
            JsString::from_code_units(&[0xd800; 128]),
            JsString::from_code_units(&[0xdc00; 128]),
        ];
        for method in ["format", "formatToParts"] {
            let (mut core, resolved) = fixture("en", "conjunction", "long");
            core.json_reserve_temporary(37).unwrap();
            let before_bytes = core.estimated_memory_bytes;
            let before_heap = core.heap.len();
            core.config.max_total_memory_bytes = before_bytes + 37 + 128;
            assert!(matches!(
                core.intl_list_result_with_label(resolved, &items, method, &Label::Public),
                Err(InterpreterError::MemoryBudgetExceeded { .. })
            ));
            assert_eq!(core.heap.len(), before_heap);
            assert_eq!(core.estimated_memory_bytes, before_bytes);
            assert_eq!(core.json_parse_temporary_bytes, 37);
            core.json_release_temporary(37);

            let (mut core, resolved) = fixture("en", "conjunction", "long");
            core.json_reserve_temporary(37).unwrap();
            core.config.instruction_budget = core.instructions_executed + 1;
            assert!(matches!(
                core.intl_list_result_with_label(resolved, &items, method, &Label::Public),
                Err(InterpreterError::BudgetExhausted { .. })
            ));
            assert_eq!(core.json_parse_temporary_bytes, 37);
            core.json_release_temporary(37);
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn list_string_limit_uses_the_healed_result_and_releases_scratch() {
        let (mut core, resolved) = fixture("ja", "unit", "narrow");
        let items = [
            JsString::from_code_units(&[0xd800]),
            JsString::from_code_units(&[0xdc00]),
        ];
        core.config.max_string_size = 4;
        core.json_reserve_temporary(37).unwrap();
        let Value::Str(text) = core
            .intl_list_result_with_label(resolved, &items, "format", &Label::Public)
            .unwrap()
        else {
            panic!("expected exact concatenation");
        };
        assert_eq!(text.code_units_vec(), [0xd800, 0xdc00]);
        assert_eq!(text.len(), 4);
        assert_eq!(core.json_parse_temporary_bytes, 37);
        core.config.max_string_size = 3;
        assert!(matches!(
            core.intl_list_result_with_label(resolved, &items, "format", &Label::Public),
            Err(InterpreterError::StringLimitExceeded { length: 4, max: 3 })
        ));
        assert_eq!(core.json_parse_temporary_bytes, 37);
        core.json_release_temporary(37);
    }

    #[test]
    fn invalid_list_element_keeps_provenance_and_original_throw_on_close() {
        let tree = crate::parser_api_stability::parse_script(
            r#"
            const state = { closes: 0, bad: { classified: 'secret' } };
            state.iterable = {
                [Symbol.iterator]() { return this; },
                next() { return { done: false, value: state.bad }; },
                return() { state.closes++; throw new RangeError('close'); }
            };
            state;
            "#,
        )
        .unwrap();
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "intl-list-provenance.js"),
            &LoweringContext::new("intl-list", "provenance", "builtin-only"),
        )
        .unwrap()
        .ir3;
        let (mut core, _) = fixture("en", "conjunction", "long");
        let Value::Object(state) = core.execute(&module).unwrap().value else {
            panic!("expected fixture state");
        };
        core.seed_register(0, Value::Object(state)).unwrap();
        let Value::Object(bad) = core.heap[state.0 as usize]
            .properties
            .get("bad")
            .unwrap()
            .clone()
        else {
            panic!("expected invalid object element");
        };
        core.join_object_mutation_label(bad, &Label::Secret)
            .unwrap();
        let iterable = core.heap[state.0 as usize]
            .properties
            .get("iterable")
            .unwrap()
            .clone();
        core.seed_register(1, iterable).unwrap();
        core.replace_pending_hostcall_result_label(None).unwrap();
        core.json_reserve_temporary(37).unwrap();
        assert!(matches!(
            core.intl_string_list(&module, RegRange { start: 1, count: 1 }),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(
            core.heap[state.0 as usize].properties.get("closes"),
            Some(&Value::Int(1))
        );
        assert_eq!(core.pending_exception_label, Label::Secret);
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 37);
        core.json_release_temporary(37);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}
