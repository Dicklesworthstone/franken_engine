//! Private FormData state and lazy realm constructors from the native Buffer
//! factory. Public module exports and guest globals never select the helpers.
//! The global `process`, and the globals that come with `worker_threads`, are
//! made in the same way when a program first reads them.

use super::*;

const BUFFER_CARRIER_KEY: &str = "\0franken-engine/native-buffer";
const FORM_DATA_INTRINSICS_KEY: &str = "__franken_form_data_intrinsics";
const STREAM_WEB_CARRIER_KEY: &str = "\0franken-engine/native-stream/web";
const THREADS_CARRIER_KEY: &str = "\0franken-engine/native-worker_threads";
const THREAD_GLOBALS_KEY: &str = "__franken_thread_globals";

pub(super) const NATIVE_WEB_STREAM_CONSTRUCTORS: [&str; 15] = [
    "ReadableStream",
    "ReadableStreamDefaultReader",
    "ReadableStreamDefaultController",
    "ReadableByteStreamController",
    "ReadableStreamBYOBReader",
    "ReadableStreamBYOBRequest",
    "WritableStream",
    "WritableStreamDefaultWriter",
    "WritableStreamDefaultController",
    "TransformStream",
    "TransformStreamDefaultController",
    "CountQueuingStrategy",
    "ByteLengthQueuingStrategy",
    "TextEncoderStream",
    "TextDecoderStream",
];

macro_rules! thread_globals {
    ($($name:literal),+ $(,)?) => {
        [$(($name, concat!("get ", $name), concat!("set ", $name))),+]
    };
}
const NAVIGATOR: &str = "navigator";
/// The globals that `worker_threads_module.js` defines, each with the names of
/// its two accessor functions (bd-zf91j).
const THREAD_GLOBALS: [(&str, &str, &str); 8] = thread_globals![
    "MessageChannel",
    "MessagePort",
    "BroadcastChannel",
    "MessageEvent",
    "CloseEvent",
    "ErrorEvent",
    "Navigator",
    "navigator",
];

pub(super) fn native_web_constructor_accessor_name(
    name: Option<&str>,
    setter: bool,
) -> &'static str {
    if let Some((_, getter_name, setter_name)) = THREAD_GLOBALS
        .into_iter()
        .find(|(global, ..)| Some(*global) == name)
    {
        return if setter { setter_name } else { getter_name };
    }
    match (name, setter) {
        (Some("File"), false) => "get File",
        (Some("File"), true) => "set File",
        (Some("FormData"), false) => "get FormData",
        (Some("FormData"), true) => "set FormData",
        (Some("ReadableStream"), false) => "get ReadableStream",
        (Some("ReadableStream"), true) => "set ReadableStream",
        (Some("ReadableStreamDefaultReader"), false) => "get ReadableStreamDefaultReader",
        (Some("ReadableStreamDefaultReader"), true) => "set ReadableStreamDefaultReader",
        (Some("ReadableStreamDefaultController"), false) => "get ReadableStreamDefaultController",
        (Some("ReadableStreamDefaultController"), true) => "set ReadableStreamDefaultController",
        (Some("ReadableByteStreamController"), false) => "get ReadableByteStreamController",
        (Some("ReadableByteStreamController"), true) => "set ReadableByteStreamController",
        (Some("ReadableStreamBYOBReader"), false) => "get ReadableStreamBYOBReader",
        (Some("ReadableStreamBYOBReader"), true) => "set ReadableStreamBYOBReader",
        (Some("ReadableStreamBYOBRequest"), false) => "get ReadableStreamBYOBRequest",
        (Some("ReadableStreamBYOBRequest"), true) => "set ReadableStreamBYOBRequest",
        (Some("WritableStream"), false) => "get WritableStream",
        (Some("WritableStream"), true) => "set WritableStream",
        (Some("WritableStreamDefaultWriter"), false) => "get WritableStreamDefaultWriter",
        (Some("WritableStreamDefaultWriter"), true) => "set WritableStreamDefaultWriter",
        (Some("WritableStreamDefaultController"), false) => "get WritableStreamDefaultController",
        (Some("WritableStreamDefaultController"), true) => "set WritableStreamDefaultController",
        (Some("TransformStream"), false) => "get TransformStream",
        (Some("TransformStream"), true) => "set TransformStream",
        (Some("TransformStreamDefaultController"), false) => "get TransformStreamDefaultController",
        (Some("TransformStreamDefaultController"), true) => "set TransformStreamDefaultController",
        (Some("CountQueuingStrategy"), false) => "get CountQueuingStrategy",
        (Some("CountQueuingStrategy"), true) => "set CountQueuingStrategy",
        (Some("ByteLengthQueuingStrategy"), false) => "get ByteLengthQueuingStrategy",
        (Some("ByteLengthQueuingStrategy"), true) => "set ByteLengthQueuingStrategy",
        (Some("TextEncoderStream"), false) => "get TextEncoderStream",
        (Some("TextEncoderStream"), true) => "set TextEncoderStream",
        (Some("TextDecoderStream"), false) => "get TextDecoderStream",
        (Some("TextDecoderStream"), true) => "set TextDecoderStream",
        (Some("process"), false) => "get process",
        (Some("process"), true) => "set process",
        (_, false) => "get FormData",
        (_, true) => "set FormData",
    }
}

impl InterpreterCore {
    /// The retained File/FormData factory receives these through an
    /// authenticated private lowering binding. Construct native references
    /// directly: capturing public prototype properties on first use would
    /// let a prior WeakMap/Reflect replacement forge the private brands.
    pub(super) fn native_binary_primordials(&mut self) -> Result<Value, InterpreterError> {
        let iterator_prototype = self.ensure_builtin_prototype(ITERATOR_PROTOTYPE)?;
        let inspect_custom =
            self.intern_global_symbol(JsString::from("nodejs.util.inspect.custom"))?;
        let members = [
            (
                "apply",
                BuiltinFunction::static_hostcall("builtin:ReflectApply"),
            ),
            (
                "define",
                BuiltinFunction::static_hostcall("builtin:ObjectDefineProperty"),
            ),
            (
                "descriptor",
                BuiltinFunction::static_hostcall("builtin:ObjectGetOwnPropertyDescriptor"),
            ),
            ("own", BuiltinFunction::object_has_own_property()),
            (
                "create",
                BuiltinFunction::static_hostcall("builtin:ObjectCreate"),
            ),
            (
                "getPrototype",
                BuiltinFunction::static_hostcall("builtin:ObjectGetPrototypeOf"),
            ),
            (
                "setPrototype",
                BuiltinFunction::static_hostcall("builtin:ObjectSetPrototypeOf"),
            ),
            ("WeakMap", BuiltinFunction::standard_constructor("WeakMap")),
            (
                "weakGet",
                Self::collection_prototype_method("WeakMap", "get")
                    .expect("WeakMap has a native get method"),
            ),
            (
                "weakSet",
                Self::collection_prototype_method("WeakMap", "set")
                    .expect("WeakMap has a native set method"),
            ),
            ("String", BuiltinFunction::standard_constructor("String")),
            ("wellFormed", BuiltinFunction::string_to_well_formed()),
            ("replace", BuiltinFunction::string_replace()),
            (
                "now",
                BuiltinFunction::new_kind(BuiltinFunctionKind::DateNow),
            ),
            (
                "isView",
                BuiltinFunction::static_hostcall("builtin:ArrayBufferIsView"),
            ),
            (
                "bufferLength",
                BuiltinFunction::prototype_getter("ArrayBuffer", "byteLength"),
            ),
            (
                "blobSize",
                BuiltinFunction::prototype_getter("Blob", "size"),
            ),
            (
                "blobType",
                BuiltinFunction::prototype_getter("Blob", "type"),
            ),
            (
                "blobSlice",
                BuiltinFunction::blob_method("slice").expect("Blob has a native slice method"),
            ),
            (
                "blobArrayBuffer",
                BuiltinFunction::blob_method("arrayBuffer")
                    .expect("Blob has a native arrayBuffer method"),
            ),
            (
                "Uint8Array",
                BuiltinFunction::standard_constructor("Uint8Array"),
            ),
            ("byteSet", BuiltinFunction::typed_array_set()),
            (
                "typedLength",
                BuiltinFunction::prototype_getter("TypedArray", "byteLength"),
            ),
            (
                "typedBuffer",
                BuiltinFunction::prototype_getter("TypedArray", "buffer"),
            ),
            (
                "typedOffset",
                BuiltinFunction::prototype_getter("TypedArray", "byteOffset"),
            ),
            (
                "DataView",
                BuiltinFunction::standard_constructor("DataView"),
            ),
            (
                "readWord",
                Self::collection_prototype_method("DataView", "getUint32")
                    .expect("DataView has a native getUint32 method"),
            ),
            ("Error", BuiltinFunction::standard_constructor("Error")),
            (
                "TypeError",
                BuiltinFunction::standard_constructor("TypeError"),
            ),
            (
                "validateBytes",
                BuiltinFunction::static_hostcall("builtin:BufferValidateBytes"),
            ),
            ("atob", BuiltinFunction::static_hostcall("builtin:Atob")),
            ("btoa", BuiltinFunction::static_hostcall("builtin:Btoa")),
        ];
        let bundle = self.alloc_object_with_prototype(None)?;
        for (name, builtin) in members {
            self.json_store_parsed_property(
                bundle,
                JsString::from(name),
                Value::BuiltinFunction(builtin),
            )?;
        }
        for (name, value) in [
            ("iteratorPrototype", Value::Object(iterator_prototype)),
            ("iterator", Value::Symbol(WellKnownSymbol::Iterator.id())),
            ("tag", Value::Symbol(WellKnownSymbol::ToStringTag.id())),
            ("inspectCustom", Value::Symbol(inspect_custom)),
        ] {
            self.json_store_parsed_property(bundle, JsString::from(name), value)?;
        }
        Ok(Value::Object(bundle))
    }

    /// Capture the source-authenticated factory's own data export before any
    /// require/import can expose it. The private carrier roots the closures and
    /// original constructors independently of replaceable public exports.
    pub(super) fn capture_form_data_intrinsics(
        &mut self,
        carrier: ObjectId,
        exports: &Value,
    ) -> Result<(), InterpreterError> {
        let Value::Object(exports) = exports else {
            return Err(InterpreterError::InternalError {
                details: "native binary factory exported a non-object".to_string(),
            });
        };
        let key = RuntimePropertyKey::String(JsString::from(FORM_DATA_INTRINSICS_KEY));
        let intrinsics = match self
            .heap
            .get(exports.0 as usize)
            .and_then(|object| object.own_runtime_property_descriptor(&key))
        {
            Some(BaselineSymbolProperty::Data(Value::Object(intrinsics))) => intrinsics,
            _ => {
                return Err(InterpreterError::InternalError {
                    details: "native binary factory omitted its private FormData intrinsics"
                        .to_string(),
                });
            }
        };
        for name in [
            "File",
            "cloneFile",
            "FormData",
            "isFormData",
            "snapshot",
            "fromEntries",
        ] {
            self.form_data_intrinsic_member(intrinsics, name)?;
        }
        self.json_store_parsed_property(
            carrier,
            JsString::from(FORM_DATA_INTRINSICS_KEY),
            Value::Object(intrinsics),
        )?;
        if !self.remove_object_property(*exports, FORM_DATA_INTRINSICS_KEY)? {
            return Err(InterpreterError::InternalError {
                details: "private FormData intrinsics could not be hidden".to_string(),
            });
        }
        Ok(())
    }

    /// Snapshot the canonical Web Streams constructors onto the private carrier
    /// before public `stream/web` exports escape, so lazy global constructors
    /// match `require('stream/web')` and cannot be poisoned by later export
    /// mutations.
    pub(super) fn capture_web_stream_intrinsics(
        &mut self,
        carrier: ObjectId,
        exports: &Value,
    ) -> Result<(), InterpreterError> {
        let Value::Object(exports) = exports else {
            return Err(InterpreterError::InternalError {
                details: "native stream factory exported a non-object".to_string(),
            });
        };
        for name in NATIVE_WEB_STREAM_CONSTRUCTORS {
            let value = self.form_data_intrinsic_member(*exports, name)?;
            self.json_store_parsed_property(carrier, JsString::from(name), value)?;
        }
        Ok(())
    }

    /// Keep the globals that come with `worker_threads` on the private carrier
    /// and out of the exports. The three that the module exports too are the
    /// same classes, whatever a program does to its exports later.
    pub(super) fn capture_thread_globals(
        &mut self,
        carrier: ObjectId,
        exports: &Value,
    ) -> Result<(), InterpreterError> {
        let missing = || InterpreterError::InternalError {
            details: "native worker_threads factory omitted its globals".to_string(),
        };
        let Value::Object(exports) = exports else {
            return Err(missing());
        };
        let key = RuntimePropertyKey::String(JsString::from(THREAD_GLOBALS_KEY));
        let Some(Value::Object(globals)) = self.own_data_value(*exports, &key) else {
            return Err(missing());
        };
        for (name, ..) in THREAD_GLOBALS {
            let key = RuntimePropertyKey::String(JsString::from(name));
            let value = self.own_data_value(globals, &key).ok_or_else(missing)?;
            self.json_store_parsed_property(carrier, JsString::from(name), value)?;
        }
        if self.remove_object_property(*exports, THREAD_GLOBALS_KEY)? {
            Ok(())
        } else {
            Err(missing())
        }
    }

    pub(super) fn own_data_value(
        &self,
        object: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<Value> {
        match self
            .heap
            .get(object.0 as usize)?
            .own_runtime_property_descriptor(key)?
        {
            BaselineSymbolProperty::Data(value) => Some(value),
            _ => None,
        }
    }

    fn thread_global(&mut self, module: &Ir3Module, name: &str) -> Result<Value, InterpreterError> {
        // As with Web Streams, reading a class grants nothing: delivering a
        // message still needs the timer capability.
        self.source_builtin_module(module, NativeBuiltinModule::WorkerThreads, None)?;
        self.observe_scoped_callback_result()?;
        let key = RuntimePropertyKey::String(JsString::from(name));
        let kept = self
            .builtin_prototypes
            .get(THREADS_CARRIER_KEY)
            .copied()
            .and_then(|carrier| Some((carrier, self.own_data_value(carrier, &key)?)));
        let (carrier, value) = kept.ok_or_else(|| InterpreterError::InternalError {
            details: "native worker_threads factory did not retain its globals".to_string(),
        })?;
        self.json_observe_label(self.own_stored_runtime_property_label(carrier, &key))?;
        Ok(value)
    }

    fn web_stream_intrinsics(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<ObjectId, InterpreterError> {
        if let Some(carrier) = self.builtin_prototypes.get(STREAM_WEB_CARRIER_KEY).copied() {
            return Ok(carrier);
        }
        let module = module.ok_or_else(|| InterpreterError::InternalError {
            details: "native Web Streams initialization requires an executable caller".to_string(),
        })?;
        // Canonical engine-owned Web Streams factory; lazy global access
        // shares the same carrier as `require('stream/web')` and Fetch
        // body streams without granting ModuleLoad or network authority.
        self.source_builtin_module(module, NativeBuiltinModule::StreamWeb, None)?;
        self.observe_scoped_callback_result()?;
        self.builtin_prototypes
            .get(STREAM_WEB_CARRIER_KEY)
            .copied()
            .ok_or_else(|| InterpreterError::InternalError {
                details: "native stream factory did not retain its Web Streams carrier".to_string(),
            })
    }

    /// Brand tests can refuse non-FormData values without initializing an
    /// unused source factory. Every authentic FormData already owns a carrier.
    pub(super) fn cached_form_data_intrinsics(&self) -> Result<Option<ObjectId>, InterpreterError> {
        let Some(carrier) = self.builtin_prototypes.get(BUFFER_CARRIER_KEY).copied() else {
            return Ok(None);
        };
        let key = RuntimePropertyKey::String(JsString::from(FORM_DATA_INTRINSICS_KEY));
        match self
            .heap
            .get(carrier.0 as usize)
            .and_then(|object| object.own_runtime_property_descriptor(&key))
        {
            Some(BaselineSymbolProperty::Data(Value::Object(intrinsics))) => Ok(Some(intrinsics)),
            _ => Err(InterpreterError::InternalError {
                details: "native binary carrier lost its private FormData intrinsics".to_string(),
            }),
        }
    }

    pub(super) fn form_data_intrinsics(
        &mut self,
        module: Option<&Ir3Module>,
    ) -> Result<ObjectId, InterpreterError> {
        let intrinsics = if let Some(intrinsics) = self.cached_form_data_intrinsics()? {
            intrinsics
        } else {
            let module = module.ok_or_else(|| InterpreterError::InternalError {
                details: "native FormData initialization requires an executable caller".to_string(),
            })?;
            // This is the realm's canonical, authenticated pure binary
            // factory. It is not a public module resolution request and adds
            // no ModuleLoad or network authority to ordinary web objects.
            self.source_builtin_module(module, NativeBuiltinModule::Buffer, None)?;
            self.observe_scoped_callback_result()?;
            self.cached_form_data_intrinsics()?
                .ok_or_else(|| InterpreterError::InternalError {
                    details: "native binary factory did not retain its FormData intrinsics"
                        .to_string(),
                })?
        };
        let carrier = self.builtin_prototypes[BUFFER_CARRIER_KEY];
        let key = RuntimePropertyKey::String(JsString::from(FORM_DATA_INTRINSICS_KEY));
        self.json_observe_label(self.own_stored_runtime_property_label(carrier, &key))?;
        Ok(intrinsics)
    }

    fn form_data_intrinsic_member(
        &self,
        intrinsics: ObjectId,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        let key = RuntimePropertyKey::String(JsString::from(name));
        match self
            .heap
            .get(intrinsics.0 as usize)
            .and_then(|object| object.own_runtime_property_descriptor(&key))
        {
            Some(BaselineSymbolProperty::Data(value)) if value.is_callable() => Ok(value),
            _ => Err(InterpreterError::InternalError {
                details: format!("private FormData intrinsic {name} is not an own callable"),
            }),
        }
    }

    pub(super) fn with_form_data_observation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        // First-use factory execution may overwrite the pending result slot.
        // Move its caller's body/header provenance into an owned scope first.
        let selected = self.json_parse_context_label()?;
        let selected_bytes = Self::estimate_label_bytes(&selected);
        self.json_reserve_temporary(selected_bytes)?;
        let observation = self.begin_property_observation([]);
        self.json_release_temporary(selected_bytes);
        let observation = observation?;
        let outcome = self
            .json_observe_label(selected)
            .and_then(|()| operation(self));
        self.finish_property_read_observation(observation, outcome)
    }

    pub(super) fn call_form_data_intrinsic(
        &mut self,
        module: Option<&Ir3Module>,
        method: &str,
        args: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        let pins = self.gc_pin_network_values(args.iter().cloned());
        let outcome = self.with_form_data_observation(|core| {
            for value in &args {
                core.json_observe_reachable_value(value)?;
            }
            // The loader preserves its normal conservative collection guard
            // while the caller's execution is suspended. The scoped pins keep
            // parsed rows live across all first-use callbacks without arming
            // that module loop using only a subset of its caller's roots.
            let intrinsics = core.form_data_intrinsics(module)?;
            let callee = core.form_data_intrinsic_member(intrinsics, method)?;
            let key = RuntimePropertyKey::String(JsString::from(method));
            core.json_observe_label(core.own_stored_runtime_property_label(intrinsics, &key))?;
            let label = core.json_parse_context_label()?;
            core.preflight_inline_method_call_with_argument_label(
                module,
                &callee,
                args.len(),
                Some(&label),
            )?;
            let outcome = core.with_gc_nested_request(vec![Value::Object(intrinsics)], |core| {
                core.invoke_inline_method_call_with_argument_label_preflighted(
                    module,
                    callee,
                    Value::Undefined,
                    args,
                    Some(label),
                )
            });
            if let Err(error) = &outcome
                && Self::js_catchable_error_name(error).is_none()
                && !matches!(error, InterpreterError::UncaughtException { .. })
            {
                return outcome.map(|(value, _)| value);
            }
            // Observe callback failures before the outer read scope seals
            // their label, as well as the successful returned row/object.
            core.observe_scoped_callback_result()?;
            let (value, label) = outcome?;
            core.json_observe_label(label)?;
            core.json_observe_reachable_value(&value)?;
            Ok(value)
        });
        self.gc_unpin_network_values(pins);
        outcome
    }

    pub(super) fn seed_native_web_constructor_globals(
        &mut self,
        global: ObjectId,
    ) -> Result<(), InterpreterError> {
        let process = self.config.process_is_global.then_some("process");
        for name in ["File", "FormData"]
            .into_iter()
            .chain(NATIVE_WEB_STREAM_CONSTRUCTORS)
            .chain(THREAD_GLOBALS.into_iter().map(|(name, ..)| name))
            .chain(process)
        {
            // Node's `navigator` is enumerable and stays an accessor without a
            // setter, so a program cannot assign it.
            let fixed = name == NAVIGATOR;
            self.set_object_property(
                global,
                name.to_string(),
                Value::Accessor {
                    get: Some(Arc::new(Value::BuiltinFunction(
                        BuiltinFunction::native_web_constructor_accessor(name, global, false),
                    ))),
                    set: (!fixed).then(|| {
                        Arc::new(Value::BuiltinFunction(
                            BuiltinFunction::native_web_constructor_accessor(name, global, true),
                        ))
                    }),
                },
            )?;
            if fixed {
                continue;
            }
            self.set_own_property_attributes(
                global,
                &RuntimePropertyKey::String(JsString::from(name)),
                NON_ENUMERABLE_DATA_ATTRIBUTES,
            )?;
        }
        Ok(())
    }

    fn native_web_constructor_owner(
        &self,
        builtin: &BuiltinFunction,
    ) -> Result<(&'static str, ObjectId, NativeBuiltinModule), InterpreterError> {
        let (name, provider) = match builtin.module_specifier.0.as_deref() {
            Some("File") => ("File", NativeBuiltinModule::Buffer),
            Some("FormData") => ("FormData", NativeBuiltinModule::Buffer),
            Some("process") => ("process", NativeBuiltinModule::Process),
            Some(candidate)
                if let Some((name, ..)) = THREAD_GLOBALS
                    .into_iter()
                    .find(|(name, ..)| *name == candidate) =>
            {
                (name, NativeBuiltinModule::WorkerThreads)
            }
            Some(candidate) => {
                let matched = NATIVE_WEB_STREAM_CONSTRUCTORS
                    .into_iter()
                    .find(|&name| name == candidate)
                    .ok_or_else(|| InterpreterError::InternalError {
                        details: "unknown lazy native web constructor".to_string(),
                    })?;
                (matched, NativeBuiltinModule::StreamWeb)
            }
            None => {
                return Err(InterpreterError::InternalError {
                    details: "unknown lazy native web constructor".to_string(),
                });
            }
        };
        let global = builtin
            .bound_object
            .map(ObjectId)
            .filter(|global| self.realm_global_object == Some(*global))
            .ok_or_else(|| InterpreterError::InternalError {
                details: "lazy native web constructor has no authenticated realm global"
                    .to_string(),
            })?;
        Ok((name, global, provider))
    }

    fn native_web_constructor_attributes(
        &self,
        global: ObjectId,
        name: &'static str,
    ) -> Option<PropertyAttributes> {
        let key = RuntimePropertyKey::String(JsString::from(name));
        let object = self.heap.get(global.0 as usize)?;
        let Some(BaselineSymbolProperty::Accessor { get, set }) =
            object.own_runtime_property_descriptor(&key)
        else {
            return None;
        };
        (get == Some(Value::BuiltinFunction(
            BuiltinFunction::native_web_constructor_accessor(name, global, false),
        )) && set
            == Some(Value::BuiltinFunction(
                BuiltinFunction::native_web_constructor_accessor(name, global, true),
            )))
        .then(|| object.own_property_attributes(&key))
    }

    pub(super) fn native_web_constructor_getter(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
    ) -> Result<Value, InterpreterError> {
        self.with_form_data_observation(|core| {
            let (name, global, provider) = core.native_web_constructor_owner(builtin)?;
            let key = RuntimePropertyKey::String(JsString::from(name));
            let value = if provider == NativeBuiltinModule::Process {
                let process = core.source_builtin_module(module, provider, None)?;
                core.observe_scoped_callback_result()?;
                process
            } else if provider == NativeBuiltinModule::WorkerThreads {
                core.thread_global(module, name)?
            } else {
                let intrinsics = if provider == NativeBuiltinModule::StreamWeb {
                    core.web_stream_intrinsics(Some(module))?
                } else {
                    core.form_data_intrinsics(Some(module))?
                };
                let value = core.form_data_intrinsic_member(intrinsics, name)?;
                core.json_observe_label(core.own_stored_runtime_property_label(intrinsics, &key))?;
                value
            };
            // A captured getter remains usable after deletion or replacement,
            // but must never resurrect or overwrite the guest's global. A
            // non-configurable accessor remains readable without memoization.
            if let Some(mut attributes) = core.native_web_constructor_attributes(global, name)
                && attributes.configurable
            {
                attributes.writable = true;
                core.json_store_parsed_property(global, JsString::from(name), value.clone())?;
                core.set_own_property_attributes(global, &key, attributes)?;
            }
            Ok(value)
        })
    }

    pub(super) fn native_web_constructor_setter(
        &mut self,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let observation =
            self.begin_property_observation((args.count != 0).then_some(args.start))?;
        let outcome = (|| {
            let (name, global, _) = self.native_web_constructor_owner(builtin)?;
            let Some(mut attributes) = self.native_web_constructor_attributes(global, name) else {
                return Ok(Value::Undefined);
            };
            if !attributes.configurable {
                return Err(InterpreterError::TypeError {
                    expected: "configurable native web constructor global".to_string(),
                    got: format!("non-configurable {name}"),
                });
            }
            let value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            self.json_observe_reachable_value(&value)?;
            attributes.writable = true;
            // Assignment before first access replaces the lazy accessor
            // directly, without initializing either source-backed class.
            self.json_store_parsed_property(global, JsString::from(name), value)?;
            self.set_own_property_attributes(
                global,
                &RuntimePropertyKey::String(JsString::from(name)),
                attributes,
            )?;
            Ok(Value::Undefined)
        })();
        self.finish_property_read_observation(observation, outcome)
    }
}
