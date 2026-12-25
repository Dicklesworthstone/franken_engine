//! Node's classes for hashes, HMACs, ciphers and signatures, and their side as
//! streams (bd-mrxny).
//!
//! What such an object is and holds lives in `crypto_objects`; its prototype
//! only offers the methods. Most programs call `update` and `digest` and never
//! use the object as a stream, so it is made without the `stream` module. The
//! prototypes inherit from two stand-ins for `Transform.prototype` and
//! `Writable.prototype`, whose accessors carry the name of every member of
//! those classes. The first one that a program reads or writes loads the
//! module and installs the functions of `crypto_streams.js`; the accessors then
//! go away, except those of the state, which run the constructor of the class
//! when an object first needs it, as Node's `LazyTransform` does.
//!
//! Loaded or not, `instanceof Transform` is right: a stand-in is linked to the
//! class as soon as both exist, as sockets are to `Duplex.prototype`.

use super::core_streams_and_ifc::STREAM_FACTORY_KEY;
use super::*;

type ResultOf<T> = Result<T, InterpreterError>;

/// What `crypto_streams.js` adds to the exports of `stream`, kept on the
/// factory's carrier instead before a program sees them.
pub(super) const CONNECT: &str = "\0franken-engine/crypto-streams";
/// The functions it returned, once the classes have them.
const CONNECTED: &str = "\0franken-engine/crypto-streams-connected";
/// The state that the constructors of `stream` store in an object.
const STATE: [&str; 2] = ["_readableState", "_writableState"];
const ASYNC_ITERATOR: &str = "@@asyncIterator";

pub(super) struct StreamClass {
    pub name: &'static str,
    pub length: i64,
    /// What makes an object of the class, called with or without `new`.
    create: &'static str,
    /// The argument of `create` with the options of the stream.
    options: u32,
    /// A `Transform`; the others are `Writable`.
    transform: bool,
    /// In Node's order. Those without a kind come from `crypto_streams.js`.
    methods: &'static [(&'static str, Option<BuiltinFunctionKind>)],
}

static CLASSES: [StreamClass; 6] = {
    use BuiltinFunctionKind as K;
    [
        StreamClass {
            name: "Hash",
            length: 2,
            create: "builtin:CryptoCreateHash",
            options: 1,
            transform: true,
            methods: &[
                ("copy", Some(K::CryptoCopy)),
                ("_transform", None),
                ("_flush", None),
                ("update", Some(K::CryptoUpdate)),
                ("digest", Some(K::CryptoDigest)),
            ],
        },
        StreamClass {
            name: "Hmac",
            length: 3,
            create: "builtin:CryptoCreateHmac",
            options: 2,
            transform: true,
            methods: &[
                ("update", Some(K::CryptoUpdate)),
                ("digest", Some(K::CryptoDigest)),
                ("_flush", None),
                ("_transform", None),
            ],
        },
        StreamClass {
            name: "Cipheriv",
            length: 4,
            create: "builtin:CryptoCreateCipheriv",
            options: 3,
            transform: true,
            methods: &[
                ("_transform", None),
                ("_flush", None),
                ("update", Some(K::CryptoCipherUpdate)),
                ("final", Some(K::CryptoCipherFinal)),
                ("setAutoPadding", Some(K::CryptoSetAutoPadding)),
                ("getAuthTag", Some(K::CryptoGetAuthTag)),
                ("setAAD", Some(K::CryptoSetAAD)),
            ],
        },
        StreamClass {
            name: "Decipheriv",
            length: 4,
            create: "builtin:CryptoCreateDecipheriv",
            options: 3,
            transform: true,
            methods: &[
                ("_transform", None),
                ("_flush", None),
                ("update", Some(K::CryptoCipherUpdate)),
                ("final", Some(K::CryptoCipherFinal)),
                ("setAutoPadding", Some(K::CryptoSetAutoPadding)),
                ("setAuthTag", Some(K::CryptoSetAuthTag)),
                ("setAAD", Some(K::CryptoSetAAD)),
            ],
        },
        StreamClass {
            name: "Sign",
            length: 2,
            create: "builtin:CryptoCreateSign",
            options: 1,
            transform: false,
            methods: &[
                ("_write", None),
                ("update", Some(K::CryptoUpdate)),
                ("sign", Some(K::CryptoObjectSign)),
            ],
        },
        StreamClass {
            name: "Verify",
            length: 2,
            create: "builtin:CryptoCreateVerify",
            options: 1,
            transform: false,
            methods: &[
                ("_write", None),
                ("update", Some(K::CryptoUpdate)),
                ("verify", Some(K::CryptoObjectVerify)),
            ],
        },
    ]
};

impl StreamClass {
    fn stand_in(&self) -> &'static StandIn {
        if self.transform {
            &TRANSFORM
        } else {
            &WRITABLE
        }
    }
}

pub(super) fn class_names() -> impl Iterator<Item = &'static str> {
    CLASSES.iter().map(|class| class.name)
}

pub(super) fn class(name: &str) -> Option<&'static StreamClass> {
    CLASSES.iter().find(|class| class.name == name)
}

fn class_of(state: &CryptoObjectState) -> Option<&'static StreamClass> {
    use CryptoObjectState as S;
    class(match state {
        S::HashActive { .. } | S::HashFinalized { .. } => "Hash",
        S::HmacActive { .. } | S::HmacFinalized { .. } => "Hmac",
        S::SignActive { .. } | S::SignFinalized { .. } => "Sign",
        S::VerifyActive { .. } | S::VerifyFinalized { .. } => "Verify",
        S::SignatureActive { direction, .. } | S::SignatureFinalized { direction, .. } => {
            match direction {
                CryptoSignatureDirection::Sign => "Sign",
                CryptoSignatureDirection::Verify => "Verify",
            }
        }
        _ => match state.cipher_direction()? {
            CryptoCipherDirection::Encrypt => "Cipheriv",
            CryptoCipherDirection::Decrypt => "Decipheriv",
        },
    })
}

/// Whether a method that is bound to no object may act on `state`.
pub(super) fn accepts(state: &CryptoObjectState, method: BuiltinFunctionKind) -> bool {
    class_of(state).is_some_and(|class| {
        class.methods.iter().any(|(_, kind)| *kind == Some(method))
            || (!class.transform && method == BuiltinFunctionKind::CryptoObjectEnd)
    })
}

struct StandIn {
    /// Its key in `builtin_prototypes`.
    key: &'static str,
    /// The class it stands for, which is also the key of the prototype of that
    /// class on the carrier of the `stream` factory.
    base: &'static str,
    members: &'static [&'static str],
}

/// The own names of the prototypes from `Transform.prototype` up to that of
/// `EventEmitter`, and the state. A test compares them with the module. Without
/// `Symbol.asyncDispose`: `await using` finds it once `stream` is loaded.
static TRANSFORM: StandIn = StandIn {
    key: "\0franken-engine/crypto-transform",
    base: STREAM_BASES[0],
    members: &[
        "_readableState",
        "_writableState",
        ASYNC_ITERATOR,
        "_destroy",
        "_final",
        "_read",
        "_undestroy",
        "_write",
        "_writev",
        "addListener",
        "closed",
        "compose",
        "cork",
        "destroy",
        "destroyed",
        "drop",
        "emit",
        "end",
        "errored",
        "eventNames",
        "every",
        "filter",
        "find",
        "flatMap",
        "forEach",
        "getMaxListeners",
        "isPaused",
        "iterator",
        "listenerCount",
        "listeners",
        "map",
        "off",
        "on",
        "once",
        "pause",
        "pipe",
        "prependListener",
        "prependOnceListener",
        "push",
        "rawListeners",
        "read",
        "readable",
        "readableAborted",
        "readableBuffer",
        "readableDidRead",
        "readableEncoding",
        "readableEnded",
        "readableFlowing",
        "readableHighWaterMark",
        "readableLength",
        "readableObjectMode",
        "reduce",
        "removeAllListeners",
        "removeListener",
        "resume",
        "setDefaultEncoding",
        "setEncoding",
        "setMaxListeners",
        "some",
        "take",
        "toArray",
        "uncork",
        "unpipe",
        "unshift",
        "wrap",
        "writable",
        "writableBuffer",
        "writableCorked",
        "writableEnded",
        "writableFinished",
        "writableHighWaterMark",
        "writableLength",
        "writableNeedDrain",
        "writableObjectMode",
        "write",
    ],
};

static WRITABLE: StandIn = StandIn {
    key: "\0franken-engine/crypto-writable",
    base: STREAM_BASES[1],
    members: &[
        "_writableState",
        "_destroy",
        "_undestroy",
        "_writev",
        "addListener",
        "closed",
        "cork",
        "destroy",
        "destroyed",
        "emit",
        "end",
        "errored",
        "eventNames",
        "getMaxListeners",
        "listenerCount",
        "listeners",
        "off",
        "on",
        "once",
        "pipe",
        "prependListener",
        "prependOnceListener",
        "rawListeners",
        "removeAllListeners",
        "removeListener",
        "setDefaultEncoding",
        "setMaxListeners",
        "uncork",
        "writable",
        "writableAborted",
        "writableBuffer",
        "writableCorked",
        "writableEnded",
        "writableFinished",
        "writableHighWaterMark",
        "writableLength",
        "writableNeedDrain",
        "writableObjectMode",
        "write",
    ],
};

/// The classes of the `stream` module whose prototypes its carrier keeps.
pub(super) const STREAM_BASES: [&str; 2] = ["Transform", "Writable"];

/// The name of an accessor, which is that of its member.
pub(super) fn member_name(specifier: &str) -> &'static str {
    TRANSFORM
        .members
        .iter()
        .chain(WRITABLE.members)
        .chain(&["_transform", "_flush"])
        .copied()
        .find(|name| *name == specifier)
        .unwrap_or("")
}

fn member_key(name: &str) -> RuntimePropertyKey {
    if name == ASYNC_ITERATOR {
        RuntimePropertyKey::Symbol(WellKnownSymbol::AsyncIterator.id())
    } else {
        string_key(name)
    }
}

fn string_key(name: &str) -> RuntimePropertyKey {
    RuntimePropertyKey::String(JsString::from(name))
}

fn accessor_half(name: &str, kind: BuiltinFunctionKind) -> Value {
    Value::BuiltinFunction(BuiltinFunction {
        kind,
        module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
        iterator_handle: None,
        bound_object: None,
    })
}

impl InterpreterCore {
    /// The prototype of a class, for `ensure_builtin_prototype`.
    pub(super) fn new_crypto_class_prototype(&mut self, class: &StreamClass) -> ResultOf<ObjectId> {
        let parent = self.crypto_stand_in(class.stand_in())?;
        let prototype = self.alloc_object_with_prototype(Some(parent))?;
        self.install_prototype_constructor(
            prototype,
            Value::BuiltinFunction(BuiltinFunction::standard_constructor(class.name)),
        )?;
        for &(name, kind) in class.methods {
            if let Some(kind) = kind {
                let method = Value::BuiltinFunction(BuiltinFunction::new_kind(kind));
                self.set_object_property(prototype, name.to_string(), method)?;
            } else {
                self.define_stand_in_member(prototype, name)?;
            }
        }
        Ok(prototype)
    }

    fn define_stand_in_member(&mut self, holder: ObjectId, name: &str) -> ResultOf<()> {
        for (kind, accessor) in [
            (BuiltinFunctionKind::CryptoStreamGetter, AccessorKind::Get),
            (BuiltinFunctionKind::CryptoStreamSetter, AccessorKind::Set),
        ] {
            self.define_accessor_property(
                holder,
                member_key(name),
                accessor_half(name, kind),
                accessor,
            )?;
        }
        Ok(())
    }

    fn crypto_stand_in(&mut self, stand_in: &StandIn) -> ResultOf<ObjectId> {
        if let Some(existing) = self.builtin_prototypes.get(stand_in.key) {
            return Ok(*existing);
        }
        let parent = self.ensure_builtin_prototype("Object")?;
        let prototype = self.alloc_object_with_prototype(Some(parent))?;
        for name in stand_in.members {
            self.define_stand_in_member(prototype, name)?;
        }
        self.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert(stand_in.key.to_string(), prototype);
        });
        self.link_crypto_stand_ins()?;
        Ok(prototype)
    }

    /// Let each stand-in inherit from its class. Called when either is made.
    pub(super) fn link_crypto_stand_ins(&mut self) -> ResultOf<()> {
        let Some(carrier) = self.builtin_prototypes.get(STREAM_FACTORY_KEY).copied() else {
            return Ok(());
        };
        for stand_in in [&TRANSFORM, &WRITABLE] {
            let base = string_key(stand_in.base);
            let (Some(object), Some(Value::Object(parent))) = (
                self.builtin_prototypes.get(stand_in.key).copied(),
                self.own_data_value(carrier, &base),
            ) else {
                continue;
            };
            // A program's own `setPrototypeOf` stays, as for sockets.
            if self.heap[object.0 as usize].prototype
                == self.builtin_prototypes.get("Object").copied()
            {
                let label = self.own_stored_runtime_property_label(carrier, &base);
                if label != Label::Public {
                    self.join_object_mutation_label(object, &label)?;
                }
                self.object_set_prototype(None, object, Some(parent), 0)?;
            }
        }
        Ok(())
    }

    /// Make the object that the hostcall `create` returned for `args` one of
    /// its class. Objects that a script makes through `HostCall` instructions
    /// do not come here and have no methods (bd-2z157).
    pub(super) fn join_created_crypto_class(
        &mut self,
        create: &str,
        object: &Value,
        args: RegRange,
    ) -> ResultOf<()> {
        let class = CLASSES.iter().find(|class| class.create == create);
        let (Some(class), Value::Object(object_id)) = (class, object) else {
            return Ok(());
        };
        let options = self.key_arg(args, class.options)?;
        self.join_crypto_class(*object_id, options)
    }

    pub(super) fn join_crypto_class(
        &mut self,
        object_id: ObjectId,
        options: Value,
    ) -> ResultOf<()> {
        let Some(class) = self.crypto_objects.get(&object_id).and_then(class_of) else {
            return Ok(());
        };
        let prototype = self.ensure_builtin_prototype(class.name)?;
        self.store_prototype_link(object_id, Some(prototype));
        self.gc_write_barrier(object_id);
        if !matches!(options, Value::Undefined) {
            // They are among the arguments whose labels the state joined.
            let label = self.crypto_objects[&object_id].lifecycle_label().clone();
            if label != Label::Public {
                self.join_direct_object_mutation_label(object_id, &label)?;
            }
        } else if !class.transform {
            return Ok(());
        }
        self.set_object_property(object_id, "_options".to_string(), options)
    }

    /// `crypto.Hash(…)` with or without `new`: what `createHash(…)` returns.
    pub(super) fn construct_crypto_class(
        &mut self,
        module: &Ir3Module,
        name: &str,
        args: RegRange,
    ) -> ResultOf<Value> {
        let create = class(name).ok_or_else(|| missing(name))?.create;
        let instruction_index = u32::try_from(self.ip).unwrap_or(u32::MAX);
        check_hostcall_capability_gate(self, create, instruction_index)?;
        let object = self.dispatch_builtin_hostcall(create, args, Some(module))?;
        self.join_created_crypto_class(create, &object, args)?;
        Ok(object)
    }

    /// `createSign('RSA-SHA256')` has a state of its own; see `crypto_signatures`.
    pub(super) fn is_streaming_signature(&self, receiver: Option<&Value>) -> bool {
        matches!(receiver, Some(Value::Object(id)) if matches!(
            self.crypto_objects.get(id),
            Some(
                CryptoObjectState::SignatureActive { .. }
                    | CryptoObjectState::SignatureFinalized { .. }
            )
        ))
    }

    fn crypto_class_of(&self, receiver: &Value) -> Option<&'static StreamClass> {
        let Value::Object(id) = receiver else {
            return None;
        };
        self.crypto_objects.get(id).and_then(class_of)
    }

    /// A stand-in's member was read.
    pub(super) fn crypto_stream_getter(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        receiver: Option<Value>,
    ) -> ResultOf<Value> {
        let receiver = receiver.unwrap_or(Value::Undefined);
        let name = &*builtin.module_specifier;
        // `finish` arrives as a later job. A program without that authority
        // has no event to wait for, and `end` only takes the last chunk.
        if name == "end"
            && !self
                .config
                .granted_capabilities
                .contains(&RuntimeCapability::Timer)
            && self
                .crypto_class_of(&receiver)
                .is_some_and(|class| !class.transform)
        {
            return Ok(Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::CryptoObjectEnd,
            )));
        }
        let key = member_key(name);
        self.in_crypto_stream_scope(|core| {
            let connected = core.connect_crypto_streams(module)?;
            if STATE.contains(&name) {
                return core.start_crypto_stream(module, &receiver, &key);
            }
            // The stand-in's member has given way to the class: the same read
            // again. A program that kept this accessor and put it somewhere
            // reads the class itself and cannot find the accessor once more.
            if connected {
                let value = core.get_v(module, &receiver, &key)?;
                core.observe_scoped_callback_result()?;
                return Ok(value);
            }
            match core.crypto_stream_class_member(&receiver, &key) {
                Some(BaselineSymbolProperty::Data(value)) => Ok(value),
                Some(BaselineSymbolProperty::Accessor { get: Some(get), .. }) => {
                    core.call_crypto_stream_accessor(module, get, receiver, Vec::new())
                }
                _ => Ok(Value::Undefined),
            }
        })
    }

    /// A stand-in's member was assigned.
    pub(super) fn crypto_stream_setter(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
    ) -> ResultOf<Value> {
        let receiver = receiver.unwrap_or(Value::Undefined);
        let value = self.key_arg(args, 0)?;
        let name = &*builtin.module_specifier;
        let key = member_key(name);
        self.in_crypto_stream_scope(|core| {
            core.connect_crypto_streams(module)?;
            let Value::Object(object) = receiver else {
                return Ok(Value::Undefined);
            };
            if !STATE.contains(&name)
                && let Some(BaselineSymbolProperty::Accessor { set, .. }) =
                    core.crypto_stream_class_member(&receiver, &key)
            {
                if let Some(set) = set {
                    core.call_crypto_stream_accessor(module, set, receiver, vec![value])?;
                }
            } else if let RuntimePropertyKey::String(_) = key {
                core.create_data_property_or_throw(object, name.to_string(), value)?;
            } else {
                core.set_object_runtime_property(object, key, value)?;
            }
            Ok(Value::Undefined)
        })
    }

    /// Loading the module may overwrite the pending result: keep what the
    /// caller has observed.
    fn in_crypto_stream_scope(
        &mut self,
        work: impl FnOnce(&mut Self) -> ResultOf<Value>,
    ) -> ResultOf<Value> {
        self.gc_nested_request = None;
        self.with_form_data_observation(work)
    }

    fn call_crypto_stream_accessor(
        &mut self,
        module: &Ir3Module,
        function: Value,
        receiver: Value,
        arguments: Vec<Value>,
    ) -> ResultOf<Value> {
        let label = self.json_parse_context_label()?;
        let (value, _) = self.invoke_callback(
            Some(module),
            function,
            receiver,
            arguments,
            Some(label),
            CallbackResult::Forwarded,
        )?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    /// Node's lazy getter of `_readableState` and `_writableState`: the
    /// constructor of the class runs on the object, which stores both as its
    /// own properties.
    fn start_crypto_stream(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
        key: &RuntimePropertyKey,
    ) -> ResultOf<Value> {
        let (Some(class), Value::Object(object)) = (self.crypto_class_of(receiver), receiver)
        else {
            return Ok(Value::Undefined);
        };
        let start = self.crypto_stream_part(&["start"])?;
        self.call_crypto_stream_accessor(
            module,
            start,
            receiver.clone(),
            vec![Value::Bool(class.transform)],
        )?;
        self.json_observe_label(self.own_stored_runtime_property_label(*object, key))?;
        Ok(self
            .own_data_value(*object, key)
            .unwrap_or(Value::Undefined))
    }

    /// The property that the stream class of `receiver` has under `key`, never
    /// one of the accessors of this module.
    fn crypto_stream_class_member(
        &self,
        receiver: &Value,
        key: &RuntimePropertyKey,
    ) -> Option<BaselineSymbolProperty<Value>> {
        let stand_in = self
            .crypto_class_of(receiver)
            .map_or(&TRANSFORM, StreamClass::stand_in);
        let carrier = self.builtin_prototypes.get(STREAM_FACTORY_KEY).copied()?;
        let Value::Object(mut holder) = self.own_data_value(carrier, &string_key(stand_in.base))?
        else {
            return None;
        };
        // No program can make a chain of prototypes cyclic.
        loop {
            let object = self.heap.get(holder.0 as usize)?;
            if let Some(property) = object.own_runtime_property_descriptor(key) {
                return (!Self::is_crypto_stand_in_member(&property)).then_some(property);
            }
            holder = object.prototype?;
        }
    }

    fn is_crypto_stand_in_member(property: &BaselineSymbolProperty<Value>) -> bool {
        matches!(property, BaselineSymbolProperty::Accessor {
            get: Some(Value::BuiltinFunction(getter)), ..
        } if getter.kind == BuiltinFunctionKind::CryptoStreamGetter)
    }

    /// Give the classes their stream side, `false` if they have it already.
    fn connect_crypto_streams(&mut self, module: &Ir3Module) -> ResultOf<bool> {
        use BuiltinFunctionKind as K;
        if self.builtin_prototypes.contains_key(CONNECTED) {
            return Ok(false);
        }
        // Reading a class grants nothing: delivering an event still needs the
        // timer capability.
        self.source_builtin_module(module, NativeBuiltinModule::Stream, None)?;
        self.observe_scoped_callback_result()?;
        let connect = self
            .builtin_prototypes
            .get(STREAM_FACTORY_KEY)
            .and_then(|carrier| self.own_data_value(*carrier, &string_key(CONNECT)))
            .ok_or_else(|| missing("its crypto classes"))?;
        let methods = [
            K::CryptoUpdate,
            K::CryptoDigest,
            K::CryptoCopy,
            K::CryptoCipherUpdate,
            K::CryptoCipherFinal,
        ]
        .map(|kind| Value::BuiltinFunction(BuiltinFunction::new_kind(kind)));
        let (parts, _) = self.invoke_callback(
            Some(module),
            connect,
            Value::Undefined,
            methods.to_vec(),
            Some(Label::Public),
            CallbackResult::Unused,
        )?;
        let Value::Object(parts) = parts else {
            return Err(missing("its crypto classes"));
        };
        self.mutate_builtin_prototypes(|prototypes| {
            prototypes.insert(CONNECTED.to_string(), parts);
        });
        for class in &CLASSES {
            let prototype = self.ensure_builtin_prototype(class.name)?;
            for &(name, kind) in class.methods {
                if kind.is_none() && self.has_crypto_stand_in_member(prototype, name) {
                    let method = self.crypto_stream_part(&[class.name, name])?;
                    self.set_object_property(prototype, name.to_string(), method)?;
                }
            }
        }
        for stand_in in [&TRANSFORM, &WRITABLE] {
            let prototype = self.crypto_stand_in(stand_in)?;
            for name in stand_in.members {
                // Not what the program has put in its place.
                if !STATE.contains(name) && self.has_crypto_stand_in_member(prototype, name) {
                    self.remove_object_runtime_property(prototype, &member_key(name))?;
                }
            }
        }
        Ok(true)
    }

    fn has_crypto_stand_in_member(&self, holder: ObjectId, name: &str) -> bool {
        self.heap[holder.0 as usize]
            .own_runtime_property_descriptor(&member_key(name))
            .is_some_and(|property| Self::is_crypto_stand_in_member(&property))
    }

    /// A function of crypto_streams.js, by its path in the object it returned.
    fn crypto_stream_part(&self, path: &[&str]) -> ResultOf<Value> {
        let mut found = self
            .builtin_prototypes
            .get(CONNECTED)
            .copied()
            .map(Value::Object);
        for name in path {
            found = match found {
                Some(Value::Object(holder)) => self.own_data_value(holder, &string_key(name)),
                _ => None,
            };
        }
        found
            .filter(Value::is_callable)
            .ok_or_else(|| missing(&path.join(".")))
    }
}

fn missing(what: &str) -> InterpreterError {
    InterpreterError::InternalError {
        details: format!("the stream module did not hand over {what}"),
    }
}
