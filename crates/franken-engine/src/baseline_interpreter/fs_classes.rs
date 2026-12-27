//! Node's `fs.Stats` and `fs.Dirent`: the classes of what `stat` and
//! `readdir({ withFileTypes: true })` answer.
//!
//! An answer holds its facts as ordinary properties, as in Node. What kind of
//! file it is follows from `mode`, or from the number that a directory entry
//! keeps under a symbol, each time one of the methods is asked. The four dates
//! are accessors of the prototype that keep the date they made on the answer.
//!
//! Differences that remain: the constructors of `Stats` and `BigIntStats` are
//! the ones an answer names, where Node exports a wrapper (that also works
//! without `new`); only `Stats` and `Dirent` can be constructed; the methods
//! of an answer do not call the `_checkModeProperty` that a program puts there;
//! Node 26 has `Temporal` accessors, symbols for parts of nanoseconds and 18
//! parameters of `Stats` that are missing here.

use super::*;

type ResultOf<T> = Result<T, InterpreterError>;

pub(super) struct FsClass {
    pub name: &'static str,
    pub length: i64,
    pub parent: Option<&'static str>,
}

const DIRENT: &str = "Dirent";
const STATS: &str = "Stats";
const BIGINT_STATS: &str = "BigIntStats";
const STATS_BASE: &str = "StatsBase";

pub(super) static CLASSES: [FsClass; 4] = [
    FsClass {
        name: STATS_BASE,
        length: 10,
        parent: None,
    },
    FsClass {
        name: STATS,
        length: 14,
        parent: Some(STATS_BASE),
    },
    FsClass {
        name: BIGINT_STATS,
        length: 14,
        parent: Some(STATS_BASE),
    },
    FsClass {
        name: DIRENT,
        length: 3,
        parent: None,
    },
];

pub(super) fn class(name: &str) -> Option<&'static FsClass> {
    CLASSES.iter().find(|class| class.name == name)
}

/// The bits of a mode that say what kind of file it is.
const KIND_BITS: i128 = 0o170_000;

/// A kind of file: the method that asks for it, as `fs.Stats` and as
/// `fs.Dirent` have it, its bits in a mode and its number in a directory entry.
struct Kind {
    method: &'static str,
    of_stats: BuiltinFunctionKind,
    of_dirent: BuiltinFunctionKind,
    bits: i128,
    entry: i64,
}

static KINDS: [Kind; 7] = {
    use BuiltinFunctionKind as K;
    const fn other(method: &'static str, bits: i128, entry: i64) -> Kind {
        Kind {
            method,
            of_stats: K::FsClassMember,
            of_dirent: K::FsClassMember,
            bits,
            entry,
        }
    }
    [
        Kind {
            method: "isDirectory",
            of_stats: K::FsStatsIsDirectory,
            of_dirent: K::FsDirentIsDirectory,
            bits: 0o040_000,
            entry: 2,
        },
        Kind {
            method: "isFile",
            of_stats: K::FsStatsIsFile,
            of_dirent: K::FsDirentIsFile,
            bits: 0o100_000,
            entry: 1,
        },
        other("isBlockDevice", 0o060_000, 7),
        other("isCharacterDevice", 0o020_000, 6),
        Kind {
            method: "isSymbolicLink",
            of_stats: K::FsEntryIsSymbolicLink,
            of_dirent: K::FsEntryIsSymbolicLink,
            bits: 0o120_000,
            entry: 3,
        },
        other("isFIFO", 0o010_000, 4),
        other("isSocket", 0o140_000, 5),
    ]
};

const CHECK_MODE: &str = "_checkModeProperty";

/// A date of a file, and where an answer holds its milliseconds and, if it
/// was asked for `BigInt`s, its nanoseconds.
struct FileDate {
    name: &'static str,
    milliseconds: &'static str,
    nanoseconds: &'static str,
}

static DATES: [FileDate; 4] = [
    FileDate {
        name: "atime",
        milliseconds: "atimeMs",
        nanoseconds: "atimeNs",
    },
    FileDate {
        name: "mtime",
        milliseconds: "mtimeMs",
        nanoseconds: "mtimeNs",
    },
    FileDate {
        name: "ctime",
        milliseconds: "ctimeMs",
        nanoseconds: "ctimeNs",
    },
    FileDate {
        name: "birthtime",
        milliseconds: "birthtimeMs",
        nanoseconds: "birthtimeNs",
    },
];

/// The parameters of `Stats`, before the milliseconds of the four dates.
const FACTS: [&str; 10] = [
    "dev", "mode", "nlink", "uid", "gid", "rdev", "blksize", "ino", "size", "blocks",
];

const DIRENT_SYMBOLS: &str = "\0franken-engine/dirent-symbols";

/// The `name` and `length` of the member `owner.key`.
pub(super) fn metadata(specifier: &str) -> Option<(&'static str, i64)> {
    let (owner, member) = specifier.split_once('.')?;
    if let Some(kind) = KINDS.iter().find(|kind| kind.method == member) {
        // Only those of `Dirent` are methods of a class. The others are
        // functions without a name that Node assigns.
        return Some((if owner == DIRENT { kind.method } else { "" }, 0));
    }
    if member == CHECK_MODE {
        return Some(("", 1));
    }
    DATES
        .iter()
        .any(|date| date.name == member)
        .then_some(("get", 0))
}

/// Whether the member is the read of a date. The first one keeps the date.
pub(super) fn reads_a_date(builtin: &BuiltinFunction) -> bool {
    builtin
        .module_specifier
        .split_once('.')
        .is_some_and(|(_, member)| DATES.iter().any(|date| date.name == member))
}

fn member(kind: BuiltinFunctionKind, owner: &str, name: &str) -> Value {
    Value::BuiltinFunction(BuiltinFunction {
        module_specifier: format!("{owner}.{name}").into(),
        ..BuiltinFunction::new_kind(kind)
    })
}

fn fact(value: u64, bigint: bool) -> Value {
    if bigint {
        Value::BigInt(Arc::from(value.to_string()))
    } else {
        js_number_to_value(value as f64)
    }
}

/// `value` as a whole number, if it is one.
fn whole(value: &Value) -> Option<i128> {
    match value {
        Value::BigInt(digits) => digits.parse().ok(),
        _ => InterpreterCore::coerce_to_float(value).map(|number| number as i128),
    }
}

fn nanoseconds(time: FsTime) -> i128 {
    i128::from(time.millis) * 1_000_000 + i128::from(time.nanos)
}

/// Node's own sum, so that the last digits are Node's too.
fn milliseconds(time: FsTime) -> f64 {
    let nanoseconds = nanoseconds(time);
    let seconds = nanoseconds.div_euclid(1_000_000_000) as f64;
    let rest = nanoseconds.rem_euclid(1_000_000_000) as f64;
    seconds * 1e3 + rest / 1e6
}

impl InterpreterCore {
    /// The prototype of a class, for `ensure_builtin_prototype`.
    pub(super) fn new_fs_class_prototype(&mut self, class: &FsClass) -> ResultOf<ObjectId> {
        let parent = self.ensure_builtin_prototype(class.parent.unwrap_or("Object"))?;
        let prototype = self.alloc_object_with_prototype(Some(parent))?;
        self.install_prototype_constructor(
            prototype,
            Value::BuiltinFunction(BuiltinFunction::standard_constructor(class.name)),
        )?;
        if class.parent.is_some() {
            for date in &DATES {
                for (kind, half) in [
                    (BuiltinFunctionKind::FsClassMember, AccessorKind::Get),
                    (BuiltinFunctionKind::FsStatsDateSetter, AccessorKind::Set),
                ] {
                    let function = member(kind, class.name, date.name);
                    self.define_accessor_property(prototype, date.name.into(), function, half)?;
                }
            }
            let check = member(BuiltinFunctionKind::FsClassMember, class.name, CHECK_MODE);
            self.set_object_property(prototype, CHECK_MODE.to_string(), check)?;
            return Ok(prototype);
        }
        let is_dirent = class.name == DIRENT;
        for kind in &KINDS {
            let function = member(
                if is_dirent {
                    kind.of_dirent
                } else {
                    kind.of_stats
                },
                class.name,
                kind.method,
            );
            let key = RuntimePropertyKey::from(kind.method);
            self.set_object_runtime_property(prototype, key.clone(), function)?;
            if is_dirent {
                self.set_own_property_attributes(prototype, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)?;
            }
        }
        Ok(prototype)
    }

    /// What `fs.Stats` and `fs.Dirent` are, for the module.
    pub(super) fn fs_class_value(&self, args: RegRange) -> ResultOf<Value> {
        let name = self.key_arg(args, 0)?;
        let found = match &name {
            Value::Str(name) => name.as_str().and_then(class),
            _ => None,
        };
        found
            .map(|class| Value::BuiltinFunction(BuiltinFunction::standard_constructor(class.name)))
            .ok_or_else(|| InterpreterError::InternalError {
                details: format!("no filesystem class {name:?}"),
            })
    }

    /// The symbol under which a directory entry keeps what it is.
    fn dirent_type_symbol(&mut self) -> ResultOf<RuntimePropertyKey> {
        self.private_symbol(DIRENT_SYMBOLS, &[("type", "type")], "type")
            .map(RuntimePropertyKey::Symbol)
    }

    pub(super) fn fs_metadata_value(
        &mut self,
        metadata: FsMetadata,
        bigint: bool,
    ) -> ResultOf<Value> {
        let class = if bigint { BIGINT_STATS } else { STATS };
        let prototype = self.ensure_builtin_prototype(class)?;
        let answer = self.alloc_object_with_prototype(Some(prototype))?;
        let facts = [
            metadata.device,
            metadata.mode.into(),
            metadata.links,
            metadata.uid.into(),
            metadata.gid.into(),
            metadata.special_device,
            metadata.block_size,
            metadata.inode,
            metadata.size,
            metadata.blocks,
        ];
        for (name, value) in FACTS.into_iter().zip(facts) {
            self.set_object_property(answer, name.to_string(), fact(value, bigint))?;
        }
        let times = [
            metadata.accessed,
            FsTime {
                millis: metadata.modified_millis,
                nanos: metadata.modified_nanos,
            },
            metadata.changed,
            metadata.created,
        ];
        for (date, time) in DATES.iter().zip(times) {
            let value = if bigint {
                Value::BigInt(Arc::from((nanoseconds(time) / 1_000_000).to_string()))
            } else {
                js_number_to_value(milliseconds(time))
            };
            self.set_object_property(answer, date.milliseconds.to_string(), value)?;
        }
        if bigint {
            for (date, time) in DATES.iter().zip(times) {
                let value = Value::BigInt(Arc::from(nanoseconds(time).to_string()));
                self.set_object_property(answer, date.nanoseconds.to_string(), value)?;
            }
        }
        // These follow from what the file holds, unlike the rest here.
        if let Some(class) = self.config.file_read_class {
            let label = class.label().join(&Label::Internal);
            for name in ["size", "blocks"] {
                self.set_own_runtime_property_label(answer, &name.into(), &label)?;
            }
        }
        Ok(Value::Object(answer))
    }

    pub(super) fn fs_dir_entry_value(
        &mut self,
        entry: FsDirEntry,
        parent_path: &Value,
    ) -> ResultOf<Value> {
        let kind = match (entry.is_file, entry.is_directory, entry.is_symbolic_link) {
            (true, ..) => 1,
            (_, true, _) => 2,
            (_, _, true) => 3,
            _ => i64::from(entry.special),
        };
        let prototype = self.ensure_builtin_prototype(DIRENT)?;
        // The guest owns the spelling (and, for Buffer paths, identity) of the
        // directory. Never reconstruct it from the resolved sandbox path.
        self.new_dirent(
            prototype,
            [
                (Value::str(entry.name), Label::Public),
                (Value::Int(kind), Label::Public),
                (parent_path.clone(), Label::Public),
            ],
        )
    }

    /// A directory entry from its name, its type and its directory.
    fn new_dirent(
        &mut self,
        prototype: ObjectId,
        [name, kind, directory]: [(Value, Label); 3],
    ) -> ResultOf<Value> {
        let symbol = self.dirent_type_symbol()?;
        let entry = self.alloc_object_with_prototype(Some(prototype))?;
        self.keep_labeled(entry, "name".into(), name)?;
        self.keep_labeled(entry, "parentPath".into(), directory.clone())?;
        // Its older name, gone since Node 24.
        if self.config.node_builtins.major() < 24 {
            self.keep_labeled(entry, "path".into(), directory)?;
        }
        self.keep_labeled(entry, symbol, kind)?;
        Ok(Value::Object(entry))
    }

    fn keep_labeled(
        &mut self,
        object: ObjectId,
        key: RuntimePropertyKey,
        (value, label): (Value, Label),
    ) -> ResultOf<()> {
        self.set_object_runtime_property(object, key.clone(), value)?;
        if label != Label::Public {
            self.set_own_runtime_property_label(object, &key, &label)?;
        }
        Ok(())
    }

    /// `new fs.Stats(dev, mode, …)` and `new fs.Dirent(name, type, path)`.
    pub(super) fn construct_fs_class(
        &mut self,
        class: &FsClass,
        args: RegRange,
        prototype: ObjectId,
    ) -> ResultOf<Value> {
        let argument = |index: u32| -> ResultOf<(Value, Label)> {
            if index >= args.count {
                return Ok((Value::Undefined, Label::Public));
            }
            let one = RegRange {
                start: args.start + index,
                count: 1,
            };
            Ok((self.key_arg(one, 0)?, self.join_arg_range_label(one)?))
        };
        match class.name {
            DIRENT => {
                let parts = [argument(0)?, argument(1)?, argument(2)?];
                self.new_dirent(prototype, parts)
            }
            STATS => {
                let names = FACTS
                    .into_iter()
                    .chain(DATES.iter().map(|date| date.milliseconds));
                let facts = names
                    .zip(0..)
                    .map(|(name, index)| Ok((name, argument(index)?)))
                    .collect::<ResultOf<Vec<_>>>()?;
                let answer = self.alloc_object_with_prototype(Some(prototype))?;
                for (name, value) in facts {
                    self.keep_labeled(answer, name.into(), value)?;
                }
                Ok(Value::Object(answer))
            }
            _ => Err(self.throw_js_error("TypeError", "Illegal constructor".to_string())),
        }
    }

    /// A method of the classes, or the read of a date.
    pub(super) fn fs_class_member(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> ResultOf<Value> {
        let receiver = receiver.unwrap_or(Value::Undefined);
        let specifier = &*builtin.module_specifier;
        let (owner, name) =
            specifier
                .split_once('.')
                .ok_or_else(|| InterpreterError::InternalError {
                    details: format!("unknown filesystem member {specifier}"),
                })?;
        self.observe_arguments(receiver_register, args, |core| {
            if let Some(date) = DATES.iter().find(|date| date.name == name) {
                return core.read_file_date(module, &receiver, date);
            }
            if name == CHECK_MODE {
                let wanted = whole(&core.key_arg(args, 0)?);
                return core.has_mode(module, &receiver, wanted);
            }
            let kind = KINDS
                .iter()
                .find(|kind| kind.method == name)
                .ok_or_else(|| InterpreterError::InternalError {
                    details: format!("unknown filesystem member {specifier}"),
                })?;
            if owner != DIRENT {
                return core.has_mode(module, &receiver, Some(kind.bits));
            }
            let symbol = core.dirent_type_symbol()?;
            let held = core.observed_property(module, &receiver, &symbol)?;
            Ok(Value::Bool(
                matches!(held, Value::Int(held) if held == kind.entry),
            ))
        })
    }

    fn observed_property(
        &mut self,
        module: &Ir3Module,
        holder: &Value,
        key: &RuntimePropertyKey,
    ) -> ResultOf<Value> {
        let value = self.get_v(module, holder, key)?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    fn has_mode(
        &mut self,
        module: &Ir3Module,
        answer: &Value,
        wanted: Option<i128>,
    ) -> ResultOf<Value> {
        let mode = self.observed_property(module, answer, &"mode".into())?;
        let held = whole(&mode).unwrap_or(0) & KIND_BITS;
        Ok(Value::Bool(wanted == Some(held)))
    }

    fn read_file_date(
        &mut self,
        module: &Ir3Module,
        answer: &Value,
        date: &FileDate,
    ) -> ResultOf<Value> {
        let held = self.observed_property(module, answer, &date.milliseconds.into())?;
        let time = match &held {
            Value::BigInt(digits) => digits.parse().unwrap_or(f64::NAN),
            _ => Self::coerce_to_float(&held).unwrap_or(f64::NAN),
        };
        // `Math.round`: a half goes up.
        let floor = time.floor();
        let rounded = if time - floor >= 0.5 {
            floor + 1.0
        } else {
            floor
        };
        let prototype = self.ensure_builtin_prototype("Date")?;
        let made = self.alloc_object_with_prototype(Some(prototype))?;
        self.set_object_brand(made, "Date")?;
        self.set_date_value(made, date_math::time_clip(rounded))?;
        let label = self.json_parse_context_label()?;
        self.keep_file_date(module, answer, date.name, Value::Object(made), &label)?;
        Ok(Value::Object(made))
    }

    /// `stats.mtime = value`.
    pub(super) fn set_file_date(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
    ) -> ResultOf<Value> {
        let specifier = &*builtin.module_specifier;
        let name = specifier
            .split_once('.')
            .map_or(specifier, |(_, name)| name);
        let value = self.key_arg(args, 0)?;
        let label = self.join_arg_range_label(args)?;
        let receiver = receiver.unwrap_or(Value::Undefined);
        self.keep_file_date(module, &receiver, name, value, &label)?;
        Ok(Value::Undefined)
    }

    /// The date becomes a property of the answer, which hides the accessor. It
    /// does not count among its keys before Node 24.
    fn keep_file_date(
        &mut self,
        module: &Ir3Module,
        answer: &Value,
        name: &str,
        value: Value,
        label: &Label,
    ) -> ResultOf<()> {
        let Value::Object(answer) = answer else {
            return Ok(());
        };
        let listed = (self.config.node_builtins.major() >= 24).then_some(true);
        let fields = PropertyDescriptorFields {
            value: Some(value),
            writable: Some(true),
            enumerable: listed,
            configurable: listed,
            ..PropertyDescriptorFields::default()
        };
        let key = RuntimePropertyKey::from(name);
        if self.proxy_aware_define_own_property_with_label(
            Some(module),
            *answer,
            key.clone(),
            fields,
            label,
            0,
        )? {
            Ok(())
        } else {
            Err(self.refused_definition(*answer, &key))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_has_the_digits_of_node() {
        let time = |millis, nanos| FsTime { millis, nanos };
        // As Node 22 and 26 answer 1798202912 * 1e3 + 345548300 / 1e6.
        assert_eq!(
            milliseconds(time(1_798_202_912_345, 548_300)),
            1_798_202_912_345.548_3
        );
        assert_eq!(milliseconds(time(5_500, 0)), 5_500.0);
        assert_eq!(milliseconds(time(-1, 0)), -1.0);
        assert_eq!(nanoseconds(time(-2, 500_000)), -1_500_000);
    }

    #[test]
    fn every_kind_of_file_has_one_method() {
        let mut bits: Vec<_> = KINDS.iter().map(|kind| kind.bits).collect();
        let mut entries: Vec<_> = KINDS.iter().map(|kind| kind.entry).collect();
        bits.sort_unstable();
        entries.sort_unstable();
        bits.dedup();
        assert_eq!(entries, [1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(bits.len(), KINDS.len());
        assert!(bits.iter().all(|bits| bits & !KIND_BITS == 0));
    }
}
