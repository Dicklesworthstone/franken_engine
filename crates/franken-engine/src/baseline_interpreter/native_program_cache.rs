//! Bounded reuse of successfully lowered, engine-owned module factories.
//!
//! Only immutable code, static flow ceilings, and deterministic CommonJS export
//! scan summaries cross realm or process boundaries. Live exports, closures,
//! module records, grants and lowering receipts never do. Admission,
//! import-flow checks, CommonJS export work/memory charges and the full
//! per-realm memory charge still run on every load. A miss, poisoned lock,
//! tampered/corrupt disk envelope, disabled cache, or oversized program falls
//! back cleanly to normal lowering.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

#[cfg(test)]
use super::Ir0Module;
use super::{InterpreterCore, Ir3Module, Label, LoweringContext, NativeBuiltinModule};
use crate::ast::FunctionSourceText;
use crate::hash_tiers::ContentHash;
use crate::ir_contract::{Ir3Instruction, Ir3InstructionLocation, IrSchemaVersion, RegRange};
use crate::js_string::JsString;

const MAX_ENTRIES: usize = 32;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PERSISTED_FILE_BYTES: u64 = 32 * 1024 * 1024;
const PERSISTENT_FRAME_MAGIC: &[u8; 12] = b"FRKNCIR3\x02\x00\x00\x00";
const PERSISTENT_HEADER_LEN: usize = 12 + 32 + 32 + 8;
const PERSISTENT_CACHE_SCHEMA_VERSION: &str = "franken-engine.native-ir3-cache.v2";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic CommonJS export-scan work/memory/name summary captured during
/// initial native factory lowering so zero-parse cache hits reproduce exact
/// instruction ticks, peak temporary memory admission, and `cjs_export_names`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct CjsExportScanSummary {
    pub(super) work_charges: u64,
    pub(super) peak_temp_bytes: u64,
    pub(super) export_names: Vec<JsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NativeProgramKey {
    native: NativeBuiltinModule,
    syntax_hash: ContentHash,
    context_hash: ContentHash,
    bounded_imports: bool,
}

impl NativeProgramKey {
    fn semantic_context_hash(context: &LoweringContext) -> Option<ContentHash> {
        // These three IDs annotate the discarded lowering events/proof, not
        // executable code or flow legality. Retain every semantic option,
        // including typed-annotation None versus Some(empty). Replacing the
        // strings also prevents a tenant's trace bytes/capacity being retained.
        let semantic_context = LoweringContext {
            trace_id: String::new(),
            decision_id: String::new(),
            policy_id: String::new(),
            ..context.clone()
        };
        let context_bytes = serde_json::to_vec(&semantic_context).ok()?;
        Some(ContentHash::compute(&context_bytes))
    }

    /// The caller must have selected a fixed, authenticated native factory.
    /// Canonical AST hashes omit function-source/diagnostic metadata, so the
    /// factory identity is part of the key too. This is not a guest-code cache.
    #[cfg(test)]
    pub(super) fn new(
        native: NativeBuiltinModule,
        ir0: &Ir0Module,
        context: &LoweringContext,
        bounded_imports: bool,
    ) -> Option<Self> {
        Some(Self {
            native,
            syntax_hash: ir0.content_hash(),
            context_hash: Self::semantic_context_hash(context)?,
            bounded_imports,
        })
    }

    /// Zero-parse deterministic key for statically embedded, engine-owned
    /// native builtin factories (`RC-1210-5B`). Computed strictly before
    /// lexing, parsing, rewriting, or hashing the embedded facade JS so both
    /// in-process L1 hits and cross-process L2 disk hits skip the entire
    /// front-end and lowering pipeline.
    pub(super) fn for_authenticated_factory(
        native: NativeBuiltinModule,
        resolved_label: &str,
        is_cjs: bool,
        script_strict: bool,
        context: &LoweringContext,
        bounded_imports: bool,
    ) -> Option<Self> {
        let facade_digest = crate::lowering_pipeline::native_facade_sources_digest();
        let canonical_specifier = native.canonical_specifier();
        let mut buf =
            Vec::with_capacity(64 + canonical_specifier.len() + resolved_label.len() + 32);
        buf.extend_from_slice(b"franken-engine.authenticated-factory-key.v1");
        buf.extend_from_slice(&(canonical_specifier.len() as u64).to_le_bytes());
        buf.extend_from_slice(canonical_specifier.as_bytes());
        buf.extend_from_slice(&(resolved_label.len() as u64).to_le_bytes());
        buf.extend_from_slice(resolved_label.as_bytes());
        buf.push(u8::from(is_cjs));
        buf.push(u8::from(script_strict));
        buf.extend_from_slice(facade_digest.as_bytes());
        Some(Self {
            native,
            syntax_hash: ContentHash::compute(&buf),
            context_hash: Self::semantic_context_hash(context)?,
            bounded_imports,
        })
    }

    /// Content-addressed key hash bound to the running binary's build
    /// fingerprint, IR schema version, embedded facade source digest, and
    /// semantic lowering context so recompiling the engine invalidates stale
    /// L2 entries automatically.
    fn persistent_key_hash(&self, exe_fingerprint: &ContentHash) -> ContentHash {
        let spec = self.native.canonical_specifier();
        let pkg_version = env!("CARGO_PKG_VERSION");
        let mut buf = Vec::with_capacity(256 + spec.len() + pkg_version.len());
        buf.extend_from_slice(PERSISTENT_CACHE_SCHEMA_VERSION.as_bytes());
        buf.extend_from_slice(&(pkg_version.len() as u64).to_le_bytes());
        buf.extend_from_slice(pkg_version.as_bytes());
        buf.extend_from_slice(&IrSchemaVersion::CURRENT.major.to_le_bytes());
        buf.extend_from_slice(&IrSchemaVersion::CURRENT.minor.to_le_bytes());
        buf.extend_from_slice(&IrSchemaVersion::CURRENT.patch.to_le_bytes());
        buf.extend_from_slice(exe_fingerprint.as_bytes());
        buf.extend_from_slice(&(spec.len() as u64).to_le_bytes());
        buf.extend_from_slice(spec.as_bytes());
        buf.extend_from_slice(self.syntax_hash.as_bytes());
        buf.extend_from_slice(self.context_hash.as_bytes());
        buf.push(u8::from(self.bounded_imports));
        ContentHash::compute(&buf)
    }
}

#[derive(Clone)]
pub(super) struct CompiledNativeProgram {
    pub(super) module: Arc<Ir3Module>,
    pub(super) flow_ceiling: Label,
    pub(super) static_bounded_ceiling: Option<Label>,
    pub(super) cjs_scan_summary: CjsExportScanSummary,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedNativeProgramPayload {
    module: Ir3Module,
    instruction_count: u32,
    source_owners: Vec<String>,
    source_ranges: Vec<[u32; 4]>,
    // The logical charge includes unused Vec capacity as well as payloads.
    capacities: [u32; 5],
    retained_bytes: u64,
    instruction_locations: Vec<[u32; 4]>,
    flow_ceiling: Label,
    static_bounded_ceiling: Option<Label>,
    cjs_scan_summary: CjsExportScanSummary,
}

// Only the private cache uses this encoding. The public IR, canonical hash
// and replay formats are unchanged. Fixed fields are little-endian and
// unaligned. Complex or newly added instruction variants use the ordinary
// serde representation in the metadata, with a zero byte in the stream.
trait CacheOperand: Sized {
    fn append(self, bytes: &mut Vec<u8>);
    fn read_from(bytes: &mut &[u8]) -> Option<Self>;
}

macro_rules! integer_operands {
    ($($ty:ty),+) => {$(
        impl CacheOperand for $ty {
            fn append(self, bytes: &mut Vec<u8>) {
                bytes.extend_from_slice(&self.to_le_bytes());
            }

            fn read_from(bytes: &mut &[u8]) -> Option<Self> {
                let (head, rest) = bytes.split_first_chunk()?;
                *bytes = rest;
                Some(Self::from_le_bytes(*head))
            }
        }
    )+};
}

integer_operands!(u8, u32, i64, u64);

impl CacheOperand for bool {
    fn append(self, bytes: &mut Vec<u8>) {
        bytes.push(u8::from(self));
    }

    fn read_from(bytes: &mut &[u8]) -> Option<Self> {
        match u8::read_from(bytes)? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl CacheOperand for RegRange {
    fn append(self, bytes: &mut Vec<u8>) {
        self.start.append(bytes);
        self.count.append(bytes);
    }

    fn read_from(bytes: &mut &[u8]) -> Option<Self> {
        Some(Self {
            start: u32::read_from(bytes)?,
            count: u32::read_from(bytes)?,
        })
    }
}

// One table defines both directions. No enum layout, host pointer width or
// compile-time discriminant is part of the frame. Renumbering needs a new key.
macro_rules! fixed_instructions {
    ($($tag:literal => $kind:ident { $($field:ident),* }),+ $(,)?) => {
        fn append_instruction(bytes: &mut Vec<u8>, op: &Ir3Instruction) -> bool {
            match op {
                $(Ir3Instruction::$kind { $($field),* } => {
                    bytes.push($tag);
                    $($field.append(bytes);)*
                    true
                },)+
                _ => {
                    bytes.push(0);
                    false
                }
            }
        }

        fn read_instruction(
            bytes: &mut &[u8],
            other: &mut impl Iterator<Item = Ir3Instruction>,
        ) -> Option<Ir3Instruction> {
            match u8::read_from(bytes)? {
                0 => other.next(),
                $($tag => Some(Ir3Instruction::$kind {
                    $($field: CacheOperand::read_from(bytes)?),*
                }),)+
                _ => None,
            }
        }
    };
}

fixed_instructions! {
    1 => LoadScoped { dst, name_pool_index },
    2 => GetPropertyStatic { obj, key_pool_index, dst },
    3 => Move { dst, src },
    4 => LoadStr { dst, pool_index },
    5 => Call { callee, args, dst },
    6 => DeclareBinding { name_pool_index, kind },
    7 => JumpIf { cond, target },
    8 => InitBinding { name_pool_index, src },
    9 => CreateClosure { dst, function_index, capture_count },
    10 => LoadInt { dst, value },
    11 => StoreScoped { src, name_pool_index },
    12 => JumpIfNot { cond, target },
    13 => Jump { target },
    14 => CreateDataProperty { obj, key, val },
    15 => SetPropertyStatic { obj, key_pool_index, val },
    16 => Return { value },
    17 => LoadBool { dst, value },
    18 => ReturnUndefined {},
    19 => LoadUndefined { dst },
    20 => StrictNotEq { dst, lhs, rhs },
    21 => StrictEq { dst, lhs, rhs },
    22 => CallMethod { receiver, callee, args, dst },
    23 => PushScope {},
    24 => LoadThis { dst },
    25 => PopScope {},
    26 => GetProperty { obj, key, dst },
    27 => SetProperty { obj, key, val },
    28 => NewObject { dst },
    29 => LoadNull { dst },
    30 => NewArray { dst },
    31 => ArrayPush { array, element },
    32 => Add { dst, lhs, rhs },
    33 => Sub { dst, lhs, rhs },
    34 => Mul { dst, lhs, rhs },
    35 => Div { dst, lhs, rhs },
    36 => Mod { dst, lhs, rhs },
    37 => Lt { dst, lhs, rhs },
    38 => Lte { dst, lhs, rhs },
    39 => Gt { dst, lhs, rhs },
    40 => Gte { dst, lhs, rhs },
    41 => LoadName { dst, name_pool_index, allow_missing },
    42 => LoadFloat { dst, bits },
    43 => LogicalNot { dst, src },
    44 => TypeOf { dst, src },
    45 => Halt {},
    46 => Throw { value },
    47 => EndTry {},
    48 => JumpIfNullish { cond, target },
    49 => PushCapture { name_pool_index },
    50 => CreateArrowClosure { dst, function_index, capture_count },
}

struct Entry {
    key: NativeProgramKey,
    program: CompiledNativeProgram,
    bytes: u64,
}

struct NativeProgramCache {
    entries: VecDeque<Entry>,
    bytes: u64,
}

impl NativeProgramCache {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    fn get(&mut self, key: &NativeProgramKey) -> Option<CompiledNativeProgram> {
        let index = self.entries.iter().position(|entry| entry.key == *key)?;
        let entry = self.entries.remove(index)?;
        let program = entry.program.clone();
        self.entries.push_front(entry);
        Some(program)
    }

    fn insert(&mut self, key: NativeProgramKey, program: CompiledNativeProgram, bytes: u64) {
        if bytes > MAX_BYTES || self.entries.iter().any(|entry| entry.key == key) {
            // Concurrent misses may compile the same factory. Keep the first
            // successful immutable result; never hold the lock during lowering.
            return;
        }
        while self.entries.len() >= MAX_ENTRIES || self.bytes.saturating_add(bytes) > MAX_BYTES {
            let Some(evicted) = self.entries.pop_back() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(evicted.bytes);
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.entries.push_front(Entry {
            key,
            program,
            bytes,
        });
    }
}

static PROGRAMS: Mutex<NativeProgramCache> = Mutex::new(NativeProgramCache::new());

fn executable_build_fingerprint() -> Option<ContentHash> {
    static FINGERPRINT: OnceLock<Option<ContentHash>> = OnceLock::new();
    *FINGERPRINT.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        let canonical = fs::canonicalize(&exe).unwrap_or(exe);
        let meta = fs::metadata(&canonical).ok()?;
        let mtime = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        let path_bytes = canonical.as_os_str().as_encoded_bytes();
        let mut buf = Vec::with_capacity(64 + path_bytes.len());
        buf.extend_from_slice(b"franken-engine.exe-fingerprint.v1");
        buf.extend_from_slice(&(path_bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(path_bytes);
        buf.extend_from_slice(&meta.len().to_le_bytes());
        buf.extend_from_slice(&mtime.as_secs().to_le_bytes());
        buf.extend_from_slice(&mtime.subsec_nanos().to_le_bytes());
        Some(ContentHash::compute(&buf))
    })
}

fn resolve_persistent_cache_dir() -> Option<PathBuf> {
    if let Some(flag) = std::env::var_os("FRANKEN_NATIVE_CACHE") {
        let lowered = flag.to_string_lossy().to_ascii_lowercase();
        if matches!(lowered.as_str(), "0" | "false" | "off" | "disable" | "no") {
            return None;
        }
    }
    if let Some(dir) = std::env::var_os("FRANKEN_NATIVE_CACHE_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(
            PathBuf::from(xdg)
                .join("franken_engine")
                .join("native_ir3_v2"),
        );
    }
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(home)
            .join(".cache")
            .join("franken_engine")
            .join("native_ir3_v2"),
    )
}

fn cache_entry_path(dir: &Path, key_hash: &ContentHash) -> PathBuf {
    dir.join(format!("{}.frkncir3", key_hash.to_hex()))
}

fn encode_payload(program: &CompiledNativeProgram) -> Option<Vec<u8>> {
    let original = &program.module;
    let retained_bytes = InterpreterCore::retained_module_program_bytes(original, "");
    if retained_bytes > MAX_BYTES {
        return None;
    }
    let capacities = [
        original.instructions.capacity().try_into().ok()?,
        original.constant_pool.capacity().try_into().ok()?,
        original.function_table.capacity().try_into().ok()?,
        original.required_capabilities.capacity().try_into().ok()?,
        original
            .specialization
            .as_ref()
            .map_or(0, |s| s.proof_input_ids.capacity())
            .try_into()
            .ok()?,
    ];
    let mut payload = vec![0; 4];
    let mut module = (**original).clone();
    module
        .instructions
        .retain(|op| !append_instruction(&mut payload, op));
    let stream_len = u32::try_from(payload.len() - 4).ok()?;
    payload[..4].copy_from_slice(&stream_len.to_le_bytes());

    // Number owners by first occurrence in function-index order. The pointer
    // serves only as an identity check while the original Arcs are live. Two
    // different allocations with equal text must still be charged separately.
    let mut owners = BTreeMap::new();
    let mut source_owners = Vec::new();
    let mut source_ranges = Vec::with_capacity(module.function_sources.len());
    for (&index, source) in &module.function_sources {
        let (owner, range) = source.backing_range();
        let owner_id = *owners.entry(owner.as_ptr()).or_insert_with(|| {
            source_owners.push(owner.to_owned());
            source_owners.len() - 1
        });
        source_ranges.push([
            index,
            owner_id.try_into().ok()?,
            range.start.try_into().ok()?,
            range.end.try_into().ok()?,
        ]);
    }
    module.function_sources.clear();
    let instruction_locations = module
        .instruction_locations
        .drain(..)
        .map(|loc| {
            [
                loc.instruction_start,
                loc.instruction_end,
                loc.line,
                loc.column,
            ]
        })
        .collect();
    let metadata = PersistedNativeProgramPayload {
        module,
        instruction_count: original.instructions.len().try_into().ok()?,
        source_owners,
        source_ranges,
        capacities,
        retained_bytes,
        instruction_locations,
        flow_ceiling: program.flow_ceiling.clone(),
        static_bounded_ceiling: program.static_bounded_ceiling.clone(),
        cjs_scan_summary: program.cjs_scan_summary.clone(),
    };
    serde_json::to_writer(&mut payload, &metadata).ok()?;
    Some(payload)
}

// Bound all requested allocations together before accepting their sizes. The
// caller checks the *entire* reconstructed program charge again before reuse.
fn restore_capacity<T>(items: &mut Vec<T>, target: u32, available: &mut u64) -> Option<()> {
    let target = usize::try_from(target).ok()?;
    let additional = target.checked_sub(items.len())?;
    let bytes = target.checked_mul(std::mem::size_of::<T>())?;
    *available = available.checked_sub(bytes as u64)?;
    if items.capacity() > target {
        *items = std::mem::take(items).into_boxed_slice().into_vec();
    }
    items.try_reserve_exact(additional).ok()?;
    (items.capacity() == target).then_some(())
}

fn decode_payload(mut payload: &[u8]) -> Option<CompiledNativeProgram> {
    let stream_len = usize::try_from(u32::read_from(&mut payload)?).ok()?;
    let (mut stream, metadata) = payload.split_at_checked(stream_len)?;
    let persisted: PersistedNativeProgramPayload = serde_json::from_slice(metadata).ok()?;
    let mut module = persisted.module;
    let count = usize::try_from(persisted.instruction_count).ok()?;
    if module.header.schema_version != IrSchemaVersion::CURRENT
        || !module.function_sources.is_empty()
        || persisted.retained_bytes > MAX_BYTES
        || persisted.instruction_count > persisted.capacities[0]
        || count > stream.len()
        || module.instructions.len() > count
    {
        return None;
    }
    let [ops, strings, functions, caps, proofs] = persisted.capacities;
    let mut available = persisted.retained_bytes;
    let mut other = std::mem::take(&mut module.instructions).into_iter();
    restore_capacity(&mut module.instructions, ops, &mut available)?;
    restore_capacity(&mut module.constant_pool, strings, &mut available)?;
    restore_capacity(&mut module.function_table, functions, &mut available)?;
    restore_capacity(&mut module.required_capabilities, caps, &mut available)?;
    if let Some(linkage) = &mut module.specialization {
        restore_capacity(&mut linkage.proof_input_ids, proofs, &mut available)?;
    } else if proofs != 0 {
        return None;
    }
    for _ in 0..count {
        module
            .instructions
            .push(read_instruction(&mut stream, &mut other)?);
    }
    if !stream.is_empty() || other.next().is_some() {
        return None;
    }
    let owners: Vec<Arc<str>> = persisted.source_owners.into_iter().map(Arc::from).collect();
    for [index, owner, start, end] in persisted.source_ranges {
        let source = FunctionSourceText::new(
            owners.get(owner as usize)?.clone(),
            start as usize,
            end as usize,
        )?;
        if module.function_sources.insert(index, source).is_some() {
            return None;
        }
    }
    module.instruction_locations = persisted
        .instruction_locations
        .into_iter()
        .map(
            |[instruction_start, instruction_end, line, column]| Ir3InstructionLocation {
                instruction_start,
                instruction_end,
                line,
                column,
            },
        )
        .collect();
    if InterpreterCore::retained_module_program_bytes(&module, "") != persisted.retained_bytes {
        return None;
    }
    Some(CompiledNativeProgram {
        module: Arc::new(module),
        flow_ceiling: persisted.flow_ceiling,
        static_bounded_ceiling: persisted.static_bounded_ceiling,
        cjs_scan_summary: persisted.cjs_scan_summary,
    })
}

fn load_from_disk_in_dir(
    dir: &Path,
    key: &NativeProgramKey,
    exe_fingerprint: &ContentHash,
) -> Option<CompiledNativeProgram> {
    let key_hash = key.persistent_key_hash(exe_fingerprint);
    let path = cache_entry_path(dir, &key_hash);
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        fs::File::from(
            open(
                &path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?,
        )
    };
    #[cfg(not(unix))]
    let file = fs::File::open(&path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_PERSISTED_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
        {
            return None;
        }
    }
    let mut bytes = vec![0; usize::try_from(meta.len()).ok()?];
    let mut reader = file;
    reader.read_exact(&mut bytes).ok()?;
    if reader.read(&mut [0]).ok()? != 0 {
        return None;
    }
    if bytes.len() < PERSISTENT_HEADER_LEN || &bytes[..12] != PERSISTENT_FRAME_MAGIC {
        return None;
    }
    let stored_key_hash = &bytes[12..44];
    if stored_key_hash != key_hash.as_bytes() {
        return None;
    }
    let stored_payload_sha = &bytes[44..76];
    let payload_len = usize::try_from(u64::from_le_bytes(bytes[76..84].try_into().ok()?)).ok()?;
    let payload = &bytes[84..];
    if payload.len() != payload_len {
        return None;
    }
    if ContentHash::compute(payload).as_bytes() != stored_payload_sha {
        return None;
    }
    decode_payload(payload)
}

fn store_to_disk_in_dir(
    dir: &Path,
    key: &NativeProgramKey,
    program: &CompiledNativeProgram,
    exe_fingerprint: &ContentHash,
) {
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let key_hash = key.persistent_key_hash(exe_fingerprint);
    let final_path = cache_entry_path(dir, &key_hash);
    if final_path.is_file() {
        return;
    }
    let Some(payload) = encode_payload(program) else {
        return;
    };
    if (PERSISTENT_HEADER_LEN + payload.len()) as u64 > MAX_PERSISTED_FILE_BYTES {
        return;
    }
    let payload_sha = ContentHash::compute(&payload);
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let key_hex = key_hash.to_hex();
    let tmp_path = dir.join(format!(
        ".tmp-{}-{}-{seq}",
        &key_hex[..16],
        std::process::id()
    ));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let Ok(mut file) = open_opts.open(&tmp_path) else {
        return;
    };
    let write_ok = (|| -> std::io::Result<()> {
        file.write_all(PERSISTENT_FRAME_MAGIC)?;
        file.write_all(key_hash.as_bytes())?;
        file.write_all(payload_sha.as_bytes())?;
        file.write_all(&(payload.len() as u64).to_le_bytes())?;
        file.write_all(&payload)?;
        file.flush()?;
        Ok(())
    })()
    .is_ok();
    drop(file);
    if !write_ok || fs::rename(&tmp_path, &final_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
}

fn estimate_entry_bytes(program: &CompiledNativeProgram) -> u64 {
    let module = program.module.as_ref();
    // Preserve the existing guest-visible logical charge. The host cache also
    // accounts for metadata omitted by that charge and conservative BTree node
    // overhead; both byte and entry limits apply independently.
    let map_entries = module
        .function_lengths
        .len()
        .saturating_add(module.sloppy_functions.len())
        .saturating_add(module.function_sources.len());
    let metadata_bytes = (module.instruction_locations.capacity() as u64)
        .saturating_mul(std::mem::size_of::<Ir3InstructionLocation>() as u64)
        .saturating_add((map_entries as u64).saturating_mul(128))
        .saturating_add((program.cjs_scan_summary.export_names.len() as u64).saturating_mul(64));
    InterpreterCore::retained_module_program_bytes(module, "")
        .saturating_add(metadata_bytes)
        .saturating_add(InterpreterCore::estimate_label_bytes(&program.flow_ceiling))
        .saturating_add(
            program
                .static_bounded_ceiling
                .as_ref()
                .map(InterpreterCore::estimate_label_bytes)
                .unwrap_or(0),
        )
        .saturating_add(std::mem::size_of::<Entry>() as u64)
        .saturating_add(std::mem::size_of::<[usize; 2]>() as u64)
}

pub(super) fn get(key: &NativeProgramKey, allow_reuse: bool) -> Option<CompiledNativeProgram> {
    // Process-wide entries may themselves have come from disk. An offline
    // interpreter must not inherit them from a previous, unrelated run.
    if !allow_reuse {
        return None;
    }
    if let Some(hit) = PROGRAMS.lock().ok().and_then(|mut cache| cache.get(key)) {
        return Some(hit);
    }
    let exe_fingerprint = executable_build_fingerprint()?;
    let cache_dir = resolve_persistent_cache_dir()?;
    let loaded = load_from_disk_in_dir(&cache_dir, key, &exe_fingerprint)?;
    let bytes = estimate_entry_bytes(&loaded);
    if let Ok(mut cache) = PROGRAMS.lock() {
        cache.insert(key.clone(), loaded.clone(), bytes);
    }
    Some(loaded)
}

pub(super) fn insert(key: &NativeProgramKey, program: &CompiledNativeProgram, allow_reuse: bool) {
    if !allow_reuse {
        return;
    }
    let bytes = estimate_entry_bytes(program);
    if let Ok(mut cache) = PROGRAMS.lock() {
        cache.insert(key.clone(), program.clone(), bytes);
    }
    if let (Some(exe_fingerprint), Some(cache_dir)) = (
        executable_build_fingerprint(),
        resolve_persistent_cache_dir(),
    ) {
        store_to_disk_in_dir(&cache_dir, key, program, &exe_fingerprint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::lowering_pipeline::{AmbientAuthorityGrant, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
    use frankenengine_extension_host::host_io::HostIoExceptionProvenance;

    fn ir0(source: &str) -> Ir0Module {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "native-cache-test".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("fixture parses");
        Ir0Module::from_syntax_tree_with_source(tree, "native-cache-test", source)
    }

    fn context() -> LoweringContext {
        LoweringContext::new("trace-a", "decision-a", "policy-a")
    }

    fn key(source: &str) -> NativeProgramKey {
        NativeProgramKey::new(NativeBuiltinModule::Events, &ir0(source), &context(), false)
            .expect("key")
    }

    fn program() -> CompiledNativeProgram {
        CompiledNativeProgram {
            module: Arc::new(Ir3Module::new(
                ContentHash::compute(b"cache-probe"),
                "probe",
            )),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: None,
            cjs_scan_summary: CjsExportScanSummary::default(),
        }
    }

    #[test]
    fn key_separates_every_semantic_context_option_and_factory() {
        let syntax = ir0("let x = 1; x + 2;");
        let original = context();
        let expected =
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &original, false).unwrap();
        let mut other_ids = original.clone();
        other_ids.trace_id = "other trace".into();
        other_ids.decision_id = "other decision".into();
        other_ids.policy_id = "other policy".into();
        assert_eq!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &other_ids, false),
            Some(expected.clone()),
        );
        let variants = [
            original
                .clone()
                .with_ambient_authority_grant(AmbientAuthorityGrant::TrustedProcessShape),
            original
                .clone()
                .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal),
            original
                .clone()
                .with_authenticated_commonjs_runtime_bindings(),
            original.clone().with_script_realm_lexicals(),
            original.clone().with_preserved_runtime_module_loads(),
            original.clone().with_preserved_runtime_esm_core_imports(),
            original.clone().with_forbid_dynamic_codegen(true),
            original
                .clone()
                .with_typed_hostcall_annotations(Some(Vec::new())),
        ];
        for variant in variants {
            assert_ne!(
                NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &variant, false),
                Some(expected.clone()),
            );
        }
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Fs, &syntax, &original, false),
            Some(expected.clone()),
        );
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &original, true),
            Some(expected.clone()),
        );
        let mut strict = syntax.clone();
        strict.script_strict = Some(true);
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &strict, &original, false),
            Some(expected.clone()),
        );
        let mut renamed = syntax;
        renamed.header.source_label = "other-owner".into();
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &renamed, &original, false),
            Some(expected),
        );
    }

    #[test]
    fn authenticated_factory_key_separates_factory_label_goal_strictness_and_context() {
        let ctx = context();
        let base = NativeProgramKey::for_authenticated_factory(
            NativeBuiltinModule::Fs,
            "node:fs",
            true,
            false,
            &ctx,
            false,
        )
        .expect("base key");
        let mut diff_ids = ctx.clone();
        diff_ids.trace_id = "other-trace".into();
        diff_ids.decision_id = "other-decision".into();
        diff_ids.policy_id = "other-policy".into();
        assert_eq!(
            NativeProgramKey::for_authenticated_factory(
                NativeBuiltinModule::Fs,
                "node:fs",
                true,
                false,
                &diff_ids,
                false,
            ),
            Some(base.clone())
        );
        assert_ne!(
            NativeProgramKey::for_authenticated_factory(
                NativeBuiltinModule::Events,
                "node:fs",
                true,
                false,
                &ctx,
                false,
            ),
            Some(base.clone())
        );
        assert_ne!(
            NativeProgramKey::for_authenticated_factory(
                NativeBuiltinModule::Fs,
                "fs",
                true,
                false,
                &ctx,
                false,
            ),
            Some(base.clone())
        );
        assert_ne!(
            NativeProgramKey::for_authenticated_factory(
                NativeBuiltinModule::Fs,
                "node:fs",
                false,
                false,
                &ctx,
                false,
            ),
            Some(base.clone())
        );
        assert_ne!(
            NativeProgramKey::for_authenticated_factory(
                NativeBuiltinModule::Fs,
                "node:fs",
                true,
                true,
                &ctx,
                false,
            ),
            Some(base.clone())
        );
        assert_ne!(
            NativeProgramKey::for_authenticated_factory(
                NativeBuiltinModule::Fs,
                "node:fs",
                true,
                false,
                &ctx,
                true,
            ),
            Some(base)
        );
    }

    #[test]
    fn packed_ops_preserve_field_order_exact_bits_and_uncommon_operands() {
        let mut compiled = program();
        let module = Arc::make_mut(&mut compiled.module);
        module.instructions = vec![
            Ir3Instruction::LoadBool {
                dst: 7,
                value: true,
            },
            Ir3Instruction::LoadBigInt {
                dst: 8,
                value: "-19999999999999999999".into(),
            },
            Ir3Instruction::LoadFloat {
                dst: 9,
                bits: (-0.0f64).to_bits(),
            },
            Ir3Instruction::LoadFloat {
                dst: 10,
                bits: 0x7ff8_0000_0000_0342,
            },
            Ir3Instruction::CallMethod {
                receiver: 31,
                callee: 5,
                args: RegRange {
                    start: 17,
                    count: 2,
                },
                dst: 19,
            },
            Ir3Instruction::LoadInt {
                dst: u32::MAX,
                value: i64::MIN,
            },
            Ir3Instruction::BeginTry {
                catch_target: 11,
                finally_target: Some(12),
            },
            Ir3Instruction::JumpIfNot { cond: 9, target: 8 },
            Ir3Instruction::ReturnUndefined,
        ];
        let payload = encode_payload(&compiled).unwrap();
        // Little-endian LoadBool, the metadata marker, then LoadFloat.
        assert_eq!(&payload[4..12], &[17, 7, 0, 0, 0, 1, 0, 42]);
        let decoded = decode_payload(&payload).unwrap();
        assert_eq!(decoded.module.instructions, compiled.module.instructions);
        assert_eq!(
            decoded.module.content_hash(),
            compiled.module.content_hash()
        );

        for offset in 0..payload.len() {
            assert!(decode_payload(&payload[..offset]).is_none(), "{offset}");
        }
        for (index, invalid) in [(4, 255), (9, 2), (10, 18)] {
            let mut corrupted = payload.clone();
            corrupted[index] = invalid;
            assert!(decode_payload(&corrupted).is_none());
        }
    }

    #[test]
    fn packed_metadata_preserves_distinct_source_owners_ranges_and_memory_admission() {
        let mut compiled = program();
        let module = Arc::make_mut(&mut compiled.module);
        module.instructions.reserve_exact(53);
        module.instructions.push(Ir3Instruction::Halt);
        module.constant_pool.reserve_exact(29);
        module.constant_pool.push(JsString::from("text"));
        module.required_capabilities.reserve_exact(11);
        module.function_table.reserve_exact(17);
        let text = "π outer() { function inner() {} }";
        let owner: Arc<str> = Arc::from(text);
        let inner = text.find("function").unwrap();
        module.function_sources.insert(
            1,
            FunctionSourceText::new(owner.clone(), 0, text.len()).unwrap(),
        );
        module.function_sources.insert(
            2,
            FunctionSourceText::new(owner, inner, text.len() - 2).unwrap(),
        );
        module
            .function_sources
            .insert(3, FunctionSourceText::from(text));
        let expected = InterpreterCore::retained_module_program_bytes(module, "node:fs");
        let payload = encode_payload(&compiled).unwrap();
        let decoded = decode_payload(&payload).unwrap();
        let sources = &decoded.module.function_sources;
        assert_eq!(sources[&2].as_str(), "function inner() {}");
        assert!(sources[&1].shares_backing(&sources[&2]));
        assert!(!sources[&1].shares_backing(&sources[&3]));
        assert_eq!(
            InterpreterCore::retained_module_program_bytes(&decoded.module, "node:fs"),
            expected
        );
        assert_eq!(decoded.module, compiled.module);
        assert_eq!(encode_payload(&decoded).unwrap(), payload);

        let len = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
        let (prefix, metadata) = payload.split_at(4 + len);
        let rejects = |change: fn(&mut PersistedNativeProgramPayload)| {
            let mut fields = serde_json::from_slice(metadata).unwrap();
            change(&mut fields);
            let mut bytes = prefix.to_vec();
            serde_json::to_writer(&mut bytes, &fields).unwrap();
            assert!(decode_payload(&bytes).is_none());
        };
        rejects(|fields| fields.capacities[0] = u32::MAX);
        rejects(|fields| fields.capacities[1] = 0);
        rejects(|fields| fields.instruction_count = 0);
        rejects(|fields| fields.instruction_count = u32::MAX);
        rejects(|fields| fields.retained_bytes += 1);
        rejects(|fields| fields.source_ranges[0][1] = 2);
        rejects(|fields| fields.source_ranges[0][2] = 1);
        rejects(|fields| fields.source_ranges[1][0] = 1);
        rejects(|fields| fields.source_ranges[2][3] = u32::MAX);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_cache_requires_a_single_private_regular_file() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let alternate = tempfile::tempdir().unwrap();
        let key = key("let value = 42;");
        let exe = ContentHash::compute(b"image");
        store_to_disk_in_dir(dir.path(), &key, &program(), &exe);
        let hash = key.persistent_key_hash(&exe);
        let path = cache_entry_path(dir.path(), &hash);
        let target = cache_entry_path(alternate.path(), &hash);
        assert!(load_from_disk_in_dir(dir.path(), &key, &exe).is_some());
        symlink(&path, &target).unwrap();
        assert!(load_from_disk_in_dir(alternate.path(), &key, &exe).is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_from_disk_in_dir(dir.path(), &key, &exe).is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, dir.path().join("link")).unwrap();
        assert!(load_from_disk_in_dir(dir.path(), &key, &exe).is_none());
    }

    #[test]
    fn packed_native_factories_keep_charges_and_source_locations_on_disk_and_in_memory() {
        let unknown = context()
            .with_authenticated_commonjs_runtime_bindings()
            .with_preserved_runtime_module_loads();
        let context = unknown
            .clone()
            .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal);
        let dir = tempfile::tempdir().unwrap();
        let fingerprint = executable_build_fingerprint().expect("test executable");
        let mut memory = NativeProgramCache::new();
        for (native, label) in [
            (NativeBuiltinModule::Fs, "\0franken-engine/native-fs"),
            (
                NativeBuiltinModule::Stream,
                "\0franken-engine/native-stream",
            ),
        ] {
            let tree = crate::lowering_pipeline::native_runtime_module_tree(native).unwrap();
            let mut input = Ir0Module::from_syntax_tree(tree, label);
            input.script_strict = Some(false);
            // The file factory can run under the sandboxed provider's
            // exception contract. The unknown-provider lowering must
            // still fail closed and cannot reuse that cache entry.
            if native == NativeBuiltinModule::Fs {
                assert!(matches!(
                    lower_ir0_to_ir3(&input, &unknown),
                    Err(crate::lowering_pipeline::LoweringPipelineError::UnauthorizedFlow { .. })
                ));
            }
            let lowered = lower_ir0_to_ir3(&input, &context).unwrap();
            let flow_ceiling = crate::lowering_pipeline::lowered_unit_flow_label_ceiling(
                &lowered.ir2,
                context.host_io_exception_provenance,
            );
            let compiled = CompiledNativeProgram {
                module: Arc::new(lowered.ir3),
                flow_ceiling,
                static_bounded_ceiling: None,
                cjs_scan_summary: CjsExportScanSummary::default(),
            };
            let key = NativeProgramKey::for_authenticated_factory(
                native, label, true, false, &context, false,
            )
            .unwrap();
            let original = &compiled.module;
            assert!(!original.function_sources.is_empty());
            let charge = InterpreterCore::retained_module_program_bytes(original, label);
            store_to_disk_in_dir(dir.path(), &key, &compiled, &fingerprint);
            let disk = load_from_disk_in_dir(dir.path(), &key, &fingerprint)
                .unwrap_or_else(|| panic!("disk miss for {native:?}"));
            memory.insert(key.clone(), disk.clone(), estimate_entry_bytes(&disk));
            let hit = memory.get(&key).expect("in-memory hit");
            let other = NativeProgramKey::for_authenticated_factory(
                native, label, true, false, &unknown, false,
            )
            .unwrap();
            assert!(memory.get(&other).is_none());
            assert!(load_from_disk_in_dir(dir.path(), &other, &fingerprint).is_none());
            assert!(Arc::ptr_eq(&hit.module, &disk.module));
            assert_eq!(hit.flow_ceiling, compiled.flow_ceiling);
            assert_eq!(&hit.module, original);
            assert_eq!(hit.module.content_hash(), original.content_hash());
            assert_eq!(hit.module.function_sources, original.function_sources);
            assert_eq!(
                hit.module.instruction_locations,
                original.instruction_locations
            );
            assert_eq!(
                InterpreterCore::retained_module_program_bytes(&hit.module, label),
                charge
            );
        }
    }

    #[test]
    fn persistent_disk_cache_roundtrips_bit_identical_and_rejects_tampering() {
        let dir = tempfile::tempdir().expect("temp cache dir");
        let syntax = ir0("function add(x) { return x + 2; } add(40);");
        let lowered = lower_ir0_to_ir3(&syntax, &context()).expect("lower");
        // Share the actual lowering, as the runtime does. Cloning the
        // inner IR would discard spare vector capacity before encoding.
        let original = Arc::new(lowered.ir3);
        let compiled = CompiledNativeProgram {
            module: Arc::clone(&original),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: Some(Label::Public),
            cjs_scan_summary: CjsExportScanSummary {
                work_charges: 3,
                peak_temp_bytes: 512,
                export_names: vec![JsString::from("readFileSync"), JsString::from("promises")],
            },
        };
        let key = NativeProgramKey::for_authenticated_factory(
            NativeBuiltinModule::Fs,
            "node:fs",
            true,
            false,
            &context(),
            false,
        )
        .expect("key");
        let exe_fp = ContentHash::compute(b"test-exe-v1");
        let other_exe_fp = ContentHash::compute(b"test-exe-v2");

        store_to_disk_in_dir(dir.path(), &key, &compiled, &exe_fp);

        // Exact roundtrip reproduces module, content hash, instruction locations,
        // flow ceilings, and CommonJS scan summary.
        let reloaded =
            load_from_disk_in_dir(dir.path(), &key, &exe_fp).expect("persisted entry must load");
        assert_eq!(reloaded.module.as_ref(), original.as_ref());
        assert_eq!(reloaded.module.content_hash(), original.content_hash());
        assert_eq!(
            InterpreterCore::retained_module_program_bytes(&reloaded.module, "node:fs"),
            InterpreterCore::retained_module_program_bytes(&original, "node:fs"),
        );
        assert_eq!(
            reloaded.module.instruction_locations,
            original.instruction_locations
        );
        assert_eq!(reloaded.flow_ceiling, Label::Internal);
        assert_eq!(reloaded.static_bounded_ceiling, Some(Label::Public));
        assert_eq!(reloaded.cjs_scan_summary, compiled.cjs_scan_summary);

        // Different executable build fingerprint misses cleanly (no stale IR3 reuse).
        assert!(load_from_disk_in_dir(dir.path(), &key, &other_exe_fp).is_none());

        // Flip 1 bit in payload -> fail-closed None (SHA-256 mismatch).
        let key_hash = key.persistent_key_hash(&exe_fp);
        let entry_path = cache_entry_path(dir.path(), &key_hash);
        let original_bytes = fs::read(&entry_path).expect("read cached entry");
        let mut tampered = original_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&entry_path, &tampered).expect("write tampered entry");
        assert!(
            load_from_disk_in_dir(dir.path(), &key, &exe_fp).is_none(),
            "1-bit payload tamper must fail closed"
        );

        // Truncated file -> fail-closed None.
        fs::write(&entry_path, &original_bytes[..PERSISTENT_HEADER_LEN + 4])
            .expect("write truncated entry");
        assert!(
            load_from_disk_in_dir(dir.path(), &key, &exe_fp).is_none(),
            "truncated cache file must fail closed"
        );

        // Corrupted key hash in header -> fail-closed None.
        let mut bad_key = original_bytes;
        bad_key[12] ^= 0xFF;
        fs::write(&entry_path, &bad_key).expect("write bad-key entry");
        assert!(
            load_from_disk_in_dir(dir.path(), &key, &exe_fp).is_none(),
            "mismatched header key_hash must fail closed"
        );
    }

    #[test]
    fn cached_code_matches_fresh_lowering_with_distinct_receipt_ids() {
        let syntax = ir0("function add(x) { return x + 2; } add(40);");
        let first = lower_ir0_to_ir3(&syntax, &context()).expect("first compile");
        let other = LoweringContext::new("trace-b", "decision-b", "policy-b");
        let fresh = lower_ir0_to_ir3(&syntax, &other).expect("fresh compile");
        assert_eq!(first.ir3, fresh.ir3);
        assert_eq!(first.ir3.content_hash(), fresh.ir3.content_hash());
        assert_eq!(
            first.ir3.instruction_locations,
            fresh.ir3.instruction_locations
        );
        assert_ne!(
            first.ir2_flow_proof_artifact.trace_id,
            fresh.ir2_flow_proof_artifact.trace_id
        );
        let compiled = CompiledNativeProgram {
            module: Arc::new(first.ir3),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: None,
            cjs_scan_summary: CjsExportScanSummary::default(),
        };
        let mut cache = NativeProgramCache::new();
        let key =
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &context(), false).unwrap();
        cache.insert(key.clone(), compiled.clone(), 1024);
        let hit = cache.get(&key).expect("cached program");
        assert!(Arc::ptr_eq(&hit.module, &compiled.module));
        assert_eq!(hit.module.as_ref(), &fresh.ir3);
        assert_eq!(hit.flow_ceiling, Label::Internal);
    }

    #[test]
    fn offline_replay_can_neither_consume_nor_publish_shared_programs() {
        let fresh_key = key("const disallowPublication = 11;");
        let existing_key = key("const disallowReuse = 17;");
        let compiled = program();
        insert(&fresh_key, &compiled, false);
        {
            let mut programs = PROGRAMS.lock().unwrap();
            assert!(programs.get(&fresh_key).is_none());
            programs.insert(existing_key.clone(), compiled.clone(), 1024);
        }
        assert!(get(&existing_key, false).is_none());
        let shared = get(&existing_key, true).expect("ordinary interpreter can still reuse code");
        assert!(Arc::ptr_eq(&compiled.module, &shared.module));
    }

    #[test]
    fn cache_enforces_lru_entry_and_byte_limits_without_mutating_live_code() {
        let mut cache = NativeProgramCache::new();
        let keys: Vec<_> = (0..=MAX_ENTRIES).map(|n| key(&format!("{n};"))).collect();
        let live = program();
        for entry in &keys[..MAX_ENTRIES] {
            cache.insert(entry.clone(), live.clone(), 100);
        }
        assert!(cache.get(&keys[0]).is_some());
        cache.insert(keys[MAX_ENTRIES].clone(), program(), 100);
        assert!(cache.get(&keys[0]).is_some());
        assert!(cache.get(&keys[1]).is_none());
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert_eq!(cache.bytes, 100 * MAX_ENTRIES as u64);
        assert_eq!(live.module.header.source_label, "probe");

        let mut cache = NativeProgramCache::new();
        cache.insert(keys[0].clone(), live.clone(), MAX_BYTES / 2 + 1);
        cache.insert(keys[1].clone(), program(), MAX_BYTES / 2 + 1);
        assert!(cache.get(&keys[0]).is_none());
        assert!(cache.get(&keys[1]).is_some());
        cache.insert(keys[2].clone(), program(), MAX_BYTES + 1);
        assert!(cache.get(&keys[2]).is_none());
        assert!(cache.get(&keys[1]).is_some());
        assert!(cache.bytes <= MAX_BYTES);
        assert_eq!(live.module.header.source_label, "probe");
    }
}
