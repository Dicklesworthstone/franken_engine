//! Bounded reuse of successfully lowered module programs.
//!
//! Only immutable code, its digest, static flow facts, pass witnesses and
//! deterministic CommonJS scan summaries cross launches. Live exports, closures,
//! module records, grants and lowering receipts never do. Admission,
//! import-flow checks, CommonJS export work/memory charges and the full
//! per-realm memory charge still run on every load. A miss, poisoned lock,
//! tampered/corrupt disk envelope, disabled cache, or oversized program falls
//! back cleanly to normal lowering. Delivered application dependencies
//! use the same packed codec but a separate, authenticated, bounded store.
//! They never enter the process-wide native factory cache.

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
use crate::ir_contract::{
    CapabilityTag, Ir3FunctionDesc, Ir3Instruction, Ir3InstructionLocation, IrSchemaVersion,
    RegRange,
};
use crate::js_string::JsString;
#[cfg(target_os = "linux")]
use crate::lowering_pipeline::{EntryLowering, StaticEntryEvidence};

const MAX_ENTRIES: usize = 32;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PERSISTED_FILE_BYTES: u64 = 32 * 1024 * 1024;
const PERSISTENT_FRAME_MAGIC: &[u8; 12] = b"FRKNCIR3\x03\x00\x00\x00";
const PERSISTENT_HEADER_LEN: usize = 12 + 32 + 32 + 8;
// Keep the v3 packed frame. Separate keys that require the final compiler
// digest in the private metadata, and a callee text beside each position,
// from entries written without them.
const PERSISTENT_CACHE_SCHEMA_VERSION: &str =
    "franken-engine.native-ir3-cache.v3.ir3-hash.callee-text";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// One host-installed capability. Keep both the descriptor and secret out
/// of serialized execution configuration, guest state, logs and replay.
#[cfg(target_os = "linux")]
pub(crate) struct PreparedModuleStore {
    directory: fs::File,
    secret: zeroize::Zeroizing<[u8; 32]>,
    image: [u64; 7],
    group_digest: ContentHash,
    group: OnceLock<Mutex<PreparedModuleGroup>>,
}

#[cfg(target_os = "linux")]
impl PreparedModuleStore {
    pub(crate) fn open(directory: &Path, secret: zeroize::Zeroizing<[u8; 32]>) -> Option<Self> {
        use hmac::Mac as _;
        use rustix::fs::{Mode, OFlags, open};
        use std::os::unix::fs::MetadataExt as _;

        let directory = fs::File::from(
            open(
                directory,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?,
        );
        // Scope to the running worker as well as the supervisor. Replacing
        // an installed binary cannot relabel code in an older process.
        let exe = fs::metadata("/proc/self/exe").ok()?;
        // The supervisor scopes this secret to the exact admitted graph.
        // Derive an opaque slot selector independent of both payload MACs.
        let mut group = hmac::Hmac::<sha2::Sha256>::new_from_slice(&*secret).ok()?;
        group.update(b"franken-engine.prepared-group.index.v1\0");
        let store = Self {
            directory,
            secret,
            group_digest: ContentHash::from_bytes(group.finalize().into_bytes().into()),
            group: OnceLock::new(),
            image: [
                exe.dev(),
                exe.ino(),
                exe.len(),
                exe.ctime() as u64,
                exe.ctime_nsec() as u64,
                exe.mtime() as u64,
                exe.mtime_nsec() as u64,
            ],
        };
        store.private_directory().then_some(store)
    }

    fn private_directory(&self) -> bool {
        use std::os::unix::fs::MetadataExt as _;

        self.directory.metadata().is_ok_and(|meta| {
            meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o7777 == 0o700
        })
    }

    pub(super) fn slot(
        self: &Arc<Self>,
        resolved: &str,
        source: &str,
        goal: crate::ast::ParseGoal,
        parser: &crate::parser::ParserOptions,
        context: &LoweringContext,
        bounded: bool,
    ) -> Option<PreparedModuleSlot> {
        // Never use an unverified resolver digest in place of the actual
        // prepared bytes, even for an authenticated group of modules.
        if !self.private_directory() {
            return None;
        }
        let inputs = serde_json::to_vec(&(
            "franken-engine.prepared-module.v1",
            self.image,
            IrSchemaVersion::CURRENT,
            resolved,
            ContentHash::compute(source.as_bytes()),
            goal,
            parser,
            NativeProgramKey::semantic_context_hash(context)?,
            bounded,
        ))
        .ok()?;
        Some(PreparedModuleSlot {
            store: Arc::clone(self),
            digest: ContentHash::compute(&inputs),
            grouped: source.len()
                < crate::module_resolver::ExecutionModuleResolver::MIN_PREPARED_SOURCE_BYTES,
        })
    }

    fn file(&self, individual: Option<ContentHash>) -> PreparedModuleFile<'_> {
        PreparedModuleFile {
            store: self,
            individual,
        }
    }

    /// Entry files always use the file parser. Bind those inputs here so
    /// syntax failures still precede provider queries on a cold launch.
    /// The authenticated record also binds the full lowering context,
    /// including the host's current exception provenance and typed calls.
    pub(crate) fn entry_slot(
        &self,
        resolved: &str,
        source_hash: &str,
        goal: crate::ast::ParseGoal,
        parser: &crate::parser::ParserOptions,
        commonjs: bool,
        policy_id: &str,
    ) -> Option<PreparedEntrySlot<'_>> {
        if !self.private_directory() {
            return None;
        }
        let inputs = serde_json::to_vec(&(
            "franken-engine.prepared-entry.v1",
            self.image,
            IrSchemaVersion::CURRENT,
            resolved,
            source_hash,
            goal,
            parser,
            commonjs,
            policy_id,
        ))
        .ok()?;
        Some(PreparedEntrySlot {
            store: self,
            digest: ContentHash::compute(&inputs),
        })
    }

    fn small_programs(&self) -> Option<std::sync::MutexGuard<'_, PreparedModuleGroup>> {
        self.group
            .get_or_init(|| {
                let group = self
                    .file(None)
                    .read_authenticated()
                    .and_then(PreparedModuleGroup::index)
                    .unwrap_or_default();
                Mutex::new(group)
            })
            .lock()
            .ok()
    }

    /// One advisory publication for the whole graph. Warm reads never
    /// rewrite a file and an unused group never opens one.
    pub(crate) fn publish_group(&self) {
        if let Some(group) = self.group.get()
            && let Ok(mut group) = group.lock()
            && group.dirty
            && self.file(None).publish(&group.bytes).is_some()
        {
            group.dirty = false;
        }
    }
}

/// One contiguous payload and a bounded index. Each member still has its
/// own compiler input digest and is decoded only on a live authorized load.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct PreparedModuleGroup {
    bytes: Vec<u8>,
    index: BTreeMap<ContentHash, std::ops::Range<usize>>,
    dirty: bool,
}

#[cfg(target_os = "linux")]
impl PreparedModuleGroup {
    const MAX_MEMBERS: usize = 256;
    const PREFIX: usize = 32 + 4;

    fn index(bytes: Vec<u8>) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > PreparedModuleFile::MAX_PAYLOAD {
            return None;
        }
        let mut index = BTreeMap::new();
        let mut cursor = 0;
        while cursor < bytes.len() {
            if index.len() >= Self::MAX_MEMBERS {
                return None;
            }
            let prefix = bytes[cursor..].get(..Self::PREFIX)?;
            let key = ContentHash::from_bytes(prefix[..32].try_into().ok()?);
            let size = u32::from_le_bytes(prefix[32..].try_into().ok()?) as usize;
            let start = cursor + Self::PREFIX;
            let end = start.checked_add(size)?;
            if size == 0 || end > bytes.len() || index.insert(key, start..end).is_some() {
                return None;
            }
            cursor = end;
        }
        Some(Self {
            bytes,
            index,
            dirty: false,
        })
    }

    fn insert(&mut self, digest: ContentHash, bytes: &[u8]) -> Option<()> {
        let start = self.bytes.len().checked_add(Self::PREFIX)?;
        let end = start.checked_add(bytes.len())?;
        if bytes.is_empty()
            || self.index.len() >= Self::MAX_MEMBERS
            || self.index.contains_key(&digest)
            || end > PreparedModuleFile::MAX_PAYLOAD
        {
            return None;
        }
        let length = u32::try_from(bytes.len()).ok()?.to_le_bytes();
        let additional = end - self.bytes.len();
        if self.bytes.capacity() > PreparedModuleFile::MAX_PAYLOAD / 2 {
            self.bytes.try_reserve_exact(additional).ok()?;
        } else {
            self.bytes.try_reserve(additional).ok()?;
        }
        self.bytes.extend_from_slice(digest.as_bytes());
        self.bytes.extend_from_slice(&length);
        self.bytes.extend_from_slice(bytes);
        self.index.insert(digest, start..end);
        self.dirty = true;
        Some(())
    }
}

/// Entry and dependencies share the same bounded, authenticated publication.
/// A separate key domain prevents an import from selecting entry code or
/// vice versa, including when a cycle imports the entry itself.
#[cfg(target_os = "linux")]
pub(crate) struct PreparedEntrySlot<'a> {
    store: &'a PreparedModuleStore,
    digest: ContentHash,
}

#[cfg(target_os = "linux")]
impl PreparedEntrySlot<'_> {
    pub(crate) fn has_candidate(&self) -> bool {
        self.store
            .small_programs()
            .is_some_and(|group| group.index.contains_key(&self.digest))
    }

    pub(crate) fn restore(
        &self,
        resolved: &str,
        context: &LoweringContext,
    ) -> Option<(EntryLowering, ContentHash, Label)> {
        if !self.store.private_directory() {
            return None;
        }
        let expected = NativeProgramKey::semantic_context_hash(context)?;
        let group = self.store.small_programs()?;
        let range = group.index.get(&self.digest)?;
        let (body, length) = group.bytes.get(range.clone())?.split_last_chunk::<4>()?;
        let (payload, trailer) = body.split_at_checked(u32::from_le_bytes(*length) as usize)?;
        let (bound, metadata) = trailer.split_first_chunk::<32>()?;
        if bound != expected.as_bytes() {
            return None;
        }
        let evidence: StaticEntryEvidence<'_> = serde_json::from_slice(metadata).ok()?;
        let program = decode_payload(payload)?;
        drop(group);
        if program.module.header.source_label != resolved
            || program.module.content_hash() != program.ir3_hash
            || program.static_bounded_ceiling.is_some()
            || program.cjs_scan_summary != CjsExportScanSummary::default()
        {
            return None;
        }
        let output = evidence.restore(program.module, program.ir3_hash, context)?;
        Some((output, program.ir3_hash, program.flow_ceiling))
    }

    pub(crate) fn stage(
        &self,
        entry: &EntryLowering,
        ir3_hash: ContentHash,
        ceiling: &Label,
        context: &LoweringContext,
    ) -> Option<()> {
        if !self.store.private_directory() || self.has_candidate() {
            return None;
        }
        let program = CompiledNativeProgram {
            module: Arc::clone(&entry.ir3),
            ir3_hash,
            flow_ceiling: ceiling.clone(),
            static_bounded_ceiling: None,
            cjs_scan_summary: CjsExportScanSummary::default(),
        };
        if estimate_entry_bytes(&program) > MAX_BYTES {
            return None;
        }
        let evidence = StaticEntryEvidence::capture(entry, context)?;
        // Append to the packed program in place. The group has no room
        // for even the fixed trailer if the code alone fills the slot.
        let mut bytes = encode_payload(&program)?;
        let length = bytes.len();
        if length > PreparedModuleFile::MAX_PAYLOAD - PreparedModuleGroup::PREFIX - 36 {
            return None;
        }
        bytes.extend_from_slice(NativeProgramKey::semantic_context_hash(context)?.as_bytes());
        serde_json::to_writer(&mut bytes, &evidence).ok()?;
        append_len(&mut bytes, length)?;
        self.store.small_programs()?.insert(self.digest, &bytes)
    }
}

#[cfg(target_os = "linux")]
pub(super) struct PreparedModuleSlot {
    store: Arc<PreparedModuleStore>,
    digest: ContentHash,
    grouped: bool,
}

#[cfg(target_os = "linux")]
impl PreparedModuleSlot {
    pub(super) fn load(&self, resolved: &str) -> Option<CompiledNativeProgram> {
        if !self.store.private_directory() {
            return None;
        }
        let program = if self.grouped {
            let group = self.store.small_programs()?;
            let range = group.index.get(&self.digest)?;
            decode_payload(group.bytes.get(range.clone())?)?
        } else {
            decode_payload(&self.store.file(Some(self.digest)).read_authenticated()?)?
        };
        (program.module.header.source_label == resolved
            && program.module.content_hash() == program.ir3_hash)
            .then_some(program)
    }

    pub(super) fn store(&self, program: &CompiledNativeProgram) -> Option<()> {
        if !self.store.private_directory() || estimate_entry_bytes(program) > MAX_BYTES {
            return None;
        }
        let bytes = encode_payload(program)?;
        if self.grouped {
            self.store.small_programs()?.insert(self.digest, &bytes)
        } else {
            self.store.file(Some(self.digest)).publish(&bytes)
        }
    }
}

/// Keep all sixteen 8 MiB slots shared across projects. In one graph,
/// individual modules use the fifteen slots outside its group. A concurrent
/// replacement from another graph costs only a cold compilation.
#[cfg(target_os = "linux")]
struct PreparedModuleFile<'a> {
    store: &'a PreparedModuleStore,
    individual: Option<ContentHash>,
}

#[cfg(target_os = "linux")]
impl PreparedModuleFile<'_> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    const HEADER: usize = 64;
    const MAX_PAYLOAD: usize = Self::LIMIT as usize - Self::HEADER;

    fn digest(&self) -> &ContentHash {
        self.individual.as_ref().unwrap_or(&self.store.group_digest)
    }

    fn path(&self) -> PathBuf {
        use std::os::fd::AsRawFd as _;

        let fd = self.store.directory.as_raw_fd();
        let group = self.store.group_digest.as_bytes()[0] % 16;
        let slot = self
            .individual
            .map_or(group, |digest| (group + 1 + digest.as_bytes()[0] % 15) % 16);
        PathBuf::from(format!("/proc/self/fd/{fd}/dependency-v1-{slot:02x}.ir3"))
    }

    fn private_file(meta: &fs::Metadata) -> bool {
        use std::os::unix::fs::MetadataExt as _;

        meta.is_file()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1
            && meta.len() <= Self::LIMIT
    }

    fn authenticate(&self, bytes: &[u8]) -> Option<hmac::Hmac<sha2::Sha256>> {
        use hmac::Mac as _;

        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&*self.store.secret).ok()?;
        if self.individual.is_some() {
            mac.update(b"franken-engine.prepared-module.payload.v1\0");
        } else {
            mac.update(b"franken-engine.prepared-group.payload.v1\0");
        }
        mac.update(self.digest().as_bytes());
        mac.update(bytes);
        Some(mac)
    }

    fn read_authenticated(&self) -> Option<Vec<u8>> {
        use hmac::Mac as _;
        use rustix::fs::{Mode, OFlags, open};

        let mut file = fs::File::from(
            open(
                self.path(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?,
        );
        let meta = file.metadata().ok()?;
        if !Self::private_file(&meta) || meta.len() <= Self::HEADER as u64 {
            return None;
        }
        let mut header = [0; Self::HEADER];
        file.read_exact(&mut header).ok()?;
        if &header[..32] != self.digest().as_bytes() {
            return None;
        }
        let mut bytes = vec![0; meta.len() as usize - Self::HEADER];
        file.read_exact(&mut bytes).ok()?;
        if file.read(&mut [0]).ok()? != 0 {
            return None;
        }
        // Authenticate before interpreting a single length, instruction
        // or flow label. A checksum supplied with the file cannot do this.
        self.authenticate(&bytes)?
            .verify_slice(&header[32..])
            .ok()?;
        Some(bytes)
    }

    fn publish(&self, bytes: &[u8]) -> Option<()> {
        use hmac::Mac as _;

        if !self.store.private_directory() || bytes.is_empty() || bytes.len() > Self::MAX_PAYLOAD {
            return None;
        }
        let path = self.path();
        match fs::symlink_metadata(&path) {
            Ok(meta) if Self::private_file(&meta) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
        let tag = self.authenticate(bytes)?.finalize().into_bytes();
        let mut staged = tempfile::NamedTempFile::new_in(path.parent()?).ok()?;
        staged.write_all(self.digest().as_bytes()).ok()?;
        staged.write_all(&tag).ok()?;
        staged.write_all(bytes).ok()?;
        staged.persist(&path).ok()?;
        Some(())
    }
}

/// Deterministic CommonJS export-scan work/memory/name summary captured during
/// initial native factory lowering so zero-parse cache hits reproduce exact
/// instruction ticks, peak temporary memory admission, and `cjs_export_names`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct CjsExportScanSummary {
    pub(super) work_charges: u64,
    pub(super) peak_temp_bytes: u64,
    pub(super) export_names: Vec<JsString>,
    pub(super) reexport_requests: Vec<JsString>,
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
    pub(super) ir3_hash: ContentHash,
    pub(super) flow_ceiling: Label,
    pub(super) static_bounded_ceiling: Option<Label>,
    pub(super) cjs_scan_summary: CjsExportScanSummary,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedNativeProgramPayload<U = Vec<Ir3Instruction>> {
    module: Ir3Module,
    ir3_hash: ContentHash,
    uncommon: U,
    instruction_count: u32,
    source_ranges: Vec<[u32; 4]>,
    // The logical charge includes unused Vec capacity as well as payloads.
    capacities: [u32; 5],
    retained_bytes: u64,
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

integer_operands!(u8, u16, u32, i64, u64);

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

impl CacheOperand for Option<u32> {
    fn append(self, bytes: &mut Vec<u8>) {
        self.is_some().append(bytes);
        if let Some(value) = self {
            value.append(bytes);
        }
    }

    fn read_from(bytes: &mut &[u8]) -> Option<Self> {
        if bool::read_from(bytes)? {
            Some(Some(u32::read_from(bytes)?))
        } else {
            Some(None)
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
        fn append_instruction(bytes: &mut Vec<u8>, op: &Ir3Instruction) -> Option<bool> {
            match op {
                $(Ir3Instruction::$kind { $($field),* } => {
                    bytes.push($tag);
                    $($field.append(bytes);)*
                    Some(true)
                },)+
                Ir3Instruction::HostCall { capability, args, dst } => {
                    bytes.push(63);
                    append_text(bytes, &capability.0)?;
                    args.append(bytes);
                    dst.append(bytes);
                    Some(true)
                }
                _ => {
                    bytes.push(0);
                    Some(false)
                }
            }
        }

        // Keep the cursor and the destination in one loop. Returning an
        // Option<Ir3Instruction> across a call boundary for each opcode
        // copied even the smallest variants through a full-width temporary.
        fn restore_instructions(
            bytes: &mut &[u8],
            count: usize,
            uncommon: Vec<Ir3Instruction>,
            instructions: &mut Vec<Ir3Instruction>,
        ) -> Option<()> {
            if !instructions.is_empty() || count > instructions.capacity() {
                return None;
            }
            let mut other = uncommon.into_iter();
            let mut stream = *bytes;
            for _ in 0..count {
                let op = match u8::read_from(&mut stream)? {
                    0 => other.next()?,
                    63 => Ir3Instruction::HostCall {
                        capability: CapabilityTag(read_text(&mut stream)?.to_owned()),
                        args: RegRange::read_from(&mut stream)?,
                        dst: u32::read_from(&mut stream)?,
                    },
                    $($tag => Ir3Instruction::$kind {
                        $($field: CacheOperand::read_from(&mut stream)?),*
                    },)+
                    _ => return None,
                };
                instructions.push(op);
            }
            if !other.as_slice().is_empty() {
                return None;
            }
            *bytes = stream;
            Some(())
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
    51 => BeginTry { catch_target, finally_target },
    52 => Inc { dst, src },
    53 => Dec { dst, src },
    54 => Construct { callee, args, dst },
    55 => EnterCatch { dst },
    56 => SpreadIntoObject { target, source },
    57 => UnaryNeg { dst, src },
    58 => AwaitValue { promise_reg },
    59 => EnterFinally {},
    60 => EndFinally {},
    61 => DefineMethod { obj, key, func },
    62 => Eq { dst, lhs, rhs },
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
                .join("native_ir3_v3"),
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
            .join("native_ir3_v3"),
    )
}

fn cache_entry_path(dir: &Path, key_hash: &ContentHash) -> PathBuf {
    dir.join(format!("{}.frkncir3", key_hash.to_hex()))
}

fn append_len(bytes: &mut Vec<u8>, len: usize) -> Option<()> {
    u32::try_from(len).ok()?.append(bytes);
    Some(())
}

fn append_text(bytes: &mut Vec<u8>, text: &str) -> Option<()> {
    append_len(bytes, text.len())?;
    bytes.extend_from_slice(text.as_bytes());
    Some(())
}

fn read_len(bytes: &mut &[u8]) -> Option<usize> {
    usize::try_from(u32::read_from(bytes)?).ok()
}

fn read_text<'a>(bytes: &mut &'a [u8]) -> Option<&'a str> {
    let length = read_len(bytes)?;
    let (text, rest) = bytes.split_at_checked(length)?;
    *bytes = rest;
    std::str::from_utf8(text).ok()
}

// v3 packs the instructions, constant pool, function descriptors, shared
// source owners and locations into one length-delimited section. Keep the
// remaining module metadata and the escape for uncommon opcodes in serde.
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
    // Typical fixed opcodes have two or three 32-bit operands. Size the first
    // allocation from the actual program, without copying its entire IR.
    let instruction_hint = original
        .instructions
        .len()
        .checked_mul(10)?
        .checked_add(4)?;
    let mut payload = Vec::with_capacity(instruction_hint);
    0_u32.append(&mut payload);
    let mut uncommon = Vec::new();
    for op in &original.instructions {
        if !append_instruction(&mut payload, op)? {
            uncommon.push(op);
        }
    }

    append_len(&mut payload, original.constant_pool.len())?;
    for constant in &original.constant_pool {
        // A lossy UTF-8 projection would change a lone surrogate into U+FFFD.
        if let Some(text) = constant.as_str() {
            true.append(&mut payload);
            append_text(&mut payload, text)?;
        } else {
            false.append(&mut payload);
            append_len(&mut payload, constant.utf16_len())?;
            for unit in constant.encode_utf16() {
                unit.append(&mut payload);
            }
        }
    }
    append_len(&mut payload, original.function_table.len())?;
    for function in &original.function_table {
        function.entry.append(&mut payload);
        function.arity.append(&mut payload);
        function.frame_size.append(&mut payload);
        function.name.is_some().append(&mut payload);
        if let Some(name) = &function.name {
            append_text(&mut payload, name)?;
        }
        function.is_generator.append(&mut payload);
        function.rest_param_index.append(&mut payload);
    }

    // Number owners by first occurrence in function-index order. The pointer
    // serves only as an identity check while the original Arcs are live. Two
    // different allocations with equal text must still be charged separately.
    let mut owners = BTreeMap::new();
    let mut source_owners = Vec::new();
    let mut source_ranges = Vec::with_capacity(original.function_sources.len());
    for (&index, source) in &original.function_sources {
        let (owner, range) = source.backing_range();
        let owner_id = *owners.entry(owner.as_ptr()).or_insert_with(|| {
            source_owners.push(owner);
            source_owners.len() - 1
        });
        source_ranges.push([
            index,
            owner_id.try_into().ok()?,
            range.start.try_into().ok()?,
            range.end.try_into().ok()?,
        ]);
    }
    let mut remaining = original
        .instruction_locations
        .len()
        .checked_mul(20)?
        .checked_add(8)?;
    for location in &original.instruction_locations {
        remaining = remaining.checked_add(location.callee.as_deref().map_or(0, str::len))?;
    }
    for owner in &source_owners {
        remaining = remaining.checked_add(4)?.checked_add(owner.len())?;
    }
    if u64::try_from(payload.len().checked_add(remaining)?).ok()? > MAX_PERSISTED_FILE_BYTES {
        return None;
    }
    payload.try_reserve(remaining).ok()?;
    append_len(&mut payload, source_owners.len())?;
    for owner in source_owners {
        append_text(&mut payload, owner)?;
    }
    append_len(&mut payload, original.instruction_locations.len())?;
    for location in &original.instruction_locations {
        location.instruction_start.append(&mut payload);
        location.instruction_end.append(&mut payload);
        location.line.append(&mut payload);
        location.column.append(&mut payload);
        append_text(&mut payload, location.callee.as_deref().unwrap_or_default())?;
    }
    let stream_len = u32::try_from(payload.len() - 4).ok()?;
    payload[..4].copy_from_slice(&stream_len.to_le_bytes());
    let metadata = PersistedNativeProgramPayload {
        ir3_hash: program.ir3_hash,
        module: Ir3Module {
            header: original.header.clone(),
            instructions: Vec::new(),
            constant_pool: Vec::new(),
            function_table: Vec::new(),
            required_capabilities: original.required_capabilities.clone(),
            specialization: original.specialization.clone(),
            function_lengths: original.function_lengths.clone(),
            function_sources: BTreeMap::new(),
            sloppy_functions: original.sloppy_functions.clone(),
            instruction_locations: Vec::new(),
        },
        uncommon,
        instruction_count: original.instructions.len().try_into().ok()?,
        source_ranges,
        capacities,
        retained_bytes,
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

fn read_constant(bytes: &mut &[u8]) -> Option<JsString> {
    if bool::read_from(bytes)? {
        return Some(JsString::from(read_text(bytes)?));
    }
    let len = read_len(bytes)?;
    let (encoded, rest) = bytes.split_at_checked(len.checked_mul(2)?)?;
    *bytes = rest;
    let units: Vec<_> = encoded
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let value = JsString::from_code_units(&units);
    // Well-formed strings have exactly one representation, the UTF-8 tag.
    (!value.is_well_formed()).then_some(value)
}

fn read_function(bytes: &mut &[u8]) -> Option<Ir3FunctionDesc> {
    Some(Ir3FunctionDesc {
        entry: u32::read_from(bytes)?,
        arity: u32::read_from(bytes)?,
        frame_size: u32::read_from(bytes)?,
        name: if bool::read_from(bytes)? {
            Some(read_text(bytes)?.to_owned())
        } else {
            None
        },
        is_generator: bool::read_from(bytes)?,
        rest_param_index: CacheOperand::read_from(bytes)?,
    })
}

fn restore_sources(module: &mut Ir3Module, bytes: &mut &[u8], ranges: Vec<[u32; 4]>) -> Option<()> {
    let count = read_len(bytes)?;
    if count > ranges.len() || count > bytes.len() / 4 {
        return None;
    }
    let mut owners: Vec<Arc<str>> = Vec::new();
    owners.try_reserve_exact(count).ok()?;
    for _ in 0..count {
        owners.push(Arc::from(read_text(bytes)?));
    }
    let mut next_owner = 0;
    let mut previous = None;
    for [index, owner, start, end] in ranges {
        let owner = usize::try_from(owner).ok()?;
        if owner > next_owner || previous.is_some_and(|last| index <= last) {
            return None;
        }
        let source = FunctionSourceText::new(
            owners.get(owner)?.clone(),
            usize::try_from(start).ok()?,
            usize::try_from(end).ok()?,
        )?;
        module.function_sources.insert(index, source);
        previous = Some(index);
        next_owner += usize::from(owner == next_owner);
    }
    (next_owner == count).then_some(())
}

fn restore_locations(module: &mut Ir3Module, bytes: &mut &[u8]) -> Option<()> {
    let count = read_len(bytes)?;
    if count > module.instructions.len() || count.checked_mul(20)? > bytes.len() {
        return None;
    }
    module.instruction_locations.try_reserve_exact(count).ok()?;
    let mut previous_end = 0;
    for _ in 0..count {
        let instruction_start = u32::read_from(bytes)?;
        let instruction_end = u32::read_from(bytes)?;
        let line = u32::read_from(bytes)?;
        let column = u32::read_from(bytes)?;
        let callee = Some(read_text(bytes)?)
            .filter(|text| !text.is_empty())
            .map(Arc::from);
        if instruction_start < previous_end
            || instruction_start >= instruction_end
            || usize::try_from(instruction_end).ok()? > module.instructions.len()
            || line == 0
            || column == 0
        {
            return None;
        }
        module.instruction_locations.push(Ir3InstructionLocation {
            instruction_start,
            instruction_end,
            line,
            column,
            callee,
        });
        previous_end = instruction_end;
    }
    bytes.is_empty().then_some(())
}

fn decode_payload(mut payload: &[u8]) -> Option<CompiledNativeProgram> {
    let stream_len = read_len(&mut payload)?;
    let (mut stream, metadata) = payload.split_at_checked(stream_len)?;
    let persisted: PersistedNativeProgramPayload = serde_json::from_slice(metadata).ok()?;
    let mut module = persisted.module;
    let count = usize::try_from(persisted.instruction_count).ok()?;
    if module.header.schema_version != IrSchemaVersion::CURRENT
        || !module.instructions.is_empty()
        || !module.function_sources.is_empty()
        || !module.constant_pool.is_empty()
        || !module.function_table.is_empty()
        || persisted.retained_bytes > MAX_BYTES
        || persisted.instruction_count > persisted.capacities[0]
        || count > stream.len()
        || persisted.uncommon.len() > count
    {
        return None;
    }
    let [ops, strings, functions, caps, proofs] = persisted.capacities;
    let mut available = persisted.retained_bytes;
    restore_capacity(&mut module.instructions, ops, &mut available)?;
    restore_capacity(&mut module.constant_pool, strings, &mut available)?;
    restore_capacity(&mut module.function_table, functions, &mut available)?;
    restore_capacity(&mut module.required_capabilities, caps, &mut available)?;
    if let Some(linkage) = &mut module.specialization {
        restore_capacity(&mut linkage.proof_input_ids, proofs, &mut available)?;
    } else if proofs != 0 {
        return None;
    }
    restore_instructions(
        &mut stream,
        count,
        persisted.uncommon,
        &mut module.instructions,
    )?;
    let constants = read_len(&mut stream)?;
    if constants > module.constant_pool.capacity() {
        return None;
    }
    for _ in 0..constants {
        module.constant_pool.push(read_constant(&mut stream)?);
    }
    let functions = read_len(&mut stream)?;
    if functions > module.function_table.capacity() {
        return None;
    }
    for _ in 0..functions {
        module.function_table.push(read_function(&mut stream)?);
    }
    restore_sources(&mut module, &mut stream, persisted.source_ranges)?;
    restore_locations(&mut module, &mut stream)?;
    if InterpreterCore::retained_module_program_bytes(&module, "") != persisted.retained_bytes {
        return None;
    }
    Some(CompiledNativeProgram {
        module: Arc::new(module),
        ir3_hash: persisted.ir3_hash,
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
        .saturating_add(
            module
                .instruction_locations
                .iter()
                .filter_map(|location| location.callee.as_deref())
                .map(|text| (std::mem::size_of::<[usize; 2]>() + text.len()) as u64)
                .sum::<u64>(),
        )
        .saturating_add((map_entries as u64).saturating_mul(128))
        .saturating_add((program.cjs_scan_summary.export_names.len() as u64).saturating_mul(64))
        .saturating_add(
            (program.cjs_scan_summary.reexport_requests.len() as u64).saturating_mul(64),
        );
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
        let module = Ir3Module::new(ContentHash::compute(b"cache-probe"), "probe");
        CompiledNativeProgram {
            ir3_hash: module.content_hash(),
            module: Arc::new(module),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: None,
            cjs_scan_summary: CjsExportScanSummary::default(),
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn prepared_entry_matches_fresh_lowering_and_binds_the_compiler_inputs() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let open =
            || PreparedModuleStore::open(dir.path(), zeroize::Zeroizing::new([54; 32])).unwrap();
        let label = "captured:decoder";
        let source = include_str!("../lowering_pipeline/string_decoder_module.js");
        let source_hash = format!(
            "sha256:{}",
            ContentHash::compute(source.as_bytes()).to_hex()
        );
        let parser = ParserOptions::default();
        let policy_id = "policy-decoder";
        for (goal, commonjs) in [(ParseGoal::Script, true), (ParseGoal::Module, false)] {
            let context = |trace, decision| {
                let context = LoweringContext::new(trace, decision, policy_id)
                    .with_preserved_runtime_module_loads();
                if commonjs {
                    context.with_authenticated_commonjs_runtime_bindings()
                } else {
                    context
                }
            };
            let first = context("trace-private-first", "decision-private-first");
            let next = context("trace-private-second", "decision-private-second");
            let lower = |ctx: &LoweringContext| {
                let tree = CanonicalEs2020Parser
                    .parse_module_file_with_options(
                        ParserSource {
                            label: label.into(),
                            text: source.into(),
                        },
                        goal,
                        &parser,
                    )
                    .unwrap();
                let mut ir0 = Ir0Module::from_module_file(tree, label);
                ir0.script_strict = Some(goal == ParseGoal::Module);
                lower_ir0_to_ir3(&ir0, ctx).unwrap()
            };
            let writer = open();
            let slot = writer
                .entry_slot(label, &source_hash, goal, &parser, commonjs, policy_id)
                .unwrap();
            assert!(!slot.has_candidate());
            let output = lower(&first);
            let ceiling = crate::lowering_pipeline::lowered_unit_flow_label_ceiling(
                &output.ir2,
                first.host_io_exception_provenance,
            );
            let hash = output.ir3.content_hash();
            let lowered = EntryLowering::from(output);
            slot.stage(&lowered, hash, &ceiling, &first).unwrap();
            writer.publish_group();
            let path = writer.file(None).path();
            let frame = fs::read(&path).unwrap();
            for id in [&first.trace_id, &first.decision_id, &first.policy_id] {
                assert!(
                    !frame
                        .windows(id.len())
                        .any(|window| window == id.as_bytes())
                );
            }
            let reader = open();
            let slot = reader
                .entry_slot(label, &source_hash, goal, &parser, commonjs, policy_id)
                .unwrap();
            let (restored, actual_hash, actual_ceiling) = slot.restore(label, &next).unwrap();
            let fresh = lower(&next);
            assert_eq!(restored.ir3.as_ref(), &fresh.ir3);
            assert_eq!(actual_hash, fresh.ir3.content_hash());
            assert_eq!(actual_ceiling, ceiling);
            assert_eq!(restored.witnesses, fresh.witnesses);
            assert_eq!(restored.events, fresh.events);
            assert!(restored.ir2_flow_proof_artifact.has_valid_id());
            assert_ne!(
                lowered.ir2_flow_proof_artifact.artifact_id,
                restored.ir2_flow_proof_artifact.artifact_id
            );
            assert_eq!(
                restored.ir2_flow_proof_artifact,
                fresh.ir2_flow_proof_artifact
            );
            // Compare the restored entry with both paths into a fresh
            // worker. The unprepared lowering still owns temporary capacity.
            let owned = fresh.ir3.clone();
            let fresh = EntryLowering::from(fresh);
            assert_eq!(
                InterpreterCore::retained_module_program_bytes(&restored.ir3, label),
                InterpreterCore::retained_module_program_bytes(&fresh.ir3, label)
            );
            assert_eq!(
                InterpreterCore::retained_module_program_bytes(&restored.ir3, label),
                InterpreterCore::retained_module_program_bytes(&owned, label)
            );

            let mut tight = parser.clone();
            tight.budget.max_token_count = 64;
            for changed in [
                reader.entry_slot(label, "other", goal, &parser, commonjs, policy_id),
                reader.entry_slot("other", &source_hash, goal, &parser, commonjs, policy_id),
                reader.entry_slot(label, &source_hash, goal, &tight, commonjs, policy_id),
                reader.entry_slot(label, &source_hash, goal, &parser, !commonjs, policy_id),
                reader.entry_slot(label, &source_hash, goal, &parser, commonjs, "other"),
            ] {
                assert!(!changed.unwrap().has_candidate());
            }
            for changed in [
                next.clone()
                    .with_typed_hostcall_annotations(Some(Vec::new())),
                next.clone()
                    .with_ambient_authority_grant(AmbientAuthorityGrant::TrustedProcessShape),
                next.clone()
                    .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal),
            ] {
                assert!(slot.restore(label, &changed).is_none());
            }
            let mut corrupt = frame;
            *corrupt.last_mut().unwrap() ^= 1;
            fs::write(&path, corrupt).unwrap();
            let rejected = open();
            assert!(
                !rejected
                    .entry_slot(label, &source_hash, goal, &parser, commonjs, policy_id)
                    .unwrap()
                    .has_candidate()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn prepared_dependency_group_obeys_member_and_byte_limits_and_rejects_bad_frames() {
        let mut group = PreparedModuleGroup::default();
        let key = ContentHash::compute(b"first");
        assert!(group.insert(key, &[]).is_none());
        group.insert(key, b"body").unwrap();
        assert!(group.insert(key, b"replacement").is_none());
        let one = group.bytes.clone();
        for end in 0..one.len() {
            assert!(PreparedModuleGroup::index(one[..end].to_vec()).is_none());
        }
        for size in [0_u32, 3, 5, u32::MAX] {
            let mut bad = one.clone();
            bad[32..36].copy_from_slice(&size.to_le_bytes());
            assert!(PreparedModuleGroup::index(bad).is_none());
        }
        assert!(PreparedModuleGroup::index([&one[..], &one].concat()).is_none());
        for i in 1..PreparedModuleGroup::MAX_MEMBERS {
            group
                .insert(ContentHash::compute(&i.to_le_bytes()), b"value")
                .unwrap();
        }
        let next = ContentHash::compute(b"overflow");
        assert!(group.insert(next, b"one too many").is_none());
        let mut full = PreparedModuleGroup::index(group.bytes).unwrap();
        assert_eq!(&full.bytes[full.index[&key].clone()], b"body");
        assert!(!full.dirty);
        full.bytes.extend_from_slice(next.as_bytes());
        full.bytes.extend_from_slice(&1_u32.to_le_bytes());
        full.bytes.push(0);
        assert!(PreparedModuleGroup::index(full.bytes).is_none());

        let mut exact = PreparedModuleGroup::default();
        let limit = PreparedModuleFile::MAX_PAYLOAD - PreparedModuleGroup::PREFIX;
        let payload = vec![1; limit + 1];
        assert!(exact.insert(key, &payload).is_none());
        exact.insert(key, &payload[..limit]).unwrap();
        assert_eq!(exact.bytes.len(), PreparedModuleFile::MAX_PAYLOAD);
        assert!(exact.insert(next, b"x").is_none());
        assert!(PreparedModuleGroup::index(exact.bytes).is_some());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn prepared_dependency_group_loads_only_authenticated_exact_programs() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let open = |key| {
            Arc::new(
                PreparedModuleStore::open(dir.path(), zeroize::Zeroizing::new([key; 32])).unwrap(),
            )
        };
        let writer = open(43);
        let parser = ParserOptions::default();
        let ctx = context();
        let label = "native-cache-test";
        let slot = |store: &Arc<PreparedModuleStore>, source: &str| {
            store
                .slot(label, source, ParseGoal::Script, &parser, &ctx, false)
                .unwrap()
        };
        let path = writer.file(None).path();
        let mut originals = Vec::new();
        for source in [
            include_str!("../lowering_pipeline/async_hooks_module.js"),
            include_str!("../lowering_pipeline/string_decoder_module.js"),
        ] {
            let handle = slot(&writer, source);
            assert!(handle.grouped);
            assert!(handle.load(label).is_none());
            let lowered = lower_ir0_to_ir3(&ir0(source), &ctx).unwrap();
            let program = CompiledNativeProgram {
                ir3_hash: lowered.ir3.content_hash(),
                module: Arc::new(lowered.ir3),
                flow_ceiling: crate::lowering_pipeline::lowered_unit_flow_label_ceiling(
                    &lowered.ir2,
                    ctx.host_io_exception_provenance,
                ),
                static_bounded_ceiling: None,
                cjs_scan_summary: CjsExportScanSummary::default(),
            };
            handle.store(&program).unwrap();
            originals.push((source, program));
        }
        assert!(!path.exists());
        writer.publish_group();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        let inode = fs::metadata(&path).unwrap().ino();
        let reader = open(43);
        for (source, original) in &originals {
            let hit = slot(&reader, source).load(label).unwrap();
            assert_eq!(hit.module, original.module);
            assert_eq!(hit.flow_ceiling, original.flow_ceiling);
            assert_eq!(hit.ir3_hash, original.ir3_hash);
            assert!(slot(&reader, source).load("other").is_none());
            assert!(slot(&reader, &format!("{source}\n")).load(label).is_none());
            let mut tight = parser.clone();
            tight.budget.max_token_count = 64;
            assert!(
                reader
                    .slot(label, source, ParseGoal::Script, &tight, &ctx, false)
                    .unwrap()
                    .load(label)
                    .is_none()
            );
            assert!(slot(&open(47), source).load(label).is_none());
        }
        reader.publish_group();
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        let raw = fs::read(&path).unwrap();
        let mut corrupted = raw.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(&path, corrupted).unwrap();
        // A bad byte in the last member invalidates even the first one.
        assert!(slot(&open(43), originals[0].0).load(label).is_none());
        fs::write(&path, raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(slot(&open(43), originals[0].0).load(label).is_none());
        for byte in u8::MIN..=u8::MAX {
            let digest = ContentHash::from_bytes([byte; 32]);
            assert_ne!(writer.file(Some(digest)).path(), path);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn prepared_dependency_binds_exact_inputs_and_rejects_substituted_code() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let mode = |path: &Path, access| {
            fs::set_permissions(path, fs::Permissions::from_mode(access)).unwrap();
        };
        mode(root, 0o700);
        let open = |key| PreparedModuleStore::open(root, zeroize::Zeroizing::new([key; 32]));
        let store = Arc::new(open(31).unwrap());
        let source = include_str!("../lowering_pipeline/events_module.js");
        let goal = ParseGoal::Script;
        let parser = ParserOptions::default();
        let ctx = context()
            .with_authenticated_commonjs_runtime_bindings()
            .with_preserved_runtime_module_loads();
        let label = "captured:events";
        let slot = store
            .slot(label, source, goal, &parser, &ctx, false)
            .unwrap();
        assert!(slot.load(label).is_none());
        let tree =
            crate::lowering_pipeline::native_runtime_module_tree(NativeBuiltinModule::Events)
                .unwrap();
        let mut input = Ir0Module::from_module_file(tree, label);
        input.script_strict = Some(false);
        let (lowered, ir3_hash) =
            crate::lowering_pipeline::lower_ir0_to_ir3_with_hash(&input, &ctx, false).unwrap();
        let original = CompiledNativeProgram {
            module: Arc::new(lowered.ir3),
            ir3_hash,
            flow_ceiling: crate::lowering_pipeline::lowered_unit_flow_label_ceiling(
                &lowered.ir2,
                ctx.host_io_exception_provenance,
            ),
            static_bounded_ceiling: None,
            cjs_scan_summary: CjsExportScanSummary::default(),
        };
        slot.store(&original).unwrap();
        let hit = slot.load(label).unwrap();
        assert_eq!(hit.module, original.module);
        assert_eq!(hit.flow_ceiling, original.flow_ceiling);
        assert_eq!(hit.ir3_hash, ir3_hash);
        assert!(slot.load("captured:other").is_none());
        let path = store.file(Some(slot.digest)).path();
        let raw = fs::read(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
        let mut tight = parser.clone();
        tight.budget.max_token_count = 64;
        let grant = ctx
            .clone()
            .with_ambient_authority_grant(AmbientAuthorityGrant::TrustedProcessShape);
        for changed in [
            store.slot("captured:other", source, goal, &parser, &ctx, false),
            store.slot(label, &format!("{source}\n"), goal, &parser, &ctx, false),
            store.slot(label, source, ParseGoal::Module, &parser, &ctx, false),
            store.slot(label, source, goal, &tight, &ctx, false),
            store.slot(label, source, goal, &parser, &grant, false),
            store.slot(label, source, goal, &parser, &ctx, true),
        ] {
            let changed = changed.unwrap();
            assert_ne!(changed.digest, slot.digest);
            assert!(changed.load(label).is_none());
        }
        let other = Arc::new(open(97).unwrap());
        let other_slot = other
            .slot(label, source, goal, &parser, &ctx, false)
            .unwrap();
        assert!(other_slot.load(label).is_none());
        for index in [0, 32, 64, raw.len() - 1] {
            let mut changed = raw.clone();
            changed[index] ^= 1;
            fs::write(&path, changed).unwrap();
            assert!(slot.load(label).is_none());
        }
        fs::write(&path, &raw[..raw.len() - 1]).unwrap();
        assert!(slot.load(label).is_none());
        fs::write(&path, [&raw[..], &[0]].concat()).unwrap();
        assert!(slot.load(label).is_none());
        slot.store(&original).unwrap();
        assert!(slot.load(label).is_some());
        mode(&path, 0o644);
        assert!(slot.load(label).is_none());
        assert!(slot.store(&original).is_none());
        mode(&path, 0o600);
        fs::hard_link(&path, root.join("alias")).unwrap();
        assert!(slot.load(label).is_none());
        assert!(slot.store(&original).is_none());
        let link = root.join("link");
        symlink(root, &link).unwrap();
        assert!(PreparedModuleStore::open(&link, zeroize::Zeroizing::new([31; 32])).is_none());
        mode(root, 0o755);
        assert!(open(31).is_none());
        assert!(
            store
                .slot(label, source, goal, &parser, &ctx, false)
                .is_none()
        );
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
    fn packed_instruction_loop_consumes_only_the_declared_stream() {
        // Independent v3 widths for the all-zero operands (including None
        // for the optional finally target). Do not use the cache encoder to
        // manufacture the stream or to decide where the next table starts.
        let widths = [
            0, 8, 12, 8, 8, 16, 5, 8, 8, 12, 12, 8, 8, 4, 12, 12, 4, 5, 0, 4, 12, 12, 20, 0, 4, 0,
            12, 12, 4, 4, 4, 8, 12, 12, 12, 12, 12, 12, 12, 12, 12, 9, 12, 8, 8, 0, 4, 0, 8, 4, 12,
            5, 8, 8, 16, 4, 8, 8, 4, 0, 0, 12, 12, 16,
        ];
        let names = "LoadBigInt LoadScoped GetPropertyStatic Move LoadStr Call DeclareBinding \
            JumpIf InitBinding CreateClosure LoadInt StoreScoped JumpIfNot Jump CreateDataProperty \
            SetPropertyStatic Return LoadBool ReturnUndefined LoadUndefined StrictNotEq StrictEq \
            CallMethod PushScope LoadThis PopScope GetProperty SetProperty NewObject LoadNull \
            NewArray ArrayPush Add Sub Mul Div Mod Lt Lte Gt Gte LoadName LoadFloat LogicalNot \
            TypeOf Halt Throw EndTry JumpIfNullish PushCapture CreateArrowClosure BeginTry Inc \
            Dec Construct EnterCatch SpreadIntoObject UnaryNeg AwaitValue EnterFinally EndFinally \
            DefineMethod Eq HostCall";
        assert_eq!(names.split_whitespace().count(), widths.len());
        let uncommon = Ir3Instruction::LoadBigInt {
            dst: 7,
            value: "9007199254740993".into(),
        };
        let mut stream = Vec::new();
        for (tag, width) in (0u8..).zip(widths) {
            stream.push(tag);
            stream.resize(stream.len() + width, 0);
        }
        let count = widths.len();
        for end in 0..stream.len() {
            let mut cursor = &stream[..end];
            let mut ops = Vec::with_capacity(count);
            assert!(
                restore_instructions(&mut cursor, count, vec![uncommon.clone()], &mut ops)
                    .is_none(),
                "accepted a stream truncated at {end}"
            );
            assert_eq!(cursor, &stream[..end]);
        }
        let next_table = [1, 0, 0, 0, 1, 0, 0, 0, 0];
        stream.extend_from_slice(&next_table);
        let mut cursor = stream.as_slice();
        let mut ops = Vec::with_capacity(count);
        let allocation = ops.as_ptr();
        restore_instructions(&mut cursor, count, vec![uncommon.clone()], &mut ops).unwrap();
        assert_eq!(ops.as_ptr(), allocation);
        assert_eq!(cursor, next_table);
        assert_eq!(ops.len(), count);
        assert_eq!(ops[0], uncommon);
        for (op, expected) in ops.iter().zip(names.split_whitespace()) {
            let value = serde_json::to_value(op).unwrap();
            assert!(
                value.as_str() == Some(expected) || value.get(expected).is_some(),
                "expected {expected}, decoded {value}"
            );
        }
    }

    #[test]
    fn packed_instruction_loop_await_value_has_one_register_and_no_padding() {
        // Tag 58 has just promise_reg (a little-endian u32). The very next
        // byte starts EnterFinally. Keep this vector independent of both the
        // cache encoder and the all-opcode width table.
        let bytes = [58, 0x78, 0x56, 0x34, 0x12, 59, 60];
        let op = Ir3Instruction::AwaitValue {
            promise_reg: 0x1234_5678,
        };
        let mut encoded = Vec::new();
        assert_eq!(append_instruction(&mut encoded, &op), Some(true));
        assert_eq!(encoded, bytes[..5]);
        let mut cursor = bytes.as_slice();
        let mut ops = Vec::with_capacity(2);
        restore_instructions(&mut cursor, 2, vec![], &mut ops).unwrap();
        assert_eq!(ops, [op, Ir3Instruction::EnterFinally]);
        assert_eq!(cursor, [60]);

        // Four spurious zero bytes would decode as the uncommon opcode
        // without any corresponding side-table entry. Reject that stream.
        let padded = [58, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 59, 60];
        let mut cursor = padded.as_slice();
        ops.clear();
        assert!(restore_instructions(&mut cursor, 2, vec![], &mut ops).is_none());
        assert_eq!(cursor, padded);
    }

    #[test]
    fn packed_instruction_loop_rejects_bad_tags_operands_and_reservations() {
        let rejected = |bytes: &[u8], count, capacity, uncommon| {
            let mut cursor = bytes;
            let mut ops = Vec::with_capacity(capacity);
            assert!(restore_instructions(&mut cursor, count, uncommon, &mut ops).is_none());
            assert_eq!(cursor, bytes);
            assert_eq!(ops.capacity(), capacity);
        };
        for tag in 64..=u8::MAX {
            rejected(&[45, tag], 2, 2, vec![]);
        }
        rejected(&[45, 45], 2, 1, vec![]);
        rejected(&[0], 1, 1, vec![]);
        rejected(&[45], 1, 1, vec![Ir3Instruction::Halt]);
        rejected(&[51, 0, 0, 0, 0, 2], 1, 1, vec![]);
        rejected(&[17, 0, 0, 0, 0, 2], 1, 1, vec![]);
        let mut invalid_text = [0; 18];
        invalid_text[..6].copy_from_slice(&[63, 1, 0, 0, 0, 0xff]);
        rejected(&invalid_text, 1, 1, vec![]);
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
            Ir3Instruction::HostCall {
                capability: CapabilityTag("builtin:π\0call".into()),
                args: RegRange {
                    start: 13,
                    count: 2,
                },
                dst: 6,
            },
            Ir3Instruction::ReturnUndefined,
        ];
        compiled.ir3_hash = module.content_hash();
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
    fn packed_tables_keep_exact_code_units_descriptors_and_trace_locations() {
        let mut compiled = program();
        let module = Arc::make_mut(&mut compiled.module);
        module.instructions = vec![
            Ir3Instruction::BeginTry {
                catch_target: 2,
                finally_target: None,
            },
            Ir3Instruction::EndTry,
            Ir3Instruction::Halt,
        ];
        let units = [0xd800, 0x61, 0xdc00, 0xd83c, 0xdf40];
        module.constant_pool = vec![
            JsString::from(""),
            JsString::from("a\0π🍀"),
            JsString::from_code_units(&units),
            JsString::from("\u{fffd}a\u{fffd}🍀"),
        ];
        for (entry, name, rest) in [
            (0, None, None),
            (1, Some(""), Some(0)),
            (2, Some("π"), Some(1)),
        ] {
            module.function_table.push(Ir3FunctionDesc {
                entry,
                arity: 2,
                frame_size: 7,
                name: name.map(str::to_owned),
                is_generator: entry == 1,
                rest_param_index: rest,
            });
        }
        module.record_instruction_location(0, 1, 7, 9);
        module.record_call_location(1, 3, 10, 4, Some(Arc::from("o.f")));
        let charge = InterpreterCore::retained_module_program_bytes(module, "node:stream");
        compiled.ir3_hash = module.content_hash();
        let payload = encode_payload(&compiled).unwrap();
        // The first four bytes delimit all packed fields. Read the tags and
        // widths directly so encoder and decoder cannot drift in lockstep.
        let end = 4 + u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
        assert_eq!(&payload[4..12], &[51, 2, 0, 0, 0, 0, 47, 45]);
        assert_eq!(&payload[12..21], &[4, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&payload[21..26], &[1, 8, 0, 0, 0]);
        assert_eq!(&payload[26..34], "a\0π🍀".as_bytes());
        assert_eq!(&payload[34..41], &[0, 5, 0, 0, 0, 0, 0xd8]);
        assert_eq!(
            u32::from_le_bytes(payload[end - 47..end - 43].try_into().unwrap()),
            2
        );
        let decoded = decode_payload(&payload).unwrap();
        assert_eq!(compiled.module, decoded.module);
        assert_eq!(decoded.module.constant_pool[2].code_units_vec(), units);
        assert_ne!(
            decoded.module.constant_pool[2],
            decoded.module.constant_pool[3]
        );
        assert_eq!(decoded.module.location_at(0), Some((7, 9)));
        assert_eq!(decoded.module.location_at(2), Some((10, 4)));
        assert_eq!(decoded.module.location_at(3), None);
        assert_eq!(decoded.module.callee_at(0), None);
        assert_eq!(decoded.module.callee_at(2), Some("o.f"));
        assert_eq!(
            decoded.module.instruction_locations,
            compiled.module.instruction_locations
        );
        assert_eq!(
            InterpreterCore::retained_module_program_bytes(&decoded.module, "node:stream"),
            charge
        );
        assert_eq!(encode_payload(&decoded).unwrap(), payload);

        for (offset, value) in [
            (9, 2),         // invalid optional operand
            (12, 255),      // more constants than slots
            (16, 2),        // unknown encoding
            (26, 255),      // invalid UTF-8
            (35, 255),      // truncated exact code units
            (end - 47, 3),  // wrong location count
            (end - 39, 0),  // empty location range
            (end - 23, 0),  // overlapping ranges
            (end - 19, 4),  // out of bounds
            (end - 15, 0),  // zero line
            (end - 11, 0),  // zero column
            (end - 7, 4),   // callee text past the end
            (end - 7, 2),   // bytes left over
            (end - 1, 255), // callee text is not UTF-8
        ] {
            let mut invalid = payload.clone();
            invalid[offset] = value;
            assert!(decode_payload(&invalid).is_none(), "offset {offset}");
        }
        // A valid scalar cannot be smuggled through the lone-surrogate tag.
        assert!(read_constant(&mut &[0, 1, 0, 0, 0, 65, 0][..]).is_none());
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
        compiled.ir3_hash = module.content_hash();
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
        rejects(|fields| fields.module.instructions.push(Ir3Instruction::Halt));
        rejects(|fields| fields.uncommon.push(Ir3Instruction::Halt));
        rejects(|fields| fields.module.constant_pool.push(JsString::from("shadow")));
        rejects(|fields| fields.source_ranges[0][1] = 2);
        rejects(|fields| fields.source_ranges[0][1] = 1);
        rejects(|fields| fields.source_ranges.swap(0, 1));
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
            // not claim that proof and cannot reuse that cache entry.
            if native == NativeBuiltinModule::Fs {
                let unproven = lower_ir0_to_ir3(&input, &unknown).unwrap();
                assert!(
                    !unproven.ir2_flow_proof_artifact.deferred_flows.is_empty(),
                    "an unknown provider's errors have no static label"
                );
            }
            let (lowered, ir3_hash) =
                crate::lowering_pipeline::lower_ir0_to_ir3_with_hash(&input, &context, false)
                    .unwrap();
            let flow_ceiling = crate::lowering_pipeline::lowered_unit_flow_label_ceiling(
                &lowered.ir2,
                context.host_io_exception_provenance,
            );
            let compiled = CompiledNativeProgram {
                ir3_hash,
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
            assert_eq!(
                hit.ir3_hash,
                ContentHash::compute(&original.canonical_bytes())
            );
            assert_eq!(disk.ir3_hash, hit.ir3_hash);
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
            ir3_hash: original.content_hash(),
            module: Arc::clone(&original),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: Some(Label::Public),
            cjs_scan_summary: CjsExportScanSummary {
                work_charges: 3,
                peak_temp_bytes: 512,
                export_names: vec![JsString::from("readFileSync"), JsString::from("promises")],
                reexport_requests: vec![JsString::from("./graceful")],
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
        assert_eq!(reloaded.ir3_hash, original.content_hash());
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
        assert_eq!(&original_bytes[..12], b"FRKNCIR3\x03\0\0\0");
        let mut obsolete = original_bytes.clone();
        obsolete[8] = 2;
        fs::write(&entry_path, obsolete).unwrap();
        assert!(load_from_disk_in_dir(dir.path(), &key, &exe_fp).is_none());
        // Even a matching outer digest cannot make an invalid packed section valid.
        let mut malformed = original_bytes.clone();
        malformed[PERSISTENT_HEADER_LEN..PERSISTENT_HEADER_LEN + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        let digest = ContentHash::compute(&malformed[PERSISTENT_HEADER_LEN..]);
        malformed[44..76].copy_from_slice(digest.as_bytes());
        fs::write(&entry_path, malformed).unwrap();
        assert!(load_from_disk_in_dir(dir.path(), &key, &exe_fp).is_none());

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
    fn stale_factory_digest_cannot_install_a_retained_callback_plan() {
        use crate::baseline_interpreter::{ModuleState, RetainedCallbackPlan};
        use crate::lowering_pipeline::lower_ir0_to_ir3_with_hash;

        let syntax = ir0("function add(x) { return x + 2; } add(40);");
        let (output, expected) = lower_ir0_to_ir3_with_hash(&syntax, &context(), false).unwrap();
        let other = ir0("function add(x) { return x + 3; } add(40);");
        let stale = lower_ir0_to_ir3(&other, &context()).unwrap().ir3;
        assert_eq!(stale.instructions.len(), output.ir3.instructions.len());
        assert_ne!(stale.content_hash(), expected);
        let module = Arc::new(output.ir3);
        let key = key("function add(x) { return x + 2; } add(40);");
        let fingerprint = ContentHash::compute(b"callback-probe");
        for (ir3_hash, admitted) in [(expected, true), (stale.content_hash(), false)] {
            let dir = tempfile::tempdir().unwrap();
            let compiled = CompiledNativeProgram {
                module: Arc::clone(&module),
                ir3_hash,
                flow_ceiling: Label::Internal,
                static_bounded_ceiling: None,
                cjs_scan_summary: CjsExportScanSummary::default(),
            };
            // Both envelopes have a matching outer checksum. Only the
            // hot path compares the expected digest to the actual code.
            store_to_disk_in_dir(dir.path(), &key, &compiled, &fingerprint);
            let hit = load_from_disk_in_dir(dir.path(), &key, &fingerprint).unwrap();
            assert_eq!(hit.module, module);
            assert_eq!(hit.ir3_hash, ir3_hash);
            let mut state = ModuleState::new();
            state.register_native_callbacks(&hit.module, hit.ir3_hash);
            let candidate = &state.native_callbacks[0];
            for _ in 0..RetainedCallbackPlan::NATIVE_WARMUP {
                assert!(candidate.for_owner(&hit.module).is_none());
            }
            let first = candidate.for_owner(&hit.module);
            assert_eq!(first.is_some(), admitted);
            if let Some(first) = first {
                let next = candidate.for_owner(&hit.module).expect("retained plan");
                assert!(Arc::ptr_eq(&first, &next));
            } else {
                assert!(matches!(candidate.program.get(), Some(None)));
                assert!(candidate.for_owner(&hit.module).is_none());
            }
            assert!(candidate.for_owner(&module).is_none());
        }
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
            ir3_hash: first.ir3.content_hash(),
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
