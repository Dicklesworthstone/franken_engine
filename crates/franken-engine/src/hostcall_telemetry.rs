//! Hostcall telemetry schema and recorder.
//!
//! Defines the [`HostcallTelemetryRecord`] schema and an in-memory
//! [`TelemetryRecorder`] that, when driven, assigns strictly monotonic record
//! ids, a non-decreasing timestamp, and a rolling hash — the deterministically
//! ordered evidence format the Probabilistic Guardplane's Bayesian inference
//! loop is designed to consume.
//!
//! WIRED INTO THE INTERPRETER (bd-qi3hs): each `dispatch_*_hostcall` path in
//! [`crate::baseline_interpreter::InterpreterCore`] drives
//! [`TelemetryRecorder::record`] with the post-dispatch outcome, a SHA-256 hash
//! of the argument register values, and a deterministic timestamp sourced from
//! the interpreter's instruction counter (so two replays produce byte-identical
//! records). The live recorder is exposed via `InterpreterCore::hostcall_telemetry`.
//! [`crate::forensic_replayer::IncidentTrace::with_telemetry_recorder`] copies
//! the recorder's records and drop counts into an incident trace, giving the
//! Probabilistic Guardplane a completeness-aware runtime evidence feed.
//! A zero drop count proves only that every record submitted by an instrumented
//! dispatch site was retained; each policy-relevant dispatch family must still
//! route through a telemetry wrapper. `module:require` and `module:import`
//! joined that covered set in bd-juz83. Capability denials happen before
//! dispatch and remain in the hostcall decision log rather than this
//! post-dispatch stream.
//!
//! Plan reference: Section 10.5, item 3.
//! Cross-refs: 9A.2 (Probabilistic Guardplane), 9E.9 (normative
//! observability), 9C.2 (Bayesian decision loop).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::capability::RuntimeCapability;
use crate::deterministic_serde::CanonicalSink;
use crate::hash_tiers::ContentHash;
use crate::ifc_artifacts::Label;
use crate::security_epoch::SecurityEpoch;

// ---------------------------------------------------------------------------
// Schema constants
// ---------------------------------------------------------------------------

const TELEMETRY_SCHEMA_DEF: &[u8] = b"hostcall-telemetry-schema-v1";

/// Domain separator for completeness evidence mixed into recorder and
/// snapshot hashes. The suffix is omitted entirely for a clean stream so
/// hashes produced before drop accounting remain byte-for-byte stable.
const TELEMETRY_DROP_COUNTS_HASH_DOMAIN: &[u8] = b"telemetry-drop-counts-v1";

/// Default bounded channel capacity.
const DEFAULT_CHANNEL_CAPACITY: usize = 8192;

// ---------------------------------------------------------------------------
// HostcallType — categorisation of hostcall kinds
// ---------------------------------------------------------------------------

/// Enumeration of hostcall categories.
///
/// The IO-style variants (Fs*/Network*/ProcessSpawn/EnvRead/MemAlloc/TimerCreate/
/// CryptoOp/Ipc*) describe syscalls extensions issue against host resources. The
/// runtime-internal variants (Console/Builtin/Promise) categorise hostcalls the
/// JavaScript interpreter dispatches against its own builtins (`console.*`,
/// `Array.prototype.*`, the `Promise` machinery, etc.); they are emitted by
/// [`InterpreterCore`](crate::baseline_interpreter::InterpreterCore) when the
/// recorder wired in `bd-qi3hs` captures live hostcall events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HostcallType {
    FsRead,
    FsWrite,
    NetworkSend,
    NetworkRecv,
    ProcessSpawn,
    EnvRead,
    MemAlloc,
    TimerCreate,
    CryptoOp,
    IpcSend,
    IpcRecv,
    /// `console.log/error/warn/info` and related output sinks.
    Console,
    /// Built-in operations on JS values (`Array.prototype.*`, `Number.*`, etc.).
    Builtin,
    /// Internal promise/microtask machinery (`promise:resolve`, `promise:all`, …).
    Promise,
    /// Module loading (`module:require`, `module:import`).
    ModuleLoad,
}

impl fmt::Display for HostcallType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl HostcallType {
    fn canonical_name(self) -> &'static str {
        match self {
            Self::FsRead => "fs-read",
            Self::FsWrite => "fs-write",
            Self::NetworkSend => "network-send",
            Self::NetworkRecv => "network-recv",
            Self::ProcessSpawn => "process-spawn",
            Self::EnvRead => "env-read",
            Self::MemAlloc => "mem-alloc",
            Self::TimerCreate => "timer-create",
            Self::CryptoOp => "crypto-op",
            Self::IpcSend => "ipc-send",
            Self::IpcRecv => "ipc-recv",
            Self::Console => "console",
            Self::Builtin => "builtin",
            Self::Promise => "promise",
            Self::ModuleLoad => "module-load",
        }
    }

    /// Categorise a runtime capability tag (e.g. `"console:log"`, `"promise:all"`,
    /// `"fs:read"`) into the most specific [`HostcallType`] available, defaulting
    /// to [`HostcallType::Builtin`] for unrecognised tags so the runtime never
    /// drops a record on schema mismatch alone.
    pub fn from_capability_tag(tag: &str) -> Self {
        if tag.starts_with("console:") {
            Self::Console
        } else if tag.starts_with("timer:") {
            Self::TimerCreate
        } else if tag.starts_with("promise:") {
            Self::Promise
        } else if matches!(
            tag,
            "module:require"
                | "module:import"
                | "module.import"
                | "module_load"
                | crate::capability::DYNAMIC_IMPORT_CAPABILITY
        ) {
            Self::ModuleLoad
        } else if tag.starts_with("number:") || tag.starts_with("builtin:") {
            Self::Builtin
        } else if matches!(
            tag,
            "fs:read" | "fs.read" | "fs_read" | crate::capability::FS_READ_PROMISE_CAPABILITY
        ) {
            Self::FsRead
        } else if tag == "fs:write" || tag == "fs.write" || tag == "fs_write" {
            Self::FsWrite
        } else if tag.starts_with("net:") || tag.starts_with("network") {
            Self::NetworkSend
        } else if tag == "process_spawn" {
            Self::ProcessSpawn
        } else if matches!(
            tag,
            "env_read"
                | "env:read"
                | "env:has"
                | crate::capability::ENV_SETTING_READ_CAPABILITY
                | crate::capability::ENV_SETTING_HAS_CAPABILITY
        ) {
            Self::EnvRead
        } else if tag == "heap_allocate" {
            Self::MemAlloc
        } else {
            Self::Builtin
        }
    }
}

// ---------------------------------------------------------------------------
// HostcallResult — outcome of a hostcall
// ---------------------------------------------------------------------------

/// Outcome of a single hostcall invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostcallResult {
    Success,
    Denied { reason: String },
    Error { code: u32 },
    Timeout,
}

impl fmt::Display for HostcallResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success => f.write_str("success"),
            Self::Denied { reason } => write!(f, "denied: {reason}"),
            Self::Error { code } => write!(f, "error: {code}"),
            Self::Timeout => f.write_str("timeout"),
        }
    }
}

// ---------------------------------------------------------------------------
// ResourceDelta — resource usage change from a hostcall
// ---------------------------------------------------------------------------

/// Change in resource usage resulting from a single hostcall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceDelta {
    /// Bytes allocated (positive) or freed (negative).
    pub memory_bytes: i64,
    /// File descriptors opened (positive) or closed (negative).
    pub fd_count: i32,
    /// Network bytes sent (positive) or received (negative).
    pub network_bytes: i64,
}

// ---------------------------------------------------------------------------
// FlowLabel — IFC label at hostcall time
// ---------------------------------------------------------------------------

/// Information Flow Control label active at the time of the hostcall.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowLabel {
    /// Label class name (e.g., "public", "secret", "top-secret").
    pub label_class: String,
    /// Clearance class name.
    pub clearance_class: String,
}

impl FlowLabel {
    pub fn new(label_class: impl Into<String>, clearance_class: impl Into<String>) -> Self {
        Self {
            label_class: label_class.into(),
            clearance_class: clearance_class.into(),
        }
    }
}

impl fmt::Display for FlowLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.label_class, self.clearance_class)
    }
}

// ---------------------------------------------------------------------------
// HostcallTelemetryRecord — a single hostcall event
// ---------------------------------------------------------------------------

/// A single structured telemetry record for one hostcall invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostcallTelemetryRecord {
    /// Monotonically increasing record identifier.
    pub record_id: u64,
    /// Monotonic nanosecond timestamp.
    pub timestamp_ns: u64,
    /// Extension that made the hostcall.
    pub extension_id: String,
    /// Category of hostcall.
    pub hostcall_type: HostcallType,
    /// Capability class exercised by this hostcall. This classifies the
    /// operation; consult the hostcall decision log to prove that a live gate
    /// granted it (some non-HostCall IR effects are not yet gated).
    pub capability_used: RuntimeCapability,
    /// SHA-256 hash of the call arguments (privacy-preserving).
    pub arguments_hash: ContentHash,
    /// Result of the hostcall.
    pub result_status: HostcallResult,
    /// Duration of the hostcall in nanoseconds.
    pub duration_ns: u64,
    /// Resource usage change.
    pub resource_delta: ResourceDelta,
    /// IFC label active at call time.
    pub flow_label: FlowLabel,
    /// Optional decision ID if a security decision was triggered.
    pub decision_id: Option<String>,
    /// Security epoch at recording time.
    pub epoch: SecurityEpoch,
    /// Content hash of this record (computed from all fields above).
    pub content_hash: ContentHash,
}

struct HostcallTelemetryRecordHashFields<'a> {
    record_id: u64,
    timestamp_ns: u64,
    extension_id: &'a str,
    hostcall_type: HostcallType,
    capability_used: &'a RuntimeCapability,
    arguments_hash: &'a ContentHash,
    result_status: &'a HostcallResult,
    duration_ns: u64,
    resource_delta: ResourceDelta,
    flow_label: &'a FlowLabel,
    decision_id: Option<&'a str>,
    epoch: SecurityEpoch,
}

impl HostcallTelemetryRecord {
    /// The record of `input`, with its content hash.
    fn sealed(record_id: u64, timestamp_ns: u64, epoch: SecurityEpoch, input: RecordInput) -> Self {
        let RecordInput {
            extension_id,
            hostcall_type,
            capability_used,
            arguments_hash,
            result_status,
            duration_ns,
            resource_delta,
            flow_label,
            decision_id,
        } = input;

        let content_hash = Self::content_hash_for_fields(HostcallTelemetryRecordHashFields {
            record_id,
            timestamp_ns,
            extension_id: &extension_id,
            hostcall_type,
            capability_used: &capability_used,
            arguments_hash: &arguments_hash,
            result_status: &result_status,
            duration_ns,
            resource_delta,
            flow_label: &flow_label,
            decision_id: decision_id.as_deref(),
            epoch,
        });

        Self {
            record_id,
            timestamp_ns,
            extension_id,
            hostcall_type,
            capability_used,
            arguments_hash,
            result_status,
            duration_ns,
            resource_delta,
            flow_label,
            decision_id,
            epoch,
            content_hash,
        }
    }

    fn hash_fields(&self) -> HostcallTelemetryRecordHashFields<'_> {
        HostcallTelemetryRecordHashFields {
            record_id: self.record_id,
            timestamp_ns: self.timestamp_ns,
            extension_id: &self.extension_id,
            hostcall_type: self.hostcall_type,
            capability_used: &self.capability_used,
            arguments_hash: &self.arguments_hash,
            result_status: &self.result_status,
            duration_ns: self.duration_ns,
            resource_delta: self.resource_delta,
            flow_label: &self.flow_label,
            decision_id: self.decision_id.as_deref(),
            epoch: self.epoch,
        }
    }

    fn content_hash_for_fields(fields: HostcallTelemetryRecordHashFields<'_>) -> ContentHash {
        let mut digest = Sha256::new();
        Self::write_canonical(&mut digest, fields);
        ContentHash::from_bytes(digest.finalize().into())
    }

    /// Feed the v1 record directly to SHA-256, including each length prefix.
    fn write_canonical(
        buf: &mut impl CanonicalSink,
        fields: HostcallTelemetryRecordHashFields<'_>,
    ) {
        buf.append(&fields.record_id.to_le_bytes());
        buf.append(&fields.timestamp_ns.to_le_bytes());
        append_len_prefixed(buf, fields.extension_id.as_bytes());
        append_len_prefixed(buf, fields.hostcall_type.canonical_name().as_bytes());
        append_len_prefixed(buf, fields.capability_used.canonical_name().as_bytes());
        append_len_prefixed(buf, fields.arguments_hash.as_bytes());
        append_result_status(buf, fields.result_status);
        buf.append(&fields.duration_ns.to_le_bytes());
        buf.append(&fields.resource_delta.memory_bytes.to_le_bytes());
        buf.append(&fields.resource_delta.fd_count.to_le_bytes());
        buf.append(&fields.resource_delta.network_bytes.to_le_bytes());
        append_len_prefixed(buf, fields.flow_label.label_class.as_bytes());
        append_len_prefixed(buf, fields.flow_label.clearance_class.as_bytes());
        if let Some(did) = fields.decision_id {
            buf.append_byte(1);
            append_len_prefixed(buf, did.as_bytes());
        } else {
            buf.append_byte(0);
        }
        buf.append(&fields.epoch.as_u64().to_le_bytes());
    }

    #[cfg(test)]
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        Self::write_canonical(&mut bytes, self.hash_fields());
        bytes
    }

    /// Verify that content_hash matches the record's fields.
    pub fn verify_integrity(&self) -> bool {
        self.content_hash == Self::content_hash_for_fields(self.hash_fields())
    }
}

fn append_len_prefixed(buf: &mut impl CanonicalSink, bytes: &[u8]) {
    buf.append(&(bytes.len() as u64).to_le_bytes());
    buf.append(bytes);
}

fn append_result_status(buf: &mut impl CanonicalSink, status: &HostcallResult) {
    match status {
        HostcallResult::Success => buf.append_byte(0),
        HostcallResult::Denied { reason } => {
            buf.append_byte(1);
            append_len_prefixed(buf, reason.as_bytes());
        }
        HostcallResult::Error { code } => {
            buf.append_byte(2);
            buf.append(&code.to_le_bytes());
        }
        HostcallResult::Timeout => buf.append_byte(3),
    }
}

// ---------------------------------------------------------------------------
// TelemetryError
// ---------------------------------------------------------------------------

/// Errors from the telemetry subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetryError {
    /// Channel is full; backpressure applied.
    ChannelFull,
    /// Monotonicity invariant violated.
    MonotonicityViolation {
        field: String,
        previous: u64,
        attempted: u64,
    },
    /// Empty extension ID.
    EmptyExtensionId,
    /// Snapshot index out of range.
    SnapshotOutOfRange { requested: u64, max: u64 },
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChannelFull => f.write_str("telemetry channel full"),
            Self::MonotonicityViolation {
                field,
                previous,
                attempted,
            } => write!(
                f,
                "monotonicity violation on {field}: previous={previous}, attempted={attempted}"
            ),
            Self::EmptyExtensionId => f.write_str("empty extension id"),
            Self::SnapshotOutOfRange { requested, max } => {
                write!(f, "snapshot index {requested} out of range (max {max})")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RecordInput — builder-style input for recording
// ---------------------------------------------------------------------------

/// Input for recording a new hostcall telemetry event.
/// The recorder assigns `record_id`, `timestamp_ns`, and `content_hash`.
#[derive(Debug, Clone)]
pub struct RecordInput {
    pub extension_id: String,
    pub hostcall_type: HostcallType,
    pub capability_used: RuntimeCapability,
    pub arguments_hash: ContentHash,
    pub result_status: HostcallResult,
    pub duration_ns: u64,
    pub resource_delta: ResourceDelta,
    pub flow_label: FlowLabel,
    pub decision_id: Option<String>,
}

// ---------------------------------------------------------------------------
// TelemetrySnapshot — checkpoint for replay alignment
// ---------------------------------------------------------------------------

/// A snapshot of the recorder state at a given point for replay alignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    /// Record ID at snapshot time (None if empty).
    pub record_id_at_snapshot: Option<u64>,
    /// Number of records in the log at snapshot time.
    pub record_count: u64,
    /// Content hash of all retained records up to this point and, when any
    /// submissions were refused, the per-reason drop counts. Zero-drop
    /// snapshots retain the historical retained-record rolling hash.
    pub rolling_hash: ContentHash,
    /// Security epoch at snapshot time.
    pub epoch: SecurityEpoch,
    /// Per-reason counts of records refused before snapshot time. The default
    /// preserves compatibility with snapshots persisted before this field
    /// existed (bd-7sn6n).
    #[serde(default)]
    pub drop_counts: TelemetryDropCounts,
}

// ---------------------------------------------------------------------------
// TelemetryRecorder — the recorder engine
// ---------------------------------------------------------------------------

/// Configuration for the telemetry recorder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecorderConfig {
    /// Maximum number of records before backpressure.
    pub channel_capacity: usize,
    /// Initial security epoch.
    pub epoch: SecurityEpoch,
    /// Whether to compute rolling hashes for deterministic replay.
    pub enable_rolling_hash: bool,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
            epoch: SecurityEpoch::GENESIS,
            enable_rolling_hash: true,
        }
    }
}

/// In-memory telemetry recorder with deterministic ordering guarantees.
///
/// Guarantees:
/// - `record_id` is strictly monotonically increasing.
/// - `timestamp_ns` is monotonically non-decreasing.
/// - Append-only log with bounded capacity (backpressure on full).
/// - Supports snapshot/checkpoint for replay alignment.
///
/// Per-reason counts of telemetry records the recorder refused to append
/// (and therefore dropped). Each [`TelemetryRecorder::record`] call that
/// returns `Err(TelemetryError::…)` increments the matching counter BEFORE
/// returning, so a caller that intentionally ignores the `Result` — the
/// hostcall path records with `let _ = recorder.record(…)` because telemetry
/// must never block JS execution — still leaves an observable, monotonic
/// signal the security guardplane can poll.
///
/// Without this, dropped records were completely invisible: a malicious
/// extension could flood the channel with cheap hostcalls until backpressure
/// engaged, then hide its real (now-dropped) attack hostcall in the silent
/// tail (bd-z8w7k). A non-zero [`Self::total`] means the telemetry stream the
/// guardplane observes is incomplete and must not be treated as a clean,
/// event-free stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryDropCounts {
    /// Records dropped because the channel was at capacity (backpressure).
    pub channel_full: u64,
    /// Records dropped because the timestamp violated monotonicity.
    pub monotonicity_violation: u64,
    /// Records dropped because the extension id was empty.
    pub empty_extension_id: u64,
}

impl TelemetryDropCounts {
    /// Total number of dropped records across all reasons.
    pub fn total(&self) -> u64 {
        self.channel_full
            .saturating_add(self.monotonicity_violation)
            .saturating_add(self.empty_extension_id)
    }

    /// Whether any record has been dropped.
    pub fn any(&self) -> bool {
        self.total() > 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "StoredRecorder", into = "StoredRecorder")]
pub struct TelemetryRecorder {
    config: RecorderConfig,
    log: RecordLog,
    next_record_id: u64,
    last_timestamp_ns: u64,
    snapshots: Vec<TelemetrySnapshot>,
    current_epoch: SecurityEpoch,
    /// Observable counts of records the recorder dropped instead of
    /// appending.
    dropped: TelemetryDropCounts,
}

/// The stored form of a [`TelemetryRecorder`].
#[derive(Serialize, Deserialize)]
struct StoredRecorder {
    config: RecorderConfig,
    records: Vec<HostcallTelemetryRecord>,
    next_record_id: u64,
    last_timestamp_ns: u64,
    rolling_hash: ContentHash,
    snapshots: Vec<TelemetrySnapshot>,
    current_epoch: SecurityEpoch,
    /// `#[serde(default)]` so recorders persisted before this field existed
    /// deserialize cleanly (bd-z8w7k).
    #[serde(default)]
    dropped: TelemetryDropCounts,
}

impl From<StoredRecorder> for TelemetryRecorder {
    fn from(stored: StoredRecorder) -> Self {
        Self {
            log: RecordLog::new(
                SealedRecords {
                    records: stored.records,
                    rolling_hash: stored.rolling_hash,
                },
                stored.config.enable_rolling_hash,
            ),
            config: stored.config,
            next_record_id: stored.next_record_id,
            last_timestamp_ns: stored.last_timestamp_ns,
            snapshots: stored.snapshots,
            current_epoch: stored.current_epoch,
            dropped: stored.dropped,
        }
    }
}

impl From<TelemetryRecorder> for StoredRecorder {
    fn from(mut recorder: TelemetryRecorder) -> Self {
        let SealedRecords {
            records,
            rolling_hash,
        } = std::mem::take(recorder.log.settle());
        Self {
            config: recorder.config,
            records,
            next_record_id: recorder.next_record_id,
            last_timestamp_ns: recorder.last_timestamp_ns,
            rolling_hash,
            snapshots: recorder.snapshots,
            current_epoch: recorder.current_epoch,
            dropped: recorder.dropped,
        }
    }
}

/// A completed hostcall of the interpreter, for
/// [`TelemetryRecorder::record_live`].
pub(crate) struct LiveHostcall<'a> {
    pub(crate) extension_id: &'a str,
    pub(crate) hostcall_type: HostcallType,
    pub(crate) capability_used: RuntimeCapability,
    pub(crate) arguments_hash: ContentHash,
    pub(crate) result_status: HostcallResult,
    /// The arguments joined with the active context. Clearance is the
    /// engine's baseline "internal" (bd-f1w0r).
    pub(crate) label: &'a Label,
}

/// Records with their hashes, and the rolling hash over them.
#[derive(Debug, Clone, Default)]
struct SealedRecords {
    records: Vec<HostcallTelemetryRecord>,
    rolling_hash: ContentHash,
}

impl SealedRecords {
    fn push(&mut self, record: HostcallTelemetryRecord, enable_rolling_hash: bool) {
        if enable_rolling_hash {
            self.rolling_hash = ContentHash::compute_parts([
                self.rolling_hash.as_bytes().as_slice(),
                record.content_hash.as_bytes().as_slice(),
            ]);
        }
        self.records.push(record);
    }
}

/// Who made a live call, and under which label. Consecutive calls share it.
#[derive(Debug, Clone)]
struct LiveSource {
    extension_id: String,
    label: Label,
}

/// A live call that nobody has read. Everything a record holds follows from
/// it, so the record and its hashes can wait for a reader.
#[derive(Debug, Clone)]
struct PendingRecord {
    record_id: u64,
    timestamp_ns: u64,
    epoch: SecurityEpoch,
    arguments_hash: ContentHash,
    result_status: HostcallResult,
    hostcall_type: HostcallType,
    capability_used: RuntimeCapability,
    source: u32,
}

/// The retained records. A program makes thousands of built-in calls, and an
/// ordinary run never reads their telemetry: building and hashing a record at
/// each call was up to 10 ms of a run.
#[derive(Debug, Clone)]
struct RecordLog {
    sealed: SealedRecords,
    /// Calls since `sealed`, in order.
    pending: Vec<PendingRecord>,
    sources: Vec<LiveSource>,
    /// `sealed` and `pending` together, once somebody has read them.
    read: OnceLock<SealedRecords>,
    enable_rolling_hash: bool,
}

impl RecordLog {
    fn new(sealed: SealedRecords, enable_rolling_hash: bool) -> Self {
        Self {
            sealed,
            pending: Vec::new(),
            sources: Vec::new(),
            read: OnceLock::new(),
            enable_rolling_hash,
        }
    }

    fn len(&self) -> usize {
        self.sealed.records.len() + self.pending.len()
    }

    fn seal_pending(&self, sealed: &mut SealedRecords) {
        sealed.records.reserve(self.pending.len());
        for call in &self.pending {
            let source = &self.sources[call.source as usize];
            let record = HostcallTelemetryRecord::sealed(
                call.record_id,
                call.timestamp_ns,
                call.epoch,
                RecordInput {
                    extension_id: source.extension_id.clone(),
                    hostcall_type: call.hostcall_type,
                    capability_used: call.capability_used,
                    arguments_hash: call.arguments_hash,
                    result_status: call.result_status.clone(),
                    // The timestamp counts instructions, not wall-clock time,
                    // so that every replay gives the same records. A duration
                    // would not.
                    duration_ns: 0,
                    resource_delta: ResourceDelta::default(),
                    flow_label: FlowLabel::new(source.label.to_string(), "internal"),
                    decision_id: None,
                },
            );
            sealed.push(record, self.enable_rolling_hash);
        }
    }

    fn read(&self) -> &SealedRecords {
        if self.pending.is_empty() {
            return &self.sealed;
        }
        self.read.get_or_init(|| {
            let mut all = self.sealed.clone();
            self.seal_pending(&mut all);
            all
        })
    }

    /// Move the pending calls to the sealed records.
    fn settle(&mut self) -> &mut SealedRecords {
        if !self.pending.is_empty() {
            self.sealed = match self.read.take() {
                Some(read) => read,
                None => {
                    let mut all = std::mem::take(&mut self.sealed);
                    self.seal_pending(&mut all);
                    all
                }
            };
            self.pending.clear();
            self.sources.clear();
        }
        &mut self.sealed
    }

    fn push_live(
        &mut self,
        record_id: u64,
        timestamp_ns: u64,
        epoch: SecurityEpoch,
        call: LiveHostcall<'_>,
    ) {
        if self.read.get().is_some() {
            self.settle();
        }
        let recent = self.sources.len().saturating_sub(8);
        let known = self.sources[recent..].iter().rposition(|source| {
            source.label == *call.label && source.extension_id == call.extension_id
        });
        let source = match known {
            Some(at) => recent + at,
            None => {
                self.sources.push(LiveSource {
                    extension_id: call.extension_id.to_owned(),
                    label: call.label.clone(),
                });
                self.sources.len() - 1
            }
        };
        self.pending.push(PendingRecord {
            record_id,
            timestamp_ns,
            epoch,
            arguments_hash: call.arguments_hash,
            result_status: call.result_status,
            hostcall_type: call.hostcall_type,
            capability_used: call.capability_used,
            source: u32::try_from(source).expect("one source per retained record at most"),
        });
    }
}

impl TelemetryRecorder {
    /// Create a new recorder with the given configuration.
    pub fn new(config: RecorderConfig) -> Self {
        Self {
            current_epoch: config.epoch,
            log: RecordLog::new(
                SealedRecords {
                    records: Vec::new(),
                    rolling_hash: ContentHash::compute(TELEMETRY_SCHEMA_DEF),
                },
                config.enable_rolling_hash,
            ),
            config,
            next_record_id: 0,
            last_timestamp_ns: 0,
            snapshots: Vec::new(),
            dropped: TelemetryDropCounts::default(),
        }
    }

    /// Record a new hostcall event.
    ///
    /// Assigns `record_id`, validates monotonicity, and appends to log.
    /// Returns the assigned `record_id` on success.
    pub fn record(&mut self, timestamp_ns: u64, input: RecordInput) -> Result<u64, TelemetryError> {
        let record_id = self.admit(timestamp_ns, &input.extension_id)?;
        let record =
            HostcallTelemetryRecord::sealed(record_id, timestamp_ns, self.current_epoch, input);
        let enable_rolling_hash = self.config.enable_rolling_hash;
        self.log.settle().push(record, enable_rolling_hash);
        Ok(record_id)
    }

    /// [`Self::record`] for the interpreter: the same checks and the same
    /// record, which is built when somebody reads it.
    pub(crate) fn record_live(
        &mut self,
        timestamp_ns: u64,
        call: LiveHostcall<'_>,
    ) -> Result<u64, TelemetryError> {
        let record_id = self.admit(timestamp_ns, call.extension_id)?;
        self.log
            .push_live(record_id, timestamp_ns, self.current_epoch, call);
        Ok(record_id)
    }

    /// The id of a new record, or the refusal, which is counted.
    fn admit(&mut self, timestamp_ns: u64, extension_id: &str) -> Result<u64, TelemetryError> {
        // Validate extension ID. Count the drop before returning so the
        // refusal is observable even though the hostcall caller ignores the
        // `Result` (bd-z8w7k).
        if extension_id.is_empty() {
            self.dropped.empty_extension_id = self.dropped.empty_extension_id.saturating_add(1);
            return Err(TelemetryError::EmptyExtensionId);
        }

        // Validate timestamp monotonicity.
        if timestamp_ns < self.last_timestamp_ns {
            self.dropped.monotonicity_violation =
                self.dropped.monotonicity_violation.saturating_add(1);
            return Err(TelemetryError::MonotonicityViolation {
                field: "timestamp_ns".to_string(),
                previous: self.last_timestamp_ns,
                attempted: timestamp_ns,
            });
        }

        // Backpressure check. A full channel must not silently swallow the
        // overflow record — count it so a channel-flooding extension cannot
        // hide its attack hostcall in the dropped tail (bd-z8w7k).
        if self.log.len() >= self.config.channel_capacity {
            self.dropped.channel_full = self.dropped.channel_full.saturating_add(1);
            return Err(TelemetryError::ChannelFull);
        }

        let record_id = self.next_record_id;
        self.next_record_id = self.next_record_id.saturating_add(1);
        self.last_timestamp_ns = timestamp_ns;
        Ok(record_id)
    }

    /// Take a snapshot of current state for replay alignment.
    pub fn snapshot(&mut self) -> TelemetrySnapshot {
        let snap = TelemetrySnapshot {
            record_id_at_snapshot: if self.next_record_id > 0 {
                Some(self.next_record_id - 1)
            } else {
                None
            },
            record_count: self.log.len() as u64,
            rolling_hash: rolling_hash_with_drop_counts(
                self.log.settle().rolling_hash,
                self.dropped,
            ),
            epoch: self.current_epoch,
            drop_counts: self.dropped,
        };
        self.snapshots.push(snap.clone());
        snap
    }

    /// Update the current security epoch.
    pub fn set_epoch(&mut self, epoch: SecurityEpoch) {
        self.current_epoch = epoch;
    }

    /// Number of recorded events.
    pub fn len(&self) -> usize {
        self.log.len()
    }

    /// Whether the recorder has no events.
    pub fn is_empty(&self) -> bool {
        self.log.len() == 0
    }

    /// Remaining capacity before backpressure.
    pub fn remaining_capacity(&self) -> usize {
        self.config.channel_capacity.saturating_sub(self.log.len())
    }

    /// While the channel is full, count the refusal [`Self::record`] would
    /// give a record arriving at `timestamp_ns` (a monotonicity violation
    /// for an earlier timestamp, else a full channel; bd-z8w7k) without its
    /// input, and return true. A hot caller (every builtin hostcall) then
    /// skips building an input it cannot retain, the hash of its arguments
    /// included (bd-9vouw.348). Returns false, counting nothing, while the
    /// channel has room. Callers never pass an empty extension id, which
    /// `record` would count first.
    pub fn refuse_while_full(&mut self, timestamp_ns: u64) -> bool {
        if self.log.len() < self.config.channel_capacity {
            return false;
        }
        if timestamp_ns < self.last_timestamp_ns {
            self.dropped.monotonicity_violation =
                self.dropped.monotonicity_violation.saturating_add(1);
        } else {
            self.dropped.channel_full = self.dropped.channel_full.saturating_add(1);
        }
        true
    }

    /// Access all recorded events.
    pub fn records(&self) -> &[HostcallTelemetryRecord] {
        &self.log.read().records
    }

    /// Per-reason counts of telemetry records this recorder has dropped.
    ///
    /// The hostcall path records telemetry with `let _ = recorder.record(…)`
    /// — observability must never block or fail JS execution. That swallow
    /// previously made dropped records (channel-full backpressure, a
    /// monotonicity violation, or an empty extension id) invisible to the
    /// security guardplane, so a malicious extension could flood the channel
    /// with cheap hostcalls and hide its real, now-dropped attack hostcall in
    /// the silent tail (bd-z8w7k). These counts make every drop observable.
    pub fn drop_counts(&self) -> TelemetryDropCounts {
        self.dropped
    }

    /// Total telemetry records dropped across all reasons (see
    /// [`Self::drop_counts`]). Zero means all submitted records were retained;
    /// dispatch-site capture coverage is established separately.
    pub fn dropped_records(&self) -> u64 {
        self.dropped.total()
    }

    /// Whether the recorder has dropped any submitted record. A true result
    /// makes the telemetry stream incomplete; a false result does not by
    /// itself prove that every dispatch family is instrumented.
    pub fn has_dropped_records(&self) -> bool {
        self.dropped.any()
    }

    /// Get a record by its ID.
    pub fn get(&self, record_id: u64) -> Option<&HostcallTelemetryRecord> {
        self.records().iter().find(|r| r.record_id == record_id)
    }

    /// Current rolling hash.
    pub fn rolling_hash(&self) -> &ContentHash {
        &self.log.read().rolling_hash
    }

    /// All snapshots taken.
    pub fn snapshots(&self) -> &[TelemetrySnapshot] {
        &self.snapshots
    }

    /// Compute the overall content hash of all records and any observed drops.
    /// Records are sorted by record_id for insertion-order independence.
    ///
    /// Zero-drop recorder streams retain their historical hash. Streams with
    /// refused submissions add a domain-separated drop-count suffix so a
    /// retained record prefix cannot hash identically after a refused
    /// security-relevant tail (bd-0332s).
    pub fn content_hash(&self) -> ContentHash {
        let mut buf = Vec::new();
        let mut sorted: Vec<_> = self.records().iter().collect();
        sorted.sort_by_key(|r| r.record_id);
        for record in &sorted {
            buf.extend_from_slice(&record.record_id.to_le_bytes());
            buf.extend_from_slice(record.content_hash.as_bytes());
        }
        if self.dropped.any() {
            append_drop_counts_hash_suffix(&mut buf, self.dropped);
        }
        ContentHash::compute(&buf)
    }

    /// Verify all records' integrity.
    pub fn verify_all_integrity(&self) -> Vec<u64> {
        let mut tampered = Vec::new();
        for record in self.records() {
            if !record.verify_integrity() {
                tampered.push(record.record_id);
            }
        }
        tampered
    }
}

fn append_drop_counts_hash_suffix(buf: &mut Vec<u8>, drop_counts: TelemetryDropCounts) {
    buf.extend_from_slice(TELEMETRY_DROP_COUNTS_HASH_DOMAIN);
    buf.extend_from_slice(&drop_counts.channel_full.to_le_bytes());
    buf.extend_from_slice(&drop_counts.monotonicity_violation.to_le_bytes());
    buf.extend_from_slice(&drop_counts.empty_extension_id.to_le_bytes());
}

fn rolling_hash_with_drop_counts(
    retained_records_hash: ContentHash,
    drop_counts: TelemetryDropCounts,
) -> ContentHash {
    if !drop_counts.any() {
        return retained_records_hash;
    }

    let mut buf = Vec::with_capacity(
        retained_records_hash.as_bytes().len()
            + TELEMETRY_DROP_COUNTS_HASH_DOMAIN.len()
            + 3 * std::mem::size_of::<u64>(),
    );
    buf.extend_from_slice(retained_records_hash.as_bytes());
    append_drop_counts_hash_suffix(&mut buf, drop_counts);
    ContentHash::compute(&buf)
}

// ---------------------------------------------------------------------------
// TelemetryQuery — query interface for the Guardplane
// ---------------------------------------------------------------------------

/// Query interface over recorded telemetry for the Probabilistic Guardplane.
pub struct TelemetryQuery<'a> {
    records: &'a [HostcallTelemetryRecord],
}

impl<'a> TelemetryQuery<'a> {
    /// Create a query interface over a recorder's records.
    pub fn new(records: &'a [HostcallTelemetryRecord]) -> Self {
        Self { records }
    }

    /// Records from a specific extension within a time window (inclusive).
    pub fn recent_by_extension(
        &self,
        extension_id: &str,
        window_start_ns: u64,
        window_end_ns: u64,
    ) -> Vec<&'a HostcallTelemetryRecord> {
        self.records
            .iter()
            .filter(|r| {
                r.extension_id == extension_id
                    && r.timestamp_ns >= window_start_ns
                    && r.timestamp_ns <= window_end_ns
            })
            .collect()
    }

    /// Records of a specific hostcall type within a time window.
    pub fn recent_by_type(
        &self,
        hostcall_type: HostcallType,
        window_start_ns: u64,
        window_end_ns: u64,
    ) -> Vec<&'a HostcallTelemetryRecord> {
        self.records
            .iter()
            .filter(|r| {
                r.hostcall_type == hostcall_type
                    && r.timestamp_ns >= window_start_ns
                    && r.timestamp_ns <= window_end_ns
            })
            .collect()
    }

    /// Records that resulted in denied or error outcomes.
    pub fn anomaly_candidates(
        &self,
        window_start_ns: u64,
        window_end_ns: u64,
    ) -> Vec<&'a HostcallTelemetryRecord> {
        self.records
            .iter()
            .filter(|r| {
                r.timestamp_ns >= window_start_ns
                    && r.timestamp_ns <= window_end_ns
                    && !matches!(r.result_status, HostcallResult::Success)
            })
            .collect()
    }

    /// Extension-level summary statistics within a time window.
    pub fn extension_summary(
        &self,
        extension_id: &str,
        window_start_ns: u64,
        window_end_ns: u64,
    ) -> ExtensionSummary {
        let mut summary = ExtensionSummary::default();
        for record in self.records {
            if record.extension_id != extension_id
                || record.timestamp_ns < window_start_ns
                || record.timestamp_ns > window_end_ns
            {
                continue;
            }
            summary.total_calls += 1;
            match &record.result_status {
                HostcallResult::Success => summary.success_count += 1,
                HostcallResult::Denied { .. } => summary.denied_count += 1,
                HostcallResult::Error { .. } => summary.error_count += 1,
                HostcallResult::Timeout => summary.timeout_count += 1,
            }
            summary.total_duration_ns += record.duration_ns;
            *summary.type_counts.entry(record.hostcall_type).or_insert(0) += 1;
        }
        summary
    }

    /// Count of records by hostcall type within a window.
    pub fn type_distribution(
        &self,
        window_start_ns: u64,
        window_end_ns: u64,
    ) -> BTreeMap<HostcallType, u64> {
        let mut counts = BTreeMap::new();
        for record in self.records {
            if record.timestamp_ns >= window_start_ns && record.timestamp_ns <= window_end_ns {
                *counts.entry(record.hostcall_type).or_insert(0) += 1;
            }
        }
        counts
    }

    /// Records with duration exceeding a threshold (ns).
    pub fn slow_calls(
        &self,
        threshold_ns: u64,
        window_start_ns: u64,
        window_end_ns: u64,
    ) -> Vec<&'a HostcallTelemetryRecord> {
        self.records
            .iter()
            .filter(|r| {
                r.duration_ns > threshold_ns
                    && r.timestamp_ns >= window_start_ns
                    && r.timestamp_ns <= window_end_ns
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// ExtensionSummary — per-extension aggregate statistics
// ---------------------------------------------------------------------------

/// Aggregate statistics for a single extension within a time window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSummary {
    pub total_calls: u64,
    pub success_count: u64,
    pub denied_count: u64,
    pub error_count: u64,
    pub timeout_count: u64,
    pub total_duration_ns: u64,
    pub type_counts: BTreeMap<HostcallType, u64>,
}

impl ExtensionSummary {
    /// Average duration per call in nanoseconds (0 if no calls).
    pub fn avg_duration_ns(&self) -> u64 {
        self.total_duration_ns
            .checked_div(self.total_calls)
            .unwrap_or(0)
    }

    /// Denial rate in millionths (1_000_000 = 100%).
    pub fn denial_rate_millionths(&self) -> u64 {
        self.denied_count
            .saturating_mul(1_000_000)
            .checked_div(self.total_calls)
            .unwrap_or(0)
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    fn default_flow_label() -> FlowLabel {
        FlowLabel::new("public", "public")
    }

    /// One live call, and the input that `record` takes for the same call.
    fn live_and_input(step: u64) -> (LiveHostcall<'static>, RecordInput) {
        static LABELS: [Label; 3] = [Label::Public, Label::Internal, Label::Secret];
        let label = &LABELS[(step / 2 % 3) as usize];
        let extension_id = if step.is_multiple_of(5) {
            "ext-b"
        } else {
            "ext-a"
        };
        let arguments_hash = ContentHash::compute(&step.to_le_bytes());
        let result_status = match step % 4 {
            3 => HostcallResult::Error { code: 7 },
            _ => HostcallResult::Success,
        };
        let call = LiveHostcall {
            extension_id,
            hostcall_type: HostcallType::Builtin,
            capability_used: RuntimeCapability::VmDispatch,
            arguments_hash,
            result_status: result_status.clone(),
            label,
        };
        let input = RecordInput {
            extension_id: extension_id.to_string(),
            hostcall_type: HostcallType::Builtin,
            capability_used: RuntimeCapability::VmDispatch,
            arguments_hash,
            result_status,
            duration_ns: 0,
            resource_delta: ResourceDelta::default(),
            flow_label: FlowLabel::new(label.to_string(), "internal"),
            decision_id: None,
        };
        (call, input)
    }

    /// A live call's record is built when it is read. Whatever happens in
    /// between, it is the record that `record` would have stored.
    #[test]
    fn live_calls_read_as_the_records_of_the_same_inputs() {
        for enable_rolling_hash in [true, false] {
            let config = RecorderConfig {
                channel_capacity: 40,
                enable_rolling_hash,
                ..RecorderConfig::default()
            };
            // Bits of `pattern` choose what follows each call: a read, a
            // snapshot, an ordinary record, a stored copy, a new epoch.
            for pattern in 0..32_u32 {
                let mut live = TelemetryRecorder::new(config.clone());
                let mut eager = TelemetryRecorder::new(config.clone());
                for step in 0..48_u64 {
                    // Step 20 goes back in time, and 40 fills the channel.
                    let at = if step == 20 { 1 } else { step * 3 };
                    let (call, input) = live_and_input(step);
                    assert_eq!(live.record_live(at, call), eager.record(at, input));
                    assert_eq!(live.len(), eager.len());
                    if pattern & 1 != 0 && step % 7 == 0 {
                        assert_eq!(live.records(), eager.records());
                        assert_eq!(live.rolling_hash(), eager.rolling_hash());
                    }
                    if pattern & 2 != 0 && step % 11 == 0 {
                        assert_eq!(live.snapshot(), eager.snapshot());
                    }
                    if pattern & 4 != 0 && step % 5 == 0 {
                        let (_, input) = live_and_input(step + 100);
                        assert_eq!(live.record(at, input.clone()), eager.record(at, input));
                    }
                    if pattern & 8 != 0 && step % 13 == 0 {
                        let stored = serde_json::to_string(&live).unwrap();
                        assert_eq!(stored, serde_json::to_string(&eager).unwrap());
                        live = serde_json::from_str(&stored).unwrap();
                    }
                    if pattern & 16 != 0 && step == 17 {
                        live.set_epoch(SecurityEpoch::from_raw(3));
                        eager.set_epoch(SecurityEpoch::from_raw(3));
                    }
                }
                assert_eq!(live.clone().records(), eager.records());
                assert_eq!(live.records(), eager.records());
                assert_eq!(live.rolling_hash(), eager.rolling_hash());
                assert_eq!(live.content_hash(), eager.content_hash());
                assert_eq!(live.drop_counts(), eager.drop_counts());
                assert_eq!(live.snapshots(), eager.snapshots());
                assert_eq!(live.get(5), eager.get(5));
                assert_eq!(live.verify_all_integrity(), Vec::<u64>::new());
                assert!(live.has_dropped_records());
            }
        }
    }

    #[test]
    fn a_live_call_without_an_extension_id_is_refused_and_counted() {
        let mut recorder = TelemetryRecorder::new(RecorderConfig::default());
        let (mut call, _) = live_and_input(1);
        call.extension_id = "";
        assert_eq!(
            recorder.record_live(1, call),
            Err(TelemetryError::EmptyExtensionId)
        );
        assert_eq!(recorder.drop_counts().empty_extension_id, 1);
        assert!(recorder.is_empty());
    }

    fn test_input(ext_id: &str, htype: HostcallType) -> RecordInput {
        RecordInput {
            extension_id: ext_id.to_string(),
            hostcall_type: htype,
            capability_used: RuntimeCapability::FsRead,
            arguments_hash: ContentHash::compute(b"test-args"),
            result_status: HostcallResult::Success,
            duration_ns: 1_000,
            resource_delta: ResourceDelta::default(),
            flow_label: default_flow_label(),
            decision_id: None,
        }
    }

    fn test_recorder() -> TelemetryRecorder {
        TelemetryRecorder::new(RecorderConfig::default())
    }

    fn small_recorder(capacity: usize) -> TelemetryRecorder {
        TelemetryRecorder::new(RecorderConfig {
            channel_capacity: capacity,
            epoch: SecurityEpoch::GENESIS,
            enable_rolling_hash: true,
        })
    }

    // -----------------------------------------------------------------------
    // HostcallType tests
    // -----------------------------------------------------------------------

    #[test]
    fn hostcall_type_display() {
        assert_eq!(HostcallType::FsRead.to_string(), "fs-read");
        assert_eq!(HostcallType::FsWrite.to_string(), "fs-write");
        assert_eq!(HostcallType::NetworkSend.to_string(), "network-send");
        assert_eq!(HostcallType::NetworkRecv.to_string(), "network-recv");
        assert_eq!(HostcallType::ProcessSpawn.to_string(), "process-spawn");
        assert_eq!(HostcallType::EnvRead.to_string(), "env-read");
        assert_eq!(HostcallType::MemAlloc.to_string(), "mem-alloc");
        assert_eq!(HostcallType::TimerCreate.to_string(), "timer-create");
        assert_eq!(HostcallType::CryptoOp.to_string(), "crypto-op");
        assert_eq!(HostcallType::IpcSend.to_string(), "ipc-send");
        assert_eq!(HostcallType::IpcRecv.to_string(), "ipc-recv");
        assert_eq!(HostcallType::Console.to_string(), "console");
        assert_eq!(HostcallType::Builtin.to_string(), "builtin");
        assert_eq!(HostcallType::Promise.to_string(), "promise");
        assert_eq!(HostcallType::ModuleLoad.to_string(), "module-load");
    }

    #[test]
    fn hostcall_type_from_capability_tag() {
        assert_eq!(
            HostcallType::from_capability_tag("console:log"),
            HostcallType::Console
        );
        assert_eq!(
            HostcallType::from_capability_tag("timer:setTimeout"),
            HostcallType::TimerCreate
        );
        assert_eq!(
            HostcallType::from_capability_tag("promise:all"),
            HostcallType::Promise
        );
        assert_eq!(
            HostcallType::from_capability_tag("module:require"),
            HostcallType::ModuleLoad
        );
        assert_eq!(
            HostcallType::from_capability_tag("module:import"),
            HostcallType::ModuleLoad
        );
        assert_eq!(
            HostcallType::from_capability_tag("module.import"),
            HostcallType::ModuleLoad
        );
        assert_eq!(
            HostcallType::from_capability_tag("module_load"),
            HostcallType::ModuleLoad
        );
        assert_eq!(
            HostcallType::from_capability_tag("number:parse_int"),
            HostcallType::Builtin
        );
        assert_eq!(
            HostcallType::from_capability_tag("builtin:ArrayPrototypePush"),
            HostcallType::Builtin
        );
        assert_eq!(
            HostcallType::from_capability_tag("fs:read"),
            HostcallType::FsRead
        );
        assert_eq!(
            HostcallType::from_capability_tag(crate::capability::FS_READ_PROMISE_CAPABILITY),
            HostcallType::FsRead
        );
        assert_eq!(
            HostcallType::from_capability_tag("fs:read:promise:write"),
            HostcallType::Builtin,
            "an unregistered suffix must not impersonate a filesystem read"
        );
        assert_eq!(
            HostcallType::from_capability_tag("net:fetch"),
            HostcallType::NetworkSend
        );
        // Unknown / runtime-internal tags fall back to Builtin rather than
        // dropping the record.
        assert_eq!(
            HostcallType::from_capability_tag("ifc.check_flow"),
            HostcallType::Builtin
        );
        assert_eq!(
            HostcallType::from_capability_tag("mystery"),
            HostcallType::Builtin
        );
    }

    #[test]
    fn hostcall_type_serde_roundtrip() {
        for htype in [
            HostcallType::FsRead,
            HostcallType::FsWrite,
            HostcallType::NetworkSend,
            HostcallType::NetworkRecv,
            HostcallType::ProcessSpawn,
            HostcallType::EnvRead,
            HostcallType::MemAlloc,
            HostcallType::TimerCreate,
            HostcallType::CryptoOp,
            HostcallType::IpcSend,
            HostcallType::IpcRecv,
            HostcallType::Console,
            HostcallType::Builtin,
            HostcallType::Promise,
            HostcallType::ModuleLoad,
        ] {
            // SAFETY: HostcallType derives Serialize and has no non-serializable fields.
            // to_string on derived Serialize types only fails on writer errors (impossible with String).
            let json = serde_json::to_string(&htype).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by to_string of a valid HostcallType,
            // so from_str back to HostcallType cannot fail (valid format + matching schema).
            let restored: HostcallType =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(htype, restored);
        }
    }

    // -----------------------------------------------------------------------
    // HostcallResult tests
    // -----------------------------------------------------------------------

    #[test]
    fn hostcall_result_display() {
        assert_eq!(HostcallResult::Success.to_string(), "success");
        assert_eq!(
            HostcallResult::Denied {
                reason: "no cap".to_string()
            }
            .to_string(),
            "denied: no cap"
        );
        assert_eq!(HostcallResult::Error { code: 42 }.to_string(), "error: 42");
        assert_eq!(HostcallResult::Timeout.to_string(), "timeout");
    }

    #[test]
    fn hostcall_result_serde_roundtrip() {
        for result in [
            HostcallResult::Success,
            HostcallResult::Denied {
                reason: "policy".to_string(),
            },
            HostcallResult::Error { code: 99 },
            HostcallResult::Timeout,
        ] {
            // SAFETY: HostcallResult derives Serialize and has no non-serializable fields.
            // to_string on derived Serialize types only fails on writer errors (impossible with String).
            let json = serde_json::to_string(&result).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by to_string of a valid HostcallResult,
            // so from_str back to HostcallResult cannot fail (valid format + matching schema).
            let restored: HostcallResult =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(result, restored);
        }
    }

    // -----------------------------------------------------------------------
    // FlowLabel tests
    // -----------------------------------------------------------------------

    #[test]
    fn flow_label_display() {
        let fl = FlowLabel::new("secret", "top-secret");
        assert_eq!(fl.to_string(), "secret:top-secret");
    }

    #[test]
    fn flow_label_serde_roundtrip() {
        let fl = FlowLabel::new("public", "public");
        // SAFETY: FlowLabel derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&fl).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid FlowLabel,
        // so from_str back to FlowLabel cannot fail (valid format + matching schema).
        let restored: FlowLabel =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(fl, restored);
    }

    // -----------------------------------------------------------------------
    // ResourceDelta tests
    // -----------------------------------------------------------------------

    #[test]
    fn resource_delta_default() {
        let rd = ResourceDelta::default();
        assert_eq!(rd.memory_bytes, 0);
        assert_eq!(rd.fd_count, 0);
        assert_eq!(rd.network_bytes, 0);
    }

    #[test]
    fn resource_delta_serde_roundtrip() {
        let rd = ResourceDelta {
            memory_bytes: 4096,
            fd_count: 2,
            network_bytes: -1024,
        };
        let json = serde_json::to_string(&rd).expect("serialize derived Serialize");
        let restored: ResourceDelta =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(rd, restored);
    }

    // -----------------------------------------------------------------------
    // TelemetryError tests
    // -----------------------------------------------------------------------

    #[test]
    fn telemetry_error_display() {
        assert_eq!(
            TelemetryError::ChannelFull.to_string(),
            "telemetry channel full"
        );
        assert_eq!(
            TelemetryError::EmptyExtensionId.to_string(),
            "empty extension id"
        );
        let mv = TelemetryError::MonotonicityViolation {
            field: "timestamp_ns".to_string(),
            previous: 100,
            attempted: 50,
        };
        assert!(mv.to_string().contains("monotonicity"));
        let sor = TelemetryError::SnapshotOutOfRange {
            requested: 10,
            max: 5,
        };
        assert!(sor.to_string().contains("out of range"));
    }

    // -----------------------------------------------------------------------
    // Record creation and monotonicity
    // -----------------------------------------------------------------------

    #[test]
    fn record_basic() {
        let mut recorder = test_recorder();
        let rid = recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        assert_eq!(rid, 0);
        assert_eq!(recorder.len(), 1);
        assert!(!recorder.is_empty());
    }

    #[test]
    fn record_id_monotonic() {
        let mut recorder = test_recorder();
        let r0 = recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let r1 = recorder
            .record(2000, test_input("ext-001", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        let r2 = recorder
            .record(3000, test_input("ext-002", HostcallType::NetworkSend))
            .expect("operation should succeed for valid inputs");
        assert_eq!(r0, 0);
        assert_eq!(r1, 1);
        assert_eq!(r2, 2);
    }

    #[test]
    fn timestamp_monotonic_allows_equal() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        // Same timestamp is allowed (non-decreasing).
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.len(), 2);
    }

    #[test]
    fn timestamp_backward_rejected() {
        let mut recorder = test_recorder();
        recorder
            .record(2000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let err = recorder
            .record(1000, test_input("ext-001", HostcallType::FsWrite))
            .unwrap_err();
        assert!(matches!(err, TelemetryError::MonotonicityViolation { .. }));
    }

    #[test]
    fn empty_extension_id_rejected() {
        let mut recorder = test_recorder();
        let err = recorder
            .record(1000, test_input("", HostcallType::FsRead))
            .unwrap_err();
        assert_eq!(err, TelemetryError::EmptyExtensionId);
    }

    // -----------------------------------------------------------------------
    // Backpressure
    // -----------------------------------------------------------------------

    #[test]
    fn channel_full_backpressure() {
        let mut recorder = small_recorder(3);
        recorder
            .record(100, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(200, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(300, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let err = recorder
            .record(400, test_input("ext-001", HostcallType::FsRead))
            .unwrap_err();
        assert_eq!(err, TelemetryError::ChannelFull);
    }

    #[test]
    fn remaining_capacity_decreases() {
        let mut recorder = small_recorder(5);
        assert_eq!(recorder.remaining_capacity(), 5);
        recorder
            .record(100, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.remaining_capacity(), 4);
        recorder
            .record(200, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.remaining_capacity(), 3);
    }

    // -----------------------------------------------------------------------
    // Content hash and integrity
    // -----------------------------------------------------------------------

    #[test]
    fn record_integrity_passes() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let record = &recorder.records()[0];
        assert!(record.verify_integrity());
    }

    #[test]
    fn record_content_hash_is_canonical_on_insert() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let record = &recorder.records()[0];
        assert_eq!(
            record.content_hash,
            ContentHash::compute(&record.canonical_bytes())
        );
        assert!(record.verify_integrity());
    }

    #[test]
    fn streamed_records_match_independent_v1_frames_and_chain() {
        // Python hashlib.sha256 over struct.pack('<QQ', id, tick), four
        // <Q-length-prefixed byte strings, the tagged result, <Qqiq
        // duration/deltas, the labels, optional decision and <Q epoch.
        let mut recorder = test_recorder();
        recorder.set_epoch(SecurityEpoch::from_raw(42));
        let cases = [
            (
                HostcallResult::Success,
                "1b53f8189039d0d50ac54b64c9b14017c7ea197085b0b1a4219b89f341d2ac8c",
            ),
            (
                HostcallResult::Denied {
                    reason: "deny-λ".into(),
                },
                "2ed9228fcbb67eb44ce4b7532d9f0bb2ad1cb50d40ee54fc54d6222f1209335b",
            ),
            (
                HostcallResult::Error { code: 0xfedc_ba98 },
                "c483eedce685b2fb2f1e7305cecd174da41bcf5772adbd6417844a3f84b3f45e",
            ),
            (
                HostcallResult::Timeout,
                "904a4c8bf346b867968ec64834900d998ac269099bc150a2eddf3ebf40dda885",
            ),
        ];
        for (i, (result_status, expected)) in cases.into_iter().enumerate() {
            let input = RecordInput {
                result_status,
                resource_delta: ResourceDelta {
                    memory_bytes: -100,
                    fd_count: 4,
                    network_bytes: 0x1234_5678_8765_4321,
                },
                flow_label: FlowLabel::new("secret", "internal"),
                decision_id: (i % 2 == 1).then(|| "decision".into()),
                ..test_input("guest/π", HostcallType::FsRead)
            };
            recorder.record(0x1_0000_0001 + i as u64, input).unwrap();
            assert_eq!(recorder.records()[i].content_hash.to_hex(), expected);
        }
        assert_eq!(
            recorder.rolling_hash().to_hex(),
            "d5d8b81ea8280873d4909fbf674ac5f36ff5e030c293d9460c32a5027da055f1"
        );
    }

    #[test]
    fn record_integrity_detects_tampering() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let mut record = recorder.records()[0].clone();
        record.duration_ns = 999_999;
        assert!(!record.verify_integrity());
    }

    #[test]
    fn verify_all_integrity_clean() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(2000, test_input("ext-002", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        assert!(recorder.verify_all_integrity().is_empty());
    }

    // -----------------------------------------------------------------------
    // Determinism
    // -----------------------------------------------------------------------

    #[test]
    fn deterministic_recording() {
        let mut r1 = test_recorder();
        let mut r2 = test_recorder();

        let input = test_input("ext-001", HostcallType::FsRead);
        r1.record(1000, input.clone())
            .expect("operation should succeed for valid inputs");
        r2.record(1000, input)
            .expect("operation should succeed for valid inputs");

        assert_eq!(r1.records()[0].content_hash, r2.records()[0].content_hash);
        assert_eq!(r1.rolling_hash(), r2.rolling_hash());
        assert_eq!(r1.content_hash(), r2.content_hash());
    }

    #[test]
    fn different_inputs_different_hashes() {
        let mut r1 = test_recorder();
        let mut r2 = test_recorder();

        r1.record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        r2.record(1000, test_input("ext-002", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");

        assert_ne!(r1.records()[0].content_hash, r2.records()[0].content_hash);
    }

    #[test]
    fn flow_label_segments_are_hashed_unambiguously() {
        let mut r1 = test_recorder();
        let mut r2 = test_recorder();

        let mut input1 = test_input("ext-001", HostcallType::FsRead);
        input1.flow_label = FlowLabel::new("a:b", "c");

        let mut input2 = test_input("ext-001", HostcallType::FsRead);
        input2.flow_label = FlowLabel::new("a", "b:c");

        r1.record(1000, input1)
            .expect("operation should succeed for valid inputs");
        r2.record(1000, input2)
            .expect("operation should succeed for valid inputs");

        assert_ne!(
            r1.records()[0].content_hash,
            r2.records()[0].content_hash,
            "flow-label field boundaries must be part of the canonical hash preimage"
        );
    }

    // -----------------------------------------------------------------------
    // Snapshots
    // -----------------------------------------------------------------------

    #[test]
    fn snapshot_captures_state() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let snap = recorder.snapshot();
        assert_eq!(snap.record_count, 1);
        assert_eq!(snap.record_id_at_snapshot, Some(0));
        assert_eq!(snap.epoch, SecurityEpoch::GENESIS);
    }

    #[test]
    fn multiple_snapshots() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let s1 = recorder.snapshot();
        recorder
            .record(2000, test_input("ext-001", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        let s2 = recorder.snapshot();

        assert_eq!(s1.record_count, 1);
        assert_eq!(s2.record_count, 2);
        assert_ne!(s1.rolling_hash, s2.rolling_hash);
        assert_eq!(recorder.snapshots().len(), 2);
    }

    // -----------------------------------------------------------------------
    // Epoch tracking
    // -----------------------------------------------------------------------

    #[test]
    fn epoch_stamped_on_records() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.records()[0].epoch, SecurityEpoch::GENESIS);

        recorder.set_epoch(SecurityEpoch::from_raw(5));
        recorder
            .record(2000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.records()[1].epoch, SecurityEpoch::from_raw(5));
    }

    // -----------------------------------------------------------------------
    // Decision ID linkage
    // -----------------------------------------------------------------------

    #[test]
    fn record_with_decision_id() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::ProcessSpawn);
        input.decision_id = Some("dec-001".to_string());
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            recorder.records()[0].decision_id,
            Some("dec-001".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // Result variants
    // -----------------------------------------------------------------------

    #[test]
    fn record_denied_result() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::FsWrite);
        input.result_status = HostcallResult::Denied {
            reason: "no write cap".to_string(),
        };
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert!(matches!(
            recorder.records()[0].result_status,
            HostcallResult::Denied { .. }
        ));
    }

    #[test]
    fn record_error_result() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::NetworkSend);
        input.result_status = HostcallResult::Error { code: 500 };
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            recorder.records()[0].result_status,
            HostcallResult::Error { code: 500 }
        );
    }

    #[test]
    fn record_timeout_result() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::NetworkRecv);
        input.result_status = HostcallResult::Timeout;
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.records()[0].result_status, HostcallResult::Timeout);
    }

    // -----------------------------------------------------------------------
    // Resource delta
    // -----------------------------------------------------------------------

    #[test]
    fn record_with_resource_delta() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::MemAlloc);
        input.resource_delta = ResourceDelta {
            memory_bytes: 65536,
            fd_count: 0,
            network_bytes: 0,
        };
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.records()[0].resource_delta.memory_bytes, 65536);
    }

    // -----------------------------------------------------------------------
    // Serde roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn record_serde_roundtrip() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let record = &recorder.records()[0];
        let json = serde_json::to_string(record).expect("serialize derived Serialize");
        let restored: HostcallTelemetryRecord =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(record.record_id, restored.record_id);
        assert_eq!(record.content_hash, restored.content_hash);
        assert_eq!(record.hostcall_type, restored.hostcall_type);
    }

    #[test]
    fn recorder_serde_roundtrip() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder.snapshot();
        let json = serde_json::to_string(&recorder).expect("serialize derived Serialize");
        let restored: TelemetryRecorder =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(recorder.len(), restored.len());
        assert_eq!(recorder.rolling_hash(), restored.rolling_hash());
        assert_eq!(recorder.snapshots().len(), restored.snapshots().len());
    }

    #[test]
    fn snapshot_serde_roundtrip() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let snap = recorder.snapshot();
        let json = serde_json::to_string(&snap).expect("serialize derived Serialize");
        let restored: TelemetrySnapshot =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(snap, restored);
    }

    #[test]
    fn clean_snapshot_preserves_legacy_rolling_hash() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let legacy_rolling_hash = *recorder.rolling_hash();

        let snapshot = recorder.snapshot();

        assert_eq!(snapshot.rolling_hash, legacy_rolling_hash);
        assert_eq!(snapshot.drop_counts, TelemetryDropCounts::default());
    }

    #[test]
    fn overflow_snapshot_persists_drop_counts_and_hashes_them() {
        let mut recorder = small_recorder(1);
        recorder
            .record(1, test_input("ext-001", HostcallType::FsRead))
            .expect("first record fits");
        let clean_snapshot = recorder.snapshot();
        assert!(matches!(
            recorder.record(2, test_input("ext-001", HostcallType::FsWrite)),
            Err(TelemetryError::ChannelFull)
        ));

        let incomplete_snapshot = recorder.snapshot();
        assert_eq!(
            incomplete_snapshot.record_count,
            clean_snapshot.record_count
        );
        assert_eq!(incomplete_snapshot.drop_counts.channel_full, 1);
        assert_ne!(
            incomplete_snapshot.rolling_hash,
            clean_snapshot.rolling_hash
        );

        let json = serde_json::to_string(&incomplete_snapshot).expect("serialize snapshot");
        let restored: TelemetrySnapshot =
            serde_json::from_str(&json).expect("deserialize snapshot");
        assert_eq!(restored, incomplete_snapshot);
    }

    #[test]
    fn legacy_snapshot_without_drop_counts_defaults_to_clean() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let snapshot = recorder.snapshot();
        let mut value = serde_json::to_value(&snapshot).expect("serialize snapshot");
        value
            .as_object_mut()
            .expect("snapshot serializes as a JSON object")
            .remove("drop_counts");

        let restored: TelemetrySnapshot =
            serde_json::from_value(value).expect("legacy snapshot must deserialize");

        assert_eq!(restored.drop_counts, TelemetryDropCounts::default());
        assert_eq!(restored.rolling_hash, snapshot.rolling_hash);
        assert_eq!(restored.record_count, snapshot.record_count);
    }

    // -----------------------------------------------------------------------
    // TelemetryQuery tests
    // -----------------------------------------------------------------------

    fn populate_recorder() -> TelemetryRecorder {
        let mut recorder = test_recorder();
        // ext-001: 3 FsRead (1 denied), 1 NetworkSend
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(2000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let mut denied_input = test_input("ext-001", HostcallType::FsRead);
        denied_input.result_status = HostcallResult::Denied {
            reason: "policy".to_string(),
        };
        recorder
            .record(3000, denied_input)
            .expect("operation should succeed for valid inputs");
        recorder
            .record(4000, test_input("ext-001", HostcallType::NetworkSend))
            .expect("operation should succeed for valid inputs");
        // ext-002: 2 FsWrite, 1 Error
        recorder
            .record(5000, test_input("ext-002", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        let mut err_input = test_input("ext-002", HostcallType::FsWrite);
        err_input.result_status = HostcallResult::Error { code: 13 };
        recorder
            .record(6000, err_input)
            .expect("operation should succeed for valid inputs");
        recorder
    }

    #[test]
    fn query_recent_by_extension() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let results = query.recent_by_extension("ext-001", 0, 10_000);
        assert_eq!(results.len(), 4);
        let results = query.recent_by_extension("ext-002", 0, 10_000);
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn query_recent_by_extension_windowed() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let results = query.recent_by_extension("ext-001", 2000, 3000);
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn query_recent_by_type() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let results = query.recent_by_type(HostcallType::FsRead, 0, 10_000);
        assert_eq!(results.len(), 3);
        let results = query.recent_by_type(HostcallType::FsWrite, 0, 10_000);
        assert_eq!(results.len(), 2);
        let results = query.recent_by_type(HostcallType::NetworkSend, 0, 10_000);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn query_anomaly_candidates() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let anomalies = query.anomaly_candidates(0, 10_000);
        // 1 denied + 1 error = 2 anomalies
        assert_eq!(anomalies.len(), 2);
    }

    #[test]
    fn query_extension_summary() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let summary = query.extension_summary("ext-001", 0, 10_000);
        assert_eq!(summary.total_calls, 4);
        assert_eq!(summary.success_count, 3);
        assert_eq!(summary.denied_count, 1);
        assert_eq!(summary.error_count, 0);
        assert_eq!(summary.timeout_count, 0);
    }

    #[test]
    fn query_type_distribution() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let dist = query.type_distribution(0, 10_000);
        assert_eq!(dist.get(&HostcallType::FsRead), Some(&3));
        assert_eq!(dist.get(&HostcallType::FsWrite), Some(&2));
        assert_eq!(dist.get(&HostcallType::NetworkSend), Some(&1));
    }

    #[test]
    fn query_slow_calls() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::FsRead);
        input.duration_ns = 500;
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");

        let mut slow_input = test_input("ext-001", HostcallType::FsWrite);
        slow_input.duration_ns = 10_000;
        recorder
            .record(2000, slow_input)
            .expect("operation should succeed for valid inputs");

        let query = TelemetryQuery::new(recorder.records());
        let slow = query.slow_calls(5_000, 0, 10_000);
        assert_eq!(slow.len(), 1);
        assert_eq!(slow[0].hostcall_type, HostcallType::FsWrite);
    }

    // -----------------------------------------------------------------------
    // ExtensionSummary tests
    // -----------------------------------------------------------------------

    #[test]
    fn extension_summary_avg_duration() {
        let summary = ExtensionSummary {
            total_calls: 4,
            total_duration_ns: 4000,
            ..Default::default()
        };
        assert_eq!(summary.avg_duration_ns(), 1000);
    }

    #[test]
    fn extension_summary_avg_duration_zero() {
        let summary = ExtensionSummary::default();
        assert_eq!(summary.avg_duration_ns(), 0);
    }

    #[test]
    fn extension_summary_denial_rate() {
        let summary = ExtensionSummary {
            total_calls: 4,
            denied_count: 1,
            ..Default::default()
        };
        assert_eq!(summary.denial_rate_millionths(), 250_000); // 25%
    }

    #[test]
    fn extension_summary_denial_rate_zero() {
        let summary = ExtensionSummary::default();
        assert_eq!(summary.denial_rate_millionths(), 0);
    }

    #[test]
    fn extension_summary_serde_roundtrip() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let summary = query.extension_summary("ext-001", 0, 10_000);
        let json = serde_json::to_string(&summary).expect("serialize derived Serialize");
        let restored: ExtensionSummary =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(summary, restored);
    }

    // -----------------------------------------------------------------------
    // Rolling hash
    // -----------------------------------------------------------------------

    #[test]
    fn rolling_hash_changes_per_record() {
        let mut recorder = test_recorder();
        let h0 = *recorder.rolling_hash();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let h1 = *recorder.rolling_hash();
        recorder
            .record(2000, test_input("ext-001", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        let h2 = *recorder.rolling_hash();

        assert_ne!(h0, h1);
        assert_ne!(h1, h2);
    }

    #[test]
    fn rolling_hash_disabled() {
        let mut recorder = TelemetryRecorder::new(RecorderConfig {
            channel_capacity: 100,
            epoch: SecurityEpoch::GENESIS,
            enable_rolling_hash: false,
        });
        let h0 = *recorder.rolling_hash();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let h1 = *recorder.rolling_hash();
        // Rolling hash should not change when disabled.
        assert_eq!(h0, h1);
    }

    // -----------------------------------------------------------------------
    // Get by record ID
    // -----------------------------------------------------------------------

    #[test]
    fn get_by_record_id() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(2000, test_input("ext-002", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");

        assert!(recorder.get(0).is_some());
        assert_eq!(
            recorder
                .get(0)
                .expect("operation should succeed for valid inputs")
                .extension_id,
            "ext-001"
        );
        assert!(recorder.get(1).is_some());
        assert_eq!(
            recorder
                .get(1)
                .expect("operation should succeed for valid inputs")
                .extension_id,
            "ext-002"
        );
        assert!(recorder.get(99).is_none());
    }

    // -----------------------------------------------------------------------
    // Capability tracking
    // -----------------------------------------------------------------------

    #[test]
    fn capability_recorded() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::FsWrite);
        input.capability_used = RuntimeCapability::FsWrite;
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            recorder.records()[0].capability_used,
            RuntimeCapability::FsWrite
        );
    }

    // -----------------------------------------------------------------------
    // Flow label tracking
    // -----------------------------------------------------------------------

    #[test]
    fn flow_label_recorded() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-001", HostcallType::FsRead);
        input.flow_label = FlowLabel::new("secret", "top-secret");
        recorder
            .record(1000, input)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            recorder.records()[0].flow_label,
            FlowLabel::new("secret", "top-secret")
        );
    }

    // -----------------------------------------------------------------------
    // Config defaults
    // -----------------------------------------------------------------------

    #[test]
    fn config_default() {
        let config = RecorderConfig::default();
        assert_eq!(config.channel_capacity, DEFAULT_CHANNEL_CAPACITY);
        assert_eq!(config.epoch, SecurityEpoch::GENESIS);
        assert!(config.enable_rolling_hash);
    }

    #[test]
    fn config_serde_roundtrip() {
        let config = RecorderConfig::default();
        let json = serde_json::to_string(&config).expect("serialize derived Serialize");
        let restored: RecorderConfig =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.channel_capacity, config.channel_capacity);
    }

    // -----------------------------------------------------------------------
    // Empty recorder
    // -----------------------------------------------------------------------

    // -- Enrichment: Ord --

    #[test]
    fn hostcall_type_ordering() {
        assert!(HostcallType::FsRead < HostcallType::FsWrite);
        assert!(HostcallType::FsWrite < HostcallType::NetworkSend);
        assert!(HostcallType::NetworkSend < HostcallType::NetworkRecv);
        assert!(HostcallType::NetworkRecv < HostcallType::ProcessSpawn);
        assert!(HostcallType::ProcessSpawn < HostcallType::EnvRead);
        assert!(HostcallType::EnvRead < HostcallType::MemAlloc);
        assert!(HostcallType::MemAlloc < HostcallType::TimerCreate);
        assert!(HostcallType::TimerCreate < HostcallType::CryptoOp);
        assert!(HostcallType::CryptoOp < HostcallType::IpcSend);
        assert!(HostcallType::IpcSend < HostcallType::IpcRecv);
    }

    #[test]
    fn empty_recorder() {
        let recorder = test_recorder();
        assert!(recorder.is_empty());
        assert_eq!(recorder.len(), 0);
        assert!(recorder.verify_all_integrity().is_empty());
        assert!(recorder.snapshots().is_empty());
    }

    // ── Enrichment: Display uniqueness ──────────────────────────

    #[test]
    fn hostcall_type_display_all_unique() {
        let displays: std::collections::BTreeSet<String> = [
            HostcallType::FsRead,
            HostcallType::FsWrite,
            HostcallType::NetworkSend,
            HostcallType::NetworkRecv,
            HostcallType::ProcessSpawn,
            HostcallType::EnvRead,
            HostcallType::MemAlloc,
            HostcallType::TimerCreate,
            HostcallType::CryptoOp,
            HostcallType::IpcSend,
            HostcallType::IpcRecv,
        ]
        .iter()
        .map(|t| t.to_string())
        .collect();
        assert_eq!(displays.len(), 11);
    }

    #[test]
    fn hostcall_result_display_all_unique() {
        let displays: std::collections::BTreeSet<String> = [
            HostcallResult::Success,
            HostcallResult::Denied {
                reason: "no cap".to_string(),
            },
            HostcallResult::Error { code: 1 },
            HostcallResult::Timeout,
        ]
        .iter()
        .map(|r| r.to_string())
        .collect();
        assert_eq!(displays.len(), 4);
    }

    // ── Enrichment: TelemetryError serde roundtrip ──────────────

    #[test]
    fn telemetry_error_serde_all_variants() {
        let errors = vec![
            TelemetryError::ChannelFull,
            TelemetryError::EmptyExtensionId,
            TelemetryError::MonotonicityViolation {
                field: "ts".to_string(),
                previous: 100,
                attempted: 50,
            },
            TelemetryError::SnapshotOutOfRange {
                requested: 10,
                max: 5,
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let back: TelemetryError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, back);
        }
    }

    // ── Enrichment: TelemetryError Display all distinct ─────────

    #[test]
    fn telemetry_error_display_all_distinct() {
        let errors = [
            TelemetryError::ChannelFull,
            TelemetryError::MonotonicityViolation {
                field: "timestamp".into(),
                previous: 10,
                attempted: 5,
            },
            TelemetryError::EmptyExtensionId,
            TelemetryError::SnapshotOutOfRange {
                requested: 99,
                max: 50,
            },
        ];
        let displays: std::collections::BTreeSet<String> =
            errors.iter().map(|e| e.to_string()).collect();
        assert_eq!(displays.len(), 4, "all 4 variants produce distinct Display");
    }

    // ── Enrichment: content_hash determinism ────────────────────

    #[test]
    fn recorder_content_hash_changes_after_record() {
        let mut recorder = test_recorder();
        let h1 = recorder.content_hash();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let h2 = recorder.content_hash();
        assert_ne!(h1, h2);
    }

    // ── Enrichment: snapshot at specific record count ────────────

    #[test]
    fn snapshot_records_correct_id() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(2000, test_input("ext-001", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(3000, test_input("ext-002", HostcallType::NetworkSend))
            .expect("operation should succeed for valid inputs");
        let snap = recorder.snapshot();
        assert_eq!(snap.record_count, 3);
        assert_eq!(snap.record_id_at_snapshot, Some(2)); // last record_id is 2 (0-indexed)
    }

    // ── Enrichment: extension summary zero calls ────────────────

    #[test]
    fn extension_summary_unknown_extension_all_zeros() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let summary = query.extension_summary("nonexistent", 0, 10_000);
        assert_eq!(summary.total_calls, 0);
        assert_eq!(summary.success_count, 0);
        assert_eq!(summary.denied_count, 0);
        assert_eq!(summary.error_count, 0);
        assert_eq!(summary.timeout_count, 0);
    }

    // ── Enrichment: FlowLabel with empty strings ────────────────

    #[test]
    fn flow_label_empty_strings_display() {
        let fl = FlowLabel::new("", "");
        assert_eq!(fl.to_string(), ":");
    }

    // ── Enrichment: ResourceDelta serde with negatives ──────────

    #[test]
    fn resource_delta_negative_values_serde() {
        let rd = ResourceDelta {
            memory_bytes: -4096,
            fd_count: -1,
            network_bytes: -2048,
        };
        let json = serde_json::to_string(&rd).expect("serialize derived Serialize");
        let back: ResourceDelta =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(rd, back);
    }

    // ── Enrichment: HostcallType Copy and Hash ──────────────────

    #[test]
    fn enrichment_hostcall_type_copy_semantics() {
        let a = HostcallType::CryptoOp;
        let b = a; // Copy
        assert_eq!(a, b);
        // a is still usable after copy
        assert_eq!(a.to_string(), "crypto-op");
    }

    #[test]
    fn enrichment_hostcall_type_hash_consistency() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h1 = DefaultHasher::new();
        let mut h2 = DefaultHasher::new();
        HostcallType::IpcSend.hash(&mut h1);
        HostcallType::IpcSend.hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());
        // Different variants produce different hashes (overwhelmingly likely).
        let mut h3 = DefaultHasher::new();
        HostcallType::IpcRecv.hash(&mut h3);
        assert_ne!(h1.finish(), h3.finish());
    }

    // ── Enrichment: HostcallResult clone equality edge cases ────

    #[test]
    fn enrichment_hostcall_result_clone_eq() {
        let denied = HostcallResult::Denied {
            reason: "sandbox violation".to_string(),
        };
        let cloned = denied.clone();
        assert_eq!(denied, cloned);
        // Ensure deep clone — different allocation.
        if let HostcallResult::Denied { reason } = &cloned {
            assert_eq!(reason, "sandbox violation");
        } else {
            panic!("expected Denied variant");
        }
    }

    #[test]
    fn enrichment_hostcall_result_error_code_zero() {
        let err = HostcallResult::Error { code: 0 };
        assert_eq!(err.to_string(), "error: 0");
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        let back: HostcallResult =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(err, back);
    }

    // ── Enrichment: FlowLabel Ord ──────────────────────────────

    #[test]
    fn enrichment_flow_label_ord() {
        let public = FlowLabel::new("public", "public");
        let secret = FlowLabel::new("secret", "secret");
        // "public" < "secret" lexicographically
        assert!(public < secret);
        let a = FlowLabel::new("alpha", "beta");
        let b = FlowLabel::new("alpha", "gamma");
        // Same label_class, clearance_class compared
        assert!(a < b);
    }

    // ── Enrichment: ResourceDelta Copy ──────────────────────────

    #[test]
    fn enrichment_resource_delta_copy_semantics() {
        let rd = ResourceDelta {
            memory_bytes: 1024,
            fd_count: 3,
            network_bytes: 512,
        };
        let rd2 = rd; // Copy
        assert_eq!(rd, rd2);
        assert_eq!(rd.memory_bytes, 1024);
    }

    // ── Enrichment: ResourceDelta JSON field check ──────────────

    #[test]
    fn enrichment_resource_delta_json_fields() {
        let rd = ResourceDelta {
            memory_bytes: 8192,
            fd_count: -2,
            network_bytes: 0,
        };
        let json = serde_json::to_string(&rd).expect("serialize derived Serialize");
        let v: serde_json::Value =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(v["memory_bytes"], 8192);
        assert_eq!(v["fd_count"], -2);
        assert_eq!(v["network_bytes"], 0);
    }

    // ── Enrichment: TelemetrySnapshot clone ─────────────────────

    #[test]
    fn enrichment_snapshot_clone_eq() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let snap = recorder.snapshot();
        let cloned = snap.clone();
        assert_eq!(snap, cloned);
        assert_eq!(snap.record_count, cloned.record_count);
        assert_eq!(snap.rolling_hash, cloned.rolling_hash);
    }

    // ── Enrichment: snapshot on empty recorder ──────────────────

    #[test]
    fn enrichment_snapshot_empty_recorder() {
        let mut recorder = test_recorder();
        let snap = recorder.snapshot();
        assert_eq!(snap.record_count, 0);
        assert_eq!(snap.record_id_at_snapshot, None);
        assert_eq!(snap.epoch, SecurityEpoch::GENESIS);
    }

    // ── Enrichment: recorder serde with rolling hash disabled ───

    #[test]
    fn enrichment_recorder_serde_rolling_hash_disabled() {
        let mut recorder = TelemetryRecorder::new(RecorderConfig {
            channel_capacity: 100,
            epoch: SecurityEpoch::from_raw(7),
            enable_rolling_hash: false,
        });
        recorder
            .record(500, test_input("ext-x", HostcallType::EnvRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(600, test_input("ext-x", HostcallType::MemAlloc))
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&recorder).expect("serialize derived Serialize");
        let restored: TelemetryRecorder =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.rolling_hash(), recorder.rolling_hash());
    }

    // ── Enrichment: query with empty records ────────────────────

    #[test]
    fn enrichment_query_empty_records() {
        let recorder = test_recorder();
        let query = TelemetryQuery::new(recorder.records());
        assert!(query.recent_by_extension("ext-001", 0, u64::MAX).is_empty());
        assert!(
            query
                .recent_by_type(HostcallType::FsRead, 0, u64::MAX)
                .is_empty()
        );
        assert!(query.anomaly_candidates(0, u64::MAX).is_empty());
        assert!(query.slow_calls(0, 0, u64::MAX).is_empty());
        let dist = query.type_distribution(0, u64::MAX);
        assert!(dist.is_empty());
    }

    // ── Enrichment: query boundary — exact timestamp match ──────

    #[test]
    fn enrichment_query_exact_timestamp_boundary() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-a", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(2000, test_input("ext-a", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        recorder
            .record(3000, test_input("ext-a", HostcallType::NetworkSend))
            .expect("operation should succeed for valid inputs");
        let query = TelemetryQuery::new(recorder.records());
        // Exact window [2000, 2000] should return only the single record at ts=2000.
        let results = query.recent_by_extension("ext-a", 2000, 2000);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].hostcall_type, HostcallType::FsWrite);
    }

    // ── Enrichment: extension summary type_counts ───────────────

    #[test]
    fn enrichment_extension_summary_type_counts() {
        let recorder = populate_recorder();
        let query = TelemetryQuery::new(recorder.records());
        let summary = query.extension_summary("ext-001", 0, 10_000);
        assert_eq!(summary.type_counts.get(&HostcallType::FsRead), Some(&3));
        assert_eq!(
            summary.type_counts.get(&HostcallType::NetworkSend),
            Some(&1)
        );
        assert_eq!(summary.type_counts.get(&HostcallType::FsWrite), None);
    }

    // ── Enrichment: extension summary with timeout ──────────────

    #[test]
    fn enrichment_extension_summary_timeout_counted() {
        let mut recorder = test_recorder();
        let mut input = test_input("ext-t", HostcallType::TimerCreate);
        input.result_status = HostcallResult::Timeout;
        recorder
            .record(100, input)
            .expect("operation should succeed for valid inputs");
        recorder
            .record(200, test_input("ext-t", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        let query = TelemetryQuery::new(recorder.records());
        let summary = query.extension_summary("ext-t", 0, 1000);
        assert_eq!(summary.total_calls, 2);
        assert_eq!(summary.timeout_count, 1);
        assert_eq!(summary.success_count, 1);
    }

    // ── Enrichment: content_hash empty recorder ─────────────────

    #[test]
    fn enrichment_content_hash_empty_recorder_deterministic() {
        let r1 = test_recorder();
        let r2 = test_recorder();
        assert_eq!(r1.content_hash(), r2.content_hash());
    }

    // ── Enrichment: decision_id affects content hash ────────────

    #[test]
    fn enrichment_decision_id_affects_content_hash() {
        let mut r1 = test_recorder();
        let mut r2 = test_recorder();
        let input1 = test_input("ext-001", HostcallType::FsRead);
        let mut input2 = test_input("ext-001", HostcallType::FsRead);
        input2.decision_id = Some("dec-999".to_string());
        r1.record(1000, input1)
            .expect("operation should succeed for valid inputs");
        r2.record(1000, input2)
            .expect("operation should succeed for valid inputs");
        // Different decision_id => different content hash
        assert_ne!(r1.records()[0].content_hash, r2.records()[0].content_hash);
    }

    // ── Enrichment: slow_calls boundary threshold ───────────────

    #[test]
    fn enrichment_slow_calls_boundary_threshold() {
        let mut recorder = test_recorder();
        let mut input_exact = test_input("ext-001", HostcallType::FsRead);
        input_exact.duration_ns = 5000; // Exactly at threshold
        recorder
            .record(100, input_exact)
            .expect("operation should succeed for valid inputs");
        let mut input_over = test_input("ext-001", HostcallType::FsWrite);
        input_over.duration_ns = 5001; // Over threshold
        recorder
            .record(200, input_over)
            .expect("operation should succeed for valid inputs");
        let query = TelemetryQuery::new(recorder.records());
        // slow_calls uses > threshold (not >=)
        let slow = query.slow_calls(5000, 0, 1000);
        assert_eq!(slow.len(), 1);
        assert_eq!(slow[0].hostcall_type, HostcallType::FsWrite);
    }

    // ── Enrichment: anomaly_candidates includes timeout ─────────

    #[test]
    fn enrichment_anomaly_candidates_includes_timeout() {
        let mut recorder = test_recorder();
        recorder
            .record(100, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs"); // Success
        let mut timeout_input = test_input("ext-001", HostcallType::NetworkRecv);
        timeout_input.result_status = HostcallResult::Timeout;
        recorder
            .record(200, timeout_input)
            .expect("operation should succeed for valid inputs");
        let query = TelemetryQuery::new(recorder.records());
        let anomalies = query.anomaly_candidates(0, 1000);
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].result_status, HostcallResult::Timeout);
    }

    // ── Enrichment: record JSON field check ─────────────────────

    #[test]
    fn enrichment_record_json_fields() {
        let mut recorder = test_recorder();
        recorder
            .record(42_000, test_input("ext-json", HostcallType::CryptoOp))
            .expect("operation should succeed for valid inputs");
        let record = &recorder.records()[0];
        let json = serde_json::to_string(record).expect("serialize derived Serialize");
        let v: serde_json::Value =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(v["record_id"], 0);
        assert_eq!(v["timestamp_ns"], 42_000);
        assert_eq!(v["extension_id"], "ext-json");
        assert_eq!(v["hostcall_type"], "CryptoOp");
        assert_eq!(v["duration_ns"], 1_000);
        assert_eq!(v["decision_id"], serde_json::Value::Null);
    }

    // ── Enrichment: multiple epochs in single recorder ──────────

    #[test]
    fn enrichment_multiple_epochs_across_records() {
        let mut recorder = test_recorder();
        recorder
            .record(100, test_input("ext-001", HostcallType::FsRead))
            .expect("operation should succeed for valid inputs");
        recorder.set_epoch(SecurityEpoch::from_raw(10));
        recorder
            .record(200, test_input("ext-001", HostcallType::FsWrite))
            .expect("operation should succeed for valid inputs");
        recorder.set_epoch(SecurityEpoch::from_raw(20));
        recorder
            .record(300, test_input("ext-001", HostcallType::NetworkSend))
            .expect("operation should succeed for valid inputs");
        assert_eq!(recorder.records()[0].epoch, SecurityEpoch::GENESIS);
        assert_eq!(recorder.records()[1].epoch, SecurityEpoch::from_raw(10));
        assert_eq!(recorder.records()[2].epoch, SecurityEpoch::from_raw(20));
        // Snapshot captures latest epoch
        let snap = recorder.snapshot();
        assert_eq!(snap.epoch, SecurityEpoch::from_raw(20));
    }

    // -----------------------------------------------------------------------
    // Dropped-record observability (bd-z8w7k)
    // -----------------------------------------------------------------------

    #[test]
    fn fresh_recorder_reports_no_dropped_records() {
        let recorder = test_recorder();
        assert_eq!(recorder.dropped_records(), 0);
        assert!(!recorder.has_dropped_records());
        assert_eq!(recorder.drop_counts(), TelemetryDropCounts::default());
    }

    #[test]
    fn successful_records_never_increment_drop_counts() {
        let mut recorder = test_recorder();
        for ts in 1..=5 {
            recorder
                .record(ts, test_input("ext-001", HostcallType::FsRead))
                .expect("valid record");
        }
        assert_eq!(recorder.records().len(), 5);
        assert_eq!(recorder.dropped_records(), 0);
        assert!(!recorder.has_dropped_records());
    }

    #[test]
    fn channel_full_drop_is_counted_not_silent() {
        // Capacity 2: the third record overflows. The hostcall path ignores
        // the Err, but the drop must still be observable (bd-z8w7k) so a
        // channel-flooding extension cannot hide its attack hostcall in the
        // dropped tail.
        let mut recorder = small_recorder(2);
        recorder
            .record(1, test_input("ext-001", HostcallType::FsRead))
            .unwrap();
        recorder
            .record(2, test_input("ext-001", HostcallType::FsRead))
            .unwrap();
        let complete_prefix_hash = recorder.content_hash();

        // Mirror the production swallow: `let _ = recorder.record(...)`.
        let dropped = test_input("attacker", HostcallType::FsWrite);
        let result = recorder.record(3, dropped);
        assert!(matches!(result, Err(TelemetryError::ChannelFull)));

        assert_eq!(
            recorder.records().len(),
            2,
            "overflow record is not appended"
        );
        assert_eq!(recorder.dropped_records(), 1);
        assert!(recorder.has_dropped_records());
        assert_eq!(recorder.drop_counts().channel_full, 1);
        assert_eq!(recorder.drop_counts().monotonicity_violation, 0);
        assert_eq!(recorder.drop_counts().empty_extension_id, 0);
        assert_ne!(
            recorder.content_hash(),
            complete_prefix_hash,
            "a refused tail must change the completeness-aware recorder hash"
        );

        // A second overflow accumulates (monotonic signal).
        let _ = recorder.record(4, test_input("attacker", HostcallType::FsWrite));
        assert_eq!(recorder.drop_counts().channel_full, 2);
        assert_eq!(recorder.dropped_records(), 2);
    }

    /// bd-9vouw.348: refusing without an input counts what `record` counts,
    /// and leaves the recorder (and its completeness-aware hash) as `record`
    /// would; it counts nothing while the channel has room.
    #[test]
    fn refuse_while_full_counts_what_record_counts() {
        let mut by_record = small_recorder(2);
        let mut by_refusal = small_recorder(2);
        assert!(!by_refusal.refuse_while_full(1));
        assert_eq!(by_refusal.dropped_records(), 0);
        for recorder in [&mut by_record, &mut by_refusal] {
            recorder
                .record(1, test_input("ext-001", HostcallType::FsRead))
                .unwrap();
            recorder
                .record(2, test_input("ext-001", HostcallType::FsRead))
                .unwrap();
        }
        for timestamp in [3, 1, 4, 4] {
            let _ = by_record.record(timestamp, test_input("ext-001", HostcallType::FsWrite));
            assert!(by_refusal.refuse_while_full(timestamp));
        }
        assert_eq!(by_refusal.drop_counts(), by_record.drop_counts());
        assert_eq!(by_refusal.drop_counts().channel_full, 3);
        assert_eq!(by_refusal.drop_counts().monotonicity_violation, 1);
        assert_eq!(by_refusal.records(), by_record.records());
        assert_eq!(by_refusal.content_hash(), by_record.content_hash());
    }

    #[test]
    fn monotonicity_violation_drop_is_counted() {
        let mut recorder = test_recorder();
        recorder
            .record(1000, test_input("ext-001", HostcallType::FsRead))
            .unwrap();

        // A timestamp going backwards is refused; count it.
        let result = recorder.record(500, test_input("ext-001", HostcallType::FsRead));
        assert!(matches!(
            result,
            Err(TelemetryError::MonotonicityViolation { .. })
        ));

        assert_eq!(
            recorder.records().len(),
            1,
            "rejected record is not appended"
        );
        assert_eq!(recorder.drop_counts().monotonicity_violation, 1);
        assert_eq!(recorder.dropped_records(), 1);
        assert!(recorder.has_dropped_records());
    }

    #[test]
    fn empty_extension_id_drop_is_counted() {
        let mut recorder = test_recorder();
        let result = recorder.record(1, test_input("", HostcallType::FsRead));
        assert!(matches!(result, Err(TelemetryError::EmptyExtensionId)));

        assert_eq!(recorder.records().len(), 0);
        assert_eq!(recorder.drop_counts().empty_extension_id, 1);
        assert_eq!(recorder.dropped_records(), 1);
    }

    #[test]
    fn drop_counts_total_sums_every_reason() {
        let mut recorder = small_recorder(1);
        recorder
            .record(10, test_input("ext-001", HostcallType::FsRead))
            .unwrap();
        // empty extension id
        let _ = recorder.record(11, test_input("", HostcallType::FsRead));
        // monotonicity (timestamp < last)
        let _ = recorder.record(5, test_input("ext-001", HostcallType::FsRead));
        // channel full (capacity 1 already used)
        let _ = recorder.record(12, test_input("ext-001", HostcallType::FsRead));

        let counts = recorder.drop_counts();
        assert_eq!(counts.empty_extension_id, 1);
        assert_eq!(counts.monotonicity_violation, 1);
        assert_eq!(counts.channel_full, 1);
        assert_eq!(counts.total(), 3);
        assert_eq!(recorder.dropped_records(), 3);
    }

    #[test]
    fn drop_counts_survive_serde_round_trip() {
        let mut recorder = small_recorder(1);
        recorder
            .record(1, test_input("ext-001", HostcallType::FsRead))
            .unwrap();
        let _ = recorder.record(2, test_input("ext-001", HostcallType::FsRead)); // channel full

        let json = serde_json::to_string(&recorder).expect("serialize recorder");
        let restored: TelemetryRecorder =
            serde_json::from_str(&json).expect("deserialize recorder");
        assert_eq!(restored.dropped_records(), 1);
        assert_eq!(restored.drop_counts().channel_full, 1);
    }

    #[test]
    fn legacy_recorder_json_without_dropped_field_defaults_to_zero() {
        // A recorder persisted before the `dropped` field existed must still
        // deserialize (serde default), reporting zero drops.
        let recorder = test_recorder();
        let mut value: serde_json::Value = serde_json::to_value(&recorder).expect("to_value");
        value
            .as_object_mut()
            .expect("recorder serializes as a JSON object")
            .remove("dropped");
        let restored: TelemetryRecorder =
            serde_json::from_value(value).expect("legacy recorder must deserialize");
        assert_eq!(restored.dropped_records(), 0);
        assert!(!restored.has_dropped_records());
    }

    #[test]
    fn partial_drop_counts_json_defaults_missing_reasons() {
        let counts: TelemetryDropCounts =
            serde_json::from_str(r#"{"channel_full":3}"#).expect("decode partial drop counts");
        assert_eq!(counts.channel_full, 3);
        assert_eq!(counts.monotonicity_violation, 0);
        assert_eq!(counts.empty_extension_id, 0);
    }
}
