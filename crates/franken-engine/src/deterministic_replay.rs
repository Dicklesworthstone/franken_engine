//! Deterministic Replay, Failover, and Incident Artifact Pipeline (FRX-04.4)
//!
//! Captures minimal nondeterminism traces, replays compile/runtime decisions
//! bit-stably, provides deterministic failover to fallback paths, and generates
//! postmortem-ready incident artifact bundles.
//!
//! ## Floating-Point Replay Support
//!
//! Floating-point operations are captured via [`NondeterminismSource::FloatingPointResult`]
//! because IEEE 754 implementations may diverge cross-architecture:
//! - x87 extended precision vs SSE/AVX double precision on x86
//! - ARM NEON rounding differences
//! - Compiler-specific optimizations (e.g., FMA fusion)
//!
//! ### Operations Captured
//! All FP arithmetic results that may diverge cross-platform should be captured:
//! - Division, square root, transcendentals (sin, cos, exp, log, pow)
//! - Operations on subnormal values near underflow threshold
//!
//! ### Trusted-Deterministic Operations
//! These FP operations are deterministic across all IEEE 754 implementations:
//! - Addition, subtraction, multiplication of normalized values
//! - Comparison operations
//! - Bitwise operations (copysign, abs)
//! - Integer-to-float and float-to-integer conversions
//!
//! ### Divergence Classification
//! - **Benign**: Exact byte match
//! - **Critical**: Any floating-point byte mismatch, including NaN payloads,
//!   signed zero differences, and small ULP differences

use crate::engine_object_id::{EngineObjectId, ObjectDomain, SchemaId, derive_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn replay_schema() -> SchemaId {
    SchemaId::from_definition(b"deterministic_replay-v1")
}

/// Append `bytes` to `buf` with a u64 big-endian length prefix. bd-buocz: a
/// canonical ID preimage assembled from several variable-length fields is only
/// injective if each field carries its own length — otherwise bytes can be
/// shifted across a field boundary (e.g. session id vs event payload) to forge a
/// colliding preimage. Fixed-width numeric fields are appended without a prefix.
fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Fixed-point multiplier: 1_000_000 ≡ 1.0.
const MILLION: i64 = 1_000_000;

// ---------------------------------------------------------------------------
// Nondeterminism trace
// ---------------------------------------------------------------------------

/// Source of nondeterminism that must be captured for replay.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NondeterminismSource {
    /// Random value used for lane selection.
    LaneSelectionRandom,
    /// Timer/clock reading.
    TimerRead,
    /// External API response.
    ExternalApiResponse,
    /// Thread scheduling decision.
    ThreadSchedule,
    /// Resource availability check.
    ResourceCheck,
    /// User interaction timing.
    UserInteractionTiming,
    /// Floating-point operation result (may diverge cross-architecture due to
    /// x87 extended precision, ARM NEON rounding, or compiler optimizations).
    /// Stored as IEEE 754 bits (u64) for exact comparison.
    FloatingPointResult,
    /// Array cache invalidation decision for dense array operations.
    ArrayCacheInvalidation,
    /// Security violation or capability restriction enforcement.
    SecurityViolation,
    /// Object property resolution via prototype chain traversal.
    PropertyResolution,
    /// Stack limit enforcement for execution depth control.
    StackLimitEnforcement,
}

impl NondeterminismSource {
    pub const ALL: [NondeterminismSource; 11] = [
        NondeterminismSource::LaneSelectionRandom,
        NondeterminismSource::TimerRead,
        NondeterminismSource::ExternalApiResponse,
        NondeterminismSource::ThreadSchedule,
        NondeterminismSource::ResourceCheck,
        NondeterminismSource::UserInteractionTiming,
        NondeterminismSource::FloatingPointResult,
        NondeterminismSource::ArrayCacheInvalidation,
        NondeterminismSource::SecurityViolation,
        NondeterminismSource::PropertyResolution,
        NondeterminismSource::StackLimitEnforcement,
    ];

    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LaneSelectionRandom => "lane_selection_random",
            Self::TimerRead => "timer_read",
            Self::ExternalApiResponse => "external_api_response",
            Self::ThreadSchedule => "thread_schedule",
            Self::ResourceCheck => "resource_check",
            Self::UserInteractionTiming => "user_interaction_timing",
            Self::FloatingPointResult => "floating_point_result",
            Self::ArrayCacheInvalidation => "array_cache_invalidation",
            Self::SecurityViolation => "security_violation",
            Self::PropertyResolution => "property_resolution",
            Self::StackLimitEnforcement => "stack_limit_enforcement",
        }
    }
}

/// A single captured nondeterminism event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEvent {
    pub sequence: u64,
    pub source: NondeterminismSource,
    /// The captured deterministic value (opaque bytes).
    pub value: Vec<u8>,
    /// Virtual timestamp (monotonic counter, not wall clock).
    pub virtual_ts: u64,
    /// Component that produced this event.
    pub component: String,
}

impl TraceEvent {
    /// bd-buocz: canonical, injective preimage that content-binds EVERY identity
    /// field — including `value` and `component`, which the old
    /// `format!("trace-{seq}-{source}-{vts}")` preimage omitted, so two events
    /// differing only in payload or producing component collided to one id.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.sequence.to_be_bytes());
        push_len_prefixed(&mut buf, self.source.as_str().as_bytes());
        buf.extend_from_slice(&self.virtual_ts.to_be_bytes());
        push_len_prefixed(&mut buf, &self.value);
        push_len_prefixed(&mut buf, self.component.as_bytes());
        buf
    }

    pub fn derive_id(&self) -> EngineObjectId {
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            &self.canonical_bytes(),
        )
        .expect("operation should succeed for valid inputs")
    }
}

/// Mazurkiewicz causal-cone witness recording policy for pure internal
/// deterministic property/array resolution steps (`RC-1210-5A`).
///
/// Boundary/nondeterministic inputs (`nu`: timers, RNG, hostcalls, module
/// loads, policy/containment transitions) are ALWAYS captured identically in
/// `NondeterminismTrace::events` regardless of witness mode.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum WitnessMode {
    /// Canonical byte-folded property-resolution witness (`property_found:...`),
    /// preserving full backwards compatibility with legacy property transcripts.
    #[default]
    CanonicalPropertyResolution,
    /// Full canonical event payloads, hashed individually and then combined
    /// in order. The version is part of the recorded replay configuration.
    ComposableV1,
    /// Mazurkiewicz minimal sufficient causal-cone witness: captures all
    /// boundary/nondeterministic events `nu` with zero per-property-read string
    /// formatting or witness folding.
    BoundaryOnly,
    /// Compact diagnostic integer-tuple witness (`--diagnostic-witness`): folds
    /// fixed `(tag, depth, object_id, key_word)` integer tuples with zero
    /// ASCII string formatting or stack buffer assembly.
    CompactDiagnosticTuple,
}

impl WitnessMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalPropertyResolution => "canonical",
            Self::ComposableV1 => "composable-v1",
            Self::BoundaryOnly => "boundary-only",
            Self::CompactDiagnosticTuple => "diagnostic-tuple",
        }
    }

    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "canonical" | "canonical-property-resolution" => {
                Some(Self::CanonicalPropertyResolution)
            }
            "composable-v1" => Some(Self::ComposableV1),
            "boundary-only" | "boundary" => Some(Self::BoundaryOnly),
            "diagnostic-tuple" | "diagnostic" | "compact-tuple" => {
                Some(Self::CompactDiagnosticTuple)
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for WitnessMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Recording policies that retain the payload of every deterministic event.
/// Prepared execution and matched measurements only accept this subset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FullWitnessMode {
    #[default]
    Canonical,
    ComposableV1,
}

impl From<FullWitnessMode> for WitnessMode {
    fn from(mode: FullWitnessMode) -> Self {
        match mode {
            FullWitnessMode::Canonical => Self::CanonicalPropertyResolution,
            FullWitnessMode::ComposableV1 => Self::ComposableV1,
        }
    }
}

impl TryFrom<WitnessMode> for FullWitnessMode {
    type Error = &'static str;

    fn try_from(mode: WitnessMode) -> Result<Self, Self::Error> {
        match mode {
            WitnessMode::CanonicalPropertyResolution => Ok(Self::Canonical),
            WitnessMode::ComposableV1 => Ok(Self::ComposableV1),
            WitnessMode::BoundaryOnly | WitnessMode::CompactDiagnosticTuple => {
                Err("a full witness requires canonical or composable-v1")
            }
        }
    }
}

/// Constant-size witness over high-frequency decisions that are a pure
/// function of the program and engine configuration (property resolution,
/// array length-cache hits).
///
/// bd-9vouw.18: these used to be appended to `events` one by one — three
/// events per iteration of an ordinary property loop, ~9 KB of retained memory
/// per iteration and a 262 MB run report per 100k iterations. Replay
/// re-executes the program, so the individual values carry nothing that
/// re-execution does not reproduce; folding them into an ordered digest keeps
/// the one property that matters (a replay that takes a different resolution
/// path produces a different witness and fails the transcript comparison) at
/// O(1) memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicEventWitness {
    /// Number of folded events.
    pub event_count: u64,
    /// Ordered digest using the recorded witness mode. The default folds
    /// the length-prefixed `(source, value)` of every event eight bytes at a time.
    pub digest: u64,
}

impl Default for DeterministicEventWitness {
    fn default() -> Self {
        Self {
            event_count: 0,
            digest: Self::SEED,
        }
    }
}

impl DeterministicEventWitness {
    pub(crate) const SEED: u64 = 0xcbf2_9ce4_8422_2325;
    /// Odd, so each step is a bijection of the digest for a given word.
    pub(crate) const MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;

    fn validate(&self) -> Result<(), ReplayError> {
        if self.event_count == 0 && self.digest != Self::SEED {
            return Err(ReplayError::InvalidEmptyDeterministicWitness {
                digest: self.digest,
            });
        }
        Ok(())
    }

    /// One step: injective in `word` for a given digest and a bijection of
    /// `digest` for a given word, so two streams that differ in a single
    /// word always end in different digests.
    #[inline(always)]
    pub(crate) const fn mix(digest: u64, word: u64) -> u64 {
        let product = (digest ^ word).wrapping_mul(Self::MULTIPLIER);
        product ^ (product >> 32)
    }

    /// Absorb `bytes` eight at a time (little-endian), the tail zero-padded;
    /// every field `fold` absorbs is length-prefixed, so the padding cannot
    /// make two different event streams equal. It was FNV-1a, one dependent
    /// multiply per byte: 8% of a property-read loop (bd-9vouw.381).
    #[inline]
    fn absorb_into(mut digest: u64, bytes: &[u8]) -> u64 {
        let (words, tail) = bytes.as_chunks::<8>();
        for word in words {
            digest = Self::mix(digest, u64::from_le_bytes(*word));
        }
        if !tail.is_empty() {
            let mut buffer = [0_u8; 8];
            buffer[..tail.len()].copy_from_slice(tail);
            digest = Self::mix(digest, u64::from_le_bytes(buffer));
        }
        digest
    }

    /// Fold one event. Both fields are length-prefixed so distinct
    /// `(source, value)` pairs cannot concatenate to the same byte stream.
    #[inline]
    pub fn fold(&mut self, source: NondeterminismSource, value: &[u8]) {
        let source = source.as_str().as_bytes();
        let mut digest = self.digest;
        digest = Self::mix(
            digest,
            u64::from_le_bytes((source.len() as u64).to_be_bytes()),
        );
        digest = Self::absorb_into(digest, source);
        digest = Self::mix(
            digest,
            u64::from_le_bytes((value.len() as u64).to_be_bytes()),
        );
        digest = Self::absorb_into(digest, value);
        self.digest = digest;
        self.event_count = self.event_count.saturating_add(1);
    }

    /// Deterministically hash raw property-key bytes into a single `u64` word
    /// with zero heap allocation or ASCII formatting, for use with
    /// [`WitnessMode::CompactDiagnosticTuple`].
    #[inline]
    pub fn fast_key_word(bytes: &[u8]) -> u64 {
        let len_word = u64::from_le_bytes((bytes.len() as u64).to_be_bytes());
        let digest = Self::mix(Self::SEED, len_word);
        Self::absorb_into(digest, bytes)
    }

    /// Deterministically hash a WTF-16 code-unit iterator (for lone-surrogate
    /// `JsString` property keys) into a domain-separated `u64` word with zero
    /// heap allocation.
    #[inline]
    pub fn fast_utf16_key_word(units: impl IntoIterator<Item = u16>) -> u64 {
        const UTF16_DOMAIN: u64 = 0x5554_4631_3600_0001;
        let mut digest = Self::mix(Self::SEED, UTF16_DOMAIN);
        let mut count = 0u64;
        for unit in units {
            digest = Self::mix(digest, u64::from(unit));
            count = count.saturating_add(1);
        }
        Self::mix(digest, count)
    }

    /// Deterministically hash a runtime Symbol ID into a domain-separated `u64`
    /// word so Symbol keys cannot collide with empty or ordinary string keys.
    #[inline(always)]
    pub fn fast_symbol_key_word(symbol_id: u32) -> u64 {
        const SYMBOL_DOMAIN: u64 = 0x5359_4d42_4f4c_0002;
        Self::mix(Self::mix(Self::SEED, SYMBOL_DOMAIN), u64::from(symbol_id))
    }

    /// Pack `(tag, depth, object_id)` into a single deterministic `u64` header.
    #[inline(always)]
    pub const fn compact_tuple_header(tag: u16, object_id: u32, depth: u16) -> u64 {
        ((tag as u64) << 48) | ((depth as u64) << 32) | (object_id as u64)
    }

    /// Fold a compact integer tuple `(header, key_word)` in two multiply-xorshift
    /// steps with zero ASCII string formatting (`WitnessMode::CompactDiagnosticTuple`).
    #[inline(always)]
    pub fn fold_compact_tuple_words(&mut self, header: u64, key_word: u64) {
        let digest = Self::mix(self.digest, header);
        self.digest = Self::mix(digest, key_word);
        self.event_count = self.event_count.saturating_add(1);
    }

    /// Fold a compact integer diagnostic tuple `(tag, object_id, key_word, depth)`
    /// without formatting strings or decimal numbers.
    #[inline(always)]
    pub fn fold_compact_tuple(&mut self, tag: u16, object_id: u32, key_word: u64, depth: u16) {
        self.fold_compact_tuple_words(Self::compact_tuple_header(tag, object_id, depth), key_word);
    }

    // ComposableV1 uses the unchanged canonical event encoder with a fresh
    // seed for *each* event. Include its complete source, length and payload,
    // including the distinction between short values and zero-padded ones.
    // This is a divergence detector. Authenticity remains the responsibility
    // of the signed run envelope.
    const COMPOSABLE_DOMAIN: u64 = u64::from_le_bytes(*b"FEwitr01");

    #[inline]
    pub(crate) fn fold_composable(&mut self, encode: impl FnOnce(&mut Self)) {
        let mut single = Self::default();
        encode(&mut single);
        debug_assert_eq!(single.event_count, 1);
        self.append_composable(single.digest);
    }

    // Multiplication by x in GF(2^64) modulo x^64 + x^4 + x^3 + x + 1.
    // It permutes all nonzero elements in one cycle. In particular a
    // difference in a single event survives *every* common suffix.
    #[inline(always)]
    fn times_x(value: u64) -> u64 {
        (value << 1) ^ (0u64.wrapping_sub(value >> 63) & 0x1b)
    }

    #[inline]
    fn field_product(mut a: u64, mut b: u64) -> u64 {
        let mut result = 0;
        while b != 0 {
            result ^= a & 0u64.wrapping_sub(b & 1);
            a = Self::times_x(a);
            b >>= 1;
        }
        result
    }

    #[inline(always)]
    pub(crate) fn append_composable(&mut self, event_digest: u64) {
        self.digest = Self::times_x(self.digest) ^ event_digest ^ Self::COMPOSABLE_DOMAIN;
        self.event_count = self.event_count.saturating_add(1);
    }

    /// Apply exactly the ordered event sequence once per charged trip.
    /// A block maps s to a*s + b. Squaring that map gives (a², a*b + b).
    /// Only the execution plan proves repetition, never the digest itself.
    pub(crate) fn repeat_composable(&mut self, digests: &[u64], trips: u64) {
        if digests.is_empty() || trips == 0 {
            return;
        }
        if trips == 1 {
            for &digest in digests {
                self.append_composable(digest);
            }
            return;
        }
        let mut scale = 1;
        let mut offset = 0;
        for &digest in digests {
            scale = Self::times_x(scale);
            offset = Self::times_x(offset) ^ digest ^ Self::COMPOSABLE_DOMAIN;
        }
        let mut left = trips;
        loop {
            if left & 1 != 0 {
                self.digest = Self::field_product(self.digest, scale) ^ offset;
            }
            left >>= 1;
            if left == 0 {
                break;
            }
            offset ^= Self::field_product(offset, scale);
            scale = Self::field_product(scale, scale);
        }
        self.event_count = self
            .event_count
            .saturating_add((digests.len() as u64).saturating_mul(trips));
    }
}

/// Nondeterminism trace: a complete record of all nondeterministic decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NondeterminismTrace {
    pub session_id: String,
    pub events: Vec<TraceEvent>,
    pub next_sequence: u64,
    pub capture_started_vts: u64,
    pub capture_ended_vts: Option<u64>,
    /// Deterministic engine-internal decisions, folded (bd-9vouw.18). Absent
    /// in reports written before the witness existed.
    #[serde(default)]
    pub deterministic_witness: DeterministicEventWitness,
}

impl NondeterminismTrace {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            events: Vec::new(),
            next_sequence: 0,
            capture_started_vts: 0,
            capture_ended_vts: None,
            deterministic_witness: DeterministicEventWitness::default(),
        }
    }

    /// Fold a decision that is a pure function of the program and engine
    /// configuration into [`DeterministicEventWitness`] instead of recording
    /// it as an event. Use [`Self::capture`] for genuinely nondeterministic
    /// inputs (clocks, randomness, host I/O) and for rare events worth keeping
    /// individually for forensics.
    #[inline]
    pub fn witness_deterministic(&mut self, source: NondeterminismSource, value: &[u8]) {
        self.deterministic_witness.fold(source, value);
    }

    /// For observers that have already selected a full-payload mode.
    #[inline]
    pub(crate) fn witness_full_payload(
        &mut self,
        mode: WitnessMode,
        source: NondeterminismSource,
        value: &[u8],
    ) {
        if mode == WitnessMode::ComposableV1 {
            self.deterministic_witness
                .fold_composable(|event| event.fold(source, value));
        } else {
            debug_assert_eq!(mode, WitnessMode::CanonicalPropertyResolution);
            self.witness_deterministic(source, value);
        }
    }

    /// Record a nondeterminism event.
    pub fn capture(
        &mut self,
        source: NondeterminismSource,
        value: Vec<u8>,
        virtual_ts: u64,
        component: impl Into<String>,
    ) -> u64 {
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.events.push(TraceEvent {
            sequence: seq,
            source,
            value,
            virtual_ts,
            component: component.into(),
        });
        seq
    }

    /// Finalise the trace.
    pub fn finalise(&mut self, end_vts: u64) {
        self.capture_ended_vts = Some(end_vts);
    }

    /// Total events captured.
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Whether the trace is finalised.
    pub fn is_finalised(&self) -> bool {
        self.capture_ended_vts.is_some()
    }

    /// Validate that the trace is structurally sound and ready for deterministic
    /// replay. bd-buocz: this is a FAIL-CLOSED gate. `ReplayEngine` consumes the
    /// event vector in order and treats the serialized `event.sequence` as
    /// diagnostic only, so without these checks a duplicated, gapped, reordered,
    /// or otherwise forged trace would be silently replayed. It rejects a trace
    /// that: is not finalised; has a finalisation bound preceding its capture
    /// start; has a `next_sequence` counter disagreeing with its event count; has
    /// a non-contiguous (duplicated/gapped/reordered) event sequence; has a
    /// virtual timestamp that regresses; or has an event outside the capture
    /// window; or has a noninitial witness digest without any folded decisions.
    pub fn validate_for_replay(&self) -> Result<(), ReplayError> {
        let Some(capture_ended_vts) = self.capture_ended_vts else {
            return Err(ReplayError::TraceNotFinalised);
        };
        if capture_ended_vts < self.capture_started_vts {
            return Err(ReplayError::InvalidFinalisationBounds {
                capture_started_vts: self.capture_started_vts,
                capture_ended_vts,
            });
        }
        if self.next_sequence != self.events.len() as u64 {
            return Err(ReplayError::NextSequenceMismatch {
                next_sequence: self.next_sequence,
                event_count: self.events.len() as u64,
            });
        }
        self.deterministic_witness.validate()?;
        let mut previous_vts: Option<u64> = None;
        for (position, event) in self.events.iter().enumerate() {
            // Contiguity + uniqueness + order in one check: the declared sequence
            // must equal the vector position, so duplicated/gapped/reordered
            // sequence metadata (the field ReplayEngine trusts) cannot pass.
            let expected = position as u64;
            if event.sequence != expected {
                return Err(ReplayError::NonContiguousSequence {
                    position,
                    declared: event.sequence,
                    expected,
                });
            }
            // Virtual timestamps are a monotonic (non-decreasing) counter.
            if let Some(previous) = previous_vts
                && event.virtual_ts < previous
            {
                return Err(ReplayError::NonMonotonicVirtualTimestamp {
                    sequence: event.sequence,
                    virtual_ts: event.virtual_ts,
                    previous,
                });
            }
            // Every event must fall within the declared capture window.
            if event.virtual_ts < self.capture_started_vts || event.virtual_ts > capture_ended_vts {
                return Err(ReplayError::VirtualTimestampOutOfBounds {
                    sequence: event.sequence,
                    virtual_ts: event.virtual_ts,
                    capture_started_vts: self.capture_started_vts,
                    capture_ended_vts,
                });
            }
            previous_vts = Some(event.virtual_ts);
        }
        Ok(())
    }

    /// bd-buocz: canonical, injective preimage that content-binds the full trace
    /// identity — session id, sequence counter, capture window, and EVERY event's
    /// canonical bytes in order. The old `format!("trace-{session}-events-{len}")`
    /// preimage bound only the session id and event COUNT, so two traces sharing a
    /// session and length but with different (or reordered) events collided.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        push_len_prefixed(&mut buf, self.session_id.as_bytes());
        buf.extend_from_slice(&self.next_sequence.to_be_bytes());
        buf.extend_from_slice(&self.capture_started_vts.to_be_bytes());
        match self.capture_ended_vts {
            Some(ended) => {
                buf.push(1);
                buf.extend_from_slice(&ended.to_be_bytes());
            }
            None => {
                buf.push(0);
                buf.extend_from_slice(&0u64.to_be_bytes());
            }
        }
        buf.extend_from_slice(&(self.events.len() as u64).to_be_bytes());
        for event in &self.events {
            push_len_prefixed(&mut buf, &event.canonical_bytes());
        }
        // Omit only the canonical empty witness, preserving existing valid
        // pre-witness IDs. Even a malformed zero-count digest must affect the
        // identity, although validate_for_replay rejects it before consumption.
        if self.deterministic_witness != DeterministicEventWitness::default() {
            push_len_prefixed(&mut buf, b"deterministic_witness");
            buf.extend_from_slice(&self.deterministic_witness.event_count.to_be_bytes());
            buf.extend_from_slice(&self.deterministic_witness.digest.to_be_bytes());
        }
        buf
    }

    pub fn derive_id(&self) -> EngineObjectId {
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            &self.canonical_bytes(),
        )
        .expect("operation should succeed for valid inputs")
    }

    /// Capture a floating-point result for deterministic replay.
    /// The f64 is stored as its IEEE 754 bit representation (u64 little-endian).
    pub fn capture_fp_result(
        &mut self,
        value: f64,
        virtual_ts: u64,
        component: impl Into<String>,
    ) -> u64 {
        let bits = value.to_bits();
        self.capture(
            NondeterminismSource::FloatingPointResult,
            bits.to_le_bytes().to_vec(),
            virtual_ts,
            component,
        )
    }
}

/// Encode an f64 as its IEEE 754 bit representation for trace storage.
pub fn encode_fp_for_trace(value: f64) -> Vec<u8> {
    value.to_bits().to_le_bytes().to_vec()
}

/// Decode an f64 from its IEEE 754 bit representation in a trace.
pub fn decode_fp_from_trace(bytes: &[u8]) -> Option<f64> {
    if bytes.len() == 8 {
        let bits = u64::from_le_bytes(bytes.try_into().ok()?);
        Some(f64::from_bits(bits))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Replay engine
// ---------------------------------------------------------------------------

/// Replay mode: how strictly to follow the trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReplayMode {
    /// Exact bit-stable replay: divergence is an error.
    Strict,
    /// Best-effort replay: log divergences but continue.
    BestEffort,
    /// Validation mode: compare live decisions against trace.
    Validate,
}

/// A divergence detected during replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayDivergence {
    pub sequence: u64,
    pub source: NondeterminismSource,
    pub expected_value: Vec<u8>,
    pub actual_value: Vec<u8>,
    pub virtual_ts: u64,
    pub severity: DivergenceSeverity,
}

/// How severe a replay divergence is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DivergenceSeverity {
    /// Benign: does not affect correctness (e.g. timing jitter).
    Benign,
    /// Warning: may affect behaviour but not safety.
    Warning,
    /// Critical: affects correctness or safety.
    Critical,
}

/// Replay engine state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEngine {
    pub mode: ReplayMode,
    pub trace: NondeterminismTrace,
    pub cursor: usize,
    pub divergences: Vec<ReplayDivergence>,
    pub replayed_events: u64,
    pub virtual_ts: u64,
}

/// Errors from replay operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayError {
    /// Trace exhausted: no more events to replay.
    TraceExhausted { cursor: usize, total: usize },
    /// Critical divergence in strict mode.
    CriticalDivergence {
        sequence: u64,
        source: NondeterminismSource,
    },
    /// Source mismatch: expected one source, got another.
    SourceMismatch {
        sequence: u64,
        expected: NondeterminismSource,
        actual: NondeterminismSource,
    },
    /// Trace not finalised.
    TraceNotFinalised,
    /// bd-buocz: an event's declared sequence does not match its position, so
    /// the trace has a duplicated, gapped, or reordered sequence.
    NonContiguousSequence {
        position: usize,
        declared: u64,
        expected: u64,
    },
    /// bd-buocz: `next_sequence` disagrees with the recorded event count, so the
    /// finalisation counter was forged or the event vector was truncated.
    NextSequenceMismatch {
        next_sequence: u64,
        event_count: u64,
    },
    /// bd-buocz: an event's virtual timestamp regresses below its predecessor's,
    /// so the monotonic virtual clock was violated.
    NonMonotonicVirtualTimestamp {
        sequence: u64,
        virtual_ts: u64,
        previous: u64,
    },
    /// bd-buocz: an event's virtual timestamp falls outside the capture window
    /// `[capture_started_vts, capture_ended_vts]`.
    VirtualTimestampOutOfBounds {
        sequence: u64,
        virtual_ts: u64,
        capture_started_vts: u64,
        capture_ended_vts: u64,
    },
    /// bd-buocz: the finalisation bound precedes the capture start, so the
    /// declared capture window is empty or inverted.
    InvalidFinalisationBounds {
        capture_started_vts: u64,
        capture_ended_vts: u64,
    },
    /// No decisions were folded, but the digest differs from the initial seed.
    InvalidEmptyDeterministicWitness { digest: u64 },
    /// bd-9vouw.18: the live run folded a different sequence of deterministic
    /// engine decisions (e.g. resolved a property along a different path).
    DeterministicWitnessMismatch {
        expected_count: u64,
        actual_count: u64,
    },
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TraceExhausted { cursor, total } => {
                write!(f, "trace exhausted at cursor {cursor} of {total}")
            }
            Self::CriticalDivergence { sequence, source } => {
                write!(
                    f,
                    "critical replay divergence at sequence {sequence} ({})",
                    source.as_str()
                )
            }
            Self::SourceMismatch {
                sequence,
                expected,
                actual,
            } => write!(
                f,
                "replay source mismatch at sequence {sequence}: expected {}, got {}",
                expected.as_str(),
                actual.as_str()
            ),
            Self::TraceNotFinalised => f.write_str("trace is not finalised"),
            Self::NonContiguousSequence {
                position,
                declared,
                expected,
            } => write!(
                f,
                "non-contiguous trace: event at position {position} declares sequence {declared} (expected {expected})"
            ),
            Self::NextSequenceMismatch {
                next_sequence,
                event_count,
            } => write!(
                f,
                "next_sequence {next_sequence} disagrees with recorded event count {event_count}"
            ),
            Self::NonMonotonicVirtualTimestamp {
                sequence,
                virtual_ts,
                previous,
            } => write!(
                f,
                "non-monotonic virtual timestamp at sequence {sequence}: {virtual_ts} regresses below previous {previous}"
            ),
            Self::VirtualTimestampOutOfBounds {
                sequence,
                virtual_ts,
                capture_started_vts,
                capture_ended_vts,
            } => write!(
                f,
                "virtual timestamp {virtual_ts} at sequence {sequence} is outside capture window [{capture_started_vts}, {capture_ended_vts}]"
            ),
            Self::InvalidFinalisationBounds {
                capture_started_vts,
                capture_ended_vts,
            } => write!(
                f,
                "invalid finalisation bounds: capture ended at {capture_ended_vts} before it started at {capture_started_vts}"
            ),
            Self::InvalidEmptyDeterministicWitness { digest } => write!(
                f,
                "invalid empty deterministic witness: zero folded decisions with noninitial digest {digest:016x}"
            ),
            Self::DeterministicWitnessMismatch {
                expected_count,
                actual_count,
            } => write!(
                f,
                "deterministic witness mismatch: recorded {expected_count} folded decisions, live run folded {actual_count} with a different digest"
            ),
        }
    }
}

impl ReplayEngine {
    /// Create a replay engine from a captured trace.
    pub fn new(trace: NondeterminismTrace, mode: ReplayMode) -> Self {
        Self {
            mode,
            trace,
            cursor: 0,
            divergences: Vec::new(),
            replayed_events: 0,
            virtual_ts: 0,
        }
    }

    /// Replay the next event, providing the live value for comparison.
    pub fn replay_next(
        &mut self,
        source: NondeterminismSource,
        live_value: &[u8],
    ) -> Result<Vec<u8>, ReplayError> {
        self.trace.validate_for_replay()?;

        if self.cursor >= self.trace.events.len() {
            return Err(ReplayError::TraceExhausted {
                cursor: self.cursor,
                total: self.trace.events.len(),
            });
        }

        let event = &self.trace.events[self.cursor];

        // Check source matches
        if event.source != source {
            return Err(ReplayError::SourceMismatch {
                sequence: event.sequence,
                expected: event.source.clone(),
                actual: source,
            });
        }

        // Compare values
        let traced_value = event.value.clone();
        if live_value != traced_value.as_slice() {
            let severity = classify_divergence(&source, &traced_value, live_value);
            let divergence = ReplayDivergence {
                sequence: event.sequence,
                source: source.clone(),
                expected_value: traced_value.clone(),
                actual_value: live_value.to_vec(),
                virtual_ts: event.virtual_ts,
                severity,
            };

            match self.mode {
                ReplayMode::Strict => {
                    // Strict mode rejects ALL divergences for true bit-stable replay
                    self.divergences.push(divergence);
                    return Err(ReplayError::CriticalDivergence {
                        sequence: event.sequence,
                        source,
                    });
                }
                ReplayMode::BestEffort | ReplayMode::Validate => {
                    self.divergences.push(divergence);
                }
            }
        }

        self.virtual_ts = event.virtual_ts;
        self.cursor += 1;
        self.replayed_events += 1;

        // In replay mode, return the traced value (not live) for determinism
        match self.mode {
            ReplayMode::Strict | ReplayMode::BestEffort => Ok(traced_value),
            ReplayMode::Validate => Ok(live_value.to_vec()),
        }
    }

    /// bd-9vouw.18: compare the live run's folded deterministic decisions with
    /// the recorded witness. Call once, after replaying every live event. A
    /// mismatch is always critical (it means the re-execution resolved
    /// properties or array lengths along a different path); Strict mode
    /// returns an error, the other modes record the divergence.
    pub fn verify_deterministic_witness(
        &mut self,
        live: &DeterministicEventWitness,
    ) -> Result<(), ReplayError> {
        // Witness-only traces never call replay_next, so this is also a replay
        // ingress: validate even when the two supplied witnesses are identical.
        self.trace.validate_for_replay()?;
        live.validate()?;
        let recorded = self.trace.deterministic_witness;
        if *live == recorded {
            return Ok(());
        }
        let mut expected_value = recorded.event_count.to_be_bytes().to_vec();
        expected_value.extend_from_slice(&recorded.digest.to_be_bytes());
        let mut actual_value = live.event_count.to_be_bytes().to_vec();
        actual_value.extend_from_slice(&live.digest.to_be_bytes());
        self.divergences.push(ReplayDivergence {
            sequence: self.trace.next_sequence,
            source: NondeterminismSource::PropertyResolution,
            expected_value,
            actual_value,
            virtual_ts: self.virtual_ts,
            severity: DivergenceSeverity::Critical,
        });
        match self.mode {
            ReplayMode::Strict => Err(ReplayError::DeterministicWitnessMismatch {
                expected_count: recorded.event_count,
                actual_count: live.event_count,
            }),
            ReplayMode::BestEffort | ReplayMode::Validate => Ok(()),
        }
    }

    /// Whether all trace events have been replayed.
    pub fn is_complete(&self) -> bool {
        self.trace.is_finalised() && self.cursor >= self.trace.events.len()
    }

    /// Remaining events to replay.
    pub fn remaining(&self) -> usize {
        self.trace.events.len().saturating_sub(self.cursor)
    }

    /// Total divergences detected.
    pub fn divergence_count(&self) -> usize {
        self.divergences.len()
    }

    /// Critical divergence count.
    pub fn critical_divergences(&self) -> usize {
        self.divergences
            .iter()
            .filter(|d| d.severity == DivergenceSeverity::Critical)
            .count()
    }

    pub fn derive_id(&self) -> EngineObjectId {
        // bd-buocz: bind the FULL trace content (not just its session id) plus the
        // replay position and mode, so replay engines over different traces — or
        // the same trace at a different cursor/mode — never collide to one id.
        let mut canonical = Vec::new();
        push_len_prefixed(&mut canonical, &self.trace.canonical_bytes());
        canonical.extend_from_slice(&(self.cursor as u64).to_be_bytes());
        canonical.extend_from_slice(&self.replayed_events.to_be_bytes());
        canonical.push(match self.mode {
            ReplayMode::Strict => 0,
            ReplayMode::BestEffort => 1,
            ReplayMode::Validate => 2,
        });
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            &canonical,
        )
        .expect("operation should succeed for valid inputs")
    }

    /// Replay a floating-point result, returning the traced value for determinism.
    /// In Strict/BestEffort mode, returns the traced f64.
    /// In Validate mode, returns the live f64.
    pub fn replay_fp_result(&mut self, live_value: f64) -> Result<f64, ReplayError> {
        let live_bytes = encode_fp_for_trace(live_value);
        let traced_bytes =
            self.replay_next(NondeterminismSource::FloatingPointResult, &live_bytes)?;
        decode_fp_from_trace(&traced_bytes).ok_or(ReplayError::TraceNotFinalised)
    }
}

/// Classify divergence severity based on source type and value difference.
fn classify_divergence(
    source: &NondeterminismSource,
    expected: &[u8],
    actual: &[u8],
) -> DivergenceSeverity {
    match source {
        NondeterminismSource::TimerRead | NondeterminismSource::UserInteractionTiming => {
            DivergenceSeverity::Benign
        }
        NondeterminismSource::ThreadSchedule => DivergenceSeverity::Warning,
        NondeterminismSource::FloatingPointResult => {
            // FP replay is a byte-stability contract. Any bit-level mismatch is
            // critical; ULP proximity is diagnostic context, not proof of
            // deterministic replay equivalence.
            if expected == actual {
                DivergenceSeverity::Benign
            } else {
                DivergenceSeverity::Critical
            }
        }
        NondeterminismSource::LaneSelectionRandom
        | NondeterminismSource::ExternalApiResponse
        | NondeterminismSource::ResourceCheck
        | NondeterminismSource::ArrayCacheInvalidation
        | NondeterminismSource::SecurityViolation
        | NondeterminismSource::PropertyResolution
        | NondeterminismSource::StackLimitEnforcement => DivergenceSeverity::Critical,
    }
}

// ---------------------------------------------------------------------------
// Failover controller
// ---------------------------------------------------------------------------

/// Failover strategy when the primary execution path fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FailoverStrategy {
    /// Switch to the baseline-safe lane immediately.
    ImmediateBaseline,
    /// Retry on the same lane once before failing over.
    RetryThenBaseline,
    /// Halt execution and report the failure.
    Halt,
}

/// Reason for failover.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FailoverReason {
    /// Lane exceeded its resource budget.
    BudgetExhausted {
        metric: String,
        value: u64,
        limit: u64,
    },
    /// Lane returned an error.
    LaneError { message: String },
    /// Lane entered safe mode.
    SafeModeTriggered,
    /// Timeout exceeded.
    Timeout { elapsed_us: u64, limit_us: u64 },
    /// Replay divergence during execution.
    ReplayDivergence { divergence_count: usize },
    /// Operator-initiated failover.
    Manual,
}

/// Record of a failover event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverRecord {
    pub sequence: u64,
    pub reason: FailoverReason,
    pub strategy: FailoverStrategy,
    pub from_component: String,
    pub to_component: String,
    pub virtual_ts: u64,
    pub success: bool,
}

impl FailoverRecord {
    pub fn derive_id(&self) -> EngineObjectId {
        let canonical = format!(
            "failover-{}-{}-{}",
            self.sequence, self.from_component, self.virtual_ts
        );
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            canonical.as_bytes(),
        )
        .expect("operation should succeed for valid inputs")
    }
}

/// Failover controller: manages deterministic failover decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverController {
    pub default_strategy: FailoverStrategy,
    /// Per-component strategy overrides.
    pub strategy_overrides: BTreeMap<String, FailoverStrategy>,
    pub records: Vec<FailoverRecord>,
    pub next_sequence: u64,
    pub total_failovers: u64,
    pub successful_failovers: u64,
    /// Maximum failovers before halting.
    pub max_failovers: u64,
    pub halted: bool,
}

impl FailoverController {
    pub fn new(default_strategy: FailoverStrategy, max_failovers: u64) -> Self {
        Self {
            default_strategy,
            strategy_overrides: BTreeMap::new(),
            records: Vec::new(),
            next_sequence: 0,
            total_failovers: 0,
            successful_failovers: 0,
            max_failovers,
            halted: false,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(FailoverStrategy::RetryThenBaseline, 10)
    }

    /// Set a strategy override for a specific component.
    pub fn set_override(&mut self, component: impl Into<String>, strategy: FailoverStrategy) {
        self.strategy_overrides.insert(component.into(), strategy);
    }

    /// Get the failover strategy for a component.
    pub fn strategy_for(&self, component: &str) -> FailoverStrategy {
        self.strategy_overrides
            .get(component)
            .copied()
            .unwrap_or(self.default_strategy)
    }

    /// Record a failover event.
    pub fn record_failover(
        &mut self,
        reason: FailoverReason,
        from_component: impl Into<String>,
        to_component: impl Into<String>,
        virtual_ts: u64,
        success: bool,
    ) -> Result<FailoverRecord, FailoverError> {
        if self.halted {
            return Err(FailoverError::Halted);
        }
        if self.total_failovers >= self.max_failovers {
            self.halted = true;
            return Err(FailoverError::MaxFailoversExceeded {
                count: self.total_failovers,
                limit: self.max_failovers,
            });
        }

        let from = from_component.into();
        let strategy = self.strategy_for(&from);

        let record = FailoverRecord {
            sequence: self.next_sequence,
            reason,
            strategy,
            from_component: from,
            to_component: to_component.into(),
            virtual_ts,
            success,
        };

        self.next_sequence = self.next_sequence.saturating_add(1);
        self.total_failovers = self.total_failovers.saturating_add(1);
        if success {
            self.successful_failovers = self.successful_failovers.saturating_add(1);
        }
        self.records.push(record.clone());

        Ok(record)
    }

    /// Success rate in millionths.
    pub fn success_rate_millionths(&self) -> i64 {
        if self.total_failovers == 0 {
            return MILLION;
        }
        (self.successful_failovers as i128 * MILLION as i128 / self.total_failovers as i128) as i64
    }

    pub fn derive_id(&self) -> EngineObjectId {
        let canonical = format!("failover-ctrl-seq-{}", self.next_sequence);
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            canonical.as_bytes(),
        )
        .expect("operation should succeed for valid inputs")
    }
}

/// Errors from failover operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailoverError {
    /// Controller is halted due to too many failovers.
    Halted,
    /// Maximum failover count exceeded.
    MaxFailoversExceeded { count: u64, limit: u64 },
}

// ---------------------------------------------------------------------------
// Incident artifact bundle
// ---------------------------------------------------------------------------

/// Severity of an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IncidentSeverity {
    /// Informational: no user impact.
    Info,
    /// Warning: degraded but functional.
    Warning,
    /// Error: user-visible impact.
    Error,
    /// Critical: requires immediate attention.
    Critical,
}

impl IncidentSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

/// An artifact included in an incident bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentArtifact {
    pub name: String,
    pub kind: ArtifactKind,
    pub data: Vec<u8>,
    pub content_hash: String,
}

/// Kind of artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ArtifactKind {
    /// Nondeterminism trace for replay.
    NondeterminismTrace,
    /// Decision log from the router.
    DecisionLog,
    /// Failover records.
    FailoverLog,
    /// Signal graph snapshot.
    SignalGraphSnapshot,
    /// DOM state snapshot.
    DomSnapshot,
    /// Performance metrics.
    PerformanceMetrics,
    /// Configuration at time of incident.
    Configuration,
    /// Replay divergence report.
    DivergenceReport,
}

impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NondeterminismTrace => "nondeterminism_trace",
            Self::DecisionLog => "decision_log",
            Self::FailoverLog => "failover_log",
            Self::SignalGraphSnapshot => "signal_graph_snapshot",
            Self::DomSnapshot => "dom_snapshot",
            Self::PerformanceMetrics => "performance_metrics",
            Self::Configuration => "configuration",
            Self::DivergenceReport => "divergence_report",
        }
    }
}

impl IncidentArtifact {
    pub fn new(name: impl Into<String>, kind: ArtifactKind, data: Vec<u8>) -> Self {
        let hash = compute_simple_hash(&data);
        Self {
            name: name.into(),
            kind,
            data,
            content_hash: hash,
        }
    }

    pub fn derive_id(&self) -> EngineObjectId {
        let canonical = format!("artifact-{}-{}", self.name, self.content_hash);
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            canonical.as_bytes(),
        )
        .expect("operation should succeed for valid inputs")
    }
}

/// Incident artifact bundle: everything needed for postmortem analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentBundle {
    pub incident_id: String,
    pub severity: IncidentSeverity,
    pub summary: String,
    pub trigger_component: String,
    pub virtual_ts: u64,
    pub artifacts: Vec<IncidentArtifact>,
    pub tags: Vec<String>,
    pub bundle_hash: String,
}

impl IncidentBundle {
    pub fn new(
        incident_id: impl Into<String>,
        severity: IncidentSeverity,
        summary: impl Into<String>,
        trigger_component: impl Into<String>,
        virtual_ts: u64,
    ) -> Self {
        Self {
            incident_id: incident_id.into(),
            severity,
            summary: summary.into(),
            trigger_component: trigger_component.into(),
            virtual_ts,
            artifacts: Vec::new(),
            tags: Vec::new(),
            bundle_hash: String::new(),
        }
    }

    /// Add an artifact to the bundle.
    pub fn add_artifact(&mut self, artifact: IncidentArtifact) {
        self.artifacts.push(artifact);
    }

    /// Add a tag.
    pub fn add_tag(&mut self, tag: impl Into<String>) {
        let t = tag.into();
        if !self.tags.contains(&t) {
            self.tags.push(t);
        }
    }

    /// Finalise the bundle by computing its hash.
    pub fn finalise(&mut self) {
        let mut content = Vec::new();
        content.extend_from_slice(self.incident_id.as_bytes());
        content.extend_from_slice(self.severity.as_str().as_bytes());
        for artifact in &self.artifacts {
            content.extend_from_slice(artifact.content_hash.as_bytes());
        }
        self.bundle_hash = compute_simple_hash(&content);
    }

    /// Whether the bundle has been finalised.
    pub fn is_finalised(&self) -> bool {
        !self.bundle_hash.is_empty()
    }

    /// Artifact count.
    pub fn artifact_count(&self) -> usize {
        self.artifacts.len()
    }

    /// Total data size across all artifacts.
    pub fn total_data_size(&self) -> usize {
        self.artifacts.iter().map(|a| a.data.len()).sum()
    }

    pub fn derive_id(&self) -> EngineObjectId {
        let canonical = format!("bundle-{}-{}", self.incident_id, self.severity.as_str());
        derive_id(
            ObjectDomain::EvidenceRecord,
            "replay",
            &replay_schema(),
            canonical.as_bytes(),
        )
        .expect("operation should succeed for valid inputs")
    }
}

// ---------------------------------------------------------------------------
// Incident bundle builder (convenience)
// ---------------------------------------------------------------------------

/// Builder for constructing incident bundles from replay/failover state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentBundleBuilder {
    incident_id: String,
    severity: IncidentSeverity,
    summary: String,
    trigger_component: String,
    virtual_ts: u64,
    include_trace: bool,
    include_decisions: bool,
    include_failovers: bool,
    include_divergences: bool,
}

impl IncidentBundleBuilder {
    pub fn new(
        incident_id: impl Into<String>,
        severity: IncidentSeverity,
        summary: impl Into<String>,
        trigger_component: impl Into<String>,
        virtual_ts: u64,
    ) -> Self {
        Self {
            incident_id: incident_id.into(),
            severity,
            summary: summary.into(),
            trigger_component: trigger_component.into(),
            virtual_ts,
            include_trace: true,
            include_decisions: true,
            include_failovers: true,
            include_divergences: true,
        }
    }

    pub fn with_trace(mut self, include: bool) -> Self {
        self.include_trace = include;
        self
    }

    pub fn with_decisions(mut self, include: bool) -> Self {
        self.include_decisions = include;
        self
    }

    pub fn with_failovers(mut self, include: bool) -> Self {
        self.include_failovers = include;
        self
    }

    pub fn with_divergences(mut self, include: bool) -> Self {
        self.include_divergences = include;
        self
    }

    /// Build the bundle from replay engine and failover controller state.
    pub fn build(
        &self,
        trace: Option<&NondeterminismTrace>,
        replay: Option<&ReplayEngine>,
        failover: Option<&FailoverController>,
    ) -> IncidentBundle {
        let mut bundle = IncidentBundle::new(
            &self.incident_id,
            self.severity,
            &self.summary,
            &self.trigger_component,
            self.virtual_ts,
        );

        if self.include_trace
            && let Some(t) = trace
        {
            let data = serde_json::to_vec(t).expect("serialization should succeed");
            bundle.add_artifact(IncidentArtifact::new(
                "nondeterminism_trace",
                ArtifactKind::NondeterminismTrace,
                data,
            ));
        }

        if self.include_failovers
            && let Some(fc) = failover
        {
            let data = serde_json::to_vec(&fc.records).expect("serialization should succeed");
            bundle.add_artifact(IncidentArtifact::new(
                "failover_log",
                ArtifactKind::FailoverLog,
                data,
            ));
        }

        if self.include_divergences
            && let Some(re) = replay
            && !re.divergences.is_empty()
        {
            let data = serde_json::to_vec(&re.divergences).expect("serialization should succeed");
            bundle.add_artifact(IncidentArtifact::new(
                "divergence_report",
                ArtifactKind::DivergenceReport,
                data,
            ));
        }

        bundle.add_tag("auto-generated");
        bundle.add_tag(self.severity.as_str());
        bundle.finalise();
        bundle
    }
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

/// Deterministic content hash for incident artifacts.
///
/// Uses the collision-resistant hash from `hash_tiers` rather than a
/// non-cryptographic hash, so incident bundles are tamper-evident.
fn compute_simple_hash(data: &[u8]) -> String {
    hex::encode(crate::hash_tiers::ContentHash::compute(data).as_bytes())
}

// ---------------------------------------------------------------------------
// Specialization-aware replay identity + safe-mode kill switch (bd-fqlfw.9.3)
// ---------------------------------------------------------------------------
//
// E9.T3: determinism is an ACTIVATION GATE, not a casualty. Replay identity
// binds the nondeterminism trace to the execution lane the run took
// (baseline, or specialized with specific chain-receipt hashes from the
// E9.T2 equivalence lane), so a replay either reproduces the exact same
// specialization or is forced onto the baseline lane with an explicit,
// typed reason — never silently a different path. A safe-mode kill switch
// disables ALL specializations regardless of proof state.
//
// Shadow-first: nothing here is wired into the live orchestrator capture
// path in v1 (traces of existing runs remain byte-identical). The lane
// record is captured via the existing `LaneSelectionRandom` source with a
// dedicated component tag, so a lane change in a lane-aware trace is a
// Critical divergence under the existing strict-replay rules.

/// Component tag for specialization-lane trace events.
pub const E9_SPECIALIZATION_LANE_COMPONENT: &str = "e9.specialization_lane";

/// Schema version for the specialization lane record.
pub const SPECIALIZATION_LANE_SCHEMA_VERSION: &str = "franken-engine.specialization-lane.v1";

/// Schema version for the specialization-aware replay identity.
pub const SPECIALIZATION_REPLAY_IDENTITY_SCHEMA_VERSION: &str =
    "franken-engine.specialization-replay-identity.v1";

/// Canonical lane names.
pub const SPECIALIZATION_LANE_BASELINE: &str = "baseline";
pub const SPECIALIZATION_LANE_SPECIALIZED: &str = "specialized";

/// Length-prefixed (big-endian) content hash over a list of string fields,
/// matching the E9 lane discipline. This module's legacy identity strings
/// are not length-prefixed; every new specialization-identity hash is.
fn length_prefixed_hash_hex(fields: &[&str]) -> String {
    let mut seed = Vec::new();
    for field in fields {
        seed.extend_from_slice(&(field.len() as u64).to_be_bytes());
        seed.extend_from_slice(field.as_bytes());
    }
    compute_simple_hash(&seed)
}

/// Which execution lane a run took, plus the specialization chain-receipt
/// hashes (E9.T2 `ChainPersistenceOutcome::chain_receipt_id_hex`) that
/// justify it. An empty receipt set is only legal on the baseline lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecializationLaneRecord {
    /// Schema version pin.
    pub schema_version: String,
    /// `baseline` or `specialized`.
    pub lane: String,
    /// Content hash (hex) of the executed IR3 program.
    pub executed_ir3_hash_hex: String,
    /// Security epoch the run executed under.
    pub policy_epoch: u64,
    /// Sorted, deduplicated chain-receipt hashes (hex) of every active
    /// specialization. Empty on the baseline lane.
    pub specialization_receipt_hashes: Vec<String>,
}

impl SpecializationLaneRecord {
    /// Baseline lane: no specializations active.
    pub fn baseline(executed_ir3_hash_hex: impl Into<String>, policy_epoch: u64) -> Self {
        Self {
            schema_version: SPECIALIZATION_LANE_SCHEMA_VERSION.to_string(),
            lane: SPECIALIZATION_LANE_BASELINE.to_string(),
            executed_ir3_hash_hex: executed_ir3_hash_hex.into(),
            policy_epoch,
            specialization_receipt_hashes: Vec::new(),
        }
    }

    /// Specialized lane with the given chain-receipt hashes (sorted and
    /// deduplicated for a canonical identity).
    pub fn specialized(
        executed_ir3_hash_hex: impl Into<String>,
        policy_epoch: u64,
        mut receipt_hashes: Vec<String>,
    ) -> Self {
        receipt_hashes.sort();
        receipt_hashes.dedup();
        Self {
            schema_version: SPECIALIZATION_LANE_SCHEMA_VERSION.to_string(),
            lane: SPECIALIZATION_LANE_SPECIALIZED.to_string(),
            executed_ir3_hash_hex: executed_ir3_hash_hex.into(),
            policy_epoch,
            specialization_receipt_hashes: receipt_hashes,
        }
    }

    /// Whether this record is the baseline lane.
    pub fn is_baseline(&self) -> bool {
        self.lane == SPECIALIZATION_LANE_BASELINE
    }

    /// Deterministic identity hash (hex) over every field, length-prefixed.
    pub fn identity_hash_hex(&self) -> String {
        let epoch = self.policy_epoch.to_string();
        let mut fields: Vec<&str> = vec![
            &self.schema_version,
            &self.lane,
            &self.executed_ir3_hash_hex,
            &epoch,
        ];
        for hash in &self.specialization_receipt_hashes {
            fields.push(hash);
        }
        length_prefixed_hash_hex(&fields)
    }

    /// Canonical bytes for trace capture.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Decode a lane record from trace-event bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

impl NondeterminismTrace {
    /// Record which execution lane this run took. Captured through the
    /// existing `LaneSelectionRandom` source (a lane choice IS lane
    /// nondeterminism) with the dedicated specialization component tag, so
    /// strict replay treats a lane change as a Critical divergence.
    pub fn capture_specialization_lane(
        &mut self,
        lane: &SpecializationLaneRecord,
        virtual_ts: u64,
    ) -> u64 {
        self.capture(
            NondeterminismSource::LaneSelectionRandom,
            lane.encode(),
            virtual_ts,
            E9_SPECIALIZATION_LANE_COMPONENT,
        )
    }

    /// The lane record captured in this trace, if any. `None` means the
    /// trace predates lane-aware capture (a legacy baseline-only run).
    pub fn recorded_specialization_lane(&self) -> Option<SpecializationLaneRecord> {
        self.events
            .iter()
            .find(|event| {
                event.source == NondeterminismSource::LaneSelectionRandom
                    && event.component == E9_SPECIALIZATION_LANE_COMPONENT
            })
            .and_then(|event| SpecializationLaneRecord::decode(&event.value))
    }
}

/// Specialization-aware replay identity: binds the full trace content (not
/// just its length) to the execution lane and its receipt hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecializationReplayIdentity {
    /// Schema version pin.
    pub schema_version: String,
    /// Session id of the underlying trace.
    pub trace_session_id: String,
    /// Number of events in the trace.
    pub trace_event_count: u64,
    /// Length-prefixed content hash (hex) over every trace event.
    pub trace_content_hash_hex: String,
    /// Identity hash (hex) of the lane record.
    pub lane_identity_hash_hex: String,
    /// Combined replay-identity hash (hex).
    pub identity_hash_hex: String,
}

/// Compute the specialization-aware replay identity for a finalised trace
/// and the lane it ran on.
///
/// Pure read-only: consumes the trace by shared reference and never mutates
/// it, so it can be computed for existing baseline runs without touching
/// replay byte-identity.
pub fn compute_replay_identity(
    trace: &NondeterminismTrace,
    lane: &SpecializationLaneRecord,
) -> Result<SpecializationReplayIdentity, ReplayError> {
    if !trace.is_finalised() {
        return Err(ReplayError::TraceNotFinalised);
    }
    let mut seed = Vec::new();
    for event in &trace.events {
        let value_hex = hex::encode(&event.value);
        for field in [
            event.sequence.to_string().as_str(),
            event.source.as_str(),
            value_hex.as_str(),
            event.virtual_ts.to_string().as_str(),
            event.component.as_str(),
        ] {
            seed.extend_from_slice(&(field.len() as u64).to_be_bytes());
            seed.extend_from_slice(field.as_bytes());
        }
    }
    let trace_content_hash_hex = compute_simple_hash(&seed);
    let lane_identity_hash_hex = lane.identity_hash_hex();
    let event_count = trace.events.len() as u64;
    let identity_hash_hex = length_prefixed_hash_hex(&[
        SPECIALIZATION_REPLAY_IDENTITY_SCHEMA_VERSION,
        &trace.session_id,
        &event_count.to_string(),
        &trace_content_hash_hex,
        &lane_identity_hash_hex,
    ]);
    Ok(SpecializationReplayIdentity {
        schema_version: SPECIALIZATION_REPLAY_IDENTITY_SCHEMA_VERSION.to_string(),
        trace_session_id: trace.session_id.clone(),
        trace_event_count: event_count,
        trace_content_hash_hex,
        lane_identity_hash_hex,
        identity_hash_hex,
    })
}

/// Safe-mode kill switch: while engaged, EVERY specialization is disabled
/// and execution is forced onto the baseline lane regardless of proof state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecializationKillSwitch {
    /// Whether safe mode is engaged.
    pub safe_mode: bool,
    /// Operator-auditable reason, when engaged.
    pub reason: Option<String>,
}

impl SpecializationKillSwitch {
    /// Safe mode engaged with a reason.
    pub fn engaged(reason: impl Into<String>) -> Self {
        Self {
            safe_mode: true,
            reason: Some(reason.into()),
        }
    }

    /// Safe mode not engaged: lane resolution falls through to proof checks.
    pub fn disengaged() -> Self {
        Self {
            safe_mode: false,
            reason: None,
        }
    }
}

/// Why a run was forced onto the baseline lane (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BaselineForcedReason {
    /// The kill switch is engaged: all specializations disabled.
    SafeMode,
    /// A requested receipt hash has no verified proof for the current epoch.
    MissingReceipt { receipt_hash_hex: String },
    /// The lane's proof epoch does not match the current epoch.
    StaleProofEpoch { lane_epoch: u64, current_epoch: u64 },
    /// The live lane does not match the recorded lane identity.
    ReceiptMismatch {
        expected_identity_hash_hex: String,
        actual_identity_hash_hex: String,
    },
    /// The lane record is internally inconsistent or unverifiable.
    UnknownProofState { detail: String },
    /// The trace carries no lane record but a specialized lane was requested.
    NoRecordedLane,
}

/// Resolve the effective execution lane, fail-closed.
///
/// Baseline requests pass through. Specialized requests are allowed only
/// when the kill switch is disengaged, the lane epoch matches the current
/// epoch, the receipt set is non-empty, and every receipt hash appears in
/// `verified_receipt_hashes`. Anything else forces the baseline lane with a
/// typed reason.
pub fn resolve_execution_lane(
    kill_switch: &SpecializationKillSwitch,
    requested: &SpecializationLaneRecord,
    current_epoch: u64,
    verified_receipt_hashes: &[String],
) -> (SpecializationLaneRecord, Option<BaselineForcedReason>) {
    let forced_baseline =
        SpecializationLaneRecord::baseline(requested.executed_ir3_hash_hex.clone(), current_epoch);
    if kill_switch.safe_mode {
        return (forced_baseline, Some(BaselineForcedReason::SafeMode));
    }
    if requested.is_baseline() {
        return (requested.clone(), None);
    }
    if requested.lane != SPECIALIZATION_LANE_SPECIALIZED {
        return (
            forced_baseline,
            Some(BaselineForcedReason::UnknownProofState {
                detail: format!("unknown lane kind: {}", requested.lane),
            }),
        );
    }
    if requested.specialization_receipt_hashes.is_empty() {
        return (
            forced_baseline,
            Some(BaselineForcedReason::UnknownProofState {
                detail: "specialized lane with empty receipt set".to_string(),
            }),
        );
    }
    if requested.policy_epoch != current_epoch {
        return (
            forced_baseline,
            Some(BaselineForcedReason::StaleProofEpoch {
                lane_epoch: requested.policy_epoch,
                current_epoch,
            }),
        );
    }
    for receipt_hash in &requested.specialization_receipt_hashes {
        if !verified_receipt_hashes.contains(receipt_hash) {
            return (
                forced_baseline,
                Some(BaselineForcedReason::MissingReceipt {
                    receipt_hash_hex: receipt_hash.clone(),
                }),
            );
        }
    }
    (requested.clone(), None)
}

/// Outcome of the strict-replay lane rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayLaneOutcome {
    /// The replay runs the exact lane the trace recorded.
    SameLaneReproduced {
        identity: SpecializationReplayIdentity,
    },
    /// The replay is forced onto the baseline lane. When the recorded run
    /// was specialized, the caller MUST verify output equivalence between
    /// the recorded run and the forced-baseline replay before trusting it.
    ForcedBaseline {
        reason: BaselineForcedReason,
        requires_output_equivalence: bool,
        identity: SpecializationReplayIdentity,
    },
}

/// Enforce the E9.T3 strict-replay lane rule for a recorded trace: either
/// the replay reproduces the same specialization lane (identity included in
/// the replay-identity hash), or it is forced onto the baseline lane with a
/// typed reason — never silently a different path.
///
/// A trace with no lane record is a legacy baseline run: replaying it on
/// the baseline lane reproduces it; requesting a specialized replay of it
/// is refused (`NoRecordedLane`).
pub fn enforce_strict_replay_lane(
    trace: &NondeterminismTrace,
    live_lane: &SpecializationLaneRecord,
    kill_switch: &SpecializationKillSwitch,
    current_epoch: u64,
    verified_receipt_hashes: &[String],
) -> Result<ReplayLaneOutcome, ReplayError> {
    let recorded = trace.recorded_specialization_lane();
    let (effective, forced) = resolve_execution_lane(
        kill_switch,
        live_lane,
        current_epoch,
        verified_receipt_hashes,
    );

    match recorded {
        None => {
            if effective.is_baseline() && forced.is_none() {
                let identity = compute_replay_identity(trace, &effective)?;
                Ok(ReplayLaneOutcome::SameLaneReproduced { identity })
            } else {
                let baseline = SpecializationLaneRecord::baseline(
                    live_lane.executed_ir3_hash_hex.clone(),
                    current_epoch,
                );
                let identity = compute_replay_identity(trace, &baseline)?;
                Ok(ReplayLaneOutcome::ForcedBaseline {
                    reason: forced.unwrap_or(BaselineForcedReason::NoRecordedLane),
                    // The recorded run was baseline (no lane record), so a
                    // forced-baseline replay follows the recorded path.
                    requires_output_equivalence: false,
                    identity,
                })
            }
        }
        Some(recorded_lane) => {
            if let Some(reason) = forced {
                let identity = compute_replay_identity(trace, &effective)?;
                return Ok(ReplayLaneOutcome::ForcedBaseline {
                    reason,
                    requires_output_equivalence: !recorded_lane.is_baseline(),
                    identity,
                });
            }
            if effective.identity_hash_hex() == recorded_lane.identity_hash_hex() {
                let identity = compute_replay_identity(trace, &effective)?;
                Ok(ReplayLaneOutcome::SameLaneReproduced { identity })
            } else {
                let baseline = SpecializationLaneRecord::baseline(
                    recorded_lane.executed_ir3_hash_hex.clone(),
                    current_epoch,
                );
                let identity = compute_replay_identity(trace, &baseline)?;
                Ok(ReplayLaneOutcome::ForcedBaseline {
                    reason: BaselineForcedReason::ReceiptMismatch {
                        expected_identity_hash_hex: recorded_lane.identity_hash_hex(),
                        actual_identity_hash_hex: effective.identity_hash_hex(),
                    },
                    requires_output_equivalence: !recorded_lane.is_baseline(),
                    identity,
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- NondeterminismSource --

    #[test]
    fn source_as_str_all_variants() {
        for source in &NondeterminismSource::ALL {
            let s = source.as_str();
            assert!(!s.is_empty());
        }
    }

    #[test]
    fn source_serde_roundtrip() {
        for source in &NondeterminismSource::ALL {
            let json = serde_json::to_string(source).expect("serialize derived Serialize");
            let back: NondeterminismSource =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*source, back);
        }
    }

    // -- NondeterminismTrace --

    #[test]
    fn trace_new_empty() {
        let trace = NondeterminismTrace::new("session-1");
        assert_eq!(trace.event_count(), 0);
        assert!(!trace.is_finalised());
    }

    #[test]
    fn trace_capture_events() {
        let mut trace = NondeterminismTrace::new("session-1");
        let seq0 = trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        let seq1 = trace.capture(
            NondeterminismSource::TimerRead,
            vec![0, 0, 0, 1],
            200,
            "scheduler",
        );
        assert_eq!(seq0, 0);
        assert_eq!(seq1, 1);
        assert_eq!(trace.event_count(), 2);
    }

    #[test]
    fn trace_finalise() {
        let mut trace = NondeterminismTrace::new("session-1");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clock");
        trace.finalise(200);
        assert!(trace.is_finalised());
        assert_eq!(trace.capture_ended_vts, Some(200));
    }

    #[test]
    fn trace_derive_id_stable() {
        let t1 = NondeterminismTrace::new("s1");
        let t2 = NondeterminismTrace::new("s1");
        assert_eq!(t1.derive_id(), t2.derive_id());
    }

    #[test]
    fn trace_serde_roundtrip() {
        let mut trace = NondeterminismTrace::new("session-1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        let json = serde_json::to_string(&trace).expect("serialize derived Serialize");
        let back: NondeterminismTrace =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(trace, back);
    }

    // -- TraceEvent --

    #[test]
    fn trace_event_derive_id() {
        let event = TraceEvent {
            sequence: 0,
            source: NondeterminismSource::TimerRead,
            value: vec![1, 2, 3],
            virtual_ts: 100,
            component: "clock".to_string(),
        };
        let id1 = event.derive_id();
        let id2 = event.derive_id();
        assert_eq!(id1, id2);
    }

    // -- ReplayEngine --

    #[test]
    fn replay_empty_trace_exhausted() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.finalise(0);
        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[1]);
        assert!(matches!(result, Err(ReplayError::TraceExhausted { .. })));
    }

    #[test]
    fn replay_unfinalised_trace_rejected() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clock");

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[1]);
        assert!(matches!(result, Err(ReplayError::TraceNotFinalised)));
        assert!(!engine.is_complete());
    }

    // ── bd-buocz: fail-closed structural validation + content-bound IDs ──

    /// A well-formed dense/monotonic finalised trace (and the empty finalised
    /// trace) must still validate — the hardening must not reject honest traces.
    #[test]
    fn validate_accepts_wellformed_trace_bd_buocz() {
        let mut trace = NondeterminismTrace::new("ok");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "clk");
        trace.capture(NondeterminismSource::ResourceCheck, vec![2], 10, "budget");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![3],
            20,
            "router",
        );
        trace.finalise(30);
        trace
            .validate_for_replay()
            .expect("wellformed trace validates");

        let mut empty = NondeterminismTrace::new("empty");
        empty.finalise(0);
        empty
            .validate_for_replay()
            .expect("empty finalised trace validates");
    }

    fn wellformed_pair_bd_buocz() -> NondeterminismTrace {
        let mut trace = NondeterminismTrace::new("adv");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clk");
        trace.capture(NondeterminismSource::TimerRead, vec![2], 200, "clk");
        trace.finalise(300);
        trace.validate_for_replay().expect("base trace is valid");
        trace
    }

    #[test]
    fn validate_rejects_gapped_sequence_bd_buocz() {
        let mut trace = wellformed_pair_bd_buocz();
        trace.events[1].sequence = 5; // gap: position 1 no longer declares 1
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::NonContiguousSequence {
                position: 1,
                declared: 5,
                expected: 1
            })
        ));
    }

    #[test]
    fn validate_rejects_duplicate_sequence_bd_buocz() {
        let mut trace = wellformed_pair_bd_buocz();
        trace.events[1].sequence = 0; // duplicate of position 0
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::NonContiguousSequence { position: 1, .. })
        ));
    }

    #[test]
    fn validate_rejects_reordered_sequence_bd_buocz() {
        let mut trace = wellformed_pair_bd_buocz();
        trace.events.swap(0, 1); // vector[0] now declares sequence 1
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::NonContiguousSequence {
                position: 0,
                declared: 1,
                expected: 0
            })
        ));
    }

    #[test]
    fn validate_rejects_next_sequence_mismatch_bd_buocz() {
        let mut trace = wellformed_pair_bd_buocz();
        trace.next_sequence = 99; // forged finalisation counter
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::NextSequenceMismatch {
                next_sequence: 99,
                event_count: 2
            })
        ));
    }

    #[test]
    fn validate_rejects_regressing_virtual_ts_bd_buocz() {
        let mut trace = wellformed_pair_bd_buocz();
        trace.events[1].virtual_ts = 50; // regresses below previous (100)
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::NonMonotonicVirtualTimestamp {
                sequence: 1,
                virtual_ts: 50,
                previous: 100
            })
        ));
    }

    #[test]
    fn validate_rejects_out_of_window_virtual_ts_bd_buocz() {
        let mut trace = NondeterminismTrace::new("oob");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clk");
        trace.finalise(50); // event vts 100 exceeds capture end 50
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::VirtualTimestampOutOfBounds {
                sequence: 0,
                virtual_ts: 100,
                capture_started_vts: 0,
                capture_ended_vts: 50
            })
        ));
    }

    #[test]
    fn validate_rejects_inverted_finalisation_bounds_bd_buocz() {
        let mut trace = NondeterminismTrace::new("inverted");
        trace.capture_started_vts = 200;
        trace.finalise(100); // ended before started
        assert!(matches!(
            trace.validate_for_replay(),
            Err(ReplayError::InvalidFinalisationBounds {
                capture_started_vts: 200,
                capture_ended_vts: 100
            })
        ));
    }

    /// A forged trace must be refused at the ReplayEngine consume boundary too,
    /// not merely by a direct validate call.
    #[test]
    fn replay_next_refuses_forged_trace_bd_buocz() {
        let mut trace = wellformed_pair_bd_buocz();
        trace.events.swap(0, 1);
        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[2]);
        assert!(matches!(
            result,
            Err(ReplayError::NonContiguousSequence { .. })
        ));
    }

    #[test]
    fn trace_event_id_binds_value_and_component_bd_buocz() {
        let base = TraceEvent {
            sequence: 0,
            source: NondeterminismSource::TimerRead,
            value: vec![1, 2, 3],
            virtual_ts: 100,
            component: "clock".to_string(),
        };
        let same = base.clone();
        let diff_value = TraceEvent {
            value: vec![1, 2, 4],
            ..base.clone()
        };
        let diff_component = TraceEvent {
            component: "timer".to_string(),
            ..base.clone()
        };
        assert_eq!(
            base.derive_id(),
            same.derive_id(),
            "identical events share id"
        );
        assert_ne!(
            base.derive_id(),
            diff_value.derive_id(),
            "value must be content-bound"
        );
        assert_ne!(
            base.derive_id(),
            diff_component.derive_id(),
            "component must be content-bound"
        );
    }

    #[test]
    fn trace_id_binds_event_content_and_order_bd_buocz() {
        // Same session id and event COUNT, different payloads: must NOT collide.
        let mut a = NondeterminismTrace::new("collide");
        a.capture(NondeterminismSource::TimerRead, vec![1], 10, "clk");
        let mut b = NondeterminismTrace::new("collide");
        b.capture(NondeterminismSource::TimerRead, vec![2], 10, "clk");
        assert_ne!(
            a.derive_id(),
            b.derive_id(),
            "distinct event payloads must yield distinct trace ids"
        );

        // Same events, different order: must NOT collide.
        let mut c = NondeterminismTrace::new("order");
        c.capture(NondeterminismSource::TimerRead, vec![1], 10, "clk");
        c.capture(NondeterminismSource::ResourceCheck, vec![2], 20, "budget");
        let mut d = NondeterminismTrace::new("order");
        d.capture(NondeterminismSource::ResourceCheck, vec![2], 10, "budget");
        d.capture(NondeterminismSource::TimerRead, vec![1], 20, "clk");
        assert_ne!(
            c.derive_id(),
            d.derive_id(),
            "reordered events must yield distinct trace ids"
        );
    }

    #[test]
    fn replay_engine_id_binds_trace_content_bd_buocz() {
        let mut a = NondeterminismTrace::new("s");
        a.capture(NondeterminismSource::TimerRead, vec![1], 10, "clk");
        a.finalise(20);
        let mut b = NondeterminismTrace::new("s");
        b.capture(NondeterminismSource::TimerRead, vec![9], 10, "clk");
        b.finalise(20);
        let ea = ReplayEngine::new(a, ReplayMode::Strict);
        let eb = ReplayEngine::new(b, ReplayMode::Strict);
        assert_ne!(
            ea.derive_id(),
            eb.derive_id(),
            "replay engines over distinct traces must not collide"
        );
    }

    #[test]
    fn replay_exact_match() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let result = engine
            .replay_next(NondeterminismSource::LaneSelectionRandom, &[42])
            .expect("operation should succeed for valid inputs");
        assert_eq!(result, vec![42]);
        assert!(engine.is_complete());
        assert_eq!(engine.divergence_count(), 0);
    }

    #[test]
    fn replay_source_mismatch() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[42]);
        assert!(matches!(result, Err(ReplayError::SourceMismatch { .. })));
    }

    #[test]
    fn replay_strict_critical_divergence() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let result = engine.replay_next(NondeterminismSource::LaneSelectionRandom, &[99]);
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
        assert_eq!(engine.critical_divergences(), 1);
    }

    #[test]
    fn replay_strict_benign_divergence_continues() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clock");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        // Timer divergence is benign, but Strict mode now rejects ALL divergences
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[2]);
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn replay_best_effort_logs_divergences() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::BestEffort);
        let result = engine
            .replay_next(NondeterminismSource::LaneSelectionRandom, &[99])
            .expect("operation should succeed for valid inputs");
        // Returns traced value in best-effort mode
        assert_eq!(result, vec![42]);
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn replay_validate_uses_live_value() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Validate);
        let result = engine
            .replay_next(NondeterminismSource::LaneSelectionRandom, &[99])
            .expect("operation should succeed for valid inputs");
        // Validate mode returns live value
        assert_eq!(result, vec![99]);
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn replay_multi_event_sequence() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![10],
            100,
            "router",
        );
        trace.capture(NondeterminismSource::TimerRead, vec![20], 200, "clock");
        trace.capture(NondeterminismSource::ResourceCheck, vec![30], 300, "budget");
        trace.finalise(400);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        assert_eq!(engine.remaining(), 3);

        engine
            .replay_next(NondeterminismSource::LaneSelectionRandom, &[10])
            .expect("operation should succeed for valid inputs");
        assert_eq!(engine.remaining(), 2);

        engine
            .replay_next(NondeterminismSource::TimerRead, &[20])
            .expect("operation should succeed for valid inputs");
        engine
            .replay_next(NondeterminismSource::ResourceCheck, &[30])
            .expect("operation should succeed for valid inputs");

        assert!(engine.is_complete());
        assert_eq!(engine.replayed_events, 3);
    }

    #[test]
    fn replay_derive_id_stable() {
        let trace = NondeterminismTrace::new("s1");
        let e1 = ReplayEngine::new(trace.clone(), ReplayMode::Strict);
        let e2 = ReplayEngine::new(trace, ReplayMode::Strict);
        assert_eq!(e1.derive_id(), e2.derive_id());
    }

    // -- FailoverController --

    #[test]
    fn failover_new() {
        let fc = FailoverController::with_defaults();
        assert_eq!(fc.total_failovers, 0);
        assert!(!fc.halted);
        assert_eq!(fc.default_strategy, FailoverStrategy::RetryThenBaseline);
    }

    #[test]
    fn failover_record() {
        let mut fc = FailoverController::with_defaults();
        let record = fc
            .record_failover(
                FailoverReason::SafeModeTriggered,
                "wasm-lane",
                "js-lane",
                100,
                true,
            )
            .expect("operation should succeed for valid inputs");
        assert_eq!(record.sequence, 0);
        assert!(record.success);
        assert_eq!(fc.total_failovers, 1);
        assert_eq!(fc.successful_failovers, 1);
    }

    #[test]
    fn failover_strategy_override() {
        let mut fc = FailoverController::with_defaults();
        fc.set_override("critical-path", FailoverStrategy::Halt);
        assert_eq!(fc.strategy_for("critical-path"), FailoverStrategy::Halt);
        assert_eq!(
            fc.strategy_for("other"),
            FailoverStrategy::RetryThenBaseline
        );
    }

    #[test]
    fn failover_max_exceeded() {
        let mut fc = FailoverController::new(FailoverStrategy::ImmediateBaseline, 2);
        fc.record_failover(FailoverReason::Manual, "a", "b", 100, true)
            .expect("operation should succeed for valid inputs");
        fc.record_failover(FailoverReason::Manual, "a", "b", 200, true)
            .expect("operation should succeed for valid inputs");
        let err = fc
            .record_failover(FailoverReason::Manual, "a", "b", 300, true)
            .unwrap_err();
        assert!(matches!(err, FailoverError::MaxFailoversExceeded { .. }));
        assert!(fc.halted);
    }

    #[test]
    fn failover_halted_rejects() {
        let mut fc = FailoverController::new(FailoverStrategy::ImmediateBaseline, 1);
        fc.record_failover(FailoverReason::Manual, "a", "b", 100, true)
            .expect("operation should succeed for valid inputs");
        // Exceed max
        let _ = fc.record_failover(FailoverReason::Manual, "a", "b", 200, true);
        // Now halted
        let err = fc
            .record_failover(FailoverReason::Manual, "a", "b", 300, true)
            .unwrap_err();
        assert_eq!(err, FailoverError::Halted);
    }

    #[test]
    fn failover_success_rate() {
        let mut fc = FailoverController::with_defaults();
        fc.record_failover(FailoverReason::Manual, "a", "b", 100, true)
            .expect("operation should succeed for valid inputs");
        fc.record_failover(FailoverReason::Manual, "a", "b", 200, false)
            .expect("operation should succeed for valid inputs");
        assert_eq!(fc.success_rate_millionths(), 500_000); // 50%
    }

    #[test]
    fn failover_success_rate_no_failovers() {
        let fc = FailoverController::with_defaults();
        assert_eq!(fc.success_rate_millionths(), MILLION); // 100%
    }

    #[test]
    fn failover_derive_id_stable() {
        let f1 = FailoverController::with_defaults();
        let f2 = FailoverController::with_defaults();
        assert_eq!(f1.derive_id(), f2.derive_id());
    }

    #[test]
    fn failover_record_derive_id() {
        let record = FailoverRecord {
            sequence: 0,
            reason: FailoverReason::SafeModeTriggered,
            strategy: FailoverStrategy::ImmediateBaseline,
            from_component: "wasm".to_string(),
            to_component: "js".to_string(),
            virtual_ts: 100,
            success: true,
        };
        let id1 = record.derive_id();
        let id2 = record.derive_id();
        assert_eq!(id1, id2);
    }

    #[test]
    fn failover_serde_roundtrip() {
        let mut fc = FailoverController::with_defaults();
        fc.record_failover(FailoverReason::Manual, "a", "b", 100, true)
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&fc).expect("serialize derived Serialize");
        let back: FailoverController =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(fc, back);
    }

    // -- FailoverReason --

    #[test]
    fn failover_reason_variants_serde() {
        let reasons = [
            FailoverReason::BudgetExhausted {
                metric: "signals".to_string(),
                value: 100,
                limit: 50,
            },
            FailoverReason::LaneError {
                message: "boom".to_string(),
            },
            FailoverReason::SafeModeTriggered,
            FailoverReason::Timeout {
                elapsed_us: 20_000,
                limit_us: 16_000,
            },
            FailoverReason::ReplayDivergence {
                divergence_count: 3,
            },
            FailoverReason::Manual,
        ];
        for reason in &reasons {
            let json = serde_json::to_string(reason).expect("serialize derived Serialize");
            let back: FailoverReason =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*reason, back);
        }
    }

    // -- IncidentBundle --

    #[test]
    fn incident_severity_as_str() {
        assert_eq!(IncidentSeverity::Info.as_str(), "info");
        assert_eq!(IncidentSeverity::Warning.as_str(), "warning");
        assert_eq!(IncidentSeverity::Error.as_str(), "error");
        assert_eq!(IncidentSeverity::Critical.as_str(), "critical");
    }

    #[test]
    fn incident_artifact_new() {
        let artifact =
            IncidentArtifact::new("test", ArtifactKind::NondeterminismTrace, vec![1, 2, 3]);
        assert!(!artifact.content_hash.is_empty());
        assert_eq!(artifact.data, vec![1, 2, 3]);
    }

    #[test]
    fn incident_artifact_derive_id() {
        let artifact =
            IncidentArtifact::new("test", ArtifactKind::NondeterminismTrace, vec![1, 2, 3]);
        let id1 = artifact.derive_id();
        let id2 = artifact.derive_id();
        assert_eq!(id1, id2);
    }

    #[test]
    fn incident_bundle_new() {
        let bundle = IncidentBundle::new(
            "INC-001",
            IncidentSeverity::Error,
            "Test incident",
            "router",
            1000,
        );
        assert_eq!(bundle.artifact_count(), 0);
        assert!(!bundle.is_finalised());
    }

    #[test]
    fn incident_bundle_add_artifacts() {
        let mut bundle = IncidentBundle::new(
            "INC-001",
            IncidentSeverity::Error,
            "Test incident",
            "router",
            1000,
        );
        bundle.add_artifact(IncidentArtifact::new(
            "trace",
            ArtifactKind::NondeterminismTrace,
            vec![1, 2, 3],
        ));
        bundle.add_artifact(IncidentArtifact::new(
            "config",
            ArtifactKind::Configuration,
            vec![4, 5, 6],
        ));
        assert_eq!(bundle.artifact_count(), 2);
        assert_eq!(bundle.total_data_size(), 6);
    }

    #[test]
    fn incident_bundle_tags_dedup() {
        let mut bundle =
            IncidentBundle::new("INC-001", IncidentSeverity::Info, "Test", "comp", 100);
        bundle.add_tag("replay");
        bundle.add_tag("replay");
        bundle.add_tag("critical");
        assert_eq!(bundle.tags.len(), 2);
    }

    #[test]
    fn incident_bundle_finalise() {
        let mut bundle = IncidentBundle::new(
            "INC-001",
            IncidentSeverity::Critical,
            "Major issue",
            "router",
            1000,
        );
        bundle.add_artifact(IncidentArtifact::new(
            "trace",
            ArtifactKind::NondeterminismTrace,
            vec![1, 2, 3],
        ));
        bundle.finalise();
        assert!(bundle.is_finalised());
        assert!(!bundle.bundle_hash.is_empty());
    }

    #[test]
    fn incident_bundle_derive_id() {
        let bundle = IncidentBundle::new("INC-001", IncidentSeverity::Error, "Test", "comp", 100);
        let id1 = bundle.derive_id();
        let id2 = bundle.derive_id();
        assert_eq!(id1, id2);
    }

    #[test]
    fn incident_bundle_serde_roundtrip() {
        let mut bundle = IncidentBundle::new(
            "INC-001",
            IncidentSeverity::Warning,
            "Test incident",
            "router",
            1000,
        );
        bundle.add_artifact(IncidentArtifact::new(
            "trace",
            ArtifactKind::NondeterminismTrace,
            vec![1, 2, 3],
        ));
        bundle.finalise();
        let json = serde_json::to_string(&bundle).expect("serialize derived Serialize");
        let back: IncidentBundle =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(bundle, back);
    }

    // -- IncidentBundleBuilder --

    #[test]
    fn builder_constructs_bundle() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clock");

        let builder = IncidentBundleBuilder::new(
            "INC-001",
            IncidentSeverity::Error,
            "Test incident",
            "router",
            1000,
        );
        let bundle = builder.build(Some(&trace), None, None);
        assert!(bundle.is_finalised());
        assert_eq!(bundle.artifact_count(), 1); // trace only
        assert!(bundle.tags.contains(&"auto-generated".to_string()));
    }

    #[test]
    fn builder_with_all_sources() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clock");
        trace.finalise(200);

        let mut replay = ReplayEngine::new(trace.clone(), ReplayMode::BestEffort);
        let _ = replay.replay_next(NondeterminismSource::TimerRead, &[2]);

        let mut failover = FailoverController::with_defaults();
        failover
            .record_failover(FailoverReason::Manual, "a", "b", 100, true)
            .expect("operation should succeed for valid inputs");

        let builder = IncidentBundleBuilder::new(
            "INC-002",
            IncidentSeverity::Critical,
            "Full incident",
            "router",
            2000,
        );
        let bundle = builder.build(Some(&trace), Some(&replay), Some(&failover));
        assert!(bundle.is_finalised());
        // trace + failover_log + divergence_report = 3
        assert_eq!(bundle.artifact_count(), 3);
    }

    #[test]
    fn builder_exclude_options() {
        let mut trace = NondeterminismTrace::new("s1");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 100, "clock");

        let builder =
            IncidentBundleBuilder::new("INC-003", IncidentSeverity::Info, "Minimal", "comp", 100)
                .with_trace(false)
                .with_decisions(false)
                .with_failovers(false)
                .with_divergences(false);

        let bundle = builder.build(Some(&trace), None, None);
        assert_eq!(bundle.artifact_count(), 0); // everything excluded
    }

    // -- compute_simple_hash --

    #[test]
    fn hash_deterministic() {
        let h1 = compute_simple_hash(b"hello world");
        let h2 = compute_simple_hash(b"hello world");
        assert_eq!(h1, h2);
    }

    #[test]
    fn hash_differs_for_different_input() {
        let h1 = compute_simple_hash(b"hello");
        let h2 = compute_simple_hash(b"world");
        assert_ne!(h1, h2);
    }

    #[test]
    fn hash_format() {
        let h = compute_simple_hash(b"test");
        assert_eq!(h.len(), 64); // 64 hex chars for SHA-256
    }

    // -- classify_divergence --

    #[test]
    fn classify_timer_is_benign() {
        let s = classify_divergence(&NondeterminismSource::TimerRead, &[1], &[2]);
        assert_eq!(s, DivergenceSeverity::Benign);
    }

    #[test]
    fn classify_thread_is_warning() {
        let s = classify_divergence(&NondeterminismSource::ThreadSchedule, &[1], &[2]);
        assert_eq!(s, DivergenceSeverity::Warning);
    }

    #[test]
    fn classify_lane_random_is_critical() {
        let s = classify_divergence(&NondeterminismSource::LaneSelectionRandom, &[1], &[2]);
        assert_eq!(s, DivergenceSeverity::Critical);
    }

    // -- ArtifactKind --

    #[test]
    fn artifact_kind_as_str() {
        let kinds = [
            ArtifactKind::NondeterminismTrace,
            ArtifactKind::DecisionLog,
            ArtifactKind::FailoverLog,
            ArtifactKind::SignalGraphSnapshot,
            ArtifactKind::DomSnapshot,
            ArtifactKind::PerformanceMetrics,
            ArtifactKind::Configuration,
            ArtifactKind::DivergenceReport,
        ];
        for k in &kinds {
            assert!(!k.as_str().is_empty());
        }
    }

    #[test]
    fn artifact_kind_serde() {
        let kind = ArtifactKind::DivergenceReport;
        let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
        let back: ArtifactKind = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(kind, back);
    }

    // -- E2E: Full capture-replay-failover-incident pipeline --

    #[test]
    fn e2e_capture_replay_incident() {
        // 1. Capture trace
        let mut trace = NondeterminismTrace::new("session-e2e");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.capture(
            NondeterminismSource::TimerRead,
            vec![0, 0, 3, 232],
            200,
            "clock",
        );
        trace.capture(NondeterminismSource::ResourceCheck, vec![1], 300, "budget");
        trace.finalise(400);

        // 2. Replay with some divergence
        let mut engine = ReplayEngine::new(trace.clone(), ReplayMode::BestEffort);
        engine
            .replay_next(NondeterminismSource::LaneSelectionRandom, &[42])
            .expect("operation should succeed for valid inputs");
        engine
            .replay_next(NondeterminismSource::TimerRead, &[0, 0, 4, 0]) // timer divergence
            .expect("operation should succeed for valid inputs");
        engine
            .replay_next(NondeterminismSource::ResourceCheck, &[1])
            .expect("operation should succeed for valid inputs");
        assert!(engine.is_complete());
        assert_eq!(engine.divergence_count(), 1);
        assert_eq!(engine.critical_divergences(), 0); // timer is benign

        // 3. Record a failover
        let mut failover = FailoverController::with_defaults();
        failover
            .record_failover(
                FailoverReason::SafeModeTriggered,
                "wasm-lane",
                "js-lane",
                500,
                true,
            )
            .expect("operation should succeed for valid inputs");

        // 4. Build incident bundle
        let builder = IncidentBundleBuilder::new(
            "INC-E2E-001",
            IncidentSeverity::Warning,
            "WASM lane degraded, failover to JS",
            "wasm-lane",
            500,
        );
        let bundle = builder.build(Some(&trace), Some(&engine), Some(&failover));

        assert!(bundle.is_finalised());
        assert_eq!(bundle.severity, IncidentSeverity::Warning);
        assert_eq!(bundle.artifact_count(), 3); // trace + failover + divergence
        assert!(bundle.tags.contains(&"auto-generated".to_string()));
        assert!(bundle.tags.contains(&"warning".to_string()));
        assert!(!bundle.bundle_hash.is_empty());
    }

    #[test]
    fn e2e_strict_replay_halts_on_critical() {
        let mut trace = NondeterminismTrace::new("session-strict");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "router",
        );
        trace.capture(
            NondeterminismSource::ExternalApiResponse,
            vec![1, 2, 3],
            200,
            "api",
        );
        trace.finalise(300);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        engine
            .replay_next(NondeterminismSource::LaneSelectionRandom, &[42])
            .expect("operation should succeed for valid inputs");

        // Critical divergence on external API response
        let result = engine.replay_next(NondeterminismSource::ExternalApiResponse, &[4, 5, 6]);
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
    }

    // -- DivergenceSeverity --

    #[test]
    fn divergence_severity_ordering() {
        assert!(DivergenceSeverity::Benign < DivergenceSeverity::Warning);
        assert!(DivergenceSeverity::Warning < DivergenceSeverity::Critical);
    }

    #[test]
    fn divergence_severity_serde() {
        for s in [
            DivergenceSeverity::Benign,
            DivergenceSeverity::Warning,
            DivergenceSeverity::Critical,
        ] {
            let json = serde_json::to_string(&s).expect("serialize derived Serialize");
            let back: DivergenceSeverity =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(s, back);
        }
    }

    // ── Enrichment: Display uniqueness ──────────────────────────

    #[test]
    fn nondeterminism_source_as_str_all_unique() {
        let strs: std::collections::BTreeSet<&str> = NondeterminismSource::ALL
            .iter()
            .map(|s| s.as_str())
            .collect();
        assert_eq!(strs.len(), NondeterminismSource::ALL.len());
    }

    #[test]
    fn incident_severity_as_str_all_unique() {
        let strs: std::collections::BTreeSet<&str> = [
            IncidentSeverity::Info,
            IncidentSeverity::Warning,
            IncidentSeverity::Error,
            IncidentSeverity::Critical,
        ]
        .iter()
        .map(|s| s.as_str())
        .collect();
        assert_eq!(strs.len(), 4);
    }

    // ── Enrichment: replay error serde ──────────────────────────

    #[test]
    fn replay_error_serde_all_variants() {
        let errors = [
            ReplayError::TraceExhausted {
                cursor: 3,
                total: 10,
            },
            ReplayError::SourceMismatch {
                expected: NondeterminismSource::TimerRead,
                actual: NondeterminismSource::LaneSelectionRandom,
                sequence: 0,
            },
            ReplayError::CriticalDivergence {
                source: NondeterminismSource::ExternalApiResponse,
                sequence: 1,
            },
            ReplayError::TraceNotFinalised,
            ReplayError::NonContiguousSequence {
                position: 2,
                declared: 5,
                expected: 2,
            },
            ReplayError::NextSequenceMismatch {
                next_sequence: 7,
                event_count: 4,
            },
            ReplayError::NonMonotonicVirtualTimestamp {
                sequence: 3,
                virtual_ts: 10,
                previous: 50,
            },
            ReplayError::VirtualTimestampOutOfBounds {
                sequence: 1,
                virtual_ts: 900,
                capture_started_vts: 0,
                capture_ended_vts: 100,
            },
            ReplayError::InvalidFinalisationBounds {
                capture_started_vts: 200,
                capture_ended_vts: 100,
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let back: ReplayError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, back);
        }
    }

    // ── Enrichment: ReplayMode serde ────────────────────────────

    #[test]
    fn replay_mode_serde_roundtrip() {
        for mode in [
            ReplayMode::Strict,
            ReplayMode::BestEffort,
            ReplayMode::Validate,
        ] {
            let json = serde_json::to_string(&mode).expect("serialize derived Serialize");
            let back: ReplayMode =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(mode, back);
        }
    }

    // ── Enrichment: FailoverError serde ─────────────────────────

    #[test]
    fn failover_error_serde_roundtrip() {
        let errors = [
            FailoverError::MaxFailoversExceeded {
                count: 11,
                limit: 10,
            },
            FailoverError::Halted,
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let back: FailoverError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, back);
        }
    }

    // ── Enrichment: FailoverStrategy serde ──────────────────────

    #[test]
    fn failover_strategy_serde_all_variants() {
        for strategy in [
            FailoverStrategy::RetryThenBaseline,
            FailoverStrategy::ImmediateBaseline,
            FailoverStrategy::Halt,
        ] {
            let json = serde_json::to_string(&strategy).expect("serialize derived Serialize");
            let back: FailoverStrategy =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(strategy, back);
        }
    }

    // ── Enrichment: IncidentBundle empty finalise ────────────────

    #[test]
    fn incident_bundle_finalise_empty_produces_hash() {
        let mut bundle =
            IncidentBundle::new("INC-EMPTY", IncidentSeverity::Info, "Empty", "comp", 0);
        bundle.finalise();
        assert!(bundle.is_finalised());
        assert!(!bundle.bundle_hash.is_empty());
    }

    // ── Enrichment: classify_divergence all sources ─────────────

    #[test]
    fn classify_divergence_user_interaction_is_benign() {
        let s = classify_divergence(&NondeterminismSource::UserInteractionTiming, &[1], &[2]);
        assert_eq!(s, DivergenceSeverity::Benign);
    }

    #[test]
    fn classify_divergence_resource_check_is_critical() {
        let s = classify_divergence(&NondeterminismSource::ResourceCheck, &[1], &[2]);
        assert_eq!(s, DivergenceSeverity::Critical);
    }

    #[test]
    fn classify_divergence_runtime_integrity_sources_are_critical() {
        for source in [
            NondeterminismSource::ArrayCacheInvalidation,
            NondeterminismSource::SecurityViolation,
            NondeterminismSource::PropertyResolution,
            NondeterminismSource::StackLimitEnforcement,
        ] {
            let severity = classify_divergence(&source, &[1], &[2]);
            assert_eq!(severity, DivergenceSeverity::Critical);
        }
    }

    // ── JSON field-name stability ──────────────────────────────

    #[test]
    fn json_field_names_trace_event() {
        let ev = TraceEvent {
            sequence: 7,
            source: NondeterminismSource::TimerRead,
            value: vec![0xAB],
            virtual_ts: 999,
            component: "clk".to_string(),
        };
        let json = serde_json::to_value(&ev).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("sequence"));
        assert!(obj.contains_key("source"));
        assert!(obj.contains_key("value"));
        assert!(obj.contains_key("virtual_ts"));
        assert!(obj.contains_key("component"));
        assert_eq!(obj.len(), 5);
    }

    #[test]
    fn json_field_names_nondeterminism_trace() {
        let t = NondeterminismTrace::new("sess");
        let json = serde_json::to_value(&t).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("session_id"));
        assert!(obj.contains_key("events"));
        assert!(obj.contains_key("next_sequence"));
        assert!(obj.contains_key("capture_started_vts"));
        assert!(obj.contains_key("capture_ended_vts"));
        assert!(obj.contains_key("deterministic_witness"));
        assert_eq!(obj.len(), 6);
    }

    #[test]
    fn json_field_names_replay_divergence() {
        let d = ReplayDivergence {
            sequence: 0,
            source: NondeterminismSource::TimerRead,
            expected_value: vec![1],
            actual_value: vec![2],
            virtual_ts: 50,
            severity: DivergenceSeverity::Benign,
        };
        let json = serde_json::to_value(&d).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("sequence"));
        assert!(obj.contains_key("source"));
        assert!(obj.contains_key("expected_value"));
        assert!(obj.contains_key("actual_value"));
        assert!(obj.contains_key("virtual_ts"));
        assert!(obj.contains_key("severity"));
        assert_eq!(obj.len(), 6);
    }

    #[test]
    fn json_field_names_replay_engine() {
        let trace = NondeterminismTrace::new("s");
        let eng = ReplayEngine::new(trace, ReplayMode::Strict);
        let json = serde_json::to_value(&eng).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("mode"));
        assert!(obj.contains_key("trace"));
        assert!(obj.contains_key("cursor"));
        assert!(obj.contains_key("divergences"));
        assert!(obj.contains_key("replayed_events"));
        assert!(obj.contains_key("virtual_ts"));
        assert_eq!(obj.len(), 6);
    }

    #[test]
    fn json_field_names_failover_record() {
        let rec = FailoverRecord {
            sequence: 0,
            reason: FailoverReason::Manual,
            strategy: FailoverStrategy::Halt,
            from_component: "a".into(),
            to_component: "b".into(),
            virtual_ts: 10,
            success: false,
        };
        let json = serde_json::to_value(&rec).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        for key in &[
            "sequence",
            "reason",
            "strategy",
            "from_component",
            "to_component",
            "virtual_ts",
            "success",
        ] {
            assert!(obj.contains_key(*key), "missing key: {key}");
        }
        assert_eq!(obj.len(), 7);
    }

    #[test]
    fn json_field_names_failover_controller() {
        let fc = FailoverController::with_defaults();
        let json = serde_json::to_value(&fc).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        for key in &[
            "default_strategy",
            "strategy_overrides",
            "records",
            "next_sequence",
            "total_failovers",
            "successful_failovers",
            "max_failovers",
            "halted",
        ] {
            assert!(obj.contains_key(*key), "missing key: {key}");
        }
        assert_eq!(obj.len(), 8);
    }

    #[test]
    fn json_field_names_incident_artifact() {
        let art = IncidentArtifact::new("nm", ArtifactKind::DecisionLog, vec![9]);
        let json = serde_json::to_value(&art).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        for key in &["name", "kind", "data", "content_hash"] {
            assert!(obj.contains_key(*key), "missing key: {key}");
        }
        assert_eq!(obj.len(), 4);
    }

    #[test]
    fn json_field_names_incident_bundle() {
        let b = IncidentBundle::new("id", IncidentSeverity::Info, "s", "c", 0);
        let json = serde_json::to_value(&b).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        for key in &[
            "incident_id",
            "severity",
            "summary",
            "trigger_component",
            "virtual_ts",
            "artifacts",
            "tags",
            "bundle_hash",
        ] {
            assert!(obj.contains_key(*key), "missing key: {key}");
        }
        assert_eq!(obj.len(), 8);
    }

    #[test]
    fn json_field_names_incident_bundle_builder() {
        let bb = IncidentBundleBuilder::new("id", IncidentSeverity::Info, "s", "c", 0);
        let json = serde_json::to_value(&bb).expect("serialization should succeed");
        let obj = json
            .as_object()
            .expect("operation should succeed for valid inputs");
        for key in &[
            "incident_id",
            "severity",
            "summary",
            "trigger_component",
            "virtual_ts",
            "include_trace",
            "include_decisions",
            "include_failovers",
            "include_divergences",
        ] {
            assert!(obj.contains_key(*key), "missing key: {key}");
        }
        assert_eq!(obj.len(), 9);
    }

    // ── Debug distinctness ──────────────────────────────────────

    #[test]
    fn debug_nondeterminism_source_all_distinct() {
        let dbgs: std::collections::BTreeSet<String> = NondeterminismSource::ALL
            .iter()
            .map(|s| format!("{s:?}"))
            .collect();
        assert_eq!(dbgs.len(), NondeterminismSource::ALL.len());
    }

    #[test]
    fn debug_replay_mode_all_distinct() {
        let dbgs: std::collections::BTreeSet<String> = [
            ReplayMode::Strict,
            ReplayMode::BestEffort,
            ReplayMode::Validate,
        ]
        .iter()
        .map(|m| format!("{m:?}"))
        .collect();
        assert_eq!(dbgs.len(), 3);
    }

    #[test]
    fn debug_divergence_severity_all_distinct() {
        let dbgs: std::collections::BTreeSet<String> = [
            DivergenceSeverity::Benign,
            DivergenceSeverity::Warning,
            DivergenceSeverity::Critical,
        ]
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
        assert_eq!(dbgs.len(), 3);
    }

    #[test]
    fn debug_failover_strategy_all_distinct() {
        let dbgs: std::collections::BTreeSet<String> = [
            FailoverStrategy::ImmediateBaseline,
            FailoverStrategy::RetryThenBaseline,
            FailoverStrategy::Halt,
        ]
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
        assert_eq!(dbgs.len(), 3);
    }

    #[test]
    fn debug_incident_severity_all_distinct() {
        let dbgs: std::collections::BTreeSet<String> = [
            IncidentSeverity::Info,
            IncidentSeverity::Warning,
            IncidentSeverity::Error,
            IncidentSeverity::Critical,
        ]
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
        assert_eq!(dbgs.len(), 4);
    }

    #[test]
    fn debug_artifact_kind_all_distinct() {
        let dbgs: std::collections::BTreeSet<String> = [
            ArtifactKind::NondeterminismTrace,
            ArtifactKind::DecisionLog,
            ArtifactKind::FailoverLog,
            ArtifactKind::SignalGraphSnapshot,
            ArtifactKind::DomSnapshot,
            ArtifactKind::PerformanceMetrics,
            ArtifactKind::Configuration,
            ArtifactKind::DivergenceReport,
        ]
        .iter()
        .map(|k| format!("{k:?}"))
        .collect();
        assert_eq!(dbgs.len(), 8);
    }

    // ── Clone independence ──────────────────────────────────────

    #[test]
    fn clone_nondeterminism_trace_independent() {
        let mut orig = NondeterminismTrace::new("sess-clone");
        orig.capture(NondeterminismSource::TimerRead, vec![1], 10, "c");
        let mut cloned = orig.clone();
        cloned.capture(NondeterminismSource::ResourceCheck, vec![2], 20, "d");
        assert_eq!(orig.event_count(), 1);
        assert_eq!(cloned.event_count(), 2);
    }

    #[test]
    fn clone_replay_engine_independent() {
        let mut trace = NondeterminismTrace::new("s");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "c");
        trace.capture(NondeterminismSource::TimerRead, vec![2], 20, "c");
        trace.finalise(30);
        let mut eng = ReplayEngine::new(trace, ReplayMode::BestEffort);
        let cloned = eng.clone();
        eng.replay_next(NondeterminismSource::TimerRead, &[1])
            .expect("operation should succeed for valid inputs");
        assert_eq!(eng.cursor, 1);
        assert_eq!(cloned.cursor, 0);
    }

    #[test]
    fn clone_failover_controller_independent() {
        let mut fc = FailoverController::with_defaults();
        fc.record_failover(FailoverReason::Manual, "a", "b", 10, true)
            .expect("operation should succeed for valid inputs");
        let cloned = fc.clone();
        fc.record_failover(FailoverReason::Manual, "a", "b", 20, false)
            .expect("operation should succeed for valid inputs");
        assert_eq!(fc.total_failovers, 2);
        assert_eq!(cloned.total_failovers, 1);
    }

    #[test]
    fn clone_incident_bundle_independent() {
        let mut b = IncidentBundle::new("INC-CL", IncidentSeverity::Info, "s", "c", 0);
        b.add_artifact(IncidentArtifact::new(
            "a1",
            ArtifactKind::DecisionLog,
            vec![1],
        ));
        let mut cloned = b.clone();
        cloned.add_artifact(IncidentArtifact::new(
            "a2",
            ArtifactKind::Configuration,
            vec![2],
        ));
        assert_eq!(b.artifact_count(), 1);
        assert_eq!(cloned.artifact_count(), 2);
    }

    // ── Copy semantics ─────────────────────────────────────────

    #[test]
    fn copy_replay_mode() {
        let m = ReplayMode::Validate;
        let m2 = m;
        assert_eq!(m, m2);
    }

    #[test]
    fn copy_divergence_severity() {
        let s = DivergenceSeverity::Warning;
        let s2 = s;
        assert_eq!(s, s2);
    }

    #[test]
    fn copy_failover_strategy() {
        let s = FailoverStrategy::Halt;
        let s2 = s;
        assert_eq!(s, s2);
    }

    #[test]
    fn copy_incident_severity() {
        let s = IncidentSeverity::Critical;
        let s2 = s;
        assert_eq!(s, s2);
    }

    #[test]
    fn copy_artifact_kind() {
        let k = ArtifactKind::DomSnapshot;
        let k2 = k;
        assert_eq!(k, k2);
    }

    // ── Serde variant distinctness ─────────────────────────────

    #[test]
    fn serde_nondeterminism_source_variant_strings_distinct() {
        let jsons: std::collections::BTreeSet<String> = NondeterminismSource::ALL
            .iter()
            .map(|s| serde_json::to_string(s).expect("serialize derived Serialize"))
            .collect();
        assert_eq!(jsons.len(), NondeterminismSource::ALL.len());
    }

    #[test]
    fn serde_replay_mode_variant_strings_distinct() {
        let jsons: std::collections::BTreeSet<String> = [
            ReplayMode::Strict,
            ReplayMode::BestEffort,
            ReplayMode::Validate,
        ]
        .iter()
        .map(|m| serde_json::to_string(m).expect("serialize derived Serialize"))
        .collect();
        assert_eq!(jsons.len(), 3);
    }

    #[test]
    fn serde_divergence_severity_variant_strings_distinct() {
        let jsons: std::collections::BTreeSet<String> = [
            DivergenceSeverity::Benign,
            DivergenceSeverity::Warning,
            DivergenceSeverity::Critical,
        ]
        .iter()
        .map(|s| serde_json::to_string(s).expect("serialize derived Serialize"))
        .collect();
        assert_eq!(jsons.len(), 3);
    }

    #[test]
    fn serde_failover_strategy_variant_strings_distinct() {
        let jsons: std::collections::BTreeSet<String> = [
            FailoverStrategy::ImmediateBaseline,
            FailoverStrategy::RetryThenBaseline,
            FailoverStrategy::Halt,
        ]
        .iter()
        .map(|s| serde_json::to_string(s).expect("serialize derived Serialize"))
        .collect();
        assert_eq!(jsons.len(), 3);
    }

    #[test]
    fn serde_incident_severity_variant_strings_distinct() {
        let jsons: std::collections::BTreeSet<String> = [
            IncidentSeverity::Info,
            IncidentSeverity::Warning,
            IncidentSeverity::Error,
            IncidentSeverity::Critical,
        ]
        .iter()
        .map(|s| serde_json::to_string(s).expect("serialize derived Serialize"))
        .collect();
        assert_eq!(jsons.len(), 4);
    }

    #[test]
    fn serde_artifact_kind_variant_strings_distinct() {
        let jsons: std::collections::BTreeSet<String> = [
            ArtifactKind::NondeterminismTrace,
            ArtifactKind::DecisionLog,
            ArtifactKind::FailoverLog,
            ArtifactKind::SignalGraphSnapshot,
            ArtifactKind::DomSnapshot,
            ArtifactKind::PerformanceMetrics,
            ArtifactKind::Configuration,
            ArtifactKind::DivergenceReport,
        ]
        .iter()
        .map(|k| serde_json::to_string(k).expect("serialize derived Serialize"))
        .collect();
        assert_eq!(jsons.len(), 8);
    }

    // ── Hash consistency ────────────────────────────────────────

    #[test]
    fn hash_nondeterminism_source_consistent() {
        use std::hash::{Hash, Hasher};
        for s in &NondeterminismSource::ALL {
            let mut h1 = std::collections::hash_map::DefaultHasher::new();
            let mut h2 = std::collections::hash_map::DefaultHasher::new();
            s.hash(&mut h1);
            s.hash(&mut h2);
            assert_eq!(h1.finish(), h2.finish());
        }
    }

    #[test]
    fn hash_replay_mode_consistent() {
        use std::hash::{Hash, Hasher};
        for m in [
            ReplayMode::Strict,
            ReplayMode::BestEffort,
            ReplayMode::Validate,
        ] {
            let mut h1 = std::collections::hash_map::DefaultHasher::new();
            let mut h2 = std::collections::hash_map::DefaultHasher::new();
            m.hash(&mut h1);
            m.hash(&mut h2);
            assert_eq!(h1.finish(), h2.finish());
        }
    }

    #[test]
    fn hash_divergence_severity_consistent() {
        use std::hash::{Hash, Hasher};
        for s in [
            DivergenceSeverity::Benign,
            DivergenceSeverity::Warning,
            DivergenceSeverity::Critical,
        ] {
            let mut h1 = std::collections::hash_map::DefaultHasher::new();
            let mut h2 = std::collections::hash_map::DefaultHasher::new();
            s.hash(&mut h1);
            s.hash(&mut h2);
            assert_eq!(h1.finish(), h2.finish());
        }
    }

    #[test]
    fn hash_failover_strategy_consistent() {
        use std::hash::{Hash, Hasher};
        for s in [
            FailoverStrategy::ImmediateBaseline,
            FailoverStrategy::RetryThenBaseline,
            FailoverStrategy::Halt,
        ] {
            let mut h1 = std::collections::hash_map::DefaultHasher::new();
            let mut h2 = std::collections::hash_map::DefaultHasher::new();
            s.hash(&mut h1);
            s.hash(&mut h2);
            assert_eq!(h1.finish(), h2.finish());
        }
    }

    #[test]
    fn hash_incident_severity_consistent() {
        use std::hash::{Hash, Hasher};
        for s in [
            IncidentSeverity::Info,
            IncidentSeverity::Warning,
            IncidentSeverity::Error,
            IncidentSeverity::Critical,
        ] {
            let mut h1 = std::collections::hash_map::DefaultHasher::new();
            let mut h2 = std::collections::hash_map::DefaultHasher::new();
            s.hash(&mut h1);
            s.hash(&mut h2);
            assert_eq!(h1.finish(), h2.finish());
        }
    }

    #[test]
    fn hash_artifact_kind_consistent() {
        use std::hash::{Hash, Hasher};
        for k in [
            ArtifactKind::NondeterminismTrace,
            ArtifactKind::DecisionLog,
            ArtifactKind::FailoverLog,
            ArtifactKind::SignalGraphSnapshot,
            ArtifactKind::DomSnapshot,
            ArtifactKind::PerformanceMetrics,
            ArtifactKind::Configuration,
            ArtifactKind::DivergenceReport,
        ] {
            let mut h1 = std::collections::hash_map::DefaultHasher::new();
            let mut h2 = std::collections::hash_map::DefaultHasher::new();
            k.hash(&mut h1);
            k.hash(&mut h2);
            assert_eq!(h1.finish(), h2.finish());
        }
    }

    // ── Serde roundtrips for remaining structs ──────────────────

    #[test]
    fn serde_roundtrip_trace_event() {
        let ev = TraceEvent {
            sequence: 42,
            source: NondeterminismSource::ExternalApiResponse,
            value: vec![0xFF, 0x00, 0xAB],
            virtual_ts: 12345,
            component: "api-proxy".to_string(),
        };
        let json = serde_json::to_string(&ev).expect("serialize derived Serialize");
        let back: TraceEvent = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ev, back);
    }

    #[test]
    fn serde_roundtrip_replay_divergence() {
        let d = ReplayDivergence {
            sequence: 7,
            source: NondeterminismSource::ResourceCheck,
            expected_value: vec![1, 2],
            actual_value: vec![3, 4],
            virtual_ts: 500,
            severity: DivergenceSeverity::Critical,
        };
        let json = serde_json::to_string(&d).expect("serialize derived Serialize");
        let back: ReplayDivergence =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(d, back);
    }

    #[test]
    fn serde_roundtrip_replay_engine_with_divergences() {
        let mut trace = NondeterminismTrace::new("srd");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "clk");
        trace.finalise(20);
        let mut eng = ReplayEngine::new(trace, ReplayMode::BestEffort);
        eng.replay_next(NondeterminismSource::TimerRead, &[2])
            .expect("operation should succeed for valid inputs");
        assert_eq!(eng.divergence_count(), 1);
        let json = serde_json::to_string(&eng).expect("serialize derived Serialize");
        let back: ReplayEngine = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(eng, back);
    }

    #[test]
    fn serde_roundtrip_failover_record() {
        let rec = FailoverRecord {
            sequence: 3,
            reason: FailoverReason::Timeout {
                elapsed_us: 50_000,
                limit_us: 30_000,
            },
            strategy: FailoverStrategy::RetryThenBaseline,
            from_component: "wasm".into(),
            to_component: "js".into(),
            virtual_ts: 777,
            success: true,
        };
        let json = serde_json::to_string(&rec).expect("serialize derived Serialize");
        let back: FailoverRecord =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(rec, back);
    }

    #[test]
    fn serde_roundtrip_incident_artifact() {
        let art = IncidentArtifact::new("perf", ArtifactKind::PerformanceMetrics, vec![9, 8, 7]);
        let json = serde_json::to_string(&art).expect("serialize derived Serialize");
        let back: IncidentArtifact =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(art, back);
    }

    #[test]
    fn serde_roundtrip_incident_bundle_builder() {
        let bb =
            IncidentBundleBuilder::new("INC-BB", IncidentSeverity::Warning, "test", "comp", 999)
                .with_trace(false)
                .with_decisions(true)
                .with_failovers(false)
                .with_divergences(true);
        let json = serde_json::to_string(&bb).expect("serialize derived Serialize");
        let back: IncidentBundleBuilder =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(bb, back);
    }

    // ── Boundary / edge cases ──────────────────────────────────

    #[test]
    fn trace_event_empty_value() {
        let ev = TraceEvent {
            sequence: 0,
            source: NondeterminismSource::LaneSelectionRandom,
            value: vec![],
            virtual_ts: 0,
            component: String::new(),
        };
        let id = ev.derive_id();
        let json = serde_json::to_string(&ev).expect("serialize derived Serialize");
        let back: TraceEvent = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ev, back);
        assert_eq!(id, back.derive_id());
    }

    #[test]
    fn trace_max_virtual_ts() {
        let mut trace = NondeterminismTrace::new("max-vts");
        trace.capture(NondeterminismSource::TimerRead, vec![1], u64::MAX, "clk");
        assert_eq!(trace.events[0].virtual_ts, u64::MAX);
        let json = serde_json::to_string(&trace).expect("serialize derived Serialize");
        let back: NondeterminismTrace =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(trace, back);
    }

    #[test]
    fn replay_engine_remaining_after_partial() {
        let mut trace = NondeterminismTrace::new("s");
        for i in 0..5u64 {
            trace.capture(
                NondeterminismSource::TimerRead,
                vec![i as u8],
                i * 10,
                "clk",
            );
        }
        trace.finalise(50);
        let mut eng = ReplayEngine::new(trace, ReplayMode::BestEffort);
        assert_eq!(eng.remaining(), 5);
        eng.replay_next(NondeterminismSource::TimerRead, &[0])
            .expect("operation should succeed for valid inputs");
        eng.replay_next(NondeterminismSource::TimerRead, &[1])
            .expect("operation should succeed for valid inputs");
        assert_eq!(eng.remaining(), 3);
        assert!(!eng.is_complete());
    }

    #[test]
    fn failover_success_rate_all_failures() {
        let mut fc = FailoverController::new(FailoverStrategy::ImmediateBaseline, 10);
        for _ in 0..5 {
            fc.record_failover(FailoverReason::Manual, "a", "b", 100, false)
                .expect("operation should succeed for valid inputs");
        }
        assert_eq!(fc.success_rate_millionths(), 0);
    }

    #[test]
    fn failover_success_rate_all_successes() {
        let mut fc = FailoverController::new(FailoverStrategy::ImmediateBaseline, 10);
        for _ in 0..5 {
            fc.record_failover(FailoverReason::Manual, "a", "b", 100, true)
                .expect("operation should succeed for valid inputs");
        }
        assert_eq!(fc.success_rate_millionths(), MILLION);
    }

    #[test]
    fn failover_max_zero_rejects_immediately() {
        let mut fc = FailoverController::new(FailoverStrategy::ImmediateBaseline, 0);
        let err = fc
            .record_failover(FailoverReason::Manual, "a", "b", 10, true)
            .unwrap_err();
        assert!(matches!(
            err,
            FailoverError::MaxFailoversExceeded { count: 0, limit: 0 }
        ));
    }

    #[test]
    fn incident_bundle_total_data_size_empty() {
        let b = IncidentBundle::new("INC-SZ", IncidentSeverity::Info, "s", "c", 0);
        assert_eq!(b.total_data_size(), 0);
    }

    #[test]
    fn incident_bundle_tag_order_preserved() {
        let mut b = IncidentBundle::new("INC-ORD", IncidentSeverity::Info, "s", "c", 0);
        b.add_tag("alpha");
        b.add_tag("beta");
        b.add_tag("gamma");
        assert_eq!(b.tags, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn hash_empty_data() {
        let h = compute_simple_hash(&[]);
        assert_eq!(h.len(), 64); // 64 hex chars for SHA-256
        let h2 = compute_simple_hash(&[]);
        assert_eq!(h, h2);
    }

    #[test]
    fn hash_single_byte_distinct() {
        let hashes: std::collections::BTreeSet<String> =
            (0..=255u8).map(|b| compute_simple_hash(&[b])).collect();
        assert_eq!(hashes.len(), 256);
    }

    #[test]
    fn derive_id_trace_different_sessions() {
        let t1 = NondeterminismTrace::new("session-a");
        let t2 = NondeterminismTrace::new("session-b");
        assert_ne!(t1.derive_id(), t2.derive_id());
    }

    #[test]
    fn derive_id_trace_different_event_counts() {
        let t1 = NondeterminismTrace::new("s");
        let mut t2 = NondeterminismTrace::new("s");
        t2.capture(NondeterminismSource::TimerRead, vec![1], 10, "c");
        assert_ne!(t1.derive_id(), t2.derive_id());
    }

    #[test]
    fn derive_id_replay_engine_different_cursors() {
        let mut trace = NondeterminismTrace::new("s");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "c");
        trace.finalise(20);
        let eng0 = ReplayEngine::new(trace.clone(), ReplayMode::Strict);
        let mut eng1 = ReplayEngine::new(trace, ReplayMode::Strict);
        eng1.replay_next(NondeterminismSource::TimerRead, &[1])
            .expect("operation should succeed for valid inputs");
        assert_ne!(eng0.derive_id(), eng1.derive_id());
    }

    #[test]
    fn derive_id_failover_controller_advances() {
        let mut fc = FailoverController::with_defaults();
        let id0 = fc.derive_id();
        fc.record_failover(FailoverReason::Manual, "a", "b", 10, true)
            .expect("operation should succeed for valid inputs");
        let id1 = fc.derive_id();
        assert_ne!(id0, id1);
    }

    // ── Ordering tests ─────────────────────────────────────────

    #[test]
    fn nondeterminism_source_ord_total() {
        let mut sorted = NondeterminismSource::ALL.to_vec();
        sorted.sort();
        assert_eq!(sorted, NondeterminismSource::ALL.to_vec());
    }

    #[test]
    fn replay_mode_ordering() {
        assert!(ReplayMode::Strict < ReplayMode::BestEffort);
        assert!(ReplayMode::BestEffort < ReplayMode::Validate);
    }

    #[test]
    fn failover_strategy_ordering() {
        assert!(FailoverStrategy::ImmediateBaseline < FailoverStrategy::RetryThenBaseline);
        assert!(FailoverStrategy::RetryThenBaseline < FailoverStrategy::Halt);
    }

    #[test]
    fn incident_severity_ordering() {
        assert!(IncidentSeverity::Info < IncidentSeverity::Warning);
        assert!(IncidentSeverity::Warning < IncidentSeverity::Error);
        assert!(IncidentSeverity::Error < IncidentSeverity::Critical);
    }

    #[test]
    fn artifact_kind_ordering() {
        assert!(ArtifactKind::NondeterminismTrace < ArtifactKind::DecisionLog);
        assert!(ArtifactKind::DecisionLog < ArtifactKind::FailoverLog);
    }

    // ── Replay error variant coverage ──────────────────────────

    #[test]
    fn replay_error_trace_not_finalised_serde() {
        let err = ReplayError::TraceNotFinalised;
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        let back: ReplayError = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(err, back);
    }

    #[test]
    fn replay_error_all_variants_debug_distinct() {
        let errs: [ReplayError; 9] = [
            ReplayError::TraceExhausted {
                cursor: 0,
                total: 0,
            },
            ReplayError::CriticalDivergence {
                sequence: 0,
                source: NondeterminismSource::TimerRead,
            },
            ReplayError::SourceMismatch {
                sequence: 0,
                expected: NondeterminismSource::TimerRead,
                actual: NondeterminismSource::ResourceCheck,
            },
            ReplayError::TraceNotFinalised,
            ReplayError::NonContiguousSequence {
                position: 1,
                declared: 4,
                expected: 1,
            },
            ReplayError::NextSequenceMismatch {
                next_sequence: 9,
                event_count: 3,
            },
            ReplayError::NonMonotonicVirtualTimestamp {
                sequence: 2,
                virtual_ts: 5,
                previous: 40,
            },
            ReplayError::VirtualTimestampOutOfBounds {
                sequence: 0,
                virtual_ts: 999,
                capture_started_vts: 0,
                capture_ended_vts: 100,
            },
            ReplayError::InvalidFinalisationBounds {
                capture_started_vts: 300,
                capture_ended_vts: 50,
            },
        ];
        let dbgs: std::collections::BTreeSet<String> =
            errs.iter().map(|e| format!("{e:?}")).collect();
        assert_eq!(dbgs.len(), 9);
    }

    // ── FailoverReason Debug ───────────────────────────────────

    #[test]
    fn failover_reason_debug_distinct() {
        let reasons = [
            FailoverReason::BudgetExhausted {
                metric: "m".into(),
                value: 1,
                limit: 0,
            },
            FailoverReason::LaneError {
                message: "e".into(),
            },
            FailoverReason::SafeModeTriggered,
            FailoverReason::Timeout {
                elapsed_us: 1,
                limit_us: 0,
            },
            FailoverReason::ReplayDivergence {
                divergence_count: 1,
            },
            FailoverReason::Manual,
        ];
        let dbgs: std::collections::BTreeSet<String> =
            reasons.iter().map(|r| format!("{r:?}")).collect();
        assert_eq!(dbgs.len(), 6);
    }

    // ── Builder edge cases ─────────────────────────────────────

    #[test]
    fn builder_no_divergences_skips_divergence_artifact() {
        let mut trace = NondeterminismTrace::new("s");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "c");
        trace.finalise(20);
        let mut eng = ReplayEngine::new(trace.clone(), ReplayMode::Strict);
        eng.replay_next(NondeterminismSource::TimerRead, &[1])
            .expect("operation should succeed for valid inputs");
        assert_eq!(eng.divergence_count(), 0);

        let bb = IncidentBundleBuilder::new("INC-NODIV", IncidentSeverity::Info, "s", "c", 0);
        let bundle = bb.build(Some(&trace), Some(&eng), None);
        let has_div = bundle
            .artifacts
            .iter()
            .any(|a| a.kind == ArtifactKind::DivergenceReport);
        assert!(!has_div);
    }

    #[test]
    fn builder_none_sources_produces_no_artifacts() {
        let bb = IncidentBundleBuilder::new("INC-NONE", IncidentSeverity::Info, "s", "c", 0);
        let bundle = bb.build(None, None, None);
        assert_eq!(bundle.artifact_count(), 0);
        assert!(bundle.is_finalised());
    }

    #[test]
    fn incident_artifact_content_hash_deterministic() {
        let a1 = IncidentArtifact::new("nm", ArtifactKind::DecisionLog, vec![1, 2, 3]);
        let a2 = IncidentArtifact::new("nm", ArtifactKind::DecisionLog, vec![1, 2, 3]);
        assert_eq!(a1.content_hash, a2.content_hash);
    }

    #[test]
    fn incident_artifact_different_data_different_hash() {
        let a1 = IncidentArtifact::new("nm", ArtifactKind::DecisionLog, vec![1, 2, 3]);
        let a2 = IncidentArtifact::new("nm", ArtifactKind::DecisionLog, vec![4, 5, 6]);
        assert_ne!(a1.content_hash, a2.content_hash);
    }

    #[test]
    fn incident_bundle_finalise_deterministic() {
        let mut b1 = IncidentBundle::new("INC-D", IncidentSeverity::Error, "s", "c", 0);
        b1.add_artifact(IncidentArtifact::new(
            "a",
            ArtifactKind::DecisionLog,
            vec![1],
        ));
        b1.finalise();

        let mut b2 = IncidentBundle::new("INC-D", IncidentSeverity::Error, "s", "c", 0);
        b2.add_artifact(IncidentArtifact::new(
            "a",
            ArtifactKind::DecisionLog,
            vec![1],
        ));
        b2.finalise();

        assert_eq!(b1.bundle_hash, b2.bundle_hash);
    }

    #[test]
    fn incident_bundle_different_artifacts_different_hash() {
        let mut b1 = IncidentBundle::new("INC-D", IncidentSeverity::Error, "s", "c", 0);
        b1.add_artifact(IncidentArtifact::new(
            "a",
            ArtifactKind::DecisionLog,
            vec![1],
        ));
        b1.finalise();

        let mut b2 = IncidentBundle::new("INC-D", IncidentSeverity::Error, "s", "c", 0);
        b2.add_artifact(IncidentArtifact::new(
            "a",
            ArtifactKind::DecisionLog,
            vec![2],
        ));
        b2.finalise();

        assert_ne!(b1.bundle_hash, b2.bundle_hash);
    }

    // ── classify_divergence remaining source ────────────────────

    #[test]
    fn classify_divergence_external_api_is_critical() {
        let s = classify_divergence(&NondeterminismSource::ExternalApiResponse, &[1], &[2]);
        assert_eq!(s, DivergenceSeverity::Critical);
    }

    // ── Failover with diverse reasons ───────────────────────────

    #[test]
    fn failover_records_all_reason_types() {
        let mut fc = FailoverController::new(FailoverStrategy::RetryThenBaseline, 100);
        let reasons = [
            FailoverReason::BudgetExhausted {
                metric: "mem".into(),
                value: 100,
                limit: 50,
            },
            FailoverReason::LaneError {
                message: "oops".into(),
            },
            FailoverReason::SafeModeTriggered,
            FailoverReason::Timeout {
                elapsed_us: 20_000,
                limit_us: 10_000,
            },
            FailoverReason::ReplayDivergence {
                divergence_count: 5,
            },
            FailoverReason::Manual,
        ];
        for (i, reason) in reasons.into_iter().enumerate() {
            let rec = fc
                .record_failover(reason, "src", "dst", (i as u64) * 100, true)
                .expect("operation should succeed for valid inputs");
            assert_eq!(rec.sequence, i as u64);
        }
        assert_eq!(fc.total_failovers, 6);
        assert_eq!(fc.records.len(), 6);
    }

    #[test]
    fn failover_strategy_override_multiple_components() {
        let mut fc = FailoverController::with_defaults();
        fc.set_override("wasm-lane", FailoverStrategy::Halt);
        fc.set_override("gpu-lane", FailoverStrategy::ImmediateBaseline);
        assert_eq!(fc.strategy_for("wasm-lane"), FailoverStrategy::Halt);
        assert_eq!(
            fc.strategy_for("gpu-lane"),
            FailoverStrategy::ImmediateBaseline
        );
        assert_eq!(
            fc.strategy_for("unknown"),
            FailoverStrategy::RetryThenBaseline
        );
    }

    #[test]
    fn failover_strategy_override_replacement() {
        let mut fc = FailoverController::with_defaults();
        fc.set_override("comp", FailoverStrategy::Halt);
        assert_eq!(fc.strategy_for("comp"), FailoverStrategy::Halt);
        fc.set_override("comp", FailoverStrategy::ImmediateBaseline);
        assert_eq!(fc.strategy_for("comp"), FailoverStrategy::ImmediateBaseline);
    }

    // ── ArtifactKind as_str stability ───────────────────────────

    #[test]
    fn artifact_kind_as_str_all_unique() {
        let strs: std::collections::BTreeSet<&str> = [
            ArtifactKind::NondeterminismTrace,
            ArtifactKind::DecisionLog,
            ArtifactKind::FailoverLog,
            ArtifactKind::SignalGraphSnapshot,
            ArtifactKind::DomSnapshot,
            ArtifactKind::PerformanceMetrics,
            ArtifactKind::Configuration,
            ArtifactKind::DivergenceReport,
        ]
        .iter()
        .map(|k| k.as_str())
        .collect();
        assert_eq!(strs.len(), 8);
    }

    // ── Floating-point replay tests ─────────────────────────────────────────

    #[test]
    fn capture_fp_result_stores_bits() {
        let mut trace = NondeterminismTrace::new("fp-session");
        let value = 1.5_f64;
        trace.capture_fp_result(value, 100, "arith");
        assert_eq!(trace.events.len(), 1);
        assert_eq!(
            trace.events[0].source,
            NondeterminismSource::FloatingPointResult
        );
        assert_eq!(
            trace.events[0].value,
            value.to_bits().to_le_bytes().to_vec()
        );
    }

    #[test]
    fn encode_decode_fp_roundtrip() {
        let values = [
            0.0,
            -0.0,
            1.5,
            -1.5,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ];
        for &v in &values {
            let encoded = encode_fp_for_trace(v);
            let decoded =
                decode_fp_from_trace(&encoded).expect("operation should succeed for valid inputs");
            if v.is_nan() {
                assert!(decoded.is_nan());
            } else {
                assert_eq!(decoded.to_bits(), v.to_bits());
            }
        }
    }

    #[test]
    fn replay_fp_result_returns_traced_value() {
        let mut trace = NondeterminismTrace::new("fp-replay");
        let original = std::f64::consts::PI;
        trace.capture_fp_result(original, 100, "arith");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::BestEffort);
        // Live value differs slightly
        let live = std::f64::consts::PI + 1e-15;
        let result = engine
            .replay_fp_result(live)
            .expect("operation should succeed for valid inputs");
        // Should return the traced value, not live
        assert_eq!(result, original);
    }

    #[test]
    fn fp_divergence_same_bytes_is_benign() {
        let value = 1.5_f64;
        let bytes = encode_fp_for_trace(value);
        let severity =
            classify_divergence(&NondeterminismSource::FloatingPointResult, &bytes, &bytes);
        assert_eq!(severity, DivergenceSeverity::Benign);
    }

    #[test]
    fn fp_divergence_1ulp_is_critical() {
        let value = 1.5_f64;
        let bits = value.to_bits();
        let expected = bits.to_le_bytes().to_vec();
        // 1 ULP difference
        let actual = (bits + 1).to_le_bytes().to_vec();
        let severity = classify_divergence(
            &NondeterminismSource::FloatingPointResult,
            &expected,
            &actual,
        );
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn fp_divergence_large_diff_is_critical() {
        let expected = encode_fp_for_trace(1.0);
        let actual = encode_fp_for_trace(2.0);
        let severity = classify_divergence(
            &NondeterminismSource::FloatingPointResult,
            &expected,
            &actual,
        );
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn fp_divergence_different_nan_payloads_are_critical() {
        let nan1 = encode_fp_for_trace(f64::from_bits(0x7ff8_0000_0000_0001));
        let nan2 = encode_fp_for_trace(f64::from_bits(0x7ff8_0000_0000_0002));
        let severity =
            classify_divergence(&NondeterminismSource::FloatingPointResult, &nan1, &nan2);
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn fp_divergence_nan_vs_number_is_critical() {
        let nan = encode_fp_for_trace(f64::NAN);
        let num = encode_fp_for_trace(1.0);
        let severity = classify_divergence(&NondeterminismSource::FloatingPointResult, &nan, &num);
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn fp_divergence_same_infinity_is_benign() {
        let inf = encode_fp_for_trace(f64::INFINITY);
        let severity = classify_divergence(&NondeterminismSource::FloatingPointResult, &inf, &inf);
        assert_eq!(severity, DivergenceSeverity::Benign);
    }

    #[test]
    fn fp_divergence_opposite_infinity_is_critical() {
        let pos_inf = encode_fp_for_trace(f64::INFINITY);
        let neg_inf = encode_fp_for_trace(f64::NEG_INFINITY);
        let severity = classify_divergence(
            &NondeterminismSource::FloatingPointResult,
            &pos_inf,
            &neg_inf,
        );
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn fp_divergence_pos_zero_vs_neg_zero_is_critical() {
        // +0.0 and -0.0 compare numerically equal but are different replay bytes.
        let pos_zero = encode_fp_for_trace(0.0_f64);
        let neg_zero = encode_fp_for_trace(-0.0_f64);
        let severity = classify_divergence(
            &NondeterminismSource::FloatingPointResult,
            &pos_zero,
            &neg_zero,
        );
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn fp_divergence_small_negative_vs_small_positive_is_critical() {
        // ULP proximity cannot prove byte-identical replay.
        let tiny_pos = encode_fp_for_trace(5.0e-324_f64); // smallest positive subnormal
        let tiny_neg = encode_fp_for_trace(-5.0e-324_f64); // smallest negative subnormal
        let severity = classify_divergence(
            &NondeterminismSource::FloatingPointResult,
            &tiny_pos,
            &tiny_neg,
        );
        assert_eq!(severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn nondeterminism_source_all_includes_fp() {
        assert!(NondeterminismSource::ALL.contains(&NondeterminismSource::FloatingPointResult));
        assert_eq!(NondeterminismSource::ALL.len(), 11);
    }

    #[test]
    fn nondeterminism_source_fp_as_str() {
        assert_eq!(
            NondeterminismSource::FloatingPointResult.as_str(),
            "floating_point_result"
        );
    }

    #[test]
    fn integer_operations_produce_no_fp_events() {
        let mut trace = NondeterminismTrace::new("int-only");
        // Simulate integer operations (no FP capture calls)
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![1],
            100,
            "lane",
        );
        trace.finalise(200);
        // No FloatingPointResult events
        assert!(
            trace
                .events
                .iter()
                .all(|e| e.source != NondeterminismSource::FloatingPointResult)
        );
    }

    #[test]
    fn fp_encoding_deterministic_100_iterations() {
        // Same value encoded 100 times produces identical results (same-arch determinism)
        let value = std::f64::consts::E;
        let first = encode_fp_for_trace(value);
        for _ in 0..100 {
            let encoded = encode_fp_for_trace(value);
            assert_eq!(encoded, first, "encoding must be deterministic");
        }
    }

    #[test]
    fn fp_trace_deterministic_100_captures() {
        // Capturing the same FP value 100 times produces identical trace events
        let value = std::f64::consts::SQRT_2;
        let mut traces = Vec::new();
        for i in 0..100 {
            let mut trace = NondeterminismTrace::new(format!("det-{}", i));
            trace.capture_fp_result(value, 0, "sqrt");
            traces.push(trace.events[0].value.clone());
        }
        let first = &traces[0];
        for (i, t) in traces.iter().enumerate() {
            assert_eq!(t, first, "trace {} diverged", i);
        }
    }

    #[test]
    #[allow(clippy::approx_constant)]
    fn mixed_int_float_captures_only_float() {
        let mut trace = NondeterminismTrace::new("mixed");

        // Simulate integer operations (via generic capture for non-FP sources)
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            42i64.to_le_bytes().to_vec(),
            100,
            "int_op",
        );

        // Simulate float operation
        trace.capture_fp_result(3.14, 200, "float_op");

        // Another integer operation
        trace.capture(
            NondeterminismSource::ResourceCheck,
            100u64.to_le_bytes().to_vec(),
            300,
            "int_op2",
        );

        // Simulate another float operation
        trace.capture_fp_result(2.718, 400, "float_op2");

        trace.finalise(500);

        // Count FP events
        let fp_events: Vec<_> = trace
            .events
            .iter()
            .filter(|e| e.source == NondeterminismSource::FloatingPointResult)
            .collect();

        // Only 2 FP events, not the integer operations
        assert_eq!(fp_events.len(), 2);
        assert_eq!(trace.events.len(), 4); // Total 4 events (2 int + 2 float)
    }

    #[test]
    fn replay_fp_strict_mode_divergence_recorded() {
        let mut trace = NondeterminismTrace::new("strict-fp");
        let original = 1.0_f64;
        trace.capture_fp_result(original, 100, "arith");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        // Live value differs by more than 1 ULP but less than a factor of 2
        let live = 1.0_f64 + 1e-10;
        let result = engine.replay_fp_result(live);

        assert!(result.is_err());
        assert!(!engine.divergences.is_empty());
        assert_eq!(engine.divergences[0].severity, DivergenceSeverity::Critical);
    }

    #[test]
    fn replay_fp_validate_mode_returns_live() {
        let mut trace = NondeterminismTrace::new("validate-fp");
        let original = 2.5_f64;
        trace.capture_fp_result(original, 100, "arith");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Validate);
        let live = 2.500001_f64;
        let result = engine
            .replay_fp_result(live)
            .expect("operation should succeed for valid inputs");

        // In Validate mode, returns live value (not traced)
        assert_eq!(result.to_bits(), live.to_bits());
    }

    #[test]
    fn fp_replay_best_effort_continues_on_divergence() {
        let mut trace = NondeterminismTrace::new("best-effort-fp");
        let original = 100.0_f64;
        trace.capture_fp_result(original, 100, "arith");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::BestEffort);
        // Large divergence that would be Critical
        let live = 200.0_f64;
        let result = engine.replay_fp_result(live);

        // Should succeed (best effort continues on divergence)
        assert!(result.is_ok());
        // But divergence is recorded
        assert!(!engine.divergences.is_empty());
        assert_eq!(engine.divergences[0].severity, DivergenceSeverity::Critical);
    }

    // -- Strict mode comprehensive divergence tests --

    #[test]
    fn strict_mode_rejects_critical_divergence() {
        let mut trace = NondeterminismTrace::new("strict-critical");
        trace.capture(
            NondeterminismSource::LaneSelectionRandom,
            vec![42],
            100,
            "lane",
        );
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        // Critical divergence should fail
        let result = engine.replay_next(NondeterminismSource::LaneSelectionRandom, &[99]);
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn strict_mode_rejects_benign_divergence() {
        let mut trace = NondeterminismTrace::new("strict-benign");
        trace.capture(NondeterminismSource::TimerRead, vec![10], 100, "timer");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        // Benign divergence (timer) should now fail in Strict mode
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[20]);
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn strict_mode_rejects_warning_divergence() {
        let mut trace = NondeterminismTrace::new("strict-warning");
        trace.capture(NondeterminismSource::ThreadSchedule, vec![1], 100, "thread");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        // Warning divergence (thread schedule) should fail in Strict mode
        let result = engine.replay_next(NondeterminismSource::ThreadSchedule, &[2]);
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn strict_mode_allows_exact_matches() {
        let mut trace = NondeterminismTrace::new("strict-match");
        trace.capture(NondeterminismSource::TimerRead, vec![42], 100, "timer");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        // Exact match should succeed
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[42]);
        assert!(result.is_ok());
        assert_eq!(
            result.expect("operation should succeed for valid inputs"),
            vec![42]
        );
        assert_eq!(engine.divergence_count(), 0);
    }

    #[test]
    fn best_effort_mode_allows_benign_divergences() {
        let mut trace = NondeterminismTrace::new("best-effort-benign");
        trace.capture(NondeterminismSource::TimerRead, vec![10], 100, "timer");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::BestEffort);
        // Benign divergence should succeed in BestEffort mode
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[20]);
        assert!(result.is_ok());
        assert_eq!(
            result.expect("operation should succeed for valid inputs"),
            vec![10]
        ); // Returns traced value
        assert_eq!(engine.divergence_count(), 1);
    }

    #[test]
    fn validate_mode_returns_live_values() {
        let mut trace = NondeterminismTrace::new("validate-mode");
        trace.capture(NondeterminismSource::TimerRead, vec![10], 100, "timer");
        trace.finalise(200);

        let mut engine = ReplayEngine::new(trace, ReplayMode::Validate);
        // Validate mode should return live value, not traced value
        let result = engine.replay_next(NondeterminismSource::TimerRead, &[20]);
        assert!(result.is_ok());
        assert_eq!(
            result.expect("operation should succeed for valid inputs"),
            vec![20]
        ); // Returns live value
        assert_eq!(engine.divergence_count(), 1);
    }

    // -- bd-fqlfw.9.3: specialization-aware replay identity + kill switch --

    const IR3_HEX: &str = "abc123";
    const RECEIPT_A: &str = "receipt-hash-a";
    const RECEIPT_B: &str = "receipt-hash-b";

    fn specialized_lane() -> SpecializationLaneRecord {
        SpecializationLaneRecord::specialized(
            IR3_HEX,
            7,
            vec![RECEIPT_A.to_string(), RECEIPT_B.to_string()],
        )
    }

    fn verified_hashes() -> Vec<String> {
        vec![RECEIPT_A.to_string(), RECEIPT_B.to_string()]
    }

    fn finalised_trace(session: &str) -> NondeterminismTrace {
        let mut trace = NondeterminismTrace::new(session);
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "timer");
        trace.finalise(20);
        trace
    }

    fn lane_aware_trace(session: &str, lane: &SpecializationLaneRecord) -> NondeterminismTrace {
        let mut trace = NondeterminismTrace::new(session);
        trace.capture_specialization_lane(lane, 5);
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "timer");
        trace.finalise(20);
        trace
    }

    #[test]
    fn lane_record_baseline_has_empty_receipts() {
        let lane = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        assert!(lane.is_baseline());
        assert!(lane.specialization_receipt_hashes.is_empty());
        assert_eq!(lane.schema_version, SPECIALIZATION_LANE_SCHEMA_VERSION);
    }

    #[test]
    fn lane_record_specialized_sorts_and_dedups_receipts() {
        let lane = SpecializationLaneRecord::specialized(
            IR3_HEX,
            7,
            vec![
                RECEIPT_B.to_string(),
                RECEIPT_A.to_string(),
                RECEIPT_B.to_string(),
            ],
        );
        assert!(!lane.is_baseline());
        assert_eq!(
            lane.specialization_receipt_hashes,
            vec![RECEIPT_A.to_string(), RECEIPT_B.to_string()]
        );
    }

    #[test]
    fn lane_record_encode_decode_roundtrip() {
        let lane = specialized_lane();
        let decoded =
            SpecializationLaneRecord::decode(&lane.encode()).expect("lane record decodes");
        assert_eq!(lane, decoded);
        assert!(SpecializationLaneRecord::decode(b"not-json").is_none());
    }

    #[test]
    fn lane_identity_hash_binds_every_field() {
        let base = specialized_lane();
        let mut other_epoch = base.clone();
        other_epoch.policy_epoch = 8;
        let mut other_ir = base.clone();
        other_ir.executed_ir3_hash_hex = "different".to_string();
        let mut other_receipts = base.clone();
        other_receipts.specialization_receipt_hashes.pop();
        let baseline = SpecializationLaneRecord::baseline(IR3_HEX, 7);

        let ids: std::collections::BTreeSet<String> = [
            base.identity_hash_hex(),
            other_epoch.identity_hash_hex(),
            other_ir.identity_hash_hex(),
            other_receipts.identity_hash_hex(),
            baseline.identity_hash_hex(),
        ]
        .into_iter()
        .collect();
        assert_eq!(ids.len(), 5, "every field change must change the identity");
        assert_eq!(
            base.identity_hash_hex(),
            specialized_lane().identity_hash_hex()
        );
    }

    #[test]
    fn capture_specialization_lane_is_recoverable() {
        let lane = specialized_lane();
        let trace = lane_aware_trace("lane-capture", &lane);
        let recorded = trace
            .recorded_specialization_lane()
            .expect("lane record present");
        assert_eq!(recorded, lane);
    }

    #[test]
    fn legacy_trace_has_no_recorded_lane() {
        let trace = finalised_trace("legacy");
        assert!(trace.recorded_specialization_lane().is_none());
    }

    #[test]
    fn lane_event_uses_lane_selection_source_and_component() {
        let lane = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let trace = lane_aware_trace("lane-source", &lane);
        let event = &trace.events[0];
        assert_eq!(event.source, NondeterminismSource::LaneSelectionRandom);
        assert_eq!(event.component, E9_SPECIALIZATION_LANE_COMPONENT);
    }

    #[test]
    fn lane_change_is_critical_divergence_under_strict_replay() {
        let recorded = specialized_lane();
        let trace = lane_aware_trace("lane-divergence", &recorded);
        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        let live = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let result = engine.replay_next(NondeterminismSource::LaneSelectionRandom, &live.encode());
        assert!(matches!(
            result,
            Err(ReplayError::CriticalDivergence { .. })
        ));
    }

    #[test]
    fn replay_identity_requires_finalised_trace() {
        let mut trace = NondeterminismTrace::new("unfinalised");
        trace.capture(NondeterminismSource::TimerRead, vec![1], 10, "timer");
        let lane = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        assert_eq!(
            compute_replay_identity(&trace, &lane),
            Err(ReplayError::TraceNotFinalised)
        );
    }

    #[test]
    fn replay_identity_is_deterministic_and_content_sensitive() {
        let lane = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let a = compute_replay_identity(&finalised_trace("s1"), &lane).expect("identity");
        let b = compute_replay_identity(&finalised_trace("s1"), &lane).expect("identity");
        assert_eq!(a, b);

        // Same event COUNT, different event CONTENT: identity must differ
        // (unlike the legacy derive_id which only sees the count).
        let mut altered = NondeterminismTrace::new("s1");
        altered.capture(NondeterminismSource::TimerRead, vec![2], 10, "timer");
        altered.finalise(20);
        let c = compute_replay_identity(&altered, &lane).expect("identity");
        assert_eq!(a.trace_event_count, c.trace_event_count);
        assert_ne!(a.trace_content_hash_hex, c.trace_content_hash_hex);
        assert_ne!(a.identity_hash_hex, c.identity_hash_hex);
    }

    #[test]
    fn replay_identity_includes_specialization_receipt_hashes() {
        let trace = finalised_trace("s1");
        let baseline = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let specialized = specialized_lane();
        let a = compute_replay_identity(&trace, &baseline).expect("identity");
        let b = compute_replay_identity(&trace, &specialized).expect("identity");
        assert_eq!(a.trace_content_hash_hex, b.trace_content_hash_hex);
        assert_ne!(
            a.identity_hash_hex, b.identity_hash_hex,
            "receipt hashes are part of the replay identity"
        );
    }

    #[test]
    fn kill_switch_constructors() {
        let engaged = SpecializationKillSwitch::engaged("operator drill");
        assert!(engaged.safe_mode);
        assert_eq!(engaged.reason.as_deref(), Some("operator drill"));
        let disengaged = SpecializationKillSwitch::disengaged();
        assert!(!disengaged.safe_mode);
        assert!(disengaged.reason.is_none());
    }

    #[test]
    fn safe_mode_disables_all_specializations_even_fully_verified() {
        let kill = SpecializationKillSwitch::engaged("drill");
        let (lane, reason) =
            resolve_execution_lane(&kill, &specialized_lane(), 7, &verified_hashes());
        assert!(lane.is_baseline());
        assert_eq!(reason, Some(BaselineForcedReason::SafeMode));
    }

    #[test]
    fn safe_mode_also_forces_baseline_requests_to_baseline() {
        let kill = SpecializationKillSwitch::engaged("drill");
        let request = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let (lane, reason) = resolve_execution_lane(&kill, &request, 7, &[]);
        assert!(lane.is_baseline());
        assert_eq!(reason, Some(BaselineForcedReason::SafeMode));
    }

    #[test]
    fn baseline_request_passes_through_untouched() {
        let kill = SpecializationKillSwitch::disengaged();
        let request = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let (lane, reason) = resolve_execution_lane(&kill, &request, 7, &[]);
        assert_eq!(lane, request);
        assert!(reason.is_none());
    }

    #[test]
    fn fully_verified_specialized_lane_is_allowed_when_disengaged() {
        let kill = SpecializationKillSwitch::disengaged();
        let request = specialized_lane();
        let (lane, reason) = resolve_execution_lane(&kill, &request, 7, &verified_hashes());
        assert_eq!(lane, request);
        assert!(reason.is_none());
    }

    #[test]
    fn missing_receipt_forces_baseline() {
        let kill = SpecializationKillSwitch::disengaged();
        let (lane, reason) = resolve_execution_lane(
            &kill,
            &specialized_lane(),
            7,
            &[RECEIPT_A.to_string()], // RECEIPT_B unverified
        );
        assert!(lane.is_baseline());
        assert_eq!(
            reason,
            Some(BaselineForcedReason::MissingReceipt {
                receipt_hash_hex: RECEIPT_B.to_string(),
            })
        );
    }

    #[test]
    fn stale_epoch_forces_baseline() {
        let kill = SpecializationKillSwitch::disengaged();
        let (lane, reason) =
            resolve_execution_lane(&kill, &specialized_lane(), 8, &verified_hashes());
        assert!(lane.is_baseline());
        assert_eq!(
            lane.policy_epoch, 8,
            "forced baseline runs at CURRENT epoch"
        );
        assert_eq!(
            reason,
            Some(BaselineForcedReason::StaleProofEpoch {
                lane_epoch: 7,
                current_epoch: 8,
            })
        );
    }

    #[test]
    fn empty_receipt_specialized_lane_is_unknown_proof_state() {
        let kill = SpecializationKillSwitch::disengaged();
        let request = SpecializationLaneRecord::specialized(IR3_HEX, 7, Vec::new());
        let (lane, reason) = resolve_execution_lane(&kill, &request, 7, &[]);
        assert!(lane.is_baseline());
        assert!(matches!(
            reason,
            Some(BaselineForcedReason::UnknownProofState { .. })
        ));
    }

    #[test]
    fn unknown_lane_kind_is_unknown_proof_state() {
        let kill = SpecializationKillSwitch::disengaged();
        let mut request = specialized_lane();
        request.lane = "warp-speed".to_string();
        let (lane, reason) = resolve_execution_lane(&kill, &request, 7, &verified_hashes());
        assert!(lane.is_baseline());
        assert!(matches!(
            reason,
            Some(BaselineForcedReason::UnknownProofState { .. })
        ));
    }

    #[test]
    fn strict_lane_rule_reproduces_recorded_specialized_lane() {
        let recorded = specialized_lane();
        let trace = lane_aware_trace("strict-same", &recorded);
        let outcome = enforce_strict_replay_lane(
            &trace,
            &recorded,
            &SpecializationKillSwitch::disengaged(),
            7,
            &verified_hashes(),
        )
        .expect("lane rule evaluates");
        match outcome {
            ReplayLaneOutcome::SameLaneReproduced { identity } => {
                assert_eq!(
                    identity.lane_identity_hash_hex,
                    recorded.identity_hash_hex()
                );
            }
            other => panic!("expected SameLaneReproduced, got {other:?}"),
        }
    }

    #[test]
    fn strict_lane_rule_forces_baseline_with_equivalence_on_safe_mode() {
        let recorded = specialized_lane();
        let trace = lane_aware_trace("strict-safe-mode", &recorded);
        let outcome = enforce_strict_replay_lane(
            &trace,
            &recorded,
            &SpecializationKillSwitch::engaged("drill"),
            7,
            &verified_hashes(),
        )
        .expect("lane rule evaluates");
        match outcome {
            ReplayLaneOutcome::ForcedBaseline {
                reason,
                requires_output_equivalence,
                identity,
            } => {
                assert_eq!(reason, BaselineForcedReason::SafeMode);
                assert!(
                    requires_output_equivalence,
                    "recorded specialized run forced to baseline needs equivalence proof"
                );
                assert!(!identity.identity_hash_hex.is_empty());
            }
            other => panic!("expected ForcedBaseline, got {other:?}"),
        }
    }

    #[test]
    fn strict_lane_rule_never_silently_swaps_lanes() {
        // Recorded specialized on receipts {A,B}; live requests only {A}.
        let recorded = specialized_lane();
        let trace = lane_aware_trace("strict-mismatch", &recorded);
        let live = SpecializationLaneRecord::specialized(IR3_HEX, 7, vec![RECEIPT_A.to_string()]);
        let outcome = enforce_strict_replay_lane(
            &trace,
            &live,
            &SpecializationKillSwitch::disengaged(),
            7,
            &verified_hashes(),
        )
        .expect("lane rule evaluates");
        match outcome {
            ReplayLaneOutcome::ForcedBaseline {
                reason,
                requires_output_equivalence,
                ..
            } => {
                assert!(matches!(
                    reason,
                    BaselineForcedReason::ReceiptMismatch { .. }
                ));
                assert!(requires_output_equivalence);
            }
            other => panic!("expected ForcedBaseline, got {other:?}"),
        }
    }

    #[test]
    fn strict_lane_rule_legacy_trace_baseline_replay_is_same_lane() {
        let trace = finalised_trace("legacy-baseline");
        let live = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let outcome = enforce_strict_replay_lane(
            &trace,
            &live,
            &SpecializationKillSwitch::disengaged(),
            7,
            &[],
        )
        .expect("lane rule evaluates");
        assert!(matches!(
            outcome,
            ReplayLaneOutcome::SameLaneReproduced { .. }
        ));
    }

    #[test]
    fn strict_lane_rule_refuses_specialized_replay_of_legacy_trace() {
        let trace = finalised_trace("legacy-specialized-request");
        let outcome = enforce_strict_replay_lane(
            &trace,
            &specialized_lane(),
            &SpecializationKillSwitch::disengaged(),
            7,
            &verified_hashes(),
        )
        .expect("lane rule evaluates");
        match outcome {
            ReplayLaneOutcome::ForcedBaseline {
                requires_output_equivalence,
                ..
            } => {
                // Recorded run was baseline: forcing baseline follows the
                // recorded path, no extra equivalence proof needed.
                assert!(!requires_output_equivalence);
            }
            other => panic!("expected ForcedBaseline, got {other:?}"),
        }
    }

    #[test]
    fn lane_capture_does_not_disturb_existing_traces() {
        // Pure read-only contract: computing identity over an untouched
        // trace leaves it byte-identical.
        let trace = finalised_trace("untouched");
        let before = serde_json::to_vec(&trace).expect("trace serializes");
        let lane = SpecializationLaneRecord::baseline(IR3_HEX, 7);
        let _ = compute_replay_identity(&trace, &lane).expect("identity");
        let _ = trace.recorded_specialization_lane();
        let after = serde_json::to_vec(&trace).expect("trace serializes");
        assert_eq!(before, after);
    }

    #[test]
    fn specialization_types_serde_roundtrip() {
        let lane = specialized_lane();
        let lane_json = serde_json::to_string(&lane).expect("serializes");
        let lane_back: SpecializationLaneRecord =
            serde_json::from_str(&lane_json).expect("deserializes");
        assert_eq!(lane, lane_back);

        let identity = compute_replay_identity(&finalised_trace("serde"), &lane).expect("identity");
        let id_json = serde_json::to_string(&identity).expect("serializes");
        let id_back: SpecializationReplayIdentity =
            serde_json::from_str(&id_json).expect("deserializes");
        assert_eq!(identity, id_back);

        let reason = BaselineForcedReason::StaleProofEpoch {
            lane_epoch: 7,
            current_epoch: 8,
        };
        let r_json = serde_json::to_string(&reason).expect("serializes");
        let r_back: BaselineForcedReason = serde_json::from_str(&r_json).expect("deserializes");
        assert_eq!(reason, r_back);
    }

    #[test]
    fn specialization_identity_hash_is_length_prefix_sensitive() {
        let a = length_prefixed_hash_hex(&["ab", "c"]);
        let b = length_prefixed_hash_hex(&["a", "bc"]);
        assert_ne!(a, b, "field boundaries must be part of the hash");
    }

    // -- bd-9vouw.18: deterministic event witness -------------------------

    fn witness_of(folds: &[(NondeterminismSource, &[u8])]) -> DeterministicEventWitness {
        let mut trace = NondeterminismTrace::new("w");
        for (source, value) in folds {
            trace.witness_deterministic(source.clone(), value);
        }
        trace.deterministic_witness
    }

    #[test]
    fn composable_v1_field_has_full_period_and_preserves_every_suffix() {
        type W = DeterministicEventWitness;
        // The order divides 2^64 - 1 and does not divide its quotient
        // by any prime factor. This also catches a reversed reduction mask.
        let power = |mut exponent: u64| {
            let mut factor = 2;
            let mut result = 1;
            while exponent != 0 {
                if exponent & 1 != 0 {
                    result = W::field_product(result, factor);
                }
                factor = W::field_product(factor, factor);
                exponent >>= 1;
            }
            result
        };
        assert_eq!(power(u64::MAX), 1);
        for prime in [3, 5, 17, 257, 641, 65537, 6700417] {
            assert_ne!(power(u64::MAX / prime), 1);
        }
        let mut a = W::default();
        let mut b = a;
        a.repeat_composable(&[3, 7], 1);
        b.repeat_composable(&[7, 3], 1);
        assert_ne!(a, b);
        for trips in [1, 2, 64, 4095, 4096, u64::MAX] {
            a.repeat_composable(&[8, 9, 4], trips);
            b.repeat_composable(&[8, 9, 4], trips);
            assert_ne!(a.digest, b.digest);
        }
        assert_eq!(a.event_count, u64::MAX);
    }

    #[test]
    fn composable_v1_matches_independent_serial_encoding_and_rejects_divergence() {
        let mode = WitnessMode::ComposableV1;
        assert_eq!(WitnessMode::parse_cli("composable-v1"), Some(mode));
        assert_eq!(serde_json::to_string(&mode).unwrap(), r#""composable-v1""#);
        assert_eq!(
            WitnessMode::default(),
            WitnessMode::CanonicalPropertyResolution
        );
        let mut trace = NondeterminismTrace::new("composable");
        for (payload, digest) in [
            (b"a".as_slice(), 0x070a_c876_692f_d9d5),
            (b"a\0".as_slice(), 0x19a9_cdda_e367_80a7),
            (
                b"property_found:key=x,object_id=9,depth=0".as_slice(),
                0x5c67_34b7_2369_0787,
            ),
        ] {
            trace.witness_full_payload(mode, NondeterminismSource::PropertyResolution, payload);
            assert_eq!(trace.deterministic_witness.digest, digest);
        }
        trace.finalise(1);
        let expected = trace.deterministic_witness;
        assert_eq!(expected.event_count, 3);
        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        engine.verify_deterministic_witness(&expected).unwrap();
        let mut divergent = expected;
        divergent.digest ^= 1;
        assert!(engine.verify_deterministic_witness(&divergent).is_err());
        assert_eq!(engine.critical_divergences(), 1);
    }

    #[test]
    fn composable_v1_power_matches_serial_events_at_partial_batch_boundaries() {
        for events in [0, 1, 2, 3, 11, 64, 97, 128] {
            let mut event_digests = Vec::new();
            for i in 0..events {
                let mut event = DeterministicEventWitness::default();
                event.fold(NondeterminismSource::PropertyResolution, &[i as u8; 17]);
                event_digests.push(event.digest);
            }
            for trips in [0, 1, 2, 3, 7, 8, 13, 63, 64, 65, 4095, 4096] {
                let mut batch = DeterministicEventWitness::default();
                batch.append_composable(0x8070_0101_abcd_1234);
                let mut scalar = batch;
                for _ in 0..trips {
                    for &digest in &event_digests {
                        scalar.append_composable(digest);
                    }
                }
                batch.repeat_composable(&event_digests, trips);
                assert_eq!(scalar, batch, "{events} events x {trips}");
                let mut split = DeterministicEventWitness::default();
                split.append_composable(0x8070_0101_abcd_1234);
                split.repeat_composable(&event_digests, trips / 3);
                split.repeat_composable(&event_digests, trips - trips / 3);
                assert_eq!(scalar, split);
            }
        }
    }

    #[test]
    fn witness_folds_without_recording_events_bd_9vouw_18() {
        let mut trace = NondeterminismTrace::new("w");
        for _ in 0..10_000 {
            trace.witness_deterministic(NondeterminismSource::PropertyResolution, b"k");
        }
        assert!(
            trace.events.is_empty(),
            "folded decisions must not become events"
        );
        assert_eq!(trace.next_sequence, 0);
        assert_eq!(trace.deterministic_witness.event_count, 10_000);
        trace.finalise(1);
        trace
            .validate_for_replay()
            .expect("a trace with only folded decisions is replay-valid");
    }

    #[test]
    fn witness_is_order_source_and_boundary_sensitive_bd_9vouw_18() {
        let pr = NondeterminismSource::PropertyResolution;
        let ac = NondeterminismSource::ArrayCacheInvalidation;
        let base = witness_of(&[(pr.clone(), b"a"), (pr.clone(), b"b")]);
        assert_eq!(base, witness_of(&[(pr.clone(), b"a"), (pr.clone(), b"b")]));
        assert_ne!(
            base,
            witness_of(&[(pr.clone(), b"b"), (pr.clone(), b"a")]),
            "order matters"
        );
        assert_ne!(
            base,
            witness_of(&[(pr.clone(), b"a"), (ac.clone(), b"b")]),
            "source matters"
        );
        assert_ne!(
            witness_of(&[(pr.clone(), b"ab"), (pr.clone(), b"c")]),
            witness_of(&[(pr.clone(), b"a"), (pr.clone(), b"bc")]),
            "value boundaries are length-prefixed"
        );
        assert_ne!(
            witness_of(&[(pr.clone(), b"")]),
            DeterministicEventWitness::default(),
            "folding an empty value is still an observable fold"
        );
    }

    /// bd-9vouw.381: the fold absorbs eight bytes per step and zero-pads the
    /// tail; the length prefixes keep padding from colliding, and a change
    /// in any byte of any word (first, middle, last, tail) changes it.
    #[test]
    fn witness_word_fold_is_padding_and_position_sensitive_bd_9vouw_381() {
        let pr = NondeterminismSource::PropertyResolution;
        assert_ne!(
            witness_of(&[(pr.clone(), b"a")]),
            witness_of(&[(pr.clone(), b"a\0")]),
            "an explicit zero byte is not tail padding"
        );
        assert_ne!(
            witness_of(&[(pr.clone(), b"abcdefgh")]),
            witness_of(&[(pr.clone(), b"abcdefgh\0")]),
            "a full word and a word plus a zero tail differ"
        );
        let base = b"property_found:key=length,object_id=12,depth=3".to_vec();
        let reference = witness_of(&[(pr.clone(), &base)]);
        for index in 0..base.len() {
            let mut changed = base.clone();
            changed[index] ^= 1;
            assert_ne!(
                reference,
                witness_of(&[(pr.clone(), &changed)]),
                "flipping byte {index} must change the witness"
            );
        }
    }

    #[test]
    fn legacy_trace_without_witness_deserializes_with_default_bd_9vouw_18() {
        let mut trace = NondeterminismTrace::new("legacy");
        trace.capture(NondeterminismSource::TimerRead, vec![7], 1, "clk");
        trace.finalise(2);
        let mut json = serde_json::to_value(&trace).expect("serializes");
        json.as_object_mut()
            .expect("trace is an object")
            .remove("deterministic_witness");
        let back: NondeterminismTrace = serde_json::from_value(json).expect("legacy JSON reads");
        assert_eq!(back, trace);
    }

    #[test]
    fn empty_witness_digest_is_validated_and_bound_to_trace_identity() {
        let mut trace = NondeterminismTrace::new("empty-witness");
        trace.finalise(1);
        trace
            .validate_for_replay()
            .expect("canonical empty witness");
        let original_id = trace.derive_id();

        trace.deterministic_witness.digest ^= 1;
        let error = ReplayError::InvalidEmptyDeterministicWitness {
            digest: trace.deterministic_witness.digest,
        };
        assert_eq!(trace.validate_for_replay(), Err(error.clone()));
        assert_ne!(trace.derive_id(), original_id);

        let witness = trace.deterministic_witness;
        for mode in [
            ReplayMode::Strict,
            ReplayMode::BestEffort,
            ReplayMode::Validate,
        ] {
            let mut engine = ReplayEngine::new(trace.clone(), mode);
            assert_eq!(
                engine.verify_deterministic_witness(&witness),
                Err(error.clone()),
                "equal malformed witnesses must never validate"
            );
            assert_eq!(engine.replayed_events, 0);
        }
    }

    #[test]
    fn witness_verification_rejects_invalid_live_witness_in_every_mode() {
        let mut trace = NondeterminismTrace::new("live-witness");
        trace.finalise(1);
        let live = DeterministicEventWitness {
            event_count: 0,
            digest: 0,
        };
        for mode in [
            ReplayMode::Strict,
            ReplayMode::BestEffort,
            ReplayMode::Validate,
        ] {
            let mut engine = ReplayEngine::new(trace.clone(), mode);
            assert_eq!(
                engine.verify_deterministic_witness(&live),
                Err(ReplayError::InvalidEmptyDeterministicWitness { digest: 0 })
            );
            assert_eq!(
                engine.divergence_count(),
                0,
                "malformation is not a value divergence"
            );
        }
    }

    #[test]
    fn witness_only_replay_requires_a_finalized_trace() {
        let trace = NondeterminismTrace::new("unfinished-witness");
        let witness = trace.deterministic_witness;
        let mut engine = ReplayEngine::new(trace, ReplayMode::Strict);
        assert_eq!(
            engine.verify_deterministic_witness(&witness),
            Err(ReplayError::TraceNotFinalised)
        );
    }

    #[test]
    fn trace_id_binds_witness_only_when_decisions_were_folded_bd_9vouw_18() {
        let mut plain = NondeterminismTrace::new("id");
        plain.capture(NondeterminismSource::TimerRead, vec![1], 1, "clk");
        plain.finalise(2);
        let mut unfolded = plain.clone();
        unfolded.deterministic_witness = DeterministicEventWitness::default();
        assert_eq!(plain.derive_id(), unfolded.derive_id());

        let mut folded = plain.clone();
        folded.witness_deterministic(NondeterminismSource::PropertyResolution, b"k");
        assert_ne!(plain.derive_id(), folded.derive_id());
        let mut other = plain.clone();
        other.witness_deterministic(NondeterminismSource::PropertyResolution, b"j");
        assert_ne!(folded.derive_id(), other.derive_id());
    }

    #[test]
    fn replay_engine_verifies_witness_bd_9vouw_18() {
        let mut recorded = NondeterminismTrace::new("rw");
        recorded.witness_deterministic(NondeterminismSource::PropertyResolution, b"found:x");
        recorded.finalise(1);

        let mut strict = ReplayEngine::new(recorded.clone(), ReplayMode::Strict);
        strict
            .verify_deterministic_witness(&recorded.deterministic_witness)
            .expect("identical witness verifies");
        assert_eq!(strict.divergence_count(), 0);

        let mut live = NondeterminismTrace::new("rw");
        live.witness_deterministic(NondeterminismSource::PropertyResolution, b"found:y");
        let err = strict
            .verify_deterministic_witness(&live.deterministic_witness)
            .expect_err("strict replay rejects a different resolution history");
        assert_eq!(
            err,
            ReplayError::DeterministicWitnessMismatch {
                expected_count: 1,
                actual_count: 1
            }
        );
        assert_eq!(strict.critical_divergences(), 1);

        for mode in [ReplayMode::BestEffort, ReplayMode::Validate] {
            let mut engine = ReplayEngine::new(recorded.clone(), mode);
            engine
                .verify_deterministic_witness(&live.deterministic_witness)
                .expect("non-strict modes record instead of failing");
            assert_eq!(engine.critical_divergences(), 1);
        }
    }

    #[test]
    fn deterministic_event_witness_fold_matches_reference_for_all_sources_and_lengths() {
        fn ref_absorb(mut digest: u64, bytes: &[u8]) -> u64 {
            let mut i = 0;
            while i < bytes.len() {
                let mut buf = [0_u8; 8];
                let chunk = (bytes.len() - i).min(8);
                buf[..chunk].copy_from_slice(&bytes[i..i + chunk]);
                let product = (digest ^ u64::from_le_bytes(buf))
                    .wrapping_mul(DeterministicEventWitness::MULTIPLIER);
                digest = product ^ (product >> 32);
                i += chunk;
            }
            digest
        }

        let mut witness = DeterministicEventWitness::default();
        let mut expected_digest = DeterministicEventWitness::SEED;
        let mut expected_count = 0_u64;

        for source in NondeterminismSource::ALL {
            for len in 0..=64 {
                let payload: Vec<u8> = (0..len).map(|b| (b as u8).wrapping_mul(37)).collect();
                witness.fold(source.clone(), &payload);

                let src_bytes = source.as_str().as_bytes();
                expected_digest =
                    ref_absorb(expected_digest, &(src_bytes.len() as u64).to_be_bytes());
                expected_digest = ref_absorb(expected_digest, src_bytes);
                expected_digest =
                    ref_absorb(expected_digest, &(payload.len() as u64).to_be_bytes());
                expected_digest = ref_absorb(expected_digest, &payload);
                expected_count += 1;

                assert_eq!(
                    witness.digest, expected_digest,
                    "digest mismatch for source={:?} len={len}",
                    source
                );
                assert_eq!(witness.event_count, expected_count);
            }
        }
    }
}
