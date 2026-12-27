//! Storage adapter boundary for deterministic FrankenEngine persistence paths.
//!
//! This module introduces a thin adapter layer between runtime persistence
//! contracts and `/dp/frankensqlite` backends. The interface is intentionally
//! store-agnostic and deterministic:
//! - stable query ordering
//! - explicit schema version checks and migration receipts
//! - structured operation events with canonical logging fields
//!
//! Plan references: Section 10.14 item 6 (`bd-89l2`), ADR-0004.

use std::collections::BTreeMap;
use std::fmt;
// Both `Path` users (the FrankenSQLite backend's `open_file` and the fleet
// authority adapter's `open_fleet_trust_state_file`) are sibling-gated.
#[cfg(feature = "sibling-persistence")]
use std::path::Path;

use serde::{Deserialize, Serialize};
#[cfg(feature = "sibling-persistence")]
use sqlmodel::{Model, Value};
#[cfg(feature = "sibling-persistence")]
use sqlmodel_core::Row as SqlModelRow;
#[cfg(feature = "sibling-persistence")]
use sqlmodel_frankensqlite::{
    FrankenConnection, FrankenExclusiveTransaction, FrankenExclusiveTransactionError,
};

use crate::fleet_immune_protocol::FleetTrustStateCasMint;
#[cfg(feature = "sibling-persistence")]
use crate::typed_persistence_models::{
    FLEET_TRUST_STATE_MAX_ANCHOR_PERMIT_BYTES, FLEET_TRUST_STATE_MAX_SNAPSHOT_BYTES,
    FLEET_TRUST_STATE_RECORD_ID, FLEET_TRUST_STATE_SCHEMA_VERSION,
};
use crate::typed_persistence_models::{
    FleetTrustStateEntry, IfcProvenanceEntry, PlasWitnessEntry, ReplacementLineageEntry,
    ShadowEvidenceJournalEntry, SpecializationIndexEntry, TypedStoreRecord,
};
#[cfg(feature = "sibling-persistence")]
use crate::typed_persistence_models::{
    TypedFrankenSqliteSession, fleet_trust_state_create_table_sql,
    open_typed_frankensqlite_memory_session,
};

/// Current schema version for storage-adapter contracts.
pub const STORAGE_SCHEMA_VERSION: u32 = 1;
pub(crate) const TYPED_HEAVY_GENERIC_ACCESS_MODE_KEY: &str = "typed_authority_mode";
pub(crate) const TYPED_HEAVY_GENERIC_COMPAT_MODE_VALUE: &str = "explicit_legacy_compat_v1";
const TYPED_HEAVY_BACKFILL_QUERY_MODE_VALUE: &str = "explicit_legacy_backfill_planning_v1";
const TYPED_RECORD_FORMAT_KEY: &str = "record_format";
const TYPED_RECORD_FORMAT_VALUE: &str = "sqlmodel_rust_typed_v1";
const TYPED_MODEL_KEY: &str = "typed_model";
const TYPED_STORE_KIND_KEY: &str = "store_kind";
const TYPED_RECORD_ID_KEY: &str = "typed_record_id";

/// Canonical control-plane stores mapped in the persistence inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StoreKind {
    ReplayIndex,
    EvidenceIndex,
    ShadowEvidenceJournal,
    BenchmarkLedger,
    PolicyCache,
    PlasWitness,
    ReplacementLineage,
    IfcProvenance,
    SpecializationIndex,
    FleetTrustState,
}

impl StoreKind {
    /// Stable string name used in logs and deterministic serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReplayIndex => "replay_index",
            Self::EvidenceIndex => "evidence_index",
            Self::ShadowEvidenceJournal => "shadow_evidence_journal",
            Self::BenchmarkLedger => "benchmark_ledger",
            Self::PolicyCache => "policy_cache",
            Self::PlasWitness => "plas_witness",
            Self::ReplacementLineage => "replacement_lineage",
            Self::IfcProvenance => "ifc_provenance",
            Self::SpecializationIndex => "specialization_index",
            Self::FleetTrustState => "fleet_trust_state",
        }
    }

    /// Inventory-mapped integration point for the store.
    ///
    /// Typed-heavy stores use sqlmodel_rust boundaries for compile-time schema validation,
    /// while generic stores continue using frankensqlite integration points.
    pub fn integration_point(self) -> &'static str {
        match self {
            Self::ReplayIndex => "frankensqlite::control_plane::replay_index",
            Self::EvidenceIndex => "frankensqlite::control_plane::evidence_index",
            Self::ShadowEvidenceJournal => "sqlmodel_rust::ShadowEvidenceJournalEntry",
            Self::BenchmarkLedger => "frankensqlite::benchmark::ledger",
            Self::PolicyCache => "frankensqlite::control_plane::policy_cache",
            // Typed-heavy stores use sqlmodel_rust typed boundaries
            Self::PlasWitness => "sqlmodel_rust::PlasWitnessEntry",
            Self::ReplacementLineage => "sqlmodel_rust::ReplacementLineageEntry",
            Self::IfcProvenance => "sqlmodel_rust::IfcProvenanceEntry",
            Self::SpecializationIndex => "sqlmodel_rust::SpecializationIndexEntry",
            Self::FleetTrustState => "sqlmodel_rust::FleetTrustStateEntry",
        }
    }
}

impl fmt::Display for StoreKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub(crate) fn mark_typed_heavy_generic_compat_metadata(metadata: &mut BTreeMap<String, String>) {
    metadata.insert(
        TYPED_HEAVY_GENERIC_ACCESS_MODE_KEY.to_string(),
        TYPED_HEAVY_GENERIC_COMPAT_MODE_VALUE.to_string(),
    );
}

fn is_typed_heavy_store(store: StoreKind) -> bool {
    matches!(
        store,
        StoreKind::ShadowEvidenceJournal
            | StoreKind::PlasWitness
            | StoreKind::ReplacementLineage
            | StoreKind::IfcProvenance
            | StoreKind::SpecializationIndex
            | StoreKind::FleetTrustState
    )
}

fn typed_store_prefix(store: StoreKind) -> String {
    format!("typed/{}/", store.as_str())
}

fn typed_heavy_expected_model(store: StoreKind) -> Option<&'static str> {
    match store {
        StoreKind::ShadowEvidenceJournal => Some("ShadowEvidenceJournalEntry"),
        StoreKind::PlasWitness => Some("PlasWitnessEntry"),
        StoreKind::ReplacementLineage => Some("ReplacementLineageEntry"),
        StoreKind::IfcProvenance => Some("IfcProvenanceEntry"),
        StoreKind::SpecializationIndex => Some("SpecializationIndexEntry"),
        StoreKind::FleetTrustState => Some("FleetTrustStateEntry"),
        _ => None,
    }
}

fn typed_heavy_record_id_from_key(store: StoreKind, key: &str) -> Option<i64> {
    let typed_prefix = typed_store_prefix(store);
    let raw_record_id = key.strip_prefix(&typed_prefix)?;
    raw_record_id.parse::<i64>().ok()
}

fn typed_heavy_legacy_prefixes(store: StoreKind) -> &'static [&'static str] {
    match store {
        StoreKind::PlasWitness => &[
            "witnesses/",
            "witness_by_id/",
            "witness_by_extension/",
            "witness_by_capability/",
            "witness_escrow_receipts/",
        ],
        StoreKind::ReplacementLineage => &[
            "replacement_receipts/",
            "demotion_receipts/",
            "lineage_chain/",
            "replacement_by_hash/",
            "demotion_by_hash/",
        ],
        StoreKind::IfcProvenance => &[
            "flow_event::",
            "flow_proof::",
            "declass_receipt::",
            "confinement_claim::",
        ],
        StoreKind::SpecializationIndex => &["receipt:", "benchmark:", "invalidation:"],
        StoreKind::ShadowEvidenceJournal => &[],
        StoreKind::FleetTrustState => &[],
        _ => &[],
    }
}

fn typed_heavy_key_is_recognized(store: StoreKind, key: &str) -> bool {
    let typed_prefix = typed_store_prefix(store);
    key.starts_with(&typed_prefix)
        || typed_heavy_legacy_prefixes(store)
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

fn typed_heavy_metadata_is_explicit_compat(metadata: &BTreeMap<String, String>) -> bool {
    metadata
        .get(TYPED_HEAVY_GENERIC_ACCESS_MODE_KEY)
        .is_some_and(|mode| mode == TYPED_HEAVY_GENERIC_COMPAT_MODE_VALUE)
}

fn typed_heavy_key_has_legacy_prefix(store: StoreKind, key: &str) -> bool {
    typed_heavy_legacy_prefixes(store)
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

fn typed_heavy_put_is_explicit_generic_compat_row(
    store: StoreKind,
    key: &str,
    metadata: &BTreeMap<String, String>,
) -> bool {
    typed_heavy_metadata_is_explicit_compat(metadata)
        && typed_heavy_key_has_legacy_prefix(store, key)
}

fn typed_heavy_put_is_current_typed_envelope(
    store: StoreKind,
    key: &str,
    value: &[u8],
    metadata: &BTreeMap<String, String>,
) -> bool {
    let Some(expected_model) = typed_heavy_expected_model(store) else {
        return false;
    };
    let Some(key_record_id) = typed_heavy_record_id_from_key(store, key) else {
        return false;
    };
    if key_record_id < 0 {
        return false;
    }
    let metadata_record_id = metadata
        .get(TYPED_RECORD_ID_KEY)
        .and_then(|record_id| record_id.parse::<i64>().ok());
    let typed_prefix = typed_store_prefix(store);
    key.starts_with(&typed_prefix)
        && metadata
            .get(TYPED_RECORD_FORMAT_KEY)
            .is_some_and(|format| format == TYPED_RECORD_FORMAT_VALUE)
        && metadata
            .get(TYPED_MODEL_KEY)
            .is_some_and(|model| model == expected_model)
        && metadata
            .get(TYPED_STORE_KIND_KEY)
            .is_some_and(|store_kind| store_kind == store.as_str())
        && metadata_record_id == Some(key_record_id)
        && typed_heavy_payload_matches_typed_model(store, key, value, metadata)
}

fn typed_heavy_payload_matches_typed_model(
    store: StoreKind,
    key: &str,
    value: &[u8],
    metadata: &BTreeMap<String, String>,
) -> bool {
    let record = StoreRecord {
        store,
        key: key.to_string(),
        value: value.to_vec(),
        metadata: metadata.clone(),
        revision: 0,
    };

    match store {
        StoreKind::ShadowEvidenceJournal => {
            ShadowEvidenceJournalEntry::from_store_record(&record).is_ok()
        }
        StoreKind::PlasWitness => PlasWitnessEntry::from_store_record(&record).is_ok(),
        StoreKind::ReplacementLineage => {
            ReplacementLineageEntry::from_store_record(&record).is_ok()
        }
        StoreKind::IfcProvenance => IfcProvenanceEntry::from_store_record(&record).is_ok(),
        StoreKind::SpecializationIndex => {
            SpecializationIndexEntry::from_store_record(&record).is_ok()
        }
        StoreKind::FleetTrustState => FleetTrustStateEntry::from_store_record(&record).is_ok(),
        _ => false,
    }
}

fn typed_heavy_write_policy_error(store: StoreKind, operation: &str, key: &str) -> StorageError {
    StorageError::WriteRejected {
        detail: format!(
            "generic {operation} on typed-heavy store {store} for key `{key}` is non-authoritative; use a sqlmodel_rust typed envelope or an explicitly marked legacy compatibility row"
        ),
    }
}

fn typed_heavy_read_policy_error(
    store: StoreKind,
    operation: &str,
    detail: String,
) -> StorageError {
    StorageError::IntegrityViolation {
        store,
        detail: format!(
            "generic {operation} on typed-heavy store {store} is non-authoritative: {detail}"
        ),
    }
}

fn enforce_typed_heavy_put_policy(
    store: StoreKind,
    operation: &str,
    key: &str,
    value: &[u8],
    metadata: &BTreeMap<String, String>,
) -> Result<(), StorageError> {
    if !is_typed_heavy_store(store) {
        return Ok(());
    }
    if store == StoreKind::FleetTrustState {
        return Err(StorageError::WriteRejected {
            detail: format!(
                "{operation} on rollback-sensitive store {store} for key `{key}` is forbidden; use the specialized fleet trust-state compare-and-swap path"
            ),
        });
    }
    if typed_heavy_put_is_current_typed_envelope(store, key, value, metadata) {
        return Ok(());
    }
    if typed_heavy_put_is_explicit_generic_compat_row(store, key, metadata) {
        return Ok(());
    }
    Err(typed_heavy_write_policy_error(store, operation, key))
}

/// Canonical 64-hex-zero prior snapshot sentinel allowed ONLY at genesis (`generation == 1`).
pub const GENESIS_FLEET_PRIOR_SNAPSHOT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn enforce_fleet_trust_state_cas_policy(
    authorization: &FleetTrustStateCasAuthorization,
    key: &str,
    value: &[u8],
    metadata: &BTreeMap<String, String>,
) -> Result<FleetTrustStateEntry, StorageError> {
    let record = StoreRecord {
        store: StoreKind::FleetTrustState,
        key: key.to_string(),
        value: value.to_vec(),
        metadata: metadata.clone(),
        revision: 0,
    };
    let model = FleetTrustStateEntry::from_store_record(&record).map_err(|_| {
        StorageError::WriteRejected {
            detail: format!(
                "specialized fleet trust-state compare-and-swap requires a valid FleetTrustStateEntry envelope for key `{key}`"
            ),
        }
    })?;
    let canonical = model.to_store_record(0)?;
    if canonical.key != key || canonical.value != value || canonical.metadata != *metadata {
        return Err(StorageError::WriteRejected {
            detail: "fleet trust-state envelope and metadata must use the canonical typed encoding"
                .to_string(),
        });
    }
    if model.snapshot_hash.as_str() != authorization.next_snapshot_hash() {
        return Err(StorageError::WriteRejected {
            detail: "fleet trust-state CAS authorization is bound to a different next snapshot"
                .to_string(),
        });
    }
    let is_genesis_generation = model.generation_decimal.trim_start_matches('0') == "1";
    let expected_prior_snapshot_hash = match authorization.expected_current_snapshot_hash() {
        Some(hash) => hash,
        None if is_genesis_generation => GENESIS_FLEET_PRIOR_SNAPSHOT_HASH,
        None => {
            return Err(StorageError::WriteRejected {
                detail:
                    "non-genesis fleet trust-state CAS requires an explicit prior snapshot hash"
                        .to_string(),
            });
        }
    };
    if model.prior_snapshot_hash != expected_prior_snapshot_hash {
        return Err(StorageError::WriteRejected {
            detail: "fleet trust-state candidate is not chained to the authorized prior snapshot"
                .to_string(),
        });
    }
    Ok(model)
}

fn enforce_typed_heavy_key_access_policy(
    store: StoreKind,
    key: &str,
    operation: &str,
) -> Result<(), StorageError> {
    if !is_typed_heavy_store(store) || typed_heavy_key_is_recognized(store, key) {
        return Ok(());
    }
    Err(typed_heavy_read_policy_error(
        store,
        operation,
        format!(
            "key `{key}` is neither a typed `{}` envelope nor a recognized compatibility prefix",
            typed_store_prefix(store)
        ),
    ))
}

fn enforce_typed_heavy_delete_policy(
    store: StoreKind,
    key: &str,
    existing: Option<&StoreRecord>,
) -> Result<(), StorageError> {
    if !is_typed_heavy_store(store) {
        return Ok(());
    }
    if store == StoreKind::FleetTrustState {
        return Err(StorageError::WriteRejected {
            detail: format!(
                "delete on rollback-sensitive store {store} for key `{key}` is forbidden; fleet authority history is append-only through the specialized compare-and-swap path"
            ),
        });
    }

    if !typed_heavy_key_is_recognized(store, key) {
        return Err(typed_heavy_read_policy_error(
            store,
            "delete",
            format!(
                "key `{key}` is neither a typed `{}` envelope nor a recognized compatibility prefix",
                typed_store_prefix(store)
            ),
        ));
    }

    let typed_prefix = typed_store_prefix(store);
    if key.starts_with(&typed_prefix) {
        return Ok(());
    }
    if existing
        .map(|record| typed_heavy_put_is_explicit_generic_compat_row(store, key, &record.metadata))
        .unwrap_or(false)
    {
        return Ok(());
    }

    Err(typed_heavy_write_policy_error(store, "delete", key))
}

fn enforce_typed_heavy_query_policy(
    store: StoreKind,
    query: &StoreQuery,
) -> Result<(), StorageError> {
    if !is_typed_heavy_store(store) {
        return Ok(());
    }

    if let Some(prefix) = &query.key_prefix {
        let typed_prefix = typed_store_prefix(store);
        if prefix.starts_with(&typed_prefix) {
            return Ok(());
        }
        if typed_heavy_key_has_legacy_prefix(store, prefix) {
            return Ok(());
        }
        return Err(typed_heavy_read_policy_error(
            store,
            "query",
            format!(
                "key_prefix `{prefix}` is neither a typed envelope nor a recognized compatibility prefix"
            ),
        ));
    }

    Err(typed_heavy_read_policy_error(
        store,
        "query",
        format!(
            "unscoped queries require a typed envelope prefix, a recognized compatibility prefix, or a `{}` `{}` backfill-planning marker",
            TYPED_HEAVY_GENERIC_ACCESS_MODE_KEY, TYPED_HEAVY_BACKFILL_QUERY_MODE_VALUE
        ),
    ))
}

/// Canonical context carried into adapter operations.
///
/// Field names intentionally match required structured log keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventContext {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
}

impl EventContext {
    /// Build a validated operation context.
    pub fn new(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
    ) -> Result<Self, StorageError> {
        let trace_id = trace_id.into();
        let decision_id = decision_id.into();
        let policy_id = policy_id.into();
        if trace_id.trim().is_empty() {
            return Err(StorageError::InvalidContext {
                field: "trace_id".to_string(),
            });
        }
        if decision_id.trim().is_empty() {
            return Err(StorageError::InvalidContext {
                field: "decision_id".to_string(),
            });
        }
        if policy_id.trim().is_empty() {
            return Err(StorageError::InvalidContext {
                field: "policy_id".to_string(),
            });
        }
        Ok(Self {
            trace_id,
            decision_id,
            policy_id,
        })
    }
}

/// Stored value with deterministic metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreRecord {
    pub store: StoreKind,
    pub key: String,
    pub value: Vec<u8>,
    pub metadata: BTreeMap<String, String>,
    pub revision: u64,
}

/// Atomic single-record compare-and-swap outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompareAndSwapOutcome {
    Applied(StoreRecord),
    Conflict { current: Option<StoreRecord> },
}

/// Opaque authorization required for rollback-sensitive fleet-state CAS.
///
/// Only the fleet lifecycle persistence surface can mint this token. Generic
/// typed and generic adapter callers therefore cannot overwrite authority
/// state even when they can construct a structurally valid envelope.
#[derive(Debug)]
pub struct FleetTrustStateCasAuthorization {
    expected_current_snapshot_hash: Option<String>,
    next_snapshot_hash: String,
}

impl FleetTrustStateCasAuthorization {
    pub(crate) fn new_authorized(
        _mint: FleetTrustStateCasMint,
        expected_current_snapshot_hash: Option<String>,
        next_snapshot_hash: String,
    ) -> Self {
        Self {
            expected_current_snapshot_hash,
            next_snapshot_hash,
        }
    }

    // Every caller of this test-only constructor is a fleet-authority CAS test,
    // all of which need the FrankenSQLite backend (bd-ndpm2).
    #[cfg(all(test, feature = "sibling-persistence"))]
    pub(crate) fn new(
        expected_current_snapshot_hash: Option<String>,
        next_snapshot_hash: String,
    ) -> Self {
        Self {
            expected_current_snapshot_hash,
            next_snapshot_hash,
        }
    }

    /// Snapshot hash that must still identify the current singleton row.
    ///
    /// The token remains impossible to mint outside this crate, while external
    /// [`StorageAdapter`] implementations can enforce the required hash-bound
    /// transactional CAS instead of trusting only a database revision.
    pub fn expected_current_snapshot_hash(&self) -> Option<&str> {
        self.expected_current_snapshot_hash.as_deref()
    }

    /// Snapshot hash of the only candidate authorized by this token.
    pub fn next_snapshot_hash(&self) -> &str {
        &self.next_snapshot_hash
    }
}

/// Query selector for deterministic reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StoreQuery {
    /// Optional key prefix filter.
    pub key_prefix: Option<String>,
    /// Equality filters that must all match.
    pub metadata_filters: BTreeMap<String, String>,
    /// Optional max result size.
    pub limit: Option<usize>,
}

/// Batched write entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPutEntry {
    pub key: String,
    pub value: Vec<u8>,
    pub metadata: BTreeMap<String, String>,
}

/// Deterministic migration receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReceipt {
    pub backend: String,
    pub from_version: u32,
    pub to_version: u32,
    pub stores_touched: Vec<StoreKind>,
    pub records_touched: u64,
    pub state_hash_before: String,
    pub state_hash_after: String,
}

/// Canonical structured event emitted by adapter operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEvent {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
}

/// Stable error taxonomy for storage operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageError {
    InvalidContext { field: String },
    InvalidKey { key: String },
    InvalidQuery { detail: String },
    NotFound { store: StoreKind, key: String },
    SchemaVersionMismatch { expected: u32, actual: u32 },
    MigrationFailed { from: u32, to: u32, reason: String },
    IntegrityViolation { store: StoreKind, detail: String },
    BackendUnavailable { backend: String, detail: String },
    WriteRejected { detail: String },
}

impl StorageError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidContext { .. } => "FE-STOR-0001",
            Self::InvalidKey { .. } => "FE-STOR-0002",
            Self::InvalidQuery { .. } => "FE-STOR-0003",
            Self::NotFound { .. } => "FE-STOR-0004",
            Self::SchemaVersionMismatch { .. } => "FE-STOR-0005",
            Self::MigrationFailed { .. } => "FE-STOR-0006",
            Self::IntegrityViolation { .. } => "FE-STOR-0007",
            Self::BackendUnavailable { .. } => "FE-STOR-0008",
            Self::WriteRejected { .. } => "FE-STOR-0009",
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidContext { field } => write!(f, "invalid context field: {field}"),
            Self::InvalidKey { key } => write!(f, "invalid key: `{key}`"),
            Self::InvalidQuery { detail } => write!(f, "invalid query: {detail}"),
            Self::NotFound { store, key } => write!(f, "record not found: {store}/{key}"),
            Self::SchemaVersionMismatch { expected, actual } => {
                write!(
                    f,
                    "schema version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::MigrationFailed { from, to, reason } => {
                write!(f, "migration failed: {from} -> {to}: {reason}")
            }
            Self::IntegrityViolation { store, detail } => {
                write!(f, "integrity violation in {store}: {detail}")
            }
            Self::BackendUnavailable { backend, detail } => {
                write!(f, "backend unavailable ({backend}): {detail}")
            }
            Self::WriteRejected { detail } => write!(f, "write rejected: {detail}"),
        }
    }
}

impl std::error::Error for StorageError {}

/// Generic storage adapter contract.
pub trait StorageAdapter {
    /// Adapter backend identifier.
    fn backend_name(&self) -> &'static str;
    /// Current schema version.
    fn current_schema_version(&self) -> u32;
    /// Fail-closed schema check for callers requiring a specific version.
    fn ensure_schema_version(&self, expected: u32) -> Result<(), StorageError>;
    /// Apply deterministic schema migration.
    fn migrate_to(&mut self, target_version: u32) -> Result<MigrationReceipt, StorageError>;

    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<StoreRecord, StorageError>;

    /// Atomically replace one record only when its revision still matches.
    ///
    /// `None` requires the record to be absent. Backends that cannot provide
    /// one transactional compare-and-swap must fail closed rather than emulate
    /// it with a read followed by a write.
    fn compare_and_swap(
        &mut self,
        store: StoreKind,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError>;

    /// Atomically replace the single rollback-sensitive fleet authority row.
    ///
    /// Implementations must require a real transactional CAS. The opaque
    /// authorization prevents public generic storage helpers from becoming an
    /// authority-state mutation path.
    fn compare_and_swap_fleet_trust_state(
        &mut self,
        _authorization: &FleetTrustStateCasAuthorization,
        _key: String,
        _expected_revision: Option<u64>,
        _value: Vec<u8>,
        _metadata: BTreeMap<String, String>,
        _context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        Err(StorageError::WriteRejected {
            detail: "specialized fleet trust-state CAS is not implemented by this storage adapter"
                .to_string(),
        })
    }

    fn get(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<Option<StoreRecord>, StorageError>;

    fn query(
        &mut self,
        store: StoreKind,
        query: &StoreQuery,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError>;

    fn delete(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<bool, StorageError>;

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: Vec<BatchPutEntry>,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError>;

    fn events(&self) -> &[StorageEvent];
}

impl<A: StorageAdapter + ?Sized> StorageAdapter for &mut A {
    fn backend_name(&self) -> &'static str {
        (**self).backend_name()
    }

    fn current_schema_version(&self) -> u32 {
        (**self).current_schema_version()
    }

    fn ensure_schema_version(&self, expected: u32) -> Result<(), StorageError> {
        (**self).ensure_schema_version(expected)
    }

    fn migrate_to(&mut self, target_version: u32) -> Result<MigrationReceipt, StorageError> {
        (**self).migrate_to(target_version)
    }

    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<StoreRecord, StorageError> {
        (**self).put(store, key, value, metadata, context)
    }

    fn compare_and_swap(
        &mut self,
        store: StoreKind,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        (**self).compare_and_swap(store, key, expected_revision, value, metadata, context)
    }

    fn compare_and_swap_fleet_trust_state(
        &mut self,
        authorization: &FleetTrustStateCasAuthorization,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        (**self).compare_and_swap_fleet_trust_state(
            authorization,
            key,
            expected_revision,
            value,
            metadata,
            context,
        )
    }

    fn get(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<Option<StoreRecord>, StorageError> {
        (**self).get(store, key, context)
    }

    fn query(
        &mut self,
        store: StoreKind,
        query: &StoreQuery,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        (**self).query(store, query, context)
    }

    fn delete(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<bool, StorageError> {
        (**self).delete(store, key, context)
    }

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: Vec<BatchPutEntry>,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        (**self).put_batch(store, entries, context)
    }

    fn events(&self) -> &[StorageEvent] {
        (**self).events()
    }
}

impl<A: StorageAdapter + ?Sized> StorageAdapter for Box<A> {
    fn backend_name(&self) -> &'static str {
        (**self).backend_name()
    }

    fn current_schema_version(&self) -> u32 {
        (**self).current_schema_version()
    }

    fn ensure_schema_version(&self, expected: u32) -> Result<(), StorageError> {
        (**self).ensure_schema_version(expected)
    }

    fn migrate_to(&mut self, target_version: u32) -> Result<MigrationReceipt, StorageError> {
        (**self).migrate_to(target_version)
    }

    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<StoreRecord, StorageError> {
        (**self).put(store, key, value, metadata, context)
    }

    fn compare_and_swap(
        &mut self,
        store: StoreKind,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        (**self).compare_and_swap(store, key, expected_revision, value, metadata, context)
    }

    fn compare_and_swap_fleet_trust_state(
        &mut self,
        authorization: &FleetTrustStateCasAuthorization,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        (**self).compare_and_swap_fleet_trust_state(
            authorization,
            key,
            expected_revision,
            value,
            metadata,
            context,
        )
    }

    fn get(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<Option<StoreRecord>, StorageError> {
        (**self).get(store, key, context)
    }

    fn query(
        &mut self,
        store: StoreKind,
        query: &StoreQuery,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        (**self).query(store, query, context)
    }

    fn delete(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<bool, StorageError> {
        (**self).delete(store, key, context)
    }

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: Vec<BatchPutEntry>,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        (**self).put_batch(store, entries, context)
    }

    fn events(&self) -> &[StorageEvent] {
        (**self).events()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoreState {
    next_revision: u64,
    records: BTreeMap<String, StoreRecord>,
}

impl StoreState {
    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
    ) -> StoreRecord {
        self.next_revision = self.next_revision.saturating_add(1);
        let record = StoreRecord {
            store,
            key: key.clone(),
            value,
            metadata,
            revision: self.next_revision,
        };
        self.records.insert(key, record.clone());
        record
    }
}

/// Deterministic in-memory adapter used for tests and local workflows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InMemoryStorageAdapter {
    schema_version: u32,
    stores: BTreeMap<StoreKind, StoreState>,
    events: Vec<StorageEvent>,
    fail_writes: bool,
}

impl Default for InMemoryStorageAdapter {
    fn default() -> Self {
        Self {
            schema_version: STORAGE_SCHEMA_VERSION,
            stores: BTreeMap::new(),
            events: Vec::new(),
            fail_writes: false,
        }
    }
}

impl InMemoryStorageAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Optional failure-injection mode for tests.
    pub fn with_fail_writes(mut self, fail_writes: bool) -> Self {
        self.fail_writes = fail_writes;
        self
    }

    fn validate_key(key: &str) -> Result<(), StorageError> {
        if key.trim().is_empty() {
            return Err(StorageError::InvalidKey {
                key: key.to_string(),
            });
        }
        Ok(())
    }

    fn get_or_insert_state(&mut self, store: StoreKind) -> &mut StoreState {
        self.stores.entry(store).or_default()
    }

    fn record_event(
        &mut self,
        context: &EventContext,
        event: &str,
        outcome: &str,
        error: Option<&StorageError>,
    ) {
        self.events.push(StorageEvent {
            trace_id: context.trace_id.clone(),
            decision_id: context.decision_id.clone(),
            policy_id: context.policy_id.clone(),
            component: "storage_adapter".to_string(),
            event: event.to_string(),
            outcome: outcome.to_string(),
            error_code: error.map(|err| err.code().to_string()),
        });
    }

    fn state_hash(&self, to_version: u32) -> Result<String, StorageError> {
        encode_migration_state_hash(
            &(self.schema_version, &self.stores),
            self.schema_version,
            to_version,
        )
    }

    fn total_records(&self) -> u64 {
        self.stores
            .values()
            .map(|state| state.records.len() as u64)
            .sum()
    }

    pub fn events(&self) -> &[StorageEvent] {
        &self.events
    }
}

impl StorageAdapter for InMemoryStorageAdapter {
    fn backend_name(&self) -> &'static str {
        "in_memory"
    }

    fn current_schema_version(&self) -> u32 {
        self.schema_version
    }

    fn ensure_schema_version(&self, expected: u32) -> Result<(), StorageError> {
        if self.schema_version == expected {
            Ok(())
        } else {
            Err(StorageError::SchemaVersionMismatch {
                expected,
                actual: self.schema_version,
            })
        }
    }

    fn migrate_to(&mut self, target_version: u32) -> Result<MigrationReceipt, StorageError> {
        if target_version < self.schema_version {
            return Err(StorageError::MigrationFailed {
                from: self.schema_version,
                to: target_version,
                reason: "downgrade is not supported".to_string(),
            });
        }
        if target_version > self.schema_version.saturating_add(1) {
            return Err(StorageError::MigrationFailed {
                from: self.schema_version,
                to: target_version,
                reason: "only single-step migrations are allowed".to_string(),
            });
        }

        let from_version = self.schema_version;
        let state_hash_before = self.state_hash(target_version)?;
        self.schema_version = target_version;
        let state_hash_after = match self.state_hash(target_version) {
            Ok(hash) => hash,
            Err(err) => {
                self.schema_version = from_version;
                return Err(err);
            }
        };
        let stores_touched = self.stores.keys().copied().collect();

        Ok(MigrationReceipt {
            backend: self.backend_name().to_string(),
            from_version,
            to_version: target_version,
            stores_touched,
            records_touched: self.total_records(),
            state_hash_before,
            state_hash_after,
        })
    }

    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<StoreRecord, StorageError> {
        let result = (|| {
            if self.fail_writes {
                return Err(StorageError::WriteRejected {
                    detail: "write failure injected".to_string(),
                });
            }
            Self::validate_key(&key)?;
            enforce_typed_heavy_put_policy(store, "put", &key, &value, &metadata)?;
            Ok(self
                .get_or_insert_state(store)
                .put(store, key, value, metadata))
        })();

        self.record_event(
            context,
            "put",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn compare_and_swap(
        &mut self,
        store: StoreKind,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        let result = (|| {
            if self.fail_writes {
                return Err(StorageError::WriteRejected {
                    detail: "write failure injected".to_string(),
                });
            }
            Self::validate_key(&key)?;
            enforce_typed_heavy_put_policy(store, "compare_and_swap", &key, &value, &metadata)?;
            let current = self
                .stores
                .get(&store)
                .and_then(|state| state.records.get(&key).cloned());
            if current.as_ref().map(|record| record.revision) != expected_revision {
                return Ok(CompareAndSwapOutcome::Conflict { current });
            }
            let record = self
                .get_or_insert_state(store)
                .put(store, key, value, metadata);
            Ok(CompareAndSwapOutcome::Applied(record))
        })();

        self.record_event(
            context,
            "compare_and_swap",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn compare_and_swap_fleet_trust_state(
        &mut self,
        authorization: &FleetTrustStateCasAuthorization,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        let result = (|| {
            if self.fail_writes {
                return Err(StorageError::WriteRejected {
                    detail: "write failure injected".to_string(),
                });
            }
            Self::validate_key(&key)?;
            enforce_fleet_trust_state_cas_policy(authorization, &key, &value, &metadata)?;
            let current = self
                .stores
                .get(&StoreKind::FleetTrustState)
                .and_then(|state| state.records.get(&key).cloned());
            let current_snapshot_hash = current
                .as_ref()
                .map(FleetTrustStateEntry::from_store_record)
                .transpose()?
                .map(|entry| entry.snapshot_hash);
            if current.as_ref().map(|record| record.revision) != expected_revision
                || current_snapshot_hash.as_deref()
                    != authorization.expected_current_snapshot_hash()
            {
                return Ok(CompareAndSwapOutcome::Conflict { current });
            }
            let state = self.get_or_insert_state(StoreKind::FleetTrustState);
            if state.next_revision == u64::MAX {
                return Err(StorageError::WriteRejected {
                    detail: "fleet trust-state revision space is exhausted".to_string(),
                });
            }
            let record = state.put(StoreKind::FleetTrustState, key, value, metadata);
            Ok(CompareAndSwapOutcome::Applied(record))
        })();

        self.record_event(
            context,
            "compare_and_swap_fleet_trust_state",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn get(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<Option<StoreRecord>, StorageError> {
        let result = (|| {
            Self::validate_key(key)?;
            enforce_typed_heavy_key_access_policy(store, key, "get")?;
            Ok(self
                .stores
                .get(&store)
                .and_then(|state| state.records.get(key).cloned()))
        })();

        self.record_event(
            context,
            "get",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn query(
        &mut self,
        store: StoreKind,
        query: &StoreQuery,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        let result = (|| {
            if matches!(query.limit, Some(0)) {
                return Err(StorageError::InvalidQuery {
                    detail: "limit cannot be zero".to_string(),
                });
            }
            enforce_typed_heavy_query_policy(store, query)?;

            let Some(state) = self.stores.get(&store) else {
                return Ok(Vec::new());
            };

            let out: Vec<StoreRecord> = state
                .records
                .values()
                .filter(|record| {
                    if let Some(prefix) = &query.key_prefix
                        && !record.key.starts_with(prefix)
                    {
                        return false;
                    }
                    query
                        .metadata_filters
                        .iter()
                        .all(|(k, v)| record.metadata.get(k) == Some(v))
                })
                .cloned()
                .collect();

            Ok(canonicalize_records(out, query.limit))
        })();

        self.record_event(
            context,
            "query",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn delete(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<bool, StorageError> {
        let result = (|| {
            if self.fail_writes {
                return Err(StorageError::WriteRejected {
                    detail: "write failure injected".to_string(),
                });
            }
            Self::validate_key(key)?;
            let existing = self
                .stores
                .get(&store)
                .and_then(|state| state.records.get(key).cloned());
            enforce_typed_heavy_delete_policy(store, key, existing.as_ref())?;
            if existing.is_none() {
                return Ok(false);
            }
            Ok(self
                .stores
                .get_mut(&store)
                .and_then(|state| state.records.remove(key))
                .is_some())
        })();

        self.record_event(
            context,
            "delete",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: Vec<BatchPutEntry>,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        let result = (|| {
            if self.fail_writes {
                return Err(StorageError::WriteRejected {
                    detail: "write failure injected".to_string(),
                });
            }
            let mut staged = self.stores.get(&store).cloned().unwrap_or_default();
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                Self::validate_key(&entry.key)?;
                enforce_typed_heavy_put_policy(
                    store,
                    "put_batch",
                    &entry.key,
                    &entry.value,
                    &entry.metadata,
                )?;
                out.push(staged.put(store, entry.key, entry.value, entry.metadata));
            }
            self.stores.insert(store, staged);
            Ok(out)
        })();

        self.record_event(
            context,
            "put_batch",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn events(&self) -> &[StorageEvent] {
        self.events()
    }
}

/// Minimal backend contract expected from `/dp/frankensqlite` integration.
///
/// This seam lets `franken_engine` depend on stable adapter behavior without
/// owning WAL/PRAGMA/migration internals locally.
pub trait FrankensqliteBackend {
    /// Apply the backend-owned control-plane durability/profile policy.
    ///
    /// Implementations are expected to delegate this to `/dp/frankensqlite`.
    /// FrankenEngine must not hard-code PRAGMA names, PRAGMA values, or journal
    /// mode choices here; those remain sibling-repo policy.
    fn apply_control_plane_profile(&mut self) -> Result<(), String>;
    fn current_schema_version(&self) -> Result<u32, String>;
    fn migrate_to(&mut self, target_version: u32) -> Result<(), String>;
    fn put_record(
        &mut self,
        store: StoreKind,
        key: &str,
        value: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<StoreRecord, String>;
    fn compare_and_swap_record(
        &mut self,
        _store: StoreKind,
        _key: &str,
        _expected_revision: Option<u64>,
        _value: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<CompareAndSwapOutcome, String> {
        Err("atomic compare-and-swap is not implemented by this frankensqlite backend".to_string())
    }
    fn compare_and_swap_fleet_trust_state_record(
        &mut self,
        _key: &str,
        _expected_revision: Option<u64>,
        _expected_current_snapshot_hash: Option<&str>,
        _value: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<CompareAndSwapOutcome, String> {
        Err(
            "atomic fleet trust-state revision-plus-snapshot CAS is not implemented by this frankensqlite backend"
                .to_string(),
        )
    }
    fn get_record(&self, store: StoreKind, key: &str) -> Result<Option<StoreRecord>, String>;
    fn query_records(
        &self,
        store: StoreKind,
        query: &StoreQuery,
    ) -> Result<Vec<StoreRecord>, String>;
    fn delete_record(&mut self, store: StoreKind, key: &str) -> Result<bool, String>;
    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: &[BatchPutEntry],
    ) -> Result<Vec<StoreRecord>, String>;
}

/// Required basename for the isolated fleet-authority database.
pub const FLEET_TRUST_STATE_DATABASE_FILENAME: &str = "fleet_trust_state.db";

#[cfg(feature = "sibling-persistence")]
/// Token form of a CREATE TABLE statement for the canonical-shape check:
/// the trailing `;` dropped, whitespace collapsed and kept out of `(`, `)`
/// and `,`, simple identifiers unquoted, and an `IF NOT EXISTS` after
/// `CREATE TABLE` dropped. sqlmodel's DDL (the table's creator) quotes
/// every identifier and breaks lines, and FrankenSQLite, like SQLite, stores
/// the statement without its `IF NOT EXISTS` (since the v0.3.0 dependency
/// refresh); none of these changes the table, while a different column,
/// type, constraint or collation still differs.
fn create_table_sql_tokens(statement: &str) -> String {
    let mut spaced = String::with_capacity(statement.len() + 32);
    for ch in statement.trim().trim_end_matches(';').chars() {
        if matches!(ch, '(' | ')' | ',') {
            spaced.push(' ');
            spaced.push(ch);
            spaced.push(' ');
        } else {
            spaced.push(ch);
        }
    }
    let mut tokens = spaced
        .split_whitespace()
        .map(|token| {
            match token
                .strip_prefix('"')
                .and_then(|inner| inner.strip_suffix('"'))
            {
                Some(name)
                    if name
                        .chars()
                        .next()
                        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
                        && name
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_') =>
                {
                    name
                }
                _ => token,
            }
        })
        .collect::<Vec<_>>();
    let creation_clause = ["CREATE", "TABLE", "IF", "NOT", "EXISTS"];
    if tokens.len() > creation_clause.len()
        && tokens
            .iter()
            .zip(creation_clause)
            .all(|(token, keyword)| token.eq_ignore_ascii_case(keyword))
    {
        tokens.drain(2..5);
    }
    tokens.join(" ")
}

/// The generated fleet-authority table's shape, compared with what
/// FrankenSQLite persists in `sqlite_schema` token by token
/// ([`create_table_sql_tokens`]: FrankenSQLite keeps the creator's text,
/// which sqlmodel quotes and breaks across lines). Keeping this
/// representation explicit lets the authority boundary reject hidden
/// collation, affinity, or constraint drift.
#[cfg(feature = "sibling-persistence")]
const FLEET_TRUST_STATE_CANONICAL_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS fleet_trust_state (state_id BIGINT NOT NULL, schema_version TEXT NOT NULL, fleet_authority_id TEXT NOT NULL, generation_decimal TEXT NOT NULL, authority_epoch_decimal TEXT NOT NULL, snapshot_hash TEXT NOT NULL, prior_snapshot_hash TEXT NOT NULL, authority_head_hash TEXT NOT NULL, anchor_advance_permit_hex TEXT NOT NULL, snapshot_json TEXT NOT NULL, PRIMARY KEY (state_id))";

// The isolated fleet-authority row is persisted through `/dp/sqlmodel_rust`
// over `/dp/frankensqlite`. Everything from here to the end of
// `impl FrankensqliteBackend for FleetTrustStateFrankensqliteBackend` needs
// those siblings; the generic `FrankensqliteBackend` trait and the
// `FrankensqliteStorageAdapter` over it do not, and stay available in a
// no-siblings build (bd-ndpm2).
#[cfg(feature = "sibling-persistence")]
trait FleetAuthoritySql {
    fn query(&mut self, sql: &str, params: &[Value]) -> Result<Vec<SqlModelRow>, String>;
    fn execute(&mut self, sql: &str, params: &[Value]) -> Result<u64, String>;
    fn execute_raw(&mut self, sql: &str) -> Result<(), String>;
}

#[cfg(feature = "sibling-persistence")]
impl FleetAuthoritySql for FrankenExclusiveTransaction<'_> {
    fn query(&mut self, sql: &str, params: &[Value]) -> Result<Vec<SqlModelRow>, String> {
        self.query_sync(sql, params)
            .map_err(|error| error.to_string())
    }

    fn execute(&mut self, sql: &str, params: &[Value]) -> Result<u64, String> {
        self.execute_sync(sql, params)
            .map_err(|error| error.to_string())
    }

    fn execute_raw(&mut self, sql: &str) -> Result<(), String> {
        FrankenExclusiveTransaction::execute_raw(self, sql).map_err(|error| error.to_string())
    }
}

/// Real FrankenSQLite backend for the rollback-sensitive fleet authority row.
///
/// This backend deliberately exposes no connection accessor and implements no
/// generic mutation. The physical SQLModel row is the only database state it
/// can write. Under the fleet lifecycle contract, the first durable snapshot
/// has generation one and every later publication contains exactly one
/// authority transition, so the fixed-width `generation_decimal` column is
/// also the specialized [`StoreRecord::revision`]. If metadata-only durable
/// writes or multi-transition publications are ever introduced, this mapping
/// must be replaced by an independent typed revision column.
#[cfg(feature = "sibling-persistence")]
pub struct FleetTrustStateFrankensqliteBackend {
    connection: FrankenConnection,
}

#[cfg(feature = "sibling-persistence")]
impl fmt::Debug for FleetTrustStateFrankensqliteBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetTrustStateFrankensqliteBackend")
            .field("path", &self.connection.path())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "sibling-persistence")]
impl FleetTrustStateFrankensqliteBackend {
    /// Open the isolated authority database through the sibling-owned driver.
    ///
    /// The SQLModel driver owns the sealed durability profile: identity-bound
    /// file admission, WAL, `synchronous=FULL`, disabled statement
    /// microbatching, and strict multi-process refusal. FrankenEngine only
    /// installs and validates the separately generated fleet table.
    fn open_file(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if path.file_name().and_then(|name| name.to_str())
            != Some(FLEET_TRUST_STATE_DATABASE_FILENAME)
        {
            return Err(StorageError::BackendUnavailable {
                backend: "frankensqlite_fleet_trust_state".to_string(),
                detail: format!(
                    "isolated fleet authority database must be named `{FLEET_TRUST_STATE_DATABASE_FILENAME}`"
                ),
            });
        }
        let path = path
            .to_str()
            .ok_or_else(|| StorageError::BackendUnavailable {
                backend: "frankensqlite_fleet_trust_state".to_string(),
                detail: "fleet authority database path must be valid UTF-8".to_string(),
            })?;
        let connection =
            FrankenConnection::open_strict_durable_control_plane_file(path).map_err(|error| {
                StorageError::BackendUnavailable {
                    backend: "frankensqlite_fleet_trust_state".to_string(),
                    detail: format!("failed to open strict durable authority database: {error}"),
                }
            })?;
        Ok(Self { connection })
    }

    #[cfg(test)]
    fn open_memory() -> Result<Self, StorageError> {
        let connection =
            FrankenConnection::open_memory().map_err(|error| StorageError::BackendUnavailable {
                backend: "frankensqlite_fleet_trust_state".to_string(),
                detail: format!("failed to open in-memory authority database: {error}"),
            })?;
        Ok(Self { connection })
    }

    fn canonical_key() -> Result<String, String> {
        FleetTrustStateEntry::typed_record_key_for_id(FLEET_TRUST_STATE_RECORD_ID)
            .map_err(|error| error.to_string())
    }

    fn reject_generic(operation: &str) -> String {
        format!(
            "isolated fleet trust-state backend rejects generic `{operation}`; use the opaque-authorized singleton CAS"
        )
    }

    fn model_from_envelope(
        key: &str,
        value: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<FleetTrustStateEntry, String> {
        let canonical_key = Self::canonical_key()?;
        if key != canonical_key {
            return Err(format!(
                "fleet trust-state key must be canonical `{canonical_key}`, got `{key}`"
            ));
        }
        let record = StoreRecord {
            store: StoreKind::FleetTrustState,
            key: key.to_string(),
            value: value.to_vec(),
            metadata: metadata.clone(),
            revision: 0,
        };
        let model =
            FleetTrustStateEntry::from_store_record(&record).map_err(|error| error.to_string())?;
        let canonical = model
            .to_store_record(0)
            .map_err(|error| error.to_string())?;
        if canonical.key != key || canonical.value != value || canonical.metadata != *metadata {
            return Err(
                "fleet trust-state envelope is not the canonical typed encoding".to_string(),
            );
        }
        Ok(model)
    }

    fn revision_from_model(model: &FleetTrustStateEntry) -> Result<u64, String> {
        let revision = model
            .generation_decimal
            .parse::<u64>()
            .map_err(|error| format!("invalid fleet generation/revision: {error}"))?;
        if revision == 0 {
            return Err("durable fleet generation/revision zero is forbidden".to_string());
        }
        Ok(revision)
    }

    fn values_for_model(model: &FleetTrustStateEntry) -> Vec<Value> {
        vec![
            Value::BigInt(model.state_id),
            Value::Text(model.schema_version.clone()),
            Value::Text(model.fleet_authority_id.clone()),
            Value::Text(model.generation_decimal.clone()),
            Value::Text(model.authority_epoch_decimal.clone()),
            Value::Text(model.snapshot_hash.clone()),
            Value::Text(model.prior_snapshot_hash.clone()),
            Value::Text(model.authority_head_hash.clone()),
            Value::Text(model.anchor_advance_permit_hex.clone()),
            Value::Text(model.snapshot_json.clone()),
        ]
    }

    fn load_current_using(sql: &mut impl FleetAuthoritySql) -> Result<Option<StoreRecord>, String> {
        let probes = sql
            .query(
                "SELECT octet_length(state_id) AS state_id_bytes, \
                        octet_length(schema_version) AS schema_version_bytes, \
                        octet_length(fleet_authority_id) AS fleet_authority_id_bytes, \
                        octet_length(generation_decimal) AS generation_bytes, \
                        octet_length(authority_epoch_decimal) AS authority_epoch_bytes, \
                        octet_length(snapshot_hash) AS snapshot_hash_bytes, \
                        octet_length(prior_snapshot_hash) AS prior_snapshot_hash_bytes, \
                        octet_length(authority_head_hash) AS authority_head_hash_bytes, \
                        octet_length(anchor_advance_permit_hex) AS permit_bytes, \
                        octet_length(snapshot_json) AS snapshot_bytes \
                 FROM fleet_trust_state LIMIT 2;",
                &[],
            )
            .map_err(|error| format!("fleet trust-state bounded read probe failed: {error}"))?;
        if probes.len() > 1 {
            return Err(format!(
                "fleet trust-state database contains at least {} rows; exactly one canonical singleton is allowed",
                probes.len()
            ));
        }
        let Some(probe) = probes.first() else {
            return Ok(None);
        };

        let state_id_bytes = probe
            .get_named::<i64>("state_id_bytes")
            .map_err(|error| format!("invalid fleet trust-state probe row: {error}"))?;
        if state_id_bytes != 1 {
            return Err(format!(
                "fleet trust-state state_id_bytes must be exactly 1, got {state_id_bytes}"
            ));
        }
        let expected_lengths = [
            (
                "schema_version_bytes",
                FLEET_TRUST_STATE_SCHEMA_VERSION.len(),
            ),
            ("fleet_authority_id_bytes", 64),
            ("generation_bytes", 20),
            ("authority_epoch_bytes", 20),
            ("snapshot_hash_bytes", 64),
            ("prior_snapshot_hash_bytes", 64),
            ("authority_head_hash_bytes", 64),
        ];
        for (field, expected) in expected_lengths {
            let actual = probe
                .get_named::<i64>(field)
                .map_err(|error| format!("invalid fleet trust-state probe row: {error}"))?;
            if actual != i64::try_from(expected).expect("fixed field length fits i64") {
                return Err(format!(
                    "fleet trust-state {field} must be exactly {expected} bytes, got {actual}"
                ));
            }
        }
        let permit_bytes = probe
            .get_named::<i64>("permit_bytes")
            .map_err(|error| format!("invalid fleet trust-state probe row: {error}"))?;
        let max_permit_hex_bytes = i64::try_from(
            FLEET_TRUST_STATE_MAX_ANCHOR_PERMIT_BYTES
                .checked_mul(2)
                .expect("permit hex bound fits usize"),
        )
        .expect("permit hex bound fits i64");
        if permit_bytes <= 0 || permit_bytes > max_permit_hex_bytes {
            return Err(format!(
                "fleet trust-state permit_bytes must be in 1..={max_permit_hex_bytes}, got {permit_bytes}"
            ));
        }
        let snapshot_bytes = probe
            .get_named::<i64>("snapshot_bytes")
            .map_err(|error| format!("invalid fleet trust-state probe row: {error}"))?;
        let max_snapshot_bytes =
            i64::try_from(FLEET_TRUST_STATE_MAX_SNAPSHOT_BYTES).expect("snapshot bound fits i64");
        if snapshot_bytes <= 0 || snapshot_bytes > max_snapshot_bytes {
            return Err(format!(
                "fleet trust-state snapshot_bytes must be in 1..={max_snapshot_bytes}, got {snapshot_bytes}"
            ));
        }

        // Repeat the metadata bounds inside the materializing statement so no
        // projected value is decoded before the record header proves it small.
        let rows = sql
            .query(
                "SELECT state_id, schema_version, fleet_authority_id, generation_decimal, authority_epoch_decimal, \
                        snapshot_hash, prior_snapshot_hash, authority_head_hash, \
                        anchor_advance_permit_hex, snapshot_json \
                 FROM fleet_trust_state \
                 WHERE octet_length(state_id) = 1 \
                   AND octet_length(schema_version) = ?2 \
                   AND octet_length(fleet_authority_id) = 64 \
                   AND octet_length(generation_decimal) = 20 \
                   AND octet_length(authority_epoch_decimal) = 20 \
                   AND octet_length(snapshot_hash) = 64 \
                   AND octet_length(prior_snapshot_hash) = 64 \
                   AND octet_length(authority_head_hash) = 64 \
                   AND octet_length(anchor_advance_permit_hex) BETWEEN 1 AND ?3 \
                   AND octet_length(snapshot_json) BETWEEN 1 AND ?4 \
                 LIMIT 1;",
                &[
                    Value::BigInt(FLEET_TRUST_STATE_RECORD_ID),
                    Value::BigInt(
                        i64::try_from(FLEET_TRUST_STATE_SCHEMA_VERSION.len())
                            .expect("schema version length fits i64"),
                    ),
                    Value::BigInt(max_permit_hex_bytes),
                    Value::BigInt(max_snapshot_bytes),
                ],
            )
            .map_err(|error| format!("fleet trust-state bounded read failed: {error}"))?;
        let Some(row) = rows.first() else {
            return Err(
                "fleet trust-state row changed or exceeded its typed bounds during read"
                    .to_string(),
            );
        };
        let state_id = row
            .get_named::<i64>("state_id")
            .map_err(|error| format!("invalid fleet trust-state state_id: {error}"))?;
        if state_id != FLEET_TRUST_STATE_RECORD_ID {
            return Err(format!(
                "fleet trust-state database contains noncanonical state_id {state_id}"
            ));
        }
        let model = FleetTrustStateEntry::from_row(row)
            .map_err(|error| format!("fleet trust-state SQLModel row is invalid: {error}"))?;
        let revision = Self::revision_from_model(&model)?;
        model
            .to_store_record(revision)
            .map(Some)
            .map_err(|error| error.to_string())
    }

    fn load_current(&self) -> Result<Option<StoreRecord>, String> {
        self.connection
            .with_exclusive_transaction_result(|transaction| Self::load_current_using(transaction))
            .map_err(|error| error.to_string())
    }

    fn user_schema_objects_using(
        sql: &mut impl FleetAuthoritySql,
    ) -> Result<Vec<(String, String, String)>, String> {
        sql.query(
            "SELECT type, name, tbl_name FROM sqlite_schema \
                 WHERE substr(name, 1, 7) <> 'sqlite_' \
                 ORDER BY type ASC, name ASC;",
            &[],
        )
        .map_err(|error| format!("fleet trust-state schema inventory failed: {error}"))?
        .into_iter()
        .map(|row| {
            Ok((
                row.get_named::<String>("type")
                    .map_err(|error| format!("invalid schema inventory row: {error}"))?,
                row.get_named::<String>("name")
                    .map_err(|error| format!("invalid schema inventory row: {error}"))?,
                row.get_named::<String>("tbl_name")
                    .map_err(|error| format!("invalid schema inventory row: {error}"))?,
            ))
        })
        .collect::<Result<Vec<_>, _>>()
    }

    fn validate_authority_table_shape_using(
        sql: &mut impl FleetAuthoritySql,
    ) -> Result<(), String> {
        let schema_rows = sql
            .query(
                "SELECT sql AS create_sql FROM sqlite_schema \
                 WHERE type = 'table' AND name = 'fleet_trust_state';",
                &[],
            )
            .map_err(|error| {
                format!("fleet trust-state CREATE TABLE inspection failed: {error}")
            })?;
        if schema_rows.len() != 1 {
            return Err(format!(
                "fleet trust-state schema has {} CREATE TABLE rows; expected exactly one",
                schema_rows.len()
            ));
        }
        let actual_create_sql = schema_rows
            .first()
            .ok_or_else(|| "fleet trust-state CREATE TABLE row disappeared".to_string())?
            .get_named::<String>("create_sql")
            .map_err(|error| format!("invalid fleet trust-state CREATE TABLE row: {error}"))?;
        if create_table_sql_tokens(&actual_create_sql)
            != create_table_sql_tokens(FLEET_TRUST_STATE_CANONICAL_CREATE_SQL)
        {
            return Err(format!(
                "fleet trust-state table has noncanonical CREATE TABLE SQL: {actual_create_sql}"
            ));
        }

        let rows = sql
            .query("PRAGMA table_info(fleet_trust_state);", &[])
            .map_err(|error| format!("fleet trust-state table inspection failed: {error}"))?;
        let expected = [
            ("state_id", "BIGINT", 1_i64, 1_i64),
            ("schema_version", "TEXT", 1, 0),
            ("fleet_authority_id", "TEXT", 1, 0),
            ("generation_decimal", "TEXT", 1, 0),
            ("authority_epoch_decimal", "TEXT", 1, 0),
            ("snapshot_hash", "TEXT", 1, 0),
            ("prior_snapshot_hash", "TEXT", 1, 0),
            ("authority_head_hash", "TEXT", 1, 0),
            ("anchor_advance_permit_hex", "TEXT", 1, 0),
            ("snapshot_json", "TEXT", 1, 0),
        ];
        if rows.len() != expected.len() {
            return Err(format!(
                "fleet trust-state table has {} columns; expected {}",
                rows.len(),
                expected.len()
            ));
        }
        for (index, (row, (name, sql_type, not_null, primary_key))) in
            rows.iter().zip(expected).enumerate()
        {
            let actual = (
                row.get_named::<i64>("cid")
                    .map_err(|error| format!("invalid table-info row: {error}"))?,
                row.get_named::<String>("name")
                    .map_err(|error| format!("invalid table-info row: {error}"))?,
                row.get_named::<String>("type")
                    .map_err(|error| format!("invalid table-info row: {error}"))?,
                row.get_named::<i64>("notnull")
                    .map_err(|error| format!("invalid table-info row: {error}"))?,
                row.get_named::<Option<String>>("dflt_value")
                    .map_err(|error| format!("invalid table-info row: {error}"))?,
                row.get_named::<i64>("pk")
                    .map_err(|error| format!("invalid table-info row: {error}"))?,
            );
            let expected_cid = i64::try_from(index).expect("fleet column count fits i64");
            if actual
                != (
                    expected_cid,
                    name.to_string(),
                    sql_type.to_string(),
                    not_null,
                    None,
                    primary_key,
                )
            {
                return Err(format!(
                    "fleet trust-state column {index} has noncanonical shape {actual:?}"
                ));
            }
        }
        Ok(())
    }

    fn initialize_authority_schema_using(sql: &mut impl FleetAuthoritySql) -> Result<(), String> {
        let expected_objects = vec![(
            "table".to_string(),
            "fleet_trust_state".to_string(),
            "fleet_trust_state".to_string(),
        )];
        let preflight_objects = Self::user_schema_objects_using(sql)?;
        if !preflight_objects.is_empty() && preflight_objects != expected_objects {
            return Err(format!(
                "isolated fleet authority database contains unexpected schema objects before bootstrap: {preflight_objects:?}"
            ));
        }
        if preflight_objects.is_empty() {
            sql.execute_raw(&fleet_trust_state_create_table_sql())
                .map_err(|error| format!("fleet trust-state schema bootstrap failed: {error}"))?;
        }
        let postflight_objects = Self::user_schema_objects_using(sql)?;
        if postflight_objects != expected_objects {
            return Err(format!(
                "isolated fleet authority database contains unexpected schema objects after bootstrap: {postflight_objects:?}"
            ));
        }
        Self::validate_authority_table_shape_using(sql)?;
        Self::load_current_using(sql).map(|_| ())
    }

    fn initialize_authority_schema(&self) -> Result<(), String> {
        self.connection
            .with_exclusive_transaction_result(|transaction| {
                Self::initialize_authority_schema_using(transaction)
            })
            .map_err(|error| error.to_string())
    }

    fn apply_candidate_using(
        sql: &mut impl FleetAuthoritySql,
        model: &FleetTrustStateEntry,
        expected_revision: Option<u64>,
        expected_current_snapshot_hash: Option<&str>,
    ) -> Result<u64, String> {
        match (expected_revision, expected_current_snapshot_hash) {
            (None, None) => sql
                .execute(
                    "INSERT INTO fleet_trust_state \
                        (state_id, schema_version, fleet_authority_id, generation_decimal, authority_epoch_decimal, \
                         snapshot_hash, prior_snapshot_hash, authority_head_hash, \
                         anchor_advance_permit_hex, snapshot_json) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
                     ON CONFLICT(state_id) DO NOTHING;",
                    &Self::values_for_model(model),
                )
                .map_err(|error| format!("fleet trust-state bootstrap CAS failed: {error}")),
            (Some(expected_revision), Some(expected_hash)) => {
                let mut values = Self::values_for_model(model);
                values.extend([
                    Value::Text(format!("{expected_revision:020}")),
                    Value::Text(expected_hash.to_string()),
                ]);
                sql.execute(
                    "UPDATE fleet_trust_state \
                         SET schema_version = ?2, fleet_authority_id = ?3, \
                             generation_decimal = ?4, authority_epoch_decimal = ?5, \
                             snapshot_hash = ?6, prior_snapshot_hash = ?7, \
                             authority_head_hash = ?8, anchor_advance_permit_hex = ?9, \
                             snapshot_json = ?10 \
                         WHERE state_id = ?1 \
                           AND generation_decimal COLLATE BINARY = ?11 COLLATE BINARY \
                           AND snapshot_hash COLLATE BINARY = ?12 COLLATE BINARY;",
                    &values,
                )
                .map_err(|error| format!("fleet trust-state update CAS failed: {error}"))
            }
            _ => Err(
                "fleet trust-state expected revision and expected snapshot hash must both be present or both be absent"
                    .to_string(),
            ),
        }
    }
}

#[cfg(feature = "sibling-persistence")]
impl FrankensqliteBackend for FleetTrustStateFrankensqliteBackend {
    fn apply_control_plane_profile(&mut self) -> Result<(), String> {
        self.initialize_authority_schema()
    }

    fn current_schema_version(&self) -> Result<u32, String> {
        Ok(STORAGE_SCHEMA_VERSION)
    }

    fn migrate_to(&mut self, target_version: u32) -> Result<(), String> {
        if target_version == STORAGE_SCHEMA_VERSION {
            Ok(())
        } else {
            Err(format!(
                "fleet trust-state schema migration to {target_version} requires a sibling-owned transactional migration primitive"
            ))
        }
    }

    fn put_record(
        &mut self,
        _store: StoreKind,
        _key: &str,
        _value: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<StoreRecord, String> {
        Err(Self::reject_generic("put_record"))
    }

    fn compare_and_swap_record(
        &mut self,
        _store: StoreKind,
        _key: &str,
        _expected_revision: Option<u64>,
        _value: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<CompareAndSwapOutcome, String> {
        Err(Self::reject_generic("compare_and_swap_record"))
    }

    fn compare_and_swap_fleet_trust_state_record(
        &mut self,
        key: &str,
        expected_revision: Option<u64>,
        expected_current_snapshot_hash: Option<&str>,
        value: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<CompareAndSwapOutcome, String> {
        let model = Self::model_from_envelope(key, value, metadata)?;
        let next_revision = expected_revision
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| "fleet trust-state revision space is exhausted".to_string())?;
        if Self::revision_from_model(&model)? != next_revision {
            return Err(format!(
                "fleet trust-state candidate generation must equal next storage revision {next_revision}"
            ));
        }
        let expected_prior = match (expected_revision, expected_current_snapshot_hash) {
            (_, Some(hash)) => hash,
            (None, None) => GENESIS_FLEET_PRIOR_SNAPSHOT_HASH,
            (Some(_), None) => {
                return Err(
                    "non-genesis fleet trust-state CAS requires an explicit prior snapshot hash"
                        .to_string(),
                );
            }
        };
        if model.prior_snapshot_hash != expected_prior {
            return Err(
                "fleet trust-state candidate prior hash does not match the CAS predicate"
                    .to_string(),
            );
        }

        let expected = model
            .to_store_record(next_revision)
            .map_err(|error| error.to_string())?;
        self
            .connection
            .with_exclusive_transaction_result(|transaction| {
                let affected = Self::apply_candidate_using(
                    transaction,
                    &model,
                    expected_revision,
                    expected_current_snapshot_hash,
                )?;
                if affected > 1 {
                    return Err(format!(
                        "fleet trust-state singleton CAS affected {affected} rows"
                    ));
                }
                let current = Self::load_current_using(transaction)?;
                if affected == 0 {
                    return Ok(CompareAndSwapOutcome::Conflict { current });
                }
                match current {
                    Some(current) if current == expected => {
                        Ok(CompareAndSwapOutcome::Applied(current))
                    }
                    Some(_) => Err(
                        "fleet trust-state CAS readback differed before commit".to_string(),
                    ),
                    None => Err(
                        "fleet trust-state CAS reported one affected row without transactional readback"
                            .to_string(),
                    ),
                }
            })
            .map_err(|error| error.to_string())
    }

    fn get_record(&self, store: StoreKind, key: &str) -> Result<Option<StoreRecord>, String> {
        let canonical_key = Self::canonical_key()?;
        if store != StoreKind::FleetTrustState || key != canonical_key {
            return Err(
                "isolated fleet trust-state backend only reads the canonical singleton key"
                    .to_string(),
            );
        }
        self.load_current()
    }

    fn query_records(
        &self,
        _store: StoreKind,
        _query: &StoreQuery,
    ) -> Result<Vec<StoreRecord>, String> {
        Err(Self::reject_generic("query_records"))
    }

    fn delete_record(&mut self, _store: StoreKind, _key: &str) -> Result<bool, String> {
        Err(Self::reject_generic("delete_record"))
    }

    fn put_batch(
        &mut self,
        _store: StoreKind,
        _entries: &[BatchPutEntry],
    ) -> Result<Vec<StoreRecord>, String> {
        Err(Self::reject_generic("put_batch"))
    }
}

/// Adapter implementation backed by a frankensqlite integration backend.
pub struct FrankensqliteStorageAdapter<B: FrankensqliteBackend> {
    backend: B,
    schema_version: u32,
    events: Vec<StorageEvent>,
    /// Optional typed SQLModel session for ReplacementLineage, ShadowEvidenceJournal,
    /// IfcProvenance, EvidenceIndex, and SpecializationIndex stores.
    /// When present, typed operations use SQLModel boundaries instead of generic record operations.
    #[cfg(feature = "sibling-persistence")]
    typed_session: Option<TypedFrankenSqliteSession>,
}

impl<B> fmt::Debug for FrankensqliteStorageAdapter<B>
where
    B: FrankensqliteBackend + fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrankensqliteStorageAdapter")
            .field("backend", &self.backend)
            .field("schema_version", &self.schema_version)
            .field("events", &self.events)
            .field("typed_session_present", &self.has_typed_session())
            .finish()
    }
}

impl<B: FrankensqliteBackend> FrankensqliteStorageAdapter<B> {
    pub fn new(mut backend: B) -> Result<Self, StorageError> {
        backend.apply_control_plane_profile().map_err(|detail| {
            StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail,
            }
        })?;

        let schema_version = backend.current_schema_version().map_err(|detail| {
            StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail,
            }
        })?;

        Ok(Self {
            backend,
            schema_version,
            events: Vec::new(),
            #[cfg(feature = "sibling-persistence")]
            typed_session: None,
        })
    }

    /// Create a new storage adapter with typed SQLModel session enabled for typed persistence operations.
    ///
    /// This enables typed operations for ReplacementLineage, ShadowEvidenceJournal,
    /// IfcProvenance, EvidenceIndex, and SpecializationIndex stores
    /// using SQLModel boundaries instead of generic record operations. Uses in-memory typed session
    /// for development/testing; production callers should extend this to use file-backed sessions.
    #[cfg(feature = "sibling-persistence")]
    pub fn new_with_typed_session(mut backend: B) -> Result<Self, StorageError> {
        backend.apply_control_plane_profile().map_err(|detail| {
            StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail,
            }
        })?;

        let schema_version = backend.current_schema_version().map_err(|detail| {
            StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail,
            }
        })?;

        // Initialize typed session for SQLModel operations
        let typed_session = open_typed_frankensqlite_memory_session().map_err(|err| {
            StorageError::BackendUnavailable {
                backend: "frankensqlite_typed".to_string(),
                detail: format!("failed to initialize typed SQLModel session: {}", err),
            }
        })?;

        Ok(Self {
            backend,
            schema_version,
            events: Vec::new(),
            typed_session: Some(typed_session),
        })
    }

    /// Check if typed SQLModel session is available for typed store operations.
    #[cfg(feature = "sibling-persistence")]
    pub fn has_typed_session(&self) -> bool {
        self.typed_session.is_some()
    }

    /// Check if typed SQLModel session is available for typed store operations.
    ///
    /// Without `/dp/sqlmodel_rust` there is no session to hold, so this is a
    /// constant `false` rather than a missing method: callers keep compiling and
    /// take their existing "no typed session" branch (bd-ndpm2).
    #[cfg(not(feature = "sibling-persistence"))]
    pub fn has_typed_session(&self) -> bool {
        false
    }

    /// Get immutable reference to typed session if available.
    #[cfg(feature = "sibling-persistence")]
    pub fn typed_session(&self) -> Option<&TypedFrankenSqliteSession> {
        self.typed_session.as_ref()
    }

    /// Get mutable reference to typed session if available.
    #[cfg(feature = "sibling-persistence")]
    pub fn typed_session_mut(&mut self) -> Option<&mut TypedFrankenSqliteSession> {
        self.typed_session.as_mut()
    }

    fn map_backend_error(detail: String) -> StorageError {
        StorageError::BackendUnavailable {
            backend: "frankensqlite".to_string(),
            detail,
        }
    }

    fn record_event(
        &mut self,
        context: &EventContext,
        event: &str,
        outcome: &str,
        error: Option<&StorageError>,
    ) {
        self.events.push(StorageEvent {
            trace_id: context.trace_id.clone(),
            decision_id: context.decision_id.clone(),
            policy_id: context.policy_id.clone(),
            component: "storage_adapter".to_string(),
            event: event.to_string(),
            outcome: outcome.to_string(),
            error_code: error.map(|err| err.code().to_string()),
        });
    }
}

/// Storage-adapter type for the isolated real fleet-authority database.
#[cfg(feature = "sibling-persistence")]
pub type FleetTrustStateFrankensqliteStorageAdapter =
    FrankensqliteStorageAdapter<FleetTrustStateFrankensqliteBackend>;

#[cfg(feature = "sibling-persistence")]
impl FrankensqliteStorageAdapter<FleetTrustStateFrankensqliteBackend> {
    /// Open, initialize, and validate the isolated `fleet_trust_state.db`.
    pub fn open_fleet_trust_state_file(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::new(FleetTrustStateFrankensqliteBackend::open_file(path)?)
    }

    #[cfg(test)]
    fn open_fleet_trust_state_memory() -> Result<Self, StorageError> {
        Self::new(FleetTrustStateFrankensqliteBackend::open_memory()?)
    }
}

/// How long one state operation waits for other processes on the same file.
#[cfg(feature = "sibling-persistence")]
const STATE_DB_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Repeat `attempt` while it fails only because another process has the file.
#[cfg(feature = "sibling-persistence")]
fn wait_while_busy<T, E>(
    mut attempt: impl FnMut() -> Result<T, E>,
    busy: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let started = std::time::Instant::now();
    let mut pause = std::time::Duration::from_millis(1);
    loop {
        match attempt() {
            Err(error) if busy(&error) && started.elapsed() < STATE_DB_WAIT => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(std::time::Duration::from_millis(50));
            }
            outcome => return outcome,
        }
    }
}

/// Whether another process holds or changed the database. If it is held for as
/// long as the driver waits by itself, the driver names a broken contract
/// instead of a busy file; only its text tells the two apart.
#[cfg(feature = "sibling-persistence")]
fn held_elsewhere(error: &sqlmodel_core::Error) -> bool {
    error.is_retryable()
        || error
            .to_string()
            .contains("remained busy through busy_timeout")
}

/// Why a step of a state transaction failed. `busy` means that another process
/// holds or changed the database, so the whole transaction can run again.
#[cfg(feature = "sibling-persistence")]
struct StateStepError {
    busy: bool,
    detail: String,
}

#[cfg(feature = "sibling-persistence")]
impl fmt::Display for StateStepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

#[cfg(feature = "sibling-persistence")]
impl From<sqlmodel_core::Error> for StateStepError {
    fn from(error: sqlmodel_core::Error) -> Self {
        // While it opens a file, the driver reports each failure as a failed
        // connection, which it never calls retryable. Only the text is left.
        let busy_while_opening = matches!(
            &error,
            sqlmodel_core::Error::Connection(failure)
                if failure.message.starts_with("database is busy")
        );
        Self {
            busy: busy_while_opening || held_elsewhere(&error),
            detail: error.to_string(),
        }
    }
}

#[cfg(feature = "sibling-persistence")]
impl From<String> for StateStepError {
    fn from(detail: String) -> Self {
        Self {
            busy: false,
            detail,
        }
    }
}

/// General-purpose durable FrankenSQLite backend (`g2vrp.13`) backed by
/// `/dp/sqlmodel_rust` -> `/dp/frankensqlite` strict control-plane file admission.
#[cfg(feature = "sibling-persistence")]
pub struct DurableFrankensqliteBackend {
    connection: FrankenConnection,
}

#[cfg(feature = "sibling-persistence")]
impl fmt::Debug for DurableFrankensqliteBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableFrankensqliteBackend")
            .field("path", &self.connection.path())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "sibling-persistence")]
impl DurableFrankensqliteBackend {
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail: format!(
                    "failed to create state-db parent directory `{}`: {error}",
                    parent.display()
                ),
            })?;
        }
        let path_str = path
            .to_str()
            .ok_or_else(|| StorageError::BackendUnavailable {
                backend: "frankensqlite".to_string(),
                detail: "state-db path must be valid UTF-8".to_string(),
            })?;
        let _opening = Self::lock_for_opening(path)?;
        Self::discard_abandoned_creation(path)?;
        let connection = wait_while_busy(
            || {
                FrankenConnection::open_strict_durable_control_plane_file(path_str)
                    .map_err(StateStepError::from)
            },
            |error| error.busy,
        )
        .map_err(|error| StorageError::BackendUnavailable {
            backend: "frankensqlite".to_string(),
            detail: format!("failed to open strict durable state database: {error}"),
        })?;
        Ok(Self { connection })
    }

    /// Only one process at a time opens the file, so that a file still empty
    /// under this lock was left by a creation that never finished.
    fn lock_for_opening(path: &Path) -> Result<std::fs::File, StorageError> {
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".open-lock");
        let failed = |error: &dyn fmt::Display| StorageError::BackendUnavailable {
            backend: "frankensqlite".to_string(),
            detail: format!(
                "cannot lock `{}` to open the state database: {error}",
                Path::new(&lock_path).display()
            ),
        };
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&lock_path)
            .map_err(|error| failed(&error))?;
        wait_while_busy(
            || lock.try_lock(),
            |error| matches!(error, std::fs::TryLockError::WouldBlock),
        )
        .map_err(|error| failed(&error))?;
        Ok(lock)
    }

    /// The driver creates the file empty and then fills it. If the process is
    /// killed in between, the driver refuses the empty file from then on, and
    /// its record of that file refuses a new one. Neither holds any state, so
    /// remove both, unless a log beside them does.
    fn discard_abandoned_creation(path: &Path) -> Result<(), StorageError> {
        let beside = |suffix: &str| {
            let mut name = path.as_os_str().to_os_string();
            name.push(suffix);
            std::path::PathBuf::from(name)
        };
        let length = |path: &Path| {
            std::fs::symlink_metadata(path)
                .ok()
                .filter(std::fs::Metadata::is_file)
                .map(|metadata| metadata.len())
        };
        if length(path) != Some(0) || length(&beside("-wal")).unwrap_or(0) != 0 {
            return Ok(());
        }
        // The empty file goes last: while it exists, this runs again.
        for stale in [beside("-fsqlite-ns-use"), path.to_path_buf()] {
            match std::fs::remove_file(&stale) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(StorageError::BackendUnavailable {
                        backend: "frankensqlite".to_string(),
                        detail: format!("cannot replace the empty `{}`: {error}", stale.display()),
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Run `steps` in one exclusive transaction, from the start again if
    /// another process held the database or committed first.
    fn transact<T>(
        &self,
        mut steps: impl FnMut(&mut FrankenExclusiveTransaction<'_>) -> Result<T, StateStepError>,
    ) -> Result<T, String> {
        wait_while_busy(
            || {
                self.connection
                    .with_exclusive_transaction_result(&mut steps)
            },
            |error| match error {
                FrankenExclusiveTransactionError::Database(error) => held_elsewhere(error),
                FrankenExclusiveTransactionError::Operation(step) => step.busy,
                FrankenExclusiveTransactionError::OperationRollback { .. } => false,
            },
        )
        .map_err(|error| error.to_string())
    }

    fn decode_row(store: StoreKind, row: &SqlModelRow) -> Result<StoreRecord, String> {
        let key = row
            .get_named::<String>("record_key")
            .map_err(|error| format!("invalid storage record_key column: {error}"))?;
        let value_hex = row
            .get_named::<String>("value_hex")
            .map_err(|error| format!("invalid storage value_hex column: {error}"))?;
        let value =
            hex::decode(&value_hex).map_err(|error| format!("invalid hex value blob: {error}"))?;
        let metadata_json = row
            .get_named::<String>("metadata_json")
            .map_err(|error| format!("invalid storage metadata_json column: {error}"))?;
        let metadata: BTreeMap<String, String> = serde_json::from_str(&metadata_json)
            .map_err(|error| format!("invalid storage metadata JSON: {error}"))?;
        let revision_i64 = row
            .get_named::<i64>("revision")
            .map_err(|error| format!("invalid storage revision column: {error}"))?;
        let revision = u64::try_from(revision_i64)
            .map_err(|_| format!("negative storage revision {revision_i64}"))?;
        Ok(StoreRecord {
            store,
            key,
            value,
            metadata,
            revision,
        })
    }

    fn read_in_tx(
        tx: &mut FrankenExclusiveTransaction<'_>,
        store: StoreKind,
        key: &str,
    ) -> Result<Option<StoreRecord>, StateStepError> {
        let rows = tx.query_sync(
            "SELECT record_key, value_hex, metadata_json, revision \
             FROM franken_storage_records \
             WHERE store_kind = ?1 AND record_key = ?2 LIMIT 1;",
            &[
                Value::Text(store.as_str().to_string()),
                Value::Text(key.to_string()),
            ],
        )?;
        Ok(rows
            .first()
            .map(|row| Self::decode_row(store, row))
            .transpose()?)
    }

    fn upsert_in_tx(
        tx: &mut FrankenExclusiveTransaction<'_>,
        store: StoreKind,
        key: &str,
        value: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<StoreRecord, StateStepError> {
        let current_rev = Self::read_in_tx(tx, store, key)?
            .map(|existing| existing.revision)
            .unwrap_or(0);
        let next_rev = current_rev
            .checked_add(1)
            .ok_or_else(|| "storage revision space exhausted".to_string())?;
        let next_rev_i64 =
            i64::try_from(next_rev).map_err(|_| "storage revision overflows i64".to_string())?;
        let value_hex = hex::encode(value);
        let metadata_json = serde_json::to_string(metadata).map_err(|error| error.to_string())?;
        tx.execute_sync(
            "INSERT INTO franken_storage_records \
             (store_kind, record_key, value_hex, metadata_json, revision) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(store_kind, record_key) DO UPDATE SET \
               value_hex = excluded.value_hex, \
               metadata_json = excluded.metadata_json, \
               revision = excluded.revision;",
            &[
                Value::Text(store.as_str().to_string()),
                Value::Text(key.to_string()),
                Value::Text(value_hex),
                Value::Text(metadata_json),
                Value::BigInt(next_rev_i64),
            ],
        )?;
        Ok(StoreRecord {
            store,
            key: key.to_string(),
            value: value.to_vec(),
            metadata: metadata.clone(),
            revision: next_rev,
        })
    }
}

#[cfg(feature = "sibling-persistence")]
impl FrankensqliteBackend for DurableFrankensqliteBackend {
    fn apply_control_plane_profile(&mut self) -> Result<(), String> {
        self.transact(|tx| {
            // Every run opens this file. One that finds the tables does
            // not write, so runs do not conflict with each other.
            let tables = tx.query_sync(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name IN \
                     ('franken_storage_meta', 'franken_storage_records');",
                &[],
            )?;
            if tables.len() == 2
                && !tx
                    .query_sync(
                        "SELECT schema_version FROM franken_storage_meta \
                             WHERE meta_key = 'singleton' LIMIT 1;",
                        &[],
                    )?
                    .is_empty()
            {
                return Ok(());
            }
            FrankenExclusiveTransaction::execute_raw(
                tx,
                "CREATE TABLE IF NOT EXISTS franken_storage_meta (\
                        meta_key TEXT NOT NULL PRIMARY KEY, \
                        schema_version BIGINT NOT NULL\
                     );",
            )?;
            FrankenExclusiveTransaction::execute_raw(
                tx,
                "CREATE TABLE IF NOT EXISTS franken_storage_records (\
                        store_kind TEXT NOT NULL, \
                        record_key TEXT NOT NULL, \
                        value_hex TEXT NOT NULL, \
                        metadata_json TEXT NOT NULL, \
                        revision BIGINT NOT NULL, \
                        PRIMARY KEY (store_kind, record_key)\
                     );",
            )?;
            tx.execute_sync(
                "INSERT OR IGNORE INTO franken_storage_meta (meta_key, schema_version) \
                     VALUES ('singleton', ?1);",
                &[Value::BigInt(i64::from(STORAGE_SCHEMA_VERSION))],
            )?;
            Ok(())
        })
    }

    fn current_schema_version(&self) -> Result<u32, String> {
        self.transact(|tx| {
            let rows = tx.query_sync(
                "SELECT schema_version FROM franken_storage_meta \
                         WHERE meta_key = 'singleton' LIMIT 1;",
                &[],
            )?;
            let Some(row) = rows.first() else {
                return Ok(STORAGE_SCHEMA_VERSION);
            };
            let v = row.get_named::<i64>("schema_version")?;
            Ok(u32::try_from(v).map_err(|_| format!("invalid schema_version {v}"))?)
        })
    }

    fn migrate_to(&mut self, target_version: u32) -> Result<(), String> {
        self.transact(|tx| {
            tx.execute_sync(
                "UPDATE franken_storage_meta SET schema_version = ?1 \
                     WHERE meta_key = 'singleton';",
                &[Value::BigInt(i64::from(target_version))],
            )?;
            Ok(())
        })
    }

    fn put_record(
        &mut self,
        store: StoreKind,
        key: &str,
        value: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<StoreRecord, String> {
        self.transact(|tx| Self::upsert_in_tx(tx, store, key, value, metadata))
    }

    fn compare_and_swap_record(
        &mut self,
        store: StoreKind,
        key: &str,
        expected_revision: Option<u64>,
        value: &[u8],
        metadata: &BTreeMap<String, String>,
    ) -> Result<CompareAndSwapOutcome, String> {
        self.transact(|tx| {
            let current = Self::read_in_tx(tx, store, key)?;
            let current_rev = current.as_ref().map(|record| record.revision);
            if current_rev != expected_revision {
                return Ok(CompareAndSwapOutcome::Conflict { current });
            }
            let applied = Self::upsert_in_tx(tx, store, key, value, metadata)?;
            Ok(CompareAndSwapOutcome::Applied(applied))
        })
    }

    fn get_record(&self, store: StoreKind, key: &str) -> Result<Option<StoreRecord>, String> {
        self.transact(|tx| Self::read_in_tx(tx, store, key))
    }

    fn query_records(
        &self,
        store: StoreKind,
        query: &StoreQuery,
    ) -> Result<Vec<StoreRecord>, String> {
        self.transact(|tx| {
            let rows = tx.query_sync(
                "SELECT record_key, value_hex, metadata_json, revision \
                         FROM franken_storage_records \
                         WHERE store_kind = ?1 \
                         ORDER BY record_key ASC;",
                &[Value::Text(store.as_str().to_string())],
            )?;
            let mut records = Vec::with_capacity(rows.len());
            for row in &rows {
                let record = Self::decode_row(store, row)?;
                if let Some(prefix) = &query.key_prefix
                    && !record.key.starts_with(prefix)
                {
                    continue;
                }
                if !query
                    .metadata_filters
                    .iter()
                    .all(|(k, v)| record.metadata.get(k) == Some(v))
                {
                    continue;
                }
                records.push(record);
            }
            Ok(canonicalize_records(records, query.limit))
        })
    }

    fn delete_record(&mut self, store: StoreKind, key: &str) -> Result<bool, String> {
        self.transact(|tx| {
            let affected = tx.execute_sync(
                "DELETE FROM franken_storage_records \
                         WHERE store_kind = ?1 AND record_key = ?2;",
                &[
                    Value::Text(store.as_str().to_string()),
                    Value::Text(key.to_string()),
                ],
            )?;
            Ok(affected > 0)
        })
    }

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: &[BatchPutEntry],
    ) -> Result<Vec<StoreRecord>, String> {
        self.transact(|tx| {
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                out.push(Self::upsert_in_tx(
                    tx,
                    store,
                    &entry.key,
                    &entry.value,
                    &entry.metadata,
                )?);
            }
            Ok(out)
        })
    }
}

/// Durable FrankenSQLite storage adapter for `ExecutionOrchestrator` and `frankenctl --state-db`.
#[cfg(feature = "sibling-persistence")]
pub type DurableFrankensqliteStorageAdapter =
    FrankensqliteStorageAdapter<DurableFrankensqliteBackend>;

#[cfg(feature = "sibling-persistence")]
impl FrankensqliteStorageAdapter<DurableFrankensqliteBackend> {
    /// Open or initialize a durable FrankenSQLite control-plane state database at `path`.
    pub fn open_durable_file(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::new(DurableFrankensqliteBackend::open_file(path)?)
    }
}

impl<B: FrankensqliteBackend> StorageAdapter for FrankensqliteStorageAdapter<B> {
    fn backend_name(&self) -> &'static str {
        "frankensqlite"
    }

    fn current_schema_version(&self) -> u32 {
        self.schema_version
    }

    fn ensure_schema_version(&self, expected: u32) -> Result<(), StorageError> {
        if self.schema_version == expected {
            Ok(())
        } else {
            Err(StorageError::SchemaVersionMismatch {
                expected,
                actual: self.schema_version,
            })
        }
    }

    fn migrate_to(&mut self, target_version: u32) -> Result<MigrationReceipt, StorageError> {
        if target_version < self.schema_version {
            return Err(StorageError::MigrationFailed {
                from: self.schema_version,
                to: target_version,
                reason: "downgrade is not supported".to_string(),
            });
        }
        if target_version > self.schema_version.saturating_add(1) {
            return Err(StorageError::MigrationFailed {
                from: self.schema_version,
                to: target_version,
                reason: "only single-step migrations are allowed".to_string(),
            });
        }

        let from_version = self.schema_version;
        let state_hash_before = digest_hex(format!("schema:{from_version}").as_bytes());
        self.backend
            .migrate_to(target_version)
            .map_err(Self::map_backend_error)?;
        self.schema_version = target_version;
        let state_hash_after = digest_hex(format!("schema:{target_version}").as_bytes());

        Ok(MigrationReceipt {
            backend: self.backend_name().to_string(),
            from_version,
            to_version: target_version,
            stores_touched: Vec::new(),
            records_touched: 0,
            state_hash_before,
            state_hash_after,
        })
    }

    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<StoreRecord, StorageError> {
        let result = (|| {
            InMemoryStorageAdapter::validate_key(&key)?;
            enforce_typed_heavy_put_policy(store, "put", &key, &value, &metadata)?;
            self.backend
                .put_record(store, &key, &value, &metadata)
                .map_err(Self::map_backend_error)
        })();

        self.record_event(
            context,
            "put",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn compare_and_swap(
        &mut self,
        store: StoreKind,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        let result = (|| {
            InMemoryStorageAdapter::validate_key(&key)?;
            enforce_typed_heavy_put_policy(store, "compare_and_swap", &key, &value, &metadata)?;
            self.backend
                .compare_and_swap_record(store, &key, expected_revision, &value, &metadata)
                .map_err(Self::map_backend_error)
        })();

        self.record_event(
            context,
            "compare_and_swap",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn compare_and_swap_fleet_trust_state(
        &mut self,
        authorization: &FleetTrustStateCasAuthorization,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        let result = (|| {
            InMemoryStorageAdapter::validate_key(&key)?;
            enforce_fleet_trust_state_cas_policy(authorization, &key, &value, &metadata)?;
            self.backend
                .compare_and_swap_fleet_trust_state_record(
                    &key,
                    expected_revision,
                    authorization.expected_current_snapshot_hash(),
                    &value,
                    &metadata,
                )
                .map_err(Self::map_backend_error)
        })();

        self.record_event(
            context,
            "compare_and_swap_fleet_trust_state",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn get(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<Option<StoreRecord>, StorageError> {
        let result = (|| {
            InMemoryStorageAdapter::validate_key(key)?;
            enforce_typed_heavy_key_access_policy(store, key, "get")?;
            self.backend
                .get_record(store, key)
                .map_err(Self::map_backend_error)
        })();

        self.record_event(
            context,
            "get",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn query(
        &mut self,
        store: StoreKind,
        query: &StoreQuery,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        let result = (|| {
            if matches!(query.limit, Some(0)) {
                return Err(StorageError::InvalidQuery {
                    detail: "limit cannot be zero".to_string(),
                });
            }
            enforce_typed_heavy_query_policy(store, query)?;

            // Query without a limit first, then canonicalize and truncate locally.
            // This prevents backend row-order variation from changing visible results.
            let mut unconstrained = query.clone();
            unconstrained.limit = None;

            let rows = self
                .backend
                .query_records(store, &unconstrained)
                .map_err(Self::map_backend_error)?;
            Ok(canonicalize_records(rows, query.limit))
        })();

        self.record_event(
            context,
            "query",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn delete(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<bool, StorageError> {
        let result = (|| {
            InMemoryStorageAdapter::validate_key(key)?;
            if is_typed_heavy_store(store) {
                let existing = self
                    .backend
                    .get_record(store, key)
                    .map_err(Self::map_backend_error)?;
                enforce_typed_heavy_delete_policy(store, key, existing.as_ref())?;
                if existing.is_none() {
                    return Ok(false);
                }
            }
            self.backend
                .delete_record(store, key)
                .map_err(Self::map_backend_error)
        })();

        self.record_event(
            context,
            "delete",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: Vec<BatchPutEntry>,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        let result = (|| {
            for entry in &entries {
                InMemoryStorageAdapter::validate_key(&entry.key)?;
                enforce_typed_heavy_put_policy(
                    store,
                    "put_batch",
                    &entry.key,
                    &entry.value,
                    &entry.metadata,
                )?;
            }
            self.backend
                .put_batch(store, &entries)
                .map_err(Self::map_backend_error)
        })();

        self.record_event(
            context,
            "put_batch",
            if result.is_ok() { "ok" } else { "error" },
            result.as_ref().err(),
        );
        result
    }

    fn events(&self) -> &[StorageEvent] {
        &self.events
    }
}

/// Encode canonical state material into a deterministic content hash, failing
/// closed instead of substituting a synthetic fallback digest on encoding error.
pub fn encode_migration_state_hash<S: Serialize>(
    state: &S,
    from: u32,
    to: u32,
) -> Result<String, StorageError> {
    let bytes = serde_json::to_vec(state).map_err(|err| StorageError::MigrationFailed {
        from,
        to,
        reason: format!("content-hash encoding failed: {err}"),
    })?;
    Ok(digest_hex(&bytes))
}

fn digest_hex(bytes: &[u8]) -> String {
    format!("{:016x}", fnv1a64(bytes))
}

fn canonicalize_records(mut rows: Vec<StoreRecord>, limit: Option<usize>) -> Vec<StoreRecord> {
    rows.sort_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then(a.revision.cmp(&b.revision))
            .then(a.value.cmp(&b.value))
            .then(a.metadata.cmp(&b.metadata))
    });

    if let Some(limit) = limit {
        rows.truncate(limit);
    }
    rows
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = OFFSET;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> EventContext {
        EventContext::new("trace-storage", "decision-storage", "policy-storage")
            .expect("context should be valid")
    }

    #[test]
    fn in_memory_adapter_crud_and_query_are_deterministic() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();

        let mut meta_a = BTreeMap::new();
        meta_a.insert("kind".to_string(), "benchmark".to_string());
        let mut meta_b = BTreeMap::new();
        meta_b.insert("kind".to_string(), "benchmark".to_string());

        adapter
            .put(
                StoreKind::BenchmarkLedger,
                "bench/z".to_string(),
                vec![2],
                meta_a,
                &context,
            )
            .expect("put z");
        adapter
            .put(
                StoreKind::BenchmarkLedger,
                "bench/a".to_string(),
                vec![1],
                meta_b,
                &context,
            )
            .expect("put a");

        let rows = adapter
            .query(StoreKind::BenchmarkLedger, &StoreQuery::default(), &context)
            .expect("query");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].key, "bench/a");
        assert_eq!(rows[1].key, "bench/z");

        let loaded = adapter
            .get(StoreKind::BenchmarkLedger, "bench/a", &context)
            .expect("get")
            .expect("must exist");
        assert_eq!(loaded.value, vec![1]);

        assert!(
            adapter
                .delete(StoreKind::BenchmarkLedger, "bench/z", &context)
                .expect("delete")
        );
    }

    #[test]
    fn in_memory_batch_put_is_atomic_on_invalid_key() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();

        adapter
            .put(
                StoreKind::ReplayIndex,
                "run/seed".to_string(),
                vec![9],
                BTreeMap::new(),
                &context,
            )
            .expect("seed row");

        let bad_batch = vec![
            BatchPutEntry {
                key: "run/1".to_string(),
                value: vec![1],
                metadata: BTreeMap::new(),
            },
            BatchPutEntry {
                key: "   ".to_string(),
                value: vec![2],
                metadata: BTreeMap::new(),
            },
        ];

        let err = adapter
            .put_batch(StoreKind::ReplayIndex, bad_batch, &context)
            .expect_err("batch should fail");
        assert!(matches!(err, StorageError::InvalidKey { .. }));

        let rows = adapter
            .query(StoreKind::ReplayIndex, &StoreQuery::default(), &context)
            .expect("query");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "run/seed");
    }

    #[test]
    fn in_memory_migration_receipt_is_deterministic() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();

        adapter
            .put(
                StoreKind::EvidenceIndex,
                "decision/1".to_string(),
                vec![7, 7],
                BTreeMap::new(),
                &context,
            )
            .expect("put");

        let receipt = adapter
            .migrate_to(STORAGE_SCHEMA_VERSION + 1)
            .expect("migrate");
        assert_eq!(receipt.from_version, STORAGE_SCHEMA_VERSION);
        assert_eq!(receipt.to_version, STORAGE_SCHEMA_VERSION + 1);
        assert_eq!(receipt.records_touched, 1);
        assert_ne!(receipt.state_hash_before, receipt.state_hash_after);
    }

    #[test]
    fn events_include_required_structured_fields() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();

        let err = adapter
            .put(
                StoreKind::PolicyCache,
                "".to_string(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect_err("invalid key must fail");
        assert_eq!(err.code(), "FE-STOR-0002");

        let event = adapter.events().last().expect("event");
        assert_eq!(event.trace_id, "trace-storage");
        assert_eq!(event.decision_id, "decision-storage");
        assert_eq!(event.policy_id, "policy-storage");
        assert_eq!(event.component, "storage_adapter");
        assert_eq!(event.event, "put");
        assert_eq!(event.outcome, "error");
        assert_eq!(event.error_code.as_deref(), Some("FE-STOR-0002"));
    }

    #[derive(Debug, Default)]
    struct MockFrankenSqlite {
        control_plane_profile_applied: bool,
        schema_version: u32,
        stores: BTreeMap<StoreKind, StoreState>,
    }

    impl FrankensqliteBackend for MockFrankenSqlite {
        fn apply_control_plane_profile(&mut self) -> Result<(), String> {
            self.control_plane_profile_applied = true;
            Ok(())
        }

        fn current_schema_version(&self) -> Result<u32, String> {
            Ok(self.schema_version.max(STORAGE_SCHEMA_VERSION))
        }

        fn migrate_to(&mut self, target_version: u32) -> Result<(), String> {
            self.schema_version = target_version;
            Ok(())
        }

        fn put_record(
            &mut self,
            store: StoreKind,
            key: &str,
            value: &[u8],
            metadata: &BTreeMap<String, String>,
        ) -> Result<StoreRecord, String> {
            let state = self.stores.entry(store).or_default();
            Ok(state.put(store, key.to_string(), value.to_vec(), metadata.clone()))
        }

        fn get_record(&self, store: StoreKind, key: &str) -> Result<Option<StoreRecord>, String> {
            Ok(self
                .stores
                .get(&store)
                .and_then(|state| state.records.get(key).cloned()))
        }

        fn query_records(
            &self,
            store: StoreKind,
            query: &StoreQuery,
        ) -> Result<Vec<StoreRecord>, String> {
            let mut out = Vec::new();
            if let Some(state) = self.stores.get(&store) {
                for record in state.records.values() {
                    if let Some(prefix) = &query.key_prefix
                        && !record.key.starts_with(prefix)
                    {
                        continue;
                    }
                    if !query
                        .metadata_filters
                        .iter()
                        .all(|(k, v)| record.metadata.get(k) == Some(v))
                    {
                        continue;
                    }
                    out.push(record.clone());
                }
            }
            if let Some(limit) = query.limit {
                out.truncate(limit);
            }
            Ok(out)
        }

        fn delete_record(&mut self, store: StoreKind, key: &str) -> Result<bool, String> {
            Ok(self
                .stores
                .get_mut(&store)
                .and_then(|state| state.records.remove(key))
                .is_some())
        }

        fn put_batch(
            &mut self,
            store: StoreKind,
            entries: &[BatchPutEntry],
        ) -> Result<Vec<StoreRecord>, String> {
            let mut staged = self.stores.get(&store).cloned().unwrap_or_default();
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                out.push(staged.put(
                    store,
                    entry.key.clone(),
                    entry.value.clone(),
                    entry.metadata.clone(),
                ));
            }
            self.stores.insert(store, staged);
            Ok(out)
        }
    }

    #[test]
    fn frankensqlite_adapter_delegates_control_plane_profile() {
        let backend = MockFrankenSqlite::default();
        let adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        assert_eq!(adapter.current_schema_version(), STORAGE_SCHEMA_VERSION);
    }

    // ── EventContext validation ──────────────────────────────────────────

    #[test]
    fn event_context_valid() {
        let ctx = EventContext::new("t", "d", "p").expect("serde serialization should succeed");
        assert_eq!(ctx.trace_id, "t");
        assert_eq!(ctx.decision_id, "d");
        assert_eq!(ctx.policy_id, "p");
    }

    #[test]
    fn event_context_empty_trace_id_errors() {
        let err = EventContext::new("", "d", "p").unwrap_err();
        assert!(matches!(err, StorageError::InvalidContext { field } if field == "trace_id"));
    }

    #[test]
    fn event_context_empty_decision_id_errors() {
        let err = EventContext::new("t", "  ", "p").unwrap_err();
        assert!(matches!(err, StorageError::InvalidContext { field } if field == "decision_id"));
    }

    #[test]
    fn event_context_empty_policy_id_errors() {
        let err = EventContext::new("t", "d", "").unwrap_err();
        assert!(matches!(err, StorageError::InvalidContext { field } if field == "policy_id"));
    }

    // ── StoreKind ────────────────────────────────────────────────────────

    #[test]
    fn store_kind_as_str_exhaustive() {
        let cases = [
            (StoreKind::ReplayIndex, "replay_index"),
            (StoreKind::EvidenceIndex, "evidence_index"),
            (StoreKind::ShadowEvidenceJournal, "shadow_evidence_journal"),
            (StoreKind::BenchmarkLedger, "benchmark_ledger"),
            (StoreKind::PolicyCache, "policy_cache"),
            (StoreKind::PlasWitness, "plas_witness"),
            (StoreKind::ReplacementLineage, "replacement_lineage"),
            (StoreKind::IfcProvenance, "ifc_provenance"),
            (StoreKind::SpecializationIndex, "specialization_index"),
            (StoreKind::FleetTrustState, "fleet_trust_state"),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.as_str(), expected, "StoreKind::{kind:?}");
        }
    }

    #[test]
    fn store_kind_integration_point_exhaustive() {
        let cases = [
            (
                StoreKind::ReplayIndex,
                "frankensqlite::control_plane::replay_index",
            ),
            (
                StoreKind::EvidenceIndex,
                "frankensqlite::control_plane::evidence_index",
            ),
            (
                StoreKind::ShadowEvidenceJournal,
                "sqlmodel_rust::ShadowEvidenceJournalEntry",
            ),
            (
                StoreKind::BenchmarkLedger,
                "frankensqlite::benchmark::ledger",
            ),
            (
                StoreKind::PolicyCache,
                "frankensqlite::control_plane::policy_cache",
            ),
            (StoreKind::PlasWitness, "sqlmodel_rust::PlasWitnessEntry"),
            (
                StoreKind::ReplacementLineage,
                "sqlmodel_rust::ReplacementLineageEntry",
            ),
            (
                StoreKind::IfcProvenance,
                "sqlmodel_rust::IfcProvenanceEntry",
            ),
            (
                StoreKind::SpecializationIndex,
                "sqlmodel_rust::SpecializationIndexEntry",
            ),
            (
                StoreKind::FleetTrustState,
                "sqlmodel_rust::FleetTrustStateEntry",
            ),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.integration_point(), expected, "StoreKind::{kind:?}");
        }
    }

    #[test]
    fn store_kind_display_matches_as_str() {
        for kind in [
            StoreKind::ReplayIndex,
            StoreKind::EvidenceIndex,
            StoreKind::ShadowEvidenceJournal,
            StoreKind::BenchmarkLedger,
            StoreKind::PolicyCache,
            StoreKind::PlasWitness,
            StoreKind::ReplacementLineage,
            StoreKind::IfcProvenance,
            StoreKind::SpecializationIndex,
            StoreKind::FleetTrustState,
        ] {
            assert_eq!(format!("{kind}"), kind.as_str());
        }
    }

    #[test]
    fn store_kind_serde_round_trip() {
        let kind = StoreKind::PlasWitness;
        let json = serde_json::to_string(&kind).expect("serde serialization should succeed");
        let back: StoreKind = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, kind);
    }

    // ── StorageError ─────────────────────────────────────────────────────

    #[test]
    fn storage_error_code_exhaustive() {
        let cases: Vec<(StorageError, &str)> = vec![
            (
                StorageError::InvalidContext { field: "x".into() },
                "FE-STOR-0001",
            ),
            (StorageError::InvalidKey { key: "k".into() }, "FE-STOR-0002"),
            (
                StorageError::InvalidQuery { detail: "d".into() },
                "FE-STOR-0003",
            ),
            (
                StorageError::NotFound {
                    store: StoreKind::PolicyCache,
                    key: "k".into(),
                },
                "FE-STOR-0004",
            ),
            (
                StorageError::SchemaVersionMismatch {
                    expected: 1,
                    actual: 2,
                },
                "FE-STOR-0005",
            ),
            (
                StorageError::MigrationFailed {
                    from: 1,
                    to: 2,
                    reason: "r".into(),
                },
                "FE-STOR-0006",
            ),
            (
                StorageError::IntegrityViolation {
                    store: StoreKind::ReplayIndex,
                    detail: "d".into(),
                },
                "FE-STOR-0007",
            ),
            (
                StorageError::BackendUnavailable {
                    backend: "b".into(),
                    detail: "d".into(),
                },
                "FE-STOR-0008",
            ),
            (
                StorageError::WriteRejected { detail: "d".into() },
                "FE-STOR-0009",
            ),
        ];
        for (err, code) in cases {
            assert_eq!(err.code(), code, "{err}");
        }
    }

    #[test]
    fn storage_error_display_all_variants() {
        let err = StorageError::InvalidContext {
            field: "trace_id".into(),
        };
        assert!(err.to_string().contains("trace_id"));

        let err = StorageError::InvalidKey { key: "bad".into() };
        assert!(err.to_string().contains("bad"));

        let err = StorageError::InvalidQuery {
            detail: "oops".into(),
        };
        assert!(err.to_string().contains("oops"));

        let err = StorageError::NotFound {
            store: StoreKind::PolicyCache,
            key: "missing".into(),
        };
        assert!(err.to_string().contains("missing"));

        let err = StorageError::SchemaVersionMismatch {
            expected: 1,
            actual: 2,
        };
        assert!(err.to_string().contains("1") && err.to_string().contains("2"));

        let err = StorageError::MigrationFailed {
            from: 1,
            to: 2,
            reason: "test".into(),
        };
        assert!(err.to_string().contains("test"));

        let err = StorageError::IntegrityViolation {
            store: StoreKind::ReplayIndex,
            detail: "corrupt".into(),
        };
        assert!(err.to_string().contains("corrupt"));

        let err = StorageError::BackendUnavailable {
            backend: "sqlite".into(),
            detail: "down".into(),
        };
        assert!(err.to_string().contains("sqlite") && err.to_string().contains("down"));

        let err = StorageError::WriteRejected {
            detail: "full".into(),
        };
        assert!(err.to_string().contains("full"));
    }

    #[test]
    fn storage_error_is_std_error() {
        let err = StorageError::NotFound {
            store: StoreKind::ReplayIndex,
            key: "k".into(),
        };
        let _: &dyn std::error::Error = &err;
    }

    // ── InMemoryStorageAdapter ───────────────────────────────────────────

    #[test]
    fn in_memory_ensure_schema_version_match() {
        let adapter = InMemoryStorageAdapter::new();
        assert!(
            adapter
                .ensure_schema_version(STORAGE_SCHEMA_VERSION)
                .is_ok()
        );
    }

    #[test]
    fn in_memory_ensure_schema_version_mismatch() {
        let adapter = InMemoryStorageAdapter::new();
        let err = adapter.ensure_schema_version(999).unwrap_err();
        assert!(
            matches!(err, StorageError::SchemaVersionMismatch { expected: 999, actual } if actual == STORAGE_SCHEMA_VERSION)
        );
    }

    #[test]
    fn in_memory_migrate_downgrade_rejected() {
        let mut adapter = InMemoryStorageAdapter::new();
        adapter
            .migrate_to(STORAGE_SCHEMA_VERSION + 1)
            .expect("serde serialization should succeed");
        let err = adapter.migrate_to(STORAGE_SCHEMA_VERSION).unwrap_err();
        assert!(matches!(err, StorageError::MigrationFailed { .. }));
        assert!(err.to_string().contains("downgrade"));
    }

    #[test]
    fn in_memory_migrate_skip_version_rejected() {
        let mut adapter = InMemoryStorageAdapter::new();
        let err = adapter.migrate_to(STORAGE_SCHEMA_VERSION + 5).unwrap_err();
        assert!(matches!(err, StorageError::MigrationFailed { .. }));
        assert!(err.to_string().contains("single-step"));
    }

    #[test]
    fn in_memory_fail_writes_put_rejected() {
        let mut adapter = InMemoryStorageAdapter::new().with_fail_writes(true);
        let err = adapter
            .put(
                StoreKind::ReplayIndex,
                "k".to_string(),
                vec![1],
                BTreeMap::new(),
                &ctx(),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn in_memory_fail_writes_delete_rejected() {
        let mut adapter = InMemoryStorageAdapter::new().with_fail_writes(true);
        let err = adapter
            .delete(StoreKind::ReplayIndex, "k", &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn in_memory_fail_writes_batch_rejected() {
        let mut adapter = InMemoryStorageAdapter::new().with_fail_writes(true);
        let entries = vec![BatchPutEntry {
            key: "k".to_string(),
            value: vec![1],
            metadata: BTreeMap::new(),
        }];
        let err = adapter
            .put_batch(StoreKind::ReplayIndex, entries, &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn in_memory_query_limit_zero_errors() {
        let mut adapter = InMemoryStorageAdapter::new();
        let query = StoreQuery {
            limit: Some(0),
            ..Default::default()
        };
        let err = adapter
            .query(StoreKind::ReplayIndex, &query, &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidQuery { .. }));
    }

    #[test]
    fn in_memory_query_with_key_prefix() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        adapter
            .put(
                StoreKind::ReplayIndex,
                "run/1".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::ReplayIndex,
                "run/2".into(),
                vec![2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::ReplayIndex,
                "other/x".into(),
                vec![3],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");

        let query = StoreQuery {
            key_prefix: Some("run/".to_string()),
            ..Default::default()
        };
        let rows = adapter
            .query(StoreKind::ReplayIndex, &query, &context)
            .expect("serde serialization should succeed");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.key.starts_with("run/")));
    }

    #[test]
    fn in_memory_query_with_metadata_filter() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        let mut meta = BTreeMap::new();
        meta.insert("env".to_string(), "prod".to_string());
        adapter
            .put(
                StoreKind::EvidenceIndex,
                "a".into(),
                vec![1],
                meta,
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::EvidenceIndex,
                "b".into(),
                vec![2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");

        let mut filters = BTreeMap::new();
        filters.insert("env".to_string(), "prod".to_string());
        let query = StoreQuery {
            metadata_filters: filters,
            ..Default::default()
        };
        let rows = adapter
            .query(StoreKind::EvidenceIndex, &query, &context)
            .expect("serde serialization should succeed");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "a");
    }

    #[test]
    fn in_memory_query_with_limit() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        for i in 0..5 {
            adapter
                .put(
                    StoreKind::ReplayIndex,
                    format!("k/{i:03}"),
                    vec![i as u8],
                    BTreeMap::new(),
                    &context,
                )
                .expect("serde serialization should succeed");
        }
        let query = StoreQuery {
            limit: Some(2),
            ..Default::default()
        };
        let rows = adapter
            .query(StoreKind::ReplayIndex, &query, &context)
            .expect("serde serialization should succeed");
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn in_memory_get_nonexistent_returns_none() {
        let mut adapter = InMemoryStorageAdapter::new();
        let result = adapter
            .get(StoreKind::PolicyCache, "no-such-key", &ctx())
            .expect("serde serialization should succeed");
        assert!(result.is_none());
    }

    #[test]
    fn in_memory_delete_nonexistent_returns_false() {
        let mut adapter = InMemoryStorageAdapter::new();
        let deleted = adapter
            .delete(StoreKind::PolicyCache, "no-such-key", &ctx())
            .expect("serde serialization should succeed");
        assert!(!deleted);
    }

    #[test]
    fn in_memory_query_empty_store_returns_empty() {
        let mut adapter = InMemoryStorageAdapter::new();
        let rows = adapter
            .query(StoreKind::PolicyCache, &StoreQuery::default(), &ctx())
            .expect("serde serialization should succeed");
        assert!(rows.is_empty());

        let typed_rows = adapter
            .query(
                StoreKind::PlasWitness,
                &StoreQuery {
                    key_prefix: Some("typed/plas_witness/".to_string()),
                    ..StoreQuery::default()
                },
                &ctx(),
            )
            .expect("scoped typed-store query should succeed");
        assert!(typed_rows.is_empty());
    }

    #[test]
    fn in_memory_put_updates_revision() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        let r1 = adapter
            .put(
                StoreKind::PolicyCache,
                "k".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        let r2 = adapter
            .put(
                StoreKind::PolicyCache,
                "k".into(),
                vec![2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        assert!(r2.revision > r1.revision);
        assert_eq!(r2.value, vec![2]);
    }

    #[test]
    fn in_memory_backend_name() {
        let adapter = InMemoryStorageAdapter::new();
        assert_eq!(adapter.backend_name(), "in_memory");
    }

    // ── FrankensqliteStorageAdapter ──────────────────────────────────────

    #[derive(Debug, Default)]
    struct FailingBackend {
        fail_control_plane_profile: bool,
        fail_schema_version: bool,
        fail_migrate: bool,
        fail_put: bool,
        fail_get: bool,
        fail_query: bool,
        fail_delete: bool,
        fail_batch: bool,
        inner: MockFrankenSqlite,
    }

    impl FrankensqliteBackend for FailingBackend {
        fn apply_control_plane_profile(&mut self) -> Result<(), String> {
            if self.fail_control_plane_profile {
                Err("control-plane profile failure".into())
            } else {
                self.inner.apply_control_plane_profile()
            }
        }
        fn current_schema_version(&self) -> Result<u32, String> {
            if self.fail_schema_version {
                Err("schema version failure".into())
            } else {
                self.inner.current_schema_version()
            }
        }
        fn migrate_to(&mut self, target_version: u32) -> Result<(), String> {
            if self.fail_migrate {
                Err("migration failure".into())
            } else {
                self.inner.migrate_to(target_version)
            }
        }
        fn put_record(
            &mut self,
            store: StoreKind,
            key: &str,
            value: &[u8],
            metadata: &BTreeMap<String, String>,
        ) -> Result<StoreRecord, String> {
            if self.fail_put {
                Err("put failure".into())
            } else {
                self.inner.put_record(store, key, value, metadata)
            }
        }
        fn get_record(&self, store: StoreKind, key: &str) -> Result<Option<StoreRecord>, String> {
            if self.fail_get {
                Err("get failure".into())
            } else {
                self.inner.get_record(store, key)
            }
        }
        fn query_records(
            &self,
            store: StoreKind,
            query: &StoreQuery,
        ) -> Result<Vec<StoreRecord>, String> {
            if self.fail_query {
                Err("query failure".into())
            } else {
                self.inner.query_records(store, query)
            }
        }
        fn delete_record(&mut self, store: StoreKind, key: &str) -> Result<bool, String> {
            if self.fail_delete {
                Err("delete failure".into())
            } else {
                self.inner.delete_record(store, key)
            }
        }
        fn put_batch(
            &mut self,
            store: StoreKind,
            entries: &[BatchPutEntry],
        ) -> Result<Vec<StoreRecord>, String> {
            if self.fail_batch {
                Err("batch failure".into())
            } else {
                self.inner.put_batch(store, entries)
            }
        }
    }

    #[test]
    fn frankensqlite_new_control_plane_profile_failure() {
        let backend = FailingBackend {
            fail_control_plane_profile: true,
            ..Default::default()
        };
        let err = FrankensqliteStorageAdapter::new(backend).unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_new_schema_version_failure() {
        let backend = FailingBackend {
            fail_schema_version: true,
            ..Default::default()
        };
        let err = FrankensqliteStorageAdapter::new(backend).unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_crud_operations() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let context = ctx();

        let record = adapter
            .put(
                StoreKind::ReplayIndex,
                "k1".into(),
                vec![1, 2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        assert_eq!(record.key, "k1");
        assert_eq!(record.value, vec![1, 2]);

        let got = adapter
            .get(StoreKind::ReplayIndex, "k1", &context)
            .expect("serde serialization should succeed");
        assert!(got.is_some());
        assert_eq!(
            got.expect("serde serialization should succeed").value,
            vec![1, 2]
        );

        let deleted = adapter
            .delete(StoreKind::ReplayIndex, "k1", &context)
            .expect("serde serialization should succeed");
        assert!(deleted);

        let got = adapter
            .get(StoreKind::ReplayIndex, "k1", &context)
            .expect("serde serialization should succeed");
        assert!(got.is_none());
    }

    #[test]
    fn frankensqlite_query_limit_zero_errors() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let query = StoreQuery {
            limit: Some(0),
            ..Default::default()
        };
        let err = adapter
            .query(StoreKind::ReplayIndex, &query, &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidQuery { .. }));
    }

    #[test]
    fn frankensqlite_put_failure_emits_error_event() {
        let backend = FailingBackend {
            fail_put: true,
            ..Default::default()
        };
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let _ = adapter.put(
            StoreKind::ReplayIndex,
            "k".into(),
            vec![1],
            BTreeMap::new(),
            &ctx(),
        );
        let event = adapter
            .events()
            .last()
            .expect("serde serialization should succeed");
        assert_eq!(event.outcome, "error");
        assert!(event.error_code.is_some());
    }

    #[test]
    fn frankensqlite_get_failure() {
        let backend = FailingBackend {
            fail_get: true,
            ..Default::default()
        };
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let err = adapter
            .get(StoreKind::ReplayIndex, "k", &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_query_failure() {
        let backend = FailingBackend {
            fail_query: true,
            ..Default::default()
        };
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let err = adapter
            .query(StoreKind::ReplayIndex, &StoreQuery::default(), &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_delete_failure() {
        let backend = FailingBackend {
            fail_delete: true,
            ..Default::default()
        };
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let err = adapter
            .delete(StoreKind::ReplayIndex, "k", &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_batch_failure() {
        let backend = FailingBackend {
            fail_batch: true,
            ..Default::default()
        };
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let entries = vec![BatchPutEntry {
            key: "k".into(),
            value: vec![1],
            metadata: BTreeMap::new(),
        }];
        let err = adapter
            .put_batch(StoreKind::ReplayIndex, entries, &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_migrate_downgrade_rejected() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        adapter
            .migrate_to(STORAGE_SCHEMA_VERSION + 1)
            .expect("serde serialization should succeed");
        let err = adapter.migrate_to(STORAGE_SCHEMA_VERSION).unwrap_err();
        assert!(matches!(err, StorageError::MigrationFailed { .. }));
    }

    #[test]
    fn frankensqlite_migrate_skip_rejected() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let err = adapter.migrate_to(STORAGE_SCHEMA_VERSION + 5).unwrap_err();
        assert!(matches!(err, StorageError::MigrationFailed { .. }));
    }

    #[test]
    fn frankensqlite_migrate_backend_failure() {
        let backend = FailingBackend {
            fail_migrate: true,
            ..Default::default()
        };
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let err = adapter.migrate_to(STORAGE_SCHEMA_VERSION + 1).unwrap_err();
        assert!(matches!(err, StorageError::BackendUnavailable { .. }));
    }

    #[test]
    fn frankensqlite_ensure_schema_version() {
        let backend = MockFrankenSqlite::default();
        let adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        assert!(
            adapter
                .ensure_schema_version(STORAGE_SCHEMA_VERSION)
                .is_ok()
        );
        let err = adapter.ensure_schema_version(999).unwrap_err();
        assert!(matches!(err, StorageError::SchemaVersionMismatch { .. }));
    }

    #[test]
    fn frankensqlite_backend_name() {
        let backend = MockFrankenSqlite::default();
        let adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        assert_eq!(adapter.backend_name(), "frankensqlite");
    }

    #[test]
    fn frankensqlite_batch_put_success() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let entries = vec![
            BatchPutEntry {
                key: "a".into(),
                value: vec![1],
                metadata: BTreeMap::new(),
            },
            BatchPutEntry {
                key: "b".into(),
                value: vec![2],
                metadata: BTreeMap::new(),
            },
        ];
        let records = adapter
            .put_batch(StoreKind::ReplayIndex, entries, &ctx())
            .expect("serde serialization should succeed");
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn frankensqlite_invalid_key_on_put() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let err = adapter
            .put(
                StoreKind::ReplayIndex,
                "  ".into(),
                vec![1],
                BTreeMap::new(),
                &ctx(),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidKey { .. }));
    }

    #[test]
    fn frankensqlite_invalid_key_on_batch() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let entries = vec![
            BatchPutEntry {
                key: "ok".into(),
                value: vec![1],
                metadata: BTreeMap::new(),
            },
            BatchPutEntry {
                key: "".into(),
                value: vec![2],
                metadata: BTreeMap::new(),
            },
        ];
        let err = adapter
            .put_batch(StoreKind::ReplayIndex, entries, &ctx())
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidKey { .. }));
    }

    // ── Utility functions ────────────────────────────────────────────────

    #[test]
    fn digest_hex_deterministic() {
        let a = digest_hex(b"hello");
        let b = digest_hex(b"hello");
        assert_eq!(a, b);
        assert_ne!(a, digest_hex(b"world"));
    }

    #[test]
    fn fnv1a64_deterministic() {
        let a = fnv1a64(b"test");
        let b = fnv1a64(b"test");
        assert_eq!(a, b);
    }

    #[test]
    fn fnv1a64_empty_is_offset_basis() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    }

    #[test]
    fn canonicalize_records_sorts_by_key() {
        let r1 = StoreRecord {
            store: StoreKind::ReplayIndex,
            key: "z".into(),
            value: vec![1],
            metadata: BTreeMap::new(),
            revision: 1,
        };
        let r2 = StoreRecord {
            store: StoreKind::ReplayIndex,
            key: "a".into(),
            value: vec![2],
            metadata: BTreeMap::new(),
            revision: 2,
        };
        let sorted = canonicalize_records(vec![r1, r2], None);
        assert_eq!(sorted[0].key, "a");
        assert_eq!(sorted[1].key, "z");
    }

    #[test]
    fn canonicalize_records_with_limit() {
        let records: Vec<StoreRecord> = (0..5)
            .map(|i| StoreRecord {
                store: StoreKind::ReplayIndex,
                key: format!("k{i}"),
                value: vec![i as u8],
                metadata: BTreeMap::new(),
                revision: i as u64,
            })
            .collect();
        let truncated = canonicalize_records(records, Some(3));
        assert_eq!(truncated.len(), 3);
    }

    // ── Serde round-trips ────────────────────────────────────────────────

    #[test]
    fn store_record_serde_round_trip() {
        let record = StoreRecord {
            store: StoreKind::EvidenceIndex,
            key: "test".into(),
            value: vec![1, 2, 3],
            metadata: BTreeMap::new(),
            revision: 42,
        };
        let json = serde_json::to_string(&record).expect("serde serialization should succeed");
        let back: StoreRecord = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, record);
    }

    #[test]
    fn storage_event_serde_round_trip() {
        let event = StorageEvent {
            trace_id: "t".into(),
            decision_id: "d".into(),
            policy_id: "p".into(),
            component: "c".into(),
            event: "put".into(),
            outcome: "ok".into(),
            error_code: None,
        };
        let json = serde_json::to_string(&event).expect("serde serialization should succeed");
        let back: StorageEvent = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, event);
    }

    #[test]
    fn migration_receipt_serde_round_trip() {
        let receipt = MigrationReceipt {
            backend: "in_memory".into(),
            from_version: 1,
            to_version: 2,
            stores_touched: vec![StoreKind::ReplayIndex],
            records_touched: 10,
            state_hash_before: "aabb".into(),
            state_hash_after: "ccdd".into(),
        };
        let json = serde_json::to_string(&receipt).expect("serde serialization should succeed");
        let back: MigrationReceipt =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, receipt);
    }

    #[test]
    fn batch_put_entry_serde_round_trip() {
        let entry = BatchPutEntry {
            key: "k".into(),
            value: vec![1],
            metadata: BTreeMap::new(),
        };
        let json = serde_json::to_string(&entry).expect("serde serialization should succeed");
        let back: BatchPutEntry =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, entry);
    }

    #[test]
    fn store_query_default() {
        let q = StoreQuery::default();
        assert!(q.key_prefix.is_none());
        assert!(q.metadata_filters.is_empty());
        assert!(q.limit.is_none());
    }

    #[test]
    fn in_memory_events_record_success_and_failure() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        adapter
            .put(
                StoreKind::ReplayIndex,
                "valid".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        let _ = adapter.put(
            StoreKind::ReplayIndex,
            "".into(),
            vec![1],
            BTreeMap::new(),
            &context,
        );

        let events = adapter.events();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].outcome, "ok");
        assert_eq!(events[1].outcome, "error");
    }

    // -- Enrichment: PearlTower 2026-02-26 --

    #[test]
    fn store_query_default_has_no_filters() {
        let query = StoreQuery::default();
        assert!(query.key_prefix.is_none());
        assert!(query.metadata_filters.is_empty());
        assert!(query.limit.is_none());
    }

    #[test]
    fn store_query_serde_roundtrip_with_filters() {
        let mut filters = BTreeMap::new();
        filters.insert("env".to_string(), "prod".to_string());
        let query = StoreQuery {
            key_prefix: Some("replay/".to_string()),
            metadata_filters: filters,
            limit: Some(10),
        };
        let json = serde_json::to_string(&query).expect("serde serialization should succeed");
        let back: StoreQuery = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(query, back);
    }

    #[test]
    fn event_context_serde_roundtrip() {
        let context = ctx();
        let json = serde_json::to_string(&context).expect("serde serialization should succeed");
        let back: EventContext = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(context, back);
    }

    #[test]
    fn storage_error_serde_roundtrip_all_variants() {
        let errors = vec![
            StorageError::InvalidContext {
                field: "trace_id".to_string(),
            },
            StorageError::InvalidKey {
                key: "".to_string(),
            },
            StorageError::InvalidQuery {
                detail: "limit=0".to_string(),
            },
            StorageError::NotFound {
                store: StoreKind::ReplayIndex,
                key: "k".to_string(),
            },
            StorageError::SchemaVersionMismatch {
                expected: 1,
                actual: 2,
            },
            StorageError::MigrationFailed {
                from: 1,
                to: 2,
                reason: "err".to_string(),
            },
            StorageError::IntegrityViolation {
                store: StoreKind::PlasWitness,
                detail: "bad".to_string(),
            },
            StorageError::BackendUnavailable {
                backend: "test".to_string(),
                detail: "down".to_string(),
            },
            StorageError::WriteRejected {
                detail: "injection".to_string(),
            },
        ];
        for error in &errors {
            let json = serde_json::to_string(error).expect("serde serialization should succeed");
            let back: StorageError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(error, &back);
        }
    }

    #[test]
    fn in_memory_revision_increments_on_overwrite() {
        let context = ctx();
        let mut adapter = InMemoryStorageAdapter::new();
        let r1 = adapter
            .put(
                StoreKind::PolicyCache,
                "key-a".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        let r2 = adapter
            .put(
                StoreKind::PolicyCache,
                "key-a".into(),
                vec![2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        assert!(r2.revision > r1.revision);
        // Get should return latest value
        let got = adapter
            .get(StoreKind::PolicyCache, "key-a", &context)
            .expect("serde serialization should succeed")
            .expect("serde serialization should succeed");
        assert_eq!(got.value, vec![2]);
    }

    #[test]
    fn in_memory_query_both_prefix_and_metadata() {
        let context = ctx();
        let mut adapter = InMemoryStorageAdapter::new();
        let mut meta_a = BTreeMap::new();
        meta_a.insert("env".to_string(), "prod".to_string());
        let mut meta_b = BTreeMap::new();
        meta_b.insert("env".to_string(), "staging".to_string());
        adapter
            .put(
                StoreKind::EvidenceIndex,
                "replay/001".into(),
                vec![1],
                meta_a.clone(),
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::EvidenceIndex,
                "replay/002".into(),
                vec![2],
                meta_b,
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::EvidenceIndex,
                "bench/001".into(),
                vec![3],
                meta_a,
                &context,
            )
            .expect("serde serialization should succeed");
        // Prefix + metadata filter
        let mut filters = BTreeMap::new();
        filters.insert("env".to_string(), "prod".to_string());
        let query = StoreQuery {
            key_prefix: Some("replay/".to_string()),
            metadata_filters: filters,
            limit: None,
        };
        let results = adapter
            .query(StoreKind::EvidenceIndex, &query, &context)
            .expect("serde serialization should succeed");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].key, "replay/001");
    }

    #[test]
    fn in_memory_query_limit_one() {
        let context = ctx();
        let mut adapter = InMemoryStorageAdapter::new();
        for i in 0..5 {
            adapter
                .put(
                    StoreKind::ReplayIndex,
                    format!("key-{i}"),
                    vec![i as u8],
                    BTreeMap::new(),
                    &context,
                )
                .expect("serde serialization should succeed");
        }
        let query = StoreQuery {
            limit: Some(1),
            ..Default::default()
        };
        let results = adapter
            .query(StoreKind::ReplayIndex, &query, &context)
            .expect("serde serialization should succeed");
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn migration_receipt_serde_with_empty_stores() {
        let receipt = MigrationReceipt {
            backend: "in_memory".to_string(),
            from_version: 1,
            to_version: 2,
            stores_touched: Vec::new(),
            records_touched: 0,
            state_hash_before: "0000000000000000".to_string(),
            state_hash_after: "0000000000000000".to_string(),
        };
        let json = serde_json::to_string(&receipt).expect("serde serialization should succeed");
        let back: MigrationReceipt =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(receipt, back);
        assert!(back.stores_touched.is_empty());
    }

    #[test]
    fn storage_event_error_code_none_serde() {
        let event = StorageEvent {
            trace_id: "t".to_string(),
            decision_id: "d".to_string(),
            policy_id: "p".to_string(),
            component: "storage_adapter".to_string(),
            event: "put".to_string(),
            outcome: "ok".to_string(),
            error_code: None,
        };
        let json = serde_json::to_string(&event).expect("serde serialization should succeed");
        let back: StorageEvent = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert!(back.error_code.is_none());
    }

    #[test]
    fn in_memory_default_matches_new() {
        let a = InMemoryStorageAdapter::new();
        let b = InMemoryStorageAdapter::default();
        assert_eq!(a.current_schema_version(), b.current_schema_version());
        assert!(a.events().is_empty());
        assert!(b.events().is_empty());
    }

    #[test]
    fn store_kind_display_all_variants_unique() {
        let kinds = [
            StoreKind::ReplayIndex,
            StoreKind::EvidenceIndex,
            StoreKind::ShadowEvidenceJournal,
            StoreKind::BenchmarkLedger,
            StoreKind::PolicyCache,
            StoreKind::PlasWitness,
            StoreKind::ReplacementLineage,
            StoreKind::IfcProvenance,
            StoreKind::SpecializationIndex,
            StoreKind::FleetTrustState,
        ];
        let displays: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
        let mut deduped = displays.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(displays.len(), deduped.len());
    }

    // ── Enrichment batch 4: isolation, migrate same, batch, adapter serde ─

    #[test]
    fn storage_schema_version_constant_is_stable() {
        assert_eq!(STORAGE_SCHEMA_VERSION, 1);
    }

    #[test]
    fn store_kind_serde_round_trip_all_variants() {
        for kind in [
            StoreKind::ReplayIndex,
            StoreKind::EvidenceIndex,
            StoreKind::ShadowEvidenceJournal,
            StoreKind::BenchmarkLedger,
            StoreKind::PolicyCache,
            StoreKind::PlasWitness,
            StoreKind::ReplacementLineage,
            StoreKind::IfcProvenance,
            StoreKind::SpecializationIndex,
            StoreKind::FleetTrustState,
        ] {
            let json = serde_json::to_string(&kind).expect("serde serialization should succeed");
            let back: StoreKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(back, kind, "StoreKind::{kind:?}");
        }
    }

    #[test]
    fn store_kind_ord_is_deterministic() {
        let mut kinds = vec![
            StoreKind::SpecializationIndex,
            StoreKind::ReplayIndex,
            StoreKind::PlasWitness,
            StoreKind::BenchmarkLedger,
        ];
        let mut kinds2 = kinds.clone();
        kinds.sort();
        kinds2.sort();
        assert_eq!(kinds, kinds2);
    }

    #[test]
    fn in_memory_migrate_same_version_is_noop() {
        let mut adapter = InMemoryStorageAdapter::new();
        let receipt = adapter
            .migrate_to(STORAGE_SCHEMA_VERSION)
            .expect("serde serialization should succeed");
        assert_eq!(receipt.from_version, STORAGE_SCHEMA_VERSION);
        assert_eq!(receipt.to_version, STORAGE_SCHEMA_VERSION);
    }

    #[test]
    fn different_stores_are_isolated() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        adapter
            .put(
                StoreKind::ReplayIndex,
                "shared-key".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::PolicyCache,
                "shared-key".into(),
                vec![2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        let r1 = adapter
            .get(StoreKind::ReplayIndex, "shared-key", &context)
            .expect("serde serialization should succeed")
            .expect("serde serialization should succeed");
        let r2 = adapter
            .get(StoreKind::PolicyCache, "shared-key", &context)
            .expect("serde serialization should succeed")
            .expect("serde serialization should succeed");
        assert_eq!(r1.value, vec![1]);
        assert_eq!(r2.value, vec![2]);
    }

    #[test]
    fn in_memory_batch_put_then_query() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        let entries = vec![
            BatchPutEntry {
                key: "batch/c".into(),
                value: vec![3],
                metadata: BTreeMap::new(),
            },
            BatchPutEntry {
                key: "batch/a".into(),
                value: vec![1],
                metadata: BTreeMap::new(),
            },
            BatchPutEntry {
                key: "batch/b".into(),
                value: vec![2],
                metadata: BTreeMap::new(),
            },
        ];
        adapter
            .put_batch(StoreKind::BenchmarkLedger, entries, &context)
            .expect("serde serialization should succeed");
        let rows = adapter
            .query(StoreKind::BenchmarkLedger, &StoreQuery::default(), &context)
            .expect("serde serialization should succeed");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].key, "batch/a");
        assert_eq!(rows[1].key, "batch/b");
        assert_eq!(rows[2].key, "batch/c");
    }

    #[test]
    fn in_memory_delete_then_query_empty() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        adapter
            .put(
                StoreKind::ReplayIndex,
                "only".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .delete(StoreKind::ReplayIndex, "only", &context)
            .expect("serde serialization should succeed");
        let rows = adapter
            .query(StoreKind::ReplayIndex, &StoreQuery::default(), &context)
            .expect("serde serialization should succeed");
        assert!(rows.is_empty());
    }

    #[test]
    fn canonicalize_records_empty() {
        let result = canonicalize_records(vec![], None);
        assert!(result.is_empty());
    }

    #[test]
    fn canonicalize_records_limit_exceeds_count() {
        let records = vec![StoreRecord {
            store: StoreKind::ReplayIndex,
            key: "k".into(),
            value: vec![],
            metadata: BTreeMap::new(),
            revision: 1,
        }];
        let result = canonicalize_records(records, Some(100));
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn storage_event_with_error_code_some() {
        let event = StorageEvent {
            trace_id: "t".into(),
            decision_id: "d".into(),
            policy_id: "p".into(),
            component: "storage_adapter".into(),
            event: "put".into(),
            outcome: "error".into(),
            error_code: Some("FE-STOR-0002".into()),
        };
        let json = serde_json::to_string(&event).expect("serde serialization should succeed");
        let back: StorageEvent = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back.error_code, Some("FE-STOR-0002".into()));
    }

    #[test]
    fn store_record_with_metadata() {
        let mut meta = BTreeMap::new();
        meta.insert("env".into(), "prod".into());
        meta.insert("lane".into(), "runtime".into());
        let record = StoreRecord {
            store: StoreKind::EvidenceIndex,
            key: "k".into(),
            value: vec![42],
            metadata: meta,
            revision: 1,
        };
        let json = serde_json::to_string(&record).expect("serde serialization should succeed");
        let back: StoreRecord = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back.metadata.len(), 2);
        assert_eq!(back.metadata.get("env"), Some(&"prod".to_string()));
    }

    #[test]
    fn frankensqlite_migrate_success_receipt() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        let receipt = adapter
            .migrate_to(STORAGE_SCHEMA_VERSION + 1)
            .expect("serde serialization should succeed");
        assert_eq!(receipt.backend, "frankensqlite");
        assert_eq!(receipt.from_version, STORAGE_SCHEMA_VERSION);
        assert_eq!(receipt.to_version, STORAGE_SCHEMA_VERSION + 1);
        assert_ne!(receipt.state_hash_before, receipt.state_hash_after);
    }

    #[test]
    fn frankensqlite_events_accessor() {
        let backend = MockFrankenSqlite::default();
        let mut adapter =
            FrankensqliteStorageAdapter::new(backend).expect("serde serialization should succeed");
        assert!(adapter.events().is_empty());
        adapter
            .put(
                StoreKind::ReplayIndex,
                "k".into(),
                vec![1],
                BTreeMap::new(),
                &ctx(),
            )
            .expect("serde serialization should succeed");
        assert_eq!(adapter.events().len(), 1);
        assert_eq!(adapter.events()[0].event, "put");
        assert_eq!(adapter.events()[0].outcome, "ok");
    }

    #[test]
    fn in_memory_adapter_serde_roundtrip() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        adapter
            .put(
                StoreKind::ReplayIndex,
                "k1".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        let json = serde_json::to_string(&adapter).expect("serde serialization should succeed");
        let back: InMemoryStorageAdapter =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(
            back.current_schema_version(),
            adapter.current_schema_version()
        );
    }

    // -- Enrichment: PearlTower 2026-03-02 --

    #[test]
    fn storage_error_display_exact_format_all_9() {
        assert_eq!(
            StorageError::InvalidContext {
                field: "trace_id".into()
            }
            .to_string(),
            "invalid context field: trace_id"
        );
        assert_eq!(
            StorageError::InvalidKey { key: "bad".into() }.to_string(),
            "invalid key: `bad`"
        );
        assert_eq!(
            StorageError::InvalidQuery {
                detail: "limit=0".into()
            }
            .to_string(),
            "invalid query: limit=0"
        );
        assert_eq!(
            StorageError::NotFound {
                store: StoreKind::PolicyCache,
                key: "missing".into()
            }
            .to_string(),
            "record not found: policy_cache/missing"
        );
        assert_eq!(
            StorageError::SchemaVersionMismatch {
                expected: 1,
                actual: 2
            }
            .to_string(),
            "schema version mismatch: expected 1, got 2"
        );
        assert_eq!(
            StorageError::MigrationFailed {
                from: 1,
                to: 2,
                reason: "oops".into()
            }
            .to_string(),
            "migration failed: 1 -> 2: oops"
        );
        assert_eq!(
            StorageError::IntegrityViolation {
                store: StoreKind::ReplayIndex,
                detail: "corrupt".into()
            }
            .to_string(),
            "integrity violation in replay_index: corrupt"
        );
        assert_eq!(
            StorageError::BackendUnavailable {
                backend: "sqlite".into(),
                detail: "down".into()
            }
            .to_string(),
            "backend unavailable (sqlite): down"
        );
        assert_eq!(
            StorageError::WriteRejected {
                detail: "full".into()
            }
            .to_string(),
            "write rejected: full"
        );
    }

    #[test]
    fn event_context_new_whitespace_only_trace_id_fails() {
        let err = EventContext::new("   ", "d", "p").unwrap_err();
        assert_eq!(err.code(), "FE-STOR-0001");
    }

    #[test]
    fn event_context_new_whitespace_only_decision_id_fails() {
        let err = EventContext::new("t", " \t ", "p").unwrap_err();
        assert_eq!(err.code(), "FE-STOR-0001");
    }

    #[test]
    fn event_context_new_whitespace_only_policy_id_fails() {
        let err = EventContext::new("t", "d", "  ").unwrap_err();
        assert_eq!(err.code(), "FE-STOR-0001");
    }

    #[test]
    fn digest_hex_is_16_char_lowercase_hex() {
        let h = digest_hex(b"deterministic");
        assert_eq!(h.len(), 16);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(h, h.to_lowercase());
    }

    #[test]
    fn canonicalize_records_tiebreaks_by_revision() {
        let r1 = StoreRecord {
            store: StoreKind::ReplayIndex,
            key: "same".into(),
            value: vec![2],
            metadata: BTreeMap::new(),
            revision: 5,
        };
        let r2 = StoreRecord {
            store: StoreKind::ReplayIndex,
            key: "same".into(),
            value: vec![2],
            metadata: BTreeMap::new(),
            revision: 1,
        };
        let sorted = canonicalize_records(vec![r1, r2], None);
        assert_eq!(sorted[0].revision, 1);
        assert_eq!(sorted[1].revision, 5);
    }

    #[test]
    fn in_memory_get_empty_key_returns_invalid_key() {
        let mut adapter = InMemoryStorageAdapter::new();
        let err = adapter.get(StoreKind::ReplayIndex, "", &ctx()).unwrap_err();
        assert_eq!(err.code(), "FE-STOR-0002");
    }

    #[test]
    fn in_memory_delete_empty_key_returns_invalid_key() {
        let mut adapter = InMemoryStorageAdapter::new();
        let err = adapter
            .delete(StoreKind::ReplayIndex, "", &ctx())
            .unwrap_err();
        assert_eq!(err.code(), "FE-STOR-0002");
    }

    #[test]
    fn in_memory_batch_put_empty_entries_succeeds() {
        let mut adapter = InMemoryStorageAdapter::new();
        let results = adapter
            .put_batch(StoreKind::ReplayIndex, vec![], &ctx())
            .expect("serde serialization should succeed");
        assert!(results.is_empty());
    }

    #[test]
    fn storage_error_source_returns_none() {
        use std::error::Error;
        let err = StorageError::NotFound {
            store: StoreKind::ReplayIndex,
            key: "k".into(),
        };
        assert!(err.source().is_none());
    }

    #[test]
    fn in_memory_migration_receipt_stores_touched_reflects_populated_stores() {
        let mut adapter = InMemoryStorageAdapter::new();
        let context = ctx();
        adapter
            .put(
                StoreKind::ReplayIndex,
                "k1".into(),
                vec![1],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        adapter
            .put(
                StoreKind::PolicyCache,
                "k2".into(),
                vec![2],
                BTreeMap::new(),
                &context,
            )
            .expect("serde serialization should succeed");
        let receipt = adapter
            .migrate_to(STORAGE_SCHEMA_VERSION + 1)
            .expect("serde serialization should succeed");
        assert!(receipt.stores_touched.contains(&StoreKind::ReplayIndex));
        assert!(receipt.stores_touched.contains(&StoreKind::PolicyCache));
        assert_eq!(receipt.records_touched, 2);
    }

    #[test]
    fn storage_error_code_all_unique() {
        let errors = vec![
            StorageError::InvalidContext {
                field: String::new(),
            },
            StorageError::InvalidKey { key: String::new() },
            StorageError::InvalidQuery {
                detail: String::new(),
            },
            StorageError::NotFound {
                store: StoreKind::ReplayIndex,
                key: String::new(),
            },
            StorageError::SchemaVersionMismatch {
                expected: 0,
                actual: 0,
            },
            StorageError::MigrationFailed {
                from: 0,
                to: 0,
                reason: String::new(),
            },
            StorageError::IntegrityViolation {
                store: StoreKind::ReplayIndex,
                detail: String::new(),
            },
            StorageError::BackendUnavailable {
                backend: String::new(),
                detail: String::new(),
            },
            StorageError::WriteRejected {
                detail: String::new(),
            },
        ];
        let codes: Vec<&str> = errors.iter().map(|e| e.code()).collect();
        let mut deduped = codes.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(codes.len(), deduped.len());
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn frankensqlite_adapter_new_creates_no_typed_session() {
        let backend = MockFrankenSqlite::default();
        let adapter = FrankensqliteStorageAdapter::new(backend).expect("should create adapter");
        assert!(!adapter.has_typed_session());
        assert!(adapter.typed_session().is_none());
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn frankensqlite_adapter_new_with_typed_session_enables_typed_operations() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new_with_typed_session(backend)
            .expect("should create adapter with typed session");
        assert!(adapter.has_typed_session());
        assert!(adapter.typed_session().is_some());
        assert!(adapter.typed_session_mut().is_some());
    }

    fn typed_replacement_metadata_for_id(typed_record_id: i64) -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                TYPED_RECORD_FORMAT_KEY.to_string(),
                TYPED_RECORD_FORMAT_VALUE.to_string(),
            ),
            (
                TYPED_MODEL_KEY.to_string(),
                "ReplacementLineageEntry".to_string(),
            ),
            (
                TYPED_STORE_KIND_KEY.to_string(),
                StoreKind::ReplacementLineage.as_str().to_string(),
            ),
            (TYPED_RECORD_ID_KEY.to_string(), typed_record_id.to_string()),
        ])
    }

    fn typed_replacement_metadata() -> BTreeMap<String, String> {
        typed_replacement_metadata_for_id(7)
    }

    fn typed_replacement_payload(sequence_id: i64) -> Vec<u8> {
        serde_json::to_vec(&ReplacementLineageEntry {
            sequence_id,
            slot_id: "slot-alpha".to_string(),
            operation_type: "promotion".to_string(),
            source_state: "candidate".to_string(),
            target_state: "active".to_string(),
            receipt_artifact_id: "receipt-7".to_string(),
            receipt_signature: "sig-7".to_string(),
            timestamp_ms: 1_700_000_000_007,
            metadata_json: r#"{"trace_id":"trace-replacement"}"#.to_string(),
        })
        .expect("typed replacement payload should serialize")
    }

    fn legacy_replacement_key() -> &'static str {
        "replacement_receipts/slot-a/00000000000000000001/receipt-a"
    }

    #[test]
    fn frankensqlite_typed_heavy_put_rejects_unmarked_generic_legacy_rows() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let err = adapter
            .put(
                StoreKind::ReplacementLineage,
                legacy_replacement_key().to_string(),
                vec![1],
                BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]),
                &ctx(),
            )
            .expect_err("unmarked legacy row should fail closed");
        assert!(matches!(err, StorageError::WriteRejected { .. }));
        assert!(err.to_string().contains("non-authoritative"));
    }

    #[test]
    fn frankensqlite_typed_heavy_put_allows_explicit_generic_compat_rows() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let mut metadata = BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]);
        mark_typed_heavy_generic_compat_metadata(&mut metadata);
        let stored = adapter
            .put(
                StoreKind::ReplacementLineage,
                legacy_replacement_key().to_string(),
                vec![1],
                metadata,
                &ctx(),
            )
            .expect("explicit compatibility row should be accepted");
        assert_eq!(stored.key, legacy_replacement_key());
    }

    #[test]
    fn frankensqlite_typed_heavy_delete_rejects_unmarked_legacy_rows() {
        let mut backend = MockFrankenSqlite::default();
        backend
            .put_record(
                StoreKind::ReplacementLineage,
                legacy_replacement_key(),
                &[1],
                &BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]),
            )
            .expect("seed unmarked legacy row");
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");

        let err = adapter
            .delete(
                StoreKind::ReplacementLineage,
                legacy_replacement_key(),
                &ctx(),
            )
            .expect_err("unmarked legacy delete should fail closed");
        assert!(matches!(err, StorageError::WriteRejected { .. }));

        let stored = adapter
            .get(
                StoreKind::ReplacementLineage,
                legacy_replacement_key(),
                &ctx(),
            )
            .expect("recognized compatibility get should still succeed")
            .expect("row should remain");
        assert_eq!(stored.value, vec![1]);
    }

    #[test]
    fn frankensqlite_typed_heavy_delete_allows_explicit_compat_rows() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let mut metadata = BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]);
        mark_typed_heavy_generic_compat_metadata(&mut metadata);
        adapter
            .put(
                StoreKind::ReplacementLineage,
                legacy_replacement_key().to_string(),
                vec![1],
                metadata,
                &ctx(),
            )
            .expect("explicit compatibility row should be accepted");

        let deleted = adapter
            .delete(
                StoreKind::ReplacementLineage,
                legacy_replacement_key(),
                &ctx(),
            )
            .expect("explicit compatibility delete should be accepted");
        assert!(deleted);
    }

    #[test]
    fn frankensqlite_typed_heavy_put_rejects_marker_on_unknown_prefix() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let mut metadata = BTreeMap::new();
        mark_typed_heavy_generic_compat_metadata(&mut metadata);
        let err = adapter
            .put(
                StoreKind::IfcProvenance,
                "mystery::record".to_string(),
                vec![1],
                metadata,
                &ctx(),
            )
            .expect_err("unknown generic prefix should still fail closed");
        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn frankensqlite_typed_heavy_put_allows_current_typed_envelopes() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let stored = adapter
            .put(
                StoreKind::ReplacementLineage,
                "typed/replacement_lineage/00000000000000000007".to_string(),
                typed_replacement_payload(7),
                typed_replacement_metadata(),
                &ctx(),
            )
            .expect("current typed envelope should be accepted");
        assert_eq!(stored.key, "typed/replacement_lineage/00000000000000000007");
    }

    #[test]
    fn frankensqlite_typed_heavy_put_rejects_cross_model_typed_envelopes() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let mut metadata = typed_replacement_metadata();
        metadata.insert(
            TYPED_MODEL_KEY.to_string(),
            "IfcProvenanceEntry".to_string(),
        );

        let err = adapter
            .put(
                StoreKind::ReplacementLineage,
                "typed/replacement_lineage/00000000000000000007".to_string(),
                typed_replacement_payload(7),
                metadata,
                &ctx(),
            )
            .expect_err("cross-model typed envelope should fail closed");

        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn frankensqlite_typed_heavy_put_rejects_typed_record_id_mismatch() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");

        let err = adapter
            .put(
                StoreKind::ReplacementLineage,
                "typed/replacement_lineage/00000000000000000008".to_string(),
                typed_replacement_payload(7),
                typed_replacement_metadata(),
                &ctx(),
            )
            .expect_err("typed metadata id must match the typed key id");

        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn frankensqlite_typed_heavy_put_rejects_payload_record_id_mismatch() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");

        let err = adapter
            .put(
                StoreKind::ReplacementLineage,
                "typed/replacement_lineage/00000000000000000007".to_string(),
                typed_replacement_payload(8),
                typed_replacement_metadata(),
                &ctx(),
            )
            .expect_err("typed payload id must match the typed key id");

        assert!(matches!(err, StorageError::WriteRejected { .. }));
    }

    #[test]
    fn frankensqlite_typed_heavy_get_rejects_unknown_keys() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let err = adapter
            .get(StoreKind::SpecializationIndex, "opaque-key", &ctx())
            .expect_err("unknown generic get should fail closed");
        assert!(matches!(err, StorageError::IntegrityViolation { .. }));
        assert!(err.to_string().contains("non-authoritative"));
    }

    #[test]
    fn frankensqlite_typed_heavy_query_requires_typed_or_compatibility_scope() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let err = adapter
            .query(StoreKind::IfcProvenance, &StoreQuery::default(), &ctx())
            .expect_err("unscoped typed-heavy query should fail closed");
        assert!(matches!(err, StorageError::IntegrityViolation { .. }));
        assert!(err.to_string().contains("backfill-planning marker"));
    }

    #[test]
    fn frankensqlite_typed_heavy_query_allows_recognized_compatibility_prefixes() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let mut metadata = BTreeMap::from([("receipt_id".to_string(), "abc".to_string())]);
        mark_typed_heavy_generic_compat_metadata(&mut metadata);
        adapter
            .put(
                StoreKind::SpecializationIndex,
                "benchmark:bm-1".to_string(),
                vec![3],
                metadata,
                &ctx(),
            )
            .expect("compatibility benchmark row should be accepted");
        let rows = adapter
            .query(
                StoreKind::SpecializationIndex,
                &StoreQuery {
                    key_prefix: Some("benchmark:".to_string()),
                    ..StoreQuery::default()
                },
                &ctx(),
            )
            .expect("recognized compatibility query should succeed");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "benchmark:bm-1");
    }

    #[test]
    fn in_memory_typed_heavy_put_rejects_unmarked_generic_legacy_rows() {
        let mut adapter = InMemoryStorageAdapter::new();
        let err = adapter
            .put(
                StoreKind::ReplacementLineage,
                legacy_replacement_key().to_string(),
                vec![1],
                BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]),
                &ctx(),
            )
            .expect_err("unmarked legacy row should fail closed");
        assert!(matches!(err, StorageError::WriteRejected { .. }));
        assert!(err.to_string().contains("non-authoritative"));
    }

    #[test]
    fn in_memory_typed_heavy_get_query_and_delete_reject_unrecognized_keys() {
        let mut adapter = InMemoryStorageAdapter::new();

        let get_err = adapter
            .get(StoreKind::SpecializationIndex, "opaque-key", &ctx())
            .expect_err("unknown generic get should fail closed");
        assert!(matches!(get_err, StorageError::IntegrityViolation { .. }));

        let query_err = adapter
            .query(StoreKind::IfcProvenance, &StoreQuery::default(), &ctx())
            .expect_err("unscoped typed-heavy query should fail closed");
        assert!(matches!(query_err, StorageError::IntegrityViolation { .. }));
        assert!(query_err.to_string().contains("backfill-planning marker"));

        let delete_err = adapter
            .delete(StoreKind::ReplacementLineage, "opaque-key", &ctx())
            .expect_err("unknown generic delete should fail closed");
        assert!(matches!(
            delete_err,
            StorageError::IntegrityViolation { .. }
        ));
    }

    #[test]
    fn in_memory_typed_heavy_delete_rejects_unmarked_legacy_rows() {
        let mut adapter = InMemoryStorageAdapter::new();
        adapter
            .stores
            .entry(StoreKind::ReplacementLineage)
            .or_default()
            .put(
                StoreKind::ReplacementLineage,
                legacy_replacement_key().to_string(),
                vec![1],
                BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]),
            );

        let err = adapter
            .delete(
                StoreKind::ReplacementLineage,
                legacy_replacement_key(),
                &ctx(),
            )
            .expect_err("unmarked legacy delete should fail closed");
        assert!(matches!(err, StorageError::WriteRejected { .. }));

        let stored = adapter
            .get(
                StoreKind::ReplacementLineage,
                legacy_replacement_key(),
                &ctx(),
            )
            .expect("recognized compatibility get should still succeed")
            .expect("row should remain");
        assert_eq!(stored.value, vec![1]);
    }

    #[test]
    fn in_memory_typed_heavy_batch_put_is_atomic_when_policy_rejects_entry() {
        let mut adapter = InMemoryStorageAdapter::new();
        let mut metadata = BTreeMap::from([("slot_id".to_string(), "slot-a".to_string())]);
        mark_typed_heavy_generic_compat_metadata(&mut metadata);

        let err = adapter
            .put_batch(
                StoreKind::ReplacementLineage,
                vec![
                    BatchPutEntry {
                        key: legacy_replacement_key().to_string(),
                        value: vec![1],
                        metadata,
                    },
                    BatchPutEntry {
                        key: "opaque-key".to_string(),
                        value: vec![2],
                        metadata: BTreeMap::new(),
                    },
                ],
                &ctx(),
            )
            .expect_err("batch with an unmarked generic row should fail closed");
        assert!(matches!(err, StorageError::WriteRejected { .. }));

        let rows = adapter
            .query(
                StoreKind::ReplacementLineage,
                &StoreQuery {
                    key_prefix: Some("replacement_receipts/".to_string()),
                    ..StoreQuery::default()
                },
                &ctx(),
            )
            .expect("recognized compatibility query should succeed");
        assert!(rows.is_empty());
    }

    #[cfg(feature = "sibling-persistence")]
    fn fleet_trust_state_entry(generation: u64, authority_epoch: u64) -> FleetTrustStateEntry {
        FleetTrustStateEntry {
            state_id: crate::typed_persistence_models::FLEET_TRUST_STATE_RECORD_ID,
            schema_version: crate::typed_persistence_models::FLEET_TRUST_STATE_SCHEMA_VERSION
                .to_string(),
            fleet_authority_id: "a5".repeat(32),
            generation_decimal: format!("{generation:020}"),
            authority_epoch_decimal: format!("{authority_epoch:020}"),
            snapshot_hash: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
                .to_string(),
            prior_snapshot_hash: if generation <= 1 {
                "0000000000000000000000000000000000000000000000000000000000000000".to_string()
            } else {
                "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a".to_string()
            },
            authority_head_hash: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            anchor_advance_permit_hex: "a1b2c3d4".to_string(),
            snapshot_json: "{}".to_string(),
        }
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn fleet_trust_state_rejects_generic_put_batch_and_delete() {
        let mut adapter = InMemoryStorageAdapter::new();
        let entry = fleet_trust_state_entry(1, 1);
        let authorization = FleetTrustStateCasAuthorization::new(None, entry.snapshot_hash.clone());
        let encoded = entry
            .to_batch_put_entry()
            .expect("valid fleet trust state should encode");

        let put_error = adapter
            .put(
                StoreKind::FleetTrustState,
                encoded.key.clone(),
                encoded.value.clone(),
                encoded.metadata.clone(),
                &ctx(),
            )
            .expect_err("generic put must not bypass fleet authority CAS");
        assert!(matches!(put_error, StorageError::WriteRejected { .. }));
        assert!(
            put_error
                .to_string()
                .contains("specialized fleet trust-state")
        );

        let batch_error = adapter
            .put_batch(StoreKind::FleetTrustState, vec![encoded.clone()], &ctx())
            .expect_err("generic batch must not bypass fleet authority CAS");
        assert!(matches!(batch_error, StorageError::WriteRejected { .. }));

        let generic_cas_error = adapter
            .compare_and_swap(
                StoreKind::FleetTrustState,
                encoded.key.clone(),
                None,
                encoded.value.clone(),
                encoded.metadata.clone(),
                &ctx(),
            )
            .expect_err("generic CAS must not bypass the opaque authorization");
        assert!(matches!(
            generic_cas_error,
            StorageError::WriteRejected { .. }
        ));

        let noncanonical_key_error = adapter
            .compare_and_swap_fleet_trust_state(
                &authorization,
                "typed/fleet_trust_state/+1".to_string(),
                None,
                encoded.value.clone(),
                encoded.metadata.clone(),
                &ctx(),
            )
            .expect_err("alternate singleton key spelling must fail closed");
        assert!(matches!(
            noncanonical_key_error,
            StorageError::WriteRejected { .. }
        ));
        assert!(
            noncanonical_key_error
                .to_string()
                .contains("canonical typed encoding")
        );

        let applied = match adapter
            .compare_and_swap_fleet_trust_state(
                &authorization,
                encoded.key.clone(),
                None,
                encoded.value,
                encoded.metadata,
                &ctx(),
            )
            .expect("fleet CAS should be available")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("initial fleet CAS must apply"),
        };
        let delete_error = adapter
            .delete(StoreKind::FleetTrustState, &applied.key, &ctx())
            .expect_err("fleet authority state must be append-only");
        assert!(matches!(delete_error, StorageError::WriteRejected { .. }));
        assert!(delete_error.to_string().contains("append-only"));
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn fleet_trust_state_compare_and_swap_rejects_stale_concurrent_writer() {
        let mut adapter = InMemoryStorageAdapter::new();
        let first_model = fleet_trust_state_entry(1, 10);
        let first_authorization =
            FleetTrustStateCasAuthorization::new(None, first_model.snapshot_hash.clone());
        let first = first_model
            .to_batch_put_entry()
            .expect("first fleet state should encode");
        let first_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &first_authorization,
                first.key.clone(),
                None,
                first.value,
                first.metadata,
                &ctx(),
            )
            .expect("initial fleet CAS should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("initial fleet CAS must apply"),
        };

        let second_model = fleet_trust_state_entry(2, 11);
        let second_authorization = FleetTrustStateCasAuthorization::new(
            Some(first_model.snapshot_hash.clone()),
            second_model.snapshot_hash.clone(),
        );
        let second = second_model
            .to_batch_put_entry()
            .expect("second fleet state should encode");
        let second_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &second_authorization,
                second.key.clone(),
                Some(first_record.revision),
                second.value,
                second.metadata,
                &ctx(),
            )
            .expect("winning rotation CAS should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("fresh fleet CAS must apply"),
        };

        let stale_model = fleet_trust_state_entry(3, 12);
        let stale_authorization = FleetTrustStateCasAuthorization::new(
            Some(first_model.snapshot_hash),
            stale_model.snapshot_hash.clone(),
        );
        let stale = stale_model
            .to_batch_put_entry()
            .expect("stale fleet state should encode");
        let conflict = adapter
            .compare_and_swap_fleet_trust_state(
                &stale_authorization,
                stale.key,
                Some(first_record.revision),
                stale.value,
                stale.metadata,
                &ctx(),
            )
            .expect("stale fleet CAS should return a conflict");
        assert_eq!(
            conflict,
            CompareAndSwapOutcome::Conflict {
                current: Some(second_record.clone())
            }
        );
        let stored = adapter
            .get(StoreKind::FleetTrustState, &second_record.key, &ctx())
            .expect("fleet state read should succeed")
            .expect("winning fleet state should remain");
        assert_eq!(stored, second_record);
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn fleet_trust_state_failed_compare_and_swap_leaves_prior_state_intact() {
        let mut adapter = InMemoryStorageAdapter::new();
        let initial_model = fleet_trust_state_entry(1, 10);
        let initial_authorization =
            FleetTrustStateCasAuthorization::new(None, initial_model.snapshot_hash.clone());
        let initial = initial_model
            .to_batch_put_entry()
            .expect("initial fleet state should encode");
        let initial_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &initial_authorization,
                initial.key.clone(),
                None,
                initial.value,
                initial.metadata,
                &ctx(),
            )
            .expect("initial fleet CAS should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("initial fleet CAS must apply"),
        };

        adapter = adapter.with_fail_writes(true);
        let next_model = fleet_trust_state_entry(2, 11);
        let next_authorization = FleetTrustStateCasAuthorization::new(
            Some(initial_model.snapshot_hash),
            next_model.snapshot_hash.clone(),
        );
        let next = next_model
            .to_batch_put_entry()
            .expect("next fleet state should encode");
        let error = adapter
            .compare_and_swap_fleet_trust_state(
                &next_authorization,
                next.key,
                Some(initial_record.revision),
                next.value,
                next.metadata,
                &ctx(),
            )
            .expect_err("injected durability failure must fail closed");
        assert!(matches!(error, StorageError::WriteRejected { .. }));

        adapter = adapter.with_fail_writes(false);
        let stored = adapter
            .get(StoreKind::FleetTrustState, &initial_record.key, &ctx())
            .expect("fleet state read should succeed")
            .expect("prior fleet state should remain");
        assert_eq!(stored, initial_record);
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn fleet_trust_state_revision_overflow_and_misbound_authorization_fail_closed() {
        let mut adapter = InMemoryStorageAdapter::new();
        let initial_model = fleet_trust_state_entry(1, 10);
        let initial = initial_model
            .to_batch_put_entry()
            .expect("initial fleet state should encode");
        let initial_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(None, initial_model.snapshot_hash.clone()),
                initial.key.clone(),
                None,
                initial.value,
                initial.metadata,
                &ctx(),
            )
            .expect("initial fleet CAS should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("initial fleet CAS must apply"),
        };

        let next_model = fleet_trust_state_entry(2, 11);
        let next = next_model
            .to_batch_put_entry()
            .expect("next fleet state should encode");

        let wrong_prior_hash = "33".repeat(32);
        let mut wrong_prior_model = fleet_trust_state_entry(2, 11);
        wrong_prior_model.prior_snapshot_hash = wrong_prior_hash.clone();
        let wrong_prior = wrong_prior_model
            .to_batch_put_entry()
            .expect("wrong-prior candidate should still be a valid typed envelope");
        let hash_conflict = adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(
                    Some(wrong_prior_hash),
                    wrong_prior_model.snapshot_hash,
                ),
                wrong_prior.key,
                Some(initial_record.revision),
                wrong_prior.value,
                wrong_prior.metadata,
                &ctx(),
            )
            .expect("hash-mismatched CAS should return a conflict");
        assert_eq!(
            hash_conflict,
            CompareAndSwapOutcome::Conflict {
                current: Some(initial_record.clone())
            }
        );

        let misbound_error = adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(
                    Some(initial_model.snapshot_hash.clone()),
                    "22".repeat(32),
                ),
                next.key.clone(),
                Some(initial_record.revision),
                next.value.clone(),
                next.metadata.clone(),
                &ctx(),
            )
            .expect_err("authorization for another candidate must fail closed");
        assert!(matches!(misbound_error, StorageError::WriteRejected { .. }));

        adapter
            .stores
            .get_mut(&StoreKind::FleetTrustState)
            .expect("fleet store exists")
            .next_revision = u64::MAX;
        let overflow_error = adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(
                    Some(initial_model.snapshot_hash),
                    next_model.snapshot_hash,
                ),
                next.key,
                Some(initial_record.revision),
                next.value,
                next.metadata,
                &ctx(),
            )
            .expect_err("revision exhaustion must not reuse u64::MAX");
        assert!(matches!(overflow_error, StorageError::WriteRejected { .. }));
        assert!(overflow_error.to_string().contains("revision space"));
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_frankensqlite_fleet_backend_bootstraps_and_advances_exact_revision() {
        let mut adapter =
            FleetTrustStateFrankensqliteStorageAdapter::open_fleet_trust_state_memory()
                .expect("real FrankenSQLite fleet adapter should initialize");
        assert!(!adapter.has_typed_session());

        let initial_model = fleet_trust_state_entry(1, 10);
        let initial = initial_model
            .to_batch_put_entry()
            .expect("initial fleet state should encode");
        let initial_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(None, initial_model.snapshot_hash.clone()),
                initial.key.clone(),
                None,
                initial.value.clone(),
                initial.metadata.clone(),
                &ctx(),
            )
            .expect("single-statement bootstrap should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("empty real database must bootstrap"),
        };
        assert_eq!(initial_record.revision, 1);
        assert_eq!(initial_record.value, initial.value);
        assert_eq!(initial_record.metadata, initial.metadata);

        let generic_error = adapter
            .put(
                StoreKind::FleetTrustState,
                initial.key.clone(),
                initial.value,
                initial.metadata,
                &ctx(),
            )
            .expect_err("real authority backend must reject generic mutation");
        assert!(matches!(generic_error, StorageError::WriteRejected { .. }));

        let next_model = fleet_trust_state_entry(2, 11);
        let next = next_model
            .to_batch_put_entry()
            .expect("next fleet state should encode");
        let next_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(
                    Some(initial_model.snapshot_hash),
                    next_model.snapshot_hash,
                ),
                next.key.clone(),
                Some(initial_record.revision),
                next.value,
                next.metadata,
                &ctx(),
            )
            .expect("single-statement revision-plus-hash update should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("fresh real CAS must apply"),
        };
        assert_eq!(next_record.revision, 2);
        let stored = adapter
            .get(StoreKind::FleetTrustState, &next.key, &ctx())
            .expect("real fleet read should execute")
            .expect("advanced fleet row should exist");
        assert_eq!(stored, next_record);
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_frankensqlite_fleet_backend_hash_conflict_gap_and_exhaustion_fail_closed() {
        let mut adapter =
            FleetTrustStateFrankensqliteStorageAdapter::open_fleet_trust_state_memory()
                .expect("real FrankenSQLite fleet adapter should initialize");
        let initial_model = fleet_trust_state_entry(1, 10);
        let initial = initial_model
            .to_batch_put_entry()
            .expect("initial fleet state should encode");
        let initial_record = match adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(None, initial_model.snapshot_hash.clone()),
                initial.key,
                None,
                initial.value,
                initial.metadata,
                &ctx(),
            )
            .expect("bootstrap should execute")
        {
            CompareAndSwapOutcome::Applied(record) => record,
            CompareAndSwapOutcome::Conflict { .. } => panic!("empty real database must bootstrap"),
        };

        let wrong_hash = "33".repeat(32);
        let mut wrong_hash_model = fleet_trust_state_entry(2, 11);
        wrong_hash_model.prior_snapshot_hash = wrong_hash.clone();
        let wrong_hash_entry = wrong_hash_model
            .to_batch_put_entry()
            .expect("wrong-hash candidate is still structurally typed");
        let conflict = adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(
                    Some(wrong_hash),
                    wrong_hash_model.snapshot_hash,
                ),
                wrong_hash_entry.key,
                Some(initial_record.revision),
                wrong_hash_entry.value,
                wrong_hash_entry.metadata,
                &ctx(),
            )
            .expect("wrong-hash SQL predicate should report conflict");
        assert_eq!(
            conflict,
            CompareAndSwapOutcome::Conflict {
                current: Some(initial_record.clone())
            }
        );

        let gap_model = fleet_trust_state_entry(3, 12);
        let gap = gap_model
            .to_batch_put_entry()
            .expect("gap candidate should encode");
        let gap_error = adapter
            .compare_and_swap_fleet_trust_state(
                &FleetTrustStateCasAuthorization::new(
                    Some(initial_model.snapshot_hash.clone()),
                    gap_model.snapshot_hash,
                ),
                gap.key,
                Some(initial_record.revision),
                gap.value,
                gap.metadata,
                &ctx(),
            )
            .expect_err("generation/revision gaps must fail before SQL");
        assert!(matches!(gap_error, StorageError::BackendUnavailable { .. }));
        assert!(gap_error.to_string().contains("next storage revision 2"));

        let overflow_model = fleet_trust_state_entry(2, 11);
        let mut overflow_model = overflow_model
            .to_store_record(0)
            .expect("overflow candidate should encode");
        overflow_model
            .metadata
            .insert("generation_decimal".to_string(), format!("{:020}", 2));
        let overflow_error = adapter
            .backend
            .compare_and_swap_fleet_trust_state_record(
                &overflow_model.key,
                Some(u64::MAX),
                Some(&initial_model.snapshot_hash),
                &overflow_model.value,
                &overflow_model.metadata,
            )
            .expect_err("revision exhaustion must fail before SQL");
        assert!(overflow_error.contains("revision space is exhausted"));

        let stored = adapter
            .get(StoreKind::FleetTrustState, &initial_record.key, &ctx())
            .expect("real fleet read should execute")
            .expect("initial record must remain after rejected writes");
        assert_eq!(stored, initial_record);
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_fleet_backend_requires_the_isolated_database_basename() {
        let error =
            FleetTrustStateFrankensqliteBackend::open_file("/data/tmp/not-the-fleet-authority.db")
                .expect_err("alternate database basename must fail before opening a file");
        assert!(
            error
                .to_string()
                .contains(FLEET_TRUST_STATE_DATABASE_FILENAME)
        );
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_fleet_backend_rejects_a_shared_database_schema() {
        let backend = FleetTrustStateFrankensqliteBackend::open_memory()
            .expect("real in-memory FrankenSQLite backend should open");
        backend
            .connection
            .execute_raw("CREATE TABLE sqliteevil (id INTEGER PRIMARY KEY);")
            .expect("test should seed an unrelated table");
        let error = backend
            .initialize_authority_schema()
            .expect_err("fleet authority backend must reject a shared database");
        assert!(error.contains("unexpected schema objects before bootstrap"));
        assert!(error.contains("sqliteevil"));
        let fleet_tables = backend
            .connection
            .query_sync(
                "SELECT name FROM sqlite_schema WHERE type = 'table' AND name = 'fleet_trust_state';",
                &[],
            )
            .expect("schema remains inspectable after fail-closed preflight");
        assert!(
            fleet_tables.is_empty(),
            "rejected shared database must not be mutated by fleet schema bootstrap"
        );
    }

    /// sqlmodel's DDL for the authority table (quoted identifiers, line
    /// breaks) has the canonical tokens; a collation or a dropped column does
    /// not (bd-9vouw.3: the comparison collapsed whitespace only, so the
    /// generated table itself was refused as noncanonical).
    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn create_table_sql_tokens_ignore_quoting_and_layout_only() {
        let canonical = create_table_sql_tokens(FLEET_TRUST_STATE_CANONICAL_CREATE_SQL);
        let generated = fleet_trust_state_create_table_sql();
        assert!(generated.contains("\"fleet_trust_state\""));
        assert_eq!(create_table_sql_tokens(&generated), canonical);
        assert_eq!(create_table_sql_tokens(&format!("{generated};")), canonical);

        let collated = generated.replace(
            "\"generation_decimal\" TEXT NOT NULL",
            "\"generation_decimal\" TEXT COLLATE RTRIM NOT NULL",
        );
        assert_ne!(create_table_sql_tokens(&collated), canonical);
        let dropped = generated.replace("\"snapshot_json\" TEXT NOT NULL,", "");
        assert_ne!(create_table_sql_tokens(&dropped), canonical);
        assert_ne!(
            create_table_sql_tokens(&generated.replace("BIGINT", "INTEGER")),
            canonical
        );

        // FrankenSQLite stores the statement without its IF NOT EXISTS (as
        // SQLite does); the table is the same (gate58: all four real
        // fleet-backend tests failed on the stored form).
        let stored = generated.replacen("IF NOT EXISTS ", "", 1);
        assert_ne!(stored, generated);
        assert_eq!(create_table_sql_tokens(&stored), canonical);
        assert_ne!(
            create_table_sql_tokens(&stored.replace("BIGINT", "INTEGER")),
            canonical
        );
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_fleet_backend_rejects_noncanonical_table_shape_and_triggers() {
        let malformed = FleetTrustStateFrankensqliteBackend::open_memory()
            .expect("malformed-schema test backend should open");
        malformed
            .connection
            .execute_raw(
                "CREATE TABLE fleet_trust_state (\
                    state_id BIGINT NOT NULL, snapshot_json TEXT NOT NULL, \
                    PRIMARY KEY (state_id));",
            )
            .expect("test should seed a malformed authority table");
        let shape_error = malformed
            .initialize_authority_schema()
            .expect_err("malformed authority schema must fail closed");
        assert!(shape_error.contains("noncanonical CREATE TABLE SQL"));

        let triggered = FleetTrustStateFrankensqliteBackend::open_memory()
            .expect("trigger-schema test backend should open");
        triggered
            .connection
            .execute_raw(&fleet_trust_state_create_table_sql())
            .expect("test should seed the canonical authority table");
        triggered
            .connection
            .execute_raw(
                "CREATE TRIGGER fleet_trust_state_after_update \
                 AFTER UPDATE ON fleet_trust_state BEGIN SELECT 1; END;",
            )
            .expect("test should seed an unexpected authority trigger");
        let trigger_error = triggered
            .initialize_authority_schema()
            .expect_err("authority triggers must fail closed");
        assert!(trigger_error.contains("unexpected schema objects before bootstrap"));
        assert!(trigger_error.contains("fleet_trust_state_after_update"));

        let collated = FleetTrustStateFrankensqliteBackend::open_memory()
            .expect("collation-schema test backend should open");
        let collated_sql = fleet_trust_state_create_table_sql().replace(
            "\"generation_decimal\" TEXT NOT NULL",
            "\"generation_decimal\" TEXT COLLATE RTRIM NOT NULL",
        );
        collated
            .connection
            .execute_raw(&collated_sql)
            .expect("test should seed a text-collated authority table");
        let collation_error = collated
            .initialize_authority_schema()
            .expect_err("nonbinary authority collations must fail closed");
        assert!(collation_error.contains("noncanonical CREATE TABLE SQL"));
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_fleet_backend_rejects_multiple_rows_before_sqlmodel_deserialization() {
        let backend = FleetTrustStateFrankensqliteBackend::open_memory()
            .expect("cardinality test backend should open");
        backend
            .initialize_authority_schema()
            .expect("canonical authority schema should initialize");
        let first = fleet_trust_state_entry(1, 10);
        let mut second = fleet_trust_state_entry(2, 11);
        second.state_id = 2;
        backend
            .connection
            .execute_sync(
                "INSERT INTO fleet_trust_state \
                    (state_id, schema_version, fleet_authority_id, generation_decimal, authority_epoch_decimal, \
                     snapshot_hash, prior_snapshot_hash, authority_head_hash, \
                     anchor_advance_permit_hex, snapshot_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
                &FleetTrustStateFrankensqliteBackend::values_for_model(&first),
            )
            .expect("test should seed the canonical row");
        backend
            .connection
            .execute_sync(
                "INSERT INTO fleet_trust_state \
                    (state_id, schema_version, fleet_authority_id, generation_decimal, authority_epoch_decimal, \
                     snapshot_hash, prior_snapshot_hash, authority_head_hash, \
                     anchor_advance_permit_hex, snapshot_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
                &FleetTrustStateFrankensqliteBackend::values_for_model(&second),
            )
            .expect("test should seed a second physical row");
        let error = backend
            .load_current()
            .expect_err("multiple physical rows must fail before SQLModel deserialization");
        assert!(error.contains("at least 2 rows"));
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn real_fleet_backend_bounds_state_id_before_materialization() {
        let backend = FleetTrustStateFrankensqliteBackend::open_memory()
            .expect("state-id ingress test backend should open");
        backend
            .initialize_authority_schema()
            .expect("canonical authority schema should initialize");
        let model = fleet_trust_state_entry(1, 10);
        let mut values = FleetTrustStateFrankensqliteBackend::values_for_model(&model);
        values[0] = Value::Bytes(vec![0xA5; 1024 * 1024]);
        backend
            .connection
            .execute_sync(
                "INSERT INTO fleet_trust_state \
                    (state_id, schema_version, fleet_authority_id, generation_decimal, authority_epoch_decimal, \
                     snapshot_hash, prior_snapshot_hash, authority_head_hash, \
                     anchor_advance_permit_hex, snapshot_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
                &values,
            )
            .expect("non-STRICT test table should accept a hostile state-id type");

        let error = backend
            .load_current()
            .expect_err("oversized state_id must be refused by the metadata probe");
        assert!(error.contains("state_id_bytes must be exactly 1"));
        assert!(!error.contains("invalid fleet trust-state probe row"));
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn frankensqlite_backend_without_atomic_cas_fails_closed() {
        let backend = MockFrankenSqlite::default();
        let mut adapter = FrankensqliteStorageAdapter::new(backend).expect("adapter init");
        let model = fleet_trust_state_entry(1, 1);
        let authorization = FleetTrustStateCasAuthorization::new(None, model.snapshot_hash.clone());
        let entry = model
            .to_batch_put_entry()
            .expect("fleet state should encode");
        let error = adapter
            .compare_and_swap_fleet_trust_state(
                &authorization,
                entry.key,
                None,
                entry.value,
                entry.metadata,
                &ctx(),
            )
            .expect_err("backend without transactional CAS must fail closed");
        assert!(matches!(error, StorageError::BackendUnavailable { .. }));
        assert!(error.to_string().contains("revision-plus-snapshot"));
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn non_genesis_fleet_cas_rejects_missing_prior_snapshot_hash_even_with_zero_model_prior() {
        let mut model = fleet_trust_state_entry(2, 2);
        model.prior_snapshot_hash = GENESIS_FLEET_PRIOR_SNAPSHOT_HASH.to_string();
        let authorization = FleetTrustStateCasAuthorization::new(None, model.snapshot_hash.clone());
        let entry = model
            .to_batch_put_entry()
            .expect("fleet state should encode");
        let error = enforce_fleet_trust_state_cas_policy(
            &authorization,
            &entry.key,
            &entry.value,
            &entry.metadata,
        )
        .expect_err("non-genesis CAS without prior snapshot hash must fail closed");
        assert!(matches!(error, StorageError::WriteRejected { .. }));
        assert!(
            error
                .to_string()
                .contains("requires an explicit prior snapshot hash")
        );
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn durable_frankensqlite_storage_adapter_persists_across_reopen() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time after unix epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fe_storage_adapter_reopen_{}_{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create persistent test dir");
        let db_path = dir.join("state.db");
        let mut metadata = BTreeMap::new();
        metadata.insert("extension_id".to_string(), "ext-alpha".to_string());

        {
            let mut adapter =
                DurableFrankensqliteStorageAdapter::open_durable_file(&db_path).expect("open db");
            let first = adapter
                .put(
                    StoreKind::ReplayIndex,
                    "runs/trace-001".to_string(),
                    b"{\"value\":\"42\"}".to_vec(),
                    metadata.clone(),
                    &ctx(),
                )
                .expect("put first");
            assert_eq!(first.revision, 1);

            let cas_conflict = adapter
                .compare_and_swap(
                    StoreKind::ReplayIndex,
                    "runs/trace-001".to_string(),
                    None,
                    b"{}".to_vec(),
                    metadata.clone(),
                    &ctx(),
                )
                .expect("cas conflict");
            assert!(matches!(
                cas_conflict,
                CompareAndSwapOutcome::Conflict { .. }
            ));

            let cas_applied = adapter
                .compare_and_swap(
                    StoreKind::ReplayIndex,
                    "runs/trace-001".to_string(),
                    Some(1),
                    b"{\"value\":\"43\"}".to_vec(),
                    metadata.clone(),
                    &ctx(),
                )
                .expect("cas applied");
            assert!(
                matches!(cas_applied, CompareAndSwapOutcome::Applied(ref rec) if rec.revision == 2)
            );
        }

        let mut reopened =
            DurableFrankensqliteStorageAdapter::open_durable_file(&db_path).expect("reopen db");
        let loaded = reopened
            .get(StoreKind::ReplayIndex, "runs/trace-001", &ctx())
            .expect("get after reopen")
            .expect("record must survive reopen");
        assert_eq!(loaded.revision, 2);
        assert_eq!(loaded.value, b"{\"value\":\"43\"}".to_vec());
        assert_eq!(
            loaded.metadata.get("extension_id"),
            Some(&"ext-alpha".to_string())
        );
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn a_state_database_whose_creation_was_killed_opens_again() {
        let dir = tempfile::tempdir().expect("state directory");
        let path = dir.path().join("state.db");
        let own_file = dir.path().join("state.db-notes.txt");
        std::fs::write(&own_file, "kept").unwrap();
        // The state a kill leaves, and then the refusal it used to cause, which
        // also makes the driver record the empty file.
        std::fs::write(&path, "").unwrap();
        assert!(
            FrankenConnection::open_strict_durable_control_plane_file(path.to_str().unwrap())
                .is_err(),
            "the driver refuses an empty file"
        );

        let put = |adapter: &mut DurableFrankensqliteStorageAdapter| {
            adapter.put(
                StoreKind::PolicyCache,
                "key".to_string(),
                b"value".to_vec(),
                BTreeMap::new(),
                &ctx(),
            )
        };
        let mut adapter = DurableFrankensqliteStorageAdapter::open_durable_file(&path)
            .expect("an abandoned creation is replaced");
        assert_eq!(put(&mut adapter).unwrap().revision, 1);
        drop(adapter);
        let mut adapter = DurableFrankensqliteStorageAdapter::open_durable_file(&path)
            .expect("a finished database is kept");
        assert_eq!(put(&mut adapter).unwrap().revision, 2);
        assert_eq!(std::fs::read_to_string(own_file).unwrap(), "kept");
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn an_empty_state_database_beside_a_log_is_not_replaced() {
        let dir = tempfile::tempdir().expect("state directory");
        let path = dir.path().join("state.db");
        let log = dir.path().join("state.db-wal");
        std::fs::write(&path, "").unwrap();
        std::fs::write(&log, "records").unwrap();
        DurableFrankensqliteStorageAdapter::open_durable_file(&path)
            .expect_err("records in the log may be all that is left of the state");
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        assert_eq!(std::fs::read(&log).unwrap(), b"records");
    }

    /// Every run reads the shared state file, so users must wait for each other.
    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn many_users_of_one_state_database_all_succeed() {
        let dir = tempfile::tempdir().expect("state directory");
        let path = dir.path().join("state.db");
        std::thread::scope(|scope| {
            for user in 0..8 {
                let path = &path;
                scope.spawn(move || {
                    // Each run of `frankenctl` opens the file, writes and closes it.
                    for _ in 0..3 {
                        let mut adapter =
                            DurableFrankensqliteStorageAdapter::open_durable_file(path)
                                .expect("open");
                        adapter
                            .put(
                                StoreKind::PolicyCache,
                                format!("user-{user}"),
                                b"value".to_vec(),
                                BTreeMap::new(),
                                &ctx(),
                            )
                            .expect("write");
                    }
                });
            }
        });
        let mut adapter =
            DurableFrankensqliteStorageAdapter::open_durable_file(&path).expect("reopen");
        for user in 0..8 {
            let record = adapter
                .get(StoreKind::PolicyCache, &format!("user-{user}"), &ctx())
                .expect("read")
                .expect("no write is lost");
            assert_eq!(record.revision, 3);
        }
    }

    /// The driver itself gives up after five seconds, which a strict connection
    /// does not let anyone change; `STATE_DB_WAIT` promises ten.
    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn a_state_operation_waits_longer_than_the_driver_does() {
        const HELD: std::time::Duration = std::time::Duration::from_millis(5_500);
        let dir = tempfile::tempdir().expect("state directory");
        let path = dir.path().join("state.db");
        let waiting = DurableFrankensqliteBackend::open_file(&path).expect("open");
        let (hold, held) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let path = &path;
            scope.spawn(move || {
                DurableFrankensqliteBackend::open_file(path)
                    .expect("open beside it")
                    .transact(|_| {
                        hold.send(()).expect("the other user is there");
                        std::thread::sleep(HELD);
                        Ok(())
                    })
                    .expect("hold the database");
            });
            held.recv().expect("the database is held");
            let started = std::time::Instant::now();
            waiting
                .transact(|_| Ok(()))
                .expect("wait for the other user");
            assert!(
                started.elapsed() > std::time::Duration::from_secs(5),
                "the wait was longer than the driver's own"
            );
        });
    }

    #[test]
    fn content_hash_encoding_failure_fails_closed_without_synthetic_fallback_g2vrp_22() {
        struct UnencodableState;
        impl Serialize for UnencodableState {
            fn serialize<S>(&self, _serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                Err(serde::ser::Error::custom(
                    "injected content-hash serialization failure",
                ))
            }
        }

        let err = encode_migration_state_hash(&UnencodableState, 1, 2)
            .expect_err("content-hash encoding failure must fail closed");
        assert_eq!(err.code(), "FE-STOR-0006");
        assert!(
            matches!(
                err,
                StorageError::MigrationFailed {
                    from: 1,
                    to: 2,
                    ref reason
                } if reason.contains("content-hash encoding failed")
            ),
            "unexpected error: {err:?}"
        );

        let mut non_string_key_map = BTreeMap::new();
        non_string_key_map.insert((1u32, 2u32), 99u32);
        let map_err = encode_migration_state_hash(&non_string_key_map, 2, 3)
            .expect_err("non-string JSON map keys must fail closed");
        assert_eq!(map_err.code(), "FE-STOR-0006");

        let mut left = InMemoryStorageAdapter::new();
        let mut right = InMemoryStorageAdapter::new();
        left.put(
            StoreKind::ReplayIndex,
            "runs/alpha".to_string(),
            b"payload-a".to_vec(),
            BTreeMap::new(),
            &ctx(),
        )
        .expect("put left");
        right
            .put(
                StoreKind::ReplayIndex,
                "runs/alpha".to_string(),
                b"payload-b".to_vec(),
                BTreeMap::new(),
                &ctx(),
            )
            .expect("put right");
        let left_receipt = left.migrate_to(2).expect("migrate left");
        let right_receipt = right.migrate_to(2).expect("migrate right");
        assert_ne!(
            left_receipt.state_hash_before, right_receipt.state_hash_before,
            "distinct store contents with identical schema/store-count must never collide"
        );
    }
}
