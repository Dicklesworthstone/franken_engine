//! ES2020 object model with property descriptors, prototype chains, and Proxy.
//!
//! Implements the full ES2020 object model required by Section 10.2 item 10
//! ("no permanent subset scope").  Key features:
//!
//! - **Property descriptors**: data vs accessor, configurable/enumerable/writable
//! - **Prototype chains**: `[[Prototype]]` internal slot with chain traversal
//! - **Object operations**: freeze, seal, preventExtensions, keys, values, entries
//! - **Proxy**: all 13 trap handlers with full invariant checking per ES2020
//! - **Reflect**: mirrors of each Proxy trap as ordinary functions
//! - **Symbol keys**: property keys that are either strings or symbols
//!
//! `BTreeMap`/`BTreeSet` for deterministic lookup plus explicit property
//! insertion order where ECMAScript makes that order observable.
//! `#![forbid(unsafe_code)]` — no unsafe anywhere.
//!
//! Plan reference: Section 10.2 item 10, bd-1m9.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};

use crate::js_string::{ExactPropertyMap, JsString};

mod indexed_values;
use indexed_values::IndexedValues;

// ---------------------------------------------------------------------------
// OrderedStringMap — baseline string-key property carrier
// ---------------------------------------------------------------------------

/// A string-keyed map with deterministic ES own-property iteration order.
///
/// Dense numeric keys use direct indexed storage; sparse keys retain an
/// ordered dictionary. Observable iteration follows
/// ECMAScript `[[OwnPropertyKeys]]` string-key order: canonical array indices
/// (`0` through `4294967294`) numerically first, followed by all other strings
/// in property-creation order. Updating an existing key retains its position;
/// deleting and re-inserting a non-index key appends it.
///
/// The public compatibility APIs expose only well-formed keys. Lossless
/// crate-internal APIs include exact-only keys without changing the historical
/// allocation-free lookup path. Serde keeps the historical map shape while
/// every key is well formed; exact-only keys switch to an ordered pair
/// sequence. The dual-shape decoder therefore requires a self-describing
/// format, matching the JSON replay/checkpoint boundary used by this carrier.
#[derive(Debug, Clone)]
pub struct OrderedStringMap<V> {
    // Ordinary (non-index) well-formed keys. In Small mode (`<= 8` keys),
    // entries are stored directly in insertion order with no parallel key
    // vector. In Large mode, `LargeKeyedValues` owns the tombstoned
    // insertion-order vector alongside its hash buckets and sorted index.
    by_key: KeyedValues<V>,
    // Canonical array-index keys in numeric order. Dense prefixes use
    // vector offsets; gaps and interior deletion use the ordered dictionary.
    array_entries: IndexedValues<V>,
    // Allocated on first use: an ordinary object's properties have none.
    sidecars: Option<Box<Sidecars<V>>>,
}

/// The rarely used parts of an [`OrderedStringMap`], kept behind one pointer
/// so a map without them stays small.
#[derive(Debug, Clone)]
struct Sidecars<V> {
    // Exact-only data keys. Keeping ordinary strings in the historical map
    // preserves its allocation-free hot path; this sidecar's invariant is
    // that every key is non-well-formed.
    exact_only_by_key: ExactPropertyMap<V>,
    // Activated only while exact-only data exists. It merges well-formed and
    // exact-only ordinary data keys in creation order for lossless iteration
    // and the pair-sequence wire.
    exact_string_insertion_order: Option<Vec<JsString>>,
    // Optional mixed data/accessor chronology used by the core baseline
    // HeapObject. It lives inside this already-public field type so HeapObject
    // keeps its ADR-frozen public struct shape; OrderedStringMap's standalone
    // map-shaped serde intentionally ignores it.
    baseline_string_key_order: Option<Vec<JsString>>,
    // Exact-only accessor descriptors for the executable core baseline.
    // Well-formed accessors remain in HeapObject::accessors; this private
    // sidecar preserves the frozen public HeapObject field shape.
    baseline_exact_string_accessors: ExactPropertyMap<BaselineStringAccessor<V>>,
    // Typed Symbol-keyed data/accessor properties for the executable core
    // baseline. These remain private metadata for the same public-shape
    // reason as `baseline_string_key_order`; HeapObject's custom serde owns
    // their additive wire representation.
    baseline_symbol_properties: BTreeMap<SymbolId, BaselineSymbolProperty<V>>,
    baseline_symbol_key_order: Vec<SymbolId>,
    // Derived acceleration state for well-formed non-index strings. Neither
    // field contributes to observable equality or serde. The position index
    // is built only for larger carriers; tombstones appear only after delete.
    named_string_positions: Option<BTreeMap<String, usize>>,
    named_string_tombstones: NamedStringTombstones,
}

impl<V> Default for Sidecars<V> {
    fn default() -> Self {
        Self {
            exact_only_by_key: ExactPropertyMap::new(),
            exact_string_insertion_order: None,
            baseline_string_key_order: None,
            baseline_exact_string_accessors: ExactPropertyMap::new(),
            baseline_symbol_properties: BTreeMap::new(),
            baseline_symbol_key_order: Vec::new(),
            named_string_positions: None,
            named_string_tombstones: NamedStringTombstones::default(),
        }
    }
}

/// Deleted creation slots, with prefix counts for live collection cursors.
///
/// A tree of individual tombstones makes finding the nth live entry scan all
/// preceding deletions. Iterating a partly drained Map then takes quadratic
/// time. Bitmap membership is constant-time; a Fenwick tree over the bitmap
/// words supplies deleted-prefix counts and live-slot selection in logarithmic
/// time. Only words through the last deletion are allocated, so maps without
/// deletions retain their direct vector cursor and allocate no index here.
#[derive(Debug, Clone, Default)]
struct NamedStringTombstones {
    words: Vec<u64>,
    // One-based Fenwick nodes, stored at node - 1. Each node counts deleted
    // bits in its lowbit(node) bitmap words.
    counts: Vec<usize>,
    deleted: usize,
}

impl NamedStringTombstones {
    const WORD_BITS: usize = u64::BITS as usize;

    fn len(&self) -> usize {
        self.deleted
    }

    fn is_empty(&self) -> bool {
        self.deleted == 0
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    fn contains(&self, position: &usize) -> bool {
        self.words
            .get(position / Self::WORD_BITS)
            .is_some_and(|word| word & (1u64 << (position % Self::WORD_BITS)) != 0)
    }

    fn prefix_words(&self, end: usize) -> usize {
        let mut node = end.min(self.counts.len());
        let mut count = 0;
        while node != 0 {
            count += self.counts[node - 1];
            node &= node - 1;
        }
        count
    }

    fn insert(&mut self, position: usize) {
        let word_index = position / Self::WORD_BITS;
        while self.words.len() <= word_index {
            // Newly appended words contain no deletions, but a new Fenwick
            // parent must include the already populated words it covers.
            let node = self.words.len() + 1;
            let lowbit = node.isolate_lowest_one();
            let count = self.deleted - self.prefix_words(node - lowbit);
            self.words.push(0);
            self.counts.push(count);
        }
        let mask = 1u64 << (position % Self::WORD_BITS);
        if self.words[word_index] & mask != 0 {
            return;
        }
        self.words[word_index] |= mask;
        self.deleted += 1;
        let mut node = word_index + 1;
        while node <= self.counts.len() {
            self.counts[node - 1] += 1;
            node += node.isolate_lowest_one();
        }
    }

    /// Number of deleted physical slots strictly before `position`.
    fn deleted_before(&self, position: usize) -> usize {
        let word_index = position / Self::WORD_BITS;
        let bit = position % Self::WORD_BITS;
        let preceding = self.prefix_words(word_index);
        let within_word = self
            .words
            .get(word_index)
            .map_or(0, |word| (word & ((1u64 << bit) - 1)).count_ones() as usize);
        preceding + within_word
    }

    /// Physical slot of the `position`th live key. `slots` is the length of
    /// the creation-order vector, including its tombstoned slots.
    fn live_slot(&self, position: usize, slots: usize) -> Option<usize> {
        if position >= slots.checked_sub(self.deleted)? {
            return None;
        }
        if self.is_empty() {
            return Some(position);
        }

        let mut word_index = 0usize;
        let mut live_before = 0usize;
        let mut step = 1usize << self.words.len().ilog2();
        while step != 0 {
            let next = word_index + step;
            if next <= self.words.len() {
                let live = step * Self::WORD_BITS - self.counts[next - 1];
                if live_before + live <= position {
                    word_index = next;
                    live_before += live;
                }
            }
            step >>= 1;
        }

        // Every slot beyond the indexed prefix is live. In particular,
        // appending a key need not grow or update the tombstone index.
        let Some(word) = self.words.get(word_index) else {
            return Some(position + self.deleted);
        };
        let mut live_bits = !word;
        let mut ordinal = position - live_before;
        let mut bit = 0usize;
        for width in [32, 16, 8, 4, 2, 1] {
            let lower_count = (live_bits & ((1u64 << width) - 1)).count_ones() as usize;
            if ordinal >= lower_count {
                ordinal -= lower_count;
                live_bits >>= width;
                bit += width;
            }
        }
        Some(word_index * Self::WORD_BITS + bit)
    }
}

impl<V: PartialEq> Sidecars<V> {
    /// Equality of two maps' sidecars, an absent one reading as empty. The
    /// baseline string-key order is not compared, as before it moved here.
    fn equal(left: Option<&Self>, right: Option<&Self>) -> bool {
        match (left, right) {
            (None, None) => true,
            (Some(present), None) | (None, Some(present)) => {
                present.exact_only_by_key.is_empty()
                    && present.exact_string_insertion_order.is_none()
                    && present.baseline_exact_string_accessors.is_empty()
                    && present.baseline_symbol_properties.is_empty()
                    && present.baseline_symbol_key_order.is_empty()
            }
            (Some(left), Some(right)) => {
                left.exact_only_by_key == right.exact_only_by_key
                    && left.exact_string_insertion_order == right.exact_string_insertion_order
                    && left.baseline_exact_string_accessors == right.baseline_exact_string_accessors
                    && left.baseline_symbol_properties == right.baseline_symbol_properties
                    && left.baseline_symbol_key_order == right.baseline_symbol_key_order
            }
        }
    }
}

/// Descriptor carrier used by the executable baseline heaps while their
/// public `HeapObject` fields remain frozen to string-keyed maps.
///
/// This is public only so the `frankenengine-engine` mirror can reuse the
/// canonical ordered sidecar instead of defining a second Symbol-key store.
/// It is not part of the general-purpose `OrderedStringMap` compatibility
/// view or its standalone serde representation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum BaselineSymbolProperty<V> {
    Data(V),
    Accessor { get: Option<V>, set: Option<V> },
}

/// Private exact-only accessor descriptor used by the executable baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BaselineStringAccessor<V> {
    pub(crate) get: Option<V>,
    pub(crate) set: Option<V>,
}

/// Process-static `"length"` property key for zero-allocation array length
/// initialization in [`OrderedStringMap::insert_new_ordinary_static_unchecked`].
#[inline]
pub fn static_length_key() -> &'static String {
    static LENGTH_KEY: OnceLock<String> = OnceLock::new();
    LENGTH_KEY.get_or_init(|| "length".to_string())
}

/// Property key for [`KeyedValues::Small`] supporting owned `String` (e.g.
/// `JSON.parse`), IC-shared `Arc<String>` (literal/constructor property keys),
/// and process-static `&'static String` (e.g. `"length"` on arrays) with zero
/// size overhead (`size_of::<SmallKey>() == size_of::<String>()`).
#[derive(Debug, Clone)]
enum SmallKey {
    Owned(String),
    Shared(Arc<String>),
    Static(&'static String),
}

const _: () = assert!(std::mem::size_of::<SmallKey>() == std::mem::size_of::<String>());

impl SmallKey {
    #[inline(always)]
    fn as_string(&self) -> &String {
        match self {
            Self::Owned(s) => s,
            Self::Shared(s) => s,
            Self::Static(s) => s,
        }
    }

    #[inline(always)]
    fn as_str(&self) -> &str {
        self.as_string().as_str()
    }

    #[inline]
    fn into_string(self) -> String {
        match self {
            Self::Owned(s) => s,
            Self::Shared(s) => Arc::unwrap_or_clone(s),
            Self::Static(s) => s.clone(),
        }
    }
}

impl PartialEq for SmallKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for SmallKey {}

/// Storage for [`OrderedStringMap`]'s well-formed keys: a vector in insertion
/// order while it holds at most [`SMALL_KEYED_VALUES`] entries, and a
/// slot-indexed backing with a deterministic hash index beyond.
///
/// Most objects have a handful of properties. A B-tree allocates a full leaf
/// node (eleven key and eleven value slots) for its first entry, so a
/// two-property object paid for eleven. Both forms support O(1) direct-slot
/// indexing for hidden-class inline caches, and equality compares entries, not
/// the form.
#[derive(Debug, Clone)]
enum KeyedValues<V> {
    Small(Vec<(SmallKey, V)>),
    Large(Box<LargeKeyedValues<V>>),
}

const EMPTY_BUCKET: u32 = 0;
const TOMBSTONE_BUCKET: u32 = u32::MAX;
const MAX_INDEXABLE_SLOT: usize = (u32::MAX - 2) as usize;

#[inline]
fn hash_key(key: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in key.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash
}

#[derive(Debug, Clone)]
struct LargeKeyedValues<V> {
    /// Dense value slots indexed directly by physical slot (`Option<V>` uses
    /// `V`'s enum niche so `Option<Value>` stays 32 bytes = power-of-2 stride,
    /// keeping hot `get_slot`/`get_slot_mut` free of `imul $0x38` and cold key
    /// headers out of L1d cache).
    values: Vec<Option<V>>,
    /// Parallel key slots matching `values` (`keys[i].is_some() == values[i].is_some()`).
    keys: Vec<Option<String>>,
    /// Number of live (occupied) entries.
    live_len: usize,
    /// Historical creation slots for large maps; deleted slots are tombstoned
    /// in [`Sidecars::named_string_tombstones`] until amortized compaction.
    string_insertion_order: Vec<String>,
    /// Deterministic open-addressing slot table (`slot + 1`, `0` = empty,
    /// `u32::MAX` = tombstone). Keeps `get`, `get_mut`, `contains_key`,
    /// `slot_of`, `remove`, and in-place `insert` O(1) without maintaining
    /// a redundant `BTreeMap<String, usize>` on every insertion.
    buckets: Vec<u32>,
    // At most one outstanding bucket tombstone per removed physical slot.
    // Beyond MAX_INDEXABLE_SLOT the index and this count are both cleared.
    tombstones: u32,
    /// Appends, deletions and stable compaction keep live slots in creation
    /// order, even when the name and value vectors compact at different times.
    /// A positional restore can append a slot for an earlier name.
    slots_in_creation_order: bool,
}

impl<V> LargeKeyedValues<V> {
    fn with_capacity(capacity: usize) -> Self {
        let bucket_cap = capacity
            .saturating_mul(2)
            .saturating_add(1)
            .max(16)
            .checked_next_power_of_two()
            .unwrap_or(0);
        Self {
            values: Vec::with_capacity(capacity),
            keys: Vec::with_capacity(capacity),
            live_len: 0,
            string_insertion_order: Vec::with_capacity(capacity),
            buckets: if bucket_cap == 0 {
                Vec::new()
            } else {
                vec![EMPTY_BUCKET; bucket_cap]
            },
            tombstones: 0,
            slots_in_creation_order: true,
        }
    }

    fn from_small(small: Vec<(SmallKey, V)>) -> Self {
        let cap = small.len() + 1;
        let mut values = Vec::with_capacity(cap);
        let mut keys = Vec::with_capacity(cap);
        let mut string_insertion_order = Vec::with_capacity(cap);
        for (key, value) in small {
            let key = key.into_string();
            string_insertion_order.push(key.clone());
            keys.push(Some(key));
            values.push(Some(value));
        }
        let live_len = values.len();
        let mut large = Self {
            values,
            keys,
            live_len,
            string_insertion_order,
            buckets: Vec::new(),
            tombstones: 0,
            slots_in_creation_order: true,
        };
        large.rebuild_buckets();
        large
    }

    fn rebuild_buckets(&mut self) {
        self.tombstones = 0;
        if self.values.len().saturating_sub(1) > MAX_INDEXABLE_SLOT {
            self.buckets.clear();
            return;
        }
        let min_cap = self.live_len.saturating_mul(2).saturating_add(1).max(16);
        let cap = min_cap.next_power_of_two();
        self.buckets.clear();
        self.buckets.resize(cap, EMPTY_BUCKET);
        let mask = cap - 1;
        for (slot, key) in self.keys.iter().enumerate() {
            let Some(key) = key.as_deref() else {
                continue;
            };
            let mut idx = (hash_key(key) as usize) & mask;
            while self.buckets[idx] != EMPTY_BUCKET {
                idx = (idx + 1) & mask;
            }
            self.buckets[idx] = (slot as u32) + 1;
        }
    }

    #[inline]
    fn find_slot(&self, key: &str) -> Option<usize> {
        self.find_slot_with_hash(key, hash_key(key))
    }

    #[inline]
    fn find_slot_with_hash(&self, key: &str, hash: u64) -> Option<usize> {
        let len = self.buckets.len();
        if len == 0 {
            return self.keys.iter().enumerate().find_map(|(slot, candidate)| {
                candidate
                    .as_deref()
                    .filter(|candidate| *candidate == key)
                    .map(|_| slot)
            });
        }
        let mask = len - 1;
        let key_bytes = key.as_bytes();
        let key_len = key_bytes.len();
        let mut idx = (hash as usize) & mask;
        loop {
            let raw = self.buckets[idx];
            if raw == EMPTY_BUCKET {
                return None;
            }
            if raw != TOMBSTONE_BUCKET {
                let slot = (raw - 1) as usize;
                if let Some(Some(candidate)) = self.keys.get(slot)
                    && candidate.len() == key_len
                    && candidate.as_bytes() == key_bytes
                {
                    return Some(slot);
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    fn insert_bucket(&mut self, hash: u64, slot: usize) {
        if slot > MAX_INDEXABLE_SLOT {
            self.buckets.clear();
            self.tombstones = 0;
            return;
        }
        let used = self.live_len.saturating_add(self.tombstones as usize);
        if self.buckets.is_empty() || used.saturating_mul(2) >= self.buckets.len() {
            self.rebuild_buckets();
            return;
        }
        let mask = self.buckets.len() - 1;
        let mut idx = (hash as usize) & mask;
        loop {
            let raw = self.buckets[idx];
            if raw == EMPTY_BUCKET {
                self.buckets[idx] = (slot as u32) + 1;
                return;
            }
            if raw == TOMBSTONE_BUCKET {
                self.buckets[idx] = (slot as u32) + 1;
                self.tombstones = self.tombstones.saturating_sub(1);
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    fn tombstone_bucket(&mut self, key: &str, target_slot: usize) {
        let len = self.buckets.len();
        if len == 0 {
            return;
        }
        let mask = len - 1;
        let target_raw = (target_slot as u32).saturating_add(1);
        let mut idx = (hash_key(key) as usize) & mask;
        loop {
            let raw = self.buckets[idx];
            if raw == EMPTY_BUCKET {
                return;
            }
            if raw == target_raw {
                self.buckets[idx] = TOMBSTONE_BUCKET;
                self.tombstones += 1;
                if (self.tombstones as usize).saturating_mul(4) >= len {
                    self.rebuild_buckets();
                }
                return;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline]
    fn get(&self, key: &str) -> Option<&V> {
        let slot = self.find_slot(key)?;
        self.values.get(slot).and_then(Option::as_ref)
    }

    #[inline]
    fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        let slot = self.find_slot(key)?;
        self.values.get_mut(slot).and_then(Option::as_mut)
    }

    #[inline]
    fn contains_key(&self, key: &str) -> bool {
        self.find_slot(key).is_some()
    }

    #[inline]
    fn slot_of(&self, key: &str) -> Option<usize> {
        self.find_slot(key)
    }

    #[inline(always)]
    fn get_slot(&self, slot: usize) -> Option<&V> {
        self.values.get(slot).and_then(Option::as_ref)
    }

    #[inline(always)]
    fn get_slot_mut(&mut self, slot: usize) -> Option<&mut V> {
        self.values.get_mut(slot).and_then(Option::as_mut)
    }

    #[inline]
    fn key_at_slot(&self, slot: usize) -> Option<&str> {
        self.keys.get(slot).and_then(Option::as_deref)
    }

    fn sorted_entries(&self) -> Vec<(&String, &V)> {
        let mut entries = Vec::with_capacity(self.live_len);
        for (key, value) in self.keys.iter().zip(self.values.iter()) {
            if let (Some(key), Some(value)) = (key.as_ref(), value.as_ref()) {
                entries.push((key, value));
            }
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
        entries
    }

    fn sorted_slot_entries(&self) -> Vec<(&str, usize, &V)> {
        let mut entries = Vec::with_capacity(self.live_len);
        for (slot, (key, value)) in self.keys.iter().zip(self.values.iter()).enumerate() {
            if let (Some(key), Some(value)) = (key.as_deref(), value.as_ref()) {
                entries.push((key, slot, value));
            }
        }
        entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
        entries
    }

    fn insert_new_with_hash(&mut self, key: String, value: V, hash: u64) -> usize {
        let position = self.string_insertion_order.len();
        self.string_insertion_order.push(key.clone());
        let slot = self.values.len();
        self.keys.push(Some(key));
        self.values.push(Some(value));
        self.live_len += 1;
        self.insert_bucket(hash, slot);
        position
    }

    fn insert_new_at_order_position(&mut self, key: String, value: V, position: usize) -> usize {
        let position = position.min(self.string_insertion_order.len());
        self.slots_in_creation_order &= position == self.string_insertion_order.len();
        self.string_insertion_order.insert(position, key.clone());
        let hash = hash_key(&key);
        let slot = self.values.len();
        self.keys.push(Some(key));
        self.values.push(Some(value));
        self.live_len += 1;
        self.insert_bucket(hash, slot);
        position
    }

    fn remove(&mut self, key: &str) -> Option<V> {
        let slot = self.find_slot(key)?;
        self.keys[slot] = None;
        let removed = self.values.get_mut(slot)?.take();
        self.live_len = self.live_len.saturating_sub(1);
        if !self.maybe_compact() {
            self.tombstone_bucket(key, slot);
        }
        removed
    }

    fn retain(&mut self, mut keep: impl FnMut(&String, &mut V) -> bool) {
        for (key_slot, val_slot) in self.keys.iter_mut().zip(self.values.iter_mut()) {
            if let (Some(key), Some(value)) = (key_slot.as_ref(), val_slot.as_mut())
                && !keep(key, value)
            {
                *key_slot = None;
                *val_slot = None;
                self.live_len = self.live_len.saturating_sub(1);
            }
        }
        if !self.maybe_compact() {
            self.rebuild_buckets();
        }
    }

    fn maybe_compact(&mut self) -> bool {
        if self.values.len() < 64 || self.live_len.saturating_mul(2) >= self.values.len() {
            return false;
        }
        let mut compacted_keys = Vec::with_capacity(self.live_len);
        let mut compacted_values = Vec::with_capacity(self.live_len);
        for (key, value) in self.keys.drain(..).zip(self.values.drain(..)) {
            if let (Some(key), Some(value)) = (key, value) {
                compacted_keys.push(Some(key));
                compacted_values.push(Some(value));
            }
        }
        self.keys = compacted_keys;
        self.values = compacted_values;
        self.live_len = self.values.len();
        self.rebuild_buckets();
        true
    }
}

/// Precomputed insertion plan from a single lookup when inserting a new
/// key into [`KeyedValues`], avoiding a redundant second scan or hash.
enum KeyedInsertPlan {
    Small,
    Large(u64),
}

/// Most entries [`KeyedValues`] keeps in its inline insertion-ordered vector.
const SMALL_KEYED_VALUES: usize = 8;

impl<V> KeyedValues<V> {
    fn new() -> Self {
        Self::Small(Vec::new())
    }

    fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            Self::Small(Vec::new())
        } else if capacity <= SMALL_KEYED_VALUES {
            Self::Small(Vec::with_capacity(capacity))
        } else {
            Self::Large(Box::new(LargeKeyedValues::with_capacity(capacity)))
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Small(entries) => entries.len(),
            Self::Large(large) => large.live_len,
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn small_find(entries: &[(SmallKey, V)], key: &str) -> Option<usize> {
        let key_bytes = key.as_bytes();
        let key_len = key_bytes.len();
        for (index, (candidate, _)) in entries.iter().enumerate() {
            let cand = candidate.as_str();
            if cand.len() == key_len && cand.as_bytes() == key_bytes {
                return Some(index);
            }
        }
        None
    }

    #[inline]
    fn get(&self, key: &str) -> Option<&V> {
        match self {
            Self::Small(entries) => Self::small_find(entries, key).map(|index| &entries[index].1),
            Self::Large(large) => large.get(key),
        }
    }

    #[inline]
    fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        match self {
            Self::Small(entries) => {
                Self::small_find(entries, key).map(|index| &mut entries[index].1)
            }
            Self::Large(large) => large.get_mut(key),
        }
    }

    #[inline]
    fn slot_of(&self, key: &str) -> Option<usize> {
        match self {
            Self::Small(entries) => Self::small_find(entries, key),
            Self::Large(large) => large.slot_of(key),
        }
    }

    #[inline(always)]
    fn get_slot(&self, slot: usize) -> Option<&V> {
        match self {
            Self::Small(entries) => entries.get(slot).map(|(_, value)| value),
            Self::Large(large) => large.get_slot(slot),
        }
    }

    #[inline(always)]
    fn get_slot_mut(&mut self, slot: usize) -> Option<&mut V> {
        match self {
            Self::Small(entries) => entries.get_mut(slot).map(|(_, value)| value),
            Self::Large(large) => large.get_slot_mut(slot),
        }
    }

    #[inline]
    fn key_at_slot(&self, slot: usize) -> Option<&str> {
        match self {
            Self::Small(entries) => entries.get(slot).map(|(key, _)| key.as_str()),
            Self::Large(large) => large.key_at_slot(slot),
        }
    }

    #[inline]
    fn contains_key(&self, key: &str) -> bool {
        match self {
            Self::Small(entries) => Self::small_find(entries, key).is_some(),
            Self::Large(large) => large.contains_key(key),
        }
    }

    #[inline]
    fn try_replace_or_plan_insert(
        &mut self,
        key: &str,
        value: V,
    ) -> Result<V, (V, KeyedInsertPlan)> {
        match self {
            Self::Small(entries) => match Self::small_find(entries, key) {
                Some(index) => Ok(std::mem::replace(&mut entries[index].1, value)),
                None => Err((value, KeyedInsertPlan::Small)),
            },
            Self::Large(large) => {
                let hash = hash_key(key);
                if let Some(slot) = large.find_slot_with_hash(key, hash)
                    && let Some(existing) = large.values.get_mut(slot).and_then(Option::as_mut)
                {
                    return Ok(std::mem::replace(existing, value));
                }
                Err((value, KeyedInsertPlan::Large(hash)))
            }
        }
    }

    fn finish_insert_new(&mut self, key: String, value: V, plan: KeyedInsertPlan) -> usize {
        match plan {
            KeyedInsertPlan::Small => match self {
                Self::Small(entries) if entries.len() < SMALL_KEYED_VALUES => {
                    let position = entries.len();
                    entries.push((SmallKey::Owned(key), value));
                    position
                }
                Self::Small(entries) => {
                    let mut large = LargeKeyedValues::from_small(std::mem::take(entries));
                    let hash = hash_key(&key);
                    let position = large.insert_new_with_hash(key, value, hash);
                    *self = Self::Large(Box::new(large));
                    position
                }
                Self::Large(large) => {
                    let hash = hash_key(&key);
                    large.insert_new_with_hash(key, value, hash)
                }
            },
            KeyedInsertPlan::Large(hash) => match self {
                Self::Large(large) => large.insert_new_with_hash(key, value, hash),
                Self::Small(entries) => {
                    let mut large = LargeKeyedValues::from_small(std::mem::take(entries));
                    let position = large.insert_new_with_hash(key, value, hash);
                    *self = Self::Large(Box::new(large));
                    position
                }
            },
        }
    }

    fn insert_new_at_order_position(&mut self, key: String, value: V, position: usize) -> usize {
        match self {
            Self::Small(entries) if entries.len() < SMALL_KEYED_VALUES => {
                let position = position.min(entries.len());
                entries.insert(position, (SmallKey::Owned(key), value));
                position
            }
            Self::Small(entries) => {
                let mut large = LargeKeyedValues::from_small(std::mem::take(entries));
                let position = large.insert_new_at_order_position(key, value, position);
                *self = Self::Large(Box::new(large));
                position
            }
            Self::Large(large) => large.insert_new_at_order_position(key, value, position),
        }
    }

    fn remove(&mut self, key: &str) -> Option<V> {
        match self {
            Self::Small(entries) => {
                Self::small_find(entries, key).map(|index| entries.remove(index).1)
            }
            Self::Large(large) => large.remove(key),
        }
    }

    fn clear(&mut self) {
        *self = Self::new();
    }

    fn retain(&mut self, mut keep: impl FnMut(&String, &mut V) -> bool) {
        match self {
            Self::Small(entries) => entries.retain_mut(|(key, value)| keep(key.as_string(), value)),
            Self::Large(large) => large.retain(keep),
        }
    }

    fn iter(&self) -> KeyedValuesIter<'_, V> {
        match self {
            Self::Small(entries) => KeyedValuesIter::Small(entries.iter()),
            Self::Large(large) => KeyedValuesIter::Large(large.sorted_entries().into_iter()),
        }
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.iter().map(|(key, _)| key)
    }

    fn values(&self) -> KeyedValuesValues<'_, V> {
        match self {
            Self::Small(entries) => KeyedValuesValues::Small(entries.iter()),
            Self::Large(large) => KeyedValuesValues::Large(large.values.iter()),
        }
    }
}

/// Storage-ordered iterator over [`KeyedValues`].
enum KeyedValuesIter<'a, V> {
    Small(std::slice::Iter<'a, (SmallKey, V)>),
    Large(std::vec::IntoIter<(&'a String, &'a V)>),
}

impl<'a, V> Iterator for KeyedValuesIter<'a, V> {
    type Item = (&'a String, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(entries) => entries.next().map(|(key, value)| (key.as_string(), value)),
            Self::Large(entries) => entries.next(),
        }
    }
}

/// Zero-allocation value iterator over [`KeyedValues`].
enum KeyedValuesValues<'a, V> {
    Small(std::slice::Iter<'a, (SmallKey, V)>),
    Large(std::slice::Iter<'a, Option<V>>),
}

impl<'a, V> Iterator for KeyedValuesValues<'a, V> {
    type Item = &'a V;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(entries) => entries.next().map(|(_, value)| value),
            Self::Large(values) => {
                for slot in values.by_ref() {
                    if let Some(value) = slot.as_ref() {
                        return Some(value);
                    }
                }
                None
            }
        }
    }
}

impl<V: PartialEq> PartialEq for OrderedStringMap<V> {
    fn eq(&self, other: &Self) -> bool {
        self.by_key.len() == other.by_key.len()
            && self.array_entries == other.array_entries
            && Sidecars::equal(self.sidecars.as_deref(), other.sidecars.as_deref())
            && match (&self.by_key, &other.by_key) {
                (KeyedValues::Small(a), KeyedValues::Small(b)) => a == b,
                _ => self.live_named_entries().eq(other.live_named_entries()),
            }
    }
}

impl<V: Eq> Eq for OrderedStringMap<V> {}

impl<V> Default for OrderedStringMap<V> {
    fn default() -> Self {
        Self {
            by_key: KeyedValues::new(),
            array_entries: IndexedValues::new(),
            sidecars: None,
        }
    }
}

impl<V> OrderedStringMap<V> {
    /// Create empty ordered storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create empty ordered storage with pre-reserved ordinary property
    /// capacity, allocating [`KeyedValues::Large`] directly when `capacity`
    /// exceeds [`SMALL_KEYED_VALUES`] to avoid inline-to-large promotion and
    /// bucket table rebuilds.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            by_key: KeyedValues::with_capacity(capacity),
            array_entries: IndexedValues::new(),
            sidecars: None,
        }
    }

    /// Return whether this map has no well-formed entries and no sidecars
    /// (no exact-only lone-surrogate keys, no symbol properties, no accessors).
    #[inline]
    pub fn is_plain_empty(&self) -> bool {
        self.by_key.is_empty() && self.array_entries.is_empty() && self.sidecars.is_none()
    }

    /// Pre-allocate plain string-key storage when no plain keys are stored yet,
    /// leaving any symbol or exact-only sidecars intact.
    #[inline]
    pub fn reserve_plain_keys(&mut self, capacity: usize) {
        if capacity == 0 || !self.by_key.is_empty() {
            return;
        }
        self.by_key = KeyedValues::with_capacity(capacity);
    }

    /// Create empty ordered storage with pre-reserved small ordinary property
    /// capacity (`<= SMALL_KEYED_VALUES`), avoiding over-allocation (`0 -> 4`)
    /// for 1–3 property object literals and zero reallocations up to `ordinary_cap`.
    #[inline]
    pub fn with_ordinary_capacity(ordinary_cap: usize) -> Self {
        let cap = ordinary_cap.min(SMALL_KEYED_VALUES);
        Self {
            by_key: KeyedValues::Small(if cap == 0 {
                Vec::new()
            } else {
                Vec::with_capacity(cap)
            }),
            array_entries: IndexedValues::new(),
            sidecars: None,
        }
    }

    #[inline]
    fn sidecars(&self) -> Option<&Sidecars<V>> {
        self.sidecars.as_deref()
    }

    /// The sidecars, allocated if absent.
    fn sidecars_mut(&mut self) -> &mut Sidecars<V> {
        self.sidecars.get_or_insert_with(Box::default)
    }

    #[inline]
    fn exact_only_by_key(&self) -> Option<&ExactPropertyMap<V>> {
        self.sidecars().map(|sidecars| &sidecars.exact_only_by_key)
    }

    #[inline]
    fn exact_only_is_empty(&self) -> bool {
        self.exact_only_by_key()
            .is_none_or(ExactPropertyMap::is_empty)
    }

    /// Return whether any exact-only (lone-surrogate) key is stored.
    /// Equivalent to `self.exact_len() != self.len()` in O(1) via a single
    /// sidecar check.
    #[inline]
    pub fn has_exact_only_keys(&self) -> bool {
        !self.exact_only_is_empty()
    }

    /// Return the number of well-formed entries in the compatibility view.
    #[inline]
    pub fn len(&self) -> usize {
        self.array_entries.len() + self.by_key.len()
    }

    /// Return whether the well-formed compatibility view has no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return a shared value for `key`.
    pub fn get(&self, key: &str) -> Option<&V> {
        match canonical_array_index(key) {
            Some(index) => self.get_index(index),
            None => self.by_key.get(key),
        }
    }

    /// Return a mutable value for `key` without changing its position.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        match canonical_array_index(key) {
            Some(index) => self.array_entries.get_mut(&index),
            None => self.by_key.get_mut(key),
        }
    }

    /// Return whether `key` is present.
    pub fn contains_key(&self, key: &str) -> bool {
        match canonical_array_index(key) {
            Some(index) => self.array_entries.contains_key(&index),
            None => self.by_key.contains_key(key),
        }
    }

    /// Return the value stored under the canonical array index `index`
    /// (the key `index.to_string()`), without building that key.
    #[inline]
    pub fn get_index(&self, index: u32) -> Option<&V> {
        self.array_entries.get_value(&index)
    }

    /// Return a mutable reference to the value stored under canonical array
    /// index `index`, without allocating its decimal string key.
    #[inline]
    pub fn get_index_mut(&mut self, index: u32) -> Option<&mut V> {
        self.array_entries.get_mut(&index)
    }

    /// Replace an existing canonical array index value in place without
    /// formatting its decimal key. Returns `Err(value)` when `index` is absent.
    #[inline]
    pub fn replace_index(&mut self, index: u32, value: V) -> Result<V, V> {
        match self.array_entries.get_mut(&index) {
            Some(slot) => Ok(std::mem::replace(slot, value)),
            None => Err(value),
        }
    }

    /// Insert or replace canonical array index `index` without formatting or
    /// allocating a decimal key string for dense/static-keyed indices.
    #[inline]
    pub fn insert_index(&mut self, index: u32, value: V) -> Option<V> {
        self.array_entries.insert_value(index, value)
    }

    /// Remove canonical array index `index` without formatting its decimal key.
    #[inline]
    pub fn remove_index(&mut self, index: u32) -> Option<V> {
        self.array_entries.remove_value(&index)
    }

    /// Return the direct physical slot of ordinary (non-index, well-formed)
    /// string key `key`, or `None` if absent or if `key` is a canonical array index.
    #[inline]
    pub fn ordinary_slot_of(&self, key: &str) -> Option<usize> {
        if canonical_array_index(key).is_some() {
            return None;
        }
        self.by_key.slot_of(key)
    }

    /// O(1) direct-slot read for a verified ordinary property slot.
    #[inline(always)]
    pub fn get_ordinary_slot(&self, slot: usize) -> Option<&V> {
        self.by_key.get_slot(slot)
    }

    /// O(1) direct-slot mutable borrow for a verified ordinary property slot.
    #[inline(always)]
    pub fn get_ordinary_slot_mut(&mut self, slot: usize) -> Option<&mut V> {
        self.by_key.get_slot_mut(slot)
    }

    /// Key stored at verified ordinary property `slot`.
    #[inline]
    pub fn ordinary_key_at_slot(&self, slot: usize) -> Option<&str> {
        self.by_key.key_at_slot(slot)
    }

    /// Number of well-formed ordinary (non-index) string properties stored.
    #[inline]
    pub fn ordinary_len(&self) -> usize {
        self.by_key.len()
    }

    /// Iterate `(key, slot, value)` over all ordinary (non-index) well-formed
    /// properties in deterministic key order.
    pub fn ordinary_slot_entries(&self) -> Vec<(&str, usize, &V)> {
        match &self.by_key {
            KeyedValues::Small(entries) => entries
                .iter()
                .enumerate()
                .map(|(slot, (key, value))| (key.as_str(), slot, value))
                .collect(),
            KeyedValues::Large(large) => large.sorted_slot_entries(),
        }
    }

    /// The values under canonical array index keys, in index order.
    pub fn index_values(&self) -> impl Iterator<Item = &V> {
        self.array_entries.values_only()
    }

    /// Canonical own array indices at or above `first`, in ascending order.
    pub fn index_keys_from(&self, first: u32) -> Vec<String> {
        self.array_entries.index_keys_from(first)
    }

    /// Remove exactly the keys returned by [`Self::index_keys_from`].
    /// Large named stores may require tombstone compaction, and sidecars
    /// can carry mixed accessor/data chronology. Keep their full order
    /// maintenance. A small ordinary vector has no derived positions.
    pub fn truncate_index_keys(&mut self, first: u32) {
        if self.sidecars.is_some() || matches!(self.by_key, KeyedValues::Large(_)) {
            self.retain(|key, _| canonical_array_index(key).is_none_or(|index| index < first));
        } else {
            self.array_entries
                .retain_from(first, |index, _, _| *index == u32::MAX);
        }
    }

    /// True when any canonical array index key is present.
    #[inline]
    pub fn has_index_keys(&self) -> bool {
        !self.array_entries.is_empty()
    }

    /// `Array.prototype.shift` on an array whose index keys are exactly
    /// `0..len`: every value moves down one index while each entry keeps its
    /// key, and the entry `len - 1` is removed. Returns the value that was at
    /// index 0. Returns `None`, changing nothing, unless the index keys are
    /// exactly `0..len`. The first move prepares a dense queue; subsequent
    /// front removals are amortized constant-time (bd-9vouw.472).
    pub fn shift_dense_index_values(&mut self, len: u32) -> Option<V> {
        self.array_entries.shift_dense(len)
    }

    /// `Array.prototype.unshift` on an array whose index keys are exactly
    /// `0..len`: the items take indices `0..items.len()` and every existing
    /// value moves up by that count; only the new top indices get new keys.
    /// Returns the items back, changing nothing, unless the index keys are
    /// exactly `0..len` and the new length stays within the array index
    /// range (bd-9vouw.472).
    pub fn unshift_dense_index_values(&mut self, len: u32, items: Vec<V>) -> Result<(), Vec<V>> {
        self.array_entries.unshift_dense(len, items)
    }

    /// `Array.prototype.splice` on an array whose index keys are exactly
    /// `0..len`: the `delete_count` values from `start` are removed and
    /// returned in order, the items take their place, and the values after
    /// them move by the difference; entries are added or removed only at
    /// the top. Returns the items back, changing nothing, unless the index
    /// keys are exactly `0..len`, `start + delete_count <= len` and the new
    /// length stays within the array index range (bd-9vouw.472). Prefix
    /// length changes use the dense queue, so repeated front splices do not
    /// rotate the surviving suffix on every call.
    pub fn splice_dense_index_values(
        &mut self,
        len: u32,
        start: u32,
        delete_count: u32,
        mut items: Vec<V>,
    ) -> Result<Vec<V>, Vec<V>> {
        let Some(deleted_end) = start.checked_add(delete_count).filter(|end| *end <= len) else {
            return Err(items);
        };
        let Some(new_len) = u32::try_from(items.len())
            .ok()
            .and_then(|count| (len - delete_count).checked_add(count))
        else {
            return Err(items);
        };
        if !self.array_entries.is_dense_prefix(len) {
            return Err(items);
        }
        if start == 0 && new_len != len {
            match self
                .array_entries
                .splice_dense_prefix(len, delete_count, items)
            {
                Ok(removed) => return Ok(removed),
                // Optional queue preparation can refuse an allocation;
                // retain the existing dense algorithm with the same values.
                Err(returned) => items = returned,
            }
        }
        let replaced = items.len().min(delete_count as usize);
        let extra = items.split_off(replaced);
        // The first items take the first deleted slots.
        let mut removed: Vec<V> = self
            .array_entries
            .range_values_mut(start..deleted_end)
            .zip(items)
            .map(|(value, item)| std::mem::replace(value, item))
            .collect();
        let rotated_from = start + replaced as u32;
        if new_len > len {
            // Growing: the extra items become the top entries, then rotate
            // them right, past the values after the deleted range.
            for (index, item) in (len..new_len).zip(extra) {
                self.array_entries.insert_value(index, item);
            }
            let mut values: Vec<&mut V> = self
                .array_entries
                .range_values_mut(rotated_from..new_len)
                .collect();
            let moved = (new_len - len) as usize;
            reverse_values(&mut values);
            let (front, back) = values.split_at_mut(moved);
            reverse_values(front);
            reverse_values(back);
        } else if new_len < len {
            // Shrinking: rotate the deleted values not replaced to the top,
            // then remove those entries.
            let mut values: Vec<&mut V> = self
                .array_entries
                .range_values_mut(rotated_from..len)
                .collect();
            let surplus = (len - new_len) as usize;
            let (front, back) = values.split_at_mut(surplus);
            reverse_values(front);
            reverse_values(back);
            reverse_values(&mut values);
            // Remove from the tail so packed storage never observes an
            // interior hole. Restore the deleted values' ascending order.
            let tail_start = removed.len();
            removed.extend(
                (new_len..len)
                    .rev()
                    .filter_map(|index| self.array_entries.remove_value(&index)),
            );
            removed[tail_start..].reverse();
        }
        Ok(removed)
    }

    /// Insert a brand-new well-formed ordinary (non-array-index) string property,
    /// returning its physical ordinary slot index.
    ///
    /// Caller invariant: `key` is NOT a canonical array index and is NOT already
    /// present in `self` (guaranteed by shape-transition ICs). When `self` has no
    /// sidecars and stays in `KeyedValues::Small`, this skips `canonical_array_index`,
    /// linear duplicate scans, and redundant post-insert slot lookups; otherwise it
    /// delegates cleanly to `insert` + `ordinary_slot_of`.
    #[inline]
    pub fn insert_new_ordinary_unchecked(&mut self, key: String, value: V) -> usize {
        debug_assert!(canonical_array_index(&key).is_none());
        debug_assert!(!self.by_key.contains_key(&key));
        if self.sidecars.is_none()
            && let KeyedValues::Small(entries) = &mut self.by_key
            && entries.len() < SMALL_KEYED_VALUES
        {
            let slot = entries.len();
            if entries.capacity() == 0 {
                entries.reserve_exact(2);
            }
            entries.push((SmallKey::Owned(key), value));
            return slot;
        }
        self.insert_new_ordinary_slow(key, value)
    }

    /// Insert a brand-new ordinary (non-index, well-formed) property using an
    /// IC-shared `Arc<String>` key, avoiding per-object heap `String`
    /// allocation while `self` stays in `KeyedValues::Small`.
    #[inline(always)]
    pub fn insert_new_ordinary_shared_unchecked(&mut self, key: Arc<String>, value: V) -> usize {
        debug_assert!(canonical_array_index(&key).is_none());
        debug_assert!(!self.by_key.contains_key(&key));
        if self.sidecars.is_none()
            && let KeyedValues::Small(entries) = &mut self.by_key
            && entries.len() < SMALL_KEYED_VALUES
        {
            let slot = entries.len();
            if entries.capacity() == 0 {
                entries.reserve_exact(2);
            }
            entries.push((SmallKey::Shared(key), value));
            return slot;
        }
        self.insert_new_ordinary_slow(Arc::unwrap_or_clone(key), value)
    }

    /// Insert a brand-new ordinary (non-index, well-formed) property using a
    /// process-static `&'static String` key (e.g. `"length"` on arrays),
    /// requiring zero heap `String` allocation and zero atomic refcount ops
    /// while `self` stays in `KeyedValues::Small`.
    #[inline]
    pub fn insert_new_ordinary_static_unchecked(
        &mut self,
        key: &'static String,
        value: V,
    ) -> usize {
        debug_assert!(canonical_array_index(key).is_none());
        debug_assert!(!self.by_key.contains_key(key));
        if self.sidecars.is_none()
            && let KeyedValues::Small(entries) = &mut self.by_key
            && entries.len() < SMALL_KEYED_VALUES
        {
            let slot = entries.len();
            if entries.capacity() == 0 {
                entries.reserve_exact(1);
            }
            entries.push((SmallKey::Static(key), value));
            return slot;
        }
        self.insert_new_ordinary_slow(key.clone(), value)
    }

    #[cold]
    #[inline(never)]
    fn insert_new_ordinary_slow(&mut self, key: String, value: V) -> usize {
        let prev = self.insert(key, value);
        debug_assert!(prev.is_none());
        match &self.by_key {
            KeyedValues::Small(entries) => entries.len() - 1,
            KeyedValues::Large(large) => large.values.len() - 1,
        }
    }

    /// Insert or replace a value.
    ///
    /// New canonical array indices join the numeric index set. New ordinary
    /// strings append to creation order. Replacing a value moves neither.
    pub fn insert(&mut self, key: String, value: V) -> Option<V> {
        if let Some(index) = canonical_array_index(&key) {
            return self.array_entries.insert(index, (key, value));
        }
        // Single-search replace-or-plan: overwrites return immediately without
        // touching insertion order, and new keys reuse the exact linear scan or
        // precomputed hash without searching or hashing twice.
        let (value, plan) = match self.by_key.try_replace_or_plan_insert(&key, value) {
            Ok(previous) => return Some(previous),
            Err(planned) => planned,
        };
        if self.sidecars.is_some() {
            self.maybe_compact_named_string_order(false);
        }
        let indexed_key = if let Some(sidecars) = self.sidecars.as_deref_mut() {
            if sidecars.exact_string_insertion_order.is_some()
                || sidecars.baseline_string_key_order.is_some()
            {
                let exact_key = JsString::from(&key);
                if let Some(order) = sidecars.exact_string_insertion_order.as_mut() {
                    order.push(exact_key.clone());
                }
                if let Some(order) = sidecars.baseline_string_key_order.as_mut()
                    && !order.iter().any(|candidate| candidate == &exact_key)
                {
                    order.push(exact_key);
                }
            }
            sidecars
                .named_string_positions
                .is_some()
                .then(|| key.clone())
        } else {
            None
        };
        let position = self.by_key.finish_insert_new(key, value, plan);
        if let Some(indexed_key) = indexed_key
            && let Some(sidecars) = self.sidecars.as_deref_mut()
            && let Some(positions) = sidecars.named_string_positions.as_mut()
        {
            positions.insert(indexed_key, position);
        }
        if self.by_key.len() >= 32 {
            self.maybe_build_named_string_positions();
        }
        None
    }

    /// Live non-index well-formed entries in observable creation order.
    fn live_named_entries(&self) -> OrderedNamedIter<'_, V> {
        match &self.by_key {
            KeyedValues::Small(entries) => OrderedNamedIter::Small(entries.iter()),
            KeyedValues::Large(large) if large.slots_in_creation_order => OrderedNamedIter::Slots {
                keys: large.keys.iter(),
                values: large.values.iter(),
            },
            KeyedValues::Large(large) => OrderedNamedIter::Large {
                named: large.string_insertion_order.iter().enumerate(),
                named_tombstones: self
                    .sidecars()
                    .map(|sidecars| &sidecars.named_string_tombstones),
                large,
            },
        }
    }

    /// Live non-index well-formed keys in observable creation order. Deleted
    /// slots in large maps remain in the backing vector until amortized
    /// compaction, so a delete is not forced to move every later String.
    fn live_named_string_keys(&self) -> impl Iterator<Item = &String> {
        self.live_named_entries().map(|(key, _)| key)
    }

    fn maybe_build_named_string_positions(&mut self) {
        const INDEX_THRESHOLD: usize = 32;
        if self.by_key.len() < INDEX_THRESHOLD
            || self
                .sidecars()
                .is_some_and(|sidecars| sidecars.named_string_positions.is_some())
        {
            return;
        }
        let KeyedValues::Large(large) = &self.by_key else {
            return;
        };
        let tombstones = self
            .sidecars()
            .map(|sidecars| &sidecars.named_string_tombstones);
        let positions = large
            .string_insertion_order
            .iter()
            .enumerate()
            .filter(|(position, _)| tombstones.is_none_or(|deleted| !deleted.contains(position)))
            .map(|(position, key)| (key.clone(), position))
            .collect();
        self.sidecars_mut().named_string_positions = Some(positions);
    }

    fn rebuild_named_string_positions(&mut self) {
        const INDEX_THRESHOLD: usize = 32;
        let indexed = self.by_key.len() >= INDEX_THRESHOLD;
        if let Some(sidecars) = self.sidecars.as_deref_mut() {
            sidecars.named_string_positions = None;
        }
        if indexed {
            self.maybe_build_named_string_positions();
        }
    }

    fn maybe_compact_named_string_order(&mut self, force: bool) {
        let deleted = self
            .sidecars()
            .map_or(0, |sidecars| sidecars.named_string_tombstones.len());
        if deleted == 0 {
            return;
        }
        let KeyedValues::Large(large) = &mut self.by_key else {
            return;
        };
        let slots = large.string_insertion_order.len();
        if !force && (slots < 64 || deleted.saturating_mul(2) < slots) {
            return;
        }
        let tombstones = std::mem::take(&mut self.sidecars_mut().named_string_tombstones);
        let mut position = 0usize;
        if let KeyedValues::Large(large) = &mut self.by_key {
            large.string_insertion_order.retain(|_| {
                let keep = !tombstones.contains(&position);
                position += 1;
                keep
            });
        }
        self.rebuild_named_string_positions();
    }

    fn tombstone_named_string(&mut self, key: &str) {
        let KeyedValues::Large(large) = &self.by_key else {
            return;
        };
        let indexed_position = self
            .sidecars()
            .and_then(|sidecars| sidecars.named_string_positions.as_ref())
            .and_then(|positions| positions.get(key))
            .copied();
        let position = indexed_position.or_else(|| {
            let tombstones = self
                .sidecars()
                .map(|sidecars| &sidecars.named_string_tombstones);
            large
                .string_insertion_order
                .iter()
                .enumerate()
                .find(|(position, candidate)| {
                    candidate.as_str() == key
                        && tombstones.is_none_or(|deleted| !deleted.contains(position))
                })
                .map(|(position, _)| position)
        });
        let Some(position) = position else {
            return;
        };
        let sidecars = self.sidecars_mut();
        sidecars.named_string_tombstones.insert(position);
        if let Some(positions) = sidecars.named_string_positions.as_mut() {
            positions.remove(key);
        }
        self.maybe_compact_named_string_order(false);
    }

    /// Return the number of exact data entries, including exact-only keys.
    #[inline]
    pub fn exact_len(&self) -> usize {
        self.by_key.len()
            + self.array_entries.len()
            + self.exact_only_by_key().map_or(0, ExactPropertyMap::len)
    }

    /// Return whether the exact data carrier has no entries.
    #[inline]
    pub fn exact_is_empty(&self) -> bool {
        self.by_key.is_empty() && self.array_entries.is_empty() && self.exact_only_is_empty()
    }

    /// Return a shared value for an exact key.
    pub fn get_exact(&self, key: &JsString) -> Option<&V> {
        match key.as_str() {
            Some(key) => self.get(key),
            None => self
                .sidecars
                .as_deref()
                .and_then(|sidecars| sidecars.exact_only_by_key.get(key)),
        }
    }

    /// Return a mutable value for an exact key without changing its position.
    pub fn get_exact_mut(&mut self, key: &JsString) -> Option<&mut V> {
        match key.as_str() {
            Some(key) => self.get_mut(key),
            None => self
                .sidecars
                .as_deref_mut()
                .and_then(|sidecars| sidecars.exact_only_by_key.get_mut(key)),
        }
    }

    /// Return whether an exact data key is present.
    pub fn contains_exact_key(&self, key: &JsString) -> bool {
        match key.as_str() {
            Some(key) => self.contains_key(key),
            None => self
                .exact_only_by_key()
                .is_some_and(|exact_only| exact_only.contains_key(key)),
        }
    }

    /// Insert or replace an exact data key without projecting its code units.
    pub fn insert_exact(&mut self, key: JsString, value: V) -> Option<V> {
        if let Some(key) = key.as_str() {
            return self.insert(key.to_string(), value);
        }
        if !self.contains_exact_key(&key) {
            let initial_order = self
                .sidecars()
                .is_none_or(|sidecars| sidecars.exact_string_insertion_order.is_none())
                .then(|| {
                    self.live_named_string_keys()
                        .map(JsString::from)
                        .collect::<Vec<_>>()
                });
            let sidecars = self.sidecars.get_or_insert_with(Box::default);
            if let Some(initial_order) = initial_order {
                sidecars.exact_string_insertion_order = Some(initial_order);
            }
            let order = sidecars
                .exact_string_insertion_order
                .as_mut()
                .expect("exact insertion order was just initialized");
            order.push(key.clone());
            match sidecars.baseline_string_key_order.as_mut() {
                Some(order) if !order.iter().any(|candidate| candidate == &key) => {
                    order.push(key.clone());
                }
                None => {
                    sidecars.baseline_string_key_order = Some(order.clone());
                }
                Some(_) => {}
            }
        }
        self.sidecars_mut().exact_only_by_key.insert(key, value)
    }

    /// Return all exact data keys in ES string-key order.
    pub fn exact_keys(&self) -> Vec<JsString> {
        let array_indices = self
            .array_entries
            .values()
            .map(|(key, _)| JsString::from(key));
        let ordinary = self
            .exact_string_insertion_order()
            .map_or_else(
                || {
                    self.live_named_string_keys()
                        .map(JsString::from)
                        .collect::<Vec<_>>()
                },
                <[JsString]>::to_vec,
            )
            .into_iter()
            .filter(|key| self.contains_exact_key(key));
        array_indices.chain(ordinary).collect()
    }

    /// Return exact data entries in ES string-key order.
    pub fn exact_entries(&self) -> Vec<(JsString, &V)> {
        self.exact_keys()
            .into_iter()
            .filter_map(|key| self.get_exact(&key).map(|value| (key, value)))
            .collect()
    }

    /// Return exact data values in ES string-key order.
    pub fn exact_values(&self) -> Vec<&V> {
        self.exact_entries()
            .into_iter()
            .map(|(_, value)| value)
            .collect()
    }

    /// Borrow every data value without allocating or imposing observable
    /// property order. Used by seed validation and other whole-carrier scans.
    pub fn all_data_values(&self) -> impl Iterator<Item = &V> {
        self.array_entries
            .values_only()
            .chain(self.by_key.values())
            .chain(
                self.exact_only_by_key()
                    .into_iter()
                    .flat_map(ExactPropertyMap::values),
            )
    }

    /// Borrow well-formed data entries in deterministic storage order:
    /// canonical array indices numerically, then the other keys sorted.
    pub fn well_formed_data_entries(&self) -> impl Iterator<Item = (&String, &V)> {
        self.array_entries.values().chain(self.by_key.iter())
    }

    /// Borrow exact-only data entries in deterministic storage order.
    pub fn exact_only_data_entries(&self) -> impl Iterator<Item = (&JsString, &V)> {
        self.exact_only_by_key()
            .into_iter()
            .flat_map(ExactPropertyMap::iter)
    }

    /// Drop exact-key ordering metadata in place after the final exact-only
    /// data key is removed from a descriptor-as-value carrier.
    ///
    /// This allocation-free normalization is for consumers that store
    /// accessors directly as map values. Symbol properties have their own
    /// independent chronology, so they do not require the ordinary-string
    /// sidecars to remain allocated after the final exact-only string leaves.
    /// Exact string accessors still do require that chronology.
    pub fn normalize_data_only_exact_sidecars(&mut self) -> bool {
        let Some(sidecars) = self.sidecars.as_deref_mut() else {
            return true;
        };
        if !sidecars.exact_only_by_key.is_empty()
            || !sidecars.baseline_exact_string_accessors.is_empty()
        {
            return false;
        }
        sidecars.exact_string_insertion_order = None;
        sidecars.baseline_string_key_order = None;
        true
    }

    pub(crate) fn exact_string_insertion_order(&self) -> Option<&[JsString]> {
        self.sidecars()
            .and_then(|sidecars| sidecars.exact_string_insertion_order.as_deref())
    }

    /// Return the ordinary-string creation position for `key`.
    ///
    /// Canonical array indices have numeric rather than creation ordering, so
    /// they return `None` even when present. This is crate-visible for exact
    /// rollback of a temporarily removed baseline data property.
    pub(crate) fn string_insertion_position(&self, key: &str) -> Option<usize> {
        self.live_named_string_keys()
            .position(|candidate| candidate == key)
    }

    /// Return an exact ordinary data key's position in the lossless order.
    pub(crate) fn exact_string_insertion_position(&self, key: &JsString) -> Option<usize> {
        if exact_canonical_array_index(key).is_some() || !self.contains_exact_key(key) {
            return None;
        }
        match self.exact_string_insertion_order() {
            Some(order) => order.iter().position(|candidate| candidate == key),
            None => key
                .as_str()
                .and_then(|key| self.string_insertion_position(key)),
        }
    }

    /// Restore an exact ordinary data key at its prior lossless position.
    pub(crate) fn insert_exact_at_string_position(
        &mut self,
        key: JsString,
        value: V,
        position: usize,
    ) -> Option<V> {
        if self.contains_exact_key(&key) || exact_canonical_array_index(&key).is_some() {
            return self.insert_exact(key, value);
        }
        if self.exact_string_insertion_order().is_none()
            && let Some(text) = key.as_str()
        {
            self.maybe_compact_named_string_order(true);
            self.by_key
                .insert_new_at_order_position(text.to_string(), value, position);
            self.rebuild_named_string_positions();
            return None;
        }
        self.maybe_compact_named_string_order(true);
        let initial_order = self.exact_string_insertion_order().is_none().then(|| {
            self.live_named_string_keys()
                .map(JsString::from)
                .collect::<Vec<_>>()
        });
        let sidecars = self.sidecars.get_or_insert_with(Box::default);
        if let Some(initial_order) = initial_order {
            sidecars.exact_string_insertion_order = Some(initial_order);
        }
        let order = sidecars
            .exact_string_insertion_order
            .as_mut()
            .expect("exact insertion order was just initialized");
        let position = position.min(order.len());
        order.insert(position, key.clone());
        if let Some(text) = key.as_str() {
            let legacy_position = order[..position]
                .iter()
                .filter(|candidate| candidate.as_str().is_some())
                .count();
            let inserted_pos =
                self.by_key
                    .insert_new_at_order_position(text.to_string(), value, legacy_position);
            if let Some(positions) = sidecars.named_string_positions.as_mut() {
                for position in positions.values_mut() {
                    if *position >= inserted_pos {
                        *position += 1;
                    }
                }
                positions.insert(text.to_string(), inserted_pos);
            }
            None
        } else {
            sidecars.exact_only_by_key.insert(key, value)
        }
    }

    /// Remove `key` and its ordering entry.
    pub fn remove(&mut self, key: &str) -> Option<V> {
        self.remove_internal(key, true)
    }

    /// Remove an exact data key and its ordering entry.
    pub fn remove_exact(&mut self, key: &JsString) -> Option<V> {
        self.remove_exact_internal(key, true)
    }

    /// Remove exact data while retaining the shared data/accessor chronology.
    pub(crate) fn remove_exact_preserving_baseline_order(&mut self, key: &JsString) -> Option<V> {
        self.remove_exact_internal(key, false)
    }

    fn remove_internal(&mut self, key: &str, remove_from_baseline_order: bool) -> Option<V> {
        if let Some(index) = canonical_array_index(key) {
            return self.array_entries.remove_value(&index);
        }
        let removed = self.by_key.remove(key);
        if removed.is_some() {
            self.tombstone_named_string(key);
            if let Some(sidecars) = self.sidecars.as_deref_mut() {
                if let Some(order) = sidecars.exact_string_insertion_order.as_mut() {
                    let exact_key = JsString::from(key);
                    order.retain(|candidate| candidate != &exact_key);
                }
                if remove_from_baseline_order
                    && let Some(order) = sidecars.baseline_string_key_order.as_mut()
                {
                    let exact_key = JsString::from(key);
                    order.retain(|candidate| candidate != &exact_key);
                }
            }
        }
        removed
    }

    fn remove_exact_internal(
        &mut self,
        key: &JsString,
        remove_from_baseline_order: bool,
    ) -> Option<V> {
        if let Some(key) = key.as_str() {
            return self.remove_internal(key, remove_from_baseline_order);
        }
        let sidecars = self.sidecars.as_deref_mut()?;
        let removed = sidecars.exact_only_by_key.remove(key);
        if removed.is_some() {
            if let Some(order) = sidecars.exact_string_insertion_order.as_mut() {
                order.retain(|candidate| candidate != key);
            }
            if remove_from_baseline_order
                && let Some(order) = sidecars.baseline_string_key_order.as_mut()
            {
                order.retain(|candidate| candidate != key);
            }
            if sidecars.exact_only_by_key.is_empty() {
                sidecars.exact_string_insertion_order = None;
            }
        }
        removed
    }

    /// Remove all data entries and their ordering state.
    pub fn clear(&mut self) {
        let removed_keys = self
            .sidecars()
            .is_some_and(|sidecars| sidecars.baseline_string_key_order.is_some())
            .then(|| self.exact_keys().into_iter().collect::<BTreeSet<_>>());
        self.by_key.clear();
        self.array_entries.clear();
        if let Some(sidecars) = self.sidecars.as_deref_mut() {
            sidecars.named_string_positions = None;
            sidecars.named_string_tombstones.clear();
            sidecars.exact_only_by_key = ExactPropertyMap::new();
            sidecars.exact_string_insertion_order = None;
            if let (Some(order), Some(removed_keys)) = (
                sidecars.baseline_string_key_order.as_mut(),
                removed_keys.as_ref(),
            ) {
                order.retain(|key| !removed_keys.contains(key));
            }
            sidecars.baseline_symbol_properties.clear();
            sidecars.baseline_symbol_key_order.clear();
        }
    }

    /// Retain only entries for which `keep` returns true.
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&String, &mut V) -> bool,
    {
        self.maybe_compact_named_string_order(true);
        // Only the mixed data/accessor chronology needs to distinguish
        // removed data keys from accessor-only keys. Ordinary maps and
        // arrays need no allocated snapshot of every key before retention.
        let old_keys = self
            .sidecars()
            .is_some_and(|sidecars| sidecars.baseline_string_key_order.is_some())
            .then(|| {
                self.by_key
                    .keys()
                    .chain(self.array_entries.values().map(|(key, _)| key))
                    .cloned()
                    .collect::<BTreeSet<_>>()
            });
        self.by_key.retain(|key, value| keep(key, value));
        self.array_entries.retain(|_, key, value| keep(key, value));
        if let KeyedValues::Large(large) = &mut self.by_key {
            let mut order = std::mem::take(&mut large.string_insertion_order);
            order.retain(|key| large.contains_key(key));
            large.string_insertion_order = order;
        }
        let by_key = &self.by_key;
        let array_entries = &self.array_entries;
        let still_present = |key: &str| match canonical_array_index(key) {
            Some(index) => array_entries.contains_key(&index),
            None => by_key.contains_key(key),
        };
        if let Some(sidecars) = self.sidecars.as_deref_mut() {
            let exact_only_by_key = &sidecars.exact_only_by_key;
            if let Some(order) = sidecars.exact_string_insertion_order.as_mut() {
                order.retain(|key| {
                    key.as_str()
                        .map_or_else(|| exact_only_by_key.contains_key(key), still_present)
                });
            }
            if let (Some(order), Some(old_keys)) = (
                sidecars.baseline_string_key_order.as_mut(),
                old_keys.as_ref(),
            ) {
                order.retain(|key| {
                    key.as_str()
                        .is_none_or(|key| !old_keys.contains(key) || still_present(key))
                });
            }
        }
        self.rebuild_named_string_positions();
    }

    /// Iterate keys in ES own-property string-key order.
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.array_entries
            .values()
            .map(|(key, _)| key)
            .chain(self.live_named_string_keys())
    }

    /// The non-index string key at `position` in insertion order, `None`
    /// past its end. For a map whose keys are never array indices (an
    /// engine's Map and Set entry storage) this is [`Self::keys`]'s order.
    ///
    /// The common deletion-free cursor is one direct vector lookup. With
    /// tombstones, prefix counts select the physical slot in logarithmic time
    /// without rescanning preceding deletions on every iterator step.
    pub fn insertion_key_at(&self, position: usize) -> Option<&String> {
        match &self.by_key {
            KeyedValues::Small(entries) => entries.get(position).map(|(key, _)| key.as_string()),
            KeyedValues::Large(large) => {
                if large.slots_in_creation_order && large.keys.len() == large.live_len {
                    return large.keys.get(position)?.as_ref();
                }
                let order = &large.string_insertion_order;
                let physical = match self.sidecars() {
                    Some(sidecars) => sidecars
                        .named_string_tombstones
                        .live_slot(position, order.len())?,
                    None => position,
                };
                // Borrow from the same vector as live_named_entries. Appends
                // and deletions keep offsets aligned until one vector compacts
                // independently. Only then do we need a lookup by name.
                if !large.slots_in_creation_order {
                    return order.get(physical);
                }
                let slot = if large.keys.len() == order.len() {
                    physical
                } else {
                    large.slot_of(order.get(physical)?)?
                };
                large.keys.get(slot)?.as_ref()
            }
        }
    }

    /// The insertion-order position of the non-index string key `key`, as
    /// [`Self::insertion_key_at`] counts it.
    pub fn insertion_key_position(&self, key: &str) -> Option<usize> {
        if let Some(sidecars) = self.sidecars()
            && let Some(positions) = sidecars.named_string_positions.as_ref()
        {
            let &physical = positions.get(key)?;
            let deleted_before = sidecars.named_string_tombstones.deleted_before(physical);
            return physical.checked_sub(deleted_before);
        }
        self.live_named_string_keys()
            .position(|candidate| candidate == key)
    }

    /// Iterate values in ES own-property string-key order.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.array_entries
            .values_only()
            .chain(self.live_named_entries().map(|(_, value)| value))
    }

    /// The values of [`Self::values`], in no particular order: the indexed
    /// entries, then named values in slot order. An order-insensitive fold
    /// such as a label join never needs keys, even after a positional
    /// restore (bd-9vouw.333).
    pub fn values_unordered(&self) -> impl Iterator<Item = &V> {
        self.array_entries.values_only().chain(self.by_key.values())
    }

    /// Iterate entries in ES own-property string-key order.
    pub fn iter(&self) -> OrderedStringMapIter<'_, V> {
        OrderedStringMapIter {
            indexed: self.array_entries.values(),
            named: self.live_named_entries(),
        }
    }

    #[cfg(test)]
    fn named_string_order_slots(&self) -> Vec<String> {
        match &self.by_key {
            KeyedValues::Small(entries) => {
                entries.iter().map(|(k, _)| k.as_string().clone()).collect()
            }
            KeyedValues::Large(large) => large.string_insertion_order.clone(),
        }
    }

    pub(crate) fn baseline_string_key_order(&self) -> Option<&[JsString]> {
        self.sidecars()
            .and_then(|sidecars| sidecars.baseline_string_key_order.as_deref())
    }

    pub(crate) fn baseline_string_key_order_mut(&mut self) -> Option<&mut Vec<JsString>> {
        self.sidecars
            .as_deref_mut()
            .and_then(|sidecars| sidecars.baseline_string_key_order.as_mut())
    }

    pub(crate) fn set_baseline_string_key_order(&mut self, order: Option<Vec<JsString>>) {
        match order {
            Some(order) => self.sidecars_mut().baseline_string_key_order = Some(order),
            None => {
                if let Some(sidecars) = self.sidecars.as_deref_mut() {
                    sidecars.baseline_string_key_order = None;
                }
            }
        }
    }

    pub(crate) fn baseline_exact_string_accessor(
        &self,
        key: &JsString,
    ) -> Option<&BaselineStringAccessor<V>> {
        self.sidecars()
            .and_then(|sidecars| sidecars.baseline_exact_string_accessors.get(key))
    }

    pub(crate) fn baseline_exact_string_accessors(
        &self,
    ) -> impl Iterator<Item = (&JsString, &BaselineStringAccessor<V>)> {
        self.sidecars()
            .into_iter()
            .flat_map(|sidecars| sidecars.baseline_exact_string_accessors.iter())
    }

    pub(crate) fn insert_baseline_exact_string_accessor(
        &mut self,
        key: JsString,
        accessor: BaselineStringAccessor<V>,
    ) -> Option<BaselineStringAccessor<V>> {
        assert!(
            !key.is_well_formed(),
            "exact-only accessor sidecar requires a non-well-formed key"
        );
        self.sidecars_mut()
            .baseline_exact_string_accessors
            .insert(key, accessor)
    }

    pub(crate) fn remove_baseline_exact_string_accessor(
        &mut self,
        key: &JsString,
    ) -> Option<BaselineStringAccessor<V>> {
        self.sidecars
            .as_deref_mut()
            .and_then(|sidecars| sidecars.baseline_exact_string_accessors.remove(key))
    }

    /// Return one executable-baseline Symbol property by exact identity.
    #[doc(hidden)]
    pub fn baseline_symbol_property(&self, symbol: SymbolId) -> Option<&BaselineSymbolProperty<V>> {
        self.sidecars()
            .and_then(|sidecars| sidecars.baseline_symbol_properties.get(&symbol))
    }

    /// Iterate executable-baseline Symbol properties in creation order.
    #[doc(hidden)]
    pub fn baseline_symbol_properties(
        &self,
    ) -> impl Iterator<Item = (SymbolId, &BaselineSymbolProperty<V>)> {
        self.sidecars().into_iter().flat_map(|sidecars| {
            sidecars
                .baseline_symbol_key_order
                .iter()
                .filter_map(|symbol| {
                    sidecars
                        .baseline_symbol_properties
                        .get(symbol)
                        .map(|property| (*symbol, property))
                })
        })
    }

    /// Return executable-baseline Symbol identities in creation order.
    #[doc(hidden)]
    pub fn baseline_symbol_key_order(&self) -> &[SymbolId] {
        self.sidecars()
            .map_or(&[], |sidecars| &sidecars.baseline_symbol_key_order)
    }

    /// Insert or replace a typed Symbol property. Replacing an existing
    /// descriptor retains its creation position; deleting and re-inserting
    /// appends it.
    #[doc(hidden)]
    pub fn insert_baseline_symbol_property(
        &mut self,
        symbol: SymbolId,
        property: BaselineSymbolProperty<V>,
    ) -> Option<BaselineSymbolProperty<V>> {
        let sidecars = self.sidecars_mut();
        if !sidecars.baseline_symbol_properties.contains_key(&symbol) {
            sidecars.baseline_symbol_key_order.push(symbol);
        }
        sidecars.baseline_symbol_properties.insert(symbol, property)
    }

    /// Remove one executable-baseline Symbol property by exact identity.
    #[doc(hidden)]
    pub fn remove_baseline_symbol_property(
        &mut self,
        symbol: SymbolId,
    ) -> Option<BaselineSymbolProperty<V>> {
        let sidecars = self.sidecars.as_deref_mut()?;
        let removed = sidecars.baseline_symbol_properties.remove(&symbol);
        if removed.is_some() {
            sidecars
                .baseline_symbol_key_order
                .retain(|candidate| *candidate != symbol);
        }
        removed
    }

    /// Restore a removed Symbol property at its prior creation-order position.
    #[doc(hidden)]
    pub fn restore_baseline_symbol_property(
        &mut self,
        symbol: SymbolId,
        property: BaselineSymbolProperty<V>,
        position: usize,
    ) {
        let sidecars = self.sidecars_mut();
        sidecars.baseline_symbol_properties.insert(symbol, property);
        sidecars
            .baseline_symbol_key_order
            .retain(|candidate| *candidate != symbol);
        let position = position.min(sidecars.baseline_symbol_key_order.len());
        sidecars.baseline_symbol_key_order.insert(position, symbol);
    }
}

impl<V> From<BTreeMap<String, V>> for OrderedStringMap<V> {
    fn from(by_key: BTreeMap<String, V>) -> Self {
        by_key.into_iter().collect()
    }
}

impl<V> FromIterator<(String, V)> for OrderedStringMap<V> {
    fn from_iter<T: IntoIterator<Item = (String, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (key, value) in iter {
            map.insert(key, value);
        }
        map
    }
}

impl<V: Serialize> Serialize for OrderedStringMap<V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.exact_only_is_empty() {
            use serde::ser::SerializeMap as _;

            let mut map = serializer.serialize_map(Some(self.len()))?;
            for (key, value) in self {
                map.serialize_entry(key, value)?;
            }
            map.end()
        } else {
            use serde::ser::SerializeSeq as _;

            let entries = self.exact_entries();
            let mut pairs = serializer.serialize_seq(Some(entries.len()))?;
            for pair in entries {
                pairs.serialize_element(&pair)?;
            }
            pairs.end()
        }
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for OrderedStringMap<V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OrderedStringMapVisitor<V>(std::marker::PhantomData<fn() -> V>);

        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for OrderedStringMapVisitor<V> {
            type Value = OrderedStringMap<V>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string-keyed map or an exact JsString/value pair sequence")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = OrderedStringMap::new();
                while let Some((key, value)) = access.next_entry::<String, V>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(
                            "duplicate property key in ordered string map",
                        ));
                    }
                    map.insert(key, value);
                }
                Ok(map)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = OrderedStringMap::new();
                while let Some((key, value)) = sequence.next_element::<(JsString, V)>()? {
                    if map.contains_exact_key(&key) {
                        return Err(serde::de::Error::custom(
                            "duplicate property key in ordered string map",
                        ));
                    }
                    map.insert_exact(key, value);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_any(OrderedStringMapVisitor(std::marker::PhantomData))
    }
}

enum OrderedNamedIter<'a, V> {
    Small(std::slice::Iter<'a, (SmallKey, V)>),
    Slots {
        keys: std::slice::Iter<'a, Option<String>>,
        values: std::slice::Iter<'a, Option<V>>,
    },
    Large {
        named: std::iter::Enumerate<std::slice::Iter<'a, String>>,
        named_tombstones: Option<&'a NamedStringTombstones>,
        large: &'a LargeKeyedValues<V>,
    },
}

impl<'a, V> Iterator for OrderedNamedIter<'a, V> {
    type Item = (&'a String, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(entries) => entries.next().map(|(key, value)| (key.as_string(), value)),
            Self::Slots { keys, values } => keys
                .zip(values)
                .find_map(|(key, value)| key.as_ref().zip(value.as_ref())),
            Self::Large {
                named,
                named_tombstones,
                large,
            } => {
                for (position, key) in named.by_ref() {
                    if named_tombstones.is_some_and(|deleted| deleted.contains(&position)) {
                        continue;
                    }
                    if let Some(value) = large.get(key) {
                        return Some((key, value));
                    }
                }
                None
            }
        }
    }
}

/// Iterator over [`OrderedStringMap`] entries.
pub struct OrderedStringMapIter<'a, V> {
    indexed: indexed_values::Values<'a, V>,
    named: OrderedNamedIter<'a, V>,
}

impl<'a, V> Iterator for OrderedStringMapIter<'a, V> {
    type Item = (&'a String, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        if let Some((key, value)) = self.indexed.next() {
            return Some((key, value));
        }
        self.named.next()
    }
}

impl<'a, V> IntoIterator for &'a OrderedStringMap<V> {
    type Item = (&'a String, &'a V);
    type IntoIter = OrderedStringMapIter<'a, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

enum OrderedNamedIntoIter<V> {
    Small(std::vec::IntoIter<(SmallKey, V)>),
    Slots {
        keys: std::vec::IntoIter<Option<String>>,
        values: std::vec::IntoIter<Option<V>>,
    },
    Large {
        keys: std::vec::IntoIter<String>,
        large: Box<LargeKeyedValues<V>>,
    },
}

/// Owning iterator over [`OrderedStringMap`] entries.
pub struct OrderedStringMapIntoIter<V> {
    indexed: indexed_values::IntoValues<V>,
    named: OrderedNamedIntoIter<V>,
}

impl<V> Iterator for OrderedStringMapIntoIter<V> {
    type Item = (String, V);

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(entry) = self.indexed.next() {
            return Some(entry);
        }
        match &mut self.named {
            OrderedNamedIntoIter::Small(entries) => entries
                .next()
                .map(|(key, value)| (key.into_string(), value)),
            OrderedNamedIntoIter::Slots { keys, values } => {
                keys.zip(values).find_map(|(key, value)| key.zip(value))
            }
            OrderedNamedIntoIter::Large { keys, large } => {
                for key in keys.by_ref() {
                    if let Some(value) = large.remove(&key) {
                        return Some((key, value));
                    }
                }
                None
            }
        }
    }
}

impl<V> IntoIterator for OrderedStringMap<V> {
    type Item = (String, V);
    type IntoIter = OrderedStringMapIntoIter<V>;

    fn into_iter(mut self) -> Self::IntoIter {
        if matches!(&self.by_key, KeyedValues::Large(large) if !large.slots_in_creation_order) {
            self.maybe_compact_named_string_order(true);
        }
        let named = match self.by_key {
            KeyedValues::Small(entries) => OrderedNamedIntoIter::Small(entries.into_iter()),
            KeyedValues::Large(large) if large.slots_in_creation_order => {
                OrderedNamedIntoIter::Slots {
                    keys: large.keys.into_iter(),
                    values: large.values.into_iter(),
                }
            }
            KeyedValues::Large(mut large) => {
                let keys = std::mem::take(&mut large.string_insertion_order).into_iter();
                OrderedNamedIntoIter::Large { keys, large }
            }
        };
        OrderedStringMapIntoIter {
            indexed: self.array_entries.into_values(),
            named,
        }
    }
}

/// The array index `key` names: a decimal integer below 2^32 - 1 with no
/// sign and no leading zero (`"0"` itself is one). Allocation-free, since
/// every property lookup asks. Inlined: a non-digit first byte answers at
/// once, the common case for named keys.
#[inline]
pub fn canonical_array_index(key: &str) -> Option<u32> {
    let (&first, rest) = key.as_bytes().split_first()?;
    if !first.is_ascii_digit() || (first == b'0' && !rest.is_empty()) || rest.len() > 9 {
        return None;
    }
    let mut index = u64::from(first - b'0');
    for &byte in rest {
        if !byte.is_ascii_digit() {
            return None;
        }
        index = index * 10 + u64::from(byte - b'0');
    }
    u32::try_from(index).ok().filter(|index| *index < u32::MAX)
}

// ---------------------------------------------------------------------------
// ExactOrderedStringMap — exact UTF-16 string-key property carrier
// ---------------------------------------------------------------------------

/// An exact UTF-16 string-keyed map with ES own-property iteration order.
///
/// Lookup delegates to [`ExactPropertyMap`], so keys that differ only after a
/// lossy UTF-8 projection (for example, a lone surrogate and U+FFFD) remain
/// distinct. Observable iteration follows ECMAScript `[[OwnPropertyKeys]]`
/// string-key order: canonical array indices (`0` through `4294967294`)
/// numerically first, followed by all other strings in property-creation
/// order. Updating an existing key retains its position; deleting and
/// re-inserting a non-index key appends it.
///
/// Serde preserves the historical [`OrderedStringMap`] representation when
/// every key is well formed. If any key contains a lone surrogate, the whole
/// map is encoded as an ES-ordered sequence of `[JsString, value]` pairs so no
/// key passes through a lossy projection. Deserialization accepts both shapes
/// and rejects exact duplicates, including aliases that normalize to the same
/// canonical [`JsString`]. The dual-shape decoder requires a self-describing
/// serde format, matching the JSON replay/snapshot boundary this carrier is
/// designed for.
#[derive(Debug, Clone)]
pub struct ExactOrderedStringMap<V> {
    by_key: ExactPropertyMap<V>,
    array_indices: BTreeMap<u32, JsString>,
    string_insertion_order: Vec<JsString>,
}

impl<V: PartialEq> PartialEq for ExactOrderedStringMap<V> {
    fn eq(&self, other: &Self) -> bool {
        self.by_key == other.by_key
            && self.array_indices == other.array_indices
            && self.string_insertion_order == other.string_insertion_order
    }
}

impl<V: Eq> Eq for ExactOrderedStringMap<V> {}

impl<V> Default for ExactOrderedStringMap<V> {
    fn default() -> Self {
        Self {
            by_key: ExactPropertyMap::new(),
            array_indices: BTreeMap::new(),
            string_insertion_order: Vec::new(),
        }
    }
}

impl<V> ExactOrderedStringMap<V> {
    /// Create empty exact ordered storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the number of entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Return whether the map has no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Return a shared value for the exact `key`.
    pub fn get(&self, key: &JsString) -> Option<&V> {
        self.by_key.get(key)
    }

    /// Return a mutable value for the exact `key` without changing its position.
    pub fn get_mut(&mut self, key: &JsString) -> Option<&mut V> {
        self.by_key.get_mut(key)
    }

    /// Return whether the exact `key` is present.
    pub fn contains_key(&self, key: &JsString) -> bool {
        self.by_key.contains_key(key)
    }

    /// Insert or replace an exact key/value pair.
    ///
    /// New canonical array indices join the numeric index set. New ordinary
    /// strings append to creation order. Replacing a value moves neither.
    pub fn insert(&mut self, key: JsString, value: V) -> Option<V> {
        if !self.by_key.contains_key(&key) {
            if let Some(index) = exact_canonical_array_index(&key) {
                self.array_indices.insert(index, key.clone());
            } else {
                self.string_insertion_order.push(key.clone());
            }
        }
        self.by_key.insert(key, value)
    }

    /// Remove an exact key and its ordering entry.
    pub fn remove(&mut self, key: &JsString) -> Option<V> {
        let removed = self.by_key.remove(key);
        if removed.is_some() {
            if let Some(index) = exact_canonical_array_index(key) {
                self.array_indices.remove(&index);
            } else {
                self.string_insertion_order
                    .retain(|candidate| candidate != key);
            }
        }
        removed
    }

    /// Remove all entries and their ordering state.
    pub fn clear(&mut self) {
        self.by_key = ExactPropertyMap::new();
        self.array_indices.clear();
        self.string_insertion_order.clear();
    }

    /// Retain only entries for which `keep` returns true.
    ///
    /// Callback visitation order is unspecified. Retained entries keep their
    /// prior observable ES iteration positions.
    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&JsString, &mut V) -> bool,
    {
        let keys = self.by_key.keys().cloned().collect::<Vec<_>>();
        for key in keys {
            let should_keep = {
                let value = self
                    .by_key
                    .get_mut(&key)
                    .expect("key snapshot must remain present until visited");
                keep(&key, value)
            };
            if !should_keep {
                self.remove(&key);
            }
        }
    }

    /// Iterate exact keys in ES own-property string-key order.
    pub fn keys(&self) -> impl Iterator<Item = &JsString> {
        self.array_indices
            .values()
            .chain(self.string_insertion_order.iter())
    }

    /// Iterate values in ES own-property string-key order.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    /// Iterate entries in ES own-property string-key order.
    pub fn iter(&self) -> ExactOrderedStringMapIter<'_, V> {
        ExactOrderedStringMapIter {
            keys: self
                .array_indices
                .values()
                .chain(self.string_insertion_order.iter()),
            by_key: &self.by_key,
        }
    }
}

impl<V> From<BTreeMap<String, V>> for ExactOrderedStringMap<V> {
    fn from(by_key: BTreeMap<String, V>) -> Self {
        by_key
            .into_iter()
            .map(|(key, value)| (JsString::from(key), value))
            .collect()
    }
}

impl<V> FromIterator<(JsString, V)> for ExactOrderedStringMap<V> {
    fn from_iter<T: IntoIterator<Item = (JsString, V)>>(iter: T) -> Self {
        let mut map = Self::new();
        for (key, value) in iter {
            map.insert(key, value);
        }
        map
    }
}

impl<V: Serialize> Serialize for ExactOrderedStringMap<V> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.by_key.keys().all(JsString::is_well_formed) {
            use serde::ser::{Error as _, SerializeMap as _};

            let mut map = serializer.serialize_map(Some(self.len()))?;
            for (key, value) in self {
                let key = key.as_str().ok_or_else(|| {
                    S::Error::custom("well-formed property key has no exact str view")
                })?;
                map.serialize_entry(key, value)?;
            }
            map.end()
        } else {
            use serde::ser::SerializeSeq as _;

            let mut pairs = serializer.serialize_seq(Some(self.len()))?;
            for pair in self {
                pairs.serialize_element(&pair)?;
            }
            pairs.end()
        }
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for ExactOrderedStringMap<V> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ExactOrderedStringMapVisitor<V>(std::marker::PhantomData<fn() -> V>);

        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for ExactOrderedStringMapVisitor<V> {
            type Value = ExactOrderedStringMap<V>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string-keyed map or an exact JsString/value pair sequence")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = ExactOrderedStringMap::new();
                while let Some((key, value)) = access.next_entry::<String, V>()? {
                    let key = JsString::from(key);
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(
                            "duplicate property key in exact ordered string map",
                        ));
                    }
                    map.insert(key, value);
                }
                Ok(map)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = ExactOrderedStringMap::new();
                while let Some((key, value)) = sequence.next_element::<(JsString, V)>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(
                            "duplicate property key in exact ordered string map",
                        ));
                    }
                    map.insert(key, value);
                }
                Ok(map)
            }
        }

        deserializer.deserialize_any(ExactOrderedStringMapVisitor::<V>(std::marker::PhantomData))
    }
}

/// Iterator over [`ExactOrderedStringMap`] entries.
pub struct ExactOrderedStringMapIter<'a, V> {
    keys: std::iter::Chain<
        std::collections::btree_map::Values<'a, u32, JsString>,
        std::slice::Iter<'a, JsString>,
    >,
    by_key: &'a ExactPropertyMap<V>,
}

impl<'a, V> Iterator for ExactOrderedStringMapIter<'a, V> {
    type Item = (&'a JsString, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        for key in self.keys.by_ref() {
            if let Some(value) = self.by_key.get(key) {
                return Some((key, value));
            }
        }
        None
    }
}

impl<'a, V> IntoIterator for &'a ExactOrderedStringMap<V> {
    type Item = (&'a JsString, &'a V);
    type IntoIter = ExactOrderedStringMapIter<'a, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Owning iterator over [`ExactOrderedStringMap`] entries.
pub struct ExactOrderedStringMapIntoIter<V> {
    keys: std::vec::IntoIter<JsString>,
    by_key: ExactPropertyMap<V>,
}

impl<V> Iterator for ExactOrderedStringMapIntoIter<V> {
    type Item = (JsString, V);

    fn next(&mut self) -> Option<Self::Item> {
        for key in self.keys.by_ref() {
            if let Some(value) = self.by_key.remove(&key) {
                return Some((key, value));
            }
        }
        None
    }
}

impl<V> IntoIterator for ExactOrderedStringMap<V> {
    type Item = (JsString, V);
    type IntoIter = ExactOrderedStringMapIntoIter<V>;

    fn into_iter(self) -> Self::IntoIter {
        let keys = self
            .array_indices
            .into_values()
            .chain(self.string_insertion_order)
            .collect::<Vec<_>>()
            .into_iter();
        ExactOrderedStringMapIntoIter {
            keys,
            by_key: self.by_key,
        }
    }
}

fn exact_canonical_array_index(key: &JsString) -> Option<u32> {
    key.as_str().and_then(canonical_array_index)
}

/// Reverse the values behind `slots` in place (the slots stay where they
/// are; their values swap).
fn reverse_values<V>(slots: &mut [&mut V]) {
    let len = slots.len();
    for low in 0..len / 2 {
        let (front, back) = slots.split_at_mut(len - 1 - low);
        std::mem::swap(&mut *front[low], &mut *back[0]);
    }
}

// ---------------------------------------------------------------------------
// PropertyKey — string or symbol
// ---------------------------------------------------------------------------

/// Unique symbol identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SymbolId(pub u32);

/// A property key: either a string or a symbol.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PropertyKey {
    /// String key.
    String(String),
    /// Symbol key (references the global symbol registry).
    Symbol(SymbolId),
}

impl fmt::Display for PropertyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "{s}"),
            Self::Symbol(id) => write!(f, "Symbol({})", id.0),
        }
    }
}

impl From<&str> for PropertyKey {
    fn from(s: &str) -> Self {
        Self::String(s.to_string())
    }
}

impl From<String> for PropertyKey {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

/// Deterministic property storage with logarithmic lookup and stable creation
/// order.
///
/// The serialized representation intentionally remains the historical
/// sequence of `[PropertyKey, PropertyDescriptor]` pairs. Legacy payloads are
/// therefore still readable; their encoded pair order becomes the recovered
/// insertion order. Updating an existing key keeps its position, while
/// deleting and later re-inserting it appends it at the end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrderedProperties {
    by_key: BTreeMap<PropertyKey, PropertyDescriptor>,
    insertion_order: Vec<PropertyKey>,
}

impl OrderedProperties {
    /// Create empty property storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the number of stored properties.
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Return whether no properties are stored.
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }

    /// Return a shared descriptor for `key`.
    pub fn get(&self, key: &PropertyKey) -> Option<&PropertyDescriptor> {
        self.by_key.get(key)
    }

    /// Return a mutable descriptor for `key`.
    pub fn get_mut(&mut self, key: &PropertyKey) -> Option<&mut PropertyDescriptor> {
        self.by_key.get_mut(key)
    }

    /// Return whether `key` is present.
    pub fn contains_key(&self, key: &PropertyKey) -> bool {
        self.by_key.contains_key(key)
    }

    /// Insert or replace a descriptor.
    ///
    /// A new key is appended to the observable creation order. Replacing an
    /// existing key leaves that order unchanged.
    pub fn insert(
        &mut self,
        key: PropertyKey,
        descriptor: PropertyDescriptor,
    ) -> Option<PropertyDescriptor> {
        if !self.by_key.contains_key(&key) {
            self.insertion_order.push(key.clone());
        }
        self.by_key.insert(key, descriptor)
    }

    /// Remove `key` and its creation-order entry.
    pub fn remove(&mut self, key: &PropertyKey) -> Option<PropertyDescriptor> {
        let removed = self.by_key.remove(key);
        if removed.is_some() {
            self.insertion_order.retain(|candidate| candidate != key);
        }
        removed
    }

    /// Iterate keys in property creation order.
    pub fn keys(&self) -> impl Iterator<Item = &PropertyKey> {
        self.insertion_order.iter()
    }

    /// Iterate descriptors in property creation order.
    pub fn values(&self) -> impl Iterator<Item = &PropertyDescriptor> {
        self.iter().map(|(_, descriptor)| descriptor)
    }

    /// Iterate mutable descriptors in deterministic key order.
    ///
    /// Callers use this for order-insensitive bulk descriptor updates such as
    /// freeze and seal.
    pub fn values_mut(
        &mut self,
    ) -> std::collections::btree_map::ValuesMut<'_, PropertyKey, PropertyDescriptor> {
        self.by_key.values_mut()
    }

    /// Iterate key/descriptor pairs in property creation order.
    pub fn iter(&self) -> OrderedPropertiesIter<'_> {
        OrderedPropertiesIter {
            keys: self.insertion_order.iter(),
            by_key: &self.by_key,
        }
    }
}

impl From<BTreeMap<PropertyKey, PropertyDescriptor>> for OrderedProperties {
    fn from(by_key: BTreeMap<PropertyKey, PropertyDescriptor>) -> Self {
        let insertion_order = by_key.keys().cloned().collect();
        Self {
            by_key,
            insertion_order,
        }
    }
}

impl FromIterator<(PropertyKey, PropertyDescriptor)> for OrderedProperties {
    fn from_iter<T: IntoIterator<Item = (PropertyKey, PropertyDescriptor)>>(iter: T) -> Self {
        let mut properties = Self::new();
        for (key, descriptor) in iter {
            properties.insert(key, descriptor);
        }
        properties
    }
}

impl Serialize for OrderedProperties {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.iter().collect::<Vec<_>>().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OrderedProperties {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let pairs = Vec::<(PropertyKey, PropertyDescriptor)>::deserialize(deserializer)?;
        let mut properties = Self::new();
        for (key, descriptor) in pairs {
            if properties.contains_key(&key) {
                return Err(D::Error::custom(
                    "duplicate property key in ordered property sequence",
                ));
            }
            properties.insert(key, descriptor);
        }
        Ok(properties)
    }
}

/// Iterator over ordered property entries.
pub struct OrderedPropertiesIter<'a> {
    keys: std::slice::Iter<'a, PropertyKey>,
    by_key: &'a BTreeMap<PropertyKey, PropertyDescriptor>,
}

impl<'a> Iterator for OrderedPropertiesIter<'a> {
    type Item = (&'a PropertyKey, &'a PropertyDescriptor);

    fn next(&mut self) -> Option<Self::Item> {
        for key in self.keys.by_ref() {
            if let Some(descriptor) = self.by_key.get(key) {
                return Some((key, descriptor));
            }
        }
        None
    }
}

impl<'a> IntoIterator for &'a OrderedProperties {
    type Item = (&'a PropertyKey, &'a PropertyDescriptor);
    type IntoIter = OrderedPropertiesIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

// ---------------------------------------------------------------------------
// Well-known symbols
// ---------------------------------------------------------------------------

/// Well-known symbol indices (fixed allocation in the symbol registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum WellKnownSymbol {
    Iterator,
    ToPrimitive,
    HasInstance,
    ToStringTag,
    Species,
    IsConcatSpreadable,
    Unscopables,
    AsyncIterator,
    Match,
    MatchAll,
    Replace,
    Search,
    Split,
}

impl WellKnownSymbol {
    /// Get the `SymbolId` for this well-known symbol.
    /// Well-known symbols occupy ids 1..=13.
    pub fn id(self) -> SymbolId {
        SymbolId(self as u32 + 1)
    }

    /// Get the property key for this well-known symbol.
    pub fn key(self) -> PropertyKey {
        PropertyKey::Symbol(self.id())
    }

    /// Display name (e.g. `@@iterator`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Iterator => "@@iterator",
            Self::ToPrimitive => "@@toPrimitive",
            Self::HasInstance => "@@hasInstance",
            Self::ToStringTag => "@@toStringTag",
            Self::Species => "@@species",
            Self::IsConcatSpreadable => "@@isConcatSpreadable",
            Self::Unscopables => "@@unscopables",
            Self::AsyncIterator => "@@asyncIterator",
            Self::Match => "@@match",
            Self::MatchAll => "@@matchAll",
            Self::Replace => "@@replace",
            Self::Search => "@@search",
            Self::Split => "@@split",
        }
    }
}

// ---------------------------------------------------------------------------
// ObjectHandle — typed reference to heap objects
// ---------------------------------------------------------------------------

/// Opaque handle referencing an object on the managed heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectHandle(pub u32);

// ---------------------------------------------------------------------------
// JsValue — runtime value for the object model
// ---------------------------------------------------------------------------

/// Small set of builtin callable kinds the baseline interpreter exposes as
/// first-class values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinFunctionKind {
    Require,
    // NOTE: variants must be appended at the tail only — `kind as u64` feeds
    // the register content hash, so mid-enum insertion silently shifts every
    // downstream ordinal (same rule as the engine's BuiltinFunctionKind).
    StringPrototypeCharAt,
    StringPrototypeCharCodeAt,
    StringPrototypeCodePointAt,
    StringPrototypeAt,
    StringPrototypeIsWellFormed,
    StringPrototypeToWellFormed,
    ArrayIsArray,
    Symbol,
    SymbolFor,
    SymbolKeyFor,
    SymbolPrototypeToString,
    GeneratorPrototypeNext,
    // Appended at the tail (ordinals feed the register content hash).
    /// ES CreateResolvingFunctions resolve capability, bound to a promise
    /// handle carried in [`BuiltinFunction::bound_object`] (bd-3ose7). Passed
    /// into a user thenable's `then` so it can settle the adopting promise.
    PromiseCapabilityResolve,
    /// ES CreateResolvingFunctions reject capability (bd-3ose7).
    PromiseCapabilityReject,
    PromisePrototypeThen,
    PromisePrototypeCatch,
    PromisePrototypeFinally,
    /// One half of a resolving pair with a shared already-resolved cell.
    PromiseResolveFunction,
    PromiseRejectFunction,
    AsyncGeneratorPrototypeNext,
    AsyncGeneratorPrototypeReturn,
    AsyncGeneratorPrototypeThrow,
    AsyncIteratorPrototypeAsyncIterator,
    ArrayPrototypePush,
    ArrayPrototypePop,
    ArrayPrototypeJoin,
    ArrayPrototypeMap,
    ArrayPrototypeFilter,
    ArrayPrototypeForEach,
    ArrayPrototypeSome,
    ArrayPrototypeEvery,
    ArrayPrototypeFind,
    ArrayPrototypeFindIndex,
    ArrayPrototypeReduce,
    ArrayPrototypeReduceRight,
    StringPrototypeIndexOf,
    StringPrototypeLastIndexOf,
    StringPrototypeIncludes,
    StringPrototypeStartsWith,
    StringPrototypeEndsWith,
    StringPrototypeSlice,
    StringPrototypeSubstring,
    FunctionPrototypeCall,
    FunctionPrototypeApply,
    ObjectDefineProperty,
    ObjectGetOwnPropertyDescriptor,
    ReflectDefineProperty,
    GeneratorPrototypeReturn,
    GeneratorPrototypeThrow,
    IteratorPrototypeIterator,
    // Append new intrinsic kinds: discriminants participate in replay hashes.
    ArrayPrototypeIndexOf,
    ArrayPrototypeLastIndexOf,
    ArrayPrototypeIncludes,
}

/// First-class builtin callable value with the module provenance needed for
/// deterministic CommonJS resolution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BuiltinFunction {
    pub kind: BuiltinFunctionKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module_specifier: String,
    /// Promise handle or resolving-pair ID a resolve/reject function is bound to.
    /// `None` for every ordinary builtin; `skip_serializing_if` keeps existing
    /// serialized forms byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_object: Option<u32>,
}

impl BuiltinFunction {
    pub(crate) fn display_name(&self) -> &'static str {
        match self.kind {
            BuiltinFunctionKind::Require => "require",
            BuiltinFunctionKind::StringPrototypeCharAt => "charAt",
            BuiltinFunctionKind::StringPrototypeCharCodeAt => "charCodeAt",
            BuiltinFunctionKind::StringPrototypeCodePointAt => "codePointAt",
            BuiltinFunctionKind::StringPrototypeAt => "at",
            BuiltinFunctionKind::StringPrototypeIsWellFormed => "isWellFormed",
            BuiltinFunctionKind::StringPrototypeToWellFormed => "toWellFormed",
            BuiltinFunctionKind::ArrayIsArray => "isArray",
            BuiltinFunctionKind::Symbol => "Symbol",
            BuiltinFunctionKind::SymbolFor => "for",
            BuiltinFunctionKind::SymbolKeyFor => "keyFor",
            BuiltinFunctionKind::SymbolPrototypeToString => "toString",
            BuiltinFunctionKind::GeneratorPrototypeNext => "next",
            BuiltinFunctionKind::GeneratorPrototypeReturn => "return",
            BuiltinFunctionKind::GeneratorPrototypeThrow => "throw",
            BuiltinFunctionKind::IteratorPrototypeIterator => "[Symbol.iterator]",
            BuiltinFunctionKind::PromiseCapabilityResolve => "resolve",
            BuiltinFunctionKind::PromiseCapabilityReject => "reject",
            BuiltinFunctionKind::PromisePrototypeThen => "then",
            BuiltinFunctionKind::PromisePrototypeCatch => "catch",
            BuiltinFunctionKind::PromisePrototypeFinally => "finally",
            BuiltinFunctionKind::PromiseResolveFunction => "resolve",
            BuiltinFunctionKind::PromiseRejectFunction => "reject",
            BuiltinFunctionKind::AsyncGeneratorPrototypeNext => "next",
            BuiltinFunctionKind::AsyncGeneratorPrototypeReturn => "return",
            BuiltinFunctionKind::AsyncGeneratorPrototypeThrow => "throw",
            BuiltinFunctionKind::AsyncIteratorPrototypeAsyncIterator => "[Symbol.asyncIterator]",
            BuiltinFunctionKind::ArrayPrototypePush => "push",
            BuiltinFunctionKind::ArrayPrototypePop => "pop",
            BuiltinFunctionKind::ArrayPrototypeJoin => "join",
            BuiltinFunctionKind::ArrayPrototypeMap => "map",
            BuiltinFunctionKind::ArrayPrototypeFilter => "filter",
            BuiltinFunctionKind::ArrayPrototypeForEach => "forEach",
            BuiltinFunctionKind::ArrayPrototypeSome => "some",
            BuiltinFunctionKind::ArrayPrototypeEvery => "every",
            BuiltinFunctionKind::ArrayPrototypeFind => "find",
            BuiltinFunctionKind::ArrayPrototypeFindIndex => "findIndex",
            BuiltinFunctionKind::ArrayPrototypeReduce => "reduce",
            BuiltinFunctionKind::ArrayPrototypeReduceRight => "reduceRight",
            BuiltinFunctionKind::ArrayPrototypeIndexOf => "indexOf",
            BuiltinFunctionKind::ArrayPrototypeLastIndexOf => "lastIndexOf",
            BuiltinFunctionKind::ArrayPrototypeIncludes => "includes",
            BuiltinFunctionKind::StringPrototypeIndexOf => "indexOf",
            BuiltinFunctionKind::StringPrototypeLastIndexOf => "lastIndexOf",
            BuiltinFunctionKind::StringPrototypeIncludes => "includes",
            BuiltinFunctionKind::StringPrototypeStartsWith => "startsWith",
            BuiltinFunctionKind::StringPrototypeEndsWith => "endsWith",
            BuiltinFunctionKind::StringPrototypeSlice => "slice",
            BuiltinFunctionKind::StringPrototypeSubstring => "substring",
            BuiltinFunctionKind::FunctionPrototypeCall => "call",
            BuiltinFunctionKind::FunctionPrototypeApply => "apply",
            BuiltinFunctionKind::ObjectDefineProperty => "defineProperty",
            BuiltinFunctionKind::ObjectGetOwnPropertyDescriptor => "getOwnPropertyDescriptor",
            BuiltinFunctionKind::ReflectDefineProperty => "defineProperty",
        }
    }
}

/// Runtime value for the ES2020 object model.
///
/// This mirrors every baseline interpreter value without coercion and keeps
/// `Object` typed via `ObjectHandle`. New variants are appended so existing
/// serialized variant ordinals remain stable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum JsValue {
    Undefined,
    Null,
    Bool(bool),
    Int(i64),
    /// IEEE 754 floating-point, stored as bits for Eq/Ord derivation.
    /// Use `f64::from_bits()` to recover the value.
    Float(u64),
    /// String. [`JsString`]-backed for lone-surrogate exactness (bd-2vzgi);
    /// property keys intentionally remain `String` (lossy projection), the
    /// same documented boundary as the engine.
    Str(JsString),
    Symbol(SymbolId),
    Object(ObjectHandle),
    Function(u32),
    /// A reference to a promise in the owning runtime's promise store.
    /// Keeping the handle distinct from object/function handles preserves
    /// identity when a promise is itself a rejection reason.
    Promise(u32),
    Closure(u32),
    Iterator(u32),
    GeneratorFunction(u32),
    Generator(u32),
    AsyncFunction(u32),
    AsyncFunctionObject(u32),
    AsyncGeneratorFunction(u32),
    AsyncGeneratorObject(u32),
    BuiltinFunction(BuiltinFunction),
}

impl JsValue {
    /// Convenience constructor funneling any string-ish payload into the
    /// canonical [`JsString`] backing (mirrors `Value::str`).
    pub fn str(value: impl Into<JsString>) -> Self {
        Self::Str(value.into())
    }

    pub fn is_object(&self) -> bool {
        matches!(
            self,
            Self::Object(_)
                | Self::Promise(_)
                | Self::Function(_)
                | Self::Closure(_)
                | Self::Iterator(_)
                | Self::GeneratorFunction(_)
                | Self::Generator(_)
                | Self::AsyncFunction(_)
                | Self::AsyncFunctionObject(_)
                | Self::AsyncGeneratorFunction(_)
                | Self::AsyncGeneratorObject(_)
                | Self::BuiltinFunction(_)
        )
    }

    pub fn is_callable(&self) -> bool {
        matches!(
            self,
            Self::Function(_)
                | Self::Closure(_)
                | Self::GeneratorFunction(_)
                | Self::AsyncFunction(_)
                | Self::AsyncGeneratorFunction(_)
                | Self::BuiltinFunction(_)
        )
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Undefined => "undefined",
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) | Self::Float(_) => "number",
            Self::Str(_) => "string",
            Self::Symbol(_) => "symbol",
            Self::Object(_)
            | Self::Promise(_)
            | Self::Iterator(_)
            | Self::Generator(_)
            | Self::AsyncFunctionObject(_)
            | Self::AsyncGeneratorObject(_) => "object",
            Self::Function(_)
            | Self::Closure(_)
            | Self::GeneratorFunction(_)
            | Self::AsyncFunction(_)
            | Self::AsyncGeneratorFunction(_)
            | Self::BuiltinFunction(_) => "function",
        }
    }

    /// Check if this value is NaN.
    pub fn is_nan(&self) -> bool {
        matches!(self, Self::Float(bits) if f64::from_bits(*bits).is_nan())
    }

    /// Check if this value is finite (not NaN, not Infinity).
    pub fn is_finite(&self) -> bool {
        match self {
            Self::Int(_) => true,
            Self::Float(bits) => {
                let v = f64::from_bits(*bits);
                !v.is_nan() && !v.is_infinite()
            }
            _ => false,
        }
    }

    /// Create a Float from an f64.
    pub fn from_f64(v: f64) -> Self {
        Self::Float(v.to_bits())
    }

    /// Get the f64 value if this is a Float.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(bits) => Some(f64::from_bits(*bits)),
            Self::Int(n) => Some(*n as f64),
            _ => None,
        }
    }

    /// SameValue comparison (ES2020 §7.2.10).
    pub fn same_value(&self, other: &Self) -> bool {
        self == other
    }
}

impl fmt::Display for JsValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Undefined => write!(f, "undefined"),
            Self::Null => write!(f, "null"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(n) => write!(f, "{n}"),
            Self::Float(bits) => {
                let v = f64::from_bits(*bits);
                if v.is_nan() {
                    write!(f, "NaN")
                } else if v.is_infinite() {
                    if v.is_sign_positive() {
                        write!(f, "Infinity")
                    } else {
                        write!(f, "-Infinity")
                    }
                } else if v == 0.0 && v.is_sign_negative() {
                    write!(f, "0") // -0 displays as "0"
                } else {
                    write!(f, "{v}")
                }
            }
            Self::Str(s) => write!(f, "{s}"),
            Self::Symbol(id) => write!(f, "Symbol({})", id.0),
            Self::Object(h) => write!(f, "[object#{}]", h.0),
            Self::Function(idx) => write!(f, "[function#{idx}]"),
            Self::Promise(_) => write!(f, "[object Promise]"),
            Self::Closure(idx) => write!(f, "[closure#{idx}]"),
            Self::Iterator(idx) => write!(f, "[iterator#{idx}]"),
            Self::GeneratorFunction(idx) => write!(f, "[generatorfunction#{idx}]"),
            Self::Generator(idx) => write!(f, "[generator#{idx}]"),
            Self::AsyncFunction(idx) => write!(f, "[asyncfunction#{idx}]"),
            Self::AsyncFunctionObject(idx) => write!(f, "[asyncfunctionobject#{idx}]"),
            Self::AsyncGeneratorFunction(idx) => write!(f, "[asyncgeneratorfunction#{idx}]"),
            Self::AsyncGeneratorObject(idx) => write!(f, "[asyncgeneratorobject#{idx}]"),
            Self::BuiltinFunction(builtin) => write!(f, "[builtin:{}]", builtin.display_name()),
        }
    }
}

// ---------------------------------------------------------------------------
// PropertyDescriptor
// ---------------------------------------------------------------------------

/// ES2020 property descriptor (§6.2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PropertyDescriptor {
    /// Data descriptor: has `value` and `writable`.
    Data {
        value: JsValue,
        writable: bool,
        enumerable: bool,
        configurable: bool,
    },
    /// Accessor descriptor: has `get` and/or `set`.
    Accessor {
        get: Option<ObjectHandle>,
        set: Option<ObjectHandle>,
        enumerable: bool,
        configurable: bool,
    },
}

impl PropertyDescriptor {
    /// Create a default data descriptor (writable, enumerable, configurable).
    pub fn data(value: JsValue) -> Self {
        Self::Data {
            value,
            writable: true,
            enumerable: true,
            configurable: true,
        }
    }

    /// Create a non-writable, non-enumerable, non-configurable data descriptor.
    pub fn data_frozen(value: JsValue) -> Self {
        Self::Data {
            value,
            writable: false,
            enumerable: false,
            configurable: false,
        }
    }

    /// Is this descriptor configurable?
    pub fn is_configurable(&self) -> bool {
        match self {
            Self::Data { configurable, .. } | Self::Accessor { configurable, .. } => *configurable,
        }
    }

    /// Is this descriptor enumerable?
    pub fn is_enumerable(&self) -> bool {
        match self {
            Self::Data { enumerable, .. } | Self::Accessor { enumerable, .. } => *enumerable,
        }
    }

    /// Is this a data descriptor?
    pub fn is_data(&self) -> bool {
        matches!(self, Self::Data { .. })
    }

    /// Is this an accessor descriptor?
    pub fn is_accessor(&self) -> bool {
        matches!(self, Self::Accessor { .. })
    }

    /// Get the value if this is a data descriptor.
    pub fn value(&self) -> Option<&JsValue> {
        match self {
            Self::Data { value, .. } => Some(value),
            Self::Accessor { .. } => None,
        }
    }

    /// Is this a data descriptor with writable=true?
    pub fn is_writable(&self) -> bool {
        match self {
            Self::Data { writable, .. } => *writable,
            Self::Accessor { .. } => false,
        }
    }

    /// Make this descriptor non-configurable.
    pub fn set_non_configurable(&mut self) {
        match self {
            Self::Data { configurable, .. } | Self::Accessor { configurable, .. } => {
                *configurable = false;
            }
        }
    }

    /// Make this data descriptor non-writable (no-op for accessors).
    pub fn set_non_writable(&mut self) {
        if let Self::Data { writable, .. } = self {
            *writable = false;
        }
    }

    /// Make this descriptor non-enumerable.
    pub fn set_non_enumerable(&mut self) {
        match self {
            Self::Data { enumerable, .. } | Self::Accessor { enumerable, .. } => {
                *enumerable = false;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ObjectError
// ---------------------------------------------------------------------------

/// Errors from object model operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectError {
    /// TypeError per ES2020 spec.
    TypeError(String),
    /// Object not found in the heap.
    ObjectNotFound(ObjectHandle),
    /// Proxy has been revoked.
    ProxyRevoked,
    /// Prototype chain cycle detected.
    PrototypeCycleDetected,
    /// Maximum prototype chain depth exceeded.
    PrototypeChainTooDeep { depth: u32, max: u32 },
}

impl fmt::Display for ObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TypeError(msg) => write!(f, "TypeError: {msg}"),
            Self::ObjectNotFound(h) => write!(f, "object#{} not found", h.0),
            Self::ProxyRevoked => write!(f, "TypeError: proxy has been revoked"),
            Self::PrototypeCycleDetected => write!(f, "TypeError: prototype chain cycle detected"),
            Self::PrototypeChainTooDeep { depth, max } => {
                write!(
                    f,
                    "TypeError: prototype chain depth {depth} exceeds max {max}"
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// OrdinaryObject — the core ES2020 object
// ---------------------------------------------------------------------------

/// Maximum prototype chain depth to prevent infinite loops.
const MAX_PROTOTYPE_CHAIN_DEPTH: u32 = 1024;

/// An ordinary ES2020 object with internal slots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrdinaryObject {
    /// `[[Prototype]]` internal slot (null means end of chain).
    pub prototype: Option<ObjectHandle>,
    /// `[[Extensible]]` internal slot.
    pub extensible: bool,
    /// Own properties with descriptors, keyed by PropertyKey and retaining
    /// ECMAScript-observable creation order.
    pub properties: OrderedProperties,
    /// `[[Class]]` tag for intrinsic identification.
    pub class_tag: Option<String>,
    /// Is this object callable (i.e. a function)?
    pub callable: bool,
    /// Is this object a constructor?
    pub constructable: bool,
}

impl Default for OrdinaryObject {
    fn default() -> Self {
        Self {
            prototype: None,
            extensible: true,
            properties: OrderedProperties::new(),
            class_tag: None,
            callable: false,
            constructable: false,
        }
    }
}

impl OrdinaryObject {
    /// Create a new ordinary object with the given prototype.
    pub fn with_prototype(proto: Option<ObjectHandle>) -> Self {
        Self {
            prototype: proto,
            ..Self::default()
        }
    }

    // -- [[GetOwnProperty]] (§9.1.1) ---------------------------------------

    /// `[[GetOwnProperty]](P)` — return the own property descriptor for `key`.
    pub fn get_own_property(&self, key: &PropertyKey) -> Option<&PropertyDescriptor> {
        self.properties.get(key)
    }

    // -- [[HasProperty]] (§9.1.7) ------------------------------------------

    /// `[[HasOwnProperty]](P)` — does this object have an own property `key`?
    pub fn has_own_property(&self, key: &PropertyKey) -> bool {
        self.properties.contains_key(key)
    }

    // -- [[DefineOwnProperty]] (§9.1.6) ------------------------------------

    /// `[[DefineOwnProperty]](P, Desc)` — define or update a property.
    ///
    /// Returns `Ok(true)` if the property was successfully defined,
    /// `Ok(false)` if rejected (non-configurable conflict), or
    /// `Err` for type errors.
    pub fn define_own_property(
        &mut self,
        key: PropertyKey,
        desc: PropertyDescriptor,
    ) -> Result<bool, ObjectError> {
        if let Some(current) = self.properties.get(&key) {
            // Existing property — check compatibility.
            if !current.is_configurable() {
                // Non-configurable: reject any change that would alter configurability
                // or change descriptor type.
                if desc.is_configurable() {
                    return Ok(false);
                }
                // Cannot change enumerable on non-configurable property.
                if desc.is_enumerable() != current.is_enumerable() {
                    return Ok(false);
                }
                // Cannot change data↔accessor type.
                if current.is_data() != desc.is_data() {
                    return Ok(false);
                }
                // For data descriptors: cannot change writable from false to true.
                if let (
                    PropertyDescriptor::Data {
                        writable: current_w,
                        value: current_v,
                        ..
                    },
                    PropertyDescriptor::Data {
                        writable: new_w,
                        value: new_v,
                        ..
                    },
                ) = (current, &desc)
                    && !current_w
                {
                    // Non-writable non-configurable: cannot become writable.
                    if *new_w {
                        return Ok(false);
                    }
                    // Non-writable non-configurable: cannot change value.
                    if !current_v.same_value(new_v) {
                        return Ok(false);
                    }
                }
                // For accessor descriptors: cannot change get/set on non-configurable.
                if let (
                    PropertyDescriptor::Accessor {
                        get: cur_get,
                        set: cur_set,
                        ..
                    },
                    PropertyDescriptor::Accessor {
                        get: new_get,
                        set: new_set,
                        ..
                    },
                ) = (current, &desc)
                    && (cur_get != new_get || cur_set != new_set)
                {
                    return Ok(false);
                }
            }
            // Update is valid.
            self.properties.insert(key, desc);
            Ok(true)
        } else {
            // New property.
            if !self.extensible {
                return Ok(false);
            }
            self.properties.insert(key, desc);
            Ok(true)
        }
    }

    // -- [[Delete]] (§9.1.10) -----------------------------------------------

    /// `[[Delete]](P)` — delete a property. Returns `false` if non-configurable.
    pub fn delete(&mut self, key: &PropertyKey) -> bool {
        if let Some(desc) = self.properties.get(key) {
            if !desc.is_configurable() {
                return false;
            }
        } else {
            // Property doesn't exist — vacuously true.
            return true;
        }
        self.properties.remove(key);
        true
    }

    // -- [[OwnPropertyKeys]] (§9.1.11) -------------------------------------

    /// `[[OwnPropertyKeys]]()` — returns own keys in ES2020 order:
    /// integer indices (sorted numerically), then string keys (in insertion
    /// order), then symbol keys (in insertion order).
    pub fn own_property_keys(&self) -> Vec<PropertyKey> {
        let mut int_keys: Vec<(u64, PropertyKey)> = Vec::new();
        let mut str_keys: Vec<PropertyKey> = Vec::new();
        let mut sym_keys: Vec<PropertyKey> = Vec::new();

        for key in self.properties.keys() {
            match key {
                PropertyKey::String(s) => {
                    if let Ok(n) = s.parse::<u32>()
                        && n < u32::MAX
                        && n.to_string() == *s
                    {
                        int_keys.push((u64::from(n), key.clone()));
                    } else {
                        str_keys.push(key.clone());
                    }
                }
                PropertyKey::Symbol(_) => {
                    sym_keys.push(key.clone());
                }
            }
        }

        int_keys.sort_by_key(|(n, _)| *n);
        let mut result: Vec<PropertyKey> = int_keys.into_iter().map(|(_, k)| k).collect();
        result.extend(str_keys);
        result.extend(sym_keys);
        result
    }

    // -- [[PreventExtensions]] (§9.1.4) ------------------------------------

    /// `[[PreventExtensions]]()` — makes this object non-extensible.
    pub fn prevent_extensions(&mut self) {
        self.extensible = false;
    }

    // -- Freeze/Seal --------------------------------------------------------

    /// `Object.freeze` semantics: make all own properties non-configurable
    /// and data properties non-writable.
    pub fn freeze(&mut self) {
        self.extensible = false;
        for desc in self.properties.values_mut() {
            desc.set_non_configurable();
            desc.set_non_writable();
        }
    }

    /// `Object.seal` semantics: make all own properties non-configurable
    /// but leave writable unchanged.
    pub fn seal(&mut self) {
        self.extensible = false;
        for desc in self.properties.values_mut() {
            desc.set_non_configurable();
        }
    }

    /// Is this object frozen? (non-extensible + all own properties non-configurable
    /// + all data properties non-writable.)
    pub fn is_frozen(&self) -> bool {
        if self.extensible {
            return false;
        }
        self.properties.values().all(|d| {
            if !d.is_configurable() {
                if let PropertyDescriptor::Data { writable, .. } = d {
                    !writable
                } else {
                    true
                }
            } else {
                false
            }
        })
    }

    /// Is this object sealed? (non-extensible + all own properties non-configurable.)
    pub fn is_sealed(&self) -> bool {
        if self.extensible {
            return false;
        }
        self.properties.values().all(|d| !d.is_configurable())
    }
}

// ---------------------------------------------------------------------------
// ProxyObject — ES2020 Proxy
// ---------------------------------------------------------------------------

/// Proxy internal state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyObject {
    /// `[[ProxyTarget]]` — the wrapped target object (None if revoked).
    pub target: Option<ObjectHandle>,
    /// `[[ProxyHandler]]` — the handler object (None if revoked).
    pub handler: Option<ObjectHandle>,
}

impl ProxyObject {
    /// Create a new proxy wrapping `target` with `handler`.
    pub fn new(target: ObjectHandle, handler: ObjectHandle) -> Self {
        Self {
            target: Some(target),
            handler: Some(handler),
        }
    }

    /// Revoke this proxy.
    pub fn revoke(&mut self) {
        self.target = None;
        self.handler = None;
    }

    /// Is this proxy revoked?
    pub fn is_revoked(&self) -> bool {
        self.target.is_none()
    }

    /// Get the target, or `ProxyRevoked` error.
    pub fn target(&self) -> Result<ObjectHandle, ObjectError> {
        self.target.ok_or(ObjectError::ProxyRevoked)
    }

    /// Get the handler, or `ProxyRevoked` error.
    pub fn handler(&self) -> Result<ObjectHandle, ObjectError> {
        self.handler.ok_or(ObjectError::ProxyRevoked)
    }
}

// ---------------------------------------------------------------------------
// ManagedObject — union of ordinary and proxy
// ---------------------------------------------------------------------------

/// A managed object: either ordinary or a Proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ManagedObject {
    Ordinary(OrdinaryObject),
    Proxy(ProxyObject),
}

impl ManagedObject {
    /// Get the ordinary object, if this is one.
    pub fn as_ordinary(&self) -> Option<&OrdinaryObject> {
        match self {
            Self::Ordinary(o) => Some(o),
            Self::Proxy(_) => None,
        }
    }

    /// Get a mutable ordinary object, if this is one.
    pub fn as_ordinary_mut(&mut self) -> Option<&mut OrdinaryObject> {
        match self {
            Self::Ordinary(o) => Some(o),
            Self::Proxy(_) => None,
        }
    }

    /// Get the proxy object, if this is one.
    pub fn as_proxy(&self) -> Option<&ProxyObject> {
        match self {
            Self::Proxy(p) => Some(p),
            Self::Ordinary(_) => None,
        }
    }

    /// Get a mutable proxy object, if this is one.
    pub fn as_proxy_mut(&mut self) -> Option<&mut ProxyObject> {
        match self {
            Self::Proxy(p) => Some(p),
            Self::Ordinary(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// ObjectHeap — the managed object store
// ---------------------------------------------------------------------------

/// The object heap: arena of managed objects.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObjectHeap {
    objects: Vec<ManagedObject>,
    /// Next symbol id (after well-known symbols).
    next_symbol: u32,
}

impl ObjectHeap {
    /// Create a new empty heap.
    pub fn new() -> Self {
        Self {
            objects: Vec::new(),
            // Well-known symbols occupy 1..=13.
            next_symbol: 14,
        }
    }

    /// Allocate a new ordinary object with the given prototype.
    pub fn alloc(&mut self, proto: Option<ObjectHandle>) -> ObjectHandle {
        let handle = ObjectHandle(
            u32::try_from(self.objects.len())
                .expect("mathematically impossible via instruction budget"),
        );
        self.objects
            .push(ManagedObject::Ordinary(OrdinaryObject::with_prototype(
                proto,
            )));
        handle
    }

    /// Allocate a new ordinary object with default (no prototype).
    pub fn alloc_plain(&mut self) -> ObjectHandle {
        self.alloc(None)
    }

    /// Allocate a Proxy object.
    pub fn alloc_proxy(&mut self, target: ObjectHandle, handler: ObjectHandle) -> ObjectHandle {
        let handle = ObjectHandle(
            u32::try_from(self.objects.len())
                .expect("mathematically impossible via instruction budget"),
        );
        self.objects
            .push(ManagedObject::Proxy(ProxyObject::new(target, handler)));
        handle
    }

    /// Allocate a new unique symbol id.
    pub fn alloc_symbol(&mut self) -> SymbolId {
        let id = SymbolId(self.next_symbol);
        self.next_symbol = self
            .next_symbol
            .checked_add(1)
            .expect("mathematically impossible via instruction budget");
        id
    }

    /// Get a reference to a managed object.
    pub fn get(&self, handle: ObjectHandle) -> Result<&ManagedObject, ObjectError> {
        self.objects
            .get(handle.0 as usize)
            .ok_or(ObjectError::ObjectNotFound(handle))
    }

    /// Get a mutable reference to a managed object.
    pub fn get_mut(&mut self, handle: ObjectHandle) -> Result<&mut ManagedObject, ObjectError> {
        self.objects
            .get_mut(handle.0 as usize)
            .ok_or(ObjectError::ObjectNotFound(handle))
    }

    /// Number of objects allocated.
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Is the heap empty?
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    // -- High-level operations requiring heap access ------------------------

    /// `[[Get]](O, P)` — get a property, walking the prototype chain.
    pub fn get_property(
        &self,
        handle: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<JsValue, ObjectError> {
        let mut current = Some(handle);
        let mut depth: u32 = 0;
        let mut visited = BTreeSet::new();

        while let Some(h) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                return Err(ObjectError::PrototypeChainTooDeep {
                    depth,
                    max: MAX_PROTOTYPE_CHAIN_DEPTH,
                });
            }
            if !visited.insert(h) {
                return Err(ObjectError::PrototypeCycleDetected);
            }

            let obj = self.get(h)?;
            match obj {
                ManagedObject::Ordinary(o) => {
                    if let Some(desc) = o.get_own_property(key) {
                        return match desc {
                            PropertyDescriptor::Data { value, .. } => Ok(value.clone()),
                            PropertyDescriptor::Accessor { get, .. } => {
                                // Accessor: return the getter handle as a marker.
                                // Actual getter invocation is done by the interpreter.
                                match get {
                                    Some(getter) => Ok(JsValue::Object(*getter)),
                                    None => Ok(JsValue::Undefined),
                                }
                            }
                        };
                    }
                    current = o.prototype;
                }
                ManagedObject::Proxy(_) => {
                    // Proxy get trap must be handled by the interpreter.
                    // Return a sentinel or handle at interpreter level.
                    return Err(ObjectError::TypeError(
                        "proxy get trap must be handled by interpreter".to_string(),
                    ));
                }
            }
            depth += 1;
        }

        // Reached end of prototype chain.
        Ok(JsValue::Undefined)
    }

    /// `[[Set]](O, P, V)` — set a property (own property only for now).
    pub fn set_property(
        &mut self,
        handle: ObjectHandle,
        key: PropertyKey,
        value: JsValue,
    ) -> Result<bool, ObjectError> {
        // Check if the target object is frozen
        if self.is_frozen(handle)? {
            // In JavaScript, attempting to set a property on a frozen object:
            // - In strict mode: throws TypeError
            // - In sloppy mode: silently fails (returns false)
            // Reflect.set uses the internal [[Set]] boolean result, so return
            // false here and let strict-mode callers decide whether to throw.
            return Ok(false);
        }

        // First, traverse prototype chain to determine what should happen.
        let mut current = Some(handle);
        let mut depth: u32 = 0;
        let mut visited = BTreeSet::new();

        while let Some(h) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                return Err(ObjectError::PrototypeChainTooDeep {
                    depth,
                    max: MAX_PROTOTYPE_CHAIN_DEPTH,
                });
            }
            if !visited.insert(h) {
                return Err(ObjectError::PrototypeCycleDetected);
            }

            let obj = self.get(h)?;
            match obj {
                ManagedObject::Ordinary(o) => {
                    if let Some(desc) = o.get_own_property(&key) {
                        if desc.is_accessor() {
                            return Err(ObjectError::TypeError(
                                "accessor set must be handled by interpreter".to_string(),
                            ));
                        }
                        if !desc.is_writable() {
                            return Ok(false); // Non-writable property found on object or its prototype chain
                        }
                        // We found a writable data property on the prototype chain, or on the object itself.
                        break;
                    }
                    current = o.prototype;
                }
                ManagedObject::Proxy(_) => {
                    return Err(ObjectError::TypeError(
                        "proxy set trap must be handled by interpreter".to_string(),
                    ));
                }
            }
            depth += 1;
        }

        // We verified there are no blocking properties on the prototype chain.
        // Now set the property on the *original* object handle.
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                if o.properties.contains_key(&key) {
                    if let Some(PropertyDescriptor::Data { value: v, .. }) =
                        o.properties.get_mut(&key)
                    {
                        *v = value;
                        return Ok(true);
                    }
                } else if o.extensible {
                    o.properties.insert(key, PropertyDescriptor::data(value));
                    return Ok(true);
                }
                Ok(false)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "Proxy set not supported yet".to_string(),
            )),
        }
    }

    /// `[[HasProperty]](O, P)` — check if property exists (walks prototype chain).
    pub fn has_property(
        &self,
        handle: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<bool, ObjectError> {
        let mut current = Some(handle);
        let mut depth: u32 = 0;
        let mut visited = BTreeSet::new();

        while let Some(h) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                return Err(ObjectError::PrototypeChainTooDeep {
                    depth,
                    max: MAX_PROTOTYPE_CHAIN_DEPTH,
                });
            }
            if !visited.insert(h) {
                return Err(ObjectError::PrototypeCycleDetected);
            }

            let obj = self.get(h)?;
            match obj {
                ManagedObject::Ordinary(o) => {
                    if o.has_own_property(key) {
                        return Ok(true);
                    }
                    current = o.prototype;
                }
                ManagedObject::Proxy(_) => {
                    return Err(ObjectError::TypeError(
                        "proxy has trap must be handled by interpreter".to_string(),
                    ));
                }
            }
            depth += 1;
        }
        Ok(false)
    }

    /// `[[Delete]](O, P)` — delete a property.
    pub fn delete_property(
        &mut self,
        handle: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<bool, ObjectError> {
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.delete(key)),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy deleteProperty trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.getPrototypeOf(O)`.
    pub fn get_prototype_of(
        &self,
        handle: ObjectHandle,
    ) -> Result<Option<ObjectHandle>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.prototype),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy getPrototypeOf trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.setPrototypeOf(O, proto)`.
    pub fn set_prototype_of(
        &mut self,
        handle: ObjectHandle,
        proto: Option<ObjectHandle>,
    ) -> Result<bool, ObjectError> {
        // Check for cycles.
        if let Some(p) = proto {
            let mut current = Some(p);
            let mut visited = BTreeSet::new();
            let mut depth: u32 = 0;
            visited.insert(handle);
            while let Some(h) = current {
                if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                    return Err(ObjectError::PrototypeChainTooDeep {
                        depth,
                        max: MAX_PROTOTYPE_CHAIN_DEPTH,
                    });
                }
                if !visited.insert(h) {
                    return Err(ObjectError::PrototypeCycleDetected);
                }
                let obj = self.get(h)?;
                match obj {
                    ManagedObject::Ordinary(o) => current = o.prototype,
                    ManagedObject::Proxy(_) => break,
                }
                depth += 1;
            }
        }

        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                if !o.extensible {
                    // Non-extensible: can only set prototype to current value.
                    if o.prototype == proto {
                        return Ok(true);
                    }
                    return Ok(false);
                }
                o.prototype = proto;
                Ok(true)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy setPrototypeOf trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.isExtensible(O)`.
    pub fn is_extensible(&self, handle: ObjectHandle) -> Result<bool, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.extensible),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy isExtensible trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.preventExtensions(O)`.
    pub fn prevent_extensions(&mut self, handle: ObjectHandle) -> Result<bool, ObjectError> {
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                o.prevent_extensions();
                Ok(true)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy preventExtensions trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.defineProperty(O, P, Desc)`.
    pub fn define_property(
        &mut self,
        handle: ObjectHandle,
        key: PropertyKey,
        desc: PropertyDescriptor,
    ) -> Result<bool, ObjectError> {
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => o.define_own_property(key, desc),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy defineProperty trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.getOwnPropertyDescriptor(O, P)`.
    pub fn get_own_property_descriptor(
        &self,
        handle: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<Option<PropertyDescriptor>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.get_own_property(key).cloned()),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy getOwnPropertyDescriptor trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.values(O)` — enumerable own values.
    pub fn values(&self, handle: ObjectHandle) -> Result<Vec<JsValue>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                let result = o
                    .own_property_keys()
                    .into_iter()
                    .filter(|k| matches!(k, PropertyKey::String(_)))
                    .filter_map(|k| {
                        o.properties.get(&k).and_then(|d| {
                            if d.is_enumerable() {
                                d.value().cloned()
                            } else {
                                None
                            }
                        })
                    })
                    .collect();
                Ok(result)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy ownKeys trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.entries(O)` — enumerable own `[key, value]` pairs.
    pub fn entries(&self, handle: ObjectHandle) -> Result<Vec<(String, JsValue)>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                let result = o
                    .own_property_keys()
                    .into_iter()
                    .filter_map(|k| match &k {
                        PropertyKey::String(s) => o.properties.get(&k).and_then(|d| {
                            if d.is_enumerable() {
                                d.value().map(|v| (s.clone(), v.clone()))
                            } else {
                                None
                            }
                        }),
                        PropertyKey::Symbol(_) => None,
                    })
                    .collect();
                Ok(result)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy ownKeys trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.defineProperties(O, props)` — define multiple properties.
    pub fn define_properties(
        &mut self,
        handle: ObjectHandle,
        props: Vec<(PropertyKey, PropertyDescriptor)>,
    ) -> Result<bool, ObjectError> {
        for (key, desc) in props {
            if !self.define_property(handle, key, desc)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `Object.getOwnPropertyDescriptors(O)` — all own property descriptors.
    pub fn get_own_property_descriptors(
        &self,
        handle: ObjectHandle,
    ) -> Result<Vec<(PropertyKey, PropertyDescriptor)>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o
                .own_property_keys()
                .into_iter()
                .filter_map(|k| o.properties.get(&k).map(|d| (k, d.clone())))
                .collect()),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy getOwnPropertyDescriptor trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `for...in` enumeration: walk prototype chain, collect enumerable
    /// string keys in ES2020 order, skipping shadowed keys.
    pub fn for_in_keys(&self, handle: ObjectHandle) -> Result<Vec<String>, ObjectError> {
        let mut result = Vec::new();
        let mut seen = BTreeSet::<PropertyKey>::new();
        let mut current = Some(handle);
        let mut depth: u32 = 0;
        let mut visited = BTreeSet::new();

        while let Some(h) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                return Err(ObjectError::PrototypeChainTooDeep {
                    depth,
                    max: MAX_PROTOTYPE_CHAIN_DEPTH,
                });
            }
            if !visited.insert(h) {
                return Err(ObjectError::PrototypeCycleDetected);
            }

            let obj = self.get(h)?;
            match obj {
                ManagedObject::Ordinary(o) => {
                    for k in o.own_property_keys() {
                        if seen.contains(&k) {
                            continue; // shadowed by own property higher in chain
                        }
                        seen.insert(k.clone());
                        if let PropertyKey::String(ref s) = k
                            && let Some(d) = o.properties.get(&k)
                            && d.is_enumerable()
                        {
                            result.push(s.clone());
                        }
                    }
                    current = o.prototype;
                }
                ManagedObject::Proxy(_) => {
                    return Err(ObjectError::TypeError(
                        "proxy ownKeys trap must be handled by interpreter".to_string(),
                    ));
                }
            }
            depth += 1;
        }
        Ok(result)
    }

    /// `Object.keys(O)` — enumerable own string keys.
    pub fn keys(&self, handle: ObjectHandle) -> Result<Vec<String>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                let result = o
                    .own_property_keys()
                    .into_iter()
                    .filter(|k| {
                        if let Some(d) = o.properties.get(k) {
                            d.is_enumerable() && matches!(k, PropertyKey::String(_))
                        } else {
                            false
                        }
                    })
                    .filter_map(|k| match k {
                        PropertyKey::String(s) => Some(s),
                        PropertyKey::Symbol(_) => None,
                    })
                    .collect();
                Ok(result)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy ownKeys trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.freeze(O)`.
    pub fn freeze(&mut self, handle: ObjectHandle) -> Result<(), ObjectError> {
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                o.freeze();
                Ok(())
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "cannot freeze proxy directly".to_string(),
            )),
        }
    }

    /// `Object.seal(O)`.
    pub fn seal(&mut self, handle: ObjectHandle) -> Result<(), ObjectError> {
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                o.seal();
                Ok(())
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "cannot seal proxy directly".to_string(),
            )),
        }
    }

    /// `Object.isFrozen(O)`.
    pub fn is_frozen(&self, handle: ObjectHandle) -> Result<bool, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.is_frozen()),
            ManagedObject::Proxy(_) => Ok(false),
        }
    }

    /// `Object.isSealed(O)`.
    pub fn is_sealed(&self, handle: ObjectHandle) -> Result<bool, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.is_sealed()),
            ManagedObject::Proxy(_) => Ok(false),
        }
    }

    /// `Object.assign(target, ...sources)` — copies own enumerable properties.
    pub fn assign(
        &mut self,
        target: ObjectHandle,
        sources: &[ObjectHandle],
    ) -> Result<(), ObjectError> {
        // Collect source data first to avoid borrow issues.
        let mut all_props: Vec<Vec<(PropertyKey, JsValue)>> = Vec::new();
        for &src in sources {
            let obj = self.get(src)?;
            let pairs = match obj {
                ManagedObject::Ordinary(o) => o
                    .own_property_keys()
                    .into_iter()
                    .filter_map(|k| {
                        o.properties.get(&k).and_then(|d| {
                            if d.is_enumerable() {
                                d.value().map(|v| (k, v.clone()))
                            } else {
                                None
                            }
                        })
                    })
                    .collect(),
                ManagedObject::Proxy(_) => {
                    return Err(ObjectError::TypeError(
                        "Object.assign source cannot be proxy (handled by interpreter)".to_string(),
                    ));
                }
            };
            all_props.push(pairs);
        }

        for props in all_props {
            for (key, value) in props {
                self.set_property(target, key, value)?;
            }
        }
        Ok(())
    }

    /// `Object.create(proto)` — create an object with the given prototype.
    pub fn create(&mut self, proto: Option<ObjectHandle>) -> ObjectHandle {
        self.alloc(proto)
    }

    /// Revoke a proxy object.
    pub fn revoke_proxy(&mut self, handle: ObjectHandle) -> Result<(), ObjectError> {
        let obj = self.get_mut(handle)?;
        match obj {
            ManagedObject::Proxy(p) => {
                p.revoke();
                Ok(())
            }
            ManagedObject::Ordinary(_) => Err(ObjectError::TypeError(
                "cannot revoke non-proxy object".to_string(),
            )),
        }
    }

    /// `Object.is(a, b)` — SameValue comparison.
    pub fn object_is(a: &JsValue, b: &JsValue) -> bool {
        a.same_value(b)
    }

    /// `Object.getOwnPropertyNames(O)` — all own string-keyed property names
    /// (both enumerable and non-enumerable), in ES2020 order.
    pub fn get_own_property_names(&self, handle: ObjectHandle) -> Result<Vec<String>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                let result = o
                    .own_property_keys()
                    .into_iter()
                    .filter_map(|k| match k {
                        PropertyKey::String(s) => Some(s),
                        PropertyKey::Symbol(_) => None,
                    })
                    .collect();
                Ok(result)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy ownKeys trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.getOwnPropertySymbols(O)` — all own symbol-keyed properties.
    pub fn get_own_property_symbols(
        &self,
        handle: ObjectHandle,
    ) -> Result<Vec<SymbolId>, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                let result = o
                    .own_property_keys()
                    .into_iter()
                    .filter_map(|k| match k {
                        PropertyKey::Symbol(id) => Some(id),
                        PropertyKey::String(_) => None,
                    })
                    .collect();
                Ok(result)
            }
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy ownKeys trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Object.fromEntries(entries)` — create an object from key-value pairs.
    pub fn from_entries(&mut self, entries: Vec<(String, JsValue)>) -> ObjectHandle {
        let handle = self.alloc_plain();
        for (key, value) in entries {
            // Ignore errors — fromEntries always creates a plain extensible object.
            let _ = self.set_property(handle, PropertyKey::String(key), value);
        }
        handle
    }

    /// `Object.hasOwn(O, P)` — ES2022 static method, checks own property
    /// without walking prototype chain.
    pub fn has_own(&self, handle: ObjectHandle, key: &PropertyKey) -> Result<bool, ObjectError> {
        let obj = self.get(handle)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.has_own_property(key)),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy getOwnPropertyDescriptor trap must be handled by interpreter".to_string(),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// SymbolRegistry — global symbol table
// ---------------------------------------------------------------------------

/// Global symbol registry for `Symbol.for()` and well-known symbols.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolRegistry {
    /// Description → SymbolId mapping for `Symbol.for()`.
    by_description: BTreeMap<String, SymbolId>,
    /// SymbolId → description mapping for `Symbol.keyFor()`.
    by_id: BTreeMap<SymbolId, String>,
}

impl SymbolRegistry {
    /// Create a new registry with well-known symbols pre-registered.
    pub fn new() -> Self {
        let mut reg = Self::default();
        // Pre-register well-known symbols.
        let well_knowns = [
            (WellKnownSymbol::Iterator, "Symbol.iterator"),
            (WellKnownSymbol::ToPrimitive, "Symbol.toPrimitive"),
            (WellKnownSymbol::HasInstance, "Symbol.hasInstance"),
            (WellKnownSymbol::ToStringTag, "Symbol.toStringTag"),
            (WellKnownSymbol::Species, "Symbol.species"),
            (
                WellKnownSymbol::IsConcatSpreadable,
                "Symbol.isConcatSpreadable",
            ),
            (WellKnownSymbol::Unscopables, "Symbol.unscopables"),
            (WellKnownSymbol::AsyncIterator, "Symbol.asyncIterator"),
            (WellKnownSymbol::Match, "Symbol.match"),
            (WellKnownSymbol::MatchAll, "Symbol.matchAll"),
            (WellKnownSymbol::Replace, "Symbol.replace"),
            (WellKnownSymbol::Search, "Symbol.search"),
            (WellKnownSymbol::Split, "Symbol.split"),
        ];
        for (sym, desc) in well_knowns {
            reg.by_id.insert(sym.id(), desc.to_string());
        }
        reg
    }

    /// `Symbol.for(key)` — get or create a symbol for the given key.
    pub fn symbol_for(&mut self, key: &str, heap: &mut ObjectHeap) -> SymbolId {
        if let Some(&id) = self.by_description.get(key) {
            return id;
        }
        let id = heap.alloc_symbol();
        self.by_description.insert(key.to_string(), id);
        self.by_id.insert(id, key.to_string());
        id
    }

    /// `Symbol.keyFor(sym)` — get the description for a global symbol.
    pub fn key_for(&self, sym: SymbolId) -> Option<&str> {
        self.by_id.get(&sym).map(String::as_str)
    }
}

// ---------------------------------------------------------------------------
// ProxyInvariantChecker — validates Proxy trap results
// ---------------------------------------------------------------------------

/// Proxy invariant checker per ES2020 §9.5.x.
pub struct ProxyInvariantChecker;

impl ProxyInvariantChecker {
    /// Validate `[[GetOwnProperty]]` trap result (§9.5.5).
    pub fn check_get_own_property(
        target: &OrdinaryObject,
        key: &PropertyKey,
        trap_result: &Option<PropertyDescriptor>,
    ) -> Result<(), ObjectError> {
        let target_desc = target.get_own_property(key);

        match (trap_result, target_desc) {
            // Trap reports non-existent but target has non-configurable property.
            (None, Some(td)) if !td.is_configurable() => Err(ObjectError::TypeError(format!(
                "proxy getOwnPropertyDescriptor: cannot report non-configurable property '{key}' as non-existent"
            ))),
            // Trap reports non-existent but target is non-extensible and has the property.
            (None, Some(_)) if !target.extensible => Err(ObjectError::TypeError(format!(
                "proxy getOwnPropertyDescriptor: cannot report existing property '{key}' as non-existent on non-extensible target"
            ))),
            // Trap reports existent but target is non-extensible and doesn't have it.
            (Some(_), None) if !target.extensible => Err(ObjectError::TypeError(format!(
                "proxy getOwnPropertyDescriptor: cannot report property '{key}' as existent on non-extensible target"
            ))),
            // Trap returns non-configurable but target property is configurable (or missing).
            (Some(td), target_d) if !td.is_configurable() => {
                match target_d {
                    Some(existing) if !existing.is_configurable() => {
                        // Both non-configurable: check value compatibility for data descriptors.
                        if let (
                            PropertyDescriptor::Data {
                                value: tv,
                                writable: tw,
                                ..
                            },
                            PropertyDescriptor::Data {
                                value: ev,
                                writable: ew,
                                ..
                            },
                        ) = (td, existing)
                            && !tw
                            && !ew
                            && !tv.same_value(ev)
                        {
                            return Err(ObjectError::TypeError(format!(
                                "proxy getOwnPropertyDescriptor: non-configurable non-writable property '{key}' must have same value"
                            )));
                        }
                        Ok(())
                    }
                    _ => Err(ObjectError::TypeError(format!(
                        "proxy getOwnPropertyDescriptor: cannot return non-configurable descriptor for property '{key}' when target property is configurable or absent"
                    ))),
                }
            }
            _ => Ok(()),
        }
    }

    /// Validate `[[HasProperty]]` trap result (§9.5.7).
    pub fn check_has(
        target: &OrdinaryObject,
        key: &PropertyKey,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if !trap_result {
            if let Some(td) = target.get_own_property(key)
                && !td.is_configurable()
            {
                return Err(ObjectError::TypeError(format!(
                    "proxy has: cannot report non-configurable property '{key}' as non-existent"
                )));
            }
            if !target.extensible && target.has_own_property(key) {
                return Err(ObjectError::TypeError(format!(
                    "proxy has: cannot report property '{key}' as non-existent on non-extensible target"
                )));
            }
        }
        Ok(())
    }

    /// Validate `[[Get]]` trap result (§9.5.8).
    pub fn check_get(
        target: &OrdinaryObject,
        key: &PropertyKey,
        trap_result: &JsValue,
    ) -> Result<(), ObjectError> {
        if let Some(td) = target.get_own_property(key)
            && !td.is_configurable()
        {
            match td {
                PropertyDescriptor::Data {
                    value, writable, ..
                } if !writable && !trap_result.same_value(value) => {
                    return Err(ObjectError::TypeError(format!(
                        "proxy get: non-configurable non-writable property '{key}' must return same value"
                    )));
                }
                PropertyDescriptor::Accessor { get: None, .. }
                    if *trap_result != JsValue::Undefined =>
                {
                    return Err(ObjectError::TypeError(format!(
                        "proxy get: non-configurable accessor property '{key}' with undefined getter must return undefined"
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Validate `[[Set]]` trap result (§9.5.9).
    pub fn check_set(
        target: &OrdinaryObject,
        key: &PropertyKey,
        value: &JsValue,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if trap_result
            && let Some(td) = target.get_own_property(key)
            && !td.is_configurable()
        {
            match td {
                PropertyDescriptor::Data {
                    value: current_val,
                    writable,
                    ..
                } if !writable && !value.same_value(current_val) => {
                    return Err(ObjectError::TypeError(format!(
                        "proxy set: cannot set non-configurable non-writable property '{key}' to different value"
                    )));
                }
                PropertyDescriptor::Accessor { set: None, .. } => {
                    return Err(ObjectError::TypeError(format!(
                        "proxy set: cannot set non-configurable accessor property '{key}' with undefined setter"
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Validate `[[Delete]]` trap result (§9.5.10).
    pub fn check_delete(
        target: &OrdinaryObject,
        key: &PropertyKey,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if trap_result && let Some(td) = target.get_own_property(key) {
            if !td.is_configurable() {
                return Err(ObjectError::TypeError(format!(
                    "proxy deleteProperty: cannot delete non-configurable property '{key}'"
                )));
            }
            // §9.5.10 step 15: non-extensible target with existing property
            if !target.extensible {
                return Err(ObjectError::TypeError(format!(
                    "proxy deleteProperty: cannot report existing property '{key}' as deleted on non-extensible target"
                )));
            }
        }
        Ok(())
    }

    /// Validate `[[OwnKeys]]` trap result (§9.5.11).
    pub fn check_own_keys(
        target: &OrdinaryObject,
        trap_result: &[PropertyKey],
    ) -> Result<(), ObjectError> {
        // Check for duplicates.
        let mut seen = BTreeSet::new();
        for key in trap_result {
            if !seen.insert(key) {
                return Err(ObjectError::TypeError(format!(
                    "proxy ownKeys: duplicate key '{key}'"
                )));
            }
        }

        // All non-configurable keys must be present.
        for (key, desc) in &target.properties {
            if !desc.is_configurable() && !seen.contains(key) {
                return Err(ObjectError::TypeError(format!(
                    "proxy ownKeys: must include non-configurable property '{key}'"
                )));
            }
        }

        // If non-extensible, result must be exact permutation.
        if !target.extensible {
            let target_keys: BTreeSet<&PropertyKey> = target.properties.keys().collect();
            let result_keys: BTreeSet<&PropertyKey> = trap_result.iter().collect();
            if target_keys != result_keys {
                return Err(ObjectError::TypeError(
                    "proxy ownKeys: non-extensible target requires exact key set".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Validate `[[GetPrototypeOf]]` trap result (§9.5.1).
    pub fn check_get_prototype_of(
        target: &OrdinaryObject,
        trap_result: Option<ObjectHandle>,
    ) -> Result<(), ObjectError> {
        if !target.extensible && trap_result != target.prototype {
            return Err(ObjectError::TypeError(
                "proxy getPrototypeOf: non-extensible target must return same prototype"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Validate `[[SetPrototypeOf]]` trap result (§9.5.2).
    pub fn check_set_prototype_of(
        target: &OrdinaryObject,
        new_proto: Option<ObjectHandle>,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if trap_result && !target.extensible && new_proto != target.prototype {
            return Err(ObjectError::TypeError(
                "proxy setPrototypeOf: non-extensible target can only set to current prototype"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Validate `[[IsExtensible]]` trap result (§9.5.3).
    pub fn check_is_extensible(
        target: &OrdinaryObject,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if trap_result != target.extensible {
            return Err(ObjectError::TypeError(
                "proxy isExtensible: must match target extensibility".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate `[[PreventExtensions]]` trap result (§9.5.4).
    pub fn check_prevent_extensions(
        target: &OrdinaryObject,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if trap_result && target.extensible {
            return Err(ObjectError::TypeError(
                "proxy preventExtensions: cannot return true when target is still extensible"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Validate `[[DefineOwnProperty]]` trap result (§9.5.6).
    pub fn check_define_own_property(
        target: &OrdinaryObject,
        key: &PropertyKey,
        desc: &PropertyDescriptor,
        trap_result: bool,
    ) -> Result<(), ObjectError> {
        if trap_result {
            // Cannot add new property to non-extensible target.
            if !target.has_own_property(key) && !target.extensible {
                return Err(ObjectError::TypeError(format!(
                    "proxy defineProperty: cannot add property '{key}' to non-extensible target"
                )));
            }
            // Cannot define non-configurable if target property is configurable or absent.
            if !desc.is_configurable() {
                match target.get_own_property(key) {
                    Some(td) if !td.is_configurable() => {
                        // Both non-configurable: check value compatibility.
                        if let (
                            PropertyDescriptor::Data {
                                value: nv,
                                writable: nw,
                                ..
                            },
                            PropertyDescriptor::Data {
                                value: tv,
                                writable: tw,
                                ..
                            },
                        ) = (desc, td)
                            && !tw
                            && !nw
                            && !nv.same_value(tv)
                        {
                            return Err(ObjectError::TypeError(format!(
                                "proxy defineProperty: cannot change value of non-configurable non-writable property '{key}'"
                            )));
                        }
                    }
                    _ => {
                        return Err(ObjectError::TypeError(format!(
                            "proxy defineProperty: cannot define non-configurable property '{key}' when target property is configurable or absent"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Reflect — ES2020 Reflect namespace
// ---------------------------------------------------------------------------

/// ES2020 `Reflect` namespace — static methods mirroring Proxy traps.
///
/// Each method delegates to the corresponding `ObjectHeap` operation.
/// This provides a uniform API that mirrors the 13 Proxy trap handlers
/// as ordinary functions per ES2020 §26.1.
pub struct Reflect;

impl Reflect {
    /// `Reflect.get(target, propertyKey)` — ES2020 §26.1.6.
    pub fn get(
        heap: &ObjectHeap,
        target: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<JsValue, ObjectError> {
        heap.get_property(target, key)
    }

    /// `Reflect.set(target, propertyKey, value)` — ES2020 §26.1.13.
    pub fn set(
        heap: &mut ObjectHeap,
        target: ObjectHandle,
        key: PropertyKey,
        value: JsValue,
    ) -> Result<bool, ObjectError> {
        heap.set_property(target, key, value)
    }

    /// `Reflect.has(target, propertyKey)` — ES2020 §26.1.9.
    pub fn has(
        heap: &ObjectHeap,
        target: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<bool, ObjectError> {
        heap.has_property(target, key)
    }

    /// `Reflect.deleteProperty(target, propertyKey)` — ES2020 §26.1.4.
    pub fn delete_property(
        heap: &mut ObjectHeap,
        target: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<bool, ObjectError> {
        heap.delete_property(target, key)
    }

    /// `Reflect.ownKeys(target)` — ES2020 §26.1.11.
    pub fn own_keys(
        heap: &ObjectHeap,
        target: ObjectHandle,
    ) -> Result<Vec<PropertyKey>, ObjectError> {
        let obj = heap.get(target)?;
        match obj {
            ManagedObject::Ordinary(o) => Ok(o.own_property_keys()),
            ManagedObject::Proxy(_) => Err(ObjectError::TypeError(
                "proxy ownKeys trap must be handled by interpreter".to_string(),
            )),
        }
    }

    /// `Reflect.getPrototypeOf(target)` — ES2020 §26.1.8.
    pub fn get_prototype_of(
        heap: &ObjectHeap,
        target: ObjectHandle,
    ) -> Result<Option<ObjectHandle>, ObjectError> {
        heap.get_prototype_of(target)
    }

    /// `Reflect.setPrototypeOf(target, proto)` — ES2020 §26.1.14.
    pub fn set_prototype_of(
        heap: &mut ObjectHeap,
        target: ObjectHandle,
        proto: Option<ObjectHandle>,
    ) -> Result<bool, ObjectError> {
        heap.set_prototype_of(target, proto)
    }

    /// `Reflect.isExtensible(target)` — ES2020 §26.1.10.
    pub fn is_extensible(heap: &ObjectHeap, target: ObjectHandle) -> Result<bool, ObjectError> {
        heap.is_extensible(target)
    }

    /// `Reflect.preventExtensions(target)` — ES2020 §26.1.12.
    pub fn prevent_extensions(
        heap: &mut ObjectHeap,
        target: ObjectHandle,
    ) -> Result<bool, ObjectError> {
        heap.prevent_extensions(target)
    }

    /// `Reflect.defineProperty(target, propertyKey, attributes)` — ES2020 §26.1.3.
    pub fn define_property(
        heap: &mut ObjectHeap,
        target: ObjectHandle,
        key: PropertyKey,
        desc: PropertyDescriptor,
    ) -> Result<bool, ObjectError> {
        heap.define_property(target, key, desc)
    }

    /// `Reflect.getOwnPropertyDescriptor(target, propertyKey)` — ES2020 §26.1.7.
    pub fn get_own_property_descriptor(
        heap: &ObjectHeap,
        target: ObjectHandle,
        key: &PropertyKey,
    ) -> Result<Option<PropertyDescriptor>, ObjectError> {
        heap.get_own_property_descriptor(target, key)
    }

    /// `Reflect.apply(target, thisArgument, argumentsList)` — ES2020 §26.1.1.
    ///
    /// Returns the function index and arguments for the interpreter to dispatch.
    /// The actual call is performed by the execution pipeline; this method
    /// validates that the target is callable and returns the components.
    pub fn apply(
        heap: &ObjectHeap,
        target: ObjectHandle,
        this_arg: JsValue,
        args: Vec<JsValue>,
    ) -> Result<ReflectApplyRequest, ObjectError> {
        let obj = heap.get(target)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                if !o.callable {
                    return Err(ObjectError::TypeError(
                        "Reflect.apply: target is not callable".to_string(),
                    ));
                }
                Ok(ReflectApplyRequest {
                    target,
                    this_arg,
                    arguments: args,
                })
            }
            ManagedObject::Proxy(_) => {
                // Proxy apply trap: interpreter must resolve handler.apply trap.
                Ok(ReflectApplyRequest {
                    target,
                    this_arg,
                    arguments: args,
                })
            }
        }
    }

    /// `Reflect.construct(target, argumentsList[, newTarget])` — ES2020 §26.1.2.
    ///
    /// Returns the constructor call request for the interpreter to dispatch.
    /// Validates that target and optional newTarget are constructors.
    pub fn construct(
        heap: &ObjectHeap,
        target: ObjectHandle,
        args: Vec<JsValue>,
        new_target: Option<ObjectHandle>,
    ) -> Result<ReflectConstructRequest, ObjectError> {
        let obj = heap.get(target)?;
        match obj {
            ManagedObject::Ordinary(o) => {
                if !o.constructable {
                    return Err(ObjectError::TypeError(
                        "Reflect.construct: target is not a constructor".to_string(),
                    ));
                }
            }
            ManagedObject::Proxy(_) => {
                // Proxy construct trap: handled by interpreter.
            }
        }

        // Validate newTarget if provided.
        let effective_new_target = if let Some(nt) = new_target {
            let nt_obj = heap.get(nt)?;
            match nt_obj {
                ManagedObject::Ordinary(o) => {
                    if !o.constructable {
                        return Err(ObjectError::TypeError(
                            "Reflect.construct: newTarget is not a constructor".to_string(),
                        ));
                    }
                }
                ManagedObject::Proxy(_) => {
                    // Proxy newTarget: handled by interpreter.
                }
            }
            nt
        } else {
            target
        };

        Ok(ReflectConstructRequest {
            target,
            arguments: args,
            new_target: effective_new_target,
        })
    }
}

// ---------------------------------------------------------------------------
// ReflectApplyRequest / ReflectConstructRequest
// ---------------------------------------------------------------------------

/// Request produced by `Reflect.apply` for the interpreter to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectApplyRequest {
    /// The callable target object.
    pub target: ObjectHandle,
    /// The `this` argument.
    pub this_arg: JsValue,
    /// The arguments list.
    pub arguments: Vec<JsValue>,
}

/// Request produced by `Reflect.construct` for the interpreter to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectConstructRequest {
    /// The constructor target.
    pub target: ObjectHandle,
    /// The arguments list.
    pub arguments: Vec<JsValue>,
    /// The effective newTarget (defaults to target if not specified).
    pub new_target: ObjectHandle,
}

// ---------------------------------------------------------------------------
// ObjectHeap — additional creation helpers
// ---------------------------------------------------------------------------

impl ObjectHeap {
    /// `Object.create(proto, propertiesObject)` — create with prototype and
    /// define properties atomically.
    pub fn create_with_properties(
        &mut self,
        proto: Option<ObjectHandle>,
        properties: Vec<(PropertyKey, PropertyDescriptor)>,
    ) -> Result<ObjectHandle, ObjectError> {
        let handle = self.alloc(proto);
        for (key, desc) in properties {
            self.define_property(handle, key, desc)?;
        }
        Ok(handle)
    }

    /// Allocate a callable (function) object with the given prototype.
    pub fn alloc_callable(&mut self, proto: Option<ObjectHandle>) -> ObjectHandle {
        let handle = ObjectHandle(u32::try_from(self.objects.len()).unwrap_or(u32::MAX));
        let mut obj = OrdinaryObject::with_prototype(proto);
        obj.callable = true;
        self.objects.push(ManagedObject::Ordinary(obj));
        handle
    }

    /// Allocate a constructor object with the given prototype.
    pub fn alloc_constructor(&mut self, proto: Option<ObjectHandle>) -> ObjectHandle {
        let handle = ObjectHandle(u32::try_from(self.objects.len()).unwrap_or(u32::MAX));
        let mut obj = OrdinaryObject::with_prototype(proto);
        obj.callable = true;
        obj.constructable = true;
        self.objects.push(ManagedObject::Ordinary(obj));
        handle
    }

    /// `instanceof` operator check: walks the prototype chain of `obj`
    /// looking for `proto_target`.
    pub fn instance_of(
        &self,
        obj: ObjectHandle,
        proto_target: ObjectHandle,
    ) -> Result<bool, ObjectError> {
        let mut current = self.get_prototype_of(obj)?;
        let mut depth: u32 = 0;
        let mut visited = BTreeSet::new();
        visited.insert(obj);

        while let Some(h) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                return Err(ObjectError::PrototypeChainTooDeep {
                    depth,
                    max: MAX_PROTOTYPE_CHAIN_DEPTH,
                });
            }
            if !visited.insert(h) {
                return Err(ObjectError::PrototypeCycleDetected);
            }
            if h == proto_target {
                return Ok(true);
            }
            current = self.get_prototype_of(h)?;
            depth += 1;
        }
        Ok(false)
    }

    /// Shallow copy of an ordinary object's own enumerable properties
    /// using the spread syntax semantics (`{...source}`).
    pub fn spread_into(
        &mut self,
        target: ObjectHandle,
        source: ObjectHandle,
    ) -> Result<(), ObjectError> {
        // Collect source properties first to avoid borrow conflicts.
        let props: Vec<(PropertyKey, JsValue)> = {
            let obj = self.get(source)?;
            match obj {
                ManagedObject::Ordinary(o) => o
                    .own_property_keys()
                    .into_iter()
                    .filter_map(|k| {
                        o.properties.get(&k).and_then(|d| {
                            if d.is_enumerable() {
                                d.value().map(|v| (k, v.clone()))
                            } else {
                                None
                            }
                        })
                    })
                    .collect(),
                ManagedObject::Proxy(_) => {
                    return Err(ObjectError::TypeError(
                        "spread source cannot be proxy (handled by interpreter)".to_string(),
                    ));
                }
            }
        };

        for (key, value) in props {
            self.set_property(target, key, value)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- helpers --------------------------------------------------------

    fn str_key(s: &str) -> PropertyKey {
        PropertyKey::String(s.to_string())
    }

    fn int_val(n: i64) -> JsValue {
        JsValue::Int(n)
    }

    fn str_val(s: &str) -> JsValue {
        JsValue::str(s)
    }

    #[test]
    fn shift_dense_index_values_moves_values_and_keeps_keys_bd_9vouw_472() {
        let mut map = OrderedStringMap::new();
        map.insert("tag".to_string(), -1);
        for index in 0..5 {
            map.insert(index.to_string(), 10 * index);
        }
        assert!(map.has_index_keys());
        assert_eq!(map.shift_dense_index_values(5), Some(0));
        let entries: Vec<(String, i32)> = map
            .iter()
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        assert_eq!(
            entries,
            [("0", 10), ("1", 20), ("2", 30), ("3", 40), ("tag", -1)]
                .map(|(key, value)| (key.to_string(), value))
        );
        assert_eq!(map.get("3"), Some(&40));
        assert_eq!(map.get_index(4), None);
        assert_eq!(
            map.index_values().copied().collect::<Vec<_>>(),
            [10, 20, 30, 40]
        );

        // A count that is not exactly the index keys, or a hole, changes
        // nothing.
        let before = map.clone();
        assert_eq!(map.shift_dense_index_values(5), None);
        assert_eq!(map.shift_dense_index_values(3), None);
        assert_eq!(map.shift_dense_index_values(0), None);
        map.remove("1");
        let holed = map.clone();
        assert_eq!(map.shift_dense_index_values(3), None);
        assert_eq!(map, holed);
        assert_ne!(map, before);

        let mut single = OrderedStringMap::new();
        single.insert("0".to_string(), 'a');
        assert_eq!(single.shift_dense_index_values(1), Some('a'));
        assert!(!single.has_index_keys());
        assert_eq!(single.len(), 0);
    }

    #[test]
    fn unshift_dense_index_values_prepends_and_keeps_keys_bd_9vouw_472() {
        let mut map = OrderedStringMap::new();
        map.insert("tag".to_string(), -1);
        for index in 0..4 {
            map.insert(index.to_string(), 10 * index);
        }
        assert_eq!(map.unshift_dense_index_values(4, vec![7, 8, 9]), Ok(()));
        let entries: Vec<(String, i32)> = map
            .iter()
            .map(|(key, value)| (key.clone(), *value))
            .collect();
        let expected: Vec<(String, i32)> = [7, 8, 9, 0, 10, 20, 30]
            .into_iter()
            .enumerate()
            .map(|(index, value)| (index.to_string(), value))
            .chain([("tag".to_string(), -1)])
            .collect();
        assert_eq!(entries, expected);
        assert_eq!(map.get("6"), Some(&30));

        // One item onto an empty array, then onto a one-element array.
        let mut empty = OrderedStringMap::new();
        assert_eq!(empty.unshift_dense_index_values(0, vec!['b']), Ok(()));
        assert_eq!(empty.unshift_dense_index_values(1, vec!['a']), Ok(()));
        assert_eq!(empty.index_values().collect::<String>(), "ab");

        // A wrong count or a hole hands the items back and changes nothing.
        let before = map.clone();
        assert_eq!(map.unshift_dense_index_values(6, vec![1]), Err(vec![1]));
        assert_eq!(
            map.unshift_dense_index_values(8, vec![1, 2]),
            Err(vec![1, 2])
        );
        assert_eq!(map, before);
        map.remove("2");
        let holed = map.clone();
        assert_eq!(map.unshift_dense_index_values(7, vec![5]), Err(vec![5]));
        assert_eq!(map, holed);
        // Past the last array index: refused.
        let mut top = OrderedStringMap::new();
        assert_eq!(
            top.unshift_dense_index_values(u32::MAX, vec![1]),
            Err(vec![1])
        );
    }

    #[test]
    fn splice_dense_index_values_matches_vec_splice_bd_9vouw_472() {
        for len in 0..7u32 {
            for start in 0..=len {
                for delete_count in 0..=(len - start) {
                    for count in 0..5i32 {
                        let mut map = OrderedStringMap::new();
                        map.insert("tag".to_string(), -1);
                        let mut model: Vec<i32> = (0..len as i32).map(|value| value * 10).collect();
                        for (index, value) in model.iter().enumerate() {
                            map.insert(index.to_string(), *value);
                        }
                        let items: Vec<i32> = (0..count).map(|value| 100 + value).collect();
                        let removed = map
                            .splice_dense_index_values(len, start, delete_count, items.clone())
                            .expect("dense index keys");
                        let range = start as usize..(start + delete_count) as usize;
                        let expected_removed: Vec<i32> = model.splice(range, items).collect();
                        let case =
                            format!("len {len} start {start} delete {delete_count} items {count}");
                        assert_eq!(removed, expected_removed, "{case}");
                        let entries: Vec<(String, i32)> = map
                            .iter()
                            .map(|(key, value)| (key.clone(), *value))
                            .collect();
                        let expected: Vec<(String, i32)> = model
                            .iter()
                            .enumerate()
                            .map(|(index, value)| (index.to_string(), *value))
                            .chain([("tag".to_string(), -1)])
                            .collect();
                        assert_eq!(entries, expected, "{case}");
                    }
                }
            }
        }

        // A range past the end, a wrong count, a hole or a length past the
        // last index hands the items back and changes nothing.
        let mut map = OrderedStringMap::new();
        for index in 0..4 {
            map.insert(index.to_string(), index);
        }
        let before = map.clone();
        assert_eq!(
            map.splice_dense_index_values(4, 3, 2, vec![9]),
            Err(vec![9])
        );
        assert_eq!(
            map.splice_dense_index_values(5, 0, 1, vec![9]),
            Err(vec![9])
        );
        assert_eq!(map, before);
        map.remove("1");
        let holed = map.clone();
        assert_eq!(
            map.splice_dense_index_values(4, 0, 1, vec![9]),
            Err(vec![9])
        );
        assert_eq!(map, holed);
        let mut top = OrderedStringMap::<i32>::new();
        assert_eq!(
            top.splice_dense_index_values(u32::MAX, u32::MAX, 0, vec![1]),
            Err(vec![1])
        );
    }

    #[test]
    fn named_string_tombstone_rank_select_matches_slot_oracle() {
        fn check(index: &NamedStringTombstones, deleted: &[bool]) {
            let expected: Vec<usize> = deleted
                .iter()
                .enumerate()
                .filter_map(|(position, removed)| (!removed).then_some(position))
                .collect();
            assert_eq!(index.len(), deleted.len() - expected.len());
            let mut prefix = 0;
            for (position, removed) in deleted.iter().enumerate() {
                assert_eq!(index.contains(&position), *removed, "slot {position}");
                assert_eq!(index.deleted_before(position), prefix, "prefix {position}");
                prefix += usize::from(*removed);
            }
            assert_eq!(index.deleted_before(deleted.len()), prefix);
            assert_eq!(index.deleted_before(usize::MAX), prefix);
            for (rank, position) in expected.iter().enumerate() {
                assert_eq!(
                    index.live_slot(rank, deleted.len()),
                    Some(*position),
                    "rank {rank}"
                );
            }
            assert_eq!(index.live_slot(expected.len(), deleted.len()), None);
            assert_eq!(index.live_slot(usize::MAX, deleted.len()), None);
        }

        let mut index = NamedStringTombstones::default();
        let mut deleted = vec![false; 769];
        check(&index, &deleted);
        assert!(index.words.is_empty());
        assert!(index.counts.is_empty());

        // Grow the Fenwick index after earlier words already contain deletes,
        // across both bitmap-word and power-of-two parent boundaries.
        for position in [0, 63, 64, 65, 127, 128, 129, 255, 256, 511, 512, 767, 768] {
            index.insert(position);
            index.insert(position);
            deleted[position] = true;
            check(&index, &deleted);
        }

        // A permutation fills the words in non-monotonic order, including
        // completely deleted words and a final partial word.
        for offset in 0..769 {
            let position = (offset * 397) % 769;
            index.insert(position);
            deleted[position] = true;
            if offset % 29 == 0 || offset == 768 {
                check(&index, &deleted);
            }
        }
        assert!(index.live_slot(0, deleted.len()).is_none());

        index.clear();
        assert!(index.is_empty());
        assert_eq!(index.words.capacity(), 0);
        assert_eq!(index.counts.capacity(), 0);
        deleted.fill(false);
        check(&index, &deleted);
        index.insert(128);
        deleted[128] = true;
        check(&index, &deleted);
    }

    #[test]
    fn insertion_cursors_match_creation_order_under_mutation() {
        fn check(map: &OrderedStringMap<u32>, expected: &[(String, u32)]) {
            assert_eq!(map.len(), expected.len());
            let actual = map
                .iter()
                .map(|(key, value)| (key.clone(), *value))
                .collect::<Vec<_>>();
            assert_eq!(actual.as_slice(), expected);
            for (position, (key, value)) in expected.iter().enumerate() {
                assert_eq!(map.insertion_key_at(position), Some(key));
                assert_eq!(map.insertion_key_position(key), Some(position));
                assert_eq!(map.get(key), Some(value));
            }
            assert_eq!(map.insertion_key_at(expected.len()), None);
            assert_eq!(map.insertion_key_at(usize::MAX), None);
            assert_eq!(map.insertion_key_position("never-present"), None);
        }

        let mut map = OrderedStringMap::new();
        let mut expected = Vec::new();
        for index in 0..320 {
            let key = format!("key-{index}");
            map.insert(key.clone(), index);
            expected.push((key, index));
        }
        check(&map, &expected);

        // Deterministic mixed insert/update/delete order exercises both
        // directions of the cursor index while repeatedly crossing compaction
        // and position-index thresholds.
        let mut state = 0x51a7_9e33_u64;
        for round in 0..1200_u32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let key = format!("key-{}", state % 384);
            if state & 3 == 0 {
                let previous = if let Some((_, value)) =
                    expected.iter_mut().find(|(candidate, _)| candidate == &key)
                {
                    Some(std::mem::replace(value, round))
                } else {
                    expected.push((key.clone(), round));
                    None
                };
                assert_eq!(map.insert(key, round), previous);
            } else {
                let previous = expected
                    .iter()
                    .position(|(candidate, _)| candidate == &key)
                    .map(|position| expected.remove(position).1);
                assert_eq!(map.remove(&key), previous);
            }
            if round % 83 == 0 {
                map.retain(|_, value| *value % 3 != 0);
                expected.retain(|(_, value)| value % 3 != 0);
            }
            if round % 17 == 0 {
                check(&map, &expected);
            }
        }
        check(&map, &expected);

        // Rollback may restore a deleted entry at its former live position.
        if expected.len() >= 4 {
            let position = expected.len() / 2;
            let (key, value) = expected.remove(position);
            assert_eq!(map.remove(&key), Some(value));
            assert_eq!(
                map.insert_exact_at_string_position(JsString::from(&key), value, position),
                None
            );
            expected.insert(position, (key, value));
            check(&map, &expected);
        }

        let serialized = serde_json::to_string(&map).unwrap();
        let restored: OrderedStringMap<u32> = serde_json::from_str(&serialized).unwrap();
        assert_eq!(map, restored);
        check(&restored, &expected);
        map.clear();
        expected.clear();
        check(&map, &expected);
        map.insert("after-clear".to_string(), 42);
        expected.push(("after-clear".to_string(), 42));
        check(&map, &expected);
    }

    #[test]
    fn named_string_deletion_uses_tombstones_and_amortized_compaction() {
        let mut map = OrderedStringMap::new();
        for index in 0..256 {
            map.insert(format!("key-{index}"), index);
        }
        assert!(
            map.sidecars()
                .and_then(|sidecars| sidecars.named_string_positions.as_ref())
                .is_some(),
            "large named carriers build one lookup index"
        );
        for index in 0..100 {
            assert_eq!(map.remove(&format!("key-{index}")), Some(index));
        }
        assert_eq!(map.len(), 156);
        assert_eq!(
            map.named_string_order_slots().len(),
            256,
            "individual deletes must not shift every later key"
        );
        assert_eq!(
            map.sidecars()
                .map(|sidecars| sidecars.named_string_tombstones.len()),
            Some(100)
        );
        assert_eq!(map.keys().next().map(String::as_str), Some("key-100"));
        map.insert("key-0".to_string(), 999);
        assert_eq!(map.keys().last().map(String::as_str), Some("key-0"));
        assert_eq!(map.get("key-0"), Some(&999));
        assert_eq!(map.keys().filter(|key| key.as_str() == "key-0").count(), 1);

        // Crossing the 50% tombstone threshold compacts once rather than once
        // per deletion, while keeping the same observable creation order.
        for index in 100..129 {
            map.remove(&format!("key-{index}"));
        }
        assert!(map.named_string_order_slots().len() < 257);
        assert_eq!(map.keys().next().map(String::as_str), Some("key-129"));
        assert_eq!(map.keys().last().map(String::as_str), Some("key-0"));
    }

    #[test]
    fn insertion_cursor_uses_live_order_across_tombstones_and_readds() {
        let mut map = OrderedStringMap::new();
        for index in 0..96 {
            map.insert(format!("key-{index}"), index);
        }
        for index in [0, 1, 3, 8, 13, 21, 34, 55] {
            assert_eq!(map.remove(&format!("key-{index}")), Some(index));
        }

        let expected = map.keys().cloned().collect::<Vec<_>>();
        for (position, key) in expected.iter().enumerate() {
            assert_eq!(map.insertion_key_at(position), Some(key));
            assert_eq!(map.insertion_key_position(key), Some(position));
        }
        assert_eq!(map.insertion_key_at(expected.len()), None);
        assert_eq!(map.insertion_key_position("missing"), None);

        // Re-adding a tombstoned key appends it and updates both directions.
        map.insert("key-3".to_string(), 999);
        let last = map.len() - 1;
        assert_eq!(
            map.insertion_key_at(last).map(String::as_str),
            Some("key-3")
        );
        assert_eq!(map.insertion_key_position("key-3"), Some(last));
        assert_eq!(map.get("key-3"), Some(&999));
    }

    #[test]
    fn named_string_tombstones_preserve_serde_equality_and_retain_order() {
        let mut tombstoned = OrderedStringMap::new();
        for key in ["a", "b", "c", "d"] {
            tombstoned.insert(key.to_string(), key.len());
        }
        tombstoned.remove("b");
        tombstoned.remove("d");
        let rebuilt =
            OrderedStringMap::from_iter([("a".to_string(), 1usize), ("c".to_string(), 1usize)]);
        assert_eq!(tombstoned, rebuilt);
        assert_eq!(
            serde_json::to_string(&tombstoned).unwrap(),
            serde_json::to_string(&rebuilt).unwrap()
        );
        tombstoned.retain(|key, _| key == "c");
        assert_eq!(
            tombstoned.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["c"]
        );
        assert_eq!(map_slots_check(&tombstoned), vec!["c".to_string()]);
    }

    fn map_slots_check<V>(map: &OrderedStringMap<V>) -> Vec<String> {
        map.named_string_order_slots()
    }

    #[test]
    fn ordered_string_map_small_mode_avoids_duplicate_insertion_order_and_matches_large_equality() {
        let map_size = std::mem::size_of::<OrderedStringMap<u64>>();
        assert!(
            map_size <= 72,
            "OrderedStringMap should omit inline string_insertion_order (<= 72 bytes), got {map_size}"
        );

        let mut small = OrderedStringMap::new();
        small.insert("z".to_string(), 1u64);
        small.insert("a".to_string(), 2);
        small.insert("m".to_string(), 3);
        assert!(matches!(small.by_key, KeyedValues::Small(_)));
        assert!(small.sidecars.is_none());
        assert_eq!(
            small
                .iter()
                .map(|(k, v)| (k.as_str(), *v))
                .collect::<Vec<_>>(),
            vec![("z", 1), ("a", 2), ("m", 3)]
        );
        // Deleting from small storage preserves exact order without allocating sidecars.
        assert_eq!(small.remove("a"), Some(2));
        assert!(small.sidecars.is_none());
        assert_eq!(
            small
                .iter()
                .map(|(k, v)| (k.as_str(), *v))
                .collect::<Vec<_>>(),
            vec![("z", 1), ("m", 3)]
        );

        // Promote a second map past SMALL_KEYED_VALUES, then delete down to the
        // exact same live entries & order: Small and Large must compare equal,
        // and different insertion orders must compare unequal.
        let mut large = OrderedStringMap::new();
        large.insert("z".to_string(), 1u64);
        large.insert("m".to_string(), 3);
        for i in 0..10 {
            large.insert(format!("extra_{i}"), 100 + i);
        }
        assert!(matches!(large.by_key, KeyedValues::Large(_)));
        for i in 0..10 {
            assert_eq!(large.remove(&format!("extra_{i}")), Some(100 + i));
        }
        assert_eq!(large, small);
        assert_eq!(small, large);
        assert_eq!(
            large
                .iter()
                .map(|(k, v)| (k.as_str(), *v))
                .collect::<Vec<_>>(),
            vec![("z", 1), ("m", 3)]
        );

        let mut reordered = OrderedStringMap::new();
        reordered.insert("m".to_string(), 3u64);
        reordered.insert("z".to_string(), 1);
        assert_ne!(reordered, small);
        assert_ne!(reordered, large);
    }

    #[test]
    fn retain_preserves_accessor_only_chronology_while_removing_data() {
        let mut map = OrderedStringMap::from_iter([
            ("before".to_string(), 1usize),
            ("removed".to_string(), 2),
            ("2".to_string(), 3),
        ]);
        let exact_data = JsString::from_code_units(&[0xd800]);
        let exact_accessor = JsString::from_code_units(&[0xd801]);
        map.insert_exact(exact_data.clone(), 4);
        map.insert_baseline_exact_string_accessor(
            exact_accessor.clone(),
            BaselineStringAccessor {
                get: Some(5),
                set: None,
            },
        );
        map.set_baseline_string_key_order(Some(vec![
            JsString::from("before"),
            exact_accessor.clone(),
            JsString::from("removed"),
            exact_data.clone(),
        ]));

        let mut visited = BTreeSet::new();
        map.retain(|key, value| {
            assert!(visited.insert(key.clone()), "visit each data entry once");
            *value += 10;
            key != "removed"
        });
        assert_eq!(
            visited,
            BTreeSet::from(["before".to_string(), "removed".to_string(), "2".to_string()])
        );
        assert_eq!(map.get("before"), Some(&11));
        assert_eq!(map.get_index(2), Some(&13));
        assert_eq!(map.get("removed"), None);
        assert_eq!(map.get_exact(&exact_data), Some(&4));
        assert_eq!(
            map.baseline_exact_string_accessor(&exact_accessor)
                .unwrap()
                .get,
            Some(5)
        );
        assert_eq!(
            map.baseline_string_key_order().unwrap(),
            [JsString::from("before"), exact_accessor, exact_data]
        );
    }

    #[test]
    fn unordered_values_are_the_ordered_values_bd_9vouw_333() {
        let mut map = OrderedStringMap::new();
        for index in 0..40 {
            map.insert(format!("k{index}"), index);
            map.insert(index.to_string(), 1000 + index);
        }
        for index in (0..40).step_by(3) {
            map.remove(&format!("k{index}"));
            map.remove(&index.to_string());
        }
        map.insert("k3".to_string(), 7);
        let mut ordered: Vec<i32> = map.values().copied().collect();
        let mut unordered: Vec<i32> = map.values_unordered().copied().collect();
        assert_eq!(ordered.len(), map.len());
        ordered.sort_unstable();
        unordered.sort_unstable();
        assert_eq!(unordered, ordered);
    }

    #[test]
    fn ordered_string_map_uses_es_string_key_order() {
        let mut map = OrderedStringMap::new();
        for (key, value) in [
            ("b", 1),
            ("10", 2),
            ("2", 3),
            ("01", 4),
            ("4294967295", 5),
            ("0", 6),
            ("a", 7),
            ("4294967294", 8),
        ] {
            map.insert(key.to_string(), value);
        }

        assert_eq!(
            map.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["0", "2", "10", "4294967294", "b", "01", "4294967295", "a"]
        );
        assert_eq!(
            map.values().copied().collect::<Vec<_>>(),
            vec![6, 3, 2, 8, 1, 4, 5, 7]
        );
    }

    /// Crossing the small-storage threshold keeps every lookup, the ES key
    /// order and equality with a map built without crossing it.
    #[test]
    fn ordered_string_map_small_and_large_storage_agree() {
        let keys = (0..SMALL_KEYED_VALUES + 4)
            .rev()
            .map(|index| format!("k{index}"))
            .chain(["3".to_string(), "1".to_string()])
            .collect::<Vec<_>>();
        let mut map = OrderedStringMap::new();
        for (value, key) in keys.iter().enumerate() {
            map.insert(key.clone(), value);
            assert_eq!(map.get(key), Some(&value));
        }
        assert!(matches!(map.by_key, KeyedValues::Large(_)));
        let mut expected = vec!["1".to_string(), "3".to_string()];
        expected.extend(keys[..SMALL_KEYED_VALUES + 4].iter().cloned());
        assert_eq!(map.keys().cloned().collect::<Vec<_>>(), expected);
        for (value, key) in keys.iter().enumerate() {
            assert!(map.contains_key(key));
            assert_eq!(map.get(key), Some(&value));
        }
        assert_eq!(
            map.insert("k0".to_string(), 99),
            Some(SMALL_KEYED_VALUES + 3)
        );
        assert_eq!(map.get("k0"), Some(&99));
        assert_eq!(map.get("absent"), None);

        // Remove down to a few entries: the storage stays large, and equals a
        // map that only ever held those entries in small storage.
        for key in &keys[..SMALL_KEYED_VALUES + 2] {
            assert!(map.remove(key).is_some());
        }
        assert!(matches!(map.by_key, KeyedValues::Large(_)));
        let mut small = OrderedStringMap::new();
        for key in &keys[SMALL_KEYED_VALUES + 2..] {
            small.insert(key.clone(), *map.get(key).expect("kept"));
        }
        assert!(matches!(small.by_key, KeyedValues::Small(_)));
        assert_eq!(map, small);
        assert_eq!(
            map.clone().into_iter().collect::<Vec<_>>(),
            small.into_iter().collect::<Vec<_>>()
        );

        map.retain(|key, _| key != "3");
        assert_eq!(
            map.keys().cloned().collect::<Vec<_>>(),
            vec!["1", "k1", "k0"]
        );
        map.clear();
        assert!(map.is_empty());
        assert!(matches!(map.by_key, KeyedValues::Small(_)));
    }

    #[test]
    fn ordered_string_map_updates_in_place_and_readds_at_end() {
        let mut map = OrderedStringMap::new();
        map.insert("b".to_string(), 1);
        map.insert("a".to_string(), 2);
        assert_eq!(map.insert("b".to_string(), 3), Some(1));
        assert_eq!(
            map.iter()
                .map(|(key, value)| (key.as_str(), *value))
                .collect::<Vec<_>>(),
            vec![("b", 3), ("a", 2)]
        );

        assert_eq!(map.remove("b"), Some(3));
        map.insert("b".to_string(), 4);
        assert_eq!(
            map.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
    }

    #[test]
    fn named_overwrites_preserve_mixed_key_chronology_and_cursor_positions() {
        for size in [4usize, 8, 9, 31, 32, 80] {
            let mut map = OrderedStringMap::new();
            for index in 0..size {
                map.insert(format!("key-{index}"), index);
            }
            // Keep tombstones, an exact-only key, numeric entries, and a
            // Symbol sidecar live while overwriting both small and large maps.
            map.remove("key-0");
            let exact = JsString::from_code_units(&[0xd800]);
            map.insert_exact(exact.clone(), 1000);
            map.insert("2".to_string(), 2000);
            map.insert("01".to_string(), 3000);
            map.insert_baseline_symbol_property(SymbolId(7), BaselineSymbolProperty::Data(4000));
            let before_keys = map.exact_keys();
            let before_slots = map.named_string_order_slots();
            let before_order = map.baseline_string_key_order().map(<[JsString]>::to_vec);
            let before_positions = (1..size)
                .map(|index| map.insertion_key_position(&format!("key-{index}")))
                .collect::<Vec<_>>();

            for index in 1..size {
                assert_eq!(
                    map.insert(format!("key-{index}"), index + 10_000),
                    Some(index)
                );
                assert_eq!(map.get(&format!("key-{index}")), Some(&(index + 10_000)));
            }
            assert_eq!(map.exact_keys(), before_keys);
            assert_eq!(map.named_string_order_slots(), before_slots);
            assert_eq!(map.baseline_string_key_order(), before_order.as_deref());
            assert_eq!(
                (1..size)
                    .map(|index| map.insertion_key_position(&format!("key-{index}")))
                    .collect::<Vec<_>>(),
                before_positions
            );
            assert_eq!(map.get_exact(&exact), Some(&1000));
            assert_eq!(map.get_index(2), Some(&2000));
            assert_eq!(map.get("01"), Some(&3000));
            assert_eq!(
                map.baseline_symbol_property(SymbolId(7)),
                Some(&BaselineSymbolProperty::Data(4000))
            );

            // The JSON carrier does not serialize the independent Symbol
            // sidecar. Every exact data key and updated value must round-trip.
            let restored: OrderedStringMap<usize> =
                serde_json::from_str(&serde_json::to_string(&map).unwrap()).unwrap();
            assert_eq!(restored.exact_entries(), map.exact_entries());
            assert_eq!(map.insert("key-0".to_string(), 99), None);
            assert_eq!(map.exact_keys().last(), Some(&JsString::from("key-0")));
        }
    }

    #[test]
    fn array_index_suffix_matches_full_walk_order_sidecars_and_probe_costs() {
        let mut packed = OrderedStringMap::new();
        for i in 0..192 {
            packed.insert_index(i, i);
        }
        for name in ["unit", "014", "-0", "4294967295"] {
            packed.insert(name.into(), 999);
        }
        let mut queue = packed.clone();
        assert_eq!(queue.shift_dense_index_values(192), Some(0));
        let mut holey = packed.clone();
        for i in 63..132 {
            assert_eq!(holey.remove_index(i), Some(i));
        }
        let mut dictionary = packed.clone();
        for i in [65536, 1 << 29, u32::MAX - 1] {
            dictionary.insert_index(i, i);
        }
        let mut mixed = dictionary.clone();
        mixed.insert_exact(JsString::from_code_units(&[0xD800]), 123);
        let mut many_names = holey.clone();
        for i in 0..80 {
            many_names.insert(format!("key{i}"), i);
        }
        many_names.remove("key31");
        for map in [packed, queue, holey, dictionary, mixed, many_names] {
            for first in [
                0,
                1,
                62,
                64,
                130,
                190,
                191,
                192,
                65536,
                u32::MAX - 1,
                u32::MAX,
            ] {
                let expected: Vec<_> = map
                    .keys()
                    .filter(|key| canonical_array_index(key).is_some_and(|i| i >= first))
                    .cloned()
                    .collect();
                assert_eq!(map.index_keys_from(first), expected);
                let mut reference = map.clone();
                reference.retain(|key, _| canonical_array_index(key).is_none_or(|i| i < first));
                let mut actual = map.clone();
                actual.truncate_index_keys(first);
                assert_eq!(actual.exact_entries(), reference.exact_entries());
                assert!(actual.index_keys_from(first).is_empty());
                for start in [0, 60, 63, 130, 191, first] {
                    for backwards in [true, false] {
                        assert_eq!(
                            actual.probe_index_key(start..u32::MAX, backwards),
                            reference.probe_index_key(start..u32::MAX, backwards)
                        );
                    }
                }
            }
        }
    }

    /// Canonical array-index keys live in their own integer-keyed store.
    /// Every lookup path (string key, exact key, `get_index`), replacement,
    /// removal, retain, clear, iteration and serde agree with the ES key
    /// order, and keys that only look numeric stay ordinary strings.
    #[test]
    fn ordered_string_map_array_index_store_agrees_with_string_keys() {
        let mut map = OrderedStringMap::new();
        for (key, value) in [
            ("x", 0),
            ("7", 1),
            ("01", 2),
            ("0", 3),
            ("+1", 4),
            ("4294967295", 5),
            ("4294967294", 6),
            ("1e3", 7),
            ("-0", 8),
            ("10", 9),
        ] {
            assert_eq!(map.insert(key.to_string(), value), None);
        }
        assert_eq!((map.len(), map.exact_len()), (10, 10));
        assert_eq!(map.array_entries.len(), 4);
        assert_eq!(
            map.keys().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "0",
                "7",
                "10",
                "4294967294",
                "x",
                "01",
                "+1",
                "4294967295",
                "1e3",
                "-0"
            ]
        );
        assert_eq!(map.get("7"), Some(&1));
        assert_eq!(map.get_index(7), Some(&1));
        assert_eq!(map.get_index(1), None);
        assert_eq!(map.get("01"), Some(&2));
        assert_eq!(map.get_exact(&JsString::from("10")), Some(&9));
        assert!(map.contains_key("4294967294"));
        assert!(map.contains_exact_key(&JsString::from("0")));
        assert!(!map.contains_key("1"));

        // Replacing an index keeps its place; get_mut reaches the same slot.
        assert_eq!(map.insert("7".to_string(), 70), Some(1));
        *map.get_mut("0").expect("index 0") += 30;
        assert_eq!(map.get_index(0), Some(&33));
        assert_eq!(map.remove("10"), Some(9));
        assert_eq!(map.remove("10"), None);
        assert_eq!(map.remove_exact(&JsString::from("4294967294")), Some(6));

        let mut rebuilt = OrderedStringMap::new();
        for (key, value) in map.iter() {
            rebuilt.insert(key.clone(), *value);
        }
        assert_eq!(map, rebuilt);
        let json = serde_json::to_string(&map).expect("ordered map should serialize");
        assert_eq!(
            json,
            r#"{"0":33,"7":70,"x":0,"01":2,"+1":4,"4294967295":5,"1e3":7,"-0":8}"#
        );
        let back: OrderedStringMap<i32> =
            serde_json::from_str(&json).expect("ordered map should deserialize");
        assert_eq!(back, map);
        assert_eq!(
            map.clone()
                .into_iter()
                .map(|(key, _)| key)
                .collect::<Vec<_>>(),
            map.keys().cloned().collect::<Vec<_>>()
        );
        let mut scanned = map.all_data_values().copied().collect::<Vec<_>>();
        let mut ordered = map.values().copied().collect::<Vec<_>>();
        scanned.sort_unstable();
        ordered.sort_unstable();
        assert_eq!(scanned, ordered);
        assert_eq!(map.well_formed_data_entries().count(), map.len());

        map.retain(|key, value| key != "7" && *value != 2);
        assert_eq!(
            map.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["0", "x", "+1", "4294967295", "1e3", "-0"]
        );
        map.clear();
        assert!(map.is_empty() && map.array_entries.is_empty());
        assert_eq!(map.get_index(0), None);
    }

    /// The allocation-free index test agrees with the definition it replaced:
    /// a `u32` parse that round-trips through `to_string`, below 2^32 - 1.
    #[test]
    fn canonical_array_index_matches_round_trip_definition() {
        fn reference(key: &str) -> Option<u32> {
            let index = key.parse::<u32>().ok()?;
            (index < u32::MAX && index.to_string() == key).then_some(index)
        }
        let mut keys = [
            "",
            "0",
            "00",
            "01",
            "1",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "1e3",
            "1x",
            "a",
            "٣",
            "4294967294",
            "4294967295",
            "4294967296",
            "04294967294",
            "99999999999",
            "18446744073709551616",
        ]
        .map(str::to_string)
        .to_vec();
        keys.extend((0..2000u32).map(|n| n.to_string()));
        keys.extend((0..2000u32).map(|n| format!("0{n}")));
        keys.extend((0..64u64).map(|delta| (u64::from(u32::MAX) - 32 + delta).to_string()));
        for key in &keys {
            assert_eq!(canonical_array_index(key), reference(key), "{key:?}");
        }
    }

    #[test]
    fn ordered_string_map_serde_stays_map_shaped_and_recovers_order() {
        const LEGACY_MAP: &str = r#"{"b":1,"a":2,"2":3,"1":4}"#;
        let map: OrderedStringMap<i32> =
            serde_json::from_str(LEGACY_MAP).expect("legacy map should deserialize");

        assert_eq!(
            map.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["1", "2", "b", "a"]
        );
        assert_eq!(
            serde_json::to_string(&map).expect("ordered map should serialize"),
            r#"{"1":4,"2":3,"b":1,"a":2}"#
        );
    }

    #[test]
    fn ordered_string_map_exact_sidecar_preserves_legacy_view_bd_b12xs_4() {
        let d800 = JsString::from_code_units(&[0xD800]);
        let d801 = JsString::from_code_units(&[0xD801]);
        let d802 = JsString::from_code_units(&[0xD802]);
        let replacement = JsString::from("\u{FFFD}");
        let mut exact_only = OrderedStringMap::new();
        exact_only.insert_exact(d800.clone(), 8);
        assert_eq!(exact_only.len(), 0);
        assert!(exact_only.is_empty());
        assert_eq!(exact_only.values().count(), 0);
        assert_eq!(exact_only.exact_len(), 1);
        assert!(!exact_only.exact_is_empty());

        let mut map = OrderedStringMap::new();
        map.insert("2".to_string(), 2);
        map.insert_exact(d800.clone(), 8);
        map.insert(replacement.to_string(), 0xFFFD);
        map.insert_exact(d801.clone(), 9);
        map.insert("a".to_string(), 1);

        assert_eq!(map.len(), 3);
        assert!(!map.is_empty());
        assert_eq!(map.get("\u{FFFD}"), Some(&0xFFFD));
        assert_eq!(map.get_exact(&d800), Some(&8));
        assert_eq!(map.get_exact(&d801), Some(&9));
        assert_eq!(map.get_exact(&replacement), Some(&0xFFFD));
        assert_eq!(map.exact_len(), 5);
        assert_eq!(
            map.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["2", "\u{FFFD}", "a"]
        );
        assert_eq!(
            map.values().copied().collect::<Vec<_>>(),
            vec![2, 0xFFFD, 1]
        );
        assert_eq!(
            map.exact_keys()
                .iter()
                .map(JsString::code_units_vec)
                .collect::<Vec<_>>(),
            vec![
                vec![0x32],
                vec![0xD800],
                vec![0xFFFD],
                vec![0xD801],
                vec![0x61],
            ]
        );
        assert_eq!(
            (&map)
                .into_iter()
                .map(|(_, value)| *value)
                .collect::<Vec<_>>(),
            vec![2, 0xFFFD, 1]
        );
        assert_eq!(
            map.clone()
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>(),
            vec![2, 0xFFFD, 1]
        );

        map.retain(|key, _| key != "\u{FFFD}");
        assert_eq!(map.get_exact(&d800), Some(&8));
        assert_eq!(map.get_exact(&d801), Some(&9));
        assert_eq!(map.get_exact(&replacement), None);
        let wire = serde_json::to_string(&map).expect("exact map should serialize");
        assert!(wire.starts_with('['));
        let restored: OrderedStringMap<i32> =
            serde_json::from_str(&wire).expect("exact map should round-trip");
        assert_eq!(restored, map);
        assert!(
            serde_json::from_str::<OrderedStringMap<i32>>(
                r#"[[{"$wtf16":[55296]},1],[{"$wtf16":[55296]},2]]"#,
            )
            .is_err()
        );

        map.insert_baseline_exact_string_accessor(
            d802.clone(),
            BaselineStringAccessor {
                get: Some(10),
                set: None,
            },
        );
        map.clear();
        assert!(map.is_empty());
        assert!(map.exact_is_empty());
        assert!(map.exact_keys().is_empty());
        assert_eq!(
            map.baseline_exact_string_accessor(&d802),
            Some(&BaselineStringAccessor {
                get: Some(10),
                set: None,
            })
        );
    }

    #[test]
    fn exact_ordered_string_map_uses_es_order_without_projecting_keys() {
        let d800 = JsString::from_code_units(&[0xD800]);
        let d801 = JsString::from_code_units(&[0xD801]);
        let replacement = JsString::from("\u{FFFD}");
        let mut map = ExactOrderedStringMap::new();
        for (key, value) in [
            (JsString::from("b"), 1),
            (JsString::from("10"), 2),
            (d800.clone(), 3),
            (JsString::from("2"), 4),
            (replacement.clone(), 5),
            (d801.clone(), 6),
            (JsString::from("01"), 7),
            (JsString::from("0"), 8),
            (JsString::from("4294967294"), 9),
            (JsString::from("4294967295"), 10),
        ] {
            map.insert(key, value);
        }

        assert_eq!(
            map.keys().map(JsString::code_units_vec).collect::<Vec<_>>(),
            vec![
                vec![0x30],
                vec![0x32],
                vec![0x31, 0x30],
                "4294967294".encode_utf16().collect(),
                vec![0x62],
                vec![0xD800],
                vec![0xFFFD],
                vec![0xD801],
                vec![0x30, 0x31],
                "4294967295".encode_utf16().collect(),
            ]
        );
        assert_eq!(
            map.values().copied().collect::<Vec<_>>(),
            vec![8, 4, 2, 9, 1, 3, 5, 6, 7, 10]
        );
        assert_eq!(map.get(&d800), Some(&3));
        assert_eq!(map.get(&d801), Some(&6));
        assert_eq!(map.get(&replacement), Some(&5));
    }

    #[test]
    fn exact_ordered_string_map_updates_in_place_and_readds_at_end() {
        let d800 = JsString::from_code_units(&[0xD800]);
        let a = JsString::from("a");
        let mut map = ExactOrderedStringMap::new();
        map.insert(d800.clone(), 1);
        map.insert(a.clone(), 2);
        assert_eq!(map.insert(d800.clone(), 3), Some(1));
        assert_eq!(
            map.iter()
                .map(|(key, value)| (key.code_units_vec(), *value))
                .collect::<Vec<_>>(),
            vec![(vec![0xD800], 3), (vec![0x61], 2)]
        );

        assert_eq!(map.remove(&d800), Some(3));
        map.insert(d800.clone(), 4);
        assert_eq!(
            map.keys().map(JsString::code_units_vec).collect::<Vec<_>>(),
            vec![vec![0x61], vec![0xD800]]
        );

        let same_observable_map =
            ExactOrderedStringMap::from_iter([(a.clone(), 2), (d800.clone(), 4)]);
        assert_eq!(map, same_observable_map);
        let different_order = ExactOrderedStringMap::from_iter([(d800, 4), (a, 2)]);
        assert_ne!(map, different_order);

        let indices_forward = ExactOrderedStringMap::from_iter([
            (JsString::from("2"), 2),
            (JsString::from("10"), 10),
        ]);
        let indices_reverse = ExactOrderedStringMap::from_iter([
            (JsString::from("10"), 10),
            (JsString::from("2"), 2),
        ]);
        assert_eq!(indices_forward, indices_reverse);

        let mut numeric_readd = ExactOrderedStringMap::from_iter([
            (JsString::from("a"), 2),
            (JsString::from("1"), 1),
            (JsString::from("2"), 6),
            (JsString::from("b"), 7),
        ]);
        assert_eq!(numeric_readd.remove(&JsString::from("1")), Some(1));
        numeric_readd.insert(JsString::from("1"), 8);
        assert_eq!(
            serde_json::to_string(&numeric_readd).expect("serialize numeric re-add"),
            r#"{"1":8,"2":6,"a":2,"b":7}"#
        );
    }

    #[test]
    fn exact_ordered_string_map_iteration_apis_agree_on_exact_es_order() {
        let d800 = JsString::from_code_units(&[0xD800]);
        let d801 = JsString::from_code_units(&[0xD801]);
        let map = ExactOrderedStringMap::from_iter([
            (JsString::from("b"), 1),
            (d801, 2),
            (JsString::from("10"), 3),
            (JsString::from("2"), 4),
            (d800, 5),
            (JsString::from("a"), 6),
        ]);
        let expected = vec![
            (vec![0x32], 4),
            (vec![0x31, 0x30], 3),
            (vec![0x62], 1),
            (vec![0xD801], 2),
            (vec![0xD800], 5),
            (vec![0x61], 6),
        ];

        let borrowed = |key: &JsString, value: &i32| (key.code_units_vec(), *value);
        assert_eq!(
            map.iter()
                .map(|(key, value)| borrowed(key, value))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            (&map)
                .into_iter()
                .map(|(key, value)| borrowed(key, value))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            map.keys()
                .zip(map.values())
                .map(|(key, value)| borrowed(key, value))
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            map.into_iter()
                .map(|(key, value)| (key.code_units_vec(), value))
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn exact_ordered_string_map_preserves_legacy_ordered_map_bytes() {
        let entries = [("b", 1), ("10", 2), ("2", 3), ("a", 4)];
        let mut legacy = OrderedStringMap::new();
        let mut exact = ExactOrderedStringMap::new();
        for (key, value) in entries {
            legacy.insert(key.to_string(), value);
            exact.insert(JsString::from(key), value);
        }

        let legacy_json = serde_json::to_string(&legacy).expect("serialize legacy ordered map");
        let exact_json = serde_json::to_string(&exact).expect("serialize exact ordered map");
        assert_eq!(legacy_json, r#"{"2":3,"10":2,"b":1,"a":4}"#);
        assert_eq!(exact_json, legacy_json);

        let restored: ExactOrderedStringMap<i32> =
            serde_json::from_str(&legacy_json).expect("deserialize legacy object shape");
        assert_eq!(restored, exact);
    }

    #[test]
    fn exact_ordered_string_map_lone_keys_use_es_ordered_pair_sequence() {
        let d800 = JsString::from_code_units(&[0xD800]);
        let d801 = JsString::from_code_units(&[0xD801]);
        let replacement = JsString::from("\u{FFFD}");
        let mut map = ExactOrderedStringMap::new();
        map.insert(JsString::from("b"), 1_u32);
        map.insert(d801.clone(), 2);
        map.insert(JsString::from("2"), 3);
        map.insert(d800.clone(), 4);
        map.insert(replacement.clone(), 5);

        let json = serde_json::to_string(&map).expect("serialize exact ordered map");
        assert_eq!(
            json,
            r#"[["2",3],["b",1],[{"$wtf16":[55297]},2],[{"$wtf16":[55296]},4],["�",5]]"#
        );

        let restored: ExactOrderedStringMap<u32> =
            serde_json::from_str(&json).expect("deserialize exact pair sequence");
        assert_eq!(restored, map);
        assert_eq!(restored.get(&d800), Some(&4));
        assert_eq!(restored.get(&d801), Some(&2));
        assert_eq!(restored.get(&replacement), Some(&5));
    }

    #[test]
    fn exact_ordered_string_map_accepts_well_formed_pair_sequence() {
        let restored: ExactOrderedStringMap<u32> =
            serde_json::from_str(r#"[["b",1],["10",2],["a",3],["2",4]]"#)
                .expect("deserialize well-formed pair sequence");

        assert_eq!(
            restored
                .keys()
                .map(|key| key.as_str().expect("well-formed key"))
                .collect::<Vec<_>>(),
            vec!["2", "10", "b", "a"]
        );
        assert_eq!(
            serde_json::to_string(&restored).expect("canonicalize to legacy map shape"),
            r#"{"2":4,"10":2,"b":1,"a":3}"#
        );
    }

    #[test]
    fn exact_ordered_string_map_canonicalizes_pair_input_to_es_order() {
        let restored: ExactOrderedStringMap<u32> = serde_json::from_str(
            r#"[["b",1],["10",2],[{"$wtf16":[55296]},3],["2",4],["a",5],["0",6]]"#,
        )
        .expect("deserialize non-canonical exact pair order");

        assert_eq!(
            serde_json::to_string(&restored).expect("serialize canonical exact pair order"),
            r#"[["0",6],["2",4],["10",2],["b",1],[{"$wtf16":[55296]},3],["a",5]]"#
        );
    }

    #[test]
    fn exact_ordered_string_map_rejects_duplicate_and_malformed_wire_keys() {
        let duplicate_object =
            serde_json::from_str::<ExactOrderedStringMap<u32>>(r#"{"a":1,"a":2}"#)
                .expect_err("duplicate object keys must fail closed");
        assert!(
            duplicate_object
                .to_string()
                .contains("duplicate property key in exact ordered string map")
        );

        let duplicate_sequence = serde_json::from_str::<ExactOrderedStringMap<u32>>(
            r#"[[{"$wtf16":[55296]},1],[{"$wtf16":[55296]},2]]"#,
        )
        .expect_err("duplicate exact keys must fail closed");
        assert!(
            duplicate_sequence
                .to_string()
                .contains("duplicate property key in exact ordered string map")
        );

        let duplicate_after_normalization =
            serde_json::from_str::<ExactOrderedStringMap<u32>>(r#"[["a",1],[{"$wtf16":[97]},2]]"#)
                .expect_err("canonical aliases must fail closed");
        assert!(
            duplicate_after_normalization
                .to_string()
                .contains("duplicate property key in exact ordered string map")
        );

        let duplicate_replacement_after_normalization =
            serde_json::from_str::<ExactOrderedStringMap<u32>>(
                r#"[["�",1],[{"$wtf16":[65533]},2]]"#,
            )
            .expect_err("well-formed replacement-character aliases must fail closed");
        assert!(
            duplicate_replacement_after_normalization
                .to_string()
                .contains("duplicate property key in exact ordered string map")
        );

        assert!(
            serde_json::from_str::<ExactOrderedStringMap<u32>>(r#"[["a",1],["bad"]]"#).is_err()
        );
        assert!(
            serde_json::from_str::<ExactOrderedStringMap<u32>>(r#"[[{"$other":[55296]},1]]"#,)
                .is_err()
        );
        for malformed in [
            "null",
            "42",
            r#"[["a",1,2]]"#,
            r#"[[{},1]]"#,
            r#"[[{"$wtf16":[55296],"extra":0},1]]"#,
            r#"[[{"$wtf16":[65536]},1]]"#,
            r#"{"\uD800":1}"#,
        ] {
            assert!(
                serde_json::from_str::<ExactOrderedStringMap<u32>>(malformed).is_err(),
                "malformed wire shape must fail: {malformed}"
            );
        }
    }

    #[test]
    fn exact_ordered_string_map_retain_clear_and_owned_iteration_keep_order() {
        let d800 = JsString::from_code_units(&[0xD800]);
        let mut map = ExactOrderedStringMap::from_iter([
            (JsString::from("b"), 1),
            (d800.clone(), 2),
            (JsString::from("2"), 3),
            (JsString::from("a"), 4),
        ]);
        map.retain(|key, value| {
            if key == &d800 {
                *value = 20;
            }
            *value % 2 == 0
        });

        assert_eq!(
            map.clone()
                .into_iter()
                .map(|(key, value)| (key.code_units_vec(), value))
                .collect::<Vec<_>>(),
            vec![(vec![0xD800], 20), (vec![0x61], 4)]
        );
        map.clear();
        assert!(map.is_empty());
        assert_eq!(map.keys().count(), 0);
    }

    // -----------------------------------------------------------------------
    // 1. PropertyKey
    // -----------------------------------------------------------------------

    #[test]
    fn property_key_from_str() {
        let k: PropertyKey = "foo".into();
        assert_eq!(k, PropertyKey::String("foo".to_string()));
    }

    #[test]
    fn property_key_display() {
        assert_eq!(str_key("foo").to_string(), "foo");
        assert_eq!(PropertyKey::Symbol(SymbolId(42)).to_string(), "Symbol(42)");
    }

    // -----------------------------------------------------------------------
    // 2. PropertyDescriptor basics
    // -----------------------------------------------------------------------

    #[test]
    fn data_descriptor_defaults() {
        let d = PropertyDescriptor::data(int_val(42));
        assert!(d.is_data());
        assert!(!d.is_accessor());
        assert!(d.is_configurable());
        assert!(d.is_enumerable());
        assert!(d.is_writable());
        assert_eq!(d.value(), Some(&int_val(42)));
    }

    #[test]
    fn data_descriptor_frozen() {
        let d = PropertyDescriptor::data_frozen(int_val(1));
        assert!(!d.is_configurable());
        assert!(!d.is_enumerable());
        assert!(!d.is_writable());
    }

    #[test]
    fn accessor_descriptor() {
        let d = PropertyDescriptor::Accessor {
            get: Some(ObjectHandle(1)),
            set: None,
            enumerable: true,
            configurable: true,
        };
        assert!(d.is_accessor());
        assert!(!d.is_data());
        assert!(d.is_configurable());
        assert!(d.is_enumerable());
        assert!(!d.is_writable());
        assert_eq!(d.value(), None);
    }

    #[test]
    fn descriptor_mutators() {
        let mut d = PropertyDescriptor::data(int_val(1));
        d.set_non_configurable();
        assert!(!d.is_configurable());
        d.set_non_writable();
        assert!(!d.is_writable());
        d.set_non_enumerable();
        assert!(!d.is_enumerable());
    }

    // -----------------------------------------------------------------------
    // 3. OrdinaryObject basics
    // -----------------------------------------------------------------------

    #[test]
    fn ordinary_object_defaults() {
        let obj = OrdinaryObject::default();
        assert!(obj.extensible);
        assert_eq!(obj.prototype, None);
        assert!(obj.properties.is_empty());
    }

    #[test]
    fn define_own_property_new() {
        let mut obj = OrdinaryObject::default();
        // SAFETY: Test creates valid PropertyDescriptor with data property.
        // define_own_property only fails on invariant violations (none expected here).
        // SAFETY: Test setup with valid property descriptor and key should succeed
        let result = obj
            .define_own_property(str_key("x"), PropertyDescriptor::data(int_val(42)))
            .expect("operation should succeed for valid inputs");
        assert!(result);
        assert!(obj.has_own_property(&str_key("x")));
        assert_eq!(
            // SAFETY: Test just verified has_own_property("x") is true,
            // so get_own_property("x") must return Some (property exists).
            obj.get_own_property(&str_key("x"))
                .expect("operation should succeed for valid inputs")
                .value(),
            Some(&int_val(42))
        );
    }

    #[test]
    fn define_own_property_non_extensible_rejects() {
        let mut obj = OrdinaryObject {
            extensible: false,
            ..Default::default()
        };
        // SAFETY: Test creates valid PropertyDescriptor with data property.
        // define_own_property only fails on invariant violations (none expected here).
        let result = obj
            .define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    #[test]
    fn define_own_property_non_configurable_rejects_reconfig() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Try to make it configurable again — rejected.
        let result = obj
            .define_own_property(str_key("x"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    #[test]
    fn define_own_property_non_configurable_allows_same_value() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Same value, same attributes — allowed.
        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: false,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(result);
    }

    // -----------------------------------------------------------------------
    // 4. Delete
    // -----------------------------------------------------------------------

    #[test]
    fn delete_configurable_property() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        assert!(obj.delete(&str_key("x")));
        assert!(!obj.has_own_property(&str_key("x")));
    }

    #[test]
    fn delete_non_configurable_rejected() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");
        assert!(!obj.delete(&str_key("x")));
        assert!(obj.has_own_property(&str_key("x")));
    }

    #[test]
    fn delete_nonexistent_succeeds() {
        let mut obj = OrdinaryObject::default();
        assert!(obj.delete(&str_key("nope")));
    }

    // -----------------------------------------------------------------------
    // 5. Own property keys ordering
    // -----------------------------------------------------------------------

    #[test]
    fn own_property_keys_order() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("b"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("2"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("0"), PropertyDescriptor::data(int_val(3)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("a"), PropertyDescriptor::data(int_val(4)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(
            PropertyKey::Symbol(SymbolId(100)),
            PropertyDescriptor::data(int_val(5)),
        )
        .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("10"), PropertyDescriptor::data(int_val(6)))
            .expect("operation should succeed for valid inputs");

        let keys = obj.own_property_keys();
        // Integer indices first (sorted numerically), then strings and symbols
        // in their respective insertion orders.
        assert_eq!(keys[0], str_key("0"));
        assert_eq!(keys[1], str_key("2"));
        assert_eq!(keys[2], str_key("10"));
        assert_eq!(keys[3], str_key("b"));
        assert_eq!(keys[4], str_key("a"));
        assert_eq!(keys[5], PropertyKey::Symbol(SymbolId(100)));
    }

    #[test]
    fn own_property_keys_update_delete_and_symbol_order() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("a"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("b"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(
            PropertyKey::Symbol(SymbolId(20)),
            PropertyDescriptor::data(int_val(3)),
        )
        .expect("operation should succeed for valid inputs");
        obj.define_own_property(
            PropertyKey::Symbol(SymbolId(10)),
            PropertyDescriptor::data(int_val(4)),
        )
        .expect("operation should succeed for valid inputs");

        // Updating an existing property must not move it.
        obj.define_own_property(str_key("a"), PropertyDescriptor::data(int_val(5)))
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            obj.own_property_keys(),
            vec![
                str_key("a"),
                str_key("b"),
                PropertyKey::Symbol(SymbolId(20)),
                PropertyKey::Symbol(SymbolId(10)),
            ]
        );

        // Deleting and re-creating a key gives it a new creation position.
        assert!(obj.delete(&str_key("a")));
        obj.define_own_property(str_key("a"), PropertyDescriptor::data(int_val(6)))
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            obj.own_property_keys(),
            vec![
                str_key("b"),
                str_key("a"),
                PropertyKey::Symbol(SymbolId(20)),
                PropertyKey::Symbol(SymbolId(10)),
            ]
        );
    }

    #[test]
    fn own_property_keys_only_hoists_canonical_array_indices() {
        let mut obj = OrdinaryObject::default();
        for key in ["01", "2", "4294967295", "1", "+3"] {
            obj.define_own_property(str_key(key), PropertyDescriptor::data(int_val(1)))
                .expect("operation should succeed for valid inputs");
        }

        assert_eq!(
            obj.own_property_keys(),
            vec![
                str_key("1"),
                str_key("2"),
                str_key("01"),
                str_key("4294967295"),
                str_key("+3"),
            ]
        );
    }

    // -----------------------------------------------------------------------
    // 6. Freeze / Seal
    // -----------------------------------------------------------------------

    #[test]
    fn freeze_makes_non_writable_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.freeze();
        assert!(!obj.extensible);
        assert!(obj.is_frozen());
        assert!(obj.is_sealed());
        // SAFETY: Property "x" was defined above, so get_own_property("x") must return Some
        let d = obj
            .get_own_property(&str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert!(!d.is_configurable());
        assert!(!d.is_writable());
    }

    #[test]
    fn seal_makes_non_configurable_keeps_writable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.seal();
        assert!(!obj.extensible);
        assert!(obj.is_sealed());
        assert!(!obj.is_frozen()); // writable data property remains writable
        let d = obj
            .get_own_property(&str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert!(!d.is_configurable());
        assert!(d.is_writable());
    }

    // -----------------------------------------------------------------------
    // 7. ObjectHeap basics
    // -----------------------------------------------------------------------

    #[test]
    fn heap_alloc_and_get() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        assert_eq!(h, ObjectHandle(0));
        assert_eq!(heap.len(), 1);
        assert!(heap.get(h).is_ok());
    }

    #[test]
    fn heap_get_invalid_handle() {
        let heap = ObjectHeap::new();
        assert!(heap.get(ObjectHandle(99)).is_err());
    }

    #[test]
    fn heap_set_and_get_property() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        // SAFETY: Test-only unwrap with valid heap object and property
        heap.set_property(h, str_key("x"), int_val(42))
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid heap object and existing property
        let val = heap
            .get_property(h, &str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(val, int_val(42));
    }

    // -----------------------------------------------------------------------
    // 8. Prototype chain traversal
    // -----------------------------------------------------------------------

    #[test]
    fn prototype_chain_get() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        // SAFETY: Test-only unwrap with valid heap object and property
        heap.set_property(proto, str_key("inherited"), int_val(99))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        // SAFETY: Test-only unwrap with valid heap object and inherited property
        let val = heap
            .get_property(child, &str_key("inherited"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(val, int_val(99));
    }

    #[test]
    fn prototype_chain_own_shadows() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        // SAFETY: Test-only unwrap with valid heap object and property
        heap.set_property(proto, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        // SAFETY: Test-only unwrap with valid heap object and property
        heap.set_property(child, str_key("x"), int_val(2))
            .expect("operation should succeed for valid inputs");

        // SAFETY: Test-only unwrap with valid heap object and existing property
        let val = heap
            .get_property(child, &str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(val, int_val(2)); // own shadows prototype
    }

    #[test]
    fn prototype_chain_undefined_at_end() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        // SAFETY: Test-only unwrap with valid heap object (returns Undefined for nonexistent)
        let val = heap
            .get_property(h, &str_key("nonexistent"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(val, JsValue::Undefined);
    }

    #[test]
    fn prototype_chain_has_property() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.set_property(proto, str_key("y"), int_val(1))
            .expect("operation should succeed for valid inputs");
        let child = heap.alloc(Some(proto));

        assert!(
            heap.has_property(child, &str_key("y"))
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            !heap
                .has_property(child, &str_key("z"))
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // 9. Set prototype / cycle detection
    // -----------------------------------------------------------------------

    #[test]
    fn set_prototype_cycle_detection() {
        let mut heap = ObjectHeap::new();
        let a = heap.alloc_plain();
        let b = heap.alloc(Some(a));
        // Try to set a's prototype to b (would create cycle: a -> b -> a).
        let result = heap.set_prototype_of(a, Some(b));
        assert!(result.is_err());
    }

    #[test]
    fn set_prototype_non_extensible_rejects() {
        let mut heap = ObjectHeap::new();
        let a = heap.alloc_plain();
        let b = heap.alloc_plain();
        heap.prevent_extensions(a)
            .expect("operation should succeed for valid inputs");
        let result = heap
            .set_prototype_of(a, Some(b))
            .expect("operation should succeed for valid inputs");
        assert!(!result); // non-extensible, different prototype
    }

    #[test]
    fn set_prototype_non_extensible_allows_same() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        let obj = heap.alloc(Some(proto));
        heap.prevent_extensions(obj)
            .expect("operation should succeed for valid inputs");
        let result = heap
            .set_prototype_of(obj, Some(proto))
            .expect("operation should succeed for valid inputs");
        assert!(result); // same prototype is ok
    }

    // -----------------------------------------------------------------------
    // 10. Object.keys
    // -----------------------------------------------------------------------

    #[test]
    fn object_keys_only_enumerable_strings() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(2),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            PropertyKey::Symbol(SymbolId(100)),
            PropertyDescriptor::data(int_val(3)),
        )
        .expect("operation should succeed for valid inputs");

        let keys = heap
            .keys(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(keys, vec!["a".to_string()]);
    }

    // -----------------------------------------------------------------------
    // 11. Object.freeze / seal on heap
    // -----------------------------------------------------------------------

    #[test]
    fn heap_freeze() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        // SAFETY: Test-only unwrap with valid heap object and property
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid heap object
        heap.freeze(h)
            .expect("operation should succeed for valid inputs");

        // SAFETY: Test-only unwrap with valid heap object
        assert!(
            heap.is_frozen(h)
                .expect("operation should succeed for valid inputs")
        );
        // Cannot modify frozen property.
        // SAFETY: Test-only unwrap with valid heap object and property (returns false)
        let result = heap
            .set_property(h, str_key("x"), int_val(2))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
        // Cannot add new property.
        // SAFETY: Test-only unwrap with valid heap object and property (returns false)
        let result = heap
            .set_property(h, str_key("y"), int_val(3))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    #[test]
    fn heap_seal() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        // SAFETY: Test-only unwrap with valid heap object and property
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid heap object
        heap.seal(h)
            .expect("operation should succeed for valid inputs");

        // SAFETY: Test-only unwrap with valid heap object
        assert!(
            heap.is_sealed(h)
                .expect("operation should succeed for valid inputs")
        );
        // SAFETY: Test-only unwrap with valid heap object
        assert!(
            !heap
                .is_frozen(h)
                .expect("operation should succeed for valid inputs")
        );
        // Can modify value of writable property on sealed object.
        // SAFETY: Test-only unwrap with valid heap object and property (returns true)
        let result = heap
            .set_property(h, str_key("x"), int_val(2))
            .expect("operation should succeed for valid inputs");
        assert!(result);
        // Cannot add new property.
        // SAFETY: Test-only unwrap with valid heap object and property (returns false)
        let result = heap
            .set_property(h, str_key("y"), int_val(3))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 12. Object.assign
    // -----------------------------------------------------------------------

    #[test]
    fn object_assign_copies_enumerable() {
        let mut heap = ObjectHeap::new();
        let src = heap.alloc_plain();
        heap.set_property(src, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(src, str_key("b"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let target = heap.alloc_plain();
        heap.assign(target, &[src])
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(target, &str_key("a"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(target, &str_key("b"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
    }

    // -----------------------------------------------------------------------
    // 13. Proxy creation and revocation
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_create_and_revoke() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);

        // SAFETY: proxy just allocated on heap, get() succeeds for valid ID
        let obj = heap
            .get(proxy)
            .expect("operation should succeed for valid inputs");
        assert!(obj.as_proxy().is_some());
        // SAFETY: test just verified obj.as_proxy().is_some(), unwrap() succeeds
        assert!(
            !obj.as_proxy()
                .expect("operation should succeed for valid inputs")
                .is_revoked()
        );

        // SAFETY: proxy is valid and not yet revoked, revoke_proxy() succeeds
        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs");
        // SAFETY: proxy still exists after revocation (object remains on heap)
        let obj = heap
            .get(proxy)
            .expect("operation should succeed for valid inputs");
        // SAFETY: object is confirmed proxy from test setup, as_proxy() returns Some
        assert!(
            obj.as_proxy()
                .expect("operation should succeed for valid inputs")
                .is_revoked()
        );
    }

    #[test]
    fn proxy_revoked_target_errors() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);
        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs");

        let p = heap
            .get(proxy)
            .expect("operation should succeed for valid inputs")
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert_eq!(p.target(), Err(ObjectError::ProxyRevoked));
        assert_eq!(p.handler(), Err(ObjectError::ProxyRevoked));
    }

    // -----------------------------------------------------------------------
    // 14. Proxy invariant: [[Get]] non-configurable non-writable
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_get_non_configurable_non_writable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(42),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Trap returns correct value — ok.
        assert!(ProxyInvariantChecker::check_get(&obj, &str_key("x"), &int_val(42)).is_ok());

        // Trap returns different value — error.
        assert!(ProxyInvariantChecker::check_get(&obj, &str_key("x"), &int_val(99)).is_err());
    }

    // -----------------------------------------------------------------------
    // 15. Proxy invariant: [[Has]] non-configurable
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_has_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Cannot report non-configurable as non-existent.
        assert!(ProxyInvariantChecker::check_has(&obj, &str_key("x"), false).is_err());
        assert!(ProxyInvariantChecker::check_has(&obj, &str_key("x"), true).is_ok());
    }

    // -----------------------------------------------------------------------
    // 16. Proxy invariant: [[Delete]] non-configurable
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_delete_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        assert!(ProxyInvariantChecker::check_delete(&obj, &str_key("x"), true).is_err());
        assert!(ProxyInvariantChecker::check_delete(&obj, &str_key("x"), false).is_ok());
    }

    // -----------------------------------------------------------------------
    // 17. Proxy invariant: [[OwnKeys]] completeness
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_own_keys_must_include_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("required"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Missing non-configurable key — error.
        assert!(ProxyInvariantChecker::check_own_keys(&obj, &[]).is_err());

        // Includes the key — ok.
        assert!(ProxyInvariantChecker::check_own_keys(&obj, &[str_key("required")]).is_ok());
    }

    #[test]
    fn proxy_invariant_own_keys_no_duplicates() {
        let obj = OrdinaryObject::default();
        let result = ProxyInvariantChecker::check_own_keys(&obj, &[str_key("a"), str_key("a")]);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // 18. Proxy invariant: [[IsExtensible]] match
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_is_extensible_must_match() {
        let obj = OrdinaryObject::default(); // extensible = true
        assert!(ProxyInvariantChecker::check_is_extensible(&obj, true).is_ok());
        assert!(ProxyInvariantChecker::check_is_extensible(&obj, false).is_err());
    }

    // -----------------------------------------------------------------------
    // 19. Proxy invariant: [[PreventExtensions]]
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_prevent_extensions() {
        let obj = OrdinaryObject::default(); // extensible = true
        // Cannot return true while target is extensible.
        assert!(ProxyInvariantChecker::check_prevent_extensions(&obj, true).is_err());
        assert!(ProxyInvariantChecker::check_prevent_extensions(&obj, false).is_ok());
    }

    // -----------------------------------------------------------------------
    // 20. Proxy invariant: [[GetPrototypeOf]] non-extensible
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_get_prototype_of_non_extensible() {
        let obj = OrdinaryObject {
            prototype: Some(ObjectHandle(5)),
            extensible: false,
            ..Default::default()
        };

        // Must return same prototype.
        assert!(ProxyInvariantChecker::check_get_prototype_of(&obj, Some(ObjectHandle(5))).is_ok());
        assert!(
            ProxyInvariantChecker::check_get_prototype_of(&obj, Some(ObjectHandle(6))).is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 21. Symbol registry
    // -----------------------------------------------------------------------

    #[test]
    fn symbol_registry_basics() {
        let mut heap = ObjectHeap::new();
        let mut reg = SymbolRegistry::new();

        let s1 = reg.symbol_for("shared", &mut heap);
        let s2 = reg.symbol_for("shared", &mut heap);
        assert_eq!(s1, s2); // Same key → same symbol.

        let s3 = reg.symbol_for("other", &mut heap);
        assert_ne!(s1, s3);

        assert_eq!(reg.key_for(s1), Some("shared"));
        assert_eq!(reg.key_for(s3), Some("other"));
    }

    #[test]
    fn well_known_symbol_ids() {
        let reg = SymbolRegistry::new();
        assert_eq!(
            reg.key_for(WellKnownSymbol::Iterator.id()),
            Some("Symbol.iterator")
        );
        assert_eq!(
            reg.key_for(WellKnownSymbol::ToPrimitive.id()),
            Some("Symbol.toPrimitive")
        );
    }

    // -----------------------------------------------------------------------
    // 22. JsValue basics
    // -----------------------------------------------------------------------

    #[test]
    fn js_value_same_value() {
        assert!(int_val(42).same_value(&int_val(42)));
        assert!(!int_val(42).same_value(&int_val(43)));
        assert!(JsValue::Undefined.same_value(&JsValue::Undefined));
        assert!(!JsValue::Null.same_value(&JsValue::Undefined));
    }

    #[test]
    fn js_value_type_name() {
        assert_eq!(JsValue::Undefined.type_name(), "undefined");
        assert_eq!(JsValue::Null.type_name(), "null");
        assert_eq!(JsValue::Bool(true).type_name(), "boolean");
        assert_eq!(int_val(1).type_name(), "number");
        assert_eq!(str_val("hi").type_name(), "string");
        assert_eq!(JsValue::Symbol(SymbolId(1)).type_name(), "symbol");
        assert_eq!(JsValue::Object(ObjectHandle(0)).type_name(), "object");
        assert_eq!(JsValue::Function(0).type_name(), "function");
    }

    #[test]
    fn js_value_display() {
        assert_eq!(int_val(42).to_string(), "42");
        assert_eq!(str_val("hello").to_string(), "hello");
        assert_eq!(JsValue::Null.to_string(), "null");
    }

    // -----------------------------------------------------------------------
    // 23. Object.is
    // -----------------------------------------------------------------------

    #[test]
    fn object_is() {
        assert!(ObjectHeap::object_is(&int_val(0), &int_val(0)));
        // In fixed-point integer model, 0 and -0 are identical (no IEEE 754 +0/-0 distinction)
        assert!(ObjectHeap::object_is(&int_val(0), &int_val(-0)));
        assert!(!ObjectHeap::object_is(&int_val(0), &int_val(1)));
        assert!(ObjectHeap::object_is(&JsValue::Null, &JsValue::Null));
    }

    // -----------------------------------------------------------------------
    // 24. ManagedObject variants
    // -----------------------------------------------------------------------

    #[test]
    fn managed_object_ordinary() {
        let obj = ManagedObject::Ordinary(OrdinaryObject::default());
        assert!(obj.as_ordinary().is_some());
        assert!(obj.as_proxy().is_none());
    }

    #[test]
    fn managed_object_proxy() {
        let obj = ManagedObject::Proxy(ProxyObject::new(ObjectHandle(0), ObjectHandle(1)));
        assert!(obj.as_proxy().is_some());
        assert!(obj.as_ordinary().is_none());
    }

    // -----------------------------------------------------------------------
    // 25. Delete property on heap
    // -----------------------------------------------------------------------

    #[test]
    fn heap_delete_property() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        assert!(
            heap.delete_property(h, &str_key("x"))
                .expect("operation should succeed for valid inputs")
        );
        assert_eq!(
            heap.get_property(h, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            JsValue::Undefined
        );
    }

    // -----------------------------------------------------------------------
    // 26. Three-level prototype chain
    // -----------------------------------------------------------------------

    #[test]
    fn three_level_prototype_chain() {
        let mut heap = ObjectHeap::new();
        let grandparent = heap.alloc_plain();
        heap.set_property(grandparent, str_key("g"), int_val(1))
            .expect("operation should succeed for valid inputs");

        let parent = heap.alloc(Some(grandparent));
        heap.set_property(parent, str_key("p"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(parent));
        heap.set_property(child, str_key("c"), int_val(3))
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(child, &str_key("g"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(child, &str_key("p"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
        assert_eq!(
            heap.get_property(child, &str_key("c"))
                .expect("operation should succeed for valid inputs"),
            int_val(3)
        );
    }

    // -----------------------------------------------------------------------
    // 27. Serde round-trips
    // -----------------------------------------------------------------------

    #[test]
    fn property_key_serde_roundtrip() {
        for key in [str_key("foo"), PropertyKey::Symbol(SymbolId(42))] {
            let json = serde_json::to_string(&key).expect("serialization should succeed");
            let deser: PropertyKey =
                serde_json::from_str(&json).expect("deserialization should succeed");
            assert_eq!(key, deser);
        }
    }

    #[test]
    fn js_value_serde_roundtrip() {
        for val in [
            JsValue::Undefined,
            JsValue::Null,
            JsValue::Bool(true),
            int_val(42),
            str_val("hello"),
            JsValue::Symbol(SymbolId(7)),
            JsValue::Object(ObjectHandle(3)),
            JsValue::Function(5),
        ] {
            let json = serde_json::to_string(&val).expect("serialization should succeed");
            let deser: JsValue =
                serde_json::from_str(&json).expect("deserialization should succeed");
            assert_eq!(val, deser);
        }
    }

    #[test]
    fn property_descriptor_serde_roundtrip() {
        let descs = [
            PropertyDescriptor::data(int_val(42)),
            PropertyDescriptor::data_frozen(str_val("frozen")),
            PropertyDescriptor::Accessor {
                get: Some(ObjectHandle(1)),
                set: Some(ObjectHandle(2)),
                enumerable: true,
                configurable: false,
            },
        ];
        for desc in descs {
            let json = serde_json::to_string(&desc).expect("serialization should succeed");
            let deser: PropertyDescriptor =
                serde_json::from_str(&json).expect("deserialization should succeed");
            assert_eq!(desc, deser);
        }
    }

    #[test]
    fn object_error_serde_roundtrip() {
        let errors = [
            ObjectError::TypeError("test".to_string()),
            ObjectError::ObjectNotFound(ObjectHandle(99)),
            ObjectError::ProxyRevoked,
            ObjectError::PrototypeCycleDetected,
            ObjectError::PrototypeChainTooDeep { depth: 10, max: 5 },
        ];
        for err in errors {
            let json = serde_json::to_string(&err).expect("serialization should succeed");
            let deser: ObjectError =
                serde_json::from_str(&json).expect("deserialization should succeed");
            assert_eq!(err, deser);
        }
    }

    // -----------------------------------------------------------------------
    // 28. Error display coverage
    // -----------------------------------------------------------------------

    #[test]
    fn error_display_coverage() {
        let errors = [
            ObjectError::TypeError("test".to_string()),
            ObjectError::ObjectNotFound(ObjectHandle(99)),
            ObjectError::ProxyRevoked,
            ObjectError::PrototypeCycleDetected,
            ObjectError::PrototypeChainTooDeep { depth: 10, max: 5 },
        ];
        for e in errors {
            let s = e.to_string();
            assert!(!s.is_empty());
        }
    }

    // -----------------------------------------------------------------------
    // 29. Object.create with prototype
    // -----------------------------------------------------------------------

    #[test]
    fn object_create_with_proto() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.set_property(proto, str_key("shared"), int_val(100))
            .expect("operation should succeed for valid inputs");

        let child = heap.create(Some(proto));
        assert_eq!(
            heap.get_property(child, &str_key("shared"))
                .expect("operation should succeed for valid inputs"),
            int_val(100)
        );
        assert_eq!(
            heap.get_prototype_of(child)
                .expect("operation should succeed for valid inputs"),
            Some(proto)
        );
    }

    // -----------------------------------------------------------------------
    // 30. Proxy invariant: [[Set]] non-configurable non-writable
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_set_non_configurable_non_writable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(42),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Cannot set to different value.
        assert!(ProxyInvariantChecker::check_set(&obj, &str_key("x"), &int_val(99), true).is_err());
        // Same value — ok.
        assert!(ProxyInvariantChecker::check_set(&obj, &str_key("x"), &int_val(42), true).is_ok());
    }

    // -----------------------------------------------------------------------
    // 31. Proxy invariant: [[Set]] accessor with no setter
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_set_accessor_no_setter() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Accessor {
                get: Some(ObjectHandle(1)),
                set: None,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        assert!(ProxyInvariantChecker::check_set(&obj, &str_key("x"), &int_val(1), true).is_err());
    }

    // -----------------------------------------------------------------------
    // 32. Proxy invariant: [[OwnKeys]] non-extensible exact permutation
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn proxy_invariant_own_keys_non_extensible_exact() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("a"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("b"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");
        obj.extensible = false;

        // Exact permutation — ok.
        assert!(ProxyInvariantChecker::check_own_keys(&obj, &[str_key("b"), str_key("a")]).is_ok());

        // Extra key — error.
        assert!(
            ProxyInvariantChecker::check_own_keys(
                &obj,
                &[str_key("a"), str_key("b"), str_key("c")]
            )
            .is_err()
        );

        // Missing key — error.
        assert!(ProxyInvariantChecker::check_own_keys(&obj, &[str_key("a")]).is_err());
    }

    // -----------------------------------------------------------------------
    // 33. Proxy invariant: [[SetPrototypeOf]] non-extensible
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_set_prototype_of_non_extensible() {
        let obj = OrdinaryObject {
            prototype: Some(ObjectHandle(5)),
            extensible: false,
            ..Default::default()
        };

        // Same prototype — ok.
        assert!(
            ProxyInvariantChecker::check_set_prototype_of(&obj, Some(ObjectHandle(5)), true)
                .is_ok()
        );

        // Different prototype — error.
        assert!(
            ProxyInvariantChecker::check_set_prototype_of(&obj, Some(ObjectHandle(6)), true)
                .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 34. Proxy invariant: [[GetOwnProperty]] non-existent on non-extensible
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn proxy_invariant_get_own_property_non_extensible() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.extensible = false;

        // Cannot report existing property as non-existent.
        assert!(ProxyInvariantChecker::check_get_own_property(&obj, &str_key("x"), &None).is_err());

        // Cannot report new property as existent.
        let fake_desc = Some(PropertyDescriptor::data(int_val(2)));
        assert!(
            ProxyInvariantChecker::check_get_own_property(&obj, &str_key("y"), &fake_desc).is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 35. Proxy invariant: [[DefineOwnProperty]] non-extensible add
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_define_property_non_extensible_add() {
        let obj = OrdinaryObject {
            extensible: false,
            ..Default::default()
        };

        let desc = PropertyDescriptor::data(int_val(1));
        assert!(
            ProxyInvariantChecker::check_define_own_property(
                &obj,
                &str_key("new_prop"),
                &desc,
                true
            )
            .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 36. Heap is_empty
    // -----------------------------------------------------------------------

    #[test]
    fn heap_is_empty() {
        let heap = ObjectHeap::new();
        assert!(heap.is_empty());
        assert_eq!(heap.len(), 0);
    }

    // -----------------------------------------------------------------------
    // 37. Symbol allocation
    // -----------------------------------------------------------------------

    #[test]
    fn heap_alloc_symbol() {
        let mut heap = ObjectHeap::new();
        let s1 = heap.alloc_symbol();
        let s2 = heap.alloc_symbol();
        assert_ne!(s1, s2);
        assert!(s1.0 >= 14); // after well-known symbols
    }

    // -----------------------------------------------------------------------
    // 38. Accessor property get returns getter handle
    // -----------------------------------------------------------------------

    #[test]
    fn accessor_get_returns_getter() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        let getter_handle = ObjectHandle(99);
        heap.define_property(
            h,
            str_key("x"),
            PropertyDescriptor::Accessor {
                get: Some(getter_handle),
                set: None,
                enumerable: true,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        // get_property returns the getter handle as an Object value.
        let val = heap
            .get_property(h, &str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(val, JsValue::Object(getter_handle));
    }

    // -----------------------------------------------------------------------
    // 39. Accessor property without getter returns undefined
    // -----------------------------------------------------------------------

    #[test]
    fn accessor_no_getter_returns_undefined() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.define_property(
            h,
            str_key("x"),
            PropertyDescriptor::Accessor {
                get: None,
                set: Some(ObjectHandle(1)),
                enumerable: true,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let val = heap
            .get_property(h, &str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(val, JsValue::Undefined);
    }

    // -----------------------------------------------------------------------
    // 40. Proxy invariant: [[Get]] accessor without getter
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_get_accessor_no_getter() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Accessor {
                get: None,
                set: None,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Must return undefined.
        assert!(ProxyInvariantChecker::check_get(&obj, &str_key("x"), &JsValue::Undefined).is_ok());
        assert!(ProxyInvariantChecker::check_get(&obj, &str_key("x"), &int_val(42)).is_err());
    }

    // -----------------------------------------------------------------------
    // 41. Revoke non-proxy is error
    // -----------------------------------------------------------------------

    #[test]
    fn revoke_non_proxy_is_error() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        assert!(heap.revoke_proxy(h).is_err());
    }

    // -----------------------------------------------------------------------
    // 42. WellKnownSymbol name coverage
    // -----------------------------------------------------------------------

    #[test]
    fn well_known_symbol_names() {
        let syms = [
            (WellKnownSymbol::Iterator, "@@iterator"),
            (WellKnownSymbol::ToPrimitive, "@@toPrimitive"),
            (WellKnownSymbol::HasInstance, "@@hasInstance"),
            (WellKnownSymbol::ToStringTag, "@@toStringTag"),
            (WellKnownSymbol::Species, "@@species"),
            (WellKnownSymbol::IsConcatSpreadable, "@@isConcatSpreadable"),
            (WellKnownSymbol::Unscopables, "@@unscopables"),
            (WellKnownSymbol::AsyncIterator, "@@asyncIterator"),
            (WellKnownSymbol::Match, "@@match"),
            (WellKnownSymbol::MatchAll, "@@matchAll"),
            (WellKnownSymbol::Replace, "@@replace"),
            (WellKnownSymbol::Search, "@@search"),
            (WellKnownSymbol::Split, "@@split"),
        ];
        for (sym, expected) in syms {
            assert_eq!(sym.name(), expected);
        }
    }

    // -----------------------------------------------------------------------
    // 43. WellKnownSymbol key
    // -----------------------------------------------------------------------

    #[test]
    fn well_known_symbol_key() {
        let k = WellKnownSymbol::Iterator.key();
        assert_eq!(k, PropertyKey::Symbol(WellKnownSymbol::Iterator.id()));
    }

    // -----------------------------------------------------------------------
    // 44. Define data→data type change blocked on non-configurable
    // -----------------------------------------------------------------------

    #[test]
    fn define_data_to_accessor_blocked_on_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Cannot change to accessor.
        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Accessor {
                    get: Some(ObjectHandle(1)),
                    set: None,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 45. Non-configurable data: writable=false cannot become writable=true
    // -----------------------------------------------------------------------

    #[test]
    fn non_configurable_non_writable_cannot_become_writable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: true,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 46. Non-configurable accessor: cannot change get/set
    // -----------------------------------------------------------------------

    #[test]
    fn non_configurable_accessor_cannot_change_getset() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Accessor {
                get: Some(ObjectHandle(1)),
                set: None,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Change getter — rejected.
        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Accessor {
                    get: Some(ObjectHandle(2)),
                    set: None,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 47. Configurable property can change type
    // -----------------------------------------------------------------------

    #[test]
    fn configurable_property_can_change_type() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");

        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Accessor {
                    get: Some(ObjectHandle(1)),
                    set: None,
                    enumerable: true,
                    configurable: true,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(result);
        assert!(
            obj.get_own_property(&str_key("x"))
                .expect("operation should succeed for valid inputs")
                .is_accessor()
        );
    }

    // -----------------------------------------------------------------------
    // 48. Proxy invariant: [[DefineOwnProperty]] non-configurable on absent
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_define_non_configurable_absent_target() {
        let obj = OrdinaryObject::default();
        let desc = PropertyDescriptor::Data {
            value: int_val(1),
            writable: true,
            enumerable: true,
            configurable: false,
        };

        // Cannot define non-configurable when target doesn't have the property.
        assert!(
            ProxyInvariantChecker::check_define_own_property(&obj, &str_key("x"), &desc, true)
                .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 49. JsValue is_object / is_callable
    // -----------------------------------------------------------------------

    #[test]
    fn js_value_predicates() {
        assert!(JsValue::Object(ObjectHandle(0)).is_object());
        assert!(!int_val(1).is_object());
        assert!(JsValue::Function(0).is_callable());
        assert!(!int_val(1).is_callable());
    }

    // -----------------------------------------------------------------------
    // 50. Object.assign multiple sources
    // -----------------------------------------------------------------------

    #[test]
    fn object_assign_multiple_sources() {
        let mut heap = ObjectHeap::new();
        let s1 = heap.alloc_plain();
        heap.set_property(s1, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        let s2 = heap.alloc_plain();
        heap.set_property(s2, str_key("b"), int_val(2))
            .expect("operation should succeed for valid inputs");
        heap.set_property(s2, str_key("a"), int_val(3))
            .expect("operation should succeed for valid inputs"); // overrides s1.a

        let target = heap.alloc_plain();
        heap.assign(target, &[s1, s2])
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(target, &str_key("a"))
                .expect("operation should succeed for valid inputs"),
            int_val(3)
        );
        assert_eq!(
            heap.get_property(target, &str_key("b"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
    }

    // -----------------------------------------------------------------------
    // 51. Object.values
    // -----------------------------------------------------------------------

    #[test]
    fn object_values_enumerable_only() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("b"), int_val(2))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(3),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");
        // Symbol keys excluded from values.
        heap.define_property(
            h,
            PropertyKey::Symbol(SymbolId(100)),
            PropertyDescriptor::data(int_val(4)),
        )
        .expect("operation should succeed for valid inputs");

        let vals = heap
            .values(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(vals, vec![int_val(1), int_val(2)]);
    }

    // -----------------------------------------------------------------------
    // 52. Object.entries
    // -----------------------------------------------------------------------

    #[test]
    fn object_entries_enumerable_string_keys_only() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(10))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("y"), int_val(20))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            str_key("secret"),
            PropertyDescriptor::Data {
                value: int_val(99),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let entries = heap
            .entries(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], ("x".to_string(), int_val(10)));
        assert_eq!(entries[1], ("y".to_string(), int_val(20)));
    }

    // -----------------------------------------------------------------------
    // 53. Object.defineProperties
    // -----------------------------------------------------------------------

    #[test]
    fn define_properties_multi() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        let props = vec![
            (str_key("a"), PropertyDescriptor::data(int_val(1))),
            (str_key("b"), PropertyDescriptor::data(int_val(2))),
            (str_key("c"), PropertyDescriptor::data(int_val(3))),
        ];
        assert!(
            heap.define_properties(h, props)
                .expect("operation should succeed for valid inputs")
        );
        assert_eq!(
            heap.get_property(h, &str_key("a"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(h, &str_key("b"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
        assert_eq!(
            heap.get_property(h, &str_key("c"))
                .expect("operation should succeed for valid inputs"),
            int_val(3)
        );
    }

    #[test]
    fn define_properties_fails_on_non_extensible() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.prevent_extensions(h)
            .expect("operation should succeed for valid inputs");
        let props = vec![(str_key("a"), PropertyDescriptor::data(int_val(1)))];
        assert!(
            !heap
                .define_properties(h, props)
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // 54. Object.getOwnPropertyDescriptors
    // -----------------------------------------------------------------------

    #[test]
    fn get_own_property_descriptors() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("y"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let descs = heap
            .get_own_property_descriptors(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(descs.len(), 2);
        // Keys are in own_property_keys order.
        assert_eq!(descs[0].0, str_key("x"));
        assert_eq!(descs[1].0, str_key("y"));
    }

    // -----------------------------------------------------------------------
    // 55. for_in_keys (prototype chain enumeration)
    // -----------------------------------------------------------------------

    #[test]
    fn for_in_keys_walks_prototype_chain() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.set_property(proto, str_key("inherited"), int_val(1))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        heap.set_property(child, str_key("own"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let keys = heap
            .for_in_keys(child)
            .expect("operation should succeed for valid inputs");
        assert_eq!(keys, vec!["own".to_string(), "inherited".to_string()]);
    }

    #[test]
    fn for_in_keys_shadows_inherited() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.set_property(proto, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(proto, str_key("y"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        heap.set_property(child, str_key("x"), int_val(3))
            .expect("operation should succeed for valid inputs");

        let keys = heap
            .for_in_keys(child)
            .expect("operation should succeed for valid inputs");
        // "x" from child shadows proto's "x"; "y" is inherited
        assert_eq!(keys, vec!["x".to_string(), "y".to_string()]);
    }

    #[test]
    fn for_in_keys_skips_non_enumerable() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.define_property(
            proto,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");
        heap.set_property(proto, str_key("visible"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        let keys = heap
            .for_in_keys(child)
            .expect("operation should succeed for valid inputs");
        assert_eq!(keys, vec!["visible".to_string()]);
    }

    #[test]
    fn for_in_keys_skips_symbols() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            PropertyKey::Symbol(SymbolId(100)),
            PropertyDescriptor::data(int_val(2)),
        )
        .expect("operation should succeed for valid inputs");

        let keys = heap
            .for_in_keys(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(keys, vec!["a".to_string()]);
    }

    #[test]
    fn for_in_keys_three_level_chain() {
        let mut heap = ObjectHeap::new();
        let gp = heap.alloc_plain();
        heap.set_property(gp, str_key("g"), int_val(1))
            .expect("operation should succeed for valid inputs");
        let parent = heap.alloc(Some(gp));
        heap.set_property(parent, str_key("p"), int_val(2))
            .expect("operation should succeed for valid inputs");
        let child = heap.alloc(Some(parent));
        heap.set_property(child, str_key("c"), int_val(3))
            .expect("operation should succeed for valid inputs");

        let keys = heap
            .for_in_keys(child)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            keys,
            vec!["c".to_string(), "p".to_string(), "g".to_string()]
        );
    }

    // -----------------------------------------------------------------------
    // 56. Reflect API
    // -----------------------------------------------------------------------

    #[test]
    fn reflect_get_set() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        assert!(
            Reflect::set(&mut heap, h, str_key("x"), int_val(42))
                .expect("operation should succeed for valid inputs")
        );
        assert_eq!(
            Reflect::get(&heap, h, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(42)
        );
    }

    #[test]
    fn reflect_has() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        Reflect::set(&mut heap, h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        assert!(
            Reflect::has(&heap, h, &str_key("x"))
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            !Reflect::has(&heap, h, &str_key("y"))
                .expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn reflect_delete_property() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        Reflect::set(&mut heap, h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        assert!(
            Reflect::delete_property(&mut heap, h, &str_key("x"))
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            !Reflect::has(&heap, h, &str_key("x"))
                .expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn reflect_own_keys() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        Reflect::set(&mut heap, h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        Reflect::set(&mut heap, h, str_key("b"), int_val(2))
            .expect("operation should succeed for valid inputs");
        let keys = Reflect::own_keys(&heap, h).expect("operation should succeed for valid inputs");
        assert_eq!(keys, vec![str_key("a"), str_key("b")]);
    }

    #[test]
    fn reflect_prototype_of() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        let obj = heap.alloc(Some(proto));
        assert_eq!(
            Reflect::get_prototype_of(&heap, obj)
                .expect("operation should succeed for valid inputs"),
            Some(proto)
        );
    }

    #[test]
    fn reflect_set_prototype_of() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        let new_proto = heap.alloc_plain();
        assert!(
            Reflect::set_prototype_of(&mut heap, h, Some(new_proto))
                .expect("operation should succeed for valid inputs")
        );
        assert_eq!(
            Reflect::get_prototype_of(&heap, h).expect("operation should succeed for valid inputs"),
            Some(new_proto)
        );
    }

    #[test]
    fn reflect_is_extensible_and_prevent() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        assert!(
            Reflect::is_extensible(&heap, h).expect("operation should succeed for valid inputs")
        );
        assert!(
            Reflect::prevent_extensions(&mut heap, h)
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            !Reflect::is_extensible(&heap, h).expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn reflect_define_and_get_own_property_descriptor() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        let desc = PropertyDescriptor::data(int_val(42));
        assert!(
            Reflect::define_property(&mut heap, h, str_key("x"), desc.clone())
                .expect("operation should succeed for valid inputs")
        );
        let got = Reflect::get_own_property_descriptor(&heap, h, &str_key("x"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(got, Some(desc));
    }

    // -----------------------------------------------------------------------
    // 57. Edge: empty object operations
    // -----------------------------------------------------------------------

    #[test]
    fn empty_object_values_entries_keys() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        assert!(
            heap.keys(h)
                .expect("operation should succeed for valid inputs")
                .is_empty()
        );
        assert!(
            heap.values(h)
                .expect("operation should succeed for valid inputs")
                .is_empty()
        );
        assert!(
            heap.entries(h)
                .expect("operation should succeed for valid inputs")
                .is_empty()
        );
        assert!(
            heap.for_in_keys(h)
                .expect("operation should succeed for valid inputs")
                .is_empty()
        );
    }

    // -----------------------------------------------------------------------
    // 58. Edge: Object.assign with empty source
    // -----------------------------------------------------------------------

    #[test]
    fn object_assign_empty_sources() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        heap.set_property(target, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.assign(target, &[])
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            heap.get_property(target, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
    }

    // -----------------------------------------------------------------------
    // 59. Edge: frozen object rejects define_property
    // -----------------------------------------------------------------------

    #[test]
    fn frozen_object_rejects_define() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.freeze(h)
            .expect("operation should succeed for valid inputs");

        // Cannot redefine existing frozen property to different value.
        let result = heap
            .define_property(
                h,
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(2),
                    writable: false,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);

        // Cannot add new property.
        let result = heap
            .define_property(h, str_key("y"), PropertyDescriptor::data(int_val(3)))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 60. Edge: sealed object allows value change on writable property
    // -----------------------------------------------------------------------

    #[test]
    fn sealed_object_allows_value_change() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.seal(h)
            .expect("operation should succeed for valid inputs");

        // Data property is sealed (non-configurable) but writable.
        // Define with same attributes but different value should succeed.
        let result = heap
            .define_property(
                h,
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(2),
                    writable: true,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(result);
    }

    // -----------------------------------------------------------------------
    // 61. Object.create(null) — no prototype
    // -----------------------------------------------------------------------

    #[test]
    fn object_create_null_prototype() {
        let mut heap = ObjectHeap::new();
        let h = heap.create(None);
        assert_eq!(
            heap.get_prototype_of(h)
                .expect("operation should succeed for valid inputs"),
            None
        );
        // Property lookup with no prototype returns undefined.
        assert_eq!(
            heap.get_property(h, &str_key("anything"))
                .expect("operation should succeed for valid inputs"),
            JsValue::Undefined
        );
    }

    // -----------------------------------------------------------------------
    // 62. Proxy wrapping proxy
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_wrapping_proxy() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler1 = heap.alloc_plain();
        let inner_proxy = heap.alloc_proxy(target, handler1);

        let handler2 = heap.alloc_plain();
        let outer_proxy = heap.alloc_proxy(inner_proxy, handler2);

        // Outer is a proxy wrapping inner proxy.
        let outer = heap
            .get(outer_proxy)
            .expect("operation should succeed for valid inputs");
        let proxy = outer
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            proxy
                .target()
                .expect("operation should succeed for valid inputs"),
            inner_proxy
        );

        // Inner is a proxy wrapping target.
        let inner = heap
            .get(inner_proxy)
            .expect("operation should succeed for valid inputs");
        let inner_p = inner
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            inner_p
                .target()
                .expect("operation should succeed for valid inputs"),
            target
        );
    }

    // -----------------------------------------------------------------------
    // 63. Revocable proxy — double revoke is idempotent
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_double_revoke_idempotent() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);

        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs");
        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs"); // second revoke succeeds

        let p = heap
            .get(proxy)
            .expect("operation should succeed for valid inputs")
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert!(p.is_revoked());
    }

    // -----------------------------------------------------------------------
    // 64. Proxy invariant: [[GetOwnProperty]] non-configurable must match
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_get_own_property_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(42),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Trap returns non-configurable with different value — error.
        let bad_desc = Some(PropertyDescriptor::Data {
            value: int_val(99),
            writable: false,
            enumerable: true,
            configurable: false,
        });
        assert!(
            ProxyInvariantChecker::check_get_own_property(&obj, &str_key("x"), &bad_desc).is_err()
        );

        // Trap returns non-configurable with same value — ok.
        let good_desc = Some(PropertyDescriptor::Data {
            value: int_val(42),
            writable: false,
            enumerable: true,
            configurable: false,
        });
        assert!(
            ProxyInvariantChecker::check_get_own_property(&obj, &str_key("x"), &good_desc).is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // 65. Proxy invariant: [[DefineOwnProperty]] non-configurable value match
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_define_non_configurable_value_mismatch() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(42),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Trap defines non-configurable non-writable with different value.
        let desc = PropertyDescriptor::Data {
            value: int_val(99),
            writable: false,
            enumerable: true,
            configurable: false,
        };
        assert!(
            ProxyInvariantChecker::check_define_own_property(&obj, &str_key("x"), &desc, true)
                .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 66. Proxy invariant: [[Delete]] non-extensible any own property
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn proxy_invariant_delete_non_extensible_own_property() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data_frozen(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.extensible = false;

        // Cannot delete non-configurable own property on non-extensible target.
        assert!(ProxyInvariantChecker::check_delete(&obj, &str_key("x"), true).is_err());
    }

    // -----------------------------------------------------------------------
    // 67. Integer index ordering in own_property_keys
    // -----------------------------------------------------------------------

    #[test]
    fn own_property_keys_integer_order() {
        let mut obj = OrdinaryObject::default();
        // Insert in non-sorted order.
        for key in ["100", "3", "10", "1", "0"] {
            obj.define_own_property(str_key(key), PropertyDescriptor::data(int_val(0)))
                .expect("operation should succeed for valid inputs");
        }
        let keys = obj.own_property_keys();
        let strs: Vec<&str> = keys
            .iter()
            .filter_map(|k| match k {
                PropertyKey::String(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(strs, vec!["0", "1", "3", "10", "100"]);
    }

    // -----------------------------------------------------------------------
    // 68. Non-configurable enumerable change blocked
    // -----------------------------------------------------------------------

    #[test]
    fn non_configurable_enumerable_change_blocked() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Try to change enumerable — rejected.
        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: true,
                    enumerable: false,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 69. Symbol property key serde with well-known
    // -----------------------------------------------------------------------

    #[test]
    fn symbol_property_with_well_known() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        let iter_key = WellKnownSymbol::Iterator.key();
        heap.define_property(h, iter_key.clone(), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");

        let desc = heap
            .get_own_property_descriptor(h, &iter_key)
            .expect("operation should succeed for valid inputs");
        assert!(desc.is_some());
        assert_eq!(
            desc.expect("operation should succeed for valid inputs")
                .value(),
            Some(&int_val(1))
        );
    }

    // -----------------------------------------------------------------------
    // 70. OrdinaryObject class_tag and callable/constructable
    // -----------------------------------------------------------------------

    #[test]
    fn ordinary_object_class_tag_callable() {
        let mut obj = OrdinaryObject::default();
        assert!(!obj.callable);
        assert!(!obj.constructable);
        assert!(obj.class_tag.is_none());

        obj.callable = true;
        obj.constructable = true;
        obj.class_tag = Some("Function".to_string());
        assert!(obj.callable);
        assert!(obj.constructable);
        assert_eq!(obj.class_tag.as_deref(), Some("Function"));
    }

    // -----------------------------------------------------------------------
    // 71. Serde round-trip for OrdinaryObject
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn ordinary_object_serde_roundtrip() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("b"), PropertyDescriptor::data(int_val(42)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("a"), PropertyDescriptor::data(int_val(43)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(
            PropertyKey::Symbol(SymbolId(20)),
            PropertyDescriptor::data(int_val(44)),
        )
        .expect("operation should succeed for valid inputs");
        obj.define_own_property(
            PropertyKey::Symbol(SymbolId(10)),
            PropertyDescriptor::data(int_val(45)),
        )
        .expect("operation should succeed for valid inputs");
        obj.prototype = Some(ObjectHandle(5));
        obj.class_tag = Some("TestObj".to_string());

        let encoded = serde_json::to_value(&obj).expect("serialization should succeed");
        let encoded_object = encoded
            .as_object()
            .expect("ordinary object serializes as map");
        assert!(encoded_object["properties"].is_array());
        assert!(!encoded_object.contains_key("by_key"));
        assert!(!encoded_object.contains_key("insertion_order"));

        let deser: OrdinaryObject =
            serde_json::from_value(encoded.clone()).expect("deserialization should succeed");
        assert_eq!(deser.prototype, Some(ObjectHandle(5)));
        assert_eq!(deser.class_tag.as_deref(), Some("TestObj"));
        assert_eq!(
            deser.own_property_keys(),
            vec![
                str_key("b"),
                str_key("a"),
                PropertyKey::Symbol(SymbolId(20)),
                PropertyKey::Symbol(SymbolId(10)),
            ]
        );

        // Exact bytes produced by the pre-bd-n8eta.1 properties_as_seq
        // serializer remain readable and stable after a round trip.
        const LEGACY_SORTED_OBJECT_JSON: &str = r#"{"prototype":null,"extensible":true,"properties":[[{"String":"a"},{"Data":{"value":{"Int":1},"writable":true,"enumerable":true,"configurable":true}}],[{"String":"b"},{"Data":{"value":{"Int":2},"writable":true,"enumerable":true,"configurable":true}}]],"class_tag":null,"callable":false,"constructable":false}"#;
        let legacy_deser: OrdinaryObject = serde_json::from_str(LEGACY_SORTED_OBJECT_JSON)
            .expect("deserialize legacy sorted pair sequence");
        assert_eq!(
            legacy_deser.own_property_keys(),
            vec![str_key("a"), str_key("b")]
        );
        assert_eq!(
            serde_json::to_string(&legacy_deser).expect("re-serialize legacy object"),
            LEGACY_SORTED_OBJECT_JSON
        );

        let mut duplicate: serde_json::Value = serde_json::from_str(LEGACY_SORTED_OBJECT_JSON)
            .expect("parse legacy fixture as generic JSON");
        let duplicate_pair = duplicate["properties"]
            .as_array()
            .and_then(|pairs| pairs.first())
            .cloned()
            .expect("legacy fixture has a property pair");
        duplicate["properties"]
            .as_array_mut()
            .expect("properties remain a pair sequence")
            .push(duplicate_pair);
        let error = serde_json::from_value::<OrdinaryObject>(duplicate)
            .expect_err("duplicate property keys must fail closed");
        assert!(
            error
                .to_string()
                .contains("duplicate property key in ordered property sequence")
        );
    }

    // -----------------------------------------------------------------------
    // 72. Serde round-trip for ObjectHeap
    // -----------------------------------------------------------------------

    #[test]
    fn object_heap_serde_roundtrip() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("key"), str_val("value"))
            .expect("operation should succeed for valid inputs");

        let json = serde_json::to_string(&heap).expect("serialization should succeed");
        let deser: ObjectHeap =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(deser.len(), 1);
        assert_eq!(
            deser
                .get_property(ObjectHandle(0), &str_key("key"))
                .expect("operation should succeed for valid inputs"),
            str_val("value")
        );
    }

    // -----------------------------------------------------------------------
    // 73. Serde round-trip for SymbolRegistry
    // -----------------------------------------------------------------------

    #[test]
    fn symbol_registry_serde_roundtrip() {
        let mut heap = ObjectHeap::new();
        let mut reg = SymbolRegistry::new();
        let sym = reg.symbol_for("test_key", &mut heap);

        let json = serde_json::to_string(&reg).expect("serialization should succeed");
        let deser: SymbolRegistry =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(deser.key_for(sym), Some("test_key"));
    }

    // -----------------------------------------------------------------------
    // 74. Proxy invariant: [[Has]] non-extensible existing property
    // -----------------------------------------------------------------------

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn proxy_invariant_has_non_extensible_existing() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.extensible = false;

        // Cannot report existing property as non-existent on non-extensible.
        assert!(ProxyInvariantChecker::check_has(&obj, &str_key("x"), false).is_err());
        assert!(ProxyInvariantChecker::check_has(&obj, &str_key("x"), true).is_ok());
    }

    // -----------------------------------------------------------------------
    // 75. Proxy invariant: [[GetOwnProperty]] non-configurable on configurable target
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_get_own_property_non_config_on_config_target() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs"); // configurable=true

        // Trap returns non-configurable — error because target's property is configurable.
        let trap_desc = Some(PropertyDescriptor::Data {
            value: int_val(1),
            writable: true,
            enumerable: true,
            configurable: false,
        });
        assert!(
            ProxyInvariantChecker::check_get_own_property(&obj, &str_key("x"), &trap_desc).is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 76. Reflect mirrors heap operations exactly
    // -----------------------------------------------------------------------

    #[test]
    fn reflect_matches_heap_semantics() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        Reflect::set(&mut heap, proto, str_key("inherited"), int_val(100))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));

        // Reflect.get walks prototype chain just like heap.get_property.
        assert_eq!(
            Reflect::get(&heap, child, &str_key("inherited"))
                .expect("operation should succeed for valid inputs"),
            int_val(100)
        );

        // Reflect.has walks prototype chain.
        assert!(
            Reflect::has(&heap, child, &str_key("inherited"))
                .expect("operation should succeed for valid inputs")
        );

        // Reflect.getOwnPropertyDescriptor does NOT walk prototype chain.
        assert_eq!(
            Reflect::get_own_property_descriptor(&heap, child, &str_key("inherited"))
                .expect("operation should succeed for valid inputs"),
            None
        );
    }

    // -----------------------------------------------------------------------
    // 77. Proxy invariant: [[Set]] on configurable writable allows different value
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_invariant_set_configurable_writable_allows_different() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs"); // configurable=true, writable=true

        // Setting different value should be allowed.
        assert!(ProxyInvariantChecker::check_set(&obj, &str_key("x"), &int_val(99), true).is_ok());
    }

    // -----------------------------------------------------------------------
    // 78. for_in_keys: non-enumerable prototype property is excluded
    // -----------------------------------------------------------------------

    #[test]
    fn for_in_keys_non_enumerable_proto_excluded() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.define_property(
            proto,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        heap.set_property(child, str_key("own"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let keys = heap
            .for_in_keys(child)
            .expect("operation should succeed for valid inputs");
        assert_eq!(keys, vec!["own".to_string()]);
    }

    // -----------------------------------------------------------------------
    // 79. Object.values on frozen object
    // -----------------------------------------------------------------------

    #[test]
    fn values_on_frozen_object() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("b"), int_val(2))
            .expect("operation should succeed for valid inputs");
        heap.freeze(h)
            .expect("operation should succeed for valid inputs");

        // Frozen properties are non-enumerable per our freeze impl? No — freeze only
        // sets non-configurable and non-writable but keeps enumerable unchanged.
        // freeze() only makes properties non-configurable and non-writable.
        // It does not affect the enumerable flag.
        // So frozen values are still enumerable and should appear.
        let vals = heap
            .values(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(vals, vec![int_val(1), int_val(2)]);
    }

    // -----------------------------------------------------------------------
    // 80. Reflect.set on frozen property returns false
    // -----------------------------------------------------------------------

    #[test]
    fn reflect_set_frozen_returns_false() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        Reflect::set(&mut heap, h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.freeze(h)
            .expect("operation should succeed for valid inputs");

        let result = Reflect::set(&mut heap, h, str_key("x"), int_val(2))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
        // Value unchanged.
        assert_eq!(
            Reflect::get(&heap, h, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
    }

    // -----------------------------------------------------------------------
    // 81. Object.getOwnPropertyNames — all own string keys including non-enumerable
    // -----------------------------------------------------------------------

    #[test]
    fn get_own_property_names_includes_non_enumerable() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("visible"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(2),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let names = heap
            .get_own_property_names(h)
            .expect("operation should succeed for valid inputs");
        assert!(names.contains(&"visible".to_string()));
        assert!(names.contains(&"hidden".to_string()));
        assert_eq!(names.len(), 2);
    }

    // -----------------------------------------------------------------------
    // 82. Object.getOwnPropertyNames excludes symbol keys
    // -----------------------------------------------------------------------

    #[test]
    fn get_own_property_names_excludes_symbols() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            WellKnownSymbol::Iterator.key(),
            PropertyDescriptor::data(int_val(99)),
        )
        .expect("operation should succeed for valid inputs");

        let names = heap
            .get_own_property_names(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(names, vec!["a".to_string()]);
    }

    // -----------------------------------------------------------------------
    // 83. Object.getOwnPropertySymbols — returns only symbol keys
    // -----------------------------------------------------------------------

    #[test]
    fn get_own_property_symbols_basic() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        let sym = WellKnownSymbol::ToStringTag.id();
        heap.define_property(
            h,
            PropertyKey::Symbol(sym),
            PropertyDescriptor::data(str_val("MyClass")),
        )
        .expect("operation should succeed for valid inputs");

        let syms = heap
            .get_own_property_symbols(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(syms, vec![sym]);
    }

    // -----------------------------------------------------------------------
    // 84. Object.fromEntries — creates object from key-value pairs
    // -----------------------------------------------------------------------

    #[test]
    fn from_entries_basic() {
        let mut heap = ObjectHeap::new();
        let entries = vec![("x".to_string(), int_val(1)), ("y".to_string(), int_val(2))];
        let h = heap.from_entries(entries);

        assert_eq!(
            heap.get_property(h, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(h, &str_key("y"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
    }

    // -----------------------------------------------------------------------
    // 85. Object.fromEntries — later entries overwrite earlier for same key
    // -----------------------------------------------------------------------

    #[test]
    fn from_entries_overwrite() {
        let mut heap = ObjectHeap::new();
        let entries = vec![
            ("x".to_string(), int_val(1)),
            ("x".to_string(), int_val(99)),
        ];
        let h = heap.from_entries(entries);
        assert_eq!(
            heap.get_property(h, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(99)
        );
    }

    // -----------------------------------------------------------------------
    // 86. Object.fromEntries — empty input produces empty object
    // -----------------------------------------------------------------------

    #[test]
    fn from_entries_empty() {
        let mut heap = ObjectHeap::new();
        let h = heap.from_entries(vec![]);
        assert_eq!(
            heap.keys(h)
                .expect("operation should succeed for valid inputs")
                .len(),
            0
        );
    }

    // -----------------------------------------------------------------------
    // 87. Object.hasOwn — detects own property without prototype walk
    // -----------------------------------------------------------------------

    #[test]
    fn has_own_true_for_own_property() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        assert!(
            heap.has_own(h, &str_key("x"))
                .expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn has_own_false_for_inherited() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.set_property(proto, str_key("inherited"), int_val(1))
            .expect("operation should succeed for valid inputs");
        let child = heap.alloc(Some(proto));
        assert!(
            !heap
                .has_own(child, &str_key("inherited"))
                .expect("operation should succeed for valid inputs")
        );
        // But has_property should find it.
        assert!(
            heap.has_property(child, &str_key("inherited"))
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // 89. Proxy invariant: nested proxy (3 levels) with non-configurable property
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_nested_three_levels_alloc() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let h1 = heap.alloc_plain();
        let h2 = heap.alloc_plain();
        let h3 = heap.alloc_plain();

        let proxy1 = heap.alloc_proxy(target, h1);
        let proxy2 = heap.alloc_proxy(proxy1, h2);
        let proxy3 = heap.alloc_proxy(proxy2, h3);

        // All three should be proxy objects.
        assert!(
            heap.get(proxy1)
                .expect("operation should succeed for valid inputs")
                .as_proxy()
                .is_some()
        );
        assert!(
            heap.get(proxy2)
                .expect("operation should succeed for valid inputs")
                .as_proxy()
                .is_some()
        );
        assert!(
            heap.get(proxy3)
                .expect("operation should succeed for valid inputs")
                .as_proxy()
                .is_some()
        );

        // Outermost proxy's target is proxy2.
        let p3 = heap
            .get(proxy3)
            .expect("operation should succeed for valid inputs")
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            p3.target()
                .expect("operation should succeed for valid inputs"),
            proxy2
        );
    }

    // -----------------------------------------------------------------------
    // 90. Revocable proxy: double revoke is idempotent
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_revoke_idempotent() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);

        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs");
        // Second revoke should also succeed.
        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs");

        let p = heap
            .get(proxy)
            .expect("operation should succeed for valid inputs")
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert!(p.is_revoked());
    }

    // -----------------------------------------------------------------------
    // 91. Proxy invariant: revoked proxy target() and handler() return errors
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_revoked_target_handler_error() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);
        heap.revoke_proxy(proxy)
            .expect("operation should succeed for valid inputs");

        let p = heap
            .get(proxy)
            .expect("operation should succeed for valid inputs")
            .as_proxy()
            .expect("operation should succeed for valid inputs");
        assert_eq!(p.target().unwrap_err(), ObjectError::ProxyRevoked);
        assert_eq!(p.handler().unwrap_err(), ObjectError::ProxyRevoked);
    }

    // -----------------------------------------------------------------------
    // 92. Proxy invariant: check_get on non-configurable accessor with undefined getter
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_get_non_configurable_accessor_undefined_getter() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(
                str_key("prop"),
                PropertyDescriptor::Accessor {
                    get: None,
                    set: Some(ObjectHandle(99)),
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");

        // Must return undefined.
        assert!(
            ProxyInvariantChecker::check_get(&target, &str_key("prop"), &JsValue::Undefined)
                .is_ok()
        );
        // Returning anything else is a violation.
        assert!(ProxyInvariantChecker::check_get(&target, &str_key("prop"), &int_val(42)).is_err());
    }

    // -----------------------------------------------------------------------
    // 93. Proxy invariant: check_delete on non-extensible target
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_delete_non_extensible_own_property() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(str_key("x"), PropertyDescriptor::data_frozen(int_val(1)))
            .expect("operation should succeed for valid inputs");
        target.prevent_extensions();

        // Non-extensible target: cannot delete non-configurable own property.
        assert!(ProxyInvariantChecker::check_delete(&target, &str_key("x"), true).is_err());
    }

    // -----------------------------------------------------------------------
    // 94. Proxy invariant: check_own_keys duplicate detection
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_own_keys_rejects_duplicates() {
        let target = OrdinaryObject::default();
        let keys = vec![str_key("a"), str_key("a")];
        assert!(ProxyInvariantChecker::check_own_keys(&target, &keys).is_err());
    }

    // -----------------------------------------------------------------------
    // 95. Proxy invariant: check_own_keys non-extensible exact permutation
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_own_keys_non_extensible_exact() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(str_key("a"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        target
            .define_own_property(str_key("b"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");
        target.prevent_extensions();

        // Exact set: ok.
        assert!(
            ProxyInvariantChecker::check_own_keys(&target, &[str_key("a"), str_key("b")]).is_ok()
        );
        // Reversed order also ok (permutation).
        assert!(
            ProxyInvariantChecker::check_own_keys(&target, &[str_key("b"), str_key("a")]).is_ok()
        );
        // Missing key: error.
        assert!(ProxyInvariantChecker::check_own_keys(&target, &[str_key("a")]).is_err());
        // Extra key: error.
        assert!(
            ProxyInvariantChecker::check_own_keys(
                &target,
                &[str_key("a"), str_key("b"), str_key("c")]
            )
            .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 96. Proxy invariant: check_is_extensible must match target
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_is_extensible_mismatch() {
        let target = OrdinaryObject::default(); // extensible=true
        assert!(ProxyInvariantChecker::check_is_extensible(&target, true).is_ok());
        assert!(ProxyInvariantChecker::check_is_extensible(&target, false).is_err());

        let mut non_ext = OrdinaryObject::default();
        non_ext.prevent_extensions();
        assert!(ProxyInvariantChecker::check_is_extensible(&non_ext, false).is_ok());
        assert!(ProxyInvariantChecker::check_is_extensible(&non_ext, true).is_err());
    }

    // -----------------------------------------------------------------------
    // 97. Proxy invariant: check_prevent_extensions target must be non-extensible
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_prevent_extensions_target_still_extensible() {
        let target = OrdinaryObject::default(); // extensible=true
        // Trap says it succeeded, but target is still extensible → error.
        assert!(ProxyInvariantChecker::check_prevent_extensions(&target, true).is_err());
        // Trap returns false → ok (no-op).
        assert!(ProxyInvariantChecker::check_prevent_extensions(&target, false).is_ok());
    }

    // -----------------------------------------------------------------------
    // 98. Proxy invariant: check_set_prototype_of non-extensible different proto
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_set_prototype_of_non_extensible() {
        let mut target = OrdinaryObject::with_prototype(Some(ObjectHandle(5)));
        target.prevent_extensions();

        // Setting to current proto → ok.
        assert!(
            ProxyInvariantChecker::check_set_prototype_of(&target, Some(ObjectHandle(5)), true)
                .is_ok()
        );
        // Setting to different proto → error.
        assert!(
            ProxyInvariantChecker::check_set_prototype_of(&target, Some(ObjectHandle(6)), true)
                .is_err()
        );
        // Trap returns false (didn't set) → ok regardless.
        assert!(
            ProxyInvariantChecker::check_set_prototype_of(&target, Some(ObjectHandle(6)), false)
                .is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // 99. Proxy invariant: check_define_own_property non-extensible new property
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_define_property_non_extensible_new() {
        let mut target = OrdinaryObject::default();
        target.prevent_extensions();

        // Trap claims it added a new property to non-extensible target → error.
        assert!(
            ProxyInvariantChecker::check_define_own_property(
                &target,
                &str_key("new_prop"),
                &PropertyDescriptor::data(int_val(1)),
                true,
            )
            .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 100. Property descriptor: data↔accessor type change on non-configurable
    // -----------------------------------------------------------------------

    #[test]
    fn define_own_property_rejects_data_to_accessor_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: true,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Try to redefine as accessor → rejected.
        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Accessor {
                    get: Some(ObjectHandle(1)),
                    set: None,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 101. Object.assign copies symbol-keyed enumerable properties
    // -----------------------------------------------------------------------

    #[test]
    fn assign_copies_symbol_properties() {
        let mut heap = ObjectHeap::new();
        let src = heap.alloc_plain();
        let sym = WellKnownSymbol::ToStringTag.id();
        heap.define_property(
            src,
            PropertyKey::Symbol(sym),
            PropertyDescriptor::data(str_val("Source")),
        )
        .expect("operation should succeed for valid inputs");

        let target = heap.alloc_plain();
        // Object.assign copies ALL enumerable own properties including symbols.
        heap.assign(target, &[src])
            .expect("operation should succeed for valid inputs");

        // Verify via get_own_property_descriptor.
        let desc = heap
            .get_own_property_descriptor(target, &PropertyKey::Symbol(sym))
            .expect("operation should succeed for valid inputs");
        assert!(desc.is_some());
        assert_eq!(
            desc.expect("operation should succeed for valid inputs")
                .value(),
            Some(&str_val("Source"))
        );
    }

    // -----------------------------------------------------------------------
    // 102. Sealed object: properties are writable but not deletable/reconfigurable
    // -----------------------------------------------------------------------

    #[test]
    fn sealed_object_writable_but_not_deletable() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.seal(h)
            .expect("operation should succeed for valid inputs");

        // Can update existing property.
        assert!(
            heap.set_property(h, str_key("x"), int_val(2))
                .expect("operation should succeed for valid inputs")
        );
        assert_eq!(
            heap.get_property(h, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );

        // Cannot add new property.
        assert!(
            !heap
                .set_property(h, str_key("new"), int_val(3))
                .expect("operation should succeed for valid inputs")
        );

        // Cannot delete.
        assert!(
            !heap
                .delete_property(h, &str_key("x"))
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // 103. Prototype chain: property shadowing with accessor descriptor
    // -----------------------------------------------------------------------

    #[test]
    fn prototype_shadowing_accessor() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        // Prototype has accessor property.
        heap.define_property(
            proto,
            str_key("x"),
            PropertyDescriptor::Accessor {
                get: Some(ObjectHandle(77)),
                set: None,
                enumerable: true,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(proto));
        // Child shadows with data property (must use define_property, not set_property, because inherited accessors intercept sets).
        heap.define_property(
            child,
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(42),
                writable: true,
                enumerable: true,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Child's own property takes precedence.
        assert_eq!(
            heap.get_property(child, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(42)
        );
    }

    // -----------------------------------------------------------------------
    // 104. Integer key ordering in own_property_keys
    // -----------------------------------------------------------------------

    #[test]
    fn own_property_keys_integer_ordering() {
        let mut obj = OrdinaryObject::default();
        // Insert in non-numeric order.
        obj.define_own_property(str_key("10"), PropertyDescriptor::data(int_val(10)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("2"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("1"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        obj.define_own_property(str_key("foo"), PropertyDescriptor::data(str_val("bar")))
            .expect("operation should succeed for valid inputs");

        let keys = obj.own_property_keys();
        // Integer keys sorted numerically first, then string keys.
        assert_eq!(keys[0], str_key("1"));
        assert_eq!(keys[1], str_key("2"));
        assert_eq!(keys[2], str_key("10"));
        assert_eq!(keys[3], str_key("foo"));
    }

    // -----------------------------------------------------------------------
    // 105. Symbol registry: keyFor returns None for non-global symbols
    // -----------------------------------------------------------------------

    #[test]
    fn symbol_key_for_non_global_returns_none() {
        let mut heap = ObjectHeap::new();
        let reg = SymbolRegistry::new();
        let private_sym = heap.alloc_symbol();
        assert!(reg.key_for(private_sym).is_none());
    }

    // -----------------------------------------------------------------------
    // 106. Symbol registry: symbol_for is idempotent
    // -----------------------------------------------------------------------

    #[test]
    fn symbol_for_idempotent() {
        let mut heap = ObjectHeap::new();
        let mut reg = SymbolRegistry::new();
        let id1 = reg.symbol_for("shared_key", &mut heap);
        let id2 = reg.symbol_for("shared_key", &mut heap);
        assert_eq!(id1, id2);
    }

    // -----------------------------------------------------------------------
    // 107. JsValue::same_value distinguishes types
    // -----------------------------------------------------------------------

    #[test]
    fn same_value_type_distinctions() {
        assert!(!int_val(0).same_value(&JsValue::Null));
        assert!(!JsValue::Undefined.same_value(&JsValue::Null));
        assert!(!JsValue::Bool(false).same_value(&int_val(0)));
        assert!(!str_val("0").same_value(&int_val(0)));
    }

    // -----------------------------------------------------------------------
    // 108. OrdinaryObject::is_sealed and is_frozen with no properties
    // -----------------------------------------------------------------------

    #[test]
    fn is_sealed_frozen_empty_non_extensible() {
        let mut obj = OrdinaryObject::default();
        obj.prevent_extensions();
        // Non-extensible with no properties is both sealed and frozen.
        assert!(obj.is_sealed());
        assert!(obj.is_frozen());
    }

    // -----------------------------------------------------------------------
    // 109. Proxy invariant: check_get_own_property — trap returns existent
    //      on non-extensible target that doesn't have the property
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_get_own_prop_existent_on_non_extensible_missing() {
        let mut target = OrdinaryObject::default();
        target.prevent_extensions();

        let trap_desc = Some(PropertyDescriptor::data(int_val(42)));
        assert!(
            ProxyInvariantChecker::check_get_own_property(&target, &str_key("x"), &trap_desc)
                .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 110. Proxy invariant: check_has — non-extensible target has the property
    //      but trap says false
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_has_non_extensible_denies_existing() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        target.prevent_extensions();

        // Property is configurable, target is non-extensible, trap says false → error.
        assert!(ProxyInvariantChecker::check_has(&target, &str_key("x"), false).is_err());
    }

    // -----------------------------------------------------------------------
    // 111. Multiple prototype levels: 3-level chain with has_property
    // -----------------------------------------------------------------------

    #[test]
    fn three_level_prototype_chain_has_property() {
        let mut heap = ObjectHeap::new();
        let grandparent = heap.alloc_plain();
        heap.set_property(grandparent, str_key("gp_prop"), int_val(1))
            .expect("operation should succeed for valid inputs");

        let parent = heap.alloc(Some(grandparent));
        heap.set_property(parent, str_key("p_prop"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let child = heap.alloc(Some(parent));
        heap.set_property(child, str_key("c_prop"), int_val(3))
            .expect("operation should succeed for valid inputs");

        // has_property traverses entire chain.
        assert!(
            heap.has_property(child, &str_key("gp_prop"))
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            heap.has_property(child, &str_key("p_prop"))
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            heap.has_property(child, &str_key("c_prop"))
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            !heap
                .has_property(child, &str_key("missing"))
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // 112. defineOwnProperty: reject writable false→true on non-configurable
    // -----------------------------------------------------------------------

    #[test]
    fn define_own_prop_reject_writable_upgrade_non_configurable() {
        let mut obj = OrdinaryObject::default();
        obj.define_own_property(
            str_key("x"),
            PropertyDescriptor::Data {
                value: int_val(1),
                writable: false,
                enumerable: true,
                configurable: false,
            },
        )
        .expect("operation should succeed for valid inputs");

        // Try to make writable → rejected.
        let result = obj
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: true,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 113. defineOwnProperty: non-extensible object rejects new property
    // -----------------------------------------------------------------------

    #[test]
    fn define_own_prop_non_extensible_rejects_new() {
        let mut obj = OrdinaryObject::default();
        obj.prevent_extensions();

        let result = obj
            .define_own_property(str_key("x"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        assert!(!result);
    }

    // -----------------------------------------------------------------------
    // 114. Object.getOwnPropertyDescriptors on object with mixed descriptors
    // -----------------------------------------------------------------------

    #[test]
    fn get_own_property_descriptors_mixed() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.define_property(h, str_key("data"), PropertyDescriptor::data(int_val(1)))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            str_key("accessor"),
            PropertyDescriptor::Accessor {
                get: Some(ObjectHandle(10)),
                set: None,
                enumerable: true,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let descs = heap
            .get_own_property_descriptors(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(descs.len(), 2);
        // Find the accessor.
        let accessor = descs
            .iter()
            .find(|(k, _)| *k == str_key("accessor"))
            .expect("operation should succeed for valid inputs");
        assert!(accessor.1.is_accessor());
    }

    // -----------------------------------------------------------------------
    // 115. Proxy invariant: check_get_prototype_of non-extensible must match
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_get_prototype_of_non_extensible_match() {
        let mut target = OrdinaryObject::with_prototype(Some(ObjectHandle(3)));
        target.prevent_extensions();

        // Correct prototype → ok.
        assert!(
            ProxyInvariantChecker::check_get_prototype_of(&target, Some(ObjectHandle(3))).is_ok()
        );
        // Different prototype → error.
        assert!(
            ProxyInvariantChecker::check_get_prototype_of(&target, Some(ObjectHandle(4))).is_err()
        );
        // None when target has Some → error.
        assert!(ProxyInvariantChecker::check_get_prototype_of(&target, None).is_err());
    }

    // -----------------------------------------------------------------------
    // 116. Proxy invariant: check_set non-configurable accessor undefined setter
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_set_non_configurable_accessor_no_setter() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(
                str_key("prop"),
                PropertyDescriptor::Accessor {
                    get: Some(ObjectHandle(1)),
                    set: None,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");

        // Cannot set on non-configurable accessor with undefined setter.
        assert!(
            ProxyInvariantChecker::check_set(&target, &str_key("prop"), &int_val(1), true).is_err()
        );
    }

    // -----------------------------------------------------------------------
    // 117. for_in_keys: integer-like keys come first
    // -----------------------------------------------------------------------

    #[test]
    fn for_in_keys_integer_keys_first() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("b"), str_val("b"))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("2"), str_val("two"))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("0"), str_val("zero"))
            .expect("operation should succeed for valid inputs");

        let keys = heap
            .for_in_keys(h)
            .expect("operation should succeed for valid inputs");
        // Integer indices first (0, 2), then string keys.
        assert_eq!(keys[0], "0");
        assert_eq!(keys[1], "2");
        assert_eq!(keys[2], "b");
    }

    // -----------------------------------------------------------------------
    // 118. Object.assign with multiple sources
    // -----------------------------------------------------------------------

    #[test]
    fn assign_multiple_sources_later_wins() {
        let mut heap = ObjectHeap::new();
        let s1 = heap.alloc_plain();
        heap.set_property(s1, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(s1, str_key("y"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let s2 = heap.alloc_plain();
        heap.set_property(s2, str_key("x"), int_val(10))
            .expect("operation should succeed for valid inputs");
        heap.set_property(s2, str_key("z"), int_val(3))
            .expect("operation should succeed for valid inputs");

        let target = heap.alloc_plain();
        heap.assign(target, &[s1, s2])
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(target, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(10)
        );
        assert_eq!(
            heap.get_property(target, &str_key("y"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
        assert_eq!(
            heap.get_property(target, &str_key("z"))
                .expect("operation should succeed for valid inputs"),
            int_val(3)
        );
    }

    // -----------------------------------------------------------------------
    // 119. ManagedObject: as_ordinary/as_proxy correct discrimination
    // -----------------------------------------------------------------------

    #[test]
    fn managed_object_discrimination() {
        let mut heap = ObjectHeap::new();
        let ord = heap.alloc_plain();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let prx = heap.alloc_proxy(target, handler);

        assert!(
            heap.get(ord)
                .expect("operation should succeed for valid inputs")
                .as_ordinary()
                .is_some()
        );
        assert!(
            heap.get(ord)
                .expect("operation should succeed for valid inputs")
                .as_proxy()
                .is_none()
        );
        assert!(
            heap.get(prx)
                .expect("operation should succeed for valid inputs")
                .as_proxy()
                .is_some()
        );
        assert!(
            heap.get(prx)
                .expect("operation should succeed for valid inputs")
                .as_ordinary()
                .is_none()
        );
    }

    // -----------------------------------------------------------------------
    // 120. Object.entries skips non-enumerable and symbol properties
    // -----------------------------------------------------------------------

    #[test]
    fn entries_skips_non_enumerable_and_symbols() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("visible"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(2),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");
        heap.define_property(
            h,
            WellKnownSymbol::Iterator.key(),
            PropertyDescriptor::data(int_val(99)),
        )
        .expect("operation should succeed for valid inputs");

        let entries = heap
            .entries(h)
            .expect("operation should succeed for valid inputs");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], ("visible".to_string(), int_val(1)));
    }

    // -----------------------------------------------------------------------
    // 121. Serde round-trip for ObjectHeap with proxy
    // -----------------------------------------------------------------------

    #[test]
    fn serde_roundtrip_heap_with_proxy() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        heap.set_property(target, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        let handler = heap.alloc_plain();
        let _proxy = heap.alloc_proxy(target, handler);

        let json = serde_json::to_string(&heap).expect("serialization should succeed");
        let restored: ObjectHeap =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(restored.len(), heap.len());
    }

    // -----------------------------------------------------------------------
    // 122. Well-known symbol ids are contiguous 1..=13
    // -----------------------------------------------------------------------

    #[test]
    fn well_known_symbol_ids_contiguous() {
        let symbols = [
            WellKnownSymbol::Iterator,
            WellKnownSymbol::ToPrimitive,
            WellKnownSymbol::HasInstance,
            WellKnownSymbol::ToStringTag,
            WellKnownSymbol::Species,
            WellKnownSymbol::IsConcatSpreadable,
            WellKnownSymbol::Unscopables,
            WellKnownSymbol::AsyncIterator,
            WellKnownSymbol::Match,
            WellKnownSymbol::MatchAll,
            WellKnownSymbol::Replace,
            WellKnownSymbol::Search,
            WellKnownSymbol::Split,
        ];
        for (i, sym) in symbols.iter().enumerate() {
            assert_eq!(sym.id().0, (i as u32) + 1);
        }
    }

    // -----------------------------------------------------------------------
    // 123. PropertyKey ordering: String < Symbol
    // -----------------------------------------------------------------------

    #[test]
    fn property_key_ordering() {
        let string_key = str_key("z");
        let symbol_key = PropertyKey::Symbol(SymbolId(1));
        // Derived ordering keeps String before Symbol for deterministic keyed lookup.
        assert!(string_key < symbol_key);
    }

    // -----------------------------------------------------------------------
    // 124. Object.getOwnPropertyNames with integer-like keys
    // -----------------------------------------------------------------------

    #[test]
    fn get_own_property_names_integer_ordering() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        heap.set_property(h, str_key("10"), int_val(10))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("2"), int_val(2))
            .expect("operation should succeed for valid inputs");
        heap.set_property(h, str_key("abc"), int_val(0))
            .expect("operation should succeed for valid inputs");

        let names = heap
            .get_own_property_names(h)
            .expect("operation should succeed for valid inputs");
        // Integer indices first (sorted), then strings.
        assert_eq!(names[0], "2");
        assert_eq!(names[1], "10");
        assert_eq!(names[2], "abc");
    }

    // -----------------------------------------------------------------------
    // 125. Proxy invariant: check_define_own_property non-configurable on
    //      non-configurable non-writable with different value
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_define_own_prop_non_conf_non_writable_diff_value() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: false,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");

        // Trap tries to define with different value → error.
        assert!(
            ProxyInvariantChecker::check_define_own_property(
                &target,
                &str_key("x"),
                &PropertyDescriptor::Data {
                    value: int_val(99),
                    writable: false,
                    enumerable: true,
                    configurable: false,
                },
                true,
            )
            .is_err()
        );

        // Same value → ok.
        assert!(
            ProxyInvariantChecker::check_define_own_property(
                &target,
                &str_key("x"),
                &PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: false,
                    enumerable: true,
                    configurable: false,
                },
                true,
            )
            .is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // 126. Proxy invariant: check_own_keys must include all non-configurable keys
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_own_keys_missing_non_configurable() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(
                str_key("locked"),
                PropertyDescriptor::Data {
                    value: int_val(1),
                    writable: true,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");
        target
            .define_own_property(str_key("open"), PropertyDescriptor::data(int_val(2)))
            .expect("operation should succeed for valid inputs");

        // Trap returns only "open" — missing non-configurable "locked" → error.
        assert!(ProxyInvariantChecker::check_own_keys(&target, &[str_key("open")]).is_err());

        // Including "locked" → ok.
        assert!(
            ProxyInvariantChecker::check_own_keys(&target, &[str_key("locked"), str_key("open")])
                .is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // 127. Serde round-trip for SymbolRegistry
    // -----------------------------------------------------------------------

    #[test]
    fn serde_roundtrip_symbol_registry() {
        let mut heap = ObjectHeap::new();
        let mut reg = SymbolRegistry::new();
        let _sym = reg.symbol_for("my.symbol", &mut heap);

        let json = serde_json::to_string(&reg).expect("serialization should succeed");
        let restored: SymbolRegistry =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(
            restored.key_for(reg.by_description["my.symbol"]),
            Some("my.symbol")
        );
    }

    // -----------------------------------------------------------------------
    // 128. Revoke non-proxy returns error
    // -----------------------------------------------------------------------

    #[test]
    fn revoke_non_proxy_error() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        assert!(heap.revoke_proxy(h).is_err());
    }

    // -----------------------------------------------------------------------
    // 129. ObjectError equality
    // -----------------------------------------------------------------------

    #[test]
    fn object_error_equality() {
        let e1 = ObjectError::TypeError("same".to_string());
        let e2 = ObjectError::TypeError("same".to_string());
        let e3 = ObjectError::TypeError("different".to_string());
        assert_eq!(e1, e2);
        assert_ne!(e1, e3);
        assert_ne!(
            ObjectError::ProxyRevoked,
            ObjectError::PrototypeCycleDetected
        );
    }

    // -----------------------------------------------------------------------
    // 130. WellKnownSymbol key() produces correct PropertyKey
    // -----------------------------------------------------------------------

    #[test]
    fn well_known_symbol_key_produces_property_key() {
        let key = WellKnownSymbol::Iterator.key();
        assert_eq!(key, PropertyKey::Symbol(SymbolId(1)));
        let key2 = WellKnownSymbol::Split.key();
        assert_eq!(key2, PropertyKey::Symbol(SymbolId(13)));
    }

    // -----------------------------------------------------------------------
    // 131. defineProperties batch operation
    // -----------------------------------------------------------------------

    #[test]
    fn define_properties_batch() {
        let mut heap = ObjectHeap::new();
        let h = heap.alloc_plain();
        let props = vec![
            (str_key("a"), PropertyDescriptor::data(int_val(1))),
            (str_key("b"), PropertyDescriptor::data(int_val(2))),
            (str_key("c"), PropertyDescriptor::data(int_val(3))),
        ];
        assert!(
            heap.define_properties(h, props)
                .expect("operation should succeed for valid inputs")
        );

        assert_eq!(
            heap.get_property(h, &str_key("a"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(h, &str_key("b"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
        assert_eq!(
            heap.get_property(h, &str_key("c"))
                .expect("operation should succeed for valid inputs"),
            int_val(3)
        );
    }

    // -----------------------------------------------------------------------
    // 138. set_prototype_of non-extensible with current prototype succeeds
    // -----------------------------------------------------------------------

    #[test]
    fn set_prototype_of_non_extensible_same_proto() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        let h = heap.alloc(Some(proto));
        heap.prevent_extensions(h)
            .expect("operation should succeed for valid inputs");

        // Setting to same prototype → ok.
        assert!(
            heap.set_prototype_of(h, Some(proto))
                .expect("operation should succeed for valid inputs")
        );
        // Setting to different → rejected.
        let other = heap.alloc_plain();
        assert!(
            !heap
                .set_prototype_of(h, Some(other))
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // 139. Proxy invariant: check_has allows true for any property
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_has_true_always_ok() {
        let target = OrdinaryObject::default();
        // Trap says property exists even though target doesn't have it — ok.
        assert!(ProxyInvariantChecker::check_has(&target, &str_key("any"), true).is_ok());
    }

    // -----------------------------------------------------------------------
    // 140. Proxy invariant: check_get non-configurable non-writable same value ok
    // -----------------------------------------------------------------------

    #[test]
    fn proxy_check_get_same_value_ok() {
        let mut target = OrdinaryObject::default();
        target
            .define_own_property(
                str_key("x"),
                PropertyDescriptor::Data {
                    value: int_val(42),
                    writable: false,
                    enumerable: true,
                    configurable: false,
                },
            )
            .expect("operation should succeed for valid inputs");

        // Same value → ok.
        assert!(ProxyInvariantChecker::check_get(&target, &str_key("x"), &int_val(42)).is_ok());
        // Different value → error.
        assert!(ProxyInvariantChecker::check_get(&target, &str_key("x"), &int_val(99)).is_err());
    }

    // -- Enrichment: serde roundtrips for untested types (PearlTower 2026-02-27) --

    #[test]
    fn symbol_id_serde_roundtrip() {
        let id = SymbolId(42);
        let json = serde_json::to_string(&id).expect("serialization should succeed");
        let back: SymbolId = serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(id, back);
    }

    #[test]
    fn well_known_symbol_serde_roundtrip_all() {
        let variants = [
            WellKnownSymbol::Iterator,
            WellKnownSymbol::ToPrimitive,
            WellKnownSymbol::HasInstance,
            WellKnownSymbol::ToStringTag,
            WellKnownSymbol::Species,
            WellKnownSymbol::IsConcatSpreadable,
            WellKnownSymbol::Unscopables,
            WellKnownSymbol::AsyncIterator,
            WellKnownSymbol::Match,
            WellKnownSymbol::MatchAll,
            WellKnownSymbol::Replace,
            WellKnownSymbol::Search,
            WellKnownSymbol::Split,
        ];
        for v in &variants {
            let json = serde_json::to_string(v).expect("serialization should succeed");
            let back: WellKnownSymbol =
                serde_json::from_str(&json).expect("deserialization should succeed");
            assert_eq!(*v, back);
        }
        assert_eq!(variants.len(), 13);
    }

    #[test]
    fn object_handle_serde_roundtrip() {
        let h = ObjectHandle(99);
        let json = serde_json::to_string(&h).expect("serialization should succeed");
        let back: ObjectHandle =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(h, back);
    }

    #[test]
    fn proxy_object_serde_roundtrip() {
        let p = ProxyObject::new(ObjectHandle(1), ObjectHandle(2));
        let json = serde_json::to_string(&p).expect("serialization should succeed");
        let back: ProxyObject =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(back.target, Some(ObjectHandle(1)));
        assert_eq!(back.handler, Some(ObjectHandle(2)));
    }

    #[test]
    fn proxy_object_revoked_serde_roundtrip() {
        let mut p = ProxyObject::new(ObjectHandle(1), ObjectHandle(2));
        p.revoke();
        let json = serde_json::to_string(&p).expect("serialization should succeed");
        let back: ProxyObject =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert!(back.is_revoked());
        assert_eq!(back.target, None);
    }

    #[test]
    fn managed_object_ordinary_serde_roundtrip() {
        let obj = OrdinaryObject::default();
        let m = ManagedObject::Ordinary(obj);
        let json = serde_json::to_string(&m).expect("serialization should succeed");
        let back: ManagedObject =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert!(back.as_ordinary().is_some());
    }

    #[test]
    fn managed_object_proxy_serde_roundtrip() {
        let p = ProxyObject::new(ObjectHandle(5), ObjectHandle(6));
        let m = ManagedObject::Proxy(p);
        let json = serde_json::to_string(&m).expect("serialization should succeed");
        let back: ManagedObject =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert!(back.as_ordinary().is_none());
    }

    // -----------------------------------------------------------------------
    // Reflect.apply
    // -----------------------------------------------------------------------

    #[test]
    fn reflect_apply_callable() {
        let mut heap = ObjectHeap::new();
        let func = heap.alloc_callable(None);
        let req = Reflect::apply(
            &heap,
            func,
            JsValue::Undefined,
            vec![int_val(1), int_val(2)],
        )
        .expect("operation should succeed for valid inputs");
        assert_eq!(req.target, func);
        assert_eq!(req.this_arg, JsValue::Undefined);
        assert_eq!(req.arguments.len(), 2);
    }

    #[test]
    fn reflect_apply_not_callable() {
        let mut heap = ObjectHeap::new();
        let obj = heap.alloc_plain();
        let err = Reflect::apply(&heap, obj, JsValue::Null, vec![]).unwrap_err();
        assert!(matches!(err, ObjectError::TypeError(_)));
        assert!(err.to_string().contains("not callable"));
    }

    #[test]
    fn reflect_apply_with_this_arg() {
        let mut heap = ObjectHeap::new();
        let func = heap.alloc_callable(None);
        let this_obj = heap.alloc_plain();
        let req = Reflect::apply(
            &heap,
            func,
            JsValue::Object(this_obj),
            vec![str_val("hello")],
        )
        .expect("operation should succeed for valid inputs");
        assert_eq!(req.this_arg, JsValue::Object(this_obj));
        assert_eq!(req.arguments, vec![str_val("hello")]);
    }

    #[test]
    fn reflect_apply_proxy_target() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_callable(None);
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);
        // Proxy apply should succeed (interpreter handles the trap).
        let req = Reflect::apply(&heap, proxy, JsValue::Undefined, vec![])
            .expect("operation should succeed for valid inputs");
        assert_eq!(req.target, proxy);
    }

    #[test]
    fn reflect_apply_empty_args() {
        let mut heap = ObjectHeap::new();
        let func = heap.alloc_callable(None);
        let req = Reflect::apply(&heap, func, JsValue::Undefined, vec![])
            .expect("operation should succeed for valid inputs");
        assert!(req.arguments.is_empty());
    }

    #[test]
    fn reflect_apply_request_serde_roundtrip() {
        let req = ReflectApplyRequest {
            target: ObjectHandle(1),
            this_arg: JsValue::Int(42),
            arguments: vec![JsValue::Bool(true), JsValue::Str("x".into())],
        };
        let json = serde_json::to_string(&req).expect("serialization should succeed");
        let back: ReflectApplyRequest =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(back.target, ObjectHandle(1));
        assert_eq!(back.this_arg, JsValue::Int(42));
        assert_eq!(back.arguments.len(), 2);
    }

    // -----------------------------------------------------------------------
    // Reflect.construct
    // -----------------------------------------------------------------------

    #[test]
    fn reflect_construct_basic() {
        let mut heap = ObjectHeap::new();
        let ctor = heap.alloc_constructor(None);
        let req = Reflect::construct(&heap, ctor, vec![int_val(10)], None)
            .expect("operation should succeed for valid inputs");
        assert_eq!(req.target, ctor);
        assert_eq!(req.new_target, ctor); // defaults to target
        assert_eq!(req.arguments, vec![int_val(10)]);
    }

    #[test]
    fn reflect_construct_with_new_target() {
        let mut heap = ObjectHeap::new();
        let ctor = heap.alloc_constructor(None);
        let new_target = heap.alloc_constructor(None);
        let req = Reflect::construct(&heap, ctor, vec![], Some(new_target))
            .expect("operation should succeed for valid inputs");
        assert_eq!(req.target, ctor);
        assert_eq!(req.new_target, new_target);
    }

    #[test]
    fn reflect_construct_not_constructor() {
        let mut heap = ObjectHeap::new();
        let func = heap.alloc_callable(None); // callable but not constructable
        let err = Reflect::construct(&heap, func, vec![], None).unwrap_err();
        assert!(matches!(err, ObjectError::TypeError(_)));
        assert!(err.to_string().contains("not a constructor"));
    }

    #[test]
    fn reflect_construct_new_target_not_constructor() {
        let mut heap = ObjectHeap::new();
        let ctor = heap.alloc_constructor(None);
        let non_ctor = heap.alloc_callable(None);
        let err = Reflect::construct(&heap, ctor, vec![], Some(non_ctor)).unwrap_err();
        assert!(matches!(err, ObjectError::TypeError(_)));
        assert!(err.to_string().contains("newTarget is not a constructor"));
    }

    #[test]
    fn reflect_construct_proxy_target() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_constructor(None);
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);
        let req = Reflect::construct(&heap, proxy, vec![int_val(1)], None)
            .expect("operation should succeed for valid inputs");
        assert_eq!(req.target, proxy);
    }

    #[test]
    fn reflect_construct_request_serde_roundtrip() {
        let req = ReflectConstructRequest {
            target: ObjectHandle(5),
            arguments: vec![JsValue::Null],
            new_target: ObjectHandle(5),
        };
        let json = serde_json::to_string(&req).expect("serialization should succeed");
        let back: ReflectConstructRequest =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(back.target, ObjectHandle(5));
        assert_eq!(back.arguments, vec![JsValue::Null]);
        assert_eq!(back.new_target, ObjectHandle(5));
    }

    // -----------------------------------------------------------------------
    // ObjectHeap — create_with_properties
    // -----------------------------------------------------------------------

    #[test]
    fn create_with_properties_basic() {
        let mut heap = ObjectHeap::new();
        let handle = heap
            .create_with_properties(
                None,
                vec![
                    (str_key("a"), PropertyDescriptor::data(int_val(1))),
                    (str_key("b"), PropertyDescriptor::data(int_val(2))),
                ],
            )
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            heap.get_property(handle, &str_key("a"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(handle, &str_key("b"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
    }

    #[test]
    fn create_with_properties_with_prototype() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        heap.set_property(proto, str_key("inherited"), int_val(99))
            .expect("operation should succeed for valid inputs");
        let child = heap
            .create_with_properties(
                Some(proto),
                vec![(str_key("own"), PropertyDescriptor::data(int_val(1)))],
            )
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            heap.get_property(child, &str_key("own"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(child, &str_key("inherited"))
                .expect("operation should succeed for valid inputs"),
            int_val(99)
        );
    }

    #[test]
    fn create_with_accessor_properties() {
        let mut heap = ObjectHeap::new();
        let getter = heap.alloc_callable(None);
        let handle = heap
            .create_with_properties(
                None,
                vec![(
                    str_key("x"),
                    PropertyDescriptor::Accessor {
                        get: Some(getter),
                        set: None,
                        enumerable: true,
                        configurable: true,
                    },
                )],
            )
            .expect("operation should succeed for valid inputs");
        let desc = heap
            .get_own_property_descriptor(handle, &str_key("x"))
            .expect("operation should succeed for valid inputs")
            .expect("operation should succeed for valid inputs");
        assert!(desc.is_accessor());
    }

    // -----------------------------------------------------------------------
    // ObjectHeap — alloc_callable / alloc_constructor
    // -----------------------------------------------------------------------

    #[test]
    fn alloc_callable_creates_callable() {
        let mut heap = ObjectHeap::new();
        let func = heap.alloc_callable(None);
        let obj = heap
            .get(func)
            .expect("operation should succeed for valid inputs")
            .as_ordinary()
            .expect("operation should succeed for valid inputs");
        assert!(obj.callable);
        assert!(!obj.constructable);
    }

    #[test]
    fn alloc_constructor_creates_constructor() {
        let mut heap = ObjectHeap::new();
        let ctor = heap.alloc_constructor(None);
        let obj = heap
            .get(ctor)
            .expect("operation should succeed for valid inputs")
            .as_ordinary()
            .expect("operation should succeed for valid inputs");
        assert!(obj.callable);
        assert!(obj.constructable);
    }

    #[test]
    fn alloc_callable_with_prototype() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        let func = heap.alloc_callable(Some(proto));
        let obj = heap
            .get(func)
            .expect("operation should succeed for valid inputs")
            .as_ordinary()
            .expect("operation should succeed for valid inputs");
        assert_eq!(obj.prototype, Some(proto));
        assert!(obj.callable);
    }

    // -----------------------------------------------------------------------
    // ObjectHeap — instance_of
    // -----------------------------------------------------------------------

    #[test]
    fn instance_of_direct_prototype() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        let obj = heap.alloc(Some(proto));
        assert!(
            heap.instance_of(obj, proto)
                .expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn instance_of_chain() {
        let mut heap = ObjectHeap::new();
        let grandproto = heap.alloc_plain();
        let proto = heap.alloc(Some(grandproto));
        let obj = heap.alloc(Some(proto));
        assert!(
            heap.instance_of(obj, grandproto)
                .expect("operation should succeed for valid inputs")
        );
        assert!(
            heap.instance_of(obj, proto)
                .expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn instance_of_no_match() {
        let mut heap = ObjectHeap::new();
        let proto = heap.alloc_plain();
        let other = heap.alloc_plain();
        let obj = heap.alloc(Some(proto));
        assert!(
            !heap
                .instance_of(obj, other)
                .expect("operation should succeed for valid inputs")
        );
    }

    #[test]
    fn instance_of_null_prototype() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let obj = heap.alloc(None); // null prototype
        assert!(
            !heap
                .instance_of(obj, target)
                .expect("operation should succeed for valid inputs")
        );
    }

    // -----------------------------------------------------------------------
    // ObjectHeap — spread_into
    // -----------------------------------------------------------------------

    #[test]
    fn spread_into_copies_enumerable() {
        let mut heap = ObjectHeap::new();
        let src = heap.alloc_plain();
        heap.set_property(src, str_key("a"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.set_property(src, str_key("b"), int_val(2))
            .expect("operation should succeed for valid inputs");

        let dst = heap.alloc_plain();
        heap.spread_into(dst, src)
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(dst, &str_key("a"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(dst, &str_key("b"))
                .expect("operation should succeed for valid inputs"),
            int_val(2)
        );
    }

    #[test]
    fn spread_into_skips_non_enumerable() {
        let mut heap = ObjectHeap::new();
        let src = heap.alloc_plain();
        heap.define_property(
            src,
            str_key("visible"),
            PropertyDescriptor::data(int_val(1)),
        )
        .expect("operation should succeed for valid inputs");
        heap.define_property(
            src,
            str_key("hidden"),
            PropertyDescriptor::Data {
                value: int_val(2),
                writable: true,
                enumerable: false,
                configurable: true,
            },
        )
        .expect("operation should succeed for valid inputs");

        let dst = heap.alloc_plain();
        heap.spread_into(dst, src)
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(dst, &str_key("visible"))
                .expect("operation should succeed for valid inputs"),
            int_val(1)
        );
        assert_eq!(
            heap.get_property(dst, &str_key("hidden"))
                .expect("operation should succeed for valid inputs"),
            JsValue::Undefined
        );
    }

    #[test]
    fn spread_into_overwrites_target() {
        let mut heap = ObjectHeap::new();
        let src = heap.alloc_plain();
        heap.set_property(src, str_key("x"), int_val(99))
            .expect("operation should succeed for valid inputs");

        let dst = heap.alloc_plain();
        heap.set_property(dst, str_key("x"), int_val(1))
            .expect("operation should succeed for valid inputs");
        heap.spread_into(dst, src)
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            heap.get_property(dst, &str_key("x"))
                .expect("operation should succeed for valid inputs"),
            int_val(99)
        );
    }

    #[test]
    fn spread_into_proxy_source_error() {
        let mut heap = ObjectHeap::new();
        let target = heap.alloc_plain();
        let handler = heap.alloc_plain();
        let proxy = heap.alloc_proxy(target, handler);
        let dst = heap.alloc_plain();
        let err = heap.spread_into(dst, proxy).unwrap_err();
        assert!(matches!(err, ObjectError::TypeError(_)));
    }

    #[test]
    fn ordered_string_map_slot_iteration_survives_independent_compaction_and_restore() {
        fn check(map: &OrderedStringMap<u32>, expected: &[(String, u32)]) {
            assert!(
                map.iter()
                    .eq(expected.iter().map(|(key, value)| (key, value)))
            );
            for (rank, key) in map.live_named_string_keys().enumerate() {
                assert!(std::ptr::eq(map.insertion_key_at(rank).unwrap(), key));
            }
            assert!(map.values().copied().eq(expected.iter().map(|(_, v)| *v)));
            assert!(map.clone().into_iter().eq(expected.iter().cloned()));
            let pairs = expected
                .iter()
                .map(|(key, value)| format!(r#""{key}":{value}"#))
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(serde_json::to_string(map).unwrap(), format!("{{{pairs}}}"));
        }

        for capacity in [0, 96] {
            let mut map = OrderedStringMap::with_capacity(capacity);
            let mut expected = Vec::new();
            check(&map, &expected);
            // Descending names distinguish creation order from a sorted walk.
            for value in (0..96).rev() {
                let name = format!("field_{value}");
                map.insert(name.clone(), value);
                expected.push((name, value));
            }
            map.insert("12".into(), 1200);
            map.insert("1".into(), 100);
            expected.insert(0, ("12".into(), 1200));
            expected.insert(0, ("1".into(), 100));
            check(&map, &expected);
            // Half deletion compacts the name chronology first. One more
            // deletion compacts the slots. Both versions must be iterable.
            for value in 0..49 {
                assert_eq!(map.remove(&format!("field_{value}")), Some(value));
                expected.pop();
                if value >= 46 {
                    check(&map, &expected);
                }
            }
            map.insert("field_1".into(), 101);
            expected.push(("field_1".into(), 101));
            map.retain(|_, value| *value != 71);
            expected.retain(|(_, value)| *value != 71);
            assert!(matches!(
                map.live_named_entries(),
                OrderedNamedIter::Slots { .. }
            ));
            check(&map, &expected);

            map.insert_exact_at_string_position(JsString::from("restored"), 999, 1);
            expected.insert(3, ("restored".into(), 999));
            assert!(matches!(
                map.live_named_entries(),
                OrderedNamedIter::Large { .. }
            ));
            check(&map, &expected);
            assert_eq!(map.remove("field_85"), Some(85));
            expected.retain(|(_, value)| *value != 85);
            check(&map, &expected);
        }
    }

    #[test]
    fn ordered_string_map_large_hash_index_tracks_insert_update_delete_compact_and_retain() {
        let mut map = OrderedStringMap::<u32>::new();
        let mut reference = BTreeMap::<String, u32>::new();

        // Populate well past SMALL_KEYED_VALUES (8) and past compaction threshold (64).
        for i in 0..96u32 {
            let key = format!("k_{i:03}");
            assert_eq!(map.insert(key.clone(), i), None);
            reference.insert(key, i);
        }
        assert_eq!(map.len(), 96);
        for (k, &v) in &reference {
            assert!(map.contains_key(k));
            assert_eq!(map.get(k), Some(&v));
            let slot = map.ordinary_slot_of(k).expect("slot must resolve");
            assert_eq!(map.get_ordinary_slot(slot), Some(&v));
            assert_eq!(map.ordinary_key_at_slot(slot), Some(k.as_str()));
        }

        // In-place updates must preserve slots and values.
        for i in 0..96u32 {
            let key = format!("k_{i:03}");
            let updated = i * 10 + 7;
            assert_eq!(map.insert(key.clone(), updated), Some(i));
            reference.insert(key, updated);
        }
        for (k, &v) in &reference {
            assert_eq!(map.get(k), Some(&v));
        }

        // Delete > 50% of keys to trigger tombstones AND compaction.
        for i in 0..64u32 {
            let key = format!("k_{i:03}");
            let expected = reference.remove(&key);
            assert_eq!(map.remove(&key), expected);
            assert!(!map.contains_key(&key));
            assert_eq!(map.get(&key), None);
        }
        assert_eq!(map.len(), reference.len());

        // Re-insert previously deleted keys across tombstones and rehashes.
        for i in (0..32u32).step_by(2) {
            let key = format!("k_{i:03}");
            assert_eq!(map.insert(key.clone(), i + 9000), None);
            reference.insert(key, i + 9000);
        }
        for (k, &v) in &reference {
            assert_eq!(map.get(k), Some(&v));
            let slot = map
                .ordinary_slot_of(k)
                .expect("slot after compact/reinsert");
            assert_eq!(map.get_ordinary_slot(slot), Some(&v));
        }

        // Retain only even values and verify bucket index + deterministic order.
        map.retain(|_, v| *v % 2 == 0);
        reference.retain(|_, v| *v % 2 == 0);
        assert_eq!(map.len(), reference.len());
        for (k, &v) in &reference {
            assert_eq!(map.get(k), Some(&v));
            assert!(map.contains_key(k));
        }
        let sorted_map: BTreeMap<String, u32> = map.iter().map(|(k, &v)| (k.clone(), v)).collect();
        assert_eq!(sorted_map, reference);
    }

    #[test]
    fn wave13a_with_ordinary_capacity_and_insert_new_ordinary_unchecked_match_insert() {
        // Exact pre-reserved small capacities avoid 0->4 over-allocation for 1-3 prop literals.
        for cap in [0usize, 1, 2, 3, SMALL_KEYED_VALUES, SMALL_KEYED_VALUES + 5] {
            let m: OrderedStringMap<u32> = OrderedStringMap::with_ordinary_capacity(cap);
            let KeyedValues::Small(ref entries) = m.by_key else {
                panic!("with_ordinary_capacity must initialize Small storage");
            };
            assert_eq!(entries.capacity(), cap.min(SMALL_KEYED_VALUES));
        }

        // Default-capacity map reserves 2 (not 4) on first unchecked ordinary insert.
        let mut small_one: OrderedStringMap<u32> = OrderedStringMap::new();
        assert_eq!(
            small_one.insert_new_ordinary_unchecked("value".into(), 42),
            0
        );
        if let KeyedValues::Small(ref entries) = small_one.by_key {
            assert_eq!(entries.capacity(), 2);
        } else {
            panic!("1-prop object must stay Small");
        }

        // Exact parity across Small -> Large promotion and >=32 position-index build.
        let mut fast: OrderedStringMap<u32> = OrderedStringMap::with_ordinary_capacity(3);
        let mut canonical: OrderedStringMap<u32> = OrderedStringMap::new();
        for i in 0..40u32 {
            let key = format!("prop_{i}");
            let slot = fast.insert_new_ordinary_unchecked(key.clone(), i * 3);
            canonical.insert(key.clone(), i * 3);
            assert_eq!(fast.get_ordinary_slot(slot), Some(&(i * 3)));
            assert_eq!(fast.ordinary_key_at_slot(slot), Some(key.as_str()));
            assert_eq!(fast.ordinary_slot_of(&key), Some(slot));
        }
        assert_eq!(fast, canonical);
        assert_eq!(
            fast.iter()
                .map(|(k, &v)| (k.as_str(), v))
                .collect::<Vec<_>>(),
            canonical
                .iter()
                .map(|(k, &v)| (k.as_str(), v))
                .collect::<Vec<_>>()
        );

        // Sidecar fallback (lone-surrogate exact-only key present) preserves exact order & slots.
        let mut with_sidecar: OrderedStringMap<u32> = OrderedStringMap::new();
        assert!(!with_sidecar.has_exact_only_keys());
        let lone = JsString::from_code_units(&[0xD800]);
        with_sidecar.insert_exact(lone.clone(), 99);
        assert!(with_sidecar.has_exact_only_keys());
        assert_eq!(
            with_sidecar.has_exact_only_keys(),
            with_sidecar.exact_len() != with_sidecar.len()
        );
        let mut canonical_sidecar = with_sidecar.clone();
        let slot_a = with_sidecar.insert_new_ordinary_unchecked("alpha".into(), 1);
        let slot_b = with_sidecar.insert_new_ordinary_unchecked("beta".into(), 2);
        canonical_sidecar.insert("alpha".into(), 1);
        canonical_sidecar.insert("beta".into(), 2);
        assert_eq!(with_sidecar.get_ordinary_slot(slot_a), Some(&1));
        assert_eq!(with_sidecar.get_ordinary_slot(slot_b), Some(&2));
        assert_eq!(with_sidecar, canonical_sidecar);
        assert_eq!(with_sidecar.remove_exact(&lone), Some(99));
        assert!(!with_sidecar.has_exact_only_keys());
        assert_eq!(
            with_sidecar.has_exact_only_keys(),
            with_sidecar.exact_len() != with_sidecar.len()
        );

        // Large map after deletions + compaction where insertion-order position != physical slot.
        for i in 0..30u32 {
            let key = format!("prop_{i}");
            fast.remove(&key);
            canonical.remove(&key);
        }
        let post_compact_slot = fast.insert_new_ordinary_unchecked("post_compact".into(), 777);
        canonical.insert("post_compact".into(), 777);
        assert_eq!(fast.get_ordinary_slot(post_compact_slot), Some(&777));
        assert_eq!(
            fast.ordinary_key_at_slot(post_compact_slot),
            Some("post_compact")
        );
        assert_eq!(
            fast.ordinary_slot_of("post_compact"),
            Some(post_compact_slot)
        );
        assert_eq!(fast, canonical);
    }

    #[test]
    fn wave16_small_key_shared_static_layout_equality_and_promotion() {
        // SmallKey must fit in the exact same 24-byte footprint as String.
        assert_eq!(
            std::mem::size_of::<SmallKey>(),
            std::mem::size_of::<String>()
        );
        assert_eq!(static_length_key().as_str(), "length");

        // Static key insertion reserves exact capacity 1 for single-property arrays.
        let mut arr_props: OrderedStringMap<u32> = OrderedStringMap::new();
        assert_eq!(
            arr_props.insert_new_ordinary_static_unchecked(static_length_key(), 3),
            0
        );
        let KeyedValues::Small(ref entries) = arr_props.by_key else {
            panic!("1-prop static-key map must stay Small");
        };
        assert_eq!(entries.capacity(), 1);
        assert_eq!(arr_props.get("length"), Some(&3));
        assert_eq!(arr_props.ordinary_key_at_slot(0), Some("length"));
        assert_eq!(
            arr_props.insertion_key_at(0).map(String::as_str),
            Some("length")
        );

        let mut owned_arr: OrderedStringMap<u32> = OrderedStringMap::new();
        owned_arr.insert("length".to_string(), 3);
        assert_eq!(arr_props, owned_arr);

        // Shared Arc<String> keys match Owned keys under equality, iteration,
        // retain, into_iter, serde roundtrip, and Small -> Large promotion.
        let mut shared_map: OrderedStringMap<u32> = OrderedStringMap::with_ordinary_capacity(3);
        let mut owned_map: OrderedStringMap<u32> = OrderedStringMap::new();
        let keys: Vec<Arc<String>> = (0..12).map(|i| Arc::new(format!("field_{i}"))).collect();
        for (i, key) in keys.iter().enumerate() {
            let slot = shared_map.insert_new_ordinary_shared_unchecked(Arc::clone(key), i as u32);
            owned_map.insert((**key).clone(), i as u32);
            assert_eq!(shared_map.get_ordinary_slot(slot), Some(&(i as u32)));
            assert_eq!(shared_map.ordinary_key_at_slot(slot), Some(key.as_str()));
            assert_eq!(shared_map.ordinary_slot_of(key.as_str()), Some(slot));
            assert_eq!(shared_map, owned_map);
            // Verify Small->Large transition at SMALL_KEYED_VALUES preserves all entries.
            if i < SMALL_KEYED_VALUES {
                assert!(matches!(shared_map.by_key, KeyedValues::Small(_)));
            } else {
                assert!(matches!(shared_map.by_key, KeyedValues::Large(_)));
            }
        }

        // Small-mode retain, serde roundtrip, and into_iter with mixed Owned/Shared/Static keys.
        let mut mixed: OrderedStringMap<u32> = OrderedStringMap::new();
        mixed.insert_new_ordinary_static_unchecked(static_length_key(), 10);
        mixed.insert_new_ordinary_shared_unchecked(Arc::new("alpha".to_string()), 20);
        mixed.insert_new_ordinary_unchecked("beta".to_string(), 30);
        mixed.insert_new_ordinary_shared_unchecked(Arc::new("gamma".to_string()), 40);
        assert!(matches!(mixed.by_key, KeyedValues::Small(_)));

        let json = serde_json::to_string(&mixed).expect("serialize mixed SmallKey map");
        let roundtrip: OrderedStringMap<u32> =
            serde_json::from_str(&json).expect("deserialize mixed SmallKey map");
        assert_eq!(mixed, roundtrip);

        mixed.retain(|k, v| k.as_str() != "beta" && *v >= 10);
        let collected: Vec<(String, u32)> = mixed.into_iter().collect();
        assert_eq!(
            collected,
            vec![
                ("length".to_string(), 10),
                ("alpha".to_string(), 20),
                ("gamma".to_string(), 40),
            ]
        );

        // Sidecar fallback with exact-only lone-surrogate key works for both Shared and Static.
        let mut sidecar_map: OrderedStringMap<u32> = OrderedStringMap::new();
        sidecar_map.insert_exact(JsString::from_code_units(&[0xD800]), 1);
        let mut sidecar_ref = sidecar_map.clone();
        let s0 = sidecar_map.insert_new_ordinary_static_unchecked(static_length_key(), 2);
        let s1 = sidecar_map.insert_new_ordinary_shared_unchecked(Arc::new("k".to_string()), 3);
        sidecar_ref.insert("length".to_string(), 2);
        sidecar_ref.insert("k".to_string(), 3);
        assert_eq!(sidecar_map.get_ordinary_slot(s0), Some(&2));
        assert_eq!(sidecar_map.get_ordinary_slot(s1), Some(&3));
        assert_eq!(sidecar_map, sidecar_ref);
    }

    #[test]
    fn wave17_ordered_string_map_with_capacity_and_reserve_preserve_semantics() {
        for cap in [0usize, 3, SMALL_KEYED_VALUES, SMALL_KEYED_VALUES + 1, 64] {
            let mut prealloc: OrderedStringMap<u32> = OrderedStringMap::with_capacity(cap);
            assert!(prealloc.is_plain_empty());
            let mut baseline: OrderedStringMap<u32> = OrderedStringMap::new();
            for i in 0..40u32 {
                let key = format!("prop_{i}");
                prealloc.insert(key.clone(), i);
                baseline.insert(key, i);
            }
            // Overwrite an existing key and remove another.
            assert_eq!(prealloc.insert("prop_7".to_string(), 777), Some(7));
            assert_eq!(baseline.insert("prop_7".to_string(), 777), Some(7));
            assert_eq!(prealloc.remove("prop_19"), Some(19));
            assert_eq!(baseline.remove("prop_19"), Some(19));
            assert_eq!(prealloc, baseline);
            assert_eq!(
                prealloc.keys().cloned().collect::<Vec<_>>(),
                baseline.keys().cloned().collect::<Vec<_>>()
            );
            assert!(!prealloc.is_plain_empty());
        }

        // Cross-representation equality: a Large-preallocated map with only 2 entries
        // must compare equal to a Small map with the same 2 entries.
        let mut large_small: OrderedStringMap<u32> = OrderedStringMap::with_capacity(32);
        let mut small: OrderedStringMap<u32> = OrderedStringMap::new();
        assert!(matches!(large_small.by_key, KeyedValues::Large(_)));
        large_small.insert("a".to_string(), 1);
        large_small.insert("b".to_string(), 2);
        small.insert("a".to_string(), 1);
        small.insert("b".to_string(), 2);
        assert_eq!(large_small, small);

        // `reserve_plain_keys` must preserve existing symbol/exact sidecars.
        let mut with_sidecar: OrderedStringMap<u32> = OrderedStringMap::new();
        with_sidecar.insert_exact(JsString::from_code_units(&[0xD800]), 99);
        assert!(!with_sidecar.is_plain_empty());
        with_sidecar.reserve_plain_keys(32);
        assert!(matches!(with_sidecar.by_key, KeyedValues::Large(_)));
        assert_eq!(
            with_sidecar.get_exact(&JsString::from_code_units(&[0xD800])),
            Some(&99)
        );
        with_sidecar.insert("abs".to_string(), 1);
        assert_eq!(with_sidecar.get("abs"), Some(&1));
        assert_eq!(
            with_sidecar.get_exact(&JsString::from_code_units(&[0xD800])),
            Some(&99)
        );
    }

    #[test]
    fn wave21_large_keyed_values_soa_preserves_slots_order_compaction_and_sorted_iter() {
        let mut map: OrderedStringMap<u64> = OrderedStringMap::with_capacity(96);
        let mut expected_order = Vec::new();
        for i in (0u64..96).rev() {
            let key = format!("k_{i:03}");
            assert_eq!(map.insert(key.clone(), i * 10), None);
            expected_order.push(key);
        }
        assert_eq!(map.len(), 96);

        // Verify direct ordinary slot reads, writes, and sorted `ordinary_slot_entries`.
        let slot_entries = map.ordinary_slot_entries();
        assert_eq!(slot_entries.len(), 96);
        for pair in slot_entries.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "ordinary_slot_entries must stay sorted"
            );
        }
        for &(key, slot, &val) in &slot_entries {
            assert_eq!(map.ordinary_slot_of(key), Some(slot));
            assert_eq!(map.ordinary_key_at_slot(slot), Some(key));
            assert_eq!(map.get_ordinary_slot(slot), Some(&val));
        }
        let target_slot = map.ordinary_slot_of("k_042").expect("slot k_042");
        *map.get_ordinary_slot_mut(target_slot).expect("mut k_042") = 424_242;
        assert_eq!(map.get("k_042"), Some(&424_242));

        // Verify `well_formed_data_entries` stays lexicographically sorted on Large.
        let sorted_keys: Vec<&String> = map.well_formed_data_entries().map(|(k, _)| k).collect();
        assert_eq!(sorted_keys.len(), 96);
        for pair in sorted_keys.windows(2) {
            assert!(
                pair[0] < pair[1],
                "well_formed_data_entries must stay sorted"
            );
        }

        // Remove > 50% of keys to trigger `maybe_compact` in `LargeKeyedValues`,
        // then verify slot lookups, insertion order, `all_data_values`, `retain`,
        // and serde roundtrip remain exact.
        for i in 0u64..60 {
            let key = format!("k_{i:03}");
            let expected = if i == 42 { 424_242 } else { i * 10 };
            assert_eq!(map.remove(&key), Some(expected));
        }
        assert_eq!(map.len(), 36);
        expected_order.retain(|k| {
            let num: u64 = k[2..].parse().expect("digit suffix");
            num >= 60
        });
        assert_eq!(map.keys().cloned().collect::<Vec<_>>(), expected_order);

        let mut all_vals: Vec<u64> = map.all_data_values().copied().collect();
        all_vals.sort_unstable();
        let expected_vals: Vec<u64> = (60u64..96).map(|i| i * 10).collect();
        assert_eq!(all_vals, expected_vals);

        for k in &expected_order {
            let slot = map.ordinary_slot_of(k).expect("compacted slot");
            assert_eq!(map.ordinary_key_at_slot(slot), Some(k.as_str()));
            assert_eq!(map.get_ordinary_slot(slot), map.get(k));
        }

        // Exercise `retain` across compacted Large carrier.
        map.retain(|k, v| {
            *v += 1;
            let num: u64 = k[2..].parse().expect("digit suffix");
            num.is_multiple_of(2)
        });
        assert_eq!(map.len(), 18);
        expected_order.retain(|k| {
            let num: u64 = k[2..].parse().expect("digit suffix");
            num.is_multiple_of(2)
        });
        assert_eq!(map.keys().cloned().collect::<Vec<_>>(), expected_order);
        for k in &expected_order {
            let num: u64 = k[2..].parse().expect("digit suffix");
            assert_eq!(map.get(k), Some(&(num * 10 + 1)));
        }
        let encoded = serde_json::to_string(&map).expect("serialize");
        let decoded: OrderedStringMap<u64> = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, map);
    }
}
