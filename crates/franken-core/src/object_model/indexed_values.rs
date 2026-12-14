//! Dense numeric properties for the shared baseline property carrier.
//!
//! This is storage, not Array semantics: lengths, descriptors, prototypes,
//! labels and resource admission remain with the existing callers. Dense
//! prefixes use direct value-only indexing (`Vec<V>`); guarded front moves
//! select a dense queue (`VecDeque<V>`); interior deletion and nearby forward
//! gaps keep bounded holey slots (`Vec<Option<V>>`). Canonical decimal key
//! strings for indices below [`STATIC_INDEX_KEY_LIMIT`] are materialized lazily
//! in shared static pages only when a key-bearing iterator or lookup requests
//! `&String`, eliminating per-element `String` allocations on hot array paths.
//! Distant gaps, indices at or above [`STATIC_INDEX_KEY_LIMIT`], and
//! sufficiently sparse storage use the dictionary without index-sized
//! allocation. No Value is cloned or replaced with undefined.

use std::collections::{BTreeMap, btree_map, vec_deque};
use std::fmt;
use std::ops::Range;
use std::slice;
use std::sync::OnceLock;
use std::vec;

mod holey;
use holey::{Counted, HoleyValues};
mod queue;
use queue::QueueValues;

const KEY_PAGE_SHIFT: u32 = 6; // 64 canonical decimal keys per leaf page
const KEY_PAGE_SIZE: usize = 1 << KEY_PAGE_SHIFT;
const KEY_MID_SHIFT: u32 = 9; // 512 leaf pages per mid table
const KEY_MID_SIZE: usize = 1 << KEY_MID_SHIFT;
const KEY_TOP_SIZE: usize = 512; // 512 * 512 * 64 = 16,777,216 canonical keys

/// Exclusive upper bound for dense/static-keyed canonical array indices.
/// Indices at or above this limit spill to [`IndexedValues::Dictionary`] with
/// owned decimal key strings.
pub(super) const STATIC_INDEX_KEY_LIMIT: u32 = (KEY_TOP_SIZE * KEY_MID_SIZE * KEY_PAGE_SIZE) as u32;

type KeyLeaf = Box<[String]>;
type KeyMid = Box<[OnceLock<KeyLeaf>; KEY_MID_SIZE]>;

static STATIC_INDEX_KEYS: [OnceLock<KeyMid>; KEY_TOP_SIZE] =
    [const { OnceLock::new() }; KEY_TOP_SIZE];

#[inline]
pub(super) fn static_index_key(index: u32) -> &'static String {
    debug_assert!(index < STATIC_INDEX_KEY_LIMIT);
    let top = (index >> (KEY_MID_SHIFT + KEY_PAGE_SHIFT)) as usize;
    let mid = ((index >> KEY_PAGE_SHIFT) as usize) & (KEY_MID_SIZE - 1);
    let slot = (index as usize) & (KEY_PAGE_SIZE - 1);
    let mid_table = STATIC_INDEX_KEYS[top].get_or_init(|| {
        let mut entries = Vec::with_capacity(KEY_MID_SIZE);
        entries.resize_with(KEY_MID_SIZE, OnceLock::new);
        entries
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!())
    });
    let leaf = mid_table[mid].get_or_init(|| {
        let base = index & !((KEY_PAGE_SIZE as u32) - 1);
        (base..base + KEY_PAGE_SIZE as u32)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .into_boxed_slice()
    });
    &leaf[slot]
}

#[inline]
pub(super) fn dictionary_key(index: u32, stored: &Option<String>) -> &String {
    match stored {
        Some(key) => key,
        None => static_index_key(index),
    }
}

#[derive(Clone)]
pub(super) enum IndexedValues<V> {
    Packed(Vec<V>),
    // Boxed so ordinary packed arrays keep their original carrier size.
    Queue(Box<QueueValues<V>>),
    Holey(Box<HoleyValues<V>>),
    Dictionary(BTreeMap<u32, (Option<String>, V)>),
}

/// Leave geometric headroom when reducing an indexed backing allocation.
/// Both callers retain their existing shrink trigger and live-entry bound.
/// Shrinking to the exact span lets one append grow the backing again; two
/// tail removals then shrink it again, making a linear drain request quadratic
/// relocation work. A target between live and 2*live separates those thresholds.
/// Holes still own positions, so never shrink below the occupied slot span.
/// No removed value is retained in the spare, uninitialized capacity.
fn shrink_target(live: usize, span: usize) -> usize {
    debug_assert!(live <= span && span <= live.saturating_mul(2));
    span.max(live.saturating_add(live / 2))
}

impl<V> IndexedValues<V> {
    pub(super) fn new() -> Self {
        Self::Packed(Vec::new())
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Packed(entries) => entries.len(),
            Self::Queue(entries) => entries.len(),
            Self::Holey(entries) => entries.live,
            Self::Dictionary(entries) => entries.len(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub(super) fn get_value(&self, index: &u32) -> Option<&V> {
        match self {
            Self::Packed(entries) => entries.get(*index as usize),
            Self::Queue(entries) => entries.values.get(*index as usize),
            Self::Holey(entries) => entries.slots.get(*index as usize)?.as_ref(),
            Self::Dictionary(entries) => entries.get(index).map(|(_, value)| value),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn get(&self, index: &u32) -> Option<(&String, &V)> {
        match self {
            Self::Packed(entries) => entries
                .get(*index as usize)
                .map(|value| (static_index_key(*index), value)),
            Self::Queue(entries) => entries
                .values
                .get(*index as usize)
                .map(|value| (static_index_key(*index), value)),
            Self::Holey(entries) => entries
                .slots
                .get(*index as usize)?
                .as_ref()
                .map(|value| (static_index_key(*index), value)),
            Self::Dictionary(entries) => entries
                .get(index)
                .map(|(key, value)| (dictionary_key(*index, key), value)),
        }
    }

    #[inline]
    pub(super) fn get_mut(&mut self, index: &u32) -> Option<&mut V> {
        match self {
            Self::Packed(entries) => entries.get_mut(*index as usize),
            Self::Queue(entries) => entries.values.get_mut(*index as usize),
            Self::Holey(entries) => entries.slots.get_mut(*index as usize)?.as_mut(),
            Self::Dictionary(entries) => entries.get_mut(index).map(|(_, value)| value),
        }
    }

    #[inline]
    pub(super) fn contains_key(&self, index: &u32) -> bool {
        self.get_value(index).is_some()
    }

    pub(super) fn insert_dictionary(
        &mut self,
        index: u32,
        key: Option<String>,
        value: V,
    ) -> Option<V> {
        let Self::Dictionary(entries) = self else {
            unreachable!()
        };
        match entries.entry(index) {
            btree_map::Entry::Occupied(mut entry) => {
                Some(std::mem::replace(&mut entry.get_mut().1, value))
            }
            btree_map::Entry::Vacant(entry) => {
                let stored_key = if index < STATIC_INDEX_KEY_LIMIT {
                    None
                } else {
                    Some(key.unwrap_or_else(|| index.to_string()))
                };
                entry.insert((stored_key, value));
                None
            }
        }
    }

    /// Insert or replace an indexed value without formatting or storing a
    /// `String` key for indices below [`STATIC_INDEX_KEY_LIMIT`].
    #[inline]
    pub(super) fn insert_value(&mut self, index: u32, value: V) -> Option<V> {
        self.insert_with_optional_key(index, None, value)
    }

    /// Preserve the canonical key backing when replacing an existing value,
    /// reusing the caller's `String` only when spilling at or above
    /// [`STATIC_INDEX_KEY_LIMIT`].
    pub(super) fn insert(&mut self, index: u32, (key, value): (String, V)) -> Option<V> {
        let key = (index >= STATIC_INDEX_KEY_LIMIT).then_some(key);
        self.insert_with_optional_key(index, key, value)
    }

    fn insert_with_optional_key(&mut self, index: u32, key: Option<String>, value: V) -> Option<V> {
        match self {
            Self::Packed(entries) => {
                let offset = index as usize;
                if let Some(slot) = entries.get_mut(offset) {
                    return Some(std::mem::replace(slot, value));
                }
                if offset == entries.len() && index < STATIC_INDEX_KEY_LIMIT {
                    entries.push(value);
                    return None;
                }
                // Admit nearby gaps by live occupancy before reserving slots.
                // Distant writes still go straight to the sparse dictionary.
                self.insert_forward_gap_value(index, value, key)
            }
            Self::Queue(entries) => {
                let offset = index as usize;
                if let Some(slot) = entries.values.get_mut(offset) {
                    return Some(std::mem::replace(slot, value));
                }
                if offset == entries.len() && index < STATIC_INDEX_KEY_LIMIT {
                    entries.values.push_back(value);
                    return None;
                }
                self.queue_to_packed();
                self.insert_forward_gap_value(index, value, key)
            }
            Self::Holey(entries) => {
                let offset = index as usize;
                if let Some(slot) = entries.slots.get_mut(offset) {
                    if let Some(stored) = slot {
                        return Some(std::mem::replace(stored, value));
                    }
                    *slot = Some(value);
                    entries.live += 1;
                    return None;
                }
                if offset == entries.slots.len()
                    && index < STATIC_INDEX_KEY_LIMIT
                    && entries.prepare_append()
                {
                    entries.slots.push(Some(value));
                    entries.live += 1;
                    return None;
                }
                if offset > entries.slots.len() && index < STATIC_INDEX_KEY_LIMIT {
                    return self.insert_forward_gap_value(index, value, key);
                }
                self.promote();
                self.insert_dictionary(index, key, value)
            }
            Self::Dictionary(_) => self.insert_dictionary(index, key, value),
        }
    }

    pub(super) fn remove_value(&mut self, index: &u32) -> Option<V> {
        match self {
            Self::Packed(entries) => {
                let offset = *index as usize;
                if offset >= entries.len() {
                    return None;
                }
                if offset == entries.len() - 1 {
                    let removed = entries.pop();
                    // Logical removal releases the caller's existing charge.
                    // Do not retain a formerly huge buffer after a pop drain.
                    // Keep headroom inside the same bound, so append/two-pop
                    // cycles cannot shrink to full and immediately grow again.
                    if entries.is_empty() {
                        *entries = Vec::new();
                    } else if entries.len() < entries.capacity() / 2 {
                        entries.shrink_to(shrink_target(entries.len(), entries.len()));
                        // Shrinking is best-effort. If the allocator retains
                        // surplus beyond the old bound, keep the old request.
                        if entries.len() < entries.capacity() / 2 {
                            entries.shrink_to_fit();
                        }
                    }
                    return removed;
                }
                // Move slots once rather than creating N tree entries.
                self.make_holey();
                self.remove_value(index)
            }
            Self::Queue(entries) => {
                let offset = *index as usize;
                if offset >= entries.len() {
                    return None;
                }
                if offset == entries.len() - 1 {
                    let removed = entries.values.pop_back();
                    entries.shrink_spare_capacity();
                    if entries.len() == 0 {
                        self.clear();
                    }
                    return removed;
                }
                self.queue_to_packed();
                self.make_holey();
                self.remove_value(index)
            }
            Self::Holey(entries) => {
                let removed = entries.slots.get_mut(*index as usize)?.take()?;
                entries.live -= 1;
                entries.trim_tail();
                if entries.live == 0 {
                    self.clear();
                } else if !entries.is_bounded() {
                    self.promote();
                } else {
                    entries.shrink_spare_capacity();
                }
                // Normalize before returning: dropping V may panic in callers.
                Some(removed)
            }
            Self::Dictionary(entries) => entries.remove(index).map(|(_, value)| value),
        }
    }

    #[cfg(test)]
    pub(super) fn remove(&mut self, index: &u32) -> Option<(String, V)> {
        if let Self::Dictionary(entries) = self {
            return entries
                .remove(index)
                .map(|(stored, value)| (stored.unwrap_or_else(|| index.to_string()), value));
        }
        self.remove_value(index)
            .map(|value| (index.to_string(), value))
    }

    pub(super) fn clear(&mut self) {
        *self = Self::new();
    }

    /// Visit every entry once in numeric order. An all-keep pass leaves packed
    /// storage (and its allocation) alone. The first interior rejection moves
    /// to bounded holey slots, preserving direct indexing unless genuinely
    /// sparse. Callbacks can panic without reindexing the unvisited suffix.
    /// Successful filtering can recover a dense prefix; ordinary
    /// insertion/deletion still never oscillates between storage forms.
    /// Ordered, present array indices at or above the requested length.
    /// Skip holes and the non-index spelling of u32::MAX. Seeking a tiny
    /// suffix must not allocate a key for every element of the prefix.
    pub(super) fn index_keys_from(&self, first: u32) -> Vec<String> {
        match self {
            Self::Packed(_) | Self::Queue(_) => (first as usize..self.len())
                .map(|index| index.to_string())
                .collect(),
            Self::Holey(entries) => entries
                .slots
                .iter()
                .enumerate()
                .skip(first as usize)
                .filter(|(_, value)| value.is_some())
                .map(|(index, _)| index.to_string())
                .collect(),
            Self::Dictionary(entries) => entries
                .range(first..u32::MAX)
                .map(|(&index, (stored, _))| dictionary_key(index, stored).clone())
                .collect(),
        }
    }

    pub(super) fn retain(&mut self, keep: impl FnMut(&u32, &String, &mut V) -> bool) {
        self.retain_from(0, keep);
    }

    /// The caller has proved that every earlier entry survives unchanged.
    /// Retain the same migration, repacking and drop order as a full walk.
    pub(super) fn retain_from(
        &mut self,
        first: u32,
        mut keep: impl FnMut(&u32, &String, &mut V) -> bool,
    ) {
        if self.is_empty() {
            self.clear();
            return;
        }
        self.queue_to_packed();
        if matches!(self, Self::Holey(_)) {
            self.retain_holey(first as usize, &mut keep);
        } else if let Self::Packed(entries) = self {
            let first_removed = entries
                .iter_mut()
                .enumerate()
                .skip(first as usize)
                .find_map(|(index, value)| {
                    let index = index as u32;
                    (!keep(&index, static_index_key(index), value)).then_some(index)
                });
            let Some(first_removed) = first_removed else {
                return;
            };
            if first_removed as usize == entries.len() - 1 {
                drop(self.remove_value(&first_removed));
                return;
            }
            self.make_holey();
            // Apply the already-evaluated rejection before another callback.
            // Rechecking it would duplicate side effects, and delaying it
            // would leave the wrong partial map if the next callback panics.
            drop(self.remove_value(&first_removed));
            // The rejected index is interior, so the successor cannot overflow.
            // Resume after the visited prefix instead of invoking it twice or
            // building a dictionary for a single hole in a dense array.
            self.retain_holey(first_removed as usize + 1, &mut keep);
        } else if let Self::Dictionary(entries) = self {
            entries
                .extract_if(first.., |index, (stored_key, value)| {
                    !keep(index, dictionary_key(*index, stored_key), value)
                })
                .for_each(drop);
        }
        self.repack_dense_prefix();
    }

    /// Recovery belongs to the already-linear retain operation, not to each
    /// sparse write or hole repair. Unique ordered keys from zero through
    /// len-1 prove density without a scan or key parsing. Reserve before moving
    /// anything: inability to allocate this optional representation leaves
    /// the successfully filtered dictionary intact. Values move;
    /// neither requires Clone, and no index-sized sparse allocation occurs.
    fn repack_dense_prefix(&mut self) {
        if let Self::Holey(entries) = self {
            if entries.live != entries.slots.len() {
                return;
            }
            let mut packed = Vec::new();
            if packed.try_reserve_exact(entries.live).is_err() {
                return;
            }
            packed.extend(std::mem::take(&mut entries.slots).into_iter().flatten());
            *self = Self::Packed(packed);
            return;
        }
        let Self::Dictionary(entries) = self else {
            return;
        };
        if entries.is_empty() {
            self.clear();
            return;
        }
        if entries.len() > STATIC_INDEX_KEY_LIMIT as usize {
            return;
        }
        let Ok(last) = u32::try_from(entries.len() - 1) else {
            return;
        };
        if entries.first_key_value().is_none_or(|(key, _)| *key != 0)
            || entries.last_key_value().is_none_or(|(key, _)| *key != last)
        {
            return;
        }
        let mut packed = Vec::new();
        if packed.try_reserve_exact(entries.len()).is_err() {
            return;
        }
        packed.extend(
            std::mem::take(entries)
                .into_values()
                .map(|(_, value)| value),
        );
        *self = Self::Packed(packed);
    }

    /// The map contains exactly 0..len, independently of its storage form.
    pub(super) fn is_dense_prefix(&self, len: u32) -> bool {
        if self.len() != len as usize {
            return false;
        }
        match self {
            Self::Packed(_) | Self::Queue(_) => true,
            Self::Holey(entries) => entries.slots.len() == len as usize,
            Self::Dictionary(entries) => {
                len == 0
                    || (entries.first_key_value().is_some_and(|(key, _)| *key == 0)
                        && entries
                            .last_key_value()
                            .is_some_and(|(key, _)| *key == len - 1))
            }
        }
    }

    pub(super) fn values(&self) -> Values<'_, V> {
        match self {
            Self::Packed(entries) => Values::Packed(entries.iter().enumerate()),
            Self::Queue(entries) => Values::Queue(entries.values.iter().enumerate()),
            Self::Holey(entries) => Values::Holey(Counted::new(
                HoleyEntries(entries.slots.iter().enumerate()),
                entries.live,
            )),
            Self::Dictionary(entries) => Values::Dictionary(entries.iter()),
        }
    }

    pub(super) fn values_only(&self) -> ValuesOnly<'_, V> {
        match self {
            Self::Packed(entries) => ValuesOnly::Packed(entries.iter()),
            Self::Queue(entries) => ValuesOnly::Queue(entries.values.iter()),
            Self::Holey(entries) => {
                ValuesOnly::Holey(Counted::new(entries.slots.iter().flatten(), entries.live))
            }
            Self::Dictionary(entries) => ValuesOnly::Dictionary(entries.values()),
        }
    }

    pub(super) fn values_mut(&mut self) -> ValuesMut<'_, V> {
        match self {
            Self::Packed(entries) => ValuesMut::Packed(entries.iter_mut()),
            Self::Queue(entries) => ValuesMut::Queue(entries.values.iter_mut()),
            Self::Holey(entries) => ValuesMut::Holey(Counted::new(
                entries.slots.iter_mut().flatten(),
                entries.live,
            )),
            Self::Dictionary(entries) => ValuesMut::Dictionary(entries.values_mut()),
        }
    }

    /// Mutable values in the half-open numeric range, including absent bounds.
    /// Every caller is a guarded dense move; returning values rather than
    /// synthetic key references also avoids storing a redundant u32 per slot.
    pub(super) fn range_values_mut(&mut self, range: Range<u32>) -> RangeValuesMut<'_, V> {
        assert!(range.start <= range.end, "range start exceeds range end");
        match self {
            Self::Packed(entries) => {
                let start = (range.start as usize).min(entries.len());
                let end = (range.end as usize).min(entries.len());
                RangeValuesMut::Packed(entries[start..end].iter_mut())
            }
            Self::Queue(entries) => {
                let start = (range.start as usize).min(entries.len());
                let end = (range.end as usize).min(entries.len());
                RangeValuesMut::Queue(entries.values.range_mut(start..end))
            }
            Self::Holey(entries) => {
                let start = (range.start as usize).min(entries.slots.len());
                let end = (range.end as usize).min(entries.slots.len());
                RangeValuesMut::Holey(entries.slots[start..end].iter_mut().flatten())
            }
            Self::Dictionary(entries) => RangeValuesMut::Dictionary(entries.range_mut(range)),
        }
    }

    pub(super) fn into_values(self) -> IntoValues<V> {
        match self {
            Self::Packed(entries) => IntoValues::Packed(entries.into_iter().enumerate()),
            Self::Queue(entries) => IntoValues::Queue(entries.values.into_iter().enumerate()),
            Self::Holey(entries) => {
                let HoleyValues { slots, live } = *entries;
                IntoValues::Holey(Counted::new(
                    HoleyIntoEntries(slots.into_iter().enumerate()),
                    live,
                ))
            }
            Self::Dictionary(entries) => IntoValues::Dictionary(entries.into_iter()),
        }
    }

    fn promote(&mut self) {
        self.queue_to_packed();
        if let Self::Holey(entries) = self {
            let dictionary = std::mem::take(&mut entries.slots)
                .into_iter()
                .enumerate()
                .filter_map(|(index, entry)| entry.map(|value| (index as u32, (None, value))))
                .collect();
            *self = Self::Dictionary(dictionary);
            return;
        }
        if let Self::Packed(entries) = self {
            let dictionary = std::mem::take(entries)
                .into_iter()
                .enumerate()
                .map(|(index, value)| (index as u32, (None, value)))
                .collect();
            *self = Self::Dictionary(dictionary);
        }
    }
}

// Storage history must not change map equality or the historical Debug shape.
impl<V: PartialEq> PartialEq for IndexedValues<V> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Queue(left), Self::Queue(right)) => left.values == right.values,
            (Self::Queue(left), _) => {
                u32::try_from(left.len()).is_ok_and(|len| other.is_dense_prefix(len))
                    && left.values.iter().eq(other.values_only())
            }
            (_, Self::Queue(right)) => {
                u32::try_from(right.len()).is_ok_and(|len| self.is_dense_prefix(len))
                    && self.values_only().eq(right.values.iter())
            }
            (Self::Packed(left), Self::Packed(right)) => left == right,
            (Self::Holey(left), Self::Holey(right)) => {
                left.live == right.live && left.slots == right.slots
            }
            (Self::Holey(holey), Self::Packed(packed))
            | (Self::Packed(packed), Self::Holey(holey)) => {
                packed.len() == holey.live
                    && packed.len() == holey.slots.len()
                    && packed.iter().eq(holey.slots.iter().flatten())
            }
            (Self::Holey(holey), Self::Dictionary(dictionary))
            | (Self::Dictionary(dictionary), Self::Holey(holey)) => {
                holey.live == dictionary.len()
                    && holey
                        .slots
                        .iter()
                        .enumerate()
                        .filter_map(|(index, entry)| {
                            entry.as_ref().map(|value| (index as u32, value))
                        })
                        .eq(dictionary.iter().map(|(index, (_, value))| (*index, value)))
            }
            (Self::Dictionary(left), Self::Dictionary(right)) => {
                left.len() == right.len()
                    && left.iter().zip(right.iter()).all(
                        |((left_key, (_, left_val)), (right_key, (_, right_val)))| {
                            left_key == right_key && left_val == right_val
                        },
                    )
            }
            (Self::Packed(packed), Self::Dictionary(dictionary))
            | (Self::Dictionary(dictionary), Self::Packed(packed)) => {
                packed.len() == dictionary.len()
                    && packed.iter().enumerate().zip(dictionary.iter()).all(
                        |((index, value), (key, (_, other)))| {
                            index as u32 == *key && value == other
                        },
                    )
            }
        }
    }
}

impl<V: fmt::Debug> fmt::Debug for IndexedValues<V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packed(entries) => formatter
                .debug_map()
                .entries(
                    entries
                        .iter()
                        .enumerate()
                        .map(|(index, value)| (index, (static_index_key(index as u32), value))),
                )
                .finish(),
            Self::Queue(entries) => formatter
                .debug_map()
                .entries(
                    entries
                        .values
                        .iter()
                        .enumerate()
                        .map(|(index, value)| (index, (static_index_key(index as u32), value))),
                )
                .finish(),
            Self::Holey(entries) => formatter
                .debug_map()
                .entries(
                    entries
                        .slots
                        .iter()
                        .enumerate()
                        .filter_map(|(index, entry)| {
                            entry
                                .as_ref()
                                .map(|value| (index, (static_index_key(index as u32), value)))
                        }),
                )
                .finish(),
            Self::Dictionary(entries) => {
                formatter
                    .debug_map()
                    .entries(entries.iter().map(|(index, (key, value))| {
                        (*index, (dictionary_key(*index, key), value))
                    }))
                    .finish()
            }
        }
    }
}

pub(super) struct HoleyEntries<'a, V>(std::iter::Enumerate<slice::Iter<'a, Option<V>>>);

impl<'a, V> Iterator for HoleyEntries<'a, V> {
    type Item = (&'a String, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        for (index, slot) in self.0.by_ref() {
            if let Some(value) = slot {
                return Some((static_index_key(index as u32), value));
            }
        }
        None
    }
}

impl<V> DoubleEndedIterator for HoleyEntries<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        while let Some((index, slot)) = self.0.next_back() {
            if let Some(value) = slot {
                return Some((static_index_key(index as u32), value));
            }
        }
        None
    }
}

impl<V> std::iter::FusedIterator for HoleyEntries<'_, V> {}

pub(super) struct HoleyIntoEntries<V>(std::iter::Enumerate<vec::IntoIter<Option<V>>>);

impl<V> Iterator for HoleyIntoEntries<V> {
    type Item = (String, V);

    fn next(&mut self) -> Option<Self::Item> {
        for (index, slot) in self.0.by_ref() {
            if let Some(value) = slot {
                return Some((index.to_string(), value));
            }
        }
        None
    }
}

impl<V> DoubleEndedIterator for HoleyIntoEntries<V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        while let Some((index, slot)) = self.0.next_back() {
            if let Some(value) = slot {
                return Some((index.to_string(), value));
            }
        }
        None
    }
}

impl<V> std::iter::FusedIterator for HoleyIntoEntries<V> {}

type HoleyValueOnlyIter<'a, V> = Counted<std::iter::Flatten<slice::Iter<'a, Option<V>>>>;
type HoleyValueIterMut<'a, V> = Counted<std::iter::Flatten<slice::IterMut<'a, Option<V>>>>;

pub(super) enum Values<'a, V> {
    Packed(std::iter::Enumerate<slice::Iter<'a, V>>),
    Queue(std::iter::Enumerate<vec_deque::Iter<'a, V>>),
    Holey(Counted<HoleyEntries<'a, V>>),
    Dictionary(btree_map::Iter<'a, u32, (Option<String>, V)>),
}

impl<'a, V> Iterator for Values<'a, V> {
    type Item = (&'a String, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries
                .next()
                .map(|(index, value)| (static_index_key(index as u32), value)),
            Self::Queue(entries) => entries
                .next()
                .map(|(index, value)| (static_index_key(index as u32), value)),
            Self::Holey(entries) => entries.next(),
            Self::Dictionary(entries) => entries
                .next()
                .map(|(index, (key, value))| (dictionary_key(*index, key), value)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Packed(entries) => entries.size_hint(),
            Self::Queue(entries) => entries.size_hint(),
            Self::Holey(entries) => entries.size_hint(),
            Self::Dictionary(entries) => entries.size_hint(),
        }
    }
}

impl<V> DoubleEndedIterator for Values<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries
                .next_back()
                .map(|(index, value)| (static_index_key(index as u32), value)),
            Self::Queue(entries) => entries
                .next_back()
                .map(|(index, value)| (static_index_key(index as u32), value)),
            Self::Holey(entries) => entries.next_back(),
            Self::Dictionary(entries) => entries
                .next_back()
                .map(|(index, (key, value))| (dictionary_key(*index, key), value)),
        }
    }
}

impl<V> ExactSizeIterator for Values<'_, V> {}
impl<V> std::iter::FusedIterator for Values<'_, V> {}

pub(super) enum ValuesOnly<'a, V> {
    Packed(slice::Iter<'a, V>),
    Queue(vec_deque::Iter<'a, V>),
    Holey(HoleyValueOnlyIter<'a, V>),
    Dictionary(btree_map::Values<'a, u32, (Option<String>, V)>),
}

impl<'a, V> Iterator for ValuesOnly<'a, V> {
    type Item = &'a V;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries.next(),
            Self::Queue(entries) => entries.next(),
            Self::Holey(entries) => entries.next(),
            Self::Dictionary(entries) => entries.next().map(|(_, value)| value),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Packed(entries) => entries.size_hint(),
            Self::Queue(entries) => entries.size_hint(),
            Self::Holey(entries) => entries.size_hint(),
            Self::Dictionary(entries) => entries.size_hint(),
        }
    }
}

impl<V> DoubleEndedIterator for ValuesOnly<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries.next_back(),
            Self::Queue(entries) => entries.next_back(),
            Self::Holey(entries) => entries.next_back(),
            Self::Dictionary(entries) => entries.next_back().map(|(_, value)| value),
        }
    }
}

impl<V> ExactSizeIterator for ValuesOnly<'_, V> {}
impl<V> std::iter::FusedIterator for ValuesOnly<'_, V> {}

pub(super) enum ValuesMut<'a, V> {
    Packed(slice::IterMut<'a, V>),
    Queue(vec_deque::IterMut<'a, V>),
    Holey(HoleyValueIterMut<'a, V>),
    Dictionary(btree_map::ValuesMut<'a, u32, (Option<String>, V)>),
}

impl<'a, V> Iterator for ValuesMut<'a, V> {
    type Item = &'a mut V;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries.next(),
            Self::Queue(entries) => entries.next(),
            Self::Holey(entries) => entries.next(),
            Self::Dictionary(entries) => entries.next().map(|(_, value)| value),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Packed(entries) => entries.size_hint(),
            Self::Queue(entries) => entries.size_hint(),
            Self::Holey(entries) => entries.size_hint(),
            Self::Dictionary(entries) => entries.size_hint(),
        }
    }
}

impl<V> DoubleEndedIterator for ValuesMut<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries.next_back(),
            Self::Queue(entries) => entries.next_back(),
            Self::Holey(entries) => entries.next_back(),
            Self::Dictionary(entries) => entries.next_back().map(|(_, value)| value),
        }
    }
}

impl<V> ExactSizeIterator for ValuesMut<'_, V> {}
impl<V> std::iter::FusedIterator for ValuesMut<'_, V> {}

pub(super) enum RangeValuesMut<'a, V> {
    Packed(slice::IterMut<'a, V>),
    Queue(vec_deque::IterMut<'a, V>),
    Holey(std::iter::Flatten<slice::IterMut<'a, Option<V>>>),
    Dictionary(btree_map::RangeMut<'a, u32, (Option<String>, V)>),
}

impl<'a, V> Iterator for RangeValuesMut<'a, V> {
    type Item = &'a mut V;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries.next(),
            Self::Queue(entries) => entries.next(),
            Self::Holey(entries) => entries.next(),
            Self::Dictionary(entries) => entries.next().map(|(_, (_, value))| value),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Packed(entries) => entries.size_hint(),
            Self::Queue(entries) => entries.size_hint(),
            Self::Holey(entries) => entries.size_hint(),
            Self::Dictionary(entries) => entries.size_hint(),
        }
    }
}

impl<V> DoubleEndedIterator for RangeValuesMut<'_, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries.next_back(),
            Self::Queue(entries) => entries.next_back(),
            Self::Holey(entries) => entries.next_back(),
            Self::Dictionary(entries) => entries.next_back().map(|(_, (_, value))| value),
        }
    }
}

impl<V> std::iter::FusedIterator for RangeValuesMut<'_, V> {}

pub(super) enum IntoValues<V> {
    Packed(std::iter::Enumerate<vec::IntoIter<V>>),
    Queue(std::iter::Enumerate<vec_deque::IntoIter<V>>),
    Holey(Counted<HoleyIntoEntries<V>>),
    Dictionary(btree_map::IntoIter<u32, (Option<String>, V)>),
}

impl<V> Iterator for IntoValues<V> {
    type Item = (String, V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries
                .next()
                .map(|(index, value)| (index.to_string(), value)),
            Self::Queue(entries) => entries
                .next()
                .map(|(index, value)| (index.to_string(), value)),
            Self::Holey(entries) => entries.next(),
            Self::Dictionary(entries) => entries
                .next()
                .map(|(index, (key, value))| (key.unwrap_or_else(|| index.to_string()), value)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Packed(entries) => entries.size_hint(),
            Self::Queue(entries) => entries.size_hint(),
            Self::Holey(entries) => entries.size_hint(),
            Self::Dictionary(entries) => entries.size_hint(),
        }
    }
}

impl<V> DoubleEndedIterator for IntoValues<V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Packed(entries) => entries
                .next_back()
                .map(|(index, value)| (index.to_string(), value)),
            Self::Queue(entries) => entries
                .next_back()
                .map(|(index, value)| (index.to_string(), value)),
            Self::Holey(entries) => entries.next_back(),
            Self::Dictionary(entries) => entries
                .next_back()
                .map(|(index, (key, value))| (key.unwrap_or_else(|| index.to_string()), value)),
        }
    }
}

impl<V> ExactSizeIterator for IntoValues<V> {}
impl<V> std::iter::FusedIterator for IntoValues<V> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    fn dense(len: u32) -> IndexedValues<u64> {
        let mut values = IndexedValues::new();
        for index in 0..len {
            assert_eq!(
                values.insert(index, (index.to_string(), u64::from(index))),
                None
            );
        }
        values
    }

    #[test]
    fn dense_reads_updates_and_pop_drain_stay_packed() {
        let mut values = dense(4096);
        for index in 0..4096 {
            assert_eq!(
                values.get(&index).map(|entry| *entry.1),
                Some(u64::from(index))
            );
            assert_eq!(
                values.insert(index, (index.to_string(), 7)),
                Some(u64::from(index))
            );
        }
        assert!(matches!(values, IndexedValues::Packed(_)));
        assert_eq!(values.get(&4096), None);
        assert_eq!(values.get(&u32::MAX), None);
        assert_eq!(values.remove(&u32::MAX), None);
        for index in (0..4096).rev() {
            assert_eq!(values.remove(&index), Some((index.to_string(), 7)));
            let IndexedValues::Packed(entries) = &values else {
                panic!("tail deletion must not promote");
            };
            if entries.is_empty() {
                assert_eq!(entries.capacity(), 0);
            }
        }
        assert!(values.is_empty());
        assert!(values.is_dense_prefix(0));
        values.insert(0, ("0".into(), 9));
        assert!(matches!(values, IndexedValues::Packed(_)));
    }

    #[test]
    fn sparse_writes_and_interior_deletes_keep_original_numeric_keys() {
        let mut values = dense(5);
        assert_eq!(values.remove(&1), Some(("1".into(), 1)));
        assert!(matches!(values, IndexedValues::Holey(_)));
        assert_eq!(values.get(&1), None);
        assert_eq!(values.get(&2).map(|entry| *entry.1), Some(2));
        assert!(!values.is_dense_prefix(4));
        values.insert(1, ("1".into(), 1));
        assert!(values.is_dense_prefix(5));
        // Repairing a hole does not repeatedly migrate the representation.
        assert!(matches!(values, IndexedValues::Holey(_)));
        values.insert(u32::MAX - 1, ((u32::MAX - 1).to_string(), 88));
        assert_eq!(values.len(), 6);
        assert_eq!(values.get(&(u32::MAX - 1)).map(|entry| *entry.1), Some(88));
        assert_eq!(
            values
                .values()
                .map(|entry| entry.0.as_str())
                .collect::<Vec<_>>(),
            ["0", "1", "2", "3", "4", "4294967294"]
        );
        values.clear();
        assert!(matches!(values, IndexedValues::Packed(_)));
        assert_eq!(values.len(), 0);
    }

    #[test]
    fn equal_content_and_debug_do_not_depend_on_storage_history() {
        for len in 0..20 {
            let packed = dense(len);
            let mut dictionary = packed.clone();
            dictionary.promote();
            assert_eq!(packed, dictionary);
            assert_eq!(dictionary, packed);
            assert_eq!(format!("{packed:?}"), format!("{dictionary:?}"));
            assert_eq!(
                packed.values().collect::<Vec<_>>(),
                dictionary.values().collect::<Vec<_>>()
            );
            assert_eq!(
                packed.clone().into_values().collect::<Vec<_>>(),
                dictionary.clone().into_values().collect::<Vec<_>>()
            );
            assert!(packed.is_dense_prefix(len));
            assert!(dictionary.is_dense_prefix(len));
            assert!(!packed.is_dense_prefix(len + 1));
            if len > 0 {
                *dictionary.get_mut(&0).unwrap() = 99;
                assert_ne!(packed, dictionary);
            }
        }
    }

    #[test]
    fn iterator_front_back_and_mutable_ranges_match_dictionary() {
        for len in 0..12 {
            for start in 0..=len + 1 {
                for end in start..=len + 2 {
                    let mut packed = dense(len);
                    let mut dictionary = packed.clone();
                    dictionary.promote();
                    for values in [&mut packed, &mut dictionary] {
                        for value in values.range_values_mut(start..end) {
                            *value += 100;
                        }
                        for value in values.values_mut().rev() {
                            *value += 1;
                        }
                    }
                    assert_eq!(packed, dictionary, "len={len}, range={start}..{end}");
                    let mut front = packed.values();
                    let mut back = dictionary.values();
                    for step in 0..=len + 1 {
                        assert_eq!(front.len(), back.len());
                        let (left, right) = if step % 2 == 0 {
                            (front.next(), back.next())
                        } else {
                            (front.next_back(), back.next_back())
                        };
                        assert_eq!(left, right);
                        assert_eq!(front.len(), back.len());
                    }
                    assert_eq!(front.next(), None);
                    assert_eq!(back.next_back(), None);
                }
            }
        }
    }

    #[test]
    fn retain_calls_predicate_once_in_index_order_and_preserves_holes() {
        let mut values = dense(9);
        let mut seen = Vec::new();
        values.retain(|index, _, value| {
            seen.push(*index);
            *value += 10;
            index % 2 == 0
        });
        assert_eq!(seen, (0..9).collect::<Vec<_>>());
        assert_eq!(values.len(), 5);
        for index in 0..9 {
            assert_eq!(
                values.get(&index).map(|entry| *entry.1),
                (index % 2 == 0).then_some(u64::from(index) + 10)
            );
        }
    }

    #[test]
    fn interrupted_retain_does_not_reindex_the_unvisited_suffix() {
        let mut values = dense(8);
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            values.retain(|index, _, _| {
                assert_ne!(*index, 3, "deliberate predicate panic");
                *index != 1
            });
        }));
        assert!(outcome.is_err());
        assert!(matches!(values, IndexedValues::Holey(_)));
        assert_eq!(values.get(&1), None);
        for index in [0, 2, 3, 4, 5, 6, 7] {
            assert_eq!(
                values.get(&index).map(|entry| *entry.1),
                Some(u64::from(index))
            );
        }
    }

    #[test]
    fn promotion_moves_non_clone_values_and_drops_each_once() {
        struct DropProbe(Rc<Cell<usize>>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let dropped = Rc::new(Cell::new(0));
        let mut values = IndexedValues::new();
        for index in 0..32 {
            values.insert(index, (index.to_string(), DropProbe(Rc::clone(&dropped))));
        }
        values.promote();
        assert_eq!(dropped.get(), 0, "promotion must move, not drop, values");
        drop(values.remove(&7));
        assert_eq!(dropped.get(), 1);
        values.clear();
        assert_eq!(dropped.get(), 32);
    }

    #[test]
    fn replacement_keeps_existing_key_backing_in_both_forms() {
        for dictionary in [false, true] {
            let mut values = dense(3);
            if dictionary {
                values.promote();
            }
            let pointer = values.get(&1).unwrap().0.as_ptr();
            assert_eq!(values.insert(1, ("1".to_string(), 99)), Some(1));
            assert_eq!(values.get(&1).unwrap().0.as_ptr(), pointer);
        }
    }

    #[test]
    fn guarded_dense_moves_keep_the_live_parent_carrier_queued() {
        use super::super::OrderedStringMap;

        let mut expected: Vec<i64> = (0..32).collect();
        let mut map: OrderedStringMap<i64> = expected
            .iter()
            .enumerate()
            .map(|(index, value)| (index.to_string(), *value))
            .collect();
        assert_eq!(map.shift_dense_index_values(32), Some(expected.remove(0)));
        assert!(matches!(map.array_entries, IndexedValues::Queue(_)));
        map.unshift_dense_index_values(31, vec![91, 92]).unwrap();
        drop(expected.splice(0..0, [91, 92]));
        assert!(matches!(map.array_entries, IndexedValues::Queue(_)));
        let removed: Vec<_> = expected.splice(2..7, [99]).collect();
        assert_eq!(
            map.splice_dense_index_values(33, 2, 5, vec![99]),
            Ok(removed)
        );
        assert!(matches!(map.array_entries, IndexedValues::Queue(_)));
        assert_eq!(map.index_values().copied().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn deterministic_operation_stream_matches_btree_oracle() {
        // Exercise dense growth separately for each seed before sparse churn;
        // otherwise the first random gap would only test the fallback.
        for seed in 0..64_u64 {
            let mut values = IndexedValues::new();
            let mut oracle = BTreeMap::new();
            let mut random = seed + 1;
            for step in 0..1024_u32 {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                let index = if step < 128 {
                    step
                } else {
                    (random >> 32) as u32 % 256
                };
                match if step < 128 { 0 } else { random as u32 % 7 } {
                    0..=2 => {
                        let entry = (index.to_string(), random);
                        let expected = oracle.insert(index, entry.clone()).map(|(_, value)| value);
                        assert_eq!(values.insert(index, entry), expected);
                    }
                    3 => assert_eq!(values.remove(&index), oracle.remove(&index)),
                    4 => {
                        if let Some(value) = values.get_mut(&index) {
                            *value ^= random;
                        }
                        if let Some((_, value)) = oracle.get_mut(&index) {
                            *value ^= random;
                        }
                    }
                    5 => {
                        values.retain(|key, _, value| {
                            *value = value.wrapping_add(1);
                            key % 11 != index % 11
                        });
                        oracle.retain(|key, (_, value)| {
                            *value = value.wrapping_add(1);
                            key % 11 != index % 11
                        });
                    }
                    _ => assert_eq!(
                        values.get(&index),
                        oracle.get(&index).map(|(key, value)| (key, value))
                    ),
                }
                assert_eq!(values.len(), oracle.len(), "seed={seed}, step={step}");
                assert_eq!(
                    values.values().collect::<Vec<_>>(),
                    oracle
                        .values()
                        .map(|(key, value)| (key, value))
                        .collect::<Vec<_>>()
                );
                assert_eq!(values.contains_key(&index), oracle.contains_key(&index));
                assert_eq!(values.get(&u32::MAX), None);
            }
        }
    }

    #[test]
    fn retain_all_keeps_the_packed_allocation_and_tail_rejection_stays_packed() {
        let mut values = dense(4096);
        let (address, capacity) = match &values {
            IndexedValues::Packed(entries) => (entries.as_ptr(), entries.capacity()),
            IndexedValues::Queue(_) | IndexedValues::Holey(_) | IndexedValues::Dictionary(_) => {
                unreachable!()
            }
        };
        let key_addresses: Vec<_> = values.values().map(|entry| entry.0.as_ptr()).collect();
        let mut next = 0_u32;
        values.retain(|index, _, value| {
            assert_eq!(*index, next);
            next += 1;
            *value += 7;
            true
        });
        assert_eq!(next, 4096);
        let IndexedValues::Packed(entries) = &values else {
            panic!("all-keep retain must not build a dictionary");
        };
        assert_eq!((entries.as_ptr(), entries.capacity()), (address, capacity));
        for (index, value) in entries.iter().enumerate() {
            assert_eq!(*value, index as u64 + 7);
            assert_eq!(
                values.get(&(index as u32)).unwrap().0.as_ptr(),
                key_addresses[index]
            );
        }
        values.retain(|index, _, _| *index != 4095);
        assert_eq!(values.len(), 4095);
        assert!(matches!(values, IndexedValues::Packed(_)));
        assert_eq!(values.get(&4094).map(|entry| *entry.1), Some(4101));
    }

    #[test]
    fn successful_prefix_filters_recover_packing_without_erasing_sparse_keys() {
        for dictionary in [false, true] {
            for kept in [0_u32, 1, 7, 32] {
                let mut values = dense(32);
                if dictionary {
                    values.promote();
                }
                values.retain(|index, _, _| *index < kept);
                let IndexedValues::Packed(entries) = &values else {
                    panic!("a successful prefix filter should recover packed storage");
                };
                assert_eq!(entries.len(), kept as usize);
                if kept == 0 {
                    assert_eq!(entries.capacity(), 0);
                }
                for index in kept..64 {
                    values.insert(index, (index.to_string(), u64::from(index)));
                }
                assert!(matches!(values, IndexedValues::Packed(_)));
                assert_eq!(values, dense(64));
            }
        }
        let mut sparse = dense(8);
        sparse.insert(u32::MAX - 1, ((u32::MAX - 1).to_string(), 99));
        sparse.retain(|index, _, _| *index != 1);
        assert!(matches!(sparse, IndexedValues::Dictionary(_)));
        assert_eq!(sparse.get(&1), None);
        assert_eq!(sparse.get(&2).map(|entry| *entry.1), Some(2));
        assert_eq!(sparse.get(&(u32::MAX - 1)).map(|entry| *entry.1), Some(99));
        sparse.insert(1, ("1".into(), 1));
        assert!(
            matches!(sparse, IndexedValues::Dictionary(_)),
            "insertion must not repack"
        );
        sparse.retain(|index, _, _| *index < 8);
        assert!(matches!(sparse, IndexedValues::Packed(_)));
        assert_eq!(sparse, dense(8));
    }

    #[test]
    fn retain_partial_states_and_callbacks_match_btree_at_every_panic_boundary() {
        for len in 0..=6_u32 {
            for mask in 0..(1_u32 << len) {
                // len means no panic. Mutate BEFORE the panic so the current
                // entry, as well as every previously visited entry, is checked.
                for panic_at in 0..=len {
                    for dictionary in [false, true] {
                        let mut actual = dense(len);
                        if dictionary {
                            actual.promote();
                        }
                        let mut expected: BTreeMap<_, _> = (0..len)
                            .map(|index| (index, (index.to_string(), u64::from(index))))
                            .collect();
                        let mut actual_visits = Vec::new();
                        let mut expected_visits = Vec::new();
                        let actual_result = catch_unwind(AssertUnwindSafe(|| {
                            actual.retain(|index, key, value| {
                                assert_eq!(key, &index.to_string());
                                actual_visits.push(*index);
                                *value += 100;
                                assert_ne!(*index, panic_at, "deliberate predicate panic");
                                mask & (1 << *index) != 0
                            });
                        }));
                        let expected_result = catch_unwind(AssertUnwindSafe(|| {
                            expected.retain(|index, (key, value)| {
                                assert_eq!(key, &index.to_string());
                                expected_visits.push(*index);
                                *value += 100;
                                assert_ne!(*index, panic_at, "deliberate predicate panic");
                                mask & (1 << *index) != 0
                            });
                        }));
                        assert_eq!(actual_result.is_err(), expected_result.is_err());
                        assert_eq!(actual_visits, expected_visits);
                        assert_eq!(actual.len(), expected.len());
                        for index in 0..=len {
                            assert_eq!(
                                actual.get(&index),
                                expected.get(&index).map(|(key, value)| (key, value)),
                                "len={len} mask={mask} panic_at={panic_at} dictionary={dictionary}"
                            );
                        }
                        assert_eq!(
                            actual.values().collect::<Vec<_>>(),
                            expected
                                .values()
                                .map(|(key, value)| (key, value))
                                .collect::<Vec<_>>()
                        );
                        assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
                    }
                }
            }
        }
    }

    #[test]
    fn retain_recovery_moves_non_clone_values_and_drops_only_rejections() {
        struct Owned {
            bytes: Box<[u8; 16]>,
            dropped: Rc<Cell<usize>>,
        }
        impl Drop for Owned {
            fn drop(&mut self) {
                self.dropped.set(self.dropped.get() + 1);
            }
        }
        for dictionary in [false, true] {
            let dropped = Rc::new(Cell::new(0));
            let mut values = IndexedValues::new();
            for index in 0..16_u32 {
                values.insert(
                    index,
                    (
                        index.to_string(),
                        Owned {
                            bytes: Box::new([index as u8; 16]),
                            dropped: Rc::clone(&dropped),
                        },
                    ),
                );
            }
            let addresses: Vec<_> = values
                .values()
                .map(|(key, value)| (key.as_ptr(), value.bytes.as_ptr()))
                .collect();
            if dictionary {
                values.promote();
            }
            values.retain(|index, _, value| {
                value.bytes[0] += 32;
                *index < 7
            });
            assert!(matches!(values, IndexedValues::Packed(_)));
            assert_eq!(dropped.get(), 9);
            for index in 0..7_u32 {
                let (key, value) = values.get(&index).unwrap();
                assert_eq!(
                    (key.as_ptr(), value.bytes.as_ptr()),
                    addresses[index as usize]
                );
                assert_eq!(value.bytes[0], index as u8 + 32);
            }
            values.clear();
            assert_eq!(dropped.get(), 16);
        }
    }

    #[test]
    fn retain_drop_panic_leaves_the_same_numeric_suffix_as_btree() {
        use std::cell::RefCell;

        struct DropPanic {
            index: u32,
            panic_at: u32,
            drops: Rc<RefCell<Vec<u32>>>,
        }
        impl Drop for DropPanic {
            fn drop(&mut self) {
                self.drops.borrow_mut().push(self.index);
                assert_ne!(self.index, self.panic_at, "deliberate destructor panic");
            }
        }
        for panic_at in [0_u32, 3, 7] {
            let actual_drops = Rc::new(RefCell::new(Vec::new()));
            let expected_drops = Rc::new(RefCell::new(Vec::new()));
            let mut actual = IndexedValues::new();
            let mut expected = BTreeMap::new();
            for index in 0..8_u32 {
                actual.insert(
                    index,
                    (
                        index.to_string(),
                        DropPanic {
                            index,
                            panic_at,
                            drops: Rc::clone(&actual_drops),
                        },
                    ),
                );
                expected.insert(
                    index,
                    (
                        index.to_string(),
                        DropPanic {
                            index,
                            panic_at,
                            drops: Rc::clone(&expected_drops),
                        },
                    ),
                );
            }
            let mut actual_visits = Vec::new();
            let mut expected_visits = Vec::new();
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    actual.retain(|index, _, _| {
                        actual_visits.push(*index);
                        *index < panic_at
                    });
                }))
                .is_err()
            );
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    expected.retain(|index, _| {
                        expected_visits.push(*index);
                        *index < panic_at
                    });
                }))
                .is_err()
            );
            assert_eq!(actual_visits, expected_visits);
            assert_eq!(*actual_drops.borrow(), *expected_drops.borrow());
            assert_eq!(
                actual
                    .values()
                    .map(|(_, value)| value.index)
                    .collect::<Vec<_>>(),
                expected
                    .values()
                    .map(|(_, value)| value.index)
                    .collect::<Vec<_>>()
            );
            assert!(!actual.contains_key(&panic_at));
            // The panicking value is already removed, so ordinary destruction
            // of the survivors must neither re-panic nor double-drop it.
            drop(actual);
            drop(expected);
            assert_eq!(*actual_drops.borrow(), *expected_drops.borrow());
            assert_eq!(actual_drops.borrow().len(), 8);
        }
    }

    #[test]
    fn retained_parent_carrier_keeps_exact_order_wire_and_dense_moves() {
        use super::super::{OrderedStringMap, canonical_array_index};
        use crate::js_string::JsString;

        let lone = JsString::from_code_units(&[0xD800]);
        let mut map = OrderedStringMap::new();
        map.insert("z".into(), 90_i64);
        map.insert_exact(lone.clone(), 99);
        map.insert("a".into(), 91);
        for index in 0..32 {
            map.insert(index.to_string(), i64::from(index));
        }
        let original_wire = serde_json::to_string(&map).unwrap();
        map.retain(|_, _| true);
        assert!(matches!(map.array_entries, IndexedValues::Packed(_)));
        assert_eq!(serde_json::to_string(&map).unwrap(), original_wire);
        map.retain(|key, _| canonical_array_index(key).is_none_or(|index| index < 8));
        assert!(matches!(map.array_entries, IndexedValues::Packed(_)));
        assert_eq!(map.exact_len(), 11);
        assert_eq!(map.get_exact(&lone), Some(&99));
        assert_eq!(map.shift_dense_index_values(8), Some(0));
        map.unshift_dense_index_values(7, vec![40, 41]).unwrap();
        assert_eq!(
            map.splice_dense_index_values(9, 2, 3, vec![50]),
            Ok(vec![1, 2, 3])
        );
        assert!(matches!(map.array_entries, IndexedValues::Queue(_)));
        assert_eq!(
            map.index_values().copied().collect::<Vec<_>>(),
            [40, 41, 50, 4, 5, 6, 7]
        );
        let wire = serde_json::to_string(&map).unwrap();
        let decoded: OrderedStringMap<i64> = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, map);
        assert_eq!(serde_json::to_string(&decoded).unwrap(), wire);
        let names: Vec<_> = map
            .exact_keys()
            .into_iter()
            .filter(|key| key.as_str().and_then(canonical_array_index).is_none())
            .collect();
        assert_eq!(names, [JsString::from("z"), lone, JsString::from("a")]);
    }

    #[test]
    fn retain_interior_rejections_keep_direct_storage_and_key_allocations() {
        for len in [8_u32, 63, 4096] {
            for rejected in [0, len / 2, len - 2] {
                let mut values = dense(len);
                let addresses: Vec<_> = values.values().map(|entry| entry.0.as_ptr()).collect();
                let mut visits = Vec::new();
                values.retain(|index, _, value| {
                    visits.push(*index);
                    *value += 100;
                    *index != rejected
                });
                assert_eq!(visits, (0..len).collect::<Vec<_>>());
                let IndexedValues::Holey(entries) = &values else {
                    panic!("one interior rejection must not build a dictionary");
                };
                assert_eq!(entries.live, len as usize - 1);
                assert_eq!(entries.slots.len(), len as usize);
                assert!(entries.slots.capacity() <= 2 * entries.live);
                for index in 0..len {
                    if index == rejected {
                        assert!(values.get(&index).is_none());
                    } else {
                        let (key, value) = values.get(&index).unwrap();
                        assert_eq!(key.as_ptr(), addresses[index as usize]);
                        assert_eq!(*value, u64::from(index) + 100);
                    }
                }
                // Repair/deletion cycles must not repeatedly migrate storage.
                let slots = entries.slots.as_ptr();
                for _ in 0..8 {
                    values.insert(rejected, (rejected.to_string(), 1));
                    values.retain(|index, _, _| *index != rejected);
                    let IndexedValues::Holey(entries) = &values else {
                        panic!("retain must preserve economical holey storage");
                    };
                    assert_eq!(entries.slots.as_ptr(), slots);
                }
            }
        }
    }

    #[test]
    fn retain_migrates_only_when_live_occupancy_requires_it() {
        for rejected_prefix in [1_u32, 63, 64, 65, 127, 128] {
            let mut values = dense(128);
            let mut visits = Vec::new();
            values.retain(|index, _, value| {
                visits.push(*index);
                *value += 1;
                *index >= rejected_prefix
            });
            assert_eq!(visits, (0..128).collect::<Vec<_>>());
            assert_eq!(values.len(), (128 - rejected_prefix) as usize);
            match &values {
                IndexedValues::Holey(entries) => {
                    assert!(rejected_prefix <= 64);
                    assert!(entries.is_bounded());
                    assert!(entries.slots.capacity() <= 2 * entries.live);
                }
                IndexedValues::Dictionary(_) => assert!((65..128).contains(&rejected_prefix)),
                IndexedValues::Packed(entries) => {
                    assert_eq!(rejected_prefix, 128);
                    assert_eq!(entries.capacity(), 0);
                }
                IndexedValues::Queue(_) => unreachable!("retain uses ordinary indexed storage"),
            }
            for index in 0..128 {
                assert_eq!(
                    values.get(&index).map(|entry| *entry.1),
                    (index >= rejected_prefix).then_some(u64::from(index) + 1)
                );
            }
        }
    }

    #[test]
    fn array_index_suffix_never_visits_the_prefix_and_leaves_later_keys_on_panic() {
        let mut packed = dense(192);
        assert_eq!(packed.shift_dense(192), Some(0));
        let mut holey = dense(192);
        assert_eq!(holey.remove_value(&174), Some(174));
        let mut dictionary = dense(192);
        dictionary.insert_value(u32::MAX - 1, 200);
        for mut values in [dense(192), packed, holey, dictionary] {
            let before = values.index_keys_from(0);
            let mut visits = Vec::new();
            let result = catch_unwind(AssertUnwindSafe(|| {
                values.retain_from(171, |&index, _, _| {
                    visits.push(index);
                    assert_ne!(index, 173, "deliberate predicate panic");
                    false
                });
            }));
            assert!(result.is_err());
            assert_eq!(visits, [171, 172, 173]);
            let mut expected = before;
            expected.drain(171..173);
            assert_eq!(values.index_keys_from(0), expected);
        }
    }

    #[test]
    fn retain_drop_panics_match_btree_before_and_after_sparse_migration() {
        use std::cell::RefCell;

        struct Owned {
            index: u32,
            panic_at: u32,
            drops: Rc<RefCell<Vec<u32>>>,
        }
        impl Drop for Owned {
            fn drop(&mut self) {
                self.drops.borrow_mut().push(self.index);
                assert_ne!(self.index, self.panic_at, "deliberate destructor panic");
            }
        }
        for panic_at in [1_u32, 31, 42, 43, 63] {
            let actual_drops = Rc::new(RefCell::new(Vec::new()));
            let expected_drops = Rc::new(RefCell::new(Vec::new()));
            let mut actual = IndexedValues::new();
            let mut expected = BTreeMap::new();
            for index in 0..64_u32 {
                actual.insert(
                    index,
                    (
                        index.to_string(),
                        Owned {
                            index,
                            panic_at,
                            drops: Rc::clone(&actual_drops),
                        },
                    ),
                );
                expected.insert(
                    index,
                    (
                        index.to_string(),
                        Owned {
                            index,
                            panic_at,
                            drops: Rc::clone(&expected_drops),
                        },
                    ),
                );
            }
            let mut actual_visits = Vec::new();
            let mut expected_visits = Vec::new();
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    actual.retain(|index, _, _| {
                        actual_visits.push(*index);
                        index % 4 == 0
                    });
                }))
                .is_err()
            );
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    expected.retain(|index, _| {
                        expected_visits.push(*index);
                        index % 4 == 0
                    });
                }))
                .is_err()
            );
            assert_eq!(actual_visits, expected_visits);
            assert_eq!(*actual_drops.borrow(), *expected_drops.borrow());
            assert_eq!(actual.len(), expected.len());
            for index in 0..64 {
                assert_eq!(actual.contains_key(&index), expected.contains_key(&index));
            }
            if panic_at < 43 {
                let IndexedValues::Holey(entries) = &actual else {
                    panic!("the partial map is still at least half occupied");
                };
                assert!(entries.is_bounded());
                assert!(entries.slots.capacity() <= 2 * entries.live);
            } else {
                assert!(matches!(actual, IndexedValues::Dictionary(_)));
            }
            drop(actual);
            drop(expected);
            assert_eq!(*actual_drops.borrow(), *expected_drops.borrow());
            assert_eq!(actual_drops.borrow().len(), 64);
        }
    }

    #[test]
    fn retained_holes_preserve_parent_exact_order_and_wire_bytes() {
        use super::super::{OrderedStringMap, canonical_array_index};
        use crate::js_string::JsString;

        let mut actual = OrderedStringMap::new();
        let lone = JsString::from_code_units(&[0xd800]);
        actual.insert("z".into(), 900_i64);
        actual.insert_exact(lone.clone(), 901);
        actual.insert("a".into(), 902);
        for index in 0..128 {
            actual.insert(index.to_string(), i64::from(index));
        }
        let mut expected = actual.clone();
        expected.array_entries.promote();
        for map in [&mut actual, &mut expected] {
            map.retain(|key, value| {
                *value += 10;
                canonical_array_index(key).is_none_or(|index| index % 2 == 0)
            });
        }
        assert!(matches!(actual.array_entries, IndexedValues::Holey(_)));
        assert_eq!(actual, expected);
        assert_eq!(actual.exact_keys(), expected.exact_keys());
        // The String-key retain API does not visit exact-only sidecar keys.
        assert_eq!(actual.get_exact(&lone), Some(&901));
        assert_eq!(
            serde_json::to_string(&actual).unwrap(),
            serde_json::to_string(&expected).unwrap()
        );
        let wire = serde_json::to_string(&actual).unwrap();
        let decoded: OrderedStringMap<i64> = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, actual);
    }

    #[test]
    fn wave12g_zero_string_dense_storage_layout_and_static_key_limit_spill() {
        use super::super::OrderedStringMap;

        // Dense carriers store pure V without per-element String keys.
        assert_eq!(
            std::mem::size_of::<QueueValues<u64>>(),
            std::mem::size_of::<std::collections::VecDeque<u64>>()
        );
        assert_eq!(
            std::mem::size_of::<HoleyValues<u64>>(),
            std::mem::size_of::<Vec<Option<u64>>>() + std::mem::size_of::<usize>()
        );

        let mut map = OrderedStringMap::new();
        for index in 0..256_u32 {
            assert_eq!(map.insert_index(index, u64::from(index) * 3), None);
        }
        let IndexedValues::Packed(entries) = &map.array_entries else {
            panic!("dense insert_index must stay Packed");
        };
        assert_eq!(entries.len(), 256);
        let addr0 = (&entries[0] as *const u64) as usize;
        let addr1 = (&entries[1] as *const u64) as usize;
        assert_eq!(
            addr1 - addr0,
            std::mem::size_of::<u64>(),
            "Packed<V> must have element stride == size_of::<V>() with no inline String"
        );

        // Static key pages across page and mid-table boundaries are canonical and pointer-stable.
        for index in [
            0_u32,
            63,
            64,
            4095,
            4096,
            32_767,
            32_768,
            STATIC_INDEX_KEY_LIMIT - 1,
        ] {
            let k1 = static_index_key(index);
            let k2 = static_index_key(index);
            assert_eq!(k1.as_str(), index.to_string());
            assert_eq!(k1.as_ptr(), k2.as_ptr());
        }

        // Key pointers survive Packed -> Dictionary spill at STATIC_INDEX_KEY_LIMIT.
        let key_ptr_10 = map.array_entries.get(&10).unwrap().0.as_ptr();
        assert_eq!(map.insert_index(STATIC_INDEX_KEY_LIMIT, 999), None);
        assert!(matches!(map.array_entries, IndexedValues::Dictionary(_)));
        assert_eq!(map.array_entries.get(&10).unwrap().0.as_ptr(), key_ptr_10);
        assert_eq!(map.get_index(STATIC_INDEX_KEY_LIMIT), Some(&999));
        assert_eq!(map.get(&STATIC_INDEX_KEY_LIMIT.to_string()), Some(&999));
        let limit_key_ptr = map
            .array_entries
            .get(&STATIC_INDEX_KEY_LIMIT)
            .unwrap()
            .0
            .as_ptr();
        assert_eq!(map.insert_index(STATIC_INDEX_KEY_LIMIT, 1000), Some(999));
        assert_eq!(
            map.array_entries
                .get(&STATIC_INDEX_KEY_LIMIT)
                .unwrap()
                .0
                .as_ptr(),
            limit_key_ptr
        );
        assert_eq!(map.remove_index(STATIC_INDEX_KEY_LIMIT), Some(1000));
        assert_eq!(map.get_index(STATIC_INDEX_KEY_LIMIT), None);
        assert_eq!(
            map.values().copied().collect::<Vec<_>>(),
            (0..256_u64).map(|i| i * 3).collect::<Vec<_>>()
        );
        assert_eq!(
            map.values_unordered().copied().collect::<Vec<_>>(),
            (0..256_u64).map(|i| i * 3).collect::<Vec<_>>()
        );
        let wire = serde_json::to_string(&map).unwrap();
        let decoded: OrderedStringMap<u64> = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, map);
    }
}

#[cfg(test)]
mod capacity_tests;
