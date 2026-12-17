//! Runtime string value backing with UTF-16 lone-surrogate support
//! (bd-neika, relocated from `franken-engine` for bd-2vzgi).
//!
//! This module is the single canonical definition of [`JsString`] for both
//! the extracted `franken-core` runtime and the `franken-engine` interpreter
//! (which re-exports it as `frankenengine_engine::js_string`). Keeping one
//! definition below the engine in the dependency graph is what lets the
//! engine ↔ core differential oracle compare lone-surrogate observables
//! exactly instead of through the lossy UTF-8 projection.
//!
//! ECMAScript strings are sequences of UTF-16 code units, including unpaired
//! ("lone") surrogates. The interpreter previously stored string values as
//! `Arc<str>` (valid UTF-8 only), which cannot represent a lone surrogate:
//! `"😀".charAt(0)` was forced to the U+FFFD lossy projection,
//! `String.fromCharCode(0xD83D)` degraded to NUL, and JSON round-trips of
//! lone surrogates were impossible.
//!
//! [`JsString`] closes that gap with a dual representation:
//!
//! - `utf8` is always present. For well-formed strings it is the exact
//!   content; for strings containing lone surrogates it is the
//!   `String::from_utf16_lossy` projection (each lone surrogate rendered as
//!   U+FFFD). [`Deref`]`<Target = str>`, [`fmt::Display`], and `AsRef<str>`
//!   expose this projection, so byte-oriented and display-oriented callers
//!   keep the exact pre-existing behaviour for well-formed strings. A long
//!   concatenation of well-formed strings keeps its two parts and joins
//!   their bytes on first read (bd-9vouw.468); [`JsString::len`],
//!   [`JsString::utf16_len`] and memory estimates
//!   ([`JsString::retained_bytes`]) do not join it.
//! - `shape` is `Exact(units)`, the exact UTF-16 code units, **iff** the
//!   sequence contains at least one unpaired surrogate (the canonical
//!   invariant), and otherwise `WellFormed { utf16_len }`: the UTF-16 length,
//!   counted once when the string is built, so `length` and indexing do not
//!   rescan the text (bd-9vouw.467). Exact-semantics callers use
//!   [`JsString::encode_utf16`] / [`JsString::code_units_vec`]. Because the
//!   inherent `encode_utf16` shadows `str::encode_utf16` reached through
//!   `Deref`, existing UTF-16-indexing call sites observe exact code units
//!   automatically.
//!
//! # Canonical invariant
//!
//! `shape` is `Exact(units)` ⇔ the logical string contains ≥ 1 lone
//! surrogate, and then `utf8 == String::from_utf16_lossy(units)`; otherwise
//! it is `WellFormed` with `utf8`'s UTF-16 length. Constructors enforce this
//! ([`JsString::from_code_units`] re-checks well-formedness, which also means
//! an adjacent high+low surrogate pair produced by concatenation *heals* into
//! the supplementary code point, per ES string-concatenation semantics).
//!
//! Under the invariant the derived `PartialEq`/`Eq`/`Ord` are semantically
//! correct and deterministic (the UTF-8 bytes compare by content whether
//! they are one buffer or a concatenation): a well-formed string can never
//! equal a string holding a lone surrogate (their `shape` fields differ), and two
//! lone-surrogate strings compare by projection first with the exact units as
//! tiebreak. For well-formed strings, ordering and equality are exactly the
//! previous `Arc<str>` byte semantics, so no existing content hash, golden,
//! or sort order changes.
//!
//! # Serialization
//!
//! Well-formed strings serialize as plain strings — byte-identical to the
//! previous `Arc<str>` wire format, preserving every existing artifact hash.
//! Lone-surrogate strings serialize as a single-entry map
//! `{"$wtf16": [code units...]}`, which keeps distinct lone-surrogate strings
//! distinct on the wire (hash injectivity) while remaining unambiguous to
//! deserialize in self-describing formats.
//!
//! # Known boundaries (documented, fail-safe)
//!
//! - Runtime heap property maps still use `String` (UTF-8): using a
//!   lone-surrogate string as a property key routes through the lossy
//!   projection. [`ExactPropertyMap`] provides the wire-safe exact-key carrier
//!   for the staged bd-b12xs migration; runtime integration remains a later
//!   child.
//! - `franken-core` and `franken-engine` quoted source literals now preserve
//!   lone-surrogate escapes exactly through AST/IR lowering (bd-vltnh).
//!   Template-literal quasis and exact module-specifier metadata remain
//!   separate compatibility boundaries.
//! - Relational ordering: the derived [`Ord`] remains projection-first (with
//!   exact units as tiebreak) for deterministic collections and wire/hash
//!   stability. ES relational semantics — lexicographic over exact UTF-16
//!   code units — are provided separately by [`JsString::utf16_cmp`], which
//!   the engine's relational operators use (bd-rdnhc).

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::deterministic_serde::CanonicalValue;

mod access;
mod flat_search;
mod rope_compare;
mod rope_units;
mod search;

/// Serde map key marking the exact-code-unit payload of a string that
/// contains lone surrogates. Well-formed strings serialize as plain strings.
const WTF16_MAP_KEY: &str = "$wtf16";

/// Interpreter string payload: UTF-8 fast path plus exact UTF-16 code units
/// when (and only when) the content contains a lone surrogate.
///
/// Stored in 16 bytes: ordinary ASCII strings live directly in `Text::Ascii(Arc<str>)`
/// (`utf16_len == len()` with zero extra indirection or allocation), while
/// weakly tracked strings, non-ASCII strings, ropes / sparsely-indexed leaves,
/// and lone-surrogate exact-code-unit strings share a single thin
/// `Arc<ComplexText>` packed into `Arc<str>`'s null niche.
///
/// See the module docs for the canonical invariant and the equality /
/// ordering / serialization contracts.
#[derive(Clone)]
pub struct JsString {
    /// 16-byte compact UTF-8 / shape representation.
    utf8: Text,
}

// Keep JsString compact at 16 bytes (down from 32B) so Value and string-bearing
// tables stay dense in L1/L2 cache.
const _: () = assert!(std::mem::size_of::<JsString>() == 16);

/// A weak reference to the fixed-size string header. A weak reference to
/// the underlying `Arc<str>` would pin its entire allocation after the last
/// strong owner went away. This one cannot keep the payload or index alive.
#[derive(Clone, Debug)]
pub struct WeakJsString(std::sync::Weak<ComplexText>);

impl WeakJsString {
    /// Recover the exact string, including any unpaired UTF-16 units.
    pub fn upgrade(&self) -> Option<JsString> {
        Some(JsString {
            utf8: Text::Complex(self.0.upgrade()?),
        })
    }

    /// Test live allocation identity. Equal text from a different owner
    /// cannot authorize reuse, even if its lossy projection is identical.
    pub fn is_owner(&self, candidate: &JsString) -> bool {
        self.upgrade()
            .is_some_and(|live| live.utf8.shares_storage(&candidate.utf8))
    }
}

/// Concatenations shorter than this many UTF-8 bytes are copied into one
/// buffer; so is an append whose result's last piece stays within it, and a
/// prepend whose first piece does. Copying at most this much per `+` keeps
/// each append constant time while concatenation nodes stay a small fraction
/// of the bytes they join.
const CONCAT_COPY_MAX_BYTES: usize = 1024;

/// Bytes one concatenation node occupies, with its `Arc` counters: the cost
/// per node that [`JsString::retained_bytes`] charges.
pub const CONCAT_NODE_BYTES: usize =
    std::mem::size_of::<ComplexText>() + 2 * std::mem::size_of::<usize>();

/// Compact 16-byte backing for [`JsString`]:
/// - `Ascii(Arc<str>)` for flat well-formed ASCII (`utf16_len == bytes.len()`),
///   keeping the exact `Arc<str>` single-allocation representation.
/// - `Complex(Arc<ComplexText>)` for tracked ASCII, non-ASCII, lazy concatenation
///   ropes / indexed flat leaves, and lone-surrogate exact-unit strings.
///
/// 16 bytes total: the thin `Complex` `Arc` sits beside `Ascii`'s null niche.
#[derive(Clone)]
enum Text {
    Ascii(Arc<str>),
    Complex(Arc<ComplexText>),
}

/// Out-of-line representation for tracked ASCII, non-ASCII, concatenation ropes /
/// sparsely-indexed flat leaves, and lone-surrogate strings.
enum ComplexText {
    /// Only strings explicitly given weak observers need this indirection.
    TrackedAscii(Arc<str>),
    /// Well-formed flat non-ASCII string (`utf16_len != utf8.len()`).
    NonAscii { utf8: Arc<str>, utf16_len: usize },
    /// Well-formed concatenation rope node or sparsely-indexed flat leaf.
    Concat { node: Concat, utf16_len: usize },
    /// String containing >= 1 unpaired UTF-16 surrogate: `utf8` is the U+FFFD
    /// lossy projection and `units` are the exact UTF-16 code units.
    /// Clones share the enclosing Arc. The units never escape it, so a
    /// completed Vec can supply the backing allocation directly.
    Exact { utf8: Arc<str>, units: Box<[u16]> },
}

/// Two well-formed strings joined, with what readers and memory accounting
/// need without joining them.
struct Concat {
    /// The two parts, until the node is joined: from then on the joined bytes
    /// are all it keeps, so a string read between appends does not retain
    /// every earlier joined copy through the chain.
    parts: Mutex<Option<[JsString; 2]>>,
    /// UTF-8 length of the joined bytes.
    byte_len: usize,
    /// The nodes and pieces under this node, fixed when it is built.
    tree: ConcatParts,
    /// The joined bytes, made on first read. An indexed flat leaf starts
    /// published and has no parts; its tree counts one piece and no joins.
    joined: OnceLock<Arc<str>>,
    /// Bounded UTF-16 lookup, reserved before the string enters the heap.
    index: access::SparseIndex,
    /// Index storage retained by children, or this node after joining.
    index_bytes: usize,
}

/// The concatenation nodes and flat pieces a string built by
/// [`JsString::concat`] was made of, counted once per occurrence (a subtree
/// shared by both parts counts twice). All zero for a flat string.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConcatParts {
    pub nodes: usize,
    pub pieces: usize,
    pub piece_bytes: usize,
}

impl ConcatParts {
    /// The counts for a node over `left` and `right`.
    fn joining(left: &JsString, right: &JsString) -> Self {
        let [left, right] = [left, right].map(|part| match part.utf8.concat_node() {
            None => Self {
                nodes: 0,
                pieces: 1,
                piece_bytes: part.utf8.len(),
            },
            Some(node) => node.tree,
        });
        Self {
            nodes: left.nodes.saturating_add(right.nodes).saturating_add(1),
            pieces: left.pieces.saturating_add(right.pieces),
            piece_bytes: left.piece_bytes.saturating_add(right.piece_bytes),
        }
    }
}

impl Text {
    #[inline]
    pub(super) fn concat_node(&self) -> Option<&Concat> {
        match self {
            Self::Complex(complex) => match complex.as_ref() {
                ComplexText::Concat { node, .. } => Some(node),
                ComplexText::TrackedAscii(_)
                | ComplexText::NonAscii { .. }
                | ComplexText::Exact { .. } => None,
            },
            Self::Ascii(_) => None,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn concat_arc(&self) -> Option<&Arc<ComplexText>> {
        match self {
            Self::Complex(complex) if matches!(complex.as_ref(), ComplexText::Concat { .. }) => {
                Some(complex)
            }
            _ => None,
        }
    }

    #[inline]
    pub(super) fn exact_units(&self) -> Option<&[u16]> {
        match self {
            Self::Complex(complex) => match complex.as_ref() {
                ComplexText::Exact { units, .. } => Some(units),
                ComplexText::TrackedAscii(_)
                | ComplexText::NonAscii { .. }
                | ComplexText::Concat { .. } => None,
            },
            Self::Ascii(_) => None,
        }
    }

    #[inline]
    pub(super) fn into_flat_or_concat(self) -> Result<Arc<str>, Arc<ComplexText>> {
        match self {
            Self::Ascii(text) => Ok(text),
            Self::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(utf8)
                | ComplexText::NonAscii { utf8, .. }
                | ComplexText::Exact { utf8, .. } => Ok(Arc::clone(utf8)),
                ComplexText::Concat { .. } => Err(complex),
            },
        }
    }

    /// Reuse the thin Arc carrier for non-ASCII leaves and indexed flat leaves
    /// without widening JsString or Value. Ordinary ASCII strings keep the
    /// inline `Arc<str>` representation with zero extra indirection.
    #[inline]
    fn well_formed(text: Arc<str>, utf16_len: usize) -> Self {
        if text.len() == utf16_len {
            return Self::Ascii(text);
        }
        // Mirror `access::SparseIndex::supports_text`: short/copy-sized and
        // pure 3-byte BMP strings never allocate a sparse UTF-16 index.
        if text.len() <= CONCAT_COPY_MAX_BYTES
            || utf16_len < 512
            || utf16_len.checked_mul(3) == Some(text.len())
        {
            return Self::Complex(Arc::new(ComplexText::NonAscii {
                utf8: text,
                utf16_len,
            }));
        }
        Self::well_formed_slow(text, utf16_len)
    }

    #[cold]
    fn well_formed_slow(text: Arc<str>, utf16_len: usize) -> Self {
        if !access::SparseIndex::supports_text(&text, utf16_len) {
            return Self::Complex(Arc::new(ComplexText::NonAscii {
                utf8: text,
                utf16_len,
            }));
        }
        let byte_len = text.len();
        let index_bytes = CONCAT_NODE_BYTES
            .saturating_add(access::SparseIndex::reserved_bytes(byte_len, utf16_len));
        Self::Complex(Arc::new(ComplexText::Concat {
            node: Concat {
                parts: Mutex::new(None),
                byte_len,
                tree: ConcatParts {
                    nodes: 0,
                    pieces: 1,
                    piece_bytes: byte_len,
                },
                joined: OnceLock::from(text),
                index: access::SparseIndex::default(),
                index_bytes,
            },
            utf16_len,
        }))
    }

    #[inline]
    fn exact(utf8: Arc<str>, units: Box<[u16]>) -> Self {
        Self::Complex(Arc::new(ComplexText::Exact { utf8, units }))
    }

    fn index_bytes(&self) -> usize {
        match self.concat_node() {
            None => 0,
            Some(node) => node.index_bytes,
        }
    }

    /// A single buffer, including one carrying a sparse UTF-16 index.
    fn is_leaf(&self) -> bool {
        match self.concat_node() {
            None => true,
            Some(node) => node.tree.nodes == 0,
        }
    }

    /// The UTF-8 length, without joining.
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Ascii(text) => text.len(),
            Self::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(utf8)
                | ComplexText::NonAscii { utf8, .. }
                | ComplexText::Exact { utf8, .. } => utf8.len(),
                ComplexText::Concat { node, .. } => node.byte_len,
            },
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Ascii(text) => text,
            Self::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(utf8)
                | ComplexText::NonAscii { utf8, .. }
                | ComplexText::Exact { utf8, .. } => utf8,
                ComplexText::Concat { node, .. } => node.joined_text(),
            },
        }
    }

    /// The same bytes, as one buffer when this concatenation was already
    /// joined, so a new node does not keep the old one alive.
    fn settled(&self, utf16_len: usize) -> Self {
        match self.concat_node() {
            Some(node) if node.tree.nodes == 0 => self.clone(),
            Some(node) => match node.joined.get() {
                Some(joined) => Self::well_formed(Arc::clone(joined), utf16_len),
                None => self.clone(),
            },
            None => self.clone(),
        }
    }
}

impl Deref for Text {
    type Target = str;

    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for Text {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Ascii(left), Self::Ascii(right)) => {
                Arc::ptr_eq(left, right) || left.as_bytes() == right.as_bytes()
            }
            _ => self.len() == other.len() && self.cmp_streaming(other).is_eq(),
        }
    }
}

impl Eq for Text {}

impl PartialOrd for Text {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Text {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::Ascii(left), Self::Ascii(right)) => {
                if Arc::ptr_eq(left, right) {
                    std::cmp::Ordering::Equal
                } else {
                    left.as_bytes().cmp(right.as_bytes())
                }
            }
            _ => self.cmp_streaming(other),
        }
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl PartialEq for JsString {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (&self.utf8, &other.utf8) {
            (Text::Ascii(left), Text::Ascii(right)) => {
                Arc::ptr_eq(left, right) || left.as_bytes() == right.as_bytes()
            }
            (Text::Complex(left), Text::Complex(right)) if Arc::ptr_eq(left, right) => true,
            (Text::Ascii(left), Text::Complex(right)) => match right.as_ref() {
                ComplexText::TrackedAscii(bytes) => left == bytes,
                ComplexText::Concat { node, utf16_len }
                    if *utf16_len == node.byte_len && node.byte_len == left.len() =>
                {
                    other.utf8.eq_str_streaming(left)
                }
                _ => false,
            },
            (Text::Complex(left), Text::Ascii(right)) => match left.as_ref() {
                ComplexText::TrackedAscii(bytes) => bytes == right,
                ComplexText::Concat { node, utf16_len }
                    if *utf16_len == node.byte_len && node.byte_len == right.len() =>
                {
                    self.utf8.eq_str_streaming(right)
                }
                _ => false,
            },
            (Text::Complex(left), Text::Complex(right)) => match (left.as_ref(), right.as_ref()) {
                (
                    ComplexText::Exact {
                        units: left_units, ..
                    },
                    ComplexText::Exact {
                        units: right_units, ..
                    },
                ) => left_units == right_units,
                (ComplexText::Exact { .. }, _) | (_, ComplexText::Exact { .. }) => false,
                _ => {
                    self.utf16_len() == other.utf16_len()
                        && self.utf8.len() == other.utf8.len()
                        && self.utf8.cmp_streaming(&other.utf8).is_eq()
                }
            },
        }
    }
}

impl Eq for JsString {}

impl PartialOrd for JsString {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JsString {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (&self.utf8, &other.utf8) {
            (Text::Ascii(left), Text::Ascii(right)) => {
                if Arc::ptr_eq(left, right) {
                    std::cmp::Ordering::Equal
                } else {
                    left.as_bytes().cmp(right.as_bytes())
                }
            }
            (Text::Complex(left), Text::Complex(right)) if Arc::ptr_eq(left, right) => {
                std::cmp::Ordering::Equal
            }
            _ => self.utf8.cmp(&other.utf8).then_with(|| {
                match (self.utf8.exact_units(), other.utf8.exact_units()) {
                    (None, None) => std::cmp::Ordering::Equal,
                    (None, Some(_)) => std::cmp::Ordering::Less,
                    (Some(_), None) => std::cmp::Ordering::Greater,
                    (Some(left_units), Some(right_units)) => left_units.cmp(right_units),
                }
            }),
        }
    }
}

impl Concat {
    fn new(left: JsString, right: JsString) -> Self {
        let byte_len = left.utf8.len() + right.utf8.len();
        let units = left.utf16_len() + right.utf16_len();
        // Joining releases owned children before this node builds its index.
        // A maximum reserves both retained states without charging a future
        // table at every ancestor of a skewed append chain.
        let index_bytes = left
            .utf8
            .index_bytes()
            .saturating_add(right.utf8.index_bytes())
            .max(access::SparseIndex::reserved_bytes(byte_len, units));
        Self {
            byte_len,
            tree: ConcatParts::joining(&left, &right),
            parts: Mutex::new(Some([left, right])),
            joined: OnceLock::new(),
            index: access::SparseIndex::default(),
            index_bytes,
        }
    }

    /// The two parts, or `None` once the node is joined.
    fn parts(&self) -> Option<[JsString; 2]> {
        self.parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn joined_text(&self) -> &str {
        if let Some(joined) = self.joined.get() {
            return joined;
        }
        let joined = self.joined.get_or_init(|| self.join());
        // Released only after `joined` is set: a reader that finds no parts
        // finds the joined bytes. Dropped outside the lock.
        self.release_parts();
        joined
    }

    /// Another reader can see the published buffer before its publisher
    /// releases the children. Index initialization also calls this method,
    /// so those owned children cannot overlap its retained checkpoint table.
    fn release_parts(&self) {
        let parts = self
            .parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(parts);
    }

    /// Continue a join after its cache check missed. Another reader may
    /// publish the joined buffer and release the children before we lock
    /// `parts`; in that case those bytes still have to enter the parent.
    fn queue_parts_or_joined(&self, text: &mut String, pending: &mut Vec<JsString>) {
        if let Some([left, right]) = self.parts() {
            pending.push(right);
            pending.push(left);
        } else {
            text.push_str(
                self.joined
                    .get()
                    .expect("concatenation parts are released only after publication"),
            );
        }
    }

    /// The bytes of every piece, left to right, gathered with an explicit
    /// stack: a string appended to many times is a chain that deep.
    fn join(&self) -> Arc<str> {
        let mut text = String::with_capacity(self.byte_len);
        let mut pending: Vec<JsString> = Vec::new();
        if let Some([left, right]) = self.parts() {
            pending.push(right);
            pending.push(left);
        }
        while let Some(part) = pending.pop() {
            match &part.utf8 {
                Text::Ascii(flat) => text.push_str(flat),
                Text::Complex(complex) => match complex.as_ref() {
                    ComplexText::TrackedAscii(utf8)
                    | ComplexText::NonAscii { utf8, .. }
                    | ComplexText::Exact { utf8, .. } => text.push_str(utf8),
                    ComplexText::Concat { node, .. } => match node.joined.get() {
                        Some(joined) => text.push_str(joined),
                        None => node.queue_parts_or_joined(&mut text, &mut pending),
                    },
                },
            }
        }
        Arc::from(text)
    }
}

impl Drop for ComplexText {
    /// Releases a chain of uniquely owned nodes one at a time; the recursive
    /// drop glue would overflow the stack on a long append chain.
    fn drop(&mut self) {
        let Self::Concat { node, .. } = self else {
            return;
        };
        let mut pending: Vec<[JsString; 2]> = Vec::new();
        let mut next = node
            .parts
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        while let Some(parts) = next {
            for part in parts {
                if let Text::Complex(complex) = part.utf8
                    && let Some(mut complex) = Arc::into_inner(complex)
                    && let ComplexText::Concat { node, .. } = &mut complex
                    && let Some(inner) = node
                        .parts
                        .get_mut()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take()
                {
                    pending.push(inner);
                }
            }
            next = pending.pop();
        }
    }
}

// Preserve the historical Debug shape (`utf8`, `units`): the cached length
// is derived metadata, not an observable.
impl fmt::Debug for JsString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsString")
            .field("utf8", &self.utf8)
            .field("units", &self.utf8.exact_units())
            .finish()
    }
}

impl JsString {
    /// Observe an existing header without allocating one or pinning a flat
    /// ASCII buffer. An untracked string remains untracked on this path.
    pub fn weak_handle(&self) -> Option<WeakJsString> {
        match &self.utf8 {
            Text::Ascii(_) => None,
            Text::Complex(header) => Some(WeakJsString(Arc::downgrade(header))),
        }
    }

    /// Return the string and a weak observer without copying or joining it.
    /// Only the returned owner and its clones keep the observer live for a
    /// previously inline ASCII string. Other representations reuse their
    /// existing header. No byte buffer is kept alive by the observer.
    pub fn with_weak_handle(self) -> (Self, WeakJsString) {
        let header = match self.utf8 {
            Text::Ascii(bytes) => Arc::new(ComplexText::TrackedAscii(bytes)),
            Text::Complex(header) => header,
        };
        let weak = WeakJsString(Arc::downgrade(&header));
        let owner = Self {
            utf8: Text::Complex(header),
        };
        (owner, weak)
    }

    #[inline]
    fn empty_utf8() -> Arc<str> {
        static EMPTY: OnceLock<Arc<str>> = OnceLock::new();
        Arc::clone(EMPTY.get_or_init(|| Arc::from("")))
    }

    /// The empty string.
    #[inline]
    pub fn empty() -> Self {
        Self {
            utf8: Text::Ascii(Self::empty_utf8()),
        }
    }

    /// Decode one Latin-1 character per byte. Every character is in the
    /// BMP, so the input length is also the exact JavaScript length.
    pub fn from_latin1_bytes(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::empty();
        }
        let text: String = bytes.iter().copied().map(char::from).collect();
        Self {
            utf8: Text::well_formed(Arc::from(text), bytes.len()),
        }
    }

    /// Construct a `JsString` from a string slice already known to be pure ASCII,
    /// skipping the redundant `is_ascii()` byte scan on hot ASCII string builders.
    #[inline]
    pub fn from_well_formed_ascii(text: &str) -> Self {
        debug_assert!(text.is_ascii());
        if text.is_empty() {
            return Self::empty();
        }
        Self {
            utf8: Text::Ascii(Arc::from(text)),
        }
    }

    /// A well-formed string, its UTF-16 length counted from the UTF-8 bytes
    /// without decoding: ASCII is one unit per byte, otherwise every byte
    /// that starts a character is one unit and a four-byte lead (a
    /// supplementary character) one more.
    fn well_formed(utf8: Arc<str>) -> Self {
        const HIGH: u64 = 0x8080_8080_8080_8080;
        if utf8.is_ascii() {
            return Self {
                utf8: Text::Ascii(utf8),
            };
        }
        // Bit 7 counts every byte except 10xxxxxx. Bit 6 counts the
        // second code unit of each 1111xxxx lead. We only inspect the
        // high bit after shifting by at most three, so neighboring bytes
        // cannot affect those tests, even across a word boundary. A
        // scalar split across words is counted at its lead byte.
        let (words, tail) = utf8.as_bytes().as_chunks::<8>();
        let count = words.iter().fold(0usize, |count, &bytes| {
            let word = u64::from_ne_bytes(bytes);
            let high = word & HIGH;
            let leads = high & (word << 1);
            let continuations = high ^ leads;
            let pairs = leads & (word << 2) & (word << 3);
            let units = (HIGH ^ continuations) | (pairs >> 1);
            count + units.count_ones() as usize
        });
        let utf16_len = tail.iter().fold(count, |count, &byte| {
            count + usize::from(byte & 0xC0 != 0x80) + usize::from(byte >= 0xF0)
        });
        Self {
            utf8: Text::well_formed(utf8, utf16_len),
        }
    }

    /// Build from exact UTF-16 code units, enforcing the canonical
    /// invariant. Adjacent high+low surrogate units combine into their
    /// supplementary code point (concatenation healing); only genuinely
    /// unpaired surrogates cause the exact-unit backing to be retained.
    pub fn from_code_units(units: &[u16]) -> Self {
        Self::normalize_code_units(Cow::Borrowed(units))
    }

    fn normalize_code_units(units: Cow<'_, [u16]>) -> Self {
        // Check full units before narrowing. A non-ASCII scalar or even a
        // lone surrogate can have an ASCII low byte. Reducing one block at
        // a time lets mixed text fall back at the first non-ASCII block.
        if units.len() >= 64 {
            let (blocks, tail) = units.as_chunks::<32>();
            if blocks
                .iter()
                .all(|block| block.iter().fold(0u16, |bits, &unit| bits | unit) < 128)
                && tail.iter().all(|&unit| unit < 128)
            {
                let bytes: Vec<u8> = units.iter().map(|unit| unit.to_le_bytes()[0]).collect();
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    return Self::from_well_formed_ascii(text);
                }
            }
        }
        match String::from_utf16(&units) {
            Ok(text) => Self {
                utf8: Text::well_formed(Arc::from(text), units.len()),
            },
            Err(_) => Self {
                utf8: Text::exact(
                    Arc::from(String::from_utf16_lossy(&units)),
                    units.into_owned().into_boxed_slice(),
                ),
            },
        }
    }

    /// True when the content is well-formed UTF-16 (no lone surrogates), in
    /// which case the UTF-8 projection is exact.
    #[inline]
    pub fn is_well_formed(&self) -> bool {
        self.utf8.exact_units().is_none()
    }

    /// True when the content is ASCII: one UTF-16 unit per UTF-8 byte.
    #[inline]
    fn is_ascii_text(&self) -> bool {
        match &self.utf8 {
            Text::Ascii(_) => true,
            Text::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(_) => true,
                ComplexText::Concat { node, utf16_len } => *utf16_len == node.byte_len,
                ComplexText::NonAscii { .. } | ComplexText::Exact { .. } => false,
            },
        }
    }

    /// Exact `&str` view, available only for well-formed content. Callers
    /// that can tolerate the U+FFFD projection should use [`Deref`] /
    /// [`JsString::as_utf8_projection`] instead.
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match &self.utf8 {
            Text::Ascii(text) => Some(text),
            Text::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(utf8) | ComplexText::NonAscii { utf8, .. } => Some(utf8),
                ComplexText::Concat { node, .. } => Some(node.joined_text()),
                ComplexText::Exact { .. } => None,
            },
        }
    }

    /// The UTF-8 projection: exact for well-formed content, lossy
    /// (lone surrogates → U+FFFD) otherwise.
    #[inline]
    pub fn as_utf8_projection(&self) -> &str {
        &self.utf8
    }

    /// Exact UTF-16 code units.
    ///
    /// This inherent method intentionally shadows `str::encode_utf16`
    /// reachable through `Deref`, so UTF-16-indexing call sites observe the
    /// real code units (including lone surrogates) rather than the lossy
    /// projection's units.
    #[inline]
    pub fn encode_utf16(&self) -> CodeUnits<'_> {
        let (inner, remaining) = match &self.utf8 {
            Text::Ascii(text) => (CodeUnitsInner::Ascii(text.as_bytes().iter()), text.len()),
            Text::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(text) => {
                    (CodeUnitsInner::Ascii(text.as_bytes().iter()), text.len())
                }
                ComplexText::NonAscii { utf8, utf16_len } => {
                    (CodeUnitsInner::WellFormed(utf8.encode_utf16()), *utf16_len)
                }
                ComplexText::Concat { node, utf16_len } => {
                    let inner = if let Some(joined) = node.joined.get() {
                        if *utf16_len == node.byte_len {
                            CodeUnitsInner::Ascii(joined.as_bytes().iter())
                        } else {
                            CodeUnitsInner::WellFormed(joined.encode_utf16())
                        }
                    } else {
                        CodeUnitsInner::Rope(rope_units::RopeUnits::new(self))
                    };
                    (inner, *utf16_len)
                }
                ComplexText::Exact { units, .. } => {
                    (CodeUnitsInner::Exact(units.iter().copied()), units.len())
                }
            },
        };
        CodeUnits { inner, remaining }
    }

    /// Exact UTF-16 code units, collected.
    pub fn code_units_vec(&self) -> Vec<u16> {
        let mut out = Vec::with_capacity(self.utf16_len());
        self.append_code_units_to(&mut out);
        out
    }

    /// Append the exact UTF-16 units without joining pending concatenations
    /// or substituting the UTF-8 projection for unpaired surrogates.
    pub fn append_code_units_to(&self, out: &mut Vec<u16>) {
        let units = self.encode_utf16();
        out.reserve(units.len());
        match units.inner {
            // These flat iterators have exact lengths. Widen ASCII in a
            // single pass or copy the original units, including lone ones.
            CodeUnitsInner::Ascii(bytes) => out.extend(bytes.copied().map(u16::from)),
            CodeUnitsInner::Exact(exact) => out.extend(exact),
            _ => {
                // Vec::extend drives CodeUnits::next once per unit. The
                // consuming fold dispatches once and streams entire leaves
                // without publishing a joined string for a rope.
                units.for_each(|unit| out.push(unit));
            }
        }
    }

    /// Apply a scalar Unicode transform without replacing lone surrogates.
    ///
    /// Casing and normalization accept every ECMAScript UTF-16 string, while
    /// Rust's Unicode routines accept only scalar values. A lone surrogate is
    /// a boundary for both algorithms: preserve it verbatim and transform each
    /// intervening scalar span as a whole. In particular, mapping one scalar at
    /// a time would lose context-dependent lowercase Greek sigma.
    ///
    /// Empty spans also reach the transform, so validation errors are preserved
    /// for empty strings and strings containing only unpaired surrogates.
    pub fn try_map_unicode_spans<E>(
        &self,
        mut transform: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<Self, E> {
        if let Some(text) = self.as_str() {
            return transform(text).map(Self::from);
        }
        let mut output = Vec::with_capacity(self.utf16_len());
        let mut span = String::new();
        for point in char::decode_utf16(self.encode_utf16()) {
            match point {
                Ok(scalar) => span.push(scalar),
                Err(error) => {
                    output.extend(transform(&span)?.encode_utf16());
                    span.clear();
                    output.push(error.unpaired_surrogate());
                }
            }
        }
        output.extend(transform(&span)?.encode_utf16());
        Ok(Self::normalize_code_units(Cow::Owned(output)))
    }

    /// Convert this string to its deterministic canonical representation.
    ///
    /// Well-formed content remains a plain canonical string, preserving the
    /// exact encoding bytes used before [`JsString`] became an AST carrier.
    /// Content with lone surrogates uses the same `$wtf16` tag as serde and
    /// records every exact UTF-16 code unit as an unsigned integer.
    pub fn canonical_value(&self) -> CanonicalValue {
        match self.utf8.exact_units() {
            None => CanonicalValue::String(self.utf8.to_string()),
            Some(units) => {
                let mut map = BTreeMap::new();
                map.insert(
                    WTF16_MAP_KEY.to_string(),
                    CanonicalValue::Array(
                        units
                            .iter()
                            .map(|unit| CanonicalValue::U64(u64::from(*unit)))
                            .collect(),
                    ),
                );
                CanonicalValue::Map(map)
            }
        }
    }

    /// The ECMAScript `length` of the string: its UTF-16 code-unit count,
    /// kept since the string was built. Counting it on each call made every
    /// `s.length`, `s[i]` and `charCodeAt` on a long string proportional to
    /// its length (bd-9vouw.403, bd-9vouw.467).
    #[inline]
    pub fn utf16_len(&self) -> usize {
        match &self.utf8 {
            Text::Ascii(text) => text.len(),
            Text::Complex(complex) => match complex.as_ref() {
                ComplexText::TrackedAscii(text) => text.len(),
                ComplexText::NonAscii { utf16_len, .. } | ComplexText::Concat { utf16_len, .. } => {
                    *utf16_len
                }
                ComplexText::Exact { units, .. } => units.len(),
            },
        }
    }

    /// The UTF-8 projection's byte length. This inherent method shadows
    /// `str::len` reached through [`Deref`], so length checks and memory
    /// estimates on a concatenation do not join it (bd-9vouw.468).
    #[inline]
    pub fn len(&self) -> usize {
        self.utf8.len()
    }

    /// True for the empty string; shadows `str::is_empty` like
    /// [`JsString::len`].
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.utf8.len() == 0
    }

    /// The concatenation nodes and pieces this string was built from; all
    /// zero for a flat string.
    pub fn concat_parts(&self) -> ConcatParts {
        match self.utf8.concat_node() {
            None => ConcatParts::default(),
            Some(node) if node.tree.nodes == 0 => ConcatParts::default(),
            Some(node) => node.tree,
        }
    }

    /// The bytes this string's UTF-8 storage holds, for memory estimates,
    /// with `buffer_base_bytes` charged per buffer: a flat string is one
    /// buffer of its length. A concatenation holds its nodes and pieces
    /// until it is joined and then only the joined buffer, which is no
    /// longer than its piece bytes, so nodes plus pieces bound it in both
    /// states. Fixed when the string is built, so an estimate does not
    /// change when the string is later joined (bd-9vouw.468). The copy made
    /// while joining is transient, like other temporaries. Sparse UTF-16
    /// checkpoints are reserved up front, including on an unjoined rope;
    /// first indexed access therefore cannot increase retained memory.
    #[inline]
    pub fn retained_bytes(&self, buffer_base_bytes: u64) -> u64 {
        match &self.utf8 {
            Text::Ascii(text) => {
                buffer_base_bytes.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX))
            }
            Text::Complex(complex) => Self::retained_bytes_complex(complex, buffer_base_bytes),
        }
    }

    #[cold]
    fn retained_bytes_complex(complex: &ComplexText, buffer_base_bytes: u64) -> u64 {
        let to_u64 = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        match complex {
            ComplexText::TrackedAscii(utf8)
            | ComplexText::NonAscii { utf8, .. }
            | ComplexText::Exact { utf8, .. } => {
                buffer_base_bytes.saturating_add(to_u64(utf8.len()))
            }
            ComplexText::Concat { node, .. } => to_u64(node.tree.nodes)
                .saturating_mul(to_u64(CONCAT_NODE_BYTES))
                .saturating_add(to_u64(node.tree.pieces).saturating_mul(buffer_base_bytes))
                .saturating_add(to_u64(node.tree.piece_bytes))
                .saturating_add(to_u64(node.index_bytes)),
        }
    }

    /// Whether every exact code unit is ASCII, without scanning the backing.
    /// Every non-ASCII scalar (or projected lone surrogate) uses more UTF-8
    /// bytes than UTF-16 units, so equality of the lengths is sufficient.
    /// This intentionally shadows `str::is_ascii` reached through Deref.
    #[inline]
    pub fn is_ascii(&self) -> bool {
        self.is_ascii_text()
    }

    /// ES string concatenation over exact code units. When both operands are
    /// well-formed this is a UTF-8 concatenation: short results are copied
    /// into one buffer, longer ones become a concatenation node joined on
    /// first read (bd-9vouw.468). Otherwise the exact unit sequences are
    /// joined and re-normalized, which heals a trailing high surrogate
    /// against a leading low surrogate into the supplementary code point.
    pub fn concat(&self, other: &JsString) -> JsString {
        if self.utf16_len() == 0 {
            return other.clone();
        }
        if other.utf16_len() == 0 {
            return self.clone();
        }
        if self.is_well_formed() && other.is_well_formed() {
            let total_utf16 = self.utf16_len() + other.utf16_len();
            if self.utf8.len() + other.utf8.len() < CONCAT_COPY_MAX_BYTES {
                return Self::copied(self, other, total_utf16);
            }
            let (head, tail) = (self.settled(), other.settled());
            // Appending a short piece to a node whose last piece is short:
            // copy the two into a new last piece instead of adding a node.
            if let Some(node) = head.utf8.concat_node()
                && tail.utf8.is_leaf()
                && let Some([first, last]) = node.parts()
                && last.utf8.is_leaf()
                && last.utf8.len() + tail.utf8.len() <= CONCAT_COPY_MAX_BYTES
            {
                let last_utf16 = last.utf16_len() + tail.utf16_len();
                let last = Self::copied(&last, &tail, last_utf16);
                return Self::joined(first, last, total_utf16);
            }
            // The mirror case for prepending.
            if let Some(node) = tail.utf8.concat_node()
                && head.utf8.is_leaf()
                && let Some([first, last]) = node.parts()
                && first.utf8.is_leaf()
                && head.utf8.len() + first.utf8.len() <= CONCAT_COPY_MAX_BYTES
            {
                let first_utf16 = head.utf16_len() + first.utf16_len();
                let first = Self::copied(&head, &first, first_utf16);
                return Self::joined(first, last, total_utf16);
            }
            return Self::joined(head, tail, total_utf16);
        }
        // Boundary healing can occur only when the left operand ends with an
        // unpaired high surrogate and the right begins with an unpaired low
        // surrogate. A well-formed operand can never start with an unpaired
        // low surrogate or end with an unpaired high surrogate, so checking
        // the exact backing directly is O(1) and avoids scanning and re-decoding
        // the entire accumulated string on every non-healing append (bd-ufeaw).
        let boundary_heals = matches!(
            (self.utf8.exact_units(), other.utf8.exact_units()),
            (Some(left), Some(right))
                if left.last().copied().is_some_and(is_high_surrogate)
                    && right.first().copied().is_some_and(is_low_surrogate)
        );
        let mut units: Vec<u16> = Vec::with_capacity(self.utf16_len() + other.utf16_len());
        self.append_code_units_to(&mut units);
        other.append_code_units_to(&mut units);
        if boundary_heals {
            return Self::normalize_code_units(Cow::Owned(units));
        }
        let left_utf8 = self.as_utf8_projection();
        let right_utf8 = other.as_utf8_projection();
        let mut utf8 = String::with_capacity(left_utf8.len() + right_utf8.len());
        utf8.push_str(left_utf8);
        utf8.push_str(right_utf8);
        Self {
            utf8: Text::exact(Arc::from(utf8), units.into_boxed_slice()),
        }
    }

    /// The same string, its concatenation node replaced by the joined bytes
    /// when it was already joined.
    fn settled(&self) -> JsString {
        Self {
            utf8: self.utf8.settled(self.utf16_len()),
        }
    }

    /// Two well-formed strings copied into one buffer.
    ///
    /// Short results (`<= CONCAT_COPY_MAX_BYTES`) assemble in a stack buffer and
    /// materialize directly into one `Arc<str>`, avoiding the intermediate
    /// `String` heap allocation and second copy on every hot `+` concatenation.
    fn copied(left: &JsString, right: &JsString, utf16_len: usize) -> JsString {
        #[repr(align(16))]
        struct AlignedBytes<const N: usize>([u8; N]);
        const SMALL_STACK_BYTES: usize = 128;
        let left_str = left.utf8.as_str();
        let right_str = right.utf8.as_str();
        let left_len = left_str.len();
        let total_len = left_len + right_str.len();
        let arc: Arc<str> = if total_len <= SMALL_STACK_BYTES {
            let mut buf = AlignedBytes([0u8; SMALL_STACK_BYTES]);
            buf.0[..left_len].copy_from_slice(left_str.as_bytes());
            buf.0[left_len..total_len].copy_from_slice(right_str.as_bytes());
            let joined = std::str::from_utf8(&buf.0[..total_len])
                .expect("concatenation of valid UTF-8 strings is valid UTF-8");
            Arc::from(joined)
        } else if total_len <= CONCAT_COPY_MAX_BYTES {
            let mut buf = AlignedBytes([0u8; CONCAT_COPY_MAX_BYTES]);
            buf.0[..left_len].copy_from_slice(left_str.as_bytes());
            buf.0[left_len..total_len].copy_from_slice(right_str.as_bytes());
            let joined = std::str::from_utf8(&buf.0[..total_len])
                .expect("concatenation of valid UTF-8 strings is valid UTF-8");
            Arc::from(joined)
        } else {
            let mut text = String::with_capacity(total_len);
            text.push_str(left_str);
            text.push_str(right_str);
            Arc::from(text)
        };
        Self {
            utf8: if utf16_len == total_len {
                Text::Ascii(arc)
            } else {
                Text::well_formed(arc, utf16_len)
            },
        }
    }

    /// Two well-formed strings under a concatenation node.
    fn joined(left: JsString, right: JsString, utf16_len: usize) -> JsString {
        Self {
            utf8: Text::Complex(Arc::new(ComplexText::Concat {
                node: Concat::new(left, right),
                utf16_len,
            })),
        }
    }

    #[cfg(test)]
    fn joined_shape(&self, other: &JsString) -> usize {
        self.utf16_len() + other.utf16_len()
    }

    /// ES string-iteration elements (the `String.prototype[@@iterator]`
    /// grain used by `for..of`, spread, and `Array.from`): one element per
    /// Unicode code point, with each unpaired surrogate preserved as its own
    /// single-unit element rather than the U+FFFD projection. For well-formed
    /// content this is exactly the per-`char` split. (bd-rdnhc)
    pub fn code_point_elements(&self) -> Vec<JsString> {
        // Stream UTF-8 scalars directly, or borrow the existing exact backing.
        // Neither case needs a temporary UTF-16 copy of the entire string.
        let Some(units) = self.utf8.exact_units() else {
            return self.utf8.chars().map(Self::from).collect();
        };
        let mut elements = Vec::new();
        let mut index = 0;
        while index < units.len() {
            let step = if is_high_surrogate(units[index])
                && index + 1 < units.len()
                && is_low_surrogate(units[index + 1])
            {
                2
            } else {
                1
            };
            elements.push(Self::from_code_units(&units[index..index + step]));
            index += step;
        }
        elements
    }

    /// ES relational order for strings: lexicographic over exact UTF-16 code
    /// units (the string branch of IsLessThan, ES2020 7.2.13). This differs
    /// from the derived [`Ord`] — projection-first with exact units as
    /// tiebreak — which is kept unchanged for deterministic collections and
    /// wire/hash stability. Astral content orders differently under the two:
    /// U+1F600 sorts *below* U+FF5A here (0xD83D < 0xFF5A) but above it under
    /// code-point order. (bd-rdnhc)
    pub fn utf16_cmp(&self, other: &JsString) -> std::cmp::Ordering {
        if self.utf8.shares_storage(&other.utf8) {
            return std::cmp::Ordering::Equal;
        }
        if self.is_ascii() && other.is_ascii() {
            return self.utf8.cmp(&other.utf8);
        }
        if self.is_well_formed() && other.is_well_formed() {
            return self.utf8.cmp_utf16_streaming(&other.utf8);
        }
        self.encode_utf16().cmp(other.encode_utf16())
    }

    /// First UTF-16 code-unit index at or after `from` where `needle`'s
    /// exact unit sequence occurs (ES `StringIndexOf`). `from` past the end
    /// clamps to the length; an empty needle matches at the clamped `from`.
    /// A position that splits a surrogate pair is a legal starting offset —
    /// never an error — per ES code-unit semantics. (bd-rdnhc)
    ///
    /// Matching takes O(n + m) work for n haystack units and m needle
    /// units. Flat well-formed strings use native byte search without
    /// UTF-16 or failure-table allocation. Unjoined ropes and exact-unit
    /// inputs stream through KMP with O(m) scratch, plus a traversal
    /// stack bounded by rope depth. No haystack-sized copy is made.
    pub fn utf16_index_of(&self, needle: &JsString, from: usize) -> Option<usize> {
        let haystack_len = self.utf16_len();
        let from = from.min(haystack_len);
        let needle_len = needle.utf16_len();
        if needle_len == 0 {
            return Some(from);
        }
        if needle_len > haystack_len - from {
            return None;
        }
        if self
            .utf8
            .concat_node()
            .is_some_and(|node| node.joined.get().is_none())
        {
            if self.is_ascii() && !needle.is_ascii() {
                return None;
            }
            return search::index_of(self, needle, from);
        }
        if self.is_ascii() {
            if !needle.is_ascii() {
                return None;
            }
            // Every byte boundary is a code-unit boundary in ASCII.
            return self.utf8[from..]
                .find(needle.utf8.as_str())
                .map(|index| from + index);
        }
        if self.is_well_formed() && needle.is_well_formed() {
            return flat_search::index_of(
                &self.utf8,
                haystack_len,
                needle.utf8.as_str(),
                needle_len,
                from,
            );
        }
        let needle_units = needle.code_units_vec();
        search_utf16_units(self.encode_utf16().skip(from), &needle_units, false)
            .map(|index| from + index)
    }

    /// Highest UTF-16 code-unit start index at or before `from` where
    /// `needle`'s exact unit sequence occurs (ES `String.prototype.lastIndexOf`
    /// grain). An empty needle matches at `min(from, length)`. (bd-rdnhc)
    ///
    /// Uses native reverse byte search for flat well-formed strings.
    /// Unjoined ropes are searched from the right without publishing a
    /// flat buffer; lone-surrogate inputs use exact-unit matching. All
    /// paths retain overlaps and bound the match's start, not its end, by `from`.
    pub fn utf16_last_index_of(&self, needle: &JsString, from: usize) -> Option<usize> {
        let haystack_len = self.utf16_len();
        let needle_len = needle.utf16_len();
        if needle_len == 0 {
            return Some(from.min(haystack_len));
        }
        if needle_len > haystack_len {
            return None;
        }
        let start = from.min(haystack_len - needle_len);
        // start <= haystack_len - needle_len, so this cannot overflow.
        let end = start + needle_len;
        if self
            .utf8
            .concat_node()
            .is_some_and(|node| node.joined.get().is_none())
        {
            if self.is_ascii() && !needle.is_ascii() {
                return None;
            }
            return search::last_index_of(self, needle, end);
        }
        if self.is_ascii() {
            if !needle.is_ascii() {
                return None;
            }
            return self.utf8[..end].rfind(needle.utf8.as_str());
        }
        if self.is_well_formed() && needle.is_well_formed() {
            return flat_search::last_index_of(
                &self.utf8,
                haystack_len,
                needle.utf8.as_str(),
                needle_len,
                start,
            );
        }
        let needle_units = needle.code_units_vec();
        search_utf16_units(self.encode_utf16().take(end), &needle_units, true)
    }
}

/// KMP over exact code units. Only the needle and its failure function need
/// random access; streaming avoids an allocation proportional to the haystack.
fn search_utf16_units(
    haystack: impl Iterator<Item = u16>,
    needle: &[u16],
    find_last: bool,
) -> Option<usize> {
    search_utf16_units_with_eq(haystack, needle, find_last, |left, right| left == right)
}

// The comparison seam lets regression tests bound work without wall-clock
// timing. Production specializes this with ordinary u16 equality.
fn search_utf16_units_with_eq(
    haystack: impl Iterator<Item = u16>,
    needle: &[u16],
    find_last: bool,
    mut equal: impl FnMut(u16, u16) -> bool,
) -> Option<usize> {
    if needle.is_empty() {
        return Some(if find_last { haystack.count() } else { 0 });
    }
    let mut failure = vec![0_usize; needle.len()];
    let mut matched = 0;
    for index in 1..needle.len() {
        while matched > 0 && !equal(needle[index], needle[matched]) {
            matched = failure[matched - 1];
        }
        if equal(needle[index], needle[matched]) {
            matched += 1;
        }
        failure[index] = matched;
    }

    matched = 0;
    let mut found = None;
    for (index, unit) in haystack.enumerate() {
        while matched > 0 && !equal(unit, needle[matched]) {
            matched = failure[matched - 1];
        }
        if equal(unit, needle[matched]) {
            matched += 1;
        }
        if matched == needle.len() {
            let start = index + 1 - needle.len();
            if !find_last {
                return Some(start);
            }
            found = Some(start);
            // Keep the proper suffix so overlapping matches are not lost.
            matched = failure[matched - 1];
        }
    }
    found
}

/// UTF-16 high (leading) surrogate range check.
fn is_high_surrogate(unit: u16) -> bool {
    (0xD800..=0xDBFF).contains(&unit)
}

/// UTF-16 low (trailing) surrogate range check.
fn is_low_surrogate(unit: u16) -> bool {
    (0xDC00..=0xDFFF).contains(&unit)
}

impl Default for JsString {
    fn default() -> Self {
        Self::empty()
    }
}

impl Deref for JsString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.utf8
    }
}

impl AsRef<str> for JsString {
    fn as_ref(&self) -> &str {
        &self.utf8
    }
}

impl fmt::Display for JsString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.utf8)
    }
}

impl From<&str> for JsString {
    #[inline]
    fn from(value: &str) -> Self {
        if value.is_empty() {
            return Self::empty();
        }
        Self::well_formed(Arc::from(value))
    }
}

impl From<String> for JsString {
    #[inline]
    fn from(value: String) -> Self {
        if value.is_empty() {
            return Self::empty();
        }
        Self::well_formed(Arc::from(value))
    }
}

impl From<Arc<str>> for JsString {
    fn from(value: Arc<str>) -> Self {
        Self::well_formed(value)
    }
}

impl From<char> for JsString {
    fn from(value: char) -> Self {
        // Avoid a temporary heap-allocated String for a single code point.
        let mut buffer = [0_u8; 4];
        let text: &str = value.encode_utf8(&mut buffer);
        Self {
            utf8: Text::well_formed(Arc::from(text), value.len_utf16()),
        }
    }
}

impl From<&String> for JsString {
    #[inline]
    fn from(value: &String) -> Self {
        if value.is_empty() {
            return Self::empty();
        }
        Self::well_formed(Arc::from(value.as_str()))
    }
}

impl PartialEq<str> for JsString {
    fn eq(&self, other: &str) -> bool {
        self.is_well_formed() && self.utf8.eq_str_streaming(other)
    }
}

impl PartialEq<&str> for JsString {
    fn eq(&self, other: &&str) -> bool {
        self.is_well_formed() && self.utf8.eq_str_streaming(other)
    }
}

/// Iterator over the exact UTF-16 code units of a [`JsString`].
#[derive(Clone)]
pub struct CodeUnits<'a> {
    inner: CodeUnitsInner<'a>,
    remaining: usize,
}

#[derive(Clone)]
enum CodeUnitsInner<'a> {
    Ascii(std::slice::Iter<'a, u8>),
    WellFormed(std::str::EncodeUtf16<'a>),
    Exact(std::iter::Copied<std::slice::Iter<'a, u16>>),
    Rope(rope_units::RopeUnits<'a>),
}

impl Iterator for CodeUnits<'_> {
    type Item = u16;

    #[inline]
    fn next(&mut self) -> Option<u16> {
        let unit = match &mut self.inner {
            CodeUnitsInner::Ascii(iter) => iter.next().copied().map(u16::from),
            CodeUnitsInner::WellFormed(iter) => iter.next(),
            CodeUnitsInner::Exact(iter) => iter.next(),
            CodeUnitsInner::Rope(iter) => iter.next(),
        };
        self.remaining -= usize::from(unit.is_some());
        unit
    }

    #[inline]
    fn nth(&mut self, n: usize) -> Option<u16> {
        if n >= self.remaining {
            // Exhaust without decoding, even for usize::MAX. Replacing the
            // inner iterator also keeps subsequent next/fold/last consistent.
            self.inner = CodeUnitsInner::Ascii(b"".iter());
            self.remaining = 0;
            return None;
        }
        let unit = match &mut self.inner {
            CodeUnitsInner::Ascii(iter) => iter.nth(n).copied().map(u16::from),
            CodeUnitsInner::WellFormed(iter) => iter.nth(n),
            CodeUnitsInner::Exact(iter) => iter.nth(n),
            CodeUnitsInner::Rope(iter) => iter.nth(n),
        };
        // n < remaining, so n + 1 cannot overflow.
        self.remaining -= n + 1;
        unit
    }

    #[inline]
    fn count(self) -> usize {
        self.remaining
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }

    fn last(self) -> Option<u16> {
        match self.inner {
            CodeUnitsInner::Ascii(mut iter) => iter.next_back().copied().map(u16::from),
            CodeUnitsInner::WellFormed(iter) => iter.last(),
            CodeUnitsInner::Exact(mut iter) => iter.next_back(),
            CodeUnitsInner::Rope(mut iter) => {
                self.remaining.checked_sub(1).and_then(|n| iter.nth(n))
            }
        }
    }

    fn fold<B, F>(self, init: B, mut f: F) -> B
    where
        F: FnMut(B, u16) -> B,
    {
        // Dispatch once for streaming consumers rather than once per unit.
        match self.inner {
            CodeUnitsInner::Ascii(iter) => iter.fold(init, |acc, &byte| f(acc, u16::from(byte))),
            CodeUnitsInner::WellFormed(iter) => iter.fold(init, f),
            CodeUnitsInner::Exact(iter) => iter.fold(init, f),
            CodeUnitsInner::Rope(iter) => iter.fold(init, f),
        }
    }
}

impl ExactSizeIterator for CodeUnits<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.remaining
    }
}

impl std::iter::FusedIterator for CodeUnits<'_> {}

impl fmt::Debug for CodeUnits<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeUnits(..)")
    }
}

struct StreamingText<'a>(&'a Text);

impl fmt::Display for StreamingText<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt_streaming(formatter)
    }
}

impl Serialize for JsString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.utf8.exact_units() {
            None => match self.utf8.available_flat() {
                Some(text) => serializer.serialize_str(text),
                // collect_str lets JSON escape complete UTF-8 leaf chunks
                // without publishing a joined buffer just for telemetry or
                // another serialization reader. Exact units keep their wire
                // map below; flat strings keep serialize_str's fast path.
                None => serializer.collect_str(&StreamingText(&self.utf8)),
            },
            Some(units) => {
                use serde::ser::SerializeMap;
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry(WTF16_MAP_KEY, units)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for JsString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct JsStringVisitor;

        impl<'de> Visitor<'de> for JsStringVisitor {
            type Value = JsString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a string, or a {\"$wtf16\": [code units]} map for lone-surrogate content",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<JsString, E>
            where
                E: de::Error,
            {
                Ok(JsString::from(value))
            }

            fn visit_string<E>(self, value: String) -> Result<JsString, E>
            where
                E: de::Error,
            {
                Ok(JsString::from(value))
            }

            fn visit_map<A>(self, mut map: A) -> Result<JsString, A::Error>
            where
                A: MapAccess<'de>,
            {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::custom(
                        "expected exactly one \"$wtf16\" entry, found an empty map",
                    ));
                };
                if key != WTF16_MAP_KEY {
                    return Err(de::Error::custom(format!(
                        "unexpected key {key:?}; expected \"$wtf16\""
                    )));
                }
                let units: Vec<u16> = map.next_value()?;
                if map.next_key::<String>()?.is_some() {
                    return Err(de::Error::custom(
                        "expected exactly one \"$wtf16\" entry, found extra keys",
                    ));
                }
                // A map containing only valid pairs and scalars must
                // deserialize to the canonical well-formed representation.
                Ok(JsString::normalize_code_units(Cow::Owned(units)))
            }
        }

        deserializer.deserialize_any(JsStringVisitor)
    }
}

/// Deterministic property storage keyed by exact ECMAScript string values.
///
/// JSON object member names cannot carry an unpaired UTF-16 surrogate. This
/// carrier therefore has two self-describing wire shapes:
///
/// - when every key is well formed, it serializes as the historical JSON
///   object map, preserving existing bytes and snapshots;
/// - when any key contains a lone surrogate, it serializes the whole map as a
///   deterministic sequence of `[JsString, value]` pairs, where [`JsString`]
///   uses its exact `$wtf16` representation.
///
/// Deserialization accepts either shape and rejects duplicate exact keys. The
/// dual-shape decoder requires a self-describing serde format, matching the
/// JSON heap/snapshot boundary this type is designed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactPropertyMap<V> {
    entries: BTreeMap<JsString, V>,
}

impl<V> Default for ExactPropertyMap<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> ExactPropertyMap<V> {
    /// Create an empty exact-key property map.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Return the number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return whether the map contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return whether `key` is present without projecting its code units.
    pub fn contains_key(&self, key: &JsString) -> bool {
        self.entries.contains_key(key)
    }

    /// Return the value associated with `key` without projecting its code
    /// units.
    pub fn get(&self, key: &JsString) -> Option<&V> {
        self.entries.get(key)
    }

    /// Return a mutable value associated with `key`.
    pub fn get_mut(&mut self, key: &JsString) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    /// Insert an exact key/value pair, returning the previous value when the
    /// same exact code-unit sequence was already present.
    pub fn insert(&mut self, key: JsString, value: V) -> Option<V> {
        self.entries.insert(key, value)
    }

    /// Remove an exact key/value pair.
    pub fn remove(&mut self, key: &JsString) -> Option<V> {
        self.entries.remove(key)
    }

    /// Iterate entries in deterministic [`JsString`] order.
    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, JsString, V> {
        self.entries.iter()
    }

    /// Iterate keys in deterministic [`JsString`] order.
    pub fn keys(&self) -> std::collections::btree_map::Keys<'_, JsString, V> {
        self.entries.keys()
    }

    /// Iterate values in deterministic key order.
    pub fn values(&self) -> std::collections::btree_map::Values<'_, JsString, V> {
        self.entries.values()
    }

    /// Iterate mutable values in deterministic key order.
    pub fn values_mut(&mut self) -> std::collections::btree_map::ValuesMut<'_, JsString, V> {
        self.entries.values_mut()
    }
}

impl<V> From<BTreeMap<String, V>> for ExactPropertyMap<V> {
    fn from(entries: BTreeMap<String, V>) -> Self {
        Self {
            entries: entries
                .into_iter()
                .map(|(key, value)| (JsString::from(key), value))
                .collect(),
        }
    }
}

impl<V> FromIterator<(JsString, V)> for ExactPropertyMap<V> {
    fn from_iter<T: IntoIterator<Item = (JsString, V)>>(iter: T) -> Self {
        Self {
            entries: iter.into_iter().collect(),
        }
    }
}

impl<'a, V> IntoIterator for &'a ExactPropertyMap<V> {
    type Item = (&'a JsString, &'a V);
    type IntoIter = std::collections::btree_map::Iter<'a, JsString, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl<V: Serialize> Serialize for ExactPropertyMap<V> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if self.entries.keys().all(JsString::is_well_formed) {
            use serde::ser::Error as _;
            use serde::ser::SerializeMap as _;

            let mut map = serializer.serialize_map(Some(self.entries.len()))?;
            for (key, value) in &self.entries {
                let key = key.as_str().ok_or_else(|| {
                    S::Error::custom("well-formed property key has no exact str view")
                })?;
                map.serialize_entry(key, value)?;
            }
            map.end()
        } else {
            use serde::ser::SerializeSeq as _;

            let mut pairs = serializer.serialize_seq(Some(self.entries.len()))?;
            for pair in &self.entries {
                pairs.serialize_element(&pair)?;
            }
            pairs.end()
        }
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for ExactPropertyMap<V> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ExactPropertyMapVisitor<V>(PhantomData<fn() -> V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for ExactPropertyMapVisitor<V> {
            type Value = ExactPropertyMap<V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string-keyed property map or an exact JsString/value pair sequence")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, V>()? {
                    let key = JsString::from(key);
                    match entries.entry(key) {
                        std::collections::btree_map::Entry::Occupied(_) => {
                            return Err(de::Error::custom(
                                "duplicate property key in exact property map",
                            ));
                        }
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(value);
                        }
                    }
                }
                Ok(ExactPropertyMap { entries })
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut entries = BTreeMap::new();
                while let Some((key, value)) = sequence.next_element::<(JsString, V)>()? {
                    match entries.entry(key) {
                        std::collections::btree_map::Entry::Occupied(_) => {
                            return Err(de::Error::custom(
                                "duplicate property key in exact property map",
                            ));
                        }
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(value);
                        }
                    }
                }
                Ok(ExactPropertyMap { entries })
            }
        }

        deserializer.deserialize_any(ExactPropertyMapVisitor::<V>(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HIGH: u16 = 0xD83D;
    const LOW: u16 = 0xDE00;

    #[test]
    fn code_units_vec_keeps_every_unit_and_leaves_shared_ropes_unjoined() {
        let all: Vec<_> = (0..=u16::MAX).collect();
        let exact = JsString::from_code_units(&all);
        assert!(!exact.is_well_formed());
        assert_eq!(exact.code_units_vec(), all);

        for piece in ["A\u{0}~\u{7f}", "é山😀\u{fffd}"] {
            let flat = piece.repeat(521);
            let expected: Vec<_> = flat.encode_utf16().collect();
            let leaf = JsString::from(flat.as_str());
            assert_eq!(leaf.code_units_vec(), expected);
            let pair = leaf.concat(&JsString::from("!"));
            let root = pair.concat(&pair);
            let joined = format!("{flat}!");
            let expected: Vec<_> = joined.repeat(2).encode_utf16().collect();
            assert!(root.unjoined_concat_children().is_some());
            assert_eq!(root.code_units_vec(), expected);
            assert!(root.unjoined_concat_children().is_some());
            assert!(pair.unjoined_concat_children().is_some());
            // Publish a shared child first. The parent still has two edges
            // to it, and collecting must emit both in order.
            assert_eq!(pair.as_str(), Some(joined.as_str()));
            assert_eq!(root.code_units_vec(), expected);
            assert!(root.unjoined_concat_children().is_some());
            assert_eq!(root.as_str(), Some(joined.repeat(2).as_str()));
            assert_eq!(root.code_units_vec(), expected);
        }
    }

    #[test]
    fn append_code_units_to_reuses_admitted_space_and_preserves_surrogate_boundaries() {
        let mut out = Vec::with_capacity(11);
        out.push(0x20);
        let start = out.as_ptr();
        for value in [
            JsString::empty(),
            JsString::from_code_units(&[HIGH]),
            JsString::from_code_units(&[LOW, LOW]),
            JsString::from("A😀"),
            JsString::from("text"),
        ] {
            value.append_code_units_to(&mut out);
        }
        assert_eq!(out.as_ptr(), start);
        assert_eq!(
            out,
            [0x20, HIGH, LOW, LOW, 65, HIGH, LOW, 116, 101, 120, 116]
        );
    }

    #[test]
    fn well_formed_from_str_has_no_units() {
        let s = JsString::from("hello");
        assert!(s.is_well_formed());
        assert_eq!(s.as_str(), Some("hello"));
        assert_eq!(s.as_utf8_projection(), "hello");
    }

    #[test]
    fn empty_and_default_agree() {
        assert_eq!(JsString::empty(), JsString::default());
        assert!(JsString::empty().is_well_formed());
        assert_eq!(JsString::empty().utf16_len(), 0);
    }

    #[test]
    fn from_code_units_well_formed_normalizes_to_utf8_backing() {
        let s = JsString::from_code_units(&[0x0068, 0x0069]);
        assert!(s.is_well_formed());
        assert_eq!(s.as_str(), Some("hi"));
    }

    #[test]
    fn normalize_ascii_preserves_every_byte_across_block_and_tail_lengths() {
        for len in 63..=129 {
            let expected: String = (0u8..=127).cycle().take(len).map(char::from).collect();
            let units: Vec<_> = expected.encode_utf16().collect();
            for input in [Cow::Borrowed(units.as_slice()), Cow::Owned(units.clone())] {
                let s = JsString::normalize_code_units(input);
                assert!(s.is_ascii());
                assert_eq!(s.utf16_len(), len);
                assert_eq!(s.as_str(), Some(expected.as_str()));
                assert_eq!(s.code_units_vec(), units);
            }
        }
    }

    #[test]
    fn normalize_never_truncates_high_bytes_in_a_block_or_tail() {
        let mut units = [u16::from(b'x'); 127];
        for pos in 0..units.len() {
            for unit in [0x80, 0x100, 0x2041, 0xd7ff, HIGH, LOW, 0xe000, 0xffff] {
                units[pos] = unit;
                let s = JsString::from_code_units(&units);
                assert!(!s.is_ascii());
                assert_eq!(s.utf16_len(), units.len());
                assert_eq!(s.as_str(), String::from_utf16(&units).ok().as_deref());
                assert_eq!(s.as_utf8_projection(), String::from_utf16_lossy(&units));
                assert_eq!(s.code_units_vec(), units);
            }
            units[pos] = u16::from(b'x');
        }
        for pos in [31, 63, 95, 125] {
            let mut paired = units;
            paired[pos..pos + 2].copy_from_slice(&[HIGH, LOW]);
            let s = JsString::normalize_code_units(Cow::Owned(paired.to_vec()));
            assert!(!s.is_ascii());
            assert!(s.is_well_formed());
            assert_eq!(s.as_str(), String::from_utf16(&paired).ok().as_deref());
            assert_eq!(s.code_units_vec(), paired);
        }
    }

    #[test]
    fn from_code_units_surrogate_pair_heals_to_supplementary() {
        let s = JsString::from_code_units(&[HIGH, LOW]);
        assert!(s.is_well_formed());
        assert_eq!(s.as_str(), Some("\u{1F600}"));
        assert_eq!(s.code_units_vec(), vec![HIGH, LOW]);
    }

    #[test]
    fn from_code_units_lone_high_surrogate_keeps_exact_units() {
        let s = JsString::from_code_units(&[HIGH]);
        assert!(!s.is_well_formed());
        assert_eq!(s.as_str(), None);
        assert_eq!(s.code_units_vec(), vec![HIGH]);
        assert_eq!(s.as_utf8_projection(), "\u{FFFD}");
    }

    #[test]
    fn from_code_units_lone_low_surrogate_keeps_exact_units() {
        let s = JsString::from_code_units(&[LOW]);
        assert!(!s.is_well_formed());
        assert_eq!(s.code_units_vec(), vec![LOW]);
        assert_eq!(s.as_utf8_projection(), "\u{FFFD}");
    }

    #[test]
    fn from_code_units_mixed_content_projects_each_lone_surrogate() {
        let units = [0x0061, HIGH, 0x0062];
        let s = JsString::from_code_units(&units);
        assert!(!s.is_well_formed());
        assert_eq!(s.as_utf8_projection(), "a\u{FFFD}b");
        assert_eq!(s.code_units_vec(), units.to_vec());
    }

    #[test]
    fn surrogate_block_boundaries_are_not_surrogates() {
        // U+D7FF and U+E000 flank the surrogate block; both are ordinary
        // BMP scalars and must stay on the well-formed fast path.
        let s = JsString::from_code_units(&[0xD7FF, 0xE000]);
        assert!(s.is_well_formed());
        assert_eq!(s.code_units_vec(), vec![0xD7FF, 0xE000]);
    }

    #[test]
    fn inherent_encode_utf16_returns_exact_units_not_projection_units() {
        let s = JsString::from_code_units(&[HIGH]);
        let exact: Vec<u16> = s.encode_utf16().collect();
        assert_eq!(exact, vec![HIGH]);
        // The Deref'd str view projects to U+FFFD instead.
        let projected: Vec<u16> = str::encode_utf16(&s).collect();
        assert_eq!(projected, vec![0xFFFD]);
    }

    #[test]
    fn utf16_len_tracks_all_scalar_widths_across_word_boundaries() {
        let mut page = String::new();
        let check = |page: &str| {
            for prefix in 0..8 {
                let text = format!("{}{page}", "x".repeat(prefix));
                let value = JsString::from(text.as_str());
                assert_eq!(value.utf16_len(), text.encode_utf16().count());
                assert_eq!(value.as_str(), Some(text.as_str()));
            }
        };
        for ch in (0..=0x10ffff).filter_map(char::from_u32) {
            page.push(ch);
            if page.len() >= 8192 {
                check(&page);
                page.clear();
            }
        }
        check(&page);
        for text in ["", "é", "π😺", "𝄞AB", "𐀀𝄞", "७€𐀀", "a\0λ🦀\u{fffd}"] {
            check(text);
        }
    }

    #[test]
    fn latin1_bytes_preserve_each_value_and_its_utf16_position() {
        let all: Vec<_> = (0..=u8::MAX).cycle().take(769).collect();
        for len in [0, 1, 127, 128, 129, 255, 256, 511, 512, 769] {
            let bytes = &all[..len];
            let text = JsString::from_latin1_bytes(bytes);
            assert_eq!(text.utf16_len(), len);
            assert_eq!(text.is_ascii(), len <= 128);
            assert_eq!(
                text.code_units_vec(),
                bytes.iter().copied().map(u16::from).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn utf16_len_counts_code_units_for_both_representations() {
        assert_eq!(JsString::from("\u{1F600}").utf16_len(), 2);
        assert_eq!(JsString::from_code_units(&[HIGH]).utf16_len(), 1);
        assert_eq!(JsString::from_code_units(&[0x61, LOW, 0x62]).utf16_len(), 3);
    }

    #[test]
    fn deref_exposes_projection_for_byte_oriented_callers() {
        let s = JsString::from_code_units(&[HIGH]);
        // U+FFFD is three UTF-8 bytes — same width a WTF-8 surrogate
        // encoding would occupy.
        assert_eq!(s.len(), 3);
        assert!(!s.is_empty());
    }

    #[test]
    fn display_uses_projection() {
        let s = JsString::from_code_units(&[0x61, HIGH]);
        assert_eq!(format!("{s}"), "a\u{FFFD}");
        assert_eq!(format!("{}", JsString::from("plain")), "plain");
    }

    #[test]
    fn equality_well_formed_matches_str_semantics() {
        assert_eq!(JsString::from("abc"), JsString::from(String::from("abc")));
        assert_ne!(JsString::from("abc"), JsString::from("abd"));
        assert_eq!(JsString::from("abc"), "abc");
        assert_eq!(JsString::from("abc"), *"abc");
    }

    #[test]
    fn lone_surrogate_never_equals_its_lossy_projection() {
        let lone = JsString::from_code_units(&[HIGH]);
        let projected = JsString::from("\u{FFFD}");
        assert_eq!(lone.as_utf8_projection(), projected.as_utf8_projection());
        assert_ne!(lone, projected);
        assert_ne!(lone, "\u{FFFD}");
    }

    #[test]
    fn distinct_lone_surrogates_are_distinct() {
        let a = JsString::from_code_units(&[0xD800]);
        let b = JsString::from_code_units(&[0xD801]);
        assert_eq!(a.as_utf8_projection(), b.as_utf8_projection());
        assert_ne!(a, b);
        assert_ne!(a.cmp(&b), std::cmp::Ordering::Equal);
    }

    #[test]
    fn ordering_for_well_formed_matches_previous_byte_order() {
        let mut values = [
            JsString::from("b"),
            JsString::from("a"),
            JsString::from("ab"),
        ];
        values.sort();
        let sorted: Vec<&str> = values.iter().map(|v| v.as_utf8_projection()).collect();
        assert_eq!(sorted, vec!["a", "ab", "b"]);
    }

    #[test]
    fn ordering_is_total_and_deterministic_across_representations() {
        let lone = JsString::from_code_units(&[HIGH]);
        let projected = JsString::from("\u{FFFD}");
        // Same projection: the well-formed value sorts first (None < Some),
        // and the order is antisymmetric.
        assert_eq!(projected.cmp(&lone), std::cmp::Ordering::Less);
        assert_eq!(lone.cmp(&projected), std::cmp::Ordering::Greater);
        assert_eq!(lone.cmp(&lone.clone()), std::cmp::Ordering::Equal);
    }

    #[test]
    fn concat_well_formed_fast_path() {
        let joined = JsString::from("foo").concat(&JsString::from("bar"));
        assert!(joined.is_well_formed());
        assert_eq!(joined.as_str(), Some("foobar"));
    }

    #[test]
    fn concat_heals_split_surrogate_pair() {
        let high = JsString::from_code_units(&[HIGH]);
        let low = JsString::from_code_units(&[LOW]);
        let healed = high.concat(&low);
        assert!(healed.is_well_formed());
        assert_eq!(healed.as_str(), Some("\u{1F600}"));
        assert_eq!(healed, JsString::from("\u{1F600}"));
    }

    #[test]
    fn exact_string_keeps_the_owned_buffer_across_clones() {
        let units = vec![LOW, 0xFFFD, HIGH, LOW, HIGH];
        let allocation = units.as_ptr();
        let text = JsString::normalize_code_units(Cow::Owned(units));
        let alias = text.clone();
        drop(text);
        let retained = alias.utf8.exact_units().expect("two unpaired surrogates");
        assert_eq!(retained.as_ptr(), allocation);
        assert_eq!(alias.as_utf8_projection(), "\u{fffd}\u{fffd}😀\u{fffd}");
        assert_eq!(alias.utf16_slice(2, 4).as_str(), Some("😀"));
        assert_eq!(alias.utf16_slice(1, 3).code_units_vec(), [0xFFFD, HIGH]);
        assert_eq!(alias.code_unit_at(0), Some(LOW));
    }

    #[test]
    fn concat_heals_only_the_boundary_pair_on_the_wire() -> serde_json::Result<()> {
        let left = JsString::from_code_units(&[LOW, HIGH]);
        let right = JsString::from_code_units(&[LOW, HIGH]);
        let joined = left.concat(&right).concat(&JsString::from("a"));
        let expected = [LOW, HIGH, LOW, HIGH, 0x61];
        assert_eq!(joined.code_units_vec(), expected);
        assert_eq!(joined.as_utf8_projection(), "\u{fffd}😀\u{fffd}a");
        assert_eq!(joined.code_point_at(1), Some(0x1F600));
        let encoded = serde_json::to_string(&joined)?;
        assert_eq!(encoded, r#"{"$wtf16":[56832,55357,56832,55357,97]}"#);
        let decoded: JsString = serde_json::from_str(&encoded)?;
        assert_eq!(joined, decoded);
        assert_eq!(decoded.utf16_cmp(&joined), std::cmp::Ordering::Equal);
        assert_eq!(left.code_units_vec(), [LOW, HIGH]);
        Ok(())
    }

    #[test]
    fn concat_preserves_unhealed_lone_surrogates() {
        let low = JsString::from_code_units(&[LOW]);
        let high = JsString::from_code_units(&[HIGH]);
        // Low followed by high does NOT form a valid pair.
        let joined = low.concat(&high);
        assert!(!joined.is_well_formed());
        assert_eq!(joined.code_units_vec(), vec![LOW, HIGH]);
    }

    #[test]
    fn concat_mixed_wellformed_and_surrogate_operands() {
        let prefix = JsString::from("a");
        let lone = JsString::from_code_units(&[HIGH]);
        let joined = prefix.concat(&lone);
        assert!(!joined.is_well_formed());
        assert_eq!(joined.code_units_vec(), vec![0x61, HIGH]);
        assert_eq!(joined.as_utf8_projection(), "a\u{FFFD}");
    }

    #[test]
    fn concat_heals_across_wellformed_boundary_only_when_pairable() {
        // "a" + high surrogate, then + low surrogate: the second concat
        // heals the trailing high against the leading low.
        let left = JsString::from("a").concat(&JsString::from_code_units(&[HIGH]));
        let healed = left.concat(&JsString::from_code_units(&[LOW]));
        assert!(healed.is_well_formed());
        assert_eq!(healed.as_str(), Some("a\u{1F600}"));
    }

    #[test]
    fn serde_well_formed_wire_format_is_a_plain_string() {
        let s = JsString::from("hello");
        let json = serde_json::to_string(&s).expect("serialize");
        // Byte-identical to the previous Arc<str> wire format.
        assert_eq!(json, "\"hello\"");
        let back: JsString = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, s);
    }

    #[test]
    fn serde_lone_surrogate_round_trips_exactly() {
        let s = JsString::from_code_units(&[0x61, HIGH, 0x62]);
        let json = serde_json::to_string(&s).expect("serialize");
        assert_eq!(json, "{\"$wtf16\":[97,55357,98]}");
        let back: JsString = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, s);
        assert_eq!(back.code_units_vec(), vec![0x61, HIGH, 0x62]);
    }

    #[test]
    fn serde_distinct_lone_surrogates_have_distinct_wire_bytes() {
        let a = serde_json::to_vec(&JsString::from_code_units(&[0xD800])).expect("a");
        let b = serde_json::to_vec(&JsString::from_code_units(&[0xD801])).expect("b");
        assert_ne!(a, b);
    }

    #[test]
    fn canonical_well_formed_encoding_preserves_plain_string_bytes() {
        let string = JsString::from("a\u{1F600}b");
        let historical = CanonicalValue::String("a\u{1F600}b".to_string());

        assert_eq!(string.canonical_value(), historical);
        assert_eq!(
            crate::deterministic_serde::encode_value(&string.canonical_value()),
            crate::deterministic_serde::encode_value(&historical)
        );
    }

    #[test]
    fn canonical_encoding_distinguishes_lone_surrogate_units() {
        let high_d800 = JsString::from_code_units(&[0xD800]);
        let high_d801 = JsString::from_code_units(&[0xD801]);

        let canonical_d800 = high_d800.canonical_value();
        let canonical_d801 = high_d801.canonical_value();
        let mut expected_d800 = BTreeMap::new();
        expected_d800.insert(
            "$wtf16".to_string(),
            CanonicalValue::Array(vec![CanonicalValue::U64(0xD800)]),
        );
        assert_eq!(canonical_d800, CanonicalValue::Map(expected_d800));
        assert_eq!(
            crate::deterministic_serde::encode_value(&canonical_d800),
            vec![
                0x07, 0, 0, 0, 1, // map with one entry
                0, 0, 0, 6, b'$', b'w', b't', b'f', b'1', b'6', 0x06, 0, 0, 0,
                1, // array with one entry
                0x01, 0, 0, 0, 0, 0, 0, 0xD8, 0,
            ]
        );
        assert_ne!(canonical_d800, canonical_d801);
        assert_ne!(
            crate::deterministic_serde::encode_value(&canonical_d800),
            crate::deterministic_serde::encode_value(&canonical_d801)
        );
    }

    #[test]
    fn serde_map_claiming_well_formed_units_normalizes_canonically() {
        // An adversarial/foreign encoder that wraps well-formed content in
        // the $wtf16 form must not produce a non-canonical value.
        let back: JsString = serde_json::from_str("{\"$wtf16\":[104,105]}").expect("deserialize");
        assert!(back.is_well_formed());
        assert_eq!(back, JsString::from("hi"));
    }

    #[test]
    fn serde_rejects_unknown_map_keys() {
        let err = serde_json::from_str::<JsString>("{\"$other\":[1]}");
        assert!(err.is_err());
        let err = serde_json::from_str::<JsString>("{\"$wtf16\":[1],\"x\":2}");
        assert!(err.is_err());
    }

    #[test]
    fn exact_property_map_preserves_legacy_well_formed_json_bytes() {
        let legacy = BTreeMap::from([("b".to_string(), 2_u32), ("a".to_string(), 1_u32)]);
        let exact = ExactPropertyMap::from(legacy.clone());

        let legacy_json = serde_json::to_string(&legacy).expect("serialize legacy property map");
        let exact_json = serde_json::to_string(&exact).expect("serialize exact property map");
        assert_eq!(legacy_json, r#"{"a":1,"b":2}"#);
        assert_eq!(exact_json, legacy_json);

        let restored: ExactPropertyMap<u32> =
            serde_json::from_str(&legacy_json).expect("deserialize legacy object shape");
        assert_eq!(restored, exact);
    }

    #[test]
    fn exact_property_map_lone_surrogates_use_deterministic_pair_sequence() {
        let high_d800 = JsString::from_code_units(&[0xD800]);
        let high_d801 = JsString::from_code_units(&[0xD801]);
        let mut properties = ExactPropertyMap::new();
        properties.insert(high_d801.clone(), 2_u32);
        properties.insert(JsString::from("plain"), 3_u32);
        properties.insert(high_d800.clone(), 1_u32);

        let json = serde_json::to_string(&properties).expect("serialize exact property map");
        assert_eq!(
            json,
            r#"[["plain",3],[{"$wtf16":[55296]},1],[{"$wtf16":[55297]},2]]"#
        );

        let restored: ExactPropertyMap<u32> =
            serde_json::from_str(&json).expect("deserialize exact pair sequence");
        assert_eq!(restored, properties);
        assert_eq!(restored.get(&high_d800), Some(&1));
        assert_eq!(restored.get(&high_d801), Some(&2));
    }

    #[test]
    fn exact_property_map_accepts_pair_sequence_with_well_formed_keys() {
        let restored: ExactPropertyMap<u32> =
            serde_json::from_str(r#"[["b",2],["a",1]]"#).expect("deserialize pair sequence");
        assert_eq!(restored.get(&JsString::from("a")), Some(&1));
        assert_eq!(restored.get(&JsString::from("b")), Some(&2));
        assert_eq!(
            serde_json::to_string(&restored).expect("canonicalize well-formed map"),
            r#"{"a":1,"b":2}"#
        );
    }

    #[test]
    fn exact_property_map_rejects_duplicate_keys_in_both_wire_shapes() {
        let duplicate_object = serde_json::from_str::<ExactPropertyMap<u32>>(r#"{"a":1,"a":2}"#)
            .expect_err("duplicate object keys must fail closed");
        assert!(
            duplicate_object
                .to_string()
                .contains("duplicate property key in exact property map")
        );

        let duplicate_sequence = serde_json::from_str::<ExactPropertyMap<u32>>(
            r#"[[{"$wtf16":[55296]},1],[{"$wtf16":[55296]},2]]"#,
        )
        .expect_err("duplicate exact keys must fail closed");
        assert!(
            duplicate_sequence
                .to_string()
                .contains("duplicate property key in exact property map")
        );

        let duplicate_after_normalization =
            serde_json::from_str::<ExactPropertyMap<u32>>(r#"[["a",1],[{"$wtf16":[97]},2]]"#)
                .expect_err("non-canonical exact key aliases must fail closed");
        assert!(
            duplicate_after_normalization
                .to_string()
                .contains("duplicate property key in exact property map")
        );
    }

    #[test]
    fn from_conversions_agree() {
        let owned = String::from("x");
        assert_eq!(JsString::from(owned.clone()), JsString::from("x"));
        assert_eq!(JsString::from(&owned), JsString::from("x"));
        assert_eq!(JsString::from(Arc::<str>::from("x")), JsString::from("x"));
        assert_eq!(JsString::from('x'), JsString::from("x"));
    }

    #[test]
    fn clone_is_cheap_and_equal() {
        let s = JsString::from_code_units(&[0x61, HIGH]);
        let t = s.clone();
        assert_eq!(s, t);
        assert_eq!(t.code_units_vec(), vec![0x61, HIGH]);
    }

    #[test]
    fn code_units_iterator_size_hint_is_exact_for_unit_backing() {
        let s = JsString::from_code_units(&[HIGH, HIGH, LOW]);
        // HIGH followed by HIGH does not pair; HIGH+LOW at the tail heals,
        // so this content still contains a lone surrogate and keeps units.
        assert!(!s.is_well_formed());
        let iter = s.encode_utf16();
        assert_eq!(iter.size_hint(), (3, Some(3)));
        assert_eq!(iter.count(), 3);
    }

    #[test]
    fn interior_pair_and_lone_tail_normalize_correctly() {
        // Pair heals even when followed by a lone surrogate elsewhere.
        let s = JsString::from_code_units(&[HIGH, LOW, HIGH]);
        assert!(!s.is_well_formed());
        assert_eq!(s.code_units_vec(), vec![HIGH, LOW, HIGH]);
        assert_eq!(s.as_utf8_projection(), "\u{1F600}\u{FFFD}");
    }

    // --- ES-semantics helpers (bd-rdnhc) ----------------------------------

    /// bd-9vouw.403: the byte-counting `utf16_len` and the ASCII-prefix
    /// `code_unit_at` / `code_point_at` agree with decoding the units, for
    /// ASCII, two- and three-byte, supplementary and lone-surrogate text, at
    /// every index and one past the end.
    #[test]
    fn fast_unit_access_matches_decoding_bd_9vouw_403() {
        let samples = [
            JsString::empty(),
            JsString::from("abc"),
            JsString::from("h\u{e9}llo"),
            JsString::from("\u{65e5}\u{672c}\u{8a9e}"),
            JsString::from("a\u{1f600}b"),
            JsString::from("\u{1f600}"),
            JsString::from("abc\u{e9}xyz"),
            JsString::from_code_units(&[0x61, 0xD800, 0x62]),
            JsString::from_code_units(&[0xDC00]),
        ];
        for sample in samples {
            let units: Vec<u16> = sample.encode_utf16().collect();
            assert_eq!(sample.utf16_len(), units.len(), "{sample:?}");
            for index in 0..=units.len() {
                assert_eq!(
                    sample.code_unit_at(index),
                    units.get(index).copied(),
                    "{sample:?} {index}"
                );
                let decoded = {
                    let mut rest = units.iter().copied().skip(index);
                    rest.next().map(|first| match rest.next() {
                        Some(second)
                            if (0xD800..0xDC00).contains(&first)
                                && (0xDC00..0xE000).contains(&second) =>
                        {
                            0x10000
                                + ((u32::from(first) - 0xD800) << 10)
                                + (u32::from(second) - 0xDC00)
                        }
                        _ => u32::from(first),
                    })
                };
                assert_eq!(sample.code_point_at(index), decoded, "{sample:?} {index}");
            }
        }
    }

    /// bd-9vouw.467: the UTF-16 length a string keeps from construction is
    /// the decoded count however it was built (concatenation adds lengths,
    /// a char, an owned String, serde), `utf16_slice` equals slicing the
    /// decoded units for every range, and the kept length costs no space.
    #[test]
    fn kept_length_and_slices_match_decoding_bd_9vouw_467() {
        let healed = JsString::from_code_units(&[0x61, 0xD83D])
            .concat(&JsString::from_code_units(&[0xDE00, 0x62]));
        assert!(healed.is_well_formed());
        let samples = [
            JsString::from("abc").concat(&JsString::from("defg")),
            JsString::from("h\u{e9}").concat(&JsString::from("\u{1f600}x")),
            JsString::from('\u{1f600}'),
            JsString::from('z'),
            JsString::from(String::from("\u{65e5}a")),
            JsString::from(Arc::<str>::from("ascii only")),
            serde_json::from_str::<JsString>("\"j\\u00e9son\"").expect("string"),
            serde_json::from_str::<JsString>("{\"$wtf16\":[97,55296,98]}").expect("units"),
            healed,
            JsString::from_code_units(&[0xD800]).concat(&JsString::from("tail")),
            JsString::empty(),
        ];
        for sample in samples {
            let units: Vec<u16> = sample.encode_utf16().collect();
            assert_eq!(sample.utf16_len(), units.len(), "{sample:?}");
            for start in 0..=units.len() {
                for end in start..=units.len() {
                    let slice = sample.utf16_slice(start, end);
                    assert_eq!(
                        slice,
                        JsString::from_code_units(&units[start..end]),
                        "{sample:?} {start}..{end}"
                    );
                    assert_eq!(slice.utf16_len(), end - start, "{sample:?} {start}..{end}");
                }
            }
            // Out-of-range bounds clamp instead of panicking.
            assert_eq!(
                sample.utf16_slice(units.len() + 3, units.len() + 9),
                JsString::empty()
            );
        }
        assert_eq!(std::mem::size_of::<JsString>(), 16);
    }

    #[test]
    fn code_point_at_is_unit_indexed_and_combines_pairs() {
        let s = JsString::from("a\u{1F600}b"); // units [61, D83D, DE00, 62]
        assert_eq!(s.code_point_at(0), Some(0x61));
        assert_eq!(s.code_point_at(1), Some(0x1F600));
        assert_eq!(s.code_point_at(2), Some(u32::from(LOW)));
        assert_eq!(s.code_point_at(3), Some(0x62));
        assert_eq!(s.code_point_at(4), None);
    }

    #[test]
    fn code_point_at_lone_surrogate_yields_its_own_unit_value() {
        let s = JsString::from_code_units(&[0x61, HIGH]);
        assert_eq!(s.code_point_at(1), Some(u32::from(HIGH)));
        let t = JsString::from_code_units(&[LOW, 0x62]);
        assert_eq!(t.code_point_at(0), Some(u32::from(LOW)));
    }

    #[test]
    fn code_point_elements_split_well_formed_content_per_char() {
        let s = JsString::from("a\u{1F600}b");
        let elements = s.code_point_elements();
        assert_eq!(
            elements,
            vec![
                JsString::from("a"),
                JsString::from("\u{1F600}"),
                JsString::from("b")
            ]
        );
    }

    #[test]
    fn code_point_elements_preserve_lone_surrogates_exactly() {
        // [HIGH, HIGH, LOW]: first HIGH is unpaired, second pair heals.
        let s = JsString::from_code_units(&[HIGH, HIGH, LOW]);
        let elements = s.code_point_elements();
        assert_eq!(elements.len(), 2);
        assert_eq!(elements[0].code_units_vec(), vec![HIGH]);
        assert!(!elements[0].is_well_formed());
        assert_eq!(elements[1], JsString::from("\u{1F600}"));
    }

    #[test]
    fn utf16_cmp_orders_astral_below_high_bmp() {
        // ES code-unit order: U+1F600 starts with 0xD83D which sorts below
        // U+FF5A; code-point (derived Ord) order says the opposite.
        let astral = JsString::from("\u{1F600}");
        let high_bmp = JsString::from("\u{FF5A}");
        assert_eq!(astral.utf16_cmp(&high_bmp), std::cmp::Ordering::Less);
        assert_eq!(high_bmp.utf16_cmp(&astral), std::cmp::Ordering::Greater);
        assert!(astral.cmp(&high_bmp) == std::cmp::Ordering::Greater);
    }

    #[test]
    fn utf16_cmp_orders_lone_surrogates_by_exact_unit() {
        // Under the projection both sides render U+FFFD; the exact units
        // must decide. 0xD800 < 0xE000 in code-unit space even though the
        // projection of the lone surrogate (U+FFFD) sorts above U+E000.
        let lone = JsString::from_code_units(&[0xD800]);
        let private_use = JsString::from("\u{E000}");
        assert_eq!(lone.utf16_cmp(&private_use), std::cmp::Ordering::Less);
        assert_eq!(
            JsString::from_code_units(&[0xD800]).utf16_cmp(&JsString::from_code_units(&[0xD801])),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn utf16_index_of_uses_code_unit_offsets() {
        let s = JsString::from("a\u{1F600}b"); // units [61, D83D, DE00, 62]
        assert_eq!(s.utf16_index_of(&JsString::from("b"), 0), Some(3));
        assert_eq!(s.utf16_index_of(&JsString::from("a"), 1), None);
        // A `from` that splits the surrogate pair is a legal offset.
        assert_eq!(s.utf16_index_of(&JsString::from("b"), 2), Some(3));
        // A lone-surrogate needle matches the exact unit, not the projection.
        assert_eq!(
            s.utf16_index_of(&JsString::from_code_units(&[HIGH]), 0),
            Some(1)
        );
    }

    #[test]
    fn utf16_index_of_empty_needle_matches_at_clamped_from() {
        let s = JsString::from("abc");
        assert_eq!(s.utf16_index_of(&JsString::empty(), 0), Some(0));
        assert_eq!(s.utf16_index_of(&JsString::empty(), 99), Some(3));
        assert_eq!(
            JsString::empty().utf16_index_of(&JsString::from("x"), 0),
            None
        );
    }

    #[test]
    fn utf16_last_index_of_finds_highest_start_at_or_before_from() {
        let s = JsString::from("abab");
        let needle = JsString::from("ab");
        assert_eq!(s.utf16_last_index_of(&needle, 99), Some(2));
        assert_eq!(s.utf16_last_index_of(&needle, 1), Some(0));
        assert_eq!(s.utf16_last_index_of(&JsString::from("z"), 99), None);
        assert_eq!(s.utf16_last_index_of(&JsString::empty(), 99), Some(4));
        let astral = JsString::from("\u{1F600}\u{1F600}");
        assert_eq!(
            astral.utf16_last_index_of(&JsString::from_code_units(&[LOW]), 99),
            Some(3)
        );
    }

    #[test]
    fn utf16_search_matches_exhaustive_code_unit_oracle() {
        fn corpus(max_len: usize) -> Vec<Vec<u16>> {
            let mut all = vec![Vec::new()];
            let mut level = vec![Vec::new()];
            for _ in 0..max_len {
                let mut next = Vec::new();
                for prefix in &level {
                    for unit in [0x61, HIGH, LOW] {
                        let mut value = prefix.clone();
                        value.push(unit);
                        next.push(value);
                    }
                }
                all.extend(next.iter().cloned());
                level = next;
            }
            all
        }

        let needles = corpus(3);
        for haystack in corpus(4) {
            let string = JsString::from_code_units(&haystack);
            for units in &needles {
                let needle = JsString::from_code_units(units);
                let matches: Vec<usize> = (0..=haystack.len())
                    .filter(|&index| {
                        haystack.get(index..index + units.len()) == Some(units.as_slice())
                    })
                    .collect();
                for from in (0..=haystack.len() + 1).chain(std::iter::once(usize::MAX)) {
                    let start = from.min(haystack.len());
                    let first = matches.iter().copied().find(|&index| index >= start);
                    let last = matches.iter().copied().rev().find(|&index| index <= start);
                    assert_eq!(
                        string.utf16_index_of(&needle, from),
                        first,
                        "indexOf: {haystack:?}, {units:?}, {from}"
                    );
                    assert_eq!(
                        string.utf16_last_index_of(&needle, from),
                        last,
                        "lastIndexOf: {haystack:?}, {units:?}, {from}"
                    );
                }
            }
        }
    }

    #[test]
    fn utf16_search_retains_overlapping_matches_and_clamps_extreme_offsets() {
        let string = JsString::from("aaaaa");
        let needle = JsString::from("aaa");
        assert_eq!(string.utf16_index_of(&needle, 1), Some(1));
        assert_eq!(string.utf16_index_of(&needle, usize::MAX), None);
        assert_eq!(string.utf16_last_index_of(&needle, usize::MAX), Some(2));
        assert_eq!(string.utf16_last_index_of(&needle, 1), Some(1));
        assert_eq!(string.utf16_last_index_of(&needle, 0), Some(0));
        assert_eq!(
            string.utf16_index_of(&JsString::empty(), usize::MAX),
            Some(5)
        );
        assert_eq!(
            string.utf16_last_index_of(&JsString::empty(), usize::MAX),
            Some(5)
        );
    }

    #[test]
    fn utf16_search_does_not_confuse_surrogates_with_their_projection() {
        let string = JsString::from_code_units(&[0xFFFD, HIGH, LOW, LOW, HIGH]);
        let high = JsString::from_code_units(&[HIGH]);
        let low_high = JsString::from_code_units(&[LOW, HIGH]);
        assert_eq!(string.utf16_index_of(&high, 0), Some(1));
        assert_eq!(string.utf16_index_of(&high, 2), Some(4));
        assert_eq!(string.utf16_last_index_of(&high, usize::MAX), Some(4));
        assert_eq!(string.utf16_index_of(&low_high, 0), Some(3));
        assert_eq!(
            string.utf16_last_index_of(&JsString::from("\u{FFFD}"), usize::MAX),
            Some(0)
        );
    }

    #[test]
    fn utf16_search_bounds_comparisons_for_adversarial_repeated_prefixes() {
        let haystack = vec![0x61; 65_536];
        let mut needle = vec![0x61; 8_192];
        needle.push(0x62);
        for find_last in [false, true] {
            let mut comparisons = 0_usize;
            let found = search_utf16_units_with_eq(
                haystack.iter().copied(),
                &needle,
                find_last,
                |left, right| {
                    comparisons += 1;
                    left == right
                },
            );
            assert_eq!(found, None);
            assert!(comparisons <= 4 * (haystack.len() + needle.len()));
        }
    }

    #[test]
    fn utf16_search_bounds_work_when_every_match_overlaps() {
        let haystack = vec![0x61; 16_384];
        let needle = vec![0x61; 4_096];
        let mut comparisons = 0_usize;
        let found =
            search_utf16_units_with_eq(haystack.iter().copied(), &needle, true, |left, right| {
                comparisons += 1;
                left == right
            });
        assert_eq!(found, Some(haystack.len() - needle.len()));
        assert!(comparisons <= 4 * (haystack.len() + needle.len()));
    }

    #[test]
    fn utf16_search_first_match_does_not_consume_the_remaining_stream() {
        let haystack = (0..).map(|index| {
            assert!(index < 3, "matcher read beyond the first match");
            [1_u16, 2, 3][index]
        });
        assert_eq!(search_utf16_units(haystack, &[2, 3], false), Some(1));
    }

    #[test]
    fn weak_observers_release_payloads_and_preserve_ordinary_string_semantics() {
        let body = "sku:one,".repeat(40_001);
        let bytes = Arc::<str>::from(body.as_str());
        let original = JsString::from(Arc::clone(&bytes));
        let (owner, observer) = original.clone().with_weak_handle();
        assert!(original.weak_handle().is_none());
        let borrowed = owner.weak_handle().unwrap();
        assert!(borrowed.is_owner(&owner));
        assert!(!borrowed.is_owner(&original));
        assert_eq!(Arc::strong_count(&bytes), 3);
        assert_eq!(Arc::weak_count(&bytes), 0);
        assert!(observer.is_owner(&owner));
        assert!(!observer.is_owner(&original));
        assert!(!observer.is_owner(&JsString::from(&body)));
        assert!(owner.is_ascii());
        assert_eq!(owner.retained_bytes(32), original.retained_bytes(32));
        assert_same_string(&owner, &body);
        assert_eq!(original, owner);
        let joined = owner.concat(&JsString::from("β"));
        assert_same_string(&joined, &format!("{body}β"));
        drop(joined);
        let recovered = observer.upgrade().unwrap();
        drop(owner);
        assert!(observer.is_owner(&recovered));
        drop(recovered);
        assert!(observer.upgrade().is_none());
        assert!(borrowed.upgrade().is_none());
        assert_eq!(Arc::strong_count(&bytes), 2);
        assert_eq!(Arc::weak_count(&bytes), 0);
    }

    #[test]
    fn weak_observers_do_not_join_ropes_or_collapse_exact_units() {
        let base = "coffee☕".repeat(900);
        let (rope, observer) = JsString::from(&base)
            .concat(&JsString::from(&base))
            .with_weak_handle();
        assert!(observer.is_owner(&rope));
        assert!(rope.utf8.available_flat().is_none());
        assert_same_string(&observer.upgrade().unwrap(), &base.repeat(2));
        drop(rope);
        assert!(observer.upgrade().is_none());
        let (exact, observer) = JsString::from_code_units(&[0xD800]).with_weak_handle();
        assert!(observer.is_owner(&exact));
        assert!(!observer.is_owner(&JsString::from("\u{fffd}")));
        assert!(!observer.is_owner(&JsString::from_code_units(&[0xd801])));
        assert_eq!(observer.upgrade().unwrap().code_unit_at(0), Some(0xD800));
        drop(exact);
        assert!(observer.upgrade().is_none());
    }

    /// Every observable of `concat`'s result against the same text in one
    /// buffer, without and then with joining.
    fn assert_same_string(built: &JsString, expected: &str) {
        let flat = JsString::from(expected);
        let units: Vec<u16> = expected.encode_utf16().collect();
        assert_eq!(built.len(), expected.len());
        assert_eq!(built.is_empty(), expected.is_empty());
        assert_eq!(built.utf16_len(), units.len());
        assert!(built.is_well_formed());
        for index in [
            0,
            1,
            units.len() / 3,
            units.len() / 2,
            units.len().saturating_sub(1),
        ] {
            assert_eq!(
                built.code_unit_at(index),
                units.get(index).copied(),
                "{index}"
            );
            assert_eq!(
                built.code_point_at(index),
                flat.code_point_at(index),
                "{index}"
            );
        }
        let (start, end) = (units.len() / 4, units.len() / 2);
        assert_eq!(built.utf16_slice(start, end), flat.utf16_slice(start, end));
        assert_eq!(built, &flat);
        assert_eq!(built.cmp(&flat), std::cmp::Ordering::Equal);
        assert!(*built < JsString::from(format!("{expected}~")));
        assert_eq!(built.as_str(), Some(expected));
        assert_eq!(built, expected);
        assert_eq!(built.to_string(), expected);
        assert_eq!(format!("{built:?}"), format!("{flat:?}"));
        assert_eq!(built.canonical_value(), flat.canonical_value());
        assert_eq!(
            serde_json::to_string(built).expect("serialize"),
            serde_json::to_string(&flat).expect("serialize")
        );
        assert!(built.encode_utf16().eq(units.iter().copied()));
    }

    #[test]
    fn appends_build_concatenations_joined_on_first_read_bd_9vouw_468() {
        let pieces = [
            JsString::from("abcdefg"),
            JsString::from("h\u{e9}\u{1f600}"),
        ];
        let mut built = JsString::empty();
        let mut expected = String::new();
        for round in 0..20_000 {
            let piece = &pieces[round % 2];
            built = built.concat(piece);
            expected.push_str(piece);
        }
        // Short last pieces are merged up to CONCAT_COPY_MAX_BYTES, so the
        // nodes stay a small fraction of the bytes; each byte sits in exactly
        // one piece.
        let parts = built.concat_parts();
        assert!(parts.nodes >= 1, "{parts:?}");
        assert!(
            parts.nodes <= expected.len() / (CONCAT_COPY_MAX_BYTES - 12) + 1,
            "{parts:?}"
        );
        assert_eq!(parts.pieces, parts.nodes + 1);
        assert_eq!(parts.piece_bytes, expected.len());
        let retained = built.retained_bytes(24);
        assert_eq!(
            retained,
            (parts.nodes * CONCAT_NODE_BYTES
                + parts.pieces * 24
                + parts.piece_bytes
                + built.utf8.index_bytes()) as u64
        );
        // Nodes plus pieces bound the joined buffer the string keeps later.
        assert!(retained >= JsString::from(expected.as_str()).retained_bytes(24));
        assert_same_string(&built, &expected);
        // Joining does not change what an estimate charges.
        assert_eq!(built.concat_parts(), parts);
        assert_eq!(built.retained_bytes(24), retained);

        // Prepending merges the first piece the same way.
        let mut built = JsString::empty();
        for round in 0..20_000 {
            built = pieces[round % 2].concat(&built);
        }
        let expected: String = (0..20_000)
            .rev()
            .map(|round| pieces[round % 2].as_utf8_projection())
            .collect();
        let parts = built.concat_parts();
        assert!(
            parts.nodes <= expected.len() / (CONCAT_COPY_MAX_BYTES - 12) + 1,
            "{parts:?}"
        );
        assert_same_string(&built, &expected);

        // Short results stay one buffer.
        let short = JsString::from("ab").concat(&JsString::from("cd"));
        assert_eq!(short.concat_parts(), ConcatParts::default());
        assert_eq!(short.retained_bytes(24), 24 + 4);
        // Concatenating the empty string keeps the other operand.
        assert_eq!(built.concat(&JsString::empty()).concat_parts(), parts);
    }

    #[test]
    fn long_concatenation_chains_join_and_drop_without_recursion_bd_9vouw_468() {
        // Pieces longer than CONCAT_COPY_MAX_BYTES are never merged: one node
        // per append, a chain as deep as the append count.
        let piece = JsString::from("x".repeat(CONCAT_COPY_MAX_BYTES + 1));
        let mut deep = piece.clone();
        for _ in 0..200_000 {
            deep = deep.concat(&piece);
        }
        assert_eq!(
            deep.concat_parts(),
            ConcatParts {
                nodes: 200_000,
                pieces: 200_001,
                piece_bytes: 200_001 * (CONCAT_COPY_MAX_BYTES + 1),
            }
        );
        assert_eq!(deep.len(), 200_001 * (CONCAT_COPY_MAX_BYTES + 1));
        // Dropping a 200,000-node chain recursively overflows a test stack.
        drop(deep);

        let mut joined = piece.clone();
        for _ in 0..20_000 {
            joined = joined.concat(&piece);
        }
        let text = joined.as_str().expect("well-formed");
        assert_eq!(text.len(), 20_001 * (CONCAT_COPY_MAX_BYTES + 1));
        assert!(text.bytes().all(|byte| byte == b'x'));
    }

    #[test]
    fn joining_releases_the_parts_and_later_appends_build_on_the_joined_bytes_bd_9vouw_468() {
        let first = JsString::from("y".repeat(2_000));
        let second = JsString::from("z".repeat(2_000));
        let first_count = |text: &JsString| match &text.utf8 {
            Text::Ascii(bytes) => Arc::strong_count(bytes),
            Text::Complex(_) => 0,
        };
        let built = first.concat(&second);
        assert_eq!(built.concat_parts().nodes, 1);
        assert_eq!(first_count(&first), 2);
        assert_eq!(built.as_str().map(str::len), Some(4_000));
        // The node keeps only its joined bytes now.
        assert_eq!(first_count(&first), 1);
        assert_eq!(first_count(&second), 1);
        assert_same_string(
            &built,
            &format!("{}{}", "y".repeat(2_000), "z".repeat(2_000)),
        );

        // An append after a read starts from the joined bytes: one node over
        // two pieces, not a chain that keeps the earlier node and its copy.
        let mut grown = built.clone();
        for _ in 0..50 {
            grown = grown.concat(&second);
            assert!(grown.as_str().is_some());
        }
        let next = grown.concat(&second);
        assert_eq!(
            next.concat_parts(),
            ConcatParts {
                nodes: 1,
                pieces: 2,
                piece_bytes: grown.len() + 2_000,
            }
        );
    }

    /// StringIndexOf and lastIndexOf's grain, by brute force over units.
    fn reference_index_of(
        haystack: &[u16],
        needle: &[u16],
        from: usize,
        last: bool,
    ) -> Option<usize> {
        let fits = |start: usize| haystack.get(start..start + needle.len()) == Some(needle);
        if last {
            let top = from.min(haystack.len().checked_sub(needle.len())?);
            (0..=top).rev().find(|start| fits(*start))
        } else {
            let from = from.min(haystack.len());
            (from..=haystack.len()).find(|start| fits(*start))
        }
    }

    #[test]
    fn ascii_index_of_searches_bytes_and_matches_units_bd_9vouw_475() {
        let haystacks = [
            JsString::from("abcabcabc"),
            JsString::from(""),
            JsString::from("a"),
            JsString::from("x".repeat(600)).concat(&JsString::from("needle,".repeat(300))),
        ];
        let needles = [
            JsString::from(""),
            JsString::from("abc"),
            JsString::from("c"),
            JsString::from("bca"),
            JsString::from("abcabcabcd"),
            JsString::from("needle,"),
            JsString::from("x,"),
            JsString::from("\u{e9}"),
            JsString::from_code_units(&[0x61, HIGH]),
        ];
        for haystack in &haystacks {
            assert!(haystack.is_ascii());
            let units: Vec<u16> = haystack.encode_utf16().collect();
            for needle in &needles {
                let needle_units: Vec<u16> = needle.encode_utf16().collect();
                for from in [0, 1, 2, 3, 5, 7, 8, 9, 10, 599, 600, 601, 2700, 99_999] {
                    assert_eq!(
                        haystack.utf16_index_of(needle, from),
                        reference_index_of(&units, &needle_units, from, false),
                        "indexOf {needle:?} from {from} in {} units",
                        units.len()
                    );
                    assert_eq!(
                        haystack.utf16_last_index_of(needle, from),
                        reference_index_of(&units, &needle_units, from, true),
                        "lastIndexOf {needle:?} from {from} in {} units",
                        units.len()
                    );
                }
            }
        }
        assert!(!JsString::from("\u{e9}").is_ascii());
        assert!(!JsString::from_code_units(&[HIGH]).is_ascii());
    }

    #[test]
    fn concatenations_with_lone_surrogates_stay_exact_bd_9vouw_468() {
        let long = "a".repeat(2_000);
        let mut built = JsString::from(long.as_str());
        built = built.concat(&JsString::from("b".repeat(2_000)));
        assert_eq!(built.concat_parts().nodes, 1);
        let lone = built.concat(&JsString::from_code_units(&[HIGH]));
        assert!(!lone.is_well_formed());
        assert_eq!(lone.utf16_len(), 4_001);
        assert_eq!(lone.code_unit_at(4_000), Some(HIGH));
        assert_eq!(lone.concat_parts(), ConcatParts::default());
        // A trailing high surrogate still heals against a leading low one.
        let healed = lone.concat(&JsString::from_code_units(&[LOW]));
        assert_same_string(&healed, &format!("{long}{}\u{1f600}", "b".repeat(2_000)));
    }

    #[test]
    fn concat_exact_non_healing_matches_from_code_units_canonical_invariant_bd_ufeaw() {
        let cases: &[(&[u16], &[u16])] = &[
            // Exact + well-formed (ASCII, BMP, astral)
            (&[0xD800, 0x0061], &[0x0062, 0x00E9, 0xD83D, 0xDE00]),
            // Well-formed + exact
            (&[0x0061, 0xD83D, 0xDE00], &[0xDC00, 0x0062]),
            // Exact ending with high + well-formed starting with astral pair (must NOT heal)
            (&[0xD800], &[0xD83D, 0xDE00]),
            // Exact + exact non-healing boundaries
            (&[0xD800], &[0xD801]),
            (&[0xDC00], &[0xDC01]),
            (&[0xDC00], &[0xD800]),
            (&[0xD800, 0x0078], &[0xDC00]),
            // Exact + exact healing boundaries (must still heal and re-normalize)
            (&[0xD83D], &[0xDE00]),
            (&[0xD800, 0xD83D], &[0xDE00, 0x0061]),
            (&[0x0061, 0xD83D], &[0xDE00, 0xDFFF]),
        ];
        for &(left_units, right_units) in cases {
            let left = JsString::from_code_units(left_units);
            let right = JsString::from_code_units(right_units);
            let actual = left.concat(&right);
            let mut combined = Vec::with_capacity(left_units.len() + right_units.len());
            combined.extend_from_slice(left_units);
            combined.extend_from_slice(right_units);
            let expected = JsString::from_code_units(&combined);
            assert_eq!(actual, expected);
            assert_eq!(actual.is_well_formed(), expected.is_well_formed());
            assert_eq!(actual.as_utf8_projection(), expected.as_utf8_projection());
            assert_eq!(actual.code_units_vec(), expected.code_units_vec());
            assert_eq!(actual.utf16_len(), expected.utf16_len());
            assert_eq!(actual.len(), expected.len());
        }
    }

    #[test]
    fn unicode_span_casing_preserves_surrogates_and_context() {
        let input = JsString::from_code_units(&[
            0xd800, 0x039f, 0x03a3, 0x0301, 0xdc00, 0x03a3, 0x0041, 0xd800,
        ]);
        let lower = input
            .try_map_unicode_spans::<()>(|text| Ok(text.to_lowercase()))
            .expect("case conversion is infallible");
        assert_eq!(
            lower.code_units_vec(),
            [
                0xd800, 0x03bf, 0x03c2, 0x0301, 0xdc00, 0x03c3, 0x0061, 0xd800
            ]
        );

        let input =
            JsString::from_code_units(&[0xd800, 0x00df, 0xdc00, 0x0130, 0xd801, 0xdc28, 0xd800]);
        let upper = input
            .try_map_unicode_spans::<()>(|text| Ok(text.to_uppercase()))
            .expect("case conversion is infallible");
        assert_eq!(
            upper.code_units_vec(),
            [
                0xd800, 0x0053, 0x0053, 0xdc00, 0x0130, 0xd801, 0xdc00, 0xd800
            ]
        );
        let lower = input
            .try_map_unicode_spans::<()>(|text| Ok(text.to_lowercase()))
            .expect("case conversion is infallible");
        assert_eq!(
            lower.code_units_vec(),
            [
                0xd800, 0x00df, 0xdc00, 0x0069, 0x0307, 0xd801, 0xdc28, 0xd800
            ]
        );
    }

    #[test]
    fn unicode_span_transform_preserves_every_unpaired_surrogate() {
        for surrogate in 0xd800..=0xdfff {
            let input = JsString::from_code_units(&[surrogate, 0x0041, surrogate]);
            let actual = input
                .try_map_unicode_spans::<()>(|text| Ok(text.to_lowercase()))
                .expect("case conversion is infallible");
            assert_eq!(actual.code_units_vec(), [surrogate, 0x0061, surrogate]);
            assert!(!actual.is_well_formed());
        }
    }

    #[test]
    fn unicode_span_validation_rejects_empty_and_all_surrogate_inputs() {
        for input in [
            JsString::empty(),
            JsString::from_code_units(&[0xd800]),
            JsString::from_code_units(&[0xdc00, 0xd800]),
            JsString::from_code_units(&[0x0041, 0xd800, 0x0042]),
        ] {
            let before = input.code_units_vec();
            let result = input.try_map_unicode_spans::<&str>(|_| Err("invalid form"));
            assert_eq!(result, Err("invalid form"));
            assert_eq!(input.code_units_vec(), before);
        }
    }

    #[test]
    fn stack_buffered_concat_and_inline_flat_ordering_match_boundary_lengths() {
        // Test empty, <= 128 B (small stack buffer), 129..=1024 B (medium stack
        // buffer), and > 1024 B (rope) boundaries including multi-byte UTF-8.
        let empty = JsString::from("");
        assert!(empty.is_empty());
        assert_eq!(empty, JsString::empty());

        for (left_len, right_len) in [
            (1usize, 1usize),
            (64, 64),     // exactly 128 B
            (64, 65),     // 129 B (medium stack buffer)
            (512, 511),   // 1023 B (< CONCAT_COPY_MAX_BYTES)
            (512, 512),   // 1024 B (rope threshold)
            (1024, 1024), // 2048 B (rope)
        ] {
            let l_str = "a".repeat(left_len);
            let r_str = "b".repeat(right_len);
            let joined = JsString::from(l_str.as_str()).concat(&JsString::from(r_str.as_str()));
            let expected = format!("{l_str}{r_str}");
            assert_eq!(joined.as_str(), Some(expected.as_str()));
            assert_eq!(joined.len(), expected.len());
            assert_eq!(joined.utf16_len(), expected.len());
        }

        // Multi-byte UTF-8 across the 128-byte and 1024-byte stack boundaries.
        let l_uni = "é😀".repeat(20); // 120 bytes
        let r_uni = "Ω🚀".repeat(5); // 30 bytes -> 150 bytes total
        let joined_uni = JsString::from(l_uni.as_str()).concat(&JsString::from(r_uni.as_str()));
        let expected_uni = format!("{l_uni}{r_uni}");
        assert_eq!(joined_uni.as_str(), Some(expected_uni.as_str()));
        assert_eq!(joined_uni.utf16_len(), expected_uni.encode_utf16().count());

        // Flat Ord / PartialEq agreement with &str including Arc::ptr_eq sharing.
        let a = JsString::from("alpha");
        let a_clone = a.clone();
        let b = JsString::from("beta");
        assert_eq!(a, a_clone);
        assert_eq!(a.cmp(&a_clone), std::cmp::Ordering::Equal);
        assert!(a < b);
        assert!(b > a);
    }

    #[test]
    fn compact_16_byte_js_string_preserves_equality_ordering_wire_and_deep_drop() {
        assert_eq!(std::mem::size_of::<JsString>(), 16);

        // Flat ASCII vs unjoined ASCII rope symmetry.
        let flat_ascii = JsString::from("a".repeat(2048));
        let rope_ascii = JsString::from("a".repeat(1024)).concat(&JsString::from("a".repeat(1024)));
        assert!(matches!(flat_ascii.utf8, Text::Ascii(_)));
        assert!(rope_ascii.utf8.concat_node().is_some());
        assert_eq!(flat_ascii, rope_ascii);
        assert_eq!(rope_ascii, flat_ascii);
        assert_eq!(flat_ascii.cmp(&rope_ascii), std::cmp::Ordering::Equal);
        assert_eq!(rope_ascii.cmp(&flat_ascii), std::cmp::Ordering::Equal);
        assert!(flat_ascii.is_ascii());
        assert!(rope_ascii.is_ascii());

        // Non-ASCII flat vs unjoined non-ASCII rope symmetry and ASCII inequality.
        let flat_uni = JsString::from("é😀".repeat(400));
        let rope_uni = JsString::from("é😀".repeat(200)).concat(&JsString::from("é😀".repeat(200)));
        assert_eq!(flat_uni, rope_uni);
        assert_eq!(rope_uni, flat_uni);
        assert_ne!(flat_ascii, flat_uni);
        assert_ne!(flat_uni, flat_ascii);

        // Total-order parity across Ascii, NonAscii, Concat, and Exact variants:
        // projection compares first, then WellFormed < Exact, then exact units.
        let ascii_z = JsString::from("z");
        let replacement = JsString::from("\u{FFFD}");
        let lone_d800 = JsString::from_code_units(&[0xD800]);
        let lone_d801 = JsString::from_code_units(&[0xD801]);
        let high_bmp = JsString::from("\u{FFFF}");
        let ordered = [&ascii_z, &replacement, &lone_d800, &lone_d801, &high_bmp];
        for (i, left) in ordered.iter().enumerate() {
            for (j, right) in ordered.iter().enumerate() {
                assert_eq!(
                    left.cmp(right),
                    i.cmp(&j),
                    "ord mismatch for index {i} vs {j}: {left:?} vs {right:?}"
                );
                assert_eq!(left == right, i == j);
            }
        }

        // Wire parity for both well-formed and lone-surrogate representations.
        assert_eq!(serde_json::to_string(&ascii_z).unwrap(), "\"z\"");
        assert_eq!(
            serde_json::to_string(&lone_d800).unwrap(),
            r#"{"$wtf16":[55296]}"#
        );
        assert_eq!(
            serde_json::from_str::<JsString>(r#"{"$wtf16":[55296]}"#).unwrap(),
            lone_d800
        );

        // Deep concatenation chain drops iteratively without stack overflow.
        let chunk = JsString::from("x".repeat(CONCAT_COPY_MAX_BYTES + 1));
        let mut chain = chunk.clone();
        for _ in 0..4_000 {
            chain = chain.concat(&chunk);
        }
        assert_eq!(chain.utf16_len(), 4_001 * (CONCAT_COPY_MAX_BYTES + 1));
        drop(chain);

        // `from_well_formed_ascii` & inline `retained_bytes` parity.
        let ascii_fast = JsString::from_well_formed_ascii("quick123fox");
        assert_eq!(ascii_fast, JsString::from("quick123fox"));
        assert_eq!(ascii_fast.retained_bytes(48), 48 + 11);
        assert!(JsString::from_well_formed_ascii("").is_empty());
        assert_eq!(JsString::from(&String::new()), JsString::empty());
    }
}
