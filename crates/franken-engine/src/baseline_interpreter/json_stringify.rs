//! Observable, bounded JSON serialization on the native interpreter.
//!
//! The traversal is an explicit work stack. Property selection is snapshotted,
//! but Get, toJSON and replacer calls stay live and ordered. Only ancestors
//! participate in cycle detection, and no guest mutation is rolled back on an
//! exception. Scratch remains charged across reentrant guest calls. Nesting is
//! bounded by the execution, memory and output budgets, not the native stack.

use super::*;

mod output;

/// One heap-local proof, with only a weak reference to a fixed-size header.
/// Never carry the proof through a seed, checkpoint or heap clone.
#[derive(Debug, Default)]
pub(super) struct PlainJsonReuse(Option<RenderedGraph>);

impl Clone for PlainJsonReuse {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PlainJsonReuse {
    /// Only the one-argument v1 telemetry frame is a function of this string
    /// alone. A guest may change the source graph, but an already returned
    /// string is immutable. Match its live allocation including the length,
    /// without keeping another owner or comparing potentially private bytes.
    pub(super) fn single_string_frame(
        &self,
        text: &JsString,
    ) -> Option<&std::cell::OnceCell<ContentHash>> {
        let saved = self.0.as_ref()?;
        saved
            .text
            .is_owner(text)
            .then_some(&saved.single_string_frame)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlainJsonRoot {
    object: ObjectId,
    object_proto: Option<ObjectId>,
    array_proto: Option<ObjectId>,
    max_string_size: usize,
}

#[derive(Debug)]
struct RenderedGraph {
    root: PlainJsonRoot,
    slots: std::ops::RangeInclusive<usize>,
    /// Popped data edges, including the root and every alias. Zero until
    /// the ordinary provenance walk has checked this exact interval.
    data_work: u64,
    work: u64,
    scratch: u64,
    text: frankenengine_core::js_string::WeakJsString,
    single_string_frame: std::cell::OnceCell<ContentHash>,
    parsed: Option<ParsedGraph>,
}

impl RenderedGraph {
    fn chunks(&self) -> std::ops::RangeInclusive<usize> {
        *self.slots.start() / HEAP_CHUNK_SLOTS..=*self.slots.end() / HEAP_CHUNK_SLOTS
    }

    fn watched(&self, heap: &Heap) -> bool {
        // A chunk absent at render time cannot contain a live ID. A pop
        // drops the proof. Collection must prove the full interval survives.
        heap.chunks.get(self.chunks()).is_some_and(|range| {
            range
                .iter()
                .flatten()
                .all(|chunk| chunk.json_watch.get().is_some())
        })
    }
}

/// A fresh parse has its own layout, work and output reservations. Learn
/// those only after actually rendering an untouched copy and comparing every
/// byte with its source. Subsequent copies must come from the same live
/// string and the same public, reviver-free ASCII parser.
#[derive(Debug)]
struct ParsedGraph {
    root: PlainJsonRoot,
    count: usize,
    parse_work: u64,
    data_work: u64,
    cost: Option<(u64, u64)>,
    // The guarded copier already validated every container and preserved
    // its representation. Any subsequent write clears the chunk watch.
    copied_layout: bool,
}

impl ParsedGraph {
    fn slots(&self) -> std::ops::RangeInclusive<usize> {
        let start = self.root.object.0 as usize;
        start..=start + self.count - 1
    }

    fn watched(&self, heap: &Heap) -> bool {
        let slots = self.slots();
        let chunks = *slots.start() / HEAP_CHUNK_SLOTS..=*slots.end() / HEAP_CHUNK_SLOTS;
        heap.chunks.get(chunks).is_some_and(|range| {
            range.iter().all(|slot| {
                slot.as_ref()
                    .is_some_and(|chunk| chunk.json_watch.get().is_some())
            })
        })
    }

    fn unchanged(&self, heap: &Heap) -> bool {
        if !self.watched(heap) {
            return false;
        }
        // A full shape table can select a fallback representation on a
        // fresh parse. Its renderer can have different scratch and polls.
        self.copied_layout
            || self.slots().all(|index| {
                heap.get(index).is_some_and(|object| {
                    let props = &object.properties;
                    if object.is_array {
                        object.cached_dense_length.is_some() && !props.is_dense_sparse()
                    } else {
                        !props.has_index_keys() && (props.is_shaped() || props.is_plain_empty())
                    }
                })
            })
    }
}

impl Heap {
    /// Transfer the single weak render observation through a nonmoving
    /// collection. Unmarked gaps are a miss, even for an unrelated slot in
    /// the interval. A dead parse cannot invalidate a still-live original.
    /// Bare sweeps, rollback and cloned heaps continue to forget everything.
    pub(super) fn take_marked_json_reuse(
        &mut self,
        marked: impl Fn(std::ops::RangeInclusive<usize>) -> bool,
    ) -> PlainJsonReuse {
        let Some(mut saved) = self.json_reuse.get_mut().0.take() else {
            return PlainJsonReuse::default();
        };
        // Only a second visit can establish a complete data walk over
        // the rendered interval. Do no mark scanning for one-off outputs
        // or graphs whose non-enumerable edges escape that interval.
        if saved.data_work == 0
            || saved.text.upgrade().is_none()
            || !saved.watched(self)
            || !marked(saved.slots.clone())
        {
            return PlainJsonReuse::default();
        }
        saved.parsed = saved
            .parsed
            .filter(|p| p.watched(self) && marked(p.slots()));
        PlainJsonReuse(Some(saved))
    }

    /// The rendered interval can be narrower than the reachable data graph
    /// (for example a non-enumerable property can hold an object). A first
    /// walk must check every reached ID against these exact slot bounds.
    pub(super) fn watched_json_data(
        &self,
        object: ObjectId,
    ) -> Option<(std::ops::RangeInclusive<usize>, u64)> {
        let reuse = self.json_reuse.borrow();
        let saved = reuse.0.as_ref()?;
        if saved.root.object == object {
            return saved
                .watched(self)
                .then(|| (saved.slots.clone(), saved.data_work));
        }
        let parsed = saved.parsed.as_ref().filter(|p| p.root.object == object)?;
        parsed
            .watched(self)
            .then(|| (parsed.slots(), parsed.data_work))
    }

    pub(super) fn remember_json_data_work(&self, object: ObjectId, work: u64) {
        let mut reuse = self.json_reuse.borrow_mut();
        if let Some(saved) = &mut reuse.0 {
            if saved.root.object == object {
                saved.data_work = work;
            } else if let Some(parsed) = &mut saved.parsed
                && parsed.root.object == object
            {
                parsed.data_work = work;
            }
        }
    }

    pub(super) fn watch_json_parse(
        &self,
        text: &JsString,
        object: ObjectId,
        start: usize,
        (object_proto, array_proto): (ObjectId, ObjectId),
        max_string_size: usize,
        work: json_parse::ParseWork,
    ) {
        // The parser appends its complete tree after materializing the two
        // prototypes. It never uses an existing object for a child. A pop
        // or unverified sweep invalidates the proof before ID reuse.
        let count = self.len().saturating_sub(start);
        if object.0 as usize != start
            || !(1..=16_384).contains(&count)
            || !(1024..=256 * 1024).contains(&text.len())
        {
            return;
        }
        let mut reuse = self.json_reuse.borrow_mut();
        let Some(saved) = reuse.0.as_mut().filter(|saved| saved.text.is_owner(text)) else {
            return;
        };
        let root = PlainJsonRoot {
            object,
            object_proto: Some(object_proto),
            array_proto: Some(array_proto),
            max_string_size,
        };
        let previous = saved.parsed.as_ref().filter(|previous| {
            let config = PlainJsonRoot {
                object,
                ..previous.root
            };
            previous.count == count && config == root
        });
        let cost = previous.and_then(|p| p.cost);
        // A public, reviver-free ASCII parse creates a tree of fresh
        // containers, never aliases. Transfer only an observed full tree:
        // the same immutable bytes produced one visit per allocation. A
        // different storage tier can change render scratch, not data edges.
        let data_work = previous
            .filter(|p| p.data_work == count as u64)
            .map_or(0, |p| p.data_work);
        let end = self.len() - 1;
        let original = saved.chunks();
        let first = start / HEAP_CHUNK_SLOTS;
        let chunks = &self.chunks[first..=end / HEAP_CHUNK_SLOTS];
        for (offset, slot) in chunks.iter().enumerate() {
            let Some(chunk) = slot else {
                return;
            };
            let index = first + offset;
            let base = index * HEAP_CHUNK_SLOTS;
            let mut lo = start.saturating_sub(base) as u16;
            let hi = (end - base).min(HEAP_CHUNK_SLOTS - 1) as u16;
            if original.contains(&index) {
                // Only the original tail chunk may overlap. Never re-arm a
                // cleared watch: the original could already have changed.
                let Some((original, _)) = chunk.json_watch.get() else {
                    return;
                };
                lo = original;
            }
            chunk.json_watch.set(Some((lo, hi)));
        }
        saved.parsed = Some(ParsedGraph {
            root,
            count,
            parse_work: match work {
                json_parse::ParseWork::Read(n) | json_parse::ParseWork::Copied(n) => n,
            },
            data_work,
            cost,
            copied_layout: matches!(work, json_parse::ParseWork::Copied(_)),
        });
        JsonParseProbe::record(|probe| probe.registrations += 1);
    }

    /// Only the immutable allocation passed to the successful ASCII parser
    /// proves the contents of the entire watched tree. A new string with the
    /// same length, or a render of an arbitrary graph, gives no such proof.
    pub(super) fn watched_json_parse(
        &self,
        text: &JsString,
        (object_proto, array_proto): (ObjectId, ObjectId),
        max_string_size: usize,
    ) -> Option<(std::ops::RangeInclusive<usize>, u64)> {
        let reuse = self.json_reuse.borrow();
        let Some(saved) = reuse.0.as_ref() else {
            JsonParseProbe::record(|probe| probe.no_render += 1);
            return None;
        };
        let Some(parsed) = saved.parsed.as_ref() else {
            JsonParseProbe::record(|probe| probe.no_parse += 1);
            return None;
        };
        if parsed.root.object_proto != Some(object_proto)
            || parsed.root.array_proto != Some(array_proto)
            || parsed.root.max_string_size != max_string_size
        {
            JsonParseProbe::record(|probe| probe.config_misses += 1);
            return None;
        }
        if !saved.text.is_owner(text) {
            JsonParseProbe::record(|probe| probe.owner_misses += 1);
            return None;
        }
        if !parsed.watched(self) {
            JsonParseProbe::record(|probe| probe.invalidated += 1);
            return None;
        }
        Some((parsed.slots(), parsed.parse_work))
    }

    fn live_json_render(&self, root: PlainJsonRoot) -> Option<(JsString, u64, u64)> {
        let reuse = self.json_reuse.borrow();
        let saved = reuse.0.as_ref()?;
        if saved.root != root {
            let parsed = saved.parsed.as_ref().filter(|parsed| parsed.root == root)?;
            let (work, scratch) = parsed.cost?;
            let text = saved.text.upgrade()?;
            return parsed.unchanged(self).then_some((text, work, scratch));
        }
        let text = saved.text.upgrade()?;
        saved
            .watched(self)
            .then_some((text, saved.work, saved.scratch))
    }

    fn remember_json_render(
        &self,
        root: PlainJsonRoot,
        visited: std::ops::RangeInclusive<usize>,
        rendered: String,
        work: u64,
        scratch: u64,
    ) -> JsString {
        // Avoid bookkeeping on tiny values and unbounded scans on large
        // heaps. Cover every visited slot, including aliases on either
        // side of the root. Unrelated globals often precede the entire
        // graph and are written even to bind the result of stringify.
        if rendered.len() < 1024 || self.chunks.len() > 1024 {
            return JsString::from(rendered);
        }
        let mut reuse = self.json_reuse.borrow_mut();
        // Large results can be observed through a weak header too. Keep
        // the existing cap on comparing freshly rendered bytes across roots.
        let (text, weak, single_string_frame) = if rendered.len() <= 256 * 1024
            && let Some(saved) = &mut reuse.0
            && saved.root != root
            && let Some(previous) = saved.text.upgrade()
            && previous.as_str() == Some(rendered.as_str())
        {
            // Collection can leave a newly parsed copy as the first graph
            // observed after the sweep. Prefer the older allocation on an
            // exact tie. For the same object, refresh changed prototype or
            // limit information. Only the text and its digest are shared:
            // the new graph needs its own range, work and scratch charges.
            if saved.root.object.0 < root.object.0 {
                if let Some(parsed) = &mut saved.parsed
                    && parsed.root == root
                    && parsed.unchanged(self)
                {
                    parsed.cost = Some((work, scratch));
                }
                return previous;
            }
            (
                previous,
                saved.text.clone(),
                saved.single_string_frame.clone(),
            )
        } else {
            let (text, weak) = JsString::from(rendered).with_weak_handle();
            (text, weak, std::cell::OnceCell::new())
        };
        let chunks = *visited.start() / HEAP_CHUNK_SLOTS..=*visited.end() / HEAP_CHUNK_SLOTS;
        for index in chunks {
            if let Some(chunk) = &self.chunks[index] {
                let base = index * HEAP_CHUNK_SLOTS;
                let lo = visited.start().saturating_sub(base);
                let hi = (*visited.end() - base).min(HEAP_CHUNK_SLOTS - 1);
                chunk.json_watch.set(Some((lo as u16, hi as u16)));
            }
        }
        reuse.0 = Some(RenderedGraph {
            root,
            slots: visited,
            data_work: 0,
            work,
            scratch,
            text: weak,
            single_string_frame,
            parsed: None,
        });
        text
    }
}

#[derive(Default)]
struct StringifyState {
    output: Vec<u16>,
    projection_bytes: usize,
    gap: Vec<u16>,
    property_list: Option<Vec<JsString>>,
    frames: Vec<StringifyFrame>,
    ancestors: BTreeSet<ObjectId>,
    charged: u64,
}

struct StringifyFrame {
    receiver: Value,
    object: ObjectId,
    children: StringifyChildren,
    next: u64,
    emitted: bool,
    charged: u64,
}

enum StringifyChildren {
    Array(u64),
    Object(Vec<JsString>),
    PropertyList,
}

impl StringifyState {
    fn reserve(&mut self, core: &mut InterpreterCore, bytes: u64) -> Result<(), InterpreterError> {
        let charged = self
            .charged
            .checked_add(bytes)
            .ok_or_else(|| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
        core.json_reserve_temporary(bytes)?;
        self.charged = charged;
        Ok(())
    }

    fn release(&mut self, core: &mut InterpreterCore, bytes: u64) {
        core.json_release_temporary(bytes);
        self.charged -= bytes;
    }

    /// Append an exact key with amortized linear copying. Charge the complete
    /// capacity increment, including unused slots, before native allocation.
    /// The returned charge belongs to this vector and must live until it drops,
    /// even when a nested frame or guest callback allocates more scratch.
    fn push_key(
        &mut self,
        core: &mut InterpreterCore,
        keys: &mut Vec<JsString>,
        key: &JsString,
    ) -> Result<u64, InterpreterError> {
        let additional = if keys.len() == keys.capacity() {
            keys.capacity().max(8)
        } else {
            0
        };
        let slots = (additional as u64).saturating_mul(std::mem::size_of::<JsString>() as u64);
        let bytes = slots.saturating_add(InterpreterCore::estimate_js_string_bytes(key));
        self.reserve(core, bytes)?;
        if additional != 0 && keys.try_reserve_exact(additional).is_err() {
            self.release(core, bytes);
            return Err(core.memory_budget_error(u64::MAX, core.heap_object_count_u32()));
        }
        keys.push(key.clone());
        Ok(bytes)
    }

    fn push(&mut self, core: &mut InterpreterCore, unit: u16) -> Result<(), InterpreterError> {
        if self.output.len().is_multiple_of(256) {
            core.json_charge_work()?;
        }
        // The projection uses U+FFFD for a lone surrogate, but adjacent halves
        // heal to one four-byte scalar. Indentation may itself be ill-formed.
        let added = match unit {
            0..=0x7f => 1,
            0x80..=0x7ff => 2,
            0xdc00..=0xdfff
                if self
                    .output
                    .last()
                    .is_some_and(|u| (0xd800..=0xdbff).contains(u)) =>
            {
                1
            }
            _ => 3,
        };
        let bytes = self
            .projection_bytes
            .checked_add(added)
            .ok_or_else(|| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
        core.check_string_limit(bytes)?;
        if self.output.len() == self.output.capacity() {
            let capacity = self.output.capacity();
            let desired = capacity
                .saturating_mul(2)
                .max(64)
                .min(core.config.max_string_size);
            let additional = desired.saturating_sub(capacity).max(1);
            self.reserve(core, (additional as u64).saturating_mul(2))?;
            self.output
                .try_reserve_exact(additional)
                .map_err(|_| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
        }
        self.output.push(unit);
        self.projection_bytes = bytes;
        Ok(())
    }

    /// Append ASCII into already charged capacity. A normal push starts each
    /// batch, so allocation, cancellation/work and size-limit boundaries keep
    /// the scalar writer's exact order. The bulk suffix crosses none of them.
    fn ascii(
        &mut self,
        core: &mut InterpreterCore,
        mut bytes: &[u8],
    ) -> Result<(), InterpreterError> {
        debug_assert!(bytes.is_ascii());
        while let Some((&first, rest)) = bytes.split_first() {
            self.push(core, u16::from(first))?;
            bytes = rest;
            let remainder = self.output.len() % 256;
            let until_checkpoint = if remainder == 0 { 0 } else { 256 - remainder };
            let available = self.output.capacity() - self.output.len();
            let below_limit = core
                .config
                .max_string_size
                .saturating_sub(self.projection_bytes);
            let count = bytes
                .len()
                .min(available)
                .min(until_checkpoint)
                .min(below_limit);
            // ASCII contributes exactly one projected byte, even following a
            // high surrogate. No reserve occurs: these slots are already paid.
            for &byte in &bytes[..count] {
                self.output.push(u16::from(byte));
            }
            self.projection_bytes += count;
            bytes = &bytes[count..];
        }
        Ok(())
    }

    fn text(&mut self, core: &mut InterpreterCore, text: &str) -> Result<(), InterpreterError> {
        // Literals, numbers and escape spellings are short. Bound the ASCII
        // probe so a long text never introduces an unbounded checkpoint delay.
        if text.len() <= 256 && text.is_ascii() {
            return self.ascii(core, text.as_bytes());
        }
        self.units(core, text.encode_utf16())
    }

    /// Quote an ASCII payload between the caller's opening/closing quotes.
    /// Inspect at most one checkpoint interval before appending a span; a
    /// large unescaped string never needs an uncharged whole-string scan.
    fn quote_ascii(
        &mut self,
        core: &mut InterpreterCore,
        mut bytes: &[u8],
    ) -> Result<(), InterpreterError> {
        while !bytes.is_empty() {
            let window = bytes.len().min(256);
            let plain = bytes[..window]
                .iter()
                .position(|&byte| byte < 0x20 || byte == b'"' || byte == b'\\')
                .unwrap_or(window);
            if plain != 0 {
                self.ascii(core, &bytes[..plain])?;
                bytes = &bytes[plain..];
                continue;
            }
            match bytes[0] {
                b'"' => self.text(core, "\\\"")?,
                b'\\' => self.text(core, "\\\\")?,
                0x08 => self.text(core, "\\b")?,
                0x0c => self.text(core, "\\f")?,
                b'\n' => self.text(core, "\\n")?,
                b'\r' => self.text(core, "\\r")?,
                b'\t' => self.text(core, "\\t")?,
                byte => self.hex_escape(core, u16::from(byte))?,
            }
            bytes = &bytes[1..];
        }
        Ok(())
    }

    /// Emit a JSON Unicode escape without a temporary formatted String. Each
    /// output unit still uses push, preserving work, size and allocation gates.
    fn hex_escape(
        &mut self,
        core: &mut InterpreterCore,
        unit: u16,
    ) -> Result<(), InterpreterError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.push(core, u16::from(b'\\'))?;
        self.push(core, u16::from(b'u'))?;
        for shift in [12, 8, 4, 0] {
            self.push(core, u16::from(HEX[usize::from((unit >> shift) & 0xf)]))?;
        }
        Ok(())
    }

    fn quote(
        &mut self,
        core: &mut InterpreterCore,
        text: &JsString,
    ) -> Result<(), InterpreterError> {
        self.push(core, u16::from(b'"'))?;
        self.quote_contents(core, text)?;
        self.push(core, u16::from(b'"'))
    }

    fn indent(&mut self, core: &mut InterpreterCore, depth: usize) -> Result<(), InterpreterError> {
        if !self.gap.is_empty() {
            self.push(core, u16::from(b'\n'))?;
            for _ in 0..depth {
                for index in 0..self.gap.len() {
                    self.push(core, self.gap[index])?;
                }
            }
        }
        Ok(())
    }

    fn prefix(
        &mut self,
        core: &mut InterpreterCore,
        key: &JsString,
    ) -> Result<(), InterpreterError> {
        let Some(frame) = self.frames.last_mut() else {
            return Ok(());
        };
        let comma = frame.emitted;
        let array = matches!(frame.children, StringifyChildren::Array(_));
        frame.emitted = true;
        if comma {
            self.push(core, u16::from(b','))?;
        }
        self.indent(core, self.frames.len())?;
        if !array {
            self.quote(core, key)?;
            self.push(core, u16::from(b':'))?;
            if !self.gap.is_empty() {
                self.push(core, u16::from(b' '))?;
            }
        }
        Ok(())
    }

    fn push_frame(
        &mut self,
        core: &mut InterpreterCore,
        frame: StringifyFrame,
    ) -> Result<(), InterpreterError> {
        if self.frames.len() == self.frames.capacity() {
            let capacity = self.frames.capacity();
            let additional = capacity.max(8);
            let frame_bytes = std::mem::size_of::<StringifyFrame>() as u64;
            let bytes = (additional as u64)
                .checked_mul(frame_bytes)
                .ok_or_else(|| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
            self.reserve(core, bytes)?;
            if self.frames.try_reserve_exact(additional).is_err() {
                self.release(core, bytes);
                return Err(core.memory_budget_error(u64::MAX, core.heap_object_count_u32()));
            }
            // Keep every reserved slot charged until the whole work stack is
            // dropped, including any extra capacity supplied by the allocator.
            let extra = self.frames.capacity() - capacity - additional;
            let extra_bytes = (extra as u64)
                .checked_mul(frame_bytes)
                .ok_or_else(|| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
            self.reserve(core, extra_bytes)?;
        }
        self.frames.push(frame);
        Ok(())
    }
}

/// A borrowed JSON value for one visit. Object references, accessors, ropes,
/// callables and values requiring hooks stay on the ordinary traversal.
#[derive(Clone, Copy)]
enum PlainJsonScalar<'a> {
    Omitted,
    Literal(&'static [u8]),
    Integer(i64),
    Number(f64),
    Text(&'a str),
}

impl<'a> PlainJsonScalar<'a> {
    #[inline]
    fn read(value: &'a Value) -> Option<Self> {
        Some(match value {
            Value::Undefined | Value::Symbol(_) => Self::Omitted,
            Value::Null => Self::Literal(b"null"),
            Value::Bool(true) => Self::Literal(b"true"),
            Value::Bool(false) => Self::Literal(b"false"),
            Value::Int(n) => Self::Integer(*n),
            Value::Float(n) => Self::Number(n.inner()),
            Value::Str(s) if s.is_well_formed() && s.concat_parts().nodes == 0 => {
                Self::Text(s.as_str()?)
            }
            _ => return None,
        })
    }

    /// Bounds include a possible comma and the maximum six-byte escape
    /// for each input byte. Use the same estimate as the leaf reservation.
    #[inline]
    fn bound(self, key: Option<&str>) -> usize {
        let value = match self {
            Self::Omitted if key.is_some() => return 0,
            Self::Omitted | Self::Literal(_) => 5,
            Self::Integer(_) | Self::Number(_) => 32,
            Self::Text(text) => text.len().saturating_mul(6).saturating_add(2),
        };
        value.saturating_add(key.map_or(1, |k| k.len().saturating_mul(6).saturating_add(4)))
    }

    #[inline]
    fn append(self, out: &mut Vec<u8>, key: Option<&str>, emitted: &mut bool) {
        if matches!(self, Self::Omitted) && key.is_some() {
            return;
        }
        if *emitted {
            out.push(b',');
        }
        *emitted = true;
        if let Some(key) = key {
            push_quoted_utf8_raw(out, key);
            out.push(b':');
        }
        match self {
            Self::Omitted => out.extend_from_slice(b"null"),
            Self::Literal(bytes) => out.extend_from_slice(bytes),
            Self::Integer(n) => push_int_json_raw(out, n),
            Self::Number(n) if n.is_finite() => {
                out.extend_from_slice(ryu_js::Buffer::new().format(n).as_bytes());
            }
            Self::Number(_) => out.extend_from_slice(b"null"),
            Self::Text(text) => push_quoted_utf8_raw(out, text),
        }
    }
}

/// Keep inline ASCII on the stack and borrow strings held by the object.
/// The callback cannot retain a pointer past this visit.
#[inline]
fn with_json_scalar(
    tag: TaggedVal,
    overflow: &[Value],
    visit: impl FnOnce(PlainJsonScalar<'_>) -> bool,
) -> bool {
    if let Some(n) = tag.as_smi() {
        return visit(PlainJsonScalar::Integer(i64::from(n)));
    }
    if let Some(b) = tag.as_bool() {
        return visit(PlainJsonScalar::Literal(if b { b"true" } else { b"false" }));
    }
    if tag.is_null() {
        return visit(PlainJsonScalar::Literal(b"null"));
    }
    if tag.is_undefined() {
        return visit(PlainJsonScalar::Omitted);
    }
    if let Some(index) = tag.as_side_table() {
        return overflow
            .get(index as usize)
            .and_then(PlainJsonScalar::read)
            .is_some_and(visit);
    }
    if let Some((bytes, len)) = tag.as_inline_str_bytes() {
        return std::str::from_utf8(&bytes[..len])
            .is_ok_and(|text| visit(PlainJsonScalar::Text(text)));
    }
    if tag.as_object_id().is_some() {
        return false;
    }
    tag.try_to_scalar_value()
        .as_ref()
        .and_then(PlainJsonScalar::read)
        .is_some_and(visit)
}

#[inline]
fn json_shape_slots(properties: &ObjectProperties) -> Option<(&[TaggedVal], &[Value])> {
    match &properties.ordinary {
        dense_elems::OrdinaryProps::ShapedInline { slots, .. } => Some((slots, &[])),
        dense_elems::OrdinaryProps::ShapedOverflow(data) => Some((&data.slots, &data.overflow)),
        _ => None,
    }
}

/// Consume only the prefix that can be emitted without any reserve,
/// work charge, or nested visit. Leave the first other slot untouched
/// so the regular path performs its exact quota and cancellation checks.
#[inline]
fn append_json_scalar_prefix<'a>(
    out: &mut Vec<u8>,
    emitted: &mut bool,
    limit: usize,
    entries: impl Iterator<Item = (Option<&'a str>, TaggedVal)>,
    overflow: &[Value],
) -> usize {
    // Closing a nested container can itself reach the next poll. Even
    // an omitted field must then return to the ordinary work check.
    if out.len() > limit {
        return 0;
    }
    let mut consumed = 0usize;
    for (key, tag) in entries {
        if !with_json_scalar(tag, overflow, |scalar| {
            let bound = scalar.bound(key);
            if bound <= limit - out.len() {
                scalar.append(out, key, emitted);
                return true;
            }
            // A short field's actual bytes often fit even when six bytes
            // per input byte would cross a poll. Try it only in already
            // reserved space. If it crosses, leave it entirely to the
            // normal path, including any poll *inside* the key or value.
            if key.is_some() && bound <= 256 && bound <= out.capacity() - out.len() {
                let start = out.len();
                let mut next = *emitted;
                scalar.append(out, key, &mut next);
                if out.len() <= limit {
                    *emitted = next;
                    return true;
                }
                out.truncate(start);
            }
            false
        }) {
            break;
        }
        consumed += 1;
    }
    consumed
}

/// An array of scalars needs no ancestor entry until a child needs a
/// separate visit. The caller has already checked the array itself.
#[inline]
fn append_packed_json_prefix(
    out: &mut Vec<u8>,
    emitted: &mut bool,
    limit: usize,
    dense: &DenseElems,
    from: u32,
    len: u32,
) -> u32 {
    if from >= len || dense.dense_len() < len as usize {
        return from;
    }
    let consumed = match dense {
        DenseElems::InlineVal { tags, .. } => {
            let entries = tags[from as usize..len as usize]
                .iter()
                .map(|&tag| (None, tag));
            append_json_scalar_prefix(out, emitted, limit, entries, &[])
        }
        DenseElems::PackedVal(data) => {
            if data.values[from as usize].as_object_id().is_some() {
                return from;
            }
            let entries = data
                .values
                .range(from as usize..len as usize)
                .map(|&tag| (None, tag));
            append_json_scalar_prefix(out, emitted, limit, entries, &data.overflow)
        }
        DenseElems::PackedSmi(..) | DenseElems::PackedF64(..) => {
            // Use the ordinary live-index conversion, including any shifted
            // head, integral doubles, negative zero and NaN normalization.
            let entries = (from..len).map_while(|i| dense.get_tagged(i).map(|tag| (None, tag)));
            append_json_scalar_prefix(out, emitted, limit, entries, &[])
        }
        DenseElems::Empty | DenseElems::Sparse => return from,
    };
    from + consumed as u32
}

fn visit_plain_json_fields(
    properties: &ObjectProperties,
    mut visit: impl FnMut(&str, PlainJsonScalar<'_>) -> bool,
) -> bool {
    if properties.is_empty() {
        return true;
    }
    if !properties.has_index_keys()
        && let Some(shape) = properties.shape_descriptor()
        && let Some((slots, overflow)) = json_shape_slots(properties)
    {
        return shape.keys.len() == slots.len()
            && shape
                .keys
                .iter()
                .zip(slots)
                .all(|(key, &tag)| with_json_scalar(tag, overflow, |scalar| visit(key, scalar)));
    }
    properties
        .iter()
        .all(|(key, value)| PlainJsonScalar::read(value).is_some_and(|scalar| visit(key, scalar)))
}

#[derive(Debug, PartialEq, Eq)]
enum PlainLeaf {
    Appended,
    Reserve(usize),
}

/// Size a leaf and emit its fields in the same visit while its entire
/// conservative bound fits already charged storage. Discovering a nested
/// value, an overlong field or a needed reserve leaves the prefix intact.
fn try_append_json_leaf(
    properties: &ObjectProperties,
    out: &mut Vec<u8>,
    max_string_size: usize,
) -> Option<PlainLeaf> {
    let start = out.len();
    let available = out.capacity() - start;
    let limit = max_string_size.saturating_sub(start).min(4096);
    if limit < 2 {
        return None;
    }
    let mut bound = 2usize;
    let mut emitted = false;
    if available >= bound {
        out.push(b'{');
    }
    let complete = visit_plain_json_fields(properties, |key, scalar| {
        bound = bound.saturating_add(scalar.bound(Some(key)));
        if bound > limit {
            return false;
        }
        if bound <= available {
            scalar.append(out, Some(key), &mut emitted);
        }
        true
    });
    if complete && bound <= available {
        out.push(b'}');
        Some(PlainLeaf::Appended)
    } else {
        out.truncate(start);
        complete.then_some(PlainLeaf::Reserve(bound))
    }
}

impl InterpreterCore {
    pub(super) fn json_stringify_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let input = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let replacer = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let space = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
        let context = self.join_arg_range_label(args)?;
        let context_bytes = Self::estimate_label_bytes(&context);
        let previous_bytes = self
            .active_inline_callback_context_label
            .as_ref()
            .map(Self::estimate_label_bytes)
            .unwrap_or(0);
        self.json_reserve_temporary(previous_bytes)?;
        if let Err(error) = self.apply_memory_component_delta(previous_bytes, context_bytes) {
            self.json_release_temporary(previous_bytes);
            return Err(error);
        }
        let previous = self.active_inline_callback_context_label.replace(context);
        let mut outcome = (|| {
            for value in [&input, &replacer, &space] {
                self.json_observe_reachable_value(value)?;
            }
            self.json_stringify_document(module, input, replacer, space)
        })();
        // BigInt, cycles and invalid Proxy results produce native TypeErrors.
        // Materialize them while the monotone observation context is still
        // live: a later public callback may have replaced the pending-result
        // label, but must not declassify the exception seen by catch.
        if let Err(error) = self.observe_scoped_callback_result() {
            outcome = Err(error);
        }
        if let Err(error) = &outcome
            && Self::js_catchable_error_name(error).is_some()
        {
            outcome = match self.scoped_native_error(error) {
                Ok(error) | Err(error) => Err(error),
            };
        }
        let context = self
            .active_inline_callback_context_label
            .take()
            .expect("nested JSON calls restore the operation context");
        if outcome.is_ok() {
            let joined = self.clone_dominant_label_with_temporary_budget(
                &context,
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
                0,
            );
            if let Err(error) =
                joined.and_then(|label| self.replace_pending_hostcall_result_label(Some(label)))
            {
                outcome = Err(error);
            }
        } else if matches!(outcome, Err(InterpreterError::UncaughtException { .. }))
            && let Err(error) = self.join_pending_exception_label(&context)
        {
            outcome = Err(error);
        }
        self.active_inline_callback_context_label = previous;
        self.estimated_memory_bytes = self
            .estimated_memory_bytes
            .saturating_sub(Self::estimate_label_bytes(&context))
            .saturating_add(previous_bytes);
        self.json_release_temporary(previous_bytes);
        outcome
    }

    /// Shared Get path: preserve both the receiver and every observation made
    /// before a callback can reenter JSON or clear the pending-result slot.
    fn json_stringify_get(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        receiver: Value,
        key: &JsString,
    ) -> Result<Value, InterpreterError> {
        self.json_charge_work()?;
        let property = RuntimePropertyKey::String(key.clone());
        let label = self.runtime_property_label(object, &property);
        self.json_observe_label(label)?;
        let value = self.iterator_protocol_property(module, object, &property, receiver)?;
        let label = self.json_parse_context_label()?;
        self.json_observe_label(label)?;
        self.json_observe_reachable_value(&value)?;
        Ok(value)
    }

    fn json_stringify_array_id(&self, value: &Value) -> Result<Option<ObjectId>, InterpreterError> {
        let Some(object) = self.proxy_set_receiver_object(value)? else {
            return Ok(None);
        };
        Ok(self
            .heap
            .get(object.0 as usize)
            .filter(|o| o.is_array)
            .map(|_| object))
    }

    fn json_stringify_property(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        holder: Value,
        key: &JsString,
        replacer: &Value,
    ) -> Result<Value, InterpreterError> {
        let mut value = self.json_stringify_get(module, object, holder.clone(), key)?;
        let to_json_method = if matches!(value, Value::BigInt(_)) {
            let backing = self.ensure_builtin_prototype("BigInt")?;
            Some(self.json_stringify_get(
                module,
                backing,
                value.clone(),
                &JsString::from("toJSON"),
            )?)
        } else if value.is_object_like() {
            if let Some(backing) = self.iterator_carrier_backing_id(&value, "JSON object")? {
                Some(self.json_stringify_get(
                    module,
                    backing,
                    value.clone(),
                    &JsString::from("toJSON"),
                )?)
            } else if let Some(module_ref) = module {
                self.json_charge_work()?;
                let method = self.get_v(
                    module_ref,
                    &value,
                    &RuntimePropertyKey::String(JsString::from("toJSON")),
                )?;
                let label = self.json_parse_context_label()?;
                self.json_observe_label(label)?;
                self.json_observe_reachable_value(&method)?;
                Some(method)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(method) = to_json_method
            && method.is_callable()
        {
            let context = self.json_parse_context_label()?;
            let (result, label) = self.invoke_inline_method_call_with_argument_label(
                module,
                method,
                value,
                vec![Value::Str(key.clone())],
                Some(context),
            )?;
            self.json_observe_label(label)?;
            self.json_observe_reachable_value(&result)?;
            value = result;
        }
        if replacer.is_callable() {
            let context = self.json_parse_context_label()?;
            let (result, label) = self.invoke_inline_method_call_with_argument_label(
                module,
                replacer.clone(),
                holder,
                vec![Value::Str(key.clone()), value],
                Some(context),
            )?;
            self.json_observe_label(label)?;
            self.json_observe_reachable_value(&result)?;
            value = result;
        }
        // ES2020 24.5.2.2 step 4: a Number, String, Boolean or BigInt wrapper
        // serializes as its primitive (bd-9vouw.73). A Number wrapper goes
        // through ToNumber and a String wrapper through ToString, so their
        // valueOf / toString run (and may throw).
        if let Value::Object(object_id) = &value {
            value = match self.primitive_wrapper_value(*object_id).cloned() {
                Some(Value::Int(_) | Value::Float(_)) => {
                    js_number_to_value(self.conversion_to_number(module, value, false)?)
                }
                Some(Value::Str(_)) => Value::Str(self.conversion_to_string(module, value)?),
                Some(primitive @ (Value::Bool(_) | Value::BigInt(_))) => primitive,
                _ => value,
            };
        }
        Ok(value)
    }

    fn json_stringify_options(
        &mut self,
        module: Option<&Ir3Module>,
        replacer: &Value,
        space: Value,
        state: &mut StringifyState,
    ) -> Result<(), InterpreterError> {
        // Only real arrays participate. A Proxy's target determines IsArray,
        // but indexed reads and length still go through that Proxy's traps.
        if !replacer.is_callable() && self.json_stringify_array_id(replacer)?.is_some() {
            let Value::Object(object) = replacer else {
                unreachable!("array has object storage")
            };
            let length = self.json_reviver_array_length(module, *object, replacer.clone())?;
            let mut list = Vec::new();
            let mut seen = BTreeSet::new();
            let mut seen_bytes = 0_u64;
            for index in 0..length {
                let value = self.json_stringify_get(
                    module,
                    *object,
                    replacer.clone(),
                    &JsString::from(index.to_string()),
                )?;
                // ES2020 24.5.2 step 4.b.iii.5.e: a Number or String wrapper
                // item is ToString'd (its toString runs).
                let value = match &value {
                    Value::Object(object_id)
                        if matches!(
                            self.primitive_wrapper_value(*object_id),
                            Some(Value::Int(_) | Value::Float(_) | Value::Str(_))
                        ) =>
                    {
                        Value::Str(self.conversion_to_string(module, value)?)
                    }
                    _ => value,
                };
                let key = match value {
                    Value::Str(key) => Some(key),
                    Value::Int(number) => {
                        Some(JsString::from(ryu_js::Buffer::new().format(number as f64)))
                    }
                    Value::Float(number) => {
                        Some(JsString::from(ryu_js::Buffer::new().format(number.inner())))
                    }
                    _ => None,
                };
                if let Some(key) = key
                    && !seen.contains(&key)
                {
                    let bytes = Self::estimate_js_string_bytes(&key)
                        .saturating_add(std::mem::size_of::<JsString>() as u64)
                        .saturating_add(64);
                    // The set dies after option collection; the list's backing
                    // capacity stays charged until the whole document finishes.
                    state.reserve(self, bytes)?;
                    seen_bytes = seen_bytes.saturating_add(bytes);
                    state.push_key(self, &mut list, &key)?;
                    seen.insert(key);
                }
            }
            drop(seen);
            state.release(self, seen_bytes);
            state.property_list = Some(list);
        }
        // ES2020 24.5.2 step 5: a Number wrapper space is ToNumber'd and a
        // String wrapper ToString'd (their valueOf / toString run). A wrapper
        // is recognized by its heap object's primitive_value slot
        // (bd-9vouw.73), never by guest-spoofable __type / __value
        // properties; any other object space is ignored.
        let space = match &space {
            Value::Object(object_id) => match self.primitive_wrapper_value(*object_id) {
                Some(Value::Int(_) | Value::Float(_)) => {
                    js_number_to_value(self.conversion_to_number(module, space, false)?)
                }
                Some(Value::Str(_)) => Value::Str(self.conversion_to_string(module, space)?),
                _ => space,
            },
            _ => space,
        };
        let gap = match space {
            Value::Str(text) => text.encode_utf16().take(10).collect::<Vec<_>>(),
            Value::Int(number) => vec![u16::from(b' '); number.clamp(0, 10) as usize],
            Value::Float(number) => {
                let n = number.inner();
                let count = if n.is_nan() || n <= 0.0 {
                    0
                } else {
                    n.min(10.0).floor() as usize
                };
                vec![u16::from(b' '); count]
            }
            _ => Vec::new(),
        };
        state.reserve(self, (gap.len() * 2) as u64)?;
        state.gap = gap;
        Ok(())
    }

    fn json_stringify_keys(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        state: &mut StringifyState,
    ) -> Result<(Vec<JsString>, u64), InterpreterError> {
        let keys = self.proxy_aware_own_property_keys(module, object, 0)?;
        let observed = self.json_parse_context_label()?;
        self.json_observe_label(observed)?;
        let key_bytes = keys.iter().fold(0_u64, |sum, key| {
            sum.saturating_add(std::mem::size_of::<Value>() as u64)
                .saturating_add(Self::estimate_value_bytes(key))
        });
        state.reserve(self, key_bytes)?;
        let mut selected = Vec::new();
        let mut retained = 0_u64;
        for value in &keys {
            if let Value::Str(key) = value {
                self.json_charge_work()?;
                let enumerable = self.own_string_key_is_enumerable(module, object, key, 0)?;
                let observed = self.json_parse_context_label()?;
                self.json_observe_label(observed)?;
                if enumerable {
                    retained = retained.saturating_add(state.push_key(self, &mut selected, key)?);
                }
            }
        }
        drop(keys);
        state.release(self, key_bytes);
        Ok((selected, retained))
    }

    /// The lines V8 adds to the error about a circular structure: the object
    /// the circle starts at, the links that lead back to it (the first two
    /// and the last, with dots for the ones between) and the property that
    /// closes it.
    fn json_circular_path(
        &mut self,
        module: Option<&Ir3Module>,
        state: &mut StringifyState,
        object: ObjectId,
    ) -> Result<String, InterpreterError> {
        let links = state.frames.len();
        let start = state
            .frames
            .iter()
            .position(|frame| frame.object == object)
            .unwrap_or(0);
        let mut path = String::new();
        for index in start..links {
            let after = index - start;
            if after > 2 && index + 1 < links {
                if after == 3 {
                    path.push_str("\n    |     ...");
                }
                continue;
            }
            let receiver = state.frames[index].receiver.clone();
            let name = self.circular_class_name(module, &receiver, state.frames[index].object)?;
            if after == 0 {
                path.push_str("\n    --> starting at");
            } else {
                let link = self.json_link_text(state, index - 1)?;
                path.push_str(&format!("\n    |     {link} ->"));
            }
            path.push_str(&format!(" object with constructor '{name}'"));
        }
        let closing = self.json_link_text(state, links.saturating_sub(1))?;
        path.push_str(&format!("\n    --- {closing} closes the circle"));
        Ok(path)
    }

    /// The property or index of `state.frames[parent]` that is being written.
    fn json_link_text(
        &mut self,
        state: &mut StringifyState,
        parent: usize,
    ) -> Result<String, InterpreterError> {
        let frame = &state.frames[parent];
        let position = frame.next.saturating_sub(1);
        let keys = match &frame.children {
            StringifyChildren::Array(_) => return Ok(format!("index {position}")),
            StringifyChildren::Object(keys) => Some(keys),
            StringifyChildren::PropertyList => state.property_list.as_ref(),
        };
        let key = usize::try_from(position)
            .ok()
            .and_then(|position| keys.and_then(|keys| keys.get(position)))
            .cloned()
            .unwrap_or_else(|| JsString::from(""));
        if key.is_empty() {
            return Ok("<anonymous>".to_string());
        }
        // The text is written twice: here and into the message.
        state.reserve(self, Self::estimate_js_string_bytes(&key).saturating_mul(2))?;
        Ok(format!("property '{key}'"))
    }

    /// Keep an Object.keys snapshot admitted while a serializer invokes
    /// getters. Values must be fetched in order, after the snapshot is made.
    pub(super) fn with_enumerable_string_keys<T>(
        &mut self,
        module: Option<&Ir3Module>,
        object: ObjectId,
        visit: impl FnOnce(&mut Self, Vec<JsString>) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let mut state = StringifyState::default();
        let result = self
            .json_stringify_keys(module, object, &mut state)
            .and_then(|(keys, _)| visit(self, keys));
        self.json_release_temporary(state.charged);
        result
    }

    pub(super) fn json_stringify_document(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
        replacer: Value,
        space: Value,
    ) -> Result<Value, InterpreterError> {
        if matches!(replacer, Value::Undefined)
            && matches!(space, Value::Undefined)
            && let Some(fast) = self.try_fast_json_stringify_plain(&input)?
        {
            return Ok(fast);
        }
        let mut state = StringifyState::default();
        let outcome = (|| {
            self.json_charge_work()?;
            self.json_stringify_options(module, &replacer, space, &mut state)?;
            let prototype = self.ensure_builtin_prototype("Object")?;
            let holder = self.alloc_object_with_prototype(Some(prototype))?;
            self.json_store_parsed_property(holder, JsString::from(""), input)?;
            let mut next = Some((holder, Value::Object(holder), JsString::from("")));
            loop {
                if let Some((object, receiver, key)) = next.take() {
                    let value =
                        self.json_stringify_property(module, object, receiver, &key, &replacer)?;
                    let omitted =
                        matches!(value, Value::Undefined | Value::Symbol(_)) || value.is_callable();
                    if omitted {
                        if state.frames.is_empty() {
                            return Ok(Value::Undefined);
                        }
                        if state
                            .frames
                            .last()
                            .is_some_and(|f| matches!(f.children, StringifyChildren::Array(_)))
                        {
                            state.prefix(self, &key)?;
                            state.text(self, "null")?;
                        }
                    } else {
                        if matches!(value, Value::BigInt(_)) {
                            return Err(InterpreterError::TypeError {
                                expected:
                                    "JSON-serializable value (BigInt needs toJSON or a replacer)"
                                        .into(),
                                got: "BigInt".into(),
                            });
                        }
                        state.prefix(self, &key)?;
                        match value {
                            Value::Null => state.text(self, "null")?,
                            Value::Bool(value) => {
                                state.text(self, if value { "true" } else { "false" })?
                            }
                            Value::Int(value) => {
                                state.text(self, ryu_js::Buffer::new().format(value as f64))?
                            }
                            Value::Float(value) => {
                                if value.inner().is_finite() {
                                    state
                                        .text(self, ryu_js::Buffer::new().format(value.inner()))?;
                                } else {
                                    state.text(self, "null")?;
                                }
                            }
                            Value::Str(value) => state.quote(self, &value)?,
                            // A JSON.rawJSON result is its text (bd-9vouw.380).
                            Value::Object(object) if self.is_raw_json_object(object) => {
                                let raw = match self.json_stringify_get(
                                    module,
                                    object,
                                    Value::Object(object),
                                    &JsString::from("rawJSON"),
                                )? {
                                    Value::Str(raw) => raw,
                                    other => {
                                        return Err(InterpreterError::TypeError {
                                            expected: "raw JSON text".into(),
                                            got: other.type_name().into(),
                                        });
                                    }
                                };
                                state.raw_text(self, &raw)?;
                            }
                            value if value.is_object_like() => {
                                let backing =
                                    self.iterator_carrier_backing_id(&value, "JSON object")?;
                                if let Some(object) = backing {
                                    if state.ancestors.contains(&object) {
                                        let path =
                                            self.json_circular_path(module, &mut state, object)?;
                                        return Err(InterpreterError::TypeError {
                                            expected: "acyclic JSON value".into(),
                                            got: format!("circular structure{path}"),
                                        });
                                    }
                                    self.join_pending_hostcall_stream_label(object)?;
                                    let observed = self.json_parse_context_label()?;
                                    self.json_observe_label(observed)?;
                                    let (children, key_bytes, open) =
                                        if self.json_stringify_array_id(&value)?.is_some() {
                                            (
                                                StringifyChildren::Array(
                                                    self.json_reviver_array_length(
                                                        module,
                                                        object,
                                                        value.clone(),
                                                    )?,
                                                ),
                                                0,
                                                b'[',
                                            )
                                        } else if state.property_list.is_some() {
                                            (StringifyChildren::PropertyList, 0, b'{')
                                        } else {
                                            let (keys, bytes) = self
                                                .json_stringify_keys(module, object, &mut state)?;
                                            (StringifyChildren::Object(keys), bytes, b'{')
                                        };
                                    let charged = 64 + Self::estimate_value_bytes(&value);
                                    state.reserve(self, charged)?;
                                    state.ancestors.insert(object);
                                    state.push(self, u16::from(open))?;
                                    state.push_frame(
                                        self,
                                        StringifyFrame {
                                            receiver: value,
                                            object,
                                            children,
                                            next: 0,
                                            emitted: false,
                                            charged: charged + key_bytes,
                                        },
                                    )?;
                                } else {
                                    state.text(self, "{}")?;
                                }
                            }
                            _ => {
                                return Err(InterpreterError::TypeError {
                                    expected: "guest JSON value".into(),
                                    got: value.type_name().into(),
                                });
                            }
                        }
                    }
                }
                loop {
                    let Some(frame) = state.frames.last_mut() else {
                        // Account for normalization scratch and the returned Arc
                        // backing before converting exact output code units.
                        let bytes = (state.output.len() as u64)
                            .saturating_mul(4)
                            .saturating_add((state.projection_bytes as u64).saturating_mul(2));
                        state.reserve(self, bytes)?;
                        return Ok(Value::Str(JsString::from_code_units(&state.output)));
                    };
                    let key = match &frame.children {
                        StringifyChildren::Array(length) if frame.next < *length => {
                            Some(JsString::from(frame.next.to_string()))
                        }
                        StringifyChildren::Object(keys) => usize::try_from(frame.next)
                            .ok()
                            .and_then(|index| keys.get(index))
                            .cloned(),
                        StringifyChildren::PropertyList => usize::try_from(frame.next)
                            .ok()
                            .and_then(|index| {
                                state
                                    .property_list
                                    .as_ref()
                                    .and_then(|keys| keys.get(index))
                            })
                            .cloned(),
                        _ => None,
                    };
                    if let Some(key) = key {
                        frame.next += 1;
                        next = Some((frame.object, frame.receiver.clone(), key));
                        break;
                    }
                    let frame = state.frames.pop().expect("completed frame");
                    if frame.emitted {
                        state.indent(self, state.frames.len())?;
                    }
                    let close = if matches!(frame.children, StringifyChildren::Array(_)) {
                        b']'
                    } else {
                        b'}'
                    };
                    state.push(self, u16::from(close))?;
                    state.ancestors.remove(&frame.object);
                    let charged = frame.charged;
                    drop(frame);
                    state.release(self, charged);
                }
            }
        })();
        let charged = state.charged;
        drop(state);
        self.json_release_temporary(charged);
        outcome
    }

    /// Charge the change in *capacity*. Vec reserves from *length*, which can
    /// be much smaller when the next property is a long string. Reserving the
    /// capacity delta instead would let a later extend allocate past the charge.
    #[inline]
    fn reserve_json_output(&mut self, out: &mut Vec<u8>, charged: &mut u64, extra: usize) -> bool {
        let Some(needed) = out.len().checked_add(extra) else {
            return false;
        };
        if needed > self.config.max_string_size {
            return false;
        }
        if needed <= out.capacity() {
            return true;
        }
        self.grow_json_output(out, charged, needed)
    }

    #[cold]
    fn grow_json_output(&mut self, out: &mut Vec<u8>, charged: &mut u64, needed: usize) -> bool {
        let old = out.capacity();
        let desired = old
            .saturating_mul(2)
            .max(needed)
            .max(128)
            .min(self.config.max_string_size);
        let growth = (desired - old) as u64;
        if self.json_reserve_temporary(growth).is_err() {
            return false;
        }
        *charged += growth;
        if out.try_reserve_exact(desired - out.len()).is_err() {
            return false;
        }
        if out.capacity() > desired {
            let excess = (out.capacity() - desired) as u64;
            if self.json_reserve_temporary(excess).is_err() {
                return false;
            }
            *charged += excess;
        }
        true
    }

    /// Direct UTF-8 fast path for `JSON.stringify(value)` with no `replacer`,
    /// no `space`, strictly `Label::Public` context, and plain acyclic JS
    /// objects/arrays/primitives. Avoids holder-object allocation, per-object
    /// key cloning, `toJSON` lookups, and `Vec<u16>` transcoding. Performs zero
    /// heap mutations and falls back cleanly (`Ok(None)`) on any non-plain
    /// value, prototype hook, accessor, cycle, `BigInt`, lone surrogate, rope,
    /// or budget boundary so the canonical serializer handles all edge cases
    /// identically.
    fn try_fast_json_stringify_plain(
        &mut self,
        input: &Value,
    ) -> Result<Option<Value>, InterpreterError> {
        if self
            .active_execution_context_label()
            .is_some_and(|label| *label != Label::Public)
            || self
                .active_inline_callback_context_label
                .as_ref()
                .is_some_and(|label| *label != Label::Public)
            || self
                .pending_hostcall_result_label
                .as_ref()
                .is_some_and(|label| *label != Label::Public)
        {
            return Ok(None);
        }
        let object_proto = self.builtin_prototypes.get("Object").copied();
        let array_proto = self.builtin_prototypes.get("Array").copied();
        if let Some(proto_id) = object_proto {
            let Some(proto) = self.heap.get(proto_id.0 as usize) else {
                return Ok(None);
            };
            if proto.brand() == Some(PROXY_TYPE_TAG)
                || proto.properties.contains_key("toJSON")
                || !proto.property_labels_exact_empty()
                || self.object_mutation_labels.contains_key(&proto_id)
                || proto.prototype.is_some()
            {
                return Ok(None);
            }
        }
        if let Some(proto_id) = array_proto {
            let Some(proto) = self.heap.get(proto_id.0 as usize) else {
                return Ok(None);
            };
            if proto.brand() == Some(PROXY_TYPE_TAG)
                || proto.properties.contains_key("toJSON")
                || !proto.property_labels_exact_empty()
                || self.object_mutation_labels.contains_key(&proto_id)
                || (proto.prototype.is_some() && proto.prototype != object_proto)
            {
                return Ok(None);
            }
        }

        // Fast-handle root omitted primitives without touching Vec<u8>.
        // Callables are objects and may define `toJSON` (own or on
        // `Function.prototype`), so they fall through to the canonical path.
        if matches!(input, Value::Undefined | Value::Symbol(_)) {
            self.json_charge_work()?;
            return Ok(Some(Value::Undefined));
        }
        if input.is_callable() {
            return Ok(None);
        }

        const MAX_FAST_DEPTH: usize = 64;
        enum FastContainer {
            Array {
                object: ObjectId,
                next: u32,
                len: u32,
                emitted: bool,
            },
            Shaped {
                object: ObjectId,
                shape: Arc<ShapeDescriptor>,
                next: usize,
                emitted: bool,
            },
            Object {
                object: ObjectId,
                entries: Vec<(String, Value)>,
                next: usize,
                emitted: bool,
            },
        }

        // Only slots[..depth] are ancestors. Reuse storage at the same depth
        // across siblings, including a descriptor shared by adjacent objects.
        // The slow object case releases its snapshots as soon as it closes.
        #[inline]
        fn enter(slots: &mut Vec<FastContainer>, depth: usize, frame: FastContainer) {
            if let Some(slot) = slots.get_mut(depth) {
                *slot = frame;
            } else {
                slots.push(frame);
            }
        }

        let max_string_size = self.config.max_string_size;
        let mut out: Vec<u8> = Vec::new();
        let mut charged: u64 = 0;
        let mut last_work_len: usize = 0;
        let mut slots: Vec<FastContainer> = Vec::new();
        let mut depth = 0usize;
        // A successful fast traversal never runs guest code or installs
        // host state. Fall back to the full per-object test if any exists.
        let host_tables_empty = self.all_host_property_tables_empty();
        let mut reusable = match input {
            Value::Object(object)
                if host_tables_empty
                    && self.object_mutation_labels.is_empty()
                    && self.mapped_argument_bindings.is_empty() =>
            {
                Some(PlainJsonRoot {
                    object: *object,
                    object_proto,
                    array_proto,
                    max_string_size,
                })
            }
            _ => None,
        };
        // The public provenance walk and live prototype checks above always
        // run. Scratch grows monotonically in this renderer. If the original
        // peak plus the result no longer fits, use the normal path to keep
        // the first failing allocation and its exact work position.
        if let Some(root) = reusable
            && let Some((text, work, scratch)) = self.heap.live_json_render(root)
            && self.check_string_limit(text.len()).is_ok()
            && self.json_reserve_temporary(scratch).is_ok()
        {
            let admitted = !self.memory_request_exceeds_budget(
                self.estimated_memory_bytes
                    .saturating_add(text.len() as u64),
                self.config.max_total_memory_bytes,
            );
            self.json_release_temporary(scratch);
            if admitted {
                self.json_charge_reused_work(work)?;
                return Ok(Some(Value::Str(text)));
            }
        }
        let work_start = self.instructions_executed;

        let scalar_limit = |capacity: usize, last: usize| {
            capacity.min(max_string_size).min(last.saturating_add(255))
        };

        macro_rules! ensure_out_capacity {
            ($extra:expr) => {{
                if !self.reserve_json_output(&mut out, &mut charged, $extra) {
                    return Ok(());
                }
            }};
        }

        let push_quoted_str = |core: &mut InterpreterCore,
                               out: &mut Vec<u8>,
                               charged: &mut u64,
                               last_work_len: &mut usize,
                               s: &str|
         -> Result<bool, InterpreterError> {
            let bytes = s.as_bytes();
            // No intermediate byte poll or allocation can be due when
            // even the longest spelling fits this window.
            let limit = scalar_limit(out.capacity(), *last_work_len);
            if bytes.len().saturating_mul(6).saturating_add(2) <= limit.saturating_sub(out.len()) {
                push_quoted_utf8_raw(out, s);
                return Ok(true);
            }
            if !core.reserve_json_output(out, charged, bytes.len().saturating_add(2)) {
                return Ok(false);
            }
            out.push(b'"');
            let mut i = 0usize;
            while i < bytes.len() {
                let start = i;
                i += json_string_run_len(&bytes[i..]);
                if i > start {
                    if !core.reserve_json_output(out, charged, i - start) {
                        return Ok(false);
                    }
                    out.extend_from_slice(&bytes[start..i]);
                }
                if i < bytes.len() {
                    let b = bytes[i];
                    i += 1;
                    // A short escape can fit where a Unicode escape would
                    // exceed the output limit. Charge precisely what we emit.
                    let mut scratch = [0; 6];
                    let escaped = json_byte_escape(b, &mut scratch);
                    if !core.reserve_json_output(out, charged, escaped.len()) {
                        return Ok(false);
                    }
                    out.extend_from_slice(escaped);
                }
                if out.len().saturating_sub(*last_work_len) >= 256 {
                    core.json_charge_work()?;
                    *last_work_len = out.len();
                }
            }
            if !core.reserve_json_output(out, charged, 1) {
                return Ok(false);
            }
            out.push(b'"');
            Ok(true)
        };

        let mut first_object = usize::MAX;
        let mut last_object = 0;
        let mut completed = false;
        let result: Result<(), InterpreterError> = (|| {
            self.json_charge_work()?;
            // Advancing a frame either selects exactly one child or finishes
            // the walk. Keep the selected value in place. In particular a
            // packed object edge only needs its id, not a round trip through
            // an optional, fully decoded slot on every descent.
            let mut val = input.clone();
            loop {
                {
                    let frames = &mut slots[..depth];
                    let in_array = frames
                        .last()
                        .is_some_and(|frame| matches!(frame, FastContainer::Array { .. }));
                    if val.is_callable() {
                        break;
                    }
                    let omitted = matches!(val, Value::Undefined | Value::Symbol(_));
                    if omitted {
                        if frames.is_empty() {
                            return Ok(());
                        }
                        if in_array {
                            let need_comma = match frames.last_mut() {
                                Some(FastContainer::Array { emitted, .. }) => {
                                    let prev = *emitted;
                                    *emitted = true;
                                    prev
                                }
                                _ => false,
                            };
                            ensure_out_capacity!(5);
                            if need_comma {
                                out.push(b',');
                            }
                            out.extend_from_slice(b"null");
                        }
                    } else {
                        // Validate value before emitting prefix so we never leave
                        // a partial key/comma if we bail on a non-plain value.
                        if matches!(val, Value::BigInt(_) | Value::Accessor { .. }) {
                            break;
                        }
                        if let Value::Str(ref s) = val
                            && (!s.is_well_formed()
                                || s.concat_parts().nodes != 0
                                || s.as_str().is_none())
                        {
                            break;
                        }
                        // Emit prefix (comma + object key if in object).
                        if let Some(frame) = frames.last_mut() {
                            let need_comma = match frame {
                                FastContainer::Array { emitted, .. }
                                | FastContainer::Shaped { emitted, .. }
                                | FastContainer::Object { emitted, .. } => {
                                    let prev = *emitted;
                                    *emitted = true;
                                    prev
                                }
                            };
                            if need_comma {
                                ensure_out_capacity!(1);
                                out.push(b',');
                            }
                            // The frame advanced exactly once to obtain this
                            // value. Borrow its key only if we actually emit it.
                            let key = match frame {
                                FastContainer::Array { .. } => None,
                                FastContainer::Shaped { shape, next, .. } => {
                                    Some(shape.keys[*next - 1].as_str())
                                }
                                FastContainer::Object { entries, next, .. } => {
                                    Some(entries[*next - 1].0.as_str())
                                }
                            };
                            if let Some(key) = key {
                                if !push_quoted_str(
                                    self,
                                    &mut out,
                                    &mut charged,
                                    &mut last_work_len,
                                    key,
                                )? {
                                    break;
                                }
                                ensure_out_capacity!(1);
                                out.push(b':');
                            }
                        }

                        match val {
                            Value::Null => {
                                ensure_out_capacity!(4);
                                out.extend_from_slice(b"null");
                            }
                            Value::Bool(b) => {
                                let lit = if b { &b"true"[..] } else { &b"false"[..] };
                                ensure_out_capacity!(lit.len());
                                out.extend_from_slice(lit);
                            }
                            Value::Int(n) => {
                                if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
                                    let mut buf = [0u8; 24];
                                    let slice = format_i64_bytes(n, &mut buf);
                                    ensure_out_capacity!(slice.len());
                                    out.extend_from_slice(slice);
                                } else {
                                    let mut rbuf = ryu_js::Buffer::new();
                                    let slice = rbuf.format(n as f64).as_bytes();
                                    ensure_out_capacity!(slice.len());
                                    out.extend_from_slice(slice);
                                }
                            }
                            Value::Float(f) => {
                                let n = f.inner();
                                if n.is_finite() {
                                    let mut rbuf = ryu_js::Buffer::new();
                                    let slice = rbuf.format(n).as_bytes();
                                    ensure_out_capacity!(slice.len());
                                    out.extend_from_slice(slice);
                                } else {
                                    ensure_out_capacity!(4);
                                    out.extend_from_slice(b"null");
                                }
                            }
                            Value::Str(s) => {
                                let Some(text) = s.as_str() else {
                                    break;
                                };
                                if !push_quoted_str(
                                    self,
                                    &mut out,
                                    &mut charged,
                                    &mut last_work_len,
                                    text,
                                )? {
                                    break;
                                }
                            }
                            Value::Object(oid) => {
                                // All object edges, even packed array elements
                                // and shaped leaves, pass through this arm.
                                first_object = first_object.min(oid.0 as usize);
                                last_object = last_object.max(oid.0 as usize);
                                if depth >= MAX_FAST_DEPTH
                                    || frames.iter().any(|frame| match frame {
                                        FastContainer::Array { object, .. }
                                        | FastContainer::Shaped { object, .. }
                                        | FastContainer::Object { object, .. } => *object == oid,
                                    })
                                {
                                    break;
                                }
                                let container_kind = {
                                    let Some(obj) = self.heap.get(oid.0 as usize) else {
                                        break;
                                    };
                                    // In particular, a symbol tag can make a
                                    // module namespace depend on non-heap state.
                                    let has_rare = !obj.has_no_rare_slots();
                                    if has_rare {
                                        reusable = None;
                                    }
                                    let has_rare_blocker = has_rare
                                        && (obj.brand().is_some()
                                            || obj.primitive_value().is_some()
                                            || obj.blob().is_some()
                                            || obj.host_slots().is_some()
                                            || obj.has_date_value()
                                            || obj.regexp().is_some()
                                            || obj.collection_storage().is_some()
                                            || obj.weak_ref_target().is_some()
                                            || !obj.property_labels_exact_empty());
                                    if has_rare_blocker
                                        || obj.array_buffer.is_some()
                                        || obj.typed_array.is_some()
                                        || obj.data_view.is_some()
                                        || obj.is_import_meta
                                        // Symbols (including the module tag) and exact-only
                                        // keys require the fallback map. A shaped or packed
                                        // carrier cannot be a tagged module namespace.
                                        || (obj.properties.is_ordinary_fallback()
                                            && (obj.properties.has_exact_only_keys()
                                                || self.is_module_namespace(oid)))
                                        || self.object_mutation_labels.contains_key(&oid)
                                        || (!host_tables_empty
                                            && !self.object_is_free_of_host_tables(oid))
                                        || (!self.mapped_argument_bindings.is_empty()
                                            && self.mapped_argument_bindings.contains_key(&oid))
                                    {
                                        break;
                                    }
                                    if obj.is_array {
                                        if (obj.prototype.is_some() && obj.prototype != array_proto)
                                            || obj.properties.contains_key("toJSON")
                                        {
                                            break;
                                        }
                                        let Some(len) = obj.cached_dense_length else {
                                            break;
                                        };
                                        let length_matches =
                                            match obj.properties.get_ordinary_int("length") {
                                                Some(cur) => cur == i64::from(len),
                                                None => {
                                                    len == 0
                                                        && !obj.properties.contains_key("length")
                                                }
                                            };
                                        if !length_matches {
                                            break;
                                        }
                                        Ok(len)
                                    } else {
                                        if obj.prototype.is_some() && obj.prototype != object_proto
                                        {
                                            break;
                                        }
                                        let prop_count = obj.properties.len();
                                        if prop_count > 2048 {
                                            break;
                                        }
                                        // Only an already admitted descriptor at this depth
                                        // certifies immutable keys and flags. IDs, slot counts
                                        // and key prefixes cannot identify that descriptor.
                                        let same_shape = matches!(
                                            slots.get(depth),
                                            Some(FastContainer::Shaped { shape, .. })
                                                if obj.properties.shape_descriptor()
                                                    .is_some_and(|s| Arc::ptr_eq(s, shape))
                                        );
                                        if !same_shape && obj.properties.contains_key("toJSON") {
                                            break;
                                        }
                                        Err((prop_count, same_shape))
                                    }
                                };
                                self.json_charge_work()?;
                                match container_kind {
                                    Ok(len) => {
                                        ensure_out_capacity!(1);
                                        out.push(b'[');
                                        let Some(obj) = self.heap.get(oid.0 as usize) else {
                                            break;
                                        };
                                        let limit = scalar_limit(out.capacity(), last_work_len);
                                        let mut emitted = false;
                                        let next = append_packed_json_prefix(
                                            &mut out,
                                            &mut emitted,
                                            limit,
                                            &obj.properties.dense_elems,
                                            0,
                                            len,
                                        );
                                        // A closing delimiter normally skips the poll below.
                                        // Keep that order at the exact 256-byte boundary.
                                        if next == len && out.len() < limit {
                                            out.push(b']');
                                        } else {
                                            enter(
                                                &mut slots,
                                                depth,
                                                FastContainer::Array {
                                                    object: oid,
                                                    next,
                                                    len,
                                                    emitted,
                                                },
                                            );
                                            depth += 1;
                                        }
                                    }
                                    Err((prop_count, same_shape)) => {
                                        let Some(obj) = self.heap.get(oid.0 as usize) else {
                                            break;
                                        };
                                        let default_attrs = obj.property_attributes_is_empty();
                                        // Zero-allocation fast path for plain leaf objects
                                        // (<= 16 default-enumerable properties, all primitive
                                        // values): avoids per-object Vec, String, and Value clones.
                                        let leaf = if prop_count <= 16 && default_attrs {
                                            // Check live tags even on identical shapes. A
                                            // nested sibling can be followed by a scalar leaf.
                                            let nested = matches!(
                                                slots.get(depth),
                                                Some(FastContainer::Shaped { .. })
                                            ) && json_shape_slots(&obj.properties)
                                                .is_some_and(|(tags, _)| {
                                                    tags.iter()
                                                        .any(|tag| tag.as_object_id().is_some())
                                                });
                                            if nested {
                                                None
                                            } else {
                                                try_append_json_leaf(
                                                    &obj.properties,
                                                    &mut out,
                                                    max_string_size,
                                                )
                                            }
                                        } else {
                                            None
                                        };
                                        if let Some(leaf) = leaf {
                                            if let PlainLeaf::Reserve(upper_bound) = leaf {
                                                ensure_out_capacity!(upper_bound);
                                                let Some(obj) = self.heap.get(oid.0 as usize)
                                                else {
                                                    break;
                                                };
                                                out.push(b'{');
                                                let mut emitted = false;
                                                if !visit_plain_json_fields(
                                                    &obj.properties,
                                                    |key, scalar| {
                                                        scalar.append(
                                                            &mut out,
                                                            Some(key),
                                                            &mut emitted,
                                                        );
                                                        true
                                                    },
                                                ) {
                                                    return Ok(());
                                                }
                                                out.push(b'}');
                                            }
                                        } else if default_attrs
                                            && !obj.properties.has_index_keys()
                                            && let Some(shape) = obj.properties.shape_descriptor()
                                            && shape.keys.len() == prop_count
                                            && (same_shape
                                                || shape.flags.iter().all(|flags| {
                                                    flags & dense_elems::SHAPE_FLAG_ENUMERABLE != 0
                                                }))
                                        {
                                            // Shape keys follow insertion order. Keep the
                                            // immutable keys only on exact descriptor identity.
                                            // All values come from the new object's live slots.
                                            if let Some(FastContainer::Shaped {
                                                object,
                                                next,
                                                emitted,
                                                ..
                                            }) = slots.get_mut(depth)
                                                && same_shape
                                            {
                                                *object = oid;
                                                *next = 0;
                                                *emitted = false;
                                            } else {
                                                enter(
                                                    &mut slots,
                                                    depth,
                                                    FastContainer::Shaped {
                                                        object: oid,
                                                        shape: Arc::clone(shape),
                                                        next: 0,
                                                        emitted: false,
                                                    },
                                                );
                                            }
                                            depth += 1;
                                            ensure_out_capacity!(1);
                                            out.push(b'{');
                                        } else {
                                            let entries_bytes = (prop_count as u64).saturating_mul(
                                                std::mem::size_of::<(String, Value)>() as u64,
                                            );
                                            if self.json_reserve_temporary(entries_bytes).is_err() {
                                                break;
                                            }
                                            charged = charged.saturating_add(entries_bytes);
                                            let Some(obj) = self.heap.get(oid.0 as usize) else {
                                                break;
                                            };
                                            let mut entries = Vec::with_capacity(prop_count);
                                            for (k, v) in obj.properties.iter() {
                                                if !default_attrs
                                                    && !obj
                                                        .property_attributes()
                                                        .and_then(|attrs| {
                                                            attrs.get(&RuntimePropertyKey::String(
                                                                JsString::from(k),
                                                            ))
                                                        })
                                                        .is_none_or(|a| a.enumerable)
                                                {
                                                    continue;
                                                }
                                                entries.push((k.to_string(), v.clone()));
                                            }
                                            ensure_out_capacity!(1);
                                            out.push(b'{');
                                            enter(
                                                &mut slots,
                                                depth,
                                                FastContainer::Object {
                                                    object: oid,
                                                    entries,
                                                    next: 0,
                                                    emitted: false,
                                                },
                                            );
                                            depth += 1;
                                        }
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    if out.len().saturating_sub(last_work_len) >= 256 {
                        self.json_charge_work()?;
                        last_work_len = out.len();
                    }
                }

                // Advance top frame or finish.
                loop {
                    let Some(frame) = slots[..depth].last_mut() else {
                        completed = true;
                        return Ok(());
                    };
                    let limit = scalar_limit(out.capacity(), last_work_len);
                    match frame {
                        FastContainer::Array {
                            object,
                            next,
                            len,
                            emitted,
                        } if *next < *len => {
                            let Some(obj) = self.heap.get(object.0 as usize) else {
                                return Ok(());
                            };
                            // In a dense sequence of objects the scalar prefix
                            // is empty on every trip. Read the child once and
                            // let the normal visit check its labels and ancestry.
                            if let DenseElems::PackedVal(data) = &obj.properties.dense_elems
                                && let Some(id) = data
                                    .values
                                    .get(*next as usize)
                                    .and_then(|tag| tag.as_object_id())
                            {
                                *next += 1;
                                val = Value::Object(id);
                                break;
                            }
                            *next = append_packed_json_prefix(
                                &mut out,
                                emitted,
                                limit,
                                &obj.properties.dense_elems,
                                *next,
                                *len,
                            );
                            if *next == *len {
                                continue;
                            }
                            let idx = *next;
                            *next += 1;
                            if let Some(id) = obj
                                .properties
                                .get_index_tagged(idx)
                                .and_then(TaggedVal::as_object_id)
                            {
                                val = Value::Object(id);
                                break;
                            }
                            let Some(value) = obj.properties.get_index_value(idx) else {
                                return Ok(());
                            };
                            val = value;
                            break;
                        }
                        FastContainer::Shaped {
                            object,
                            shape,
                            next,
                            emitted,
                        } if *next < shape.keys.len() => {
                            let Some(obj) = self.heap.get(object.0 as usize) else {
                                return Ok(());
                            };
                            if let Some((slots, overflow)) = json_shape_slots(&obj.properties)
                                && slots.len() == shape.keys.len()
                            {
                                let entries = shape.keys[*next..]
                                    .iter()
                                    .zip(&slots[*next..])
                                    .map(|(key, &tag)| (Some(key.as_str()), tag));
                                *next += append_json_scalar_prefix(
                                    &mut out, emitted, limit, entries, overflow,
                                );
                                let Some(&tag) = slots.get(*next) else {
                                    continue;
                                };
                                // The prefix stops before a nested value or a
                                // budget boundary. Never skip a scalar that
                                // still needs its ordinary reserve and poll.
                                if let Some(id) = tag.as_object_id() {
                                    *next += 1;
                                    val = Value::Object(id);
                                    break;
                                }
                            }
                            let Some(value) = obj.properties.get_ordinary_slot_value(*next) else {
                                return Ok(());
                            };
                            *next += 1;
                            val = value;
                            break;
                        }
                        FastContainer::Object { entries, next, .. } if *next < entries.len() => {
                            let idx = *next;
                            *next += 1;
                            val = std::mem::replace(&mut entries[idx].1, Value::Undefined);
                            break;
                        }
                        _ => {
                            let is_arr = matches!(frame, FastContainer::Array { .. });
                            ensure_out_capacity!(1);
                            out.push(if is_arr { b']' } else { b'}' });
                            if let FastContainer::Object { entries, .. } = frame {
                                *entries = Vec::new();
                            }
                            depth -= 1;
                        }
                    }
                }
            }
            Ok(())
        })();

        drop(slots);
        let outcome = match result {
            Err(error) => Err(error),
            Ok(()) if completed => {
                if self.check_string_limit(out.len()).is_err()
                    || self.memory_request_exceeds_budget(
                        self.estimated_memory_bytes.saturating_add(out.len() as u64),
                        self.config.max_total_memory_bytes,
                    )
                {
                    Ok(None)
                } else {
                    match String::from_utf8(out) {
                        Ok(s) => {
                            let text = match reusable {
                                Some(root) => self.heap.remember_json_render(
                                    root,
                                    first_object..=last_object,
                                    s,
                                    self.instructions_executed - work_start,
                                    charged,
                                ),
                                None => JsString::from(s),
                            };
                            Ok(Some(Value::Str(text)))
                        }
                        Err(_) => Ok(None),
                    }
                }
            }
            Ok(()) => {
                drop(out);
                Ok(None)
            }
        };
        self.json_release_temporary(charged);
        outcome
    }

    // Existing low-level tests exercise the same serializer, not a second
    // snapshot-only implementation. The public builtin retains exact UTF-16.
    #[cfg(test)]
    pub(super) fn json_stringify_value(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        _visited: &mut Vec<ObjectId>,
    ) -> Result<Option<String>, InterpreterError> {
        match self.json_stringify_document(
            module,
            value.clone(),
            Value::Undefined,
            Value::Undefined,
        )? {
            Value::Undefined => Ok(None),
            Value::Str(text) => Ok(Some(text.to_string())),
            _ => unreachable!("JSON result is String or undefined"),
        }
    }
}

#[inline]
pub(super) const fn json_needs_escape(byte: u8) -> bool {
    matches!(byte, 0..=0x1f | b'"' | b'\\')
}

/// Branch-free reduction over a complete, possibly unaligned byte block.
/// Only ASCII bytes can end the run, including across UTF-8 boundaries.
#[inline]
pub(super) fn plain_json_block(block: &[u8; 32]) -> bool {
    let mut special = false;
    for &byte in block {
        special |= json_needs_escape(byte);
    }
    !special
}

/// Bytes up to the first quote, backslash or unescaped control character.
/// Short keys often have the rest of the document behind them. Check the
/// first few bytes before looking ahead, and never read beyond a probe.
#[inline]
pub(super) fn json_string_run_len(bytes: &[u8]) -> usize {
    let mut n = 0;
    if bytes.len() >= 40 {
        for &byte in &bytes[..8] {
            if json_needs_escape(byte) {
                return n;
            }
            n += 1;
        }
        while let Some(block) = bytes[n..].first_chunk::<32>() {
            if !plain_json_block(block) {
                break;
            }
            n += 32;
        }
    }
    // At most a partial tail or one block containing a special byte.
    while n < bytes.len() && !json_needs_escape(bytes[n]) {
        n += 1;
    }
    n
}

#[inline]
pub(super) const fn json_byte_escape(byte: u8, scratch: &mut [u8; 6]) -> &[u8] {
    match byte {
        b'"' => b"\\\"",
        b'\\' => b"\\\\",
        0x08 => b"\\b",
        0x0c => b"\\f",
        b'\n' => b"\\n",
        b'\r' => b"\\r",
        b'\t' => b"\\t",
        ctrl => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            debug_assert!(ctrl < 0x20);
            *scratch = [
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(ctrl >> 4) as usize],
                HEX[(ctrl & 0x0f) as usize],
            ];
            scratch
        }
    }
}

fn push_quoted_utf8_raw(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let start = i;
        i += json_string_run_len(&bytes[i..]);
        if i > start {
            out.extend_from_slice(&bytes[start..i]);
        }
        if i < bytes.len() {
            let b = bytes[i];
            i += 1;
            out.extend_from_slice(json_byte_escape(b, &mut [0; 6]));
        }
    }
    out.push(b'"');
}

fn push_int_json_raw(out: &mut Vec<u8>, n: i64) {
    if let Ok(magnitude) = u32::try_from(n.unsigned_abs()) {
        if n < 0 {
            out.push(b'-');
        }
        append_decimal_u32(out, magnitude);
    } else if (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n) {
        out.extend_from_slice(format_i64_bytes(n, &mut [0; 24]));
    } else {
        let mut rbuf = ryu_js::Buffer::new();
        out.extend_from_slice(rbuf.format(n as f64).as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod rope_output;
    mod unicode_batches;

    #[test]
    fn json_string_runs_stop_at_the_first_delimiter_in_each_lane() {
        let mut bytes = [b'x'; 162];
        for n in 0..=bytes.len() {
            assert_eq!(json_string_run_len(&bytes[..n]), n);
        }
        for n in 0..=128 {
            let offset = n % 32;
            let window = &mut bytes[offset..];
            window[n + 1] = b'"';
            for byte in u8::MIN..=u8::MAX {
                window[n] = byte;
                let expected = if byte < 32 || byte == 34 || byte == 92 {
                    n
                } else {
                    n + 1
                };
                assert_eq!(json_string_run_len(window), expected, "{n} {byte}");
            }
            window[n..=n + 1].fill(b'x');
        }
    }

    #[test]
    fn plain_json_long_strings_preserve_bytes_and_work_limits() {
        let text = format!(
            "{}\n{}\"{}",
            "a".repeat(253),
            "π".repeat(128),
            "b".repeat(255)
        );
        let input = Value::str(&text);
        let expected = serde_json::to_string(&text).unwrap();
        let mut out = Vec::new();
        push_quoted_utf8_raw(&mut out, &text);
        assert_eq!(out, expected.as_bytes());
        // Entry, 256 bytes through the newline, 258 more through the
        // escaped quote, then 256 including the closing delimiter.
        for budget in 0..=4 {
            let mut core = core();
            let before = core.instructions_executed;
            core.config.instruction_budget = before + budget;
            core.config.max_string_size = expected.len();
            let result = core.try_fast_json_stringify_plain(&input);
            if budget == 4 {
                assert_eq!(result.unwrap(), Some(Value::str(&expected)));
            } else {
                assert!(matches!(
                    result,
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
            }
            assert_eq!(core.instructions_executed, before + budget);
            assert_accounted(&core);
        }
    }

    #[test]
    fn plain_json_integer_digits_preserve_prefix_and_number_rounding() {
        let mut out = Vec::with_capacity(32);
        for n in (-10_001..=10_001).chain([
            i64::from(u32::MAX),
            -i64::from(u32::MAX),
            i64::from(u32::MAX) + 1,
            -i64::from(u32::MAX) - 1,
            MAX_SAFE_INTEGER,
            MIN_SAFE_INTEGER,
        ]) {
            out.clear();
            out.extend_from_slice(b"[0,");
            push_int_json_raw(&mut out, n);
            assert_eq!(out, format!("[0,{n}").as_bytes());
        }
        for (n, spelling) in [
            (9_007_199_254_740_993_i64, "9007199254740992"),
            (-9_007_199_254_740_993, "-9007199254740992"),
            (i64::MAX, "9223372036854776000"),
            (i64::MIN, "-9223372036854776000"),
        ] {
            out.clear();
            push_int_json_raw(&mut out, n);
            assert_eq!(out, spelling.as_bytes());
        }
    }

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "json-stringify-abrupt-provenance")
    }

    fn stringify(core: &mut InterpreterCore) -> Result<Value, InterpreterError> {
        core.dispatch_builtin_hostcall(
            "builtin:JsonStringify",
            RegRange { start: 0, count: 1 },
            None,
        )
    }

    fn assert_accounted(core: &InterpreterCore) {
        assert_eq!(core.json_parse_temporary_bytes, 0);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    fn assert_type_error(core: &InterpreterCore, label: &Label) {
        let Some(Value::Object(error)) = core.pending_exception.as_ref() else {
            panic!("native JSON failure must materialize a guest error object");
        };
        assert_eq!(
            core.chain_data_property(*error, "name"),
            Some(&Value::str("TypeError"))
        );
        assert_eq!(&core.pending_exception_label, label);
        assert_accounted(core);
    }

    #[test]
    fn bigint_failure_retains_selected_property_label_and_caller_context() {
        let mut core = core();
        let object = core
            .alloc_object_with_properties(&[("payload", Value::BigInt("1".into()))])
            .unwrap();
        let observed = Label::Custom {
            name: "secret-property".repeat(16),
            level: 9,
        };
        core.set_own_property_label(object, "payload", &observed)
            .unwrap();
        let caller = Label::Custom {
            name: "outer-json-caller".repeat(8),
            level: 7,
        };
        core.active_inline_callback_context_label = Some(caller.clone());
        core.sync_estimated_memory_bytes().unwrap();
        core.seed_register(0, Value::Object(object)).unwrap();
        assert!(matches!(
            stringify(&mut core),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_eq!(core.active_inline_callback_context_label, Some(caller));
        assert_type_error(&core, &observed);
        assert_eq!(
            core.heap[object.0 as usize].properties.get("payload"),
            Some(&Value::BigInt("1".into()))
        );
    }

    #[test]
    fn circular_failure_preserves_secret_shape_and_live_heap() {
        let mut core = core();
        let object = core.alloc_object_with_prototype(None).unwrap();
        core.set_object_property(object, "self".into(), Value::Object(object))
            .unwrap();
        core.join_direct_object_mutation_label(object, &Label::Secret)
            .unwrap();
        core.seed_register(0, Value::Object(object)).unwrap();
        assert!(matches!(
            stringify(&mut core),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert!(core.active_inline_callback_context_label.is_none());
        assert_type_error(&core, &Label::Secret);
        assert_eq!(
            core.heap[object.0 as usize].properties.get("self"),
            Some(&Value::Object(object))
        );
        assert_eq!(
            core.object_mutation_labels.get(&object),
            Some(&Label::Secret)
        );
    }

    #[test]
    fn public_native_failure_does_not_poison_the_next_serialization() {
        let mut core = core();
        core.seed_register(0, Value::BigInt("1".into())).unwrap();
        assert!(matches!(
            stringify(&mut core),
            Err(InterpreterError::UncaughtException { .. })
        ));
        assert_type_error(&core, &Label::Public);
        core.replace_pending_abrupt_slots(None, None).unwrap();
        core.seed_register(0, Value::str("public")).unwrap();
        assert_eq!(stringify(&mut core).unwrap(), Value::str("\"public\""));
        assert!(core.pending_exception.is_none());
        assert!(core.active_inline_callback_context_label.is_none());
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Public));
        assert_accounted(&core);
    }

    #[test]
    fn instruction_refusal_is_not_materialized_as_a_language_error() {
        let mut core = core();
        core.seed_register(0, Value::BigInt("1".into())).unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        core.config.instruction_budget = core.instructions_executed;
        assert!(matches!(
            stringify(&mut core),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert!(core.pending_exception.is_none());
        assert!(core.active_inline_callback_context_label.is_none());
        assert_accounted(&core);
    }

    fn deep_object_chain(core: &mut InterpreterCore) -> Value {
        let mut value = Value::Int(1);
        for _ in 0..400 {
            let object = core.alloc_object_with_properties(&[("x", value)]).unwrap();
            value = Value::Object(object);
        }
        value
    }

    #[test]
    fn deep_serialization_releases_scratch_on_success_and_output_refusal() {
        for output_limit in [None, Some(256)] {
            let mut core = core();
            core.config.instruction_budget = 2_000_000;
            let value = deep_object_chain(&mut core);
            core.seed_register(0, value).unwrap();
            if let Some(limit) = output_limit {
                core.config.max_string_size = limit;
            }
            let result = stringify(&mut core);
            if output_limit.is_some() {
                assert!(matches!(
                    result,
                    Err(InterpreterError::StringLimitExceeded { .. })
                ));
            } else {
                assert_eq!(
                    result.unwrap(),
                    Value::str(format!("{}1{}", "{\"x\":".repeat(400), "}".repeat(400)))
                );
            }
            assert_accounted(&core);
        }
    }

    #[test]
    fn deep_serialization_releases_scratch_when_its_last_work_checkpoint_refuses() {
        let mut completed = core();
        completed.config.instruction_budget = 2_000_000;
        let value = deep_object_chain(&mut completed);
        completed.seed_register(0, value).unwrap();
        stringify(&mut completed).unwrap();
        let work = completed.instructions_executed;
        assert!(work > 0);
        assert_accounted(&completed);

        let mut refused = core();
        let value = deep_object_chain(&mut refused);
        refused.seed_register(0, value).unwrap();
        refused.config.instruction_budget = work - 1;
        assert!(matches!(
            stringify(&mut refused),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert!(refused.pending_exception.is_none());
        assert!(refused.active_inline_callback_context_label.is_none());
        assert_accounted(&refused);
    }

    #[test]
    fn key_scratch_growth_is_logarithmic_and_capacity_is_charged() {
        let mut core = core();
        let mut state = StringifyState::default();
        let mut keys = Vec::new();
        let mut growths = 0;
        let mut moved = 0;
        let mut retained = 0_u64;
        let mut payload = 0_u64;
        for index in 0..16_384 {
            let key = JsString::from(index.to_string());
            let capacity = keys.capacity();
            let length = keys.len();
            payload += InterpreterCore::estimate_js_string_bytes(&key);
            retained += state.push_key(&mut core, &mut keys, &key).unwrap();
            if keys.capacity() != capacity {
                growths += 1;
                moved += length;
            }
            assert_eq!(state.charged, retained);
            assert_eq!(core.json_parse_temporary_bytes, retained);
            assert!(retained >= payload + (keys.len() * std::mem::size_of::<JsString>()) as u64);
        }
        assert!(growths <= 12, "reallocated {growths} times");
        assert!(moved < 2 * keys.len(), "copied {moved} key slots");
        assert_eq!(keys[0], JsString::from("0"));
        assert_eq!(keys[16_383], JsString::from("16383"));
        drop(keys);
        state.release(&mut core, retained);
        assert_eq!(state.charged, 0);
        assert_accounted(&core);
    }

    #[test]
    fn key_scratch_preserves_exact_units_duplicates_and_order() {
        let mut core = core();
        let mut state = StringifyState::default();
        let mut keys = Vec::new();
        let expected = [
            JsString::from_code_units(&[0xd800]),
            JsString::from("\u{fffd}"),
            JsString::from_code_units(&[0xd801]),
            JsString::from_code_units(&[0xdc00]),
            JsString::from("plain"),
            JsString::from_code_units(&[0xd800]),
        ];
        for key in &expected {
            state.push_key(&mut core, &mut keys, key).unwrap();
        }
        assert_eq!(keys.as_slice(), expected.as_slice());
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2]);
        let charged = state.charged;
        drop(keys);
        state.release(&mut core, charged);
        assert_accounted(&core);
    }

    #[test]
    fn releasing_one_key_snapshot_keeps_other_scratch_charged() {
        let mut core = core();
        let mut state = StringifyState::default();
        let mut outer = Vec::new();
        let mut inner = Vec::new();
        let mut outer_bytes = 0;
        let mut inner_bytes = 0;
        for index in 0..17 {
            outer_bytes += state
                .push_key(&mut core, &mut outer, &JsString::from(index.to_string()))
                .unwrap();
        }
        for key in ["a", "b", "c"] {
            inner_bytes += state
                .push_key(&mut core, &mut inner, &JsString::from(key))
                .unwrap();
        }
        assert_eq!(state.charged, outer_bytes + inner_bytes);
        drop(inner);
        state.release(&mut core, inner_bytes);
        assert_eq!(state.charged, outer_bytes);
        assert_eq!(core.json_parse_temporary_bytes, outer_bytes);
        assert_eq!(outer.len(), 17);
        drop(outer);
        state.release(&mut core, outer_bytes);
        assert_accounted(&core);
    }

    #[test]
    fn large_object_serialization_preserves_keys_and_releases_snapshot_capacity() {
        let mut core = core();
        let object = core.alloc_object_with_prototype(None).unwrap();
        let mut expected = String::from("{");
        for index in 0..256 {
            let key = format!("key{index:04}");
            core.set_object_property(object, key.clone(), Value::Int(index))
                .unwrap();
            if index != 0 {
                expected.push(',');
            }
            expected.push_str(&format!("\"{key}\":{index}"));
        }
        expected.push('}');
        core.seed_register(0, Value::Object(object)).unwrap();
        assert_eq!(
            stringify(&mut core).unwrap(),
            Value::Str(JsString::from(expected))
        );
        assert!(core.pending_exception.is_none());
        assert!(core.active_inline_callback_context_label.is_none());
        assert_accounted(&core);
    }

    // Independent pre-optimization oracle: retain the scalar codec and
    // formatted escapes, and never delegate text to the optimized writer.
    fn reference_text(
        state: &mut StringifyState,
        core: &mut InterpreterCore,
        text: &str,
    ) -> Result<(), InterpreterError> {
        for unit in text.encode_utf16() {
            state.push(core, unit)?;
        }
        Ok(())
    }

    fn reference_quote(
        state: &mut StringifyState,
        core: &mut InterpreterCore,
        text: &JsString,
    ) -> Result<(), InterpreterError> {
        state.push(core, u16::from(b'"'))?;
        for decoded in char::decode_utf16(text.encode_utf16()) {
            match decoded {
                Ok('"') => reference_text(state, core, "\\\"")?,
                Ok('\\') => reference_text(state, core, "\\\\")?,
                Ok('\u{0008}') => reference_text(state, core, "\\b")?,
                Ok('\u{000c}') => reference_text(state, core, "\\f")?,
                Ok('\n') => reference_text(state, core, "\\n")?,
                Ok('\r') => reference_text(state, core, "\\r")?,
                Ok('\t') => reference_text(state, core, "\\t")?,
                Ok(c) if c <= '\u{001f}' => {
                    reference_text(state, core, &format!("\\u{:04x}", c as u32))?;
                }
                Ok(c) => {
                    for unit in c.encode_utf16(&mut [0_u16; 2]) {
                        state.push(core, *unit)?;
                    }
                }
                Err(error) => {
                    reference_text(
                        state,
                        core,
                        &format!("\\u{:04x}", error.unpaired_surrogate()),
                    )?;
                }
            }
        }
        state.push(core, u16::from(b'"'))
    }

    fn release_test_state(core: &mut InterpreterCore, state: StringifyState) {
        let charged = state.charged;
        drop(state);
        core.json_release_temporary(charged);
        assert_accounted(core);
    }

    fn compare_quote(
        text: &JsString,
        prefix: &[u16],
        string_limit: usize,
        work_budget: u64,
        scratch_budget: Option<u64>,
    ) {
        let mut actual_core = core();
        let mut expected_core = core();
        let mut actual = StringifyState::default();
        let mut expected = StringifyState::default();
        for &unit in prefix {
            actual.push(&mut actual_core, unit).unwrap();
            expected.push(&mut expected_core, unit).unwrap();
        }
        for core in [&mut actual_core, &mut expected_core] {
            core.config.max_string_size = string_limit;
            core.config.instruction_budget = core.instructions_executed + work_budget;
            if let Some(bytes) = scratch_budget {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes() + bytes;
            }
        }
        let got = actual.quote(&mut actual_core, text);
        let want = reference_quote(&mut expected, &mut expected_core, text);
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert_eq!(actual.output, expected.output);
        assert_eq!(actual.projection_bytes, expected.projection_bytes);
        assert_eq!(actual.output.capacity(), expected.output.capacity());
        assert_eq!(actual.charged, expected.charged);
        assert_eq!(
            actual_core.instructions_executed,
            expected_core.instructions_executed
        );
        assert_eq!(
            actual_core.json_parse_temporary_bytes,
            expected_core.json_parse_temporary_bytes
        );
        assert_eq!(
            actual_core.estimated_memory_bytes(),
            expected_core.estimated_memory_bytes()
        );
        release_test_state(&mut actual_core, actual);
        release_test_state(&mut expected_core, expected);
    }

    #[test]
    fn quote_code_units_matches_scalar_oracle_for_every_bmp_unit() {
        let text = JsString::from_code_units(&(0..=u16::MAX).collect::<Vec<_>>());
        compare_quote(&text, &[], 1_048_576, 100_000, None);
    }

    #[test]
    fn quote_code_units_preserves_pairs_and_short_escapes() {
        let text = JsString::from_code_units(&[
            0, 8, 9, 10, 12, 13, 34, 92, 47, 0xd800, 65, 0xdc00, 0xd83d, 0xde00,
        ]);
        let mut core = core();
        let mut state = StringifyState::default();
        state.quote(&mut core, &text).unwrap();
        assert_eq!(
            state.output,
            "\"\\u0000\\b\\t\\n\\f\\r\\\"\\\\/\\ud800A\\udc00😀\""
                .encode_utf16()
                .collect::<Vec<_>>()
        );
        release_test_state(&mut core, state);
    }

    #[test]
    fn quote_code_units_matches_scalar_oracle_at_surrogate_boundaries() {
        let boundaries = [
            0, 0x1f, 0x20, 0x22, 0x5c, 0x7f, 0xd7ff, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000, 0xffff,
        ];
        for left in boundaries {
            for right in boundaries {
                let text = JsString::from_code_units(&[left, right, left]);
                compare_quote(&text, &[], 1_048_576, 100_000, None);
            }
        }
    }

    #[test]
    fn quote_code_units_matches_scalar_oracle_for_seeded_exact_strings() {
        let mut seed = 0x71a3_49c5_u32;
        for length in 0..256 {
            let units = (0..length)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u16
                })
                .collect::<Vec<_>>();
            compare_quote(
                &JsString::from_code_units(&units),
                &[],
                1_048_576,
                100_000,
                None,
            );
        }
    }

    #[test]
    fn quote_code_units_preserves_refusal_prefixes_and_scratch_charges() {
        let texts = [
            JsString::from("a".repeat(700)),
            JsString::from_code_units(&[0, 34, 0xd800, 0xdc00, 0xdfff, 65, 8, 92]),
            JsString::from_code_units(&vec![0xd800; 128]),
        ];
        let prefixes = [vec![], vec![65; 255], vec![0xd800]];
        for text in &texts {
            for prefix in &prefixes {
                for limit in [0, 1, 2, 5, 6, 7, 63, 64, 65, 255, 256, 257, 511, 1024] {
                    for work in [0, 1, 2, 8] {
                        compare_quote(text, prefix, limit, work, None);
                    }
                }
                for scratch in [0, 1, 127, 128, 129, 255, 256, 257, 1024] {
                    compare_quote(text, prefix, 4096, 100_000, Some(scratch));
                }
            }
        }
    }

    #[test]
    fn quoted_string_builtin_keeps_secret_provenance_and_exact_units() {
        let mut core = core();
        core.seed_register(
            0,
            Value::Str(JsString::from_code_units(&[0xd800, 65, 0xdc00])),
        )
        .unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        assert_eq!(
            stringify(&mut core).unwrap(),
            Value::str("\"\\ud800A\\udc00\"")
        );
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    fn compare_text(
        text: &str,
        prefix: &[u16],
        string_limit: usize,
        work_budget: u64,
        scratch_budget: Option<u64>,
    ) {
        let mut actual_core = core();
        let mut expected_core = core();
        let mut actual = StringifyState::default();
        let mut expected = StringifyState::default();
        for &unit in prefix {
            actual.push(&mut actual_core, unit).unwrap();
            expected.push(&mut expected_core, unit).unwrap();
        }
        for core in [&mut actual_core, &mut expected_core] {
            core.config.max_string_size = string_limit;
            core.config.instruction_budget = core.instructions_executed + work_budget;
            if let Some(bytes) = scratch_budget {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes() + bytes;
            }
        }
        let got = actual.text(&mut actual_core, text);
        let want = reference_text(&mut expected, &mut expected_core, text);
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        assert_eq!(actual.output, expected.output);
        assert_eq!(actual.projection_bytes, expected.projection_bytes);
        assert_eq!(actual.output.capacity(), expected.output.capacity());
        assert_eq!(actual.charged, expected.charged);
        assert_eq!(
            actual_core.instructions_executed,
            expected_core.instructions_executed
        );
        assert_eq!(
            actual_core.json_parse_temporary_bytes,
            expected_core.json_parse_temporary_bytes
        );
        assert_eq!(
            actual_core.estimated_memory_bytes(),
            expected_core.estimated_memory_bytes()
        );
        release_test_state(&mut actual_core, actual);
        release_test_state(&mut expected_core, expected);
    }

    #[test]
    fn ascii_text_keeps_checkpoint_capacity_and_refusal_boundaries() {
        for prefix_len in [0, 1, 63, 64, 127, 128, 254, 255, 256, 511] {
            let prefix = vec![u16::from(b'p'); prefix_len];
            for length in [0, 1, 2, 63, 64, 65, 127, 128, 255, 256, 257, 1024] {
                let text = "a".repeat(length);
                for limit in [0, 1, 63, 64, 65, 255, 256, 257, 511, 1024, 4096] {
                    compare_text(&text, &prefix, limit, 100_000, None);
                }
                for work in [0, 1, 2, 8] {
                    compare_text(&text, &prefix, 4096, work, None);
                }
                for scratch in [0, 1, 127, 128, 129, 255, 256, 257, 1024] {
                    compare_text(&text, &prefix, 4096, 100_000, Some(scratch));
                }
            }
        }
    }

    #[test]
    fn ascii_quote_batches_keep_every_escape_and_boundary_position() {
        for position in [0, 1, 62, 63, 64, 126, 127, 128, 254, 255, 256, 511] {
            let mut units = vec![u16::from(b'a'); position];
            units.extend(0..128);
            units.extend(std::iter::repeat_n(u16::from(b'z'), 513));
            let text = JsString::from_code_units(&units);
            assert!(text.is_ascii());
            compare_quote(&text, &[], 4096, 100_000, None);
            for limit in [position, position + 1, position + 2, position + 64] {
                compare_quote(&text, &[], limit, 100_000, None);
            }
            for work in [0, 1, 2, 8] {
                compare_quote(&text, &[], 4096, work, None);
            }
        }
    }

    #[test]
    fn text_batching_keeps_utf16_projection_and_unicode_fallback() {
        let high_surrogate = [0xd800];
        for text in [
            "",
            "ascii",
            "\0\n\t",
            "é",
            "€",
            "😀",
            "a😀b",
            "\u{2028}\u{2029}",
        ] {
            for prefix in [&high_surrogate[..], &[][..]] {
                for limit in 0..24 {
                    compare_text(text, prefix, limit, 100_000, None);
                }
            }
        }
        // Both sides of the bounded text probe, followed by the non-ASCII
        // fallback: no whole-input ASCII scan is needed for long text.
        for length in [255, 256, 257, 2048] {
            let text = format!("{}😀", "a".repeat(length));
            compare_text(&text, &high_surrogate, 4096, 100_000, None);
        }
    }

    #[test]
    fn ascii_batches_do_not_allocate_when_paid_capacity_is_available() {
        let mut core = core();
        let mut state = StringifyState::default();
        state.push(&mut core, u16::from(b'x')).unwrap();
        let capacity = state.output.capacity();
        let charged = state.charged;
        core.config.max_total_memory_bytes = core.estimated_memory_bytes();
        state.ascii(&mut core, &vec![b'a'; capacity - 1]).unwrap();
        assert_eq!(state.output.len(), capacity);
        assert_eq!(state.output.capacity(), capacity);
        assert_eq!(state.charged, charged);
        assert!(state.ascii(&mut core, b"!").is_err());
        assert_eq!(state.output.len(), capacity);
        assert_eq!(state.output.capacity(), capacity);
        assert_eq!(state.charged, charged);
        release_test_state(&mut core, state);
    }

    #[test]
    fn long_ascii_builtin_quotes_keep_secret_result_provenance() {
        let mut core = core();
        let payload = "0123456789abcdef".repeat(256);
        core.seed_register(0, Value::str(payload.clone())).unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        assert_eq!(
            stringify(&mut core).unwrap(),
            Value::str(format!("\"{payload}\""))
        );
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    #[test]
    fn ascii_batches_observe_cancellation_at_the_scalar_checkpoint() {
        for prefix_len in [0, 1, 63, 64, 255, 256, 257] {
            let mut actual_core = core();
            let mut expected_core = core();
            let mut actual = StringifyState::default();
            let mut expected = StringifyState::default();
            for _ in 0..prefix_len {
                actual.push(&mut actual_core, 65).unwrap();
                expected.push(&mut expected_core, 65).unwrap();
            }
            let token = CancellationToken::new();
            token.cancel();
            actual_core.config.cancellation_token = Some(token.clone());
            expected_core.config.cancellation_token = Some(token);
            let text = "z".repeat(768);
            assert!(matches!(
                actual.quote(&mut actual_core, &JsString::from(text.clone())),
                Err(InterpreterError::Cancelled)
            ));
            assert!(matches!(
                reference_quote(&mut expected, &mut expected_core, &JsString::from(text)),
                Err(InterpreterError::Cancelled)
            ));
            assert_eq!(actual.output, expected.output);
            assert_eq!(actual.projection_bytes, expected.projection_bytes);
            assert_eq!(actual.output.capacity(), expected.output.capacity());
            assert_eq!(actual.charged, expected.charged);
            assert_eq!(
                actual_core.instructions_executed,
                expected_core.instructions_executed
            );
            release_test_state(&mut actual_core, actual);
            release_test_state(&mut expected_core, expected);
        }
    }

    #[test]
    fn plain_fast_output_reserves_the_full_append_with_spare_capacity() {
        let mut core = core();
        let mut out = Vec::new();
        let mut charged = 0;
        assert!(core.reserve_json_output(&mut out, &mut charged, 3));
        out.extend_from_slice(b"abc");
        let before = out.capacity();
        let large = 4 * before + 1;
        let exact = out.len() + large;
        core.config.max_string_size = exact;
        assert!(core.reserve_json_output(&mut out, &mut charged, large));
        assert!(out.capacity() >= exact);
        assert_eq!(charged, out.capacity() as u64);
        let reserved = out.capacity();
        out.resize(exact, b'x');
        assert_eq!(out.capacity(), reserved);
        assert!(!core.reserve_json_output(&mut out, &mut charged, 1));
        assert!(!core.reserve_json_output(&mut out, &mut charged, usize::MAX));
        assert_eq!(core.json_parse_temporary_bytes, reserved as u64);
        drop(out);
        core.json_release_temporary(charged);
        assert_accounted(&core);
    }

    #[test]
    fn plain_fast_nested_shapes_read_live_slots_in_order_without_materializing_keys() {
        let mut core = core();
        let child = core
            .alloc_array_from_values(&[Value::Int(3), Value::Undefined])
            .unwrap();
        let row = core
            .alloc_object_with_properties(&[
                ("skip", Value::Undefined),
                ("z", Value::Object(child)),
                ("omit", Value::Undefined),
                ("key\"with\\escapes", Value::str("a string in overflow")),
                ("a", Value::Object(child)),
                ("tail", Value::Undefined),
            ])
            .unwrap();
        // Start with a cold view even when setup inspected the heap.
        core.mutate_heap(|heap| {
            let properties = &mut heap[row.0 as usize].properties;
            *properties = properties.clone();
        });
        assert!(core.heap[row.0 as usize].properties.is_shaped());
        let input = Value::Object(row);
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(
                r#"{"z":[3,null],"key\"with\\escapes":"a string in overflow","a":[3,null]}"#
            )),
        );
        assert!(
            !core.heap[row.0 as usize]
                .properties
                .is_materialized_view_cached()
        );
        core.set_object_property(row, "z".to_string(), Value::Int(7))
            .unwrap();
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(
                r#"{"z":7,"key\"with\\escapes":"a string in overflow","a":[3,null]}"#
            )),
        );
        core.set_object_property(row, "z".to_string(), Value::Object(row))
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        assert_accounted(&core);
    }

    #[test]
    fn plain_fast_siblings_reuse_only_keys_and_retire_the_previous_ancestor() {
        let mut core = core();
        let child = core.alloc_array_from_values(&[Value::Int(3)]).unwrap();
        let first = core
            .alloc_object_with_properties(&[("x", Value::Int(1)), ("y", Value::Object(child))])
            .unwrap();
        let second = core
            .alloc_object_with_properties(&[("x", Value::Undefined), ("y", Value::Object(first))])
            .unwrap();
        let other = core
            .alloc_object_with_properties(&[("z", Value::Object(child)), ("x", Value::Int(-1))])
            .unwrap();
        let shape = |id: ObjectId| {
            core.heap[id.0 as usize]
                .properties
                .shape_descriptor()
                .unwrap()
        };
        assert!(Arc::ptr_eq(shape(first), shape(second)));
        assert!(!Arc::ptr_eq(shape(first), shape(other)));
        let root = core
            .alloc_array_from_values(&[
                Value::Object(first),
                Value::Object(second),
                Value::Object(other),
                Value::Object(first),
            ])
            .unwrap();
        let input = Value::Object(root);
        let before = core.instructions_executed;
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(
                r#"[{"x":1,"y":[3]},{"y":{"x":1,"y":[3]}},{"z":[3],"x":-1},{"x":1,"y":[3]}]"#
            )),
        );
        // One entry poll, one root visit, then 2 + 3 + 2 + 2 containers.
        assert_eq!(core.instructions_executed, before + 11);
        assert_accounted(&core);
        core.set_object_property(child, "0".to_string(), Value::Object(second))
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_descriptor_reuse_keeps_per_object_attributes_and_labels_live() {
        let mut core = core();
        let child = core.alloc_array_from_values(&[Value::Int(7)]).unwrap();
        let mut row = |n| {
            core.alloc_object_with_properties(&[("a", Value::Object(child)), ("b", Value::Int(n))])
                .unwrap()
        };
        let first = row(1);
        let second = row(2);
        let key = RuntimePropertyKey::String(JsString::from("b"));
        core.set_own_property_attributes(second, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)
            .unwrap();
        let shape = |id: ObjectId| {
            core.heap[id.0 as usize]
                .properties
                .shape_descriptor()
                .unwrap()
        };
        assert!(Arc::ptr_eq(shape(first), shape(second)));
        let root = core
            .alloc_array_from_values(&[Value::Object(first), Value::Object(second)])
            .unwrap();
        let input = Value::Object(root);
        let start = core.instructions_executed;
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(r#"[{"a":[7],"b":1},{"a":[7]}]"#))
        );
        assert_eq!(core.instructions_executed, start + 6);
        assert_accounted(&core);

        core.set_own_property_attributes(second, &key, PropertyAttributes::DEFAULT)
            .unwrap();
        let visible = Value::str(r#"[{"a":[7],"b":1},{"a":[7],"b":2}]"#);
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(visible.clone())
        );
        core.set_own_runtime_property_label(second, &key, &Label::Secret)
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        core.seed_register(0, input).unwrap();
        assert_eq!(stringify(&mut core).unwrap(), visible);
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_sibling_rechecks_hooks_and_exact_keys_before_charging() {
        for (key, expected) in [
            (
                JsString::from("toJSON"),
                r#"[{"a":[],"b":1},{"a":[],"toJSON":2}]"#,
            ),
            (
                JsString::from_code_units(&[0xd800]),
                r#"[{"a":[],"b":1},{"a":[],"\ud800":2}]"#,
            ),
        ] {
            let mut core = core();
            let child = core.alloc_array_from_values(&[]).unwrap();
            let first = core
                .alloc_object_with_properties(&[("a", Value::Object(child)), ("b", Value::Int(1))])
                .unwrap();
            let other = core
                .alloc_object_with_properties(&[("a", Value::Object(child))])
                .unwrap();
            core.set_object_runtime_property(other, RuntimePropertyKey::String(key), Value::Int(2))
                .unwrap();
            let root = core
                .alloc_array_from_values(&[Value::Object(first), Value::Object(other)])
                .unwrap();
            let input = Value::Object(root);
            let start = core.instructions_executed;
            assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
            // Entry, root, first sibling and its child. Neither hook nor
            // exact-only key is eligible for a plain-object visit.
            assert_eq!(core.instructions_executed, start + 4);
            assert_accounted(&core);
            core.seed_register(0, input).unwrap();
            assert_eq!(stringify(&mut core).unwrap(), Value::str(expected));
            assert_accounted(&core);
        }
    }

    #[test]
    fn plain_json_slots_preserve_omission_escaping_and_the_first_nested_value() {
        let overflow = [Value::str("a\nlong π"), Value::Object(ObjectId(7))];
        let tags = [
            TaggedVal::UNDEFINED,
            TaggedVal::from_inline_str("\0\"\\").unwrap(),
            TaggedVal::from_f64(-0.0),
            TaggedVal::from_f64(f64::INFINITY),
            TaggedVal::from_side_table(0),
            TaggedVal::from_f64(f64::NAN),
            TaggedVal::from_object_id(ObjectId(42)),
            TaggedVal::from_smi(5),
        ];
        let mut out = Vec::with_capacity(256);
        let mut emitted = false;
        let entries = tags.into_iter().map(|tag| (None, tag));
        assert_eq!(
            append_json_scalar_prefix(&mut out, &mut emitted, 255, entries, &overflow),
            6
        );
        assert!(emitted);
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#"null,"\u0000\"\\",0,null,"a\nlong π",null"#
        );
        out.clear();
        emitted = false;
        let entries = [
            (Some("omit"), tags[0]),
            (Some("key\t"), tags[4]),
            (Some("skip"), tags[0]),
            (Some("a"), tags[2]),
            (Some("nested"), TaggedVal::from_side_table(1)),
            (Some("tail"), tags[7]),
        ];
        assert_eq!(
            append_json_scalar_prefix(&mut out, &mut emitted, 255, entries.into_iter(), &overflow),
            4
        );
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            r#""key\t":"a\nlong π","a":0"#
        );
    }

    #[test]
    fn plain_json_slots_stop_before_growth_or_a_pending_poll() {
        let mut out = Vec::with_capacity(512);
        let capacity = out.capacity();
        out.resize(250, b'x');
        let mut emitted = true;
        for (limit, tag) in [
            (255, TaggedVal::from_inline_str("x").unwrap()),
            (249, TaggedVal::UNDEFINED),
            (capacity, TaggedVal::from_side_table(3)),
        ] {
            let entries = std::iter::once((Some("k"), tag));
            assert_eq!(
                append_json_scalar_prefix(&mut out, &mut emitted, limit, entries, &[]),
                0
            );
            assert!(emitted);
            assert_eq!(out.as_slice(), &[b'x'; 250]);
            assert_eq!(out.capacity(), capacity);
        }
    }

    #[test]
    fn plain_json_shaped_prefix_commits_only_complete_fields_in_the_paid_window() {
        let overflow = [Value::str("\"\u{0}\\π\n"), Value::str("text")];
        let cases = [
            ("k", TaggedVal::from_smi(-73), "-73"),
            ("x\"", TaggedVal::from_side_table(0), r#""\"\u0000\\π\n""#),
            ("π", TaggedVal::from_side_table(1), "\"text\""),
            ("\\", TaggedVal::from_f64(-0.0), "0"),
        ];
        for (key, tag, spelling) in cases {
            for comma in [false, true] {
                let expected = format!(
                    "{}{}:{spelling}",
                    if comma { "," } else { "" },
                    serde_json::to_string(key).unwrap()
                );
                for remaining in 0..=expected.len() + 1 {
                    let mut out = Vec::with_capacity(512);
                    let cap = out.capacity();
                    let prefix = 255 - remaining;
                    out.resize(prefix, b'x');
                    let mut emitted = comma;
                    let count = append_json_scalar_prefix(
                        &mut out,
                        &mut emitted,
                        255,
                        std::iter::once((Some(key), tag)),
                        &overflow,
                    );
                    let fits = expected.len() <= remaining;
                    assert_eq!(count, usize::from(fits), "{key} at {remaining}");
                    assert_eq!(emitted, comma || fits);
                    assert_eq!(out.capacity(), cap);
                    assert!(out[..prefix].iter().all(|&b| b == b'x'));
                    assert_eq!(&out[prefix..], if fits { expected.as_bytes() } else { &[] });
                }
            }
        }
    }

    #[test]
    fn plain_json_leaf_checks_growth_and_rolls_back_late_failures() {
        let mut core = core();
        let mut row = |tail| {
            core.alloc_object_with_properties(&[
                ("idx", Value::Int(7)),
                ("omit", Value::Undefined),
                ("value", tail),
            ])
            .unwrap()
        };
        let simple = row(Value::str("π\n\"\\"));
        let nested = row(Value::Object(simple));
        let long = row(Value::str("x".repeat(700)));
        // Braces, two escaped key bounds, a number, and five UTF-8 bytes.
        // The omitted property has no output cost.
        let bound = 2 + (3 * 6 + 4 + 32) + (5 * 6 + 4 + 5 * 6 + 2);
        for spare in [0, 1, 2, 64, bound - 1, bound, bound + 1] {
            let mut out = Vec::with_capacity(bound + 2);
            let capacity = out.capacity();
            out.resize(capacity - spare, b'[');
            let prefix = out.clone();
            let get = |id: ObjectId| &core.heap.get(id.0 as usize).unwrap().properties;
            assert_eq!(
                try_append_json_leaf(get(simple), &mut out, prefix.len() + bound - 1),
                None
            );
            assert_eq!(out, prefix);
            for other in [nested, long] {
                assert_eq!(try_append_json_leaf(get(other), &mut out, 8192), None);
                assert_eq!(out, prefix);
            }
            let outcome = try_append_json_leaf(get(simple), &mut out, prefix.len() + bound);
            if spare < bound {
                assert_eq!(outcome, Some(PlainLeaf::Reserve(bound)));
                assert_eq!(out, prefix);
            } else {
                assert_eq!(outcome, Some(PlainLeaf::Appended));
                assert_eq!(&out[..prefix.len()], prefix.as_slice());
                assert_eq!(
                    &out[prefix.len()..],
                    r#"{"idx":7,"value":"π\n\"\\"}"#.as_bytes()
                );
            }
            assert_eq!(out.capacity(), capacity);
        }
    }

    #[test]
    fn plain_json_mixed_siblings_use_live_tags_and_charge_each_container() {
        let mut core = core();
        let child = core.alloc_array_from_values(&[Value::Int(7)]).unwrap();
        let mut rows = Vec::new();
        for value in [Value::Object(child), Value::Int(9), Value::Object(child)] {
            let row = core
                .alloc_object_with_properties(&[
                    ("id", Value::Int(4)),
                    ("name", Value::str("a\"b")),
                    ("slot", value),
                    ("tail", Value::Bool(true)),
                ])
                .unwrap();
            rows.push(Value::Object(row));
        }
        let input = Value::Object(core.alloc_array_from_values(&rows).unwrap());
        let expected = concat!(
            r#"[{"id":4,"name":"a\"b","slot":[7],"tail":true},"#,
            r#"{"id":4,"name":"a\"b","slot":9,"tail":true},"#,
            r#"{"id":4,"name":"a\"b","slot":[7],"tail":true}]"#,
        );
        // One entry charge, the root array, three objects and two visits to
        // the same array. The entire result fits before the byte poll.
        let budget = core.instructions_executed + 7;
        core.config.instruction_budget = budget;
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(expected))
        );
        assert_eq!(core.instructions_executed, budget);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_final_escape_reserves_its_exact_spelling() {
        let mut core = core();
        for byte in (0u8..=31).chain(*b"\"\\") {
            let text = format!("π{}", char::from(byte));
            let expected = serde_json::to_string(&text).unwrap();
            let input = Value::str(&text);
            core.config.max_string_size = expected.len();
            assert_eq!(
                core.try_fast_json_stringify_plain(&input).unwrap(),
                Some(Value::str(&expected)),
                "byte {byte}"
            );
            core.config.max_string_size -= 1;
            assert_eq!(
                core.try_fast_json_stringify_plain(&input).unwrap(),
                None,
                "byte {byte}"
            );
            assert_accounted(&core);
        }
    }

    #[test]
    fn plain_json_shaped_descent_resumes_after_a_spilled_string_and_byte_poll() {
        let mut core = core();
        let child = core
            .alloc_array_from_values(&[Value::Int(1), Value::Undefined, Value::str("a\"")])
            .unwrap();
        let text = "x".repeat(252);
        let row = core
            .alloc_object_with_properties(&[
                ("text", Value::str(&text)),
                ("skip", Value::Undefined),
                ("q\"", Value::Object(child)),
                ("tail", Value::Object(child)),
            ])
            .unwrap();
        let (slots, overflow) = json_shape_slots(&core.heap[row.0 as usize].properties).unwrap();
        assert!(slots[0].as_side_table().is_some() && !overflow.is_empty());
        assert_eq!(slots[2].as_object_id(), Some(child));
        let input = Value::Object(row);
        let expected = format!(r#"{{"text":"{text}","q\"":[1,null,"a\""],"tail":[1,null,"a\""]}}"#);
        // Entry, row, one byte poll inside the string, then both visits.
        // A budget of four must fail on the second visit to the same child.
        let before = core.instructions_executed;
        core.config.instruction_budget = before + 4;
        assert!(matches!(
            core.try_fast_json_stringify_plain(&input),
            Err(InterpreterError::BudgetExhausted { executed, budget })
                if executed == before + 4 && budget == executed
        ));
        assert_accounted(&core);
        core.config.instruction_budget += 5;
        core.config.max_string_size = expected.len();
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(&expected))
        );
        assert_eq!(core.instructions_executed, before + 9);
        core.config.instruction_budget += 5;
        core.config.max_string_size -= 1;
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_packed_children_keep_the_closing_delimiter_poll_boundary() {
        // ["...",[]] reaches the inner '[' after n + 5 bytes. Neither
        // closing bracket polls, even when it supplies byte 256.
        for n in 248..=255 {
            let mut core = core();
            let text = "a".repeat(n);
            let empty = core.alloc_array_from_values(&[]).unwrap();
            let root = core
                .alloc_array_from_values(&[Value::str(&text), Value::Object(empty)])
                .unwrap();
            let expected = format!(r#"["{text}",[]]"#);
            let budget = core.instructions_executed + 3 + u64::from(n >= 251);
            core.config.instruction_budget = budget;
            core.config.max_string_size = expected.len();
            assert_eq!(
                core.try_fast_json_stringify_plain(&Value::Object(root))
                    .unwrap(),
                Some(Value::str(expected)),
                "length {n}"
            );
            assert_eq!(core.instructions_executed, budget);
            assert_accounted(&core);
            core.config.instruction_budget += 4;
            core.config.max_string_size -= 1;
            assert_eq!(
                core.try_fast_json_stringify_plain(&Value::Object(root))
                    .unwrap(),
                None
            );
            assert_accounted(&core);
        }
    }

    #[test]
    fn plain_json_inline_arrays_preserve_aliases_escapes_and_child_labels() {
        let mut core = core();
        let child = core
            .alloc_array_from_values(&[
                Value::str("a\""),
                Value::Undefined,
                Value::Float(Float64::new(-0.0)),
            ])
            .unwrap();
        let parent = core
            .alloc_array_from_values(&[
                Value::Object(child),
                Value::Bool(false),
                Value::Object(child),
            ])
            .unwrap();
        for id in [child, parent] {
            assert!(matches!(
                core.heap[id.0 as usize].properties.dense_elems,
                DenseElems::InlineVal { len: 3, .. }
            ));
        }
        let input = Value::Object(parent);
        let expected = Value::str(r#"[["a\"",null,0],false,["a\"",null,0]]"#);
        let before = core.instructions_executed;
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(expected.clone())
        );
        assert_eq!(core.instructions_executed, before + 4);
        assert_accounted(&core);
        core.join_direct_object_mutation_label(child, &Label::Secret)
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        core.seed_register(0, input).unwrap();
        assert_eq!(stringify(&mut core).unwrap(), expected);
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_packed_children_resume_at_aliases_and_cycles() {
        let mut core = core();
        let child = core
            .alloc_array_from_values(&[
                Value::str("a\""),
                Value::Undefined,
                Value::str("eight\nletters"),
            ])
            .unwrap();
        let input = core
            .alloc_array_from_values(&[
                Value::Int(1),
                Value::Object(child),
                Value::Bool(false),
                Value::Object(child),
                Value::Null,
            ])
            .unwrap();
        let before = core.instructions_executed;
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(input))
                .unwrap(),
            Some(Value::str(
                r#"[1,["a\"",null,"eight\nletters"],false,["a\"",null,"eight\nletters"],null]"#
            ))
        );
        assert_eq!(core.instructions_executed, before + 4);
        assert_accounted(&core);
        core.set_object_property(child, "1".to_string(), Value::Object(input))
            .unwrap();
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(input))
                .unwrap(),
            None
        );
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_packed_numeric_prefix_reads_live_heads_without_rounding() {
        for (dense, expected) in [
            (
                DenseElems::PackedSmi(vec![99, i32::MIN, 0, i32::MAX], 1),
                "-2147483648,0,2147483647",
            ),
            (
                DenseElems::PackedF64(
                    vec![
                        99.0,
                        -0.0,
                        1.25,
                        9007199254740991.0,
                        f64::NAN,
                        f64::INFINITY,
                    ],
                    1,
                ),
                "0,1.25,9007199254740991,null,null",
            ),
        ] {
            let len = dense.dense_len() as u32;
            let mut out = Vec::with_capacity(255);
            let mut emitted = false;
            let next = append_packed_json_prefix(&mut out, &mut emitted, 33, &dense, 0, len);
            assert_eq!(next, 1);
            assert!(emitted);
            assert_eq!(
                append_packed_json_prefix(&mut out, &mut emitted, 255, &dense, next, len),
                len
            );
            assert_eq!(out, expected.as_bytes());
        }
    }

    #[test]
    fn plain_json_packed_array_keeps_exact_poll_counts_and_budget_failure() {
        let mut core = core();
        // The first true completes byte five, then each ",true" adds five.
        // Polls on items 52 and 104 follow the root and container charges.
        let id = core
            .alloc_array_from_values(&vec![Value::Bool(true); 104])
            .unwrap();
        let value = Value::Object(id);
        let before = core.instructions_executed;
        core.config.instruction_budget = before + 3;
        assert!(matches!(
            core.try_fast_json_stringify_plain(&value),
            Err(InterpreterError::BudgetExhausted { executed, budget })
                if executed == before + 3 && budget == executed
        ));
        assert_accounted(&core);
        core.config.instruction_budget += 4;
        let expected = format!("[{}true]", "true,".repeat(103));
        assert_eq!(
            core.try_fast_json_stringify_plain(&value).unwrap(),
            Some(Value::str(expected))
        );
        assert_eq!(core.instructions_executed, before + 7);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_keeps_unrelated_bindings_but_watches_aliases_on_both_sides() {
        let mut core = core();
        let alloc = |core: &mut InterpreterCore, n| {
            core.alloc_object_with_properties(&[("n", Value::Int(n))])
                .unwrap()
        };
        let counter = alloc(&mut core, 0);
        let older = alloc(&mut core, 1);
        let root = core
            .alloc_array_from_values(&vec![Value::Object(older); 180])
            .unwrap();
        let newer = alloc(&mut core, 2);
        let target = alloc(&mut core, 3);
        core.set_object_property(root, "179".into(), Value::Object(newer))
            .unwrap();
        let render = |core: &mut InterpreterCore, left, right| {
            let before = core.instructions_executed;
            let Some(Value::Str(text)) = core
                .try_fast_json_stringify_plain(&Value::Object(root))
                .unwrap()
            else {
                panic!("expected fast rendering of a plain array of records");
            };
            let mut rows = vec![format!(r#"{{"n":{left}}}"#); 179];
            rows.push(format!(r#"{{"n":{right}}}"#));
            assert_eq!(text.as_str().unwrap(), format!("[{}]", rows.join(",")));
            (text, core.instructions_executed - before)
        };
        let write = |core: &mut InterpreterCore, id: ObjectId, n| {
            core.mutate_heap(|heap| {
                assert!(heap.overwrite_plain_ordinary_slot(id.0 as usize, 0, &Value::Int(n)));
            });
        };
        let (first, work) = render(&mut core, 1, 2);
        // Both bindings already existed when we captured the graph.
        // Overwriting either used to invalidate the whole heap prefix.
        write(&mut core, counter, 4);
        write(&mut core, target, 5);
        let (second, repeated) = render(&mut core, 1, 2);
        assert!(std::ptr::eq(
            first.as_str().unwrap(),
            second.as_str().unwrap()
        ));
        assert_eq!(repeated, work);
        write(&mut core, older, 6);
        let (third, _) = render(&mut core, 6, 2);
        write(&mut core, newer, 7);
        let (fourth, _) = render(&mut core, 6, 7);
        assert_ne!(third, fourth);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_single_argument_frame_tracks_bytes_and_records_each_dispatch() {
        let mut core = core();
        let source = core
            .alloc_object_with_properties(&[("note", Value::str("λ\n\"".repeat(400)))])
            .unwrap();
        let Some(Value::Str(text)) = core
            .try_fast_json_stringify_plain(&Value::Object(source))
            .unwrap()
        else {
            panic!("expected a shared string");
        };
        let wire = serde_json::to_vec(&Value::Str(text.clone())).unwrap();
        let mut frame = b"hostcall-args/v1\n".to_vec();
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.extend_from_slice(&(wire.len() as u64).to_le_bytes());
        frame.extend_from_slice(&wire);
        let expected = ContentHash::compute(&frame);
        let args = RegRange { start: 0, count: 1 };
        core.seed_register(0, Value::Str(text.clone())).unwrap();
        let cached = |core: &InterpreterCore| {
            core.heap
                .json_reuse
                .borrow()
                .single_string_frame(&text)
                .unwrap()
                .get()
                .copied()
        };
        assert_eq!(cached(&core), None);
        let mut previous = None;
        for label in [Label::Public, Label::Secret] {
            core.set_register_label(0, label.clone()).unwrap();
            let result = core
                .dispatch_builtin_hostcall("builtin:JsonParse", args, None)
                .unwrap();
            let Value::Object(id) = result else {
                panic!("expected a fresh parsed object");
            };
            assert_ne!(previous, Some(id));
            previous = Some(id);
            assert_eq!(core.pending_hostcall_result_label, Some(label));
            assert_eq!(cached(&core), Some(expected));
        }
        let records = core.hostcall_telemetry().records();
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|row| row.arguments_hash == expected));
        assert_ne!(records[0].flow_label, records[1].flow_label);
        core.seed_register(1, Value::Null).unwrap();
        assert_ne!(
            core.hostcall_arguments_hash(RegRange { start: 0, count: 2 }),
            expected
        );
        let changed = text.as_str().unwrap().replacen('λ', "β", 1);
        core.seed_register(0, Value::str(changed.clone())).unwrap();
        let wire = serde_json::to_vec(&Value::str(changed)).unwrap();
        frame.truncate(frame.len() - wire.len());
        frame.extend_from_slice(&wire);
        assert_eq!(
            core.hostcall_arguments_hash(args),
            ContentHash::compute(&frame)
        );
        assert_eq!(cached(&core), Some(expected));
        drop(text);
        let guard = core.heap.json_reuse.borrow();
        assert!(guard.0.as_ref().unwrap().text.upgrade().is_none());
    }

    #[test]
    fn plain_json_large_live_frames_require_the_same_owner_and_revalidate_changes() {
        let mut core = core();
        let payload = "rx-17:\n\"".repeat(36_000);
        let source = core
            .alloc_object_with_properties(&[("line", Value::str(payload.clone()))])
            .unwrap();
        let input = Value::Object(source);
        let render = |core: &mut InterpreterCore| {
            let Some(Value::Str(text)) = core.try_fast_json_stringify_plain(&input).unwrap() else {
                panic!("expected a live serialized record");
            };
            text
        };
        let before = core.instructions_executed;
        let text = render(&mut core);
        let work = core.instructions_executed - before;
        let expected = serde_json::json!({"line": payload}).to_string();
        assert!(expected.len() > 256 * 1024);
        assert_eq!(text.as_str(), Some(expected.as_str()));
        let witness = core
            .heap
            .json_reuse
            .borrow()
            .0
            .as_ref()
            .unwrap()
            .text
            .clone();
        let before = core.instructions_executed;
        assert!(witness.is_owner(&render(&mut core)));
        assert_eq!(core.instructions_executed - before, work);
        let args = RegRange { start: 0, count: 1 };
        let oracle = |value: &JsString| {
            let wire = serde_json::to_vec(&Value::Str(value.clone())).unwrap();
            let mut frame = b"hostcall-args/v1\n".to_vec();
            frame.extend_from_slice(&1u32.to_le_bytes());
            frame.extend_from_slice(&(wire.len() as u64).to_le_bytes());
            frame.extend_from_slice(&wire);
            ContentHash::compute(&frame)
        };
        let digest = oracle(&text);
        core.seed_register(0, Value::Str(text.clone())).unwrap();
        for _ in 0..2 {
            assert_eq!(core.hostcall_arguments_hash(args), digest);
        }
        {
            let guard = core.heap.json_reuse.borrow();
            assert_eq!(
                guard.single_string_frame(&text).unwrap().get(),
                Some(&digest)
            );
            assert!(
                guard
                    .single_string_frame(&JsString::from(expected))
                    .is_none()
            );
        }
        assert!(core.heap.clone().json_reuse.borrow().0.is_none());
        let changed = payload.replacen('7', "6", 1);
        core.set_object_property(source, "line".into(), Value::str(changed.clone()))
            .unwrap();
        let updated = render(&mut core);
        assert_eq!(
            updated,
            JsString::from(serde_json::json!({"line": changed}).to_string())
        );
        assert_eq!(updated.len(), text.len());
        assert!(!witness.is_owner(&updated));
        assert_eq!(core.hostcall_arguments_hash(args), digest);
        core.seed_register(0, Value::Str(updated.clone())).unwrap();
        drop(text);
        assert!(witness.upgrade().is_none());
        let fresh = core.hostcall_arguments_hash(args);
        assert_ne!(fresh, digest);
        assert_eq!(fresh, oracle(&updated));
        assert_accounted(&core);
    }

    fn parse_copy(core: &mut InterpreterCore, source: &JsString) -> ObjectId {
        core.seed_register(0, Value::Str(source.clone())).unwrap();
        let Value::Object(object) = core
            .json_parse_builtin(None, RegRange { start: 0, count: 1 })
            .expect("public JSON parse")
        else {
            panic!("expected an object");
        };
        object
    }

    fn plain_copy_fixture(
        core: &mut InterpreterCore,
        rows: usize,
    ) -> (ObjectId, JsString, u64, u64) {
        let row = r#"{"rate":7,"flags":["held",false],"amount":0.25}"#;
        let expected = format!("[{}]", vec![row; rows].join(","));
        let original = parse_copy(core, &JsString::from(expected.as_str()));
        let Some(Value::Str(text)) = core
            .try_fast_json_stringify_plain(&Value::Object(original))
            .unwrap()
        else {
            panic!("plain source should render");
        };
        assert_eq!(text.as_str(), Some(expected.as_str()));
        let copy = parse_copy(core, &text);
        assert_ne!(original, copy);
        {
            let reuse = core.heap.json_reuse.borrow();
            let parsed = reuse.0.as_ref().unwrap().parsed.as_ref().unwrap();
            assert_eq!(parsed.root.object, copy);
            assert!(parsed.cost.is_none());
            assert!(core.heap.live_json_render(parsed.root).is_none());
        }
        let before = core.instructions_executed;
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(copy))
                .unwrap(),
            Some(Value::Str(text.clone()))
        );
        let reuse = core.heap.json_reuse.borrow();
        let parsed = reuse.0.as_ref().unwrap().parsed.as_ref().unwrap();
        let (work, scratch) = parsed.cost.expect("measured on an untouched parsed copy");
        assert_eq!(work, core.instructions_executed - before);
        assert!(scratch >= text.len() as u64);
        (original, text, work, scratch)
    }

    fn collect_at_json_boundary(vm: &mut InterpreterCore) {
        let before = vm.gc_stats().collections;
        let previous = vm.gc_arm_top_level();
        vm.gc_enter_run_loop();
        vm.gc_safe_point();
        vm.gc_exit_run_loop();
        vm.gc_restore_safe_depth(previous);
        assert_eq!(vm.gc_stats().collections, before + 1);
        assert_accounted(vm);
    }

    #[test]
    fn plain_json_collection_retains_only_marked_trees_and_rechecks_writes() {
        let mut vm = core();
        // A dead predecessor moves physical positions during sweep.
        let garbage = vm.alloc_object_with_prototype(None).unwrap();
        let (original, text, work, scratch) = plain_copy_fixture(&mut vm, 617);
        vm.json_observe_reachable_value(&Value::Object(original))
            .unwrap();
        let copied = parse_copy(&mut vm, &text);
        let (source, parsed) = {
            let reuse = vm.heap.json_reuse.borrow();
            let saved = reuse.0.as_ref().unwrap();
            let parsed = saved.parsed.as_ref().unwrap();
            assert!(parsed.copied_layout);
            (saved.root, parsed.root)
        };
        assert_eq!(parsed.object, copied);
        vm.seed_register(0, Value::Object(original)).unwrap();
        vm.seed_register(1, Value::Object(copied)).unwrap();
        collect_at_json_boundary(&mut vm);
        assert!(vm.heap.is_reclaimed(garbage.0 as usize));
        assert_eq!(
            vm.heap.live_json_render(parsed),
            Some((text.clone(), work, scratch))
        );
        assert!(vm.heap.live_json_render(source).is_some());
        let before = vm.instructions_executed;
        let Some(Value::Str(encoded)) = vm
            .try_fast_json_stringify_plain(&Value::Object(copied))
            .unwrap()
        else {
            panic!("expected the copied tree to render");
        };
        assert_eq!(vm.instructions_executed - before, work);
        assert_eq!(encoded, text);
        let Some(Value::Object(last)) = vm.heap[copied.0 as usize].properties.get_index_value(616)
        else {
            panic!("missing last copied row");
        };
        vm.set_object_property(last, "rate".into(), Value::Int(99))
            .unwrap();
        assert!(vm.heap.live_json_render(parsed).is_none());
        let Some(Value::Str(changed)) = vm
            .try_fast_json_stringify_plain(&Value::Object(copied))
            .unwrap()
        else {
            panic!("expected a fresh render after mutation");
        };
        assert!(
            changed
                .as_str()
                .unwrap()
                .ends_with(r#"{"rate":99,"flags":["held",false],"amount":0.25}]"#)
        );
        assert_accounted(&vm);
    }

    #[test]
    fn plain_json_collection_forgets_dead_copies_without_rooting_text_or_source() {
        let mut vm = core();
        let (original, text, _, _) = plain_copy_fixture(&mut vm, 41);
        vm.json_observe_reachable_value(&Value::Object(original))
            .unwrap();
        let (root, parsed, weak) = {
            let reuse = vm.heap.json_reuse.borrow();
            let saved = reuse.0.as_ref().unwrap();
            (
                saved.root,
                saved.parsed.as_ref().unwrap().root,
                saved.text.clone(),
            )
        };
        vm.seed_register(0, Value::Object(original)).unwrap();
        collect_at_json_boundary(&mut vm);
        assert!(vm.heap.is_reclaimed(parsed.object.0 as usize));
        assert!(vm.heap.live_json_render(parsed).is_none());
        assert!(vm.heap.live_json_render(root).is_some());
        let (new, probe) =
            JsonParseProbe::measure(Some(JsonParseMode::Watched), || parse_copy(&mut vm, &text));
        let probe = probe.unwrap();
        assert_eq!((probe.no_parse, probe.copied_trees), (1, 0));
        assert_ne!(new, parsed.object);
        vm.seed_register(0, Value::Object(original)).unwrap();
        drop(text);
        assert!(weak.upgrade().is_none());
        collect_at_json_boundary(&mut vm);
        assert!(vm.heap.json_reuse.borrow().0.is_none());
        assert!(vm.heap.is_reclaimed(new.0 as usize));
        vm.seed_register(0, Value::Undefined).unwrap();
        collect_at_json_boundary(&mut vm);
        assert!(vm.heap.is_reclaimed(original.0 as usize));
    }

    #[test]
    fn plain_json_collection_declines_gaps_dead_roots_and_restored_writes() {
        for case in ["gap", "root", "write", "single"] {
            let mut vm = core();
            let child = vm
                .alloc_array_from_values(&vec![Value::Int(1); 600])
                .unwrap();
            let gap = vm.alloc_object_with_prototype(None).unwrap();
            let parent = vm.alloc_array_from_values(&[Value::Object(child)]).unwrap();
            let Some(Value::Str(text)) = vm
                .try_fast_json_stringify_plain(&Value::Object(parent))
                .unwrap()
            else {
                panic!("expected a public array");
            };
            let root = vm.heap.json_reuse.borrow().0.as_ref().unwrap().root;
            assert!(vm.heap.live_json_render(root).is_some());
            if case != "single" {
                vm.json_observe_reachable_value(&Value::Object(parent))
                    .unwrap();
                assert_eq!(vm.heap.watched_json_data(parent).unwrap().1, 2);
            }
            if case != "gap" {
                vm.seed_register(1, Value::Object(gap)).unwrap();
            }
            if case != "root" {
                vm.seed_register(0, Value::Object(parent)).unwrap();
            }
            if case == "write" {
                vm.mutate_heap(|heap| {
                    assert!(heap.overwrite_plain_dense_index(child.0 as usize, 599, Value::Int(2)));
                    assert!(heap.overwrite_plain_dense_index(child.0 as usize, 599, Value::Int(1)));
                });
            }
            collect_at_json_boundary(&mut vm);
            assert_eq!(vm.heap.is_reclaimed(parent.0 as usize), case == "root");
            assert_eq!(vm.heap.is_reclaimed(gap.0 as usize), case == "gap");
            assert!(vm.heap.json_reuse.borrow().0.is_none(), "{case}");
            assert_eq!(text.as_str().unwrap().len(), 1203);
        }
    }

    #[test]
    fn plain_json_data_watch_counts_aliases_and_observes_late_labels() {
        let mut core = core();
        let leaf = core
            .alloc_object_with_properties(&[("amount", Value::Int(17))])
            .unwrap();
        let item = core
            .alloc_array_from_values(&[Value::Object(leaf), Value::Object(leaf)])
            .unwrap();
        let rows = core
            .alloc_array_from_values(&vec![Value::Object(item); 80])
            .unwrap();
        let input = Value::Object(rows);
        core.seed_register(0, input.clone()).unwrap();
        let original = stringify(&mut core).unwrap();
        let row = r#"[{"amount":17},{"amount":17}]"#;
        assert_eq!(
            original,
            Value::str(format!("[{}]", vec![row; 80].join(",")))
        );
        assert_eq!(core.heap.watched_json_data(rows).unwrap().1, 0);
        // The root has 80 edges. Its one distinct child has two more.
        // The renderer, unlike this walk, emits that child 80 times.
        for _ in 0..3 {
            let start = core.instructions_executed;
            core.json_observe_reachable_value(&input).unwrap();
            assert_eq!(core.instructions_executed - start, 83);
            assert_eq!(core.heap.watched_json_data(rows).unwrap().1, 83);
        }
        assert_eq!(core.heap.clone().watched_json_data(rows), None);
        core.join_direct_object_mutation_label(leaf, &Label::Secret)
            .unwrap();
        // A sidecar label need not borrow a mutable slot. The live guard
        // must reject an otherwise intact interval.
        assert_eq!(core.heap.watched_json_data(rows).unwrap().1, 83);
        assert_eq!(stringify(&mut core).unwrap(), original);
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_data_watch_does_not_cover_named_array_edges_outside_render() {
        let mut core = core();
        let array = core
            .alloc_array_from_values(&vec![Value::Bool(true); 260])
            .unwrap();
        let outside = core
            .alloc_object_with_properties(&[("id", Value::Int(9))])
            .unwrap();
        core.set_object_property(array, "owner".into(), Value::Object(outside))
            .unwrap();
        // The named write invalidates dense length. A normal length
        // assignment restores it without dropping the named property.
        core.set_object_property(array, "length".into(), Value::Int(260))
            .unwrap();
        let value = Value::Object(array);
        core.seed_register(0, value.clone()).unwrap();
        let encoded = stringify(&mut core).unwrap();
        assert_eq!(
            encoded,
            Value::str(format!("[{}]", vec!["true"; 260].join(",")))
        );
        for _ in 0..2 {
            let start = core.instructions_executed;
            core.json_observe_reachable_value(&value).unwrap();
            assert_eq!(core.instructions_executed - start, 2);
            let (slots, learned) = core.heap.watched_json_data(array).unwrap();
            assert!(!slots.contains(&(outside.0 as usize)));
            assert_eq!(learned, 0);
        }
        core.set_own_runtime_property_label(
            outside,
            &RuntimePropertyKey::String(JsString::from("id")),
            &Label::Secret,
        )
        .unwrap();
        assert_eq!(stringify(&mut core).unwrap(), encoded);
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_data_watch_transfers_only_clean_trees_and_rechecks_writes() {
        let mut core = core();
        let (_, text, _, _) = plain_copy_fixture(&mut core, 617);
        let first = parse_copy(&mut core, &text);
        assert_eq!(core.heap.watched_json_data(first).unwrap().1, 0);
        core.console_observe_reachable_value(&Value::Object(first))
            .unwrap();
        assert_eq!(core.heap.watched_json_data(first).unwrap().1, 0);
        core.json_observe_reachable_value(&Value::Object(first))
            .unwrap();
        let visits = 1 + 2 * 617;
        assert_eq!(core.heap.watched_json_data(first).unwrap().1, visits);
        let second = parse_copy(&mut core, &text);
        assert_eq!(core.heap.watched_json_data(first), None);
        assert_eq!(core.heap.watched_json_data(second).unwrap().1, visits);
        let before = core.instructions_executed;
        core.json_observe_reachable_value(&Value::Object(second))
            .unwrap();
        assert_eq!(core.instructions_executed - before, visits);
        let last = core.heap[second.0 as usize]
            .properties
            .get_index_value(616)
            .unwrap();
        core.set_object_property(second, "616".into(), Value::Null)
            .unwrap();
        core.set_object_property(second, "616".into(), last.clone())
            .unwrap();
        assert_eq!(core.heap.watched_json_data(second), None);
        let Value::Object(row) = last else {
            panic!("expected a row");
        };
        core.set_own_runtime_property_label(
            row,
            &RuntimePropertyKey::String(JsString::from("rate")),
            &Label::Secret,
        )
        .unwrap();
        core.json_observe_reachable_value(&Value::Object(second))
            .unwrap();
        assert_eq!(
            core.active_inline_callback_context_label,
            Some(Label::Secret)
        );
        core.mutate_heap(|heap| heap.sweep(|_| true, |_, _| {}));
        assert!(core.heap.json_reuse.borrow().0.is_none());
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_data_watch_preserves_work_cancellation_and_memory_cuts() {
        use crate::baseline_interpreter::json_parse::CANCEL_BEFORE_JSON_WORK;

        let mut core = core();
        let (original, _text, _, _) = plain_copy_fixture(&mut core, 33);
        let input = Value::Object(original);
        let saved_budget = core.config.instruction_budget;
        let start = core.instructions_executed;
        core.config.instruction_budget = start + 53;
        assert!(matches!(
            core.json_observe_reachable_value(&input),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        assert_eq!(core.heap.watched_json_data(original).unwrap().1, 0);
        core.config.instruction_budget = saved_budget;
        core.json_observe_reachable_value(&input).unwrap();
        assert_eq!(core.heap.watched_json_data(original).unwrap().1, 67);
        for cut in 0..67 {
            let start = core.instructions_executed;
            core.config.instruction_budget = start + cut;
            assert!(matches!(
                core.json_observe_reachable_value(&input),
                Err(InterpreterError::BudgetExhausted { executed, budget })
                    if executed == start + cut && budget == executed
            ));
            core.config.instruction_budget = saved_budget;
            let start = core.instructions_executed;
            core.config.cancellation_token = Some(CancellationToken::new());
            CANCEL_BEFORE_JSON_WORK.set(Some(start + cut));
            let outcome = core.json_observe_reachable_value(&input);
            CANCEL_BEFORE_JSON_WORK.set(None);
            core.config.cancellation_token = None;
            assert_eq!(outcome, Err(InterpreterError::Cancelled));
            assert_eq!(core.instructions_executed - start, cut);
            assert_accounted(&core);
        }
        // Compare both sides of the frontier growth and bitmap migration
        // with ordinary traversal under an existing caller reservation.
        let base = core.estimated_memory_bytes();
        core.json_reserve_temporary(149).unwrap();
        let run = |core: &mut InterpreterCore| {
            let mut rows = Vec::new();
            for room in [
                0, 3, 4, 67, 68, 127, 128, 319, 320, 511, 4095, 4351, 4352, 4360, 4608, 10_000,
            ] {
                core.config.max_total_memory_bytes = base + 149 + room;
                let start = core.instructions_executed;
                let result = core.json_observe_reachable_value(&input);
                assert_eq!(core.json_parse_temporary_bytes, 149);
                rows.push((result, core.instructions_executed - start));
            }
            rows
        };
        let warm = run(&mut core);
        *core.heap.json_reuse.borrow_mut() = PlainJsonReuse::default();
        assert_eq!(run(&mut core), warm);
        assert!(matches!(
            warm[0].0,
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(warm.last().unwrap(), &(Ok(()), 67));
        core.json_release_temporary(149);
        assert_accounted(&core);
    }

    fn assert_copy_outcomes(probe: &JsonParseProbe) {
        assert_eq!(
            probe.watch_hits,
            probe.copied_trees
                + probe.interrupted_copies
                + probe.scratch_misses
                + probe.profile_misses
                + probe.state_misses
                + probe.instruction_misses
                + probe.allocation_misses
                + probe.slot_misses
                + probe.shape_misses
                + probe.field_misses,
            "{probe:?}"
        );
    }

    #[test]
    fn json_probe_records_only_the_first_decline_and_preserves_the_eager_trap() {
        let run = |mode, limit_work| {
            let mut vm = core();
            let (_, text, _, _) = plain_copy_fixture(&mut vm, 31);
            vm.seed_register(0, Value::Str(text)).unwrap();
            let before = (vm.heap.len(), vm.estimated_memory_bytes());
            // The 63-container copy cannot fit. With only enough work for
            // ToString, the instruction guard precedes that allocation guard.
            vm.config.max_heap_objects = vm.heap_object_count_u32() + 62;
            if limit_work {
                vm.config.instruction_budget = vm.instructions_executed + 1;
            }
            let (result, stats) = JsonParseProbe::measure(Some(mode), || {
                vm.json_parse_builtin(None, RegRange { start: 0, count: 1 })
            });
            let probe = stats.expect("enabled");
            assert_copy_outcomes(&probe);
            assert_eq!(probe.watch_hits, u64::from(mode == JsonParseMode::Watched));
            assert_eq!(
                probe.instruction_misses,
                if limit_work { probe.watch_hits } else { 0 }
            );
            assert_eq!(
                probe.allocation_misses,
                if limit_work { 0 } else { probe.watch_hits }
            );
            let encoded = serde_json::to_value(probe).unwrap();
            assert_eq!(
                encoded.get("instruction_misses").is_some(),
                probe.instruction_misses != 0
            );
            assert_eq!(
                serde_json::from_value::<JsonParseProbe>(encoded).unwrap(),
                probe
            );
            assert_eq!((vm.heap.len(), vm.estimated_memory_bytes()), before);
            assert_accounted(&vm);
            (
                result.expect_err("the reader must enforce the same limit"),
                vm.instructions_executed,
            )
        };
        for limit_work in [true, false] {
            let watched = run(JsonParseMode::Watched, limit_work);
            assert_eq!(watched, run(JsonParseMode::Eager, limit_work));
            if limit_work {
                assert!(matches!(
                    watched.0,
                    InterpreterError::BudgetExhausted { .. }
                ));
            } else {
                assert!(matches!(
                    watched.0,
                    InterpreterError::MemoryBudgetExceeded { .. }
                ));
            }
        }
    }

    #[test]
    fn json_probe_distinguishes_copy_from_lookup_and_restores_nested_scopes() {
        use crate::baseline_interpreter::json_parse::COPIED_JSON_TREES;

        let run = |mode| {
            let mut vm = core();
            let (_, text, _, _) = plain_copy_fixture(&mut vm, 31);
            let first = vm.heap.len();
            let base = vm.estimated_memory_bytes();
            let start = vm.instructions_executed;
            COPIED_JSON_TREES.set(0);
            let (id, probe) = JsonParseProbe::measure(Some(mode), || parse_copy(&mut vm, &text));
            let actual_copies = COPIED_JSON_TREES.get() as u64;
            let probe = probe.expect("enabled");
            assert_copy_outcomes(&probe);
            let delta = (
                vm.heap.len() - first,
                vm.estimated_memory_bytes() - base,
                vm.instructions_executed - start,
            );
            assert_eq!(id.0 as usize, first);
            assert_eq!(delta.0, 63);
            assert_eq!(
                (probe.calls, probe.container_attempts, probe.registrations),
                (1, 1, 1)
            );
            assert_eq!(probe.copied_trees, actual_copies);
            if mode == JsonParseMode::Watched {
                assert_eq!((actual_copies, probe.watch_hits), (1, 1));
                assert_eq!(probe.copied_containers, 63);
                assert_eq!(probe.copied_heap_bytes, delta.1);
                // The builtin's ToString charge precedes the measured parse.
                assert_eq!(probe.copied_work + 1, delta.2);
            } else {
                assert_eq!(
                    (actual_copies, probe.watch_hits, probe.copied_work),
                    (0, 0, 0)
                );
            }
            assert_accounted(&vm);
            delta
        };
        let ((), outer) = JsonParseProbe::measure(Some(JsonParseMode::Watched), || {
            assert_eq!(run(JsonParseMode::Watched), run(JsonParseMode::Eager));
            let mut vm = core();
            let (_, text, _, _) = plain_copy_fixture(&mut vm, 31);
            let (_, inner) = JsonParseProbe::measure(None, || parse_copy(&mut vm, &text));
            assert!(inner.is_none());
            parse_copy(&mut vm, &text);
        });
        assert_eq!(outer.expect("outer scope").copied_trees, 1);
    }

    #[test]
    fn json_probe_checks_live_owner_mutation_and_scratch_before_copy_credit() {
        let mut vm = core();
        let (_, text, _, _) = plain_copy_fixture(&mut vm, 31);
        let fresh = JsString::from(text.as_str().expect("ASCII"));
        let (_, stats) = JsonParseProbe::measure(Some(JsonParseMode::Watched), || {
            parse_copy(&mut vm, &fresh);
        });
        let miss = stats.expect("probe");
        assert_eq!((miss.owner_misses, miss.copied_trees), (1, 0));
        let original = parse_copy(&mut vm, &text);
        let Some(Value::Object(child)) = vm.heap[original.0 as usize].properties.get_index_value(0)
        else {
            panic!("missing first row");
        };
        vm.set_object_property(child, "rate".into(), Value::Int(17))
            .unwrap();
        let (restored, stats) =
            JsonParseProbe::measure(Some(JsonParseMode::Watched), || parse_copy(&mut vm, &text));
        let miss = stats.expect("probe");
        assert_eq!((miss.invalidated, miss.copied_trees), (1, 0));
        assert_ne!(original, restored);

        // The text and all new containers fit. The extra reservation does
        // not, so a valid lookup must yield to the ordinary reader.
        let limited = |mode| {
            let mut vm = core();
            let (_, text, _, _) = plain_copy_fixture(&mut vm, 31);
            let base = vm.estimated_memory_bytes();
            parse_copy(&mut vm, &text);
            let bytes = vm.estimated_memory_bytes() - base;
            vm.config.max_total_memory_bytes = vm.estimated_memory_bytes() + bytes + 8192;
            vm.seed_register(0, Value::Str(text)).unwrap();
            let (result, stats) = JsonParseProbe::measure(Some(mode), || {
                vm.json_parse_builtin(None, RegRange { start: 0, count: 1 })
            });
            assert_accounted(&vm);
            (
                (
                    result,
                    vm.instructions_executed,
                    vm.estimated_memory_bytes(),
                    vm.heap.len(),
                ),
                stats.expect("probe"),
            )
        };
        let (actual, miss) = limited(JsonParseMode::Watched);
        assert_copy_outcomes(&miss);
        assert_eq!(
            (miss.watch_hits, miss.scratch_misses, miss.copied_trees),
            (1, 1, 0)
        );
        assert_eq!(actual, limited(JsonParseMode::Eager).0);
    }

    #[test]
    fn plain_json_parse_copy_rebases_every_edge_and_keeps_each_result_independent() {
        use crate::baseline_interpreter::json_parse::COPIED_JSON_TREES;

        // Cover inline and spilled edges in both dense and named storage.
        // Keep integer and double arrays, overflow strings and empty leaves.
        let row = r#"{"account":"tenant-109","flags":[{"v":4},true],"price":[1.25,2],"ids":[2,3],"path":[null,[],{},"a long string"],"note":"allocated"}"#;
        let expected = format!("[{}]", vec![row; 279].join(","));
        let mut vm = core();
        let original = parse_copy(&mut vm, &JsString::from(expected.as_str()));
        let Some(Value::Str(text)) = vm
            .try_fast_json_stringify_plain(&Value::Object(original))
            .unwrap()
        else {
            panic!("expected plain data");
        };
        assert_eq!(text.as_str(), Some(expected.as_str()));
        let first = parse_copy(&mut vm, &text);
        let count = vm.heap.len() - first.0 as usize;
        assert!(count > HEAP_CHUNK_SLOTS);
        let before = (
            vm.instructions_executed,
            vm.estimated_memory_bytes(),
            vm.seed_epoch,
        );
        COPIED_JSON_TREES.set(0);
        let second = parse_copy(&mut vm, &text);
        assert_eq!(COPIED_JSON_TREES.get(), 1);
        assert_eq!(second.0 - first.0, count as u32);
        let after = (
            vm.instructions_executed,
            vm.estimated_memory_bytes(),
            vm.seed_epoch,
        );
        // A distinct source allocation forces a fresh parse of the same bytes.
        let third = parse_copy(&mut vm, &JsString::from(expected.as_str()));
        assert_eq!(COPIED_JSON_TREES.get(), 1);
        assert_eq!(third.0 - second.0, count as u32);
        assert_eq!(vm.heap.len() - third.0 as usize, count);
        assert_eq!(after.0 - before.0, vm.instructions_executed - after.0);
        assert_eq!(after.1 - before.1, vm.estimated_memory_bytes() - after.1);
        assert_eq!(after.2 - before.2, vm.seed_epoch - after.2);
        let field = |vm: &InterpreterCore, root: ObjectId| {
            let id = |v| match v {
                Some(Value::Object(id)) => id,
                _ => panic!("missing edge"),
            };
            let child = id(vm.heap[root.0 as usize].properties.get_index_value(278));
            let flags = id(vm.heap[child.0 as usize].properties.get_value("flags"));
            id(vm.heap[flags.0 as usize].properties.get_index_value(0))
        };
        assert_ne!(field(&vm, second), field(&vm, first));
        vm.set_object_property(field(&vm, second), "v".to_string(), Value::Int(93))
            .unwrap();
        for root in [original, first, second, third] {
            let value = vm.heap[field(&vm, root).0 as usize]
                .properties
                .get_value("v");
            assert_eq!(value, Some(Value::Int(if root == second { 93 } else { 4 })));
        }
        // Render without any remembered spelling to exercise every edge.
        *vm.heap.json_reuse.borrow_mut() = PlainJsonReuse::default();
        let mut changed = expected.clone();
        let start = changed.rfind("\"v\":4").unwrap() + 4;
        changed.replace_range(start..start + 1, "93");
        assert_eq!(
            vm.try_fast_json_stringify_plain(&Value::Object(second))
                .unwrap(),
            Some(Value::str(changed))
        );
        assert_accounted(&vm);
    }

    #[test]
    fn plain_json_parse_copy_declines_stale_proofs_and_labeled_inputs() {
        use crate::baseline_interpreter::json_parse::COPIED_JSON_TREES;

        for case in [
            "mutation", "profile", "sweep", "shape", "limits", "label", "alias",
        ] {
            let mut vm = core();
            let (_, text, _, _) = plain_copy_fixture(&mut vm, 31);
            let parsed = {
                let reuse = vm.heap.json_reuse.borrow();
                let saved = reuse.0.as_ref().unwrap();
                saved.parsed.as_ref().unwrap().root.object
            };
            match case {
                "mutation" => {
                    let Some(Value::Object(row)) =
                        vm.heap[parsed.0 as usize].properties.get_index_value(30)
                    else {
                        panic!("missing last row");
                    };
                    vm.set_object_property(row, "rate".into(), Value::Int(999))
                        .unwrap();
                }
                "profile" => {
                    vm.profiling_data = Some(crate::profiling::Profiler::new(Default::default()))
                }
                "sweep" => vm.mutate_heap(|heap| heap.sweep(|_| true, |_, _| {})),
                "shape" => vm.shape_table.clear(),
                "limits" => vm.config.max_string_size = text.len(),
                "label" => vm.set_register_label(0, Label::Secret).unwrap(),
                "alias" => vm
                    .join_direct_object_mutation_label(parsed, &Label::Secret)
                    .unwrap(),
                _ => unreachable!(),
            }
            COPIED_JSON_TREES.set(0);
            let (later, stats) = JsonParseProbe::measure(Some(JsonParseMode::Watched), || {
                parse_copy(&mut vm, &text)
            });
            let probe = stats.expect("probe");
            assert_eq!(probe.calls, 1);
            assert_eq!(probe.copied_trees, 0);
            assert_copy_outcomes(&probe);
            assert_eq!(
                probe.container_attempts,
                probe.no_render
                    + probe.no_parse
                    + probe.config_misses
                    + probe.owner_misses
                    + probe.invalidated
                    + probe.watch_hits,
                "{case}"
            );
            match case {
                "mutation" => assert_eq!(probe.invalidated, 1),
                "limits" => assert_eq!(probe.config_misses, 1),
                "label" => assert_eq!(probe.container_attempts, 0),
                "profile" => assert_eq!((probe.watch_hits, probe.profile_misses), (1, 1)),
                "shape" => assert_eq!((probe.watch_hits, probe.shape_misses), (1, 1)),
                "alias" => assert_eq!((probe.watch_hits, probe.state_misses), (1, 1)),
                _ => {}
            }
            assert_ne!(parsed, later);
            assert_eq!(COPIED_JSON_TREES.get(), 0, "{case}");
            let Some(Value::Object(row)) = vm.heap[later.0 as usize].properties.get_index_value(30)
            else {
                panic!("missing new row");
            };
            assert_eq!(
                vm.heap[row.0 as usize].properties.get_value("rate"),
                Some(Value::Int(7)),
                "{case}"
            );
            if case == "label" {
                assert_eq!(vm.pending_hostcall_result_label, Some(Label::Secret));
            }
            assert_accounted(&vm);
        }
    }

    #[test]
    fn plain_json_parse_copy_keeps_all_polls_and_tight_budget_failures() {
        use crate::baseline_interpreter::json_parse::{CANCEL_BEFORE_JSON_WORK, COPIED_JSON_TREES};

        let run = |poll: Option<u64>, work: u64, memory: u64, objects: u32, watched: bool| {
            let mut vm = core();
            let (_, text, _, _) = plain_copy_fixture(&mut vm, 23);
            vm.seed_register(0, Value::Str(text)).unwrap();
            if !watched {
                *vm.heap.json_reuse.borrow_mut() = PlainJsonReuse::default();
            }
            let start = vm.instructions_executed;
            let size = vm.estimated_memory_bytes();
            let len = vm.heap.len();
            vm.config.instruction_budget = start.saturating_add(work);
            vm.config.max_total_memory_bytes = size.saturating_add(memory);
            vm.config.max_heap_objects = vm.heap_object_count_u32().saturating_add(objects);
            vm.config.cancellation_token = Some(CancellationToken::new());
            CANCEL_BEFORE_JSON_WORK.set(poll.map(|offset| start + offset));
            COPIED_JSON_TREES.set(0);
            let (result, probe) = JsonParseProbe::measure(Some(JsonParseMode::Watched), || {
                vm.json_parse_builtin(None, RegRange { start: 0, count: 1 })
            });
            CANCEL_BEFORE_JSON_WORK.set(None);
            let hits = COPIED_JSON_TREES.get();
            let probe = probe.expect("copy diagnostics");
            assert_copy_outcomes(&probe);
            assert_eq!(probe.copied_trees, hits as u64);
            assert_eq!(probe.copied_work, probe.polled_work);
            if probe.interrupted_copies != 0 {
                assert_eq!(probe.interrupted_copies, 1);
                assert_eq!(probe.watch_hits, 1);
                assert_eq!(probe.copied_trees, 0);
                assert!(matches!(result, Err(InterpreterError::Cancelled)));
                assert_eq!(probe.interrupted_work + 1, vm.instructions_executed - start);
            }
            assert_accounted(&vm);
            if result.is_err() {
                assert_eq!(vm.heap.len(), len);
                assert_eq!(vm.estimated_memory_bytes(), size);
            }
            (
                (
                    result,
                    vm.instructions_executed - start,
                    vm.estimated_memory_bytes() - size,
                    vm.heap.len() - len,
                ),
                hits,
            )
        };
        let ordinary = run(None, u64::MAX, u64::MAX, u32::MAX, false);
        assert!(ordinary.0.0.is_ok());
        let (_, total, bytes, count) = ordinary.0;
        assert_eq!(count, 47);
        let copied = run(Some(total), total, u64::MAX, count as u32, true);
        assert_eq!(copied.0, ordinary.0);
        assert_eq!(copied.1, 1);
        for cut in 0..total {
            let ((result, paid, _, _), hits) = run(Some(cut), total, u64::MAX, u32::MAX, true);
            assert_eq!(result, Err(InterpreterError::Cancelled), "cancel at {cut}");
            assert_eq!((paid, hits), (cut, 0));
            let limited = run(None, cut, u64::MAX, u32::MAX, true);
            assert_eq!(limited, run(None, cut, u64::MAX, u32::MAX, false));
            assert!(matches!(
                limited.0.0,
                Err(InterpreterError::BudgetExhausted { .. })
            ));
        }
        for (limit, objects) in [
            (0, 47),
            (bytes - 1, 47),
            (bytes, 47),
            (bytes + 8192, 47),
            (u64::MAX, 46),
        ] {
            let actual = run(None, total, limit, objects, true);
            assert_eq!(actual, run(None, total, limit, objects, false));
            assert_eq!(actual.1, 0);
        }
    }

    #[test]
    fn plain_json_fresh_parse_watches_all_new_slots_across_chunks() {
        let mut core = core();
        let (original, wire, work, scratch) = plain_copy_fixture(&mut core, 617);
        let copy = parse_copy(&mut core, &wire);
        let root = {
            let reuse = core.heap.json_reuse.borrow();
            reuse.0.as_ref().unwrap().parsed.as_ref().unwrap().root
        };
        assert_eq!(root.object, copy);
        assert_eq!(
            core.heap.live_json_render(root),
            Some((wire.clone(), work, scratch))
        );
        let before = core.instructions_executed;
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(copy))
                .unwrap(),
            Some(Value::Str(wire.clone()))
        );
        assert_eq!(core.instructions_executed - before, work);
        let Some(Value::Object(last)) = core.heap[copy.0 as usize].properties.get_index_value(616)
        else {
            panic!("last row missing");
        };
        core.mutate_heap(|heap| {
            assert!(heap.overwrite_plain_ordinary_slot(last.0 as usize, 0, &Value::Int(8)));
        });
        assert!(core.heap.live_json_render(root).is_none());
        let mut expected = wire.as_str().unwrap().to_string();
        let last_amount = expected.rfind("\"rate\":7").unwrap() + 7;
        expected.replace_range(last_amount..last_amount + 1, "8");
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(copy))
                .unwrap(),
            Some(Value::str(expected))
        );
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(original))
                .unwrap(),
            Some(Value::Str(wire))
        );
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_fresh_parse_handles_shared_chunks_labels_and_live_prototypes() {
        let mut core = core();
        let (original, wire, _, _) = plain_copy_fixture(&mut core, 27);
        let copy = parse_copy(&mut core, &wire);
        assert_eq!(
            copy.0 as usize / HEAP_CHUNK_SLOTS,
            original.0 as usize / HEAP_CHUNK_SLOTS
        );
        let root = core.heap.json_reuse.borrow().0.as_ref().unwrap().root;
        assert!(core.heap.live_json_render(root).is_some());
        core.mutate_heap(|heap| {
            assert!(heap.overwrite_plain_dense_index(original.0 as usize, 0, Value::Null));
        });
        assert!(core.heap.live_json_render(root).is_none());
        let next = parse_copy(&mut core, &wire);
        assert_ne!(copy, next);
        assert!(core.heap.live_json_render(root).is_none());
        let expected = wire.as_str().unwrap().replacen(
            r#"{"rate":7,"flags":["held",false],"amount":0.25}"#,
            "null",
            1,
        );
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(original))
                .unwrap(),
            Some(Value::str(expected))
        );

        let (_, text, _, _) = plain_copy_fixture(&mut core, 31);
        let fresh = parse_copy(&mut core, &text);
        let input = Value::Object(fresh);
        core.seed_register(0, input.clone()).unwrap();
        core.set_register_label(0, Label::Secret).unwrap();
        assert_eq!(stringify(&mut core).unwrap(), Value::Str(text.clone()));
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        core.set_register_label(0, Label::Public).unwrap();
        core.clear_pending_hostcall_result_label();
        let proto = core.ensure_builtin_prototype("Object").unwrap();
        core.set_object_property(proto, "toJSON".into(), Value::Undefined)
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        core.mutate_heap(|heap| heap.sweep(|_| true, |_, _| {}));
        assert!(core.heap.json_reuse.borrow().0.is_none());
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_fresh_parse_requires_the_same_live_source_and_untouched_first_copy() {
        let mut core = core();
        let raw = format!("[{}]", vec!["7"; 600].join(","));
        let original = parse_copy(&mut core, &JsString::from(raw.as_str()));
        let Some(Value::Str(text)) = core
            .try_fast_json_stringify_plain(&Value::Object(original))
            .unwrap()
        else {
            panic!("expected plain array text");
        };
        let detached = parse_copy(&mut core, &JsString::from(raw.as_str()));
        assert_ne!(detached, original);
        {
            let reuse = core.heap.json_reuse.borrow();
            assert!(reuse.0.as_ref().unwrap().parsed.is_none());
        }
        let changed = parse_copy(&mut core, &text);
        core.mutate_heap(|heap| {
            assert!(heap.overwrite_plain_dense_index(changed.0 as usize, 2, Value::Int(3)));
            assert!(heap.overwrite_plain_dense_index(changed.0 as usize, 2, Value::Int(7)));
        });
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(changed))
                .unwrap(),
            Some(Value::Str(text.clone()))
        );
        {
            let reuse = core.heap.json_reuse.borrow();
            let copy = reuse.0.as_ref().unwrap().parsed.as_ref().unwrap();
            assert_eq!(copy.root.object, changed);
            assert!(copy.cost.is_none());
        }
        let fresh = parse_copy(&mut core, &text);
        let weak = {
            let reuse = core.heap.json_reuse.borrow();
            reuse.0.as_ref().unwrap().text.clone()
        };
        core.seed_register(0, Value::Object(fresh)).unwrap();
        drop(text);
        assert!(weak.upgrade().is_none());
        assert_eq!(stringify(&mut core).unwrap(), Value::str(raw));
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_fresh_parse_preserves_every_work_cut_and_temporary_admission() {
        use crate::baseline_interpreter::json_parse::CANCEL_BEFORE_JSON_WORK;

        let mut core = core();
        let (_, text, work, scratch) = plain_copy_fixture(&mut core, 25);
        let value = Value::Object(parse_copy(&mut core, &text));
        let saved_limit = core.config.instruction_budget;
        for cut in 0..work {
            let before = core.instructions_executed;
            core.config.instruction_budget = before + cut;
            assert!(matches!(
                core.try_fast_json_stringify_plain(&value),
                Err(InterpreterError::BudgetExhausted { executed, budget })
                    if executed == before + cut && budget == executed
            ));
            core.config.instruction_budget = saved_limit;
            let before = core.instructions_executed;
            core.config.cancellation_token = Some(CancellationToken::new());
            CANCEL_BEFORE_JSON_WORK.set(Some(before + cut));
            let result = core.try_fast_json_stringify_plain(&value);
            CANCEL_BEFORE_JSON_WORK.set(None);
            core.config.cancellation_token = None;
            assert_eq!(result, Err(InterpreterError::Cancelled));
            assert_eq!(core.instructions_executed, before + cut);
            assert_accounted(&core);
        }
        let limit = core.estimated_memory_bytes() + scratch + text.len() as u64;
        core.config.max_total_memory_bytes = limit;
        assert_eq!(
            core.try_fast_json_stringify_plain(&value).unwrap(),
            Some(Value::Str(text.clone()))
        );
        core.config.max_total_memory_bytes = limit - 1;
        let before = core.instructions_executed;
        assert_eq!(core.try_fast_json_stringify_plain(&value).unwrap(), None);
        let spent = core.instructions_executed - before;
        *core.heap.json_reuse.borrow_mut() = PlainJsonReuse::default();
        let before = core.instructions_executed;
        assert_eq!(core.try_fast_json_stringify_plain(&value).unwrap(), None);
        assert_eq!(core.instructions_executed - before, spent);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_rebinds_equal_text_to_the_older_graph_after_collection() {
        let mut core = core();
        let values = vec![Value::Int(7); 600];
        let original = core.alloc_array_from_values(&values).unwrap();
        let copy = core.alloc_array_from_values(&values).unwrap();
        let render = |core: &mut InterpreterCore, id| {
            let before = core.instructions_executed;
            let Some(Value::Str(text)) = core
                .try_fast_json_stringify_plain(&Value::Object(id))
                .unwrap()
            else {
                panic!("expected plain array text");
            };
            (text, core.instructions_executed - before)
        };
        let (initial, work) = render(&mut core, original);
        assert_eq!(initial, JsString::from(format!("[{}7]", "7,".repeat(599))));
        core.mutate_heap(|heap| heap.sweep(|_| true, |_, _| {}));
        let (after_gc, _) = render(&mut core, copy);
        let (returned, _) = render(&mut core, original);
        let proof = core.heap.json_reuse.borrow().0.as_ref().unwrap().root;
        assert_eq!(proof.object, original);
        assert!(core.heap.live_json_render(proof).is_some());
        assert!(std::ptr::eq(
            returned.as_str().unwrap(),
            after_gc.as_str().unwrap()
        ));
        let (reused, paid) = render(&mut core, original);
        assert_eq!(paid, work);
        assert!(std::ptr::eq(
            returned.as_str().unwrap(),
            reused.as_str().unwrap()
        ));
        // A newly selected limit changes the proof even if the bytes fit.
        core.config.max_string_size = initial.len() + 1;
        let (refreshed, _) = render(&mut core, original);
        let updated = core.heap.json_reuse.borrow().0.as_ref().unwrap().root;
        assert_eq!(updated.max_string_size, initial.len() + 1);
        assert!(core.heap.live_json_render(updated).is_some());
        let (within_limit, _) = render(&mut core, original);
        assert!(std::ptr::eq(
            refreshed.as_str().unwrap(),
            within_limit.as_str().unwrap()
        ));
        core.set_object_property(original, "599".into(), Value::Int(8))
            .unwrap();
        assert_eq!(
            render(&mut core, original).0,
            JsString::from(format!("[{}8]", "7,".repeat(599)))
        );
        assert_eq!(render(&mut core, copy).0, initial);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_reuses_only_live_unchanged_graphs_across_chunk_boundaries() {
        let mut core = core();
        let leaf = core
            .alloc_object_with_properties(&[("n", Value::Int(7))])
            .unwrap();
        for _ in 0..HEAP_CHUNK_SLOTS {
            core.alloc_object_with_prototype(None).unwrap();
        }
        let values = vec![Value::Object(leaf); 160];
        let array = core.alloc_array_from_values(&values).unwrap();
        let input = Value::Object(array);
        let before = core.instructions_executed;
        let Some(Value::Str(first)) = core.try_fast_json_stringify_plain(&input).unwrap() else {
            panic!("expected a plain array of records");
        };
        let work = core.instructions_executed - before;
        let oracle = |n| format!("[{}]", vec![format!(r#"{{"n":{n}}}"#); 160].join(","));
        assert_eq!(first.as_str(), Some(oracle(7).as_str()));
        // Adding and then filling new objects leaves the watched range intact.
        let extra = core
            .alloc_object_with_properties(&[("other", Value::Int(1))])
            .unwrap();
        core.set_object_property(extra, "other".into(), Value::Int(2))
            .unwrap();
        let before = core.instructions_executed;
        let Some(Value::Str(second)) = core.try_fast_json_stringify_plain(&input).unwrap() else {
            panic!("expected the same array of records");
        };
        assert!(std::ptr::eq(
            first.as_str().unwrap(),
            second.as_str().unwrap()
        ));
        assert_eq!(core.instructions_executed - before, work);
        let saved = {
            let guard = core.heap.json_reuse.borrow();
            guard.0.as_ref().unwrap().text.clone()
        };
        let clone = core.heap.clone();
        assert!(clone.json_reuse.borrow().0.is_none());
        assert_eq!(clone, *core.heap);
        assert_eq!(
            serde_json::to_vec(&clone).unwrap(),
            serde_json::to_vec(&*core.heap).unwrap()
        );
        // Low-level shape writes do not touch the object shape, its label,
        // or its measured bytes. The cached text must still be invalidated.
        core.mutate_heap(|heap| {
            assert!(heap.overwrite_plain_ordinary_slot(leaf.0 as usize, 0, &Value::Int(8)));
        });
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(Value::str(oracle(8)))
        );
        drop(first);
        drop(second);
        assert!(saved.upgrade().is_none());
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_revalidates_dense_overwrites_cycles_side_tables_and_rollbacks() {
        let mut core = core();
        let id = core
            .alloc_array_from_values(&vec![Value::Int(7); 600])
            .unwrap();
        let input = Value::Object(id);
        let first = core.try_fast_json_stringify_plain(&input).unwrap().unwrap();
        let prefix = format!("[{}", "7,".repeat(599));
        assert_eq!(first, Value::str(format!("{prefix}7]")));
        assert!(core.heap.json_reuse.borrow().0.is_some());
        core.object_mutation_labels.insert(id, Label::Secret);
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        core.object_mutation_labels.remove(&id);
        core.mutate_heap(|heap| {
            assert!(heap.overwrite_plain_dense_index(id.0 as usize, 599, Value::Int(8)));
        });
        let next = core.try_fast_json_stringify_plain(&input).unwrap().unwrap();
        assert_eq!(next, Value::str(format!("{prefix}8]")));
        core.set_object_property(id, "599".into(), input.clone())
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        core.set_object_property(id, "599".into(), Value::Int(8))
            .unwrap();
        let restored = core.try_fast_json_stringify_plain(&input).unwrap().unwrap();
        assert_eq!(restored, next);
        core.mutate_heap(|heap| heap.sweep(|_| true, |_, _| {}));
        assert!(core.heap.json_reuse.borrow().0.is_none());
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(next.clone())
        );
        assert!(core.heap.json_reuse.borrow().0.is_some());
        core.mutate_heap(|heap| {
            let last = heap.pop().unwrap();
            heap.push(last);
        });
        assert!(core.heap.json_reuse.borrow().0.is_none());
        core.json_observe_label(Label::Secret).unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_reuse_has_no_strong_owner_and_never_skips_provenance_or_prototypes() {
        let mut core = core();
        let proto = core.ensure_builtin_prototype("Object").unwrap();
        let text = "λ".repeat(650);
        let field = [("note", Value::str(text.clone()))];
        let id = core.alloc_object_with_properties(&field).unwrap();
        let input = Value::Object(id);
        core.seed_register(0, input.clone()).unwrap();
        let Value::Str(original) = stringify(&mut core).unwrap() else {
            panic!("expected serialized object");
        };
        let expected = format!(r#"{{"note":"{text}"}}"#);
        assert_eq!(original.as_str(), Some(expected.as_str()));
        let equal = core.alloc_object_with_properties(&field).unwrap();
        let Some(Value::Str(other)) = core
            .try_fast_json_stringify_plain(&Value::Object(equal))
            .unwrap()
        else {
            panic!("expected a distinct object with equal data");
        };
        assert!(std::ptr::eq(
            original.as_str().unwrap(),
            other.as_str().unwrap()
        ));
        drop(original);
        drop(other);
        {
            let guard = core.heap.json_reuse.borrow();
            let saved = guard.0.as_ref().unwrap();
            assert_eq!(saved.root.object, id);
            assert!(saved.text.upgrade().is_none());
        }
        let held = stringify(&mut core).unwrap();
        assert_eq!(held, Value::str(expected));
        core.set_object_property(proto, "toJSON".into(), Value::Undefined)
            .unwrap();
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        core.join_direct_object_mutation_label(id, &Label::Secret)
            .unwrap();
        assert_eq!(stringify(&mut core).unwrap(), held);
        assert_eq!(core.pending_hostcall_result_label, Some(Label::Secret));
        assert_accounted(&core);
    }

    #[test]
    fn plain_json_live_text_preserves_poll_limits_cancellation_and_peak_memory() {
        let mut core = core();
        let id = core
            .alloc_array_from_values(&vec![Value::Bool(true); 260])
            .unwrap();
        let input = Value::Object(id);
        let start = core.instructions_executed;
        let text = core.try_fast_json_stringify_plain(&input).unwrap().unwrap();
        assert_eq!(text, Value::str(format!("[{}true]", "true,".repeat(259))));
        // Initial poll, array admission and a poll per 52 true values.
        assert_eq!(core.instructions_executed - start, 7);
        let scratch = core.heap.json_reuse.borrow().0.as_ref().unwrap().scratch;
        for remaining in 0..7 {
            let before = core.instructions_executed;
            core.config.instruction_budget = before + remaining;
            assert!(matches!(
                core.try_fast_json_stringify_plain(&input),
                Err(InterpreterError::BudgetExhausted { executed, budget })
                    if executed == before + remaining && budget == executed
            ));
            assert_accounted(&core);
        }
        core.config.instruction_budget += 7;
        assert_eq!(
            core.try_fast_json_stringify_plain(&input).unwrap(),
            Some(text.clone())
        );
        assert_eq!(core.instructions_executed, core.config.instruction_budget);
        let token = CancellationToken::new();
        token.cancel();
        core.config.cancellation_token = Some(token);
        assert!(matches!(
            core.try_fast_json_stringify_plain(&input),
            Err(InterpreterError::Cancelled)
        ));
        core.config.cancellation_token = None;
        core.config.instruction_budget += 100;
        core.config.max_total_memory_bytes = core.estimated_memory_bytes() + scratch;
        let start = core.instructions_executed;
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        let rejected_work = core.instructions_executed - start;
        *core.heap.json_reuse.borrow_mut() = PlainJsonReuse::default();
        let start = core.instructions_executed;
        assert_eq!(core.try_fast_json_stringify_plain(&input).unwrap(), None);
        assert_eq!(core.instructions_executed - start, rejected_work);
        assert_accounted(&core);
        drop(text);
    }

    #[test]
    fn plain_fast_output_cannot_grow_past_the_temporary_budget() {
        let mut core = core();
        let mut out = Vec::new();
        let mut charged = 0;
        assert!(core.reserve_json_output(&mut out, &mut charged, 1));
        out.push(b'[');
        let before = out.capacity();
        core.config.max_total_memory_bytes = core.estimated_memory_bytes() + charged;
        assert!(!core.reserve_json_output(&mut out, &mut charged, 2 * before));
        assert_eq!(out, b"[");
        assert_eq!(out.capacity(), before);
        assert_eq!(charged, before as u64);
        drop(out);
        core.json_release_temporary(charged);
        assert_accounted(&core);
    }

    #[test]
    fn plain_fast_path_activates_under_public_context_handles_leaf_objects_and_respects_secret() {
        let mut core = core();
        let leaf = core.alloc_object_with_prototype(None).unwrap();
        // Mix array-index keys and named keys, escapes, omitted Undefined, NaN, -0.0, bool, null.
        core.set_object_property(leaf, "b".to_string(), Value::Int(1))
            .unwrap();
        core.set_object_property(leaf, "2".to_string(), Value::Int(2))
            .unwrap();
        core.set_object_property(leaf, "0".to_string(), Value::str("q\"\\\n\x01"))
            .unwrap();
        core.set_object_property(leaf, "skip".to_string(), Value::Undefined)
            .unwrap();
        core.set_object_property(leaf, "nan".to_string(), Value::Float(f64::NAN.into()))
            .unwrap();
        core.set_object_property(leaf, "neg0".to_string(), Value::Float((-0.0).into()))
            .unwrap();
        core.set_object_property(leaf, "flag".to_string(), Value::Bool(true))
            .unwrap();
        core.set_object_property(leaf, "empty".to_string(), Value::Null)
            .unwrap();
        let arr = core
            .alloc_array_from_values(&[Value::Object(leaf)])
            .unwrap();

        // Mirror `json_stringify_builtin`'s real entry state where
        // `active_inline_callback_context_label` is `Some(Label::Public)`.
        core.json_observe_label(Label::Public).unwrap();
        let fast = core
            .try_fast_json_stringify_plain(&Value::Object(arr))
            .expect("plain fast path should succeed under Some(Label::Public)");
        assert_eq!(
            fast,
            Some(Value::str(
                r#"[{"0":"q\"\\\n\u0001","2":2,"b":1,"nan":null,"neg0":0,"flag":true,"empty":null}]"#
            ))
        );
        assert_accounted(&core);

        // Secret context must bail cleanly so canonical IFC tracking runs.
        core.json_observe_label(Label::Secret).unwrap();
        assert_eq!(
            core.try_fast_json_stringify_plain(&Value::Object(arr))
                .expect("secret context check"),
            None
        );
        assert_accounted(&core);

        // Builtin path on a tainted object must still taint `pending_hostcall_result_label`.
        let mut secret_core = self::core();
        let secret_obj = secret_core.alloc_object_with_prototype(None).unwrap();
        secret_core
            .set_object_property(secret_obj, "k".to_string(), Value::Int(9))
            .unwrap();
        secret_core
            .set_own_runtime_property_label(
                secret_obj,
                &RuntimePropertyKey::String(JsString::from("k")),
                &Label::Secret,
            )
            .unwrap();
        secret_core
            .seed_register(0, Value::Object(secret_obj))
            .unwrap();
        assert_eq!(
            stringify(&mut secret_core).unwrap(),
            Value::str(r#"{"k":9}"#)
        );
        assert_eq!(
            secret_core.pending_hostcall_result_label,
            Some(Label::Secret)
        );
        assert_accounted(&secret_core);
    }
}
