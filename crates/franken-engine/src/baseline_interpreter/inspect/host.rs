//! What the host objects Node implements in JavaScript print (bd-dil0x).
//!
//! In Node a URL, a Headers, an Event and the like carry a
//! `util.inspect.custom` method, because their contents are not own
//! properties. Here those contents are native slots, so the text is written
//! natively, in the exact shape of Node's methods, including what each prints
//! past the depth limit. A program's own method on a subclass comes first
//! ([`InterpreterCore::inspect_custom_value`]), and `customInspect: false`
//! turns both off.
//!
//! The labels of all these slots are part of the reachable walk that ran
//! before the formatter, and are read again where the object is printed. A
//! `File`, a `FormData` and the Web Streams are engine classes written in
//! JavaScript and have an ordinary print method.

use super::*;

/// One line of a host object's text.
enum HostMember {
    Value(Value),
    /// A Fetch body that no `ReadableStream` object stands for yet.
    BodyStream {
        used: bool,
    },
}

enum HostKind {
    Url,
    UrlSearchParams,
    AbortController,
    AbortSignal,
    Blob,
    Event,
    EventTarget,
    TextDecoder,
    TextEncoder,
    Headers,
    Response,
    Request,
}

impl HostKind {
    /// The intrinsic prototype that carries Node's print method.
    fn prototype(&self) -> &'static str {
        match self {
            Self::Url => "URL",
            Self::UrlSearchParams => "URLSearchParams",
            Self::AbortController => "AbortController",
            Self::AbortSignal => "AbortSignal",
            Self::Blob => "Blob",
            Self::Event => "Event",
            Self::EventTarget => "EventTarget",
            Self::TextDecoder => "TextDecoder",
            Self::TextEncoder => "TextEncoder",
            Self::Headers => "Headers",
            Self::Response => "Response",
            Self::Request => "Request",
        }
    }
}

const URL_MEMBERS: [&str; 12] = [
    "href",
    "origin",
    "protocol",
    "username",
    "password",
    "host",
    "hostname",
    "port",
    "pathname",
    "search",
    "searchParams",
    "hash",
];
const EVENT_MEMBERS: [&str; 4] = ["type", "defaultPrevented", "cancelable", "timeStamp"];
const REQUEST_MEMBERS: [&str; 15] = [
    "method",
    "url",
    "headers",
    "destination",
    "referrer",
    "referrerPolicy",
    "mode",
    "credentials",
    "cache",
    "redirect",
    "integrity",
    "keepalive",
    "isReloadNavigation",
    "isHistoryNavigation",
    "signal",
];

impl InterpreterCore {
    fn host_kind(&self, id: ObjectId) -> Option<HostKind> {
        if self.url_objects.contains_key(&id) {
            return Some(HostKind::Url);
        }
        if self.url_search_params.contains_key(&id) {
            return Some(HostKind::UrlSearchParams);
        }
        let object = self.heap.get(id.0 as usize)?;
        if object.blob().is_some() {
            return Some(HostKind::Blob);
        }
        if object.brand() == Some(super::text_codec::TEXT_ENCODER_TYPE) {
            return Some(HostKind::TextEncoder);
        }
        Some(match object.host_slots()? {
            HostObjectSlots::AbortController(_) => HostKind::AbortController,
            HostObjectSlots::AbortSignal(_) => HostKind::AbortSignal,
            HostObjectSlots::Event(_) => HostKind::Event,
            HostObjectSlots::EventTarget(_) => HostKind::EventTarget,
            HostObjectSlots::TextDecoder(_) => HostKind::TextDecoder,
            HostObjectSlots::FetchHeaders(_) => HostKind::Headers,
            HostObjectSlots::FetchResponse(_) => HostKind::Response,
            HostObjectSlots::FetchRequest(_) => HostKind::Request,
            _ => return None,
        })
    }

    /// Whether `id` still inherits from the intrinsic prototype `name`: an
    /// object that no longer does has lost Node's print method as well.
    fn inherits_builtin_prototype(&self, id: ObjectId, name: &str) -> bool {
        let Some(prototype) = self.builtin_prototypes.get(name).copied() else {
            return false;
        };
        let mut current = self.observable_prototype_of(id);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            match current {
                Some(owner) if owner == prototype => return true,
                Some(owner) => current = self.observable_prototype_of(owner),
                None => return false,
            }
        }
        false
    }

    /// The text of a host object, or `None` for an object that prints its own
    /// properties.
    pub(super) fn inspect_host_object(
        &mut self,
        state: &InspectState<'_>,
        id: ObjectId,
        recurse_times: i64,
    ) -> Result<Option<String>, InterpreterError> {
        if !state.custom_inspect {
            return Ok(None);
        }
        let Some(kind) = self.host_kind(id) else {
            return Ok(None);
        };
        if !self.inherits_builtin_prototype(id, kind.prototype()) {
            return Ok(None);
        }
        let past_depth = recurse_times > state.depth;
        let shallower = if state.depth == i64::MAX {
            i64::MAX
        } else {
            state.depth.saturating_sub(1)
        };
        // Fetch's print methods read `depth: null` as the default depth.
        let fetch_depth = if state.depth == i64::MAX {
            INSPECT_DEPTH
        } else {
            state.depth
        };
        // The class name, as `this.constructor.name` has it; Node's Blob and
        // its Fetch classes write their own instead.
        let name = match kind {
            HostKind::Blob | HostKind::Headers | HostKind::Response | HostKind::Request => {
                kind.prototype().to_string()
            }
            _ => self
                .shown_constructor_name(state.module, id)?
                .unwrap_or_else(|| kind.prototype().to_string()),
        };
        let text = match kind {
            HostKind::Url if past_depth => format!("{name} {{}}"),
            HostKind::Url => {
                let mut members = Vec::with_capacity(URL_MEMBERS.len());
                for key in URL_MEMBERS {
                    let value = self
                        .url_object_property_value(id, key)?
                        .unwrap_or(Value::Undefined);
                    members.push((key, HostMember::Value(value)));
                }
                self.inspect_host_members(state, &name, "{", members, state.depth)?
            }
            HostKind::UrlSearchParams if past_depth => {
                state.stylize("special", "[Object]".to_string())
            }
            HostKind::UrlSearchParams => self.inspect_search_params(state, &name, id)?,
            // Node's print method hands these back to the ordinary formatter.
            HostKind::AbortController | HostKind::TextEncoder if past_depth => return Ok(None),
            HostKind::AbortSignal | HostKind::Blob | HostKind::TextDecoder if past_depth => {
                let constructor = self.shown_constructor_name(state.module, id)?;
                let tag = self.inspect_tag(state, id)?;
                let prefix = inspect_prefix(constructor.as_deref(), &tag, "Object", "");
                state.stylize("special", format!("[{}]", prefix.trim_end()))
            }
            HostKind::Event | HostKind::EventTarget if past_depth => name,
            HostKind::Headers | HostKind::Response | HostKind::Request if state.depth < 0 => {
                format!(
                    "{name} {}",
                    state.stylize("special", "[Object]".to_string())
                )
            }
            HostKind::AbortController => {
                let members = self.event_members("AbortController", id, &["signal"]);
                self.inspect_host_members(state, &name, "{", members, shallower)?
            }
            HostKind::AbortSignal => {
                let members = self.event_members("AbortSignal", id, &["aborted"]);
                self.inspect_host_members(state, &name, "{", members, shallower)?
            }
            HostKind::Event => {
                let members = self.event_members("Event", id, &EVENT_MEMBERS);
                self.inspect_host_members(state, &name, "{", members, shallower)?
            }
            HostKind::EventTarget => format!("{name} {{}}"),
            HostKind::Blob => {
                let members = ["size", "type"]
                    .into_iter()
                    .filter_map(|key| Some((key, HostMember::Value(self.blob_getter(id, key)?))))
                    .collect();
                self.inspect_host_members(state, &name, "{", members, shallower)?
            }
            HostKind::TextDecoder => {
                let slots = self
                    .heap
                    .get(id.0 as usize)
                    .and_then(HeapObject::text_decoder_slots);
                let members = slots.map_or_else(Vec::new, |slots| {
                    vec![
                        (
                            "encoding",
                            HostMember::Value(Value::Str(slots.encoding.clone())),
                        ),
                        ("fatal", HostMember::Value(Value::Bool(slots.fatal))),
                        (
                            "ignoreBOM",
                            HostMember::Value(Value::Bool(slots.ignore_bom)),
                        ),
                    ]
                });
                let opening = format!("{name} {{");
                self.inspect_host_members(state, "", &opening, members, state.depth)?
            }
            HostKind::TextEncoder => {
                let members = vec![("encoding", HostMember::Value(Value::str("utf-8")))];
                self.inspect_host_members(state, "", "{", members, state.depth)?
            }
            HostKind::Headers => self.inspect_headers(state, id)?,
            HostKind::Response => {
                let mut members = Vec::with_capacity(9);
                for key in ["status", "statusText", "headers"] {
                    let value = self.fetch_response_getter(id, key)?;
                    members.push((key, HostMember::Value(value)));
                }
                let (body, used) = self.inspect_fetch_body(state, id)?;
                members.push(("body", body));
                members.push(("bodyUsed", HostMember::Value(Value::Bool(used))));
                for key in ["ok", "redirected", "type", "url"] {
                    let value = self.fetch_response_getter(id, key)?;
                    members.push((key, HostMember::Value(value)));
                }
                self.inspect_host_members(state, &name, "{", members, fetch_depth)?
            }
            HostKind::Request => {
                let mut members = Vec::with_capacity(REQUEST_MEMBERS.len());
                for key in REQUEST_MEMBERS {
                    let value = self.fetch_request_getter(id, key)?;
                    members.push((key, HostMember::Value(value)));
                }
                self.inspect_host_members(state, &name, "{", members, fetch_depth)?
            }
        };
        Ok(Some(indent_continuation_lines(text, state.indentation)))
    }

    fn event_members(
        &self,
        owner: &str,
        id: ObjectId,
        keys: &[&'static str],
    ) -> Vec<(&'static str, HostMember)> {
        keys.iter()
            .filter_map(|key| {
                let value = self.event_family_getter(owner, key, id)?;
                Some((*key, HostMember::Value(value)))
            })
            .collect()
    }

    /// `<name> ${inspect({ ...members }, { ...options, depth })}`: a call of
    /// its own, so its lines are laid out as if it stood at the margin.
    /// `opening` is the brace of the inner object, after its class name if
    /// it has one.
    fn inspect_host_members(
        &mut self,
        outer: &InspectState<'_>,
        name: &str,
        opening: &str,
        members: Vec<(&str, HostMember)>,
        depth: i64,
    ) -> Result<String, InterpreterError> {
        let mut state = outer.nested(depth);
        state.current_depth = 1;
        let mut entries = Vec::with_capacity(members.len());
        for (key, member) in members {
            self.json_charge_work()?;
            state.indentation += 2;
            let rendered = match member {
                HostMember::Value(value) => self.inspect_value(&mut state, &value, 1),
                // The stream's own print method answers `undefined` here.
                HostMember::BodyStream { .. } if depth < 1 => {
                    Ok(state.stylize("undefined", "undefined".to_string()))
                }
                HostMember::BodyStream { used } => {
                    let stream = vec![
                        ("locked", HostMember::Value(Value::Bool(used))),
                        (
                            "state",
                            HostMember::Value(Value::str(if used { "closed" } else { "readable" })),
                        ),
                        ("supportsBYOB", HostMember::Value(Value::Bool(true))),
                    ];
                    self.inspect_host_members(&state, "ReadableStream", "{", stream, depth - 1)
                        .map(|text| indent_continuation_lines(text, state.indentation))
                }
            };
            state.indentation -= 2;
            entries.push(format!("{}: {}", inspect_key_name(&key.into()), rendered?));
        }
        self.sort_inspect_entries(&state, &mut entries)?;
        let text = if entries.is_empty() {
            format!("{opening}}}")
        } else {
            Self::reduce_to_single_string(
                &state,
                entries,
                "",
                (opening.to_string(), "}"),
                EntryKind::Object,
                1,
                &[],
            )
        };
        Ok(if name.is_empty() {
            text
        } else {
            format!("{name} {text}")
        })
    }

    /// Node joins the pairs itself: all on one line when they fit into
    /// `breakLength`, else one per line with the brace after the last.
    fn inspect_search_params(
        &mut self,
        outer: &InspectState<'_>,
        name: &str,
        id: ObjectId,
    ) -> Result<String, InterpreterError> {
        let pairs = self
            .url_search_params
            .get(&id)
            .map(|params| params.pairs.clone())
            .unwrap_or_default();
        let state = outer.nested(outer.depth);
        let mut entries = Vec::with_capacity(pairs.len());
        for (key, value) in &pairs {
            self.json_charge_work()?;
            entries.push(format!(
                "{} => {}",
                Self::inspect_string(&state, &JsString::from(key.as_str())),
                Self::inspect_string(&state, &JsString::from(value.as_str()))
            ));
        }
        if entries.is_empty() {
            return Ok(format!("{name} {{}}"));
        }
        let length =
            entries.iter().map(|entry| js_length(entry)).sum::<usize>() + 2 * (entries.len() - 1);
        Ok(if length > state.break_length {
            format!("{name} {{\n  {} }}", entries.join(",\n  "))
        } else {
            format!("{name} {{ {} }}", entries.join(", "))
        })
    }

    /// Fields in insertion order, the values of a repeated one joined under
    /// its first spelling.
    fn inspect_headers(
        &mut self,
        outer: &InspectState<'_>,
        id: ObjectId,
    ) -> Result<String, InterpreterError> {
        let fields = self
            .heap
            .get(id.0 as usize)
            .and_then(HeapObject::fetch_headers_slots)
            .map(|slots| slots.fields.clone())
            .unwrap_or_default();
        let mut combined: Vec<(String, String)> = Vec::with_capacity(fields.len());
        let mut positions: BTreeMap<String, usize> = BTreeMap::new();
        for (name, value) in fields {
            self.json_charge_work()?;
            let lower = name.to_ascii_lowercase();
            match positions.get(&lower) {
                Some(&position) => {
                    let joined = &mut combined[position].1;
                    joined.push_str(if lower == "cookie" { "; " } else { ", " });
                    joined.push_str(&value);
                }
                None => {
                    positions.insert(lower, combined.len());
                    combined.push((name, value));
                }
            }
        }
        let members = combined
            .iter()
            .map(|(name, value)| (name.as_str(), HostMember::Value(Value::str(value.as_str()))))
            .collect();
        self.inspect_host_members(outer, "Headers", "{", members, outer.depth)
    }

    /// `body` and `bodyUsed` of a Response or Request.
    fn inspect_fetch_body(
        &mut self,
        state: &InspectState<'_>,
        id: ObjectId,
    ) -> Result<(HostMember, bool), InterpreterError> {
        // A stream object knows whether it was read. Asking it runs engine
        // JavaScript, as calling a print method does.
        let module = state.module.filter(|_| self.can_call_print_methods());
        let (has_body, used, stream) = self.fetch_body_summary(module, id)?;
        let body = match stream {
            Some(stream) => HostMember::Value(Value::Object(stream)),
            None if has_body => HostMember::BodyStream { used },
            None => HostMember::Value(Value::Null),
        };
        Ok((body, used))
    }
}

/// A nested `util.inspect` text inside a container: its further lines start
/// at the container's indentation.
fn indent_continuation_lines(text: String, indentation: usize) -> String {
    if indentation == 0 || !text.contains('\n') {
        return text;
    }
    text.replace('\n', &format!("\n{}", " ".repeat(indentation)))
}
