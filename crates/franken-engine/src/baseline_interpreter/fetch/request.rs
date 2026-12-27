//! Native buffered Request objects. Construction is pure computation; only
//! the existing fetch hostcall can acquire network authority.

use super::*;

pub(in crate::baseline_interpreter) const REQUEST_METHODS: [&str; 7] = [
    "text",
    "json",
    "arrayBuffer",
    "blob",
    "bytes",
    "formData",
    "clone",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::baseline_interpreter) struct FetchRequestSlots {
    pub url: String,
    pub method: String,
    pub headers: ObjectId,
    // A null body remains reusable; an empty non-null body is consumable.
    pub body: Option<Vec<u8>>,
    pub body_used: bool,
    #[serde(default)]
    pub body_stream: Option<ObjectId>,
    // A stream BodyInit has no replayable source for HTTP redirect purposes.
    #[serde(default)]
    pub body_from_stream: bool,
    pub redirect: FetchRedirectMode,
    pub signal: ObjectId,
    #[serde(default, skip_serializing_if = "JsString::is_empty")]
    pub integrity: JsString,
    #[serde(default, skip_serializing_if = "FetchRequestPolicy::is_default")]
    pub policy: FetchRequestPolicy,
}

impl BuiltinFunction {
    pub(in crate::baseline_interpreter) fn fetch_request_method(name: &str) -> Option<Self> {
        REQUEST_METHODS.contains(&name).then(|| Self {
            kind: BuiltinFunctionKind::FetchRequestMethod,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: None,
        })
    }
}

impl HeapObject {
    pub(in crate::baseline_interpreter) fn fetch_request_slots(
        &self,
    ) -> Option<&FetchRequestSlots> {
        match self.host_slots() {
            Some(HostObjectSlots::FetchRequest(slots)) => Some(slots),
            _ => None,
        }
    }
}

const USED_REQUEST: &str =
    "Cannot construct a Request with a Request object that has already been used.";

struct RequestInit {
    body: Value,
    // Whether there is any option.
    given: bool,
    duplex_given: bool,
    headers: Option<Vec<(String, String)>>,
    integrity: Option<JsString>,
    method: Option<String>,
    cache: Option<FetchCacheMode>,
    credentials: Option<FetchCredentials>,
    keepalive: Option<bool>,
    mode: Option<FetchMode>,
    redirect: Option<FetchRedirectMode>,
    referrer: Option<String>,
    referrer_policy: Option<FetchReferrerPolicy>,
    // None means absent; Some(None) explicitly disconnects an inherited signal.
    signal: Option<Option<ObjectId>>,
    invalid_window: bool,
}

impl InterpreterCore {
    fn fetch_request_option<T: FetchOption>(
        &mut self,
        module: Option<&Ir3Module>,
        init: &Value,
        name: &str,
        scratch: &mut u64,
    ) -> Result<Option<T>, InterpreterError> {
        let value = self.fetch_property(module, init, name)?;
        if matches!(value, Value::Undefined) {
            return Ok(None);
        }
        self.refuse_fetch_member_symbol(&value, "DOMString", FetchOwner::Request, name)?;
        let text = self.fetch_string(module, value, scratch)?;
        match T::named(&text) {
            Some(choice) => Ok(Some(choice)),
            None => Err(self.fetch_choice_error::<T>(&text)),
        }
    }

    fn convert_fetch_request_init(
        &mut self,
        module: Option<&Ir3Module>,
        init: &Value,
        scratch: &mut u64,
    ) -> Result<RequestInit, InterpreterError> {
        self.check_fetch_dictionary(module, init, FetchOwner::Request)?;
        self.json_observe_reachable_value(init)?;
        // Dictionary values convert immediately after each Get, in Web IDL
        // lexicographic order. Semantic validation follows the full conversion.
        let body = self.fetch_property(module, init, "body")?;
        self.gc_pin_network_values([body.clone()]);
        self.refuse_fetch_member_symbol(&body, "DOMString", FetchOwner::Request, "body")?;
        let body = self.normalize_fetch_body(module, body, scratch)?;
        self.gc_pin_network_values([body.clone()]);
        let cache = self.fetch_request_option(module, init, "cache", scratch)?;
        let credentials = self.fetch_request_option(module, init, "credentials", scratch)?;
        let duplex_given = self
            .fetch_request_option::<FetchDuplex>(module, init, "duplex", scratch)?
            .is_some();
        let headers = self.fetch_property(module, init, "headers")?;
        let headers = if matches!(headers, Value::Undefined) {
            None
        } else {
            Some(self.fetch_request_headers(module, headers, scratch)?)
        };
        let integrity = self.fetch_property(module, init, "integrity")?;
        let integrity = if matches!(integrity, Value::Undefined) {
            None
        } else {
            self.refuse_fetch_member_symbol(
                &integrity,
                "DOMString",
                FetchOwner::Request,
                "integrity",
            )?;
            // Integrity is a DOMString, so retain exact UTF-16 code units.
            // Unlike URLs and body text, lone surrogates are not replaced.
            self.json_observe_reachable_value(&integrity)?;
            let text = self.conversion_to_string(module, integrity)?;
            self.fetch_reserve(scratch, Self::estimate_js_string_bytes(&text))?;
            self.fetch_charge_bytes(text.len())?;
            Some(text)
        };
        let keepalive = self.fetch_property(module, init, "keepalive")?;
        self.json_observe_reachable_value(&keepalive)?;
        let keepalive = (!matches!(keepalive, Value::Undefined)).then(|| keepalive.is_truthy());
        let method = self.fetch_property(module, init, "method")?;
        let method = if matches!(method, Value::Undefined) {
            None
        } else {
            let module = module.ok_or_else(|| InterpreterError::InternalError {
                details: "Request method conversion requires its executing module".to_string(),
            })?;
            self.refuse_fetch_member_symbol(&method, "ByteString", FetchOwner::Request, "method")?;
            Some(self.fetch_object_byte_string(module, method, scratch)?)
        };
        let mode = self.fetch_request_option(module, init, "mode", scratch)?;
        // Nothing depends on the priority. Node 22 takes any value for it.
        let priority_given = if self.config.node_builtins.major() < 24 {
            self.fetch_property(module, init, "priority")?;
            false
        } else {
            self.fetch_request_option::<FetchPriority>(module, init, "priority", scratch)?
                .is_some()
        };
        let redirect = self.fetch_request_option(module, init, "redirect", scratch)?;
        let referrer = self.fetch_property(module, init, "referrer")?;
        let referrer = if matches!(referrer, Value::Undefined) {
            None
        } else {
            Some(self.fetch_string(module, referrer, scratch)?)
        };
        let referrer_policy = self.fetch_request_option(module, init, "referrerPolicy", scratch)?;
        let signal = self.fetch_property(module, init, "signal")?;
        self.json_observe_reachable_value(&signal)?;
        self.gc_pin_network_values([signal.clone()]);
        let signal = match &signal {
            Value::Undefined => None,
            Value::Null => Some(None),
            Value::Object(id)
                if self
                    .heap
                    .get(id.0 as usize)
                    .is_some_and(|object| object.abort_signal_slots().is_some()) =>
            {
                Some(Some(*id))
            }
            _ => return Err(self.fetch_signal_error(module, &signal)),
        };
        let window = self.fetch_property(module, init, "window")?;
        self.json_observe_reachable_value(&window)?;
        let given = [
            !matches!(body, Value::Undefined),
            cache.is_some(),
            credentials.is_some(),
            duplex_given,
            headers.is_some(),
            integrity.is_some(),
            keepalive.is_some(),
            method.is_some(),
            mode.is_some(),
            priority_given,
            redirect.is_some(),
            referrer.is_some(),
            referrer_policy.is_some(),
            signal.is_some(),
            !matches!(window, Value::Undefined),
        ]
        .contains(&true);
        Ok(RequestInit {
            body,
            given,
            duplex_given,
            headers,
            integrity,
            method,
            cache,
            credentials,
            keepalive,
            mode,
            redirect,
            referrer,
            referrer_policy,
            signal,
            invalid_window: !matches!(window, Value::Undefined | Value::Null),
        })
    }

    fn parse_fetch_referrer(
        &mut self,
        text: &str,
        scratch: &mut u64,
    ) -> Result<FetchReferrer, InterpreterError> {
        if text.is_empty() {
            return Ok(FetchReferrer::None);
        }
        self.fetch_reserve(
            scratch,
            (text.len() as u64).saturating_mul(6).saturating_add(1024),
        )?;
        match Url::parse(text) {
            Ok(url) if url.as_str() == FetchReferrer::Client.text() => Ok(FetchReferrer::Client),
            Ok(url) => Ok(FetchReferrer::Url(url.to_string())),
            Err(_) => {
                Err(self.fetch_url_error(format!("Referrer \"{text}\" is not a valid URL."), text))
            }
        }
    }

    /// The options that a request keeps, in the order in which Node checks
    /// them.
    fn apply_fetch_request_policy(
        &mut self,
        policy: &mut FetchRequestPolicy,
        init: &RequestInit,
        scratch: &mut u64,
    ) -> Result<(), InterpreterError> {
        if init.given {
            // A copy with options of its own is a new request, which does not
            // say where the first one came from.
            policy.referrer = FetchReferrer::Client;
            policy.referrer_policy = FetchReferrerPolicy::Unset;
        }
        if let Some(referrer) = &init.referrer {
            policy.referrer = self.parse_fetch_referrer(referrer, scratch)?;
        }
        if let Some(referrer_policy) = init.referrer_policy {
            policy.referrer_policy = referrer_policy;
        }
        if let Some(mode) = init.mode {
            if mode == FetchMode::Navigate {
                return Err(fetch_type_error(
                    "Request constructor: invalid request mode navigate.",
                ));
            }
            policy.mode = mode;
        }
        if let Some(credentials) = init.credentials {
            policy.credentials = credentials;
        }
        if let Some(cache) = init.cache {
            policy.cache = cache;
        }
        if policy.cache == FetchCacheMode::OnlyIfCached && policy.mode != FetchMode::SameOrigin {
            return Err(fetch_type_error(
                "'only-if-cached' can be set only with 'same-origin' mode",
            ));
        }
        if let Some(keepalive) = init.keepalive {
            policy.keepalive = keepalive;
        }
        Ok(())
    }

    fn alloc_fetch_request(
        &mut self,
        mut slots: FetchRequestSlots,
        fields: Vec<(String, String)>,
        label: &Label,
    ) -> Result<ObjectId, InterpreterError> {
        let pins = self.gc_pin_network_values(
            [Some(slots.signal), slots.body_stream]
                .into_iter()
                .flatten()
                .map(Value::Object),
        );
        let result = (|| {
            let prototype = self.ensure_builtin_prototype("Headers")?;
            let headers = self.alloc_object_with_prototype(Some(prototype))?;
            self.gc_pin_network_values([Value::Object(headers)]);
            self.set_host_slots(
                headers,
                HostObjectSlots::FetchHeaders(FetchHeadersSlots {
                    fields,
                    immutable: false,
                }),
            )?;
            self.join_object_mutation_label(headers, label)?;
            let prototype = self.ensure_builtin_prototype("Request")?;
            let request = self.alloc_object_with_prototype(Some(prototype))?;
            slots.headers = headers;
            self.set_host_slots(request, HostObjectSlots::FetchRequest(slots))?;
            self.join_object_mutation_label(request, label)?;
            Ok(request)
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    /// The shared constructor algorithm for `new Request` and `fetch`.
    /// Native input identity takes precedence over any guest stringifier or
    /// metadata property. Transfer is committed only after all validations,
    /// allocations and label admission have succeeded.
    pub(in crate::baseline_interpreter) fn prepare_fetch_request(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
        init: Value,
        scratch: &mut u64,
    ) -> Result<ObjectId, InterpreterError> {
        self.json_observe_reachable_value(&input)?;
        let pins = self.gc_pin_network_values([input.clone(), init.clone()]);
        let result = (|| {
            let source = match &input {
                Value::Object(id)
                    if self
                        .heap
                        .get(id.0 as usize)
                        .is_some_and(|object| object.fetch_request_slots().is_some()) =>
                {
                    Some(*id)
                }
                _ => None,
            };
            // RequestInfo converts before RequestInit; parsing the converted
            // string is part of the later constructor algorithm.
            let input_url = if source.is_none() {
                Some(self.fetch_string(module, input, scratch)?)
            } else {
                None
            };
            let init = self.convert_fetch_request_init(module, &init, scratch)?;
            let mut slots;
            let mut fields;
            if let Some(source) = source {
                // Init getters may have mutated or consumed the original
                // request, headers or dependent signal under a newer label.
                self.json_observe_reachable_value(&Value::Object(source))?;
                let source_slots = self.heap[source.0 as usize]
                    .fetch_request_slots()
                    .expect("authenticated Request");
                let headers = source_slots.headers;
                let bytes = Self::estimate_host_object_slots_bytes(
                    self.heap[source.0 as usize]
                        .host_slots()
                        .expect("Request slots"),
                )
                .saturating_add(Self::estimate_host_object_slots_bytes(
                    self.heap[headers.0 as usize]
                        .host_slots()
                        .expect("Headers slots"),
                ));
                self.fetch_reserve(scratch, bytes)?;
                self.fetch_charge_bytes(usize::try_from(bytes).unwrap_or(usize::MAX))?;
                self.json_observe_reachable_value(&Value::Object(headers))?;
                slots = self.heap[source.0 as usize]
                    .fetch_request_slots()
                    .expect("Request slots")
                    .clone();
                fields = self.heap[headers.0 as usize]
                    .fetch_headers_slots()
                    .expect("Headers slots")
                    .fields
                    .clone();
            } else {
                let url_text = input_url.expect("converted RequestInfo string");
                self.fetch_reserve(
                    scratch,
                    (url_text.len() as u64)
                        .saturating_mul(6)
                        .saturating_add(1024),
                )?;
                let Ok(url) = Url::parse(&url_text) else {
                    return Err(self.fetch_url_error(
                        format!("Failed to parse URL from {url_text}"),
                        &url_text,
                    ));
                };
                if !url.username().is_empty() || url.password().is_some() {
                    return Err(fetch_type_error(format!(
                        "Request cannot be constructed from a URL that includes credentials: \
                         {url_text}"
                    )));
                }
                slots = FetchRequestSlots {
                    url: url.to_string(),
                    method: "GET".to_string(),
                    headers: ObjectId(0),
                    body: None,
                    body_used: false,
                    body_stream: None,
                    body_from_stream: false,
                    redirect: FetchRedirectMode::Follow,
                    signal: ObjectId(0),
                    integrity: JsString::empty(),
                    policy: FetchRequestPolicy::default(),
                };
                fields = Vec::new();
            }
            if init.invalid_window {
                return Err(fetch_type_error("'window' option 'client' must be null"));
            }
            self.apply_fetch_request_policy(&mut slots.policy, &init, scratch)?;
            if let Some(mut method) = init.method {
                if !http_token(&method) {
                    return Err(fetch_type_error(format!(
                        "'{method}' is not a valid HTTP method."
                    )));
                }
                if ["CONNECT", "TRACE", "TRACK"]
                    .iter()
                    .any(|forbidden| method.eq_ignore_ascii_case(forbidden))
                {
                    return Err(fetch_type_error(format!(
                        "'{method}' HTTP method is unsupported."
                    )));
                }
                for canonical in ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"] {
                    if method.eq_ignore_ascii_case(canonical) {
                        method = canonical.to_string();
                        break;
                    }
                }
                slots.method = method;
            }
            if slots.policy.mode == FetchMode::NoCors
                && !matches!(slots.method.as_str(), "GET" | "HEAD" | "POST")
            {
                // Node has only the first quotation mark.
                return Err(fetch_type_error(format!(
                    "'{} is unsupported in no-cors mode.",
                    slots.method
                )));
            }
            if let Some(redirect) = init.redirect {
                slots.redirect = redirect;
            }
            if let Some(integrity) = init.integrity {
                slots.integrity = integrity;
            }
            if let Some(headers) = init.headers {
                fields = self.fetch_fill_header_fields(headers, scratch)?;
            }
            let inherits_body = matches!(init.body, Value::Null | Value::Undefined);
            if matches!(slots.method.as_str(), "GET" | "HEAD")
                && (!inherits_body || slots.body.is_some())
            {
                return Err(fetch_type_error(
                    "Request with GET/HEAD method cannot have body.",
                ));
            }
            if inherits_body {
                if let Some(source) = source {
                    self.ensure_fetch_body_usable(module, source, USED_REQUEST)?;
                }
            } else {
                if slots.policy.keepalive
                    && self.is_authenticated_readable_stream_body(module, &init.body)?
                {
                    return Err(fetch_type_error("keepalive"));
                }
                let body = self.extract_fetch_body(module, init.body, scratch)?;
                if body.stream.is_some() && !init.duplex_given {
                    return Err(fetch_type_error(
                        "RequestInit: duplex option is required when sending a body.",
                    ));
                }
                slots.body = body.bytes;
                slots.body_used = false;
                slots.body_stream = body.stream;
                slots.body_from_stream = body.stream.is_some();
                if let Some(content_type) = body.content_type
                    && !fields.iter().any(|(name, _)| name == "content-type")
                {
                    self.fetch_stage_header_pair(
                        &mut fields,
                        "content-type".to_string(),
                        content_type,
                        scratch,
                    )?;
                }
            }
            if slots.body_from_stream && slots.policy.mode == FetchMode::NoCors {
                return Err(fetch_type_error(
                    "If request is made from ReadableStream, mode should be \"same-origin\" or \"cors\"",
                ));
            }
            let source_signal = init.signal.unwrap_or(source.map(|_| slots.signal));
            if let Some(signal) = source_signal {
                self.json_observe_reachable_value(&Value::Object(signal))?;
            }
            slots.signal = self.alloc_fetch_dependent_signal(source_signal)?;
            self.gc_pin_network_values([Value::Object(slots.signal)]);
            let label = self.json_parse_context_label()?;
            self.join_object_mutation_label(slots.signal, &label)?;
            if inherits_body
                && slots.body.is_some()
                && let (Some(source), Some(module)) = (source, module)
            {
                // Request construction transfers through an identity proxy,
                // even if the source's byte stream has never been observed.
                // Promote before accounting the transfer so the original's
                // buffered bytes are released exactly once.
                self.fetch_stream_body_getter(module, source, "body")?;
                slots.body_stream = self.fetch_body_stream_id(source)?;
                slots.body = Some(Vec::new());
            }
            let transferred_bytes = if inherits_body && source.is_some() {
                slots.body.as_ref().map(Vec::len)
            } else {
                None
            };
            slots.body_used = false;
            let request = self.alloc_fetch_request(slots, fields, &label)?;
            self.gc_pin_network_values([Value::Object(request)]);
            self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
            if let (Some(source), Some(bytes)) = (source, transferred_bytes) {
                self.join_object_mutation_label(source, &label)?;
                self.transfer_fetch_body_stream(module, source, request, &label)?;
                self.mutate_heap(|heap| {
                    if let Some(HostObjectSlots::FetchRequest(slots)) =
                        heap[source.0 as usize].host_slots_mut()
                    {
                        slots.body_used = true;
                        if let Some(body) = &mut slots.body {
                            // Keep the non-null body state while releasing its
                            // transferred bytes from the source's memory meter.
                            *body = Vec::new();
                        }
                    }
                });
                self.apply_memory_component_delta(bytes as u64, 0)?;
            }
            Ok(request)
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    pub(in crate::baseline_interpreter) fn construct_fetch_request(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        check_argument_count("Request constructor", 1, args.count)?;
        let input = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let init = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let label = self.join_arg_range_label(args)?;
        self.scoped_conversion(|core| {
            core.json_observe_label(label)?;
            let mut scratch = 0;
            let result = core
                .prepare_fetch_request(Some(module), input, init, &mut scratch)
                .map(Value::Object);
            let result = core.finish_fetch_object_result(result);
            core.json_release_temporary(scratch);
            result
        })
    }

    pub(in crate::baseline_interpreter) fn fetch_request_getter(
        &mut self,
        id: ObjectId,
        key: &str,
    ) -> Result<Value, InterpreterError> {
        let slots = self
            .heap
            .get(id.0 as usize)
            .and_then(HeapObject::fetch_request_slots)
            .ok_or_else(illegal_invocation)?;
        Ok(match key {
            "url" | "method" => {
                let text = if key == "url" {
                    &slots.url
                } else {
                    &slots.method
                };
                self.check_temporary_memory_budget(Self::estimate_string_bytes(text))?;
                Value::str(text.as_str())
            }
            "integrity" => {
                self.check_temporary_memory_budget(Self::estimate_js_string_bytes(
                    &slots.integrity,
                ))?;
                Value::Str(slots.integrity.clone())
            }
            "headers" => Value::Object(slots.headers),
            "signal" => Value::Object(slots.signal),
            "bodyUsed" => Value::Bool(slots.body_used),
            "redirect" => Value::str(slots.redirect.text()),
            "destination" => Value::str(""),
            "referrer" => {
                let text = slots.policy.referrer.text();
                self.check_temporary_memory_budget(Self::estimate_string_bytes(text))?;
                Value::str(text)
            }
            "referrerPolicy" => Value::str(slots.policy.referrer_policy.text()),
            "mode" => Value::str(slots.policy.mode.text()),
            "credentials" => Value::str(slots.policy.credentials.text()),
            "cache" => Value::str(slots.policy.cache.text()),
            "keepalive" => Value::Bool(slots.policy.keepalive),
            "duplex" => Value::str("half"),
            "isReloadNavigation" | "isHistoryNavigation" => Value::Bool(false),
            _ => return Err(fetch_state_error("a getter that Request does not have")),
        })
    }

    fn clone_fetch_request(
        &mut self,
        id: ObjectId,
        label: &Label,
    ) -> Result<ObjectId, InterpreterError> {
        let slots = self.heap[id.0 as usize]
            .fetch_request_slots()
            .expect("validated Request");
        if slots.body_used {
            return Err(fetch_type_error("unusable"));
        }
        let headers = slots.headers;
        let scratch = Self::estimate_host_object_slots_bytes(
            self.heap[id.0 as usize]
                .host_slots()
                .expect("Request slots"),
        )
        .saturating_add(Self::estimate_host_object_slots_bytes(
            self.heap[headers.0 as usize]
                .host_slots()
                .expect("Headers slots"),
        ));
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.fetch_charge_bytes(usize::try_from(scratch).unwrap_or(usize::MAX))?;
            self.json_observe_reachable_value(&Value::Object(id))?;
            let mut slots = self.heap[id.0 as usize]
                .fetch_request_slots()
                .expect("Request slots")
                .clone();
            let fields = self.heap[headers.0 as usize]
                .fetch_headers_slots()
                .expect("Headers slots")
                .fields
                .clone();
            slots.signal = self.alloc_fetch_dependent_signal(Some(slots.signal))?;
            let label = label.join(&self.json_parse_context_label()?);
            self.join_object_mutation_label(slots.signal, &label)?;
            let request = self.alloc_fetch_request(slots, fields, &label)?;
            self.gc_pin_network_values([Value::Object(request)]);
            self.join_into_pending_hostcall_result_label(Some(label))?;
            Ok(request)
        })();
        self.json_release_temporary(scratch);
        result
    }

    pub(in crate::baseline_interpreter) fn dispatch_fetch_request_method(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let method = builtin.display_name();
        if !REQUEST_METHODS.contains(&method) {
            return Err(fetch_state_error("a method that Request does not have"));
        }
        let receiver = receiver.unwrap_or(Value::Undefined);
        let id = match &receiver {
            Value::Object(id)
                if self
                    .heap
                    .get(id.0 as usize)
                    .is_some_and(|object| object.fetch_request_slots().is_some()) =>
            {
                Some(*id)
            }
            _ => None,
        };
        let mut label = match id {
            Some(id) => self.fetch_receiver_label(id, args, receiver_register)?,
            None => self
                .join_arg_range_label(args)?
                .join(&self.json_parse_context_label()?),
        };
        if let Some(register) = receiver_register {
            label = label.join(self.get_register_label(register)?);
        }
        let mut owned_promise = None;
        let mut resolution_committed = false;
        let outcome = self.scoped_conversion(|core| {
            core.json_observe_label(label.clone())?;
            let pins = core.gc_pin_network_values([receiver.clone()]);
            let result = (|| {
                if method == "clone" {
                    let id = id.ok_or_else(illegal_invocation)?;
                    core.ensure_fetch_body_usable(Some(module), id, "unusable")?;
                    let copy = core.clone_fetch_request(id, &label)?;
                    core.gc_pin_network_values([Value::Object(copy)]);
                    core.clone_fetch_body_stream(Some(module), id, copy, &label)?;
                    return Ok(Value::Object(copy));
                }
                let promise = core.create_promise()?;
                owned_promise = Some(promise);
                core.gc_pin_network_values([Value::Promise(promise.0)]);
                let completed = match id {
                    Some(id) => core.consume_fetch_body_promise(
                        module,
                        id,
                        method,
                        promise,
                        label,
                        &mut resolution_committed,
                    ),
                    None => core.complete_fetch_promise(
                        Some(module),
                        promise,
                        Err(illegal_invocation()),
                        label,
                    ),
                };
                resolution_committed |= completed.is_ok();
                completed
            })();
            let result = core.finish_fetch_object_result(result);
            core.gc_unpin_network_values(pins);
            result
        });
        if outcome.is_err()
            && !resolution_committed
            && let Some(promise) = owned_promise
        {
            self.discard_unpublished_fetch_promise(promise)?;
        }
        outcome
    }
}
