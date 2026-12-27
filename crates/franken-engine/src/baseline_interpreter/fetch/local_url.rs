//! Buffered local Fetch schemes. These never enter the network provider or
//! journal; the caller retains Fetch's existing authority and IFC gates. The
//! response comes from the URL, the request and the Blob it names, and has the
//! join of their labels.

use super::local_url_codec::{self as codec, DecodeError};
use super::*;

/// Node says this also about a blob.
const NO_DATA: &str = "failed to fetch the data URL";

impl InterpreterCore {
    pub(super) fn perform_local_fetch_request(
        &mut self,
        url: &Url,
        method: &str,
        headers: &[(String, String)],
        control: &FetchRequestControl,
    ) -> Result<Value, InterpreterError> {
        self.json_charge_work()?;
        self.check_fetch_abort_signal(control.signal)?;
        self.fetch_charge_bytes(url.as_str().len())?;
        let response = match url.scheme() {
            "data" => self.local_data_response(url, method)?,
            "blob" => self.local_blob_response(url, method, headers)?,
            _ => {
                return Err(InterpreterError::InternalError {
                    details: "local Fetch received a non-local URL".to_string(),
                });
            }
        };
        self.verify_fetch_response_integrity(&response, &control.integrity)?;
        self.retain_fetch_response_signal(&response, control.signal)?;
        Ok(response)
    }

    fn local_data_response(&mut self, url: &Url, method: &str) -> Result<Value, InterpreterError> {
        let Ok(parts) = codec::split_data_url(url.as_str()) else {
            return Err(self.fetch_failed(NO_DATA));
        };
        // The forgiving decoder holds UTF-16 input/sextets/output vectors.
        // MIME parsing additionally owns parameter strings and tree nodes.
        // Admit both before either parser allocates, including the eventual
        // response's retained bytes while these temporary copies are live.
        let scratch = (parts.payload.len() as u64)
            .saturating_mul(if parts.base64 { 8 } else { 2 })
            .saturating_add((parts.media_type.len() as u64).saturating_mul(64))
            .saturating_add(Self::estimate_string_bytes(url.as_str()))
            .saturating_add(4096);
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.fetch_charge_bytes(parts.media_type.len())?;
            self.fetch_charge_bytes(parts.payload.len())?;
            let mime_input = if parts.media_type.starts_with(';') {
                format!("text/plain{}", parts.media_type)
            } else {
                parts.media_type.to_string()
            };
            let content_type = mime::parse_mime_type(&mime_input)
                .map(mime::serialize_mime_type)
                .unwrap_or_else(|| "text/plain;charset=US-ASCII".to_string());
            let bytes =
                codec::decode_data_body(parts.payload, parts.base64).map_err(
                    |error| match error {
                        DecodeError::Allocation => {
                            self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                        }
                        DecodeError::InvalidUrl | DecodeError::InvalidBase64 => {
                            self.fetch_failed(NO_DATA)
                        }
                    },
                )?;
            self.json_charge_work()?;
            if bytes.len() as u64 > MAX_WHOLE_TRANSFORM_BYTES {
                return Err(InterpreterError::RangeError {
                    message: "data URL body exceeds the engine's bounded response capacity"
                        .to_string(),
                });
            }
            let label = self.json_parse_context_label()?;
            self.alloc_fetch_response(
                FetchResponseSlots {
                    status: 200,
                    status_text: "OK".to_string(),
                    url: url.as_str().to_string(),
                    headers: ObjectId(0),
                    body: (method != "HEAD").then_some(bytes),
                    body_used: false,
                    body_stream: None,
                    signal: None,
                    redirected: false,
                    response_type: default_fetch_response_type(),
                },
                vec![("content-type".to_string(), content_type)],
                true,
                &label,
            )
            .map(Value::Object)
        })();
        self.json_release_temporary(scratch);
        result
    }

    fn local_blob_response(
        &mut self,
        url: &Url,
        method: &str,
        headers: &[(String, String)],
    ) -> Result<Value, InterpreterError> {
        // Node has this text also for a URL that names no blob.
        const REFUSED: &str = "invalid method";
        if method != "GET" {
            return Err(self.fetch_failed(REFUSED));
        }
        let Some(blob) = self.registered_blob_url(url.as_str())? else {
            return Err(self.fetch_failed(REFUSED));
        };
        let (length, type_length) = self
            .blob_data(&Value::Object(blob))
            .map(|data| (data.bytes.len(), data.content_type.len()))
            .ok_or_else(|| InterpreterError::InternalError {
                details: "object URL registry lost its native Blob".to_string(),
            })?;
        let mut ranges = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("range"));
        let range = match ranges.next() {
            Some((_, range)) => {
                self.fetch_charge_bytes(range.len())?;
                if ranges.next().is_some() {
                    return Err(self.fetch_failed(NO_DATA));
                }
                let selected = codec::parse_blob_range(range, length);
                if selected.is_none() {
                    // Only the length of this blob can be what is wrong with a
                    // range that another one has.
                    let outside = codec::parse_blob_range(range, usize::MAX).is_some();
                    return Err(self.fetch_failed(if outside {
                        "Range start is greater than the blob's size."
                    } else {
                        NO_DATA
                    }));
                }
                selected
            }
            None => None,
        };
        let selected = range.unwrap_or(codec::ByteRange {
            start: 0,
            end: length,
            content_start: 0,
            content_end: length as i128 - 1,
        });
        let size = selected.end - selected.start;
        let scratch = (size as u64)
            .saturating_add((type_length as u64).saturating_mul(2))
            .saturating_add(Self::estimate_string_bytes(url.as_str()))
            .saturating_add(4096);
        self.json_reserve_temporary(scratch)?;
        let result = (|| {
            self.fetch_charge_bytes(size.saturating_add(type_length))?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(size)
                .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
            let data = self
                .blob_data(&Value::Object(blob))
                .expect("authenticated registry Blob");
            bytes.extend_from_slice(&data.bytes[selected.start..selected.end]);
            let mut fields = vec![
                ("content-length".to_string(), size.to_string()),
                ("content-type".to_string(), data.content_type.clone()),
            ];
            if range.is_some() {
                fields.push((
                    "content-range".to_string(),
                    format!(
                        "bytes {}-{}/{length}",
                        selected.content_start, selected.content_end
                    ),
                ));
            }
            self.json_charge_work()?;
            let label = self.json_parse_context_label()?;
            self.alloc_fetch_response(
                FetchResponseSlots {
                    status: if range.is_some() { 206 } else { 200 },
                    status_text: if range.is_some() {
                        "Partial Content"
                    } else {
                        "OK"
                    }
                    .to_string(),
                    url: url.as_str().to_string(),
                    headers: ObjectId(0),
                    body: Some(bytes),
                    body_used: false,
                    body_stream: None,
                    signal: None,
                    redirected: false,
                    response_type: default_fetch_response_type(),
                },
                fields,
                true,
                &label,
            )
            .map(Value::Object)
        })();
        self.json_release_temporary(scratch);
        result
    }

    pub(super) fn schedule_local_fetch_completion(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
        result: Result<Value, InterpreterError>,
        signal: ObjectId,
        label: Label,
    ) -> Result<(), InterpreterError> {
        // Fatal engine errors escape now; guest failures are captured by value
        // so an abort before the completion task can still take precedence.
        let (value, success, label) = match result {
            Ok(value) => (value, true, label),
            Err(error) => {
                let (reason, exception_label) = self.catchable_thrown_value(error)?;
                let label = self.join_owned_label_with_temporary_budget(label, &exception_label)?;
                let observed = self.json_parse_context_label()?;
                let label = self.join_owned_label_with_temporary_budget(label, &observed)?;
                (reason, false, label)
            }
        };
        self.fetch_charge_bytes(self.promise_reaction_callables.len().saturating_add(1))?;
        let callable = Value::BuiltinFunction(BuiltinFunction::new_kind(
            BuiltinFunctionKind::FetchLocalResponseComplete,
        ));
        let existing = self
            .promise_reaction_callables
            .iter()
            .find_map(|(handle, candidate)| (candidate == &callable).then_some(*handle));
        let handle = match existing {
            Some(handle) => handle,
            None => self.register_promise_reaction_callable(callable)?.0,
        };
        self.join_pending_promise_label(promise, &label)?;
        self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        self.schedule_io_callback_with_label(
            handle,
            vec![
                value,
                Value::Promise(promise.0),
                Value::Object(signal),
                Value::Bool(success),
            ],
            label,
        )
    }

    pub(in crate::baseline_interpreter) fn complete_local_fetch_task(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let value = self.arg_or_undefined(args, 0)?;
        let (Value::Promise(promise), Value::Object(signal), Value::Bool(success)) = (
            self.arg_or_undefined(args, 1)?,
            self.arg_or_undefined(args, 2)?,
            self.arg_or_undefined(args, 3)?,
        ) else {
            return Err(InterpreterError::InternalError {
                details: "local Fetch task lost its native completion state".to_string(),
            });
        };
        let promise = crate::promise_model::PromiseHandle(promise);
        self.scoped_conversion(|core| {
            core.json_observe_label(core.join_arg_range_label(args)?)?;
            core.json_observe_reachable_value(&value)?;
            core.json_charge_work()?;
            let aborted = core.check_fetch_abort_signal(signal);
            let label = core.json_parse_context_label()?;
            if let Err(error) = aborted {
                core.complete_fetch_promise(Some(module), promise, Err(error), label)?;
            } else if success {
                core.complete_fetch_promise(Some(module), promise, Ok(value), label)?;
            } else {
                core.join_into_pending_hostcall_result_label(Some(label.clone()))?;
                let reason = core.promise_value(&value)?;
                core.reject_promise(promise, reason, label)?;
            }
            // The task has consumed its queued arguments. Its Promise has
            // already been published; fatal completion errors remain engine
            // failures, as for the other native Fetch body tasks.
            Ok(Value::Undefined)
        })
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::NetworkEgress,
        ]
        .into_iter()
        .collect();
        InterpreterCore::new(config, "local-fetch-resources")
    }

    #[test]
    fn data_decode_refusals_release_only_owned_scratch_before_response_allocation() {
        let url = Url::parse(&format!("data:;base64,{}", "YWJj".repeat(1024))).unwrap();
        for mode in ["memory", "work", "cancel"] {
            let mut core = core();
            core.json_reserve_temporary(97).unwrap();
            let heap_before = core.heap.len();
            match mode {
                "memory" => core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 16,
                "work" => core.config.instruction_budget = core.instructions_executed,
                _ => {
                    let token = CancellationToken::new();
                    token.cancel();
                    core.config.cancellation_token = Some(token);
                }
            }
            let error = core
                .local_data_response(&url, "GET")
                .expect_err("local decoding must obey native resource admission");
            assert!(
                matches!(
                    error,
                    InterpreterError::MemoryBudgetExceeded { .. }
                        | InterpreterError::BudgetExhausted { .. }
                        | InterpreterError::Cancelled
                ),
                "{mode}: {error:?}"
            );
            assert_eq!(core.json_parse_temporary_bytes, 97);
            assert_eq!(core.heap.len(), heap_before);
            assert!(core.pending_exception.is_none());
        }
    }

    #[test]
    fn blob_copy_refusal_preserves_registered_bytes_and_outer_scratch() {
        for memory_limit in [false, true] {
            let mut core = core();
            let blob = core
                .alloc_blob(vec![23; 4096], "text/plain".to_string())
                .unwrap();
            core.seed_register(0, Value::Object(blob)).unwrap();
            let Value::Str(url) = core
                .url_create_object_url(RegRange { start: 0, count: 1 })
                .unwrap()
            else {
                panic!("object URL must be a string");
            };
            let url = Url::parse(url.as_ref()).unwrap();
            core.json_reserve_temporary(97).unwrap();
            let heap_before = core.heap.len();
            if memory_limit {
                core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 16;
            } else {
                core.config.instruction_budget = core.instructions_executed;
            }
            let error = core
                .local_blob_response(&url, "GET", &[])
                .expect_err("Blob response copying requires admission");
            assert!(
                matches!(
                    error,
                    InterpreterError::MemoryBudgetExceeded { .. }
                        | InterpreterError::BudgetExhausted { .. }
                ),
                "{error:?}"
            );
            assert_eq!(core.json_parse_temporary_bytes, 97);
            assert_eq!(core.heap.len(), heap_before);
            assert_eq!(
                core.blob_data(&Value::Object(blob)).unwrap().bytes,
                vec![23; 4096]
            );
            core.config.max_total_memory_bytes = u64::MAX;
            core.config.instruction_budget = u64::MAX;
            assert_eq!(core.registered_blob_url(url.as_str()).unwrap(), Some(blob));
            assert!(core.pending_exception.is_none());
        }
    }
}
