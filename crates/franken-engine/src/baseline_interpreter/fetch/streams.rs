//! Fetch owns a canonical Web Stream once its body is exposed. The private
//! factory protocol reads the same lock, disturbance and queue state as public
//! readers, BYOB, tee and pipe operations; guest properties are never consulted.

use super::*;

const BODY_PROTOCOL: &str = "\0franken-engine/fetch-body-stream";
const STREAM_FACTORY: &str = "\0franken-engine/native-stream/web";

type FetchBodyParts<'a> = (&'a Option<Vec<u8>>, bool, Option<ObjectId>);

impl InterpreterCore {
    pub(in crate::baseline_interpreter) fn fetch_response_signal(
        &self,
        id: ObjectId,
    ) -> Option<ObjectId> {
        self.heap
            .get(id.0 as usize)
            .and_then(HeapObject::fetch_response_slots)
            .and_then(|slots| slots.signal)
    }

    pub(in crate::baseline_interpreter) fn retain_fetch_response_signal(
        &mut self,
        response: &Value,
        signal: ObjectId,
    ) -> Result<(), InterpreterError> {
        let Value::Object(id) = response else {
            return Err(InterpreterError::InternalError {
                details: "Fetch response lost its native object".to_string(),
            });
        };
        if self.heap[id.0 as usize].fetch_response_slots().is_none() {
            return Err(fetch_state_error("no response"));
        }
        self.mutate_heap(|heap| {
            if let Some(HostObjectSlots::FetchResponse(slots)) =
                heap[id.0 as usize].host_slots_mut()
            {
                slots.signal = Some(signal);
            }
        });
        self.gc_write_barrier(*id);
        Ok(())
    }

    fn watch_fetch_response_stream(
        &mut self,
        module: Option<&Ir3Module>,
        owner: ObjectId,
        stream: ObjectId,
    ) -> Result<(), InterpreterError> {
        if let Some(signal) = self.fetch_response_signal(owner) {
            self.json_observe_reachable_value(&Value::Object(signal))?;
            self.fetch_stream_operation(
                module,
                vec![
                    Value::str("watch"),
                    Value::Object(stream),
                    Value::Object(signal),
                ],
            )?;
        }
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn watch_fetch_upload_stream(
        &mut self,
        module: Option<&Ir3Module>,
        stream: ObjectId,
        signal: ObjectId,
    ) -> Result<(), InterpreterError> {
        self.json_observe_reachable_value(&Value::Object(signal))?;
        self.fetch_stream_operation(
            module,
            vec![
                Value::str("watchUpload"),
                Value::Object(stream),
                Value::Object(signal),
            ],
        )?;
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn extract_fetch_stream_body(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        if !self.is_authenticated_readable_stream_body(module, value)? {
            return Ok(None);
        }
        let Value::Object(stream) = value else {
            return Err(InterpreterError::InternalError {
                details: "authenticated ReadableStream is not an object".to_string(),
            });
        };
        if self.fetch_stream_state(module, *stream)? & 3 != 0 {
            return Err(fetch_type_error(
                "Response body object should not be disturbed or locked",
            ));
        }
        Ok(Some(*stream))
    }

    fn fetch_body_parts(&self, id: ObjectId) -> Result<FetchBodyParts<'_>, InterpreterError> {
        match self
            .heap
            .get(id.0 as usize)
            .and_then(|object| object.host_slots())
        {
            Some(HostObjectSlots::FetchResponse(slots)) => {
                Ok((&slots.body, slots.body_used, slots.body_stream))
            }
            Some(HostObjectSlots::FetchRequest(slots)) => {
                Ok((&slots.body, slots.body_used, slots.body_stream))
            }
            _ => Err(fetch_state_error("no request and no response")),
        }
    }

    pub(in crate::baseline_interpreter) fn fetch_body_stream_id(
        &self,
        id: ObjectId,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        self.fetch_body_parts(id).map(|(_, _, stream)| stream)
    }

    fn set_fetch_body_stream(&mut self, id: ObjectId, stream: ObjectId) {
        self.mutate_heap(|heap| match heap[id.0 as usize].host_slots_mut() {
            Some(HostObjectSlots::FetchResponse(slots)) => slots.body_stream = Some(stream),
            Some(HostObjectSlots::FetchRequest(slots)) => slots.body_stream = Some(stream),
            _ => unreachable!("authenticated Fetch body"),
        });
        self.gc_write_barrier(id);
    }

    fn fetch_stream_operation(
        &mut self,
        module: Option<&Ir3Module>,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        let module = module.ok_or_else(|| InterpreterError::InternalError {
            details: "Fetch stream operation requires its executing module".to_string(),
        })?;
        self.with_gc_nested_request(arguments.clone(), |core| {
            core.call_web_stream_protocol(module, BODY_PROTOCOL, arguments)
        })
    }

    /// Keep the authenticated Blob live across lazy initialization and the
    /// reader constructor. Each call creates an independent pull cursor.
    pub(in crate::baseline_interpreter) fn create_blob_stream(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        text: bool,
    ) -> Result<Value, InterpreterError> {
        let pins = self.gc_pin_network_values([receiver.clone()]);
        let result = (|| {
            let args = vec![receiver, Value::Bool(text)];
            let value = self.with_gc_nested_request(args.clone(), |core| {
                core.call_web_stream_protocol(module, blob::STREAM_KEY, args)
            })?;
            let Value::Object(stream) = value else {
                return Err(InterpreterError::InternalError {
                    details: "private Blob reader returned a non-object".to_string(),
                });
            };
            self.join_object_mutation_label(stream, &self.json_parse_context_label()?)?;
            Ok(value)
        })();
        self.gc_unpin_network_values(pins);
        result
    }

    fn call_web_stream_protocol(
        &mut self,
        module: &Ir3Module,
        name: &'static str,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        self.source_builtin_module(module, NativeBuiltinModule::StreamWeb, None)?;
        let carrier = self
            .builtin_prototypes
            .get(STREAM_FACTORY)
            .copied()
            .ok_or_else(|| InterpreterError::InternalError {
                details: "native stream factory lost its private carrier".to_string(),
            })?;
        let key = RuntimePropertyKey::String(JsString::from(name));
        let protocol = self.heap[carrier.0 as usize]
            .own_runtime_property_value(&key)
            .filter(Value::is_callable)
            .ok_or_else(|| InterpreterError::InternalError {
                details: format!("native stream factory lost its private protocol {name:?}"),
            })?;
        let retained = self.own_stored_runtime_property_label(carrier, &key);
        self.json_observe_label(retained)?;
        let label = self.json_parse_context_label()?;
        self.preflight_inline_method_call_with_argument_label(
            Some(module),
            &protocol,
            arguments.len(),
            Some(&label),
        )?;
        let (result, label) = self.invoke_inline_method_call_with_argument_label_preflighted(
            Some(module),
            protocol,
            Value::Undefined,
            arguments,
            Some(label),
        )?;
        self.json_observe_label(label)?;
        self.observe_scoped_callback_result()?;
        Ok(result)
    }

    /// Whether a Fetch object has a body and whether it was used, and the
    /// body's stream once a program asked for it, for printing them. Without
    /// `module` the stream is not asked. The call allows no collection: the
    /// formatter holds values that nothing else keeps.
    pub(in crate::baseline_interpreter) fn fetch_body_summary(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
    ) -> Result<(bool, bool, Option<ObjectId>), InterpreterError> {
        let (body, used, stream) = self.fetch_body_parts(id)?;
        let has_body = body.is_some();
        let disturbed = match (stream, module) {
            (Some(stream), Some(module)) if !used => {
                let state = self.call_web_stream_protocol(
                    module,
                    BODY_PROTOCOL,
                    vec![Value::str("state"), Value::Object(stream)],
                )?;
                matches!(state, Value::Int(state) if state & 2 != 0)
            }
            _ => false,
        };
        Ok((has_body, used || disturbed, stream))
    }

    fn fetch_stream_state(
        &mut self,
        module: Option<&Ir3Module>,
        stream: ObjectId,
    ) -> Result<i64, InterpreterError> {
        match self
            .fetch_stream_operation(module, vec![Value::str("state"), Value::Object(stream)])?
        {
            Value::Int(state) => Ok(state),
            _ => Err(InterpreterError::InternalError {
                details: "private Fetch stream state is not an integer".to_string(),
            }),
        }
    }

    /// Refuse a body that was read or has a reader, with the text `refusal`.
    pub(in crate::baseline_interpreter) fn ensure_fetch_body_usable(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        refusal: &str,
    ) -> Result<(), InterpreterError> {
        self.json_observe_reachable_value(&Value::Object(id))?;
        let (_, used, stream) = self.fetch_body_parts(id)?;
        // Observe stream state even when the native flag is already set: the
        // lock/disturbance decision can have acquired newer private provenance.
        let state = match stream {
            Some(stream) => self.fetch_stream_state(module, stream)?,
            None => 0,
        };
        if used || state & 3 != 0 {
            return Err(fetch_type_error(refusal));
        }
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn fetch_stream_body_getter(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        self.scoped_conversion(|core| {
            let pins = core.gc_pin_network_values([Value::Object(id)]);
            let result = (|| {
                core.json_observe_reachable_value(&Value::Object(id))?;
                let (body, used, stream) = core.fetch_body_parts(id)?;
                if name == "bodyUsed" {
                    let disturbed = match stream {
                        Some(stream) => core.fetch_stream_state(Some(module), stream)? & 2 != 0,
                        None => false,
                    };
                    return Ok(Value::Bool(used || disturbed));
                }
                if let Some(stream) = stream {
                    core.watch_fetch_response_stream(Some(module), id, stream)?;
                    return Ok(Value::Object(stream));
                }
                let Some(body) = body else {
                    return Ok(Value::Null);
                };
                // A used buffered body can still have an admitted MIME task.
                // Materialize its closed, locked stream without stealing the
                // bytes retained by that task.
                let length = if used { 0 } else { body.len() };
                core.fetch_charge_bytes(length)?;
                core.json_reserve_temporary(length as u64)?;
                let result = (|| {
                    let bytes = if used {
                        Vec::new()
                    } else {
                        core.fetch_body_parts(id)?
                            .0
                            .as_ref()
                            .expect("non-null body")
                            .clone()
                    };
                    let payload = core.alloc_uint8_array_from_bytes(&bytes)?;
                    core.gc_pin_network_values([Value::Object(payload)]);
                    let label = core.json_parse_context_label()?;
                    core.join_object_mutation_label(payload, &label)?;
                    core.join_binary_storage_label(payload, &label)?;
                    let value = core.fetch_stream_operation(
                        Some(module),
                        vec![
                            Value::str("create"),
                            Value::Object(payload),
                            Value::Bool(used),
                        ],
                    )?;
                    let Value::Object(stream) = value else {
                        return Err(InterpreterError::InternalError {
                            details: "private Fetch stream creation returned a non-object"
                                .to_string(),
                        });
                    };
                    core.gc_pin_network_values([Value::Object(stream)]);
                    let label = core.json_parse_context_label()?;
                    core.join_object_mutation_label(stream, &label)?;
                    core.join_object_mutation_label(id, &label)?;
                    core.watch_fetch_response_stream(Some(module), id, stream)?;
                    // All allocation and guest execution precede publication.
                    if !used {
                        core.apply_memory_component_delta(length as u64, 0)?;
                        core.mutate_heap(|heap| match heap[id.0 as usize].host_slots_mut() {
                            Some(HostObjectSlots::FetchResponse(slots)) => {
                                slots.body = Some(Vec::new())
                            }
                            Some(HostObjectSlots::FetchRequest(slots)) => {
                                slots.body = Some(Vec::new())
                            }
                            _ => unreachable!("authenticated Fetch body"),
                        });
                    }
                    core.set_fetch_body_stream(id, stream);
                    Ok(Value::Object(stream))
                })();
                core.json_release_temporary(length as u64);
                result
            })();
            let result = core.finish_fetch_object_result(result);
            core.gc_unpin_network_values(pins);
            result
        })
    }

    pub(in crate::baseline_interpreter) fn clone_fetch_body_stream(
        &mut self,
        module: Option<&Ir3Module>,
        original: ObjectId,
        copy: ObjectId,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        let Some(stream) = self.fetch_body_stream_id(original)? else {
            return Ok(());
        };
        let observed = self.json_parse_context_label()?;
        let label = self.clone_dominant_label_with_temporary_budget(label, &observed, 0)?;
        self.join_object_mutation_label(original, &label)?;
        self.join_object_mutation_label(copy, &label)?;
        let pair = self.fetch_stream_operation(
            module,
            vec![
                Value::str("tee"),
                Value::Object(stream),
                Value::BuiltinFunction(BuiltinFunction::static_hostcall("builtin:StructuredClone")),
            ],
        )?;
        let Value::Object(pair) = pair else {
            return Err(InterpreterError::InternalError {
                details: "private Fetch tee returned a non-object".to_string(),
            });
        };
        self.gc_pin_network_values([Value::Object(pair)]);
        let left =
            self.heap[pair.0 as usize].own_runtime_property_value(&RuntimePropertyKey::from("0"));
        let right =
            self.heap[pair.0 as usize].own_runtime_property_value(&RuntimePropertyKey::from("1"));
        let (Some(Value::Object(left)), Some(Value::Object(right))) = (left, right) else {
            return Err(InterpreterError::InternalError {
                details: "private Fetch tee omitted its branches".to_string(),
            });
        };
        self.watch_fetch_response_stream(module, original, left)?;
        self.watch_fetch_response_stream(module, copy, right)?;
        self.set_fetch_body_stream(original, left);
        self.set_fetch_body_stream(copy, right);
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn transfer_fetch_body_stream(
        &mut self,
        module: Option<&Ir3Module>,
        original: ObjectId,
        copy: ObjectId,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        let Some(stream) = self.fetch_body_stream_id(original)? else {
            return Ok(());
        };
        let observed = self.json_parse_context_label()?;
        let label = self.clone_dominant_label_with_temporary_budget(label, &observed, 0)?;
        self.join_object_mutation_label(original, &label)?;
        self.join_object_mutation_label(copy, &label)?;
        let value = self
            .fetch_stream_operation(module, vec![Value::str("transfer"), Value::Object(stream)])?;
        let Value::Object(stream) = value else {
            return Err(InterpreterError::InternalError {
                details: "private Fetch transfer returned a non-object".to_string(),
            });
        };
        self.set_fetch_body_stream(copy, stream);
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn start_fetch_stream_read(
        &mut self,
        module: &Ir3Module,
        id: ObjectId,
        method: &str,
        promise: crate::promise_model::PromiseHandle,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        self.ensure_fetch_body_usable(Some(module), id, BODY_WAS_READ)?;
        let stream =
            self.fetch_body_stream_id(id)?
                .ok_or_else(|| InterpreterError::InternalError {
                    details: "Fetch stream read has no stream".to_string(),
                })?;
        self.watch_fetch_response_stream(Some(module), id, stream)?;
        let signal = if method == "@fetch" {
            self.heap[id.0 as usize]
                .fetch_request_slots()
                .map(|slots| slots.signal)
        } else {
            None
        };
        self.join_object_mutation_label(id, label)?;
        self.join_pending_promise_label(promise, label)?;
        self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        self.fetch_stream_operation(
            Some(module),
            vec![
                Value::str("consume"),
                Value::Object(stream),
                Value::BuiltinFunction(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::FetchBodyStreamComplete,
                )),
                Value::Object(id),
                Value::str(method),
                Value::Promise(promise.0),
                signal.map_or(Value::Undefined, Value::Object),
            ],
        )?;
        self.mutate_heap(|heap| match heap[id.0 as usize].host_slots_mut() {
            Some(HostObjectSlots::FetchResponse(slots)) => slots.body_used = true,
            Some(HostObjectSlots::FetchRequest(slots)) => slots.body_used = true,
            _ => unreachable!("authenticated Fetch body"),
        });
        Ok(())
    }

    pub(in crate::baseline_interpreter) fn complete_fetch_stream_read(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (Value::Object(id), Value::Str(method), Value::Promise(promise), Value::Bool(success)) = (
            self.arg_or_undefined(args, 0)?,
            self.arg_or_undefined(args, 1)?,
            self.arg_or_undefined(args, 2)?,
            self.arg_or_undefined(args, 3)?,
        ) else {
            return Err(InterpreterError::InternalError {
                details: "private Fetch stream completion lost its continuation".to_string(),
            });
        };
        let value = self.arg_or_undefined(args, 4)?;
        let method = method
            .as_str()
            .ok_or_else(|| InterpreterError::InternalError {
                details: "private Fetch stream completion has an invalid method".to_string(),
            })?;
        self.scoped_conversion(|core| {
            core.json_observe_label(core.join_arg_range_label(args)?)?;
            core.json_observe_reachable_value(&Value::Object(id))?;
            core.json_observe_reachable_value(&value)?;
            let label = core.json_parse_context_label()?;
            let promise = crate::promise_model::PromiseHandle(promise);
            if !success {
                let error = core.throw_guest_value(value, label.clone())?;
                core.complete_fetch_promise(Some(module), promise, Err(error), label)?;
                return Ok(Value::Undefined);
            }
            let mut scratch = 0;
            let completed = (|| {
                // The private reader returns its own authentic Uint8Array.
                let Value::Object(bytes) = value else {
                    return Err(InterpreterError::InternalError {
                        details: "private Fetch stream reader returned non-bytes".to_string(),
                    });
                };
                if !core.heap[bytes.0 as usize]
                    .typed_array
                    .as_deref()
                    .is_some_and(|view| view.kind.type_name() == "Uint8Array")
                {
                    return Err(InterpreterError::InternalError {
                        details: "private Fetch stream reader returned a non-byte view".to_string(),
                    });
                }
                let (bytes, _) =
                    core.fetch_request_body(Some(module), Value::Object(bytes), &mut scratch)?;
                let bytes = bytes.expect("non-null internal byte view");
                let length = bytes.len() as u64;
                core.fetch_charge_bytes(bytes.len())?;
                let previous = core
                    .fetch_body_parts(id)?
                    .0
                    .as_ref()
                    .map_or(0, |body| body.len() as u64);
                core.join_object_mutation_label(id, &label)?;
                core.apply_memory_component_delta(previous, length)?;
                core.mutate_heap(|heap| match heap[id.0 as usize].host_slots_mut() {
                    Some(HostObjectSlots::FetchResponse(slots)) => slots.body = Some(bytes),
                    Some(HostObjectSlots::FetchRequest(slots)) => slots.body = Some(bytes),
                    _ => unreachable!("authenticated Fetch body"),
                });
                if method == "@fetch" {
                    // As for a request without a stream: one that fails before
                    // it is sent got no answer.
                    let result = core.send_fetch_request_object(id, &mut scratch, true);
                    let settled = match result {
                        Ok(_) => label.join(&core.fetch_answer_floor(id)),
                        Err(_) => label.clone(),
                    };
                    return core.finish_fetch_request_dispatch(
                        Some(module),
                        promise,
                        result,
                        settled,
                    );
                }
                if matches!(method, "blob" | "formData") {
                    core.schedule_fetch_blob_task(id, method, promise, &label)?;
                    return Ok(Value::Promise(promise.0));
                }
                let result = core.consume_fetch_body_inner(Some(module), id, method, &label, true);
                core.complete_fetch_promise(Some(module), promise, result, label.clone())
            })();
            core.json_release_temporary(scratch);
            if let Err(error) = completed {
                core.complete_fetch_promise(Some(module), promise, Err(error), label)?;
            }
            Ok(Value::Undefined)
        })
    }
}
