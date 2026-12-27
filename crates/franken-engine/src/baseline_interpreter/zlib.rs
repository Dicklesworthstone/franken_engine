//! `node:zlib` on the interpreter's side: the options, the functions that work
//! on a whole input, the state of the streams, and the errors of both.
//!
//! `zlib_module.js` makes the stream classes out of `builtin:ZlibStream*`. The
//! state of a stream lives in `zlib_streams`, which no property shows. What a
//! stream has been fed keeps its label there, and every output joins it.

pub(super) mod codec;
mod constants;

use super::*;
use codec::{BrotliSettings, Codec, Failure, Mode, NodeError, Settings, Then, run_to_end};

type ResultOf<T> = Result<T, InterpreterError>;

/// The names that `zlib_module.js` exports, in Node's order.
pub(super) const EXPORTS: [&str; 47] = [
    "crc32",
    "Deflate",
    "Inflate",
    "Gzip",
    "Gunzip",
    "DeflateRaw",
    "InflateRaw",
    "Unzip",
    "BrotliCompress",
    "BrotliDecompress",
    "ZstdCompress",
    "ZstdDecompress",
    "deflate",
    "deflateSync",
    "gzip",
    "gzipSync",
    "deflateRaw",
    "deflateRawSync",
    "unzip",
    "unzipSync",
    "inflate",
    "inflateSync",
    "gunzip",
    "gunzipSync",
    "inflateRaw",
    "inflateRawSync",
    "brotliCompress",
    "brotliCompressSync",
    "brotliDecompress",
    "brotliDecompressSync",
    "zstdCompress",
    "zstdCompressSync",
    "zstdDecompress",
    "zstdDecompressSync",
    "createDeflate",
    "createInflate",
    "createDeflateRaw",
    "createInflateRaw",
    "createGzip",
    "createGunzip",
    "createUnzip",
    "createBrotliCompress",
    "createBrotliDecompress",
    "createZstdCompress",
    "createZstdDecompress",
    "constants",
    "codes",
];

/// The largest window of a stream.
const MAX_OUTPUT: usize = MAX_WHOLE_TRANSFORM_BYTES as usize;
/// Node's default and least `chunkSize`.
const DEFAULT_CHUNK: usize = 16 * 1024;
const LEAST_CHUNK: f64 = 64.0;
/// Node's default `maxOutputLength`.
const NO_LIMIT: f64 = MAX_SAFE_INTEGER as f64;
/// One entry of `zlib_streams` without its codec, dictionary and label.
const STREAM_BASE_BYTES: u64 = 512;

/// The options of one call or stream, read once.
struct Call {
    settings: Settings,
    dictionary: Option<Value>,
    chunk_size: usize,
    flush: u8,
    finish_flush: u8,
    max_output: f64,
    refuses_rest: bool,
    /// The labels of the arguments and of all that was read through them.
    label: Label,
}

/// The state of one stream object of `node:zlib`.
pub(super) struct ZlibStream {
    settings: Settings,
    /// Opened by the first write, as many streams never get one.
    codec: Option<Codec>,
    /// The first byte of the input: a Brotli decoder's window depends on it.
    head: Option<u8>,
    total_in: u64,
    /// The bytes of the last write that the codec has not taken.
    left: usize,
    label: Label,
    /// What `codec` has been admitted for.
    codec_bytes: u64,
}

impl ZlibStream {
    pub(super) fn memory_bytes(&self) -> u64 {
        STREAM_BASE_BYTES
            .saturating_add(MEMORY_ESTIMATE_MAP_ENTRY_BYTES)
            // The decoder keeps a second copy of the dictionary.
            .saturating_add(2 * self.settings.dictionary_len() as u64)
            .saturating_add(InterpreterCore::estimate_label_bytes(&self.label))
            .saturating_add(self.codec_bytes)
    }
}

fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Int(number) => Some(*number as f64),
        Value::Float(number) => Some(number.inner()),
        _ => None,
    }
}

fn work_units(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(ZLIB_WORK_UNIT_BYTES).max(1)
}

impl InterpreterCore {
    // -- Options -------------------------------------------------------------

    pub(super) fn zlib_constants(&mut self) -> ResultOf<Value> {
        let entries = constants::CONSTANTS.map(|(name, value)| (name, js_number_to_value(value)));
        Ok(Value::Object(
            self.alloc_readonly_constants_object(&entries)?,
        ))
    }

    /// Read `options` as the constructor of Node's stream class does, for a
    /// call with the arguments `args`.
    fn zlib_call(
        &mut self,
        module: Option<&Ir3Module>,
        mode: Mode,
        options: &Value,
        args: RegRange,
    ) -> ResultOf<Call> {
        let mut call = Call {
            settings: Settings::new(mode),
            dictionary: None,
            chunk_size: DEFAULT_CHUNK,
            flush: 0,
            finish_flush: mode.finish(),
            max_output: NO_LIMIT,
            refuses_rest: false,
            label: Label::Public,
        };
        if !matches!(options, Value::Undefined | Value::Null) {
            let end = args.start.saturating_add(args.count);
            let observation = self.begin_property_observation(args.start..end)?;
            let pins = self.gc_pin_network_values([]);
            let read = self.read_zlib_options(module, options, &mut call);
            self.gc_unpin_network_values(pins);
            self.finish_property_read_observation(observation, read)?;
            if let Some(observed) = self.take_pending_hostcall_result_label() {
                call.label = observed;
            }
        }
        call.label = call.label.join(&self.crypto_invocation_label(args)?);
        if let Some(Value::Object(dictionary)) = &call.dictionary
            && let Some(stored) = self.binary_storage_label_ref(*dictionary)
        {
            call.label = call.label.join(stored);
        }
        Ok(call)
    }

    fn zlib_option(
        &mut self,
        module: Option<&Ir3Module>,
        options: &Value,
        name: &str,
    ) -> ResultOf<Value> {
        match (options, module) {
            (Value::Object(id), _) => self.crypto_key_generation_option(module, Some(*id), name),
            (_, Some(module)) => {
                let key = RuntimePropertyKey::String(JsString::from(name));
                self.get_v(module, options, &key)
            }
            _ => Ok(Value::Undefined),
        }
    }

    fn read_zlib_options(
        &mut self,
        module: Option<&Ir3Module>,
        options: &Value,
        call: &mut Call,
    ) -> ResultOf<()> {
        let mode = call.settings.mode;
        if mode.is_brotli() {
            let params = self.zlib_option(module, options, "params")?;
            call.settings.brotli = self.read_brotli_params(module, &params, mode)?;
        } else {
            let bits = self.zlib_option(module, options, "windowBits")?;
            // A decoder may leave the size to the header.
            let from_header = matches!(mode, Mode::Inflate | Mode::Gunzip | Mode::Unzip)
                && (matches!(bits, Value::Undefined | Value::Null) || number(&bits) == Some(0.0));
            call.settings.window_bits = if from_header {
                0
            } else {
                // 8 exists for a zlib header, not for that of gzip.
                let least = if mode == Mode::Gzip { 9.0 } else { 8.0 };
                self.zlib_number("options.windowBits", &bits, least, Some(15.0))?
                    .map_or(15, |bits| bits as u8)
            };
            for (name, least, most, setting) in [
                ("level", -1.0, 9.0, &mut call.settings.level),
                ("memLevel", 1.0, 9.0, &mut call.settings.mem_level),
                ("strategy", 0.0, 4.0, &mut call.settings.strategy),
            ] {
                let value = self.zlib_option(module, options, name)?;
                let subject = format!("options.{name}");
                if let Some(value) = self.zlib_number(&subject, &value, least, Some(most))? {
                    *setting = value as i32;
                }
            }
            let dictionary = self.zlib_option(module, options, "dictionary")?;
            if !matches!(dictionary, Value::Undefined) {
                if self.crypto_binary_view_range(&dictionary, true).is_err() {
                    return Err(self.key_type_error(
                        &Label::Public,
                        "\"options.dictionary\" property",
                        "an instance of Buffer, TypedArray, DataView, or ArrayBuffer",
                        &dictionary,
                    ));
                }
                self.gc_pin_network_values([dictionary.clone()]);
                call.dictionary = Some(dictionary);
            }
        }
        let chunk_size = self.zlib_option(module, options, "chunkSize")?;
        if let Some(size) = self.zlib_number("options.chunkSize", &chunk_size, LEAST_CHUNK, None)? {
            call.chunk_size = (size as usize).min(MAX_OUTPUT);
        }
        let last = if mode.is_brotli() { 3.0 } else { 5.0 };
        for (name, setting) in [
            ("flush", &mut call.flush),
            ("finishFlush", &mut call.finish_flush),
        ] {
            let value = self.zlib_option(module, options, name)?;
            let subject = format!("options.{name}");
            if let Some(value) = self.zlib_number(&subject, &value, 0.0, Some(last))? {
                *setting = value as u8;
            }
        }
        let most = self.zlib_option(module, options, "maxOutputLength")?;
        if let Some(most) =
            self.zlib_number("options.maxOutputLength", &most, 1.0, Some(NO_LIMIT))?
        {
            call.max_output = most.trunc();
        }
        match self.zlib_option(module, options, "rejectGarbageAfterEnd")? {
            Value::Undefined => {}
            Value::Bool(refuses) => call.refuses_rest = refuses,
            other => {
                return Err(self.key_type_error(
                    &Label::Public,
                    "\"options.rejectGarbageAfterEnd\" property",
                    "of type boolean",
                    &other,
                ));
            }
        }
        Ok(())
    }

    /// Node's `checkRangesOrGetDefault`: `None` for `undefined` and NaN.
    fn zlib_number(
        &mut self,
        subject: &str,
        value: &Value,
        least: f64,
        most: Option<f64>,
    ) -> ResultOf<Option<f64>> {
        if matches!(value, Value::Undefined) {
            return Ok(None);
        }
        let Some(number) = number(value) else {
            return Err(self.key_type_error(
                &Label::Public,
                &format!("\"{subject}\" property"),
                "of type number",
                value,
            ));
        };
        if number.is_nan() {
            return Ok(None);
        }
        let wanted = if number.is_infinite() {
            "a finite number".to_string()
        } else if number >= least && most.is_none_or(|most| number <= most) {
            return Ok(Some(number));
        } else {
            match most {
                Some(most) => format!(">= {least} and <= {most}"),
                None => format!(">= {least}"),
            }
        };
        Err(self.key_error(
            &Label::Public,
            "RangeError",
            "ERR_OUT_OF_RANGE",
            format!(
                "The value of \"{subject}\" is out of range. It must be {wanted}. Received {}",
                node_out_of_range_received(number)
            ),
        ))
    }

    /// `options.params`, whose keys are the numbers of `BROTLI_PARAM_*`.
    fn read_brotli_params(
        &mut self,
        module: Option<&Ir3Module>,
        params: &Value,
        mode: Mode,
    ) -> ResultOf<BrotliSettings> {
        let id = match params {
            Value::Object(id) => id,
            // The keys of a text are its places, and no character is a number.
            Value::Str(text) if !text.is_empty() => {
                let first = JsString::from_code_units(&text.code_units_vec()[..1]);
                return Err(self.key_type_error(
                    &Label::Public,
                    "\"options.params[key]\" property",
                    "of type number",
                    &Value::Str(first),
                ));
            }
            _ => return Ok(BrotliSettings::default()),
        };
        self.gc_pin_network_values([params.clone()]);
        let mut values = [None; 9];
        for key in self.proxy_own_enumerable_string_keys(module, *id)? {
            let index = primitive_conversion::string_number(&key);
            let slot = values
                .get_mut(index as usize)
                .filter(|slot| index >= 0.0 && index.fract() == 0.0 && slot.is_none());
            let Some(slot) = slot else {
                return Err(self.key_error(
                    &Label::Public,
                    "RangeError",
                    "ERR_BROTLI_INVALID_PARAM",
                    format!("{key} is not a valid Brotli parameter"),
                ));
            };
            let value = self.iterator_protocol_property(
                module,
                *id,
                &RuntimePropertyKey::String(key),
                params.clone(),
            )?;
            let value = match &value {
                Value::Bool(value) => f64::from(u8::from(*value)),
                other => match number(other) {
                    Some(value) => value,
                    None => {
                        return Err(self.key_type_error(
                            &Label::Public,
                            "\"options.params[key]\" property",
                            "of type number",
                            other,
                        ));
                    }
                },
            };
            // -1 is Node's mark for a parameter that is not given.
            *slot = Some(Self::js_to_uint32(value)).filter(|value| *value != u32::MAX);
        }
        // Without this check a decoder would silently ignore what an encoder's
        // parameter asks for, and the windows of up to 1 GiB are not supported.
        let refused = match mode {
            Mode::BrotliDecode => {
                values[1].is_some_and(|large| large != 0) || values[2..].iter().any(Option::is_some)
            }
            _ => values[6].is_some_and(|large| large != 0),
        };
        if refused {
            return Err(self.key_error(
                &Label::Public,
                "Error",
                "ERR_ZLIB_INITIALIZATION_FAILED",
                "Initialization failed",
            ));
        }
        if mode == Mode::BrotliDecode {
            return Ok(BrotliSettings::default());
        }
        let [
            mode,
            quality,
            window,
            block,
            no_literal_contexts,
            size_hint,
            ..,
        ] = values;
        Ok(BrotliSettings {
            mode,
            quality,
            window,
            block,
            no_literal_contexts,
            size_hint,
        })
    }

    /// A copy of the bytes that `value`, a view or an ArrayBuffer, shows.
    fn zlib_copied_bytes(&self, value: &Value) -> ResultOf<Vec<u8>> {
        let (buffer, start, length) = self.crypto_binary_view_range(value, true)?;
        Ok(self
            .buffer_backing(buffer)?
            .bytes
            .get(start..start + length)
            .unwrap_or_default()
            .to_vec())
    }

    // -- The functions that work on a whole input ------------------------------

    /// What a call costs before it starts. The output of a decompression is
    /// charged when it is there, as nothing says how much it will be.
    pub(super) fn zlib_work_cost(
        input_len: usize,
        dictionary_len: usize,
        compress: bool,
        level: i32,
    ) -> u64 {
        let input = work_units(input_len.saturating_add(dictionary_len));
        if !compress {
            return input;
        }
        input
            .saturating_mul(level.max(1) as u64)
            .saturating_add(work_units(
                zlib_rs::compress_bound(input_len).saturating_add(32),
            ))
    }

    pub(super) fn charge_zlib_work(&mut self, work_cost: u64) -> ResultOf<()> {
        let Some(next_executed) = self
            .instructions_executed
            .checked_add(work_cost)
            .filter(|&next| next <= self.config.instruction_budget)
        else {
            return Err(InterpreterError::BudgetExhausted {
                executed: self.instructions_executed,
                budget: self.config.instruction_budget,
            });
        };
        self.instructions_executed = next_executed;
        Ok(())
    }

    pub(super) fn dispatch_zlib_hostcall(
        &mut self,
        module: Option<&Ir3Module>,
        cap: &str,
        args: RegRange,
    ) -> ResultOf<Value> {
        let (mode, asynchronous) = match cap {
            "builtin:ZlibCrc32" => return self.zlib_crc32(args),
            "builtin:ZlibGzipSync" => (Mode::Gzip, false),
            "builtin:ZlibGunzipSync" => (Mode::Gunzip, false),
            "builtin:ZlibDeflateSync" => (Mode::Deflate, false),
            "builtin:ZlibInflateSync" => (Mode::Inflate, false),
            "builtin:ZlibDeflateRawSync" => (Mode::DeflateRaw, false),
            "builtin:ZlibInflateRawSync" => (Mode::InflateRaw, false),
            "builtin:ZlibUnzipSync" => (Mode::Unzip, false),
            "builtin:ZlibBrotliCompressSync" => (Mode::BrotliEncode, false),
            "builtin:ZlibBrotliDecompressSync" => (Mode::BrotliDecode, false),
            "builtin:ZlibGzip" => (Mode::Gzip, true),
            "builtin:ZlibGunzip" => (Mode::Gunzip, true),
            "builtin:ZlibDeflate" => (Mode::Deflate, true),
            "builtin:ZlibInflate" => (Mode::Inflate, true),
            "builtin:ZlibDeflateRaw" => (Mode::DeflateRaw, true),
            "builtin:ZlibInflateRaw" => (Mode::InflateRaw, true),
            "builtin:ZlibUnzip" => (Mode::Unzip, true),
            "builtin:ZlibBrotliCompress" => (Mode::BrotliEncode, true),
            "builtin:ZlibBrotliDecompress" => (Mode::BrotliDecode, true),
            _ => {
                return Err(InterpreterError::InternalError {
                    details: format!("unknown zlib builtin {cap}"),
                });
            }
        };
        let argument = |core: &Self, index| -> ResultOf<Value> {
            Ok(core.builtin_arg(args, index)?.unwrap_or(Value::Undefined))
        };
        let mut options = argument(self, 1)?;
        let callback = match asynchronous {
            true if options.is_callable() => {
                Some(std::mem::replace(&mut options, Value::Undefined))
            }
            true => Some(argument(self, 2)?),
            false => None,
        };
        let call = self.zlib_call(module, mode, &options, args)?;
        let callback = callback
            .map(|callback| self.crypto_callback(&callback, &call.label))
            .transpose()?;

        let input = argument(self, 0)?;
        let input_len = match &input {
            Value::Str(text) => text.len(),
            Value::Undefined | Value::Null if asynchronous => 0,
            input => match self.crypto_binary_view_range(input, true) {
                Ok((_, _, length)) => length,
                Err(_) => {
                    let (subject, expected) = if asynchronous {
                        ("\"chunk\" argument", "Buffer, TypedArray, or DataView")
                    } else {
                        (
                            "\"buffer\" argument",
                            "Buffer, TypedArray, DataView, or ArrayBuffer",
                        )
                    };
                    return Err(self.key_type_error(
                        &call.label,
                        subject,
                        &format!("of type string or an instance of {expected}"),
                        input,
                    ));
                }
            },
        };
        let dictionary_len = match &call.dictionary {
            Some(dictionary) => self.crypto_binary_view_range(dictionary, true)?.2,
            None => 0,
        };
        let head = match &input {
            Value::Object(_) if input_len > 0 => {
                let (buffer, start, _) = self.crypto_binary_view_range(&input, true)?;
                self.buffer_backing(buffer)?.bytes.get(start).copied()
            }
            Value::Str(text) => text.as_bytes().first().copied(),
            _ => None,
        };
        // Prove the worst physical peak before the first copy of anything the
        // program can size, and before any work: input and dictionary copies,
        // the codec, the metadata of the published Buffer, and all retained and
        // temporary label clones. The output gets half of what is left, as it
        // is copied when it grows and when its Buffer is made.
        let beside_output = (input_len as u64)
            .saturating_add(dictionary_len as u64)
            .saturating_add(call.settings.state_bytes(input_len as u64, head))
            .saturating_add(ZLIB_IO_CHUNK_BYTES as u64)
            .saturating_add(ZLIB_PUBLICATION_METADATA_BYTES)
            .saturating_add(Self::estimate_label_bytes(&call.label).saturating_mul(3));
        self.check_temporary_memory_budget(beside_output)?;
        let budget = self.config.max_total_memory_bytes;
        let left = budget
            .saturating_sub(self.estimated_memory_bytes)
            .saturating_sub(beside_output)
            / 2;
        // The program can catch the error of a larger output, so this limit
        // depends on the budget alone. What is left of the memory can depend
        // on protected data, so using that up ends the run, as it does anywhere.
        let most = (budget / 4).min(MAX_BUFFER_BYTES);
        let wanted = call.max_output.min(most as f64) as u64;
        let limit = wanted.min(left) as usize;
        self.charge_zlib_work(Self::zlib_work_cost(
            input_len,
            dictionary_len,
            mode.compresses(),
            call.settings.effort(),
        ))?;
        let mut settings = call.settings;
        settings.dictionary = call
            .dictionary
            .as_ref()
            .map(|dictionary| self.zlib_copied_bytes(dictionary))
            .transpose()?;
        let input = match &input {
            Value::Str(text) => text.as_bytes().to_vec(),
            Value::Object(_) => self.zlib_copied_bytes(&input)?,
            _ => Vec::new(),
        };
        let result = run_to_end(
            &settings,
            &input,
            call.finish_flush,
            limit,
            ZLIB_IO_CHUNK_BYTES,
            &mut |produced| {
                if mode.compresses() {
                    return Ok(());
                }
                if self
                    .config
                    .cancellation_token
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled)
                {
                    return Err(InterpreterError::Cancelled);
                }
                self.charge_zlib_work(work_units(produced))
            },
        );
        let input_len = input.len();
        // The codec is gone. Release the copies before the output is published,
        // which needs only the output and the Buffer at the same time.
        drop(input);
        drop(settings);

        let error = match result {
            Ok((_, used)) if call.refuses_rest && used < input_len => NodeError {
                name: "TypeError",
                errno: None,
                code: "ERR_TRAILING_JUNK_AFTER_STREAM_END".to_string(),
                message: "Trailing junk found after the end of the compressed stream".to_string(),
            },
            Ok((bytes, _)) => return self.publish_zlib_output(bytes, callback, call.label),
            Err(Failure::Data(error)) => error,
            Err(Failure::OutputLimit) if (limit as u64) < wanted => {
                let requested = self
                    .estimated_memory_bytes
                    .saturating_add(beside_output)
                    .saturating_add((limit as u64).saturating_add(1).saturating_mul(2));
                return Err(self.memory_budget_error(requested, self.heap_object_count_u32()));
            }
            // Beyond the engine's own cap this is a limit of the engine.
            Err(Failure::OutputLimit) if callback.is_none() && call.max_output > wanted as f64 => {
                return Err(self.zlib_output_limit_error(limit));
            }
            Err(Failure::OutputLimit) => NodeError {
                name: "RangeError",
                errno: None,
                code: "ERR_BUFFER_TOO_LARGE".to_string(),
                message: format!("Cannot create a Buffer larger than {limit} bytes"),
            },
            Err(Failure::Resource(error)) => return Err(error),
        };
        match callback {
            None => Err(self.zlib_sync_error(&error, &call.label)),
            Some(callback) => self.schedule_zlib_error_callback(callback, &error, call.label),
        }
    }

    fn publish_zlib_output(
        &mut self,
        bytes: Vec<u8>,
        callback: Option<u32>,
        label: Label,
    ) -> ResultOf<Value> {
        let previous_heap_len = self.heap.len();
        let previous_estimated_bytes = self.estimated_memory_bytes;
        let value = self.alloc_zlib_buffer(&bytes, bytes.capacity(), &label, callback.is_none())?;
        drop(bytes);
        let Some(callback) = callback else {
            return Ok(value);
        };
        if let Err(error) =
            self.schedule_io_callback_with_label(callback, vec![Value::Null, value], label)
        {
            self.rollback_heap_to_len(previous_heap_len);
            self.estimated_memory_bytes = previous_estimated_bytes;
            return Err(error);
        }
        Ok(Value::Undefined)
    }

    pub(super) fn alloc_zlib_buffer(
        &mut self,
        bytes: &[u8],
        live_output_capacity: usize,
        label: &Label,
        publish_hostcall_label: bool,
    ) -> ResultOf<Value> {
        let label_bytes = Self::estimate_label_bytes(label);
        let live_temporary_bytes = u64::try_from(live_output_capacity)
            .unwrap_or(u64::MAX)
            // One backing label and, for synchronous calls, one pending-result
            // label can both be retained while the codec output Vec is live.
            // A third charge covers the temporary clones used by the joins.
            .saturating_add(label_bytes.saturating_mul(3));
        let live_temporary_bytes =
            usize::try_from(live_temporary_bytes).map_err(|_| InterpreterError::RangeError {
                message: "zlib temporary memory exceeds accounting range".to_string(),
            })?;
        let previous_heap_len = self.heap.len();
        let previous_estimated_bytes = self.estimated_memory_bytes;
        let result = (|| {
            let object_id =
                self.alloc_fresh_buffer_object(bytes.len(), Some(bytes), live_temporary_bytes)?;
            self.join_binary_storage_label(object_id, label)?;
            if publish_hostcall_label {
                self.replace_pending_hostcall_result_label(Some(label.clone()))?;
            }
            Ok(Value::Object(object_id))
        })();
        if result.is_err() {
            self.rollback_heap_to_len(previous_heap_len);
            self.estimated_memory_bytes = previous_estimated_bytes;
        }
        result
    }

    // -- Errors ----------------------------------------------------------------

    pub(super) fn zlib_output_limit_error(&self, limit: usize) -> InterpreterError {
        InterpreterError::RangeError {
            message: format!("zlib output exceeds the engine limit of {limit} bytes for one call"),
        }
    }

    /// What Node's own code refuses has no `errno`, and its text shows the
    /// `code`. That of the codecs has one.
    fn zlib_error_prototype(&mut self, error: &NodeError) -> ResultOf<ObjectId> {
        if error.errno.is_some() {
            self.ensure_builtin_prototype(error.name)
        } else {
            self.node_error_prototype(error.name, &error.code)
        }
    }

    pub(super) fn zlib_error_object(&mut self, error: &NodeError) -> ResultOf<Value> {
        let prototype = self.zlib_error_prototype(error)?;
        let id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(id, error.name, error.message.clone())?;
        if let Some(errno) = error.errno {
            self.set_object_property(id, "errno".to_string(), Value::Int(i64::from(errno)))?;
        }
        self.set_object_property(id, "code".to_string(), Value::str(&error.code))?;
        Ok(Value::Object(id))
    }

    pub(super) fn zlib_sync_error(&mut self, error: &NodeError, label: &Label) -> InterpreterError {
        // Which error it is, and that there is one, depends on the data.
        if let Err(refused) = self.raise_run_label(label) {
            return refused;
        }
        // Materialize the shared prototype outside the transaction so a
        // rollback can never leave builtin_prototypes pointing past heap.len().
        if let Err(refused) = self.zlib_error_prototype(error) {
            return refused;
        }
        let dominant_label = if label > &self.pending_exception_label {
            label
        } else {
            &self.pending_exception_label
        };
        if let Err(refused) =
            self.check_temporary_memory_budget(Self::estimate_label_bytes(dominant_label))
        {
            return refused;
        }
        let next_pending_label = dominant_label.clone();
        let previous_label_bytes = Self::estimate_label_bytes(&self.pending_exception_label);
        let next_label_bytes = Self::estimate_label_bytes(&next_pending_label);
        let previous_heap_len = self.heap.len();
        let previous_estimated_bytes = self.estimated_memory_bytes;
        let thrown = self.zlib_error_object(error).and_then(|thrown| {
            self.apply_memory_component_delta(previous_label_bytes, next_label_bytes)?;
            Ok(thrown)
        });
        let thrown = match thrown {
            Ok(thrown) => thrown,
            Err(refused) => {
                self.rollback_heap_to_len(previous_heap_len);
                self.estimated_memory_bytes = previous_estimated_bytes;
                return refused;
            }
        };
        self.pending_exception = Some(thrown.clone());
        self.pending_exception_label = next_pending_label;
        InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        }
    }

    pub(super) fn schedule_zlib_error_callback(
        &mut self,
        callback: u32,
        error: &NodeError,
        invocation_label: Label,
    ) -> ResultOf<Value> {
        // Keep the canonical Error prototype outside the rollback boundary;
        // builtin_prototypes must never retain an ObjectId truncated below.
        self.zlib_error_prototype(error)?;
        let previous_heap_len = self.heap.len();
        let previous_estimated_bytes = self.estimated_memory_bytes;
        let scheduled = self.zlib_error_object(error).and_then(|error| {
            self.schedule_io_callback_with_label(callback, vec![error], invocation_label)
        });
        if let Err(refused) = scheduled {
            self.rollback_heap_to_len(previous_heap_len);
            self.estimated_memory_bytes = previous_estimated_bytes;
            return Err(refused);
        }
        Ok(Value::Undefined)
    }

    // -- Streams ---------------------------------------------------------------

    pub(super) fn zlib_streams_memory_bytes(&self) -> u64 {
        Self::saturating_sum(self.zlib_streams.values().map(ZlibStream::memory_bytes))
    }

    pub(super) fn clear_zlib_execution_state(&mut self) {
        let released_bytes = self.zlib_streams_memory_bytes();
        self.zlib_streams.clear();
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released_bytes);
    }

    /// The operations of `zlib_module.js` on the state of one stream. All but
    /// the first take the handle that `Open` has returned.
    pub(super) fn dispatch_zlib_stream(
        &mut self,
        module: Option<&Ir3Module>,
        cap: &str,
        args: RegRange,
    ) -> ResultOf<Value> {
        if cap == "builtin:ZlibStreamOpen" {
            return self.open_zlib_stream(module, args);
        }
        let id = match self.builtin_arg(args, 0)? {
            Some(Value::Object(id)) if self.zlib_streams.contains_key(&id) => id,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "an open zlib stream".to_string(),
                    got: "another value".to_string(),
                });
            }
        };
        match cap {
            "builtin:ZlibStreamWrite" => self.write_zlib_stream(id, args),
            "builtin:ZlibStreamLeft" => {
                let stream = &self.zlib_streams[&id];
                let (left, label) = (stream.left, stream.label.clone());
                self.replace_pending_hostcall_result_label(Some(label))?;
                Ok(Value::Int(left as i64))
            }
            "builtin:ZlibStreamParams" => {
                let level = self.zlib_stream_number(args, 1)? as i32;
                let strategy = self.zlib_stream_number(args, 2)? as i32;
                let label = self.crypto_invocation_label(args)?;
                self.join_zlib_stream_label(id, &label)?;
                if let Some(stream) = self.zlib_streams.get_mut(&id) {
                    stream.settings.level = level;
                    stream.settings.strategy = strategy;
                    if let Some(codec) = &mut stream.codec {
                        codec.set_level(level);
                    }
                }
                Ok(Value::Undefined)
            }
            "builtin:ZlibStreamReset" => {
                if let Some(stream) = self.zlib_streams.get_mut(&id) {
                    let released_bytes = std::mem::take(&mut stream.codec_bytes);
                    stream.codec = None;
                    stream.head = None;
                    stream.total_in = 0;
                    stream.left = 0;
                    self.estimated_memory_bytes =
                        self.estimated_memory_bytes.saturating_sub(released_bytes);
                }
                Ok(Value::Undefined)
            }
            "builtin:ZlibStreamClose" => {
                if let Some(stream) = self.zlib_streams.remove(&id) {
                    self.estimated_memory_bytes = self
                        .estimated_memory_bytes
                        .saturating_sub(stream.memory_bytes());
                }
                Ok(Value::Undefined)
            }
            _ => Err(InterpreterError::InternalError {
                details: format!("unknown zlib builtin {cap}"),
            }),
        }
    }

    /// An argument that `zlib_module.js` has made a number.
    fn zlib_stream_number(&self, args: RegRange, index: u32) -> ResultOf<f64> {
        self.builtin_arg(args, index)?
            .as_ref()
            .and_then(number)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "a number for a zlib stream".to_string(),
                got: "another value".to_string(),
            })
    }

    fn join_zlib_stream_label(&mut self, id: ObjectId, label: &Label) -> ResultOf<()> {
        let Some(stream) = self.zlib_streams.get(&id) else {
            return Ok(());
        };
        let joined = stream.label.join(label);
        let previous_bytes = Self::estimate_label_bytes(&stream.label);
        self.apply_memory_component_delta(previous_bytes, Self::estimate_label_bytes(&joined))?;
        if let Some(stream) = self.zlib_streams.get_mut(&id) {
            stream.label = joined;
        }
        Ok(())
    }

    /// `(mode, options)`. The handle also shows the options that belong to the
    /// stream object and not to the codec.
    fn open_zlib_stream(&mut self, module: Option<&Ir3Module>, args: RegRange) -> ResultOf<Value> {
        let mode = self.zlib_stream_number(args, 0)?;
        let mode = Mode::from_number(mode as i64).ok_or_else(|| InterpreterError::TypeError {
            expected: "the number of a zlib codec".to_string(),
            got: "another number".to_string(),
        })?;
        let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let call = self.zlib_call(module, mode, &options, args)?;
        let mut settings = call.settings;
        if let Some(dictionary) = &call.dictionary {
            let length = self.crypto_binary_view_range(dictionary, true)?.2;
            self.check_temporary_memory_budget(length as u64)?;
            settings.dictionary = Some(self.zlib_copied_bytes(dictionary)?);
        }
        let members = [
            ("chunkSize", js_number_to_value(call.chunk_size as f64)),
            ("flush", Value::Int(i64::from(call.flush))),
            ("finishFlush", Value::Int(i64::from(call.finish_flush))),
            ("maxOutputLength", js_number_to_value(call.max_output)),
            ("rejectGarbageAfterEnd", Value::Bool(call.refuses_rest)),
            ("level", Value::Int(i64::from(settings.level))),
            ("strategy", Value::Int(i64::from(settings.strategy))),
        ];
        let stream = ZlibStream {
            settings,
            codec: None,
            head: None,
            total_in: 0,
            left: 0,
            label: call.label.clone(),
            codec_bytes: 0,
        };
        let previous_heap_len = self.heap.len();
        let previous_estimated_bytes = self.estimated_memory_bytes;
        let result = (|| {
            let id = self.alloc_object_with_properties(&members)?;
            self.apply_memory_component_delta(0, stream.memory_bytes())?;
            self.replace_pending_hostcall_result_label(Some(call.label))?;
            Ok(id)
        })();
        match result {
            Ok(id) => {
                self.zlib_streams.insert(id, stream);
                Ok(Value::Object(id))
            }
            Err(refused) => {
                self.rollback_heap_to_len(previous_heap_len);
                self.estimated_memory_bytes = previous_estimated_bytes;
                Err(refused)
            }
        }
    }

    /// `(handle, bytes, offset, flush, room)`: at most `room` bytes of output.
    /// If there are as many, the codec may have more, for the same input from
    /// where it stopped (`ZlibStreamLeft`).
    fn write_zlib_stream(&mut self, id: ObjectId, args: RegRange) -> ResultOf<Value> {
        let input = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let (buffer, start, length) = self.crypto_binary_view_range(&input, true)?;
        let offset = (self.zlib_stream_number(args, 2)? as usize).min(length);
        let flush = self.zlib_stream_number(args, 3)? as u8;
        let room = (self.zlib_stream_number(args, 4)? as usize).clamp(1, MAX_OUTPUT);
        let (start, end) = (start + offset, start + length);
        let label = self.crypto_invocation_label(args)?;
        self.join_zlib_stream_label(id, &label)?;
        let first = self.buffer_backing(buffer)?.bytes.get(start..end);
        let first = first.and_then(|bytes| bytes.first().copied());
        let Some(stream) = self.zlib_streams.get(&id) else {
            return Ok(Value::Undefined);
        };
        let label = stream.label.clone();
        let head = stream.head.or(first);
        let total_in = stream.total_in.saturating_add((end - start) as u64);
        let codec_bytes = stream.settings.state_bytes(total_in, head);
        let previous_bytes = stream.codec_bytes;
        self.check_temporary_memory_budget(
            codec_bytes
                .saturating_sub(previous_bytes)
                .saturating_add((room as u64).saturating_mul(2))
                .saturating_add(ZLIB_PUBLICATION_METADATA_BYTES)
                .saturating_add(Self::estimate_label_bytes(&label).saturating_mul(4)),
        )?;
        self.apply_memory_component_delta(previous_bytes, codec_bytes)?;
        // The codec leaves the table for the calls, which read the input where
        // it is stored.
        let Some(mut stream) = self.zlib_streams.remove(&id) else {
            return Ok(Value::Undefined);
        };
        stream.head = head;
        stream.codec_bytes = codec_bytes;
        let result = self.step_zlib_stream(&mut stream, buffer, start..end, flush, room);
        self.zlib_streams.insert(id, stream);
        match result {
            Ok(bytes) => self.alloc_zlib_buffer(&bytes, bytes.capacity(), &label, true),
            Err(Failure::Data(error)) => Err(self.zlib_sync_error(&error, &label)),
            Err(Failure::Resource(error)) => Err(error),
            Err(Failure::OutputLimit) => Err(self.zlib_output_limit_error(room)),
        }
    }

    fn step_zlib_stream(
        &mut self,
        stream: &mut ZlibStream,
        buffer: ObjectId,
        input: std::ops::Range<usize>,
        flush: u8,
        room: usize,
    ) -> Result<Vec<u8>, Failure> {
        let codec = match &mut stream.codec {
            Some(codec) => codec,
            none => none.insert(Codec::open(&stream.settings)?),
        };
        let mode = stream.settings.mode;
        let effort = if mode.compresses() {
            stream.settings.effort().max(1) as u64
        } else {
            1
        };
        let std::ops::Range { mut start, end } = input;
        let mut output = Vec::new();
        let mut made = 0;
        stream.left = end - start;
        while made < room {
            if self
                .config
                .cancellation_token
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                return Err(InterpreterError::Cancelled.into());
            }
            if made == output.len() {
                output.resize((made + ZLIB_IO_CHUNK_BYTES).min(room), 0);
            }
            // No more than one piece of work goes ahead of its charge.
            let piece_end = end.min(start + ZLIB_IO_CHUNK_BYTES);
            let last = piece_end == end;
            let piece = self
                .buffer_backing(buffer)?
                .bytes
                .get(start..piece_end)
                .unwrap_or_default();
            let step = codec.step(piece, &mut output[made..], if last { flush } else { 0 })?;
            start += step.consumed;
            made += step.produced;
            stream.total_in += step.consumed as u64;
            stream.left = end - start;
            self.charge_zlib_work(
                work_units(step.consumed)
                    .saturating_mul(effort)
                    .saturating_add(work_units(step.produced)),
            )?;
            match step.then {
                Then::Ended => break,
                Then::Continues => {}
                Then::Waits if made == output.len() => {}
                Then::Waits if !last && step.consumed > 0 => {}
                Then::Waits if last && flush == mode.finish() => {
                    return Err(NodeError::cut_short().into());
                }
                Then::Waits => break,
            }
        }
        output.truncate(made);
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream object's codec as `zlib_module.js` drives it.
    struct Stream {
        core: InterpreterCore,
        handle: Value,
    }

    impl Stream {
        fn open(mut core: InterpreterCore, mode: Mode, options: Value) -> Self {
            let number = (1..=9)
                .find(|number| Mode::from_number(*number) == Some(mode))
                .expect("a mode of Node");
            let handle = call(&mut core, "Open", &[Value::Int(number), options]).expect("open");
            Self { core, handle }
        }

        fn call(&mut self, name: &str, args: &[Value]) -> ResultOf<Value> {
            let mut all = vec![self.handle.clone()];
            all.extend_from_slice(args);
            call(&mut self.core, name, &all)
        }

        /// One write: the bytes that came out and how many went in.
        fn write(&mut self, input: &Value, offset: usize, flush: u8, room: usize) -> Vec<u8> {
            let number = |number: usize| Value::Int(number as i64);
            let output = self
                .call(
                    "Write",
                    &[
                        input.clone(),
                        number(offset),
                        number(flush.into()),
                        number(room),
                    ],
                )
                .expect("write");
            self.core
                .bytes_for_buffer_like(&output)
                .expect("output bytes")
        }

        fn left(&mut self) -> usize {
            match self.call("Left", &[]) {
                Ok(Value::Int(left)) => left as usize,
                other => panic!("a number of bytes, got {other:?}"),
            }
        }

        /// Everything that `bytes` give, `room` bytes at a time.
        fn all(&mut self, bytes: &[u8], flush: u8, room: usize) -> Vec<u8> {
            let input = Value::Object(self.core.alloc_buffer_from_bytes(bytes).expect("input"));
            let (mut output, mut offset) = (Vec::new(), 0);
            loop {
                let part = self.write(&input, offset, flush, room);
                output.extend_from_slice(&part);
                offset = bytes.len() - self.left();
                if part.len() < room {
                    return output;
                }
            }
        }

        fn assert_accounted(&self) {
            assert_eq!(
                self.core.estimated_memory_bytes(),
                self.core.recompute_estimated_memory_bytes()
            );
        }
    }

    fn new_core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "zlib-streams");
        core.sync_estimated_memory_bytes().expect("memory");
        core
    }

    fn call(core: &mut InterpreterCore, name: &str, args: &[Value]) -> ResultOf<Value> {
        for (reg, value) in args.iter().enumerate() {
            core.write_reg_with_label(reg as u32, value.clone(), Label::Public)?;
        }
        let args = RegRange {
            start: 0,
            count: args.len() as u32,
        };
        core.dispatch_zlib_stream(None, &format!("builtin:ZlibStream{name}"), args)
    }

    #[test]
    fn a_stream_keeps_its_codec_between_writes_and_counts_its_memory() {
        let input = b"a stream that is fed in parts ".repeat(4000);
        for (compress, decompress) in [
            (Mode::Gzip, Mode::Gunzip),
            (Mode::BrotliEncode, Mode::BrotliDecode),
        ] {
            let mut stream = Stream::open(new_core(), compress, Value::Undefined);
            stream.assert_accounted();
            let empty = stream.core.zlib_streams_memory_bytes();
            let mut packed = stream.all(&input[..50_000], 0, 1000);
            stream.assert_accounted();
            assert!(stream.core.zlib_streams_memory_bytes() > empty + 64 * 1024);
            packed.extend(stream.all(&input[50_000..], 0, 1000));
            packed.extend(stream.all(&[], compress.finish(), 1000));
            assert_eq!(stream.left(), 0);

            // A reset forgets the data, and with it the memory of the codec.
            stream.call("Reset", &[]).expect("reset");
            assert_eq!(stream.core.zlib_streams_memory_bytes(), empty);
            stream.assert_accounted();
            assert!(!stream.all(b"other", compress.finish(), 1000).is_empty());
            stream.call("Close", &[]).expect("close");
            assert_eq!(stream.core.zlib_streams_memory_bytes(), 0);
            stream.assert_accounted();
            assert!(matches!(
                stream.call("Left", &[]),
                Err(InterpreterError::TypeError { .. })
            ));

            let mut reader = Stream::open(stream.core, decompress, Value::Undefined);
            let mut plain = Vec::new();
            for part in packed.chunks(77) {
                plain.extend(reader.all(part, 0, 16_384));
                reader.assert_accounted();
            }
            plain.extend(reader.all(&[], decompress.finish(), 16_384));
            assert_eq!(plain, input, "{compress:?}");
        }
    }

    #[test]
    fn what_a_stream_was_fed_labels_everything_that_comes_out_later() {
        let mut stream = Stream::open(new_core(), Mode::Deflate, Value::Undefined);
        assert_eq!(
            stream.core.pending_hostcall_result_label,
            Some(Label::Public)
        );
        stream.all(b"public", 2, 1000);
        assert_eq!(
            stream.core.pending_hostcall_result_label,
            Some(Label::Public)
        );
        let secret = stream.core.alloc_buffer_from_bytes(b"secret").unwrap();
        stream
            .core
            .join_binary_storage_label(secret, &Label::Secret)
            .unwrap();
        stream.write(&Value::Object(secret), 0, 0, 1000);
        // The bytes, the size of the rest and the bytes of later public input.
        assert_eq!(
            stream.core.pending_hostcall_result_label,
            Some(Label::Secret)
        );
        stream.left();
        assert_eq!(
            stream.core.pending_hostcall_result_label,
            Some(Label::Secret)
        );
        let public = stream.core.alloc_buffer_from_bytes(b"public").unwrap();
        let output = stream
            .call(
                "Write",
                &[
                    Value::Object(public),
                    Value::Int(0),
                    Value::Int(4),
                    Value::Int(1000),
                ],
            )
            .unwrap();
        let Value::Object(output) = output else {
            panic!("a Buffer");
        };
        assert_eq!(stream.core.binary_storage_label(output), Label::Secret);
        stream.assert_accounted();
    }

    #[test]
    fn a_stream_refuses_before_it_takes_memory_or_work() {
        let mut stream = Stream::open(new_core(), Mode::Gzip, Value::Undefined);
        let input = Value::Object(
            stream
                .core
                .alloc_buffer_from_bytes(&[b'a'; 100_000])
                .unwrap(),
        );
        let arguments = [input, Value::Int(0), Value::Int(4), Value::Int(16_384)];
        let before = stream.core.estimated_memory_bytes();
        stream.core.config.max_total_memory_bytes = before + 100_000;
        assert!(matches!(
            stream.call("Write", &arguments),
            Err(InterpreterError::MemoryBudgetExceeded { .. })
        ));
        assert_eq!(stream.core.estimated_memory_bytes(), before);
        stream.assert_accounted();
        stream.core.config.max_total_memory_bytes = u64::MAX;
        stream.core.config.instruction_budget = stream.core.instructions_executed + 5;
        assert!(matches!(
            stream.call("Write", &arguments),
            Err(InterpreterError::BudgetExhausted { .. })
        ));
        stream.assert_accounted();
    }

    #[test]
    fn a_bad_stream_throws_the_error_of_node() {
        let mut stream = Stream::open(new_core(), Mode::Inflate, Value::Undefined);
        let input = Value::Object(stream.core.alloc_buffer_from_bytes(b"not zlib").unwrap());
        assert!(matches!(
            stream.call(
                "Write",
                &[input, Value::Int(0), Value::Int(0), Value::Int(100)]
            ),
            Err(InterpreterError::UncaughtException { .. })
        ));
        let Some(Value::Object(error)) = stream.core.pending_exception.take() else {
            panic!("a guest error");
        };
        let properties = &stream.core.heap[error.0 as usize].properties;
        assert_eq!(properties.get("code"), Some(&Value::str("Z_DATA_ERROR")));
        assert_eq!(properties.get("errno"), Some(&Value::Int(-3)));
        assert_eq!(
            properties.get("message"),
            Some(&Value::str("incorrect header check"))
        );
    }
}
