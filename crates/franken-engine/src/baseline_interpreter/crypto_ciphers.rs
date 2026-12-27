//! `crypto.createCipheriv` and `createDecipheriv`, the methods of what they
//! return, and `crypto.getCipherInfo`. The ciphers themselves are in
//! `crate::cipher_stream`.
//!
//! An update works out its output and the state after it first, and stores that
//! state last. What the call can need is admitted before any of it, so a call
//! that runs out of memory leaves the cipher as it was. A call that throws does
//! not: as in Node, an unknown or changed output encoding is noticed after the
//! text was taken.
//!
//! A cipher keeps the label of everything it was given. Its output carries that
//! label, and so does every error that can depend on it.

use super::*;
use crate::cipher_stream::{CipherError, CipherStream};

type ResultOf<T> = Result<T, InterpreterError>;

/// The length of a GCM tag for which no other was asked. Node 22 also takes
/// shorter ones without being asked, with a warning; Node 26 does not.
const TAG_BYTES: usize = 16;

pub(super) struct CipherRow {
    pub(super) name: &'static str,
    mode: CryptoCipherMode,
    key_bytes: usize,
    /// The number and the name that OpenSSL has for it.
    nid: i64,
    registered: &'static str,
}

const fn row(
    name: &'static str,
    mode: CryptoCipherMode,
    key_bytes: usize,
    nid: i64,
    registered: &'static str,
) -> CipherRow {
    CipherRow {
        name,
        mode,
        key_bytes,
        nid,
        registered,
    }
}

/// The supported ciphers, in the order of `getCiphers()`.
pub(super) static CIPHERS: [CipherRow; 18] = {
    use CryptoCipherMode::{Cbc, Ctr, Ecb, Gcm};
    [
        row("aes-128-cbc", Cbc, 16, 419, "aes-128-cbc"),
        row("aes-128-ctr", Ctr, 16, 904, "aes-128-ctr"),
        row("aes-128-ecb", Ecb, 16, 418, "aes-128-ecb"),
        row("aes-128-gcm", Gcm, 16, 895, "id-aes128-gcm"),
        row("aes-192-cbc", Cbc, 24, 423, "aes-192-cbc"),
        row("aes-192-ctr", Ctr, 24, 905, "aes-192-ctr"),
        row("aes-192-ecb", Ecb, 24, 422, "aes-192-ecb"),
        row("aes-192-gcm", Gcm, 24, 898, "id-aes192-gcm"),
        row("aes-256-cbc", Cbc, 32, 427, "aes-256-cbc"),
        row("aes-256-ctr", Ctr, 32, 906, "aes-256-ctr"),
        row("aes-256-ecb", Ecb, 32, 426, "aes-256-ecb"),
        row("aes-256-gcm", Gcm, 32, 901, "id-aes256-gcm"),
        row("aes128", Cbc, 16, 419, "aes-128-cbc"),
        row("aes192", Cbc, 24, 423, "aes-192-cbc"),
        row("aes256", Cbc, 32, 427, "aes-256-cbc"),
        row("id-aes128-gcm", Gcm, 16, 895, "id-aes128-gcm"),
        row("id-aes192-gcm", Gcm, 24, 898, "id-aes192-gcm"),
        row("id-aes256-gcm", Gcm, 32, 901, "id-aes256-gcm"),
    ]
};

/// A cipher before its `final`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveCipher {
    stream: CipherStream,
    /// `options.authTagLength`.
    tag_bytes: Option<usize>,
    /// What `setAuthTag` was given.
    pub(super) expected_tag: Option<Zeroizing<Vec<u8>>>,
    /// The ciphertext of a GCM decipher. Its plaintext must not be seen before
    /// `final` has checked the tag, so nothing is decrypted until then.
    withheld: Zeroizing<Vec<u8>>,
    decoder: Option<OutputDecoder>,
}

/// The encoding that the output was first asked for, and the bytes that do not
/// make a whole character in it yet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OutputDecoder {
    encoding: &'static str,
    rest: Zeroizing<Vec<u8>>,
}

impl ActiveCipher {
    /// What it adds to the engine's own bookkeeping.
    pub(super) fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.withheld.capacity())
            .saturating_add(self.expected_tag.as_ref().map_or(0, |tag| tag.capacity()))
            .saturating_add(self.unfinished_character_bytes())
    }

    pub(super) fn direction(&self) -> CryptoCipherDirection {
        self.stream.direction()
    }

    fn unfinished_character_bytes(&self) -> usize {
        self.decoder
            .as_ref()
            .map_or(0, |decoder| decoder.rest.capacity())
    }

    /// The capacity that `withheld` needs for `added` more bytes. It at least
    /// doubles, so many small updates do not copy the text each time.
    fn withheld_capacity(&self, added: usize) -> usize {
        let needed = self.withheld.len().saturating_add(added);
        if needed <= self.withheld.capacity() {
            self.withheld.capacity()
        } else {
            needed.max(self.withheld.capacity().saturating_mul(2))
        }
    }

    fn withhold(&mut self, text: &[u8]) {
        let capacity = self.withheld_capacity(text.len());
        if capacity > self.withheld.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.withheld);
            self.withheld = grown;
        }
        self.withheld.extend_from_slice(text);
    }
}

/// What the last argument of `update` and `final` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WantedOutput {
    Buffer,
    Text(&'static str),
    Unknown,
}

impl WantedOutput {
    fn of(value: &Value) -> Self {
        match value {
            Value::Str(name) if matches!(name.as_str(), Some("" | "buffer")) => Self::Buffer,
            Value::Str(name) => InterpreterCore::crypto_canonical_buffer_encoding(name)
                .map_or(Self::Unknown, Self::Text),
            value if value.is_truthy() => Self::Unknown,
            _ => Self::Buffer,
        }
    }
}

/// Output on its way to the program.
enum Decoded {
    Buffer(Zeroizing<Vec<u8>>),
    Text(&'static str, Zeroizing<Vec<u8>>),
    /// The encoding asked for does not exist.
    Unknown,
    /// Another one was asked for before.
    Changed(&'static str),
}

/// The part of `output` that can be given out in the encoding asked for, and
/// the decoder after it. `last`: there is no more, so nothing is kept back.
fn decode(
    decoder: Option<&OutputDecoder>,
    output: Zeroizing<Vec<u8>>,
    wanted: WantedOutput,
    last: bool,
) -> (Decoded, Option<OutputDecoder>) {
    let encoding = match (wanted, decoder) {
        (WantedOutput::Buffer, _) => return (Decoded::Buffer(output), decoder.cloned()),
        (WantedOutput::Unknown, _) => return (Decoded::Unknown, decoder.cloned()),
        (WantedOutput::Text(encoding), Some(before)) if before.encoding != encoding => {
            return (Decoded::Changed(before.encoding), decoder.cloned());
        }
        (WantedOutput::Text(encoding), _) => encoding,
    };
    let (text, rest) = InterpreterCore::crypto_encoded_stream_chunk(
        decoder.map_or(&[], |decoder| &decoder.rest),
        &output,
        encoding,
        last,
    );
    (
        Decoded::Text(encoding, text),
        Some(OutputDecoder { encoding, rest }),
    )
}

/// The code and the reason that OpenSSL gives for the end of a text it cannot
/// decrypt.
fn openssl_reason(error: CipherError) -> Option<(&'static str, &'static str, &'static str)> {
    match error {
        CipherError::WrongFinalBlockLength => Some((
            "ERR_OSSL_WRONG_FINAL_BLOCK_LENGTH",
            "1C80006B",
            "wrong final block length",
        )),
        CipherError::BadDecrypt => Some(("ERR_OSSL_BAD_DECRYPT", "1C800064", "bad decrypt")),
        _ => None,
    }
}

fn wide(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

impl InterpreterCore {
    pub(super) fn crypto_create_cipher(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        direction: CryptoCipherDirection,
    ) -> ResultOf<Value> {
        self.observe_arguments(None, args, |core| core.read_cipher(module, args, direction))
    }

    /// The arguments are read and refused in Node's order.
    fn read_cipher(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        direction: CryptoCipherDirection,
    ) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let name = self.key_arg(args, 0)?;
        let Value::Str(name) = &name else {
            return Err(self.key_type_error(
                &label,
                "\"cipher\" argument",
                "of type string",
                &name,
            ));
        };
        let options = self.key_arg(args, 3)?;
        let encoding = self.cipher_encoding_option(module, &options, &label)?;
        let key = self.key_arg(args, 1)?;
        let key = self.crypto_symmetric_key_argument(&key, &encoding, &label)?;
        let iv = self.key_arg(args, 2)?;
        let iv = match &iv {
            Value::Null => Zeroizing::new(Vec::new()),
            iv if self.is_text_or_bytes(iv) => self.key_bytes(iv, None, &label)?,
            iv => {
                return Err(self.key_type_error(
                    &label,
                    "\"iv\" argument",
                    crypto_keys::KEY_TEXT_TYPES,
                    iv,
                ));
            }
        };
        let tag_bytes = self.cipher_length_option(module, &options, "authTagLength", &label)?;
        let Some(row) = CIPHERS
            .iter()
            .find(|row| name.eq_ignore_ascii_case(row.name))
        else {
            return Err(self.key_error(
                &label,
                "Error",
                "ERR_CRYPTO_UNKNOWN_CIPHER",
                "Unknown cipher",
            ));
        };
        if !CipherStream::iv_fits(row.mode, iv.len()) {
            return Err(self.key_error(
                &label,
                "TypeError",
                "ERR_CRYPTO_INVALID_IV",
                "Invalid initialization vector",
            ));
        }
        let tag_bytes = tag_bytes.filter(|_| row.mode == CryptoCipherMode::Gcm);
        if let Some(bytes) = tag_bytes
            && !matches!(bytes, 4 | 8 | 12..=16)
        {
            return Err(self.cipher_tag_length_error(&label, bytes));
        }
        if key.len() != row.key_bytes {
            return Err(self.key_error(
                &label,
                "RangeError",
                "ERR_CRYPTO_INVALID_KEYLEN",
                "Invalid key length",
            ));
        }
        let stream = CipherStream::new(row.mode, direction, &key, &iv).map_err(|_| {
            InterpreterError::InternalError {
                details: "a cipher refused a checked key and initialization vector".to_string(),
            }
        })?;
        // What the options said is part of what the cipher was given.
        let lifecycle_label = label.join(&self.json_parse_context_label()?);
        self.crypto_alloc_object(CryptoObjectState::CipherActive {
            cipher: Box::new(ActiveCipher {
                stream,
                tag_bytes,
                expected_tag: None,
                withheld: Zeroizing::new(Vec::new()),
                decoder: None,
            }),
            lifecycle_label,
        })
    }

    /// A member of an options object. Null counts as missing, and so does the
    /// member of anything that is not an object.
    fn cipher_option(
        &mut self,
        module: Option<&Ir3Module>,
        options: &Value,
        name: &str,
    ) -> ResultOf<Value> {
        let options = match options {
            Value::Object(id) => Some(*id),
            _ => None,
        };
        let value = self.crypto_key_generation_option(module, options, name)?;
        Ok(if value == Value::Null {
            Value::Undefined
        } else {
            value
        })
    }

    fn cipher_encoding_option(
        &mut self,
        module: Option<&Ir3Module>,
        options: &Value,
        label: &Label,
    ) -> ResultOf<Value> {
        let encoding = self.cipher_option(module, options, "encoding")?;
        if matches!(encoding, Value::Str(_) | Value::Undefined) {
            return Ok(encoding);
        }
        Err(self.key_type_error(
            label,
            "\"options.encoding\" property",
            "of type string",
            &encoding,
        ))
    }

    /// An option that must be a whole number from 0 to 2^32 - 1.
    fn cipher_length_option(
        &mut self,
        module: Option<&Ir3Module>,
        options: &Value,
        name: &str,
        label: &Label,
    ) -> ResultOf<Option<usize>> {
        let value = self.cipher_option(module, options, name)?;
        let number = match &value {
            Value::Undefined => return Ok(None),
            Value::Int(number) => *number as f64,
            Value::Float(number) => number.inner(),
            _ => f64::NAN,
        };
        if number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number) {
            return Ok(Some(number as usize));
        }
        Err(self.key_property_error(label, &format!("options.{name}"), "is invalid", &value))
    }

    /// The label of a call on the cipher `id` with arguments labelled `given`.
    fn cipher_label(&self, id: ObjectId, given: &Label) -> ResultOf<Label> {
        let state = self
            .crypto_objects
            .get(&id)
            .expect("authenticated crypto receiver has state");
        self.clone_dominant_label_with_temporary_budget(
            state.lifecycle_label(),
            given,
            Self::estimate_label_bytes(given),
        )
    }

    /// An error without a `code`, or with what OpenSSL says about it.
    fn cipher_error(
        &mut self,
        label: &Label,
        message: &str,
        openssl: Option<(&str, &str)>,
    ) -> InterpreterError {
        let label = match self.crypto_error_label(label) {
            Ok(label) => label,
            Err(error) => return error,
        };
        self.crypto_throw_error_with(
            "Error",
            message.to_string(),
            &label,
            wide(message.len()).saturating_add(MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES),
            |core, error, message| {
                let Some((code, reason)) = openssl else {
                    return Ok(());
                };
                let stack = core.alloc_array_from_values(&[Value::str(message)])?;
                for (name, value) in [
                    ("opensslErrorStack", Value::Object(stack)),
                    ("library", Value::str("Provider routines")),
                    ("reason", Value::str(reason)),
                    ("code", Value::str(code)),
                ] {
                    core.set_object_property(error, name.to_string(), value)?;
                }
                Ok(())
            },
        )
    }

    fn cipher_end_error(&mut self, label: &Label, error: CipherError) -> InterpreterError {
        match openssl_reason(error) {
            Some((code, number, reason)) => self.cipher_error(
                label,
                &format!("error:{number}:Provider routines::{reason}"),
                Some((code, reason)),
            ),
            None => self.cipher_error(
                label,
                "Unsupported state or unable to authenticate data",
                None,
            ),
        }
    }

    fn cipher_state_error(&mut self, label: &Label, method: &str) -> InterpreterError {
        self.key_error(
            label,
            "Error",
            "ERR_CRYPTO_INVALID_STATE",
            format!("Invalid state for operation {method}"),
        )
    }

    fn cipher_tag_length_error(&mut self, label: &Label, bytes: usize) -> InterpreterError {
        self.key_error(
            label,
            "TypeError",
            "ERR_CRYPTO_INVALID_AUTH_TAG",
            format!("Invalid authentication tag length: {bytes}"),
        )
    }

    /// How the text given to `update` is read, `None` for bytes. An unknown
    /// encoding means UTF-8.
    fn cipher_text_encoding(
        &mut self,
        text: &Value,
        encoding: &Value,
        label: &Label,
    ) -> ResultOf<Option<Value>> {
        let Value::Str(text) = text else {
            if self.crypto_binary_view_range(text, false).is_ok() {
                return Ok(None);
            }
            return Err(self.key_type_error(
                label,
                "\"data\" argument",
                "of type string or an instance of Buffer, TypedArray, or DataView",
                text,
            ));
        };
        let known = match encoding {
            Value::Str(name) => Self::crypto_canonical_buffer_encoding(name),
            _ => None,
        }
        .unwrap_or("utf8");
        let units = text.utf16_len();
        if known == "hex" && units % 2 == 1 {
            let received = self.inspected_argument(encoding)?;
            return Err(self.key_error(
                label,
                "TypeError",
                "ERR_INVALID_ARG_VALUE",
                format!(
                    "The argument 'encoding' is invalid for data of length {units}. \
                     Received {received}"
                ),
            ));
        }
        Ok(Some(Value::str(known)))
    }

    /// The most memory that a call needs beside what is retained: the text it
    /// was given, `output` bytes of output after `rest` older ones, that output
    /// as the program gets it, and the state after the call.
    fn cipher_peak_bytes(
        text: u64,
        output: u64,
        rest: usize,
        wanted: WantedOutput,
        label: &Label,
    ) -> u64 {
        let published = match wanted {
            WantedOutput::Buffer => output,
            // The bytes that make whole characters, and up to four times as
            // much for the string.
            _ => output.saturating_add(wide(rest)).saturating_mul(5),
        };
        wide(size_of::<ActiveCipher>())
            .saturating_add(text)
            .saturating_add(output)
            .saturating_add(published)
            .saturating_add(MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_mul(2))
            .saturating_add(CRYPTO_OUTPUT_PUBLICATION_METADATA_BYTES)
            .saturating_add(Self::estimate_label_bytes(label).saturating_mul(5))
    }

    /// Give `output` to the program, or say why it cannot have it as `asked`.
    fn cipher_output(&mut self, output: Decoded, asked: &Value, label: &Label) -> ResultOf<Value> {
        let (bytes, encoding) = match output {
            Decoded::Buffer(bytes) => (bytes, None),
            Decoded::Text(encoding, bytes) => (bytes, Some(Value::str(encoding))),
            Decoded::Unknown => {
                let received = match asked {
                    Value::Str(name) => Self::crypto_diagnostic_fragment(name),
                    other => self.inspected_argument(other)?,
                };
                return Err(self.key_error(
                    label,
                    "TypeError",
                    "ERR_UNKNOWN_ENCODING",
                    format!("Unknown encoding: {received}"),
                ));
            }
            Decoded::Changed(before) => {
                let received = self.inspected_argument(asked)?;
                return Err(self.key_error(
                    label,
                    "TypeError",
                    "ERR_INVALID_ARG_VALUE",
                    format!(
                        "The argument 'outputEncoding' cannot be changed from '{before}'. \
                         Received {received}"
                    ),
                ));
            }
        };
        self.crypto_output_value_with_temporary_budget(
            &bytes,
            encoding,
            label,
            true,
            wide(bytes.capacity()),
        )
    }

    pub(super) fn crypto_cipher_update(
        &mut self,
        receiver: Option<Value>,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let id = self.crypto_receiver_id(receiver, builtin, "update")?;
        let given = self.crypto_invocation_label(args)?;
        let text = self.key_arg(args, 0)?;
        let encoding = self.key_arg(args, 1)?;
        let encoding = self.cipher_text_encoding(&text, &encoding, &given)?;
        let asked = self.key_arg(args, 2)?;
        let wanted = WantedOutput::of(&asked);
        let label = self.cipher_label(id, &given)?;
        let text_bound = self.crypto_update_input_allocation_bound(&text, encoding.as_ref())?;
        let Some(CryptoObjectState::CipherActive { cipher, .. }) = self.crypto_objects.get(&id)
        else {
            return Err(self.cipher_error(&label, "Trying to add data in unsupported state", None));
        };
        let bound = usize::try_from(text_bound).unwrap_or(usize::MAX);
        let output_bound = if cipher.stream.withholds_output() {
            cipher.withheld_capacity(bound)
        } else {
            CipherStream::output_bound(bound)
        };
        self.check_temporary_memory_budget(Self::cipher_peak_bytes(
            text_bound,
            wide(output_bound),
            cipher.unfinished_character_bytes(),
            wanted,
            &label,
        ))?;
        let bytes = Zeroizing::new(self.crypto_update_input_bytes(&text, encoding.as_ref())?);
        self.charge_crypto_work(Self::crypto_byte_work(bytes.len()))?;
        let Some(CryptoObjectState::CipherActive { cipher, .. }) = self.crypto_objects.get(&id)
        else {
            return Err(InterpreterError::InternalError {
                details: "a cipher ended while its text was read".to_string(),
            });
        };
        let (output, stream) = if cipher.stream.withholds_output() {
            (Zeroizing::new(Vec::new()), None)
        } else {
            match cipher.stream.update(&bytes) {
                Ok(step) => (step.output, Some(step.next)),
                Err(_) => {
                    return Err(self.cipher_error(
                        &label,
                        "Trying to add data in unsupported state",
                        None,
                    ));
                }
            }
        };
        let (output, decoder) = decode(cipher.decoder.as_ref(), output, wanted, false);
        let before = Self::estimate_crypto_object_state_bytes(&self.crypto_objects[&id]);
        let answer = self.cipher_output(output, &asked, &label);
        if answer
            .as_ref()
            .is_err_and(|error| !matches!(error, InterpreterError::UncaughtException { .. }))
        {
            return answer;
        }
        if let Some(CryptoObjectState::CipherActive {
            cipher,
            lifecycle_label,
        }) = self.crypto_objects.get_mut(&id)
        {
            match stream {
                Some(stream) => cipher.stream = stream,
                None => cipher.withhold(&bytes),
            }
            cipher.decoder = decoder;
            *lifecycle_label = label;
        }
        let after = Self::estimate_crypto_object_state_bytes(&self.crypto_objects[&id]);
        self.apply_memory_component_delta(before, after)?;
        answer
    }

    pub(super) fn crypto_cipher_final(
        &mut self,
        receiver: Option<Value>,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let id = self.crypto_receiver_id(receiver, builtin, "final")?;
        let given = self.crypto_invocation_label(args)?;
        let asked = self.key_arg(args, 0)?;
        let wanted = WantedOutput::of(&asked);
        let label = self.cipher_label(id, &given)?;
        let Some(CryptoObjectState::CipherActive { cipher, .. }) = self.crypto_objects.get(&id)
        else {
            // Node's C++ side throws this one: the text does not show the code.
            let label = self.crypto_error_label(&label)?;
            return Err(self.crypto_throw_error_with(
                "Error",
                "Invalid state".to_string(),
                &label,
                MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES,
                |core, error, _| {
                    let code = Value::str("ERR_CRYPTO_INVALID_STATE");
                    core.set_object_property(error, "code".to_string(), code)
                },
            ));
        };
        let withheld = cipher.withheld.len();
        self.check_temporary_memory_budget(Self::cipher_peak_bytes(
            0,
            wide(withheld.max(TAG_BYTES)),
            cipher.unfinished_character_bytes(),
            wanted,
            &label,
        ))?;
        self.charge_crypto_work(Self::crypto_byte_work(withheld))?;
        let before = Self::estimate_crypto_object_state_bytes(&self.crypto_objects[&id]);
        let Some(CryptoObjectState::CipherActive { cipher, .. }) = self.crypto_objects.get_mut(&id)
        else {
            return Err(InterpreterError::InternalError {
                details: "a cipher ended before its final block".to_string(),
            });
        };
        let ended = if cipher.stream.withholds_output() {
            let ciphertext = std::mem::take(&mut cipher.withheld);
            match &cipher.expected_tag {
                Some(tag) => cipher.stream.open(ciphertext, tag),
                None => Err(CipherError::Unauthentic),
            }
            .map(|plaintext| (plaintext, None))
        } else {
            cipher.stream.finish().map(|(output, tag)| {
                let bytes = cipher.tag_bytes.unwrap_or(TAG_BYTES);
                let tag = tag.map(|tag| Zeroizing::new(tag[..bytes].to_vec()));
                (output, tag)
            })
        };
        let decoder = cipher.decoder.take();
        let (output, auth_tag) = match ended {
            Ok((output, tag)) => (Ok(output), tag),
            Err(error) => (Err(error), None),
        };
        // The cipher is over, whatever the program can make of its output. The
        // key and the text it still held go with it.
        let ended = CryptoObjectState::CipherFinalized {
            direction: cipher.stream.direction(),
            auth_tag,
            lifecycle_label: label.clone(),
        };
        let after = Self::estimate_crypto_object_state_bytes(&ended);
        self.crypto_objects.insert(id, ended);
        self.apply_memory_component_delta(before, after)?;
        match output {
            Ok(output) => {
                let (output, _) = decode(decoder.as_ref(), output, wanted, true);
                self.cipher_output(output, &asked, &label)
            }
            Err(error) => Err(self.cipher_end_error(&label, error)),
        }
    }

    pub(super) fn crypto_get_auth_tag(
        &mut self,
        receiver: Option<Value>,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let id = self.crypto_receiver_id(receiver, builtin, "getAuthTag")?;
        let given = self.crypto_invocation_label(args)?;
        let label = self.cipher_label(id, &given)?;
        let Some(CryptoObjectState::CipherFinalized {
            auth_tag: Some(tag),
            ..
        }) = self.crypto_objects.get(&id)
        else {
            return Err(self.cipher_state_error(&label, "getAuthTag"));
        };
        self.check_temporary_memory_budget(
            wide(tag.len()).saturating_add(Self::estimate_label_bytes(&label).saturating_mul(2)),
        )?;
        let tag = tag.clone();
        self.crypto_output_value_with_temporary_budget(
            &tag,
            None,
            &label,
            true,
            wide(tag.capacity()),
        )
    }

    pub(super) fn crypto_set_auth_tag(
        &mut self,
        receiver: Option<Value>,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let id = self.crypto_receiver_id(receiver, builtin, "setAuthTag")?;
        self.observe_arguments(None, args, |core| core.read_auth_tag(id, args))
    }

    fn read_auth_tag(&mut self, id: ObjectId, args: RegRange) -> ResultOf<Value> {
        let given = self.crypto_invocation_label(args)?;
        let tag = self.key_arg(args, 0)?;
        let encoding = self.key_arg(args, 1)?;
        if !self.is_text_or_bytes(&tag) {
            return Err(self.key_type_error(
                &given,
                "\"buffer\" argument",
                crypto_keys::KEY_TEXT_TYPES,
                &tag,
            ));
        }
        let tag = self.text_or_bytes(&tag, &encoding, &given)?;
        let label = self.cipher_label(id, &given)?;
        let expected = match self.crypto_objects.get(&id) {
            Some(CryptoObjectState::CipherActive { cipher, .. })
                if cipher.stream.withholds_output() && cipher.expected_tag.is_none() =>
            {
                cipher.tag_bytes.unwrap_or(TAG_BYTES)
            }
            _ => return Err(self.cipher_state_error(&label, "setAuthTag")),
        };
        if tag.len() != expected {
            return Err(self.cipher_tag_length_error(&label, tag.len()));
        }
        self.change_cipher(id, label, tag.capacity(), |cipher| {
            cipher.expected_tag = Some(tag);
            true
        })?;
        Ok(Value::Object(id))
    }

    pub(super) fn crypto_set_aad(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Option<Value>,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let id = self.crypto_receiver_id(receiver, builtin, "setAAD")?;
        self.observe_arguments(None, args, |core| core.read_aad(module, id, args))
    }

    fn read_aad(
        &mut self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        args: RegRange,
    ) -> ResultOf<Value> {
        let given = self.crypto_invocation_label(args)?;
        let data = self.key_arg(args, 0)?;
        let options = self.key_arg(args, 1)?;
        let encoding = self.cipher_encoding_option(module, &options, &given)?;
        // CCM needs the length of the text beforehand, GCM only checks it.
        self.cipher_length_option(module, &options, "plaintextLength", &given)?;
        if !self.is_text_or_bytes(&data) {
            return Err(self.key_type_error(
                &given,
                "\"aadbuf\" argument",
                crypto_keys::KEY_TEXT_TYPES,
                &data,
            ));
        }
        let data = self.text_or_bytes(&data, &encoding, &given)?;
        let given = given.join(&self.json_parse_context_label()?);
        let label = self.cipher_label(id, &given)?;
        // The text of a decipher has begun once some of it is withheld.
        let added = self.change_cipher(id, label.clone(), 0, |cipher| {
            cipher.withheld.is_empty() && cipher.stream.add_associated_data(&data)
        })?;
        if added {
            Ok(Value::Object(id))
        } else {
            Err(self.cipher_state_error(&label, "setAAD"))
        }
    }

    pub(super) fn crypto_set_auto_padding(
        &mut self,
        receiver: Option<Value>,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> ResultOf<Value> {
        let id = self.crypto_receiver_id(receiver, builtin, "setAutoPadding")?;
        let given = self.crypto_invocation_label(args)?;
        let padding = self.key_arg(args, 0)?.is_truthy();
        let label = self.cipher_label(id, &given)?;
        let changed = self.change_cipher(id, label.clone(), 0, |cipher| {
            cipher.stream.set_padding(padding);
            true
        })?;
        if !changed {
            return Err(self.cipher_state_error(&label, "setAutoPadding"));
        }
        self.replace_pending_hostcall_result_label(Some(label))?;
        Ok(Value::Object(id))
    }

    /// Change the state of an active cipher, which then has this `label`, and
    /// `added` bytes more. False if the cipher is over or `change` refuses.
    fn change_cipher(
        &mut self,
        id: ObjectId,
        label: Label,
        added: usize,
        change: impl FnOnce(&mut ActiveCipher) -> bool,
    ) -> ResultOf<bool> {
        self.check_temporary_memory_budget(
            wide(added).saturating_add(Self::estimate_label_bytes(&label).saturating_mul(2)),
        )?;
        let before = Self::estimate_crypto_object_state_bytes(&self.crypto_objects[&id]);
        let Some(CryptoObjectState::CipherActive {
            cipher,
            lifecycle_label,
        }) = self.crypto_objects.get_mut(&id)
        else {
            return Ok(false);
        };
        if !change(cipher) {
            return Ok(false);
        }
        *lifecycle_label = label;
        let after = Self::estimate_crypto_object_state_bytes(&self.crypto_objects[&id]);
        self.apply_memory_component_delta(before, after)?;
        Ok(true)
    }

    pub(super) fn crypto_get_ciphers(&mut self) -> ResultOf<Value> {
        let names = CIPHERS.each_ref().map(|row| Value::str(row.name));
        Ok(Value::Object(self.alloc_array_from_values(&names)?))
    }

    pub(super) fn crypto_get_cipher_info(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> ResultOf<Value> {
        self.observe_arguments(None, args, |core| core.read_cipher_info(module, args))
    }

    fn read_cipher_info(&mut self, module: Option<&Ir3Module>, args: RegRange) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let wanted = self.key_arg(args, 0)?;
        let row = match &wanted {
            Value::Str(name) => CIPHERS
                .iter()
                .find(|row| name.eq_ignore_ascii_case(row.name)),
            Value::Int(nid) => CIPHERS.iter().find(|row| row.nid == *nid),
            Value::Float(nid) => CIPHERS.iter().find(|row| row.nid as f64 == nid.inner()),
            other => {
                return Err(self.key_type_error(
                    &label,
                    "\"nameOrNid\" argument",
                    "one of type string or number",
                    other,
                ));
            }
        };
        let options = self.key_arg(args, 1)?;
        let (mut key_bytes, mut iv_bytes) = (None, None);
        if options != Value::Undefined {
            let id = self.crypto_options_object(&options, &label)?;
            for (name, given) in [("keyLength", &mut key_bytes), ("ivLength", &mut iv_bytes)] {
                let value = self.crypto_key_generation_option(module, id, name)?;
                if value != Value::Undefined {
                    let subject = format!("options.{name}");
                    *given = Some(self.crypto_uint32_argument(&subject, &value, &label)?);
                }
            }
        }
        let Some(row) = row else {
            return Ok(Value::Undefined);
        };
        let blocks = matches!(row.mode, CryptoCipherMode::Cbc | CryptoCipherMode::Ecb);
        let (mode, usual_iv_bytes) = match row.mode {
            CryptoCipherMode::Cbc => ("cbc", 16),
            CryptoCipherMode::Ctr => ("ctr", 16),
            CryptoCipherMode::Ecb => ("ecb", 0),
            CryptoCipherMode::Gcm => ("gcm", 12),
        };
        let iv_bytes = iv_bytes.unwrap_or(usual_iv_bytes);
        if key_bytes.is_some_and(|bytes| bytes as usize != row.key_bytes)
            || row.mode != CryptoCipherMode::Gcm && iv_bytes != usual_iv_bytes
        {
            return Ok(Value::Undefined);
        }
        let mut info = vec![
            ("mode", Value::str(mode)),
            ("name", Value::str(row.registered)),
            ("nid", Value::Int(row.nid)),
            ("keyLength", Value::Int(row.key_bytes as i64)),
            ("blockSize", Value::Int(if blocks { 16 } else { 1 })),
        ];
        if iv_bytes > 0 {
            info.push(("ivLength", Value::Int(i64::from(iv_bytes))));
        }
        let id = self.alloc_object_with_properties(&info)?;
        self.store_prototype_link(id, None);
        Ok(Value::Object(id))
    }

    /// `crypto.hash(algorithm, input, options)`: a digest in one call.
    pub(super) fn crypto_one_shot_hash(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> ResultOf<Value> {
        self.observe_arguments(None, args, |core| core.read_one_shot_hash(module, args))
    }

    fn read_one_shot_hash(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> ResultOf<Value> {
        let label = self.crypto_invocation_label(args)?;
        let name = self.key_arg(args, 0)?;
        let Value::Str(name) = &name else {
            return Err(self.key_type_error(
                &label,
                "\"algorithm\" argument",
                "of type string",
                &name,
            ));
        };
        let input = self.key_arg(args, 1)?;
        if !matches!(input, Value::Str(_)) && self.crypto_binary_view_range(&input, false).is_err()
        {
            return Err(self.key_type_error(
                &label,
                "\"input\" argument",
                "of type string or an instance of Buffer, TypedArray, or DataView",
                &input,
            ));
        }
        let options = self.key_arg(args, 2)?;
        let (mut encoding, mut length) = (Value::Undefined, Value::Undefined);
        match &options {
            Value::Str(_) => encoding = options,
            Value::Undefined => {}
            options => {
                let id = self.crypto_options_object(options, &label)?;
                length = self.crypto_key_generation_option(module, id, "outputLength")?;
                encoding = self.crypto_key_generation_option(module, id, "outputEncoding")?;
            }
        }
        let encoding = match &encoding {
            Value::Undefined | Value::Null => Some("hex"),
            Value::Str(name) if name.eq_ignore_ascii_case("buffer") => None,
            Value::Str(name) => match Self::crypto_canonical_buffer_encoding(name) {
                Some(known) => Some(known),
                None => {
                    let received = self.inspected_argument(&encoding)?;
                    return Err(self.key_error(
                        &label,
                        "TypeError",
                        "ERR_INVALID_ARG_VALUE",
                        format!("The argument 'outputEncoding' is invalid. Received {received}"),
                    ));
                }
            },
            other => {
                return Err(self.key_type_error(
                    &label,
                    "\"outputEncoding\" argument",
                    "of type string",
                    other,
                ));
            }
        };
        let length = match &length {
            Value::Undefined => None,
            length => Some(self.crypto_uint32_argument("outputLength", length, &label)?),
        };
        let Some(algorithm) = CryptoHashAlgorithm::parse(name) else {
            let name = Self::crypto_diagnostic_fragment(name);
            return Err(self.cipher_error(
                &label,
                &format!("Digest method {name} is not supported"),
                None,
            ));
        };
        if let Some(length) = length
            && length as usize != algorithm.output_len()
        {
            let name = Self::crypto_diagnostic_fragment(name);
            return Err(self.cipher_error(
                &label,
                &format!(
                    "Output length {length} is invalid for {name}, which does not support XOF"
                ),
                None,
            ));
        }
        self.check_temporary_memory_budget(
            self.crypto_update_input_allocation_bound(&input, None)?
                .saturating_add(wide(size_of::<StreamingDigest>()))
                .saturating_add(Self::estimate_label_bytes(&label)),
        )?;
        let digest = {
            let input = Zeroizing::new(self.crypto_update_input_bytes(&input, None)?);
            self.charge_crypto_work(Self::crypto_byte_work(input.len()))?;
            let mut state = StreamingDigest::hash(Self::crypto_prf_hash(algorithm));
            state.update(&input);
            state.finalize()
        };
        let label = label.join(&self.json_parse_context_label()?);
        self.crypto_output_value_with_temporary_budget(
            &digest,
            encoding.map(Value::str),
            &label,
            true,
            wide(digest.capacity()),
        )
    }
}
