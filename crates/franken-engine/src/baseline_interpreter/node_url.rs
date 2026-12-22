//! Node's URL/path/domain conversion family on the canonical URL records.
//!
//! Paths use the path facade's logical POSIX cwd, "/", including when the
//! caller explicitly requests Windows syntax. No host cwd or drive environment
//! is read. Ordinary Gets, CopyDataProperties and primitive conversions retain
//! their observable order and their provenance; native text work is admitted
//! before entering the URL/IDNA parsers.

use super::*;

impl InterpreterCore {
    pub(super) fn node_url_conversion(
        &mut self,
        module: Option<&Ir3Module>,
        method: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // A getter can reenter and reuse the caller's argument registers.
        let input = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let third = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
        let label = self
            .join_arg_range_label(args)?
            .join(&self.url_argument_state_label(&[Some(&input)]));
        // url_conversion_scope clears the one-call GC request. Getter and
        // coercion callbacks therefore run at an unarmed nested loop depth;
        // their descendants cannot arm collection from that unsafe context.
        // Keep this scope around every captured value and the output object.
        self.url_conversion_scope(label, |core| match method {
            "builtin:UrlPathToFileUrl" => core.node_path_to_file_url(module, input, options),
            "builtin:UrlFileUrlToPath" => core.node_file_url_to_path(module, input, options),
            "builtin:UrlDomainToAscii" | "builtin:UrlDomainToUnicode" => {
                if args.count == 0 {
                    return Err(core.throw_legacy_url_type_error(
                        "ERR_MISSING_ARGS",
                        "The \"domain\" argument must be specified".to_string(),
                    ));
                }
                let text = core.url_input_to_string(module, input)?;
                core.node_url_domain(&text, method == "builtin:UrlDomainToUnicode")
                    .map(Value::str)
            }
            "builtin:UrlToHttpOptions" => core.node_url_to_http_options(module, input),
            "builtin:UrlParse" => {
                let url = core.legacy_url_text(&input, third.is_truthy())?;
                core.legacy_url_object(url, options.is_truthy())
            }
            "builtin:UrlResolve" | "builtin:UrlResolveObject" => {
                let object = method == "builtin:UrlResolveObject";
                if object && !input.is_truthy() {
                    return Ok(options);
                }
                let source = core.legacy_url_text(&input, true)?;
                let relative = core.legacy_url_text(&options, true)?;
                let resolved = legacy_url::resolve(&source, &relative);
                core.check_string_limit(resolved.href.len())?;
                if object {
                    core.legacy_url_object(resolved, false)
                } else {
                    Ok(Value::str(resolved.href))
                }
            }
            "builtin:UrlFormat" => core.legacy_url_format(module, input, options, args),
            _ => unreachable!("node:url conversion dispatch validates its method"),
        })
    }

    fn node_url_charge_text(&mut self, bytes: usize) -> Result<(), InterpreterError> {
        self.check_string_limit(bytes)?;
        for _ in 0..bytes.div_ceil(64).max(1) {
            self.json_charge_work()?;
        }
        Ok(())
    }

    fn node_url_text_scratch<T>(
        &mut self,
        bytes: u64,
        operation: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        self.json_reserve_temporary(bytes)?;
        let outcome = operation(self);
        self.json_release_temporary(bytes);
        outcome
    }

    fn node_url_string_buffer(&self, capacity: usize) -> Result<String, InterpreterError> {
        let mut output = String::new();
        output
            .try_reserve_exact(capacity)
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        Ok(output)
    }

    fn node_url_property(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Value,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        self.json_charge_work()?;
        if matches!(receiver, Value::Undefined | Value::Null) {
            return Err(InterpreterError::TypeError {
                expected: "object-coercible URL conversion property receiver".to_string(),
                got: receiver.type_name().to_string(),
            });
        }
        // String's virtual own properties precede its prototype. This also
        // keeps structural URL-like records with string fields exact in UTF-16.
        if let Value::Str(text) = &receiver {
            if name == "length" {
                return Ok(Value::Int(text.utf16_len() as i64));
            }
            if let Ok(index) = name.parse::<usize>()
                && index.to_string() == name
                && let Some(unit) = text.encode_utf16().nth(index)
            {
                return Ok(Value::Str(JsString::from_code_units(&[unit])));
            }
        }
        self.iterator_protocol_value_property(
            module,
            receiver,
            &RuntimePropertyKey::String(JsString::from(name)),
        )
    }

    fn node_url_kept_property(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Value,
        name: &str,
        reserved: &mut u64,
    ) -> Result<Value, InterpreterError> {
        let value = self.node_url_property(module, receiver, name)?;
        self.node_url_keep_value(&value, reserved)?;
        Ok(value)
    }

    fn node_url_keep_value(
        &mut self,
        value: &Value,
        reserved: &mut u64,
    ) -> Result<(), InterpreterError> {
        let bytes = Self::estimate_value_bytes(value);
        self.json_reserve_temporary(bytes)?;
        *reserved = reserved.saturating_add(bytes);
        Ok(())
    }

    fn node_url_windows_option(
        &mut self,
        module: Option<&Ir3Module>,
        options: Value,
    ) -> Result<bool, InterpreterError> {
        if matches!(options, Value::Undefined | Value::Null) {
            return Ok(false);
        }
        // Node uses a nullish default and truthiness, not a boolean validator.
        let windows = self.node_url_property(module, options, "windows")?;
        Ok(windows.is_truthy())
    }

    /// Hostname-setter parsing differs from parsing a complete URL: a port is
    /// invalid, while /, \, ?, and # terminate the host. ASCII tab/newline
    /// removal precedes host parsing, as in the URL Standard state override.
    fn node_url_host_input(&self, input: &str) -> Result<String, InterpreterError> {
        let mut host = self.node_url_string_buffer(input.len())?;
        for ch in input.chars() {
            if matches!(ch, '\t' | '\n' | '\r') {
                continue;
            }
            if matches!(ch, '/' | '\\' | '?' | '#') {
                break;
            }
            host.push(ch);
        }
        Ok(host)
    }

    fn node_url_domain(&mut self, input: &str, unicode: bool) -> Result<String, InterpreterError> {
        self.node_url_charge_text(input.len())?;
        let scratch = Self::url_parse_working_upper_bound(Self::estimate_string_bytes(input), 0);
        self.node_url_text_scratch(scratch, |core| {
            let host = core.node_url_host_input(input)?;
            let Ok(parsed) = url::Host::parse(&host) else {
                return Ok(String::new());
            };
            let output = match parsed {
                url::Host::Domain(domain) if unicode => {
                    let (decoded, status) = idna::domain_to_unicode(&domain);
                    if status.is_err() {
                        return Ok(String::new());
                    }
                    decoded
                }
                parsed => parsed.to_string(),
            };
            core.check_string_limit(output.len())?;
            Ok(output)
        })
    }

    fn node_path_to_file_url(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
        options: Value,
    ) -> Result<Value, InterpreterError> {
        // The public Node API validates the path before reading options.
        let Value::Str(path) = input else {
            return Err(self.throw_legacy_url_type_error(
                "ERR_INVALID_ARG_TYPE",
                "The \"path\" argument must be of type string".to_string(),
            ));
        };
        let windows = self.node_url_windows_option(module, options)?;
        self.node_url_charge_text(path.len())?;
        let scratch = Self::url_parse_working_upper_bound(Self::estimate_js_string_bytes(&path), 0);
        self.node_url_text_scratch(scratch, |core| {
            // A concatenated JsString can flatten when projected to UTF-8.
            // Admit that allocation together with the path/parser scratch.
            let path = path.as_utf8_projection();
            let mut resolved = if windows && path.starts_with("\\\\") {
                path.to_owned()
            } else if windows {
                node_url_resolve_windows_path(path)
            } else {
                node_path_posix_resolve(&[path.to_owned()])
            };
            let mut hostname = None;
            let path_to_encode = if windows && resolved.starts_with("\\\\") {
                let prefix = if resolved.starts_with("\\\\?\\UNC\\") {
                    8
                } else {
                    2
                };
                let Some(relative_end) = resolved[prefix..].find('\\') else {
                    return Err(core.throw_legacy_url_type_error(
                        "ERR_INVALID_ARG_VALUE",
                        "The path is missing a UNC resource path".to_string(),
                    ));
                };
                let end = prefix + relative_end;
                if end == 2 {
                    return Err(core.throw_legacy_url_type_error(
                        "ERR_INVALID_ARG_VALUE",
                        "The path has an empty UNC server name".to_string(),
                    ));
                }
                hostname = Some(&resolved[prefix..end]);
                &resolved[end..]
            } else {
                if path.ends_with('/') || (windows && path.ends_with('\\')) {
                    // resolve removes the trailing separator. Preserve it in
                    // the URL, including an explicitly supplied Windows path.
                    if !resolved.ends_with('/') {
                        resolved.push('/');
                    }
                }
                &resolved
            };
            let capacity = path_to_encode
                .len()
                .checked_mul(3)
                .and_then(|bytes| bytes.checked_add(7))
                .ok_or_else(|| core.memory_budget_error(u64::MAX, core.heap_object_count_u32()))?;
            let mut encoded = core.node_url_string_buffer(capacity)?;
            encoded.push_str("file://");
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            for byte in path_to_encode.bytes() {
                if windows && byte == b'\\' {
                    encoded.push('/');
                } else if matches!(byte, 0 | b'\t' | b'\n' | b'\r' | b' ')
                    || byte >= 0x7f
                    || matches!(
                        byte,
                        b'"' | b'#'
                            | b'%'
                            | b'?'
                            | b'['
                            | b'\\'
                            | b']'
                            | b'^'
                            | b'|'
                            | b'~'
                            | b'<'
                            | b'>'
                            | 0x60
                            | b'{'
                            | b'}'
                    )
                {
                    encoded.push('%');
                    encoded.push(char::from(HEX[usize::from(byte >> 4)]));
                    encoded.push(char::from(HEX[usize::from(byte & 15)]));
                } else {
                    encoded.push(char::from(byte));
                }
            }
            let mut parsed = core.parse_whatwg_url(&encoded, None)?;
            if let Some(hostname) = hostname {
                let host = core.node_url_host_input(hostname)?;
                if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
                    parsed
                        .set_host(None)
                        .map_err(|_| core.throw_invalid_url_error(path))?;
                } else {
                    let host = url::Host::parse(&host)
                        .map_err(|_| core.throw_invalid_url_error(path))?
                        .to_string();
                    parsed
                        .set_host(Some(&host))
                        .map_err(|_| core.throw_invalid_url_error(path))?;
                }
            }
            let label = core.json_parse_context_label()?;
            core.allocate_parsed_url(parsed, label)
        })
    }

    fn node_url_like(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<bool, InterpreterError> {
        // Node's public fileURLToPath accepts structural WHATWG URL records;
        // this is not the engine's authenticated internal URL-state lookup.
        if matches!(value, Value::Null | Value::Undefined) {
            return Ok(false);
        }
        if !self
            .node_url_property(module, value.clone(), "href")?
            .is_truthy()
            || !self
                .node_url_property(module, value.clone(), "protocol")?
                .is_truthy()
        {
            return Ok(false);
        }
        if !matches!(
            self.node_url_property(module, value.clone(), "auth")?,
            Value::Undefined
        ) {
            return Ok(false);
        }
        Ok(matches!(
            self.node_url_property(module, value.clone(), "path")?,
            Value::Undefined
        ))
    }

    fn node_file_url_to_path(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
        options: Value,
    ) -> Result<Value, InterpreterError> {
        // This API observes options before validating or parsing the URL.
        let windows = self.node_url_windows_option(module, options)?;
        let url = match input {
            Value::Str(text) => {
                self.node_url_charge_text(text.len())?;
                let scratch =
                    Self::url_parse_working_upper_bound(Self::estimate_js_string_bytes(&text), 0);
                self.node_url_text_scratch(scratch, |core| {
                    let parsed = core.parse_whatwg_url(text.as_utf8_projection(), None)?;
                    let label = core.json_parse_context_label()?;
                    core.allocate_parsed_url(parsed, label)
                })?
            }
            value => {
                if !self.node_url_like(module, &value)? {
                    return Err(self.throw_legacy_url_type_error(
                        "ERR_INVALID_ARG_TYPE",
                        "The path argument must be of type string or an instance of URL"
                            .to_string(),
                    ));
                }
                value
            }
        };
        if !matches!(
            self.node_url_property(module, url.clone(), "protocol")?,
            Value::Str(ref scheme) if scheme == "file:"
        ) {
            return Err(self.throw_legacy_url_type_error(
                "ERR_INVALID_URL_SCHEME",
                "The URL must be of scheme file".to_string(),
            ));
        }
        let mut reserved = 0;
        let outcome = (|| {
            let hostname =
                self.node_url_kept_property(module, url.clone(), "hostname", &mut reserved)?;
            if !windows && !matches!(&hostname, Value::Str(host) if host.is_empty()) {
                return Err(self.throw_legacy_url_type_error(
                    "ERR_INVALID_FILE_URL_HOST",
                    "File URL host must be localhost or empty on this platform".to_string(),
                ));
            }
            let pathname =
                self.node_url_kept_property(module, url.clone(), "pathname", &mut reserved)?;
            self.node_url_reject_encoded_separators(module, &pathname, windows, &url)?;
            let encoded = self.conversion_to_string(module, pathname.clone())?;
            self.node_url_keep_value(&Value::Str(encoded.clone()), &mut reserved)?;
            self.node_url_charge_text(encoded.len())?;
            let scratch = Self::estimate_js_string_bytes(&encoded)
                .saturating_mul(6)
                .saturating_add(256);
            self.node_url_text_scratch(scratch, |core| {
                let encoded = if windows {
                    core.node_url_replace_slashes(&encoded)?
                } else {
                    encoded
                };
                let decoded = if encoded.encode_utf16().any(|unit| unit == u16::from(b'%')) {
                    percent_decode_js_string(&encoded, "")
                        .ok_or_else(|| core.throw_uri_malformed(None))?
                } else if !windows {
                    // String.prototype.includes coerces the structural field,
                    // but Node returns the original field if no decode is needed.
                    return Ok(pathname);
                } else {
                    encoded
                };
                if !windows {
                    return Ok(Value::Str(decoded));
                }
                if !matches!(&hostname, Value::Str(host) if host.is_empty()) {
                    core.node_url_keep_value(&Value::Str(decoded.clone()), &mut reserved)?;
                    let host = core.url_input_to_string(module, hostname)?;
                    let host = core.node_url_domain(&host, true)?;
                    let prefix = JsString::from(format!("\\\\{host}"));
                    let result = prefix.concat(&decoded);
                    core.check_string_limit(result.len())?;
                    return Ok(Value::Str(result));
                }
                let mut units = decoded.encode_utf16();
                let _leading_separator = units.next();
                let letter = units.next().unwrap_or(0) | 0x20;
                if !(u16::from(b'a')..=u16::from(b'z')).contains(&letter)
                    || units.next() != Some(u16::from(b':'))
                {
                    return Err(
                        core.node_url_invalid_file_path(&url, "File URL path must be absolute")
                    );
                }
                core.node_url_slice(&decoded, 1, decoded.utf16_len())
                    .map(Value::Str)
            })
        })();
        self.json_release_temporary(reserved);
        outcome
    }

    fn node_url_reject_encoded_separators(
        &mut self,
        module: Option<&Ir3Module>,
        pathname: &Value,
        windows: bool,
        input: &Value,
    ) -> Result<(), InterpreterError> {
        let mut invalid = false;
        if let Value::Str(text) = pathname {
            self.node_url_charge_text(text.len())?;
            let mut previous = [0_u16; 2];
            for unit in text.encode_utf16() {
                if previous[0] == u16::from(b'%')
                    && ((previous[1] == u16::from(b'2') && (unit | 0x20) == u16::from(b'f'))
                        || (windows
                            && previous[1] == u16::from(b'5')
                            && (unit | 0x20) == u16::from(b'c')))
                {
                    invalid = true;
                    break;
                }
                previous = [previous[1], unit];
            }
        } else {
            // Preserve structural records' observable length/index/coercion
            // operations; each loop is independently cancellable and metered.
            let mut index = 0usize;
            loop {
                let length = self.node_url_property(module, pathname.clone(), "length")?;
                let length = self.conversion_to_number(module, length, true)?;
                if (index as f64).partial_cmp(&length) != Some(std::cmp::Ordering::Less) {
                    break;
                }
                let unit = self.node_url_property(module, pathname.clone(), &index.to_string())?;
                if matches!(unit, Value::Str(ref unit) if unit == "%") {
                    let text = self.conversion_to_string(module, pathname.clone())?;
                    let third = text
                        .encode_utf16()
                        .nth(index.saturating_add(2))
                        .map(|unit| unit | 0x20);
                    let second = self.node_url_property(
                        module,
                        pathname.clone(),
                        &index.saturating_add(1).to_string(),
                    )?;
                    invalid = matches!(second, Value::Str(ref unit) if unit == "2")
                        && third == Some(u16::from(b'f'));
                    if !invalid && windows {
                        let second = self.node_url_property(
                            module,
                            pathname.clone(),
                            &index.saturating_add(1).to_string(),
                        )?;
                        invalid = matches!(second, Value::Str(ref unit) if unit == "5")
                            && third == Some(u16::from(b'c'));
                    }
                    if invalid {
                        break;
                    }
                }
                index = index.saturating_add(1);
            }
        }
        if invalid {
            return Err(self.node_url_invalid_file_path(
                input,
                if windows {
                    "File URL path must not include encoded \\ or / characters"
                } else {
                    "File URL path must not include encoded / characters"
                },
            ));
        }
        Ok(())
    }

    fn node_url_invalid_file_path(&mut self, input: &Value, message: &str) -> InterpreterError {
        let error =
            self.throw_legacy_url_type_error("ERR_INVALID_FILE_URL_PATH", message.to_string());
        if matches!(error, InterpreterError::UncaughtException { .. })
            && let Some(Value::Object(error_object)) = &self.pending_exception
        {
            let error_object = *error_object;
            if let Err(error) =
                self.set_object_property(error_object, "input".to_string(), input.clone())
            {
                return error;
            }
        }
        error
    }

    fn node_url_replace_slashes(&self, text: &JsString) -> Result<JsString, InterpreterError> {
        let mut units = Vec::new();
        units
            .try_reserve_exact(text.utf16_len())
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        units.extend(text.encode_utf16().map(|unit| {
            if unit == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                unit
            }
        }));
        Ok(JsString::from_code_units(&units))
    }

    fn node_url_slice(
        &self,
        text: &JsString,
        start: usize,
        end: usize,
    ) -> Result<JsString, InterpreterError> {
        let mut units = Vec::new();
        units
            .try_reserve_exact(end.saturating_sub(start))
            .map_err(|_| self.memory_budget_error(u64::MAX, self.heap_object_count_u32()))?;
        units.extend(
            text.encode_utf16()
                .skip(start)
                .take(end.saturating_sub(start)),
        );
        Ok(JsString::from_code_units(&units))
    }

    fn node_url_to_http_options(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
    ) -> Result<Value, InterpreterError> {
        if !input.is_object_like() {
            return Err(self.throw_legacy_url_type_error(
                "ERR_INVALID_ARG_TYPE",
                "The \"url\" argument must be an object".to_string(),
            ));
        }
        let mut reserved = 0;
        let outcome = (|| {
            // Destructure before spreading, preserving both the source order
            // and these values if later enumerable getters mutate the input.
            let hostname =
                self.node_url_kept_property(module, input.clone(), "hostname", &mut reserved)?;
            let pathname =
                self.node_url_kept_property(module, input.clone(), "pathname", &mut reserved)?;
            let port = self.node_url_kept_property(module, input.clone(), "port", &mut reserved)?;
            let username =
                self.node_url_kept_property(module, input.clone(), "username", &mut reserved)?;
            let password =
                self.node_url_kept_property(module, input.clone(), "password", &mut reserved)?;
            let search =
                self.node_url_kept_property(module, input.clone(), "search", &mut reserved)?;
            let output = self.alloc_object_with_prototype(None)?;
            self.store_prototype_link(output, None);
            self.copy_data_properties(module, output, input.clone(), &BTreeSet::new(), false)?;
            let protocol = self.node_url_property(module, input.clone(), "protocol")?;
            self.set_object_property(output, "protocol".to_string(), protocol)?;
            let hostname = if hostname.is_truthy()
                && matches!(
                    self.node_url_property(module, hostname.clone(), "0")?,
                    Value::Str(ref first) if first == "["
                ) {
                let text = self.conversion_to_string(module, hostname)?;
                let scratch = Self::estimate_js_string_bytes(&text).saturating_mul(4);
                Value::Str(self.node_url_text_scratch(scratch, |core| {
                    core.node_url_slice(&text, 1, text.utf16_len().saturating_sub(1))
                })?)
            } else {
                hostname
            };
            self.set_object_property(output, "hostname".to_string(), hostname)?;
            let hash = self.node_url_property(module, input.clone(), "hash")?;
            self.set_object_property(output, "hash".to_string(), hash)?;
            self.set_object_property(output, "search".to_string(), search.clone())?;
            self.set_object_property(output, "pathname".to_string(), pathname.clone())?;
            let path = if pathname.is_truthy() {
                self.conversion_to_string(module, pathname)?
            } else {
                JsString::from("")
            };
            self.node_url_keep_value(&Value::Str(path.clone()), &mut reserved)?;
            let query = if search.is_truthy() {
                self.conversion_to_string(module, search)?
            } else {
                JsString::from("")
            };
            self.node_url_keep_value(&Value::Str(query.clone()), &mut reserved)?;
            let path = path.concat(&query);
            self.check_string_limit(path.len())?;
            self.set_object_property(output, "path".to_string(), Value::Str(path))?;
            let href = self.node_url_property(module, input, "href")?;
            self.set_object_property(output, "href".to_string(), href)?;
            if !matches!(&port, Value::Str(port) if port.is_empty()) {
                let number = self.conversion_to_number(module, port, true)?;
                self.set_object_property(output, "port".to_string(), js_number_to_value(number))?;
            }
            if username.is_truthy() || password.is_truthy() {
                let username = self.node_url_decode_auth(module, username)?;
                self.node_url_keep_value(&Value::Str(username.clone()), &mut reserved)?;
                let password = self.node_url_decode_auth(module, password)?;
                self.node_url_keep_value(&Value::Str(password.clone()), &mut reserved)?;
                let auth = username.concat(&JsString::from(":")).concat(&password);
                self.check_string_limit(auth.len())?;
                self.set_object_property(output, "auth".to_string(), Value::Str(auth))?;
            }
            let label = self.json_parse_context_label()?;
            self.join_object_mutation_label(output, &label)?;
            Ok(Value::Object(output))
        })();
        self.json_release_temporary(reserved);
        outcome
    }

    /// Parse one argument of the old url functions.
    fn legacy_url_text(
        &mut self,
        input: &Value,
        slashes_denote_host: bool,
    ) -> Result<legacy_url::LegacyUrl, InterpreterError> {
        let Value::Str(text) = input else {
            let received = self.node_received_description(input);
            return Err(self.throw_legacy_url_type_error(
                "ERR_INVALID_ARG_TYPE",
                format!("The \"url\" argument must be of type string. Received {received}"),
            ));
        };
        self.node_url_charge_text(text.len())?;
        let scratch = Self::url_parse_working_upper_bound(Self::estimate_js_string_bytes(text), 0);
        self.node_url_text_scratch(scratch, |core| {
            let text = text.as_utf8_projection();
            let to_ascii = |host: &str| {
                idna::domain_to_ascii_cow(host.as_bytes(), idna::AsciiDenyList::EMPTY)
                    .ok()
                    .map(|ascii| ascii.into_owned())
            };
            legacy_url::parse(text, slashes_denote_host, &to_ascii).map_err(|error| match error {
                legacy_url::LegacyUrlError::InvalidUrl => core.throw_invalid_url_error(text),
                legacy_url::LegacyUrlError::InvalidPort => core.throw_legacy_url_type_error(
                    "ERR_INVALID_ARG_VALUE",
                    format!("The argument 'url' {text}. Received 'Invalid port in url'"),
                ),
                legacy_url::LegacyUrlError::MalformedAuth => core.throw_uri_malformed(None),
            })
        })
    }

    /// Node's `Url` fields in its order, on an ordinary object.
    fn legacy_url_object(
        &mut self,
        url: legacy_url::LegacyUrl,
        parse_query: bool,
    ) -> Result<Value, InterpreterError> {
        let query = if parse_query {
            // Node's default of at most 1000 pairs.
            self.qs_parse_object(
                url.query.as_deref().unwrap_or_default(),
                "&",
                "=",
                Some(1000),
            )?
        } else {
            url.query.map_or(Value::Null, Value::str)
        };
        let slashes = if url.slashes {
            Value::Bool(true)
        } else {
            Value::Null
        };
        let text = |field: Option<String>| field.map_or(Value::Null, Value::str);
        let prototype = self.ensure_builtin_prototype("Object")?;
        let output = self.alloc_object_with_prototype(Some(prototype))?;
        for (name, value) in [
            ("protocol", text(url.protocol)),
            ("slashes", slashes),
            ("auth", text(url.auth)),
            ("host", text(url.host)),
            ("port", text(url.port)),
            ("hostname", text(url.hostname)),
            ("hash", text(url.hash)),
            ("search", text(url.search)),
            ("query", query),
            ("pathname", text(url.pathname)),
            ("path", text(url.path)),
            ("href", Value::str(url.href)),
        ] {
            self.set_object_property(output, name.to_string(), value)?;
        }
        let label = self.json_parse_context_label()?;
        self.join_object_mutation_label(output, &label)?;
        Ok(Value::Object(output))
    }

    fn legacy_url_format(
        &mut self,
        module: Option<&Ir3Module>,
        input: Value,
        options: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        if matches!(input, Value::Str(_)) {
            return Ok(Value::str(self.legacy_url_text(&input, false)?.href));
        }
        let Value::Object(object_id) = input else {
            let received = self.node_received_description(&input);
            return Err(self.throw_legacy_url_type_error(
                "ERR_INVALID_ARG_TYPE",
                format!(
                    "The \"urlObject\" argument must be of type object or string. \
                     Received {received}"
                ),
            ));
        };
        if let Some(href) = self.url_objects.get(&object_id).map(|url| url.href.clone()) {
            return self.legacy_url_format_whatwg(module, &href, options);
        }
        let mut reserved = 0;
        let mut url = legacy_url::LegacyUrl::default();
        let outcome = (|| {
            for (name, field) in [
                ("auth", &mut url.auth),
                ("protocol", &mut url.protocol),
                ("pathname", &mut url.pathname),
                ("hash", &mut url.hash),
                ("host", &mut url.host),
                ("hostname", &mut url.hostname),
                ("port", &mut url.port),
                ("search", &mut url.search),
            ] {
                let value =
                    self.node_url_kept_property(module, input.clone(), name, &mut reserved)?;
                if value.is_truthy() {
                    let text = self.conversion_to_string(module, value)?;
                    self.node_url_keep_value(&Value::Str(text.clone()), &mut reserved)?;
                    self.node_url_charge_text(text.len())?;
                    *field = Some(text.as_utf8_projection().to_owned());
                }
            }
            // `query` counts only as an object, and `search` wins over it.
            let query = self.node_url_property(module, input.clone(), "query")?;
            if let Value::Object(query) = query {
                let end = args.start.saturating_add(args.count);
                let query = self.qs_stringify_object(module, query, "&", "=", args.start..end)?;
                if url.search.is_none() && !query.as_utf8_projection().is_empty() {
                    url.search = Some(format!("?{}", query.as_utf8_projection()));
                }
            }
            url.slashes = self
                .node_url_property(module, input.clone(), "slashes")?
                .is_truthy();
            let formatted = url.format();
            self.check_string_limit(formatted.len())?;
            Ok(Value::str(formatted))
        })();
        self.json_release_temporary(reserved);
        outcome
    }

    /// `url.format(new URL(...), { auth, fragment, search, unicode })`
    fn legacy_url_format_whatwg(
        &mut self,
        module: Option<&Ir3Module>,
        href: &str,
        options: Value,
    ) -> Result<Value, InterpreterError> {
        let mut choices = [true, true, true, false];
        if !matches!(options, Value::Undefined | Value::Null) {
            let names = ["fragment", "search", "auth", "unicode"];
            for (choice, name) in choices.iter_mut().zip(names) {
                let value = self.node_url_property(module, options.clone(), name)?;
                if !matches!(value, Value::Undefined | Value::Null) {
                    *choice = value.is_truthy();
                }
            }
        }
        let [fragment, search, auth, unicode] = choices;
        let mut url = self.parse_whatwg_url(href, None)?;
        if !fragment {
            url.set_fragment(None);
        }
        if !search {
            url.set_query(None);
        }
        if !auth && url.has_host() {
            // Both setters fail only without a host, where there is no auth.
            let _ = url.set_username("");
            let _ = url.set_password(None);
        }
        let mut text = url.to_string();
        if unicode && let Some(host) = url.domain() {
            let decoded = self.node_url_domain(host, true)?;
            text = format!(
                "{}{decoded}{}",
                &url[..url::Position::BeforeHost],
                &url[url::Position::AfterHost..]
            );
        }
        self.check_string_limit(text.len())?;
        Ok(Value::str(text))
    }

    fn node_url_decode_auth(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
    ) -> Result<JsString, InterpreterError> {
        let text = self.conversion_to_string(module, value)?;
        self.node_url_charge_text(text.len())?;
        let scratch = Self::estimate_js_string_bytes(&text)
            .saturating_mul(6)
            .saturating_add(256);
        self.node_url_text_scratch(scratch, |core| {
            percent_decode_js_string(&text, "").ok_or_else(|| core.throw_uri_malformed(None))
        })
    }
}

/// Resolve one Windows path with the same logical cwd as path.posix.resolve.
/// The existing normalizer owns drive/UNC roots and dot-segment semantics.
fn node_url_resolve_windows_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let absolute = if windows_path::is_absolute(path) {
        return windows_path::resolve_absolute(path);
    } else if drive {
        format!("{}\\{}", &path[..2], &path[2..])
    } else {
        format!("\\{path}")
    };
    windows_path::resolve_absolute(&absolute)
}
