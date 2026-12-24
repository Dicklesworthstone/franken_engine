//! Why JSON.parse refuses a text, in V8's words (bd-olxwb).
//!
//! The parser only finds out that a text is not JSON. This reads a refused
//! text again, from its start and without the parser's shortcuts, and names
//! the place and the reason. A program that prints the message, or looks for
//! "Unexpected token" or "position" in it, finds what it finds in Node.

/// Texts longer than this are quoted in part.
const WHOLE_TEXT: usize = 20;
/// How much of a longer text the message shows on each side of the place.
const CONTEXT: usize = 10;

struct Reader<'a> {
    units: &'a [u16],
    at: usize,
}

/// The place where `units` stops being JSON, and the message for it. `None`
/// for valid JSON.
pub(super) fn refusal(units: &[u16]) -> Option<(usize, String)> {
    let mut reader = Reader { units, at: 0 };
    let message = reader.document().err()?;
    Some((reader.at, message))
}

/// The message for a text that JSON.rawJSON refuses before it is parsed: one
/// that starts or ends with space, or starts an object or an array.
pub(super) fn raw_refusal(units: &[u16]) -> String {
    match units.first() {
        Some(0x09 | 0x0A | 0x0D | 0x20 | 0x5B | 0x7B) => Reader { units, at: 0 }.unexpected(),
        _ => "Invalid value for JSON.rawJSON".to_string(),
    }
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.units
            .get(self.at)
            .map(|unit| u8::try_from(*unit).unwrap_or(0xFF))
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn skip_digits(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
    }

    /// Take `byte` after optional space, or fail with `problem`.
    fn expect(&mut self, byte: u8, problem: &str) -> Result<(), String> {
        self.skip_space();
        if self.peek() != Some(byte) {
            return Err(self.placed(problem));
        }
        self.at += 1;
        Ok(())
    }

    fn placed(&self, problem: &str) -> String {
        self.placed_after(&format!("{problem} in JSON"))
    }

    fn placed_after(&self, problem: &str) -> String {
        let mut line = 1;
        let mut line_start = 0;
        let before = &self.units[..self.at];
        for (index, unit) in before.iter().enumerate() {
            let ends_line = match unit {
                0x0A => true,
                0x0D => before.get(index + 1) != Some(&0x0A),
                _ => false,
            };
            if ends_line {
                line += 1;
                line_start = index + 1;
            }
        }
        format!(
            "{problem} at position {} (line {line} column {})",
            self.at,
            self.at - line_start + 1
        )
    }

    fn unexpected(&self) -> String {
        let Some(unit) = self.units.get(self.at) else {
            return "Unexpected end of JSON input".to_string();
        };
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => return self.placed("Unexpected number"),
            Some(b'"') => return self.placed("Unexpected string"),
            _ => {}
        }
        let length = self.units.len();
        if length <= WHOLE_TEXT {
            let text = String::from_utf16_lossy(self.units);
            // What `String(value)` gives for values passed by mistake.
            if matches!(
                text.as_str(),
                "[object Object]" | "NaN" | "Infinity" | "undefined"
            ) {
                return format!("\"{text}\" is not valid JSON");
            }
        }
        let (mut from, mut to) = (0, length);
        let (mut before, mut after) = ("", "");
        if length > WHOLE_TEXT {
            if self.at >= CONTEXT {
                from = self.at - CONTEXT;
                before = "...";
            }
            if self.at + CONTEXT < length {
                to = self.at + CONTEXT;
                after = "...";
            }
        }
        format!(
            "Unexpected token '{}', {before}\"{}\"{after} is not valid JSON",
            String::from_utf16_lossy(&[*unit]),
            String::from_utf16_lossy(&self.units[from..to])
        )
    }

    fn document(&mut self) -> Result<(), String> {
        // Whether each open container is an object, one bit per level.
        let mut open: Vec<u64> = Vec::new();
        let mut depth = 0_usize;
        loop {
            self.skip_space();
            let opened = match self.peek() {
                Some(b'{') => {
                    self.at += 1;
                    self.skip_space();
                    if self.peek() == Some(b'}') {
                        self.at += 1;
                        None
                    } else {
                        self.property_name("Expected property name or '}'")?;
                        Some(true)
                    }
                }
                Some(b'[') => {
                    self.at += 1;
                    self.skip_space();
                    if self.peek() == Some(b']') {
                        self.at += 1;
                        None
                    } else {
                        Some(false)
                    }
                }
                Some(b'"') => {
                    self.string()?;
                    None
                }
                Some(b'-' | b'0'..=b'9') => {
                    self.number()?;
                    None
                }
                Some(b't') => self.word(b"true")?,
                Some(b'f') => self.word(b"false")?,
                Some(b'n') => self.word(b"null")?,
                _ => return Err(self.unexpected()),
            };
            if let Some(is_object) = opened {
                if depth.is_multiple_of(64) {
                    open.push(0);
                }
                let level = 1_u64 << (depth % 64);
                if let Some(levels) = open.last_mut() {
                    *levels = if is_object {
                        *levels | level
                    } else {
                        *levels & !level
                    };
                }
                depth += 1;
                continue;
            }
            // A value ended: close containers until another one follows.
            loop {
                self.skip_space();
                if depth == 0 {
                    return if self.at == self.units.len() {
                        Ok(())
                    } else {
                        Err(self.placed_after("Unexpected non-whitespace character after JSON"))
                    };
                }
                let in_object = open
                    .last()
                    .is_some_and(|levels| levels & (1_u64 << ((depth - 1) % 64)) != 0);
                if self.peek() == Some(b',') {
                    self.at += 1;
                    if in_object {
                        self.skip_space();
                        self.property_name("Expected double-quoted property name")?;
                    }
                    break;
                }
                if in_object {
                    self.expect(b'}', "Expected ',' or '}' after property value")?;
                } else {
                    self.expect(b']', "Expected ',' or ']' after array element")?;
                }
                depth -= 1;
                if depth.is_multiple_of(64) {
                    open.pop();
                }
            }
        }
    }

    fn property_name(&mut self, problem: &str) -> Result<(), String> {
        if self.peek() != Some(b'"') {
            return Err(self.placed(problem));
        }
        self.string()?;
        self.expect(b':', "Expected ':' after property name")
    }

    fn word(&mut self, word: &[u8]) -> Result<Option<bool>, String> {
        for byte in word {
            if self.peek() != Some(*byte) {
                return Err(self.unexpected());
            }
            self.at += 1;
        }
        Ok(None)
    }

    fn string(&mut self) -> Result<(), String> {
        self.at += 1;
        loop {
            match self.peek() {
                None => return Err(self.placed("Unterminated string")),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(0..0x20) => {
                    return Err(self.placed("Bad control character in string literal"));
                }
                Some(b'\\') => self.escape()?,
                Some(_) => self.at += 1,
            }
        }
    }

    fn escape(&mut self) -> Result<(), String> {
        self.at += 1;
        match self.units.get(self.at) {
            Some(0x75) => {
                for _ in 0..4 {
                    self.at += 1;
                    if !self.peek().is_some_and(|byte| byte.is_ascii_hexdigit()) {
                        return Err(self.placed("Bad Unicode escape"));
                    }
                }
            }
            Some(unit) if *unit <= 0xFF => {
                if !matches!(
                    self.peek(),
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
                ) {
                    return Err(self.placed("Bad escaped character"));
                }
            }
            _ => return Err(self.unexpected()),
        }
        self.at += 1;
        Ok(())
    }

    fn number(&mut self) -> Result<(), String> {
        let digit = |reader: &Self| reader.peek().is_some_and(|byte| byte.is_ascii_digit());
        if self.peek() == Some(b'-') {
            self.at += 1;
            if !digit(self) {
                return Err(self.placed("No number after minus sign"));
            }
        }
        if self.peek() == Some(b'0') {
            self.at += 1;
            if digit(self) {
                return Err(self.unexpected());
            }
        }
        self.skip_digits();
        if self.peek() == Some(b'.') {
            self.at += 1;
            if !digit(self) {
                return Err(self.placed("Unterminated fractional number"));
            }
            self.skip_digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !digit(self) {
                return Err(self.placed("Exponent part is missing a number"));
            }
            self.skip_digits();
        }
        Ok(())
    }
}
