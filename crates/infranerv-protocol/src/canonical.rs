use std::collections::HashSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::ProtocolError;

/// Maximum admitted raw JSON event size (1 MiB).
pub const MAX_RAW_BYTES: usize = 1024 * 1024;
/// Maximum admitted JSON nesting depth.
pub const MAX_NESTING_DEPTH: usize = 64;
/// IEEE-754 max safe integer (2^53 - 1) per RFC 7493 I-JSON.
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
/// IEEE-754 min safe integer (-(2^53 - 1)) per RFC 7493 I-JSON.
pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;

/// Admits raw JSON bytes under fail-closed security rules (size cap, nesting depth,
/// duplicate object keys including unicode escapes, and IEEE-754 safe integer bounds)
/// before canonicalizing according to RFC 8785 (JCS).
pub fn admit_and_canonicalize_raw(raw: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if raw.len() > MAX_RAW_BYTES {
        return Err(ProtocolError::PayloadTooLarge {
            size: raw.len(),
            max: MAX_RAW_BYTES,
        });
    }
    if std::str::from_utf8(raw).is_err() {
        return Err(ProtocolError::InvalidJson(
            "input is not valid UTF-8".into(),
        ));
    }

    let mut scanner = JsonScanner::new(raw);
    scanner.scan_value(0)?;
    scanner.skip_ws();
    if !scanner.is_eof() {
        return Err(ProtocolError::InvalidJson(
            "trailing non-whitespace bytes".into(),
        ));
    }

    let value: Value =
        serde_json::from_slice(raw).map_err(|e| ProtocolError::InvalidJson(e.to_string()))?;
    canonicalize_value(&value)
}

/// Canonicalizes an in-memory `serde_json::Value` under RFC 8785 with depth and integer checks.
pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, ProtocolError> {
    validate_value_tree(value, 0)?;
    serde_json_canonicalizer::to_vec(value)
        .map_err(|e| ProtocolError::Canonicalization(e.to_string()))
}

/// Computes `SHA256(prev_hash || record_canonical)` for Sprint 4+ tamper-evident audit ledgers.
#[must_use]
pub fn hash_chain_next(prev_hash: &[u8; 32], record_canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash);
    hasher.update(record_canonical);
    hasher.finalize().into()
}

fn validate_value_tree(value: &Value, depth: usize) -> Result<(), ProtocolError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ProtocolError::NestingTooDeep {
            max: MAX_NESTING_DEPTH,
        });
    }
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                    return Err(ProtocolError::UnsafeInteger(i.to_string()));
                }
            } else if let Some(u) = n.as_u64()
                && u > MAX_SAFE_INT as u64
            {
                return Err(ProtocolError::UnsafeInteger(u.to_string()));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_value_tree(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                validate_value_tree(val, depth + 1)?;
            }
            Ok(())
        }
    }
}

struct JsonScanner<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    const fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.src.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), ProtocolError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(ProtocolError::NestingTooDeep {
                max: MAX_NESTING_DEPTH,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.scan_object(depth + 1),
            Some(b'[') => self.scan_array(depth + 1),
            Some(b'"') => {
                let _ = self.scan_string()?;
                Ok(())
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            Some(other) => Err(ProtocolError::InvalidJson(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            ))),
            None => Err(ProtocolError::InvalidJson("unexpected end of JSON".into())),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ProtocolError> {
        for &expected in lit {
            if self.next_byte() != Some(expected) {
                return Err(ProtocolError::InvalidJson("invalid JSON literal".into()));
            }
        }
        Ok(())
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), ProtocolError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(ProtocolError::NestingTooDeep {
                max: MAX_NESTING_DEPTH,
            });
        }
        self.next_byte(); // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.next_byte();
            return Ok(());
        }

        let mut seen_keys = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ProtocolError::InvalidJson(
                    "expected object key string".into(),
                ));
            }
            let key = self.scan_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err(ProtocolError::DuplicateKey(key));
            }
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(ProtocolError::InvalidJson("expected ':' after key".into()));
            }
            self.scan_value(depth)?;
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => {}
                Some(b'}') => return Ok(()),
                _ => {
                    return Err(ProtocolError::InvalidJson(
                        "expected ',' or '}' in object".into(),
                    ));
                }
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), ProtocolError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(ProtocolError::NestingTooDeep {
                max: MAX_NESTING_DEPTH,
            });
        }
        self.next_byte(); // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.next_byte();
            return Ok(());
        }

        loop {
            self.scan_value(depth)?;
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => {}
                Some(b']') => return Ok(()),
                _ => {
                    return Err(ProtocolError::InvalidJson(
                        "expected ',' or ']' in array".into(),
                    ));
                }
            }
        }
    }

    fn scan_string(&mut self) -> Result<String, ProtocolError> {
        if self.next_byte() != Some(b'"') {
            return Err(ProtocolError::InvalidJson("expected opening quote".into()));
        }
        let mut out = String::new();
        while let Some(b) = self.next_byte() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| ProtocolError::InvalidJson("unterminated escape".into()))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.read_hex_u16()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u')
                                {
                                    return Err(ProtocolError::InvalidJson(
                                        "unpaired high surrogate".into(),
                                    ));
                                }
                                let low = self.read_hex_u16()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(ProtocolError::InvalidJson(
                                        "invalid low surrogate".into(),
                                    ));
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    ProtocolError::InvalidJson("invalid unicode scalar".into())
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    ProtocolError::InvalidJson("invalid unicode escape".into())
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(ProtocolError::InvalidJson(
                                "invalid escape sequence".into(),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ProtocolError::InvalidJson(
                        "unescaped control character in string".into(),
                    ));
                }
                _ => {
                    let start = self.pos - 1;
                    while let Some(next) = self.peek() {
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| {
                        ProtocolError::InvalidJson("invalid UTF-8 in string".into())
                    })?;
                    out.push_str(slice);
                }
            }
        }
        Err(ProtocolError::InvalidJson(
            "unterminated JSON string".into(),
        ))
    }

    fn read_hex_u16(&mut self) -> Result<u16, ProtocolError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| ProtocolError::InvalidJson("truncated unicode escape".into()))?;
            let nibble = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(ProtocolError::InvalidJson("non-hex unicode escape".into())),
            };
            val = (val << 4) | u16::from(nibble);
        }
        Ok(val)
    }

    fn scan_number(&mut self) -> Result<(), ProtocolError> {
        let start = self.pos;
        let mut is_float = false;

        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ProtocolError::InvalidJson("invalid JSON number".into())),
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtocolError::InvalidJson(
                    "expected fractional digit".into(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ProtocolError::InvalidJson("expected exponent digit".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| ProtocolError::InvalidJson("invalid number UTF-8".into()))?;

        if !is_float {
            let parsed: i128 = token
                .parse()
                .map_err(|_| ProtocolError::UnsafeInteger(token.to_string()))?;
            if !(i128::from(MIN_SAFE_INT)..=i128::from(MAX_SAFE_INT)).contains(&parsed) {
                return Err(ProtocolError::UnsafeInteger(token.to_string()));
            }
        }
        Ok(())
    }
}
