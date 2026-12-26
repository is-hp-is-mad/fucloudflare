//! The text of `JSON.parse` turned into values, without the detour through a
//! script (patched: upstream checks the text with `serde_json`, then parses,
//! compiles and runs it as JavaScript). The errors read as V8's do.
//!
//! What is open is kept in a `Vec`, not on the thread's stack: a text may
//! nest as deep as it likes.

use super::JsonNode;
use crate::{
    Context, JsNativeError, JsResult, JsString, JsValue,
    builtins::Array,
    object::JsObject,
    property::{PropertyDescriptor, PropertyKey},
};
use boa_string::{JsStr, JsStrVariant};

/// The units of a string: bytes of a Latin-1 one, else UTF-16.
trait Units: Copy {
    fn unit(self) -> u16;
    fn string(units: &[Self]) -> JsString;
}

impl Units for u8 {
    fn unit(self) -> u16 {
        self.into()
    }
    fn string(units: &[u8]) -> JsString {
        JsString::from(JsStr::latin1(units))
    }
}

impl Units for u16 {
    fn unit(self) -> u16 {
        self
    }
    fn string(units: &[u16]) -> JsString {
        // (as short as it can be: most strings of a text with one Chinese word are ASCII)
        if units.iter().all(|&u| u < 0x80) {
            let bytes: Vec<u8> = units.iter().map(|&u| u as u8).collect();
            return JsString::from(JsStr::latin1(&bytes));
        }
        JsString::from(units)
    }
}

/// An array or object that has begun and not ended.
enum Open {
    Array(Vec<JsValue>, Vec<JsonNode>),
    Object(JsObject, PropertyKey, String, Vec<(String, JsonNode)>),
}

struct Text<'a, U> {
    units: &'a [U],
    at: usize,
    /// Is the source of the values wanted too (for a reviver)?
    nodes: bool,
}

/// The value of `text`, and with `nodes` where each part of it stood.
pub(super) fn parse(text: &JsString, nodes: bool, context: &mut Context) -> JsResult<(JsValue, Option<JsonNode>)> {
    match text.as_str().variant() {
        JsStrVariant::Latin1(units) => Text { units, at: 0, nodes }.value(context),
        JsStrVariant::Utf16(units) => Text { units, at: 0, nodes }.value(context),
    }
}

fn error(message: String) -> crate::JsError {
    JsNativeError::syntax().with_message(message).into()
}

impl<U: Units> Text<'_, U> {
    fn peek(&self) -> Option<u16> {
        self.units.get(self.at).map(|u| u.unit())
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(0x20 | 0x0a | 0x0d | 0x09)) {
            self.at += 1;
        }
    }

    fn is(&self, c: u8) -> bool {
        self.peek() == Some(c.into())
    }

    /// `what` at the place it was read up to.
    fn wrong(&self, what: &str) -> crate::JsError {
        self.wrong_at(what, self.at)
    }

    fn wrong_at(&self, what: &str, at: usize) -> crate::JsError {
        let (mut line, mut column) = (1, 1);
        for (i, u) in self.units[..at.min(self.units.len())].iter().enumerate() {
            let u = u.unit();
            let crlf = u == 0x0d && self.units.get(i + 1).is_some_and(|n| n.unit() == 0x0a);
            if (u == 0x0a || u == 0x0d) && !crlf {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        let within = if what.ends_with("JSON") { "" } else { " in JSON" };
        error(format!("{what}{within} at position {at} (line {line} column {column})"))
    }

    /// The error for a unit that begins no value, or for the end of the text.
    fn unexpected(&self) -> crate::JsError {
        let Some(unit) = self.peek() else { return error("Unexpected end of JSON input".into()) };
        if unit == u16::from(b'"') {
            return self.wrong("Unexpected string");
        }
        if unit == u16::from(b'-') || (u16::from(b'0')..=u16::from(b'9')).contains(&unit) {
            return self.wrong("Unexpected number");
        }
        let part = |from: usize, to: usize| String::from_utf16_lossy(&self.units[from..to].iter().map(|u| u.unit()).collect::<Vec<_>>());
        let len = self.units.len();
        if len < 20 {
            let whole = part(0, len);
            if matches!(whole.as_str(), "NaN" | "Infinity" | "undefined" | "[object Object]") {
                return error(format!("\"{whole}\" is not valid JSON"));
            }
        }
        let token = part(self.at, self.at + 1);
        const AROUND: usize = 10;
        let (mut from, mut to, mut before, mut after) = (0, len, "", "");
        if len > AROUND * 2 {
            if self.at >= AROUND {
                from = self.at - AROUND;
                before = "...";
            }
            if self.at + AROUND < len {
                to = self.at + AROUND;
                after = "...";
            }
        }
        error(format!("Unexpected token '{token}', {before}\"{}\"{after} is not valid JSON", part(from, to)))
    }

    fn word(&mut self, word: &str, value: JsValue) -> JsResult<JsValue> {
        for c in word.bytes() {
            if !self.is(c) {
                return Err(self.unexpected());
            }
            self.at += 1;
        }
        Ok(value)
    }

    fn digits(&mut self) -> bool {
        let from = self.at;
        while self.peek().is_some_and(|u| (0x30..=0x39).contains(&u)) {
            self.at += 1;
        }
        self.at > from
    }

    fn number(&mut self) -> JsResult<JsValue> {
        let from = self.at;
        let negative = self.is(b'-');
        if negative {
            self.at += 1;
        }
        let first = self.at;
        if self.is(b'0') {
            self.at += 1;
            if self.peek().is_some_and(|u| (0x30..=0x39).contains(&u)) {
                return Err(self.wrong("Unexpected number"));
            }
        } else if !self.digits() {
            return Err(self.wrong("No number after minus sign"));
        }
        let whole = self.at;
        if self.is(b'.') {
            self.at += 1;
            if !self.digits() {
                return Err(self.wrong("Unterminated fractional number"));
            }
        }
        if self.is(b'e') || self.is(b'E') {
            self.at += 1;
            if self.is(b'+') || self.is(b'-') {
                self.at += 1;
            }
            if !self.digits() {
                return Err(self.wrong("Exponent part is missing a number"));
            }
        }
        if self.at == whole && whole - first <= 9 {
            let n = self.units[first..whole].iter().fold(0i32, |n, u| n * 10 + i32::from(u.unit() as u8 - b'0'));
            if n != 0 || !negative {
                return Ok(JsValue::from(if negative { -n } else { n }));
            }
        }
        let text: String = self.units[from..self.at].iter().map(|u| u.unit() as u8 as char).collect();
        Ok(JsValue::from(text.parse::<f64>().unwrap_or(f64::NAN)))
    }

    /// A string, from the quote it begins with to after the one it ends with.
    fn string(&mut self) -> JsResult<JsString> {
        self.at += 1;
        let from = self.at;
        let mut out: Vec<u16> = Vec::new(); // (once there was an escape)
        let mut copied = from;
        loop {
            let Some(unit) = self.peek() else { return Err(self.wrong("Unterminated string")) };
            match unit {
                0x22 => {
                    let rest = &self.units[copied..self.at];
                    self.at += 1;
                    if copied == from {
                        return Ok(U::string(rest));
                    }
                    out.extend(rest.iter().map(|u| u.unit()));
                    return Ok(<u16 as Units>::string(&out));
                }
                0x5c => {
                    out.extend(self.units[copied..self.at].iter().map(|u| u.unit()));
                    self.at += 1;
                    let Some(escape) = self.peek() else { return Err(self.wrong("Unterminated string")) };
                    out.push(match u8::try_from(escape).unwrap_or(0) {
                        c @ (b'"' | b'\\' | b'/') => c.into(),
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'n' => 0x0a,
                        b'r' => 0x0d,
                        b't' => 0x09,
                        b'u' => {
                            let mut n = 0;
                            for _ in 0..4 {
                                self.at += 1;
                                let digit = self.peek().and_then(|u| char::from_u32(u.into())).and_then(|c| c.to_digit(16));
                                let Some(digit) = digit else {
                                    return Err(self.wrong(if self.peek().is_none() { "Unterminated string" } else { "Bad Unicode escape" }));
                                };
                                n = n * 16 + digit as u16;
                            }
                            n
                        }
                        _ => return Err(self.wrong("Bad escaped character")),
                    });
                    self.at += 1;
                    copied = self.at;
                }
                0..0x20 => return Err(self.wrong("Bad control character in string literal")),
                _ => self.at += 1,
            }
        }
    }

    /// The name of a property and the colon after it.
    fn name(&mut self) -> JsResult<(PropertyKey, String)> {
        let name = self.string()?;
        let text = if self.nodes { name.to_std_string_escaped() } else { String::new() };
        self.space();
        if !self.is(b':') {
            return Err(self.wrong("Expected ':' after property name"));
        }
        self.at += 1;
        Ok((name.into(), text))
    }

    fn value(mut self, context: &mut Context) -> JsResult<(JsValue, Option<JsonNode>)> {
        let mut open: Vec<Open> = Vec::new();
        loop {
            // (the source of the parts is let go of part within part)
            if self.nodes && open.len() > 10_000 {
                return Err(crate::error::too_deep());
            }
            // a value begins here
            self.space();
            let from = self.at;
            let mut node = None;
            let mut value = match self.peek().and_then(|u| u8::try_from(u).ok()) {
                Some(b'{') => {
                    self.at += 1;
                    self.space();
                    let object = JsObject::with_object_proto(context.intrinsics());
                    if self.is(b'}') {
                        self.at += 1;
                        node = self.nodes.then(|| JsonNode::Object(Vec::new()));
                        object.into()
                    } else if self.is(b'"') {
                        let (key, text) = self.name()?;
                        open.push(Open::Object(object, key, text, Vec::new()));
                        continue;
                    } else {
                        return Err(self.wrong("Expected property name or '}'"));
                    }
                }
                Some(b'[') => {
                    self.at += 1;
                    self.space();
                    if self.is(b']') {
                        self.at += 1;
                        node = self.nodes.then(|| JsonNode::Array(Vec::new()));
                        Array::create_array_from_list([], context).into()
                    } else {
                        open.push(Open::Array(Vec::new(), Vec::new()));
                        continue;
                    }
                }
                Some(b'"') => self.string()?.into(),
                Some(b'-' | b'0'..=b'9') => self.number()?,
                Some(b't') => self.word("true", true.into())?,
                Some(b'f') => self.word("false", false.into())?,
                Some(b'n') => self.word("null", JsValue::null())?,
                _ => return Err(self.unexpected()),
            };
            if self.nodes && node.is_none() {
                let source: Vec<u16> = self.units[from..self.at].iter().map(|u| u.unit()).collect();
                node = Some(JsonNode::Primitive(String::from_utf16_lossy(&source)));
            }
            // and what is around it goes on, or ends too
            loop {
                self.space();
                match open.last_mut() {
                    None => {
                        if self.at < self.units.len() {
                            return Err(self.wrong("Unexpected non-whitespace character after JSON"));
                        }
                        return Ok((value, node));
                    }
                    Some(Open::Array(items, nodes)) => {
                        items.push(value);
                        nodes.extend(node.take());
                        if self.is(b',') {
                            self.at += 1;
                            break;
                        }
                        if !self.is(b']') {
                            return Err(self.wrong("Expected ',' or ']' after array element"));
                        }
                        self.at += 1;
                        let (items, nodes) = (std::mem::take(items), std::mem::take(nodes));
                        open.pop();
                        node = self.nodes.then(|| JsonNode::Array(nodes));
                        value = Array::create_array_from_list(items, context).into();
                    }
                    Some(Open::Object(object, key, text, nodes)) => {
                        // (its own plain property: no setter of a prototype sees it)
                        object.insert_property(key.clone(), PropertyDescriptor::builder().value(value).writable(true).enumerable(true).configurable(true));
                        nodes.extend(node.take().map(|n| (std::mem::take(text), n)));
                        if self.is(b',') {
                            self.at += 1;
                            self.space();
                            if !self.is(b'"') {
                                return Err(self.wrong("Expected double-quoted property name"));
                            }
                            (*key, *text) = self.name()?;
                            break;
                        }
                        if !self.is(b'}') {
                            return Err(self.wrong("Expected ',' or '}' after property value"));
                        }
                        self.at += 1;
                        value = object.clone().into();
                        node = self.nodes.then(|| JsonNode::Object(std::mem::take(nodes)));
                        open.pop();
                    }
                }
            }
        }
    }
}
