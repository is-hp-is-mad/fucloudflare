//! What errors say (patched into this copy, see PATCHED.md): the words of V8,
//! with the name of what was not there, for the mistakes scripts make most.

use crate::{Context, JsNativeError, JsValue, error::JsError, property::PropertyKey};

fn kind(value: &JsValue) -> &'static str {
    if value.is_null() { "null" } else { "undefined" }
}

fn quoted(key: &PropertyKey) -> String {
    match key {
        PropertyKey::String(s) => s.to_std_string_lossy(),
        PropertyKey::Symbol(s) => s.descriptive_string().to_std_string_lossy(),
        PropertyKey::Index(i) => i.get().to_string(),
    }
}

/// `value.key` was asked for, and `value` is null or undefined.
#[cold]
pub(crate) fn cannot_read(value: &JsValue, key: &PropertyKey) -> JsError {
    let text = format!("Cannot read properties of {} (reading '{}')", kind(value), quoted(key));
    JsNativeError::typ().with_message(text).into()
}

/// `value.key` was to be set, and `value` is null or undefined.
#[cold]
pub(crate) fn cannot_set(value: &JsValue, key: &PropertyKey) -> JsError {
    let text = format!("Cannot set properties of {} (setting '{}')", kind(value), quoted(key));
    JsNativeError::typ().with_message(text).into()
}

/// What is called where the current frame is, as the script writes it.
fn callee(context: &Context) -> Option<String> {
    let frame = context.vm.frame();
    let info = frame.code_block().source_info();
    // (the pc is that of the next instruction)
    let at = info.map().find(frame.pc.saturating_sub(1))?;
    let text = info.text_spanned().source_text();
    let text = text.all()?;
    let (mut line, mut start) = (1, 0);
    while line < at.line_number() {
        let end = text[start..].iter().position(|c| matches!(c, 0x0A | 0x0D | 0x2028 | 0x2029))?;
        start += end + if text[start + end] == 0x0D && text.get(start + end + 1) == Some(&0x0A) { 2 } else { 1 };
        line += 1;
    }
    // (columns count characters, not code units)
    let mut index = start;
    for _ in 1..at.column_number() {
        index += if (0xD800..0xDC00).contains(text.get(index)?) { 2 } else { 1 };
    }
    if *text.get(index)? != u16::from(b'(') {
        return None;
    }
    // back over `name`, `.name`, `[…]` and `(…)`, up to the last 80
    let mut out: Vec<u16> = Vec::new();
    let from = index;
    let is_name = |c: u16| c > 127 || (c as u8).is_ascii_alphanumeric() || matches!(c as u8, b'_' | b'$' | b'#');
    while index > start && from - index < 200 {
        let c = text[index - 1];
        if is_name(c) || matches!(c as u8, b'.' | b'?') {
            out.push(c);
            index -= 1;
        } else if matches!(c as u8, b')' | b']') {
            let (open, close) = if c == u16::from(b')') { (b'(', b')') } else { (b'[', b']') };
            let end = index;
            let mut depth = 0;
            loop {
                if index == start || end - index > 120 {
                    return None;
                }
                let c = text[index - 1];
                index -= 1;
                if c == u16::from(close) {
                    depth += 1;
                } else if c == u16::from(open) {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            if open == b'(' && end - index > 2 {
                out.extend(")...(".encode_utf16());
            } else {
                out.extend(text[index..end].iter().rev());
            }
        } else {
            break;
        }
    }
    out.reverse();
    let said = String::from_utf16_lossy(&out);
    let said = said.trim_start_matches(['.', '?']);
    // (`return(…)()` and the like: a word before a parenthesis that is no name)
    let plain = !said.is_empty() && said.len() <= 80 && !said.starts_with(|c: char| c.is_ascii_digit());
    plain.then(|| said.to_owned())
}

/// What was called is no function.
#[cold]
pub(crate) fn not_a_function(context: &Context) -> JsError {
    let text = callee(context).map_or_else(|| "value is not a function".to_owned(), |what| format!("{what} is not a function"));
    JsNativeError::typ().with_message(text).into()
}

/// What `new` was used on is no constructor.
#[cold]
pub(crate) fn not_a_constructor(context: &Context) -> JsError {
    let text = callee(context).map_or_else(|| "value is not a constructor".to_owned(), |what| format!("{what} is not a constructor"));
    JsNativeError::typ().with_message(text).into()
}
