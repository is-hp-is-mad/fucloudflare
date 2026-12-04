//! Cross-site scripting read as HTML: entities are undone (`&#x3c;`,
//! `&colon;`), tags are taken apart into their attributes the way a browser
//! does (`<svg/onload=…`, unclosed tags), and what runs script is looked for:
//! a script element, an event handler, a `javascript:` URL in an attribute
//! that loads one, frames and objects, and a value that ends an attribute or
//! a script string and goes on as code (`" onmouseover=…`, `';alert(1)//`).
//! Markup that runs nothing (`<b>`, `<a href="/x">`, `Vec<String>`) is not
//! enough.

use super::{Finding, CERTAIN, STRONG, WEAK};
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

/// HTML character references undone, as a browser would in an attribute.
pub fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let r = &rest[at + 1..];
        let (ch, used) = if let Some(num) = r.strip_prefix('#') {
            let (hex, digits) = match num.strip_prefix(['x', 'X']) {
                Some(h) => (true, h),
                None => (false, num),
            };
            let n = digits.bytes().take_while(|b| if hex { b.is_ascii_hexdigit() } else { b.is_ascii_digit() }).count();
            let v = if n == 0 { None } else { u32::from_str_radix(&digits[..n.min(8)], if hex { 16 } else { 10 }).ok() };
            match v.and_then(char::from_u32) {
                Some(c) => {
                    let mut used = 1 + usize::from(hex) + n;
                    if r[used..].starts_with(';') {
                        used += 1;
                    }
                    (Some(c), used)
                }
                None => (None, 0),
            }
        } else {
            let n = r.bytes().take_while(|b| b.is_ascii_alphanumeric()).count();
            let c = match r[..n].to_ascii_lowercase().as_str() {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "amp" => Some('&'),
                "colon" => Some(':'),
                "tab" => Some('\t'),
                "newline" => Some('\n'),
                "sol" => Some('/'),
                "lpar" => Some('('),
                "rpar" => Some(')'),
                "grave" => Some('`'),
                "equals" => Some('='),
                "lowbar" => Some('_'),
                "period" => Some('.'),
                _ => None,
            };
            let used = n + usize::from(r[n..].starts_with(';'));
            (c, used)
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &r[used..];
            }
            None => {
                out.push('&');
                rest = r;
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

const URL_ATTRS: &[&str] = &["href", "src", "action", "formaction", "data", "xlink:href", "background", "lowsrc", "poster", "dynsrc", "codebase", "values", "to", "from", "by", "content", "srcset", "ping"];
const FRAMES: &[&str] = &["iframe", "frame", "frameset", "object", "embed", "applet", "base", "portal"];

/// Script in a handler or a URL: a call, a template, an arrow, a sink.
static CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[\w$\].)]\s*\(|`|=>|\b(alert|prompt|confirm|eval|fetch|atob|import|document|window|location|top|self|parent|constructor|settimeout|setinterval)\b").unwrap()
});
static ATTR_BREAK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)["'`][\s/]*>?[\s/]*([a-z-]{1,20}[\s/]+){0,3}(\bon[a-z]{3,30}|style|autofocus|srcdoc)\s*=|["'`]\s*>\s*<[a-z]"#).unwrap());
static JS_BREAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["'`]\s*[-+;,)\]}|&^*/]+\s*(?:[\w.]+\s*[-+;,]\s*)?(alert|prompt|confirm|eval|fetch|import|atob|settimeout|setinterval|function|document\.|window\.|top\[|self\[|this\[|constructor)\s*[(`.\[]"#).unwrap()
});
static CLIENT_TEMPLATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\{\{[^}]{0,80}(constructor\s*\.\s*constructor|\$on\.constructor|\$eval\s*\(|\$emit\s*\(|_c\.constructor)").unwrap());

struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
    /// Where the tag ends (after `>`), or the end of the value.
    end: usize,
    closed: bool,
}

/// The tag starting at `at` (just after `<`), read as a browser would.
fn tag(s: &str, at: usize) -> Option<Tag> {
    let b = s.as_bytes();
    let mut i = at;
    if !b.get(i).is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b':') {
        i += 1;
    }
    let name = s[at..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/' || b[i] == 0x0b || b[i] == 0x0c) {
            i += 1;
        }
        if i >= b.len() {
            return Some(Tag { name, attrs, end: i, closed: false });
        }
        if b[i] == b'>' {
            return Some(Tag { name, attrs, end: i + 1, closed: true });
        }
        let start = i;
        while i < b.len() && !(b[i].is_ascii_whitespace() || matches!(b[i], b'>' | b'=' | b'/') || b[i] == 0x0b) {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let key = s[start..i].to_ascii_lowercase();
        let mut j = i;
        while j < b.len() && (b[j].is_ascii_whitespace() || b[j] == 0x0b) {
            j += 1;
        }
        let mut value = String::new();
        if b.get(j) == Some(&b'=') {
            j += 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            match b.get(j) {
                Some(&q) if q == b'"' || q == b'\'' || q == b'`' => {
                    let end = s[j + 1..].find(q as char).map(|p| j + 1 + p).unwrap_or(s.len());
                    value = s[j + 1..end].to_string();
                    j = (end + 1).min(s.len());
                }
                _ => {
                    let end = s[j..].find(|c: char| c.is_ascii_whitespace() || c == '>').map(|p| j + p).unwrap_or(s.len());
                    value = s[j..end].to_string();
                    j = end;
                }
            }
            i = j;
        }
        attrs.push((key, value));
        if attrs.len() > 64 {
            return Some(Tag { name, attrs, end: i, closed: false });
        }
    }
}

/// A URL with whitespace and control characters taken out, as browsers do.
fn scheme(v: &str) -> String {
    v.chars().filter(|c| !c.is_whitespace() && !c.is_control() && *c != '\u{0}').take(32).collect::<String>().to_ascii_lowercase()
}

/// Cross-site scripting findings for one value.
pub fn detect(raw: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let decoded = unescape(raw);
    let s: &str = &decoded;
    if !s.bytes().any(|b| matches!(b, b'<' | b'"' | b'\'' | b'`' | b':' | b'{')) {
        return out;
    }
    let mut add = |points: u32, why: &str| out.push(Finding { rule: "100002", points, why: why.to_string() });
    let lower = s.to_ascii_lowercase();
    let mut at = 0;
    let mut tags = 0;
    while let Some(p) = lower[at..].find('<') {
        let i = at + p + 1;
        at = i;
        if lower[i..].starts_with("/script") {
            add(STRONG, "closes a script element");
            continue;
        }
        let Some(t) = tag(s, i) else { continue };
        tags += 1;
        if tags > 256 {
            break;
        }
        if t.name == "script" {
            let body_end = lower[t.end..].find("</script").map(|p| t.end + p).unwrap_or(lower.len());
            let body = &s[t.end.min(body_end)..body_end];
            if t.attrs.iter().any(|(k, v)| k == "src" && !v.is_empty()) || (t.closed && CODE.is_match(body)) {
                add(CERTAIN, "a script element with code");
            } else if body_end < lower.len() || body.trim().is_empty() {
                add(STRONG, "a script element");
            } else {
                // "the <script> tag in the footer": a tag named in a sentence
                add(WEAK, "a script tag in text");
            }
        }
        if FRAMES.contains(&t.name.as_str()) {
            // an embedded video in a post (<iframe src="https://…">) shows a
            // page of its own and runs nothing here; a frame with no source,
            // one from the page's own scheme (//evil), data: or a <base> does more
            let src = t.attrs.iter().find(|(k, _)| matches!(k.as_str(), "src" | "data")).map(|(_, v)| v.trim().to_ascii_lowercase());
            if t.name != "base" && src.is_some_and(|v| v.starts_with("https://")) {
                add(WEAK, "a frame showing another site");
            } else {
                add(STRONG, "a frame, object or base element");
            }
        }
        if t.name == "meta" && t.attrs.iter().any(|(k, v)| k == "http-equiv" && v.eq_ignore_ascii_case("refresh")) {
            add(STRONG, "a meta refresh");
        }
        for (k, v) in &t.attrs {
            let event = k.len() > 4 && k.len() <= 32 && k.starts_with("on") && k[2..].bytes().all(|c| c.is_ascii_alphabetic());
            if event {
                if CODE.is_match(v) {
                    add(CERTAIN, "an event handler with script");
                } else if !v.is_empty() {
                    add(STRONG, "an event handler");
                } else {
                    add(WEAK, "an event handler");
                }
            }
            if URL_ATTRS.contains(&k.as_str()) || k.ends_with(":href") {
                let url = scheme(v);
                if url.starts_with("javascript:") || url.starts_with("vbscript:") || url.contains("url=javascript:") {
                    add(CERTAIN, "a javascript: URL in an attribute");
                } else if url.starts_with("data:text/html") || url.starts_with("data:image/svg") || url.starts_with("data:application/xhtml") || url.starts_with("data:text/xml") {
                    add(STRONG, "a data: URL with a document in an attribute");
                }
            }
            if k == "srcdoc" && (v.contains('<') || v.contains("&lt")) {
                add(STRONG, "a frame's srcdoc");
            }
            if k == "style" {
                let css = scheme(v);
                if css.contains("expression(") || css.contains("javascript:") || css.contains("behavior:") || css.contains("-moz-binding") {
                    add(STRONG, "script in a style attribute");
                }
            }
        }
    }
    // the quote must open nothing the value itself opened: in
    // `<img alt="a">` the quote before `>` closes alt="…", in `x"><svg` it
    // closes the page's attribute the value was put in
    let breaks = ATTR_BREAK.find_iter(s).find(|m| {
        let q = s.as_bytes()[m.start()];
        s.as_bytes()[..m.start()].iter().filter(|&&c| c == q).count() % 2 == 0
    });
    if let Some(m) = breaks {
        let rest = &s[m.end()..];
        let rest = &rest[..rest.char_indices().nth(80).map(|(i, _)| i).unwrap_or(rest.len())];
        add(if CODE.is_match(rest) { CERTAIN } else { STRONG }, "ends an attribute and adds a handler or a tag");
    }
    // a value that is a script URL: ?next=javascript:alert(1)
    let url = scheme(s.trim_start_matches(['"', '\'', ' ']));
    if url.starts_with("javascript:") || url.starts_with("vbscript:") {
        add(if CODE.is_match(&s[s.find(':').map(|p| p + 1).unwrap_or(0)..]) { CERTAIN } else { STRONG }, "a javascript: URL");
    } else if url.starts_with("data:text/html") || url.starts_with("data:image/svg") {
        add(STRONG, "a data: URL with a document");
    }
    if JS_BREAK.is_match(s) {
        add(STRONG, "ends a script string and goes on as code");
    }
    if CLIENT_TEMPLATE.is_match(s) {
        add(CERTAIN, "a client-side template expression that reaches Function");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worst(v: &str) -> u32 {
        detect(v).iter().map(|f| f.points).max().unwrap_or(0)
    }

    #[test]
    fn scripts() {
        for v in [
            "<script>alert(1)</script>",
            "<script src=//evil.example/x.js></script>",
            "<svg/onload=alert(1)>",
            "<img src=x onerror=alert(1)//",
            "<IMG SRC=JaVaScRiPt:alert('XSS')>",
            "<img src=\"jav&#x09;ascript:alert(1)\">",
            "&lt;img src=x onerror=alert(document.cookie)&gt;",
            "<a href=\"javascript&colon;alert(1)\">x</a>",
            "\" onmouseover=\"alert(1)",
            "'><svg onload=fetch('//x')>",
            "<body onload=eval(atob('YWxlcnQoMSk='))>",
            "<details open ontoggle=alert`1`>",
            "<iframe srcdoc='<script>alert(1)</script>'>",
            "{{constructor.constructor('alert(1)')()}}",
            "<scr<script>ipt>alert(1)</script>",
            "<math><a xlink:href=javascript:alert(1)>x",
        ] {
            assert_eq!(worst(v), CERTAIN, "{v}: {:?}", detect(v));
        }
        for v in ["<iframe src=//evil.example>", "';alert(1)//", "\"-alert(1)-\"", "</script><b>", "<object data=data:text/html;base64,PHNjcmlwdD4=>", "<script>"] {
            assert!(worst(v) >= STRONG, "{v}: {:?}", detect(v));
        }
    }

    #[test]
    fn markup_that_runs_nothing() {
        for v in [
            "<b>bold</b> and <a href=\"/x\">a link</a>",
            "<img src=\"cat.png\" alt=\"a cat\">",
            "a < b and c > d",
            "Vec<String> and HashMap<K, V>",
            "she said \"hi\" on Monday",
            "x<y",
            "Tom's \"great\" idea: use (parens)",
            "{{ user.name }} and {{ items | length }}",
            "<p style=\"color: red\">red</p>",
            "mailto:me@example.com",
            "<ul><li>one</li><li>two</li></ul>",
        ] {
            assert!(worst(v) < STRONG, "{v}: {:?}", detect(v));
        }
    }
}
