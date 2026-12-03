//! A small, defensive reader for the subset of YAML that nuclei templates
//! are written in: block mappings and sequences, `|` / `>` block scalars,
//! single- and double-quoted scalars, plain scalars and one-level flow
//! sequences (`[a, b]`). Anchors, aliases, tags, multi-document streams and
//! flow mappings are not supported: a template using them is refused.
//!
//! Everything comes back as a [`serde_json::Value`] of objects, arrays and
//! strings (numbers and booleans stay strings): templates are untrusted
//! input, so the reader only builds data, bounded in size and depth, and
//! never evaluates anything.

use serde_json::{Map, Value};

/// Input longer than this is refused (a real template is a few KiB).
pub const MAX_BYTES: usize = 256 << 10;
/// Nesting deeper than this is refused.
const MAX_DEPTH: usize = 32;
/// Lines beyond this are refused.
const MAX_LINES: usize = 10_000;
/// Values (scalars, mappings, sequences) beyond this are refused.
const MAX_NODES: usize = 20_000;

/// Parse `text` into a value, or say why it is not in the supported subset.
pub fn parse(text: &str) -> Result<Value, String> {
    if text.len() > MAX_BYTES {
        return Err(format!("template is larger than {MAX_BYTES} bytes"));
    }
    let lines: Vec<String> = text.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
    if lines.len() > MAX_LINES {
        return Err("template has too many lines".into());
    }
    let mut p = Parser { lines, pos: 0, nodes: 0 };
    p.skip_blank();
    if p.pos < p.lines.len() && p.lines[p.pos].trim() == "---" {
        p.pos += 1;
    }
    p.skip_blank();
    if p.pos >= p.lines.len() {
        return Ok(Value::Object(Map::new()));
    }
    let indent = p.indent_of(p.pos)?;
    let value = p.node(indent, 0)?;
    p.skip_blank();
    if p.pos < p.lines.len() {
        let rest = p.lines[p.pos].trim();
        if rest != "---" && rest != "..." {
            return Err(format!("unexpected content at line {}", p.pos + 1));
        }
    }
    Ok(value)
}

struct Parser {
    lines: Vec<String>,
    pos: usize,
    nodes: usize,
}

/// A line holding only a comment, or nothing.
fn blank(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with('#')
}

impl Parser {
    fn count(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err("template has too many values".into());
        }
        Ok(())
    }

    fn skip_blank(&mut self) {
        while self.pos < self.lines.len() && blank(&self.lines[self.pos]) {
            self.pos += 1;
        }
    }

    fn indent_of(&self, i: usize) -> Result<usize, String> {
        let line = &self.lines[i];
        let spaces = line.len() - line.trim_start_matches(' ').len();
        if line[spaces..].starts_with('\t') {
            return Err(format!("tab used for indentation at line {}", i + 1));
        }
        Ok(spaces)
    }

    /// The next non-blank line at or after `pos`, with its indentation.
    fn peek(&self) -> Result<Option<(usize, usize)>, String> {
        let mut i = self.pos;
        while i < self.lines.len() && blank(&self.lines[i]) {
            i += 1;
        }
        if i >= self.lines.len() {
            return Ok(None);
        }
        Ok(Some((i, self.indent_of(i)?)))
    }

    /// The node that starts on the next non-blank line, which is indented by `indent`.
    fn node(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("template is nested too deeply".into());
        }
        self.skip_blank();
        let content = self.lines[self.pos][indent..].to_string();
        if content == "-" || content.starts_with("- ") {
            self.sequence(indent, depth)
        } else if split_key(&content).is_some() {
            self.mapping(indent, depth)
        } else {
            // a lone scalar (possibly continued on deeper lines)
            self.pos += 1;
            self.count()?;
            let first = scalar(&content)?;
            Ok(self.continue_plain(first, &content, indent))
        }
    }

    /// Plain scalars may go on over more-indented lines: those are joined with spaces.
    fn continue_plain(&mut self, first: Value, raw: &str, indent: usize) -> Value {
        let Value::String(mut s) = first else { return first };
        let t = raw.trim_start();
        if t.starts_with(['"', '\'', '[', '{', '|', '>']) {
            return Value::String(s);
        }
        while let Ok(Some((i, ind))) = self.peek() {
            if ind <= indent {
                break;
            }
            let line = self.lines[i].trim();
            if line.starts_with("- ") || split_key(line).is_some() {
                break;
            }
            s.push(' ');
            s.push_str(strip_comment(line).trim());
            self.pos = i + 1;
        }
        Value::String(s)
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        let mut map = Map::new();
        self.count()?;
        while let Some((i, ind)) = self.peek()? {
            if ind < indent {
                break;
            }
            if ind > indent {
                return Err(format!("unexpected indentation at line {}", i + 1));
            }
            let content = self.lines[i][indent..].to_string();
            if content.starts_with("- ") || content == "-" {
                // a sequence at the indentation of the keys ends the mapping (it belonged to the last key)
                break;
            }
            let Some((key, rest)) = split_key(&content) else {
                return Err(format!("expected 'key: value' at line {}", i + 1));
            };
            self.pos = i + 1;
            let value = self.value_after(&rest, indent, depth, i)?;
            if map.len() >= MAX_NODES {
                return Err("mapping too large".into());
            }
            map.insert(key, value);
        }
        Ok(Value::Object(map))
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        let mut items = Vec::new();
        self.count()?;
        while let Some((i, ind)) = self.peek()? {
            if ind != indent {
                if ind > indent {
                    return Err(format!("unexpected indentation at line {}", i + 1));
                }
                break;
            }
            let content = self.lines[i][indent..].to_string();
            if !(content == "-" || content.starts_with("- ")) {
                break;
            }
            let rest = content[1..].trim_start().to_string();
            if rest.is_empty() || rest.starts_with('#') {
                self.pos = i + 1;
                match self.peek()? {
                    Some((_, deeper)) if deeper > indent => items.push(self.node(deeper, depth + 1)?),
                    _ => items.push(Value::Null),
                }
                continue;
            }
            // `- key: value` opens a mapping whose keys line up with `key`:
            // the dash is turned into spaces and the mapping read from there
            let offset = content.len() - rest.len();
            if split_key(&rest).is_some() || rest.starts_with("- ") {
                self.lines[i] = format!("{}{}", " ".repeat(indent + offset), rest);
                items.push(self.node(indent + offset, depth + 1)?);
                continue;
            }
            self.pos = i + 1;
            items.push(self.value_after(&rest, indent, depth, i)?);
            if items.len() > MAX_NODES {
                return Err("sequence too large".into());
            }
        }
        Ok(Value::Array(items))
    }

    /// The value written after `key:` (or after `- `) on line `line`, whose
    /// owner is indented by `indent`; nested blocks follow on deeper lines.
    fn value_after(&mut self, rest: &str, indent: usize, depth: usize, line: usize) -> Result<Value, String> {
        let rest = rest.trim();
        if rest.is_empty() || rest.starts_with('#') {
            return match self.peek()? {
                Some((_, deeper)) if deeper > indent => self.node(deeper, depth + 1),
                // a sequence may sit at the indentation of its key
                Some((i, same)) if same == indent && {
                    let c = &self.lines[i][indent..];
                    c == "-" || c.starts_with("- ")
                } =>
                {
                    self.sequence(indent, depth + 1)
                }
                _ => {
                    self.count()?;
                    Ok(Value::Null)
                }
            };
        }
        if rest.starts_with('|') || rest.starts_with('>') {
            return self.block_scalar(rest, indent, line);
        }
        if rest.starts_with('&') || rest.starts_with('*') || rest.starts_with('!') {
            return Err(format!("anchors, aliases and tags are not supported (line {})", line + 1));
        }
        self.count()?;
        let v = scalar(rest)?;
        Ok(self.continue_plain(v, rest, indent))
    }

    /// `|`, `|-`, `|+`, `>`, `>-` (an explicit indentation digit is taken too).
    fn block_scalar(&mut self, header: &str, indent: usize, line: usize) -> Result<Value, String> {
        self.count()?;
        let header = strip_comment(header).trim();
        let folded = header.starts_with('>');
        let chomp = if header.contains('-') {
            '-'
        } else if header.contains('+') {
            '+'
        } else {
            ' '
        };
        let explicit = header.chars().find(|c| c.is_ascii_digit()).and_then(|c| c.to_digit(10)).map(|d| indent + d as usize);
        // the block's indentation: that of its first non-empty line
        let mut block_indent = explicit;
        let mut out: Vec<String> = Vec::new();
        while self.pos < self.lines.len() {
            let l = &self.lines[self.pos];
            if l.trim().is_empty() {
                out.push(String::new());
                self.pos += 1;
                continue;
            }
            let ind = l.len() - l.trim_start_matches(' ').len();
            let bi = *block_indent.get_or_insert(ind);
            if ind < bi || ind <= indent {
                break;
            }
            out.push(l[bi..].to_string());
            self.pos += 1;
        }
        if block_indent.is_none() && out.is_empty() {
            return Ok(Value::String(String::new()));
        }
        let _ = line;
        // trailing empty lines are part of the block only with `+`
        let mut trailing = 0;
        while out.last().is_some_and(|l| l.is_empty()) {
            out.pop();
            trailing += 1;
        }
        let mut text = if folded {
            let mut s = String::new();
            for (i, l) in out.iter().enumerate() {
                if i > 0 {
                    let prev_more = out[i - 1].starts_with(' ') || out[i - 1].is_empty();
                    s.push(if l.is_empty() || prev_more || l.starts_with(' ') { '\n' } else { ' ' });
                }
                s.push_str(l);
            }
            s
        } else {
            out.join("\n")
        };
        match chomp {
            '-' => {}
            '+' => {
                text.push('\n');
                text.push_str(&"\n".repeat(trailing));
            }
            _ => {
                if !text.is_empty() {
                    text.push('\n');
                }
            }
        }
        Ok(Value::String(text))
    }
}

/// `key: rest` (or `key:` alone) as (key, rest); `None` when the text is
/// not a mapping entry. The key may be quoted.
fn split_key(content: &str) -> Option<(String, String)> {
    let t = content.trim_start();
    if t.starts_with('#') {
        return None;
    }
    let (key, after) = if t.starts_with('"') || t.starts_with('\'') {
        let end = quoted_end(t)?;
        let key = match scalar(&t[..end]).ok()? {
            Value::String(s) => s,
            _ => return None,
        };
        let after = t[end..].strip_prefix(':')?;
        (key, after)
    } else {
        // a flow collection, a block scalar or a sequence entry is no key
        if t.starts_with(['[', '{', '|', '>', '?']) || t == "-" || t.starts_with("- ") {
            return None;
        }
        let mut found = None;
        let bytes = t.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b':' && (i + 1 == bytes.len() || bytes[i + 1] == b' ') {
                found = Some(i);
                break;
            }
            if b == b'#' && i > 0 && bytes[i - 1] == b' ' {
                return None;
            }
        }
        let i = found?;
        let key = t[..i].trim();
        if key.is_empty() {
            return None;
        }
        (key.to_string(), &t[i + 1..])
    };
    if !(after.is_empty() || after.starts_with(' ')) {
        return None;
    }
    Some((key, after.trim_start().to_string()))
}

/// Where the quoted scalar at the start of `t` ends (just past its closing quote).
fn quoted_end(t: &str) -> Option<usize> {
    let quote = t.chars().next()?;
    let bytes = t.as_bytes();
    let mut i = 1;
    while i < bytes.len() {
        match (quote, bytes[i]) {
            ('"', b'\\') => i += 2,
            ('"', b'"') => return Some(i + 1),
            ('\'', b'\'') if bytes.get(i + 1) == Some(&b'\'') => i += 2,
            ('\'', b'\'') => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Cut a trailing ` # comment` off a plain scalar.
fn strip_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return &s[..i];
        }
    }
    s
}

/// One inline scalar: quoted, a flow sequence of scalars, or plain.
fn scalar(raw: &str) -> Result<Value, String> {
    let t = raw.trim();
    if t.starts_with('"') {
        let end = quoted_end(t).ok_or("unterminated double-quoted string")?;
        if !strip_comment(&t[end..]).trim().is_empty() {
            return Err("text after a quoted string".into());
        }
        return unescape_double(&t[1..end - 1]).map(Value::String);
    }
    if t.starts_with('\'') {
        let end = quoted_end(t).ok_or("unterminated single-quoted string")?;
        if !strip_comment(&t[end..]).trim().is_empty() {
            return Err("text after a quoted string".into());
        }
        return Ok(Value::String(t[1..end - 1].replace("''", "'")));
    }
    if t.starts_with('[') {
        return flow_sequence(t);
    }
    if t.starts_with('{') {
        return Err("flow mappings are not supported".into());
    }
    Ok(Value::String(strip_comment(t).trim().to_string()))
}

/// `[a, "b", 'c']`: scalars only, one level.
fn flow_sequence(t: &str) -> Result<Value, String> {
    let close = t.rfind(']').ok_or("unterminated flow sequence")?;
    if !strip_comment(&t[close + 1..]).trim().is_empty() {
        return Err("text after a flow sequence".into());
    }
    let inner = &t[1..close];
    let mut items = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        if rest.starts_with('[') || rest.starts_with('{') {
            return Err("nested flow collections are not supported".into());
        }
        let end = if rest.starts_with('"') || rest.starts_with('\'') {
            quoted_end(rest).ok_or("unterminated string in a flow sequence")?
        } else {
            rest.find(',').unwrap_or(rest.len())
        };
        let item = rest[..end].trim();
        if !item.is_empty() {
            items.push(scalar(item)?);
        }
        rest = rest[end..].trim_start();
        rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
        if items.len() > MAX_NODES {
            return Err("flow sequence too large".into());
        }
    }
    Ok(Value::Array(items))
}

fn unescape_double(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some(' ') => out.push(' '),
            Some('x') => out.push(hex_char(&mut chars, 2)?),
            Some('u') => out.push(hex_char(&mut chars, 4)?),
            Some('U') => out.push(hex_char(&mut chars, 8)?),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    Ok(out)
}

fn hex_char(chars: &mut std::str::Chars, n: usize) -> Result<char, String> {
    let digits: String = chars.take(n).collect();
    u32::from_str_radix(&digits, 16).ok().and_then(char::from_u32).ok_or_else(|| format!("bad escape \\{digits}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_the_shapes_templates_are_written_in() {
        let text = r#"
id: CVE-2000-0001  # trailing comment

info:
  name: "Quoted: name"
  author: a,b
  tags: [cve, 'kev', "rce"]
  description: |
    first line
      indented
    last
  folded: >-
    one
    two
variables:
  cmd: 'it''s'
http:
  - raw:
      - |
        GET /x HTTP/1.1
        Host: {{Hostname}}

        body
    matchers:
      - type: word
        words:
          - "a"
  - method: GET
    path:
    - "{{BaseURL}}/y?z=1"
    headers:
      X-Test: "1"
"#;
        let v = parse(text).unwrap();
        assert_eq!(v["id"], "CVE-2000-0001");
        assert_eq!(v["info"]["name"], "Quoted: name");
        assert_eq!(v["info"]["tags"], json!(["cve", "kev", "rce"]));
        assert_eq!(v["info"]["description"], "first line\n  indented\nlast\n");
        assert_eq!(v["info"]["folded"], "one two");
        assert_eq!(v["variables"]["cmd"], "it's");
        assert_eq!(v["http"][0]["raw"][0], "GET /x HTTP/1.1\nHost: {{Hostname}}\n\nbody\n");
        assert_eq!(v["http"][0]["matchers"][0]["words"], json!(["a"]));
        assert_eq!(v["http"][1]["path"], json!(["{{BaseURL}}/y?z=1"]));
        assert_eq!(v["http"][1]["headers"]["X-Test"], "1");
    }

    #[test]
    fn refuses_what_it_does_not_support_or_what_is_too_big() {
        assert!(parse("a: &anchor 1\nb: *anchor\n").is_err());
        assert!(parse("a: {b: 1}\n").is_err());
        assert!(parse("a:\n\tb: 1\n").is_err());
        assert!(parse(&"a: b\n".repeat(MAX_LINES + 1)).is_err());
        assert!(parse(&"x".repeat(MAX_BYTES + 1)).is_err());
        // deep nesting stops at the limit instead of exhausting the stack
        let deep: String = (0..200).map(|i| format!("{}k{i}:\n", " ".repeat(i))).collect();
        assert!(parse(&deep).is_err());
        let deep_seq: String = (0..200).map(|i| format!("{}-\n", " ".repeat(i * 2))).collect();
        assert!(parse(&deep_seq).is_err());
        assert!(parse("a: \"unterminated\n").is_err());
    }

    #[test]
    fn never_panics_on_odd_input() {
        for text in ["", "---\n", "- \n-\n  - a", ":", "a:b", "- - - a", "a:\n  - b\n c: d", "|", "a: |\n", "\"k\": v", "a: >\n\n  x\n", "a:\n- b\n- c\nd: e"] {
            let _ = parse(text);
        }
        assert_eq!(parse("a:\n- b\n- c\nd: e").unwrap(), json!({"a": ["b", "c"], "d": "e"}));
    }
}
