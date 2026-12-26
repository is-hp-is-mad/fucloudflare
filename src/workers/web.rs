//! What the web APIs of a Worker (`js/web.js`, `js/forms.js`) have the host
//! do: URLs as the URL Standard has them, forms, text in pieces, and the
//! parts of the prelude themselves.

use super::text::{buffer_arg, string_arg};
use super::{array_buffer, throw, STATE};
use boa_engine::{Context, JsResult, JsString, JsValue, Source};
use url::{form_urlencoded, quirks, Url};

fn text(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<String> {
    Ok(string_arg(args, i, ctx)?.to_std_string_lossy())
}

/// A URL's parts as a script reads them.
fn parts(url: &Url) -> JsValue {
    let v = serde_json::json!({
        "href": quirks::href(url),
        "origin": quirks::origin(url),
        "protocol": quirks::protocol(url),
        "username": quirks::username(url),
        "password": quirks::password(url),
        "host": quirks::host(url),
        "hostname": quirks::hostname(url),
        "port": quirks::port(url),
        "pathname": quirks::pathname(url),
        "search": quirks::search(url),
        "hash": quirks::hash(url),
    });
    JsString::from(v.to_string()).into()
}

/// `__urlParse(input, base)`: its parts as JSON, or null for no URL.
pub(super) fn host_url_parse(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let input = text(args, 0, ctx)?;
    let url = match args.get(1).filter(|v| !v.is_undefined()) {
        Some(_) => Url::parse(&text(args, 1, ctx)?).and_then(|base| base.join(&input)),
        None => Url::parse(&input),
    };
    Ok(url.map_or(JsValue::null(), |url| parts(&url)))
}

/// `__urlSet(href, part, value)`: the parts of the URL with one replaced, as
/// its setter does (a value it does not take changes nothing; null for a
/// `href` that is no URL).
pub(super) fn host_url_set(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (href, part, value) = (text(args, 0, ctx)?, text(args, 1, ctx)?, text(args, 2, ctx)?);
    let mut url = Url::parse(&href).map_err(|e| throw(e.to_string()))?;
    let _ = match part.as_str() {
        "href" => match Url::parse(&value) {
            Ok(new) => {
                url = new;
                Ok(())
            }
            Err(_) => return Ok(JsValue::null()),
        },
        "protocol" => quirks::set_protocol(&mut url, &value),
        "username" => quirks::set_username(&mut url, &value),
        "password" => quirks::set_password(&mut url, &value),
        "host" => quirks::set_host(&mut url, &value),
        "hostname" => quirks::set_hostname(&mut url, &value),
        "port" => quirks::set_port(&mut url, &value),
        "pathname" => {
            quirks::set_pathname(&mut url, &value);
            Ok(())
        }
        "search" => {
            quirks::set_search(&mut url, &value);
            Ok(())
        }
        "hash" => {
            quirks::set_hash(&mut url, &value);
            Ok(())
        }
        _ => return Err(throw("no such part of a URL")),
    };
    Ok(parts(&url))
}

/// `__formParse(text)`: the pairs of an urlencoded form, as JSON.
pub(super) fn host_form_parse(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let input = text(args, 0, ctx)?;
    let pairs: Vec<(String, String)> = form_urlencoded::parse(input.as_bytes()).into_owned().collect();
    Ok(JsString::from(serde_json::json!(pairs).to_string()).into())
}

/// `__formEncode(json)`: pairs as an urlencoded form.
pub(super) fn host_form_encode(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let pairs: Vec<(String, String)> = serde_json::from_str(&text(args, 0, ctx)?).map_err(|e| throw(e.to_string()))?;
    Ok(JsString::from(form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()).into())
}

/// `__percentDecode(text)`: its bytes, `%41` as `A`.
pub(super) fn host_percent_decode(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let input = text(args, 0, ctx)?;
    let bytes: Vec<u8> = percent_encoding::percent_decode_str(&input).collect();
    array_buffer(&bytes, ctx)
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = from;
    while let Some(i) = hay.get(at..)?.iter().position(|b| *b == first) {
        if hay[at + i..].starts_with(needle) {
            return Some(at + i);
        }
        at += i + 1;
    }
    None
}

#[derive(Debug, PartialEq, serde::Serialize)]
struct Part {
    name: String,
    filename: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    from: usize,
    to: usize,
}

/// A parameter of a `Content-Disposition`: `name="a%22b"` as browsers write it, `filename=x` too.
fn parameter(line: &str, wanted: &str) -> Option<String> {
    let mut rest = line;
    while let Some(at) = rest.find(';') {
        rest = rest[at + 1..].trim_start();
        let Some(eq) = rest.find('=') else { return None };
        let key = rest[..eq].trim();
        let after = rest[eq + 1..].trim_start();
        let (value, left) = match after.strip_prefix('"') {
            Some(quoted) => {
                let mut end = None;
                let mut escaped = false;
                for (i, c) in quoted.char_indices() {
                    match c {
                        // (IE sent `C:\path`: only an escaped quote is one)
                        '\\' if quoted[i + 1..].starts_with('"') => escaped = true,
                        '"' if !escaped => {
                            end = Some(i);
                            break;
                        }
                        _ => escaped = false,
                    }
                }
                let end = end?;
                (quoted[..end].replace("\\\"", "\"").replace("%22", "\"").replace("%0D", "\r").replace("%0A", "\n"), &quoted[end + 1..])
            }
            None => {
                let end = after.find(';').unwrap_or(after.len());
                (after[..end].trim().to_string(), &after[end..])
            }
        };
        if key.eq_ignore_ascii_case(wanted) {
            return Some(value);
        }
        rest = left;
    }
    None
}

/// The parts of a `multipart/form-data` body; an error for one that is none.
fn multipart(boundary: &str, body: &[u8]) -> Result<Vec<Part>, String> {
    const MAX_PARTS: usize = 10_000;
    let bad = || "the multipart body is malformed".to_string();
    let mark = format!("--{boundary}");
    let between = format!("\r\n--{boundary}");
    let mut at = find(body, mark.as_bytes(), 0).ok_or_else(bad)? + mark.len();
    let mut out = Vec::new();
    loop {
        if body.get(at..).is_some_and(|b| b.starts_with(b"--")) {
            return Ok(out);
        }
        // (spaces may follow the boundary)
        while matches!(body.get(at), Some(b' ' | b'\t')) {
            at += 1;
        }
        if !body.get(at..).is_some_and(|b| b.starts_with(b"\r\n")) {
            return Err(bad());
        }
        // from the line break on, so that a part without headers ends its head at once
        let head_end = find(body, b"\r\n\r\n", at).ok_or_else(bad)?;
        let head = String::from_utf8_lossy(body.get(at + 2..head_end.max(at + 2)).unwrap_or_default()).into_owned();
        let from = head_end + 4;
        let to = find(body, between.as_bytes(), from - 2).ok_or_else(bad)?;
        let (mut name, mut filename, mut kind) = (None, None, None);
        for line in head.split("\r\n") {
            let Some((k, v)) = line.split_once(':') else { continue };
            if k.trim().eq_ignore_ascii_case("content-disposition") {
                name = parameter(v, "name");
                filename = parameter(v, "filename*")
                    .and_then(|v| v.split_once("''").filter(|(set, _)| set.eq_ignore_ascii_case("utf-8")).map(|(_, v)| percent_encoding::percent_decode_str(v).decode_utf8_lossy().into_owned()))
                    .or_else(|| parameter(v, "filename"));
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                kind = Some(v.trim().to_string());
            }
        }
        out.push(Part { name: name.ok_or_else(bad)?, filename, kind, from, to: to.max(from) });
        if out.len() > MAX_PARTS {
            return Err("the form has too many parts".into());
        }
        at = to + between.len();
    }
}

/// `__multipart(boundary, buffer)`: where its parts are, as JSON.
pub(super) fn host_multipart(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let boundary = text(args, 0, ctx)?;
    let body = buffer_arg(args, 1)?;
    let parts = multipart(&boundary, &body).map_err(throw)?;
    Ok(JsString::from(serde_json::json!(parts).to_string()).into())
}

/// Text decoders one invocation may have open.
const MAX_DECODERS: usize = 64;

/// `__textDecoder(name, fatal, ignoreBOM)`: one that takes text in pieces, its number.
pub(super) fn host_text_decoder(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let enc = encoding_rs::Encoding::for_label(text(args, 0, ctx)?.as_bytes()).unwrap_or(encoding_rs::UTF_8);
    let fatal = args.get(1).is_some_and(JsValue::to_boolean);
    let decoder = if args.get(2).is_some_and(JsValue::to_boolean) { enc.new_decoder_without_bom_handling() } else { enc.new_decoder_with_bom_removal() };
    STATE.with_borrow_mut(|s| {
        let s = s.as_mut().ok_or_else(|| throw("no worker state"))?;
        let free = s.ops.decoders.iter().position(Option::is_none).unwrap_or(s.ops.decoders.len());
        if free >= MAX_DECODERS {
            return Err(throw("too many text decoders"));
        }
        s.ops.decoders.resize_with(s.ops.decoders.len().max(free + 1), || None);
        s.ops.decoders[free] = Some((decoder, fatal));
        Ok(JsValue::from(free as u32))
    })
}

/// `__textDecodeStream(id, buffer, last)`: the text of the next piece; the
/// last one ends the decoder, and so does an error of a `fatal` one.
pub(super) fn host_text_decode_stream(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.first().cloned().unwrap_or_default().to_u32(ctx)? as usize;
    let data = buffer_arg(args, 1)?;
    let last = args.get(2).is_some_and(JsValue::to_boolean);
    let out = STATE.with_borrow_mut(|s| {
        let slot = s.as_mut().and_then(|s| s.ops.decoders.get_mut(id)).ok_or_else(|| throw("unknown decoder"))?;
        let (decoder, fatal) = slot.as_mut().ok_or_else(|| throw("unknown decoder"))?;
        let mut out = String::new();
        let bad = if *fatal {
            out.reserve(decoder.max_utf8_buffer_length_without_replacement(data.len()).unwrap_or(0));
            !matches!(decoder.decode_to_string_without_replacement(&data, &mut out, last).0, encoding_rs::DecoderResult::InputEmpty)
        } else {
            out.reserve(decoder.max_utf8_buffer_length(data.len()).unwrap_or(0));
            let _ = decoder.decode_to_string(&data, &mut out, last);
            false
        };
        if last || bad {
            *slot = None;
        }
        if bad {
            return Err(throw("The encoded data was not valid."));
        }
        Ok(out)
    })?;
    Ok(JsString::from(out.as_str()).into())
}

/// How dates and numbers are written, by language (see `js/intl.js`).
const INTL: &str = include_str!("intl.txt");

/// `__intlLocales()`: the languages there is data for, with spaces between them.
pub(super) fn host_intl_locales(_: &JsValue, _: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let names: Vec<&str> = INTL.lines().filter_map(|l| l.split_once("\td\t")).map(|(name, _)| name).collect();
    Ok(JsString::from(names.join(" ").as_str()).into())
}

/// `__intlData(locale, kind)`: one line of it, or null.
pub(super) fn host_intl_data(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let start = format!("{}\t{}\t", text(args, 0, ctx)?, text(args, 1, ctx)?);
    Ok(INTL.lines().find_map(|l| l.strip_prefix(&start)).map_or(JsValue::null(), |json| JsString::from(json).into()))
}

/// The parts of the prelude (see `prelude.js`): each a function of its internals.
fn part(name: &str) -> Option<&'static str> {
    let (name, text) = [
        ("streams", include_str!("js/streams.js")),
        ("web", include_str!("js/web.js")),
        ("forms", include_str!("js/forms.js")),
        ("extras", include_str!("js/extras.js")),
        ("node", include_str!("js/node.js")),
        ("crypto", include_str!("js/crypto.js")),
        ("sockets", include_str!("js/sockets.js")),
        ("tcp", include_str!("js/tcp.js")),
        ("dates", include_str!("js/dates.js")),
        ("intl", include_str!("js/intl.js")),
        ("html", include_str!("js/html.js")),
        ("urlpattern", include_str!("js/urlpattern.js")),
    ]
    .into_iter()
    .find(|(n, _)| *n == name)?;
    Some(source(name, text))
}

/// The source of a part. The tests read it from the disk, so that a change to
/// it needs no new build.
pub(super) fn source(name: &'static str, built_in: &'static str) -> &'static str {
    if !cfg!(test) {
        return built_in;
    }
    static READ: std::sync::Mutex<Vec<(&str, &str)>> = std::sync::Mutex::new(Vec::new());
    let mut read = READ.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, text)) = read.iter().find(|(n, _)| *n == name) {
        return text;
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/workers");
    let file = if name == "prelude" { dir.join("prelude.js") } else { dir.join("js").join(format!("{name}.js")) };
    let text: &'static str = std::fs::read_to_string(file).map_or(built_in, |text| Box::leak(text.into_boxed_str()));
    read.push((name, text));
    text
}

/// `__bufferTake(buffer)`: its bytes in another `ArrayBuffer`; the one given
/// is left detached (`transfer`, `structuredClone`).
pub(super) fn host_buffer_take(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    use boa_engine::object::builtins::JsArrayBuffer;
    let buffer = args.first().and_then(JsValue::as_object).ok_or_else(|| throw("expected an ArrayBuffer"))?;
    let bytes = JsArrayBuffer::from_object(buffer)?.detach(&JsValue::undefined())?;
    Ok(JsArrayBuffer::from_byte_block(bytes, ctx)?.into())
}

/// `__part(name)`: a part of the prelude, evaluated.
pub(super) fn host_part(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let name = text(args, 0, ctx)?;
    let code = part(&name).ok_or_else(|| throw("no such part"))?;
    let path = std::path::PathBuf::from(format!("fucf:{name}"));
    ctx.eval(Source::from_bytes(code).with_path(&path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multipart_form_is_split_where_its_parts_are() {
        let body = b"preamble\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\ntwo\r\n--b\r\ncontent-type: image/png\r\ncontent-disposition: form-data; name=\"f\"; filename=\"x \\\"y\\\".png\"\r\n\r\n\x00\x01\r\n\r\n--b\r\nContent-Disposition: form-data; name=e\r\n\r\n\r\n--b--\r\n";
        let parts = multipart("b", body).unwrap();
        let seen: Vec<(&str, Option<&str>, Option<&str>, &[u8])> = parts.iter().map(|p| (p.name.as_str(), p.filename.as_deref(), p.kind.as_deref(), &body[p.from..p.to])).collect();
        assert_eq!(seen, [("a", None, None, &b"one\r\ntwo"[..]), ("f", Some("x \"y\".png"), Some("image/png"), b"\x00\x01\r\n"), ("e", None, None, b"")]);
        assert_eq!(multipart("b", b"--b--\r\n").unwrap(), []);
        for bad in [&b""[..], b"--b\r\n", b"--b\r\nContent-Disposition: form-data; name=a\r\n\r\nx", b"--b\r\nX: y\r\n\r\nx\r\n--b--"] {
            assert!(multipart("b", bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parameter("form-data; filename=\"C:\\dir\\a.txt\"; name=\"q\"", "name").as_deref(), Some("q"));
        assert_eq!(parameter("form-data; filename=\"C:\\dir\\a.txt\"", "filename").as_deref(), Some("C:\\dir\\a.txt"));
    }
}
