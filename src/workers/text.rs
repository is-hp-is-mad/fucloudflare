//! Native text and base64 helpers under the prelude's `TextDecoder`, `atob`,
//! `btoa`, `Uint8Array.fromBase64` / `toBase64` and the byte paths of the KV
//! and D1 bindings.
//!
//! Done in JS, these were loops over every byte, and in Boa a loop over a
//! megabyte takes seconds (a 1 MiB `KV.put` of bytes ran into the 30-second
//! limit): a Worker that handles mail, files or images could not do it.
//! Here they are a copy each. `TextDecoder` also gets every encoding of the
//! WHATWG Encoding Standard (GBK, GB18030, Big5, Shift_JIS, EUC-KR, the
//! ISO-8859 and windows-125x families, UTF-16...), as browsers and Cloudflare
//! have it, instead of UTF-8 only.
//!
//! - `__b64enc(buffer)` -> base64 with padding
//! - `__b64dec(string)` -> ArrayBuffer; ASCII whitespace is skipped and the
//!   padding may be left out (as `atob` takes it); anything else that is not
//!   base64 throws
//! - `__btoa(string)` / `__atob(string)`: the same with "binary strings"
//!   (one char per byte), as `btoa` and `atob` are specified
//! - `__encodingName(label)` -> the encoding's name, lowercase, or null for a
//!   label the standard does not know
//! - `__textDecode(name, buffer, fatal, ignoreBOM)` -> string

use super::{array_buffer, throw};
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use boa_engine::object::builtins::JsArrayBuffer;
use boa_engine::string::JsStrVariant;
use boa_engine::{Context, JsResult, JsString, JsValue};

/// Standard alphabet; padding optional, but when there, it must be right.
/// Bits left over in the last char are dropped, as forgiving-base64 does.
const FORGIVING: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent).with_decode_allow_trailing_bits(true),
);

/// The bytes of the ArrayBuffer passed as argument `i`.
fn buffer_arg(args: &[JsValue], i: usize) -> JsResult<Vec<u8>> {
    let obj = args.get(i).and_then(JsValue::as_object).ok_or_else(|| throw("expected an ArrayBuffer"))?;
    JsArrayBuffer::from_object(obj)?.to_vec().ok_or_else(|| throw("the ArrayBuffer is detached"))
}

fn string_arg(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<JsString> {
    args.get(i).cloned().unwrap_or_default().to_string(ctx)
}

/// Base64 text to bytes, the way `atob` reads it (forgiving-base64 decode).
pub fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    let clean: Vec<u8> = text.iter().copied().filter(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')).collect();
    if clean.len() % 4 == 1 {
        return None;
    }
    FORGIVING.decode(&clean).ok()
}

/// A JS string's code units as bytes, if every one of them is below 256.
fn latin1_bytes(s: &JsString) -> Option<Vec<u8>> {
    match s.as_str().variant() {
        JsStrVariant::Latin1(bytes) => Some(bytes.to_vec()),
        JsStrVariant::Utf16(units) => units.iter().map(|&u| u8::try_from(u).ok()).collect(),
    }
}

/// Bytes as a JS string of one char per byte.
fn latin1_string(bytes: &[u8]) -> JsString {
    let units: Vec<u16> = bytes.iter().map(|&b| u16::from(b)).collect();
    JsString::from(units.as_slice())
}

pub fn host_b64enc(_: &JsValue, args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let bytes = buffer_arg(args, 0)?;
    Ok(JsString::from(STANDARD.encode(bytes).as_str()).into())
}

pub fn host_b64dec(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = string_arg(args, 0, ctx)?;
    let bytes = latin1_bytes(&text).and_then(|b| decode_base64(&b)).ok_or_else(|| throw("Invalid base64"))?;
    array_buffer(&bytes, ctx)
}

pub fn host_btoa(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = string_arg(args, 0, ctx)?;
    let bytes = latin1_bytes(&text).ok_or_else(|| throw("btoa: the string has characters outside of Latin1"))?;
    Ok(JsString::from(STANDARD.encode(bytes).as_str()).into())
}

pub fn host_atob(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = string_arg(args, 0, ctx)?;
    let bytes = latin1_bytes(&text).and_then(|b| decode_base64(&b)).ok_or_else(|| throw("atob: the string is not correctly encoded"))?;
    Ok(latin1_string(&bytes).into())
}

/// The encoding a label names, as `TextDecoder.prototype.encoding` spells it.
pub fn encoding_name(label: &str) -> Option<String> {
    let enc = encoding_rs::Encoding::for_label(label.trim().as_bytes())?;
    // "replacement" is what some labels map to so that nothing is decoded from them; a TextDecoder refuses it
    (enc != encoding_rs::REPLACEMENT).then(|| enc.name().to_ascii_lowercase())
}

pub fn host_encoding_name(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let label = string_arg(args, 0, ctx)?.to_std_string_lossy();
    Ok(encoding_name(&label).map_or(JsValue::null(), |n| JsString::from(n.as_str()).into()))
}

/// Decode `bytes` as `name` (a label is fine too). `None` when `fatal` and
/// the bytes are not valid in that encoding.
pub fn decode_text(name: &str, bytes: &[u8], fatal: bool, ignore_bom: bool) -> Option<String> {
    let enc = encoding_rs::Encoding::for_label(name.as_bytes()).unwrap_or(encoding_rs::UTF_8);
    let bytes = if ignore_bom {
        bytes
    } else {
        // a byte order mark for this very encoding is dropped (TextDecoder's default)
        match encoding_rs::Encoding::for_bom(bytes) {
            Some((bom_enc, len)) if bom_enc == enc => &bytes[len..],
            _ => bytes,
        }
    };
    if fatal {
        enc.decode_without_bom_handling_and_without_replacement(bytes).map(|s| s.into_owned())
    } else {
        Some(enc.decode_without_bom_handling(bytes).0.into_owned())
    }
}

pub fn host_text_decode(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let name = string_arg(args, 0, ctx)?.to_std_string_lossy();
    let bytes = buffer_arg(args, 1)?;
    let fatal = args.get(2).is_some_and(JsValue::to_boolean);
    let ignore_bom = args.get(3).is_some_and(JsValue::to_boolean);
    let text = decode_text(&name, &bytes, fatal, ignore_bom).ok_or_else(|| throw("The encoded data was not valid."))?;
    Ok(JsString::from(text.as_str()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_read_as_atob_reads_it() {
        assert_eq!(decode_base64(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64(b"aGVsbG8").unwrap(), b"hello", "padding may be left out");
        assert_eq!(decode_base64(b"aGVs\r\nbG8=\n").unwrap(), b"hello", "line breaks are skipped");
        assert_eq!(decode_base64(b"").unwrap(), b"");
        assert!(decode_base64(b"aGVsbG8*").is_none(), "not base64");
        assert!(decode_base64(b"a").is_none(), "one char too many");
        assert!(decode_base64(b"aGVsbG8==").is_none(), "wrong padding");
    }

    #[test]
    fn every_whatwg_encoding_and_its_labels() {
        assert_eq!(encoding_name("UTF8").as_deref(), Some("utf-8"));
        assert_eq!(encoding_name(" gb2312 ").as_deref(), Some("gbk"));
        assert_eq!(encoding_name("latin1").as_deref(), Some("windows-1252"));
        assert_eq!(encoding_name("shift_jis").as_deref(), Some("shift_jis"));
        assert_eq!(encoding_name("no-such-thing"), None);
        assert_eq!(encoding_name("iso-2022-kr"), None, "labels of the replacement encoding are refused");

        // 中文 in GBK, 測試 in Big5, テスト in Shift_JIS
        assert_eq!(decode_text("gbk", &[0xd6, 0xd0, 0xce, 0xc4], false, false).unwrap(), "中文");
        assert_eq!(decode_text("gb18030", &[0x81, 0x30, 0x81, 0x30], false, false).unwrap(), "\u{80}");
        assert_eq!(decode_text("big5", &[0xb4, 0xfa, 0xb8, 0xd5], false, false).unwrap(), "測試");
        assert_eq!(decode_text("shift_jis", &[0x83, 0x65, 0x83, 0x58, 0x83, 0x67], false, false).unwrap(), "テスト");
        assert_eq!(decode_text("windows-1252", &[0x80, 0xe9], false, false).unwrap(), "€é");
        assert_eq!(decode_text("utf-16le", &[0x2d, 0x4e], false, false).unwrap(), "中");

        // byte order marks, bad bytes
        assert_eq!(decode_text("utf-8", b"\xef\xbb\xbfhi", false, false).unwrap(), "hi");
        assert_eq!(decode_text("utf-8", b"\xef\xbb\xbfhi", false, true).unwrap(), "\u{feff}hi");
        assert_eq!(decode_text("utf-8", b"a\xffb", false, false).unwrap(), "a\u{fffd}b");
        assert!(decode_text("utf-8", b"a\xffb", true, false).is_none());
    }
}
