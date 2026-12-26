//! Compression in steps: `Content-Encoding` taken off a body while it comes
//! in, put on one while it goes out, and the codecs under a script's
//! `CompressionStream` and `DecompressionStream`.

use bytes::Bytes;
use std::io::{self, Write};

/// The codings a Worker's bodies are read and written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    Gzip,
    Deflate,
    DeflateRaw,
    Brotli,
    Zstd,
}

impl Coding {
    /// Of a `Content-Encoding` value; `None` for none, several or one not known here.
    pub fn of(value: &str) -> Option<Coding> {
        match value.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Coding::Gzip),
            "deflate" => Some(Coding::Deflate),
            "br" => Some(Coding::Brotli),
            "zstd" => Some(Coding::Zstd),
            _ => None,
        }
    }

    /// Of the name a script gives `new CompressionStream()`.
    pub fn of_format(name: &str) -> Option<Coding> {
        match name {
            "gzip" => Some(Coding::Gzip),
            "deflate" => Some(Coding::Deflate),
            "deflate-raw" => Some(Coding::DeflateRaw),
            "brotli" => Some(Coding::Brotli),
            _ => None,
        }
    }
}

/// zstd windows past 8 MiB are refused, as browsers do (RFC 9659).
const ZSTD_WINDOW: u32 = 23;

/// The most that comes out of one piece of a compressed body: a few hundred
/// bytes of brotli can stand for gigabytes.
pub const PIECE_LIMIT: usize = 32 << 20;

/// What a decoder writes to: no more than [`PIECE_LIMIT`] until it is taken.
#[derive(Default)]
pub struct Out(Vec<u8>);

impl Write for Out {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.len() + data.len() > PIECE_LIMIT {
            return Err(io::Error::other("too much comes out of the compressed data at once"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What is in it, and nothing afterwards.
trait Taken {
    fn taken(&mut self) -> Vec<u8>;
}

impl Taken for Out {
    fn taken(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Taken for Vec<u8> {
    fn taken(&mut self) -> Vec<u8> {
        std::mem::take(self)
    }
}

/// One body on its way through a codec: [`Codec::push`] what comes in, take
/// what comes out, [`Codec::finish`] at the end.
#[allow(clippy::large_enum_variant)]
pub enum Codec {
    Gunzip(flate2::write::MultiGzDecoder<Out>, bool),
    Inflate(flate2::write::ZlibDecoder<Out>),
    InflateRaw(flate2::write::DeflateDecoder<Out>),
    Unbrotli(Box<brotli::DecompressorWriter<Out>>),
    Unzstd(zstd::stream::write::Decoder<'static, Out>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Deflate(flate2::write::ZlibEncoder<Vec<u8>>),
    DeflateRaw(flate2::write::DeflateEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
    Done,
}

impl Codec {
    pub fn decoder(coding: Coding) -> io::Result<Codec> {
        Ok(match coding {
            Coding::Gzip => Codec::Gunzip(flate2::write::MultiGzDecoder::new(Out::default()), false),
            Coding::Deflate => Codec::Inflate(flate2::write::ZlibDecoder::new(Out::default())),
            Coding::DeflateRaw => Codec::InflateRaw(flate2::write::DeflateDecoder::new(Out::default())),
            Coding::Brotli => Codec::Unbrotli(Box::new(brotli::DecompressorWriter::new(Out::default(), 4096))),
            Coding::Zstd => {
                let mut d = zstd::stream::write::Decoder::new(Out::default())?;
                d.window_log_max(ZSTD_WINDOW)?;
                Codec::Unzstd(d)
            }
        })
    }

    pub fn encoder(coding: Coding) -> io::Result<Codec> {
        let level = flate2::Compression::default();
        Ok(match coding {
            Coding::Gzip => Codec::Gzip(flate2::write::GzEncoder::new(Vec::new(), level)),
            Coding::Deflate => Codec::Deflate(flate2::write::ZlibEncoder::new(Vec::new(), level)),
            Coding::DeflateRaw => Codec::DeflateRaw(flate2::write::DeflateEncoder::new(Vec::new(), level)),
            Coding::Brotli => Codec::Brotli(Box::new(brotli::CompressorWriter::new(Vec::new(), 4096, 4, 22))),
            Coding::Zstd => Codec::Zstd(zstd::stream::write::Encoder::new(Vec::new(), 3)?),
        })
    }

    /// Put `data` in; what is ready comes out. `flush` (an encoder's): all
    /// of it, so that a body sent as it is made is not held back.
    pub fn push(&mut self, data: &[u8], flush: bool) -> io::Result<Vec<u8>> {
        macro_rules! run {
            ($c:expr) => {{
                $c.write_all(data)?;
                if flush {
                    $c.flush()?;
                }
                Ok($c.get_mut().taken())
            }};
        }
        match self {
            Codec::Gunzip(c, seen) => {
                *seen |= !data.is_empty();
                run!(c)
            }
            Codec::Inflate(c) => run!(c),
            Codec::InflateRaw(c) => run!(c),
            Codec::Unbrotli(c) => run!(c),
            Codec::Unzstd(c) => run!(c),
            Codec::Gzip(c) => run!(c),
            Codec::Deflate(c) => run!(c),
            Codec::DeflateRaw(c) => run!(c),
            Codec::Brotli(c) => run!(c),
            Codec::Zstd(c) => run!(c),
            Codec::Done => Err(io::Error::other("the stream is over")),
        }
    }

    /// The end of what comes in: the rest of what comes out, or an error for
    /// a compressed body that was cut short.
    pub fn finish(&mut self) -> io::Result<Vec<u8>> {
        match std::mem::replace(self, Codec::Done) {
            // (nothing at all is an empty body, not a broken one)
            Codec::Gunzip(c, seen) => if seen { c.finish().map(|o| o.0) } else { Ok(Vec::new()) },
            Codec::Inflate(c) => c.finish().map(|o| o.0),
            Codec::InflateRaw(c) => c.finish().map(|o| o.0),
            Codec::Unbrotli(mut c) => {
                c.close()?;
                Ok(c.get_mut().taken())
            }
            Codec::Unzstd(mut c) => {
                c.flush()?;
                Ok(c.get_mut().taken())
            }
            Codec::Gzip(c) => c.finish(),
            Codec::Deflate(c) => c.finish(),
            Codec::DeflateRaw(c) => c.finish(),
            Codec::Brotli(c) => Ok(c.into_inner()),
            Codec::Zstd(c) => c.finish(),
            Codec::Done => Ok(Vec::new()),
        }
    }
}

/// `data` compressed in one go.
pub fn encode(coding: Coding, data: &[u8]) -> io::Result<Bytes> {
    let mut c = Codec::encoder(coding)?;
    let mut out = c.push(data, false)?;
    out.extend(c.finish()?);
    Ok(out.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_in_comes_out_in_steps_of_any_size() {
        let text: Vec<u8> = (0..200_000u32).flat_map(|n| (n % 977).to_string().into_bytes()).collect();
        for coding in [Coding::Gzip, Coding::Deflate, Coding::DeflateRaw, Coding::Brotli, Coding::Zstd] {
            let mut enc = Codec::encoder(coding).unwrap();
            let mut packed = Vec::new();
            for part in text.chunks(70_001) {
                let out = enc.push(part, true).unwrap();
                assert!(!out.is_empty(), "{coding:?}: a flushed part is not held back");
                packed.extend(out);
            }
            packed.extend(enc.finish().unwrap());
            for step in [1usize, 777, packed.len()] {
                let mut dec = Codec::decoder(coding).unwrap();
                let mut plain = Vec::new();
                for part in packed.chunks(step) {
                    plain.extend(dec.push(part, false).unwrap());
                }
                plain.extend(dec.finish().unwrap());
                assert!(plain == text, "{coding:?} in steps of {step}: {} of {}", plain.len(), text.len());
            }
            let whole = encode(coding, b"hello").unwrap();
            let mut dec = Codec::decoder(coding).unwrap();
            let mut plain = dec.push(&whole, false).unwrap();
            plain.extend(dec.finish().unwrap());
            assert_eq!(plain, b"hello");
        }
    }

    #[test]
    fn broken_and_cut_bodies_are_errors_and_nothing_is_nothing() {
        let packed = encode(Coding::Gzip, &[7; 50_000]).unwrap();
        let mut dec = Codec::decoder(Coding::Gzip).unwrap();
        dec.push(&packed[..packed.len() / 2], false).unwrap();
        assert!(dec.finish().is_err());
        assert!(Codec::decoder(Coding::Gzip).unwrap().push(b"not gzip at all, but long enough to tell", false).is_err());
        assert_eq!(Codec::decoder(Coding::Gzip).unwrap().finish().unwrap(), b"");
        assert_eq!(Coding::of(" GZIP "), Some(Coding::Gzip));
        assert_eq!(Coding::of("gzip, br"), None);
    }
}
