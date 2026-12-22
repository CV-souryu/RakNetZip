//! Game-agnostic, lossless cross-frame streaming compression codecs.
//!
//! Each direction (server-to-client and client-to-server) keeps an independent
//! sliding history window across frames so repeated bytes across consecutive
//! RakNet user messages compress without inspecting any application schema.

use std::io;

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use zstd::stream::raw::{CParameter, DParameter, Decoder as ZstdDecoder, Encoder as ZstdEncoder, InBuffer, Operation, OutBuffer};

/// Maximum permitted uncompressed single message size (8 MiB).
pub const MAX_UNCOMPRESSED_LEN: usize = 8 * 1024 * 1024;

/// Default zstd sliding-window exponent (`2^19 = 512 KiB`).
pub const DEFAULT_ZSTD_WINDOW_LOG: u32 = 19;

/// Maximum zstd sliding-window exponent accepted by decoders (`2^22 = 4 MiB`).
pub const MAX_ZSTD_WINDOW_LOG: u32 = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecKind {
    None = 0,
    Zstd = 1,
    Zlib = 2,
}

impl CodecKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            2 => Some(Self::Zlib),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "none" | "raw" => Ok(Self::None),
            "zstd" => Ok(Self::Zstd),
            "zlib" | "deflate" => Ok(Self::Zlib),
            other => Err(format!("unknown codec '{other}' (expected zstd, zlib, or none)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Zlib => "zlib",
        }
    }

    pub fn default_level(self) -> i8 {
        match self {
            Self::None => 0,
            Self::Zstd => 3,
            Self::Zlib => 1,
        }
    }
}

enum EncoderInner {
    None,
    Zstd(ZstdEncoder<'static>),
    Zlib(Compress),
}

/// Stateful cross-frame streaming compressor.
pub struct StreamEncoder {
    kind: CodecKind,
    inner: EncoderInner,
    scratch: Vec<u8>,
}

impl StreamEncoder {
    pub fn new(kind: CodecKind, level: i8) -> io::Result<Self> {
        let inner = match kind {
            CodecKind::None => EncoderInner::None,
            CodecKind::Zstd => {
                let lvl = i32::from(level).clamp(1, 19);
                let mut enc = ZstdEncoder::new(lvl)?;
                enc.set_parameter(CParameter::WindowLog(DEFAULT_ZSTD_WINDOW_LOG))?;
                EncoderInner::Zstd(enc)
            }
            CodecKind::Zlib => {
                let lvl = (i32::from(level).clamp(1, 9)) as u32;
                EncoderInner::Zlib(Compress::new(Compression::new(lvl), true))
            }
        };
        Ok(Self {
            kind,
            inner,
            scratch: Vec::with_capacity(64 * 1024),
        })
    }

    pub fn kind(&self) -> CodecKind {
        self.kind
    }

    pub fn encode_frame(&mut self, raw: &[u8]) -> io::Result<Vec<u8>> {
        if raw.len() > MAX_UNCOMPRESSED_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("message exceeds max uncompressed size: {}", raw.len()),
            ));
        }
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        match &mut self.inner {
            EncoderInner::None => Ok(raw.to_vec()),
            EncoderInner::Zstd(enc) => {
                let mut out = Vec::with_capacity((raw.len() / 2).max(64));
                self.scratch.resize(32 * 1024, 0);

                let mut in_buf = InBuffer::around(raw);
                while in_buf.pos() < raw.len() {
                    let mut out_buf = OutBuffer::around(&mut self.scratch);
                    enc.run(&mut in_buf, &mut out_buf)?;
                    let written = out_buf.pos();
                    if written > 0 {
                        out.extend_from_slice(&self.scratch[..written]);
                    }
                }
                loop {
                    let mut out_buf = OutBuffer::around(&mut self.scratch);
                    let remaining = enc.flush(&mut out_buf)?;
                    let written = out_buf.pos();
                    if written > 0 {
                        out.extend_from_slice(&self.scratch[..written]);
                    }
                    if remaining == 0 {
                        break;
                    }
                }
                Ok(out)
            }
            EncoderInner::Zlib(comp) => {
                let mut out = Vec::with_capacity((raw.len() / 2).max(64));
                self.scratch.resize(32 * 1024, 0);

                let mut in_pos = 0usize;
                while in_pos < raw.len() {
                    let before_in = comp.total_in();
                    let before_out = comp.total_out();
                    let status = comp
                        .compress(&raw[in_pos..], &mut self.scratch, FlushCompress::None)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                    let consumed = (comp.total_in() - before_in) as usize;
                    let produced = (comp.total_out() - before_out) as usize;
                    in_pos += consumed;
                    if produced > 0 {
                        out.extend_from_slice(&self.scratch[..produced]);
                    }
                    if status == Status::StreamEnd {
                        break;
                    }
                    if consumed == 0 && produced == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::Other,
                            "zlib compress made no progress",
                        ));
                    }
                }
                loop {
                    let before_out = comp.total_out();
                    let status = comp
                        .compress(&[], &mut self.scratch, FlushCompress::Sync)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                    let produced = (comp.total_out() - before_out) as usize;
                    if produced > 0 {
                        out.extend_from_slice(&self.scratch[..produced]);
                    }
                    if status == Status::StreamEnd || produced < self.scratch.len() {
                        break;
                    }
                }
                Ok(out)
            }
        }
    }
}

enum DecoderInner {
    None,
    Zstd(ZstdDecoder<'static>),
    Zlib(Decompress),
}

/// Stateful cross-frame streaming decompressor.
pub struct StreamDecoder {
    kind: CodecKind,
    inner: DecoderInner,
}

impl StreamDecoder {
    pub fn new(kind: CodecKind) -> io::Result<Self> {
        let inner = match kind {
            CodecKind::None => DecoderInner::None,
            CodecKind::Zstd => {
                let mut dec = ZstdDecoder::new()?;
                dec.set_parameter(DParameter::WindowLogMax(MAX_ZSTD_WINDOW_LOG))?;
                DecoderInner::Zstd(dec)
            }
            CodecKind::Zlib => DecoderInner::Zlib(Decompress::new(true)),
        };
        Ok(Self { kind, inner })
    }

    pub fn kind(&self) -> CodecKind {
        self.kind
    }

    pub fn decode_frame(&mut self, compressed: &[u8], orig_len: usize) -> io::Result<Vec<u8>> {
        if orig_len > MAX_UNCOMPRESSED_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("declared uncompressed size exceeds limit: {orig_len}"),
            ));
        }
        if orig_len == 0 {
            if !compressed.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-empty payload for zero-length frame",
                ));
            }
            return Ok(Vec::new());
        }
        match &mut self.inner {
            DecoderInner::None => {
                if compressed.len() != orig_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "raw frame length mismatch: got {}, expected {orig_len}",
                            compressed.len()
                        ),
                    ));
                }
                Ok(compressed.to_vec())
            }
            DecoderInner::Zstd(dec) => {
                let mut out = vec![0u8; orig_len];
                let mut in_buf = InBuffer::around(compressed);
                let mut out_pos = 0usize;
                while in_buf.pos() < compressed.len() || out_pos < orig_len {
                    let prev_in = in_buf.pos();
                    let prev_out = out_pos;
                    let mut out_buf = OutBuffer::around(&mut out[out_pos..]);
                    dec.run(&mut in_buf, &mut out_buf)?;
                    out_pos += out_buf.pos();
                    if in_buf.pos() == prev_in && out_pos == prev_out {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "zstd stream truncated: in={}/{}, out={}/{orig_len}",
                                in_buf.pos(),
                                compressed.len(),
                                out_pos
                            ),
                        ));
                    }
                }
                if out_pos != orig_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("zstd decoded length mismatch: got {out_pos}, expected {orig_len}"),
                    ));
                }
                Ok(out)
            }
            DecoderInner::Zlib(decomp) => {
                let mut out = vec![0u8; orig_len];
                let mut in_pos = 0usize;
                let mut out_pos = 0usize;
                while in_pos < compressed.len() || out_pos < orig_len {
                    let before_in = decomp.total_in();
                    let before_out = decomp.total_out();
                    let status = decomp
                        .decompress(
                            &compressed[in_pos..],
                            &mut out[out_pos..],
                            FlushDecompress::Sync,
                        )
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let consumed = (decomp.total_in() - before_in) as usize;
                    let produced = (decomp.total_out() - before_out) as usize;
                    in_pos += consumed;
                    out_pos += produced;
                    if status == Status::StreamEnd {
                        break;
                    }
                    if consumed == 0 && produced == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "zlib stream truncated: in={}/{}, out={}/{orig_len}",
                                in_pos,
                                compressed.len(),
                                out_pos
                            ),
                        ));
                    }
                }
                if in_pos != compressed.len() || out_pos != orig_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "zlib frame mismatch: in={}/{}, out={}/{orig_len}",
                            in_pos,
                            compressed.len(),
                            out_pos
                        ),
                    ));
                }
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_stream_roundtrip(kind: CodecKind, level: i8) -> (usize, usize) {
        let mut enc = StreamEncoder::new(kind, level).expect("encoder");
        let mut dec = StreamDecoder::new(kind).expect("decoder");
        let mut raw_total = 0usize;
        let mut enc_total = 0usize;

        let mut base = vec![0u8; 4096];
        for (i, b) in base.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }

        let cases: Vec<Vec<u8>> = (0..100)
            .map(|i| match i % 5 {
                0 => Vec::new(),
                1 => vec![i as u8],
                2 => {
                    let mut v = base.clone();
                    let idx = i % v.len();
                    v[idx] ^= (i as u8).wrapping_mul(13);
                    v
                }
                3 => {
                    let mut v = Vec::with_capacity(64 * 1024);
                    for k in 0..16 {
                        v.extend_from_slice(&base);
                        v[k * 4096 + (i % 128)] = (i.wrapping_add(k)) as u8;
                    }
                    v
                }
                _ => format!("frame-{i}: repeated-header-0123456789abcdef").repeat(20).into_bytes(),
            })
            .collect();

        for orig in &cases {
            let comp = enc.encode_frame(orig).expect("encode");
            let back = dec.decode_frame(&comp, orig.len()).expect("decode");
            assert_eq!(&back, orig);
            raw_total += orig.len();
            enc_total += comp.len();
        }
        (raw_total, enc_total)
    }

    #[test]
    fn zstd_streaming_roundtrip_and_ratio() {
        let (raw, enc) = run_stream_roundtrip(CodecKind::Zstd, 3);
        assert!(enc * 20 < raw, "expected strong cross-frame ratio: {enc} / {raw}");
    }

    #[test]
    fn zlib_streaming_roundtrip_and_ratio() {
        let (raw, enc) = run_stream_roundtrip(CodecKind::Zlib, 1);
        assert!(enc * 20 < raw, "expected strong cross-frame ratio: {enc} / {raw}");
    }

    #[test]
    fn none_codec_roundtrip() {
        let (raw, enc) = run_stream_roundtrip(CodecKind::None, 0);
        assert_eq!(raw, enc);
    }
}
