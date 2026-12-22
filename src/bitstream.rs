//! MSB-first bit stream primitives used by the RakNet wire protocol.
//!
//! RakNet's `BitStream` reads and writes individual bits from the most
//! significant bit of each byte. Byte-oriented fields (`uint16`, `uint32`,
//! `float`, ...) are written big-endian unless a field is explicitly
//! documented as little-endian (`uint24_t` sequence numbers, for example).

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

/// Errors produced while reading or writing a bit stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitError {
    /// The reader ran out of bits.
    UnexpectedEof {
        needed_bits: usize,
        remaining_bits: usize,
    },
    /// A bit count larger than 64 was requested for a single integer read/write.
    BitCountTooLarge(usize),
    /// A length-prefixed field does not fit in its wire length field.
    LengthOverflow { len: usize },
    /// A starting bit offset lies beyond the end of the input buffer.
    InvalidBitOffset { offset: usize, total_bits: usize },
}

impl fmt::Display for BitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BitError::UnexpectedEof {
                needed_bits,
                remaining_bits,
            } => write!(
                f,
                "bit stream truncated: need {needed_bits} bits, {remaining_bits} remain"
            ),
            BitError::BitCountTooLarge(n) => {
                write!(f, "bit count {n} exceeds the 64-bit integer limit")
            }
            BitError::LengthOverflow { len } => {
                write!(f, "length {len} does not fit in a u16 field")
            }
            BitError::InvalidBitOffset { offset, total_bits } => write!(
                f,
                "bit offset {offset} is outside a {total_bits}-bit buffer"
            ),
        }
    }
}

impl std::error::Error for BitError {}

/// Exact-length MSB-first bit buffer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BitBuf {
    pub bytes: Vec<u8>,
    pub bit_len: usize,
}

impl BitBuf {
    pub fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            bit_len: 0,
        }
    }

    pub fn from_writer(writer: BitWriter) -> Self {
        let bit_len = writer.bit_len();
        let bytes = writer.into_bytes();
        Self { bytes, bit_len }
    }

    pub fn is_empty(&self) -> bool {
        self.bit_len == 0
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn reader(&self) -> BitReader<'_> {
        BitReader::with_bit_len(&self.bytes, self.bit_len)
    }
}

/// RakNet `SystemAddress` serialization.
///
/// IPv4 addresses are stored on the wire as four bitwise-inverted bytes
/// followed by a big-endian `u16` port. IPv6 addresses are represented by their
/// version byte, 16 raw address bytes and a big-endian port. Unknown versions
/// are preserved as a one-byte placeholder so decoding never panics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemAddress {
    V4 { ip: Ipv4Addr, port: u16 },
    V6 { ip: [u8; 16], port: u16 },
    Unsupported { version: u8 },
}

impl SystemAddress {
    pub const fn ipv4(ip: Ipv4Addr, port: u16) -> Self {
        SystemAddress::V4 { ip, port }
    }

    pub const fn unspecified_v4() -> Self {
        SystemAddress::V4 {
            ip: Ipv4Addr::new(0, 0, 0, 0),
            port: 0,
        }
    }

    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => SystemAddress::V4 {
                ip: *v4.ip(),
                port: v4.port(),
            },
            SocketAddr::V6(v6) => SystemAddress::V6 {
                ip: v6.ip().octets(),
                port: v6.port(),
            },
        }
    }

    pub fn to_socket_addr(self) -> Option<SocketAddr> {
        match self {
            SystemAddress::V4 { ip, port } => Some(SocketAddr::from((ip, port))),
            SystemAddress::V6 { ip, port } => {
                Some(SocketAddr::from((std::net::Ipv6Addr::from(ip), port)))
            }
            SystemAddress::Unsupported { .. } => None,
        }
    }

    pub const fn ip_version(self) -> u8 {
        match self {
            SystemAddress::V4 { .. } => 4,
            SystemAddress::V6 { .. } => 6,
            SystemAddress::Unsupported { version } => version,
        }
    }
}

impl fmt::Display for SystemAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SystemAddress::V4 { ip, port } => write!(f, "{ip}:{port}"),
            SystemAddress::V6 { ip, port } => {
                write!(f, "[{}]:{port}", std::net::Ipv6Addr::from(*ip))
            }
            SystemAddress::Unsupported { version } => {
                write!(f, "<unsupported-ip-version-{version}>")
            }
        }
    }
}

/// MSB-first bit reader.
#[derive(Debug, Clone)]
pub struct BitReader<'a> {
    data: &'a [u8],
    bit_offset: usize,
    bit_len: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            bit_offset: 0,
            bit_len: data.len().saturating_mul(8),
        }
    }

    pub fn with_bit_len(data: &'a [u8], bit_len: usize) -> Self {
        let max_bits = data.len().saturating_mul(8);
        Self {
            data,
            bit_offset: 0,
            bit_len: bit_len.min(max_bits),
        }
    }

    pub fn with_bit_offset(data: &'a [u8], bit_offset: usize) -> Result<Self, BitError> {
        let total_bits = data.len().saturating_mul(8);
        if bit_offset > total_bits {
            return Err(BitError::InvalidBitOffset {
                offset: bit_offset,
                total_bits,
            });
        }
        Ok(Self {
            data,
            bit_offset,
            bit_len: total_bits,
        })
    }

    pub fn bit_offset(&self) -> usize {
        self.bit_offset
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn byte_len(&self) -> usize {
        self.data.len()
    }

    pub fn remaining_bits(&self) -> usize {
        self.bit_len().saturating_sub(self.bit_offset)
    }

    pub fn is_byte_aligned(&self) -> bool {
        self.bit_offset % 8 == 0
    }

    fn ensure_bits(&self, needed: usize) -> Result<(), BitError> {
        if needed > self.remaining_bits() {
            return Err(BitError::UnexpectedEof {
                needed_bits: needed,
                remaining_bits: self.remaining_bits(),
            });
        }
        Ok(())
    }

    /// Aligns the read cursor to the next byte boundary.
    pub fn align_to_byte(&mut self) {
        let aligned = (self.bit_offset + 7) & !7;
        self.bit_offset = aligned.min(self.bit_len());
    }

    pub fn skip_bits(&mut self, count: usize) -> Result<(), BitError> {
        self.ensure_bits(count)?;
        self.bit_offset += count;
        Ok(())
    }

    pub fn read_bit(&mut self) -> Result<bool, BitError> {
        self.ensure_bits(1)?;
        let byte = self.data[self.bit_offset >> 3];
        let bit = (byte >> (7 - (self.bit_offset & 7))) & 1;
        self.bit_offset += 1;
        Ok(bit != 0)
    }

    pub fn read_bool(&mut self) -> Result<bool, BitError> {
        self.read_bit()
    }

    /// Reads `count` bits (up to 64) MSB-first and returns them in the low bits.
    pub fn read_bits(&mut self, count: usize) -> Result<u64, BitError> {
        if count > 64 {
            return Err(BitError::BitCountTooLarge(count));
        }
        self.ensure_bits(count)?;
        let mut value = 0u64;
        for _ in 0..count {
            let byte = self.data[self.bit_offset >> 3];
            let bit = (byte >> (7 - (self.bit_offset & 7))) & 1;
            value = (value << 1) | u64::from(bit);
            self.bit_offset += 1;
        }
        Ok(value)
    }

    /// Reads `bit_len` raw bits into a byte buffer, left-aligned in the final
    /// byte (unused low bits are zero). Checks bounds before allocating.
    pub fn read_bits_to_bytes(&mut self, bit_len: usize) -> Result<Vec<u8>, BitError> {
        self.ensure_bits(bit_len)?;
        let byte_len = bit_len.div_ceil(8);
        let mut out = Vec::new();
        out.try_reserve_exact(byte_len)
            .map_err(|_| BitError::BitCountTooLarge(bit_len))?;
        out.resize(byte_len, 0);
        let full_bytes = bit_len / 8;
        for byte in out.iter_mut().take(full_bytes) {
            *byte = self.read_bits(8)? as u8;
        }
        let remainder = bit_len % 8;
        if remainder > 0 {
            let value = self.read_bits(remainder)?;
            out[full_bytes] = ((value as u8) << (8 - remainder)) & 0xff;
        }
        Ok(out)
    }

    /// Reads `nbits` (up to 32) as a RakNet little-endian bit-packed integer:
    /// whole bytes are read MSB-first into a little-endian byte order, and a
    /// trailing partial byte is right-aligned in the low `nbits % 8` bits.
    pub fn read_bits_rak_le(&mut self, nbits: usize) -> Result<u32, BitError> {
        if nbits > 32 {
            return Err(BitError::BitCountTooLarge(nbits));
        }
        let mut out = [0u8; 4];
        let full = nbits / 8;
        for byte in out.iter_mut().take(full) {
            *byte = self.read_bits(8)? as u8;
        }
        let rem = nbits % 8;
        if rem > 0 {
            out[full] = self.read_bits(rem)? as u8;
        }
        Ok(u32::from_le_bytes(out))
    }

    pub fn read_int_range(
        &mut self,
        nbits: usize,
        allow_outside: bool,
    ) -> Result<u32, BitError> {
        if allow_outside && self.read_bit()? {
            self.read_bits_rak_le(32)
        } else {
            self.read_bits_rak_le(nbits)
        }
    }

    pub fn read_bit_slice(&mut self, bit_len: usize) -> Result<BitBuf, BitError> {
        if bit_len == 0 {
            return Ok(BitBuf::empty());
        }
        let bytes = self.read_bits_to_bytes(bit_len)?;
        Ok(BitBuf { bytes, bit_len })
    }

    pub fn read_rakstring_always_aligned(&mut self) -> Result<Vec<u8>, BitError> {
        let len = self.read_u16_be()? as usize;
        self.align_to_byte();
        self.read_bytes(len)
    }

    /// Reads `len` bytes at the current bit position (works while unaligned).
    pub fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, BitError> {
        let bits = len
            .checked_mul(8)
            .ok_or(BitError::BitCountTooLarge(len))?;
        self.ensure_bits(bits)?;
        if self.is_byte_aligned() {
            let start = self.bit_offset / 8;
            let out = self.data[start..start + len].to_vec();
            self.bit_offset += bits;
            return Ok(out);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| BitError::BitCountTooLarge(len))?;
        for _ in 0..len {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(out)
    }

    /// Aligns to a byte boundary and then reads `len` bytes.
    pub fn read_aligned_bytes(&mut self, len: usize) -> Result<Vec<u8>, BitError> {
        self.align_to_byte();
        self.read_bytes(len)
    }

    pub fn read_u8(&mut self) -> Result<u8, BitError> {
        Ok(self.read_bits(8)? as u8)
    }

    pub fn read_u16_be(&mut self) -> Result<u16, BitError> {
        Ok(self.read_bits(16)? as u16)
    }

    pub fn read_u16_le(&mut self) -> Result<u16, BitError> {
        Ok(u16::from_le_bytes((self.read_bits(16)? as u16).to_be_bytes()))
    }

    pub fn read_u24_le(&mut self) -> Result<u32, BitError> {
        let raw = self.read_bits(24)? as u32;
        Ok(((raw & 0xff) << 16) | (raw & 0xff00) | ((raw >> 16) & 0xff))
    }

    pub fn read_u24_be(&mut self) -> Result<u32, BitError> {
        let raw = self.read_bits(24)? as u32;
        Ok(raw)
    }

    pub fn read_u32_be(&mut self) -> Result<u32, BitError> {
        Ok(self.read_bits(32)? as u32)
    }

    pub fn read_u32_le(&mut self) -> Result<u32, BitError> {
        let raw = self.read_bits(32)? as u32;
        Ok(u32::from_le_bytes(raw.to_be_bytes()))
    }

    pub fn read_u64_be(&mut self) -> Result<u64, BitError> {
        self.read_bits(64)
    }

    pub fn read_u64_le(&mut self) -> Result<u64, BitError> {
        let raw = self.read_bits(64)?;
        Ok(u64::from_le_bytes(raw.to_be_bytes()))
    }

    pub fn read_f32(&mut self) -> Result<f32, BitError> {
        Ok(f32::from_bits(self.read_bits(32)? as u32))
    }

    pub fn read_system_address(&mut self) -> Result<SystemAddress, BitError> {
        let version = self.read_u8()?;
        match version {
            4 => {
                let raw = self.read_bytes(4)?;
                let ip = Ipv4Addr::new(!raw[0], !raw[1], !raw[2], !raw[3]);
                let port = self.read_u16_be()?;
                Ok(SystemAddress::V4 { ip, port })
            }
            6 => {
                let raw = self.read_bytes(16)?;
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&raw);
                let port = self.read_u16_be()?;
                Ok(SystemAddress::V6 { ip, port })
            }
            other => Ok(SystemAddress::Unsupported { version: other }),
        }
    }

    /// Reads a `u16` big-endian length followed by that many byte-aligned bytes.
    pub fn read_u16_prefixed_bytes(&mut self) -> Result<Vec<u8>, BitError> {
        let len = self.read_u16_be()? as usize;
        self.align_to_byte();
        self.read_bytes(len)
    }

    /// Reads a RakString (`u16 BE` byte length, align, UTF-8 bytes).
    pub fn read_rakstring_bytes(&mut self) -> Result<Vec<u8>, BitError> {
        self.read_u16_prefixed_bytes()
    }

    /// Reads a RakString, replacing invalid UTF-8 sequences lossily.
    pub fn read_rakstring(&mut self) -> Result<String, BitError> {
        let bytes = self.read_rakstring_bytes()?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// MSB-first bit writer.
#[derive(Debug, Clone, Default)]
pub struct BitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity_bytes(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            bit_len: 0,
        }
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn byte_len(&self) -> usize {
        self.bit_len.div_ceil(8)
    }

    pub fn is_byte_aligned(&self) -> bool {
        self.bit_len % 8 == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the writer and returns the accumulated bytes. Any unused bits
    /// in the final byte remain zero.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    fn push_bit(&mut self, bit: bool) {
        if self.bit_len % 8 == 0 {
            self.bytes.push(0);
        }
        if bit {
            let index = self.bit_len / 8;
            let shift = 7 - (self.bit_len % 8);
            self.bytes[index] |= 1u8 << shift;
        }
        self.bit_len += 1;
    }

    /// Writes the low `count` bits (up to 64) of `value` MSB-first.
    pub fn write_bits(&mut self, value: u64, count: usize) -> Result<(), BitError> {
        if count > 64 {
            return Err(BitError::BitCountTooLarge(count));
        }
        for index in (0..count).rev() {
            self.push_bit((value >> index) & 1 != 0);
        }
        Ok(())
    }

    pub fn write_bits_rak_le(&mut self, value: u32, nbits: usize) -> Result<(), BitError> {
        if nbits > 32 {
            return Err(BitError::BitCountTooLarge(nbits));
        }
        let raw = value.to_le_bytes();
        let full = nbits / 8;
        for &byte in raw.iter().take(full) {
            self.write_bits(u64::from(byte), 8)?;
        }
        let rem = nbits % 8;
        if rem > 0 {
            let masked = raw[full] & ((1u8 << rem) - 1);
            self.write_bits(u64::from(masked), rem)?;
        }
        Ok(())
    }

    pub fn write_int_range(
        &mut self,
        value: u32,
        nbits: usize,
        allow_outside: bool,
    ) -> Result<(), BitError> {
        if allow_outside {
            if nbits < 32 && value >= (1u32 << nbits) {
                self.write_bit(true);
                self.write_bits_rak_le(value, 32)
            } else {
                self.write_bit(false);
                self.write_bits_rak_le(value, nbits)
            }
        } else {
            self.write_bits_rak_le(value, nbits)
        }
    }

    pub fn truncate_bits(&mut self, new_bit_len: usize) {
        if new_bit_len >= self.bit_len {
            return;
        }
        self.bit_len = new_bit_len;
        let byte_len = new_bit_len.div_ceil(8);
        self.bytes.truncate(byte_len);
        let rem = new_bit_len % 8;
        if rem != 0 {
            if let Some(last) = self.bytes.last_mut() {
                *last &= 0xffu8 << (8 - rem);
            }
        }
    }

    pub fn write_bit_buf(&mut self, buf: &BitBuf) -> Result<(), BitError> {
        self.write_bytes_prefix_bits(&buf.bytes, buf.bit_len)
    }

    pub fn write_bit(&mut self, bit: bool) {
        self.push_bit(bit);
    }

    pub fn write_bool(&mut self, value: bool) -> Result<(), BitError> {
        self.write_bit(value);
        Ok(())
    }

    /// Pads with zero bits until the next byte boundary.
    pub fn align_to_byte(&mut self) {
        while self.bit_len % 8 != 0 {
            self.push_bit(false);
        }
    }

    pub fn write_bytes(&mut self, data: &[u8]) {
        if self.is_byte_aligned() {
            self.bytes.extend_from_slice(data);
            self.bit_len += data.len() * 8;
            return;
        }
        for &byte in data {
            for shift in (0..8).rev() {
                self.push_bit((byte >> shift) & 1 != 0);
            }
        }
    }

    /// Aligns to a byte boundary and then writes raw bytes.
    pub fn write_aligned_bytes(&mut self, data: &[u8]) {
        self.align_to_byte();
        self.write_bytes(data);
    }

    /// Writes the first `bit_len` bits of `data` MSB-first.
    pub fn write_bytes_prefix_bits(&mut self, data: &[u8], bit_len: usize) -> Result<(), BitError> {
        if bit_len > data.len().saturating_mul(8) {
            return Err(BitError::UnexpectedEof {
                needed_bits: bit_len,
                remaining_bits: data.len().saturating_mul(8),
            });
        }
        if self.is_byte_aligned() && bit_len % 8 == 0 {
            self.write_bytes(&data[..bit_len / 8]);
            return Ok(());
        }
        for index in 0..bit_len {
            let byte = data[index >> 3];
            let bit = (byte >> (7 - (index & 7))) & 1 != 0;
            self.push_bit(bit);
        }
        Ok(())
    }

    pub fn write_u8(&mut self, value: u8) -> Result<(), BitError> {
        self.write_bits(u64::from(value), 8)
    }

    pub fn write_u16_be(&mut self, value: u16) -> Result<(), BitError> {
        self.write_bits(u64::from(value), 16)
    }

    pub fn write_u16_le(&mut self, value: u16) -> Result<(), BitError> {
        self.write_bits(u64::from(u16::from_le_bytes(value.to_be_bytes())), 16)
    }

    pub fn write_u24_le(&mut self, value: u32) -> Result<(), BitError> {
        let b0 = u64::from(value & 0xff);
        let b1 = u64::from((value >> 8) & 0xff);
        let b2 = u64::from((value >> 16) & 0xff);
        self.write_bits((b0 << 16) | (b1 << 8) | b2, 24)
    }

    pub fn write_u24_be(&mut self, value: u32) -> Result<(), BitError> {
        self.write_bits(u64::from(value & 0x00ff_ffff), 24)
    }

    pub fn write_u32_be(&mut self, value: u32) -> Result<(), BitError> {
        self.write_bits(u64::from(value), 32)
    }

    pub fn write_u32_le(&mut self, value: u32) -> Result<(), BitError> {
        self.write_bits(u64::from(u32::from_le_bytes(value.to_be_bytes())), 32)
    }

    pub fn write_u64_be(&mut self, value: u64) -> Result<(), BitError> {
        self.write_bits(value, 64)
    }

    pub fn write_u64_le(&mut self, value: u64) -> Result<(), BitError> {
        self.write_bits(u64::from_le_bytes(value.to_be_bytes()), 64)
    }

    pub fn write_f32(&mut self, value: f32) -> Result<(), BitError> {
        self.write_bits(u64::from(value.to_bits()), 32)
    }

    pub fn write_system_address(&mut self, address: SystemAddress) -> Result<(), BitError> {
        match address {
            SystemAddress::V4 { ip, port } => {
                self.write_u8(4)?;
                let octets = ip.octets();
                self.write_bytes(&[
                    !octets[0],
                    !octets[1],
                    !octets[2],
                    !octets[3],
                ]);
                self.write_u16_be(port)
            }
            SystemAddress::V6 { ip, port } => {
                self.write_u8(6)?;
                self.write_bytes(&ip);
                self.write_u16_be(port)
            }
            SystemAddress::Unsupported { version } => self.write_u8(version),
        }
    }

    /// Writes a `u16 BE` length followed by byte-aligned bytes.
    pub fn write_u16_prefixed_bytes(&mut self, data: &[u8]) -> Result<(), BitError> {
        if data.len() > usize::from(u16::MAX) {
            return Err(BitError::LengthOverflow { len: data.len() });
        }
        self.write_u16_be(data.len() as u16)?;
        self.align_to_byte();
        self.write_bytes(data);
        Ok(())
    }

    pub fn write_rakstring_always_aligned(&mut self, bytes: &[u8]) -> Result<(), BitError> {
        let len = u16::try_from(bytes.len()).map_err(|_| BitError::LengthOverflow {
            len: bytes.len(),
        })?;
        self.write_u16_be(len)?;
        self.align_to_byte();
        self.write_bytes(bytes);
        Ok(())
    }

    /// Writes a RakString (`u16 BE` length, align, raw UTF-8 bytes).
    pub fn write_rakstring(&mut self, value: &str) -> Result<(), BitError> {
        self.write_u16_prefixed_bytes(value.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_roundtrip_unaligned_and_cross_byte() {
        let mut writer = BitWriter::new();
        writer.write_bits(0b101, 3).unwrap();
        writer.write_bits(0b1_0011, 5).unwrap();
        writer.write_bits(0x1234, 16).unwrap();
        writer.write_bit(true);
        writer.write_bits(0b0000_0000_0111, 12).unwrap();
        writer.write_u8(0xa5).unwrap();
        assert!(!writer.is_byte_aligned());

        let total_bits = writer.bit_len();
        let bytes = writer.into_bytes();
        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read_bits(3).unwrap(), 0b101);
        assert_eq!(reader.read_bits(5).unwrap(), 0b1_0011);
        assert_eq!(reader.read_u16_be().unwrap(), 0x1234);
        assert!(reader.read_bit().unwrap());
        assert_eq!(reader.read_bits(12).unwrap(), 0b0000_0000_0111);
        assert_eq!(reader.read_u8().unwrap(), 0xa5);
        assert_eq!(reader.bit_offset(), total_bits);
        // `into_bytes` pads the final partial byte with three zero bits.
        assert_eq!(reader.remaining_bits(), 3);
        assert_eq!(reader.read_bits(3).unwrap(), 0);
    }

    #[test]
    fn integer_endianness_roundtrip() {
        let mut writer = BitWriter::new();
        writer.write_u16_be(0x1234).unwrap();
        writer.write_u16_le(0x1234).unwrap();
        writer.write_u24_le(0x123456).unwrap();
        writer.write_u32_be(0x1234_5678).unwrap();
        writer.write_u32_le(0x1234_5678).unwrap();
        writer.write_u64_be(0x0123_4567_89ab_cdef).unwrap();
        writer.write_u64_le(0x0123_4567_89ab_cdef).unwrap();
        writer.write_f32(1.5).unwrap();
        let bytes = writer.into_bytes();
        assert_eq!(&bytes[0..2], &[0x12, 0x34]);
        assert_eq!(&bytes[2..4], &[0x34, 0x12]);
        assert_eq!(&bytes[4..7], &[0x56, 0x34, 0x12]);

        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read_u16_be().unwrap(), 0x1234);
        assert_eq!(reader.read_u16_le().unwrap(), 0x1234);
        assert_eq!(reader.read_u24_le().unwrap(), 0x123456);
        assert_eq!(reader.read_u32_be().unwrap(), 0x1234_5678);
        assert_eq!(reader.read_u32_le().unwrap(), 0x1234_5678);
        assert_eq!(reader.read_u64_be().unwrap(), 0x0123_4567_89ab_cdef);
        assert_eq!(reader.read_u64_le().unwrap(), 0x0123_4567_89ab_cdef);
        assert_eq!(reader.read_f32().unwrap(), 1.5);
    }

    #[test]
    fn alignment_and_aligned_bytes() {
        let mut writer = BitWriter::new();
        writer.write_bits(0b101, 3).unwrap();
        writer.align_to_byte();
        writer.write_aligned_bytes(&[0xde, 0xad]);
        writer.write_bits(0b11, 2).unwrap();
        writer.write_bytes_prefix_bits(&[0b1010_1100], 4).unwrap();
        assert_eq!(writer.bit_len(), 3 + 5 + 16 + 2 + 4);
        let bytes = writer.into_bytes();
        assert_eq!(bytes[0], 0b1010_0000);
        assert_eq!(&bytes[1..3], &[0xde, 0xad]);
        assert_eq!(bytes[3], 0b11_1010_00);

        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read_bits(3).unwrap(), 0b101);
        reader.align_to_byte();
        assert_eq!(reader.read_aligned_bytes(2).unwrap(), vec![0xde, 0xad]);
        assert_eq!(reader.read_bits(2).unwrap(), 0b11);
        assert_eq!(reader.read_bits(4).unwrap(), 0b1010);
    }

    #[test]
    fn system_address_v4_wire_and_roundtrip() {
        let addr = SystemAddress::ipv4(Ipv4Addr::new(127, 0, 0, 1), 10998);
        let mut writer = BitWriter::new();
        writer.write_system_address(addr).unwrap();
        let bytes = writer.into_bytes();
        assert_eq!(bytes, vec![0x04, 0x80, 0xff, 0xff, 0xfe, 0x2a, 0xf6]);
        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read_system_address().unwrap(), addr);
        assert_eq!(reader.remaining_bits(), 0);
        assert_eq!(
            addr.to_socket_addr().unwrap(),
            "127.0.0.1:10998".parse().unwrap()
        );
    }

    #[test]
    fn system_address_v6_and_unknown_do_not_panic() {
        let v6 = SystemAddress::V6 {
            ip: [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
            port: 25565,
        };
        let mut writer = BitWriter::new();
        writer.write_system_address(v6).unwrap();
        let bytes = writer.into_bytes();
        assert_eq!(bytes.len(), 19);
        assert_eq!(bytes[0], 6);
        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read_system_address().unwrap(), v6);

        // Unknown version is a one-byte placeholder.
        let mut reader = BitReader::new(&[9]);
        assert_eq!(
            reader.read_system_address().unwrap(),
            SystemAddress::Unsupported { version: 9 }
        );
        assert!(reader.read_system_address().is_err());
    }

    #[test]
    fn rakstring_and_prefix_roundtrip_unaligned() {
        let mut writer = BitWriter::new();
        writer.write_bits(0b101, 3).unwrap();
        writer.write_rakstring("Probe").unwrap();
        writer.write_u16_prefixed_bytes(b"").unwrap();
        writer.write_rakstring("KU_probe").unwrap();
        let bytes = writer.into_bytes();

        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read_bits(3).unwrap(), 0b101);
        assert_eq!(reader.read_rakstring().unwrap(), "Probe");
        assert_eq!(reader.read_u16_prefixed_bytes().unwrap(), b"");
        assert_eq!(reader.read_rakstring().unwrap(), "KU_probe");
        assert_eq!(reader.remaining_bits(), 0);
    }

    #[test]
    fn errors_are_reported_without_panicking() {
        let mut reader = BitReader::new(&[0x80]);
        assert!(reader.read_bits(9).is_err());
        assert!(reader.read_u16_be().is_err());
        assert!(reader.read_bits(65).is_err());
        let mut reader = BitReader::new(&[0x00, 0x10]);
        assert!(reader.read_rakstring_bytes().is_err());
        assert!(BitReader::with_bit_offset(&[0], 9).is_err());

        let mut writer = BitWriter::new();
        assert!(writer.write_bits(0, 65).is_err());
        let huge = vec![0u8; usize::from(u16::MAX) + 1];
        assert!(matches!(
            writer.write_u16_prefixed_bytes(&huge),
            Err(BitError::LengthOverflow { .. })
        ));
    }
}
