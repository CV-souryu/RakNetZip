//! RakNet reliability layer: datagram headers, ACK/NACK range lists,
//! `InternalPacket` codecs, fragmentation reassembly, ordered delivery and
//! reliable retransmission queues.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use crate::bitstream::{BitError, BitReader, BitWriter};

/// Errors returned by reliability-layer codecs and queues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReliabilityError {
    Bit(BitError),
    EmptyDatagram,
    InvalidDatagramFlags(u8),
    InvalidReliability(u8),
    InvalidSplitHeader { count: u32, index: u32 },
    InvalidRange { min: u32, max: u32 },
    TooManyRanges(usize),
    IndexOutOf24Bits(u32),
    MissingReliableMessageNumber,
    MissingSequencingIndex,
    MissingOrderingIndex,
    PayloadLengthMismatch { bit_length: u16, bytes: usize },
    SplitCountTooLarge { count: u32, max: u32 },
    SplitIndexOutOfRange { index: u32, count: u32 },
    ConflictingSplitCount { id: u16, existing: u32, incoming: u32 },
    TooManyPendingSplitMessages { max: usize },
    SplitMessageTooLarge { size: usize, max: usize },
    OrderedBufferOverflow { channel: u8, max: usize },
    MessageTooLarge { size: usize, max: usize },
    TooManyFragments { count: usize, max: u32 },
}

impl fmt::Display for ReliabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReliabilityError::Bit(err) => write!(f, "bit stream error: {err}"),
            ReliabilityError::EmptyDatagram => f.write_str("empty datagram"),
            ReliabilityError::InvalidDatagramFlags(flags) => {
                write!(f, "invalid datagram flags 0x{flags:02x}")
            }
            ReliabilityError::InvalidReliability(value) => {
                write!(f, "invalid internal packet reliability {value}")
            }
            ReliabilityError::InvalidSplitHeader { count, index } => write!(
                f,
                "invalid split header: index {index} for split count {count}"
            ),
            ReliabilityError::InvalidRange { min, max } => {
                write!(f, "invalid sequence range {min}..={max}")
            }
            ReliabilityError::TooManyRanges(count) => {
                write!(f, "too many ACK/NACK ranges: {count}")
            }
            ReliabilityError::IndexOutOf24Bits(index) => {
                write!(f, "24-bit sequence index overflow: {index}")
            }
            ReliabilityError::MissingReliableMessageNumber => {
                f.write_str("reliable internal packet is missing a reliable message number")
            }
            ReliabilityError::MissingSequencingIndex => {
                f.write_str("sequenced internal packet is missing a sequencing index")
            }
            ReliabilityError::MissingOrderingIndex => {
                f.write_str("ordered internal packet is missing an ordering index")
            }
            ReliabilityError::PayloadLengthMismatch { bit_length, bytes } => write!(
                f,
                "payload bit length {bit_length} does not match {bytes} byte(s)"
            ),
            ReliabilityError::SplitCountTooLarge { count, max } => {
                write!(f, "split count {count} exceeds limit {max}")
            }
            ReliabilityError::SplitIndexOutOfRange { index, count } => {
                write!(f, "split index {index} out of range for count {count}")
            }
            ReliabilityError::ConflictingSplitCount {
                id,
                existing,
                incoming,
            } => write!(
                f,
                "split id {id} count changed from {existing} to {incoming}"
            ),
            ReliabilityError::TooManyPendingSplitMessages { max } => {
                write!(f, "too many pending split messages (limit {max})")
            }
            ReliabilityError::SplitMessageTooLarge { size, max } => {
                write!(f, "split message size {size} exceeds limit {max}")
            }
            ReliabilityError::OrderedBufferOverflow { channel, max } => write!(
                f,
                "ordered delivery buffer overflow on channel {channel} (limit {max})"
            ),
            ReliabilityError::MessageTooLarge { size, max } => {
                write!(f, "message size {size} exceeds limit {max}")
            }
            ReliabilityError::TooManyFragments { count, max } => {
                write!(f, "fragment count {count} exceeds limit {max}")
            }
        }
    }
}

impl std::error::Error for ReliabilityError {}

impl From<BitError> for ReliabilityError {
    fn from(value: BitError) -> Self {
        ReliabilityError::Bit(value)
    }
}

/// First byte of a connected RakNet datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DatagramFlags(pub u8);

impl DatagramFlags {
    pub const VALID: u8 = 0x80;
    pub const IS_ACK: u8 = 0x40;
    pub const IS_NAK: u8 = 0x20;
    pub const IS_PACKET_PAIR: u8 = 0x10;
    pub const IS_CONTINUOUS_SEND: u8 = 0x08;
    pub const NEEDS_B_AND_AS: u8 = 0x04;

    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    pub const fn as_byte(self) -> u8 {
        self.0
    }

    pub const fn is_valid(self) -> bool {
        self.0 & Self::VALID != 0
    }

    pub const fn is_ack(self) -> bool {
        self.0 & Self::IS_ACK != 0
    }

    pub const fn is_nak(self) -> bool {
        self.0 & Self::IS_NAK != 0
    }

    pub const fn is_packet_pair(self) -> bool {
        self.0 & Self::IS_PACKET_PAIR != 0
    }

    pub const fn is_continuous_send(self) -> bool {
        self.0 & Self::IS_CONTINUOUS_SEND != 0
    }

    pub const fn needs_b_and_as(self) -> bool {
        self.0 & Self::NEEDS_B_AND_AS != 0
    }

    pub const fn is_data(self) -> bool {
        self.is_valid() && !self.is_ack() && !self.is_nak()
    }
}

/// Inclusive range of datagram sequence numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SequenceRange {
    pub min: u32,
    pub max: u32,
}

impl SequenceRange {
    pub const fn new(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub const fn single(index: u32) -> Self {
        Self {
            min: index,
            max: index,
        }
    }

    pub const fn contains(&self, index: u32) -> bool {
        index >= self.min && index <= self.max
    }
}

/// RakNet `RangeList<uint24_t>` used by ACK and NACK datagrams.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RangeList {
    pub ranges: Vec<SequenceRange>,
}

impl RangeList {
    pub fn new(ranges: Vec<SequenceRange>) -> Self {
        Self { ranges }
    }

    pub fn single(index: u32) -> Self {
        Self {
            ranges: vec![SequenceRange::single(index)],
        }
    }

    /// Builds a normalized, ascending, merged range list from sequence numbers.
    pub fn from_sequences<I>(sequences: I) -> Self
    where
        I: IntoIterator<Item = u32>,
    {
        let mut values: Vec<u32> = sequences.into_iter().map(|v| v & 0x00ff_ffff).collect();
        values.sort_unstable();
        values.dedup();
        let mut ranges: Vec<SequenceRange> = Vec::new();
        for value in values {
            match ranges.last_mut() {
                Some(last) if value <= last.max.saturating_add(1) => {
                    last.max = last.max.max(value);
                }
                _ => ranges.push(SequenceRange::single(value)),
            }
        }
        Self { ranges }
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn contains(&self, index: u32) -> bool {
        self.ranges.iter().any(|range| range.contains(index))
    }

    pub fn push_merge(&mut self, range: SequenceRange) {
        self.ranges.push(range);
        self.ranges.sort_by_key(|range| range.min);
        let mut merged: Vec<SequenceRange> = Vec::with_capacity(self.ranges.len());
        for range in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if range.min <= last.max.saturating_add(1) {
                    last.max = last.max.max(range.max);
                    continue;
                }
            }
            merged.push(SequenceRange {
                min: range.min,
                max: range.max,
            });
        }
        self.ranges = merged;
    }

    fn validate(&self) -> Result<(), ReliabilityError> {
        if self.ranges.len() > usize::from(u16::MAX) {
            return Err(ReliabilityError::TooManyRanges(self.ranges.len()));
        }
        for range in &self.ranges {
            if range.min > range.max {
                return Err(ReliabilityError::InvalidRange {
                    min: range.min,
                    max: range.max,
                });
            }
            if range.max > 0x00ff_ffff {
                return Err(ReliabilityError::IndexOutOf24Bits(range.max));
            }
        }
        Ok(())
    }

    fn encode_into(&self, writer: &mut BitWriter) -> Result<(), ReliabilityError> {
        self.validate()?;
        writer.write_u16_be(self.ranges.len() as u16)?;
        for range in &self.ranges {
            let min_equals_max = range.min == range.max;
            writer.write_u8(u8::from(min_equals_max))?;
            writer.write_u24_le(range.min)?;
            if !min_equals_max {
                writer.write_u24_le(range.max)?;
            }
        }
        Ok(())
    }

    fn decode_from_reader(reader: &mut BitReader<'_>) -> Result<Self, ReliabilityError> {
        let count = reader.read_u16_be()? as usize;
        let mut ranges = Vec::new();
        for _ in 0..count {
            let min_equals_max = reader.read_u8()? != 0;
            let min = reader.read_u24_le()?;
            let max = if min_equals_max {
                min
            } else {
                reader.read_u24_le()?
            };
            if min > max {
                return Err(ReliabilityError::InvalidRange { min, max });
            }
            ranges.push(SequenceRange { min, max });
        }
        Ok(Self { ranges })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ReliabilityError> {
        let mut writer = BitWriter::new();
        self.encode_into(&mut writer)?;
        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReliabilityError> {
        let mut reader = BitReader::new(data);
        Self::decode_from_reader(&mut reader)
    }
}

/// RakNet packet reliability values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Reliability {
    Unreliable = 0,
    UnreliableSequenced = 1,
    Reliable = 2,
    ReliableOrdered = 3,
    ReliableSequenced = 4,
    UnreliableWithAckReceipt = 5,
    ReliableWithAckReceipt = 6,
    ReliableOrderedWithAckReceipt = 7,
    UnreliableSequencedWithAckReceipt = 8,
    ReliableSequencedWithAckReceipt = 9,
}

impl Reliability {
    pub const fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Reliability::Unreliable,
            1 => Reliability::UnreliableSequenced,
            2 => Reliability::Reliable,
            3 => Reliability::ReliableOrdered,
            4 => Reliability::ReliableSequenced,
            5 => Reliability::UnreliableWithAckReceipt,
            6 => Reliability::ReliableWithAckReceipt,
            7 => Reliability::ReliableOrderedWithAckReceipt,
            8 => Reliability::UnreliableSequencedWithAckReceipt,
            9 => Reliability::ReliableSequencedWithAckReceipt,
            _ => return None,
        })
    }

    /// Only wire values 0..=4 are emitted by standard RakNet 4.x peers.
    pub const fn from_wire(value: u8) -> Result<Self, ReliabilityError> {
        match value {
            0 => Ok(Reliability::Unreliable),
            1 => Ok(Reliability::UnreliableSequenced),
            2 => Ok(Reliability::Reliable),
            3 => Ok(Reliability::ReliableOrdered),
            4 => Ok(Reliability::ReliableSequenced),
            other => Err(ReliabilityError::InvalidReliability(other)),
        }
    }

    /// Maps ack-receipt variants to their wire-equivalent transport semantics.
    pub const fn to_wire(self) -> u8 {
        match self {
            Reliability::Unreliable | Reliability::UnreliableWithAckReceipt => 0,
            Reliability::UnreliableSequenced
            | Reliability::UnreliableSequencedWithAckReceipt => 1,
            Reliability::Reliable | Reliability::ReliableWithAckReceipt => 2,
            Reliability::ReliableOrdered | Reliability::ReliableOrderedWithAckReceipt => 3,
            Reliability::ReliableSequenced | Reliability::ReliableSequencedWithAckReceipt => 4,
        }
    }

    pub const fn is_reliable(self) -> bool {
        matches!(
            self,
            Reliability::Reliable
                | Reliability::ReliableOrdered
                | Reliability::ReliableSequenced
                | Reliability::ReliableWithAckReceipt
                | Reliability::ReliableOrderedWithAckReceipt
                | Reliability::ReliableSequencedWithAckReceipt
        )
    }

    pub const fn is_sequenced(self) -> bool {
        matches!(
            self,
            Reliability::UnreliableSequenced
                | Reliability::ReliableSequenced
                | Reliability::UnreliableSequencedWithAckReceipt
                | Reliability::ReliableSequencedWithAckReceipt
        )
    }

    pub const fn is_ordered(self) -> bool {
        matches!(
            self,
            Reliability::ReliableOrdered | Reliability::ReliableOrderedWithAckReceipt
        )
    }

    pub const fn has_reliable_message_number(self) -> bool {
        self.is_reliable()
    }

    pub const fn has_sequencing_index(self) -> bool {
        self.is_sequenced()
    }

    pub const fn has_ordering_index(self) -> bool {
        self.is_sequenced() || self.is_ordered()
    }
}

/// Split-packet header carried by fragmented internal packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SplitHeader {
    pub count: u32,
    pub id: u16,
    pub index: u32,
}

/// One internal packet inside a RakNet data datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalPacket {
    pub reliability: Reliability,
    pub payload: Vec<u8>,
    /// Exact payload bit length written to the wire.
    pub payload_bit_length: u16,
    pub reliable_message_number: Option<u32>,
    pub sequencing_index: Option<u32>,
    pub ordering_index: Option<u32>,
    pub ordering_channel: u8,
    pub split: Option<SplitHeader>,
}

impl InternalPacket {
    /// Creates an internal packet for a byte-aligned payload. Payloads larger
    /// than 8191 bytes must be fragmented by the caller.
    pub fn new(reliability: Reliability, payload: impl Into<Vec<u8>>) -> Self {
        let payload = payload.into();
        let bit_len = payload.len().saturating_mul(8);
        let payload_bit_length = u16::try_from(bit_len).unwrap_or(u16::MAX);
        Self {
            reliability,
            payload,
            payload_bit_length,
            reliable_message_number: None,
            sequencing_index: None,
            ordering_index: None,
            ordering_channel: 0,
            split: None,
        }
    }

    pub fn with_reliable_message_number(mut self, value: u32) -> Self {
        self.reliable_message_number = Some(value);
        self
    }

    pub fn with_sequencing_index(mut self, value: u32) -> Self {
        self.sequencing_index = Some(value);
        self
    }

    pub fn with_ordering(mut self, index: u32, channel: u8) -> Self {
        self.ordering_index = Some(index);
        self.ordering_channel = channel;
        self
    }

    pub fn with_split(mut self, split: SplitHeader) -> Self {
        self.split = Some(split);
        self
    }

    pub fn encode(&self) -> Result<Vec<u8>, ReliabilityError> {
        let mut writer = BitWriter::new();
        encode_internal_packet_into(&mut writer, self)?;
        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReliabilityError> {
        let mut reader = BitReader::new(data);
        decode_internal_packet_from(&mut reader)
    }
}

fn encode_internal_packet_into(
    writer: &mut BitWriter,
    packet: &InternalPacket,
) -> Result<(), ReliabilityError> {
    let wire_reliability = packet.reliability.to_wire();
    let flags = (wire_reliability << 5) | if packet.split.is_some() { 0x10 } else { 0 };
    writer.write_u8(flags)?;
    let expected_bytes = usize::from(packet.payload_bit_length).div_ceil(8);
    if packet.payload.len() != expected_bytes {
        return Err(ReliabilityError::PayloadLengthMismatch {
            bit_length: packet.payload_bit_length,
            bytes: packet.payload.len(),
        });
    }
    writer.write_u16_be(packet.payload_bit_length)?;
    if packet.reliability.has_reliable_message_number() {
        let number = packet
            .reliable_message_number
            .ok_or(ReliabilityError::MissingReliableMessageNumber)?;
        if number > 0x00ff_ffff {
            return Err(ReliabilityError::IndexOutOf24Bits(number));
        }
        writer.write_u24_le(number)?;
    }
    if packet.reliability.has_sequencing_index() {
        let index = packet
            .sequencing_index
            .ok_or(ReliabilityError::MissingSequencingIndex)?;
        if index > 0x00ff_ffff {
            return Err(ReliabilityError::IndexOutOf24Bits(index));
        }
        writer.write_u24_le(index)?;
    }
    if packet.reliability.has_ordering_index() {
        let index = packet
            .ordering_index
            .ok_or(ReliabilityError::MissingOrderingIndex)?;
        if index > 0x00ff_ffff {
            return Err(ReliabilityError::IndexOutOf24Bits(index));
        }
        writer.write_u24_le(index)?;
        writer.write_u8(packet.ordering_channel)?;
    }
    if let Some(split) = packet.split {
        if split.count == 0 || split.index >= split.count {
            return Err(ReliabilityError::InvalidSplitHeader {
                count: split.count,
                index: split.index,
            });
        }
        writer.write_u32_be(split.count)?;
        writer.write_u16_be(split.id)?;
        writer.write_u32_be(split.index)?;
    }
    writer.write_bytes_prefix_bits(&packet.payload, usize::from(packet.payload_bit_length))?;
    writer.align_to_byte();
    Ok(())
}

fn decode_internal_packet_from(
    reader: &mut BitReader<'_>,
) -> Result<InternalPacket, ReliabilityError> {
    let flags = reader.read_u8()?;
    let reliability = Reliability::from_wire((flags >> 5) & 0x07)?;
    let has_split = flags & 0x10 != 0;
    let payload_bit_length = reader.read_u16_be()?;
    let reliable_message_number = if reliability.has_reliable_message_number() {
        Some(reader.read_u24_le()?)
    } else {
        None
    };
    let sequencing_index = if reliability.has_sequencing_index() {
        Some(reader.read_u24_le()?)
    } else {
        None
    };
    let (ordering_index, ordering_channel) = if reliability.has_ordering_index() {
        (
            Some(reader.read_u24_le()?),
            reader.read_u8()?,
        )
    } else {
        (None, 0)
    };
    let split = if has_split {
        let count = reader.read_u32_be()?;
        let id = reader.read_u16_be()?;
        let index = reader.read_u32_be()?;
        if count == 0 || index >= count {
            return Err(ReliabilityError::InvalidSplitHeader { count, index });
        }
        Some(SplitHeader { count, id, index })
    } else {
        None
    };
    let payload = reader.read_bits_to_bytes(usize::from(payload_bit_length))?;
    reader.align_to_byte();
    Ok(InternalPacket {
        reliability,
        payload,
        payload_bit_length,
        reliable_message_number,
        sequencing_index,
        ordering_index,
        ordering_channel,
        split,
    })
}

/// Decoded connected datagram.
#[derive(Debug, Clone, PartialEq)]
pub enum Datagram {
    Data {
        flags: DatagramFlags,
        sequence_number: u32,
        packets: Vec<InternalPacket>,
    },
    Ack {
        flags: DatagramFlags,
        as_value: Option<f32>,
        ranges: RangeList,
    },
    Nak {
        flags: DatagramFlags,
        as_value: Option<f32>,
        ranges: RangeList,
    },
}

impl Datagram {
    pub fn encode(&self) -> Result<Vec<u8>, ReliabilityError> {
        encode_datagram(self)
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReliabilityError> {
        decode_datagram(data)
    }
}

/// Decodes any valid connected datagram (ACK, NACK or data).
pub fn decode_datagram(data: &[u8]) -> Result<Datagram, ReliabilityError> {
    let first = *data.first().ok_or(ReliabilityError::EmptyDatagram)?;
    let flags = DatagramFlags::from_byte(first);
    if !flags.is_valid() {
        return Err(ReliabilityError::InvalidDatagramFlags(first));
    }
    let mut reader = BitReader::new(data);
    reader.read_u8()?;
    if flags.is_ack() {
        let as_value = if flags.needs_b_and_as() {
            Some(reader.read_f32()?)
        } else {
            None
        };
        let ranges = RangeList::decode_from_reader(&mut reader)?;
        return Ok(Datagram::Ack {
            flags,
            as_value,
            ranges,
        });
    }
    if flags.is_nak() {
        let as_value = if flags.needs_b_and_as() {
            Some(reader.read_f32()?)
        } else {
            None
        };
        let ranges = RangeList::decode_from_reader(&mut reader)?;
        return Ok(Datagram::Nak {
            flags,
            as_value,
            ranges,
        });
    }
    let sequence_number = reader.read_u24_le()?;
    let mut packets = Vec::new();
    while reader.remaining_bits() >= 24 {
        packets.push(decode_internal_packet_from(&mut reader)?);
    }
    Ok(Datagram::Data {
        flags,
        sequence_number,
        packets,
    })
}

/// Encodes a connected datagram preserving its flags and fields.
pub fn encode_datagram(datagram: &Datagram) -> Result<Vec<u8>, ReliabilityError> {
    match datagram {
        Datagram::Data {
            flags,
            sequence_number,
            packets,
        } => {
            if !flags.is_data() {
                return Err(ReliabilityError::InvalidDatagramFlags(flags.0));
            }
            if *sequence_number > 0x00ff_ffff {
                return Err(ReliabilityError::IndexOutOf24Bits(*sequence_number));
            }
            let mut writer = BitWriter::new();
            writer.write_u8(flags.0)?;
            writer.write_u24_le(*sequence_number)?;
            for packet in packets {
                encode_internal_packet_into(&mut writer, packet)?;
            }
            Ok(writer.into_bytes())
        }
        Datagram::Ack {
            flags,
            as_value,
            ranges,
        } => {
            if !flags.is_valid() || !flags.is_ack() || flags.is_nak() {
                return Err(ReliabilityError::InvalidDatagramFlags(flags.0));
            }
            let mut writer = BitWriter::new();
            writer.write_u8(flags.0)?;
            if flags.needs_b_and_as() {
                writer.write_f32(as_value.unwrap_or(0.0))?;
            }
            ranges.encode_into(&mut writer)?;
            Ok(writer.into_bytes())
        }
        Datagram::Nak {
            flags,
            as_value,
            ranges,
        } => {
            if !flags.is_valid() || !flags.is_nak() || flags.is_ack() {
                return Err(ReliabilityError::InvalidDatagramFlags(flags.0));
            }
            let mut writer = BitWriter::new();
            writer.write_u8(flags.0)?;
            if flags.needs_b_and_as() {
                writer.write_f32(as_value.unwrap_or(0.0))?;
            }
            ranges.encode_into(&mut writer)?;
            Ok(writer.into_bytes())
        }
    }
}

/// Builds an ACK datagram for a single datagram sequence number (flags `0xC0`).
pub fn encode_ack_for_sequence(sequence_number: u32) -> Result<Vec<u8>, ReliabilityError> {
    encode_datagram(&Datagram::Ack {
        flags: DatagramFlags::from_byte(0xc0),
        as_value: None,
        ranges: RangeList::single(sequence_number),
    })
}

/// Builds a NACK datagram for a single datagram sequence number (flags `0xA0`).
pub fn encode_nack_for_sequence(sequence_number: u32) -> Result<Vec<u8>, ReliabilityError> {
    encode_datagram(&Datagram::Nak {
        flags: DatagramFlags::from_byte(0xa0),
        as_value: None,
        ranges: RangeList::single(sequence_number),
    })
}

/// Complete application-level message after reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub reliability: Reliability,
    pub channel: u8,
    pub ordering_index: Option<u32>,
    pub sequencing_index: Option<u32>,
    pub reliable_message_number: Option<u32>,
    pub payload: Vec<u8>,
}

impl Message {
    pub fn from_internal(packet: InternalPacket) -> Self {
        Self {
            reliability: packet.reliability,
            channel: packet.ordering_channel,
            ordering_index: packet.ordering_index,
            sequencing_index: packet.sequencing_index,
            reliable_message_number: packet.reliable_message_number,
            payload: packet.payload,
        }
    }
}

#[derive(Debug, Clone)]
struct PendingSplit {
    count: u32,
    fragments: HashMap<u32, InternalPacket>,
    total_bytes: usize,
}

/// Bounded split-packet reassembler.
#[derive(Debug, Clone)]
pub struct FragmentReassembler {
    max_split_count: u32,
    max_message_bytes: usize,
    max_pending: usize,
    pending: HashMap<u16, PendingSplit>,
}

impl Default for FragmentReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FragmentReassembler {
    pub fn new() -> Self {
        Self::with_limits(1024, 4 * 1024 * 1024, 64)
    }

    pub fn with_limits(max_split_count: u32, max_message_bytes: usize, max_pending: usize) -> Self {
        Self {
            max_split_count,
            max_message_bytes,
            max_pending,
            pending: HashMap::new(),
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Feeds one internal packet. Returns `Ok(None)` for an incomplete (or
    /// duplicate) fragment, or `Ok(Some(message))` once a non-split packet is
    /// seen or all fragments of a split message are present.
    pub fn push(&mut self, packet: InternalPacket) -> Result<Option<Message>, ReliabilityError> {
        let Some(split) = packet.split else {
            return Ok(Some(Message::from_internal(packet)));
        };
        if split.count == 0 {
            return Err(ReliabilityError::InvalidSplitHeader {
                count: split.count,
                index: split.index,
            });
        }
        if split.index >= split.count {
            return Err(ReliabilityError::SplitIndexOutOfRange {
                index: split.index,
                count: split.count,
            });
        }
        if split.count > self.max_split_count {
            return Err(ReliabilityError::SplitCountTooLarge {
                count: split.count,
                max: self.max_split_count,
            });
        }
        if packet.payload.len() > self.max_message_bytes {
            return Err(ReliabilityError::SplitMessageTooLarge {
                size: packet.payload.len(),
                max: self.max_message_bytes,
            });
        }
        let id = split.id;
        if !self.pending.contains_key(&id) {
            if self.pending.len() >= self.max_pending {
                return Err(ReliabilityError::TooManyPendingSplitMessages {
                    max: self.max_pending,
                });
            }
            self.pending.insert(
                id,
                PendingSplit {
                    count: split.count,
                    fragments: HashMap::new(),
                    total_bytes: 0,
                },
            );
        }

        let mut overflow_size = None;
        let mut complete = false;
        {
            let entry = self.pending.get_mut(&id).expect("inserted above");
            if entry.count != split.count {
                return Err(ReliabilityError::ConflictingSplitCount {
                    id,
                    existing: entry.count,
                    incoming: split.count,
                });
            }
            if entry.fragments.contains_key(&split.index) {
                return Ok(None);
            }
            let new_total = entry.total_bytes.saturating_add(packet.payload.len());
            if new_total > self.max_message_bytes {
                overflow_size = Some(new_total);
            } else {
                entry.total_bytes = new_total;
                entry.fragments.insert(split.index, packet);
                complete = entry.fragments.len() == entry.count as usize;
            }
        }
        if let Some(size) = overflow_size {
            self.pending.remove(&id);
            return Err(ReliabilityError::SplitMessageTooLarge {
                size,
                max: self.max_message_bytes,
            });
        }
        if !complete {
            return Ok(None);
        }
        let entry = self.pending.remove(&id).expect("pending entry");
        let mut payload = Vec::with_capacity(entry.total_bytes);
        let mut first_packet: Option<InternalPacket> = None;
        for index in 0..entry.count {
            let fragment = entry.fragments.get(&index).ok_or(
                ReliabilityError::SplitIndexOutOfRange {
                    index,
                    count: entry.count,
                },
            )?;
            if first_packet.is_none() {
                first_packet = Some(fragment.clone());
            }
            payload.extend_from_slice(&fragment.payload);
        }
        let mut message = Message::from_internal(first_packet.expect("count > 0"));
        message.payload = payload;
        Ok(Some(message))
    }
}

#[derive(Debug, Clone, Default)]
struct OrderedChannel {
    next_index: u32,
    buffered: BTreeMap<u32, Message>,
}

/// Per-channel in-order delivery queue for `ReliableOrdered` messages.
#[derive(Debug, Clone)]
pub struct OrderedDeliveryQueue {
    max_buffered_per_channel: usize,
    channels: HashMap<u8, OrderedChannel>,
}

impl Default for OrderedDeliveryQueue {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl OrderedDeliveryQueue {
    pub fn new(max_buffered_per_channel: usize) -> Self {
        Self {
            max_buffered_per_channel,
            channels: HashMap::new(),
        }
    }

    fn advance(index: u32) -> u32 {
        if index >= 0x00ff_ffff {
            0
        } else {
            index + 1
        }
    }

    pub fn push(&mut self, message: Message) -> Result<Vec<Message>, ReliabilityError> {
        let index = message
            .ordering_index
            .ok_or(ReliabilityError::MissingOrderingIndex)?;
        if index > 0x00ff_ffff {
            return Err(ReliabilityError::IndexOutOf24Bits(index));
        }
        let channel = message.channel;
        let max_buffered = self.max_buffered_per_channel;
        let state = self.channels.entry(channel).or_default();
        if index < state.next_index {
            return Ok(Vec::new());
        }
        if index == state.next_index {
            let mut delivered = Vec::new();
            delivered.push(message);
            state.next_index = Self::advance(state.next_index);
            while let Some(next) = state.buffered.remove(&state.next_index) {
                delivered.push(next);
                state.next_index = Self::advance(state.next_index);
            }
            return Ok(delivered);
        }
        if !state.buffered.contains_key(&index) && state.buffered.len() >= max_buffered {
            return Err(ReliabilityError::OrderedBufferOverflow {
                channel,
                max: max_buffered,
            });
        }
        state.buffered.insert(index, message);
        Ok(Vec::new())
    }

    pub fn buffered_len(&self) -> usize {
        self.channels.values().map(|state| state.buffered.len()).sum()
    }

    pub fn next_index(&self, channel: u8) -> u32 {
        self.channels
            .get(&channel)
            .map(|state| state.next_index)
            .unwrap_or(0)
    }
}

/// Drops stale/duplicate packets on sequenced channels.
#[derive(Debug, Clone, Default)]
pub struct SequencedTracker {
    latest: HashMap<u8, u32>,
}

impl SequencedTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn accept(&mut self, channel: u8, sequencing_index: u32) -> bool {
        let index = sequencing_index & 0x00ff_ffff;
        match self.latest.get(&channel).copied() {
            None => {
                self.latest.insert(channel, index);
                true
            }
            Some(last) if index == last => false,
            Some(last) => {
                let distance = index.wrapping_sub(last) & 0x00ff_ffff;
                if distance != 0 && distance < 0x0080_0000 {
                    self.latest.insert(channel, index);
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn latest(&self, channel: u8) -> Option<u32> {
        self.latest.get(&channel).copied()
    }
}

/// Reliable packets that should be resent immediately or after a timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetransmitBatch {
    pub packets: Vec<InternalPacket>,
    pub attempts: u32,
}

#[derive(Debug, Clone)]
struct SentDatagram {
    packets: Vec<InternalPacket>,
    sent_at_ms: u64,
    attempts: u32,
}

/// Reliable datagram retransmission queue.
///
/// Tracks sent datagrams by sequence number so ACK ranges can retire them,
/// NACK ranges can trigger immediate resends, and timeouts can resend packets
/// after `retransmit_after_ms`.
#[derive(Debug, Clone)]
pub struct RetransmitQueue {
    retransmit_after_ms: u64,
    max_retries: u32,
    entries: BTreeMap<u32, SentDatagram>,
}

impl RetransmitQueue {
    pub const DEFAULT_MAX_RETRIES: u32 = 16;

    pub fn new(retransmit_after_ms: u64) -> Self {
        Self::with_max_retries(retransmit_after_ms, Self::DEFAULT_MAX_RETRIES)
    }

    pub fn with_max_retries(retransmit_after_ms: u64, max_retries: u32) -> Self {
        Self {
            retransmit_after_ms,
            max_retries,
            entries: BTreeMap::new(),
        }
    }

    pub fn retransmit_after_ms(&self) -> u64 {
        self.retransmit_after_ms
    }

    pub fn pending_len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, sequence_number: u32) -> bool {
        self.entries.contains_key(&(sequence_number & 0x00ff_ffff))
    }

    pub fn record(
        &mut self,
        sequence_number: u32,
        sent_at_ms: u64,
        packets: &[InternalPacket],
    ) {
        self.record_with_attempts(sequence_number, sent_at_ms, packets, 0);
    }

    pub fn record_with_attempts(
        &mut self,
        sequence_number: u32,
        sent_at_ms: u64,
        packets: &[InternalPacket],
        attempts: u32,
    ) {
        let reliable_packets: Vec<InternalPacket> = packets
            .iter()
            .filter(|packet| packet.reliability.is_reliable())
            .cloned()
            .collect();
        if reliable_packets.is_empty() {
            return;
        }
        self.entries.insert(
            sequence_number & 0x00ff_ffff,
            SentDatagram {
                packets: reliable_packets,
                sent_at_ms,
                attempts,
            },
        );
    }

    pub fn acknowledge(&mut self, sequence_number: u32) -> bool {
        self.entries
            .remove(&(sequence_number & 0x00ff_ffff))
            .is_some()
    }

    pub fn acknowledge_ranges(&mut self, ranges: &RangeList) -> usize {
        let keys: Vec<u32> = self
            .entries
            .keys()
            .copied()
            .filter(|sequence| ranges.contains(*sequence))
            .collect();
        let count = keys.len();
        for key in keys {
            self.entries.remove(&key);
        }
        count
    }

    fn collect_ranges(&mut self, ranges: &RangeList) -> Vec<RetransmitBatch> {
        let keys: Vec<u32> = self
            .entries
            .keys()
            .copied()
            .filter(|sequence| ranges.contains(*sequence))
            .collect();
        let mut batches = Vec::new();
        for key in keys {
            if let Some(entry) = self.entries.remove(&key) {
                if entry.attempts < self.max_retries {
                    batches.push(RetransmitBatch {
                        packets: entry.packets,
                        attempts: entry.attempts + 1,
                    });
                }
            }
        }
        batches
    }

    /// Removes all datagrams mentioned by a NACK range list and returns their
    /// reliable packets for immediate retransmission.
    pub fn handle_nack(&mut self, ranges: &RangeList) -> Vec<RetransmitBatch> {
        self.collect_ranges(ranges)
    }

    /// Returns reliable packets for datagrams older than `retransmit_after_ms`
    /// at `now_ms` and removes them from the pending set.
    pub fn collect_timed_out(&mut self, now_ms: u64) -> Vec<RetransmitBatch> {
        let keys: Vec<u32> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                now_ms.saturating_sub(entry.sent_at_ms) >= self.retransmit_after_ms
            })
            .map(|(sequence, _)| *sequence)
            .collect();
        let mut batches = Vec::new();
        for key in keys {
            if let Some(entry) = self.entries.remove(&key) {
                if entry.attempts < self.max_retries {
                    batches.push(RetransmitBatch {
                        packets: entry.packets,
                        attempts: entry.attempts + 1,
                    });
                }
            }
        }
        batches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reliable_packet(number: u32, payload: &[u8]) -> InternalPacket {
        InternalPacket::new(Reliability::Reliable, payload.to_vec())
            .with_reliable_message_number(number)
    }

    #[test]
    fn datagram_flags_parse() {
        let flags = DatagramFlags::from_byte(0x84);
        assert!(flags.is_valid());
        assert!(!flags.is_ack());
        assert!(!flags.is_nak());
        assert!(!flags.is_packet_pair());
        assert!(!flags.is_continuous_send());
        assert!(flags.needs_b_and_as());
        assert!(flags.is_data());

        let ack = DatagramFlags::from_byte(0xc0);
        assert!(ack.is_valid());
        assert!(ack.is_ack());
        assert!(!ack.is_data());
        let nak = DatagramFlags::from_byte(0xa0);
        assert!(nak.is_valid());
        assert!(nak.is_nak());
        assert!(!nak.is_data());
        let bad = DatagramFlags::from_byte(0x00);
        assert!(!bad.is_valid());
    }

    #[test]
    fn ack_and_nack_range_lists_exact_wire() {
        let ack = encode_ack_for_sequence(0).unwrap();
        assert_eq!(ack, vec![0xc0, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00]);
        let ack = encode_ack_for_sequence(3).unwrap();
        assert_eq!(ack, vec![0xc0, 0x00, 0x01, 0x01, 0x03, 0x00, 0x00]);
        assert_eq!(
            Datagram::decode(&ack).unwrap(),
            Datagram::Ack {
                flags: DatagramFlags::from_byte(0xc0),
                as_value: None,
                ranges: RangeList::single(3),
            }
        );

        let nak = encode_nack_for_sequence(5).unwrap();
        assert_eq!(nak, vec![0xa0, 0x00, 0x01, 0x01, 0x05, 0x00, 0x00]);
        assert_eq!(Datagram::decode(&nak).unwrap().encode().unwrap(), nak);

        let list = RangeList::new(vec![
            SequenceRange::new(0, 2),
            SequenceRange::new(5, 5),
            SequenceRange::new(9, 12),
        ]);
        let encoded = list.encode().unwrap();
        assert_eq!(encoded[0..2], [0x00, 0x03]);
        assert_eq!(encoded[2], 0x00); // min != max -> 1-byte flag 0
        assert_eq!(&encoded[3..6], &[0x00, 0x00, 0x00]);
        assert_eq!(&encoded[6..9], &[0x02, 0x00, 0x00]);
        assert_eq!(RangeList::decode(&encoded).unwrap(), list);
        assert!(list.contains(1));
        assert!(list.contains(5));
        assert!(!list.contains(6));
        assert_eq!(
            RangeList::from_sequences([5, 1, 2, 2, 3, 9]).ranges,
            vec![
                SequenceRange::new(1, 3),
                SequenceRange::new(5, 5),
                SequenceRange::new(9, 9)
            ]
        );
    }

    #[test]
    fn datagram_and_internal_packets_roundtrip() {
        let packets = vec![
            InternalPacket::new(Reliability::Unreliable, vec![0x15, 0x16]),
            InternalPacket::new(Reliability::UnreliableSequenced, vec![1, 2, 3])
                .with_sequencing_index(7)
                .with_ordering(4, 2),
            reliable_packet(9, &[0x40, 0x00]),
            InternalPacket::new(Reliability::ReliableOrdered, vec![0x60, 0x91])
                .with_reliable_message_number(10)
                .with_ordering(11, 3),
            InternalPacket::new(Reliability::ReliableSequenced, vec![0xaa])
                .with_reliable_message_number(12)
                .with_sequencing_index(13)
                .with_ordering(14, 4),
            reliable_packet(15, &[0xde, 0xad, 0xbe, 0xef]).with_split(SplitHeader {
                count: 3,
                id: 0x1234,
                index: 2,
            }),
        ];
        let datagram = Datagram::Data {
            flags: DatagramFlags::from_byte(0x84),
            sequence_number: 0x010203,
            packets: packets.clone(),
        };
        let wire = datagram.encode().unwrap();
        assert_eq!(&wire[1..4], &[0x03, 0x02, 0x01]); // u24 little-endian
        let decoded = Datagram::decode(&wire).unwrap();
        assert_eq!(decoded, datagram);
        assert_eq!(decoded.encode().unwrap(), wire);
        if let Datagram::Data { packets, .. } = decoded {
            assert_eq!(packets[3].ordering_channel, 3);
            assert_eq!(packets[5].split, Some(SplitHeader { count: 3, id: 0x1234, index: 2 }));
        } else {
            panic!("expected data datagram");
        }
    }

    #[test]
    fn internal_packet_rejects_bad_fields() {
        assert_eq!(
            Reliability::from_wire(5).unwrap_err(),
            ReliabilityError::InvalidReliability(5)
        );
        let missing = InternalPacket::new(Reliability::Reliable, vec![]);
        assert_eq!(
            missing.encode().unwrap_err(),
            ReliabilityError::MissingReliableMessageNumber
        );
        let missing_order = InternalPacket::new(Reliability::ReliableOrdered, vec![])
            .with_reliable_message_number(0);
        assert_eq!(
            missing_order.encode().unwrap_err(),
            ReliabilityError::MissingOrderingIndex
        );
        let bad_split = reliable_packet(0, &[1]).with_split(SplitHeader {
            count: 2,
            id: 1,
            index: 2,
        });
        assert!(matches!(
            bad_split.encode(),
            Err(ReliabilityError::InvalidSplitHeader { .. })
        ));
        let mut bad_wire = vec![0x80, 0x00, 0x40]; // flags + seq only, missing payload id
        bad_wire.push(0x00);
        assert!(Datagram::decode(&bad_wire[..3]).is_err());
        assert!(matches!(
            Datagram::decode(&[0x00]),
            Err(ReliabilityError::InvalidDatagramFlags(0))
        ));
        assert!(matches!(
            Datagram::decode(&[]),
            Err(ReliabilityError::EmptyDatagram)
        ));
    }

    #[test]
    fn fragment_reassembly_out_of_order_and_duplicates() {
        let mut reassembler = FragmentReassembler::with_limits(8, 1024, 4);
        let make = |index: u32, payload: &[u8]| {
            InternalPacket::new(Reliability::ReliableOrdered, payload.to_vec())
                .with_reliable_message_number(index)
                .with_ordering(5, 1)
                .with_split(SplitHeader {
                    count: 3,
                    id: 42,
                    index,
                })
        };
        assert_eq!(reassembler.push(make(2, b"cc")).unwrap(), None);
        assert_eq!(reassembler.push(make(0, b"aaa")).unwrap(), None);
        // Duplicate fragment is ignored, not double-counted.
        assert_eq!(reassembler.push(make(0, b"aaa")).unwrap(), None);
        assert_eq!(reassembler.pending_count(), 1);
        let message = reassembler.push(make(1, b"bb")).unwrap().unwrap();
        assert_eq!(message.payload, b"aaabbcc");
        assert_eq!(message.reliability, Reliability::ReliableOrdered);
        assert_eq!(message.ordering_index, Some(5));
        assert_eq!(message.channel, 1);
        assert_eq!(reassembler.pending_count(), 0);
    }

    #[test]
    fn fragment_reassembler_guards_against_malicious_headers() {
        let mut reassembler = FragmentReassembler::with_limits(8, 64, 2);
        let huge_split = InternalPacket::new(Reliability::Reliable, vec![1])
            .with_reliable_message_number(0)
            .with_split(SplitHeader {
                count: u32::MAX,
                id: 1,
                index: 0,
            });
        assert_eq!(
            reassembler.push(huge_split).unwrap_err(),
            ReliabilityError::SplitCountTooLarge {
                count: u32::MAX,
                max: 8
            }
        );
        assert_eq!(reassembler.pending_count(), 0);

        let bad_index = InternalPacket::new(Reliability::Reliable, vec![1])
            .with_reliable_message_number(0)
            .with_split(SplitHeader {
                count: 2,
                id: 1,
                index: 2,
            });
        assert!(matches!(
            reassembler.push(bad_index),
            Err(ReliabilityError::SplitIndexOutOfRange { .. })
        ));

        // Fill the pending-message limit (2) and reject a third split ID.
        for id in 0..2u16 {
            let packet = InternalPacket::new(Reliability::Reliable, vec![1])
                .with_reliable_message_number(0)
                .with_split(SplitHeader {
                    count: 2,
                    id,
                    index: 0,
                });
            assert!(reassembler.push(packet).unwrap().is_none());
        }
        let third = InternalPacket::new(Reliability::Reliable, vec![1])
            .with_reliable_message_number(0)
            .with_split(SplitHeader {
                count: 2,
                id: 99,
                index: 0,
            });
        assert!(matches!(
            reassembler.push(third),
            Err(ReliabilityError::TooManyPendingSplitMessages { max: 2 })
        ));

        // Conflicting count for an existing split ID is rejected.
        let conflict = InternalPacket::new(Reliability::Reliable, vec![1])
            .with_reliable_message_number(0)
            .with_split(SplitHeader {
                count: 3,
                id: 0,
                index: 1,
            });
        assert!(matches!(
            reassembler.push(conflict),
            Err(ReliabilityError::ConflictingSplitCount { .. })
        ));

        // Cumulative payload bytes cannot exceed the configured maximum.
        let mut small = FragmentReassembler::with_limits(8, 10, 4);
        let a = InternalPacket::new(Reliability::Reliable, vec![0u8; 6])
            .with_reliable_message_number(0)
            .with_split(SplitHeader { count: 2, id: 7, index: 0 });
        let b = InternalPacket::new(Reliability::Reliable, vec![0u8; 6])
            .with_reliable_message_number(1)
            .with_split(SplitHeader { count: 2, id: 7, index: 1 });
        assert!(small.push(a).unwrap().is_none());
        assert!(matches!(
            small.push(b),
            Err(ReliabilityError::SplitMessageTooLarge { .. })
        ));
        assert_eq!(small.pending_count(), 0);
    }

    #[test]
    fn ordered_delivery_queue_reorders_and_drops_old() {
        let mut queue = OrderedDeliveryQueue::new(4);
        let message = |index: u32, channel: u8, byte: u8| Message {
            reliability: Reliability::ReliableOrdered,
            channel,
            ordering_index: Some(index),
            sequencing_index: None,
            reliable_message_number: Some(index),
            payload: vec![byte],
        };
        assert!(queue.push(message(1, 0, 1)).unwrap().is_empty());
        assert!(queue.push(message(2, 0, 2)).unwrap().is_empty());
        assert_eq!(queue.buffered_len(), 2);
        let delivered = queue.push(message(0, 0, 0)).unwrap();
        assert_eq!(
            delivered.iter().map(|m| m.payload[0]).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(queue.next_index(0), 3);
        assert!(queue.push(message(0, 0, 9)).unwrap().is_empty());
        assert_eq!(queue.push(message(0, 1, 0)).unwrap()[0].payload, vec![0]);
        assert!(queue.push(message(5, 1, 5)).unwrap().is_empty());
        assert!(queue.push(message(3, 1, 3)).unwrap().is_empty());
        assert!(queue.push(message(4, 1, 4)).unwrap().is_empty());
        assert_eq!(queue.buffered_len(), 3);
        assert_eq!(queue.push(message(1, 1, 1)).unwrap()[0].payload, vec![1]);
        let drained = queue.push(message(2, 1, 2)).unwrap();
        assert_eq!(
            drained.iter().map(|m| m.payload[0]).collect::<Vec<_>>(),
            vec![2, 3, 4, 5]
        );
        assert_eq!(queue.buffered_len(), 0);

        // Overflow limit with a gap.
        let mut small = OrderedDeliveryQueue::new(2);
        assert!(small.push(message(1, 0, 1)).unwrap().is_empty());
        assert!(small.push(message(2, 0, 2)).unwrap().is_empty());
        assert!(matches!(
            small.push(message(3, 0, 3)),
            Err(ReliabilityError::OrderedBufferOverflow { channel: 0, max: 2 })
        ));
        // Duplicate index already buffered does not grow the queue.
        assert!(small.push(message(1, 0, 1)).unwrap().is_empty());
        assert_eq!(small.buffered_len(), 2);
        assert!(matches!(
            small.push(Message {
                ordering_index: None,
                ..message(0, 0, 0)
            }),
            Err(ReliabilityError::MissingOrderingIndex)
        ));
    }

    #[test]
    fn sequenced_tracker_rules() {
        let mut tracker = SequencedTracker::new();
        assert!(tracker.accept(0, 5));
        assert!(!tracker.accept(0, 5));
        assert!(!tracker.accept(0, 4));
        assert!(tracker.accept(0, 8));
        assert!(!tracker.accept(0, 7));
        assert!(tracker.accept(1, 0));
        assert_eq!(tracker.latest(0), Some(8));
        // 24-bit wrap-around: 0xffffff -> 0 is newer.
        assert!(tracker.accept(2, 0x00ff_ffff));
        assert!(tracker.accept(2, 0));
    }

    #[test]
    fn retransmit_queue_ack_nack_timeout_and_retry_cap() {
        let mut queue = RetransmitQueue::with_max_retries(100, 2);
        let packet = reliable_packet(7, &[0x86, 1, 2, 3]);
        queue.record(0, 1000, &[packet.clone()]);
        queue.record(1, 1000, &[InternalPacket::new(Reliability::Unreliable, vec![0])]);
        assert_eq!(queue.pending_len(), 1);
        assert!(queue.contains(0));
        assert!(!queue.contains(1));

        assert!(queue.collect_timed_out(1099).is_empty());
        let batches = queue.collect_timed_out(1100);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].attempts, 1);
        assert_eq!(batches[0].packets, vec![packet.clone()]);
        assert!(queue.is_empty());

        // ACK ranges retire entries.
        queue.record(2, 2000, &[packet.clone()]);
        queue.record(3, 2000, &[packet.clone()]);
        assert_eq!(
            queue.acknowledge_ranges(&RangeList::new(vec![SequenceRange::new(2, 3)])),
            2
        );
        assert!(queue.is_empty());

        // NACK triggers immediate resend.
        queue.record(4, 3000, &[packet.clone()]);
        let nacked = queue.handle_nack(&RangeList::single(4));
        assert_eq!(nacked.len(), 1);
        assert_eq!(nacked[0].attempts, 1);
        assert!(queue.is_empty());

        // Retry cap drops the packet after max_retries resends.
        queue.record_with_attempts(5, 4000, &[packet.clone()], 2);
        assert!(queue.collect_timed_out(5000).is_empty());
        assert!(queue.is_empty());
        queue.record(6, 4000, &[packet.clone()]);
        assert_eq!(queue.handle_nack(&RangeList::single(6)).len(), 1);
        queue.record_with_attempts(7, 4000, &[packet], 1);
        assert_eq!(queue.handle_nack(&RangeList::single(7)).len(), 1);
        queue.record_with_attempts(8, 4000, &[reliable_packet(9, &[1])], 2);
        assert!(queue.handle_nack(&RangeList::single(8)).is_empty());
        assert!(queue.is_empty());
    }

    #[test]
    fn multi_packet_datagram_aligns_non_byte_aligned_internal_packets() {
        let hex = "8421000060005c1500000d0000004a0200000008544a80858a0060005e1600000e0000004a0200000008544a80ba26206000541700000f0000004a0200000008544a80ae30";
        let wire: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(wire.len(), 69);

        let decoded = Datagram::decode(&wire).expect("decode seq=33 datagram");
        match &decoded {
            Datagram::Data {
                sequence_number,
                packets,
                ..
            } => {
                assert_eq!(*sequence_number, 33);
                assert_eq!(packets.len(), 3);
                let bit_lens: Vec<u16> = packets.iter().map(|p| p.payload_bit_length).collect();
                assert_eq!(bit_lens, vec![92, 94, 84]);
                let oidxs: Vec<Option<u32>> = packets.iter().map(|p| p.ordering_index).collect();
                assert_eq!(oidxs, vec![Some(13), Some(14), Some(15)]);
            }
            other => panic!("expected Datagram::Data, got {other:?}"),
        }
        assert_eq!(decoded.encode().unwrap(), wire);
    }
}
