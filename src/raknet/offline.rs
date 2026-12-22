//! RakNet offline (unconnected) packets used for server discovery and the
//! pre-connection MTU/handshake probe exchange.

use std::fmt;

use crate::bitstream::{BitError, BitReader, BitWriter, SystemAddress};
use crate::raknet::constants::{
    ID_ALREADY_CONNECTED, ID_INCOMPATIBLE_PROTOCOL_VERSION, ID_NO_FREE_INCOMING_CONNECTIONS,
    ID_OPEN_CONNECTION_REPLY_1, ID_OPEN_CONNECTION_REPLY_2, ID_OPEN_CONNECTION_REQUEST_1,
    ID_OPEN_CONNECTION_REQUEST_2, ID_UNCONNECTED_PING, ID_UNCONNECTED_PING_OPEN_CONNECTIONS,
    ID_UNCONNECTED_PONG, IPV4_UDP_HEADER_SIZE, MAXIMUM_MTU_SIZE, OFFLINE_MESSAGE_DATA_ID,
    RAKNET_PROTOCOL_VERSION,
};

/// Errors returned when decoding an offline RakNet packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineError {
    TooShort { expected: usize, actual: usize },
    WrongLength { expected: usize, actual: usize },
    WrongPacketId { expected: u8, actual: u8 },
    BadMagic,
    PacketTooLarge(usize),
    Encoding(BitError),
}

impl fmt::Display for OfflineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OfflineError::TooShort { expected, actual } => {
                write!(f, "packet too short: expected at least {expected}, got {actual}")
            }
            OfflineError::WrongLength { expected, actual } => {
                write!(f, "unexpected packet length: expected {expected}, got {actual}")
            }
            OfflineError::WrongPacketId { expected, actual } => write!(
                f,
                "unexpected packet id: expected 0x{expected:02x}, got 0x{actual:02x}"
            ),
            OfflineError::BadMagic => f.write_str("offline message magic mismatch"),
            OfflineError::PacketTooLarge(len) => {
                write!(f, "offline packet length {len} exceeds u16")
            }
            OfflineError::Encoding(err) => write!(f, "offline packet encoding error: {err}"),
        }
    }
}

impl std::error::Error for OfflineError {}

impl From<BitError> for OfflineError {
    fn from(value: BitError) -> Self {
        OfflineError::Encoding(value)
    }
}

fn check_exact_len(data: &[u8], expected: usize) -> Result<(), OfflineError> {
    if data.len() < expected {
        return Err(OfflineError::TooShort {
            expected,
            actual: data.len(),
        });
    }
    if data.len() != expected {
        return Err(OfflineError::WrongLength {
            expected,
            actual: data.len(),
        });
    }
    Ok(())
}

fn check_id(data: &[u8], expected: u8) -> Result<(), OfflineError> {
    if data.is_empty() {
        return Err(OfflineError::TooShort {
            expected: 1,
            actual: 0,
        });
    }
    if data[0] != expected {
        return Err(OfflineError::WrongPacketId {
            expected,
            actual: data[0],
        });
    }
    Ok(())
}

fn check_magic(data: &[u8]) -> Result<(), OfflineError> {
    if data.len() < 16 || data[..16] != OFFLINE_MESSAGE_DATA_ID {
        return Err(OfflineError::BadMagic);
    }
    Ok(())
}

fn encode_ping_with_id(id: u8, ping_time: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(25);
    out.push(id);
    out.extend_from_slice(&ping_time.to_be_bytes());
    out.extend_from_slice(&OFFLINE_MESSAGE_DATA_ID);
    out
}

fn decode_ping_with_id(data: &[u8], expected_id: u8) -> Result<u64, OfflineError> {
    check_exact_len(data, 25)?;
    check_id(data, expected_id)?;
    check_magic(&data[9..25])?;
    let mut ping_time = [0u8; 8];
    ping_time.copy_from_slice(&data[1..9]);
    Ok(u64::from_be_bytes(ping_time))
}

fn decode_ping_flexible_with_id(
    data: &[u8],
    expected_id: u8,
) -> Result<(u64, Vec<u8>), OfflineError> {
    if data.len() < 25 {
        return Err(OfflineError::TooShort {
            expected: 25,
            actual: data.len(),
        });
    }
    check_id(data, expected_id)?;
    check_magic(&data[9..25])?;
    let mut ping_time = [0u8; 8];
    ping_time.copy_from_slice(&data[1..9]);
    Ok((u64::from_be_bytes(ping_time), data[25..].to_vec()))
}

/// `ID_UNCONNECTED_PING (0x01)` / `ID_UNCONNECTED_PING_OPEN_CONNECTIONS (0x02)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnconnectedPing {
    /// Raw 8-byte ping time interpreted as big-endian. The server echoes the
    /// field verbatim.
    pub ping_time: u64,
}

impl UnconnectedPing {
    pub const LEN: usize = 25;

    pub fn encode(&self) -> Vec<u8> {
        encode_ping_with_id(ID_UNCONNECTED_PING, self.ping_time)
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        Ok(Self {
            ping_time: decode_ping_with_id(data, ID_UNCONNECTED_PING)?,
        })
    }

    pub fn decode_flexible(data: &[u8]) -> Result<(Self, Vec<u8>), OfflineError> {
        let (ping_time, trailing) = decode_ping_flexible_with_id(data, ID_UNCONNECTED_PING)?;
        Ok((Self { ping_time }, trailing))
    }
}

/// `ID_UNCONNECTED_PING_OPEN_CONNECTIONS (0x02)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnconnectedPingOpenConnections {
    pub ping_time: u64,
}

impl UnconnectedPingOpenConnections {
    pub const LEN: usize = 25;

    pub fn encode(&self) -> Vec<u8> {
        encode_ping_with_id(ID_UNCONNECTED_PING_OPEN_CONNECTIONS, self.ping_time)
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        Ok(Self {
            ping_time: decode_ping_with_id(data, ID_UNCONNECTED_PING_OPEN_CONNECTIONS)?,
        })
    }

    pub fn decode_flexible(data: &[u8]) -> Result<(Self, Vec<u8>), OfflineError> {
        let (ping_time, trailing) =
            decode_ping_flexible_with_id(data, ID_UNCONNECTED_PING_OPEN_CONNECTIONS)?;
        Ok((Self { ping_time }, trailing))
    }
}

/// `ID_UNCONNECTED_PONG (0x1c)`: exactly 33 bytes.
///
/// Layout: `id(1) | pingTime[8 BE echo] | serverGuid[8 BE] | magic[16]`.
/// Optional application-specific LAN advertisement payload may follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnconnectedPong {
    pub ping_time: u64,
    pub server_guid: u64,
}

impl UnconnectedPong {
    pub const LEN: usize = 33;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(ID_UNCONNECTED_PONG);
        out.extend_from_slice(&self.ping_time.to_be_bytes());
        out.extend_from_slice(&self.server_guid.to_be_bytes());
        out.extend_from_slice(&OFFLINE_MESSAGE_DATA_ID);
        debug_assert_eq!(out.len(), Self::LEN);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        check_exact_len(data, Self::LEN)?;
        check_id(data, ID_UNCONNECTED_PONG)?;
        check_magic(&data[17..33])?;
        let mut ping_time = [0u8; 8];
        ping_time.copy_from_slice(&data[1..9]);
        let mut server_guid = [0u8; 8];
        server_guid.copy_from_slice(&data[9..17]);
        Ok(Self {
            ping_time: u64::from_be_bytes(ping_time),
            server_guid: u64::from_be_bytes(server_guid),
        })
    }

    pub fn encode_with_payload(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = self.encode();
        out.extend_from_slice(payload);
        out
    }

    pub fn decode_with_payload(data: &[u8]) -> Result<(Self, Vec<u8>), OfflineError> {
        if data.len() < Self::LEN {
            return Err(OfflineError::TooShort {
                expected: Self::LEN,
                actual: data.len(),
            });
        }
        check_id(data, ID_UNCONNECTED_PONG)?;
        check_magic(&data[17..33])?;
        let mut ping_time = [0u8; 8];
        ping_time.copy_from_slice(&data[1..9]);
        let mut server_guid = [0u8; 8];
        server_guid.copy_from_slice(&data[9..17]);
        Ok((
            Self {
                ping_time: u64::from_be_bytes(ping_time),
                server_guid: u64::from_be_bytes(server_guid),
            },
            data[Self::LEN..].to_vec(),
        ))
    }
}

/// Computes the negotiated MTU from an `OpenConnectionRequest1` wire length.
///
/// Official behaviour: `min(udp_payload_len + 28, MAXIMUM_MTU_SIZE)`.
/// For the captured probes this yields `576 -> 604`, `1200 -> 1200`,
/// `1492 -> 1200`.
pub fn negotiated_mtu(udp_payload_len: usize) -> u16 {
    udp_payload_len
        .saturating_add(IPV4_UDP_HEADER_SIZE)
        .min(usize::from(MAXIMUM_MTU_SIZE)) as u16
}

/// Same as [`negotiated_mtu`], additionally capped by a server MTU setting.
pub fn negotiated_mtu_with_cap(udp_payload_len: usize, server_mtu: u16) -> u16 {
    negotiated_mtu(udp_payload_len).min(server_mtu).min(MAXIMUM_MTU_SIZE)
}

/// `ID_OPEN_CONNECTION_REQUEST_1 (0x05)`.
///
/// Wire layout: `id(1) | magic[16] | protocolVersion(1) | zero padding...`.
/// `mtu` is the total UDP payload length (18-byte header plus padding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenConnectionRequest1 {
    pub protocol_version: u8,
    pub mtu: u16,
}

impl OpenConnectionRequest1 {
    pub const HEADER_LEN: usize = 18;

    pub const fn new(protocol_version: u8, mtu: u16) -> Self {
        Self {
            protocol_version,
            mtu,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let len = usize::from(self.mtu).max(Self::HEADER_LEN);
        let mut out = vec![0u8; len];
        out[0] = ID_OPEN_CONNECTION_REQUEST_1;
        out[1..17].copy_from_slice(&OFFLINE_MESSAGE_DATA_ID);
        out[17] = self.protocol_version;
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        if data.len() < Self::HEADER_LEN {
            return Err(OfflineError::TooShort {
                expected: Self::HEADER_LEN,
                actual: data.len(),
            });
        }
        if data.len() > usize::from(u16::MAX) {
            return Err(OfflineError::PacketTooLarge(data.len()));
        }
        check_id(data, ID_OPEN_CONNECTION_REQUEST_1)?;
        check_magic(&data[1..17])?;
        Ok(Self {
            protocol_version: data[17],
            mtu: data.len() as u16,
        })
    }
}

/// `ID_OPEN_CONNECTION_REPLY_1 (0x06)`: exactly 28 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenConnectionReply1 {
    pub server_guid: u64,
    pub has_security: bool,
    pub mtu: u16,
}

impl OpenConnectionReply1 {
    pub const LEN: usize = 28;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(ID_OPEN_CONNECTION_REPLY_1);
        out.extend_from_slice(&OFFLINE_MESSAGE_DATA_ID);
        out.extend_from_slice(&self.server_guid.to_be_bytes());
        out.push(u8::from(self.has_security));
        out.extend_from_slice(&self.mtu.to_be_bytes());
        debug_assert_eq!(out.len(), Self::LEN);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        check_exact_len(data, Self::LEN)?;
        check_id(data, ID_OPEN_CONNECTION_REPLY_1)?;
        check_magic(&data[1..17])?;
        let mut guid = [0u8; 8];
        guid.copy_from_slice(&data[17..25]);
        Ok(Self {
            server_guid: u64::from_be_bytes(guid),
            has_security: data[25] != 0,
            mtu: u16::from_be_bytes([data[26], data[27]]),
        })
    }
}

/// `ID_OPEN_CONNECTION_REQUEST_2 (0x07)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenConnectionRequest2 {
    pub server_address: SystemAddress,
    pub mtu: u16,
    pub client_guid: u64,
}

impl OpenConnectionRequest2 {
    pub fn encode(&self) -> Result<Vec<u8>, OfflineError> {
        let mut writer = BitWriter::with_capacity_bytes(34);
        writer.write_u8(ID_OPEN_CONNECTION_REQUEST_2)?;
        writer.write_bytes(&OFFLINE_MESSAGE_DATA_ID);
        writer.write_system_address(self.server_address)?;
        writer.write_u16_be(self.mtu)?;
        writer.write_u64_be(self.client_guid)?;
        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        let mut reader = BitReader::new(data);
        if reader.read_u8().map_err(|_| OfflineError::TooShort {
            expected: 17,
            actual: data.len(),
        })? != ID_OPEN_CONNECTION_REQUEST_2
        {
            return Err(OfflineError::WrongPacketId {
                expected: ID_OPEN_CONNECTION_REQUEST_2,
                actual: data.first().copied().unwrap_or(0),
            });
        }
        let magic = reader.read_bytes(16)?;
        if magic != OFFLINE_MESSAGE_DATA_ID {
            return Err(OfflineError::BadMagic);
        }
        let server_address = reader.read_system_address()?;
        let mtu = reader.read_u16_be()?;
        let client_guid = reader.read_u64_be()?;
        if reader.remaining_bits() != 0 {
            return Err(OfflineError::WrongLength {
                expected: reader.bit_offset() / 8,
                actual: data.len(),
            });
        }
        Ok(Self {
            server_address,
            mtu,
            client_guid,
        })
    }
}

/// `ID_OPEN_CONNECTION_REPLY_2 (0x08)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenConnectionReply2 {
    pub server_guid: u64,
    pub client_address: SystemAddress,
    pub mtu: u16,
    pub requires_security_of_this_client: bool,
}

impl OpenConnectionReply2 {
    pub fn encode(&self) -> Result<Vec<u8>, OfflineError> {
        let mut writer = BitWriter::with_capacity_bytes(35);
        writer.write_u8(ID_OPEN_CONNECTION_REPLY_2)?;
        writer.write_bytes(&OFFLINE_MESSAGE_DATA_ID);
        writer.write_u64_be(self.server_guid)?;
        writer.write_system_address(self.client_address)?;
        writer.write_u16_be(self.mtu)?;
        writer.write_bit(self.requires_security_of_this_client);
        writer.align_to_byte();
        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        let mut reader = BitReader::new(data);
        let id = reader.read_u8().map_err(|_| OfflineError::TooShort {
            expected: 25,
            actual: data.len(),
        })?;
        if id != ID_OPEN_CONNECTION_REPLY_2 {
            return Err(OfflineError::WrongPacketId {
                expected: ID_OPEN_CONNECTION_REPLY_2,
                actual: id,
            });
        }
        let magic = reader.read_bytes(16)?;
        if magic != OFFLINE_MESSAGE_DATA_ID {
            return Err(OfflineError::BadMagic);
        }
        let server_guid = reader.read_u64_be()?;
        let client_address = reader.read_system_address()?;
        let mtu = reader.read_u16_be()?;
        let requires_security_of_this_client = reader.read_bit()?;
        reader.align_to_byte();
        if reader.remaining_bits() != 0 {
            return Err(OfflineError::WrongLength {
                expected: reader.bit_offset() / 8,
                actual: data.len(),
            });
        }
        Ok(Self {
            server_guid,
            client_address,
            mtu,
            requires_security_of_this_client,
        })
    }
}

/// `ID_INCOMPATIBLE_PROTOCOL_VERSION (0x19)`: exactly 26 bytes.
///
/// Layout: `id(1) | serverProtocolVersion(1) | magic[16] | serverGuid[8]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncompatibleProtocolVersion {
    pub server_protocol_version: u8,
    pub server_guid: u64,
}

impl IncompatibleProtocolVersion {
    pub const LEN: usize = 26;

    pub fn new(server_guid: u64) -> Self {
        Self {
            server_protocol_version: RAKNET_PROTOCOL_VERSION,
            server_guid,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(ID_INCOMPATIBLE_PROTOCOL_VERSION);
        out.push(self.server_protocol_version);
        out.extend_from_slice(&OFFLINE_MESSAGE_DATA_ID);
        out.extend_from_slice(&self.server_guid.to_be_bytes());
        debug_assert_eq!(out.len(), Self::LEN);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        check_exact_len(data, Self::LEN)?;
        check_id(data, ID_INCOMPATIBLE_PROTOCOL_VERSION)?;
        check_magic(&data[2..18])?;
        let mut guid = [0u8; 8];
        guid.copy_from_slice(&data[18..26]);
        Ok(Self {
            server_protocol_version: data[1],
            server_guid: u64::from_be_bytes(guid),
        })
    }
}

fn encode_id_magic_guid(id: u8, server_guid: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(25);
    out.push(id);
    out.extend_from_slice(&OFFLINE_MESSAGE_DATA_ID);
    out.extend_from_slice(&server_guid.to_be_bytes());
    out
}

fn decode_id_magic_guid(
    data: &[u8],
    expected_id: u8,
) -> Result<u64, OfflineError> {
    check_exact_len(data, 25)?;
    check_id(data, expected_id)?;
    check_magic(&data[1..17])?;
    let mut guid = [0u8; 8];
    guid.copy_from_slice(&data[17..25]);
    Ok(u64::from_be_bytes(guid))
}

/// `ID_NO_FREE_INCOMING_CONNECTIONS (0x14)`: offline message with guid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoFreeIncomingConnections {
    pub server_guid: u64,
}

impl NoFreeIncomingConnections {
    pub const LEN: usize = 25;

    pub fn encode(&self) -> Vec<u8> {
        encode_id_magic_guid(ID_NO_FREE_INCOMING_CONNECTIONS, self.server_guid)
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        Ok(Self {
            server_guid: decode_id_magic_guid(data, ID_NO_FREE_INCOMING_CONNECTIONS)?,
        })
    }
}

/// `ID_ALREADY_CONNECTED (0x12)`: offline message with guid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyConnected {
    pub server_guid: u64,
}

impl AlreadyConnected {
    pub const LEN: usize = 25;

    pub fn encode(&self) -> Vec<u8> {
        encode_id_magic_guid(ID_ALREADY_CONNECTED, self.server_guid)
    }

    pub fn decode(data: &[u8]) -> Result<Self, OfflineError> {
        Ok(Self {
            server_guid: decode_id_magic_guid(data, ID_ALREADY_CONNECTED)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn unconnected_ping_pong_exact_wire() {
        let ping = UnconnectedPing {
            ping_time: 0x0000_01a2_92b1_74cb,
        };
        let encoded = ping.encode();
        assert_eq!(encoded.len(), 25);
        assert_eq!(
            hex(&encoded),
            "01000001a292b174cb00ffff00fefefefefdfdfdfd12345678"
        );
        assert_eq!(UnconnectedPing::decode(&encoded).unwrap(), ping);

        let open = UnconnectedPingOpenConnections {
            ping_time: 0x0000_01a2_92b1_74cd,
        };
        assert_eq!(
            hex(&open.encode()),
            "02000001a292b174cd00ffff00fefefefefdfdfdfd12345678"
        );
        assert_eq!(
            UnconnectedPingOpenConnections::decode(&open.encode()).unwrap(),
            open
        );

        let pong = UnconnectedPong {
            ping_time: ping.ping_time,
            server_guid: 0x7316_59f4_04b4_aecb,
        };
        let pong_wire = pong.encode();
        assert_eq!(pong_wire.len(), 33);
        assert_eq!(
            hex(&pong_wire),
            "1c000001a292b174cb731659f404b4aecb00ffff00fefefefefdfdfdfd12345678"
        );
        assert_eq!(UnconnectedPong::decode(&pong_wire).unwrap(), pong);
        assert!(UnconnectedPong::decode(&pong_wire[..32]).is_err());
        assert!(UnconnectedPong::decode(&[&pong_wire[..], &[0]].concat()).is_err());
    }

    #[test]
    fn open_connection_request_1_and_mtu_rule() {
        for (len, expected) in [(576usize, 604u16), (1200, 1200), (1492, 1200)] {
            let request = OpenConnectionRequest1::new(RAKNET_PROTOCOL_VERSION, len as u16);
            let wire = request.encode();
            assert_eq!(wire.len(), len);
            assert!(wire[18..].iter().all(|&b| b == 0));
            let decoded = OpenConnectionRequest1::decode(&wire).unwrap();
            assert_eq!(decoded, request);
            assert_eq!(negotiated_mtu(wire.len()), expected);
        }
        assert_eq!(OpenConnectionRequest1::decode(&[5u8; 17]).unwrap_err(), OfflineError::TooShort { expected: 18, actual: 17 });
        let mut bad = OpenConnectionRequest1::new(4, 576).encode();
        bad[0] = 0x06;
        assert!(matches!(OpenConnectionRequest1::decode(&bad), Err(OfflineError::WrongPacketId { .. })));
        let mut bad_magic = OpenConnectionRequest1::new(6, 576).encode();
        bad_magic[1] ^= 1;
        assert_eq!(OpenConnectionRequest1::decode(&bad_magic).unwrap_err(), OfflineError::BadMagic);
    }

    #[test]
    fn open_connection_reply_1_exact_wire() {
        let reply = OpenConnectionReply1 {
            server_guid: 0x7316_59f4_04b4_aecb,
            has_security: false,
            mtu: 1200,
        };
        let wire = reply.encode();
        assert_eq!(wire.len(), 28);
        assert_eq!(
            hex(&wire),
            "0600ffff00fefefefefdfdfdfd12345678731659f404b4aecb0004b0"
        );
        assert_eq!(OpenConnectionReply1::decode(&wire).unwrap(), reply);
        assert_eq!(OpenConnectionReply1::decode(&reply.encode()).unwrap().mtu, 1200);
    }

    #[test]
    fn open_connection_request_2_and_reply_2_exact_wire() {
        let req = OpenConnectionRequest2 {
            server_address: SystemAddress::ipv4(Ipv4Addr::new(127, 0, 0, 1), 10998),
            mtu: 1200,
            client_guid: 0x1122_3344_5566_7788,
        };
        let wire = req.encode().unwrap();
        assert_eq!(wire.len(), 34);
        assert_eq!(
            hex(&wire),
            "0700ffff00fefefefefdfdfdfd123456780480fffffe2af604b01122334455667788"
        );
        assert_eq!(OpenConnectionRequest2::decode(&wire).unwrap(), req);

        let reply = OpenConnectionReply2 {
            server_guid: 0x7316_59f4_04b4_aecb,
            client_address: SystemAddress::ipv4(Ipv4Addr::new(127, 0, 0, 1), 58015),
            mtu: 1200,
            requires_security_of_this_client: false,
        };
        let wire = reply.encode().unwrap();
        assert_eq!(wire.len(), 35);
        assert_eq!(
            hex(&wire),
            "0800ffff00fefefefefdfdfdfd12345678731659f404b4aecb0480fffffee29f04b000"
        );
        assert_eq!(OpenConnectionReply2::decode(&wire).unwrap(), reply);

        let secure = OpenConnectionReply2 {
            requires_security_of_this_client: true,
            ..reply
        };
        let secure_wire = secure.encode().unwrap();
        assert_eq!(*secure_wire.last().unwrap(), 0x80);
        assert_eq!(OpenConnectionReply2::decode(&secure_wire).unwrap(), secure);
    }

    #[test]
    fn incompatible_protocol_version_exact_wire() {
        let packet = IncompatibleProtocolVersion::new(0x7316_59f4_04b4_aecb);
        let wire = packet.encode();
        assert_eq!(wire.len(), 26);
        assert_eq!(
            hex(&wire),
            "190600ffff00fefefefefdfdfdfd12345678731659f404b4aecb"
        );
        assert_eq!(IncompatibleProtocolVersion::decode(&wire).unwrap(), packet);
        assert_eq!(packet.server_protocol_version, RAKNET_PROTOCOL_VERSION);
    }

    #[test]
    fn no_free_connections_and_already_connected() {
        let no_free = NoFreeIncomingConnections {
            server_guid: 0x0102_0304_0506_0708,
        };
        let wire = no_free.encode();
        assert_eq!(wire.len(), 25);
        assert_eq!(wire[0], ID_NO_FREE_INCOMING_CONNECTIONS);
        assert_eq!(NoFreeIncomingConnections::decode(&wire).unwrap(), no_free);

        let already = AlreadyConnected {
            server_guid: 0x0102_0304_0506_0708,
        };
        let wire = already.encode();
        assert_eq!(wire.len(), 25);
        assert_eq!(wire[0], ID_ALREADY_CONNECTED);
        assert_eq!(AlreadyConnected::decode(&wire).unwrap(), already);
    }

    #[test]
    fn malformed_inputs_fail_cleanly() {
        assert!(matches!(UnconnectedPing::decode(&[]), Err(OfflineError::TooShort { .. })));
        let mut ping = UnconnectedPing { ping_time: 1 }.encode();
        ping[0] = 0x02;
        assert!(matches!(
            UnconnectedPing::decode(&ping),
            Err(OfflineError::WrongPacketId { .. })
        ));
        let mut ping = UnconnectedPing { ping_time: 1 }.encode();
        ping[9] = 9;
        assert_eq!(UnconnectedPing::decode(&ping).unwrap_err(), OfflineError::BadMagic);
        assert!(OpenConnectionReply1::decode(&[0u8; 10]).is_err());
        assert!(OpenConnectionReply2::decode(&[0u8; 10]).is_err());
        assert!(IncompatibleProtocolVersion::decode(&[0u8; 10]).is_err());
    }
}
