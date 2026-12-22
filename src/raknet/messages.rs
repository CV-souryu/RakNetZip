//! Connected RakNet control messages carried as user payloads inside reliable
//! internal packets (connection handshake, connected ping/pong, disconnect).

use std::fmt;

use crate::bitstream::{BitError, BitReader, BitWriter, SystemAddress};
use crate::raknet::constants::{
    ID_CONNECTION_REQUEST, ID_CONNECTION_REQUEST_ACCEPTED, ID_CONNECTED_PING, ID_CONNECTED_PONG,
    ID_DISCONNECTION_NOTIFICATION, ID_NEW_INCOMING_CONNECTION, MAX_INTERNAL_ADDRESSES,
};

/// Errors returned while decoding connected control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessageError {
    TooShort { expected: usize, actual: usize },
    WrongLength { expected: usize, actual: usize },
    WrongPacketId { expected: u8, actual: u8 },
    Encoding(BitError),
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageError::TooShort { expected, actual } => {
                write!(f, "message too short: expected at least {expected}, got {actual}")
            }
            MessageError::WrongLength { expected, actual } => {
                write!(f, "unexpected message length: expected {expected}, got {actual}")
            }
            MessageError::WrongPacketId { expected, actual } => write!(
                f,
                "unexpected message id: expected 0x{expected:02x}, got 0x{actual:02x}"
            ),
            MessageError::Encoding(err) => write!(f, "message encoding error: {err}"),
        }
    }
}

impl std::error::Error for MessageError {}

impl From<BitError> for MessageError {
    fn from(value: BitError) -> Self {
        MessageError::Encoding(value)
    }
}

fn check_len(data: &[u8], expected: usize) -> Result<(), MessageError> {
    if data.len() < expected {
        return Err(MessageError::TooShort {
            expected,
            actual: data.len(),
        });
    }
    if data.len() != expected {
        return Err(MessageError::WrongLength {
            expected,
            actual: data.len(),
        });
    }
    Ok(())
}

fn check_id(data: &[u8], expected: u8) -> Result<(), MessageError> {
    if data.is_empty() {
        return Err(MessageError::TooShort {
            expected: 1,
            actual: 0,
        });
    }
    if data[0] != expected {
        return Err(MessageError::WrongPacketId {
            expected,
            actual: data[0],
        });
    }
    Ok(())
}

/// `ID_CONNECTED_PING (0x00)`: `id + pingTime(u64 BE)` (9 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectedPing {
    pub ping_time: u64,
}

impl ConnectedPing {
    pub const LEN: usize = 9;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(ID_CONNECTED_PING);
        out.extend_from_slice(&self.ping_time.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, MessageError> {
        check_len(data, Self::LEN)?;
        check_id(data, ID_CONNECTED_PING)?;
        let mut time = [0u8; 8];
        time.copy_from_slice(&data[1..9]);
        Ok(Self {
            ping_time: u64::from_be_bytes(time),
        })
    }
}

/// `ID_CONNECTED_PONG (0x03)`: `id + sendPingTime + sendPongTime` (17 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectedPong {
    pub send_ping_time: u64,
    pub send_pong_time: u64,
}

impl ConnectedPong {
    pub const LEN: usize = 17;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.push(ID_CONNECTED_PONG);
        out.extend_from_slice(&self.send_ping_time.to_be_bytes());
        out.extend_from_slice(&self.send_pong_time.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, MessageError> {
        check_len(data, Self::LEN)?;
        check_id(data, ID_CONNECTED_PONG)?;
        let mut ping = [0u8; 8];
        ping.copy_from_slice(&data[1..9]);
        let mut pong = [0u8; 8];
        pong.copy_from_slice(&data[9..17]);
        Ok(Self {
            send_ping_time: u64::from_be_bytes(ping),
            send_pong_time: u64::from_be_bytes(pong),
        })
    }
}

/// `ID_CONNECTION_REQUEST (0x09)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequest {
    pub client_guid: u64,
    pub send_ping_time: u64,
    pub use_security: bool,
    pub password: Vec<u8>,
}

impl ConnectionRequest {
    pub const MIN_LEN: usize = 18;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::MIN_LEN + self.password.len());
        out.push(ID_CONNECTION_REQUEST);
        out.extend_from_slice(&self.client_guid.to_be_bytes());
        out.extend_from_slice(&self.send_ping_time.to_be_bytes());
        out.push(u8::from(self.use_security));
        out.extend_from_slice(&self.password);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, MessageError> {
        if data.len() < Self::MIN_LEN {
            return Err(MessageError::TooShort {
                expected: Self::MIN_LEN,
                actual: data.len(),
            });
        }
        check_id(data, ID_CONNECTION_REQUEST)?;
        let mut guid = [0u8; 8];
        guid.copy_from_slice(&data[1..9]);
        let mut ping = [0u8; 8];
        ping.copy_from_slice(&data[9..17]);
        Ok(Self {
            client_guid: u64::from_be_bytes(guid),
            send_ping_time: u64::from_be_bytes(ping),
            use_security: data[17] != 0,
            password: data[18..].to_vec(),
        })
    }
}

/// `ID_CONNECTION_REQUEST_ACCEPTED (0x10)`: exactly 96 bytes for IPv4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequestAccepted {
    pub external_address: SystemAddress,
    pub system_index: u16,
    pub internal_addresses: [SystemAddress; MAX_INTERNAL_ADDRESSES],
    pub send_ping_time: u64,
    pub send_pong_time: u64,
}

impl ConnectionRequestAccepted {
    pub const IPV4_LEN: usize = 96;

    pub fn encode(&self) -> Vec<u8> {
        let mut writer = BitWriter::with_capacity_bytes(Self::IPV4_LEN);
        writer.write_u8(ID_CONNECTION_REQUEST_ACCEPTED).unwrap();
        writer
            .write_system_address(self.external_address)
            .unwrap();
        writer.write_u16_be(self.system_index).unwrap();
        for address in &self.internal_addresses {
            writer.write_system_address(*address).unwrap();
        }
        writer.write_u64_be(self.send_ping_time).unwrap();
        writer.write_u64_be(self.send_pong_time).unwrap();
        writer.into_bytes()
    }

    pub fn decode(data: &[u8]) -> Result<Self, MessageError> {
        if data.len() < Self::IPV4_LEN {
            return Err(MessageError::TooShort {
                expected: Self::IPV4_LEN,
                actual: data.len(),
            });
        }
        let mut reader = BitReader::new(data);
        let id = reader.read_u8()?;
        if id != ID_CONNECTION_REQUEST_ACCEPTED {
            return Err(MessageError::WrongPacketId {
                expected: ID_CONNECTION_REQUEST_ACCEPTED,
                actual: id,
            });
        }
        let external_address = reader.read_system_address()?;
        let system_index = reader.read_u16_be()?;
        let mut internal_addresses = [SystemAddress::unspecified_v4(); MAX_INTERNAL_ADDRESSES];
        for address in &mut internal_addresses {
            *address = reader.read_system_address()?;
        }
        let send_ping_time = reader.read_u64_be()?;
        let send_pong_time = reader.read_u64_be()?;
        if reader.remaining_bits() != 0 {
            return Err(MessageError::WrongLength {
                expected: reader.bit_offset() / 8,
                actual: data.len(),
            });
        }
        Ok(Self {
            external_address,
            system_index,
            internal_addresses,
            send_ping_time,
            send_pong_time,
        })
    }
}

/// `ID_NEW_INCOMING_CONNECTION (0x13)`: exactly 94 bytes for IPv4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIncomingConnection {
    pub system_address: SystemAddress,
    pub internal_addresses: [SystemAddress; MAX_INTERNAL_ADDRESSES],
    pub send_pong_time: u64,
    pub send_time: u64,
}

impl NewIncomingConnection {
    pub const IPV4_LEN: usize = 94;

    pub fn encode(&self) -> Vec<u8> {
        let mut writer = BitWriter::with_capacity_bytes(Self::IPV4_LEN);
        writer.write_u8(ID_NEW_INCOMING_CONNECTION).unwrap();
        writer.write_system_address(self.system_address).unwrap();
        for address in &self.internal_addresses {
            writer.write_system_address(*address).unwrap();
        }
        writer.write_u64_be(self.send_pong_time).unwrap();
        writer.write_u64_be(self.send_time).unwrap();
        writer.into_bytes()
    }

    pub fn decode(data: &[u8]) -> Result<Self, MessageError> {
        if data.len() < Self::IPV4_LEN {
            return Err(MessageError::TooShort {
                expected: Self::IPV4_LEN,
                actual: data.len(),
            });
        }
        let mut reader = BitReader::new(data);
        let id = reader.read_u8()?;
        if id != ID_NEW_INCOMING_CONNECTION {
            return Err(MessageError::WrongPacketId {
                expected: ID_NEW_INCOMING_CONNECTION,
                actual: id,
            });
        }
        let system_address = reader.read_system_address()?;
        let mut internal_addresses = [SystemAddress::unspecified_v4(); MAX_INTERNAL_ADDRESSES];
        for address in &mut internal_addresses {
            *address = reader.read_system_address()?;
        }
        let send_pong_time = reader.read_u64_be()?;
        let send_time = reader.read_u64_be()?;
        if reader.remaining_bits() != 0 {
            return Err(MessageError::WrongLength {
                expected: reader.bit_offset() / 8,
                actual: data.len(),
            });
        }
        Ok(Self {
            system_address,
            internal_addresses,
            send_pong_time,
            send_time,
        })
    }
}

/// `ID_DISCONNECTION_NOTIFICATION (0x15)`: single-byte message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DisconnectionNotification;

impl DisconnectionNotification {
    pub const LEN: usize = 1;

    pub fn encode(&self) -> Vec<u8> {
        vec![ID_DISCONNECTION_NOTIFICATION]
    }

    pub fn decode(data: &[u8]) -> Result<Self, MessageError> {
        check_len(data, Self::LEN)?;
        check_id(data, ID_DISCONNECTION_NOTIFICATION)?;
        Ok(Self)
    }
}

/// Convenience helper for building an all-zero IPv4 internal-address list.
pub fn empty_internal_addresses() -> [SystemAddress; MAX_INTERNAL_ADDRESSES] {
    [SystemAddress::unspecified_v4(); MAX_INTERNAL_ADDRESSES]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn connected_ping_pong_and_disconnect() {
        let ping = ConnectedPing { ping_time: 8117 };
        assert_eq!(hex(&ping.encode()), "000000000000001fb5");
        assert_eq!(ConnectedPing::decode(&ping.encode()).unwrap(), ping);

        let pong = ConnectedPong {
            send_ping_time: 8117,
            send_pong_time: 8123,
        };
        assert_eq!(pong.encode().len(), 17);
        assert_eq!(ConnectedPong::decode(&pong.encode()).unwrap(), pong);

        let disconnect = DisconnectionNotification;
        assert_eq!(disconnect.encode(), vec![0x15]);
        assert_eq!(
            DisconnectionNotification::decode(&[0x15]).unwrap(),
            disconnect
        );
        assert!(DisconnectionNotification::decode(&[0x15, 0]).is_err());
    }

    #[test]
    fn connection_request_wire() {
        let request = ConnectionRequest {
            client_guid: 0x1122_3344_5566_7788,
            send_ping_time: 0x0000_01a2_92b1_74d4,
            use_security: false,
            password: Vec::new(),
        };
        let wire = request.encode();
        assert_eq!(wire.len(), 18);
        assert_eq!(
            hex(&wire),
            "091122334455667788000001a292b174d400"
        );
        assert_eq!(ConnectionRequest::decode(&wire).unwrap(), request);
        let with_password = ConnectionRequest {
            password: b"secret".to_vec(),
            ..request.clone()
        };
        assert_eq!(
            ConnectionRequest::decode(&with_password.encode()).unwrap(),
            with_password
        );
        assert!(ConnectionRequest::decode(&wire[..17]).is_err());
    }

    #[test]
    fn accepted_and_new_incoming_exact_golden_payloads() {
        let accepted_hex = "100480fffffee29f0000043f57fafd2af604ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff0000000001a292b174d40000000000001fa8";
        let accepted_wire: Vec<u8> = (0..accepted_hex.len() / 2)
            .map(|i| u8::from_str_radix(&accepted_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let accepted = ConnectionRequestAccepted::decode(&accepted_wire).unwrap();
        assert_eq!(
            accepted.external_address,
            SystemAddress::ipv4(Ipv4Addr::new(127, 0, 0, 1), 58015)
        );
        assert_eq!(accepted.system_index, 0);
        assert_eq!(
            accepted.internal_addresses[0],
            SystemAddress::ipv4(Ipv4Addr::new(192, 168, 5, 2), 10998)
        );
        assert!(accepted.internal_addresses[1..]
            .iter()
            .all(|&address| address == SystemAddress::unspecified_v4()));
        assert_eq!(accepted.send_ping_time, 0x0000_01a2_92b1_74d4);
        assert_eq!(accepted.send_pong_time, 8104);
        assert_eq!(hex(&accepted.encode()), accepted_hex);

        let incoming_hex = "130480fffffe2af604ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff000004ffffffff00000000000000001fa8000001a292b174e0";
        let incoming_wire: Vec<u8> = (0..incoming_hex.len() / 2)
            .map(|i| u8::from_str_radix(&incoming_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let incoming = NewIncomingConnection::decode(&incoming_wire).unwrap();
        assert_eq!(
            incoming.system_address,
            SystemAddress::ipv4(Ipv4Addr::new(127, 0, 0, 1), 10998)
        );
        assert!(incoming
            .internal_addresses
            .iter()
            .all(|&address| address == SystemAddress::unspecified_v4()));
        assert_eq!(incoming.send_pong_time, 8104);
        assert_eq!(incoming.send_time, 0x0000_01a2_92b1_74e0);
        assert_eq!(hex(&incoming.encode()), incoming_hex);
    }

    #[test]
    fn malformed_messages_rejected() {
        assert!(ConnectionRequestAccepted::decode(&[0u8; 95]).is_err());
        assert!(NewIncomingConnection::decode(&[0u8; 93]).is_err());
        let mut accepted = vec![0u8; 96];
        accepted[0] = ID_CONNECTION_REQUEST_ACCEPTED;
        let mut too_long = accepted.clone();
        too_long.push(0);
        assert!(matches!(
            ConnectionRequestAccepted::decode(&too_long),
            Err(MessageError::WrongLength { .. })
        ));
    }
}
