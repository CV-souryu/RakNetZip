//! Standard RakNet 4.x protocol constants and message identifiers.

#![allow(non_upper_case_globals)]

/// Standard RakNet 4.x protocol version (`RAKNET_PROTOCOL_VERSION`).
pub const RAKNET_PROTOCOL_VERSION: u8 = 6;

/// Default maximum MTU (`MAXIMUM_MTU_SIZE`).
pub const MAXIMUM_MTU_SIZE: u16 = 1200;

/// Minimum safe IPv4 UDP datagram size used by classic RakNet probes.
pub const MINIMUM_MTU_SIZE: u16 = 576;

/// IPv4 + UDP header overhead used when converting a UDP payload to MTU.
pub const IPV4_UDP_HEADER_SIZE: usize = 28;

/// Offline message data ID / RakNet magic (16 bytes).
pub const OFFLINE_MESSAGE_DATA_ID: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
    0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

/// Number of internal system addresses carried by connection handshakes.
pub const MAX_INTERNAL_ADDRESSES: usize = 10;

/// `ID_USER_PACKET_ENUM`: first application-defined user message ID.
pub const ID_USER_PACKET_ENUM: u8 = 134;

/// `0` / `0x00`
pub const ID_CONNECTED_PING: u8 = 0;
/// `1` / `0x01`
pub const ID_UNCONNECTED_PING: u8 = 1;
/// `2` / `0x02`
pub const ID_UNCONNECTED_PING_OPEN_CONNECTIONS: u8 = 2;
/// `3` / `0x03`
pub const ID_CONNECTED_PONG: u8 = 3;
/// `4` / `0x04`
pub const ID_DETECT_LOST_CONNECTIONS: u8 = 4;
/// `5` / `0x05`
pub const ID_OPEN_CONNECTION_REQUEST_1: u8 = 5;
/// `6` / `0x06`
pub const ID_OPEN_CONNECTION_REPLY_1: u8 = 6;
/// `7` / `0x07`
pub const ID_OPEN_CONNECTION_REQUEST_2: u8 = 7;
/// `8` / `0x08`
pub const ID_OPEN_CONNECTION_REPLY_2: u8 = 8;
/// `9` / `0x09`
pub const ID_CONNECTION_REQUEST: u8 = 9;
/// `10` / `0x0a`
pub const ID_REMOTE_SYSTEM_REQUIRES_PUBLIC_KEY: u8 = 10;
/// `11` / `0x0b`
pub const ID_OUR_SYSTEM_REQUIRES_SECURITY: u8 = 11;
/// `12` / `0x0c`
pub const ID_PUBLIC_KEY_MISMATCH: u8 = 12;
/// `13` / `0x0d`
pub const ID_OUT_OF_BAND_INTERNAL: u8 = 13;
/// `14` / `0x0e`
pub const ID_SND_RECEIPT_ACKED: u8 = 14;
/// `15` / `0x0f`
pub const ID_SND_RECEIPT_LOSS: u8 = 15;
/// `16` / `0x10`
pub const ID_CONNECTION_REQUEST_ACCEPTED: u8 = 16;
/// `17` / `0x11`
pub const ID_CONNECTION_ATTEMPT_FAILED: u8 = 17;
/// `18` / `0x12`
pub const ID_ALREADY_CONNECTED: u8 = 18;
/// `19` / `0x13`
pub const ID_NEW_INCOMING_CONNECTION: u8 = 19;
/// `20` / `0x14`
pub const ID_NO_FREE_INCOMING_CONNECTIONS: u8 = 20;
/// `21` / `0x15`
pub const ID_DISCONNECTION_NOTIFICATION: u8 = 21;
/// `22` / `0x16`
pub const ID_CONNECTION_LOST: u8 = 22;
/// `23` / `0x17`
pub const ID_CONNECTION_BANNED: u8 = 23;
/// `24` / `0x18`
pub const ID_INVALID_PASSWORD: u8 = 24;
/// `25` / `0x19`
pub const ID_INCOMPATIBLE_PROTOCOL_VERSION: u8 = 25;
/// `26` / `0x1a`
pub const ID_IP_RECENTLY_CONNECTED: u8 = 26;
/// `27` / `0x1b`
pub const ID_TIMESTAMP: u8 = 27;
/// `28` / `0x1c`
pub const ID_UNCONNECTED_PONG: u8 = 28;
/// `29` / `0x1d`
pub const ID_ADVERTISE_SYSTEM: u8 = 29;
/// `30` / `0x1e`
pub const ID_DOWNLOAD_PROGRESS: u8 = 30;
/// `31` / `0x1f`
pub const ID_REMOTE_DISCONNECTION_NOTIFICATION: u8 = 31;
/// `32` / `0x20`
pub const ID_REMOTE_CONNECTION_LOST: u8 = 32;
/// `33` / `0x21`
pub const ID_REMOTE_NEW_INCOMING_CONNECTION: u8 = 33;
/// `34` / `0x22`
pub const ID_FILE_LIST_TRANSFER_HEADER: u8 = 34;
/// `35` / `0x23`
pub const ID_FILE_LIST_TRANSFER_FILE: u8 = 35;
/// `36` / `0x24`
pub const ID_FILE_LIST_REFERENCE_PUSH_ACK: u8 = 36;
/// `37` / `0x25`
pub const ID_DDT_DOWNLOAD_REQUEST: u8 = 37;
/// `38` / `0x26`
pub const ID_TRANSPORT_STRING: u8 = 38;
/// `39` / `0x27`
pub const ID_REPLICA_MANAGER_CONSTRUCTION: u8 = 39;
/// `40` / `0x28`
pub const ID_REPLICA_MANAGER_SCOPE_CHANGE: u8 = 40;
/// `41` / `0x29`
pub const ID_REPLICA_MANAGER_SERIALIZE: u8 = 41;
/// `42` / `0x2a`
pub const ID_REPLICA_MANAGER_DOWNLOAD_STARTED: u8 = 42;
/// `43` / `0x2b`
pub const ID_REPLICA_MANAGER_DOWNLOAD_COMPLETE: u8 = 43;
/// `44` / `0x2c`
pub const ID_RAKVOICE_OPEN_CHANNEL_REQUEST: u8 = 44;
/// `45` / `0x2d`
pub const ID_RAKVOICE_OPEN_CHANNEL_REPLY: u8 = 45;
/// `46` / `0x2e`
pub const ID_RAKVOICE_CLOSE_CHANNEL: u8 = 46;
/// `47` / `0x2f`
pub const ID_RAKVOICE_DATA: u8 = 47;
/// `125` / `0x7d`
pub const ID_RESERVED_2: u8 = 125;
/// `126` / `0x7e`
pub const ID_RESERVED_3: u8 = 126;
/// `127` / `0x7f`
pub const ID_RESERVED_4: u8 = 127;
/// `128` / `0x80`
pub const ID_RESERVED_5: u8 = 128;
/// `129` / `0x81`
pub const ID_RESERVED_6: u8 = 129;
/// `130` / `0x82`
pub const ID_RESERVED_7: u8 = 130;
/// `131` / `0x83`
pub const ID_RESERVED_8: u8 = 131;
/// `132` / `0x84`
pub const ID_RESERVED_9: u8 = 132;
/// `133` / `0x85`
pub const ID_RESERVED_10: u8 = 133;

/// Whether `id` is dispatched to application user message handlers (`>= ID_USER_PACKET_ENUM`).
pub const fn is_user_packet_id(id: u8) -> bool {
    id >= ID_USER_PACKET_ENUM
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_raknet_constants() {
        assert_eq!(RAKNET_PROTOCOL_VERSION, 6);
        assert_eq!(MAXIMUM_MTU_SIZE, 1200);
        assert_eq!(OFFLINE_MESSAGE_DATA_ID[0], 0x00);
        assert_eq!(ID_UNCONNECTED_PONG, 0x1c);
        assert_eq!(ID_INCOMPATIBLE_PROTOCOL_VERSION, 0x19);
        assert_eq!(ID_USER_PACKET_ENUM, 0x86);
        assert!(!is_user_packet_id(0x85));
        assert!(is_user_packet_id(0x86));
        assert!(is_user_packet_id(0xff));
    }
}
