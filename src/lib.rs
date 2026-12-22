//! `RakNetZip`: game-agnostic streaming compression tunnel for RakNet 4.x UDP games.

pub mod bitstream;
pub mod raknet;
pub mod stream_codec;
pub mod tunnel;

pub use bitstream::SystemAddress;
pub use raknet::client::{probe_upstream, wait_connected, ClientEvent, RakNetClient, UpstreamProbe};
pub use raknet::constants::{
    ID_USER_PACKET_ENUM, IPV4_UDP_HEADER_SIZE, MAXIMUM_MTU_SIZE, MINIMUM_MTU_SIZE,
    OFFLINE_MESSAGE_DATA_ID, RAKNET_PROTOCOL_VERSION,
};
pub use raknet::reliability::{
    decode_datagram, encode_datagram, Datagram, DatagramFlags, FragmentReassembler, Message,
    Reliability,
};
pub use raknet::session::{NetError, NetEvent, PeerId, RakNetServer, ServerConfig};
pub use stream_codec::{CodecKind, StreamDecoder, StreamEncoder, MAX_UNCOMPRESSED_LEN};
pub use tunnel::{
    list_routes, probe_tunnel, read_frame, reliability_to_u8, u8_to_reliability, write_frame,
    TunnelFrame, TUNNEL_VERSION,
};
