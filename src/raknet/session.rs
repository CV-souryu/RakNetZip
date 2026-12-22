//! Non-blocking `std::net::UdpSocket` driven RakNet server session.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};

use crate::bitstream::SystemAddress;
use crate::raknet::constants::{
    ID_CONNECTED_PING, ID_CONNECTED_PONG, ID_CONNECTION_REQUEST, ID_DISCONNECTION_NOTIFICATION,
    ID_INVALID_PASSWORD, ID_NEW_INCOMING_CONNECTION, ID_OPEN_CONNECTION_REQUEST_1,
    ID_OPEN_CONNECTION_REQUEST_2, ID_UNCONNECTED_PING, ID_UNCONNECTED_PING_OPEN_CONNECTIONS,
    ID_USER_PACKET_ENUM, IPV4_UDP_HEADER_SIZE, MAXIMUM_MTU_SIZE, RAKNET_PROTOCOL_VERSION,
};
use crate::raknet::messages::{
    empty_internal_addresses, ConnectedPing, ConnectedPong, ConnectionRequest,
    ConnectionRequestAccepted, DisconnectionNotification, NewIncomingConnection,
};
use crate::raknet::offline::{
    negotiated_mtu_with_cap, AlreadyConnected, IncompatibleProtocolVersion,
    NoFreeIncomingConnections, OpenConnectionReply1, OpenConnectionReply2,
    OpenConnectionRequest1, OpenConnectionRequest2, UnconnectedPing,
    UnconnectedPingOpenConnections, UnconnectedPong,
};
use crate::raknet::reliability::{
    decode_datagram, encode_ack_for_sequence, encode_datagram, Datagram, DatagramFlags,
    FragmentReassembler, InternalPacket, Message, OrderedDeliveryQueue, Reliability,
    ReliabilityError, RetransmitBatch, RetransmitQueue, SequencedTracker, SplitHeader,
};

/// Stable peer identifier (the client GUID from `OpenConnectionRequest2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub u64);

impl PeerId {
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }
}

impl From<u64> for PeerId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// Events produced by [`RakNetServer::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetEvent {
    PeerConnected {
        peer_id: PeerId,
    },
    PeerDisconnected {
        peer_id: PeerId,
    },
    UserPacket {
        peer_id: PeerId,
        reliability: Reliability,
        channel: u8,
        payload: Vec<u8>,
    },
}

/// RakNet server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// 64-bit GUID echoed in offline pongs and replies.
    pub server_guid: u64,
    /// Maximum number of simultaneous peers (handshaking + connected).
    pub max_connections: usize,
    /// Maximum negotiated MTU (official cap is 1200).
    pub mtu: u16,
    /// Idle timeout in milliseconds before a peer is disconnected.
    pub timeout: u64,
    /// Reliable retransmission timeout in milliseconds.
    pub retransmit_after: u64,
    /// Maximum reliable retransmission attempts per datagram.
    pub max_retries: u32,
    /// Maximum fragment count accepted or emitted for one message.
    pub max_split_count: u32,
    /// Maximum reassembled/outgoing message size in bytes.
    pub max_message_bytes: usize,
    /// Maximum buffered ordered messages per channel.
    pub max_ordered_buffered: usize,
    /// Maximum simultaneous incomplete split messages per peer.
    pub max_pending_split: usize,
    /// Optional application-specific LAN advertisement payload appended to offline pongs when
    /// the client ping itself carried trailing data.
    pub pong_trailer: Vec<u8>,
    /// Interval in milliseconds between server-initiated `ID_CONNECTED_PING`
    /// packets (0 disables).
    pub ping_interval_ms: u64,
    /// Optional RakNet incoming password validated against `ID_CONNECTION_REQUEST (0x09)`.
    /// Empty disables password checking.
    pub incoming_password: Vec<u8>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server_guid: 0,
            max_connections: 8,
            mtu: MAXIMUM_MTU_SIZE,
            timeout: 30_000,
            retransmit_after: 500,
            max_retries: RetransmitQueue::DEFAULT_MAX_RETRIES,
            max_split_count: 1024,
            max_message_bytes: 1024 * 1024,
            max_ordered_buffered: 1024,
            max_pending_split: 64,
            pong_trailer: Vec::new(),
            ping_interval_ms: 5_000,
            incoming_password: Vec::new(),
        }
    }
}

impl ServerConfig {
    pub fn new(server_guid: u64) -> Self {
        Self {
            server_guid,
            ..Self::default()
        }
    }
}

/// Errors returned by explicit server operations.
#[derive(Debug)]
pub enum NetError {
    Io(io::Error),
    UnknownPeer(PeerId),
    Reliability(ReliabilityError),
    InvalidConfig(&'static str),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Io(err) => write!(f, "I/O error: {err}"),
            NetError::UnknownPeer(peer) => write!(f, "unknown peer {peer}"),
            NetError::Reliability(err) => write!(f, "reliability error: {err}"),
            NetError::InvalidConfig(message) => write!(f, "invalid server config: {message}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(value: io::Error) -> Self {
        NetError::Io(value)
    }
}

impl From<ReliabilityError> for NetError {
    fn from(value: ReliabilityError) -> Self {
        NetError::Reliability(value)
    }
}

#[derive(Debug)]
struct Peer {
    id: PeerId,
    addr: SocketAddr,
    mtu: u16,
    connected: bool,
    last_recv_ms: u64,
    last_ping_sent_ms: u64,
    next_datagram_sequence: u32,
    next_reliable_message_number: u32,
    next_ordering_index: HashMap<u8, u32>,
    next_sequencing_index: HashMap<u8, u32>,
    next_split_id: u16,
    reassembler: FragmentReassembler,
    ordered: OrderedDeliveryQueue,
    sequenced: SequencedTracker,
    retransmit: RetransmitQueue,
    seen_reliable: BTreeSet<u32>,
    max_seen_reliable: u32,
    connection_request_seen: bool,
}

impl Peer {
    fn new(id: PeerId, addr: SocketAddr, mtu: u16, config: &ServerConfig, now_ms: u64) -> Self {
        Self {
            id,
            addr,
            mtu,
            connected: false,
            last_recv_ms: now_ms,
            last_ping_sent_ms: now_ms,
            next_datagram_sequence: 0,
            next_reliable_message_number: 0,
            next_ordering_index: HashMap::new(),
            next_sequencing_index: HashMap::new(),
            next_split_id: 0,
            reassembler: FragmentReassembler::with_limits(
                config.max_split_count,
                config.max_message_bytes,
                config.max_pending_split,
            ),
            ordered: OrderedDeliveryQueue::new(config.max_ordered_buffered),
            sequenced: SequencedTracker::new(),
            retransmit: RetransmitQueue::with_max_retries(
                config.retransmit_after,
                config.max_retries,
            ),
            seen_reliable: BTreeSet::new(),
            max_seen_reliable: 0,
            connection_request_seen: false,
        }
    }

    fn allocate_datagram_sequence(&mut self) -> u32 {
        let sequence = self.next_datagram_sequence & 0x00ff_ffff;
        self.next_datagram_sequence = (sequence + 1) & 0x00ff_ffff;
        sequence
    }

    fn allocate_reliable_message_number(&mut self) -> u32 {
        let number = self.next_reliable_message_number & 0x00ff_ffff;
        self.next_reliable_message_number = (number + 1) & 0x00ff_ffff;
        number
    }

    fn allocate_ordering_index(&mut self, channel: u8) -> u32 {
        let value = self.next_ordering_index.get(&channel).copied().unwrap_or(0);
        self.next_ordering_index
            .insert(channel, (value + 1) & 0x00ff_ffff);
        value
    }

    fn allocate_sequencing_index(&mut self, channel: u8) -> u32 {
        let value = self
            .next_sequencing_index
            .get(&channel)
            .copied()
            .unwrap_or(0);
        self.next_sequencing_index
            .insert(channel, (value + 1) & 0x00ff_ffff);
        value
    }

    fn is_duplicate_reliable(&mut self, number: u32) -> bool {
        let number = number & 0x00ff_ffff;
        if self.seen_reliable.contains(&number) {
            return true;
        }
        self.seen_reliable.insert(number);
        self.max_seen_reliable = self.max_seen_reliable.max(number);
        if self.max_seen_reliable > 4096 {
            let keep_from = self.max_seen_reliable.saturating_sub(2048);
            let kept = self.seen_reliable.split_off(&keep_from);
            self.seen_reliable = kept;
        }
        false
    }

    fn internal_header_overhead(reliability: Reliability, has_split: bool) -> usize {
        let mut overhead = 1 + 2; // flags + payloadBitLength
        if reliability.has_reliable_message_number() {
            overhead += 3;
        }
        if reliability.has_sequencing_index() {
            overhead += 3;
        }
        if reliability.has_ordering_index() {
            overhead += 4;
        }
        if has_split {
            overhead += 10;
        }
        overhead
    }

    /// Builds and records datagrams for one outgoing logical message, splitting
    /// it across multiple datagrams when it exceeds the negotiated MTU.
    fn build_outgoing_message(
        &mut self,
        config: &ServerConfig,
        now_ms: u64,
        reliability: Reliability,
        channel: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, ReliabilityError> {
        if payload.len() > config.max_message_bytes {
            return Err(ReliabilityError::MessageTooLarge {
                size: payload.len(),
                max: config.max_message_bytes,
            });
        }
        let sequencing_index = if reliability.has_sequencing_index() {
            Some(self.allocate_sequencing_index(channel))
        } else {
            None
        };
        let ordering_index = if reliability.has_ordering_index() {
            Some(self.allocate_ordering_index(channel))
        } else {
            None
        };

        let max_udp_payload = usize::from(
            self.mtu
                .saturating_sub(IPV4_UDP_HEADER_SIZE as u16),
        )
        .max(1);
        let single_overhead = 4 + Self::internal_header_overhead(reliability, false);
        let single_capacity = max_udp_payload.saturating_sub(single_overhead).max(1);
        let split = payload.len() > single_capacity;
        let chunk_capacity = if split {
            let split_overhead = 4 + Self::internal_header_overhead(reliability, true);
            max_udp_payload.saturating_sub(split_overhead).max(1)
        } else {
            single_capacity
        };
        let fragment_count = if payload.is_empty() {
            1
        } else {
            payload.len().div_ceil(chunk_capacity)
        };
        if split {
            if fragment_count > u32::MAX as usize {
                return Err(ReliabilityError::TooManyFragments {
                    count: fragment_count,
                    max: u32::MAX,
                });
            }
            if fragment_count > config.max_split_count as usize {
                return Err(ReliabilityError::TooManyFragments {
                    count: fragment_count,
                    max: config.max_split_count,
                });
            }
        }
        let split_id = if split {
            let id = self.next_split_id;
            self.next_split_id = self.next_split_id.wrapping_add(1);
            Some(id)
        } else {
            None
        };

        let mut datagrams = Vec::with_capacity(fragment_count);
        for index in 0..fragment_count {
            let start = index * chunk_capacity;
            let end = if payload.is_empty() {
                0
            } else {
                (start + chunk_capacity).min(payload.len())
            };
            let chunk = if payload.is_empty() {
                &payload[..0]
            } else {
                &payload[start..end]
            };
            let mut packet = InternalPacket::new(reliability, chunk.to_vec());
            packet.sequencing_index = sequencing_index;
            packet.ordering_index = ordering_index;
            packet.ordering_channel = channel;
            if reliability.has_reliable_message_number() {
                packet.reliable_message_number = Some(self.allocate_reliable_message_number());
            }
            if let Some(id) = split_id {
                packet.split = Some(SplitHeader {
                    count: fragment_count as u32,
                    id,
                    index: index as u32,
                });
            }
            let sequence = self.allocate_datagram_sequence();
            let datagram = Datagram::Data {
                flags: DatagramFlags::from_byte(0x84),
                sequence_number: sequence,
                packets: vec![packet.clone()],
            };
            let bytes = encode_datagram(&datagram)?;
            self.retransmit
                .record(sequence, now_ms, std::slice::from_ref(&packet));
            datagrams.push(bytes);
        }
        Ok(datagrams)
    }

    fn encode_retransmit_batch(
        &mut self,
        now_ms: u64,
        batch: RetransmitBatch,
    ) -> Result<Vec<u8>, ReliabilityError> {
        let sequence = self.allocate_datagram_sequence();
        let datagram = Datagram::Data {
            flags: DatagramFlags::from_byte(0x84),
            sequence_number: sequence,
            packets: batch.packets.clone(),
        };
        let bytes = encode_datagram(&datagram)?;
        self.retransmit.record_with_attempts(
            sequence,
            now_ms,
            &batch.packets,
            batch.attempts,
        );
        Ok(bytes)
    }
}

/// Non-blocking RakNet UDP server.
pub struct RakNetServer {
    socket: UdpSocket,
    config: ServerConfig,
    bound_addr: SocketAddr,
    now_ms: u64,
    peers: HashMap<PeerId, Peer>,
    open_mtu: HashMap<SocketAddr, (u16, u64)>,
    pending_events: Vec<NetEvent>,
}

impl RakNetServer {
    /// Binds a non-blocking UDP socket and creates the server.
    pub fn bind(addr: impl ToSocketAddrs, config: ServerConfig) -> io::Result<Self> {
        if config.mtu < 100 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server MTU must be at least 100",
            ));
        }
        if config.max_split_count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_split_count must be non-zero",
            ));
        }
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        let bound_addr = socket.local_addr()?;
        Ok(Self {
            socket,
            config,
            bound_addr,
            now_ms: 0,
            peers: HashMap::new(),
            open_mtu: HashMap::new(),
            pending_events: Vec::new(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn server_guid(&self) -> u64 {
        self.config.server_guid
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn peer_addr(&self, peer_id: PeerId) -> Option<SocketAddr> {
        self.peers.get(&peer_id).map(|peer| peer.addr)
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    pub fn set_pong_trailer(&mut self, trailer: Vec<u8>) {
        self.config.pong_trailer = trailer;
    }

    /// Queues a user message to `peer_id`. Reliable messages are tracked for
    /// timeout/NACK retransmission; oversized messages are fragmented to the
    /// negotiated MTU.
    pub fn send_user_packet(
        &mut self,
        peer_id: PeerId,
        reliability: Reliability,
        channel: u8,
        payload: impl AsRef<[u8]>,
    ) -> Result<(), NetError> {
        let payload = payload.as_ref();
        let config = self.config.clone();
        let now = self.now_ms;
        let (datagrams, addr) = {
            let peer = self
                .peers
                .get_mut(&peer_id)
                .ok_or(NetError::UnknownPeer(peer_id))?;
            let datagrams =
                peer.build_outgoing_message(&config, now, reliability, channel, payload)?;
            (datagrams, peer.addr)
        };
        for bytes in datagrams {
            self.socket.send_to(&bytes, addr)?;
        }
        Ok(())
    }

    /// Sends `ID_DISCONNECTION_NOTIFICATION` to the peer and removes it.
    /// A matching [`NetEvent::PeerDisconnected`] is returned by the next poll.
    pub fn disconnect_peer(&mut self, peer_id: PeerId) -> bool {
        let Some(mut peer) = self.peers.remove(&peer_id) else {
            return false;
        };
        let config = self.config.clone();
        let now = self.now_ms;
        let payload = DisconnectionNotification.encode();
        if let Ok(datagrams) = peer.build_outgoing_message(
            &config,
            now,
            Reliability::ReliableOrdered,
            0,
            &payload,
        ) {
            for bytes in datagrams {
                let _ = self.socket.send_to(&bytes, peer.addr);
            }
        }
        self.open_mtu.remove(&peer.addr);
        self.pending_events
            .push(NetEvent::PeerDisconnected { peer_id });
        true
    }

    fn peer_id_for_addr(&self, addr: SocketAddr) -> Option<PeerId> {
        self.peers
            .values()
            .find(|peer| peer.addr == addr)
            .map(|peer| peer.id)
    }

    fn send_to_quietly(&self, addr: SocketAddr, bytes: &[u8]) {
        let _ = self.socket.send_to(bytes, addr);
    }

    /// Processes all pending UDP datagrams, retransmit timers and peer timeouts
    /// using `now_ms` as the server clock.
    pub fn poll(&mut self, now_ms: u64) -> Vec<NetEvent> {
        self.now_ms = now_ms;
        let mut events = std::mem::take(&mut self.pending_events);
        let mut buffer = [0u8; 65535];
        loop {
            match self.socket.recv_from(&mut buffer) {
                Ok((len, src)) => {
                    self.handle_packet(src, &buffer[..len], now_ms, &mut events);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        // Timeout-driven reliable retransmissions.
        let mut outgoing = Vec::new();
        for peer in self.peers.values_mut() {
            let batches = peer.retransmit.collect_timed_out(now_ms);
            for batch in batches {
                if let Ok(bytes) = peer.encode_retransmit_batch(now_ms, batch) {
                    outgoing.push((peer.addr, bytes));
                }
            }
        }
        for (addr, bytes) in outgoing {
            self.send_to_quietly(addr, &bytes);
        }

        // Periodic server-initiated ID_CONNECTED_PING (0x00) to keep RTT fresh.
        if self.config.ping_interval_ms > 0 {
            let config = self.config.clone();
            let mut ping_outgoing = Vec::new();
            for peer in self.peers.values_mut() {
                if peer.connected
                    && now_ms.saturating_sub(peer.last_ping_sent_ms) >= config.ping_interval_ms
                {
                    peer.last_ping_sent_ms = now_ms;
                    let ping = ConnectedPing { ping_time: now_ms }.encode();
                    if let Ok(datagrams) = peer.build_outgoing_message(
                        &config,
                        now_ms,
                        Reliability::Unreliable,
                        0,
                        &ping,
                    ) {
                        for bytes in datagrams {
                            ping_outgoing.push((peer.addr, bytes));
                        }
                    }
                }
            }
            for (addr, bytes) in ping_outgoing {
                self.send_to_quietly(addr, &bytes);
            }
        }

        // Idle peer timeouts.
        if self.config.timeout > 0 {
            let expired: Vec<PeerId> = self
                .peers
                .values()
                .filter(|peer| {
                    now_ms.saturating_sub(peer.last_recv_ms) >= self.config.timeout
                })
                .map(|peer| peer.id)
                .collect();
            for peer_id in expired {
                if self.peers.remove(&peer_id).is_some() {
                    events.push(NetEvent::PeerDisconnected { peer_id });
                }
            }
            self.open_mtu
                .retain(|_, (_, seen_ms)| {
                    now_ms.saturating_sub(*seen_ms) < self.config.timeout
                });
        }
        events
    }

    fn handle_packet(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        now_ms: u64,
        events: &mut Vec<NetEvent>,
    ) {
        let Some(&first) = data.first() else {
            return;
        };
        match first {
            ID_UNCONNECTED_PING => {
                if let Ok((ping, trailing)) = UnconnectedPing::decode_flexible(data) {
                    let pong = UnconnectedPong {
                        ping_time: ping.ping_time,
                        server_guid: self.config.server_guid,
                    };
                    let pong = if !trailing.is_empty() && !self.config.pong_trailer.is_empty() {
                        pong.encode_with_payload(&self.config.pong_trailer)
                    } else {
                        pong.encode()
                    };
                    self.send_to_quietly(src, &pong);
                }
            }
            ID_UNCONNECTED_PING_OPEN_CONNECTIONS => {
                if let Ok((ping, trailing)) =
                    UnconnectedPingOpenConnections::decode_flexible(data)
                {
                    let pong = UnconnectedPong {
                        ping_time: ping.ping_time,
                        server_guid: self.config.server_guid,
                    };
                    let pong = if !trailing.is_empty() && !self.config.pong_trailer.is_empty() {
                        pong.encode_with_payload(&self.config.pong_trailer)
                    } else {
                        pong.encode()
                    };
                    self.send_to_quietly(src, &pong);
                }
            }
            ID_OPEN_CONNECTION_REQUEST_1 => {
                self.handle_open_connection_request_1(src, data, now_ms);
            }
            ID_OPEN_CONNECTION_REQUEST_2 => {
                self.handle_open_connection_request_2(src, data, now_ms);
            }
            _ if first & 0x80 != 0 => {
                self.handle_connected_datagram(src, data, now_ms, events);
            }
            _ => {}
        }
    }

    fn handle_open_connection_request_1(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        now_ms: u64,
    ) {
        let Ok(request) = OpenConnectionRequest1::decode(data) else {
            return;
        };
        if request.protocol_version != RAKNET_PROTOCOL_VERSION {
            let reply = IncompatibleProtocolVersion::new(self.config.server_guid).encode();
            self.send_to_quietly(src, &reply);
            return;
        }
        let mtu = negotiated_mtu_with_cap(data.len(), self.config.mtu);
        self.open_mtu.insert(src, (mtu, now_ms));
        let reply = OpenConnectionReply1 {
            server_guid: self.config.server_guid,
            has_security: false,
            mtu,
        }
        .encode();
        self.send_to_quietly(src, &reply);
    }

    fn handle_open_connection_request_2(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        now_ms: u64,
    ) {
        let Ok(request) = OpenConnectionRequest2::decode(data) else {
            return;
        };
        let peer_id = PeerId(request.client_guid);
        let existing = if self.peers.contains_key(&peer_id) {
            Some(peer_id)
        } else {
            self.peer_id_for_addr(src)
        };
        if let Some(existing_id) = existing {
            if let Some(peer) = self.peers.get(&existing_id) {
                if peer.connected || peer.id != peer_id {
                    let reply = AlreadyConnected {
                        server_guid: self.config.server_guid,
                    }
                    .encode();
                    self.send_to_quietly(src, &reply);
                    return;
                }
                let mtu = peer.mtu;
                if let Ok(reply) = (OpenConnectionReply2 {
                    server_guid: self.config.server_guid,
                    client_address: SystemAddress::from_socket_addr(src),
                    mtu,
                    requires_security_of_this_client: false,
                })
                .encode()
                {
                    self.send_to_quietly(src, &reply);
                }
                return;
            }
        }
        if self.peers.len() >= self.config.max_connections {
            let reply = NoFreeIncomingConnections {
                server_guid: self.config.server_guid,
            }
            .encode();
            self.send_to_quietly(src, &reply);
            return;
        }
        let open_mtu = self
            .open_mtu
            .get(&src)
            .map(|&(mtu, _)| mtu)
            .unwrap_or(self.config.mtu);
        let mtu = request
            .mtu
            .min(open_mtu)
            .min(self.config.mtu)
            .min(MAXIMUM_MTU_SIZE)
            .max(1);
        if let Ok(reply) = (OpenConnectionReply2 {
            server_guid: self.config.server_guid,
            client_address: SystemAddress::from_socket_addr(src),
            mtu,
            requires_security_of_this_client: false,
        })
        .encode()
        {
            self.send_to_quietly(src, &reply);
        }
        self.open_mtu.remove(&src);
        let peer = Peer::new(peer_id, src, mtu, &self.config, now_ms);
        self.peers.insert(peer_id, peer);
    }

    fn handle_connected_datagram(
        &mut self,
        src: SocketAddr,
        data: &[u8],
        now_ms: u64,
        events: &mut Vec<NetEvent>,
    ) {
        let Ok(datagram) = decode_datagram(data) else {
            return;
        };
        let Some(peer_id) = self.peer_id_for_addr(src) else {
            return;
        };
        let config = self.config.clone();
        let local_addr = self.bound_addr;
        match datagram {
            Datagram::Ack { ranges, .. } => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.last_recv_ms = now_ms;
                    peer.retransmit.acknowledge_ranges(&ranges);
                }
            }
            Datagram::Nak { ranges, .. } => {
                let mut outgoing = Vec::new();
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.last_recv_ms = now_ms;
                    for batch in peer.retransmit.handle_nack(&ranges) {
                        if let Ok(bytes) = peer.encode_retransmit_batch(now_ms, batch) {
                            outgoing.push(bytes);
                        }
                    }
                }
                for bytes in outgoing {
                    self.send_to_quietly(src, &bytes);
                }
            }
            Datagram::Data {
                sequence_number,
                packets,
                ..
            } => {
                if let Ok(ack) = encode_ack_for_sequence(sequence_number) {
                    self.send_to_quietly(src, &ack);
                }
                let mut outgoing: Vec<Vec<u8>> = Vec::new();
                let mut remove_peer = false;
                {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        return;
                    };
                    peer.last_recv_ms = now_ms;
                    for packet in packets {
                        let message = match peer.reassembler.push(packet) {
                            Ok(Some(message)) => message,
                            Ok(None) => continue,
                            Err(_) => continue,
                        };
                        if message.reliability.is_reliable() {
                            if let Some(number) = message.reliable_message_number {
                                if peer.is_duplicate_reliable(number) {
                                    continue;
                                }
                            }
                        }
                        let delivered: Vec<Message> = match message.reliability {
                            Reliability::Unreliable => vec![message],
                            Reliability::UnreliableSequenced
                            | Reliability::ReliableSequenced
                            | Reliability::UnreliableSequencedWithAckReceipt
                            | Reliability::ReliableSequencedWithAckReceipt => {
                                match message.sequencing_index {
                                    Some(index)
                                        if peer.sequenced.accept(message.channel, index) =>
                                    {
                                        vec![message]
                                    }
                                    _ => Vec::new(),
                                }
                            }
                            Reliability::ReliableOrdered
                            | Reliability::ReliableOrderedWithAckReceipt => {
                                match peer.ordered.push(message) {
                                    Ok(delivered) => delivered,
                                    Err(_) => Vec::new(),
                                }
                            }
                            _ => vec![message],
                        };
                        for delivered_message in delivered {
                            let Some(&message_id) = delivered_message.payload.first() else {
                                continue;
                            };
                            match message_id {
                                ID_CONNECTION_REQUEST => {
                                    if !peer.connection_request_seen {
                                        if let Ok(request) =
                                            ConnectionRequest::decode(&delivered_message.payload)
                                        {
                                            peer.connection_request_seen = true;
                                            let expected_pw = config
                                                .incoming_password
                                                .strip_suffix(&[0])
                                                .unwrap_or(&config.incoming_password);
                                            if !expected_pw.is_empty() {
                                                let got_pw = request
                                                    .password
                                                    .strip_suffix(&[0])
                                                    .unwrap_or(&request.password);
                                                if got_pw != expected_pw {
                                                    println!(
                                                        "[raknetzip] invalid RakNet password from {peer_id} (got len={}, expected len={})",
                                                        got_pw.len(),
                                                        expected_pw.len()
                                                    );
                                                    let mut reject = Vec::with_capacity(9);
                                                    reject.push(ID_INVALID_PASSWORD);
                                                    reject.extend_from_slice(
                                                        &config.server_guid.to_be_bytes(),
                                                    );
                                                    if let Ok(datagrams) = peer
                                                        .build_outgoing_message(
                                                            &config,
                                                            now_ms,
                                                            Reliability::ReliableOrdered,
                                                            0,
                                                            &reject,
                                                        )
                                                    {
                                                        outgoing.extend(datagrams);
                                                    }
                                                    remove_peer = true;
                                                    break;
                                                }
                                            }
                                            let mut internal_addresses =
                                                empty_internal_addresses();
                                            internal_addresses[0] =
                                                SystemAddress::from_socket_addr(local_addr);
                                            let accepted = ConnectionRequestAccepted {
                                                external_address:
                                                    SystemAddress::from_socket_addr(peer.addr),
                                                system_index: 0,
                                                internal_addresses,
                                                send_ping_time: request.send_ping_time,
                                                send_pong_time: now_ms,
                                            }
                                            .encode();
                                            if let Ok(datagrams) = peer.build_outgoing_message(
                                                &config,
                                                now_ms,
                                                Reliability::ReliableOrdered,
                                                0,
                                                &accepted,
                                            ) {
                                                outgoing.extend(datagrams);
                                            }
                                        }
                                    }
                                }
                                ID_NEW_INCOMING_CONNECTION => {
                                    if !peer.connected
                                        && NewIncomingConnection::decode(
                                            &delivered_message.payload,
                                        )
                                        .is_ok()
                                    {
                                        peer.connected = true;
                                        peer.last_ping_sent_ms = now_ms;
                                        events.push(NetEvent::PeerConnected { peer_id });
                                    }
                                }
                                ID_CONNECTED_PING => {
                                    if let Ok(ping) =
                                        ConnectedPing::decode(&delivered_message.payload)
                                    {
                                        let pong = ConnectedPong {
                                            send_ping_time: ping.ping_time,
                                            send_pong_time: now_ms,
                                        }
                                        .encode();
                                        if let Ok(datagrams) = peer.build_outgoing_message(
                                            &config,
                                            now_ms,
                                            Reliability::Unreliable,
                                            0,
                                            &pong,
                                        ) {
                                            outgoing.extend(datagrams);
                                        }
                                    }
                                }
                                ID_CONNECTED_PONG => {
                                    let _ = ConnectedPong::decode(&delivered_message.payload);
                                }
                                ID_DISCONNECTION_NOTIFICATION => {
                                    if DisconnectionNotification::decode(
                                        &delivered_message.payload,
                                    )
                                    .is_ok()
                                    {
                                        remove_peer = true;
                                        events.push(NetEvent::PeerDisconnected { peer_id });
                                        break;
                                    }
                                }
                                _ if message_id >= ID_USER_PACKET_ENUM
                                    || matches!(message_id, 0x22..=0x2b | 0x4a | 0x4b) =>
                                {
                                    if peer.connected {
                                        events.push(NetEvent::UserPacket {
                                            peer_id,
                                            reliability: delivered_message.reliability,
                                            channel: delivered_message.channel,
                                            payload: delivered_message.payload,
                                        });
                                    }
                                }
                                _ => {}
                            }
                        }
                        if remove_peer {
                            break;
                        }
                    }
                }
                for bytes in outgoing {
                    self.send_to_quietly(src, &bytes);
                }
                if remove_peer {
                    self.peers.remove(&peer_id);
                    self.open_mtu.remove(&src);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_bind_validate_basics() {
        let config = ServerConfig::new(0x1234);
        assert_eq!(config.server_guid, 0x1234);
        assert_eq!(config.mtu, 1200);
        assert_eq!(config.timeout, 30_000);
        assert_eq!(config.retransmit_after, 500);
        let bad_mtu = ServerConfig {
            mtu: 10,
            ..config.clone()
        };
        assert!(RakNetServer::bind("127.0.0.1:0", bad_mtu).is_err());
        let bad_split = ServerConfig {
            max_split_count: 0,
            ..config.clone()
        };
        assert!(RakNetServer::bind("127.0.0.1:0", bad_split).is_err());

        let mut server = RakNetServer::bind("127.0.0.1:0", config).unwrap();
        assert_eq!(server.server_guid(), 0x1234);
        assert_eq!(server.peer_count(), 0);
        assert!(server.local_addr().unwrap().ip().is_loopback());
        assert!(server.peer_addr(PeerId(1)).is_none());
        assert!(server.poll(0).is_empty());
        assert!(server.disconnect_peer(PeerId(1)) == false);
    }

    #[test]
    fn reliability_error_conversion() {
        let err = NetError::from(ReliabilityError::MessageTooLarge { size: 2, max: 1 });
        assert!(err.to_string().contains("message size"));
        assert_eq!(PeerId::from(7).to_string(), "0000000000000007");
        assert_eq!(PeerId::new(7).value(), 7);
    }
}
