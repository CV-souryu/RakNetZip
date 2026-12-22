//! Minimal pure-`std` non-blocking RakNet 4.x client reusing this crate's
//! codecs and reliability queues so `raknetzip server` can bridge any upstream server.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::bitstream::SystemAddress;
use crate::raknet::constants::{ID_USER_PACKET_ENUM, MAXIMUM_MTU_SIZE, RAKNET_PROTOCOL_VERSION};
use crate::raknet::messages::{
    ConnectedPing, ConnectedPong, ConnectionRequest, ConnectionRequestAccepted,
    DisconnectionNotification, NewIncomingConnection,
};
use crate::raknet::offline::{
    OpenConnectionReply1, OpenConnectionReply2, OpenConnectionRequest1, OpenConnectionRequest2,
    UnconnectedPing, UnconnectedPong,
};
use crate::raknet::reliability::{
    decode_datagram, encode_datagram, Datagram, DatagramFlags, FragmentReassembler,
    InternalPacket, OrderedDeliveryQueue, RangeList, Reliability, RetransmitQueue, SplitHeader,
};

const ID_CONNECTED_PING: u8 = 0x00;
const ID_CONNECTED_PONG: u8 = 0x03;
const ID_OPEN_CONNECTION_REPLY_1: u8 = 0x06;
const ID_OPEN_CONNECTION_REPLY_2: u8 = 0x08;
const ID_CONNECTION_REQUEST_ACCEPTED: u8 = 0x10;
const ID_DISCONNECTION_NOTIFICATION: u8 = 0x15;
const ID_INVALID_PASSWORD: u8 = 0x18;
const ID_INCOMPATIBLE_PROTOCOL_VERSION: u8 = 0x19;
const ID_NO_FREE_INCOMING_CONNECTIONS: u8 = 0x14;
const ID_ALREADY_CONNECTED: u8 = 0x12;

/// Metadata extracted from an upstream server's `UnconnectedPong (0x1c)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamProbe {
    pub server_guid: u64,
    pub pong_trailer: Vec<u8>,
}

/// Sends an offline `UnconnectedPing (0x01)` to `addr` and returns the
/// server's exact `server_guid` + any trailing LAN advertisement block.
pub fn probe_upstream(addr: SocketAddr, timeout: Duration) -> io::Result<UpstreamProbe> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(timeout))?;
    let mut ping = UnconnectedPing { ping_time: 1 }.encode();
    // Append an optional 9-byte ping trailer so servers advertising LAN
    // metadata include their trailing block in the UnconnectedPong response.
    ping.push(0x00);
    ping.extend_from_slice(&1u64.to_be_bytes());
    let mut buf = [0u8; 2048];
    for _ in 0..3 {
        sock.send_to(&ping, addr)?;
        match sock.recv_from(&mut buf) {
            Ok((len, _)) => {
                if len >= UnconnectedPong::LEN
                    && let Ok(pong) = UnconnectedPong::decode(&buf[..UnconnectedPong::LEN])
                {
                    return Ok(UpstreamProbe {
                        server_guid: pong.server_guid,
                        pong_trailer: buf[UnconnectedPong::LEN..len].to_vec(),
                    });
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("timed out probing upstream {addr}"),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    Connected { server_guid: u64 },
    Disconnected { reason: String },
    UserPacket {
        reliability: Reliability,
        channel: u8,
        payload: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Request1,
    Request2,
    ConnectionRequest,
    Connected,
    Disconnected,
}

fn encode_ack_batch(seqs: &[u32]) -> Vec<u8> {
    let list = RangeList::from_sequences(seqs.iter().copied());
    let body = list.encode().expect("encode ACK range list");
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(0xc0);
    out.extend_from_slice(&body);
    out
}

pub struct RakNetClient {
    socket: UdpSocket,
    upstream: SocketAddr,
    client_guid: u64,
    password: Vec<u8>,
    mtu: u16,
    state: ConnState,
    server_guid: u64,
    last_handshake_tx_ms: u64,
    last_rx_ms: u64,
    next_datagram_sequence: u32,
    next_reliable_message_number: u32,
    next_ordering_index: HashMap<u8, u32>,
    next_sequencing_index: HashMap<u8, u32>,
    next_split_id: u16,
    reassembler: FragmentReassembler,
    ordered: OrderedDeliveryQueue,
    retransmit: RetransmitQueue,
    seen_reliable: BTreeSet<u32>,
    max_seen_reliable: u32,
    pending_acks: Vec<u32>,
}

impl RakNetClient {
    pub fn connect(
        upstream: SocketAddr,
        client_guid: u64,
        password: Vec<u8>,
        now_ms: u64,
    ) -> io::Result<Self> {
        let bind_addr = if upstream.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        let mut client = Self {
            socket,
            upstream,
            client_guid,
            password,
            mtu: MAXIMUM_MTU_SIZE,
            state: ConnState::Request1,
            server_guid: 0,
            last_handshake_tx_ms: 0,
            last_rx_ms: now_ms,
            next_datagram_sequence: 0,
            next_reliable_message_number: 0,
            next_ordering_index: HashMap::new(),
            next_sequencing_index: HashMap::new(),
            next_split_id: 0,
            reassembler: FragmentReassembler::with_limits(1024, 2 * 1024 * 1024, 128),
            ordered: OrderedDeliveryQueue::new(2048),
            retransmit: RetransmitQueue::with_max_retries(150, 16),
            seen_reliable: BTreeSet::new(),
            max_seen_reliable: 0,
            pending_acks: Vec::new(),
        };
        client.send_open_req_1(now_ms)?;
        Ok(client)
    }

    pub fn is_connected(&self) -> bool {
        self.state == ConnState::Connected
    }

    fn alloc_seq(&mut self) -> u32 {
        let v = self.next_datagram_sequence & 0x00ff_ffff;
        self.next_datagram_sequence = (v + 1) & 0x00ff_ffff;
        v
    }

    fn alloc_rel(&mut self) -> u32 {
        let v = self.next_reliable_message_number & 0x00ff_ffff;
        self.next_reliable_message_number = (v + 1) & 0x00ff_ffff;
        v
    }

    fn alloc_ord(&mut self, channel: u8) -> u32 {
        let e = self.next_ordering_index.entry(channel).or_insert(0);
        let v = *e & 0x00ff_ffff;
        *e = (v + 1) & 0x00ff_ffff;
        v
    }

    fn alloc_seq_idx(&mut self, channel: u8) -> u32 {
        let e = self.next_sequencing_index.entry(channel).or_insert(0);
        let v = *e & 0x00ff_ffff;
        *e = (v + 1) & 0x00ff_ffff;
        v
    }

    fn send_open_req_1(&mut self, now_ms: u64) -> io::Result<()> {
        let req = OpenConnectionRequest1::new(RAKNET_PROTOCOL_VERSION, MAXIMUM_MTU_SIZE).encode();
        self.socket.send_to(&req, self.upstream)?;
        self.last_handshake_tx_ms = now_ms;
        Ok(())
    }

    fn send_open_req_2(&mut self, now_ms: u64) -> io::Result<()> {
        let req = OpenConnectionRequest2 {
            server_address: SystemAddress::from_socket_addr(self.upstream),
            mtu: self.mtu,
            client_guid: self.client_guid,
        }
        .encode()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        self.socket.send_to(&req, self.upstream)?;
        self.last_handshake_tx_ms = now_ms;
        Ok(())
    }

    fn send_conn_req(&mut self, now_ms: u64) -> io::Result<()> {
        let req = ConnectionRequest {
            client_guid: self.client_guid,
            send_ping_time: now_ms,
            use_security: false,
            password: self.password.clone(),
        }
        .encode();
        self.send_raw_internal(Reliability::Reliable, 0, &req, now_ms)?;
        self.last_handshake_tx_ms = now_ms;
        Ok(())
    }

    fn send_raw_internal(
        &mut self,
        reliability: Reliability,
        channel: u8,
        payload: &[u8],
        now_ms: u64,
    ) -> io::Result<()> {
        let max_payload = (usize::from(self.mtu).saturating_sub(28 + 4 + 24)).max(64);
        let needs_split = payload.len() > max_payload;
        let chunks: Vec<&[u8]> = if needs_split {
            payload.chunks(max_payload).collect()
        } else {
            vec![payload]
        };
        let split_id = if needs_split {
            let id = self.next_split_id;
            self.next_split_id = self.next_split_id.wrapping_add(1);
            Some(id)
        } else {
            None
        };
        let ord_idx = reliability
            .has_ordering_index()
            .then(|| self.alloc_ord(channel));
        let seq_idx = reliability
            .has_sequencing_index()
            .then(|| self.alloc_seq_idx(channel));
        let count = chunks.len() as u32;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut pkt = InternalPacket::new(reliability, chunk.to_vec());
            pkt.ordering_index = ord_idx;
            pkt.ordering_channel = channel;
            pkt.sequencing_index = seq_idx;
            if reliability.has_reliable_message_number() {
                pkt.reliable_message_number = Some(self.alloc_rel());
            }
            if let Some(id) = split_id {
                pkt.split = Some(SplitHeader {
                    count,
                    id,
                    index: idx as u32,
                });
            }
            let seq = self.alloc_seq();
            let datagram = Datagram::Data {
                flags: DatagramFlags::from_byte(0x80),
                sequence_number: seq,
                packets: vec![pkt.clone()],
            };
            let bytes = encode_datagram(&datagram)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if reliability.has_reliable_message_number() {
                self.retransmit
                    .record(seq, now_ms, std::slice::from_ref(&pkt));
            }
            self.socket.send_to(&bytes, self.upstream)?;
        }
        Ok(())
    }

    pub fn send_user_packet(
        &mut self,
        reliability: Reliability,
        channel: u8,
        payload: &[u8],
        now_ms: u64,
    ) -> io::Result<()> {
        if self.state != ConnState::Connected {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "RakNetClient not connected",
            ));
        }
        self.send_raw_internal(reliability, channel, payload, now_ms)
    }

    pub fn disconnect(&mut self, now_ms: u64) {
        if self.state == ConnState::Connected {
            let payload = DisconnectionNotification.encode();
            let _ = self.send_raw_internal(Reliability::ReliableOrdered, 0, &payload, now_ms);
        }
        self.state = ConnState::Disconnected;
    }

    fn flush_acks(&mut self) {
        if self.pending_acks.is_empty() {
            return;
        }
        for chunk in self.pending_acks.chunks(120) {
            let ack = encode_ack_batch(chunk);
            let _ = self.socket.send_to(&ack, self.upstream);
        }
        self.pending_acks.clear();
    }

    fn record_reliable(&mut self, reliable_num: u32) -> bool {
        if !self.seen_reliable.insert(reliable_num) {
            return false;
        }
        if reliable_num > self.max_seen_reliable {
            self.max_seen_reliable = reliable_num;
        }
        while self.seen_reliable.len() > 8192 {
            if let Some(first) = self.seen_reliable.pop_first() {
                let _ = first;
            }
        }
        true
    }

    pub fn poll(&mut self, now_ms: u64) -> Vec<ClientEvent> {
        let mut events = Vec::new();
        if self.state == ConnState::Disconnected {
            return events;
        }

        // Handshake retries
        match self.state {
            ConnState::Request1 if now_ms.saturating_sub(self.last_handshake_tx_ms) >= 500 => {
                let _ = self.send_open_req_1(now_ms);
            }
            ConnState::Request2 if now_ms.saturating_sub(self.last_handshake_tx_ms) >= 500 => {
                let _ = self.send_open_req_2(now_ms);
            }
            ConnState::ConnectionRequest
                if now_ms.saturating_sub(self.last_handshake_tx_ms) >= 750 =>
            {
                let _ = self.send_conn_req(now_ms);
            }
            _ => {}
        }

        let mut buf = [0u8; 65535];
        let mut rx_count = 0usize;
        while rx_count < 2048 {
            let (len, from) = match self.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::Interrupted =>
                {
                    break;
                }
                Err(_) => break,
            };
            if from != self.upstream {
                continue;
            }
            rx_count += 1;
            self.last_rx_ms = now_ms;
            let data = &buf[..len];
            if data.is_empty() {
                continue;
            }

            // Offline replies
            if (data[0] & 0x80) == 0 {
                match data[0] {
                    ID_OPEN_CONNECTION_REPLY_1 if self.state == ConnState::Request1 => {
                        if let Ok(r1) = OpenConnectionReply1::decode(data) {
                            self.server_guid = r1.server_guid;
                            self.mtu = r1.mtu.min(MAXIMUM_MTU_SIZE).max(576);
                            self.state = ConnState::Request2;
                            let _ = self.send_open_req_2(now_ms);
                        }
                    }
                    ID_OPEN_CONNECTION_REPLY_2 if self.state == ConnState::Request2 => {
                        if let Ok(r2) = OpenConnectionReply2::decode(data) {
                            self.server_guid = r2.server_guid;
                            self.mtu = r2.mtu.min(MAXIMUM_MTU_SIZE).max(576);
                            self.state = ConnState::ConnectionRequest;
                            let _ = self.send_conn_req(now_ms);
                        }
                    }
                    ID_INCOMPATIBLE_PROTOCOL_VERSION
                    | ID_NO_FREE_INCOMING_CONNECTIONS
                    | ID_ALREADY_CONNECTED => {
                        self.state = ConnState::Disconnected;
                        events.push(ClientEvent::Disconnected {
                            reason: format!("upstream rejected offline handshake (0x{:02x})", data[0]),
                        });
                        return events;
                    }
                    _ => {}
                }
                continue;
            }

            let Ok(datagram) = decode_datagram(data) else {
                continue;
            };
            match datagram {
                Datagram::Ack { ranges, .. } => {
                    self.retransmit.acknowledge_ranges(&ranges);
                }
                Datagram::Nak { ranges, .. } => {
                    for batch in self.retransmit.handle_nack(&ranges) {
                        let seq = self.alloc_seq();
                        let dg = Datagram::Data {
                            flags: DatagramFlags::from_byte(0x80),
                            sequence_number: seq,
                            packets: batch.packets.clone(),
                        };
                        if let Ok(bytes) = encode_datagram(&dg) {
                            self.retransmit
                                .record_with_attempts(seq, now_ms, &batch.packets, batch.attempts);
                            let _ = self.socket.send_to(&bytes, self.upstream);
                        }
                    }
                }
                Datagram::Data {
                    sequence_number,
                    packets,
                    ..
                } => {
                    self.pending_acks.push(sequence_number);
                    for pkt in packets {
                        if pkt.reliability.has_reliable_message_number()
                            && let Some(rnum) = pkt.reliable_message_number
                            && !self.record_reliable(rnum)
                        {
                            continue;
                        }
                        let assembled = match self.reassembler.push(pkt) {
                            Ok(Some(msg)) => msg,
                            Ok(None) => continue,
                            Err(_) => continue,
                        };
                        let delivered = if assembled.reliability.has_ordering_index() {
                            match self.ordered.push(assembled) {
                                Ok(list) => list,
                                Err(_) => continue,
                            }
                        } else {
                            vec![assembled]
                        };
                        for msg in delivered {
                            if msg.payload.is_empty() {
                                continue;
                            }
                            let id = msg.payload[0];
                            if id == ID_CONNECTION_REQUEST_ACCEPTED
                                && self.state == ConnState::ConnectionRequest
                            {
                                if let Ok(accepted) = ConnectionRequestAccepted::decode(&msg.payload)
                                {
                                    let nic = NewIncomingConnection {
                                        system_address: SystemAddress::from_socket_addr(self.upstream),
                                        internal_addresses: accepted.internal_addresses,
                                        send_pong_time: accepted.send_pong_time,
                                        send_time: now_ms,
                                    }
                                    .encode();
                                    let _ = self.send_raw_internal(
                                        Reliability::ReliableOrdered,
                                        0,
                                        &nic,
                                        now_ms,
                                    );
                                    self.state = ConnState::Connected;
                                    events.push(ClientEvent::Connected {
                                        server_guid: self.server_guid,
                                    });
                                }
                            } else if id == ID_CONNECTED_PING {
                                if let Ok(ping) = ConnectedPing::decode(&msg.payload) {
                                    let pong = ConnectedPong {
                                        send_ping_time: ping.ping_time,
                                        send_pong_time: now_ms,
                                    }
                                    .encode();
                                    let _ = self.send_raw_internal(
                                        Reliability::Unreliable,
                                        0,
                                        &pong,
                                        now_ms,
                                    );
                                }
                            } else if id == ID_CONNECTED_PONG {
                                // Ignore pong
                            } else if id == ID_INVALID_PASSWORD {
                                self.state = ConnState::Disconnected;
                                events.push(ClientEvent::Disconnected {
                                    reason: "invalid password".to_string(),
                                });
                                return events;
                            } else if id == ID_DISCONNECTION_NOTIFICATION {
                                self.state = ConnState::Disconnected;
                                events.push(ClientEvent::Disconnected {
                                    reason: "upstream disconnected".to_string(),
                                });
                                return events;
                            } else if id >= ID_USER_PACKET_ENUM
                                || matches!(id, 0x22 | 0x24 | 0x25 | 0x28 | 0x2a | 0x2b | 0x4a | 0x4b)
                            {
                                events.push(ClientEvent::UserPacket {
                                    reliability: msg.reliability,
                                    channel: msg.channel,
                                    payload: msg.payload,
                                });
                            }
                        }
                    }
                }
            }
        }

        self.flush_acks();

        // Retransmit expired reliable datagrams
        for batch in self.retransmit.collect_timed_out(now_ms) {
            let seq = self.alloc_seq();
            let dg = Datagram::Data {
                flags: DatagramFlags::from_byte(0x80),
                sequence_number: seq,
                packets: batch.packets.clone(),
            };
            if let Ok(bytes) = encode_datagram(&dg) {
                self.retransmit
                    .record_with_attempts(seq, now_ms, &batch.packets, batch.attempts);
                let _ = self.socket.send_to(&bytes, self.upstream);
            }
        }
        if now_ms.saturating_sub(self.last_rx_ms) >= 30_000 {
            self.state = ConnState::Disconnected;
            events.push(ClientEvent::Disconnected {
                reason: "upstream timeout".to_string(),
            });
        }
        events
    }
}

/// Convenience helper for waiting until `RakNetClient` completes handshake.
pub fn wait_connected(client: &mut RakNetClient, start: Instant, timeout: Duration) -> io::Result<u64> {
    let deadline = start + timeout;
    while Instant::now() < deadline {
        let now_ms = start.elapsed().as_millis() as u64;
        for ev in client.poll(now_ms) {
            match ev {
                ClientEvent::Connected { server_guid } => return Ok(server_guid),
                ClientEvent::Disconnected { reason } => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason));
                }
                ClientEvent::UserPacket { .. } => {}
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out connecting to upstream RakNet server",
    ))
}
