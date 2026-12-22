//! Length-prefixed TCP tunnel framing between `raknetzip client` and
//! `raknetzip server`, with single-write coalescing for low latency.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::raknet::reliability::Reliability;

pub const TUNNEL_VERSION: u8 = 1;

pub const FRAME_PROBE_REQ: u8 = 0x01;
pub const FRAME_PROBE_RESP: u8 = 0x02;
pub const FRAME_HELLO_REQ: u8 = 0x03;
pub const FRAME_HELLO_OK: u8 = 0x04;
pub const FRAME_HELLO_ERR: u8 = 0x05;
pub const FRAME_USER_PACKET: u8 = 0x10;
pub const FRAME_DISCONNECT: u8 = 0x12;

const MAX_FRAME_LEN: usize = 8 * 1024 * 1024 + 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelFrame {
    ProbeReq,
    ProbeResp {
        server_guid: u64,
        pong_trailer: Vec<u8>,
    },
    HelloReq {
        version: u8,
        codec: u8,
        level: i8,
        client_guid: u64,
        password: Vec<u8>,
    },
    HelloOk {
        version: u8,
        codec: u8,
        server_guid: u64,
    },
    HelloErr {
        reason: String,
    },
    UserPacket {
        reliability: u8,
        channel: u8,
        orig_len: u32,
        body: Vec<u8>,
    },
    Disconnect,
}

pub fn reliability_to_u8(rel: Reliability) -> u8 {
    match rel {
        Reliability::Unreliable | Reliability::UnreliableWithAckReceipt => 0,
        Reliability::UnreliableSequenced | Reliability::UnreliableSequencedWithAckReceipt => 1,
        Reliability::Reliable | Reliability::ReliableWithAckReceipt => 2,
        Reliability::ReliableOrdered | Reliability::ReliableOrderedWithAckReceipt => 3,
        Reliability::ReliableSequenced | Reliability::ReliableSequencedWithAckReceipt => 4,
    }
}

pub fn u8_to_reliability(v: u8) -> Reliability {
    match v {
        0 => Reliability::Unreliable,
        1 => Reliability::UnreliableSequenced,
        2 => Reliability::Reliable,
        4 => Reliability::ReliableSequenced,
        _ => Reliability::ReliableOrdered,
    }
}

pub fn write_frame<W: Write>(w: &mut W, frame: &TunnelFrame) -> io::Result<()> {
    let (kind, payload_len) = match frame {
        TunnelFrame::ProbeReq => (FRAME_PROBE_REQ, 0),
        TunnelFrame::ProbeResp { pong_trailer, .. } => (FRAME_PROBE_RESP, 8 + pong_trailer.len()),
        TunnelFrame::HelloReq { password, .. } => {
            (FRAME_HELLO_REQ, 13 + password.len().min(u16::MAX as usize))
        }
        TunnelFrame::HelloOk { .. } => (FRAME_HELLO_OK, 10),
        TunnelFrame::HelloErr { reason } => (FRAME_HELLO_ERR, reason.len()),
        TunnelFrame::UserPacket { body, .. } => (FRAME_USER_PACKET, 6 + body.len()),
        TunnelFrame::Disconnect => (FRAME_DISCONNECT, 0),
    };
    let len = 1 + payload_len;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("tunnel frame too large: {len}"),
        ));
    }

    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_le_bytes());
    buf.push(kind);
    match frame {
        TunnelFrame::ProbeReq | TunnelFrame::Disconnect => {}
        TunnelFrame::ProbeResp {
            server_guid,
            pong_trailer,
        } => {
            buf.extend_from_slice(&server_guid.to_le_bytes());
            buf.extend_from_slice(pong_trailer);
        }
        TunnelFrame::HelloReq {
            version,
            codec,
            level,
            client_guid,
            password,
        } => {
            buf.push(*version);
            buf.push(*codec);
            buf.push(*level as u8);
            buf.extend_from_slice(&client_guid.to_le_bytes());
            let pw = &password[..password.len().min(u16::MAX as usize)];
            buf.extend_from_slice(&(pw.len() as u16).to_le_bytes());
            buf.extend_from_slice(pw);
        }
        TunnelFrame::HelloOk {
            version,
            codec,
            server_guid,
        } => {
            buf.push(*version);
            buf.push(*codec);
            buf.extend_from_slice(&server_guid.to_le_bytes());
        }
        TunnelFrame::HelloErr { reason } => {
            buf.extend_from_slice(reason.as_bytes());
        }
        TunnelFrame::UserPacket {
            reliability,
            channel,
            orig_len,
            body,
        } => {
            buf.push(*reliability);
            buf.push(*channel);
            buf.extend_from_slice(&orig_len.to_le_bytes());
            buf.extend_from_slice(body);
        }
    }
    w.write_all(&buf)?;
    w.flush()
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<TunnelFrame> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid tunnel frame length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let kind = buf[0];
    let p = &buf[1..];
    match kind {
        FRAME_PROBE_REQ => Ok(TunnelFrame::ProbeReq),
        FRAME_PROBE_RESP => {
            if p.len() < 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated ProbeResp",
                ));
            }
            let server_guid = u64::from_le_bytes(p[..8].try_into().unwrap());
            let pong_trailer = p[8..].to_vec();
            Ok(TunnelFrame::ProbeResp {
                server_guid,
                pong_trailer,
            })
        }
        FRAME_HELLO_REQ => {
            if p.len() < 13 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated HelloReq",
                ));
            }
            let version = p[0];
            let codec = p[1];
            let level = p[2] as i8;
            let client_guid = u64::from_le_bytes(p[3..11].try_into().unwrap());
            let pw_len = u16::from_le_bytes([p[11], p[12]]) as usize;
            if p.len() < 13 + pw_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated HelloReq password",
                ));
            }
            Ok(TunnelFrame::HelloReq {
                version,
                codec,
                level,
                client_guid,
                password: p[13..13 + pw_len].to_vec(),
            })
        }
        FRAME_HELLO_OK => {
            if p.len() < 10 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated HelloOk",
                ));
            }
            let version = p[0];
            let codec = p[1];
            let server_guid = u64::from_le_bytes(p[2..10].try_into().unwrap());
            Ok(TunnelFrame::HelloOk {
                version,
                codec,
                server_guid,
            })
        }
        FRAME_HELLO_ERR => Ok(TunnelFrame::HelloErr {
            reason: String::from_utf8_lossy(p).into_owned(),
        }),
        FRAME_USER_PACKET => {
            if p.len() < 6 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated UserPacket",
                ));
            }
            let reliability = p[0];
            let channel = p[1];
            let orig_len = u32::from_le_bytes(p[2..6].try_into().unwrap());
            Ok(TunnelFrame::UserPacket {
                reliability,
                channel,
                orig_len,
                body: p[6..].to_vec(),
            })
        }
        FRAME_DISCONNECT => Ok(TunnelFrame::Disconnect),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown tunnel frame kind 0x{other:02x}"),
        )),
    }
}

/// Probes a `raknetzip server` endpoint to retrieve the upstream server's
/// `server_guid` and optional LAN pong trailer.
pub fn probe_tunnel(addr: &str, timeout: Duration) -> io::Result<(u64, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write_frame(&mut stream, &TunnelFrame::ProbeReq)?;
    match read_frame(&mut stream)? {
        TunnelFrame::ProbeResp {
            server_guid,
            pong_trailer,
        } => Ok((server_guid, pong_trailer)),
        TunnelFrame::HelloErr { reason } => Err(io::Error::new(io::ErrorKind::Other, reason)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected probe reply: {other:?}"),
        )),
    }
}
