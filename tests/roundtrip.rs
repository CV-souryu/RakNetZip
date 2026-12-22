use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use raknetzip::{
    probe_tunnel, wait_connected, ClientEvent, NetEvent, RakNetClient, RakNetServer, Reliability,
    ServerConfig,
};

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp");
    l.local_addr().unwrap().port()
}

fn make_payload(seed: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    if len == 0 {
        return out;
    }
    // Start with a valid RakNet user packet ID (>= 0x86).
    out.push(0x88);
    for i in 1..len {
        let b = ((i % 64) as u8).wrapping_mul(3).wrapping_add((seed as u8) ^ ((i / 256) as u8));
        out.push(b);
    }
    out
}

fn run_full_loopback(codec: &str, level: &str) {
    let expected_guid = 0xfeed_face_cafe_beefu64;
    let expected_trailer = b"RAKNETZIP-LAN-TRAILER-V1".to_vec();

    let mut mock_cfg = ServerConfig::new(expected_guid);
    mock_cfg.pong_trailer = expected_trailer.clone();
    mock_cfg.max_connections = 4;
    let mut mock_srv = RakNetServer::bind("127.0.0.1:0", mock_cfg).expect("bind mock server");
    let mock_addr = mock_srv.local_addr().unwrap();

    let tunnel_port = free_tcp_port();
    let tunnel_addr = format!("127.0.0.1:{tunnel_port}");
    let bin = env!("CARGO_BIN_EXE_raknetzip");

    let _srv_proc = KillOnDrop(
        Command::new(bin)
            .args([
                "server",
                "--listen",
                &tunnel_addr,
                "--upstream",
                &mock_addr.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn raknetzip server"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((guid, trailer)) = probe_tunnel(&tunnel_addr, Duration::from_millis(500)) {
            assert_eq!(guid, expected_guid);
            assert_eq!(trailer, expected_trailer);
            break;
        }
        assert!(Instant::now() < deadline, "raknetzip server did not become ready");
        let _ = mock_srv.poll(0);
        thread::sleep(Duration::from_millis(25));
    }

    let client_listen_port = free_tcp_port();
    let client_listen_addr = format!("127.0.0.1:{client_listen_port}");
    let _cli_proc = KillOnDrop(
        Command::new(bin)
            .args([
                "client",
                "--listen",
                &client_listen_addr,
                "--tunnel",
                &tunnel_addr,
                "--codec",
                codec,
                "--level",
                level,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn raknetzip client"),
    );

    let cli_sock_addr = client_listen_addr.parse().unwrap();
    let probe_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(p) = raknetzip::probe_upstream(cli_sock_addr, Duration::from_millis(300)) {
            assert_eq!(p.server_guid, expected_guid);
            assert_eq!(p.pong_trailer, expected_trailer);
            break;
        }
        assert!(
            Instant::now() < probe_deadline,
            "raknetzip client did not respond to probe"
        );
        thread::sleep(Duration::from_millis(25));
    }

    let t0 = Instant::now();
    let client_guid = 0x1122_3344_5566_7788u64;
    let mut game_cli =
        RakNetClient::connect(cli_sock_addr, client_guid, Vec::new(), 0).expect("connect client");

    // Wait for both sides to see the connection.
    let mut srv_peer = None;
    let mut cli_connected = false;
    let conn_deadline = Instant::now() + Duration::from_secs(8);
    while !(srv_peer.is_some() && cli_connected) {
        assert!(Instant::now() < conn_deadline, "handshake timed out");
        let now_ms = t0.elapsed().as_millis() as u64;
        for ev in mock_srv.poll(now_ms) {
            if let NetEvent::PeerConnected { peer_id } = ev {
                assert_eq!(peer_id.0, client_guid);
                srv_peer = Some(peer_id);
            }
        }
        for ev in game_cli.poll(now_ms) {
            if let ClientEvent::Connected { server_guid } = ev {
                assert_eq!(server_guid, expected_guid);
                cli_connected = true;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
    let srv_peer = srv_peer.unwrap();

    // Send mixed s2c frames: small, medium, 45 KB fragmented, and 90 KB burst.
    let s2c_expected = vec![
        make_payload(1, 32),
        make_payload(2, 4_096),
        make_payload(3, 45_000),
        make_payload(4, 45_000),
        make_payload(5, 90_000),
        make_payload(6, 1_500),
    ];
    for p in &s2c_expected {
        mock_srv
            .send_user_packet(srv_peer, Reliability::ReliableOrdered, 0, p)
            .expect("mock send s2c");
    }

    // Send mixed c2s frames.
    let c2s_expected = vec![
        make_payload(10, 16),
        make_payload(11, 2_048),
        make_payload(12, 16_000),
    ];
    let now_ms = t0.elapsed().as_millis() as u64;
    for p in &c2s_expected {
        game_cli
            .send_user_packet(Reliability::ReliableOrdered, 0, p, now_ms)
            .expect("client send c2s");
    }

    let mut s2c_got = Vec::new();
    let mut c2s_got = Vec::new();
    let recv_deadline = Instant::now() + Duration::from_secs(10);
    while s2c_got.len() < s2c_expected.len() || c2s_got.len() < c2s_expected.len() {
        assert!(
            Instant::now() < recv_deadline,
            "timed out waiting for roundtrip ({codec}): s2c={}/{}, c2s={}/{}",
            s2c_got.len(),
            s2c_expected.len(),
            c2s_got.len(),
            c2s_expected.len()
        );
        let now_ms = t0.elapsed().as_millis() as u64;
        for ev in mock_srv.poll(now_ms) {
            if let NetEvent::UserPacket { payload, .. } = ev {
                c2s_got.push(payload);
            }
        }
        for ev in game_cli.poll(now_ms) {
            if let ClientEvent::UserPacket { payload, .. } = ev {
                s2c_got.push(payload);
            }
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(s2c_got, s2c_expected, "s2c mismatch for codec={codec}");
    assert_eq!(c2s_got, c2s_expected, "c2s mismatch for codec={codec}");

    // Suppress unused warning on helper import in case future edits drop it.
    let _ = wait_connected;
}

#[test]
fn full_loopback_zstd_streaming() {
    run_full_loopback("zstd", "3");
}

#[test]
fn full_loopback_zlib_streaming() {
    run_full_loopback("zlib", "1");
}

#[test]
fn full_loopback_none_passthrough() {
    run_full_loopback("none", "0");
}
