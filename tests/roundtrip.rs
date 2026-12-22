use std::net::{TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use raknetzip::{
    list_routes, probe_tunnel, probe_upstream, wait_connected, ClientEvent, NetEvent,
    RakNetClient, RakNetServer, Reliability, ServerConfig,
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

fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
    s.local_addr().unwrap().port()
}

fn make_payload(seed: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    if len == 0 {
        return out;
    }
    // Start with a valid RakNet user packet ID (>= 0x86).
    out.push(0x88);
    for i in 1..len {
        let b = ((i % 64) as u8)
            .wrapping_mul(3)
            .wrapping_add((seed as u8) ^ ((i / 256) as u8));
        out.push(b);
    }
    out
}

fn exchange_over_route(
    mock_srv: &mut RakNetServer,
    cli_listen_addr: std::net::SocketAddr,
    expected_guid: u64,
    client_guid: u64,
    seed_offset: u32,
) {
    let t0 = Instant::now();
    let mut game_cli =
        RakNetClient::connect(cli_listen_addr, client_guid, Vec::new(), 0).expect("connect client");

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

    let s2c_expected = vec![
        make_payload(seed_offset + 1, 32),
        make_payload(seed_offset + 2, 4_096),
        make_payload(seed_offset + 3, 45_000),
        make_payload(seed_offset + 4, 45_000),
        make_payload(seed_offset + 5, 90_000),
        make_payload(seed_offset + 6, 1_500),
    ];
    for p in &s2c_expected {
        mock_srv
            .send_user_packet(srv_peer, Reliability::ReliableOrdered, 0, p)
            .expect("mock send s2c");
    }

    let c2s_expected = vec![
        make_payload(seed_offset + 10, 16),
        make_payload(seed_offset + 11, 2_048),
        make_payload(seed_offset + 12, 16_000),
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
            "timed out waiting for roundtrip: s2c={}/{}, c2s={}/{}",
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

    assert_eq!(s2c_got, s2c_expected);
    assert_eq!(c2s_got, c2s_expected);
    game_cli.disconnect(t0.elapsed().as_millis() as u64);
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
        if let Ok((guid, trailer)) = probe_tunnel(&tunnel_addr, 0, Duration::from_millis(500)) {
            assert_eq!(guid, expected_guid);
            assert_eq!(trailer, expected_trailer);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "raknetzip server did not become ready"
        );
        let _ = mock_srv.poll(0);
        thread::sleep(Duration::from_millis(25));
    }

    let client_listen_port = free_udp_port();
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
        if let Ok(p) = probe_upstream(cli_sock_addr, Duration::from_millis(300)) {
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

    exchange_over_route(
        &mut mock_srv,
        cli_sock_addr,
        expected_guid,
        0x1122_3344_5566_7788,
        0,
    );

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

#[test]
fn multi_route_auto_routes_roundtrip() {
    let guid_a = 0xaaaa_1111_2222_3333u64;
    let trailer_a = b"SHARD-ALPHA".to_vec();
    let guid_b = 0xbbbb_4444_5555_6666u64;
    let trailer_b = b"SHARD-BETA".to_vec();

    let mut cfg_a = ServerConfig::new(guid_a);
    cfg_a.pong_trailer = trailer_a.clone();
    let mut srv_a = RakNetServer::bind("127.0.0.1:0", cfg_a).expect("bind mock A");
    let addr_a = srv_a.local_addr().unwrap();

    let mut cfg_b = ServerConfig::new(guid_b);
    cfg_b.pong_trailer = trailer_b.clone();
    let mut srv_b = RakNetServer::bind("127.0.0.1:0", cfg_b).expect("bind mock B");
    let addr_b = srv_b.local_addr().unwrap();

    // Pick two distinct free logical route ports for --auto-routes to bind on 127.0.0.1.
    let route_a = free_udp_port();
    let mut route_b = free_udp_port();
    while route_b == route_a || route_b == addr_a.port() || route_b == addr_b.port() {
        route_b = free_udp_port();
    }
    let tunnel_port = free_tcp_port();
    let tunnel_addr = format!("127.0.0.1:{tunnel_port}");
    let bin = env!("CARGO_BIN_EXE_raknetzip");

    let _srv_proc = KillOnDrop(
        Command::new(bin)
            .args([
                "server",
                "--listen",
                &tunnel_addr,
                "--route",
                &format!("{route_a}={addr_a}"),
                "--route",
                &format!("{route_b}={addr_b}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn multi-route raknetzip server"),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let _ = srv_a.poll(0);
        let _ = srv_b.poll(0);
        if let Ok(routes) = list_routes(&tunnel_addr, Duration::from_millis(500)) {
            let mut expected = vec![route_a, route_b];
            expected.sort_unstable();
            assert_eq!(routes, expected);
            break;
        }
        assert!(Instant::now() < deadline, "server list_routes timed out");
        thread::sleep(Duration::from_millis(25));
    }

    let _cli_proc = KillOnDrop(
        Command::new(bin)
            .args([
                "client",
                "--tunnel",
                &tunnel_addr,
                "--auto-routes",
                "--codec",
                "zstd",
                "--level",
                "3",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn auto-routes raknetzip client"),
    );

    let local_a: std::net::SocketAddr = format!("127.0.0.1:{route_a}").parse().unwrap();
    let local_b: std::net::SocketAddr = format!("127.0.0.1:{route_b}").parse().unwrap();

    let probe_deadline = Instant::now() + Duration::from_secs(5);
    let mut ready_a = false;
    let mut ready_b = false;
    while !(ready_a && ready_b) {
        let _ = srv_a.poll(0);
        let _ = srv_b.poll(0);
        if !ready_a
            && let Ok(p) = probe_upstream(local_a, Duration::from_millis(250))
        {
            assert_eq!(p.server_guid, guid_a);
            assert_eq!(p.pong_trailer, trailer_a);
            ready_a = true;
        }
        if !ready_b
            && let Ok(p) = probe_upstream(local_b, Duration::from_millis(250))
        {
            assert_eq!(p.server_guid, guid_b);
            assert_eq!(p.pong_trailer, trailer_b);
            ready_b = true;
        }
        assert!(
            Instant::now() < probe_deadline,
            "auto-routes client workers not ready: a={ready_a} b={ready_b}"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Exchange on shard A, then jump to shard B over the same single TCP server port.
    exchange_over_route(&mut srv_a, local_a, guid_a, 0x7777_0000_0000_0001, 100);
    exchange_over_route(&mut srv_b, local_b, guid_b, 0x7777_0000_0000_0002, 200);
}
