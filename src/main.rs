//! `raknetzip` CLI:
//!   raknetzip server --listen 0.0.0.0:19999 (--upstream ADDR:PORT | --route [PORT=]ADDR:PORT ...) [--password PW]
//!   raknetzip client --tunnel HOST:PORT (--listen ADDR:PORT [--route PORT] | --map [LOCAL=]ROUTE ... | --auto-routes) [--bind 127.0.0.1] [--codec zstd|zlib|none] [--level N] [--password PW] [--mtu 1200]
//!   raknetzip bench-capture <packets.jsonl> [--codec zstd|zlib|none] [--level N]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use raknetzip::{
    decode_datagram, list_routes, probe_tunnel, probe_upstream, read_frame, reliability_to_u8,
    u8_to_reliability, wait_connected, write_frame, ClientEvent, CodecKind, Datagram,
    FragmentReassembler, NetEvent, PeerId, RakNetClient, RakNetServer, Reliability, ServerConfig,
    StreamDecoder, StreamEncoder, TunnelFrame, UpstreamProbe, MAXIMUM_MTU_SIZE, TUNNEL_VERSION,
};

const LOOPBACK_PACING_RATE_BYTES_PER_SEC: f64 = 16_000_000.0;
const LOOPBACK_PACING_BURST_CAP_BYTES: f64 = 65_536.0;

struct HighResTimerGuard;

impl HighResTimerGuard {
    fn acquire() -> Self {
        #[cfg(target_os = "windows")]
        unsafe {
            timeBeginPeriod(1);
        }
        Self
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        unsafe {
            timeEndPeriod(1);
        }
    }
}

#[cfg(target_os = "windows")]
#[link(name = "winmm")]
unsafe extern "system" {
    fn timeBeginPeriod(u_period: u32) -> u32;
    fn timeEndPeriod(u_period: u32) -> u32;
}

fn usage() -> &'static str {
    "Usage:
  raknetzip server --listen ADDR:PORT --upstream ADDR:PORT [--password PW]
  raknetzip server --listen ADDR:PORT --route [PORT=]ADDR:PORT [--route ...] [--password PW]
  raknetzip client --listen ADDR:PORT --tunnel HOST:PORT [--route PORT] [--codec zstd|zlib|none] [--level N] [--password PW] [--mtu 1200]
  raknetzip client --tunnel HOST:PORT --auto-routes [--bind 127.0.0.1] [--codec zstd|zlib|none] [--level N] [--password PW] [--mtu 1200]
  raknetzip client --tunnel HOST:PORT --map [LOCAL=]ROUTE [--map ...] [--bind 127.0.0.1] [--codec zstd|zlib|none] [--level N] [--password PW] [--mtu 1200]
  raknetzip bench-capture <packets.jsonl> [--codec zstd|zlib|none] [--level N]"
}

fn parse_flag_value(args: &[String], name: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("{name} requires a value"))?;
            return Ok(Some(val.clone()));
        }
        i += 1;
    }
    Ok(None)
}

fn parse_flag_values(args: &[String], name: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("{name} requires a value"))?;
            out.push(val.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn parse_mtu(args: &[String]) -> Result<u16, String> {
    match parse_flag_value(args, "--mtu")? {
        Some(s) => s
            .parse::<u16>()
            .map_err(|e| format!("invalid --mtu '{s}': {e}")),
        None => Ok(MAXIMUM_MTU_SIZE),
    }
}

fn parse_codec_and_level(args: &[String]) -> Result<(CodecKind, i8), String> {
    let codec = match parse_flag_value(args, "--codec")? {
        Some(s) => CodecKind::parse(&s)?,
        None => CodecKind::Zstd,
    };
    let level = match parse_flag_value(args, "--level")? {
        Some(s) => s
            .parse::<i8>()
            .map_err(|e| format!("invalid --level '{s}': {e}"))?,
        None => codec.default_level(),
    };
    Ok((codec, level))
}

fn parse_route_spec(spec: &str) -> Result<(u16, SocketAddr), String> {
    if let Some((left, right)) = spec.split_once('=') {
        let route: u16 = left
            .parse()
            .map_err(|e| format!("invalid route port '{left}' in --route '{spec}': {e}"))?;
        if route == 0 {
            return Err("route port must be non-zero".to_string());
        }
        let addr: SocketAddr = right
            .parse()
            .map_err(|e| format!("invalid upstream addr '{right}' in --route '{spec}': {e}"))?;
        Ok((route, addr))
    } else {
        let addr: SocketAddr = spec
            .parse()
            .map_err(|e| format!("invalid upstream addr '{spec}' in --route: {e}"))?;
        if addr.port() == 0 {
            return Err("upstream port must be non-zero".to_string());
        }
        Ok((addr.port(), addr))
    }
}

fn parse_map_spec(spec: &str, default_bind: &str) -> Result<(String, u16), String> {
    if let Some((left, right)) = spec.split_once('=') {
        let route: u16 = right
            .parse()
            .map_err(|e| format!("invalid remote route '{right}' in --map '{spec}': {e}"))?;
        let local_addr = if left.contains(':') {
            left.to_string()
        } else {
            let local_port: u16 = left
                .parse()
                .map_err(|e| format!("invalid local port '{left}' in --map '{spec}': {e}"))?;
            format!("{default_bind}:{local_port}")
        };
        Ok((local_addr, route))
    } else {
        let port: u16 = spec
            .parse()
            .map_err(|e| format!("invalid port '{spec}' in --map (expected PORT or LOCAL=ROUTE): {e}"))?;
        Ok((format!("{default_bind}:{port}"), port))
    }
}

struct ServerRoutes {
    routes: BTreeMap<u16, SocketAddr>,
    default_route: u16,
    cached_probes: Mutex<HashMap<u16, (Instant, UpstreamProbe)>>,
}

impl ServerRoutes {
    fn resolve(&self, requested: u16) -> Option<(u16, SocketAddr)> {
        let key = if requested == 0 {
            self.default_route
        } else {
            requested
        };
        self.routes.get(&key).copied().map(|addr| (key, addr))
    }

    fn route_ids(&self) -> Vec<u16> {
        self.routes.keys().copied().collect()
    }

    fn probe_route(&self, requested: u16) -> io::Result<(u16, UpstreamProbe)> {
        let Some((route, upstream)) = self.resolve(requested) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown route {requested}"),
            ));
        };
        let cached = {
            let g = self.cached_probes.lock().unwrap();
            g.get(&route).cloned()
        };
        let need_refresh = cached
            .as_ref()
            .is_none_or(|(ts, _)| ts.elapsed() >= Duration::from_secs(2));
        if need_refresh {
            match probe_upstream(upstream, Duration::from_millis(800)) {
                Ok(p) => {
                    let mut g = self.cached_probes.lock().unwrap();
                    g.insert(route, (Instant::now(), p.clone()));
                    Ok((route, p))
                }
                Err(e) => match cached {
                    Some((_, p)) => Ok((route, p)),
                    None => Err(e),
                },
            }
        } else {
            Ok((route, cached.unwrap().1))
        }
    }
}

fn run_server(args: &[String]) -> Result<(), String> {
    let listen_s =
        parse_flag_value(args, "--listen")?.unwrap_or_else(|| "0.0.0.0:19999".to_string());
    let default_password = parse_flag_value(args, "--password")?.unwrap_or_default();
    let _mtu = parse_mtu(args)?;

    let route_specs = parse_flag_values(args, "--route")?;
    let mut routes = BTreeMap::new();
    let mut default_route: Option<u16> = None;

    if let Some(upstream_s) = parse_flag_value(args, "--upstream")? {
        let upstream: SocketAddr = upstream_s
            .parse()
            .map_err(|e| format!("invalid --upstream {upstream_s}: {e}"))?;
        let r = upstream.port();
        routes.insert(r, upstream);
        default_route = Some(r);
    }
    for spec in &route_specs {
        let (r, addr) = parse_route_spec(spec)?;
        if default_route.is_none() {
            default_route = Some(r);
        }
        routes.insert(r, addr);
    }
    if routes.is_empty() {
        let fallback: SocketAddr = "127.0.0.1:11000".parse().unwrap();
        routes.insert(fallback.port(), fallback);
        default_route = Some(fallback.port());
    }
    let default_route = default_route.unwrap();

    let listener = TcpListener::bind(&listen_s)
        .map_err(|e| format!("failed to bind {listen_s}: {e}"))?;

    let table = Arc::new(ServerRoutes {
        routes,
        default_route,
        cached_probes: Mutex::new(HashMap::new()),
    });

    println!(
        "raknetzip server: listening on tcp://{listen_s} ({} route(s), default={default_route})",
        table.routes.len()
    );
    for (&route, &upstream) in &table.routes {
        match table.probe_route(route) {
            Ok((_, p)) => println!(
                "  route {route} -> udp://{upstream} (server_guid=0x{:016x} trailer={}B)",
                p.server_guid,
                p.pong_trailer.len()
            ),
            Err(_) => println!("  route {route} -> udp://{upstream} (upstream offline, will probe on demand)"),
        }
    }

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept error: {e}");
                continue;
            }
        };
        let peer_addr = stream.peer_addr().ok();
        let table = Arc::clone(&table);
        let default_pw = default_password.as_bytes().to_vec();
        thread::spawn(move || {
            if let Err(e) = handle_server_conn(stream, &table, &default_pw) {
                eprintln!("session {peer_addr:?} ended: {e}");
            }
        });
    }
    Ok(())
}

fn handle_server_conn(
    mut stream: TcpStream,
    table: &Arc<ServerRoutes>,
    default_pw: &[u8],
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let first = read_frame(&mut stream)?;
    match first {
        TunnelFrame::ListRoutesReq => write_frame(
            &mut stream,
            &TunnelFrame::ListRoutesResp {
                routes: table.route_ids(),
            },
        ),
        TunnelFrame::ProbeReq { route } => match table.probe_route(route) {
            Ok((_, p)) => write_frame(
                &mut stream,
                &TunnelFrame::ProbeResp {
                    server_guid: p.server_guid,
                    pong_trailer: p.pong_trailer,
                },
            ),
            Err(e) => write_frame(
                &mut stream,
                &TunnelFrame::HelloErr {
                    reason: e.to_string(),
                },
            ),
        },
        TunnelFrame::HelloReq {
            version,
            codec: codec_id,
            level,
            route,
            client_guid,
            password,
        } => {
            if version != TUNNEL_VERSION {
                let reason = format!(
                    "tunnel version mismatch: client={version}, server={TUNNEL_VERSION}"
                );
                let _ = write_frame(&mut stream, &TunnelFrame::HelloErr { reason: reason.clone() });
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
            let Some(codec) = CodecKind::from_u8(codec_id) else {
                let reason = format!("unsupported codec id {codec_id}");
                let _ = write_frame(&mut stream, &TunnelFrame::HelloErr { reason: reason.clone() });
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            };
            let Some((resolved_route, upstream)) = table.resolve(route) else {
                let reason = format!("unknown route {route}");
                let _ = write_frame(&mut stream, &TunnelFrame::HelloErr { reason: reason.clone() });
                return Err(io::Error::new(io::ErrorKind::NotFound, reason));
            };

            let pw = if password.is_empty() {
                default_pw.to_vec()
            } else {
                password
            };
            let start = Instant::now();
            let mut client = match RakNetClient::connect(upstream, client_guid, pw, 0) {
                Ok(c) => c,
                Err(e) => {
                    let _ = write_frame(
                        &mut stream,
                        &TunnelFrame::HelloErr {
                            reason: e.to_string(),
                        },
                    );
                    return Err(e);
                }
            };
            let server_guid = match wait_connected(&mut client, start, Duration::from_secs(8)) {
                Ok(guid) => guid,
                Err(e) => {
                    let _ = write_frame(
                        &mut stream,
                        &TunnelFrame::HelloErr {
                            reason: e.to_string(),
                        },
                    );
                    return Err(e);
                }
            };
            write_frame(
                &mut stream,
                &TunnelFrame::HelloOk {
                    version: TUNNEL_VERSION,
                    codec: codec as u8,
                    server_guid,
                },
            )?;
            println!(
                "raknetzip server [route={resolved_route}]: connected client_guid=0x{client_guid:016x} server_guid=0x{server_guid:016x} codec={} level={level}",
                codec.as_str()
            );

            let mut reader_stream = stream.try_clone()?;
            reader_stream.set_read_timeout(None)?;
            let (tx_in, rx_in): (Sender<TunnelFrame>, Receiver<TunnelFrame>) = mpsc::channel();
            thread::spawn(move || {
                while let Ok(frame) = read_frame(&mut reader_stream) {
                    let is_disc = matches!(frame, TunnelFrame::Disconnect);
                    if tx_in.send(frame).is_err() || is_disc {
                        break;
                    }
                }
            });

            let _timer_guard = HighResTimerGuard::acquire();
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            let mut encoder = StreamEncoder::new(codec, level)?;
            let mut decoder = StreamDecoder::new(codec)?;
            let mut raw_bytes: u64 = 0;
            let mut wire_bytes: u64 = 0;
            let mut frames_s2c: u64 = 0;
            let mut last_stat = Instant::now();
            let mut last_activity = Instant::now();
            let mut alive = true;

            while alive {
                let mut had_activity = false;
                loop {
                    match rx_in.try_recv() {
                        Ok(TunnelFrame::UserPacket {
                            reliability,
                            channel,
                            orig_len,
                            body,
                        }) => {
                            had_activity = true;
                            let raw = decoder.decode_frame(&body, orig_len as usize)?;
                            let now_ms = start.elapsed().as_millis() as u64;
                            let _ = client.send_user_packet(
                                u8_to_reliability(reliability),
                                channel,
                                &raw,
                                now_ms,
                            );
                        }
                        Ok(TunnelFrame::Disconnect) | Err(TryRecvError::Disconnected) => {
                            let now_ms = start.elapsed().as_millis() as u64;
                            client.disconnect(now_ms);
                            alive = false;
                            break;
                        }
                        Ok(_) => {}
                        Err(TryRecvError::Empty) => break,
                    }
                }
                if !alive {
                    break;
                }

                let now_ms = start.elapsed().as_millis() as u64;
                for ev in client.poll(now_ms) {
                    had_activity = true;
                    match ev {
                        ClientEvent::UserPacket {
                            reliability,
                            channel,
                            payload,
                        } => {
                            let orig_len = payload.len();
                            let body = encoder.encode_frame(&payload)?;
                            raw_bytes += orig_len as u64;
                            wire_bytes += body.len() as u64;
                            frames_s2c += 1;
                            let frame = TunnelFrame::UserPacket {
                                reliability: reliability_to_u8(reliability),
                                channel,
                                orig_len: orig_len as u32,
                                body,
                            };
                            if write_frame(&mut stream, &frame).is_err() {
                                client.disconnect(now_ms);
                                alive = false;
                                break;
                            }
                        }
                        ClientEvent::Disconnected { reason } => {
                            println!(
                                "raknetzip server [route={resolved_route}]: upstream disconnected ({reason})"
                            );
                            let _ = write_frame(&mut stream, &TunnelFrame::Disconnect);
                            alive = false;
                            break;
                        }
                        ClientEvent::Connected { .. } => {}
                    }
                }

                if last_stat.elapsed() >= Duration::from_secs(5) {
                    if raw_bytes > 0 {
                        let secs = last_stat.elapsed().as_secs_f64();
                        let save = (1.0 - wire_bytes as f64 / raw_bytes as f64) * 100.0;
                        println!(
                            "raknetzip server stats [route={resolved_route}]: raw={:.1}KB/s tunnel={:.1}KB/s save={save:.1}% frames={frames_s2c}",
                            raw_bytes as f64 / 1024.0 / secs,
                            wire_bytes as f64 / 1024.0 / secs,
                        );
                        raw_bytes = 0;
                        wire_bytes = 0;
                        frames_s2c = 0;
                    }
                    last_stat = Instant::now();
                }

                if had_activity {
                    last_activity = Instant::now();
                }
                if last_activity.elapsed() < Duration::from_millis(4) {
                    thread::yield_now();
                } else {
                    thread::sleep(Duration::from_millis(1));
                }
            }
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected initial tunnel frame: {other:?}"),
        )),
    }
}

struct ClientPeerBridge {
    tx_out: Sender<TunnelFrame>,
    rx_in: Receiver<TunnelFrame>,
    encoder: StreamEncoder,
    decoder: StreamDecoder,
    pending_s2c: VecDeque<(Reliability, u8, Vec<u8>)>,
    tx_budget_bytes: f64,
    tunnel_bytes: u64,
    raw_bytes: u64,
    frames_s2c: u64,
    last_rx: Option<Instant>,
    rx_dts_ms: Vec<f64>,
    decode_ms_sum: f64,
    paced_waits: u64,
}

#[derive(Clone)]
struct ClientRouteConfig {
    listen_addr: String,
    tunnel_addr: String,
    route: u16,
    password: Vec<u8>,
    mtu: u16,
    codec: CodecKind,
    level: i8,
}

fn run_client(args: &[String]) -> Result<(), String> {
    let _timer_guard = HighResTimerGuard::acquire();
    let tunnel_addr =
        parse_flag_value(args, "--tunnel")?.ok_or("--tunnel HOST:PORT is required")?;
    let bind_ip = parse_flag_value(args, "--bind")?.unwrap_or_else(|| "127.0.0.1".to_string());
    let password = parse_flag_value(args, "--password")?
        .unwrap_or_default()
        .into_bytes();
    let mtu = parse_mtu(args)?;
    let (codec, level) = parse_codec_and_level(args)?;

    let auto_routes = has_flag(args, "--auto-routes");
    let map_specs = parse_flag_values(args, "--map")?;

    let mut targets: Vec<(String, u16)> = Vec::new();
    if auto_routes {
        let routes = list_routes(&tunnel_addr, Duration::from_secs(5))
            .map_err(|e| format!("failed to query routes from {tunnel_addr}: {e}"))?;
        if routes.is_empty() {
            return Err(format!("server {tunnel_addr} reported zero routes"));
        }
        println!(
            "raknetzip client: discovered {} route(s) from {tunnel_addr}: {:?}",
            routes.len(),
            routes
        );
        for r in routes {
            targets.push((format!("{bind_ip}:{r}"), r));
        }
    } else if !map_specs.is_empty() {
        for spec in &map_specs {
            targets.push(parse_map_spec(spec, &bind_ip)?);
        }
    } else {
        let listen_s = parse_flag_value(args, "--listen")?
            .unwrap_or_else(|| format!("{bind_ip}:10999"));
        let route = match parse_flag_value(args, "--route")? {
            Some(s) => s
                .parse::<u16>()
                .map_err(|e| format!("invalid --route '{s}': {e}"))?,
            None => 0,
        };
        targets.push((listen_s, route));
    }

    if targets.len() == 1 {
        let (listen_addr, route) = targets.pop().unwrap();
        return run_client_route_worker(ClientRouteConfig {
            listen_addr,
            tunnel_addr,
            route,
            password,
            mtu,
            codec,
            level,
        });
    }

    let mut handles = Vec::with_capacity(targets.len());
    for (listen_addr, route) in targets {
        let cfg = ClientRouteConfig {
            listen_addr,
            tunnel_addr: tunnel_addr.clone(),
            route,
            password: password.clone(),
            mtu,
            codec,
            level,
        };
        handles.push(thread::spawn(move || {
            if let Err(e) = run_client_route_worker(cfg) {
                eprintln!("raknetzip client worker error: {e}");
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

fn run_client_route_worker(cfg: ClientRouteConfig) -> Result<(), String> {
    let route_label = if cfg.route == 0 {
        "default".to_string()
    } else {
        cfg.route.to_string()
    };
    let (server_guid, pong_trailer) =
        probe_tunnel(&cfg.tunnel_addr, cfg.route, Duration::from_secs(5)).map_err(|e| {
            format!(
                "failed to probe tunnel {} (route={route_label}): {e}",
                cfg.tunnel_addr
            )
        })?;
    println!(
        "raknetzip client [route={route_label}]: probed {} server_guid=0x{server_guid:016x} trailer={}B codec={} level={}",
        cfg.tunnel_addr,
        pong_trailer.len(),
        cfg.codec.as_str(),
        cfg.level
    );

    let mut config = ServerConfig::default();
    config.server_guid = server_guid;
    config.pong_trailer = pong_trailer;
    config.max_connections = 8;
    config.mtu = cfg.mtu;
    config.retransmit_after = 120;

    let mut server = RakNetServer::bind(&cfg.listen_addr, config)
        .map_err(|e| format!("bind {}: {e}", cfg.listen_addr))?;
    println!(
        "raknetzip client [route={route_label}]: listening on udp://{}",
        cfg.listen_addr
    );

    let start = Instant::now();
    let mut bridges: HashMap<PeerId, ClientPeerBridge> = HashMap::new();
    let mut last_probe = Instant::now();
    let mut last_stat = Instant::now();
    let mut last_loop = Instant::now();
    let mut last_activity = Instant::now();

    loop {
        let loop_now = Instant::now();
        let dt_secs = loop_now
            .duration_since(last_loop)
            .as_secs_f64()
            .min(0.05);
        last_loop = loop_now;

        let mut had_activity = false;
        let now_ms = start.elapsed().as_millis() as u64;
        for ev in server.poll(now_ms) {
            had_activity = true;
            match ev {
                NetEvent::PeerConnected { peer_id } => {
                    println!("raknetzip client [route={route_label}]: peer connected {peer_id}");
                    match open_client_bridge(
                        &cfg.tunnel_addr,
                        cfg.route,
                        peer_id.0,
                        &cfg.password,
                        cfg.codec,
                        cfg.level,
                    ) {
                        Ok(bridge) => {
                            bridges.insert(peer_id, bridge);
                        }
                        Err(e) => {
                            eprintln!(
                                "raknetzip client [route={route_label}]: failed to open tunnel for {peer_id}: {e}"
                            );
                            server.disconnect_peer(peer_id);
                        }
                    }
                }
                NetEvent::PeerDisconnected { peer_id } => {
                    println!(
                        "raknetzip client [route={route_label}]: peer disconnected {peer_id}"
                    );
                    if let Some(b) = bridges.remove(&peer_id) {
                        let _ = b.tx_out.send(TunnelFrame::Disconnect);
                    }
                }
                NetEvent::UserPacket {
                    peer_id,
                    reliability,
                    channel,
                    payload,
                } => {
                    if let Some(b) = bridges.get_mut(&peer_id) {
                        match b.encoder.encode_frame(&payload) {
                            Ok(body) => {
                                let _ = b.tx_out.send(TunnelFrame::UserPacket {
                                    reliability: reliability_to_u8(reliability),
                                    channel,
                                    orig_len: payload.len() as u32,
                                    body,
                                });
                            }
                            Err(e) => {
                                eprintln!(
                                    "raknetzip client [route={route_label}]: c2s encode error: {e}"
                                );
                                server.disconnect_peer(peer_id);
                            }
                        }
                    }
                }
            }
        }

        let mut to_disconnect = Vec::new();
        let mut any_pending = false;
        for (&peer_id, b) in bridges.iter_mut() {
            b.tx_budget_bytes = (b.tx_budget_bytes + dt_secs * LOOPBACK_PACING_RATE_BYTES_PER_SEC)
                .min(LOOPBACK_PACING_BURST_CAP_BYTES);
            loop {
                match b.rx_in.try_recv() {
                    Ok(TunnelFrame::UserPacket {
                        reliability,
                        channel,
                        orig_len,
                        body,
                    }) => {
                        had_activity = true;
                        let rx_now = Instant::now();
                        if orig_len >= 1024 {
                            if let Some(prev) = b.last_rx.replace(rx_now) {
                                b.rx_dts_ms
                                    .push(rx_now.duration_since(prev).as_secs_f64() * 1000.0);
                            }
                        }
                        b.tunnel_bytes += body.len() as u64;
                        let dec_t0 = Instant::now();
                        match b.decoder.decode_frame(&body, orig_len as usize) {
                            Ok(raw) => {
                                b.decode_ms_sum += dec_t0.elapsed().as_secs_f64() * 1000.0;
                                b.raw_bytes += raw.len() as u64;
                                b.frames_s2c += 1;
                                b.pending_s2c
                                    .push_back((u8_to_reliability(reliability), channel, raw));
                            }
                            Err(e) => {
                                eprintln!(
                                    "raknetzip client [route={route_label}]: decode error: {e}"
                                );
                                to_disconnect.push(peer_id);
                                break;
                            }
                        }
                    }
                    Ok(TunnelFrame::Disconnect) | Err(TryRecvError::Disconnected) => {
                        to_disconnect.push(peer_id);
                        break;
                    }
                    Ok(_) => {}
                    Err(TryRecvError::Empty) => break,
                }
            }
            while let Some(front) = b.pending_s2c.front() {
                let cost = front.2.len() as f64;
                let can_send = b.tx_budget_bytes >= cost
                    || (cost > LOOPBACK_PACING_BURST_CAP_BYTES
                        && b.tx_budget_bytes >= LOOPBACK_PACING_BURST_CAP_BYTES);
                if !can_send {
                    b.paced_waits += 1;
                    break;
                }
                let (rel, channel, payload) = b.pending_s2c.pop_front().unwrap();
                b.tx_budget_bytes = (b.tx_budget_bytes - cost).max(0.0);
                let _ = server.send_user_packet(peer_id, rel, channel, &payload);
                had_activity = true;
            }
            if !b.pending_s2c.is_empty() {
                any_pending = true;
            }
        }
        for peer_id in to_disconnect {
            bridges.remove(&peer_id);
            server.disconnect_peer(peer_id);
        }

        if bridges.is_empty() && last_probe.elapsed() >= Duration::from_secs(5) {
            if let Ok((_guid, trailer)) =
                probe_tunnel(&cfg.tunnel_addr, cfg.route, Duration::from_millis(800))
            {
                server.set_pong_trailer(trailer);
            }
            last_probe = Instant::now();
        }
        if last_stat.elapsed() >= Duration::from_secs(5) {
            let secs = last_stat.elapsed().as_secs_f64();
            for (&peer_id, b) in bridges.iter_mut() {
                if b.raw_bytes > 0 {
                    let save = (1.0 - b.tunnel_bytes as f64 / b.raw_bytes as f64) * 100.0;
                    let (dt_p50, dt_p95, dt_max) = if !b.rx_dts_ms.is_empty() {
                        b.rx_dts_ms
                            .sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                        let n = b.rx_dts_ms.len();
                        (
                            b.rx_dts_ms[n / 2],
                            b.rx_dts_ms[(n * 95) / 100],
                            b.rx_dts_ms[n - 1],
                        )
                    } else {
                        (0.0, 0.0, 0.0)
                    };
                    let dec_avg = if b.frames_s2c > 0 {
                        b.decode_ms_sum / b.frames_s2c as f64
                    } else {
                        0.0
                    };
                    println!(
                        "raknetzip client stats [route={route_label}] ({peer_id}): tunnel={:.1}KB/s raw={:.1}KB/s save={save:.1}% frames={} dt_ms(p50={dt_p50:.1} p95={dt_p95:.1} max={dt_max:.1}) dec_avg={dec_avg:.2}ms paced={}",
                        b.tunnel_bytes as f64 / 1024.0 / secs,
                        b.raw_bytes as f64 / 1024.0 / secs,
                        b.frames_s2c,
                        b.paced_waits,
                    );
                    b.tunnel_bytes = 0;
                    b.raw_bytes = 0;
                    b.frames_s2c = 0;
                    b.rx_dts_ms.clear();
                    b.decode_ms_sum = 0.0;
                    b.paced_waits = 0;
                }
            }
            last_stat = Instant::now();
        }

        if had_activity {
            last_activity = Instant::now();
        }
        if any_pending || last_activity.elapsed() < Duration::from_millis(4) {
            thread::yield_now();
        } else if !bridges.is_empty() {
            thread::sleep(Duration::from_millis(1));
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

fn open_client_bridge(
    tunnel_addr: &str,
    route: u16,
    client_guid: u64,
    password: &[u8],
    codec: CodecKind,
    level: i8,
) -> io::Result<ClientPeerBridge> {
    let mut stream = TcpStream::connect(tunnel_addr)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write_frame(
        &mut stream,
        &TunnelFrame::HelloReq {
            version: TUNNEL_VERSION,
            codec: codec as u8,
            level,
            route,
            client_guid,
            password: password.to_vec(),
        },
    )?;
    match read_frame(&mut stream)? {
        TunnelFrame::HelloOk {
            version,
            codec: server_codec,
            ..
        } => {
            if version != TUNNEL_VERSION || server_codec != codec as u8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "tunnel hello mismatch: server version={version} codec={server_codec}"
                    ),
                ));
            }
        }
        TunnelFrame::HelloErr { reason } => {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, reason));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected tunnel hello reply: {other:?}"),
            ));
        }
    }
    let mut writer_stream = stream.try_clone()?;
    stream.set_read_timeout(None)?;
    let (tx_out, rx_out): (Sender<TunnelFrame>, Receiver<TunnelFrame>) = mpsc::channel();
    let (tx_in, rx_in): (Sender<TunnelFrame>, Receiver<TunnelFrame>) = mpsc::channel();
    thread::spawn(move || {
        while let Ok(frame) = rx_out.recv() {
            let is_disc = matches!(frame, TunnelFrame::Disconnect);
            if write_frame(&mut writer_stream, &frame).is_err() || is_disc {
                break;
            }
        }
    });
    thread::spawn(move || {
        while let Ok(frame) = read_frame(&mut stream) {
            let is_disc = matches!(frame, TunnelFrame::Disconnect);
            if tx_in.send(frame).is_err() || is_disc {
                break;
            }
        }
    });
    Ok(ClientPeerBridge {
        tx_out,
        rx_in,
        encoder: StreamEncoder::new(codec, level)?,
        decoder: StreamDecoder::new(codec)?,
        pending_s2c: VecDeque::new(),
        tx_budget_bytes: LOOPBACK_PACING_BURST_CAP_BYTES,
        tunnel_bytes: 0,
        raw_bytes: 0,
        frames_s2c: 0,
        last_rx: None,
        rx_dts_ms: Vec::new(),
        decode_ms_sum: 0.0,
        paced_waits: 0,
    })
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn json_extract_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn run_bench_capture(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .filter(|s| !s.starts_with("--"))
        .ok_or("bench-capture requires <packets.jsonl>")?;
    let (codec, level) = parse_codec_and_level(&args[1..])?;
    let file = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let reader = BufReader::new(file);

    let mut reassembler = FragmentReassembler::with_limits(1024, 2 * 1024 * 1024, 256);
    let mut seen_seqs = HashSet::new();
    let mut encoder = StreamEncoder::new(codec, level).map_err(|e| e.to_string())?;
    let mut decoder = StreamDecoder::new(codec).map_err(|e| e.to_string())?;

    let mut msgs_tested: u64 = 0;
    let mut mismatches: u64 = 0;
    let mut raw_total: u64 = 0;
    let mut enc_total: u64 = 0;
    let mut enc_time = Duration::ZERO;
    let mut dec_time = Duration::ZERO;

    for line in reader.lines() {
        let line = line.map_err(|e| format!("read line: {e}"))?;
        if json_extract_str(&line, "dir") != Some("s2c") {
            continue;
        }
        let Some(hex) = json_extract_str(&line, "hex") else {
            continue;
        };
        let Some(raw_dg) = hex_decode(hex) else {
            continue;
        };
        if raw_dg.is_empty() || (raw_dg[0] & 0x80) == 0 || (raw_dg[0] & 0x60) != 0 {
            continue;
        }
        let Ok(Datagram::Data {
            sequence_number,
            packets,
            ..
        }) = decode_datagram(&raw_dg)
        else {
            continue;
        };
        if !seen_seqs.insert(sequence_number) {
            continue;
        }
        for pkt in packets {
            let Ok(Some(msg)) = reassembler.push(pkt) else {
                continue;
            };
            if msg.payload.is_empty() || msg.payload[0] < 0x86 {
                continue;
            }
            let t0 = Instant::now();
            let encoded = encoder
                .encode_frame(&msg.payload)
                .map_err(|e| format!("encode error: {e}"))?;
            enc_time += t0.elapsed();

            let t1 = Instant::now();
            let decoded = decoder
                .decode_frame(&encoded, msg.payload.len())
                .map_err(|e| format!("decode error: {e}"))?;
            dec_time += t1.elapsed();

            if decoded != msg.payload {
                mismatches += 1;
            }
            raw_total += msg.payload.len() as u64;
            enc_total += encoded.len() as u64;
            msgs_tested += 1;
        }
    }

    let save_pct = if raw_total > 0 {
        (1.0 - enc_total as f64 / raw_total as f64) * 100.0
    } else {
        0.0
    };
    let ratio = if enc_total > 0 {
        raw_total as f64 / enc_total as f64
    } else {
        0.0
    };
    let enc_ms = if msgs_tested > 0 {
        enc_time.as_secs_f64() * 1000.0 / msgs_tested as f64
    } else {
        0.0
    };
    let dec_ms = if msgs_tested > 0 {
        dec_time.as_secs_f64() * 1000.0 / msgs_tested as f64
    } else {
        0.0
    };
    println!("=== raknetzip bench-capture ===");
    println!("file:        {path}");
    println!("codec:       {} (level={level})", codec.as_str());
    println!("messages:    {msgs_tested} (mismatches={mismatches})");
    println!(
        "raw total:   {:.2} MB ({raw_total} B)",
        raw_total as f64 / 1024.0 / 1024.0
    );
    println!(
        "compressed:  {:.2} MB ({enc_total} B)",
        enc_total as f64 / 1024.0 / 1024.0
    );
    println!("savings:     {save_pct:.2}% ({ratio:.2}x smaller)");
    println!("latency:     encode={enc_ms:.3} ms/msg, decode={dec_ms:.3} ms/msg");
    if mismatches > 0 {
        return Err(format!("{mismatches} bit-exact mismatches detected"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("server") => run_server(&args[1..]),
        Some("client") => run_client(&args[1..]),
        Some("bench-capture") => run_bench_capture(&args[1..]),
        _ => {
            eprintln!("{}", usage());
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
