# RakNetZip

[English](README.md) | [简体中文](README_zh.md)

A lightweight, **game-agnostic**, zero-mod transparent streaming compression tunnel for **RakNet 4.x** UDP games.

RakNetZip sits transparently between an unmodified RakNet 4.x client and server, reassembling RakNet user messages (`id >= 0x86`), compressing them losslessly across consecutive frames over a single `TCP_NODELAY` tunnel using **Zstd** (default, 512 KiB sliding window) or **Zlib (`zlib-rs`)**, and re-emitting the exact original bytes on the far end.

- **Zero game-specific data structures** — only standard RakNet 4.x framing, reliability, and generic streaming compression.
- **100% bit-exact lossless** — every application byte arrives untouched (`0` mismatches verified over `180+ MiB` of live traffic).
- **Single-port multi-route (`--route` / `--auto-routes`)** — serve an entire multi-shard cluster (e.g. Master + Caves + extra worlds) through **one TCP port**, and auto-bind every shard port on the client with a single command.
- **No mods, no DLL injection, no game patching** — pure network-layer proxy.
- **Sub-0.1 ms codec latency** — `0.075 ms` encode / `0.016 ms` decode per message with Zstd level 3 (`~1.6 MB` release binary).
- **Cross-platform** — Linux, macOS, and Windows (automatically enables `timeBeginPeriod(1)` on Windows to prevent 15.6 ms timer jitter).

---

## Architecture

### Single-Route Mode

```mermaid
flowchart LR
    C["Game Client"] <-->|"UDP / RakNet"| RC["raknetzip client"]
    RC <==>|"TCP_NODELAY + Streaming Zstd / Zlib"| RS["raknetzip server"]
    RS <-->|"UDP / RakNet"| S["Game Server"]
```

### Multi-Shard / Multi-Route Mode (Single Server TCP Port)

```mermaid
flowchart LR
    C["Game Client"]

    subgraph Local["Client Machine (--auto-routes)"]
        RC["raknetzip client"]
    end

    subgraph Remote["Server Machine (Single TCP Port :19999)"]
        RS["raknetzip server"]
        S1["Shard 1 (UDP :10999)"]
        S2["Shard 2 (UDP :11000)"]
        S3["Shard 3 (UDP :11001)"]
    end

    C <-->|"UDP 127.0.0.1:10999"| RC
    C <-->|"UDP 127.0.0.1:11000"| RC
    C <-->|"UDP 127.0.0.1:11001"| RC

    RC <==>|"TCP :19999 (Zstd / Zlib)"| RS

    RS <-->|"route 10999"| S1
    RS <-->|"route 11000"| S2
    RS <-->|"route 11001"| S3
```

- **Server GUID & LAN trailer preservation**: every route mirrors its upstream server's exact `server_guid` and optional LAN `UnconnectedPong` trailer, so LAN server browsers and upper-layer GUID checks work unmodified.
- **Zero artificial frame delay**: tunnel frames are coalesced into a single `write_all` under `TCP_NODELAY`, and standard frames (`<= 64 KiB`) are emitted atomically with `0 ms` pacing delay; a gentle burst guard only activates on back-to-back `> 64 KiB` bursts (such as initial map downloads) to protect OS loopback UDP buffers.

---

## Performance Benchmarks

All measurements were taken with `target/release/raknetzip bench-capture` on Apple Silicon (M-series, single-threaded, `lto = "thin"`, binary size `1.6 MB`) against real 15 Hz, 1,600-entity live RakNet 4.x gameplay captures — verifying **bit-exact equality on every single message (`mismatches = 0`)**.

### 1. Codec & Level Comparison (`1,381` messages, `36.31 MiB` raw)

| Codec & Level | Sliding Window | Raw Size | Compressed | Bandwidth Saved | Compression Ratio | Encode Latency | Decode Latency | Mismatches |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `none` (passthrough) | — | 36.31 MiB | 36.31 MiB | 0.00% | 1.00× | 0.000 ms/msg | 0.001 ms/msg | 0 |
| `zlib` (`level=1`, `zlib-rs`) | 32 KiB | 36.31 MiB | 18.88 MiB | 48.00% | 1.92× | 0.081 ms/msg | 0.036 ms/msg | 0 |
| `zlib` (`level=6`, `zlib-rs`) | 32 KiB | 36.31 MiB | 16.99 MiB | 53.21% | 2.14× | 0.218 ms/msg | 0.036 ms/msg | 0 |
| `zstd` (`level=1`) | 512 KiB | 36.31 MiB | 16.15 MiB | 55.51% | 2.25× | **0.039 ms/msg** | **0.015 ms/msg** | 0 |
| **`zstd` (`level=3`, default)** | **512 KiB** | **36.31 MiB** | **15.01 MiB** | **58.64%** | **2.42×** | **0.075 ms/msg** | **0.016 ms/msg** | **0** |
| `zstd` (`level=6`) | 512 KiB | 36.31 MiB | **14.46 MiB** | **60.17%** | **2.51×** | 0.162 ms/msg | 0.016 ms/msg | 0 |

### 2. Long-Run High-Density Capture (`4,241` messages, `144.27 MiB` raw, 17.6 min / 39 waves)

| Codec & Level | Raw Size | Compressed | Bandwidth Saved | Compression Ratio | Encode Latency | Decode Latency | Equivalent 15 Hz Rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| Uncompressed UDP | 144.27 MiB | 144.27 MiB | — | 1.00× | — | — | ~650 KB/s (5.20 Mbps) |
| **`zstd` (`level=3`)** | 144.27 MiB | **61.86 MiB** | **57.12%** | **2.33×** | 0.098 ms/msg | 0.021 ms/msg | **~279 KB/s (2.23 Mbps)** |
| `zlib` (`level=1`) | 144.27 MiB | 77.47 MiB | 46.30% | 1.86× | 0.099 ms/msg | 0.047 ms/msg | ~349 KB/s (2.79 Mbps) |

### 3. Resource & Latency Budget

- **CPU overhead**: at 15 Hz (`66.67 ms` frame budget), `zstd` level 3 spends **~0.10 ms** encoding on the server (`< 0.15%` of one core) and **~0.02 ms** decoding on the client (`< 0.03%` of one core).
- **Memory per active session**: ~1.5 MiB for `zstd` (two 512 KiB streaming windows + buffers) or ~256 KiB for `zlib`.
- **Why ~57–60% rather than 85%+?** Because RakNetZip is strictly game-agnostic and 100% lossless, it does not perform domain-specific bit-realignment, float quantization, or schema-level delta coding. In exchange, it works with any RakNet 4.x payload without breaking on game updates.

---

## Build

Requires Rust `1.89+`:

```sh
cargo build --release
```

Run all 34 unit tests + 4 full-loopback integration tests (`zstd`, `zlib`, `none`, and multi-route `--auto-routes`):

```sh
cargo test
```

---

## Quick Start

### Single-Server Setup

1. **Server machine** (TCP and UDP ports do not conflict, so you may even reuse the same port number):
   ```sh
   raknetzip server --listen 0.0.0.0:19999 --upstream 127.0.0.1:10999
   ```
2. **Client machine**:
   ```sh
   raknetzip client --listen 127.0.0.1:10999 --tunnel <SERVER_IP>:19999
   ```
3. Connect your unmodified game client to `127.0.0.1:10999`.

### Multi-Shard / Multi-World Setup (1 Server TCP Port)

1. **Server machine** — expose all shard UDP ports through one TCP port (`19999`):
   ```sh
   raknetzip server --listen 0.0.0.0:19999 \
     --route 10999=127.0.0.1:10999 \
     --route 11000=127.0.0.1:11000 \
     --route 11001=127.0.0.1:11001
   ```
   *(Shorthand `--route 127.0.0.1:10999 --route 127.0.0.1:11000` also works and uses each upstream's port as its route ID.)*

2. **Client machine** — discover all routes automatically and bind matching local ports:
   ```sh
   raknetzip client --tunnel <SERVER_IP>:19999 --auto-routes
   ```
   Or map routes explicitly with `--map`:
   ```sh
   raknetzip client --tunnel <SERVER_IP>:19999 \
     --map 10999=10999 --map 11000=11000 --map 11001=11001
   ```

> **Multi-shard migration note**: When a game server instructs a client to migrate to another shard on `<ip>:<shard_port>`, the client automatically hits `raknetzip client` on `127.0.0.1:<shard_port>` whenever the server advertises `127.0.0.1` (standard for co-located LAN/offline clusters, since `raknetzip server` connects from `127.0.0.1`). On public servers that advertise a public IP for shard jumps, either keep the shard's UDP port open as a seamless direct fallback, or redirect proxy-origin (`127.0.0.1`) client migrations to `127.0.0.1:<shard_port>` on the server side.

### Benchmark Your Own Capture

```sh
raknetzip bench-capture packets.jsonl --codec zstd --level 3
```

---

## CLI Reference

| Subcommand | Flag | Default | Description |
|---|---|---|---|
| `server` | `--listen ADDR:PORT` | `0.0.0.0:19999` | TCP tunnel listen address |
| `server` | `--upstream ADDR:PORT` | `127.0.0.1:11000` | Single-route upstream RakNet UDP server |
| `server` | `--route [PORT=]ADDR:PORT` | *(repeatable)* | Register a logical route port -> upstream UDP address |
| `server` | `--password PW` | *(empty)* | Default RakNet connection password |
| `client` | `--tunnel HOST:PORT` | *(required)* | Remote `raknetzip server` TCP address |
| `client` | `--listen ADDR:PORT` | `127.0.0.1:10999` | Local UDP listen address (single-route mode) |
| `client` | `--route PORT` | `0` (server default) | Target route port in single-route mode |
| `client` | `--auto-routes` | `false` | Query all server routes and bind `bind_ip:<route>` locally |
| `client` | `--map [LOCAL=]ROUTE` | *(repeatable)* | Map local UDP port (or `IP:PORT`) to a remote route port |
| `client` | `--bind IP` | `127.0.0.1` | Local bind IP used with `--auto-routes` / `--map` |
| `client` | `--codec NAME` | `zstd` | `zstd`, `zlib`, or `none` |
| `client` | `--level N` | `3` (zstd) / `1` (zlib) | Compression level (`1..=19` zstd, `1..=9` zlib) |
| `client` | `--password PW` | *(empty)* | RakNet connection password |
| `client` | `--mtu N` | `1200` | Local RakNet server MTU |
| `bench-capture` | `<packets.jsonl>` | *(required)* | JSONL packet capture (`dir`, `hex` fields) |

---

## Tunnel Protocol (v2)

Every TCP frame is length-prefixed (`[u32_le len][u8 kind][payload...]`) and emitted in one coalesced `write_all`:

| Kind | Name | Payload |
|---:|---|---|
| `0x01` | `ProbeReq` | `route: u16_le` (`0` = default) |
| `0x02` | `ProbeResp` | `server_guid: u64_le`, `pong_trailer: [u8]` |
| `0x03` | `HelloReq` | `version: u8`, `codec: u8`, `level: i8`, `route: u16_le`, `client_guid: u64_le`, `pw_len: u16_le`, `password` |
| `0x04` | `HelloOk` | `version: u8`, `codec: u8`, `server_guid: u64_le` |
| `0x05` | `HelloErr` | `reason: utf8` |
| `0x06` | `ListRoutesReq` | *(empty)* |
| `0x07` | `ListRoutesResp` | `count: u16_le`, `routes: [u16_le; count]` |
| `0x10` | `UserPacket` | `reliability: u8`, `channel: u8`, `orig_len: u32_le`, `compressed_body: [u8]` |
| `0x12` | `Disconnect` | *(empty)* |

---

## Live Telemetry

Every 5 seconds while traffic is flowing, `raknetzip client` logs per-route diagnostics:

```text
raknetzip client stats [route=10999] (6b1d19ccaa5dfa0b): tunnel=278.4KB/s raw=651.2KB/s save=57.2% frames=75 dt_ms(p50=66.6 p95=68.5 max=69.2) dec_avg=0.02ms paced=0
```

- `save`: live bandwidth reduction over the last 5 seconds.
- `dt_ms`: inter-arrival interval for `>= 1 KiB` frames (`p50`, `p95`, `max`), making network jitter immediately visible.
- `dec_avg`: average streaming decompression time per frame.
- `paced`: loop iterations where a `> 64 KiB` burst waited for the loopback burst guard (`0` during steady-state play).

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
