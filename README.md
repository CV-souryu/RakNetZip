# RakNetZip

A lightweight, **game-agnostic**, zero-mod transparent streaming compression tunnel for **RakNet 4.x** UDP games.

RakNetZip sits transparently between an unmodified game client and an unmodified game server, reassembling RakNet user messages (`id >= 0x86`), compressing them losslessly across consecutive frames over a single `TCP_NODELAY` tunnel using **Zstd** (default) or **Zlib (`zlib-rs`)**, and re-emitting the exact original bytes on the far end.

- **Zero game-specific data structures** — contains only standard RakNet 4.x framing, reliability, and generic streaming compression.
- **Bit-exact lossless** — every application byte arrives unmodified.
- **No mods, no DLL injection, no game patching** — pure network-layer proxy.
- **Sub-millisecond latency** — `0.081 ms` encode / `0.018 ms` decode per message with Zstd level 3.
- **Cross-platform** — single static binary for Linux, macOS, and Windows (includes `timeBeginPeriod(1)` on Windows to avoid 15.6 ms timer stutter).

## Architecture

```text
[ Game Client ] --(UDP/RakNet)--> [ raknetzip client ]
                                          |
                          TCP_NODELAY + Streaming Zstd/Zlib
                        (independent s2c/c2s sliding windows)
                                          |
[ Game Server ] <--(UDP/RakNet)-- [ raknetzip server ]
```

- **Server GUID & LAN trailer preservation**: `raknetzip client` probes the tunnel and mirrors the exact `server_guid` and optional LAN `UnconnectedPong` trailer on its local UDP listener, so LAN discovery and upper-layer session GUID checks work unchanged.
- **Atomic low-latency writes**: tunnel headers and payloads are coalesced into a single `write_all` call under `TCP_NODELAY`, and standard frames (`<= 64 KiB`) are emitted atomically with zero artificial pacing delay.

## Real-World Benchmark

Measured with `raknetzip bench-capture` on a real 1,600-entity live RakNet 4.x capture (`1,381` server-to-client messages, `36.31 MiB` raw, `0` bit-exact mismatches):

| Codec | Raw | Compressed | Bandwidth Saved | Ratio | Encode | Decode |
|---|---:|---:|---:|---:|---:|---:|
| **`zstd` (level 3, default)** | 36.31 MiB | **15.01 MiB** | **58.64%** | **2.42×** | 0.081 ms/msg | 0.018 ms/msg |
| `zstd` (level 1) | 36.31 MiB | 16.15 MiB | 55.51% | 2.25× | 0.039 ms/msg | 0.015 ms/msg |
| `zlib` (level 1, `zlib-rs`) | 36.31 MiB | 18.88 MiB | 48.00% | 1.92× | 0.075 ms/msg | 0.035 ms/msg |

> Note: Why ~58% rather than 85%+? Generic byte-level compression cannot perform domain-specific bit-alignment, float quantization, or schema-aware delta coding — in exchange, RakNetZip remains 100% lossless and game-agnostic.

## Build

Requires Rust `1.89+`:

```sh
cargo build --release
```

Run unit & full-loopback integration tests (`zstd`, `zlib`, and `none`):

```sh
cargo test
```

## Quick Start

### 1. On the server machine

Forward TCP port `19999` to your local RakNet UDP server (e.g. `127.0.0.1:11000`):

```sh
raknetzip server --listen 0.0.0.0:19999 --upstream 127.0.0.1:11000
```

### 2. On the client machine

Start the local UDP proxy pointing at the server's RakNetZip TCP port:

```sh
raknetzip client --listen 127.0.0.1:10999 --tunnel <SERVER_IP>:19999
```

Then connect your unmodified game client to `127.0.0.1:10999`.

### 3. Benchmark your own capture

```sh
raknetzip bench-capture packets.jsonl --codec zstd --level 3
```

## CLI Options

| Subcommand | Flag | Default | Description |
|---|---|---|---|
| `server` | `--listen ADDR:PORT` | `0.0.0.0:19999` | TCP tunnel listen address |
| `server` | `--upstream ADDR:PORT` | `127.0.0.1:11000` | Upstream RakNet UDP server |
| `server` | `--password PW` | *(empty)* | Default RakNet connection password |
| `server` | `--mtu N` | `1200` | Reserved MTU setting |
| `client` | `--listen ADDR:PORT` | `127.0.0.1:10999` | Local UDP listen address for game client |
| `client` | `--tunnel HOST:PORT` | *(required)* | Remote `raknetzip server` TCP address |
| `client` | `--codec NAME` | `zstd` | `zstd`, `zlib`, or `none` |
| `client` | `--level N` | `3` (zstd) / `1` (zlib) | Compression level (`1..=19` zstd, `1..=9` zlib) |
| `client` | `--password PW` | *(empty)* | RakNet connection password |
| `client` | `--mtu N` | `1200` | Local RakNet server MTU |
| `bench-capture` | `<packets.jsonl>` | *(required)* | JSONL packet capture (`dir`, `hex` fields) |

## Tunnel Stats

Every 5 seconds while active, `raknetzip client` prints live telemetry:

```text
raknetzip client stats (<peer>): tunnel=36.2KB/s raw=87.5KB/s save=58.6% frames=75 dt_ms(p50=66.6 p95=68.5 max=69.2) dec_avg=0.02ms paced=0
```

- `dt_ms`: inter-arrival interval for `>= 1 KiB` frames (`p50`, `p95`, `max`).
- `dec_avg`: average streaming decompression latency per frame.
- `paced`: count of loop ticks where a `> 64 KiB` burst waited for the loopback burst guard.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
