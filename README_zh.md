# RakNetZip

[English](README.md) | [简体中文](README_zh.md)

轻量、**完全游戏无关**、无需 Mod 的 **RakNet 4.x** UDP 联机透明流式压缩隧道。

RakNetZip 透明架设在原版客户端与原版服务器之间：重组 RakNet 用户消息（`id >= 0x86`），在单条 `TCP_NODELAY` 隧道内使用 **Zstd**（默认，512 KiB 跨帧滑动窗口）或 **Zlib（`zlib-rs`）** 进行 100% 比特无损流式压缩，并在对端原样还原发送。

- **零游戏数据结构**：仓库仅包含标准 RakNet 4.x 协议栈与通用流式压缩，不含任何游戏业务/引擎结构。
- **100% 比特无损**：所有应用层字节原封不动送达（已在 `180+ MiB` 真实流量上验证 `0` 字节误差）。
- **单端口多路路由（`--route` / `--auto-routes`）**：多层世界 / 多分片服务器（如主世界 + 洞穴 + 扩展世界）只需**对外开放 1 个 TCP 端口**，客户端 1 条命令自动拉取并映射全部本地端口。
- **零侵入**：无需装 Mod、无需 DLL 注入、无需修改游戏文件。
- **亚毫秒级编解码**：Zstd level 3 单消息编码 `0.075 ms`、解码 `0.016 ms`，Release 单文件仅 `~1.6 MB`。
- **全平台低抖动**：支持 Linux / macOS / Windows（Windows 下自动启用 `timeBeginPeriod(1)` 避免 15.6 ms 定时抖动）。

---

## 架构示意

### 单端口 / 多层世界多路路由

```mermaid
flowchart LR
    C["原版游戏客户端"]

    subgraph Local["玩家本机 (--auto-routes)"]
        RC["raknetzip client"]
    end

    subgraph Remote["服务器侧 (仅开放 1 个 TCP 端口 :19999)"]
        RS["raknetzip server"]
        S1["分片 1 (UDP :10999)"]
        S2["分片 2 (UDP :11000)"]
        S3["分片 3 (UDP :11001)"]
    end

    C <-->|"UDP 127.0.0.1:10999"| RC
    C <-->|"UDP 127.0.0.1:11000"| RC
    C <-->|"UDP 127.0.0.1:11001"| RC

    RC <==>|"TCP :19999 流式 Zstd / Zlib"| RS

    RS <-->|"路由 10999"| S1
    RS <-->|"路由 11000"| S2
    RS <-->|"路由 11001"| S3
```

---

## 实测性能数据

以下数据均使用 `target/release/raknetzip bench-capture`（Apple Silicon 单核、`lto = "thin"`、二进制体积 `1.6 MB`）在真实 **15 Hz、1,600 实体** RakNet 4.x 联机抓包上测得，全部 **0 字节误差（bit-exact）**：

### 1. 算法与压缩等级对比（`1,381` 条消息 / `36.31 MiB` 原始载荷）

| 算法与等级 | 跨帧窗口 | 原始体积 | 压缩后 | 节省带宽 | 压缩比 | 编码耗时 | 解码耗时 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `none`（无压缩透传） | — | 36.31 MiB | 36.31 MiB | 0.00% | 1.00× | 0.000 ms/条 | 0.001 ms/条 |
| `zlib`（`level=1`, `zlib-rs`） | 32 KiB | 36.31 MiB | 18.88 MiB | 48.00% | 1.92× | 0.081 ms/条 | 0.036 ms/条 |
| `zlib`（`level=6`, `zlib-rs`） | 32 KiB | 36.31 MiB | 16.99 MiB | 53.21% | 2.14× | 0.218 ms/条 | 0.036 ms/条 |
| `zstd`（`level=1`） | 512 KiB | 36.31 MiB | 16.15 MiB | 55.51% | 2.25× | **0.039 ms/条** | **0.015 ms/条** |
| **`zstd`（`level=3`，默认）** | **512 KiB** | **36.31 MiB** | **15.01 MiB** | **58.64%** | **2.42×** | **0.075 ms/条** | **0.016 ms/条** |
| `zstd`（`level=6`） | 512 KiB | 36.31 MiB | **14.46 MiB** | **60.17%** | **2.51×** | 0.162 ms/条 | 0.016 ms/条 |

### 2. 长时高负载实测（`4,241` 条消息 / `144.27 MiB` / 17.6 分钟 / 39 波）

| 方案 | 原始体积 | 压缩后 | 节省带宽 | 压缩比 | 编码耗时 | 解码耗时 | 15 Hz 等效带宽 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 原版未压缩 UDP | 144.27 MiB | 144.27 MiB | — | 1.00× | — | — | ~650 KB/s (5.20 Mbps) |
| **`zstd`（`level=3`）** | 144.27 MiB | **61.86 MiB** | **57.12%** | **2.33×** | 0.098 ms/条 | 0.021 ms/条 | **~279 KB/s (2.23 Mbps)** |
| `zlib`（`level=1`） | 144.27 MiB | 77.47 MiB | 46.30% | 1.86× | 0.099 ms/条 | 0.047 ms/条 | ~349 KB/s (2.79 Mbps) |

- **CPU 占用**：15 Hz（每帧预算 `66.67 ms`）下，`zstd` level 3 服务端编码仅占约 **0.15% 单核**，客户端解码仅占 **0.03% 单核**。
- **内存占用**：单会话约 `1.5 MiB`（Zstd 双向 512 KiB 窗口）或 `256 KiB`（Zlib）。

---

## 快速开始

### 编译与测试（需 Rust `1.89+`）

```sh
cargo build --release
cargo test
```

### 单世界用法

```sh
# 服务端（TCP 与 UDP 端口互不冲突，可直接同端口号）
raknetzip server --listen 0.0.0.0:19999 --upstream 127.0.0.1:10999

# 客户端
raknetzip client --listen 127.0.0.1:10999 --tunnel <服务器IP>:19999
```

随后在原版游戏客户端连接 `127.0.0.1:10999`。

### 多层世界 / 多分片用法（服务端只开 1 个 TCP 端口）

```sh
# 服务端：注册所有分片的 UDP 端口到同一个 TCP 19999
raknetzip server --listen 0.0.0.0:19999 \
  --route 10999=127.0.0.1:10999 \
  --route 11000=127.0.0.1:11000 \
  --route 11001=127.0.0.1:11001

# 客户端：自动拉取服务端路由列表并在本机绑定相同端口
raknetzip client --tunnel <服务器IP>:19999 --auto-routes
```

也可使用 `--map` 手动指定映射（支持多个 `--map`）：

```sh
raknetzip client --tunnel <服务器IP>:19999 --map 10999=10999 --map 11000=11000
```

> **多层世界跳服说明**：当游戏服务端同机部署且下发 `127.0.0.1:<分片端口>`（离线 / 局域网默认场景）时，客户端跳分片会自动命中本机对应端口的 `raknetzip client`；若公网服向玩家下发公网 IP，则要么保持公网分片 UDP 端口直连作为回落，要么在服务端对来自 `127.0.0.1` 的代理玩家将跳转目标 IP 设为 `127.0.0.1:<分片端口>`。

### 离线抓包压测

```sh
raknetzip bench-capture packets.jsonl --codec zstd --level 3
```

---

## 实时监控输出

`raknetzip client` 每 5 秒输出一次各路由统计：

```text
raknetzip client stats [route=10999] (6b1d19ccaa5dfa0b): tunnel=278.4KB/s raw=651.2KB/s save=57.2% frames=75 dt_ms(p50=66.6 p95=68.5 max=69.2) dec_avg=0.02ms paced=0
```

- `save`：实时带宽节省比例；
- `dt_ms`：大包（`>= 1 KiB`）到达间隔分布（`p50 / p95 / max`）；
- `dec_avg`：平均单帧解压耗时；
- `paced`：超大爆发包（`> 64 KiB`）触发本机回环保护的次数（稳态下为 `0`）。

## 开源协议

采用 [MIT](LICENSE-MIT) 与 [Apache-2.0](LICENSE-APACHE) 双协议开源。
