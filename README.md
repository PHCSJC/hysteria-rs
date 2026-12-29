# hysteria-rs

High-performance Rust QUIC proxy tailored for high-RTT cross-ocean links, single-core VPS servers, and weak ARMv7 Linux devices (static musl, runs on Linux 3.10+).

## Features
- **Engine**: `quinn` 0.11 + `rustls` (`ring`) + `tokio` (`current_thread` mode on server)
- **Congestion Control**: Brutal (fixed `updateAckRate` bounds, `min_ack_rate = 0.8`, `cwnd >= mtu`, optional `HYSTERIA_BRUTAL_DEBUG=1`)
- **Protocols**:
  - `wzry`: asymmetric dynamic framing (22B uplink / 14B downlink) using **batched `sendmmsg`/`recvmmsg`**
  - `udp`: raw `*net.UDPConn` passthrough with **native Linux UDP GSO/GRO**
- **0-RTT UDP**: client picks non-zero session ID locally; server auto-creates session on first datagram
- **Optional RS FEC**: systematic Cauchy RS FEC over GF(2^8), zero buffering delay on data shards, 8ms parity flush, automatic duplicate for small single packets (≤300B)
- **Port Hopping**: `"server": "ip:67,68,123,2123,3386"` or ranges `"ip:20000-30000"` with `"hop_interval": 10`
- **Inbounds**: SOCKS5 (TCP + UDP), Linux TCP `REDIRECT`, Linux UDP `TPROXY`

## Static musl binaries
- `hysteria-rs-amd64` (`x86_64-unknown-linux-musl`, ~4.2 MB)
- `hysteria-rs-arm64` (`aarch64-unknown-linux-musl`, ~3.5 MB)
- `hysteria-rs-linux-arm` (`armv7-unknown-linux-musleabihf`, ~3.3 MB, verified on Debian 9 / Linux 3.10.108)

## Live Benchmark (1-vCPU SierraForest VPS, ~182ms RTT, 100MB HTTP download)

| Implementation / Mode | Throughput | Server CPU | Efficiency (Mbps/core) | RSS | Binary |
|---|---:|---:|---:|---:|---:|
| Go `v1.3.5-v5` `wzry+XPlus` | 97.6 Mbps | 66.8% | 146 | ~49-76 MB | 20.8 MB |
| Go `hysteria-v2.12.1` `salamander` | 95.9 Mbps | 63.9% | 150 | — | — |
| Go `hysteria-v2.12.1` `NO_obfs` (Brutal) | 155.5 Mbps | 48.7% | 319 | — | — |
| **`hysteria-rs` `wzry + FEC`** (`:123`) | **149.6 Mbps** | 75.0% | **199** | **4.1 MB** | **4.2 MB** |
| **`hysteria-rs` `wzry` (`sendmmsg`)** (`:68`) | **151.1 Mbps** | 65.9% | **229** | **12.4 MB** | **4.2 MB** |
| **`hysteria-rs` `udp` (`GSO/GRO`)** (`:67`) | **190.8 Mbps**\* | **39.0%** | **489** | **21.2 MB** | **4.2 MB** |

\* `udp` on `:67` transferred 38.9 MB in 1.63s (`ack_rate=0.97`, server ran at `target_mbps=500.0` before per-connection rate override); `wzry` (`:68`) and `wzry + FEC` (`:123`) completed the full 104.9 MB download in 5.55s and 5.61s respectively.

## Changelog
- `0741f746`: Fixed lost-wakeup deadlock in `BatchedWzrySocket::poll_recv` (`guard.clear_ready()` now re-polls `poll_read_ready`), added zero-alloc reusable `send_buf`/`recv_buf` batch buffers, handled partial `sendmmsg`, tracked `write_would_block`, kept `Endpoint` alive in `ActiveConn`, and added Linux wakeup regression test.
