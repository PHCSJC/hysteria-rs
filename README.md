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
- **Inbounds**: SOCKS5 (TCP + UDP), Linux TCP `REDIRECT`, Linux UDP `TPROXY`, TCP port relay (`relay_tcps`)

## Static musl binaries
- `hysteria-rs-amd64` (`x86_64-unknown-linux-musl`, ~4.1 MB, fat LTO)
- `hysteria-rs-arm64` (`aarch64-unknown-linux-musl`, ~3.4 MB, verified on Armbian 12 / Linux 6.1.142, `3.2 MB` RSS)
- `hysteria-rs-linux-arm` (`armv7-unknown-linux-musleabihf`, ~3.3 MB, verified on Debian 9 / Linux 3.10.108, `2.1 MB` RSS)

## Tuning Options (optional JSON fields)
- `initial_mtu`: static QUIC initial/fixed MTU (default `1200`; `1360`–`1420` cuts PPS without DPLPMTUD probing bugs)
- `cwnd_mult`: Brutal window multiplier (default `1.0` = `1.25×` effective pacing via quinn's pacer; `1.25`–`1.5` pushes closer to line rate on clean paths)
- `ack_threshold`: RFC 9000 ACK Frequency threshold (default `0` = QUIC default every 2 pkts; `10`–`16` sharply cuts uplink ACK PPS and server CPU)

## Live Benchmark (1-vCPU SierraForest VPS, ~182ms RTT, 300 Mbps line)

| Implementation / Mode | Throughput | Server CPU | Efficiency (Mbps/core) | RSS | Binary |
|---|---:|---:|---:|---:|---:|
| Go `v1.3.5-v5` `wzry+XPlus` | 97.6 Mbps | 66.8% | 146 | ~49–76 MB | 20.8 MB |
| Go `hysteria-v2.12.1` `salamander` | 95.9 Mbps | 63.9% | 150 | — | — |
| Go `hysteria-v2.12.1` `NO_obfs` (Brutal) | 155.5 Mbps | 48.7% | 319 | — | — |
| `hysteria-rs` `wzry + lazy FEC` (`:123`, 3-stream `mtu=1420, a=16, m=1.2`) | **194.7 Mbps** | 80.7% | 241 | **4.1 MB** | **4.1 MB** |
| **`hysteria-rs` `wzry` zero-copy** (`:68`, 3-stream `mtu=1420, a=16, m=1.4`) | **210.4 Mbps** | 81.8% | 257 | **4.1 MB** | **4.1 MB** |
| **`hysteria-rs` `udp` GSO/GRO** (`:67`, 1-stream `mtu=1400, a=16, m=1.5`) | **197.3 Mbps** (210.8 steady) | ~20–40% | — | **4.1 MB** | **4.1 MB** |
| **`hysteria-rs` `udp` GSO/GRO** (`:67`, 3-stream `350M, mtu=1400, a=16, m=1.5`) | **266.1 Mbps** | **43.7%** | **609** | **4.1 MB** | **4.1 MB** |

### ARMv7 Loopback (Debian 9 / Linux `3.10.108`, 16 MB HTTP)
- Go `v1.3.5` (`udp` / `wzry`): `29.6` / `31.1 Mbps`
- `hysteria-rs` (`wzry`, zero-copy + `connect()` fast TX, `mtu=1400`): **`66.4 Mbps`** (`2.14×` Go), `relay_tcps`: **`60.5 Mbps`**, RSS **`2.1 MB`**

## UDP Whitelist Probe Findings (`10.0.0.2` ↔ `172.96.248.74`, 30×1200B echo)
Non-whitelisted UDP ports hit a strict **5-packet burst policer (`83.3–90%` loss)**. Out of 41 probed ports:
- **Clean (0–6.7% loss)**: `67` (DHCP, 0%), `68` (DHCP, 0%), `123` (NTP, 0%), `1813` (RADIUS Acct, 0%), `4500` (IPsec NAT-T, 6.7%)
- **Partially allowed**: `1812` (RADIUS Auth, 20.0%)
- **Production active (not echo-probed)**: `520` (RIP), `161` (SNMP)
- **Not whitelisted (`83.3–90%` loss, incl. `2123`, `3386`)**: `69, 88, 137, 138, 389, 443, 464, 500, 514, 535, 546, 547, 631, 1194, 1434, 1645, 1646, 1701, 1900, 2123, 2152, 3386, 3478, 3544, 4789, 5060, 5061, 5353, 8000, 12345, 19302, 27015, 30000, 51820` (`53` = 100% loss)

## Changelog
- `bd74a9a9`: Client `connect()`s UDP socket when port hopping is disabled (`msg_name=NULL` in `sendmmsg`, skipping per-packet kernel route lookup on TX).
- `62d41ad3`: Added `relay_tcps` inbound (128KB copy buffers), bumped `redirect_tcp` to 128KB, switched `wzry` `sendmmsg` to zero-copy 2-iovec scatter-gather TX (dropped `send_buf`), and replaced 4ms FEC flush interval with `Notify`-driven lazy flush (0% idle CPU).
- `c1ad250e`: Live atomic Brutal `target_bps` (single-client exact, multi-client cap fallback), configurable `cwnd_mult` (default `1.0`), `initial_mtu`, `ack_threshold` (ACK Frequency), `ack_rate` update stride 16, stack-allocated zero-alloc `sendmmsg`/`recvmmsg` (`BATCH_SIZE=64`), 128KB TCP copy buffers, `lto = "fat"`.
- `0741f746`: Fixed lost-wakeup deadlock in `BatchedWzrySocket::poll_recv` (`guard.clear_ready()` now re-polls `poll_read_ready`), reused `send_buf`/`recv_buf`, handled partial `sendmmsg`, tracked `write_would_block`, kept `Endpoint` alive in `ActiveConn`, and added Linux wakeup regression test.
