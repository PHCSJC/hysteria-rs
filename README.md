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
- `hysteria-rs-amd64` (`x86_64-unknown-linux-musl`)
- `hysteria-rs-arm64` (`aarch64-unknown-linux-musl`)
- `hysteria-rs-linux-arm` (`armv7-unknown-linux-musleabihf`)
