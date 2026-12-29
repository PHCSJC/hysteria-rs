use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u8 = 1;
pub const STREAM_TCP: u8 = 0x01;
pub const STREAM_CTRL: u8 = 0x00;

/// Control stream handshake (client -> server):
/// [ver:1][tx_bps:8][rx_bps:8][auth_len:2][auth]
pub async fn write_client_hello<W: AsyncWrite + Unpin>(
    w: &mut W,
    tx_bps: u64,
    rx_bps: u64,
    auth: &[u8],
) -> Result<()> {
    let mut buf = Vec::with_capacity(19 + auth.len());
    buf.push(PROTOCOL_VERSION);
    buf.extend_from_slice(&tx_bps.to_be_bytes());
    buf.extend_from_slice(&rx_bps.to_be_bytes());
    buf.extend_from_slice(&(auth.len() as u16).to_be_bytes());
    buf.extend_from_slice(auth);
    w.write_all(&buf).await?;
    Ok(())
}

pub async fn read_client_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u64, u64, Vec<u8>)> {
    let mut hdr = [0u8; 19];
    r.read_exact(&mut hdr).await?;
    if hdr[0] != PROTOCOL_VERSION {
        bail!("unsupported protocol version {}, expected {}", hdr[0], PROTOCOL_VERSION);
    }
    let tx_bps = u64::from_be_bytes(hdr[1..9].try_into()?);
    let rx_bps = u64::from_be_bytes(hdr[9..17].try_into()?);
    let auth_len = u16::from_be_bytes(hdr[17..19].try_into()?) as usize;
    if auth_len > 4096 {
        bail!("auth too long");
    }
    let mut auth = vec![0u8; auth_len];
    if auth_len > 0 {
        r.read_exact(&mut auth).await?;
    }
    Ok((tx_bps, rx_bps, auth))
}

/// Control stream response (server -> client):
/// [ok:1][server_tx_bps:8][server_rx_bps:8]
pub async fn write_server_hello<W: AsyncWrite + Unpin>(
    w: &mut W,
    ok: bool,
    server_tx_bps: u64,
    server_rx_bps: u64,
) -> Result<()> {
    let mut buf = [0u8; 17];
    buf[0] = u8::from(ok);
    buf[1..9].copy_from_slice(&server_tx_bps.to_be_bytes());
    buf[9..17].copy_from_slice(&server_rx_bps.to_be_bytes());
    w.write_all(&buf).await?;
    Ok(())
}

pub async fn read_server_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<(bool, u64, u64)> {
    let mut buf = [0u8; 17];
    r.read_exact(&mut buf).await?;
    let ok = buf[0] != 0;
    let tx = u64::from_be_bytes(buf[1..9].try_into()?);
    let rx = u64::from_be_bytes(buf[9..17].try_into()?);
    Ok((ok, tx, rx))
}

/// TCP stream request (client -> server):
/// [type=STREAM_TCP:1][host_len:2][host][port:2]
pub async fn write_tcp_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    host: &str,
    port: u16,
) -> Result<()> {
    let hb = host.as_bytes();
    if hb.len() > 255 {
        bail!("host too long");
    }
    let mut buf = Vec::with_capacity(5 + hb.len());
    buf.push(STREAM_TCP);
    buf.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    buf.extend_from_slice(hb);
    buf.extend_from_slice(&port.to_be_bytes());
    w.write_all(&buf).await?;
    Ok(())
}

pub async fn read_tcp_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<(String, u16)> {
    let mut len_b = [0u8; 2];
    r.read_exact(&mut len_b).await?;
    let hlen = u16::from_be_bytes(len_b) as usize;
    if hlen == 0 || hlen > 255 {
        bail!("invalid host length {}", hlen);
    }
    let mut hb = vec![0u8; hlen + 2];
    r.read_exact(&mut hb).await?;
    let port = u16::from_be_bytes(hb[hlen..hlen + 2].try_into()?);
    let host = String::from_utf8(hb[..hlen].to_vec())?;
    Ok((host, port))
}

/// 0-RTT UDP datagram payload (inside QUIC DATAGRAM, optionally wrapped by FEC):
/// [session_id:4][msg_id:2][frag_id:1][frag_count:1][port:2][host_len:1][host][data]
#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub session_id: u32,
    pub msg_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub host: String,
    pub port: u16,
    pub data: Vec<u8>,
}

impl UdpPacket {
    pub fn encode(&self) -> Vec<u8> {
        let hb = self.host.as_bytes();
        let mut out = Vec::with_capacity(11 + hb.len() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_count);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 11 {
            return None;
        }
        let session_id = u32::from_be_bytes(raw[0..4].try_into().ok()?);
        let msg_id = u16::from_be_bytes(raw[4..6].try_into().ok()?);
        let frag_id = raw[6];
        let frag_count = raw[7];
        let port = u16::from_be_bytes(raw[8..10].try_into().ok()?);
        let hlen = raw[10] as usize;
        if raw.len() < 11 + hlen {
            return None;
        }
        let host = std::str::from_utf8(&raw[11..11 + hlen]).ok()?.to_string();
        let data = raw[11 + hlen..].to_vec();
        Some(Self {
            session_id,
            msg_id,
            frag_id,
            frag_count,
            host,
            port,
            data,
        })
    }

    pub fn header_size(&self) -> usize {
        11 + self.host.len()
    }
}

pub fn fragment_udp(pkt: &UdpPacket, max_wire: usize) -> anyhow::Result<Vec<Vec<u8>>> {
    let raw = pkt.encode();
    if raw.len() <= max_wire {
        return Ok(vec![raw]);
    }
    let hdr = pkt.header_size();
    if max_wire <= hdr {
        bail!("max_wire {} too small for udp header {}", max_wire, hdr);
    }
    let max_chunk = max_wire - hdr;
    let count = (pkt.data.len() + max_chunk - 1) / max_chunk;
    if count > 255 {
        bail!("udp message exceeds 255 fragments");
    }
    let msg_id: u16 = rand::random::<u16>().max(1);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let start = i * max_chunk;
        let end = (start + max_chunk).min(pkt.data.len());
        let frag = UdpPacket {
            session_id: pkt.session_id,
            msg_id,
            frag_id: i as u8,
            frag_count: count as u8,
            host: pkt.host.clone(),
            port: pkt.port,
            data: pkt.data[start..end].to_vec(),
        };
        out.push(frag.encode());
    }
    Ok(out)
}

use std::collections::HashMap;
use std::time::{Duration, Instant};

const DEFRAG_MAX: usize = 64;
const DEFRAG_TTL: Duration = Duration::from_secs(10);
const DEFRAG_SWEEP: Duration = Duration::from_millis(200);

struct FragEntry {
    frags: Vec<Option<Vec<u8>>>,
    count: usize,
    total_size: usize,
    at: Instant,
    host: String,
    port: u16,
    session_id: u32,
}

pub struct Defragger {
    entries: HashMap<(u32, u16), FragEntry>,
    last_sweep: Instant,
}

impl Default for Defragger {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }
}

impl Defragger {
    pub fn feed(&mut self, pkt: UdpPacket) -> Option<UdpPacket> {
        if pkt.frag_count <= 1 {
            return Some(pkt);
        }
        if pkt.frag_id >= pkt.frag_count {
            return None;
        }
        let now = Instant::now();
        if self.entries.len() >= DEFRAG_MAX || now.duration_since(self.last_sweep) >= DEFRAG_SWEEP {
            self.entries.retain(|_, e| now.duration_since(e.at) <= DEFRAG_TTL);
            self.last_sweep = now;
        }
        let key = (pkt.session_id, pkt.msg_id);
        let need_new = match self.entries.get(&key) {
            Some(e) => e.frags.len() != pkt.frag_count as usize,
            None => true,
        };
        if need_new {
            if !self.entries.contains_key(&key) && self.entries.len() >= DEFRAG_MAX {
                if let Some((&oldest_k, _)) = self.entries.iter().min_by_key(|(_, e)| e.at) {
                    self.entries.remove(&oldest_k);
                }
            }
            let mut frags = vec![None; pkt.frag_count as usize];
            let sz = pkt.data.len();
            frags[pkt.frag_id as usize] = Some(pkt.data);
            self.entries.insert(
                key,
                FragEntry {
                    frags,
                    count: 1,
                    total_size: sz,
                    at: now,
                    host: pkt.host,
                    port: pkt.port,
                    session_id: pkt.session_id,
                },
            );
            return None;
        }
        let entry = self.entries.get_mut(&key)?;
        entry.at = now;
        let idx = pkt.frag_id as usize;
        if entry.frags[idx].is_some() {
            return None;
        }
        entry.total_size += pkt.data.len();
        entry.frags[idx] = Some(pkt.data);
        entry.count += 1;
        if entry.count < entry.frags.len() {
            return None;
        }
        let entry = self.entries.remove(&key)?;
        let mut data = Vec::with_capacity(entry.total_size);
        for f in entry.frags.into_iter().flatten() {
            data.extend_from_slice(&f);
        }
        Some(UdpPacket {
            session_id: entry.session_id,
            msg_id: pkt.msg_id,
            frag_id: 0,
            frag_count: 1,
            host: entry.host,
            port: entry.port,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_frag_roundtrip() {
        let pkt = UdpPacket {
            session_id: 0x12345678,
            msg_id: 0,
            frag_id: 0,
            frag_count: 1,
            host: "1.1.1.1".to_string(),
            port: 53,
            data: vec![0xAB; 2500],
        };
        let frags = fragment_udp(&pkt, 1100).unwrap();
        assert_eq!(frags.len(), 3);
        let mut df = Defragger::default();
        // Out of order
        assert!(df.feed(UdpPacket::decode(&frags[2]).unwrap()).is_none());
        assert!(df.feed(UdpPacket::decode(&frags[0]).unwrap()).is_none());
        let out = df.feed(UdpPacket::decode(&frags[1]).unwrap()).unwrap();
        assert_eq!(out.session_id, pkt.session_id);
        assert_eq!(out.data, pkt.data);
    }
}
