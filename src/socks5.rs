use crate::client::HyClient;
use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub async fn run_socks5(client: Arc<HyClient>, listen: String) -> Result<()> {
    let listener = TcpListener::bind(&listen).await?;
    tracing::info!("SOCKS5 listening on {}", listen);
    loop {
        let (stream, addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let c = client.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_socks5(stream, c).await {
                tracing::debug!("SOCKS5 {} closed: {}", addr, e);
            }
        });
    }
}

async fn handle_socks5(mut stream: TcpStream, client: Arc<HyClient>) -> Result<()> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("unsupported SOCKS version {}", hdr[0]);
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?; // no auth

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    let cmd = req[1];
    let atyp = req[3];
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b)).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b)).to_string()
        }
        _ => bail!("unsupported atyp {}", atyp),
    };
    let mut pb = [0u8; 2];
    stream.read_exact(&mut pb).await?;
    let port = u16::from_be_bytes(pb);

    match cmd {
        0x01 => {
            // CONNECT
            let (send, recv) = client.dial_tcp(&host, port).await?;
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut qstream = tokio::io::join(recv, send);
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut qstream,
                128 * 1024,
                128 * 1024,
            )
            .await;
            Ok(())
        }
        0x03 => {
            // UDP ASSOCIATE
            let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            let laddr = udp.local_addr()?;
            let mut resp = vec![0x05, 0x00, 0x00, 0x01];
            match laddr.ip() {
                IpAddr::V4(v4) => resp.extend_from_slice(&v4.octets()),
                IpAddr::V6(_) => resp.extend_from_slice(&[0, 0, 0, 0]),
            }
            resp.extend_from_slice(&laddr.port().to_be_bytes());
            stream.write_all(&resp).await?;

            let mut hy_udp = client.dial_udp().await?;
            let mut cli_addr: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 4096];
            let mut ctrl_buf = [0u8; 64];
            loop {
                tokio::select! {
                    res = udp.recv_from(&mut buf) => {
                        let (n, src) = res?;
                        if n < 4 || buf[2] != 0 { continue; }
                        cli_addr = Some(src);
                        if let Some((dst_host, dst_port, off)) = parse_socks_udp_hdr(&buf[..n]) {
                            let _ = hy_udp.send_to(&buf[off..n], &dst_host, dst_port).await;
                        }
                    }
                    msg = hy_udp.recv_from() => {
                        let Some(msg) = msg else { break; };
                        if let Some(target) = cli_addr {
                            let mut pkt = vec![0x00, 0x00, 0x00];
                            if let Ok(ip) = msg.host.parse::<Ipv4Addr>() {
                                pkt.push(0x01);
                                pkt.extend_from_slice(&ip.octets());
                            } else if let Ok(ip6) = msg.host.parse::<Ipv6Addr>() {
                                pkt.push(0x04);
                                pkt.extend_from_slice(&ip6.octets());
                            } else {
                                pkt.push(0x03);
                                pkt.push(msg.host.len() as u8);
                                pkt.extend_from_slice(msg.host.as_bytes());
                            }
                            pkt.extend_from_slice(&msg.port.to_be_bytes());
                            pkt.extend_from_slice(&msg.data);
                            let _ = udp.send_to(&pkt, target).await;
                        }
                    }
                    r = stream.read(&mut ctrl_buf) => {
                        if r.unwrap_or(0) == 0 { break; }
                    }
                }
            }
            Ok(())
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported SOCKS cmd {}", cmd);
        }
    }
}

fn parse_socks_udp_hdr(b: &[u8]) -> Option<(String, u16, usize)> {
    match b[3] {
        0x01 if b.len() >= 10 => Some((
            IpAddr::V4(Ipv4Addr::new(b[4], b[5], b[6], b[7])).to_string(),
            u16::from_be_bytes([b[8], b[9]]),
            10,
        )),
        0x03 if b.len() >= 7 => {
            let l = b[4] as usize;
            if b.len() < 5 + l + 2 {
                return None;
            }
            let h = std::str::from_utf8(&b[5..5 + l]).ok()?.to_string();
            let p = u16::from_be_bytes([b[5 + l], b[6 + l]]);
            Some((h, p, 7 + l))
        }
        0x04 if b.len() >= 22 => {
            let arr: [u8; 16] = b[4..20].try_into().ok()?;
            Some((
                IpAddr::V6(Ipv6Addr::from(arr)).to_string(),
                u16::from_be_bytes([b[20], b[21]]),
                22,
            ))
        }
        _ => None,
    }
}
